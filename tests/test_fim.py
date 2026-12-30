"""Tests run on throwaway folders; nothing outside pytest's temp directory is touched."""

import hashlib
import json
import os
import sys

import pytest

from fim import cli
from fim.baseline import BaselineError, build, load_or_create_key, load_verified, save
from fim.compare import compare, risk
from fim.scanner import CHUNK, hash_file, is_ignored, scan

POSIX = os.name == "posix"


@pytest.fixture
def site(tmp_path, monkeypatch):
    root = tmp_path / "site"
    (root / "config").mkdir(parents=True)
    (root / "logs").mkdir()
    # write_bytes, not write_text: on Windows write_text turns "\n" into "\r\n",
    # which changes the file's bytes, and so its fingerprint
    (root / "index.html").write_bytes(b"<h1>hi</h1>\n")
    (root / "config" / "app.conf").write_bytes(b"debug=false\n")
    (root / "logs" / "a.log").write_bytes(b"x\n")
    (root / "run.sh").write_bytes(b"#!/bin/sh\n")
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "keys" / "key"))
    return root


def run(*args):
    return cli.main([str(a) for a in args])


def baseline_args(tmp_path):
    return ["-b", tmp_path / "baseline.json"]


# -- hashing and scanning -----------------------------------------------------

def test_hash_matches_hashlib_across_chunk_boundary(tmp_path):
    data = os.urandom(CHUNK * 2 + 123)
    f = tmp_path / "big.bin"
    f.write_bytes(data)
    assert hash_file(f) == hashlib.sha256(data).hexdigest()


def test_scan_records_files_with_posix_paths(site):
    files = scan(site)
    assert set(files) == {"index.html", "config/app.conf", "logs/a.log", "run.sh"}
    assert files["config/app.conf"].sha256 == hashlib.sha256(b"debug=false\n").hexdigest()


@pytest.mark.parametrize("rel,patterns,expected", [
    ("logs/a.log", ["logs/"], True),
    ("deep/logs/a.log", ["logs/"], True),
    ("a.log", ["*.log"], True),
    ("config/app.conf", ["*.log"], False),
    ("cache/x/y.bin", ["cache/"], True),
    ("notcache/y.bin", ["cache/"], False),
])
def test_ignore_patterns(rel, patterns, expected):
    assert is_ignored(rel, patterns) is expected


@pytest.mark.skipif(not POSIX, reason="symlinks need extra rights on Windows")
def test_symlinks_are_recorded_not_followed(site, tmp_path):
    secret = tmp_path / "outside.txt"
    secret.write_text("outside the folder")
    os.symlink(secret, site / "link.txt")
    os.symlink(tmp_path, site / "linkdir")          # would loop or escape if followed
    files = scan(site)
    assert files["link.txt"].type == "symlink" and files["link.txt"].sha256 is None
    assert files["linkdir"].type == "symlink"
    assert not any(p.startswith("linkdir/") for p in files)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes need POSIX")
def test_named_pipe_is_not_read(site):
    os.mkfifo(site / "pipe")  # reading this would block forever
    assert scan(site)["pipe"].type == "other"


def test_line_ending_change_is_caught(site):
    # Same text, different invisible bytes: "\n" vs "\r\n". It's a real change, so it must be reported.
    before = scan(site)
    (site / "config" / "app.conf").write_bytes(b"debug=false\r\n")
    [change] = compare(before, scan(site)).changes
    assert change.kind == "modified" and change.path == "config/app.conf"


def test_unicode_file_names(site):
    (site / "résumé ☕.txt").write_text("hello")
    assert "résumé ☕.txt" in scan(site)


# -- comparing ------------------------------------------------------------------

def test_detects_every_kind_of_change(site):
    before = scan(site)
    (site / "config" / "app.conf").write_bytes(b"debug=true\n")
    (site / "index.html").unlink()
    (site / "backdoor.php").write_text("<?php evil(); ?>")
    report = compare(before, scan(site))
    kinds = {(c.kind, c.path) for c in report.changes}
    assert kinds == {("modified", "config/app.conf"), ("deleted", "index.html"), ("added", "backdoor.php")}
    assert report.changes[0].kind == "modified"   # most serious first


def test_same_size_change_is_caught(site):
    before = scan(site)
    (site / "config" / "app.conf").write_bytes(b"debug=FALSE\n")   # same length
    assert compare(before, scan(site)).count("modified") == 1


def test_reset_modified_time_does_not_hide_a_change(site):
    target = site / "config" / "app.conf"
    stat_before = target.stat()
    before = scan(site)
    target.write_bytes(b"debug=FALSE\n")
    os.utime(target, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns))  # attacker's `touch -r`
    assert compare(before, scan(site)).count("modified") == 1


@pytest.mark.skipif(not POSIX, reason="permission bits are POSIX")
def test_permission_changes_and_risk(site):
    before = scan(site)
    os.chmod(site / "run.sh", 0o4777)
    [change] = compare(before, scan(site)).changes
    assert change.kind == "permissions" and "now setuid" in change.detail and "writable by anyone" in change.detail


def test_risk_labels():
    assert risk("0o644", "0o755") == ""
    assert "setgid" in risk("0o755", "0o2755")


# -- the signed baseline --------------------------------------------------------

def test_key_is_private_and_reused(tmp_path):
    key_path = tmp_path / "k" / "key"
    key, created = load_or_create_key(key_path)
    again, created_again = load_or_create_key(key_path)
    assert created and not created_again and key == again and len(key) == 32
    if POSIX:
        assert (key_path.stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("tamper", [
    lambda d: d["files"]["config/app.conf"].__setitem__("sha256", "0" * 64),   # hide a modification
    lambda d: d["files"].pop("index.html"),                                     # hide a deletion
    lambda d: d["files"].__setitem__("backdoor.php", {"type": "file", "sha256": "1" * 64}),  # pre-approve a file
    lambda d: d.__setitem__("ignore", ["*"]),                                    # ignore everything
    lambda d: d.__setitem__("root", "/somewhere/else"),                          # point the check elsewhere
    lambda d: d.pop("signature"),                                               # strip the signature
])
def test_any_edit_to_the_baseline_is_detected(site, tmp_path, tamper):
    key, _ = load_or_create_key(tmp_path / "key")
    path = tmp_path / "baseline.json"
    save(build(site, scan(site), [], key), path)
    data = json.loads(path.read_text())
    tamper(data)
    path.write_text(json.dumps(data))
    with pytest.raises(BaselineError):
        load_verified(path, key)


def test_wrong_key_is_rejected(site, tmp_path):
    key, _ = load_or_create_key(tmp_path / "key1")
    other, _ = load_or_create_key(tmp_path / "key2")
    path = tmp_path / "baseline.json"
    save(build(site, scan(site), [], key), path)
    with pytest.raises(BaselineError, match="TAMPER"):
        load_verified(path, other)


# -- the command line, end to end ------------------------------------------------

def test_cli_init_check_update(site, tmp_path, capsys):
    b = baseline_args(tmp_path)
    assert run("init", site, *b, "--ignore", "logs/") == 0
    assert run("check", *b) == 0
    (site / "logs" / "a.log").write_text("ignored change\n")
    assert run("check", *b) == 0                       # ignored folder
    (site / "index.html").write_text("<h1>defaced</h1>\n")
    assert run("check", *b) == 1
    assert run("update", *b, "--yes") == 0
    assert run("check", *b) == 0
    out = capsys.readouterr().out
    assert "MODIFIED" in out and "index.html" in out


def test_cli_json_output(site, tmp_path, capsys):
    b = baseline_args(tmp_path)
    run("init", site, *b)
    (site / "new.txt").write_text("x")
    capsys.readouterr()
    assert run("check", *b, "--json") == 1
    result = json.loads(capsys.readouterr().out)
    assert result["clean"] is False and result["changes"] == [{"severity": "low", "kind": "added", "path": "new.txt", "detail": "file"}]


def test_cli_tamper_exit_code(site, tmp_path, capsys):
    b = baseline_args(tmp_path)
    run("init", site, *b)
    data = json.loads((tmp_path / "baseline.json").read_text())
    data["files"]["index.html"]["sha256"] = "0" * 64
    (tmp_path / "baseline.json").write_text(json.dumps(data))
    assert run("check", *b) == 2
    assert "TAMPER WARNING" in capsys.readouterr().out


def test_cli_refuses_key_inside_watched_folder(site, tmp_path, capsys):
    assert run("init", site, *baseline_args(tmp_path), "--key", site / "key") == 2
    assert "inside the watched folder" in capsys.readouterr().out
    assert not (site / "key").exists()


def test_cli_refuses_to_overwrite_baseline(site, tmp_path):
    b = baseline_args(tmp_path)
    assert run("init", site, *b) == 0
    assert run("init", site, *b) == 2
    assert run("init", site, *b, "--force") == 0


def test_baseline_inside_folder_is_not_reported(site, tmp_path):
    b = ["-b", site / "fim-baseline.json"]
    assert run("init", site, *b) == 0
    assert run("check", *b) == 0      # the baseline itself isn't a "change"


def test_update_asks_before_accepting(site, tmp_path, monkeypatch):
    b = baseline_args(tmp_path)
    run("init", site, *b)
    (site / "index.html").write_text("changed")
    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    assert run("update", *b) == 1
    assert run("check", *b) == 1      # still reported: nothing was accepted


def test_missing_baseline(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    load_or_create_key(tmp_path / "key")
    assert run("check", "-b", tmp_path / "nope.json") == 2
    assert "fim init" in capsys.readouterr().out
