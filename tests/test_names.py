"""Owner changes, and new files whose names are built to fool a human."""

import os
import sys

import pytest

from fim import cli, names
from fim.compare import compare, owner_change
from fim.content import clean
from fim.scanner import Entry, describe
from fim.severity import classify, parse_rule

LOWER_ALL = [parse_rule("low:any:*")]


def f(uid=1000, gid=1000, mode="0o644"):
    return Entry("file", "aa", 1, mode, None, uid, gid)


# -- owners -----------------------------------------------------------------------

def test_owner_change_reported_as_high():
    report = compare({"app.conf": f(uid=0)}, {"app.conf": f(uid=33)})
    (c,) = report.changes
    assert c.kind == "owner" and "->" in c.detail and c.severity == "high"


def test_group_change_reported():
    (c,) = compare({"x": f(gid=0)}, {"x": f(gid=33)}).changes
    assert c.kind == "owner" and "group" in c.detail


def test_setuid_file_changing_owner_is_critical_and_cant_be_lowered():
    old, new = {"run": f(uid=1000, mode="0o4755")}, {"run": f(uid=0, mode="0o4755")}
    (c,) = compare(old, new, LOWER_ALL).changes
    assert "RISKY" in c.detail and "setuid" in c.detail and c.severity == "critical"


def test_old_baselines_without_owners_report_nothing():
    assert compare({"x": Entry("file", "aa", 1, "0o644")}, {"x": f(uid=0)}).clean


def test_owner_rule_can_change_level():
    (c,) = compare({"x": f(uid=0)}, {"x": f(uid=1)}, [parse_rule("low:owner:*")]).changes
    assert c.severity == "low"


def test_unknown_ids_shown_as_numbers():
    assert "4000000" in owner_change(f(uid=0), f(uid=4000000))


@pytest.mark.skipif(os.name == "nt", reason="no uid/gid on Windows")
def test_scanner_records_owner(tmp_path):
    p = tmp_path / "a"
    p.write_bytes(b"x")
    e = describe(p)
    assert e.uid == os.getuid() and e.gid == os.getgid()


@pytest.mark.skipif(os.name == "nt" or os.geteuid() != 0, reason="chown needs root")
def test_real_chown_detected(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    site = tmp_path / "site"
    site.mkdir()
    (site / "app.conf").write_bytes(b"x")
    base = tmp_path / "b.json"
    cli.main(["init", str(site), "-b", str(base)])
    os.chown(site / "app.conf", 12345, -1)
    assert cli.main(["check", "-b", str(base)]) == 1
    assert "OWNER" in capsys.readouterr().out


def test_update_offers_to_record_owners_for_old_baselines(tmp_path, monkeypatch, capsys):
    if os.name == "nt":
        pytest.skip("no owners on Windows")
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    site = tmp_path / "site"
    site.mkdir()
    (site / "a").write_bytes(b"x")
    base = tmp_path / "b.json"
    cli.main(["init", str(site), "-b", str(base)])
    # rebuild it the way v0.9 did: no owners
    from fim.baseline import build, load_key, load_verified, save, entries
    key = load_key(tmp_path / "key")
    data = load_verified(base, key)
    old = {p: Entry(e.type, e.sha256, e.size, e.mode, e.target) for p, e in entries(data).items()}
    save(build(site, old, [], key), base)
    capsys.readouterr()
    assert cli.main(["check", "-b", str(base)]) == 0
    assert "doesn't record file owners" in capsys.readouterr().out
    assert cli.main(["update", "-b", str(base), "--yes"]) == 0
    assert entries(load_verified(base, key))["a"].uid == os.getuid()
    assert cli.main(["update", "-b", str(base), "--yes"]) == 0
    assert "already up to date" in capsys.readouterr().out


# -- suspicious names -------------------------------------------------------------

@pytest.mark.parametrize("path, expected", [
    ("uploads/.cache.php", "critical"),          # hidden web shell
    ("uploads/invoice.pdf.php", "critical"),     # double extension
    ("photo.jpg.exe", "critical"),
    ("report\u202efdp.exe", "critical"),          # displays as "reportexe.pdf"
    ("a\u200bdmin.html", "high"),                  # invisible character
    (".hidden-notes", "high"),
    (".config/autostart/run.desktop", "high"),     # inside a hidden folder
    ("shell.php.", "high"),                        # trailing dot (Windows)
    ("ok\x1b[2K\rhidden.txt", "high"),             # terminal escape codes
])
def test_suspicious_names(path, expected):
    assert classify("added", path, "") == expected
    assert names.note(path)


@pytest.mark.parametrize("path", ["index.html", "jquery.min.js", "app.bundle.css", "templates/index.html.php",
                                  "images/logo.png", "backup.tar.gz", "uploads/photo.jpg"])
def test_normal_names_not_flagged(path):
    assert names.note(path) == ""


def test_disguises_cant_be_lowered_but_hidden_files_can():
    assert classify("added", "uploads/invoice.pdf.php", "", LOWER_ALL) == "critical"
    assert classify("added", "x\u202egnp.php", "", LOWER_ALL) == "critical"
    assert classify("added", ".well-known/acme-challenge/abc", "", [parse_rule("low:added:.well-known/")]) == "low"


def test_only_new_files_get_name_findings():
    assert classify("deleted", "uploads/invoice.pdf.php", "") != "critical"
    (c,) = compare({}, {"uploads/invoice.pdf.php": f()}).changes
    assert "SUSPICIOUS" in c.detail and "double extension" in c.detail


def test_direction_trick_is_shown_not_obeyed():
    assert "\u202e" not in clean("report\u202efdp.exe") and "\\u202e" in clean("report\u202efdp.exe")


def test_terminal_output_escapes_names(tmp_path, monkeypatch, capsys):
    if sys.platform == "win32":
        pytest.skip("Windows doesn't allow these characters in file names")
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    site = tmp_path / "site"
    site.mkdir()
    (site / "a").write_bytes(b"x")
    base = tmp_path / "b.json"
    cli.main(["init", str(site), "-b", str(base)])
    (site / "ok\x1b[2K\rnothing.txt").write_bytes(b"x")
    (site / "report\u202efdp.exe").write_bytes(b"x")
    capsys.readouterr()
    cli.main(["check", "-b", str(base)])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\r" not in out and "\u202e" not in out
    assert "\\x1b" in out and "\\u202e" in out and "SUSPICIOUS" in out
