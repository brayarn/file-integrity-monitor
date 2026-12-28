"""Diff tests: what changed inside a file, without leaking secrets or trusting tampered copies."""

import json
import os

import pytest

from fim import cli
from fim.alerts import DiscordSink, summarize
from fim.content import (MAX_DIFF_LINES, MAX_SIZE, ContentStore, clean, diff_lines, is_text, redact,
                         snapshot, store_dir_for)
from fim.scanner import scan
from fim.watch import Event, Watcher

POSIX = os.name == "posix"


@pytest.fixture
def site(tmp_path, monkeypatch):
    root = tmp_path / "site"
    (root / "config").mkdir(parents=True)
    (root / "config" / "app.conf").write_bytes(b"debug=false\nlisten=127.0.0.1\ndb_password=OldSecret123\n")
    (root / "index.php").write_bytes(b'<?php echo "hi"; ?>\n')
    (root / "logo.png").write_bytes(bytes(range(256)) * 4)
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    return root


@pytest.fixture
def store_and_files(site, tmp_path):
    store = ContentStore(tmp_path / "copies")
    files = scan(site)
    snapshot(store, site, files, ["*.conf", "*.php", "*.png"])
    return store, files


# -- the building blocks ------------------------------------------------------------------

@pytest.mark.parametrize("line,expected", [
    ("db_password=hunter2", "db_password=[REDACTED]"),
    ("API_KEY: abc123", "API_KEY: [REDACTED]"),
    ('"token": "eyJhbGci"', '"token": [REDACTED]'),
    ("aws_secret_access_key = AKIA...", "aws_secret_access_key = [REDACTED]"),
    ("debug=true", "debug=true"),
    ("passenger_count=3", "passenger_count=3"),
])
def test_redaction(line, expected):
    assert redact(line) == expected


def test_control_characters_are_shown_not_obeyed():
    out = clean('backdoor()\x1b[1A\x1b[2K\rlooks fine')
    assert "\x1b" not in out and "\r" not in out
    assert "\\x1b[1A" in out and "backdoor()" in out


def test_is_text():
    assert is_text("hello ☕\n".encode())
    assert not is_text(b"PNG\x00\x01") and not is_text(b"\xff\xfe\xfd")


def test_only_matching_small_text_files_are_copied(site, store_and_files):
    store, files = store_and_files
    assert store.load(files["config/app.conf"].sha256) is not None
    assert store.load(files["index.php"].sha256) is not None
    assert store.load(files["logo.png"].sha256) is None          # binary: never copied


def test_big_files_are_not_copied(site, tmp_path):
    (site / "huge.conf").write_bytes(b"x=1\n" * (MAX_SIZE // 4 + 10))
    store = ContentStore(tmp_path / "c")
    assert snapshot(store, site, scan(site), ["huge.conf"]) == 0


def test_not_opted_in_means_no_copy_and_no_diff(site, tmp_path):
    store = ContentStore(tmp_path / "c")
    files = scan(site)
    assert snapshot(store, site, files, []) == 0
    assert diff_lines(store, site, "config/app.conf", files["config/app.conf"].sha256, []) is None


@pytest.mark.skipif(not POSIX, reason="file permission bits are POSIX")
def test_copies_are_private(store_and_files):
    store, files = store_and_files
    assert (store.dir.stat().st_mode & 0o777) == 0o700
    assert (store.path_for(files["index.php"].sha256).stat().st_mode & 0o777) == 0o600


def test_tampered_copy_is_refused(site, store_and_files):
    store, files = store_and_files
    sha = files["config/app.conf"].sha256
    copy = store.path_for(sha)
    os.chmod(copy, 0o600)
    copy.write_bytes(b"debug=true\nlisten=0.0.0.0\n")             # make the attack look harmless
    assert store.load(sha) is None
    (site / "config" / "app.conf").write_bytes(b"debug=true\nlisten=0.0.0.0\n")
    [line] = diff_lines(store, site, "config/app.conf", sha, ["*.conf"])
    assert "tampered" in line


def test_bad_hash_names_are_rejected(tmp_path):
    with pytest.raises(ValueError):
        ContentStore(tmp_path).path_for("../../etc/passwd")


# -- the diffs ----------------------------------------------------------------------------

def test_diff_shows_the_change_and_hides_the_secret(site, store_and_files):
    store, files = store_and_files
    (site / "config" / "app.conf").write_bytes(b"debug=true\nlisten=0.0.0.0\ndb_password=NewSecret456\n")
    lines = diff_lines(store, site, "config/app.conf", files["config/app.conf"].sha256, ["*.conf"])
    assert "-debug=false" in lines and "+listen=0.0.0.0" in lines
    joined = "\n".join(lines)
    assert "OldSecret123" not in joined and "NewSecret456" not in joined
    assert "+db_password=[REDACTED]" in lines


def test_hidden_backdoor_line_is_visible(site, store_and_files):
    store, files = store_and_files
    (site / "index.php").write_bytes(b'<?php echo "hi"; ?>\n<?php system($_GET["c"]); ?>\x1b[1A\x1b[2K\n')
    lines = diff_lines(store, site, "index.php", files["index.php"].sha256, ["*.php"])
    added = [line for line in lines if line.startswith("+")]
    assert added == ['+<?php system($_GET["c"]); ?>\\x1b[1A\\x1b[2K']


def test_invisible_change_is_explained(site, store_and_files):
    store, files = store_and_files
    (site / "index.php").write_bytes(b'<?php echo "hi"; ?>\r\n')
    [line] = diff_lines(store, site, "index.php", files["index.php"].sha256, ["*.php"])
    assert "invisible" in line


def test_long_diffs_are_cut(site, tmp_path):
    (site / "big.conf").write_bytes(b"".join(b"line%d=a\n" % i for i in range(200)))
    store = ContentStore(tmp_path / "c")
    files = scan(site)
    snapshot(store, site, files, ["*.conf"])
    (site / "big.conf").write_bytes(b"".join(b"line%d=b\n" % i for i in range(200)))
    lines = diff_lines(store, site, "big.conf", files["big.conf"].sha256, ["*.conf"])
    assert len(lines) == MAX_DIFF_LINES + 1 and lines[-1].startswith("...")


def test_file_that_became_binary(site, store_and_files):
    store, files = store_and_files
    (site / "index.php").write_bytes(b"\x00\x01\x02")
    [line] = diff_lines(store, site, "index.php", files["index.php"].sha256, ["*.php"])
    assert "no longer text" in line


# -- the command line ---------------------------------------------------------------------

def _b(tmp_path):
    return ["-b", str(tmp_path / "b.json")]


def test_cli_check_prints_diffs(site, tmp_path, capsys):
    assert cli.main(["init", str(site), *_b(tmp_path), "--diff", "*.conf"]) == 0
    (site / "config" / "app.conf").write_bytes(b"debug=true\nlisten=127.0.0.1\ndb_password=OldSecret123\n")
    capsys.readouterr()
    assert cli.main(["check", *_b(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "    -debug=false" in out and "    +debug=true" in out and "OldSecret123" not in out


def test_cli_json_includes_diff(site, tmp_path, capsys):
    cli.main(["init", str(site), *_b(tmp_path), "--diff", "*.conf"])
    (site / "config" / "app.conf").write_bytes(b"debug=true\n")
    capsys.readouterr()
    cli.main(["check", *_b(tmp_path), "--json"])
    [change] = json.loads(capsys.readouterr().out)["changes"]
    assert "-debug=false" in change["diff"]


def test_diff_patterns_are_signed(site, tmp_path, capsys):
    cli.main(["init", str(site), *_b(tmp_path), "--diff", "*.conf"])
    data = json.loads((tmp_path / "b.json").read_text())
    data["diff"] = []                                   # quietly switch diffs off
    (tmp_path / "b.json").write_text(json.dumps(data))
    assert cli.main(["check", *_b(tmp_path)]) == 2
    assert "TAMPER" in capsys.readouterr().out


def test_update_refreshes_copies_and_deletes_old_secrets(site, tmp_path, capsys):
    cli.main(["init", str(site), *_b(tmp_path), "--diff", "*.conf"])
    store_dir = store_dir_for(tmp_path / "b.json")
    (site / "config" / "app.conf").write_bytes(b"db_password=NewSecret456\n")
    assert cli.main(["update", *_b(tmp_path), "--yes"]) == 0
    stored = b"".join(f.read_bytes() for f in store_dir.iterdir())
    assert b"NewSecret456" in stored and b"OldSecret123" not in stored
    (site / "config" / "app.conf").write_bytes(b"db_password=Third\n")
    capsys.readouterr()
    cli.main(["check", *_b(tmp_path)])
    assert "-db_password=[REDACTED]" in capsys.readouterr().out


def test_copies_folder_inside_watched_folder_is_not_reported(site, capsys):
    b = ["-b", str(site / "fim-baseline.json")]
    assert cli.main(["init", str(site), *b, "--diff", "*.conf"]) == 0
    assert (site / "fim-baseline.json.content").is_dir()
    assert cli.main(["check", *b]) == 0


def test_old_baselines_without_diff_still_work(site, tmp_path):
    cli.main(["init", str(site), *_b(tmp_path)])
    assert "diff" in json.loads((tmp_path / "b.json").read_text())
    assert cli.main(["check", *_b(tmp_path)]) == 0


# -- live watching and alerts ---------------------------------------------------------------

def test_watcher_attaches_diff(site, store_and_files):
    store, files = store_and_files
    events = []
    differ = lambda rel, sha: diff_lines(store, site, rel, sha, ["*.conf"])  # noqa: E731
    w = Watcher(site, files, [], set(), events.append, differ=differ)
    (site / "config" / "app.conf").write_bytes(b"debug=true\nlisten=127.0.0.1\ndb_password=OldSecret123\n")
    w.check_paths([site / "config" / "app.conf"])
    [e] = events
    assert e.kind == "modified" and "+debug=true" in e.diff


def test_alerts_leave_diffs_out_unless_asked():
    e = Event("modified", "config/app.conf", "12 -> 11 bytes", 0.0, ["-debug=false", "+debug=true"])
    _, lines, _ = summarize([e], "/srv")
    assert not any("debug" in line for line in lines)
    _, lines, _ = summarize([e], "/srv", include_diffs=True)
    assert "    +debug=true" in lines


def test_diff_lines_in_discord_are_escaped():
    e = Event("modified", "x.conf", "", 0.0, ["+admin=@everyone [click](evil.example)"])
    content = DiscordSink("https://x").payload(*summarize([e], "/srv", include_diffs=True))["content"]
    assert "@everyone" not in content and "](evil" not in content
