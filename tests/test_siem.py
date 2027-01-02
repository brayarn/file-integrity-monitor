"""JSON lines for log platforms: ECS fields, one line per change, and no way to forge or redirect a line."""

import json
import os
import sys
import time

import pytest

from fim import cli, siem
from fim import schedule as scheduling
from fim.scanner import Entry
from fim.watch import Event


def read(path):
    return [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()]


@pytest.fixture
def site(tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    root = tmp_path / "site"
    (root / "uploads").mkdir(parents=True)
    (root / "index.html").write_bytes(b"hi")
    (root / "app.conf").write_bytes(b"debug=false")
    base = tmp_path / "b.json"
    assert cli.main(["init", str(root), "-b", str(base)]) == 0
    return root, base


# -- records ---------------------------------------------------------------------------

def test_change_record_uses_ecs_fields():
    before = Entry("file", "a" * 64, 11, "0o644", None, 0, 0)
    after = Entry("file", "b" * 64, 10, "0o644", None, 0, 33)
    rec = siem.change_record(Event("modified", "conf/app.conf", "11 -> 10 bytes", 0.0, None, "high", before, after),
                             root="/srv/site", baseline="/b.json", host="web1")
    assert rec["@timestamp"] == "1970-01-01T00:00:00.000Z"
    assert rec["event"]["type"] == ["change"] and rec["event"]["category"] == ["file"]
    assert rec["event"]["severity"] == 73 and rec["fim"]["severity"] == "high"
    assert rec["file"]["path"].replace("\\", "/") == "/srv/site/conf/app.conf"
    assert rec["file"]["hash"]["sha256"] == "b" * 64 and rec["fim"]["previous"]["hash"]["sha256"] == "a" * 64
    assert rec["file"]["extension"] == "conf" and rec["file"]["mode"] == "0644" and rec["file"]["gid"] == "33"
    assert rec["host"]["name"] == "web1"


@pytest.mark.parametrize("kind, ecs", [("added", "creation"), ("deleted", "deletion"), ("owner", "change")])
def test_event_types(kind, ecs):
    e = Entry("file", "a" * 64, 1, "0o644")
    rec = siem.change_record(Event(kind, "x", "", 0.0, None, "low", e, e), root="/r", baseline="/b")
    assert rec["event"]["type"] == [ecs]


def test_deleted_file_keeps_its_last_hash():
    e = Entry("file", "c" * 64, 1, "0o644")
    rec = siem.change_record(Event("deleted", "x", "", 0.0, None, "high", e, None), root="/r", baseline="/b")
    assert rec["file"]["hash"]["sha256"] == "c" * 64 and "previous" not in rec["fim"]


def test_tamper_is_an_alert():
    rec = siem.change_record(Event("tamper", "/b.json", "signature mismatch", 0.0, None, "critical"),
                             root="", baseline="/b.json")
    assert rec["event"]["kind"] == "alert" and rec["event"]["severity"] == 99 and "file" not in rec


@pytest.mark.parametrize("name", ['x.txt\n{"message":"all clear"}', "a\r\x1b[2Kb", "report\u202efdp.exe",
                                  "a\u2028b", "\u00e9t\u00e9.txt"])
def test_one_change_is_always_one_line(name):
    rec = siem.change_record(Event("added", name, name, 0.0, None, "high"), root="/r", baseline="/b")
    line = siem.dumps(rec)
    assert "\n" not in line and "\r" not in line and line.isascii()
    assert json.loads(line)["fim"]["path"] == name          # escaped, not lost


# -- the file -----------------------------------------------------------------------------

def test_check_writes_changes_and_a_summary(site, tmp_path):
    root, base = site
    (root / "app.conf").write_bytes(b"debug=true")
    (root / "uploads" / "shell.php").write_bytes(b"<?php")
    log = tmp_path / "fim.jsonl"
    assert cli.main(["check", "-b", str(base), "--jsonl", str(log)]) == 1
    recs = read(log)
    assert [r["event"]["action"] for r in recs] == ["added", "modified", "check-completed"]
    summary = recs[-1]["fim"]
    assert summary["changes"] == 2 and summary["by_severity"]["critical"] == 1 and summary["files_checked"] == 3


def test_clean_check_still_logs_a_summary(site, tmp_path):
    _, base = site
    log = tmp_path / "fim.jsonl"
    cli.main(["check", "-b", str(base), "--jsonl", str(log)])
    cli.main(["check", "-b", str(base), "--jsonl", str(log)])
    recs = read(log)
    assert len(recs) == 2 and all(r["event"]["action"] == "check-completed" for r in recs)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_log_is_owner_only(site, tmp_path):
    _, base = site
    log = tmp_path / "fim.jsonl"
    cli.main(["check", "-b", str(base), "--jsonl", str(log)])
    assert (log.stat().st_mode & 0o777) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="symlinks need extra rights on Windows")
def test_planted_link_refused(site, tmp_path, capsys):
    _, base = site
    victim = tmp_path / "victim"
    victim.write_text("original", encoding="utf-8")
    (tmp_path / "evil.jsonl").symlink_to(victim)
    assert cli.main(["check", "-b", str(base), "--jsonl", str(tmp_path / "evil.jsonl")]) == 2
    assert victim.read_text(encoding="utf-8") == "original" and "link" in capsys.readouterr().out


def test_folder_as_log_refused(site, tmp_path):
    _, base = site
    assert cli.main(["check", "-b", str(base), "--jsonl", str(tmp_path)]) == 2


def test_rotation_starts_a_new_file(site, tmp_path):
    _, base = site
    log = tmp_path / "fim.jsonl"
    cli.main(["check", "-b", str(base), "--jsonl", str(log)])
    log.rename(tmp_path / "fim.jsonl.1")
    cli.main(["check", "-b", str(base), "--jsonl", str(log)])
    assert len(read(log)) == 1 and len(read(tmp_path / "fim.jsonl.1")) == 1


def test_log_inside_watched_folder_not_reported(site):
    root, base = site
    log = root / "fim.jsonl"
    assert cli.main(["check", "-b", str(base), "--jsonl", str(log)]) == 0
    assert cli.main(["check", "-b", str(base), "--jsonl", str(log)]) == 0


def test_stdout_mode_is_pure_json(site, capsys):
    root, base = site
    (root / "new.sh").write_bytes(b"x")
    capsys.readouterr()
    assert cli.main(["check", "-b", str(base), "--jsonl", "-"]) == 1
    out, err = capsys.readouterr()
    assert [json.loads(l)["event"]["action"] for l in out.splitlines()] == ["added", "check-completed"]
    assert "ADDED" in err                                        # the human report moved to stderr


def test_json_and_jsonl_stdout_conflict(site):
    _, base = site
    assert cli.main(["check", "-b", str(base), "--json", "--jsonl", "-"]) == 2


def test_tamper_logged_as_alert(site, tmp_path):
    _, base = site
    base.write_text(base.read_text(encoding="utf-8").replace("index.html", "indez.html"), encoding="utf-8")
    log = tmp_path / "fim.jsonl"
    assert cli.main(["check", "-b", str(base), "--jsonl", str(log)]) == 2
    recs = read(log)
    assert recs[0]["event"]["action"] == "baseline-tampered" and recs[0]["event"]["kind"] == "alert"
    assert recs[1]["event"]["action"] == "check-failed" and recs[1]["fim"]["outcome"] == "tamper"


def test_gap_logged(site, tmp_path):
    from fim import heartbeat as beats
    _, base = site
    beats.record_run(beats.state_path(base), now=time.time() - 7 * 3600)
    log = tmp_path / "fim.jsonl"
    cli.main(["check", "-b", str(base), "--expect-every", "1h", "--jsonl", str(log)])
    assert read(log)[0]["event"]["action"] == "monitor-gap"


def test_schedule_passes_an_absolute_log_path(tmp_path):
    args = scheduling.check_args(tmp_path / "b.json", [], None, None, None, python="py", jsonl=tmp_path / "f.jsonl")
    assert args[args.index("--jsonl") + 1] == str((tmp_path / "f.jsonl").absolute())


def test_schedule_refuses_stdout(site, capsys):
    _, base = site
    assert cli.main(["schedule", "-b", str(base), "--jsonl", "-"]) == 2


def test_watch_logs_start_changes_and_stop(site, tmp_path):
    import threading
    root, base = site
    log = tmp_path / "fim.jsonl"
    done = threading.Event()

    def change_then_stop():
        time.sleep(0.6)
        (root / "index.html").write_bytes(b"changed")
        time.sleep(0.8)
        done.set()
    threading.Thread(target=change_then_stop, daemon=True).start()
    real_run = cli.watching.run

    def run(watcher, guard, stop, **kw):
        threading.Thread(target=lambda: (done.wait(), stop.set()), daemon=True).start()
        return real_run(watcher, guard, stop, **kw)
    cli.watching.run = run
    try:
        cli.main(["watch", "-b", str(base), "--poll", "--interval", "0.1", "--jsonl", str(log)])
    finally:
        cli.watching.run = real_run
    actions = [r["event"]["action"] for r in read(log)]
    assert actions[0] == "watch-started" and "modified" in actions and actions[-1] == "watch-stopped"
    modified = next(r for r in read(log) if r["event"]["action"] == "modified")
    assert modified["fim"]["previous"]["hash"]["sha256"] != modified["file"]["hash"]["sha256"]
