"""Live-watching tests: the decision logic directly, then real polling and real OS events."""

import json
import os
import threading
import time

import pytest

from fim import cli
from fim.baseline import build, load_or_create_key, load_verified, save
from fim.scanner import scan
from fim.watch import BaselineGuard, Watcher, run, watchdog_available


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "site"
    (root / "config").mkdir(parents=True)
    (root / "logs").mkdir()
    (root / "index.html").write_bytes(b"<h1>hi</h1>\n")
    (root / "config" / "app.conf").write_bytes(b"debug=false\n")
    (root / "logs" / "a.log").write_bytes(b"x\n")
    return root


@pytest.fixture
def watcher(site):
    events = []
    w = Watcher(site, scan(site, ["logs/"]), ["logs/"], set(), events.append, clock=lambda: 0.0)
    return w, events


def kinds(events):
    return [(e.kind, e.path) for e in events]


def test_change_reported_once_then_restored(site, watcher):
    w, events = watcher
    (site / "config" / "app.conf").write_bytes(b"debug=true\n")
    w.check_paths([site / "config" / "app.conf"])
    w.check_paths([site / "config" / "app.conf"])   # a second event for the same change
    w.full_rescan()                                  # and the safety-net re-scan
    assert kinds(events) == [("modified", "config/app.conf")]
    (site / "config" / "app.conf").write_bytes(b"debug=false\n")
    w.check_paths([site / "config" / "app.conf"])
    assert kinds(events)[-1] == ("restored", "config/app.conf")


def test_a_different_second_change_is_reported(site, watcher):
    w, events = watcher
    target = site / "config" / "app.conf"
    target.write_bytes(b"debug=true\n")
    w.check_paths([target])
    target.write_bytes(b"debug=true, verbose=true\n")
    w.check_paths([target])
    assert [e.kind for e in events] == ["modified", "modified"]


def test_new_folder_with_files(site, watcher):
    w, events = watcher
    (site / "uploads").mkdir()
    (site / "uploads" / "shell.php").write_bytes(b"<?php ?>")
    w.check_paths([site / "uploads"])               # some systems only report the folder
    assert kinds(events) == [("added", "uploads/shell.php")]


def test_deleted_folder_reports_every_file(site, watcher):
    w, events = watcher
    (site / "config" / "app.conf").unlink()
    (site / "config").rmdir()
    w.check_paths([site / "config"])
    assert kinds(events) == [("deleted", "config/app.conf")]


def test_rename_is_a_delete_plus_an_add(site, watcher):
    w, events = watcher
    os.replace(site / "index.html", site / "index.bak")
    w.check_paths([site / "index.html", site / "index.bak"])
    assert sorted(kinds(events)) == [("added", "index.bak"), ("deleted", "index.html")]


def test_ignored_and_outside_paths_are_skipped(site, watcher, tmp_path):
    w, events = watcher
    (site / "logs" / "a.log").write_bytes(b"lots of noise")
    (tmp_path / "elsewhere.txt").write_bytes(b"not ours")
    w.check_paths([site / "logs" / "a.log", tmp_path / "elsewhere.txt"])
    assert events == []


def test_excluded_baseline_file_is_skipped(site):
    events = []
    baseline_file = site / "fim-baseline.json"
    w = Watcher(site, scan(site), [], {baseline_file}, events.append)
    baseline_file.write_bytes(b"{}")
    w.check_paths([baseline_file])
    w.full_rescan()
    assert events == []


def test_changes_made_before_watching_are_reported_at_start(site, watcher):
    w, events = watcher
    (site / "index.html").write_bytes(b"defaced while nobody watched")
    w.full_rescan()
    assert kinds(events) == [("modified", "index.html")]


def test_editor_style_save_settles_to_one_report(site, watcher):
    # Many editors write a temp file, then rename it over the original
    w, events = watcher
    tmp = site / "config" / ".app.conf.swp"
    tmp.write_bytes(b"debug=true\n")
    os.replace(tmp, site / "config" / "app.conf")
    w.check_paths([tmp, site / "config" / "app.conf"])
    assert kinds(events) == [("modified", "config/app.conf")]


# -- the baseline guard -----------------------------------------------------------

def test_guard_raises_tamper_once_and_recovers(site, tmp_path):
    key, _ = load_or_create_key(tmp_path / "key")
    path = tmp_path / "baseline.json"
    save(build(site, scan(site), [], key), path)
    original = path.read_bytes()
    events = []
    guard = BaselineGuard(path, lambda: load_verified(path, key))
    guard.poll(events.append)
    assert events == []
    data = json.loads(original)
    data["files"].pop("index.html")
    path.write_text(json.dumps(data))
    guard.poll(events.append)
    guard.poll(events.append)
    assert [e.kind for e in events] == ["tamper"]
    assert "TAMPER WARNING" not in events[0].detail      # the label already says it
    path.write_bytes(original)
    os.utime(path, ns=(time.time_ns(), time.time_ns() + 10**9))   # make sure the change is noticed
    guard.poll(events.append)
    assert [e.kind for e in events] == ["tamper", "info"]


# -- the real loop ------------------------------------------------------------------

def _run_in_thread(w, **kwargs):
    stop = threading.Event()
    mode = {}
    t = threading.Thread(target=lambda: mode.setdefault("m", run(w, None, stop, **kwargs)), daemon=True)
    t.start()
    return stop, t, mode


def _wait_for(events, predicate, timeout=15.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate(events):
            return True
        time.sleep(0.05)
    return False


def test_polling_loop_detects_changes_and_stops(site):
    events = []
    w = Watcher(site, scan(site), [], set(), events.append)
    stop, t, mode = _run_in_thread(w, use_watchdog=False, interval=0.1)
    time.sleep(0.3)
    (site / "new.txt").write_bytes(b"hello")
    assert _wait_for(events, lambda ev: ("added", "new.txt") in kinds(ev))
    stop.set()
    t.join(timeout=5)
    assert not t.is_alive() and mode["m"] == "polling"


@pytest.mark.skipif(not watchdog_available(), reason="watchdog not installed")
def test_real_os_events(site):
    events = []
    w = Watcher(site, scan(site), [], set(), events.append)
    stop, t, mode = _run_in_thread(w, use_watchdog=True, rescan_every=3600, debounce=0.2)
    time.sleep(1.0)                                   # give the OS watcher time to start
    (site / "config" / "app.conf").write_bytes(b"debug=true\n")
    (site / "shell.php").write_bytes(b"<?php ?>")
    try:
        assert _wait_for(events, lambda ev: {("modified", "config/app.conf"), ("added", "shell.php")} <= set(kinds(ev)))
    finally:
        stop.set()
        t.join(timeout=10)
    assert mode["m"] == "events"


def test_watch_rejects_bad_interval(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["watch", "--interval", "0", "-b", str(tmp_path / "b.json")])
