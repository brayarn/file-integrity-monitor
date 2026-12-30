"""Heartbeat check-ins and gap detection: noticing when the monitor itself stops."""

import json
import sys
import time

import pytest

from fim import cli
from fim import heartbeat as beats
from fim import schedule as scheduling
from fim import watch as watching
from fim.alerts import summarize
from fim.compare import Change, Report
from fim.severity import Rule, classify


class Recorder:
    def __init__(self, fail_times=0):
        self.calls, self.fail_times = [], fail_times

    def __call__(self, url, body):
        self.calls.append((url, body))
        if self.fail_times:
            self.fail_times -= 1
            raise beats.HeartbeatError("down")


# -- URLs -------------------------------------------------------------------------

def test_url_required():
    with pytest.raises(beats.HeartbeatError, match="FIM_HEARTBEAT_URL"):
        beats.urls_from_env({})


def test_fail_url_defaults_to_healthchecks_convention():
    assert beats.urls_from_env({"FIM_HEARTBEAT_URL": "https://hc-ping.com/abc/"}) == (
        "https://hc-ping.com/abc/", "https://hc-ping.com/abc/fail")


def test_custom_fail_url():
    ok, fail = beats.urls_from_env({"FIM_HEARTBEAT_URL": "https://x.example/ok", "FIM_HEARTBEAT_FAIL_URL": "https://x.example/bad"})
    assert fail == "https://x.example/bad"


@pytest.mark.parametrize("url", ["http://hc-ping.com/abc", "ftp://x/y", "file:///etc/passwd", "https://"])
def test_insecure_urls_refused(url):
    with pytest.raises(beats.HeartbeatError):
        beats.urls_from_env({"FIM_HEARTBEAT_URL": url})


def test_plain_http_to_this_machine_allowed():
    beats.urls_from_env({"FIM_HEARTBEAT_URL": "http://127.0.0.1:8000/ping"})


# -- pings ------------------------------------------------------------------------

def test_ok_and_fail_go_to_the_right_url():
    rec = Recorder()
    hb = beats.Heartbeat("https://a/ok", "https://a/fail", post=rec)
    hb.ping(True, "fine")
    hb.ping(False, "tampered")
    assert [u for u, _ in rec.calls] == ["https://a/ok", "https://a/fail"]


def test_retries_once_then_raises():
    rec = Recorder(fail_times=1)
    beats.Heartbeat("https://a", "https://a/fail", post=rec).ping(True, "x")
    assert len(rec.calls) == 2
    with pytest.raises(beats.HeartbeatError):
        beats.Heartbeat("https://a", "https://a/fail", post=Recorder(fail_times=5)).ping(True, "x")


def test_summary_has_counts_but_never_file_names():
    report = Report(changes=[Change("added", "uploads/secret-plans.php", "file", severity="critical")], checked=3)
    text = beats.summary_for(report)
    assert "1 change (1 critical)" in text and "3 files checked" in text
    assert "secret-plans" not in text and "uploads" not in text


def test_summary_singular():
    assert beats.summary_for(Report(changes=[], checked=1)) == "ok, 1 file checked, no changes"


# -- gap detection ----------------------------------------------------------------

def test_parse_duration():
    assert beats.parse_duration("90s") == 90 and beats.parse_duration("2h") == 7200 and beats.parse_duration("1d") == 86400
    for bad in ["", "h", "0h", "-1h", "1w", "1.5h"]:
        with pytest.raises(beats.HeartbeatError):
            beats.parse_duration(bad)


def test_no_gap_on_time(tmp_path):
    state = tmp_path / "s"
    beats.record_run(state, now=1000)
    assert beats.find_gap(state, 3600, now=1000 + 3600 + 100) is None


def test_one_missed_run_is_a_gap(tmp_path):
    state = tmp_path / "s"
    beats.record_run(state, now=1000)
    gap = beats.find_gap(state, 3600, now=1000 + 2 * 3600)
    assert gap and "2h ago" in gap and "every 1h" in gap


def test_first_run_after_init_is_not_a_gap(tmp_path):
    assert beats.find_gap(tmp_path / "missing", 3600, now=5000, baseline_mtime=4990) is None


def test_deleted_record_with_old_baseline_is_a_gap(tmp_path):
    gap = beats.find_gap(tmp_path / "missing", 3600, now=100000, baseline_mtime=100000 - 86400)
    assert gap and "may have been deleted" in gap


def test_corrupt_record_is_reported(tmp_path):
    state = tmp_path / "s"
    state.write_text("not json", encoding="utf-8")
    assert "unreadable" in beats.find_gap(state, 3600, now=1)


def test_clock_moved_back(tmp_path):
    state = tmp_path / "s"
    beats.record_run(state, now=100000)
    assert "future" in beats.find_gap(state, 3600, now=100000 - 7200)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_record_owner_only(tmp_path):
    state = tmp_path / "s"
    beats.record_run(state)
    assert (state.stat().st_mode & 0o777) == 0o600


def test_gap_is_always_high_whatever_the_rules():
    assert classify("gap", "b.json", "", [Rule("low", "any", "*")]) == "high"


def test_gap_alert_title():
    title, lines, _ = summarize([watching.Event("gap", "/b.json", "the previous check was 7h ago", time.time())], "/site")
    assert title.startswith("Monitor gap on")
    assert any("MONITOR GAP" in line for line in lines)


# -- CLI --------------------------------------------------------------------------

def _setup(tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_bytes(b"hi")
    base = tmp_path / "b.json"
    assert cli.main(["init", str(site), "-b", str(base)]) == 0
    return site, base


@pytest.fixture
def pings(monkeypatch):
    rec = Recorder()
    monkeypatch.setenv("FIM_HEARTBEAT_URL", "https://hc.example/abc")
    monkeypatch.setattr(beats, "_post", rec)
    real = beats.Heartbeat.__init__

    def init(self, url, fail_url, post=None, retries=2):
        real(self, url, fail_url, post=rec, retries=retries)
    monkeypatch.setattr(beats.Heartbeat, "__init__", init)
    return rec


def test_check_pings_ok(tmp_path, monkeypatch, pings):
    _, base = _setup(tmp_path, monkeypatch)
    assert cli.main(["check", "-b", str(base), "--heartbeat"]) == 0
    assert pings.calls == [("https://hc.example/abc", pings.calls[0][1])]
    assert "no changes" in pings.calls[0][1]


def test_changes_still_ping_ok_without_names(tmp_path, monkeypatch, pings):
    site, base = _setup(tmp_path, monkeypatch)
    (site / "backdoor.php").write_bytes(b"x")
    assert cli.main(["check", "-b", str(base), "--heartbeat"]) == 1
    url, body = pings.calls[0]
    assert url == "https://hc.example/abc" and "1 change" in body and "backdoor" not in body


def test_tamper_pings_fail(tmp_path, monkeypatch, pings):
    _, base = _setup(tmp_path, monkeypatch)
    base.write_text(base.read_text(encoding="utf-8").replace("index.html", "indez.html"), encoding="utf-8")
    assert cli.main(["check", "-b", str(base), "--heartbeat"]) == 2
    assert pings.calls[0][0] == "https://hc.example/abc/fail" and "TAMPER" in pings.calls[0][1]


def test_unreachable_service_doesnt_change_the_result(tmp_path, monkeypatch, pings, capsys):
    _, base = _setup(tmp_path, monkeypatch)
    pings.fail_times = 10
    assert cli.main(["check", "-b", str(base), "--heartbeat"]) == 0
    assert "missed check-ins" in capsys.readouterr().err


def test_missing_url_is_an_error(tmp_path, monkeypatch):
    _, base = _setup(tmp_path, monkeypatch)
    monkeypatch.delenv("FIM_HEARTBEAT_URL", raising=False)
    assert cli.main(["check", "-b", str(base), "--heartbeat"]) == 2


def test_check_reports_gap(tmp_path, monkeypatch, capsys):
    _, base = _setup(tmp_path, monkeypatch)
    beats.record_run(beats.state_path(base), now=time.time() - 7 * 3600)
    assert cli.main(["check", "-b", str(base), "--expect-every", "1h"]) == 0
    assert "MONITOR GAP" in capsys.readouterr().out
    assert cli.main(["check", "-b", str(base), "--expect-every", "1h"]) == 0   # recorded: no gap now
    assert "MONITOR GAP" not in capsys.readouterr().out


def test_gap_in_json_and_html(tmp_path, monkeypatch, capsys):
    _, base = _setup(tmp_path, monkeypatch)
    beats.record_run(beats.state_path(base), now=time.time() - 7 * 3600)
    out = tmp_path / "r.html"
    capsys.readouterr()
    cli.main(["check", "-b", str(base), "--expect-every", "1h", "--json", "--html", str(out)])
    assert "7h ago" in json.loads(capsys.readouterr().out)["monitor_gap"]
    assert "MONITOR GAP" in out.read_text(encoding="utf-8")


def test_gap_record_inside_watched_folder_is_not_a_change(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    site = tmp_path / "site"
    site.mkdir()
    (site / "a").write_bytes(b"x")
    base = site / "b.json"
    cli.main(["init", str(site), "-b", str(base)])
    assert cli.main(["check", "-b", str(base), "--expect-every", "1h"]) == 0
    assert cli.main(["check", "-b", str(base), "--expect-every", "1h"]) == 0


def test_tampered_run_isnt_recorded(tmp_path, monkeypatch):
    _, base = _setup(tmp_path, monkeypatch)
    base.write_text(base.read_text(encoding="utf-8").replace("index.html", "indez.html"), encoding="utf-8")
    cli.main(["check", "-b", str(base), "--expect-every", "1h"])
    assert not beats.state_path(base).exists()


def test_schedule_adds_expect_every_and_heartbeat(tmp_path):
    args = scheduling.check_args(tmp_path / "b.json", [], None, None, None, python="py", every="2h", heartbeat=True)
    assert args[args.index("--expect-every") + 1] == "2h" and "--heartbeat" in args


def test_schedule_never_puts_the_url_in_the_job(tmp_path, monkeypatch, capsys):
    _, base = _setup(tmp_path, monkeypatch)
    env = tmp_path / "fim.env"
    env.write_text("FIM_HEARTBEAT_URL=https://hc.example/SECRET-TOKEN\n", encoding="utf-8")
    if sys.platform != "win32":
        env.chmod(0o600)
    assert cli.main(["schedule", "-b", str(base), "--heartbeat", "--env-file", str(env)]) == 0
    out = capsys.readouterr().out
    assert "SECRET-TOKEN" not in out and "--heartbeat" in out and "--expect-every" in out


def test_schedule_refuses_url_only_in_terminal(tmp_path, monkeypatch, capsys):
    _, base = _setup(tmp_path, monkeypatch)
    monkeypatch.setenv("FIM_HEARTBEAT_URL", "https://hc.example/abc")
    assert cli.main(["schedule", "-b", str(base), "--heartbeat"]) == 2
    assert "env file" in capsys.readouterr().out


def test_alert_test_heartbeat(tmp_path, monkeypatch, pings, capsys):
    assert cli.main(["alert-test", "--heartbeat"]) == 0
    assert "test check-in" in pings.calls[0][1]


def test_watch_checks_in_after_full_rescans(tmp_path):
    root = tmp_path / "site"
    root.mkdir()
    calls = []
    w = watching.Watcher(root, {}, [], set(), lambda e: None)
    import threading
    stop = threading.Event()
    t = threading.Thread(target=watching.run, args=(w, None, stop),
                         kwargs=dict(use_watchdog=False, interval=0.05, rescan_every=0.1,
                                     after_full=lambda: calls.append(1)))
    t.start()
    time.sleep(0.6)
    stop.set()
    t.join(5)
    assert len(calls) >= 3
