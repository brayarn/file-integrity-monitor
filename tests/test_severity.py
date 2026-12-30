"""Severity tests: the right changes get attention, and attackers can't downgrade them."""

import json
import os

import pytest

from fim import cli
from fim.alerts import Dispatcher, summarize
from fim.compare import compare
from fim.scanner import scan
from fim.severity import SeverityError, at_least, classify, parse_rule
from fim.watch import Event, Watcher

POSIX = os.name == "posix"


@pytest.mark.parametrize("kind,path,detail,expected", [
    ("added", "uploads/shell.php", "file", "critical"),          # the classic web-shell drop
    ("added", "wp-content/uploads/2026/x.phtml", "file", "critical"),
    ("modified", ".ssh/authorized_keys", "", "critical"),
    ("added", "site/.htaccess", "file", "critical"),
    ("permissions", "run.sh", "0o644 -> 0o4755  [RISKY: now setuid]", "critical"),
    ("tamper", "baseline.json", "", "critical"),
    ("added", "bin/tool.exe", "file", "high"),
    ("modified", "index.php", "", "high"),
    ("modified", "config/app.conf", "", "high"),
    ("type", "index.html", "file -> symlink", "high"),
    ("deleted", "index.html", "file", "medium"),
    ("added", "about.html", "file", "medium"),
    ("permissions", "run.sh", "0o644 -> 0o755", "medium"),
    ("modified", "images/logo.png", "", "low"),
    ("added", "logs/app.log", "file", "low"),
    ("restored", "config/app.conf", "", "low"),
])
def test_defaults(kind, path, detail, expected):
    assert classify(kind, path, detail) == expected


def test_user_rules_come_first_in_order():
    rules = [parse_rule("low:modified:cache/"), parse_rule("critical:added:*.html"), parse_rule("high:any:*.html")]
    assert classify("modified", "cache/x.php", "", rules) == "low"
    assert classify("added", "new.html", "", rules) == "critical"
    assert classify("deleted", "old.html", "", rules) == "high"


def test_risky_permissions_cannot_be_lowered():
    rules = [parse_rule("low:any:*")]
    assert classify("permissions", "run.sh", "[RISKY: now setuid]", rules) == "critical"
    assert classify("tamper", "b.json", "", rules) == "critical"


@pytest.mark.parametrize("bad", ["critical", "critical:added", "urgent:added:*.php", "high:renamed:*", "high:added:"])
def test_bad_rules_are_rejected(bad):
    with pytest.raises(SeverityError):
        parse_rule(bad)


def test_at_least():
    assert at_least("critical", "high") and at_least("high", "high") and not at_least("medium", "high")


# -- reports ---------------------------------------------------------------------------------

@pytest.fixture
def site(tmp_path, monkeypatch):
    root = tmp_path / "site"
    for d in ("uploads", "images", "config"):
        (root / d).mkdir(parents=True)
    (root / "index.html").write_bytes(b"hi\n")
    (root / "images" / "logo.png").write_bytes(b"\x89PNG one")
    (root / "config" / "app.conf").write_bytes(b"debug=false\n")
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    return root


def _attack(site):
    (site / "images" / "logo.png").write_bytes(b"\x89PNG two")
    (site / "config" / "app.conf").write_bytes(b"debug=true\n")
    (site / "uploads" / "shell.php").write_bytes(b"<?php system($_GET['c']); ?>")
    (site / "index.html").unlink()


def test_report_is_sorted_most_severe_first(site):
    before = scan(site)
    _attack(site)
    levels = [c.severity for c in compare(before, scan(site)).changes]
    assert levels == ["critical", "high", "medium", "low"]


def test_cli_shows_levels_and_counts(site, tmp_path, capsys):
    b = ["-b", str(tmp_path / "b.json")]
    cli.main(["init", str(site), *b])
    _attack(site)
    capsys.readouterr()
    assert cli.main(["check", *b]) == 1
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("[CRITICAL] ADDED") and "uploads/shell.php" in out[0]
    assert out[-1] == "4 changes (1 critical, 1 high, 1 medium, 1 low) in 3 files."


def test_rules_are_saved_and_signed(site, tmp_path, capsys):
    b = ["-b", str(tmp_path / "b.json")]
    assert cli.main(["init", str(site), *b, "--severity", "critical:modified:*.conf"]) == 0
    (site / "config" / "app.conf").write_bytes(b"debug=true\n")
    capsys.readouterr()
    cli.main(["check", *b, "--json"])
    [change] = json.loads(capsys.readouterr().out)["changes"]
    assert change["severity"] == "critical"
    # an attacker downgrades the rule to stay under the alert threshold
    data = json.loads((tmp_path / "b.json").read_text())
    data["severity"] = ["low:any:*"]
    (tmp_path / "b.json").write_text(json.dumps(data))
    assert cli.main(["check", *b]) == 2
    assert "TAMPER" in capsys.readouterr().out


def test_bad_rule_rejected_at_init(site, tmp_path, capsys):
    assert cli.main(["init", str(site), "-b", str(tmp_path / "b.json"), "--severity", "urgent:added:*"]) == 2
    assert not (tmp_path / "b.json").exists()


def test_update_keeps_rules(site, tmp_path):
    b = ["-b", str(tmp_path / "b.json")]
    cli.main(["init", str(site), *b, "--severity", "critical:added:*.html"])
    (site / "new.txt").write_bytes(b"x")
    cli.main(["update", *b, "--yes"])
    assert json.loads((tmp_path / "b.json").read_text())["severity"] == ["critical:added:*.html"]


def test_old_baseline_without_rules_works(site, tmp_path):
    b = ["-b", str(tmp_path / "b.json")]
    cli.main(["init", str(site), *b])
    assert json.loads((tmp_path / "b.json").read_text())["severity"] == []
    assert cli.main(["check", *b]) == 0


# -- live watching and alerts ---------------------------------------------------------------------

def test_watcher_events_carry_severity(site):
    events = []
    w = Watcher(site, scan(site), [], set(), events.append, rules=[parse_rule("high:added:*.txt")])
    (site / "uploads" / "a.php").write_bytes(b"<?php ?>")
    (site / "notes.txt").write_bytes(b"x")
    w.check_paths([site / "uploads" / "a.php", site / "notes.txt"])
    assert {(e.path, e.severity) for e in events} == {("uploads/a.php", "critical"), ("notes.txt", "high")}


class Capture:
    name = "capture"

    def __init__(self):
        self.sent = []

    def send(self, title, lines, critical):
        self.sent.append((title, lines, critical))


def test_alert_min_filters_and_critical_is_immediate():
    sink = Capture()
    d = Dispatcher([sink], "/srv", window=60, min_level="high")
    d.add(Event("modified", "images/logo.png", "", 0.0, None, "low"))
    d.add(Event("modified", "config/app.conf", "", 0.0, None, "high"))
    assert sink.sent == []                                  # high waits for the window; low was dropped
    d.add(Event("added", "uploads/shell.php", "file", 0.0, None, "critical"))
    [(title, lines, critical)] = sink.sent
    assert critical and title.startswith("CRITICAL")
    assert lines[1].startswith("[CRITICAL] ADDED uploads/shell.php") and "[HIGH] MODIFIED config/app.conf" in lines[2]
    assert not any("logo.png" in line for line in lines)


def test_tamper_always_alerts_even_above_threshold():
    sink = Capture()
    d = Dispatcher([sink], "/srv", window=60, min_level="critical")
    d.add(Event("tamper", "b.json", "signature doesn't match", 0.0))
    assert len(sink.sent) == 1


def test_summary_labels_every_line():
    _, lines, _ = summarize([Event("deleted", "a.html", "file", 0.0, None, "medium")], "/srv")
    assert lines[1].startswith("[MEDIUM] DELETED a.html")


def test_sign_warns_when_proposal_changes_rules(site, tmp_path, capsys):
    pubkey = pytest.importorskip("fim.pubkey")
    if not pubkey.available():
        pytest.skip("cryptography not installed")
    priv, pub = tmp_path / "k", tmp_path / "k.pub"
    pubkey.generate(priv, pub)
    b = ["-b", str(tmp_path / "b.json")]
    cli.main(["init", str(site), *b, "--sign-with", str(priv), "--severity", "critical:added:*.php"])
    data = json.loads((tmp_path / "b.json").read_text())
    body = {k: v for k, v in data.items() if k != "signature"}
    body["severity"] = ["low:any:*"]
    proposal = tmp_path / "p.json"
    proposal.write_text(json.dumps({"format": "fim-proposal/1", "baseline": body}))
    capsys.readouterr()
    cli.main(["sign", str(proposal), "--sign-with", str(priv), "--against", str(tmp_path / "b.json"),
              "-o", str(tmp_path / "x.json"), "--yes"])
    assert "WARNING: the proposal changes 'severity'" in capsys.readouterr().out
