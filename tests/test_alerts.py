"""Alert tests. Nothing real is sent: webhooks go to a server on this machine, email and
desktop commands are captured, and a fake clock drives the batching."""

import http.server
import json
import subprocess
import sys
import threading

import pytest

from fim import cli
from fim.alerts import (AlertError, DesktopSink, Dispatcher, DiscordSink, EmailSink, SlackSink, WebhookSink,
                        _post_json, desktop_command, sinks_from_env, summarize)
from fim.watch import Event

EVIL = "@everyone **URGENT** [reset password](https://evil.example) <!channel> <@&123>.php"


def ev(kind="modified", path="config/app.conf", detail="12 -> 11 bytes", t=0.0):
    return Event(kind, path, detail, t)


class Capture:
    name = "capture"

    def __init__(self, fail=0):
        self.sent, self.fail = [], fail

    def send(self, title, lines, critical):
        if self.fail:
            self.fail -= 1
            raise AlertError("simulated outage")
        self.sent.append((title, lines, critical))


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


# -- batching ----------------------------------------------------------------------------

def test_events_are_grouped_into_one_message():
    sink, clock = Capture(), Clock()
    d = Dispatcher([sink], "/srv/site", window=10, clock=clock)
    for i in range(500):
        d.add(ev("added", f"encrypted/f{i}.locked", "file"))
    d.tick()
    assert sink.sent == []                     # still inside the window
    clock.now += 10
    d.tick()
    [(title, lines, critical)] = sink.sent
    assert title.startswith("500 file changes") and not critical
    assert len(lines) <= 17 and "485 more" in lines[-1]


def test_critical_events_go_out_immediately():
    sink = Capture()
    d = Dispatcher([sink], "/srv", window=60, clock=Clock())
    d.add(ev())
    d.add(ev("permissions", "run.sh", "0o644 -> 0o4755  [RISKY: now setuid]"))
    [(title, lines, critical)] = sink.sent
    assert critical and title.startswith("CRITICAL")
    assert "[CRITICAL] PERMISSIONS run.sh" in lines[1]        # critical first
    d.add(ev("tamper", "baseline.json", "signature doesn't match"))
    assert len(sink.sent) == 2


def test_failed_alert_is_retried_then_warned_never_raised():
    warnings = []
    flaky, broken = Capture(fail=1), Capture(fail=5)
    d = Dispatcher([flaky, broken], "/srv", warn=warnings.append, clock=Clock())
    d.send([ev()])
    assert len(flaky.sent) == 1                 # succeeded on the retry
    assert broken.sent == [] and len(warnings) == 1 and "simulated outage" in warnings[0]


def test_unexpected_sink_crash_does_not_stop_others():
    class Crash:
        name = "crash"

        def send(self, *a):
            raise RuntimeError("boom")
    good, warnings = Capture(), []
    Dispatcher([Crash(), good], "/srv", warn=warnings.append).send([ev()])
    assert len(good.sent) == 1 and "boom" in warnings[0]


def test_background_thread_flushes_on_stop():
    sink = Capture()
    d = Dispatcher([sink], "/srv", window=3600)
    stop = threading.Event()
    t = d.start_background(stop, every=0.01)
    d.add(ev())
    stop.set()
    t.join(timeout=5)
    assert len(sink.sent) == 1                  # nothing is lost when watching stops


# -- escaping attacker-controlled names ---------------------------------------------------

def test_control_characters_are_removed():
    _, lines, _ = summarize([ev("added", "a\nFAKE LINE\x1b[31m.php", "file")], "/srv")
    assert "\n" not in lines[1] and "\x1b" not in lines[1]


def test_discord_cannot_ping_or_format():
    payload = DiscordSink("https://x").payload(*summarize([ev("added", EVIL, "file")], "/srv"))
    assert payload["allowed_mentions"] == {"parse": []}
    content = payload["content"]
    assert "@everyone" not in content and "<@&123>" not in content
    assert "**URGENT**" not in content and "](https" not in content
    assert len(content) <= 2000                  # Discord's limit


def test_slack_cannot_ping_or_link():
    text = SlackSink("https://x").payload(*summarize([ev("added", EVIL, "file")], "/srv"))["text"]
    assert "<!channel>" not in text and "&lt;!channel&gt;" in text


def test_email_subject_cannot_inject_headers():
    sink = EmailSink("smtp.example", 587, None, None, "fim@example.com", ["me@example.com"])
    msg = sink.message("CRITICAL\r\nBcc: attacker@example.com", ["line"], True)
    assert "\n" not in msg["Subject"] and msg["Bcc"] is None


@pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
def test_desktop_command_never_puts_text_in_code(platform):
    title, body = 'Alert"; do shell script "rm -rf ~" --', "$(whoami) `id` <b>x</b>"
    cmd, env = desktop_command(title, body, platform)
    assert isinstance(cmd, list)                 # an argument list, never a shell string
    code = " ".join(cmd[: cmd.index("-e") + 6] if platform == "darwin" else cmd[:-2])
    assert "rm -rf" not in code and "whoami" not in code
    if platform == "darwin":
        assert cmd[-2:] == [title, body]        # passed as data (argv)
    if platform == "win32":
        assert env == {"FIM_TITLE": title, "FIM_BODY": body}
    if platform == "linux":
        assert "<b>" not in cmd[-1] and cmd[-3] == "--"


def test_desktop_sink_uses_runner():
    calls = []
    DesktopSink(runner=lambda cmd, env: calls.append(cmd)).send("t", ["root", "a", "b"], False)
    assert calls and calls[0][0] in ("osascript", "powershell", "notify-send")


# -- transport security -------------------------------------------------------------------

@pytest.mark.parametrize("url", ["http://hooks.example.com/x", "ftp://x/y", "file:///etc/passwd"])
def test_webhooks_require_https(url):
    with pytest.raises(AlertError, match="https"):
        _post_json(url, {})


def test_email_refuses_to_continue_without_encryption():
    class NoTLS:
        def __init__(self, *a, **k):
            self.logged_in = False

        def starttls(self, context=None):
            raise OSError("server doesn't support STARTTLS")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def login(self, *a):
            self.logged_in = True

        def send_message(self, *a):
            raise AssertionError("must not send unencrypted")
    sink = EmailSink("smtp.example", 587, "me", "secret", "a@example.com", ["b@example.com"], smtp_factory=NoTLS)
    with pytest.raises(AlertError, match="email failed"):
        sink.send("t", ["l"], False)


def test_email_sends_over_starttls():
    log = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            log.append(("connect", host, port))

        def starttls(self, context=None):
            log.append(("starttls", context is not None))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def login(self, user, pw):
            log.append(("login", user))

        def send_message(self, msg):
            log.append(("send", msg["To"]))
    EmailSink("smtp.example", 587, "me", "pw", "a@example.com", ["b@example.com"], smtp_factory=FakeSMTP).send("t", ["l"], False)
    assert [entry[0] for entry in log] == ["connect", "starttls", "login", "send"]


# -- configuration ------------------------------------------------------------------------

def test_secrets_come_from_environment():
    with pytest.raises(AlertError, match="FIM_DISCORD_WEBHOOK"):
        sinks_from_env(["discord"], env={})
    with pytest.raises(AlertError, match="FIM_SMTP_HOST"):
        sinks_from_env(["email"], env={})
    [sink] = sinks_from_env(["slack"], env={"FIM_SLACK_WEBHOOK": "https://hooks.slack.com/x"})
    assert isinstance(sink, SlackSink)
    [mail] = sinks_from_env(["email"], env={"FIM_SMTP_HOST": "h", "FIM_EMAIL_FROM": "a@x", "FIM_EMAIL_TO": "b@x, c@x"})
    assert mail.recipients == ["b@x", "c@x"] and mail.port == 587


def test_webhook_url_is_not_a_command_line_option():
    with pytest.raises(SystemExit):
        cli.main(["alert-test", "--alert", "https://discord.com/api/webhooks/secret"])


# -- end to end through a real local HTTP server ------------------------------------------

@pytest.fixture
def hook_server():
    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/hook", received
    server.shutdown()


def test_check_sends_one_summary_and_stays_quiet_when_clean(tmp_path, monkeypatch, hook_server, capsys):
    url, received = hook_server
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_bytes(b"hi\n")
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    monkeypatch.setenv("FIM_DISCORD_WEBHOOK", url)
    b = ["-b", str(tmp_path / "b.json")]
    assert cli.main(["init", str(site), *b]) == 0
    assert cli.main(["check", *b, "--alert", "discord"]) == 0
    assert received == []                                   # nothing changed: no alert
    (site / "index.html").write_bytes(b"defaced\n")
    # Legal on every OS (Windows forbids < > * : " | ?) but still trying to ping and fake a link
    (site / "@everyone [reset password](evil.example) @here.php").write_bytes(b"x")
    assert cli.main(["check", *b, "--alert", "discord"]) == 1
    [msg] = received
    assert "2 file changes" in msg["content"] and msg["allowed_mentions"] == {"parse": []}
    assert "@everyone" not in msg["content"] and "@here" not in msg["content"]


def test_check_alerts_on_tampered_baseline(tmp_path, monkeypatch, hook_server):
    url, received = hook_server
    site = tmp_path / "site"
    site.mkdir()
    (site / "a.txt").write_bytes(b"a")
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    monkeypatch.setenv("FIM_WEBHOOK_URL", url)
    b = ["-b", str(tmp_path / "b.json")]
    cli.main(["init", str(site), *b])
    data = json.loads((tmp_path / "b.json").read_text())
    data["files"]["a.txt"]["sha256"] = "0" * 64
    (tmp_path / "b.json").write_text(json.dumps(data))
    assert cli.main(["check", *b, "--alert", "webhook"]) == 2
    [msg] = received
    assert msg["critical"] is True and "TAMPER" in " ".join(msg["lines"])


def test_alert_test_command(monkeypatch, hook_server, capsys):
    url, received = hook_server
    monkeypatch.setenv("FIM_SLACK_WEBHOOK", url)
    assert cli.main(["alert-test", "--alert", "slack"]) == 0
    assert "alerts work" in received[0]["text"] and "slack" in capsys.readouterr().out


def test_alert_test_reports_failure(monkeypatch, capsys):
    monkeypatch.setenv("FIM_WEBHOOK_URL", "http://127.0.0.1:9/nothing-listens-here")
    assert cli.main(["alert-test", "--alert", "webhook"]) == 1
    assert "FAILED" in capsys.readouterr().out
