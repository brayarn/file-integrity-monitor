"""Scheduled-check tests. Nothing is installed on this machine: cron and schtasks calls are captured."""

import http.server
import json
import os
import shlex
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from fim import cli
from fim import schedule as sch

POSIX = os.name == "posix"


# -- timing ---------------------------------------------------------------------------------

@pytest.mark.parametrize("text,expected", [("15m", (15, "m")), ("2h", (2, "h")), (" 1d ", (1, "d"))])
def test_parse_every(text, expected):
    assert sch.parse_every(text) == expected


@pytest.mark.parametrize("text", ["", "1m", "60m", "24h", "2d", "1w", "abc", "-5m"])
def test_parse_every_rejects(text):
    with pytest.raises(sch.ScheduleError):
        sch.parse_every(text)


def test_cron_timing_is_stable_and_spread_out():
    a = sch.cron_timing(15, "m", "/srv/a.json")
    assert a == sch.cron_timing(15, "m", "/srv/a.json")
    assert a.endswith("-59/15 * * * *")
    assert sch.cron_timing(1, "h", "/x").endswith(" * * * *") and sch.cron_timing(3, "h", "/x").split()[1] == "*/3"
    minutes = {sch.cron_timing(1, "h", f"/srv/{i}.json").split()[0] for i in range(30)}
    assert len(minutes) > 10                    # not everyone at :00


# -- the command line -------------------------------------------------------------------------

def test_cron_line_uses_absolute_quoted_paths(tmp_path):
    base = tmp_path / "my baseline.json"
    args = sch.check_args(base, ["discord"], tmp_path / "fim.env", None, None, python="/usr/bin/python3")
    line = sch.cron_line("0 * * * *", args, tmp_path, tmp_path / "fim check.log", base)
    assert line.startswith("0 * * * * cd ")
    assert shlex.quote(str(base.resolve())) in line and "--stamp" in line
    assert line.endswith(f"{sch.MARKER}{base.resolve()}")


def test_percent_is_escaped_for_cron(tmp_path):
    base = tmp_path / "100%.json"
    line = sch.cron_line("0 * * * *", sch.check_args(base, [], None, None, None), tmp_path, tmp_path / "l", base)
    body = line.split(sch.MARKER)[0]
    assert "100\\%" in body and "100%." not in body


@pytest.mark.skipif(not POSIX, reason="runs the line with /bin/sh")
def test_malicious_folder_name_cannot_inject_a_command(tmp_path):
    """A folder named like a shell command must stay a name, never run."""
    evil = tmp_path / "x; touch PWNED; $(touch PWNED2) `touch PWNED3`"
    evil.mkdir()
    base = evil / "b.json"
    line = sch.cron_line("* * * * *", sch.check_args(base, [], None, None, None, python="true"), tmp_path,
                         evil / "log", base)
    command = line.split(" ", 5)[5].split(f" {sch.MARKER}")[0]
    subprocess.run(["/bin/sh", "-c", command], cwd=tmp_path, timeout=10)
    assert not any(p.name.startswith("PWNED") for p in tmp_path.rglob("*"))


# -- merging into an existing crontab ------------------------------------------------------------

def test_merge_keeps_other_jobs_and_replaces_ours(tmp_path):
    base = tmp_path / "b.json"
    existing = "MAILTO=me@example.com\n0 3 * * * /usr/bin/backup\n"
    first = sch.merge_crontab(existing, f"0 * * * * old {sch.MARKER}{base.resolve()}", base)
    second = sch.merge_crontab(first, f"5 * * * * new {sch.MARKER}{base.resolve()}", base)
    assert "MAILTO=me@example.com" in second and "/usr/bin/backup" in second
    assert "old" not in second and second.count(sch.MARKER) == 1
    removed = sch.merge_crontab(second, None, base)
    assert sch.MARKER not in removed and "/usr/bin/backup" in removed


def test_merge_leaves_other_baselines_alone(tmp_path):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    tab = sch.merge_crontab("", f"0 * * * * x {sch.MARKER}{a.resolve()}", a)
    tab = sch.merge_crontab(tab, f"0 * * * * y {sch.MARKER}{b.resolve()}", b)
    assert sch.merge_crontab(tab, None, a).count(sch.MARKER) == 1


def test_install_cron_with_no_existing_crontab(tmp_path):
    calls = []

    def fake(cmd, stdin=None):
        calls.append((cmd, stdin))
        if cmd == ["crontab", "-l"]:
            return subprocess.CompletedProcess(cmd, 1, "", "no crontab for user")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    base = tmp_path / "b.json"
    sch.install_cron(f"0 * * * * x {sch.MARKER}{base.resolve()}", base, run=fake)
    assert calls[1][0] == ["crontab", "-"] and sch.MARKER in calls[1][1]


def test_install_cron_reports_failure(tmp_path):
    fake = lambda cmd, stdin=None: subprocess.CompletedProcess(cmd, 1 if cmd[1] == "-" else 0, "", "bad line")  # noqa: E731
    with pytest.raises(sch.ScheduleError, match="refused"):
        sch.install_cron("x", tmp_path / "b.json", run=fake)


# -- Windows --------------------------------------------------------------------------------------

def test_windows_task_quotes_everything(tmp_path):
    base = tmp_path / "my baseline.json"
    args = sch.check_args(base, ["desktop"], None, None, None, python=r"C:\Python314\python.exe")
    task = sch.windows_task_args(2, "h", args, tmp_path, tmp_path / "fim.log", base)
    assert task[:2] == ["schtasks", "/Create"] and task[task.index("/SC") + 1] == "HOURLY"
    tr = task[task.index("/TR") + 1]
    assert f'"{base.resolve()}"' in tr and tr.startswith('cmd /c "cd /d ')
    assert task[task.index("/TN") + 1] == sch.task_name(base)


@pytest.mark.parametrize("bad", ['a"b', "a&b", "a|b", "a%b", "a^b"])
def test_windows_refuses_dangerous_characters(tmp_path, bad):
    base = tmp_path / bad / "b.json"
    with pytest.raises(sch.ScheduleError):
        sch.windows_task_args(1, "h", sch.check_args(base, [], None, None, None), tmp_path, tmp_path / "l", base)


# -- env files -------------------------------------------------------------------------------------

def _env(tmp_path, text, mode=0o600):
    f = tmp_path / "fim.env"
    f.write_text(text)
    os.chmod(f, mode)
    return f


def test_env_file_parsing(tmp_path):
    f = _env(tmp_path, '# comment\n\nexport FIM_DISCORD_WEBHOOK="https://x/y"\nFIM_EMAIL_TO=a@b.c\nQ=\'quoted value\'\n')
    env = {}
    loaded = sch.load_env_file(f, environ=env)
    assert env == loaded == {"FIM_DISCORD_WEBHOOK": "https://x/y", "FIM_EMAIL_TO": "a@b.c", "Q": "quoted value"}


@pytest.mark.skipif(not POSIX, reason="permission bits are POSIX")
@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604])
def test_env_file_readable_by_others_is_refused(tmp_path, mode):
    with pytest.raises(sch.ScheduleError, match="chmod 600"):
        sch.load_env_file(_env(tmp_path, "A=1\n", mode), environ={})


def test_env_file_bad_line(tmp_path):
    with pytest.raises(sch.ScheduleError, match="line 2"):
        sch.load_env_file(_env(tmp_path, "A=1\nnot a setting\n"), environ={})


# -- the schedule command ----------------------------------------------------------------------------

@pytest.fixture
def site(tmp_path, monkeypatch):
    root = tmp_path / "site"
    root.mkdir()
    (root / "index.html").write_bytes(b"hi\n")
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    for var in ("FIM_DISCORD_WEBHOOK", "FIM_SLACK_WEBHOOK", "FIM_WEBHOOK_URL", "FIM_SMTP_PASSWORD"):
        monkeypatch.delenv(var, raising=False)
    assert cli.main(["init", str(root), "-b", str(tmp_path / "b.json")]) == 0
    return root


@pytest.fixture
def no_install(monkeypatch):
    calls = []
    monkeypatch.setattr(sch, "install_cron", lambda line, base, run=None: calls.append(("cron", line)))
    monkeypatch.setattr(sch, "install_windows", lambda task, base, run=None: calls.append(("win", task)))
    return calls


def test_schedule_shows_without_installing(site, tmp_path, no_install, capsys):
    assert cli.main(["schedule", "-b", str(tmp_path / "b.json"), "--every", "30m"]) == 0
    out = capsys.readouterr().out
    assert "Nothing was installed" in out and no_install == []


def test_schedule_install_and_remove(site, tmp_path, no_install):
    b = ["-b", str(tmp_path / "b.json")]
    assert cli.main(["schedule", *b, "--install"]) == 0
    assert len(no_install) == 1 and no_install[0][1] is not None
    assert cli.main(["schedule", *b, "--remove"]) == 2          # removing also needs --install
    assert cli.main(["schedule", *b, "--remove", "--install"]) == 0
    assert no_install[-1][1] is None


def test_schedule_needs_a_baseline(tmp_path, no_install, capsys):
    assert cli.main(["schedule", "-b", str(tmp_path / "missing.json")]) == 2
    assert "fim init" in capsys.readouterr().out


def test_schedule_refuses_terminal_only_secrets(site, tmp_path, no_install, monkeypatch, capsys):
    monkeypatch.setenv("FIM_DISCORD_WEBHOOK", "https://discord.com/api/webhooks/x")
    assert cli.main(["schedule", "-b", str(tmp_path / "b.json"), "--alert", "discord"]) == 2
    assert "env file" in capsys.readouterr().out


def test_schedule_validates_alert_settings_up_front(site, tmp_path, no_install, capsys):
    env = _env(tmp_path, "FIM_SLACK_WEBHOOK=https://hooks.slack.com/x\n")
    assert cli.main(["schedule", "-b", str(tmp_path / "b.json"), "--alert", "discord", "--env-file", str(env)]) == 2
    assert "FIM_DISCORD_WEBHOOK" in capsys.readouterr().out


def test_check_loads_env_file_and_alerts(site, tmp_path):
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
    try:
        env = _env(tmp_path, f"FIM_WEBHOOK_URL=http://127.0.0.1:{server.server_port}/hook\n")
        (site / "index.html").write_bytes(b"defaced\n")
        assert cli.main(["check", "-b", str(tmp_path / "b.json"), "--alert", "webhook", "--env-file", str(env)]) == 1
        assert len(received) == 1
    finally:
        server.shutdown()
        os.environ.pop("FIM_WEBHOOK_URL", None)


def test_check_stamp(site, tmp_path, capsys):
    cli.main(["check", "-b", str(tmp_path / "b.json"), "--stamp"])
    assert capsys.readouterr().out.startswith("== 20")
