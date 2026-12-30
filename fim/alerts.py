"""Alerts: tell someone when files change, even if nobody is watching the terminal.

Destinations: desktop notifications, Discord, Slack, any JSON webhook, and email.

Security rules (each has a test):
- File names are attacker-controlled. A file can be named "@everyone" or contain
  quotes and markup. Names are escaped for each destination, Discord is told to
  ping nobody, and no command line is ever built by pasting text together.
- Webhook links and email passwords are secrets: anyone with a webhook link can
  post to your channel. They come from environment variables only, never from
  command-line arguments (which end up in shell history) or the baseline.
- Webhooks must use HTTPS (plain HTTP only to this machine, for testing), so
  file paths aren't sent across the internet unencrypted.
- Email is only sent over an encrypted connection, so the password and the
  report can't be read on the way.
- A failed alert never stops the monitor: it prints a warning and carries on.
- Floods are batched: thousands of changes (ransomware, a big deploy) become
  one summary. Critical events (tampering, risky permissions) go out at once.
"""

from __future__ import annotations

import json
import os
import smtplib
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable
from email.message import EmailMessage

from .severity import LEVELS, at_least, classify, rank
from .watch import Event

LABELS = {
    "modified": "MODIFIED", "type": "TYPE CHANGED", "permissions": "PERMISSIONS",
    "deleted": "DELETED", "added": "ADDED", "restored": "RESTORED", "tamper": "TAMPER WARNING", "info": "INFO",
    "gap": "MONITOR GAP", "owner": "OWNER",
}
MAX_LINES = 15
MAX_NAME = 200
USER_AGENT = "file-integrity-monitor"


class AlertError(Exception):
    pass


def level_of(event: Event) -> str:
    return event.severity or classify(event.kind, event.path, event.detail)


def is_critical(event: Event) -> bool:
    return event.kind == "tamper" or "RISKY" in event.detail or level_of(event) == "critical"


def _clip(text: str, limit: int = MAX_NAME) -> str:
    text = "".join(ch if ch.isprintable() else "?" for ch in text)   # no hidden control characters
    return text if len(text) <= limit else text[: limit - 1] + "…"


def summarize(events: list[Event], root: str, include_diffs: bool = False) -> tuple[str, list[str], bool]:
    """Return (title, lines, critical) for a batch of events. Plain text; each sink escapes it."""
    critical = any(is_critical(e) for e in events)
    changes = [e for e in events if e.kind not in ("info",)]
    counts = Counter(e.kind for e in changes)
    host = socket.gethostname()
    what = ", ".join(f"{n} {k}" for k, n in counts.most_common())
    title = f"{'CRITICAL: ' if critical else ''}{len(changes)} file change{'s' if len(changes) != 1 else ''} on {host}"
    if changes and all(e.kind == "gap" for e in changes):
        title = f"Monitor gap on {host}: checks weren't running"
    ordered = sorted(events, key=lambda e: (rank(level_of(e)), e.time))
    lines = []
    for e in ordered[:MAX_LINES]:
        lines.append(f"[{level_of(e).upper()}] {LABELS.get(e.kind, e.kind.upper())} "
                     f"{_clip(e.path)}{f' ({_clip(e.detail, 300)})' if e.detail else ''}")
        if include_diffs and e.diff:
            lines += ["    " + _clip(d, 300) for d in e.diff[:10]]
    if len(ordered) > MAX_LINES:
        lines.append(f"...and {len(ordered) - MAX_LINES:,} more ({what})")
    lines.insert(0, f"Watched folder: {_clip(root, 300)}")
    return title, lines, critical


# -- destinations -------------------------------------------------------------------

def _post_json(url: str, payload: dict, timeout: float = 10.0) -> None:
    parts = urllib.parse.urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "localhost", "::1")
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise AlertError("webhook URLs must use https:// (plain http is only allowed to this machine)")
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status >= 300:
                raise AlertError(f"webhook answered HTTP {resp.status}")
    except OSError as exc:
        raise AlertError(f"webhook failed: {exc}") from None


def discord_escape(text: str) -> str:
    # Neutralise markdown and mentions in attacker-controlled names
    for ch in "\\*_~`|>[]()#":
        text = text.replace(ch, "\\" + ch)
    return text.replace("@", "@\u200b")      # a zero-width space stops @everyone / @here


class DiscordSink:
    name = "discord"

    def __init__(self, url: str, post=_post_json):
        self.url, self.post = url, post

    def payload(self, title: str, lines: list[str], critical: bool) -> dict:
        body = "\n".join(discord_escape(line) for line in lines)
        content = f"**{discord_escape(title)}**\n{body}"
        return {"content": content[:1990], "allowed_mentions": {"parse": []}}

    def send(self, title, lines, critical):
        self.post(self.url, self.payload(title, lines, critical))


def slack_escape(text: str) -> str:
    # Slack's required escaping; also stops <!channel> style mentions and fake links
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SlackSink:
    name = "slack"

    def __init__(self, url: str, post=_post_json):
        self.url, self.post = url, post

    def payload(self, title, lines, critical) -> dict:
        text = f"*{slack_escape(title)}*\n" + "\n".join(slack_escape(line) for line in lines)
        return {"text": text[:3900], "mrkdwn": True}

    def send(self, title, lines, critical):
        self.post(self.url, self.payload(title, lines, critical))


class WebhookSink:
    """Generic JSON, for your own tools. Receivers must treat paths as untrusted data."""
    name = "webhook"

    def __init__(self, url: str, post=_post_json):
        self.url, self.post = url, post

    def payload(self, title, lines, critical) -> dict:
        return {"title": title, "critical": critical, "lines": lines}

    def send(self, title, lines, critical):
        self.post(self.url, self.payload(title, lines, critical))


class EmailSink:
    name = "email"

    def __init__(self, host: str, port: int, user: str | None, password: str | None,
                 sender: str, recipients: list[str], smtp_factory=None):
        self.host, self.port, self.user, self.password = host, port, user, password
        self.sender, self.recipients = sender, recipients
        self.smtp_factory = smtp_factory

    def message(self, title, lines, critical) -> EmailMessage:
        msg = EmailMessage()
        # Header injection guard: no line breaks in the subject, whatever the file names are
        msg["Subject"] = _clip(title.replace("\r", " ").replace("\n", " "), 150)
        msg["From"] = self.sender
        msg["To"] = ", ".join(self.recipients)
        msg.set_content("\n".join(lines) + "\n\nSent by file-integrity-monitor.")
        return msg

    def send(self, title, lines, critical):
        msg = self.message(title, lines, critical)
        context = ssl.create_default_context()
        try:
            if self.port == 465:
                smtp = (self.smtp_factory or smtplib.SMTP_SSL)(self.host, self.port, timeout=15, context=context)
            else:
                smtp = (self.smtp_factory or smtplib.SMTP)(self.host, self.port, timeout=15)
                smtp.starttls(context=context)   # refuses to continue unencrypted if the server can't
            with smtp:
                if self.user:
                    smtp.login(self.user, self.password or "")
                smtp.send_message(msg)
        except (OSError, smtplib.SMTPException) as exc:
            raise AlertError(f"email failed: {exc}") from None


def desktop_command(title: str, body: str, platform: str | None = None) -> tuple[list[str], dict]:
    """Build the notification command as an argument LIST (never a shell string), plus extra
    environment variables. Untrusted text is passed as data, so it can't become code."""
    platform = platform or sys.platform
    if platform == "darwin":
        # The text goes in as arguments (argv), not inside the AppleScript source
        script = ["on run argv", "display notification (item 2 of argv) with title (item 1 of argv)", "end run"]
        cmd = ["osascript"]
        for line in script:
            cmd += ["-e", line]
        return cmd + [title, body], {}
    if platform == "win32":
        ps = ("Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; "
              "$n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Warning; "
              "$n.Visible = $true; $n.ShowBalloonTip(10000, $env:FIM_TITLE, $env:FIM_BODY, 'Warning'); "
              "Start-Sleep -Seconds 6; $n.Dispose()")
        # The text travels in environment variables, read as plain strings by the script
        return ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], {"FIM_TITLE": title, "FIM_BODY": body}
    # Linux and others: notify-send; some desktops render markup, so escape it
    esc = body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return ["notify-send", "--app-name=File Integrity Monitor", "--urgency=critical", "--", title, esc], {}


class DesktopSink:
    name = "desktop"

    def __init__(self, runner=None):
        self.runner = runner or self._run

    @staticmethod
    def _run(cmd, extra_env):
        env = {**os.environ, **extra_env}
        try:
            subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            raise AlertError(f"desktop notification failed ({cmd[0]} not available): {exc}") from None

    def send(self, title, lines, critical):
        body = "\n".join(lines[1:4] + ([f"...and {len(lines) - 4} more"] if len(lines) > 4 else []))
        cmd, extra = desktop_command(_clip(title, 120), _clip(body, 600))
        self.runner(cmd, extra)


# -- choosing destinations from the environment ---------------------------------------

def sinks_from_env(names: list[str], env: dict | None = None) -> list:
    env = os.environ if env is None else env
    out = []
    for name in names:
        if name == "desktop":
            out.append(DesktopSink())
        elif name in ("discord", "slack", "webhook"):
            var = {"discord": "FIM_DISCORD_WEBHOOK", "slack": "FIM_SLACK_WEBHOOK", "webhook": "FIM_WEBHOOK_URL"}[name]
            url = env.get(var)
            if not url:
                raise AlertError(f"set the {var} environment variable to use --alert {name}")
            out.append({"discord": DiscordSink, "slack": SlackSink, "webhook": WebhookSink}[name](url))
        elif name == "email":
            missing = [v for v in ("FIM_SMTP_HOST", "FIM_EMAIL_FROM", "FIM_EMAIL_TO") if not env.get(v)]
            if missing:
                raise AlertError(f"set {', '.join(missing)} to use --alert email")
            out.append(EmailSink(env["FIM_SMTP_HOST"], int(env.get("FIM_SMTP_PORT", "587")),
                                 env.get("FIM_SMTP_USER"), env.get("FIM_SMTP_PASSWORD"),
                                 env["FIM_EMAIL_FROM"], [a.strip() for a in env["FIM_EMAIL_TO"].split(",") if a.strip()]))
        else:
            raise AlertError(f"unknown alert destination {name!r}")
    return out


# -- batching ---------------------------------------------------------------------------

class Dispatcher:
    """Collects events and sends one summary per window. Critical events flush immediately."""

    def __init__(self, sinks: list, root: str, window: float = 10.0,
                 warn: Callable[[str], None] | None = None, clock=time.monotonic, include_diffs: bool = False,
                 min_level: str = "low"):
        self.sinks, self.root, self.window = sinks, root, window
        self.include_diffs = include_diffs   # off by default: diffs can reveal file contents
        self.min_level = min_level           # only alert at or above this severity
        self.warn = warn or (lambda m: print(f"Alert warning: {m}", file=sys.stderr, flush=True))
        self.clock = clock
        self.pending: list[Event] = []
        self.first_at: float | None = None
        self.lock = threading.Lock()
        self.sent_batches = 0

    def wants(self, event: Event) -> bool:
        return event.kind == "tamper" or at_least(level_of(event), self.min_level)

    def add(self, event: Event) -> None:
        if not self.wants(event):
            return
        with self.lock:
            if not self.pending:
                self.first_at = self.clock()
            self.pending.append(event)
            urgent = is_critical(event)
        if urgent:
            self.flush()

    def tick(self) -> None:
        with self.lock:
            due = self.pending and self.clock() - self.first_at >= self.window
        if due:
            self.flush()

    def flush(self) -> None:
        with self.lock:
            batch, self.pending, self.first_at = self.pending, [], None
        if batch:
            self.send(batch)

    def send(self, batch: list[Event]) -> None:
        batch = [e for e in batch if self.wants(e)]
        if not batch:
            return
        title, lines, critical = summarize(batch, self.root, self.include_diffs)
        self.sent_batches += 1
        for sink in self.sinks:
            for attempt in (1, 2):
                try:
                    sink.send(title, lines, critical)
                    break
                except AlertError as exc:
                    if attempt == 2:
                        self.warn(f"{sink.name}: {exc}")
                except Exception as exc:  # noqa: BLE001  never let an alert crash the monitor
                    self.warn(f"{sink.name}: unexpected error {exc!r}")
                    break

    def start_background(self, stop: threading.Event, every: float = 0.5) -> threading.Thread:
        def loop():
            while not stop.wait(every):
                self.tick()
            self.flush()
        t = threading.Thread(target=loop, name="fim-alerts", daemon=True)
        t.start()
        return t
