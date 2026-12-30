"""Heartbeat: notice when the monitor itself stops.

An attacker doesn't have to fool the checks; they can delete the cron job or kill `fim watch`. A monitor that
isn't running can't warn anyone, so the warning must come from outside:

1. Check-ins (a dead man's switch). Every run pings a URL at a service such as healthchecks.io. If the pings
   stop, *that service* alerts you. A failed run (tamper warning, error) pings .../fail so you hear at once.
2. Gap detection. Each check records when it ran. If the previous check was much longer ago than the schedule
   says, the monitor wasn't running in between (a crash, a machine that didn't come back after a reboot, or
   someone switching it off for a while) and that's reported.

The check-in URL contains a secret token (anyone who has it can fake check-ins), so it only comes from the
environment or a private env file. Check-ins carry counts only, never file names: they go to a third party.
"""

from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from pathlib import Path

from . import __version__

ENV_URL = "FIM_HEARTBEAT_URL"
ENV_FAIL_URL = "FIM_HEARTBEAT_FAIL_URL"
USER_AGENT = "file-integrity-monitor"


class HeartbeatError(Exception):
    pass


def _check_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "localhost", "::1")
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise HeartbeatError("The heartbeat URL must use https:// (plain http is only allowed to this machine)")
    if not parts.hostname:
        raise HeartbeatError("The heartbeat URL isn't a valid URL")
    return url


def urls_from_env(env: dict | None = None) -> tuple[str, str]:
    """(success URL, failure URL). The failure URL defaults to healthchecks.io's convention: <url>/fail."""
    env = os.environ if env is None else env
    url = env.get(ENV_URL, "").strip()
    if not url:
        raise HeartbeatError(f"--heartbeat needs {ENV_URL} (put it in your env file; it's a secret)")
    fail = env.get(ENV_FAIL_URL, "").strip() or url.rstrip("/") + "/fail"
    return _check_url(url), _check_url(fail)


def _post(url: str, body: str, timeout: float = 10.0) -> None:
    req = urllib.request.Request(url, data=body.encode("utf-8"), method="POST",
                                 headers={"Content-Type": "text/plain; charset=utf-8", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status >= 300:
                raise HeartbeatError(f"heartbeat answered HTTP {resp.status}")
    except OSError as exc:
        raise HeartbeatError(f"heartbeat failed: {exc}") from None


class Heartbeat:
    def __init__(self, url: str, fail_url: str, post=_post, retries: int = 2):
        self.url, self.fail_url, self.post, self.retries = url, fail_url, post, retries

    @classmethod
    def from_env(cls, env: dict | None = None, **kw) -> "Heartbeat":
        return cls(*urls_from_env(env), **kw)

    def ping(self, ok: bool, summary: str) -> None:
        """Raises HeartbeatError after the retries; callers report it but carry on."""
        body = f"fim {__version__}: {summary}"[:500]
        last = None
        for _ in range(self.retries):
            try:
                self.post(self.url if ok else self.fail_url, body)
                return
            except HeartbeatError as exc:
                last = exc
        raise last


def summary_for(report=None, tamper: bool = False, error: str = "") -> str:
    """Counts only. No file names, no paths, no details."""
    if tamper:
        return "TAMPER WARNING: the baseline failed its signature check"
    if error:
        return "error: the check couldn't run"
    if report is None:
        return "ok"
    files = f"{report.checked} file{'s' if report.checked != 1 else ''} checked"
    if report.clean:
        return f"ok, {files}, no changes"
    levels = ", ".join(f"{n} {lvl}" for lvl in ("critical", "high", "medium", "low")
                       if (n := report.count_severity(lvl)))
    n = len(report.changes)
    return f"ok, {files}, {n} change{'s' if n != 1 else ''} ({levels})"


# -- gap detection --------------------------------------------------------------------

def state_path(baseline: Path) -> Path:
    baseline = Path(baseline).resolve()
    return baseline.with_name(baseline.name + ".lastrun")


def parse_duration(text: str) -> float:
    """'90s', '15m', '2h', '1d' -> seconds."""
    text = (text or "").strip().lower()
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if len(text) >= 2 and text[-1] in units and text[:-1].isdigit() and int(text[:-1]) > 0:
        return int(text[:-1]) * units[text[-1]]
    raise HeartbeatError("Use a period like 15m, 2h or 1d.")


def human(seconds: float) -> str:
    seconds = int(seconds)
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    parts = [f"{d}d" if d else "", f"{h}h" if h else "", f"{m}m" if m and not d else ""]
    return " ".join(p for p in parts if p) or f"{seconds}s"


def allowed_gap(expected: float) -> float:
    """A little slack for slow runs and clock drift, but a single skipped run is reported."""
    return expected * 1.5 + 60


def find_gap(path: Path, expected: float, now: float | None = None,
             baseline_mtime: float | None = None) -> str | None:
    """Describe a gap since the previous recorded run, or None. Never raises on a missing or broken file."""
    now = time.time() if now is None else now
    try:
        last = float(json.loads(Path(path).read_text(encoding="utf-8"))["time"])
    except FileNotFoundError:
        # A first run right after `init` has no record yet. But if the baseline is old, a missing record means
        # either checks never ran, or someone deleted the record to hide a gap.
        if baseline_mtime is not None and now - baseline_mtime > allowed_gap(expected):
            return (f"there's no record of any check since the baseline was saved {human(now - baseline_mtime)} ago "
                    "(the record may have been deleted)")
        return None
    except (OSError, ValueError, KeyError, TypeError):
        return "the record of the previous check is missing or unreadable, so a gap can't be ruled out"
    if last > now + 300:
        return f"the previous check is dated {human(last - now)} in the future: the clock was changed"
    if now - last > allowed_gap(expected):
        return (f"the previous check was {human(now - last)} ago, but checks should run every {human(expected)}: "
                "the monitor wasn't running in between")
    return None


def record_run(path: Path, now: float | None = None) -> None:
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"time": time.time() if now is None else now}, f)
    os.replace(tmp, path)
