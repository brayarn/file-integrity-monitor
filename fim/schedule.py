"""Set up scheduled checks: cron on Linux/macOS, Task Scheduler on Windows.

Security choices:
- No secrets in the schedule. Webhook links and passwords live in an env file
  that the check loads at run time (--env-file). Crontabs and task definitions
  are easy to read, copy and back up; an env file readable only by you isn't.
- Every path is absolute and quoted. Cron runs with almost no PATH and a
  different working folder, and a folder name containing spaces or shell
  characters must never be able to break the command or inject one.
- Installing only touches our own marked line, so your other cron jobs are kept.
  Nothing is installed unless you ask (--install); by default we just print it.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import stat
import subprocess
import sys
from pathlib import Path

MARKER = "# fim-schedule:"


class ScheduleError(Exception):
    pass


# -- secrets for scheduled runs ---------------------------------------------------------

def load_env_file(path: Path, environ: dict | None = None) -> dict:
    """Read KEY=VALUE lines into the environment. Refuses a file others can read."""
    environ = os.environ if environ is None else environ
    try:
        st = path.stat()
    except FileNotFoundError:
        raise ScheduleError(f"No env file at {path}.") from None
    if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ScheduleError(f"Refusing to read {path}: other users can access it, and it may hold secrets. "
                            f"Fix with: chmod 600 {shlex.quote(str(path))}")
    loaded = {}
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):]
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ScheduleError(f"{path} line {n} isn't KEY=VALUE.")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        loaded[key] = value
    environ.update(loaded)
    return loaded


# -- when to run --------------------------------------------------------------------------

def parse_every(text: str) -> tuple[int, str]:
    """'15m', '2h', '1d' -> (amount, unit)."""
    m = re.fullmatch(r"\s*(\d+)\s*([mhd])\s*", text or "")
    if not m:
        raise ScheduleError("Use a period like 15m, 2h or 1d.")
    amount, unit = int(m.group(1)), m.group(2)
    limits = {"m": (5, 59), "h": (1, 23), "d": (1, 1)}
    low, high = limits[unit]
    if not low <= amount <= high:
        raise ScheduleError({"m": "Minutes must be 5 to 59.", "h": "Hours must be 1 to 23.",
                             "d": "Only 1d (daily) is supported."}[unit])
    return amount, unit


def _offset(seed: str, modulo: int) -> int:
    """A stable 'random' minute, so many machines don't all run at :00."""
    return int(hashlib.sha256(seed.encode()).hexdigest(), 16) % modulo


def cron_timing(amount: int, unit: str, seed: str) -> str:
    minute = _offset(seed, 60)
    if unit == "m":
        return f"{minute % amount}-59/{amount} * * * *"
    if unit == "h":
        return f"{minute} */{amount} * * *" if amount > 1 else f"{minute} * * * *"
    return f"{minute} {_offset(seed + 'h', 6) + 1} * * *"   # daily, early morning


# -- the command ----------------------------------------------------------------------------

def check_args(baseline: Path, alerts: list[str], env_file: Path | None, verify_with: Path | None,
               key: Path | None, python: str | None = None, every: str | None = None,
               heartbeat: bool = False, jsonl: Path | None = None) -> list[str]:
    args = [python or sys.executable, "-m", "fim", "check", "--stamp", "-b", str(baseline.resolve())]
    if every:
        args += ["--expect-every", every]       # so each run notices if earlier runs didn't happen
    if heartbeat:
        args += ["--heartbeat"]
    if jsonl:
        args += ["--jsonl", str(Path(jsonl).expanduser().absolute())]
    for a in alerts:
        args += ["--alert", a]
    if env_file:
        args += ["--env-file", str(env_file.resolve())]
    if verify_with:
        args += ["--verify-with", str(verify_with.resolve())]
    if key:
        args += ["--key", str(key.resolve())]
    return args


def cron_line(timing: str, args: list[str], workdir: Path, log: Path, baseline: Path) -> str:
    cmd = " ".join(shlex.quote(a) for a in args)
    # cd so `python -m fim` finds the package; output appended to a log you can read later
    body = f"cd {shlex.quote(str(workdir.resolve()))} && {cmd} >> {shlex.quote(str(log.resolve()))} 2>&1"
    if "%" in body:
        body = body.replace("%", "\\%")   # % is special in crontab lines
    return f"{timing} {body} {MARKER}{baseline.resolve()}"


def merge_crontab(existing: str, line: str | None, baseline: Path) -> str:
    """Add or replace our line for this baseline; keep everything else exactly as it was.
    line=None removes it."""
    tag = f"{MARKER}{baseline.resolve()}"
    kept = [ln for ln in existing.splitlines() if not ln.rstrip().endswith(tag)]
    if line:
        kept.append(line)
    return "\n".join(kept).strip("\n") + "\n" if kept else ""


def task_name(baseline: Path) -> str:
    return "fim-check-" + hashlib.sha256(str(baseline.resolve()).encode()).hexdigest()[:10]


def windows_task_args(amount: int, unit: str, args: list[str], workdir: Path, log: Path, baseline: Path) -> list[str]:
    """schtasks arguments. The command runs through cmd.exe, so every part is quoted for it."""
    def q(s: str) -> str:
        if '"' in s:
            raise ScheduleError("Paths containing double quotes can't be scheduled safely on Windows.")
        return f'"{s}"'
    for part in [str(workdir), str(log), *args]:
        if any(ch in part for ch in "&|<>^%"):
            raise ScheduleError(f"Paths with & | < > ^ or % can't be scheduled safely on Windows: {part}")
    inner = " ".join(q(a) for a in args)
    tr = f'cmd /c "cd /d {q(str(workdir.resolve()))} && {inner} >> {q(str(log.resolve()))} 2>&1"'
    schedule = {"m": ["/SC", "MINUTE", "/MO", str(amount)],
                "h": ["/SC", "HOURLY", "/MO", str(amount)],
                "d": ["/SC", "DAILY"]}[unit]
    return ["schtasks", "/Create", "/TN", task_name(baseline), "/TR", tr, *schedule, "/F"]


# -- installing ---------------------------------------------------------------------------

def _run(cmd: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        raise ScheduleError(f"'{cmd[0]}' isn't available on this machine.") from None


def install_cron(line: str | None, baseline: Path, run=_run) -> str:
    current = run(["crontab", "-l"])
    existing = current.stdout if current.returncode == 0 else ""   # no crontab yet is fine
    new = merge_crontab(existing, line, baseline)
    result = run(["crontab", "-"], stdin=new)
    if result.returncode != 0:
        raise ScheduleError(f"crontab refused the update: {result.stderr.strip()}")
    return new


def install_windows(task_args: list[str] | None, baseline: Path, run=_run) -> None:
    cmd = task_args if task_args else ["schtasks", "/Delete", "/TN", task_name(baseline), "/F"]
    result = run(cmd)
    if result.returncode != 0:
        raise ScheduleError(f"schtasks failed: {(result.stderr or result.stdout).strip()}")
