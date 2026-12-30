"""A progress bar for big scans, drawn on stderr.

Only shown in an interactive terminal: never in cron logs, pipes or --json output, where it would just be noise.
Redrawn at most 10 times a second, so drawing it never slows the scan down. Never shows file names, which keeps
attacker-chosen text (escape codes and the like) out of it.
"""

from __future__ import annotations

import sys
import threading
import time

WIDTH = 24


def _size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


class Progress:
    def __init__(self, stream=None, clock=time.monotonic, every: float = 0.1, delay: float = 0.5):
        self.stream = stream or sys.stderr
        self.clock = clock
        self.every = every
        self.delay = delay                 # quick scans finish before any bar appears
        self.lock = threading.Lock()
        self.total = 0
        self.total_bytes = 0
        self.done = 0
        self.bytes = 0
        self.started = clock()
        self.last_draw = 0.0
        self.drawn = False

    def start(self, total: int, total_bytes: int = 0) -> None:
        with self.lock:
            self.total, self.total_bytes, self.done, self.bytes = total, total_bytes, 0, 0
            self.started = self.clock()

    def advance(self, nbytes: int = 0) -> None:
        with self.lock:
            self.done += 1
            self.bytes += nbytes or 0
            now = self.clock()
            if now - self.started < self.delay or now - self.last_draw < self.every:
                return
            self.last_draw = now
            self._draw(now)

    def line(self, now: float) -> str:
        # by bytes, so a few huge files don't make the estimate wildly wrong; by files if they're all empty
        if self.total_bytes:
            frac = min(1.0, self.bytes / self.total_bytes)
        else:
            frac = self.done / self.total if self.total else 1.0
        filled = int(WIDTH * frac)
        elapsed = max(now - self.started, 1e-6)
        eta = ""
        if 0 < frac < 1:
            eta = f"  about {max(1, int(elapsed / frac - elapsed))} s left"
        rate = _size(self.bytes / elapsed) + "/s"
        return (f"Scanning {frac:4.0%} [{'#' * filled}{'.' * (WIDTH - filled)}] "
                f"{self.done:,}/{self.total:,} files, {_size(self.bytes)}, {rate}{eta}")

    def _draw(self, now: float) -> None:
        self.stream.write("\r" + self.line(now) + "\033[K")
        self.stream.flush()
        self.drawn = True

    def finish(self) -> None:
        with self.lock:
            if self.drawn:
                self.stream.write("\r\033[K")    # leave the terminal clean for the report
                self.stream.flush()
                self.drawn = False


def for_terminal(enabled: bool = True, stream=None) -> Progress | None:
    stream = stream or sys.stderr
    try:
        interactive = stream.isatty()
    except (AttributeError, ValueError):
        interactive = False
    return Progress(stream) if enabled and interactive else None
