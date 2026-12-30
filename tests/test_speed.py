"""Parallel hashing and the progress bar: faster, and never different."""

import io
import os

import pytest

from fim import cli
from fim import scanner
from fim.progress import Progress, for_terminal
from fim.scanner import scan, scan_targets


@pytest.fixture
def mixed(tmp_path):
    root = tmp_path / "data"
    (root / "big").mkdir(parents=True)
    (root / "small").mkdir()
    for i in range(6):
        (root / "big" / f"f{i}.bin").write_bytes(os.urandom(scanner.PARALLEL_MIN + i))
    for i in range(50):
        (root / "small" / f"s{i}.txt").write_bytes(os.urandom(100))
    if os.name != "nt":
        (root / "link").symlink_to(root / "small")
    return root


@pytest.mark.parametrize("jobs", [2, 4, 8])
def test_parallel_matches_serial(mixed, jobs):
    assert scan(mixed, jobs=jobs) == scan(mixed, jobs=1)


def test_parallel_spots_one_changed_byte_in_a_big_file(mixed):
    before = scan(mixed, jobs=4)
    path = mixed / "big" / "f3.bin"
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 1
    path.write_bytes(bytes(data))
    after = scan(mixed, jobs=4)
    changed = [k for k in before if before[k] != after[k]]
    assert changed == ["big/f3.bin"]


def test_same_size_and_timestamp_still_detected(mixed):
    """The speed never comes from skipping files whose size and time look unchanged (touch -r defeats that)."""
    path = mixed / "big" / "f0.bin"
    st = path.stat()
    before = scan(mixed, jobs=4)["big/f0.bin"]
    data = bytearray(path.read_bytes())
    data[0] ^= 1
    path.write_bytes(bytes(data))
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    after = scan(mixed, jobs=4)["big/f0.bin"]
    assert after.size == before.size and after.sha256 != before.sha256


def test_overlapping_targets_counted_once(mixed):
    files = scan_targets(mixed, [str(mixed), str(mixed / "small")], jobs=4)
    assert len([k for k in files if k.startswith("small/")]) == 50


def test_jobs_option_validated(tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    for bad in ("0", "65", "many"):
        with pytest.raises(SystemExit):
            cli.main(["check", "--jobs", bad])


def test_cli_jobs_end_to_end(mixed, tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    base = tmp_path / "b.json"
    assert cli.main(["init", str(mixed), "-b", str(base), "--jobs", "4"]) == 0
    assert cli.main(["check", "-b", str(base), "--jobs", "1"]) == 0
    (mixed / "big" / "f1.bin").write_bytes(b"replaced")
    assert cli.main(["check", "-b", str(base), "--jobs", "4"]) == 1


# -- progress bar -----------------------------------------------------------------------

class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_progress_by_bytes_with_an_estimate():
    out, clock = io.StringIO(), Clock()
    p = Progress(out, clock=clock, every=0, delay=0)
    p.start(4, total_bytes=1000)
    clock.t = 1.0
    p.advance(500)
    line = out.getvalue().rsplit("\r", 1)[-1]
    assert "50%" in line and "1/4 files" in line and "about 1 s left" in line


def test_quick_scans_show_no_bar():
    out, clock = io.StringIO(), Clock()
    p = Progress(out, clock=clock, delay=0.5)
    p.start(2, 10)
    clock.t = 0.1
    p.advance(5)
    p.advance(5)
    p.finish()
    assert out.getvalue() == ""


def test_bar_cleared_at_the_end():
    out, clock = io.StringIO(), Clock()
    p = Progress(out, clock=clock, every=0, delay=0)
    p.start(1, 10)
    clock.t = 1
    p.advance(10)
    p.finish()
    assert out.getvalue().endswith("\r\x1b[K")


def test_redraws_are_throttled():
    out, clock = io.StringIO(), Clock()
    p = Progress(out, clock=clock, every=0.1, delay=0)
    p.start(1000, 1000)
    clock.t = 1
    for _ in range(1000):
        p.advance(1)
    assert out.getvalue().count("\r") == 1


def test_no_bar_unless_interactive():
    assert for_terminal(stream=io.StringIO()) is None


def test_no_bar_in_piped_output(mixed, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    cli.main(["init", str(mixed), "-b", str(tmp_path / "b.json")])
    cli.main(["check", "-b", str(tmp_path / "b.json")])
    captured = capsys.readouterr()
    assert "Scanning" not in captured.err and "Scanning" not in captured.out


def test_bar_shown_in_a_terminal_and_never_with_json(mixed, tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    base = tmp_path / "b.json"
    cli.main(["init", str(mixed), "-b", str(base)])
    made = []

    def fake(enabled=True, stream=None):
        p = Progress(io.StringIO(), delay=0, every=0)
        made.append(p)
        return p
    monkeypatch.setattr(cli.progressing, "for_terminal", fake)
    cli.main(["check", "-b", str(base)])
    assert made and "Scanning" in made[0].stream.getvalue()
    made.clear()
    cli.main(["check", "-b", str(base), "--json"])
    cli.main(["check", "-b", str(base), "--no-progress"])
    assert not made


def test_bar_never_shows_file_names(mixed):
    out = io.StringIO()
    p = Progress(out, every=0, delay=0)
    scan(mixed, jobs=2, progress=p)
    assert "f0.bin" not in out.getvalue() and "small" not in out.getvalue()
