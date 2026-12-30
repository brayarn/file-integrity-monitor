"""HTML report: correct content, and file names can't inject HTML or scripts."""

import os
import re
import sys
from pathlib import Path

import pytest

from fim import cli
from fim import report as reporting
from fim.compare import Change, Report

EVIL = '<script>alert(document.cookie)</script>'
EVIL_ATTR = '"><img src=x onerror=alert(1)>'


def make_report(changes, checked=10):
    r = Report(changes=changes, checked=checked)
    return r


def test_clean_report():
    page = reporting.render(make_report([], checked=42), root="/site", baseline="/b.json")
    assert "All 42 files match" in page
    assert page.startswith("<!DOCTYPE html>")


def test_counts_and_order_kept():
    changes = [Change("added", "a.php", "file", severity="critical"),
               Change("modified", "b.conf", "1 -> 2 bytes", severity="high"),
               Change("modified", "c.png", "", severity="low")]
    page = reporting.render(make_report(changes), root="/s", baseline="/b")
    assert "3 changes in 10 files" in page
    assert page.index("a.php") < page.index("b.conf") < page.index("c.png")


@pytest.mark.parametrize("name", [EVIL, EVIL_ATTR, "<svg onload=alert(1)>", "a&b'c\"d"])
def test_file_names_are_escaped(name):
    page = reporting.render(make_report([Change("added", name, name, severity="critical")]), root=name, baseline=name)
    body = page.split("<body>", 1)[1]
    assert "<script" not in body and "<img" not in body and "<svg" not in body
    import html
    assert html.escape(name, quote=True) in body


def test_diff_lines_are_escaped():
    c = Change("modified", "x.conf", "", diff=["@@ -1 +1 @@", "-a", f"+{EVIL}"], severity="high")
    page = reporting.render(make_report([c]), root="/s", baseline="/b")
    assert "&lt;script&gt;" in page and "<script>" not in page.split("<body>", 1)[1]
    assert '<span class="add">' in page


def test_control_characters_neutralised():
    page = reporting.render(make_report([Change("added", "evil\x1b[2J\x07.sh", "", severity="high")]), root="/s", baseline="/b")
    assert "\x1b" not in page and "\x07" not in page


def test_no_scripts_and_strict_csp_and_no_external_loads():
    page = reporting.render(make_report([Change("added", "a", "", severity="low")]), root="/s", baseline="/b")
    assert "<script" not in page.lower()
    assert "default-src 'none'" in page
    assert not re.search(r"(src|href)=[\"']?(https?:)?//", page)


def test_tamper_page():
    page = reporting.render(None, root="", baseline="/b.json", tamper="TAMPER WARNING: signature mismatch")
    assert "TAMPER WARNING" in page and "No comparison was made" in page


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_written_owner_only(tmp_path):
    out = tmp_path / "r.html"
    reporting.write("<p>x</p>", out)
    assert (out.stat().st_mode & 0o777) == 0o600
    assert not (tmp_path / "r.html.tmp").exists()


def _setup(tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_bytes(b"hi\n")
    base = tmp_path / "b.json"
    assert cli.main(["init", str(site), "-b", str(base)]) == 0
    return site, base


def test_cli_writes_report_and_ignores_itself(tmp_path, monkeypatch, capsys):
    site, base = _setup(tmp_path, monkeypatch)
    out = site / "report.html"
    (site / "new.php").write_bytes(b"<?php")
    assert cli.main(["check", "-b", str(base), "--html", str(out)]) == 1
    assert "new.php" in out.read_text(encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["check", "-b", str(base), "--html", str(out)]) == 1
    text = capsys.readouterr().out
    assert "report.html" not in text.replace(f"written to {out}", "")


def test_cli_clean_report(tmp_path, monkeypatch):
    site, base = _setup(tmp_path, monkeypatch)
    out = tmp_path / "r.html"
    assert cli.main(["check", "-b", str(base), "--html", str(out)]) == 0
    assert "All 1 files match" in out.read_text(encoding="utf-8")


def test_cli_tamper_report(tmp_path, monkeypatch):
    site, base = _setup(tmp_path, monkeypatch)
    base.write_text(base.read_text(encoding="utf-8").replace("index.html", "indez.html"), encoding="utf-8")
    out = tmp_path / "r.html"
    assert cli.main(["check", "-b", str(base), "--html", str(out)]) == 2
    assert "TAMPER WARNING" in out.read_text(encoding="utf-8")


def test_cli_hostile_name_end_to_end(tmp_path, monkeypatch):
    if sys.platform == "win32":
        pytest.skip("< and > aren't allowed in Windows file names")
    site, base = _setup(tmp_path, monkeypatch)
    (site / '<img src=x onerror=alert(1)>.php').write_bytes(b"x")
    out = tmp_path / "r.html"
    cli.main(["check", "-b", str(base), "--html", str(out)])
    body = out.read_text(encoding="utf-8").split("<body>", 1)[1]
    assert "<img" not in body and "&lt;img src=x onerror=alert(1)&gt;.php" in body
