"""Several folders and files in one baseline, and the ready-made profiles."""

import os
import sys
import threading
import time
from pathlib import Path

import pytest

from fim import cli, profiles
from fim import severity as sev
from fim import watch as watching
from fim.baseline import load_key, load_verified
from fim.scanner import common_root, scan_targets, target_keys, within


@pytest.fixture
def tree(tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    srv = tmp_path / "srv"
    for d in ("site-a", "site-b", "other"):
        (srv / d).mkdir(parents=True)
    (srv / "site-a" / "index.html").write_bytes(b"a")
    (srv / "site-b" / "index.html").write_bytes(b"b")
    (srv / "other" / "important.conf").write_bytes(b"k")
    (srv / "other" / "noise.txt").write_bytes(b"n")
    return srv


def targets_of(srv):
    return [str(srv / "site-a"), str(srv / "site-b"), str(srv / "other" / "important.conf")]


# -- scanning -----------------------------------------------------------------------

def test_common_root_and_keys(tree):
    t = targets_of(tree)
    root = common_root(t)
    assert root == Path(os.path.abspath(tree))
    files = scan_targets(root, t)
    assert set(files) == {"site-a/index.html", "site-b/index.html", "other/important.conf"}


def test_single_file_target_root_is_its_folder(tree):
    assert common_root([str(tree / "other" / "important.conf")]) == Path(os.path.abspath(tree / "other"))


def test_wildcards_expanded_on_every_scan(tree):
    t = [str(tree / "site-*")]
    root = common_root(t)
    assert set(scan_targets(root, t)) == {"site-a/index.html", "site-b/index.html"}
    (tree / "site-c").mkdir()
    (tree / "site-c" / "new.php").write_bytes(b"x")
    assert "site-c/new.php" in scan_targets(root, t)


def test_ignore_patterns_see_root_relative_paths(tree):
    t = targets_of(tree)
    files = scan_targets(common_root(t), t, ignore=["site-b/"])
    assert "site-b/index.html" not in files and "site-a/index.html" in files


def test_within():
    assert within("site-a/x", ["site-a"]) and not within("site-ab/x", ["site-a"]) and within("anything", [""])


@pytest.mark.skipif(os.name == "nt", reason="symlinks need extra rights on Windows")
def test_target_that_is_a_link_is_recorded_not_followed(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "f").write_bytes(b"x")
    (tmp_path / "link").symlink_to(real)
    files = scan_targets(tmp_path, [str(tmp_path / "link")])
    assert files["link"].type == "symlink" and "link/f" not in files


# -- CLI ----------------------------------------------------------------------------

def test_init_check_several_targets(tree, tmp_path, capsys):
    base = tmp_path / "b.json"
    assert cli.main(["init", *targets_of(tree), "-b", str(base)]) == 0
    data = load_verified(base, load_key(tmp_path / "key"))
    assert data["targets"] and Path(data["root"]) == Path(os.path.abspath(tree))
    assert cli.main(["check", "-b", str(base)]) == 0
    (tree / "other" / "noise.txt").write_bytes(b"changed")          # next to the watched file: not watched
    (tree / "other" / "unrelated.txt").write_bytes(b"new")
    assert cli.main(["check", "-b", str(base)]) == 0
    (tree / "site-a" / "shell.php").write_bytes(b"x")
    (tree / "other" / "important.conf").write_bytes(b"K")
    capsys.readouterr()
    assert cli.main(["check", "-b", str(base)]) == 1
    out = capsys.readouterr().out
    assert "site-a/shell.php" in out and "other/important.conf" in out and "noise" not in out


def test_missing_target_watched_in_case_it_appears(tree, tmp_path, capsys):
    base = tmp_path / "b.json"
    later = tree / "later"
    assert cli.main(["init", str(tree / "site-a"), str(later), "-b", str(base)]) == 0
    assert "not found" in capsys.readouterr().out
    later.mkdir()
    (later / "x.sh").write_bytes(b"x")
    assert cli.main(["check", "-b", str(base)]) == 1


def test_targets_are_signed(tree, tmp_path):
    base = tmp_path / "b.json"
    cli.main(["init", *targets_of(tree), "-b", str(base)])
    text = base.read_text(encoding="utf-8")
    base.write_text(text.replace("site-b", "site-z", 1), encoding="utf-8")     # quietly stop watching site-b
    assert cli.main(["check", "-b", str(base)]) == 2


def test_update_keeps_targets(tree, tmp_path):
    base = tmp_path / "b.json"
    cli.main(["init", *targets_of(tree), "-b", str(base)])
    (tree / "site-a" / "new.html").write_bytes(b"x")
    assert cli.main(["update", "-b", str(base), "--yes"]) == 0
    assert load_verified(base, load_key(tmp_path / "key"))["targets"] == [os.path.abspath(t) for t in targets_of(tree)]
    assert cli.main(["check", "-b", str(base)]) == 0


def test_key_inside_any_target_refused(tree, tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_KEY_FILE", str(tree / "site-b" / "key"))
    assert cli.main(["init", *targets_of(tree), "-b", str(tmp_path / "b.json")]) == 2


def test_key_beside_targets_allowed(tree, tmp_path, monkeypatch):
    # the root is srv/, but srv/keys/ isn't a target, so a key there can't be changed by changing watched files
    monkeypatch.setenv("FIM_KEY_FILE", str(tree / "keys" / "key"))
    assert cli.main(["init", *targets_of(tree), "-b", str(tmp_path / "b.json")]) == 0


def test_nothing_to_watch(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    assert cli.main(["init", str(tmp_path / "nope"), str(tmp_path / "nope2"), "-b", str(tmp_path / "b.json")]) == 2
    assert cli.main(["init", "-b", str(tmp_path / "b.json")]) == 2


def test_single_folder_baseline_unchanged(tree, tmp_path):
    base = tmp_path / "b.json"
    cli.main(["init", str(tree / "site-a"), "-b", str(base)])
    assert "targets" not in load_verified(base, load_key(tmp_path / "key"))


def test_proposal_with_bad_targets_rejected():
    from fim.baseline import FORMAT
    body = {"format": FORMAT, "root": "/", "ignore": [], "diff": [], "files": {}, "targets": "/etc"}
    with pytest.raises(Exception):
        cli._validate_proposal({"format": cli.PROPOSAL_FORMAT, "baseline": body})


def test_watch_several_targets_polling(tree, tmp_path):
    t = targets_of(tree)
    root = common_root(t)
    from fim.scanner import scan_targets as st
    events = []
    w = watching.Watcher(root, st(root, t), [], set(), events.append, targets=t)
    stop = threading.Event()
    th = threading.Thread(target=watching.run, args=(w, None, stop),
                          kwargs=dict(use_watchdog=False, interval=0.05))
    th.start()
    time.sleep(0.3)
    (tree / "other" / "noise.txt").write_bytes(b"x")
    (tree / "site-b" / "evil.php").write_bytes(b"x")
    time.sleep(0.5)
    stop.set()
    th.join(5)
    assert [e.path for e in events] == ["site-b/evil.php"]


def test_watch_points_never_the_whole_root(tree):
    t = targets_of(tree)
    w = watching.Watcher(common_root(t), {}, [], set(), lambda e: None, targets=t)
    points = watching.watch_points(w)
    assert (Path(os.path.abspath(tree / "other")), False) in points
    assert all(p != w.root for p, _ in points)


# -- profiles -------------------------------------------------------------------------

def test_profiles_listed(capsys):
    assert cli.main(["profiles"]) == 0
    out = capsys.readouterr().out
    assert all(name in out for name in profiles.PROFILES)


@pytest.mark.parametrize("profile", list(profiles.PROFILES.values()))
def test_profile_rules_are_valid(profile):
    sev.load_rules(list(profile.severity))


def test_windows_variables_expanded():
    env = {"APPDATA": r"C:\Users\me\AppData\Roaming", "SystemRoot": r"C:\Windows"}
    out = profiles.expand(r"%appdata%\Microsoft\Windows\Start Menu\Programs\Startup", env, platform="win32")
    assert out == "C:/Users/me/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"


def test_unknown_variable_is_an_error():
    with pytest.raises(profiles.ProfileError):
        profiles.expand(r"%NOPE%\x", {}, platform="win32")


def test_wrong_platform_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    other = "windows-startup" if sys.platform != "win32" else "linux-system"
    assert cli.main(["init", "--profile", other, "-b", str(tmp_path / "b.json")]) == 2
    assert "profile is for" in capsys.readouterr().out


def test_windows_rules():
    rules = sev.load_rules(list(profiles.WINDOWS.severity))
    startup = "Users/me/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/evil.lnk"
    assert sev.classify("added", startup, "", rules) == "critical"
    assert sev.classify("added", "ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/x.bat", "", rules) == "critical"
    assert sev.classify("added", "Windows/System32/Tasks/Updater", "", rules) == "critical"
    assert sev.classify("modified", "Windows/System32/drivers/etc/hosts", "", rules) == "critical"


@pytest.mark.parametrize("kind, path, level", [
    ("added", "etc/ld.so.preload", "critical"),
    ("added", "etc/cron.d/0update", "critical"),
    ("modified", "etc/passwd", "critical"),
    ("added", "home/bob/.ssh/authorized_keys", "critical"),
    ("added", "etc/systemd/system/evil.service", "critical"),
    ("modified", "usr/bin/ls", "high"),
    ("modified", "etc/motd", "medium"),
])
def test_linux_rules(kind, path, level):
    assert sev.classify(kind, path, "", sev.load_rules(list(profiles.LINUX.severity))) == level


def test_linux_never_diffs_password_hashes():
    from fim.scanner import is_ignored
    assert not is_ignored("etc/shadow", list(profiles.LINUX.diff))
    assert not is_ignored("etc/gshadow", list(profiles.LINUX.diff))


@pytest.mark.parametrize("kind, path, level", [
    ("modified", "wp-content/plugins/akismet/akismet.php", "medium"),
    ("modified", "wp-includes/version.php", "high"),
    ("added", "wp-content/uploads/2026/12/x.php", "critical"),
    ("added", "wp-content/mu-plugins/loader.php", "critical"),
    ("modified", "wp-content/themes/t/functions.php", "critical"),
    ("added", "wp-content/uploads/2026/12/cat.jpg", "low"),
    ("modified", "wp-config.php", "critical"),
])
def test_wordpress_rules(kind, path, level):
    assert sev.classify(kind, path, "", sev.load_rules(list(profiles.WORDPRESS.severity))) == level


def test_wordpress_profile_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    site = tmp_path / "wp"
    for d in ("wp-includes", "wp-content/plugins/akismet", "wp-content/uploads/2026", "wp-content/cache"):
        (site / d).mkdir(parents=True)
    (site / "wp-config.php").write_bytes(b"<?php define('DB_PASSWORD','x');")
    (site / "wp-includes" / "version.php").write_bytes(b"<?php")
    base = tmp_path / "b.json"
    assert cli.main(["init", "--profile", "wordpress", str(site), "-b", str(base)]) == 0
    data = load_verified(base, load_key(tmp_path / "key"))
    assert "targets" not in data and "critical:any:wp-config.php" in data["severity"]
    (site / "wp-content" / "cache" / "page.html").write_bytes(b"x")       # ignored
    (site / "wp-content" / "mu-plugins").mkdir()
    (site / "wp-content" / "mu-plugins" / "loader.php").write_bytes(b"x")
    capsys.readouterr()
    assert cli.main(["check", "-b", str(base)]) == 1
    out = capsys.readouterr().out
    assert "[CRITICAL] ADDED         wp-content/mu-plugins/loader.php" in out and "cache" not in out


def test_wordpress_needs_a_folder(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    assert cli.main(["init", "--profile", "wordpress", "-b", str(tmp_path / "b.json")]) == 2
    assert "needs the site's folder" in capsys.readouterr().out


def test_user_rules_come_before_profile_rules(tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_KEY_FILE", str(tmp_path / "key"))
    site = tmp_path / "wp"
    site.mkdir()
    base = tmp_path / "b.json"
    cli.main(["init", "--profile", "wordpress", str(site), "--severity", "low:any:wp-includes/*", "-b", str(base)])
    data = load_verified(base, load_key(tmp_path / "key"))
    assert data["severity"][0] == "low:any:wp-includes/*"
