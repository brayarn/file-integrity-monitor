"""Ready-made profiles: what to watch, what to skip, and what matters most.

Each profile is built around where attackers hide persistence (a way back in after a reboot or a password
change), because that's what a monitor most needs to catch. Your own --ignore, --severity and --diff options are
added to a profile's, and your severity rules are checked first.

Paths are relative to the baseline's root. For the system profiles that's / (or C:\\ on Windows), so
`etc/ld.so.preload` means /etc/ld.so.preload.
"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Profile:
    name: str
    summary: str
    platforms: tuple[str, ...]           # sys.platform prefixes it's meant for; () = any
    targets: tuple[str, ...] = ()        # () = needs a folder from you
    ignore: tuple[str, ...] = ()
    severity: tuple[str, ...] = ()
    diff: tuple[str, ...] = ()
    notes: tuple[str, ...] = field(default=())


LINUX = Profile(
    name="linux-system",
    summary="System config, programs, scheduled jobs, services, login rules and SSH keys",
    platforms=("linux",),
    targets=(
        "/etc", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin",
        "/usr/lib/systemd/system", "/lib/systemd/system", "/var/spool/cron",
        "/root/.ssh", "/root/.bashrc", "/root/.profile",
        "/home/*/.ssh", "/home/*/.bashrc", "/home/*/.profile", "/home/*/.config/autostart",
    ),
    ignore=(
        "etc/ld.so.cache", "etc/adjtime", "etc/mtab", "etc/.pwd.lock", "*.swp", "*~",
    ),
    severity=(
        # loads attacker code into every program: a classic rootkit trick
        "critical:any:etc/ld.so.preload",
        # who can log in, and as what
        "critical:any:etc/passwd", "critical:any:etc/shadow", "critical:any:etc/group", "critical:any:etc/gshadow",
        "critical:any:etc/sudoers", "critical:any:etc/sudoers.d/*", "critical:any:etc/pam.d/*",
        "critical:any:etc/ssh/sshd_config", "critical:any:etc/ssh/sshd_config.d/*",
        "critical:any:*/.ssh/*",
        # things that run on a schedule or at boot
        "critical:any:etc/crontab", "critical:any:etc/cron.*", "critical:any:var/spool/cron/*",
        "critical:added:etc/systemd/system/*", "critical:added:*/systemd/system/*",
        "critical:any:etc/rc.local", "critical:added:etc/profile.d/*", "critical:any:*/.config/autostart/*",
        "high:any:*/.bashrc", "high:any:*/.profile", "high:any:etc/profile", "high:any:etc/bash.bashrc",
        "high:any:etc/hosts", "high:any:etc/resolv.conf",
        # programs: should only change during updates
        "high:any:usr/bin/*", "high:any:usr/sbin/*", "high:any:usr/local/bin/*", "high:any:usr/local/sbin/*",
        "high:any:bin/*", "high:any:sbin/*", "high:modified:*/systemd/system/*",
    ),
    diff=(   # never shadow or gshadow: they hold password hashes
        "etc/passwd", "etc/group", "etc/sudoers", "etc/sudoers.d/*", "etc/ssh/sshd_config", "etc/crontab",
        "etc/cron.d/*", "etc/hosts", "etc/ld.so.preload", "etc/pam.d/*", "etc/rc.local",
        "etc/systemd/system/*.service",
    ),
    notes=(
        "Run it with sudo: many of these files are readable only by root.",
        "System updates change programs and config. After an update, review and run 'fim update'.",
    ),
)

WINDOWS = Profile(
    name="windows-startup",
    summary="Startup folders, scheduled tasks, the hosts file and PowerShell profiles",
    platforms=("win32",),
    targets=(
        r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
        r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp",
        r"%SystemRoot%\System32\Tasks",
        r"%SystemRoot%\System32\drivers\etc\hosts",
        r"%USERPROFILE%\Documents\WindowsPowerShell",
        r"%USERPROFILE%\Documents\PowerShell",
        r"%SystemRoot%\System32\WindowsPowerShell\v1.0\profile.ps1",
        r"%SystemRoot%\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
    ),
    ignore=("desktop.ini",),
    severity=(
        # anything that starts by itself
        "critical:any:*/Start Menu/Programs/[Ss]tart[Uu]p/*",
        "critical:added:*/System32/Tasks/*", "high:modified:*/System32/Tasks/*",
        "critical:any:*/drivers/etc/hosts",
        "critical:any:*profile.ps1",
    ),
    diff=("*/drivers/etc/hosts", "*profile.ps1"),
    notes=(
        "Run it as Administrator to read scheduled tasks.",
        "Registry Run keys are another common startup location, but they aren't files, so this tool can't see them.",
    ),
)

WORDPRESS = Profile(
    name="wordpress",
    summary="A WordPress site: core files, plugins, themes, uploads and wp-config.php",
    platforms=(),
    ignore=("wp-content/cache/", "wp-content/upgrade/", "wp-content/wflogs/", "*.log"),
    severity=(
        "critical:any:wp-config.php",
        # must-use plugins load on every page and don't appear in the normal plugin list
        "critical:any:wp-content/mu-plugins/*",
        "critical:added:wp-content/uploads/*.php*", "critical:added:wp-content/uploads/*.phtml",
        "critical:any:.htaccess", "critical:any:*/.htaccess", "critical:any:.user.ini", "critical:any:php.ini",
        "critical:any:wp-content/themes/*/functions.php",
        # plugins and themes change with their updates (first match wins, so these come before the core rules)
        "medium:any:wp-content/plugins/*", "medium:any:wp-content/themes/*", "medium:any:wp-content/languages/*",
        # core files: should only change during WordPress updates
        "high:any:wp-includes/*", "high:any:wp-admin/*", "high:any:wp-*.php", "high:any:index.php",
        "high:any:xmlrpc.php",
    ),
    diff=(".htaccess", "*/.htaccess", "wp-content/themes/*/functions.php", ".user.ini"),
    notes=(
        "Media uploads appear as LOW changes. Use --alert-min medium to skip them in alerts.",
        "WordPress, plugin and theme updates change files. After an update, review and run 'fim update'.",
        "wp-config.php isn't diffed, because it contains the database password.",
    ),
)

PROFILES = {p.name: p for p in (LINUX, WINDOWS, WORDPRESS)}


class ProfileError(Exception):
    pass


def get(name: str) -> Profile:
    try:
        return PROFILES[name]
    except KeyError:
        raise ProfileError(f"Unknown profile {name!r}. Available: {', '.join(PROFILES)}") from None


def expand(target: str, env: dict | None = None, platform: str | None = None) -> str:
    """Fill in %VAR% (Windows) and ~. An unknown variable is an error, not a silently wrong path."""
    env = os.environ if env is None else env
    platform = platform or sys.platform

    def var(m):
        name = m.group(1)
        lookup = {k.upper(): v for k, v in env.items()} if platform == "win32" else env
        value = lookup.get(name.upper() if platform == "win32" else name)
        if not value:
            raise ProfileError(f"The environment variable {name} isn't set, so {target} can't be found.")
        return value
    out = re.sub(r"%([A-Za-z_][A-Za-z0-9_]*)%", var, target)
    if platform == "win32":
        out = out.replace("\\", "/")
    return os.path.expanduser(out)


def check_platform(profile: Profile, platform: str | None = None) -> None:
    platform = platform or sys.platform
    if profile.platforms and not any(platform.startswith(p) for p in profile.platforms):
        raise ProfileError(f"The {profile.name} profile is for {', '.join(profile.platforms)}, not {platform}.")


def describe_all() -> str:
    lines = []
    for p in PROFILES.values():
        where = ", ".join(p.platforms) or "any system"
        usage = f"fim init --profile {p.name}" + ("" if p.targets else " FOLDER")
        lines += [f"{p.name}  ({where})", f"  {p.summary}", f"  {usage}"]
        if p.targets:
            lines.append("  Watches: " + ", ".join(p.targets))
        lines += [f"  Note: {n}" for n in p.notes] + [""]
    return "\n".join(lines).rstrip() + "\n"
