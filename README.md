# File Integrity Monitor

[![tests](https://github.com/brayarn/file-integrity-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/brayarn/file-integrity-monitor/actions/workflows/tests.yml)

Know when someone changes your files. Take a trusted snapshot of a folder, then check it any time to see exactly
what was **added, modified, deleted or had its permissions changed**.

This is Project 2 of a defensive cybersecurity portfolio. It's a small, readable version of the idea behind
intrusion-detection tools like Tripwire and OSSEC.

```text
$ python -m fim check
[CRITICAL] PERMISSIONS   run.sh  (0o644 -> 0o4755  [RISKY: now setuid])
[CRITICAL] ADDED         uploads/shell.php  (file)
[HIGH]     MODIFIED      config/app.conf  (12 -> 11 bytes)
[MEDIUM]   DELETED       index.html  (file)
[LOW]      MODIFIED      images/logo.png  (4 -> 4 bytes)

5 changes (2 critical, 1 high, 1 medium, 1 low) in 4 files.
```

## How it works

1. **`fim init`** walks a folder and records a SHA-256 fingerprint, size, permissions and owner for every file.
   That is the *baseline*.
2. **`fim check`** fingerprints everything again and compares. Change one byte of a file and its fingerprint is
   completely different.
3. **`fim update`** accepts the current state as the new trusted baseline, after you've reviewed the changes.
4. **`fim watch`** reports changes live, within about a second of them happening.
5. **`--alert`** sends the news to your desktop, Discord, Slack, any webhook, or email.
6. **`--diff`** shows *what* changed inside text files, not just that they changed.
7. **Severity levels** put the emergencies first: a web shell is critical, an edited logo is low.
8. **Public-key signatures** (optional) mean the watched machine can check the baseline but never forge one.
9. **Owner changes and disguised file names** are flagged: a config handed to the web server's user, a hidden
   `.cache.php`, an `invoice.pdf.php`.
10. **Several folders and files in one baseline,** plus ready-made profiles for Linux system files, Windows startup
    locations and WordPress.
11. **JSON lines for Splunk, Elastic and other log platforms,** one line per change, in the Elastic Common Schema.

### The part most tutorials skip: protecting the baseline

An attacker who can change your files can usually change the baseline too, and quietly "approve" their own
changes. So the baseline is **signed with HMAC-SHA256** using a secret key that lives **outside** the watched folder:

| If an attacker... | What happens |
| --- | --- |
| Edits a fingerprint to match their modified file | Signature breaks: **TAMPER WARNING**, exit code 2 |
| Deletes an entry to hide a deleted file | Signature breaks |
| Adds an entry to pre-approve a new file | Signature breaks |
| Adds `*` to the ignore list | Signature breaks |
| Resets a file's modified time (`touch -r`) | Doesn't help: content is always re-hashed |

The tool refuses to put the key inside the watched folder, and creates it readable only by your user account.

### Going further: public-key signatures

The secret key above has one weakness: it lives on the watched machine, so an attacker who fully takes over that
machine can read it and re-sign a baseline that approves their own changes.

With **public-key signatures (Ed25519)** there are two keys. The **private key** signs, and stays on a trusted
machine or a USB stick. The **public key** can only *check* signatures, and goes on the watched machine. Even full
control of the watched machine can't produce a baseline the public key accepts.

| Attack on the watched machine | Result |
| --- | --- |
| Run `fim update` to approve the change | Refused: the machine only has the public key |
| Re-sign with a made-up secret key and relabel the file as HMAC ("algorithm confusion") | TAMPER WARNING: the method comes from the key *you* provide, never from the file |
| Keep the Ed25519 label and forge the signature | TAMPER WARNING |
| Send the admin a malicious update to sign | `fim sign --against` shows exactly what would be approved, e.g. `ADDED shell.php` |

### Other safety choices

- **Symlinks are recorded, never followed,** so a link can't point the scan outside the folder or into a loop
- **Only regular files are read.** Reading a named pipe would hang forever
- **Big files are hashed in 1 MB chunks,** so memory use stays small
- **Risky permission changes are flagged:** setuid, setgid and world-writable

## Try it yourself

### Requirements

- Python 3.10 or newer ([download](https://www.python.org/downloads/)). No other packages needed. Two are optional:
  `watchdog` for instant live watching, and `cryptography` for public-key signatures (`pip install -r requirements.txt`)

### 1. Get the code

```bash
git clone https://github.com/brayarn/file-integrity-monitor.git
cd file-integrity-monitor
```

### 2. Watch a folder

Use a test folder first. On Windows, use `py` instead of `python`; on Mac and Linux, `python3`.

```bash
mkdir demo-site
echo "<h1>Hello</h1>" > demo-site/index.html
python -m fim init demo-site
```

This creates `fim-baseline.json` and a secret key in your user config folder (`~/.config/fim/key` on Mac and Linux,
`%APPDATA%\fim\key` on Windows).

### 3. Change something and check

```bash
echo "<h1>Hacked</h1>" > demo-site/index.html
echo "evil" > demo-site/backdoor.php
python -m fim check
```

### 4. See the tamper protection

Open `fim-baseline.json` in a text editor, change one character of any `sha256` value, save, and run
`python -m fim check` again. You'll get a **TAMPER WARNING** instead of a result.

### 5. Watch live

```bash
pip install watchdog          # optional, for instant detection
python -m fim watch
```

Leave it running and, in another terminal, change files in `demo-site`. Each change appears within about a second:

```text
Watching demo-site using instant change notifications. Press Ctrl+C to stop.
2026-12-28 13:06:12  MODIFIED       config/app.conf  (12 -> 11 bytes)
2026-12-28 13:06:13  ADDED          shell.php  (file)
2026-12-28 13:06:15  PERMISSIONS    run.sh  (0o644 -> 0o4777  [RISKY: now setuid, now writable by anyone])
2026-12-28 13:06:18  RESTORED       config/app.conf  (back to its trusted state)
2026-12-28 13:06:19  TAMPER WARNING baseline.json  (the signature doesn't match... Still watching with the trusted copy)
```

- **Change notifications are only hints.** Every reported change is confirmed by re-hashing the file and comparing
  it with the signed baseline, so an editor's temporary files and renames don't cause false alarms
- **Without watchdog** it re-scans every 2 seconds (`--interval`). No installs needed
- **A full re-scan every 5 minutes** (`--rescan`) catches anything the operating system's notifications missed
- **Each change is reported once.** Putting a file back is reported as RESTORED
- **The baseline is watched too.** If it's edited while the watcher runs, you get a TAMPER WARNING and the watcher
  keeps using the trusted copy it loaded at startup
- `--json` prints one JSON object per line, for other tools

### 6. See what changed inside files

Tell `init` which text files to keep trusted copies of:

```bash
python -m fim init demo-site --force --diff '*.conf' --diff '*.php'
```

Then `check` and `watch` show a diff for those files:

```text
MODIFIED      config/app.conf  (54 -> 51 bytes)
    -debug=false
    -listen=127.0.0.1
    -db_password=[REDACTED]
    +debug=true
    +listen=0.0.0.0
    +db_password=[REDACTED]
MODIFIED      index.php  (20 -> 58 bytes)
    +<?php system($_GET["c"]); ?>\x1b[1A\x1b[2K
```

Keeping copies of files raises security questions, so:

- **Opt-in, small text files only** (up to 256 KB). Binary files are still checked by fingerprint, just without a diff
- **Secrets are redacted:** values next to words like `password`, `secret`, `token` or `api_key` show as
  `[REDACTED]`, so you see that they changed without the diff revealing them
- **Copies are private and checked:** they're stored readable only by you, each named by its own SHA-256, and
  re-hashed before use. If someone edits a copy to make a malicious change look harmless, it's refused
- **Hidden text can't hide:** terminal control codes in a file (an attacker's trick to erase a line from your
  screen) are shown as visible `\x1b...` markers instead of being obeyed
- **Not in alerts by default:** add `--alert-diffs` to include diffs in Discord, Slack or email messages
- `update` replaces the copies with the new trusted versions and deletes the old ones, along with any old secrets in them

The copies live in a folder next to the baseline (`fim-baseline.json.content`). It's git-ignored, but treat it like
the files it copies.

### 7. Get alerts

Add `--alert` to `watch` or `check` (repeat it for several destinations). Secrets such as webhook links and
passwords come from **environment variables**. They're never typed as options, because options end up in your
shell history:

| Destination | What to set |
| --- | --- |
| `--alert desktop` | Nothing. Uses macOS notifications, `notify-send` on Linux, or a Windows balloon |
| `--alert discord` | `FIM_DISCORD_WEBHOOK` (Server Settings → Integrations → Webhooks) |
| `--alert slack` | `FIM_SLACK_WEBHOOK` (an "Incoming Webhook" app) |
| `--alert webhook` | `FIM_WEBHOOK_URL`, for your own tools (posts JSON) |
| `--alert email` | `FIM_SMTP_HOST`, `FIM_EMAIL_FROM`, `FIM_EMAIL_TO`, and if needed `FIM_SMTP_PORT` (default 587), `FIM_SMTP_USER`, `FIM_SMTP_PASSWORD` |

```bash
export FIM_DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."   # Windows PowerShell: $env:FIM_DISCORD_WEBHOOK="..."
python -m fim alert-test --alert discord        # check it reaches you
python -m fim watch --alert discord --alert desktop
```

What you'll receive:

```text
CRITICAL: 2 file changes on web-01
Watched folder: /srv/site
[CRITICAL] PERMISSIONS run.sh (0o644 -> 0o4755  [RISKY: now setuid])
MODIFIED config/app.conf (12 -> 11 bytes)
```

- **No floods:** changes within 10 seconds (`--alert-window`) are grouped into one message, so 300 files
  encrypted by ransomware arrive as one summary, not 300 pings
- **Critical events are sent at once:** tamper warnings and risky permission changes skip the wait
- **Attacker-proof formatting:** file names are attacker-controlled. A file named
  `@everyone [reset password](evil.example).php` arrives as plain text that pings no one
- **Encrypted only:** webhooks must use `https://`, and email is only sent over an encrypted connection
- **A failed alert never stops the monitor.** It retries once, prints a warning and keeps watching

**Scheduled checks instead of watching:** see the next section. `fim schedule` sets them up for you.

### Severity levels

Every change gets a level, and reports list the most severe first:

| Level | Built-in examples |
| --- | --- |
| **Critical** | A new script in an uploads folder (`uploads/shell.php`); a setuid or world-writable change; any change to `authorized_keys`, `.htaccess`, `sudoers`, `.bashrc`; a tampered baseline |
| **High** | New or changed executables and scripts (`.exe`, `.php`, `.sh`...); edited config files (`.conf`, `.yaml`, `.env`...); a file swapped for a symlink; a change of owner or group; a new hidden file |
| **Medium** | Anything else |
| **Low** | Images, fonts, logs, plain text and documents; a file put back (RESTORED) |

Add your own rules when you create the baseline: `LEVEL:KIND:PATTERN`, checked in order before the defaults.
KIND is `added`, `deleted`, `modified`, `permissions`, `owner`, `type` or `any`:

```bash
python -m fim init demo-site --force \
    --severity 'critical:modified:*.conf' \
    --severity 'high:deleted:*.html' \
    --severity 'low:any:cache/'
```

- **Rules are part of the signed baseline.** An attacker can't quietly downgrade "new PHP file" to low to stay
  under your alert threshold: editing them is a TAMPER WARNING, and `fim sign` warns if a proposal changes them
- **Some things can't be lowered:** risky permission changes and tampering are always critical, whatever the rules say
- **Alert only on what matters:** `--alert-min high` sends alerts for high and critical changes only. Critical ones
  are always sent at once, and tamper warnings are always sent

### Watch several folders, or use a profile

One baseline can cover several folders and single files. Wildcards are expanded on every check, so a new user's
`.ssh` folder is picked up and reported as added:

```bash
python -m fim init /srv/site-a /srv/site-b /etc/nginx/nginx.conf -b sites.json
python -m fim init '/home/*/.ssh' /root/.ssh -b ssh-keys.json
```

Only the listed targets are scanned (and watched live). A file *next to* a watched single file isn't reported.
The list is part of the signed baseline, so an attacker can't quietly remove `/etc/cron.d` from it.

**Profiles** pick the targets, the noise to skip and the severity rules for you. They're built around where
attackers hide *persistence*, a way back in that survives a reboot or a password change:

```bash
python -m fim profiles                                           # what each one watches
sudo python -m fim init --profile linux-system -b /var/lib/fim/system.json
python -m fim init --profile windows-startup -b fim-startup.json     # in an Administrator terminal
python -m fim init --profile wordpress /var/www/html -b wp.json
```

| Profile | Critical when... |
| --- | --- |
| `linux-system` | `/etc/ld.so.preload` appears (loads attacker code into every program), cron jobs or systemd services are added, `passwd`/`shadow`/`sudoers`/PAM/`sshd_config` change, or an SSH key is added. Programs in `/usr/bin` changing is high |
| `windows-startup` | Anything appears in a Startup folder, a scheduled task is added, `hosts` changes, or a PowerShell profile changes |
| `wordpress` | `wp-config.php` changes, anything appears in `mu-plugins` (loads on every page and doesn't appear in the normal plugin list), PHP lands in `uploads`, `.htaccess` or a theme's `functions.php` changes. Core files are high; plugins and themes are medium; media uploads are low |

Here's a simulated attack on a real Linux system, caught by `linux-system`:

```text
[CRITICAL] MODIFIED      etc/passwd  (2870 -> 2902 bytes)
    +backdoor:x:0:0::/root:/bin/bash
[CRITICAL] ADDED         etc/cron.d/0update  (file)
[CRITICAL] ADDED         etc/ld.so.preload  (file)
[CRITICAL] ADDED         root/.ssh/authorized_keys  (file  [SUSPICIOUS: inside hidden folder .ssh/])
[HIGH]     MODIFIED      etc/hosts  (81 -> 113 bytes)
    +203.0.113.9 updates.example.com
[HIGH]     MODIFIED      usr/bin/ls  (142312 -> 142313 bytes)
```

Your own `--ignore`, `--severity` and `--diff` are added to the profile's, and your severity rules come first.
Profiles never diff files holding secrets (`shadow`, `wp-config.php`). After a system, WordPress or plugin
update, review the changes and run `fim update`.

**Limits:** run system profiles as root/Administrator, or unreadable files are only recorded as existing. A target
that is itself a link is recorded as a link, not followed (on macOS, `/etc` is a link to `/private/etc`).
Windows Registry Run keys aren't files, so they're out of reach.

### Send changes to Splunk, Elastic or another log platform

`--jsonl FILE` appends one JSON object per line for every change, plus a summary after every check (and a start and
stop line for `watch`). The field names follow the Elastic Common Schema (ECS): Elastic understands them as-is,
and Splunk, Sentinel and Graylog parse them without extra setup.

```bash
python -m fim check --jsonl /var/log/fim/fim.jsonl
python -m fim watch --jsonl /var/log/fim/fim.jsonl
python -m fim schedule --every 1h --jsonl /var/log/fim/fim.jsonl --install
python -m fim watch --jsonl -        # to stdout (for containers and journald); the rest goes to stderr
```

One change looks like this (shortened):

```json
{"@timestamp":"2027-01-02T01:32:03.300Z","event":{"action":"modified","category":["file"],"type":["change"],
 "severity":73,"module":"fim"},"file":{"path":"/srv/site/app.conf","hash":{"sha256":"1a2099..."},"size":10,
 "mode":"0644","uid":"0"},"fim":{"severity":"high","previous":{"hash":{"sha256":"c45cf3..."},"size":11}},
 "host":{"name":"web1"},"message":"[HIGH] modified app.conf (11 -> 10 bytes)"}
```

- `event.severity` uses the 0–100 scale of Elastic's detection rules: 21 low, 47 medium, 73 high, 99 critical
- `file.hash.sha256` is the new content's fingerprint, ready to look up in threat intelligence;
  `fim.previous` is the trusted state
- Tamper warnings and monitor gaps are `event.kind: "alert"`. Each check ends with a `check-completed` record, so
  your log platform can alert if those stop arriving: a second heartbeat, on your side

**Elastic (Filebeat):**

```yaml
filebeat.inputs:
  - type: filestream
    id: fim
    paths: [/var/log/fim/fim.jsonl]
    parsers:
      - ndjson:
          target: ""
          add_error_key: true
```

**Splunk (Universal Forwarder),** `inputs.conf` and `props.conf`:

```ini
[monitor:///var/log/fim/fim.jsonl]
sourcetype = fim
index = security

[fim]
INDEXED_EXTRACTIONS = json
TIMESTAMP_FIELDS = @timestamp
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3N%Z
```

Then search for the serious ones, in Elastic with `event.module:fim and event.severity >= 73`, or in Splunk with
`sourcetype=fim event.severity>=73`.

**Security:**
- **No forged log lines.** File names are chosen by attackers, and in a plain-text log a name containing a newline
  plus a fake entry ("all clear") would forge its own line. Here every control character and all non-ASCII is
  escaped, so one change is always exactly one line. The tests try exactly that attack
- **Append-only, readable only by you, and never through a link:** a symlink planted at the log path, pointing at
  a system file, is refused rather than written through
- **No file contents:** diffs stay out of the log (use `--html` for those), so your log platform never holds secrets
  from watched files
- **Rotation-safe:** the file is reopened for every write, so `logrotate` can move it away at any time
- **The log doesn't report itself** if it's kept inside a watched folder

### Big folders: parallel hashing and a progress bar

Every file is fully hashed on every check. There's deliberately no "skip it if the size and timestamp look the
same" shortcut, because an attacker can reset a timestamp with one command (`touch -r`). The speed comes from
hashing several big files at once instead:

| 1.1 GB: 400 big files + 20,000 small ones, on a 2-core machine | Time |
| --- | --- |
| One at a time (`--jobs 1`) | 3.2 s |
| In parallel (default) | 1.7 s |

More cores help more, up to the speed of the disk. Small files are hashed by the main thread meanwhile: for them a
thread costs more than the hashing (I measured parallel small files at 4× *slower* before splitting the work).
Use `--jobs 1` on an old spinning disk, where reading several files at once makes it seek back and forth.

In an interactive terminal, scans that take more than half a second show a progress bar on stderr:

```text
Scanning  58% [#############...........] 242/20,400 files, 577.0 MB, 336.4 MB/s  about 1 s left
```

It's measured by bytes, so a few huge files don't wreck the estimate. It never appears in pipes, cron logs or
`--json` output, never shows file names, and `--no-progress` turns it off.

### Owner changes and disguised names

Attackers don't only edit files. They also change who owns them, and they name new files so a person looking at a
listing misses them. On Linux and macOS each file's owner and group are recorded:

```text
[CRITICAL] OWNER         run.sh  (owner alice (1001) -> root (0)  [RISKY: a setuid file now runs as root (0)])
[HIGH]     OWNER         config/app.conf  (owner root (0) -> www-data (33))
```

The second line is a classic: once the config belongs to the web server's user, a hacked website can rewrite it.

New files are also checked for names built to fool a human:

| Trick | Example | Level |
| --- | --- | --- |
| Hidden file (`ls` doesn't show it) | `uploads/.cache.php` | critical if it can run as code, otherwise high |
| Double extension | `invoice.pdf.php` looks like a PDF, runs as PHP | critical, can't be lowered |
| Direction-changing Unicode | `report\u202efdp.exe` is *displayed* as `reportexe.pdf` | critical, can't be lowered |
| Invisible characters | `a\u200bdmin.html` looks identical to `admin.html` | high |
| Trailing dot or space | `shell.php.` is opened as `shell.php` on Windows | high |
| Control characters | a name containing terminal escape codes | high |

**The output can't be fooled either:** every name is printed with escape codes and direction tricks shown as text
(`\x1b`, `\u202e`), never obeyed, in the terminal, alerts and HTML report alike. Without that, a file named with
terminal escape codes could erase its own line from your screen.

Some hidden files are normal (`.htaccess`, `.well-known/`), so their level can be lowered with a rule such as
`--severity 'low:added:.well-known/'`. Disguises can't be lowered: there's no innocent reason for one.

**Upgrading from an older version:** older baselines have no owners recorded. `fim check` shows a tip, and
`fim update` offers to record them. Check them first (`ls -l`), because recording them trusts the current owners.
Windows has no simple owner equivalent, so owners aren't tracked there.

### HTML report

Add `--html` to any check to get a single page you can open in a browser, print, or attach to a ticket: a summary
by severity, every change (most severe first) and the diffs.

```bash
python -m fim check --html report.html
```

File names are chosen by whoever creates the files, so the report treats them as hostile. A file called
`<script>steal()</script>.php` shows up as text, never as code:

- **Everything is escaped,** file names, details and diffs alike
- **No scripts at all,** and a Content Security Policy that blocks them anyway, as a second layer. I checked this
  layer on its own in a browser, with escaping switched off: it blocked every injected script
- **Nothing is loaded from the internet** (no fonts, no CDNs): it works offline, and opening it tells no one anything
- **Readable only by you,** because it can contain file names and diffs. Secret values stay `[REDACTED]`
- **It doesn't report itself:** saving it inside the watched folder doesn't make it show up as a new file
- **If the baseline was tampered with,** the report says so in place of a comparison

### Scheduled checks

Instead of keeping `fim watch` running, have `check --alert` run on a schedule. It only sends something when files
changed or the baseline was tampered with.

Alert secrets go in an **env file that only you can read**. Never put them in the schedule itself: crontabs and
scheduled tasks are easy to read, copy and back up.

```bash
cat > fim.env <<'END'
FIM_DISCORD_WEBHOOK=https://discord.com/api/webhooks/...
END
chmod 600 fim.env                      # the tool refuses an env file other users can read

python -m fim schedule --every 1h --alert discord --env-file fim.env             # shows what it would install
python -m fim schedule --every 1h --alert discord --env-file fim.env --install   # installs it
python -m fim schedule --remove --install                                        # removes it
```

It uses **cron** on Linux and macOS and **Task Scheduler** on Windows:

- **Shown first:** nothing is installed without `--install`
- **Your other cron jobs are kept:** only this tool's own marked line is added or replaced
- **Works the way cron runs:** absolute paths, the exact Python you're using, and a fixed working folder. Every
  path is quoted, so a folder name containing spaces or shell characters can't break the job or inject a command
- **Fails now, not at 3 a.m.:** missing alert settings, or ones that only exist in your terminal, are caught when
  you set it up
- **Timestamped log:** each run's output is appended to `fim-check.log` next to the baseline
- The time within the hour is picked from the baseline's path, so many machines don't all run at :00

### Know when the monitor stops (heartbeat)

An attacker doesn't have to fool the checks. They can just delete the cron job or kill `fim watch`, and a monitor
that isn't running can't warn anyone. So the warning has to come from outside:

**1. Check-ins (a "dead man's switch").** Create a free check at a service such as
[healthchecks.io](https://healthchecks.io) with the same period as your schedule. Each run checks in, and if the
check-ins stop, *the service* emails or messages you. A run that hits a tamper warning or an error checks in as a
failure, so you hear about that at once.

```bash
echo 'FIM_HEARTBEAT_URL=https://hc-ping.com/your-check-id' >> fim.env    # a secret: anyone with it can fake check-ins
chmod 600 fim.env

python -m fim alert-test --heartbeat --env-file fim.env                       # the check should turn green
python -m fim schedule --every 1h --alert discord --heartbeat --env-file fim.env --install
python -m fim watch --heartbeat --env-file fim.env                            # checks in after every full re-scan (5 min)
```

Check-ins carry counts only (for example "ok, 120 files checked, 1 change (1 critical)"), never file names,
because they go to a third party. Other services work too: set `FIM_HEARTBEAT_FAIL_URL` if theirs doesn't use
the `.../fail` convention.

**2. Gap detection.** Scheduled checks also note when they ran (`--expect-every`, added for you by `fim schedule`).
If the previous check was much longer ago than the schedule says, you get a **MONITOR GAP** (always high severity)
in the output, the alerts and the HTML report:

```text
[HIGH]     MONITOR GAP   the previous check was 7h ago, but checks should run every 1h: the monitor wasn't running in between
```

That catches a crashed job, a machine that didn't come back after a reboot, or someone switching the monitor off
for a while. Deleting the record to hide a gap is reported too.

**What this can't do:** an attacker with full control of the machine can read the check-in URL and fake
check-ins. Doing that means noticing the heartbeat and imitating it, which is far harder than killing a
process, and the gap detection and the outside service together catch the common case: a monitor that quietly stopped.

### 8. Use public-key signatures (optional)

```bash
pip install cryptography
```

**On a trusted machine** (your laptop, or one that's offline), create the key pair:

```bash
python -m fim keygen --public fim-signing.pub
```

The private key goes into your user config folder, readable only by you. Set `FIM_SIGNING_PASSPHRASE` before
running `keygen` to also encrypt it with a passphrase. Copy **only** `fim-signing.pub` to the watched machine.

**Option A: plug the private key in when needed** (USB stick):

```bash
python -m fim init demo-site --sign-with /media/usb/signing.key          # on the watched machine
python -m fim check --verify-with fim-signing.pub                         # day to day: public key only
python -m fim update --sign-with /media/usb/signing.key                   # approve changes
```

**Option B: the private key never touches the watched machine:**

```bash
# on the watched machine: write an UNSIGNED proposal (it approves nothing)
python -m fim update --verify-with fim-signing.pub --propose update.json
# copy update.json to the trusted machine, then review and sign it there:
python -m fim sign update.json --sign-with ~/.config/fim/signing.key --against fim-baseline.json -o fim-baseline.json
# copy the signed fim-baseline.json back to the watched machine
```

`sign` shows exactly what you're approving, and warns if the proposal widens the ignore list or changes the
watched folder. Treat a proposal as untrusted: it came from the machine you're protecting. (`init --propose` works
the same way for the first baseline.)

Set `FIM_PUBLIC_KEY_FILE` so you don't have to type `--verify-with` every time.

### 9. Accept real changes

```bash
python -m fim update          # shows the changes and asks you to type 'yes'
```

### Options

| Command or option | What it does |
| --- | --- |
| `init FOLDER --ignore '*.log' --ignore 'cache/'` | Skip files or folders that change all the time |
| `init TARGET TARGET...` | Watch several folders and files in one baseline (wildcards allowed) |
| `init --profile NAME`, `profiles` | Use a ready-made profile; list them |
| `check --json`, `watch --json` | Machine-readable output |
| `watch --poll --interval 5` | Re-scan every 5 seconds instead of using change notifications |
| `init --severity LEVEL:KIND:PATTERN` | Your own severity rule (repeatable; checked before the defaults) |
| `--alert-min LEVEL` | Only alert at or above `low`, `medium`, `high` or `critical` |
| `init --diff PATTERN` | Keep trusted copies of matching text files, to show what changed (repeatable) |
| `--alert WHERE`, `--alert-window N` | Send alerts; group those within N seconds (default 10) |
| `--alert-diffs` | Include diffs in alerts (off by default) |
| `keygen` | Create an Ed25519 key pair |
| `--sign-with KEY`, `--verify-with PUB` | Sign with a private key; check with a public key |
| `init/update --propose FILE`, `sign FILE --against BASELINE -o OUT` | Approve changes without the private key ever touching the watched machine |
| `alert-test --alert WHERE` | Send a test alert |
| `schedule --every 15m/2h/1d [--install] [--remove]` | Run `check` automatically (cron or Task Scheduler) |
| `--env-file FILE` | Load settings such as webhook links from a file only you can read |
| `check --html FILE` | Also write an HTML report |
| `--heartbeat` | Check in with a monitoring service at `$FIM_HEARTBEAT_URL` (`check`, `watch`, `schedule`, `alert-test`) |
| `check --expect-every 1h` | Report a MONITOR GAP if the previous check was much longer ago |
| `check --stamp` | Start the output with the date and time |
| `--jsonl FILE` | Append JSON lines for Splunk/Elastic (`check`, `watch`, `schedule`; `-` for stdout) |
| `--jobs N`, `--no-progress` | Hash N files at once (1 to 64); hide the progress bar |
| `-b FILE` | Use a baseline somewhere other than `./fim-baseline.json` |
| `--key FILE`, or `FIM_KEY_FILE` | Use a key somewhere other than your user config folder |

**Exit codes:** `0` nothing changed, `1` changes found, `2` error or tamper warning. That makes it easy to use in
scripts and scheduled jobs.

### Run the tests

```bash
pip install -r requirements-dev.txt
python -m pytest -v
```

Every push runs the tests on Python 3.10–3.14 across Linux, Windows and macOS, plus an end-to-end demo that
tampers with a baseline and expects the warning, and a run without `watchdog` to prove the fallback works.

## Project structure

```text
file-integrity-monitor/
├── fim/
│   ├── scanner.py     # walk a folder, fingerprint files safely
│   ├── baseline.py    # signed baseline: HMAC key, save, verify
│   ├── compare.py     # what changed, and which permission changes are risky
│   ├── watch.py       # live watching: OS events or polling, re-verified against the baseline
│   ├── alerts.py      # desktop, Discord, Slack, webhook and email alerts, batched and escaped
│   ├── content.py     # trusted copies and diffs: verified, redacted, cleaned
│   ├── pubkey.py      # Ed25519 keys: sign on a trusted machine, verify on the watched one
│   ├── schedule.py    # cron / Task Scheduler setup, env files with permission checks
│   ├── severity.py    # critical / high / medium / low: defaults and your signed rules
│   ├── report.py      # the HTML report, with every file name escaped
│   ├── heartbeat.py   # check-ins with an outside service, and gap detection
│   ├── names.py       # hidden files, double extensions and other disguised names
│   ├── profiles.py    # linux-system, windows-startup and wordpress
│   ├── progress.py    # the progress bar (terminal only)
│   ├── siem.py        # JSON lines in the Elastic Common Schema
│   └── cli.py         # init / check / update
├── tests/
│   ├── test_fim.py    # every change type, every tamper attempt
│   ├── test_watch.py  # live watching, including real OS change events
│   ├── test_alerts.py # batching, escaping malicious names, https and email encryption
│   ├── test_content.py # diffs: redaction, tampered copies, hidden escape codes
│   ├── test_pubkey.py # public-key signing, forgery and algorithm-confusion attacks
│   ├── test_schedule.py # schedules: quoting, command injection, keeping other cron jobs
│   ├── test_severity.py # levels, rule order, and attempts to downgrade them
│   ├── test_report.py   # HTML report content, and XSS attempts through file names
│   ├── test_heartbeat.py # check-ins, gaps, a deleted record, and URLs kept secret
│   ├── test_names.py    # owner changes, disguised names, and escape codes in output
│   ├── test_targets.py  # several targets, wildcards, signed target lists, profiles
│   ├── test_speed.py    # parallel = serial, same-size-and-time edits, the progress bar
│   └── test_siem.py     # ECS fields, forged-line attempts, planted links, rotation
└── docs/BUILD_LOG.md  # step-by-step build notes
```

## Limitations and next steps

- With the default secret key, an attacker who fully controls the machine can read the key and re-sign the
  baseline. Public-key signatures close that gap. An attacker can still stop the monitor from running: use
  `--heartbeat` so an outside service notices

## Responsible use

Only monitor folders and machines you own or are allowed to manage.

## License

MIT
