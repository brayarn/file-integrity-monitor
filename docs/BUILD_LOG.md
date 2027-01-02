# Build log: File Integrity Monitor

Step-by-step notes from building this project, written so you can follow along and build it yourself.

## Step 1: Understand the problem

When attackers get into a server, they change files: a backdoor in the web folder, a tweaked config, a script made
"setuid" so it runs as root. File integrity monitoring catches this by comparing files against a trusted snapshot.

The key building block is a **cryptographic hash** (SHA-256). Change even one byte of a file and its 64-character
fingerprint changes completely, so comparing fingerprints is enough to spot any change.

## Step 2: Scan a folder safely

`fim/scanner.py` walks the folder and records, for each item: its type, SHA-256 hash, size and permission bits.

Four decisions that matter for security:

- **Hash in 1 MB chunks.** A 50 GB log file never fills memory
- **Never follow symlinks.** Record the link and its target instead. Following links lets an attacker point the scan
  at files outside the folder, or create a loop that never ends
- **Only read regular files.** Opening a named pipe (FIFO) to read it would hang the scan forever
- **Always hash the content.** It's tempting to skip files whose size and modified time haven't changed, but an
  attacker can reset the modified time with `touch -r`. A test does exactly that and checks the change is still caught

## Step 3: Compare

`fim/compare.py` sorts every difference into **modified, type changed, permissions, deleted or added**, most
serious first. Permission changes that attackers like are flagged as RISKY: setuid, setgid and world-writable.

## Step 4: Protect the baseline (the important part)

A baseline stored next to the files has an obvious weakness: whoever can change the files can change the baseline,
and "approve" their own changes. So the baseline is **signed**:

- A random 32-byte secret key is created once, **outside** the watched folder, readable only by its owner
  (`0600` permissions, and `O_EXCL` so an existing file is never overwritten)
- The baseline's contents are turned into one exact byte form (sorted JSON), and signed with **HMAC-SHA256**
- On every check, the signature is recomputed and compared with `hmac.compare_digest`, which takes the same time
  however many characters match, so timing can't leak how close a forged signature is

Tests try six different ways to edit the baseline (hide a modification, hide a deletion, pre-approve a file, ignore
everything, change the folder, strip the signature). Every one ends in a **TAMPER WARNING**.

## Step 5: Command line

- `fim init FOLDER`, `fim check`, `fim update`
- Exit codes `0` / `1` / `2` (clean / changes / error or tamper) so scheduled jobs can react
- `update` shows what changed and asks you to type `yes`, so nothing gets approved by accident
- The baseline is written atomically (to a temporary file, then renamed), so a crash never leaves half a baseline

## Step 6: Tests and CI

32 tests, and CI on Python 3.10–3.14 across Linux, Windows and macOS from day one. (Project 1 taught me to support
only Python versions that still get security updates.) The CI also runs an end-to-end demo: create a baseline,
deface a file, expect exit code 1, tamper with the baseline, expect exit code 2.

## v0.1.1: A Windows-only test failure

CI failed on one job only, Windows, in one test:

```
assert files["config/app.conf"].sha256 == hashlib.sha256(b"debug=false\n").hexdigest()
E  - 9844f3630c17...   (expected)
E  + 0b3da35082b5...   (what Windows had on disk)
```

The monitor was right. The test wrote the file with `write_text("debug=false\n")`, and on Windows that silently
becomes `debug=false\r\n`: one extra, invisible byte. The fingerprint of that exact content is `0b3da35082b5…`.

- **Fix:** the tests write exact bytes (`write_bytes`), so every operating system gets identical files
- **New test:** changing only the line ending (`\n` to `\r\n`) must be reported as a modification, because
  the file's bytes really changed

**Lesson:** hashing compares bytes, not what text looks like. Two files can look identical and still differ.
This is also why CI runs on Windows, macOS and Linux: I'd never have seen this on Linux alone.

## Step 7 (v0.2): Live watching

`fim check` only finds changes when someone runs it. `fim watch` reports them within about a second.

**Design:**

- **Operating-system change notifications** (via the optional `watchdog` package) say *which* paths might have
  changed. They're treated as **hints only**: each one is confirmed by re-hashing the file and comparing it with the
  signed baseline. Editors save in odd ways (write a temp file, then rename it over the original), so trusting raw
  events would cause false alarms
- **Debouncing:** events are collected for half a second, so a burst from one save becomes one check
- **Safety-net full re-scan every 5 minutes:** operating systems drop notifications when they're overwhelmed
- **Zero-install fallback:** without watchdog, it re-scans every 2 seconds
- **Report once, then RESTORED:** the watcher remembers what it already reported, so a change isn't repeated on
  every event, and putting a file back is reported too
- **Watching the watcher:** if the baseline file is edited mid-watch, its signature is re-checked. On failure you
  get a TAMPER WARNING, and the watcher keeps using the trusted copy it loaded at startup instead of the edited one

**Tested with a simulated attack**, live: a config change, a dropped web shell, a setuid script, a deleted page,
the config being put back, the baseline being edited, and a file in a brand-new folder. Every step was reported
within about a second, in order.

The decision logic lives in a `Watcher` class with no threads or OS events, so most tests are fast and exact.
One test uses **real** operating-system events, and CI runs it on Linux, Windows and macOS. A separate CI job runs
without watchdog to prove the fallback works. I ran the timing-sensitive tests 10 times in a row and four at once
under load before shipping.

## Step 8 (v0.3): Alerts

A warning nobody sees is useless, so `--alert` sends changes to the desktop, Discord, Slack, any webhook, or email.

**Alerts are an attack surface.** The interesting work was making sure an attacker can't abuse them:

| Risk | Defence |
| --- | --- |
| A file named `@everyone [reset password](evil.example).php` pings the whole channel with a phishing link | Names are escaped per destination; Discord is sent `allowed_mentions: {"parse": []}` so it pings no one |
| Quotes or `$(...)` in a name turn a desktop-notification command into code | Commands are argument lists, never shell strings; text is passed as data (argv on macOS, environment variables on Windows) |
| A line break in a name adds an email header such as `Bcc:` | Line breaks are stripped from the subject; control characters from all names |
| The webhook link leaks (anyone with it can post) | Read from environment variables only, never command-line options or the baseline; `.env` is git-ignored |
| File paths sent across the internet unencrypted | Webhooks require `https://`; email requires STARTTLS or SSL and stops if the server can't encrypt |
| Ransomware changes 10,000 files: 10,000 pings | Changes are grouped into one summary every 10 seconds |
| Alerts delayed by grouping | Critical events (tampering, risky permissions) skip the wait |
| A broken webhook crashes the monitor | Retry once, warn, keep watching |

**Tested live** against a fake Discord server on my machine: a setuid change went out immediately as CRITICAL,
300 files in a new `encrypted/` folder arrived as one message, and the malicious file name arrived as harmless
plain text. The automated tests do the same with a real local HTTP server, and capture email and desktop commands
instead of sending them.

**CI:** each job now has a 15-minute time limit, so a real hang fails fast instead of running for hours.

## Step 9 (v0.4): Show what changed inside a file

"`app.conf` was modified" becomes:

```diff
-listen=127.0.0.1
+listen=0.0.0.0
```

To show a diff you need a copy of the trusted version. Keeping copies creates new risks, so each one got a defence:

| Risk | Defence |
| --- | --- |
| Config files hold passwords, and copies would duplicate them | Opt-in per pattern (`--diff '*.conf'`), small text files only, private folder (`0700`) and files (`0600`), git-ignored |
| A diff shows the password on screen, in logs, in alerts | Values next to `password`, `secret`, `token`, `api_key`... are shown as `[REDACTED]` |
| An attacker edits the stored copy so their change looks harmless | Copies are named by their SHA-256 and re-hashed before use; the signed baseline says which hash is trusted, so a tampered copy is refused |
| An attacker quietly switches diffs off | The `--diff` patterns are part of the signed baseline |
| Terminal escape codes in a file erase the malicious line from your screen | Control characters are shown as visible `\x1b...` markers, not obeyed |
| Diffs leak file contents to Discord or email | Not included in alerts unless you add `--alert-diffs` |
| Old copies keep old secrets forever | `update` deletes copies the new baseline no longer needs |

**Tested** by attacking it: a config change including a new password (shown only as `[REDACTED]`), a backdoor line
followed by escape codes meant to erase it (shown with visible `\x1b[1A\x1b[2K` markers), and an edited trusted copy
(refused). 28 new tests, 98 in total.

## Step 10 (v0.5): Public-key signatures

**The remaining weakness:** the HMAC secret key that signs the baseline must live on the watched machine, because
the same key verifies. An attacker with full control of that machine can read it and re-sign.

**The fix: Ed25519 public-key signatures.** The private key signs and stays on a trusted machine; the public key
only verifies and goes on the watched machine. `fim keygen` creates the pair. The private key is written with
`O_EXCL` and `0600`, and is encrypted if `FIM_SIGNING_PASSPHRASE` is set.

**Approving changes without moving the private key:** the watched machine writes an *unsigned proposal*
(`update --propose`). On the trusted machine, `fim sign --against` verifies the current baseline, shows exactly what
the proposal would approve, warns if it widens the ignore list, and only then signs. The proposal is treated as
untrusted input, because it comes from the machine being protected.

**Algorithm confusion.** If a verifier trusts the `"alg"` written in the file, an attacker can relabel the baseline
"HMAC" and sign it with any secret key they like. (The same bug has broken many web-token libraries.) So the
verification method comes from the key the *admin* provides, and a mismatch is a TAMPER WARNING.

**Tested by attacking it** as someone in full control of the watched machine:

| Attack | Result |
| --- | --- |
| `fim update` to approve a web shell | Refused: only the public key is present |
| Re-sign with an attacker's secret key, relabel as HMAC | TAMPER WARNING (also when the admin is tricked into passing that key with `--key`) |
| Keep the Ed25519 label, forge the signature | TAMPER WARNING |
| Ask the admin to sign a malicious proposal | `sign` shows `ADDED shell.php` before asking |

**A bug I found by attacking it:** `update --propose` first asked "Accept ALL of these changes?" and sat waiting for
an answer. A proposal approves nothing, so it shouldn't ask. Fixed, with a regression test that fails on the old code.

`cryptography` is optional. Without it, everything else still works and the 23 public-key tests are skipped. CI
checks both cases. 121 tests in total.

## v0.5.1: macOS jobs cancelled with no error

The Python 3.14 macOS job kept being cancelled after a while, with no error message. There are two possible causes,
which need different fixes:

1. **GitHub had no free Mac machine.** Its macOS runners are often short of capacity, and a job that waits too long
   is cancelled before any step runs. Not a bug in the code.
2. **A test hung** until the 15-minute job limit killed it, which also leaves no error message.

Changes that make the next failure explain itself:

- `pytest.ini` sets `faulthandler_timeout = 120`: if any single test runs longer than 2 minutes, Python prints what
  every thread is doing. A hang becomes a readable stack trace in the CI log instead of a silent cancel
- The macOS job is marked optional (`continue-on-error`), so GitHub's Mac shortages don't turn the whole run red.
  Linux and Windows remain required

**Lesson:** when a failure leaves no evidence, the first fix is to make it leave evidence next time.

## Step 11 (v0.6): Scheduled checks

`fim schedule --every 1h --alert discord --env-file fim.env --install` sets up a regular `check --alert`, using cron
on Linux and macOS or Task Scheduler on Windows.

| Risk | Defence |
| --- | --- |
| Webhook links or passwords end up in the crontab, which is easy to read, copy and back up | Secrets live in an env file loaded at run time; the tool **refuses** an env file other users can read |
| Secrets set only in your terminal, so the scheduled job silently can't alert | Detected at setup, with an explanation |
| Cron's near-empty PATH and different working folder break the job | Absolute paths, the exact Python in use, an explicit `cd` |
| A folder named `x; touch PWNED; $(…)` injects a command into the schedule | Every part is shell-quoted; on Windows, dangerous characters are refused. A test runs the line with `/bin/sh` and checks nothing ran |
| Installing wipes the user's other cron jobs | Only our own marked line is added or replaced, and nothing is installed without `--install` |
| Misconfigured alerts only fail at 3 a.m. | Alert settings are validated when the schedule is created |

**Tested the way cron runs it:** I ran the generated line with an empty environment, from `/`, with a space in
every path. It found the change, appended a timestamped report to the log, and sent the alert using the webhook
from the private env file. To confirm the injection test is real, I removed the quoting: the test failed.

## Step 12 (v0.7): Severity levels

Not every change matters equally: a new script in an uploads folder is an emergency; an edited logo isn't.

```text
[CRITICAL] PERMISSIONS   run.sh  (0o644 -> 0o4755  [RISKY: now setuid])
[CRITICAL] ADDED         uploads/shell.php  (file)
[HIGH]     MODIFIED      config/app.conf  (12 -> 11 bytes)
[HIGH]     DELETED       index.html  (file)          <- raised by a custom rule
[MEDIUM]   ADDED         about.html  (file)
[LOW]      MODIFIED      images/logo.png  (4 -> 4 bytes)
```

- **Built-in defaults** encode what attackers actually do. *Critical:* scripts dropped in upload folders (the
  classic web-shell drop), setuid or world-writable changes, and edits to the files people use to get in or lock
  others out (`authorized_keys`, `.htaccess`, `sudoers`, shell start-up files). *High:* new executables, config
  edits, files swapped for symlinks
- **Custom rules** (`--severity critical:modified:*.conf`) are checked first, in order
- **Attackers can't downgrade them.** The rules live in the signed baseline, so `["low:any:*"]` is a TAMPER
  WARNING. `fim sign` warns when a proposal changes them. Risky permissions and tampering are always critical,
  whatever the rules say
- **Alert thresholds:** `--alert-min high` cuts the noise, but tamper warnings always get through and critical
  changes skip the batching delay

**The design question:** which levels must never depend on configuration? Anything an attacker would most like to
hide (tampering, privilege escalation) is fixed in code, so a mistaken or malicious rule can't silence it.

## Step 13 (v0.8): HTML report

**What:** `check --html report.html` writes one self-contained page with a severity summary, the changes and their
diffs, ready to open, print or attach to an incident ticket.

**Why it's a security feature, not just formatting:** the report shows file names, and attackers choose file
names. A page that pastes them in as-is turns `<img src=x onerror=...>.php` into code running in the browser of the
person investigating the attack (cross-site scripting, XSS).

**How it's protected:**
- **Escape everything,** attributes included, after neutralising control characters
- **Defence in depth:** the page has no scripts, and its Content Security Policy (`default-src 'none'`) forbids
  them. I tested this layer on its own by switching escaping off: the browser blocked every injected handler
- **No external resources,** so the report works offline and opening it can't leak anything
- **Owner-only, atomic write,** and the report is excluded from the scan so it never reports itself
- **Tamper-aware:** a failed signature check produces a TAMPER WARNING page, not a misleading "all clear"

**Tested in a real browser (headless Chromium):** with hostile file names no alert fired, no element was created
from a file name and no network request was made.

**Post idea:** "The report is part of the attack surface too." Show the hostile file names, then the report
showing them harmlessly as text.

## Step 14 (v0.9): Heartbeat: noticing when the monitor stops

**The problem:** every earlier step assumes the monitor is running. The easiest attack on a monitor isn't
fooling it, it's switching it off: delete the cron line, kill the process. Nothing on the machine can report its
own death, so the alarm has to live somewhere else.

**What I built:**
- **Check-ins (a dead man's switch):** `--heartbeat` pings a monitoring service such as healthchecks.io after every
  run, or after every full re-scan in `watch`. If the pings stop, the service alerts you. Tamper warnings and errors
  ping `.../fail` so they're reported at once
- **Gap detection:** `--expect-every 1h` records each run and reports a **MONITOR GAP** (fixed at high severity)
  if the previous run was too long ago. `fim schedule` adds it automatically
- **Deleting the record doesn't hide a gap:** a missing record with an old baseline is reported too

**Security choices:**
- **The check-in URL is a secret** (anyone with it can fake check-ins), so it only comes from the environment or a
  private env file. `fim schedule` refuses a URL that only exists in the terminal and never writes it into the job
- **Check-ins contain counts, never file names,** because they go to a third party
- **HTTPS only** (plain http only to this machine)
- **A failed check-in never changes the result** and never stops `watch`: detection carries on, the warning goes
  to stderr, and the service reports the missed check-in
- **A tampered run isn't recorded** as a successful check

**Tested end to end** against a local stand-in for the monitoring service: normal runs, a 7-hour gap, a deleted
record, a tampered baseline (sent to `/fail`), watch-mode check-ins, and the service going down.

**Honest limit:** an attacker with full control can read the URL and fake check-ins. That takes noticing and
imitating the heartbeat, which is much harder than `kill`.

**Post idea:** "How I'd defeat my own monitor: step 1, turn it off." Then show the alert from the outside service.

## Step 15 (v0.10): Owner changes and disguised file names

**What:** file owners and groups are now part of the signed baseline (Linux and macOS), and every new file's name
is checked for tricks meant to fool a human reading a listing.

**Why owners:** `chown www-data app.conf` changes no content and no permissions, so earlier versions missed it,
but it hands the file to the web server, so a hacked site can rewrite it. And a setuid program whose owner becomes
root is a root shell: that's flagged RISKY and is always critical.

**Name tricks detected:** hidden files (critical if they can run as code), double extensions (`invoice.pdf.php`),
direction-changing Unicode (`report\u202efdp.exe` displays as `reportexe.pdf`), invisible characters, trailing
dots or spaces, and control characters. Disguises are critical and no rule can lower them. Hidden files can be
lowered, because `.htaccess` and `.well-known/` are normal.

**A bug I found while building it:** the terminal output printed file names as-is. A file named with terminal
escape codes (`ok\x1b[2K\rnothing-to-see.txt`) erased the start of its own line, so you'd only see a harmless
name. The diffs, alerts and HTML report already escaped names. The plain terminal output didn't, and now it does.

**Upgrade path:** older baselines have no owners recorded, so nothing is compared (no false alarms). `check` shows
a tip, and `update` offers to record the current owners, with a warning to check them first.

**Testing:** owner changes are tested with real `chown` when the tests run as root, and with simulated entries
otherwise (GitHub's runners aren't root). The suite also ran as a normal user.

**Post idea:** "Can you spot the malware?" Show a listing with `invoice.pdf.php` and `reportexe.pdf`, then the
report flagging both.

## Step 16 (v0.11): Several targets per baseline, and profiles

**What:** `fim init /srv/a /srv/b /etc/nginx/nginx.conf` watches several folders and files in one signed
baseline, with wildcards such as `/home/*/.ssh` expanded on every check. Three profiles choose the targets, the
noise to skip and the severity rules: `linux-system`, `windows-startup` and `wordpress`.

**Design choice:** the baseline's root becomes the targets' common parent (often `/`), and file keys stay relative
to it. Rules, diffs, reports and the signature format all work unchanged, and old single-folder baselines are
byte-for-byte the same. Only the targets are scanned, and live watching asks the OS for notifications on the
targets alone, never on all of `/`.

**Security choices:**
- **The target list is signed:** removing `/etc/cron.d` from it to stop it being watched is a TAMPER WARNING, and
  `fim sign` warns if a proposal changes it
- **The key check looks at the targets,** not the root, so a key elsewhere on `/` is fine but a key inside a
  watched folder is still refused
- **Targets that are links are recorded, never followed**
- **Profiles never diff files holding secrets** (`/etc/shadow`, `wp-config.php`)

**Choosing what's critical** meant asking where attackers hide persistence: `/etc/ld.so.preload`, cron, systemd,
PAM, `sudoers`, SSH keys; Startup folders and scheduled tasks; WordPress `mu-plugins`, which load on every page and
don't appear in the normal plugin list. Rule order mattered too: patterns also match file names and `*` crosses
folders, so `wp-*.php` caught every plugin file until the plugin rules moved before the core rules.

**Tested on a real Linux system:** 3,640 files fingerprinted in 7 seconds. A simulated attack (a second root
account, a cron job, `ld.so.preload`, an SSH key, a hosts hijack and a modified `/usr/bin/ls`) was caught in full,
and everything was put back.

**Post idea:** "Where attackers hide on Linux, and how to watch every spot," with the simulated attack as proof.

## Step 17 (v0.12): Faster scans

**The rule I kept:** every file is fully hashed, every time. Many tools skip files whose size and timestamp look
unchanged, but `touch -r` resets a timestamp, so that shortcut is a hiding place. A test edits a byte, restores the
timestamp and checks the change is still caught.

**Where the speed comes from:** Python's SHA-256 releases the interpreter lock, so threads hash in parallel.

**What measuring taught me:** my first version sent every file to the threads. Big files got 2× faster on a 2-core
machine, but 20,000 small files got **4× slower**, because handing a tiny file to a thread costs more than hashing
it. Now only files of 256 KB or more go to the threads, while the main thread does the small ones meanwhile:

| Scan (2 cores) | One at a time | Parallel |
| --- | --- | --- |
| 400 big files (1 GB) | 2.7 s | 1.4 s |
| 20,000 small files | 0.47 s | 0.49 s |
| Both | 3.2 s | 1.7 s |
| Real Linux system profile (3,640 files) | 3.1 s | 1.5 s |

**Progress bar:** stderr only, interactive terminals only, measured by bytes (by file count, the estimate said
"136 s left" for a 3-second scan, because the big files came first), redrawn at most 10 times a second, and it
never shows file names.

**Bonus:** while re-checking the real system baseline, the monitor caught four browser policy files that this
machine's own setup had rewritten in the meantime: a genuine change by something else.

**Post idea:** "I made my scanner 4× slower by making it parallel," and what measuring taught me.

## Step 18 (v0.13): JSON lines for Splunk and Elastic

**What:** `--jsonl FILE` on `check`, `watch` and `schedule` appends one JSON object per change in the Elastic
Common Schema (ECS): `file.path`, `file.hash.sha256`, `event.type`, `event.severity` (Elastic's 0–100 scale),
`host.name`, and the trusted state in `fim.previous`. Every check also logs a summary, and `watch` logs its start
and stop, so the log platform can notice when the monitor goes quiet. The README has Filebeat and Splunk settings.

**Security choices:**
- **Log injection:** a file named `x.txt` + newline + `{"message":"all clear"}` would forge a log line in a
  plain-text log. All control characters and all non-ASCII are escaped, so one change is always one line. The test
  creates exactly that file
- **Symlink attack:** if the monitor runs as root and an attacker plants a link at the log path pointing to a system
  file, a naive append would write into that file. The log is opened with `O_NOFOLLOW`, so the link is refused. Tested
- **Owner-only (0600), append-only,** reopened per write so log rotation works
- **No diffs in the log,** so secrets from watched files never reach the log platform
- **`--jsonl -`** sends records to stdout and moves everything else to stderr, so the stream stays pure JSON

**Post idea:** "Can a file name forge your logs?" Show the malicious name, then the single escaped line it becomes.

## What I learned

- A hash tells you *that* something changed; a signature tells you whether you can trust the record of what it was
- Attackers attack the monitoring too, so design for "what if they edit the baseline?" from the start
- Shortcuts like "skip unchanged timestamps" are exactly what an attacker exploits
- Treat events as hints and verify against a trusted source: it's faster than polling and safer than trusting events
- Every input an attacker controls (here, file names) must be treated as hostile wherever it ends up: a chat message, a command, an email header
- Every feature that stores data (here, copies for diffs) creates something new to protect: decide who can read it, how it's verified, and when it's deleted
- Separate "can check" from "can approve": put only the public key where attackers might be
- Never let data choose how it gets verified
- Automation runs in a different world from your terminal (no PATH, no secrets, a different folder): test it there
- Configuration is attack surface too: protect it like data, and hard-code the alarms that must never be silenced
- Output is attack surface too: anything shown in a browser needs escaping, and a second layer for the day escaping fails
- A monitor can't report its own death: the alarm for "monitoring stopped" has to live somewhere else
- Check every output path for attacker input: three were safe and the fourth, the plain terminal, wasn't
- What to watch is a security decision in itself: start from where attackers persist, not from what's easy to scan
- Measure before believing an optimisation: "parallel" made small files 4× slower until the work was split properly
- Never buy speed with a shortcut an attacker can use: hash faster, don't hash less
- Logs are evidence: escape everything so no input can write its own line, and never write through a link

## Screenshots to capture for the post

- [ ] `fim check` catching a modified file, a deleted file, a new `backdoor.php` and a RISKY permission change
- [ ] The TAMPER WARNING after editing the baseline by hand
- [ ] `fim watch` catching a simulated attack live (a screen recording works best)
- [ ] A Discord alert for a simulated attack, including the harmless-looking malicious file name
- [ ] A diff showing `listen=0.0.0.0` and `db_password=[REDACTED]`, and the visible escape-code markers
- [ ] The algorithm-confusion attack ending in TAMPER WARNING, and `fim sign --against` showing `ADDED shell.php`
- [ ] A `check` report sorted by severity, critical first
- [ ] The HTML report, with a hostile file name shown harmlessly as text
- [ ] A healthchecks.io "down" alert after stopping the scheduled check, and a MONITOR GAP line
- [ ] `ls` showing a harmless-looking listing, then `fim check` flagging the disguised names and the owner change
- [ ] `fim init --profile linux-system` and the simulated persistence attack it caught
- [ ] A change arriving in Elastic or Splunk, and the single escaped line a malicious file name becomes
- [ ] The Actions tab with every job green
