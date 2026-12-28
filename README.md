# File Integrity Monitor

[![tests](https://github.com/brayarn/file-integrity-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/brayarn/file-integrity-monitor/actions/workflows/tests.yml)

Know when someone changes your files. Take a trusted snapshot of a folder, then check it any time to see exactly
what was **added, modified, deleted or had its permissions changed**.

This is Project 2 of a defensive cybersecurity portfolio. It's a small, readable version of the idea behind
intrusion-detection tools like Tripwire and OSSEC.

```text
$ python -m fim check
MODIFIED      config/app.conf  (12 -> 11 bytes)
PERMISSIONS   run.sh  (0o644 -> 0o4777  [RISKY: now setuid, now writable by anyone])
DELETED       index.html  (file)
ADDED         backdoor.php  (file)

4 changes (1 modified, 1 permissions, 1 deleted, 1 added) in 3 files.
```

## How it works

1. **`fim init`** walks a folder and records a SHA-256 fingerprint, size and permissions for every file. That is
   the *baseline*.
2. **`fim check`** fingerprints everything again and compares. Change one byte of a file and its fingerprint is
   completely different.
3. **`fim update`** accepts the current state as the new trusted baseline, after you've reviewed the changes.
4. **`fim watch`** reports changes live, within about a second of them happening.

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

### Other safety choices

- **Symlinks are recorded, never followed,** so a link can't point the scan outside the folder or into a loop
- **Only regular files are read.** Reading a named pipe would hang forever
- **Big files are hashed in 1 MB chunks,** so memory use stays small
- **Risky permission changes are flagged:** setuid, setgid and world-writable

## Try it yourself

### Requirements

- Python 3.10 or newer ([download](https://www.python.org/downloads/)). No other packages needed; `watchdog` is
  optional, for instant live watching (`pip install -r requirements.txt`)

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

### 6. Accept real changes

```bash
python -m fim update          # shows the changes and asks you to type 'yes'
```

### Options

| Command or option | What it does |
| --- | --- |
| `init FOLDER --ignore '*.log' --ignore 'cache/'` | Skip files or folders that change all the time |
| `check --json`, `watch --json` | Machine-readable output |
| `watch --poll --interval 5` | Re-scan every 5 seconds instead of using change notifications |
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
│   └── cli.py         # init / check / update
├── tests/
│   ├── test_fim.py    # every change type, every tamper attempt
│   └── test_watch.py  # live watching, including real OS change events
└── docs/BUILD_LOG.md  # step-by-step build notes
```

## Limitations and next steps

- Changes are shown in the terminal. Alerts (desktop, Discord, email) come in the next version
- If an attacker gets your **key** too, they can re-sign the baseline. For real protection keep the key, or the
  whole baseline, on a different machine
- One folder per baseline. Use several baselines (`-b`) to watch several folders

## Responsible use

Only monitor folders and machines you own or are allowed to manage.

## License

MIT
