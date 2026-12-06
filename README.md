# sysguard

[![tests](https://github.com/fdragowski480677/sysguard/actions/workflows/tests.yml/badge.svg)](https://github.com/fdragowski480677/sysguard/actions/workflows/tests.yml)

> A small, **read-only** local threat scanner for Linux — it looks for the
> behaviour a software **keylogger** (and other local threats) leaves behind,
> explains what it found, and tells you what to do about it.
>
> CLI **and** a Tkinter GUI. Pure Python standard library — no third-party
> dependencies.

`sysguard` is a **defensive** security tool. It does **not** capture keystrokes,
spy on anyone, or change your system. It only *observes* and *reports*. Think of
it as a flashlight you shine into the corners where local malware likes to hide.

---

## ⚠️ Read this first — dangers, ethics & the law

Security tools cut both ways, and even a purely defensive one can cause harm if
you misuse it. Please take this section as seriously as the code.

### What sysguard will and will not do

| | |
|---|---|
| ✅ **Reads** `/proc`, `/proc/net`, your crontab, autostart & shell files, and file permissions | ❌ **Never** records keystrokes or any user input |
| ✅ **Reports** suspicious *behaviour* for a human to judge | ❌ **Never** modifies, kills, quarantines or deletes anything |
| ✅ Runs entirely locally; sends **no data anywhere** | ❌ **Never** phones home or uploads your results |
| ✅ Tells you *why* something is flagged and what to check | ❌ Does **not** prove a machine is clean or infected |

### Only scan computers you are allowed to scan

Run `sysguard` **only** on:

- a computer you **own**, or
- a computer you have **explicit, documented authorisation** to inspect
  (e.g. a lab machine your course provides, or a client system under a signed
  engagement).

Scanning a machine you don't control — even "just looking" — can violate
computer-misuse law (e.g. the US CFAA, the UK Computer Misuse Act, Poland's
*Kodeks karny* art. 267) and your institution's acceptable-use policy. **When in
doubt, get written permission first.**

### A detector is not a cure

- `sysguard` is a **teaching / triage** tool, **not** an antivirus or EDR. It
  runs a fixed set of heuristic checks. Malware that is sophisticated, brand-new,
  kernel-level, or simply outside these checks **will not be caught.**
- A **clean result means "these specific checks found nothing"** — nothing more.
- A flagged item is a **lead, not a verdict.** Several checks intentionally report
  benign-but-noteworthy things (a display server reading input devices is normal).
  Investigate before you act.

### Handle findings responsibly

- If you suspect a real compromise: **preserve evidence first** (note the process
  path, command line, hashes, network peers) *before* killing processes or
  deleting files. Destroying evidence can turn a recoverable incident into an
  unsolvable one.
- Treat anything you discover about other users on a shared system as
  **confidential.**

### About the keylogger connection

This project was written for a **university cybersecurity course** to study how
software keyloggers work **so they can be detected**. It contains **no keylogging
code** and is **not** derived from any keylogger project — it is the *defensive
counterpart*: the tool that finds the behaviour a keylogger exhibits (reading raw
`/dev/input` events, persisting across reboots, exfiltrating over the network).
If you want to understand the offensive side, study it **in the abstract and in a
lab you control** — don't deploy keystroke capture on anyone else's machine.

---

## What it checks

| Detector | Looks for | Why it matters |
|---|---|---|
| `input-monitor` | Processes reading raw events from `/dev/input/*` | This is exactly how a software **keylogger** captures keystrokes. Known components (Xorg, the compositor, IME) are recognised and down-ranked. |
| `suspicious-process` | Processes running from `/tmp`, `/dev/shm`, `/var/tmp`, or whose binary was **deleted** while running | Classic malware tradecraft to hide and resist analysis. |
| `network` | Listening ports and established outbound connections, attributed to a process | Backdoors listen; spyware **exfiltrates** captured data outward. |
| `persistence` | User crontab, XDG autostart, systemd **user** services, and suspicious lines in shell startup files | How malware **survives a reboot**. Shell files are scanned for download-and-run and reverse-shell patterns. |
| `privilege-suid` | **SUID-root** binaries that don't belong: unknown names in OS directories, *common* names (`su`, `sudo`, `ping`…) sitting under `/usr/local` or `/opt` (a **PATH masquerade**), and any SUID-root file in `/tmp`, `/dev/shm`, `/var/tmp` or `/run` (searched recursively, bounded) | A planted SUID binary is a textbook **privilege-escalation** backdoor, and a fake `sudo` earlier on your `PATH` is a classic way to hide one. |
| `privilege-path` | **World-writable** directories on your `PATH` | Anyone could drop a trojan binary you'd then run by name. (WSL Windows mounts are detected and down-ranked — see below.) |
| `ld-preload` | `/etc/ld.so.preload`, and `LD_PRELOAD`/`LD_AUDIT` in process environments or persisted in profile files | Dynamic-linker hijacking: force-loads attacker code into other programs. Used by userland rootkits and by **library-based keyloggers** that hook libc input functions. Libraries in temp dirs, relative paths, or missing files are escalated to HIGH. |
| `kernel-module` | Loadable kernel modules that are **hidden** (in `/sys/module` but missing from `/proc/modules`), **outside the installed module tree** (not in `modules.dep`), unsigned / out-of-tree / force-loaded, plus kernel taint and modules set to load at boot | Simple **LKM rootkits** hide from `lsmod` or arrive via `insmod`. A hidden module is HIGH; a foreign one is MEDIUM; taint flags are only a LOW note because GPU drivers and VirtualBox trigger them too. The foreign-module check is skipped where no `modules.dep` exists (stock WSL kernels). **A clean result proves nothing about a competent kernel rootkit** — it hides from all of these. |

Each finding carries a **severity** (`INFO` / `LOW` / `MEDIUM` / `HIGH`), a
plain-language explanation, supporting **evidence**, and a **remediation** hint.

---

## Requirements

- **Linux** (reads the Linux `/proc` filesystem). Also runs under **WSL2**, which
  it detects and adjusts for.
- **Python 3.9+**
- **Tkinter** for the GUI (CPython ships with it; on Debian/Ubuntu install with
  `sudo apt install python3-tk`). The **CLI needs nothing extra.**

No `pip install` of third-party packages is required.

---

## Install / run

Clone and run straight from the source tree — no build step needed:

```bash
git clone https://github.com/fdragowski480677/sysguard.git
cd sysguard

# CLI scan
python3 -m sysguard

# GUI
python3 -m sysguard --gui
```

Or install it as a package (gives you the `sysguard` and `sysguard-gui` commands):

```bash
pip install .
sysguard            # CLI
sysguard-gui        # GUI
```

### Run as root for full coverage

Without root, processes, sockets and files owned by **other users are invisible**
to the scanner, and network connections can't always be attributed to a process.
For a complete scan on a multi-user system:

```bash
sudo python3 -m sysguard
```

`sysguard` tells you (in both CLI and GUI) when it's running without root.

---

## CLI usage

```
python3 -m sysguard [options]

  -d, --detector NAME   Run only this detector (repeatable). Default: all.
      --min-severity S  Hide findings below S (INFO|LOW|MEDIUM|HIGH).
      --json            Machine-readable JSON (good for reports / CI).
      --no-color        Disable ANSI colours.
      --list            List available detectors and exit.
      --save-baseline [FILE]  Scan and save the result as a baseline snapshot.
      --baseline FILE   Scan and report what changed vs this baseline.
```

Examples:

```bash
# Only the keylogger-style and persistence checks, medium severity and up
python3 -m sysguard -d input-monitor -d persistence --min-severity MEDIUM

# JSON report you can attach to your write-up
python3 -m sysguard --json > sysguard-report.json
```

**Exit codes:** `0` = no actionable findings · `2` = at least one `MEDIUM`+
finding to review. (Handy for scripts and CI.)

---

## Baseline / diff mode

A finding that **appears between two scans** is a far stronger signal than one
that was always there. Baseline mode captures a known-good snapshot, then shows
you only what changed on later scans.

```bash
# 1. Capture a baseline when you believe the machine is clean.
#    Default file is ~/.sysguard/baseline.json; pass a path to choose your own.
python3 -m sysguard --save-baseline

# 2. Later, compare a fresh scan against it.
python3 -m sysguard --baseline ~/.sysguard/baseline.json
```

The diff groups changes into:

- **NEW** — findings that appeared since the baseline (the ones to look at first),
- **CHANGED** — a finding whose severity shifted (e.g. escalated to HIGH),
- **RESOLVED** — findings in the baseline that are gone now.

Findings are matched by a **stable identity** (the exact program or file involved),
not by PID — so a process simply restarting with a new PID is *not* reported as
new, while the same port being taken over by a *different* program **is**.

**Exit code in diff mode:** `2` if anything NEW or newly-escalated is `MEDIUM`+,
otherwise `0`. That makes it a one-liner for cron or CI:

```bash
# Nightly check: email the owner only when something new and serious shows up.
python3 -m sysguard --baseline ~/.sysguard/baseline.json --min-severity MEDIUM \
  || mail -s "sysguard: new findings on $(hostname)" you@example.com
```

Baselines are plain JSON (easy to inspect or keep in git). If you scan as root
once and without root another time, the two see different things; the diff notices
the privilege mismatch and says so. A baseline written by an older format version
is refused rather than producing a misleading all-new diff — just save a fresh one.

---

## Hash allowlist

Some findings are real but expected — a tool you built yourself, a vendor binary in
`/opt`, a library you preload on purpose. Instead of living with a permanent HIGH,
trust that **exact file** by its SHA-256:

```bash
# Record a binary you trust (default file: ~/.sysguard/allowlist.json)
python3 -m sysguard --allow /opt/mytool/bin/mytool --note "built from my own source"

# From now on, findings about a file with that exact content drop to INFO
python3 -m sysguard

# See everything at full severity again (e.g. when auditing)
python3 -m sysguard --no-allowlist
```

How it behaves, and why it is safe to rely on:

- **It lowers, never hides.** A matching finding becomes INFO and its text says it
  was lowered and why, so you can always see what you decided to trust.
- **It trusts contents, not names.** Replace the binary and the hash no longer
  matches, so the finding comes back at full severity.
- **For a running process it hashes the running image** (`/proc/<pid>/exe`), not
  whatever now sits at that path. Otherwise a program could delete itself and leave
  an allowlisted file behind to borrow its trust. If the image can't be read (another
  user's process, no root) there is no hash and nothing is lowered.
- **Every finding about a file shows its SHA-256** (in the CLI for LOW and above, and
  in the JSON/GUI evidence), so you can look an unknown binary up yourself. sysguard
  never uploads anything.
- It applies to flagged processes, SUID binaries and libraries named in
  `/etc/ld.so.preload` (not to `LD_PRELOAD` values seen in process environments, or
  to kernel modules, which have no single file to hash). Findings keep their baseline identity, so [baseline diffs](#baseline--diff-mode) still match.

It is a convenience for known-good files, **not a security boundary**: anything that
can write your allowlist file can already change what you run. Review the file like
any other trust list (`--allowlist FILE` picks a different one).

---

## GUI usage

`python3 -m sysguard --gui` opens a window where you can:

- run a scan on a background thread (the UI stays responsive),
- filter by minimum severity,
- click any finding to see its full detail, evidence and remediation,
- **save the current scan as a baseline**, and **diff a fresh scan against a
  baseline** — changes are shown in a *Change* column (NEW / CHANGED / RESOLVED),
- export the scan (or the diff) to JSON.

The scan is read-only; the GUI changes nothing on your system. It honours the same
[hash allowlist](#hash-allowlist) as the CLI and tells you how many findings it lowered.

### Desktop launcher

To start the GUI from your application menu:

```bash
packaging/install-launcher.sh              # installs ~/.local/share/applications/sysguard.desktop
packaging/install-launcher.sh --uninstall  # removes it again
```

It runs `sysguard-gui` if you installed the package, or this source tree otherwise,
so it works straight from a git clone. It only writes to your own applications
directory. The launcher starts sysguard as *you*; for a complete scan run it with
`sudo` as described above. Packagers can use `packaging/sysguard.desktop` directly.

---

## A note on WSL2

Windows drives mounted under WSL (e.g. `/mnt/c`) use DrvFs/9p, which reports mode
`0777` for **every** file regardless of the real Windows permissions. A naive
check would scream that half your `PATH` is world-writable. `sysguard` detects WSL
and **down-ranks those `/mnt/<letter>` findings to `INFO`** with an explanation,
so the signal isn't drowned in false positives.

---

## Development

Tests use only the standard library (`unittest`):

```bash
python3 -m unittest discover -s sysguard/tests -v
```

Project layout:

```
sysguard/
├── findings.py     # Finding dataclass + Severity enum
├── procinfo.py     # read-only /proc + process helpers (incl. WSL awareness)
├── netinfo.py      # parse /proc/net/tcp{,6},udp{,6} with no external tools
├── detectors.py    # the individual checks
├── kmods.py        # the kernel-module detector
├── allowlist.py    # SHA-256 allowlist of trusted binaries
├── baseline.py     # save / diff baselines
├── engine.py       # runs detectors safely, aggregates results
├── cli.py          # command-line interface
├── gui.py          # Tkinter GUI
├── __main__.py     # `python -m sysguard`
└── tests/          # unittest suite
packaging/          # .desktop launcher + installer
.github/workflows/  # CI: tests on Python 3.9 / 3.11 / 3.13
```

**Ideas for extending it** (good next steps for a course project):

- look for libraries *mapped into* running processes from temp directories
  (`/proc/<pid>/maps`), which catches injection that never touches `LD_PRELOAD`,
- check for loaded eBPF programs (an increasingly common way to hook input without a
  kernel module),
- compare file hashes against a known-bad list you supply (offline — nothing is
  uploaded),
- a `--watch` mode that re-scans on an interval and reports only what is new.

---

## Limitations (be honest in your report)

- **Userland, read-only, heuristic.** It cannot reliably see kernel rootkits,
  hardware keyloggers, or anything that actively hides from `/proc`. The
  `kernel-module` check only catches *sloppy* module rootkits (ones that forget
  sysfs, or that arrive via `insmod`); a competent one hides from every check here.
- **Linux-specific.** The checks rely on Linux `/proc` semantics.
- **Not a replacement** for maintained anti-malware/EDR or for good hygiene
  (updates, least privilege, not running untrusted code).

---

## License

[MIT](LICENSE) © 2026 Franciszek Drągowski
