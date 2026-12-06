"""Hash allowlist: tell sysguard that a specific binary is one you trust.

Some findings are real but expected: a custom build of a tool you wrote, a
vendor binary in ``/opt``, a deliberate ``LD_PRELOAD`` library. Instead of
living with a permanent HIGH, you can allowlist the *exact file contents* by
SHA-256. A matching finding is lowered to INFO and says why; it is never hidden.

Two properties matter:

* **The hash is of the file's contents, not its name.** Replace the binary and
  the hash no longer matches, so the finding comes back at full severity.
* **For a running process the hash is of the running image**
  (``/proc/<pid>/exe``), not of whatever now sits at that path. Otherwise
  malware could run from a path, delete itself, and leave an allowlisted file
  there. If the running image cannot be read (another user's process, no root)
  there is no hash and nothing is lowered.

This is a convenience for known-good files, not a security boundary: anything
that can write your allowlist file can already change what you run. Hashes are
computed locally and never sent anywhere; look one up yourself if you want to.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from dataclasses import replace

from .findings import Finding, Severity

ALLOWLIST_VERSION = 1
DEFAULT_ALLOWLIST_PATH = os.path.expanduser("~/.sysguard/allowlist.json")

# Hashing a multi-gigabyte file would stall a scan; nothing we flag is that big.
MAX_HASH_BYTES = 256 * 1024 * 1024
_CHUNK = 1024 * 1024


def _hash_stream(fh) -> str | None:
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = fh.read(_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_HASH_BYTES:
            return None
        digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: str) -> str | None:
    """SHA-256 of a regular file's contents, or None if it cannot be hashed."""
    try:
        with open(path, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            return _hash_stream(fh)
    except OSError:
        return None


def sha256_running_image(pid: int, expected_exe: str) -> str | None:
    """SHA-256 of the program a process is running right now.

    Opening ``/proc/<pid>/exe`` reads the very file the process executes, even
    if it has been deleted or replaced on disk. ``expected_exe`` guards against
    the PID having been reused since the scan: if the link no longer points at
    the program we reported, we do not hash it.
    """
    link = f"/proc/{pid}/exe"
    try:
        target = os.readlink(link)
        if target.endswith(" (deleted)"):
            target = target[: -len(" (deleted)")]
        if expected_exe and target != expected_exe:
            return None
        with open(link, "rb") as fh:
            return _hash_stream(fh)
    except OSError:
        return None


def load_allowlist(path: str) -> dict[str, dict]:
    """``{sha256: entry}`` from ``path``. A missing file is an empty allowlist.

    Raises ValueError for a file that exists but is not a valid allowlist, so
    a typo never silently turns the feature off (or on).
    """
    try:
        with open(path, "r") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON: {exc}") from exc
    entries = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(entries, dict) or data.get("allowlist_version") != ALLOWLIST_VERSION:
        raise ValueError(f"{path} is not a sysguard allowlist (version {ALLOWLIST_VERSION})")
    clean: dict[str, dict] = {}
    for digest, entry in entries.items():
        if isinstance(digest, str) and len(digest) == 64 and isinstance(entry, dict):
            clean[digest.lower()] = entry
    return clean


def save_allowlist(entries: dict[str, dict], path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w") as fh:
        json.dump(
            {"allowlist_version": ALLOWLIST_VERSION, "entries": entries}, fh, indent=2
        )
    os.replace(tmp, path)


def add_file(file_path: str, allowlist_path: str, note: str = "") -> str:
    """Hash ``file_path`` and record it. Returns the digest.

    Raises OSError if the file cannot be hashed (missing, not a regular file,
    unreadable, or too large) - an allowlist entry must be a real hash.
    """
    digest = sha256_file(file_path)
    if digest is None:
        raise OSError(f"cannot hash {file_path} (not a readable regular file under "
                      f"{MAX_HASH_BYTES // (1024 * 1024)} MiB)")
    entries = load_allowlist(allowlist_path)
    entries[digest] = {
        "path": os.path.abspath(file_path),
        "note": note,
        "added_at": time.time(),
    }
    save_allowlist(entries, allowlist_path)
    return digest


def _hash_for(finding: Finding, cache: dict) -> str | None:
    """The hash of the file this finding is about, if it is about one."""
    ev = finding.evidence
    pid = ev.get("pid")
    exe = ev.get("exe")
    if isinstance(pid, int) and isinstance(exe, str) and exe.startswith("/"):
        # A running program: hash what is actually running, never the path.
        key = ("pid", pid, exe)
        if key not in cache:
            cache[key] = sha256_running_image(pid, exe)
        return cache[key]

    path = None
    if finding.category == "privilege" and isinstance(ev.get("path"), str):
        path = ev["path"]                    # a SUID binary
    elif isinstance(ev.get("library"), str):
        path = ev["library"]                 # a preloaded library
    if path and path.startswith("/"):
        key = ("path", path)
        if key not in cache:
            cache[key] = sha256_file(path)
        return cache[key]
    return None


def apply_allowlist(
    findings: list[Finding], allowlist: dict[str, dict]
) -> tuple[list[Finding], int]:
    """Annotate findings with a hash, and lower those that match the allowlist.

    Returns ``(findings, lowered)``. Every finding about a file gets its
    ``sha256`` in the evidence (handy for looking it up); only those whose hash
    is allowlisted change severity. Identities are untouched, so baselines still
    match.
    """
    cache: dict = {}
    out: list[Finding] = []
    lowered = 0
    for f in findings:
        digest = _hash_for(f, cache)
        if digest is None:
            out.append(f)
            continue
        evidence = dict(f.evidence, sha256=digest)
        entry = allowlist.get(digest)
        if entry is None or f.severity == Severity.INFO:
            out.append(replace(f, evidence=evidence))
            continue
        note = entry.get("note") or "no note"
        evidence["allowlisted"] = {
            "note": entry.get("note", ""),
            "original_severity": f.severity.label,
        }
        out.append(
            replace(
                f,
                severity=Severity.INFO,
                evidence=evidence,
                detail=(
                    f"{f.detail} [Lowered from {f.severity.label} to INFO: the file's "
                    f"SHA-256 is on your allowlist ({note}).]"
                ),
            )
        )
        lowered += 1
    return out, lowered
