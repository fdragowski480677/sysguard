"""Kernel-module check: simple loadable-kernel-module (LKM) rootkit signals.

A kernel rootkit can see and hide everything a userland scanner relies on, so
this check is deliberately modest: it looks for the few *inconsistencies* that
sloppy or common LKM rootkits leave behind, using only read-only files.

* **Hidden module** - a loadable module that ``/sys/module`` knows about but
  ``/proc/modules`` (what ``lsmod`` prints) does not. Unlinking itself from the
  module list is the classic trick, and it often forgets sysfs.
* **Foreign module** - a loaded module that is not part of the installed
  module tree (``modules.dep``): it was loaded from some other file with
  ``insmod``/``modprobe -f``, which is how hand-built modules usually arrive.
* **Taint flags** - unsigned (E), out-of-tree (O), proprietary (P) or
  force-loaded (F) modules. Often legitimate (GPU drivers, VirtualBox), so
  these are only a LOW note, except a forced load, which deserves a look.
* **Boot-time module lists** - ``/etc/modules`` and ``modules-load.d``: how a
  module is made to come back after a reboot.

A *clean result proves nothing* about a kernel-level compromise: a competent
rootkit hides from all of these. See the README's limitations.

Everything is read-only. Paths are module constants so tests can point them at
a temporary directory.
"""

from __future__ import annotations

import glob
import hashlib
import os
import re

from .findings import Finding, Severity

PROC_MODULES = "/proc/modules"
SYS_MODULE_DIR = "/sys/module"
PROC_TAINTED = "/proc/sys/kernel/tainted"
BOOT_MODULE_FILES = ("/etc/modules",)
BOOT_MODULE_GLOBS = (
    "/etc/modules-load.d/*.conf",
    "/usr/lib/modules-load.d/*.conf",
    "/run/modules-load.d/*.conf",
)


def modules_dep_path() -> str:
    """Where the installed module tree's dependency list lives."""
    try:
        release = os.uname().release
    except AttributeError:  # pragma: no cover - non-POSIX
        release = ""
    return f"/lib/modules/{release}/modules.dep"


# Taint flag letters as /proc/modules prints them, with what they mean.
_TAINT_MEANING = {
    "P": "proprietary (non-GPL) licence",
    "F": "force-loaded despite a version mismatch",
    "O": "built outside the kernel source tree",
    "E": "not signed with a trusted key",
    "C": "staging driver",
    "K": "live-patched",
    "X": "auxiliary taint",
}

# Kernel-wide taint bits worth naming (bit number -> letter, meaning).
_TAINT_BITS = {
    0: ("P", "a proprietary module was loaded"),
    1: ("F", "a module was force-loaded"),
    3: ("R", "a module was force-unloaded"),
    12: ("O", "an out-of-tree module was loaded"),
    13: ("E", "an unsigned module was loaded"),
}
# Bits that bear on module trust (the rest - oops, warnings, lockups - say
# nothing about security, so they do not raise the severity).
_SECURITY_BITS = {0, 1, 3, 12, 13}


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def _norm(name: str) -> str:
    """Module names use ``-`` and ``_`` interchangeably."""
    return name.strip().replace("-", "_")


def _read(path: str) -> str:
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def read_proc_modules() -> dict[str, str]:
    """``{module name: taint flags}`` from /proc/modules (flags may be '')."""
    modules: dict[str, str] = {}
    for line in _read(PROC_MODULES).splitlines():
        parts = line.split()
        if not parts:
            continue
        flags = ""
        match = re.search(r"\(([A-Za-z]*)\)\s*$", line)
        if match:
            flags = match.group(1)
        modules[_norm(parts[0])] = flags
    return modules


def read_sys_modules() -> set[str]:
    """Loadable modules sysfs knows about.

    Built-in code also appears under /sys/module, but only loadable modules
    have an ``initstate`` file, so that is what separates the two.
    """
    names: set[str] = set()
    try:
        entries = os.listdir(SYS_MODULE_DIR)
    except OSError:
        return names
    for entry in entries:
        if os.path.isfile(os.path.join(SYS_MODULE_DIR, entry, "initstate")):
            names.add(_norm(entry))
    return names


def read_modules_dep() -> set[str] | None:
    """Module names in the installed tree, or None if the list is absent."""
    path = modules_dep_path()
    if not os.path.isfile(path):
        return None
    names: set[str] = set()
    for line in _read(path).splitlines():
        target = line.split(":", 1)[0].strip()
        if not target:
            continue
        base = os.path.basename(target)
        base = re.sub(r"\.ko(\.(gz|xz|zst|bz2))?$", "", base)
        names.add(_norm(base))
    return names


def read_taint() -> int:
    try:
        return int(_read(PROC_TAINTED).strip() or 0)
    except ValueError:
        return 0


def _hidden_modules(listed: dict[str, str]) -> list[str]:
    """Modules present in sysfs but absent from the module list.

    sysfs is read after the list, so a module loaded in between would look
    hidden. Re-reading the list afterwards removes that false alarm.
    """
    in_sysfs = read_sys_modules()
    relisted = read_proc_modules()
    return sorted(in_sysfs - set(listed) - set(relisted))


def detect_kernel_modules() -> list[Finding]:
    findings: list[Finding] = []
    listed = read_proc_modules()

    # 1. Hidden modules - the strongest signal here.
    for name in _hidden_modules(listed):
        findings.append(
            Finding(
                category="kernel-module",
                title=f"Hidden kernel module: {name}",
                severity=Severity.HIGH,
                key=f"kernel-module|hidden|{name}",
                detail=(
                    f"'{name}' is a loaded kernel module according to /sys/module "
                    "but it is missing from /proc/modules, so lsmod will not show "
                    "it. Removing itself from the module list is a standard way "
                    "for a kernel rootkit to hide. Kernel code can see and alter "
                    "everything on the machine."
                ),
                evidence={"module": name, "in_sysfs": True, "in_proc_modules": False},
                remediation=(
                    "Do not trust this machine's own tools any further. Preserve "
                    "evidence (a memory image if you can), then analyse the "
                    "machine from outside, for example by booting trusted media."
                ),
            )
        )

    # 2. Foreign modules - loaded but not part of the installed tree.
    installed = read_modules_dep()
    if installed is not None:
        for name in sorted(listed):
            if name not in installed:
                findings.append(
                    Finding(
                        category="kernel-module",
                        title=f"Kernel module outside the installed tree: {name}",
                        severity=Severity.MEDIUM,
                        key=f"kernel-module|foreign|{name}",
                        detail=(
                            f"'{name}' is loaded but is not listed in modules.dep, "
                            "the index of modules installed for this kernel. It "
                            "was probably loaded from a file somewhere else with "
                            "insmod. Hand-built drivers do this legitimately; so "
                            "do rootkits."
                        ),
                        evidence={"module": name},
                        remediation=(
                            "Find where it came from (dmesg, shell history, "
                            "`modinfo -n`) and check it is something you built or "
                            "installed on purpose."
                        ),
                    )
                )

    # 3. Taint flags on individual modules.
    for name in sorted(listed):
        flags = listed[name]
        if not flags:
            continue
        meaning = [f"{c}: {_TAINT_MEANING[c]}" for c in flags if c in _TAINT_MEANING]
        forced = "F" in flags
        findings.append(
            Finding(
                category="kernel-module",
                title=f"Flagged kernel module: {name} ({flags})",
                severity=Severity.MEDIUM if forced else Severity.LOW,
                key=f"kernel-module|taint|{name}|{flags}",
                detail=(
                    f"Module '{name}' carries kernel taint flags ({flags}): "
                    + ("; ".join(meaning) or "unrecognised flags")
                    + ". This is common for vendor GPU drivers and VirtualBox, and "
                    "is also how an unsigned, hand-built module looks."
                ),
                evidence={"module": name, "flags": flags, "meaning": meaning},
                remediation=(
                    "Confirm it belongs to a driver you installed (e.g. NVIDIA, "
                    "VirtualBox). Secure Boot with module signing makes unsigned "
                    "modules impossible to load by accident."
                ),
            )
        )

    # 4. Kernel-wide taint.
    tainted = read_taint()
    if tainted:
        set_bits = [b for b in range(32) if tainted & (1 << b)]
        named = [f"{_TAINT_BITS[b][0]}: {_TAINT_BITS[b][1]}" for b in set_bits if b in _TAINT_BITS]
        relevant = any(b in _SECURITY_BITS for b in set_bits)
        findings.append(
            Finding(
                category="kernel-module",
                title="Kernel is tainted",
                severity=Severity.LOW if relevant else Severity.INFO,
                key="kernel-module|tainted",
                detail=(
                    f"The kernel taint value is {tainted}"
                    + (f" ({'; '.join(named)})" if named else "")
                    + ". Taint records that something the kernel developers cannot "
                    "vouch for has happened. Most causes are harmless (a vendor "
                    "driver, a recoverable warning)."
                ),
                evidence={"tainted": tainted, "bits": set_bits, "meaning": named},
                remediation="Compare with the modules you know you loaded.",
            )
        )

    # 5. Modules configured to load at boot.
    files = [p for p in BOOT_MODULE_FILES if os.path.isfile(p)]
    for pattern in BOOT_MODULE_GLOBS:
        files += sorted(glob.glob(pattern))
    for path in files:
        names = [
            ln.split()[0]
            for ln in _read(path).splitlines()
            if ln.strip() and not ln.lstrip().startswith(("#", ";"))
        ]
        if not names:
            continue
        foreign = (
            [n for n in names if _norm(n) not in installed] if installed is not None else []
        )
        findings.append(
            Finding(
                category="kernel-module",
                title=f"Modules loaded at boot by {path}",
                severity=Severity.MEDIUM if foreign else Severity.INFO,
                key=f"kernel-module|boot|{path}|{_digest(chr(10).join(names))}",
                detail=(
                    f"{path} makes the kernel load {', '.join(names)} at every boot."
                    + (
                        f" Not in the installed module tree: {', '.join(foreign)}."
                        if foreign else ""
                    )
                    + " This is one way a module survives a reboot."
                ),
                evidence={"path": path, "modules": names, "not_installed": foreign},
                remediation="Make sure you added each entry yourself.",
            )
        )

    return findings
