"""Baseline / diff mode.

Save a scan as a *baseline*, then compare a later scan against it to see what
**changed**: findings that newly appeared (the high-signal case), findings that
went away, and findings whose severity shifted. A threat that shows up *between*
two scans is far more interesting than one that was always there.

The baseline is a plain JSON file, so it is easy to inspect, diff with git, or
store alongside a report.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field

from .engine import ScanResult
from .findings import Finding, Severity

# Raise this whenever the meaning of fingerprints changes (2: they name the
# exact program or file): old files would make every finding look new.
BASELINE_VERSION = 2
DEFAULT_BASELINE_PATH = os.path.expanduser("~/.sysguard/baseline.json")


def save_baseline(result: ScanResult, path: str) -> None:
    """Write a scan result to ``path`` as a baseline (atomic replace)."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    data = {
        "baseline_version": BASELINE_VERSION,
        "created_at": time.time(),
        "ran_as_root": result.ran_as_root,
        "findings": [
            {"fingerprint": f.fingerprint(), "finding": f.to_dict()}
            for f in result.sorted_findings()
        ],
    }
    tmp = f"{path}.tmp"
    with open(tmp, "w") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, path)


def load_baseline(path: str) -> dict:
    """Load and validate a baseline file. Raises ValueError if malformed."""
    with open(path, "r") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError(f"{path} is not a valid sysguard baseline file")
    if data.get("baseline_version") != BASELINE_VERSION:
        raise ValueError(
            f"{path} was written by a different version of sysguard; save a new baseline"
        )
    return data


@dataclass
class DiffResult:
    new: list[Finding] = field(default_factory=list)          # appeared since baseline
    resolved: list[dict] = field(default_factory=list)        # gone (baseline finding dicts)
    changed: list[tuple[str, Finding]] = field(default_factory=list)  # (old_severity, finding)
    unchanged: list[Finding] = field(default_factory=list)    # present in both, same severity
    baseline_created_at: float = 0.0
    privilege_mismatch: bool = False  # only one of the two scans ran as root

    def has_new_actionable(self, threshold: Severity = Severity.MEDIUM) -> bool:
        """True if anything new (or newly-escalated) is at/above ``threshold``."""
        if any(f.severity >= threshold for f in self.new):
            return True
        return any(f.severity >= threshold for _, f in self.changed)

    def to_dict(self) -> dict:
        return {
            "baseline_created_at": self.baseline_created_at,
            "privilege_mismatch": self.privilege_mismatch,
            "counts": {
                "new": len(self.new),
                "resolved": len(self.resolved),
                "changed": len(self.changed),
                "unchanged": len(self.unchanged),
            },
            "new": [f.to_dict() for f in self.new],
            "resolved": self.resolved,
            "changed": [
                {"old_severity": old, "finding": f.to_dict()} for old, f in self.changed
            ],
        }


def diff_findings(
    current: list[Finding], baseline: dict, *, ran_as_root: bool | None = None
) -> DiffResult:
    """Compare current findings against a loaded baseline.

    ``ran_as_root`` says how the current scan ran. Without root, the owners of
    other users' sockets and processes are hidden, so scans made with different
    privileges do not match well; the result then says so.
    """
    base_by_fp: dict[str, dict] = {}
    for entry in baseline.get("findings", []):
        fp = entry.get("fingerprint")
        finding = entry.get("finding", {})
        if fp:
            base_by_fp[fp] = finding

    result = DiffResult(baseline_created_at=baseline.get("created_at", 0.0))
    if ran_as_root is not None:
        result.privilege_mismatch = ran_as_root != bool(baseline.get("ran_as_root"))
    current_fps = set()

    for f in current:
        fp = f.fingerprint()
        current_fps.add(fp)
        if fp not in base_by_fp:
            result.new.append(f)
        else:
            old_sev = base_by_fp[fp].get("severity", "")
            if old_sev != f.severity.label:
                result.changed.append((old_sev, f))
            else:
                result.unchanged.append(f)

    for fp, finding in base_by_fp.items():
        if fp not in current_fps:
            result.resolved.append(finding)

    # Most-severe first within each bucket.
    result.new.sort(key=lambda f: (-int(f.severity), f.category, f.title))
    result.changed.sort(key=lambda pair: (-int(pair[1].severity), pair[1].title))
    return result
