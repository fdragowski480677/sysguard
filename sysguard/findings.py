"""Data model for scan results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """How urgent a finding is. Higher value = more serious."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name


@dataclass
class Finding:
    """A single thing the scanner noticed.

    A finding is *not* proof of compromise. It is an observation that a
    human should review, together with an explanation of why it matters
    and what to do about it.
    """

    category: str
    title: str
    severity: Severity
    detail: str
    evidence: dict = field(default_factory=dict)
    remediation: str = ""
    # Stable identity used to match a finding across scans (baseline/diff).
    # Most titles are already a stable identifier; detectors whose title is
    # not unique (e.g. the same title for different LD_PRELOAD values) set an
    # explicit key so two distinct findings don't collapse into one.
    key: str = ""

    def fingerprint(self) -> str:
        """A stable identity for this finding, independent of volatile data
        like PIDs or counts, used to diff one scan against another."""
        return self.key or f"{self.category}|{self.title}"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.label
        data["fingerprint"] = self.fingerprint()
        return data
