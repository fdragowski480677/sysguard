"""Command-line interface for sysguard."""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import sys

from . import allowlist as _allowlist
from . import baseline as _baseline
from .allowlist import DEFAULT_ALLOWLIST_PATH
from .baseline import DEFAULT_BASELINE_PATH, DiffResult, diff_findings
from .detectors import ALL_DETECTORS
from .engine import ScanResult, run_scan
from .findings import Severity

_COLORS = {
    "HIGH": "\033[1;31m",    # bold red
    "MEDIUM": "\033[0;33m",  # yellow
    "LOW": "\033[0;36m",     # cyan
    "INFO": "\033[0;37m",    # grey
    "NEW": "\033[1;35m",     # bold magenta
    "RESOLVED": "\033[0;32m",  # green
}
_RESET = "\033[0m"


def _c(text: str, key: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{_COLORS.get(key, '')}{text}{_RESET}"


def _fmt_time(ts: float) -> str:
    if not ts:
        return "unknown time"
    return _dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sysguard",
        description="Read-only scanner for keyloggers and other local threats.",
    )
    p.add_argument(
        "-d", "--detector", action="append", choices=list(ALL_DETECTORS),
        help="Run only this detector (repeatable). Default: all.",
    )
    p.add_argument(
        "--min-severity", choices=[s.label for s in Severity], default="INFO",
        help="Hide findings below this severity (default: INFO).",
    )
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colours.")
    p.add_argument("--list", action="store_true", help="List available detectors and exit.")

    g = p.add_argument_group("baseline / diff")
    g.add_argument(
        "--save-baseline", nargs="?", const=DEFAULT_BASELINE_PATH, metavar="FILE",
        help="Run a scan and save it as a baseline snapshot "
             f"(default file: {DEFAULT_BASELINE_PATH}).",
    )
    g.add_argument(
        "--baseline", metavar="FILE",
        help="Run a scan and report what changed versus this baseline file "
             "(new / resolved / severity-changed findings).",
    )

    a = p.add_argument_group("hash allowlist")
    a.add_argument(
        "--allow", metavar="FILE",
        help="Record FILE's SHA-256 as trusted, then exit. Findings about a file "
             "with that exact content are lowered to INFO (never hidden).",
    )
    a.add_argument("--note", default="", help="Why you trust it (stored with --allow).")
    a.add_argument(
        "--allowlist", metavar="FILE",
        help=f"Allowlist file to read/write (default: {DEFAULT_ALLOWLIST_PATH}).",
    )
    a.add_argument(
        "--no-allowlist", action="store_true",
        help="Ignore the allowlist, to see every finding at full severity.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list:
        print("Available detectors:")
        for name in ALL_DETECTORS:
            print(f"  {name}")
        return 0

    allow_path = args.allowlist or DEFAULT_ALLOWLIST_PATH

    if args.allow is not None:
        try:
            digest = _allowlist.add_file(args.allow, allow_path, args.note)
        except (OSError, ValueError) as exc:
            print(f"Could not allowlist {args.allow}: {exc}", file=sys.stderr)
            return 1
        print(f"Allowlisted {args.allow}")
        print(f"  sha256 {digest}")
        print(f"  recorded in {allow_path}")
        return 0

    allow = {}
    if not args.no_allowlist:
        if args.allowlist and not os.path.exists(args.allowlist):
            print(f"Allowlist {args.allowlist} does not exist "
                  "(create it with --allow FILE).", file=sys.stderr)
            return 1
        try:
            allow = _allowlist.load_allowlist(allow_path)
        except (OSError, ValueError) as exc:
            print(f"Could not read allowlist {allow_path}: {exc}", file=sys.stderr)
            return 1

    use_color = sys.stdout.isatty() and not args.no_color
    min_sev = Severity[args.min_severity]
    result = run_scan(args.detector, allowlist=allow)

    # --- save-baseline mode -------------------------------------------------
    if args.save_baseline is not None:
        path = args.save_baseline
        try:
            _baseline.save_baseline(result, path)
        except OSError as exc:
            print(f"Could not write baseline to {path}: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps({"saved_baseline": path, **result.to_dict()}, indent=2))
        else:
            counts = result.counts()
            print(f"Baseline saved to {path}")
            print(f"  {len(result.findings)} finding(s) recorded — "
                  f"HIGH {counts['HIGH']}, MEDIUM {counts['MEDIUM']}, "
                  f"LOW {counts['LOW']}, INFO {counts['INFO']}")
            print("  Compare a future scan with:  "
                  f"sysguard --baseline {path}")
        return 0

    # --- diff mode ----------------------------------------------------------
    if args.baseline is not None:
        try:
            base = _baseline.load_baseline(args.baseline)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Could not read baseline {args.baseline}: {exc}", file=sys.stderr)
            return 1
        diff = diff_findings(
            result.sorted_findings(), base, ran_as_root=result.ran_as_root
        )
        if args.json:
            print(json.dumps(diff.to_dict(), indent=2))
        else:
            _print_diff(diff, min_sev, use_color, args.baseline)
        return 2 if diff.has_new_actionable() else 0

    # --- normal scan mode ---------------------------------------------------
    findings = [f for f in result.sorted_findings() if f.severity >= min_sev]
    if args.json:
        data = result.to_dict()
        data["findings"] = [f.to_dict() for f in findings]
        print(json.dumps(data, indent=2))
        return 2 if _has_actionable(result) else 0

    _print_scan(result, findings, use_color)
    return 2 if _has_actionable(result) else 0


def _print_scan(result: ScanResult, findings, use_color: bool) -> None:
    print("=" * 70)
    print("  sysguard — local threat scan")
    print("=" * 70)
    if not result.ran_as_root:
        print("  NOTE: running without root. Some processes, sockets and files")
        print("        owned by other users are invisible. Re-run with sudo for")
        print("        full coverage.")
    print(f"  Scanned in {result.duration:.2f}s — {len(result.findings)} finding(s)")
    if result.allowlisted:
        print(f"  {result.allowlisted} finding(s) lowered to INFO by your hash allowlist")
    counts = result.counts()
    summary = "  ".join(
        _c(f"{sev}: {counts[sev]}", sev, use_color) for sev in ("HIGH", "MEDIUM", "LOW", "INFO")
    )
    print("  " + summary)
    print("-" * 70)

    if not findings:
        print("  No findings at or above the chosen severity. (Not a clean bill of")
        print("  health — only that these specific checks found nothing.)")
    for f in findings:
        tag = _c(f"[{f.severity.label}]", f.severity.label, use_color)
        print(f"\n{tag} {f.title}  ({f.category})")
        print(f"    {f.detail}")
        if f.severity >= Severity.LOW and f.evidence.get("sha256"):
            print(f"    sha256: {f.evidence['sha256']}")
        if f.remediation:
            print(f"    -> {f.remediation}")

    if result.errors:
        print("\n" + "-" * 70)
        print(f"  {len(result.errors)} detector(s) errored (see --json for tracebacks):")
        for name, _ in result.errors:
            print(f"    - {name}")


def _print_diff(diff: DiffResult, min_sev: Severity, use_color: bool, path: str) -> None:
    new = [f for f in diff.new if f.severity >= min_sev]
    changed = [(old, f) for old, f in diff.changed if f.severity >= min_sev]
    resolved = [
        d for d in diff.resolved
        if Severity[d.get("severity", "INFO")] >= min_sev
    ]

    print("=" * 70)
    print("  sysguard — changes since baseline")
    print("=" * 70)
    print(f"  Baseline: {path}")
    print(f"  Taken at: {_fmt_time(diff.baseline_created_at)}")
    print(f"  NEW: {len(diff.new)}   RESOLVED: {len(diff.resolved)}   "
          f"CHANGED: {len(diff.changed)}   unchanged: {len(diff.unchanged)}")
    if diff.privilege_mismatch:
        print("  Note: only one of the two scans ran as root. They see different")
        print("  things, so expect differences that are not real changes.")
    print("-" * 70)

    if not (new or changed or resolved):
        print("  Nothing changed at or above the chosen severity since the baseline.")

    if new:
        print(f"\n{_c('NEW findings (appeared since baseline):', 'NEW', use_color)}")
        for f in new:
            tag = _c(f"[{f.severity.label}]", f.severity.label, use_color)
            print(f"  {_c('+', 'NEW', use_color)} {tag} {f.title}  ({f.category})")
            print(f"      {f.detail}")
            if f.remediation:
                print(f"      -> {f.remediation}")

    if changed:
        print("\nCHANGED severity:")
        for old, f in changed:
            print(f"  ~ {old} -> {_c(f.severity.label, f.severity.label, use_color)}"
                  f"  {f.title}  ({f.category})")

    if resolved:
        print(f"\n{_c('RESOLVED (in baseline, gone now):', 'RESOLVED', use_color)}")
        for d in resolved:
            print(f"  {_c('-', 'RESOLVED', use_color)} [{d.get('severity')}] "
                  f"{d.get('title')}  ({d.get('category')})")


def _has_actionable(result) -> bool:
    return any(f.severity >= Severity.MEDIUM for f in result.findings)


if __name__ == "__main__":
    raise SystemExit(main())
