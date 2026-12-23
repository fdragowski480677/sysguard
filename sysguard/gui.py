"""Tkinter GUI for sysguard.

A thin, honest front-end over the same engine the CLI uses. The scan runs
on a background thread so the window stays responsive, and results are
posted back to the Tk main loop via a queue.

Supports two views:
* **Scan** — the findings from a single scan.
* **Diff vs baseline** — what changed since a saved baseline (new / changed /
  resolved findings), the same comparison the CLI's ``--baseline`` offers.
"""

from __future__ import annotations

import json
import os
import queue
import threading
import tkinter as tk
from collections import namedtuple
from tkinter import filedialog, messagebox, ttk

from . import allowlist as _allowlist
from . import baseline as _baseline
from . import procinfo
from .baseline import DEFAULT_BASELINE_PATH, diff_findings
from .detectors import ALL_DETECTORS
from .engine import ScanResult, run_scan
from .findings import Finding, Severity

_SEV_COLOR = {
    "HIGH": "#c0392b",
    "MEDIUM": "#d35400",
    "LOW": "#2980b9",
    "INFO": "#7f8c8d",
}

# Row-status colours for diff view.
_STATUS_COLOR = {
    "NEW": "#c0392b",       # red — appeared since baseline (the signal we care about)
    "CHANGED": "#d35400",   # orange — severity shifted
    "RESOLVED": "#27ae60",  # green — gone now
}

_DISCLAIMER = (
    "sysguard is an educational, read-only scanner. It reports behaviour that "
    "CAN indicate a threat (such as a process reading your keyboard); it does "
    "not prove infection and is not a substitute for maintained anti-malware. "
    "Run it only on computers you own or are authorised to inspect."
)

# A uniform row for the table, built from either a Finding or a baseline dict.
Row = namedtuple("Row", "status severity category title detail remediation evidence")


def _row_from_finding(f: Finding, status: str = "") -> Row:
    return Row(status, f.severity.label, f.category, f.title,
               f.detail, f.remediation, f.evidence)


def _row_from_dict(d: dict, status: str) -> Row:
    return Row(status, d.get("severity", "INFO"), d.get("category", ""),
               d.get("title", ""), d.get("detail", ""),
               d.get("remediation", ""), d.get("evidence", {}))


class App(ttk.Frame):
    def __init__(self, master: tk.Tk) -> None:
        super().__init__(master, padding=10)
        self.master = master
        self.grid(sticky="nsew")
        master.columnconfigure(0, weight=1)
        master.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        self._queue: queue.Queue = queue.Queue()
        self._scanning = False
        self._findings: list[Finding] = []
        self._mode = "scan"               # "scan" or "diff"
        self._pending_baseline: str | None = None
        self._diff = None                 # last DiffResult, when in diff mode
        self._visible: list[Row] = []

        self._build_header()
        self._build_controls()
        self._build_table()
        self._build_detail()
        self._build_statusbar()

        self.after(100, self._drain_queue)

    # -- layout ----------------------------------------------------------
    def _build_header(self) -> None:
        header = ttk.Frame(self)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        header.columnconfigure(0, weight=1)
        ttk.Label(
            header, text="sysguard", font=("TkDefaultFont", 16, "bold")
        ).grid(row=0, column=0, sticky="w")
        ttk.Label(
            header,
            text="Local threat scanner — keyloggers, suspicious processes, "
                 "persistence, network, privilege & library-injection checks",
            foreground="#555",
        ).grid(row=1, column=0, sticky="w")
        disclaimer = ttk.Label(
            header, text=_DISCLAIMER, wraplength=760, foreground="#7f3b00",
            font=("TkDefaultFont", 9, "italic"),
        )
        disclaimer.grid(row=2, column=0, sticky="w", pady=(6, 0))

    def _build_controls(self) -> None:
        bar = ttk.Frame(self)
        bar.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        self.scan_btn = ttk.Button(bar, text="Scan now", command=self.start_scan)
        self.scan_btn.pack(side="left")
        self.diff_btn = ttk.Button(
            bar, text="Diff vs baseline…", command=self.diff_vs_baseline
        )
        self.diff_btn.pack(side="left", padx=(8, 0))
        self.save_base_btn = ttk.Button(
            bar, text="Save baseline…", command=self.save_baseline, state="disabled"
        )
        self.save_base_btn.pack(side="left", padx=(8, 0))
        self.export_btn = ttk.Button(
            bar, text="Export JSON…", command=self.export_json, state="disabled"
        )
        self.export_btn.pack(side="left", padx=(8, 0))

        self.sev_var = tk.StringVar(value="INFO")
        ttk.Label(bar, text="Min severity:").pack(side="left", padx=(16, 4))
        ttk.Combobox(
            bar, textvariable=self.sev_var, width=8, state="readonly",
            values=[s.label for s in Severity],
        ).pack(side="left")
        self.sev_var.trace_add("write", lambda *_: self._refresh_table())

        self.progress = ttk.Progressbar(bar, mode="determinate", length=180)
        self.progress.pack(side="right")

    def _build_table(self) -> None:
        wrap = ttk.Frame(self)
        wrap.grid(row=3, column=0, sticky="nsew")
        wrap.columnconfigure(0, weight=1)
        wrap.rowconfigure(0, weight=1)

        cols = ("status", "severity", "category", "title")
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", height=12)
        self.tree.heading("status", text="Change")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("category", text="Category")
        self.tree.heading("title", text="Finding")
        self.tree.column("status", width=90, anchor="center", stretch=False)
        self.tree.column("severity", width=80, anchor="center", stretch=False)
        self.tree.column("category", width=140, stretch=False)
        self.tree.column("title", width=430)
        self.tree.grid(row=0, column=0, sticky="nsew")

        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=sb.set)

        for sev, color in _SEV_COLOR.items():
            self.tree.tag_configure(sev, foreground=color)
        for status, color in _STATUS_COLOR.items():
            self.tree.tag_configure(status, foreground=color)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

    def _build_detail(self) -> None:
        box = ttk.LabelFrame(self, text="Details", padding=6)
        box.grid(row=4, column=0, sticky="ew", pady=(8, 0))
        box.columnconfigure(0, weight=1)
        self.detail = tk.Text(box, height=8, wrap="word", state="disabled")
        self.detail.grid(row=0, column=0, sticky="ew")
        # Details now include remediation, a file hash and an evidence block,
        # which often run past eight lines.
        detail_sb = ttk.Scrollbar(box, orient="vertical", command=self.detail.yview)
        detail_sb.grid(row=0, column=1, sticky="ns")
        self.detail.configure(yscrollcommand=detail_sb.set)

    def _build_statusbar(self) -> None:
        self.status = ttk.Label(self, text="Ready.", relief="sunken", anchor="w")
        self.status.grid(row=5, column=0, sticky="ew", pady=(8, 0))

    # -- scanning --------------------------------------------------------
    def start_scan(self) -> None:
        """Run a plain scan (clears any diff view)."""
        self._pending_baseline = None
        self._run_scan_async("Scanning… this is read-only and changes nothing.")

    def diff_vs_baseline(self) -> None:
        """Pick a baseline file, then scan and show what changed."""
        if self._scanning:
            return
        path = filedialog.askopenfilename(
            title="Choose a baseline file to compare against",
            filetypes=[("JSON", "*.json"), ("All files", "*.*")],
            initialfile=os.path.basename(DEFAULT_BASELINE_PATH),
            initialdir=os.path.dirname(DEFAULT_BASELINE_PATH) or ".",
        )
        if not path:
            return
        self._pending_baseline = path
        self._run_scan_async(f"Scanning to compare against {os.path.basename(path)}…")

    def _run_scan_async(self, status_msg: str) -> None:
        if self._scanning:
            return
        self._scanning = True
        self.scan_btn.configure(state="disabled", text="Scanning…")
        self.diff_btn.configure(state="disabled")
        self.save_base_btn.configure(state="disabled")
        self.export_btn.configure(state="disabled")
        self.progress.configure(value=0, maximum=len(ALL_DETECTORS))
        self._set_status(status_msg)

        # Same default allowlist as the CLI, so both show the same severities.
        try:
            allow = _allowlist.load_allowlist(_allowlist.DEFAULT_ALLOWLIST_PATH)
        except (OSError, ValueError) as exc:
            messagebox.showerror(
                "Allowlist problem", f"{exc}\n\nScanning without the allowlist."
            )
            allow = {}

        def worker() -> None:
            def progress(name: str, i: int, total: int) -> None:
                self._queue.put(("progress", (name, i, total)))
            try:
                result = run_scan(progress=progress, allowlist=allow)
                self._queue.put(("done", result))
            except Exception as exc:  # noqa: BLE001
                self._queue.put(("error", exc))

        threading.Thread(target=worker, daemon=True).start()

    def _drain_queue(self) -> None:
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                if kind == "progress":
                    name, i, _ = payload
                    self.progress.configure(value=i)
                    self._set_status(f"Running: {name}")
                elif kind == "done":
                    self._on_scan_done(payload)
                elif kind == "error":
                    self._finish_scan_ui()
                    messagebox.showerror("Scan failed", str(payload))
        except queue.Empty:
            pass
        self.after(100, self._drain_queue)

    def _finish_scan_ui(self) -> None:
        self._scanning = False
        self.progress.configure(value=self.progress["maximum"])
        self.scan_btn.configure(state="normal", text="Scan now")
        self.diff_btn.configure(state="normal")

    def _on_scan_done(self, result: ScanResult) -> None:
        self._finish_scan_ui()
        self._result = result
        self._findings = result.sorted_findings()
        self.save_base_btn.configure(state="normal")
        self.export_btn.configure(state="normal")

        if self._pending_baseline is not None:
            self._complete_diff(result, self._pending_baseline)
            self._pending_baseline = None
            return

        # Plain scan view.
        self._mode = "scan"
        self._diff = None
        self._refresh_table()
        counts = result.counts()
        root_note = "" if result.ran_as_root else "  (limited: not root — re-run with sudo)"
        self._set_status(
            f"Scan done in {result.duration:.2f}s — "
            f"HIGH {counts['HIGH']}, MEDIUM {counts['MEDIUM']}, "
            f"LOW {counts['LOW']}, INFO {counts['INFO']}{root_note}"
            + (f" — {result.allowlisted} lowered by your allowlist" if result.allowlisted else "")
        )
        if not result.ran_as_root:
            messagebox.showinfo(
                "Limited visibility",
                "sysguard is not running as root, so processes, sockets and files "
                "owned by other users are invisible to it. For a complete scan, "
                "run it with sudo.",
            )

    def _complete_diff(self, result: ScanResult, path: str) -> None:
        try:
            base = _baseline.load_baseline(path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            messagebox.showerror("Could not read baseline", str(exc))
            # Fall back to showing the scan we just ran.
            self._mode = "scan"
            self._diff = None
            self._refresh_table()
            self._set_status("Baseline could not be read; showing the plain scan.")
            return

        self._diff = diff_findings(
            result.sorted_findings(), base, ran_as_root=result.ran_as_root
        )
        self._mode = "diff"
        self._refresh_table()

        d = self._diff
        msg = (
            f"Diff vs {os.path.basename(path)} "
            f"(baseline {_fmt_time(d.baseline_created_at)}): "
            f"NEW {len(d.new)}, CHANGED {len(d.changed)}, "
            f"RESOLVED {len(d.resolved)}, unchanged {len(d.unchanged)}"
        )
        if d.privilege_mismatch:
            msg += "  — note: only one scan ran as root; some differences aren't real."
        self._set_status(msg)

    # -- table / detail --------------------------------------------------
    def _refresh_table(self) -> None:
        self.tree.delete(*self.tree.get_children())
        min_sev = Severity[self.sev_var.get()]

        if self._mode == "diff" and self._diff is not None:
            rows: list[Row] = []
            rows += [_row_from_finding(f, "NEW") for f in self._diff.new]
            rows += [_row_from_finding(f, "CHANGED") for _, f in self._diff.changed]
            rows += [_row_from_dict(d, "RESOLVED") for d in self._diff.resolved]
            rows = [r for r in rows if Severity[r.severity] >= min_sev]
        else:
            rows = [
                _row_from_finding(f)
                for f in self._findings
                if f.severity >= min_sev
            ]

        self._visible = rows
        for idx, r in enumerate(rows):
            # In diff view colour by change status; in scan view by severity.
            tag = r.status if (self._mode == "diff" and r.status) else r.severity
            self.tree.insert(
                "", "end", iid=str(idx),
                values=(r.status or "—", r.severity, r.category, r.title),
                tags=(tag,),
            )

        if not rows:
            if self._mode == "diff":
                self._placeholder("Nothing changed at or above the chosen severity.")
            else:
                self._placeholder(
                    "No findings at or above the chosen severity. (Not a clean bill "
                    "of health — only that these checks found nothing.)"
                )

    def _placeholder(self, text: str) -> None:
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def _on_select(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        r = self._visible[int(sel[0])]
        text = [r.title, ""]
        if r.status:
            text.append(f"Change: {r.status}")
        text += [f"Severity: {r.severity}", f"Category: {r.category}", "", r.detail]
        if r.remediation:
            text += ["", "What to do:", r.remediation]
        if r.evidence:
            text += ["", "Evidence:", json.dumps(r.evidence, indent=2)]
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", "\n".join(text))
        self.detail.configure(state="disabled")

    # -- baseline / export ----------------------------------------------
    def save_baseline(self) -> None:
        if not getattr(self, "_result", None):
            return
        path = filedialog.asksaveasfilename(
            title="Save baseline",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All files", "*.*")],
            initialfile=os.path.basename(DEFAULT_BASELINE_PATH),
            initialdir=os.path.dirname(DEFAULT_BASELINE_PATH) or ".",
        )
        if not path:
            return
        try:
            _baseline.save_baseline(self._result, path)
        except OSError as exc:
            messagebox.showerror("Save failed", str(exc))
            return
        self._set_status(
            f"Baseline saved to {path} — compare later via 'Diff vs baseline…'."
        )

    def export_json(self) -> None:
        if not getattr(self, "_result", None):
            return
        diff_mode = self._mode == "diff" and self._diff is not None
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All files", "*.*")],
            initialfile="sysguard-diff.json" if diff_mode else "sysguard-report.json",
        )
        if not path:
            return
        payload = self._diff.to_dict() if diff_mode else self._result.to_dict()
        try:
            with open(path, "w") as fh:
                json.dump(payload, fh, indent=2)
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))
            return
        self._set_status(f"{'Diff' if diff_mode else 'Report'} written to {path}")

    def _set_status(self, text: str) -> None:
        self.status.configure(text=text)


def _fmt_time(ts: float) -> str:
    import datetime as _dt
    if not ts:
        return "unknown time"
    return _dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def main() -> int:
    root = tk.Tk()
    root.title("sysguard — local threat scanner")
    root.minsize(820, 660)
    App(root)
    if not procinfo.running_as_root():
        root.after(
            400,
            lambda: messagebox.showwarning(
                "Heads up",
                "Running without root. The scan will still work but cannot see "
                "everything on the system. Re-launch with sudo for full coverage.",
            ),
        )
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
