# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mark O Malley and MarkShield contributors
"""MarkShield Security desktop prototype."""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from pathlib import Path

from scanner import scan_path
from quarantine import Quarantine
from firewall import firewall_status, STRICT_POLICY
from ransomware_guard import RansomwareGuard
from definitions import load_definitions, update_definitions
from realtime import RealtimeMonitor
from firewall_plan import write_windows_plan

APP_NAME = "MarkShield Security"
DATA_DIR = Path.home() / ".markshield"

def cli_scan(path: str, use_clamav: bool = True) -> int:
    findings = list(scan_path(path, use_clamav=use_clamav))
    if not findings:
        print("No threats found by MarkShield heuristics" + (" / ClamAV." if use_clamav else "."))
        return 0
    for finding in findings:
        print(f"[{finding.severity} {finding.score}/100] {finding.path}")
        for reason in finding.reasons:
            print(f"  - {reason}")
    return 2

def launch_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    quarantine = Quarantine(DATA_DIR / "quarantine")
    root = tk.Tk()
    root.title(APP_NAME)
    root.geometry("980x680")
    root.minsize(820, 560)

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    header = ttk.Frame(root, padding=18)
    header.pack(fill="x")
    ttk.Label(header, text="🛡  MarkShield Security", font=("Segoe UI", 24, "bold")).pack(anchor="w")
    ttk.Label(
        header,
        text="Antivirus • Anti-malware • Firewall status • Ransomware canary guard",
        font=("Segoe UI", 11),
    ).pack(anchor="w", pady=(4, 0))
    ttk.Label(
        header,
        text="Prototype: keep your existing antivirus enabled until MarkShield is independently tested.",
        foreground="#B45309",
    ).pack(anchor="w", pady=(6, 0))

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=18, pady=(0, 18))

    # Scan tab
    scan_tab = ttk.Frame(notebook, padding=16)
    notebook.add(scan_tab, text="Scan")
    scan_path_var = tk.StringVar(value=str(Path.home() / "Downloads"))
    ttk.Label(scan_tab, text="File or folder to scan", font=("Segoe UI", 12, "bold")).pack(anchor="w")
    path_row = ttk.Frame(scan_tab)
    path_row.pack(fill="x", pady=8)
    ttk.Entry(path_row, textvariable=scan_path_var).pack(side="left", fill="x", expand=True)

    def choose_folder():
        selected = filedialog.askdirectory()
        if selected:
            scan_path_var.set(selected)

    def choose_file():
        selected = filedialog.askopenfilename()
        if selected:
            scan_path_var.set(selected)

    ttk.Button(path_row, text="Folder…", command=choose_folder).pack(side="left", padx=(8, 0))
    ttk.Button(path_row, text="File…", command=choose_file).pack(side="left", padx=(8, 0))

    columns = ("severity", "score", "path", "reason")
    results = ttk.Treeview(scan_tab, columns=columns, show="headings", height=14)
    for column, title, width in [
        ("severity", "Severity", 90), ("score", "Score", 60),
        ("path", "File", 360), ("reason", "Reason", 360),
    ]:
        results.heading(column, text=column.title())
        results.column(column, width=width, stretch=True)
    results.pack(fill="both", expand=True, pady=10)
    scan_status = tk.StringVar(value="Ready.")
    ttk.Label(scan_tab, textvariable=scan_status).pack(anchor="w")

    def run_scan():
        target = scan_path_var.get().strip()
        if not target or not Path(target).exists():
            messagebox.showerror(APP_NAME, "Choose an existing file or folder first.")
            return
        results.delete(*results.get_children())
        scan_status.set("Scanning…")

        def worker():
            findings = list(scan_path(target))
            def show():
                for finding in findings:
                    results.insert("", "end", values=(
                        finding.severity, finding.score, finding.path, "; ".join(finding.reasons)
                    ))
                scan_status.set(
                    f"Finished. {len(findings)} suspicious file(s) found."
                    if findings else "Finished. No threats found by the prototype checks."
                )
            root.after(0, show)
        threading.Thread(target=worker, daemon=True).start()

    def quarantine_selected():
        selected = results.selection()
        if not selected:
            messagebox.showinfo(APP_NAME, "Select a suspicious file first.")
            return
        values = results.item(selected[0], "values")
        path, reason = values[2], values[3]
        if not messagebox.askyesno(APP_NAME, f"Move this file to quarantine?\n\n{path}"):
            return
        try:
            quarantine.add(path, reason)
            results.delete(selected[0])
            scan_status.set("File moved to quarantine.")
            refresh_quarantine()
        except OSError as exc:
            messagebox.showerror(APP_NAME, str(exc))

    button_row = ttk.Frame(scan_tab)
    button_row.pack(fill="x", pady=(10, 0))
    ttk.Button(button_row, text="Start scan", command=run_scan).pack(side="left")
    ttk.Button(button_row, text="Quarantine selected", command=quarantine_selected).pack(side="left", padx=8)

    # Firewall tab
    firewall_tab = ttk.Frame(notebook, padding=16)
    notebook.add(firewall_tab, text="Firewall")
    ttk.Label(firewall_tab, text="Strict, user-friendly firewall", font=("Segoe UI", 14, "bold")).pack(anchor="w")
    firewall_text = tk.Text(firewall_tab, wrap="word", height=24)
    firewall_text.pack(fill="both", expand=True, pady=10)
    firewall_text.insert("1.0", STRICT_POLICY + "\nCurrent operating-system firewall status:\n\n" + firewall_status())
    firewall_text.configure(state="disabled")
    ttk.Label(
        firewall_tab,
        text="Rule changes are disabled in this prototype. A production version needs a signed administrator helper.",
        foreground="#B45309",
    ).pack(anchor="w")

    # Ransomware tab
    ransom_tab = ttk.Frame(notebook, padding=16)
    notebook.add(ransom_tab, text="Ransomware Guard")
    ttk.Label(ransom_tab, text="Protect a folder with canary files", font=("Segoe UI", 14, "bold")).pack(anchor="w")
    ttk.Label(
        ransom_tab,
        text="MarkShield places a canary file in the selected folder and checks for tampering or mass file changes.",
        wraplength=820,
    ).pack(anchor="w", pady=8)
    guard_path = tk.StringVar(value=str(Path.home() / "Documents"))
    guard_row = ttk.Frame(ransom_tab)
    guard_row.pack(fill="x", pady=8)
    ttk.Entry(guard_row, textvariable=guard_path).pack(side="left", fill="x", expand=True)
    ttk.Button(
        guard_row, text="Folder…",
        command=lambda: guard_path.set(filedialog.askdirectory() or guard_path.get()),
    ).pack(side="left", padx=(8, 0))
    guard_status = tk.StringVar(value="Guard not started.")
    ttk.Label(ransom_tab, textvariable=guard_status, wraplength=820).pack(anchor="w", pady=10)
    guard_holder = {}

    def start_guard():
        try:
            guard_holder["guard"] = RansomwareGuard(guard_path.get())
            guard_status.set(f"Guard active for {guard_path.get()}. Checking every 10 seconds.")
            def worker():
                while True:
                    alerts = guard_holder["guard"].check()
                    if alerts:
                        root.after(0, lambda: messagebox.showwarning(
                            APP_NAME, "Possible ransomware activity:\n\n" + "\n".join(alerts)
                        ))
                        return
                    threading.Event().wait(10)
            threading.Thread(target=worker, daemon=True).start()
        except OSError as exc:
            messagebox.showerror(APP_NAME, str(exc))

    ttk.Button(ransom_tab, text="Start ransomware guard", command=start_guard).pack(anchor="w")

    # Quarantine tab
    quarantine_tab = ttk.Frame(notebook, padding=16)
    notebook.add(quarantine_tab, text="Quarantine")
    q_columns = ("path", "reason", "date")
    q_results = ttk.Treeview(quarantine_tab, columns=q_columns, show="headings", height=16)
    for column, width in [("path", 420), ("reason", 320), ("date", 180)]:
        q_results.heading(column, text=column.title())
        q_results.column(column, width=width, stretch=True)
    q_results.pack(fill="both", expand=True)

    def refresh_quarantine():
        q_results.delete(*q_results.get_children())
        for item in quarantine.list_items():
            q_results.insert("", "end", iid=item["id"], values=(
                item["original_path"], item["reason"], item["quarantined_at"]
            ))

    def restore_selected():
        selected = q_results.selection()
        if not selected:
            return
        try:
            quarantine.restore(selected[0])
            refresh_quarantine()
        except (OSError, KeyError) as exc:
            messagebox.showerror(APP_NAME, str(exc))

    ttk.Button(quarantine_tab, text="Restore selected", command=restore_selected).pack(anchor="w", pady=10)
    refresh_quarantine()
    root.mainloop()

def main(argv=None):
    parser = argparse.ArgumentParser(description=APP_NAME)
    parser.add_argument("--scan", metavar="PATH", help="Scan a file or folder from the command line")
    parser.add_argument("--no-clamav", action="store_true", help="Do not call ClamAV even if installed")
    parser.add_argument("--firewall-status", action="store_true", help="Show operating-system firewall status")
    parser.add_argument("--monitor", metavar="FOLDER", help="Monitor a folder and scan new or changed files")
    parser.add_argument("--definitions-version", action="store_true", help="Show local definitions version")
    parser.add_argument("--update-definitions", metavar="HTTPS_URL", help="Download a definitions JSON file over HTTPS")
    parser.add_argument("--export-firewall-plan", metavar="PATH", help="Write a reviewable Windows strict-firewall PowerShell plan")
    args = parser.parse_args(argv)
    if args.scan:
        return cli_scan(args.scan, use_clamav=not args.no_clamav)
    if args.firewall_status:
        print(firewall_status())
        return 0
    if args.definitions_version:
        data = load_definitions()
        print(f"Definitions version: {data.get('version', 'unknown')}")
        print(f"Known-bad hashes: {len(data.get('known_bad_sha256', []))}")
        return 0
    if args.update_definitions:
        data = update_definitions(args.update_definitions)
        print(f"Updated definitions to version {data.get('version', 'unknown')}.")
        return 0
    if args.export_firewall_plan:
        print(f"Wrote firewall plan to {write_windows_plan(args.export_firewall_plan)}")
        return 0
    if args.monitor:
        try:
            RealtimeMonitor(args.monitor).run()
        except KeyboardInterrupt:
            print("Monitor stopped.")
        return 0
    launch_gui()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
