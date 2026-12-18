# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mark O Malley and MarkShield contributors
"""Polling-based real-time folder monitor for the MarkShield prototype.

Production real-time protection requires signed operating-system drivers or
endpoint-security extensions so files can be checked before execution. This
monitor scans new and changed files shortly after they appear.
"""
from __future__ import annotations

import time
from pathlib import Path
from scanner import scan_file

class RealtimeMonitor:
    def __init__(self, folder: str | Path, callback=None, interval_seconds: int = 5):
        self.folder = Path(folder)
        self.callback = callback or (lambda finding: print(f"[{finding.severity}] {finding.path}: {'; '.join(finding.reasons)}"))
        self.interval_seconds = interval_seconds
        self.seen = self._snapshot()

    def _snapshot(self):
        state = {}
        for path in self.folder.rglob("*"):
            if path.is_file() and not path.is_symlink():
                try:
                    stat = path.stat()
                    state[str(path)] = (stat.st_size, stat.st_mtime_ns)
                except OSError:
                    pass
        return state

    def check_once(self):
        current = self._snapshot()
        findings = []
        for path, state in current.items():
            if self.seen.get(path) != state:
                finding = scan_file(path)
                if finding:
                    findings.append(finding)
                    self.callback(finding)
        self.seen = current
        return findings

    def run(self):
        print(f"MarkShield real-time folder monitor active: {self.folder}")
        print("Press Ctrl+C to stop.")
        while True:
            self.check_once()
            time.sleep(self.interval_seconds)
