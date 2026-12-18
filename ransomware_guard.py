# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mark O Malley and MarkShield contributors
"""Canary-file and mass-change detection for ransomware behaviour."""
from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

CANARY_NAME = ".markshield-canary-do-not-delete.txt"
CANARY_TEXT = "MarkShield ransomware canary. If this file changes unexpectedly, investigate immediately.\n"

def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

class RansomwareGuard:
    def __init__(self, folder: str | Path):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.canary = self.folder / CANARY_NAME
        if not self.canary.exists():
            self.canary.write_text(CANARY_TEXT, encoding="utf-8")
        self.baseline = self.snapshot()

    def snapshot(self):
        state = {}
        for path in self.folder.rglob("*"):
            if path.is_file() and path != self.canary:
                try:
                    stat = path.stat()
                    state[str(path)] = (stat.st_size, stat.st_mtime_ns)
                except OSError:
                    pass
        return state

    def check(self, mass_change_threshold: int = 25):
        alerts = []
        if not self.canary.exists():
            alerts.append("Canary file was deleted")
        elif self.canary.read_text(encoding="utf-8", errors="ignore") != CANARY_TEXT:
            alerts.append("Canary file was modified or encrypted")

        current = self.snapshot()
        changed = [path for path, value in current.items() if self.baseline.get(path) != value]
        deleted = [path for path in self.baseline if path not in current]
        if len(changed) + len(deleted) >= mass_change_threshold:
            alerts.append(
                f"Mass file change detected: {len(changed)} changed/added and {len(deleted)} deleted"
            )
        return alerts

    def monitor(self, interval_seconds: int = 10, callback=None):
        while True:
            alerts = self.check()
            if alerts and callback:
                callback(alerts)
            time.sleep(interval_seconds)
