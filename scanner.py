# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mark O Malley and MarkShield contributors
"""MarkShield file scanner.

This prototype uses transparent heuristics and can call ClamAV when it is
installed. It is not a replacement for a mature, independently tested
antivirus engine.
"""
from __future__ import annotations

import hashlib
import math
import os
import shutil
import subprocess
import zipfile
from dataclasses import dataclass, asdict
from pathlib import Path

EICAR_MARKER = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
DOUBLE_EXTENSIONS = {
    ".pdf.exe", ".doc.exe", ".docx.exe", ".xls.exe", ".xlsx.exe",
    ".jpg.exe", ".png.exe", ".txt.exe", ".zip.exe", ".pdf.scr",
}
EXECUTABLE_EXTENSIONS = {".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".msi", ".dll"}
SCRIPT_MARKERS = [
    b"powershell -enc", b"invoke-expression", b"downloadstring",
    b"frombase64string", b"wscript.shell", b"createobject(",
    b"certutil -decode", b"bitsadmin /transfer",
]
MAX_READ_BYTES = 8 * 1024 * 1024

try:
    from definitions import is_known_bad
except Exception:  # pragma: no cover
    def is_known_bad(path):
        return False

@dataclass
class Finding:
    path: str
    score: int
    severity: str
    reasons: list[str]

    def to_dict(self):
        return asdict(self)

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts if c)

def clamav_scan(path: Path) -> str | None:
    """Return ClamAV output if clamscan is installed, otherwise None."""
    executable = shutil.which("clamscan")
    if not executable:
        return None
    try:
        result = subprocess.run(
            [executable, "--no-summary", "--infected", str(path)],
            capture_output=True, text=True, timeout=120, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = (result.stdout + result.stderr).strip()
    return output or None

def scan_file(path: str | Path, use_clamav: bool = True) -> Finding | None:
    file_path = Path(path)
    if not file_path.is_file() or file_path.is_symlink():
        return None

    reasons: list[str] = []
    score = 0
    lower_name = file_path.name.lower()
    suffix = file_path.suffix.lower()

    for ending in DOUBLE_EXTENSIONS:
        if lower_name.endswith(ending):
            score += 70
            reasons.append(f"Deceptive double extension ({ending})")
            break

    try:
        with file_path.open("rb") as handle:
            data = handle.read(MAX_READ_BYTES)
    except OSError as exc:
        return Finding(str(file_path), 10, "Info", [f"Could not read file: {exc}"])

    try:
        if is_known_bad(file_path):
            score += 100
            reasons.append("Known-bad SHA-256 hash in local definitions")
    except OSError:
        pass

    if EICAR_MARKER in data:
        score += 100
        reasons.append("EICAR antivirus test signature")

    lower_data = data.lower()
    marker_hits = [marker.decode(errors="ignore") for marker in SCRIPT_MARKERS if marker in lower_data]
    if marker_hits:
        score += min(60, 25 + 10 * len(marker_hits))
        reasons.append("Suspicious script behaviour markers: " + ", ".join(marker_hits[:4]))

    if suffix in {".docm", ".xlsm", ".pptm"}:
        score += 35
        reasons.append("Macro-enabled Office document")
    elif suffix in {".docx", ".xlsx", ".pptx"} and zipfile.is_zipfile(file_path):
        try:
            with zipfile.ZipFile(file_path) as archive:
                names = [name.lower() for name in archive.namelist()]
            if any(name.endswith("vbaproject.bin") for name in names):
                score += 60
                reasons.append("Office document contains a VBA macro project")
        except (OSError, zipfile.BadZipFile):
            pass

    if suffix in EXECUTABLE_EXTENSIONS:
        ent = entropy(data)
        if ent >= 7.6 and len(data) > 4096:
            score += 35
            reasons.append(f"Executable/script has very high entropy ({ent:.2f}), consistent with packing or encryption")
        if data[:2] == b"MZ" and suffix not in {".exe", ".dll", ".scr", ".com"}:
            score += 55
            reasons.append("Windows executable content hidden behind a non-executable extension")

    if use_clamav:
        clam_output = clamav_scan(file_path)
        if clam_output and "FOUND" in clam_output:
            score += 100
            reasons.append("ClamAV detection: " + clam_output.splitlines()[0])

    if score <= 0:
        return None
    severity = "Critical" if score >= 90 else "High" if score >= 60 else "Medium" if score >= 35 else "Low"
    return Finding(str(file_path), min(score, 100), severity, reasons)

def scan_path(path: str | Path, recursive: bool = True, use_clamav: bool = True):
    root = Path(path)
    if root.is_file():
        finding = scan_file(root, use_clamav=use_clamav)
        if finding:
            yield finding
        return
    iterator = root.rglob("*") if recursive else root.glob("*")
    for candidate in iterator:
        if candidate.is_file() and not candidate.is_symlink():
            finding = scan_file(candidate, use_clamav=use_clamav)
            if finding:
                yield finding
