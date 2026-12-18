# SPDX-License-Identifier: MIT
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner import scan_file
from quarantine import Quarantine
from ransomware_guard import RansomwareGuard

def test_eicar_detection(tmp_path):
    sample = tmp_path / "eicar.txt"
    sample.write_bytes(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
    finding = scan_file(sample, use_clamav=False)
    assert finding is not None
    assert finding.severity == "Critical"

def test_double_extension(tmp_path):
    sample = tmp_path / "invoice.pdf.exe"
    sample.write_bytes(b"hello")
    finding = scan_file(sample, use_clamav=False)
    assert finding is not None
    assert finding.score >= 70

def test_clean_file(tmp_path):
    sample = tmp_path / "notes.txt"
    sample.write_text("ordinary notes", encoding="utf-8")
    assert scan_file(sample, use_clamav=False) is None

def test_quarantine_round_trip(tmp_path):
    sample = tmp_path / "bad.exe"
    sample.write_bytes(b"test")
    quarantine = Quarantine(tmp_path / "quarantine")
    record = quarantine.add(sample, "test")
    assert not sample.exists()
    quarantine.restore(record["id"])
    assert sample.exists()

def test_canary_tampering(tmp_path):
    guard = RansomwareGuard(tmp_path)
    guard.canary.write_text("encrypted", encoding="utf-8")
    assert any("Canary" in alert for alert in guard.check())
