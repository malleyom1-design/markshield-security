# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mark O Malley and MarkShield contributors
"""Read-only firewall status checks.

Changing firewall rules requires a signed, privileged helper service and
administrator approval. This prototype deliberately does not alter system
firewall settings.
"""
from __future__ import annotations

import platform
import shutil
import subprocess

def _run(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
        return (result.stdout + result.stderr).strip() or f"Command exited with code {result.returncode}."
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"Could not run {' '.join(command)}: {exc}"

def firewall_status() -> str:
    system = platform.system()
    if system == "Windows":
        return _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
    if system == "Linux":
        if shutil.which("ufw"):
            return _run(["ufw", "status", "verbose"])
        if shutil.which("nft"):
            return _run(["nft", "list", "ruleset"])
        return "No supported Linux firewall tool (ufw or nft) was found."
    if system == "Darwin":
        tool = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        return _run([tool, "--getglobalstate"]) + "\n" + _run([tool, "--getstealthmode"])
    return f"Unsupported operating system: {system}"

STRICT_POLICY = """Recommended strict policy (applied only by a future signed admin helper):
1. Default deny inbound connections.
2. Allow outbound connections only for approved applications.
3. Prompt before a new application first connects to the internet.
4. Block unsolicited inbound traffic on public networks.
5. Log blocked connections with application, address, port and time.
6. Provide one-click temporary allow, permanent allow and block actions.
7. Never silently disable the operating system firewall.
"""
