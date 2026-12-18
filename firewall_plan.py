# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mark O Malley and MarkShield contributors
"""Generate a reviewable strict-firewall plan.

The generated script is not run automatically. An administrator should review
it, back up the existing policy, and test it on a non-production machine.
"""

WINDOWS_STRICT_PLAN = r"""# MarkShield strict firewall plan for Windows
# Run only from an elevated PowerShell after reviewing every line.
# 1. Back up the current policy first:
# netsh advfirewall export "C:\MarkShield-firewall-backup.wfw"
#
# 2. Default-deny unsolicited inbound traffic on all profiles:
Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block -Enabled True
#
# 3. Keep outbound allowed by default in this plan. Blocking all outbound
# traffic breaks Windows Update, browsers and most applications unless every
# approved program is allow-listed first by a privileged helper service.
Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow
#
# 4. Log dropped packets for review:
Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogMaxSizeKilobytes 16384
#
# Rollback:
# netsh advfirewall import "C:\MarkShield-firewall-backup.wfw"
"""

def write_windows_plan(path):
    from pathlib import Path
    Path(path).write_text(WINDOWS_STRICT_PLAN, encoding="utf-8")
    return str(path)
