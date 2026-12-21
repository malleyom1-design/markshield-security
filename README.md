# MarkShield Security — open-source prototype

## Download

**[Download MarkShield.exe (latest release)](https://github.com/malleyom1-design/markshield-security/releases/latest)** - no Python needed. The EXE is unsigned, so Windows SmartScreen may warn on first run. This is a prototype: keep Microsoft Defender or another mature antivirus enabled.

MarkShield is a working desktop security prototype for Windows, macOS and Linux.
It provides:

- User-run scans of a file or folder
- Antivirus test-signature detection
- Suspicious double-extension, hidden-executable, macro-document and script-behaviour checks
- Optional ClamAV scanning when `clamscan` is installed
- Quarantine and restore
- Operating-system firewall status and a strict firewall policy design
- Ransomware canary files and mass-change alerts

## Important safety note

This is **not yet a complete, top-rated internet security package** and must not
be sold or advertised as one. Keep Microsoft Defender or another mature,
independently tested antivirus enabled.

A real consumer security suite also needs:

1. A licensed or properly integrated malware engine with continuously updated signatures
2. Real-time file-system protection using signed operating-system drivers/extensions
3. Cloud reputation, behaviour monitoring and exploit protection
4. A signed privileged helper for firewall rule changes
5. Secure automatic updates and code signing
6. Independent testing by organisations such as AV-TEST or AV-Comparatives
7. Privacy, support, refund and incident-response processes

## Run it

You need Python 3.11 or newer.

```bash
python markshield.py
```

Command-line scan:

```bash
python markshield.py --scan "C:\Users\YourName\Downloads"
python markshield.py --scan ~/Downloads
```

Firewall status:

```bash
python markshield.py --firewall-status
```

## Optional ClamAV engine

Install ClamAV separately and make sure `clamscan` is on your PATH. MarkShield
will call it during scans and include any detection in the result. ClamAV's
licence obligations must be reviewed before commercial distribution.

## Tests

```bash
python -m pytest
```

## Product roadmap

### Version 0.1 — this prototype
Manual scans, heuristics, quarantine, firewall status, ransomware canaries.

### Version 0.2
Scheduled scans, scan history, exclusions, update checks, signed Windows installer,
application allow/block prompts through the operating-system firewall APIs.

### Version 1.0
Licensed malware engine, real-time protection, cloud reputation, behaviour
blocking, protected backups/versioning, independent lab testing and paid support.


## Version 0.2 additions in this build

- Local `definitions.json` known-bad hash list checked during scans
- HTTPS definitions updater (`--update-definitions`)
- Real-time folder monitor that scans new and changed files (`--monitor`)
- Reviewable Windows strict-firewall plan export (`--export-firewall-plan`)

These are prototype implementations. Production auto-updates must be signed,
and production real-time protection must use signed operating-system
drivers/extensions rather than folder polling.


## Open source

MarkShield's source code is released under the **MIT License**. Anyone may use,
copy, modify, distribute, or sell copies of the software, provided the copyright
and licence notice are kept. See `LICENSE`, `CONTRIBUTING.md`, and `SECURITY.md`.

Open-sourcing the code does not make third-party malware definitions, threat
intelligence, trademarks, signing certificates, or commercial antivirus engines
open source; those remain subject to their owners' licences. ClamAV, when used,
is a separate program under its own licence.


## Windows EXE

There is no prebuilt `.exe` in the source zip. A Windows executable must be
built on Windows (or a Windows CI runner) and should be code-signed before
public distribution, otherwise Windows SmartScreen will warn users.

On a Windows computer with Python 3.12 installed, double-click
`build-windows.bat`, or run:

```powershell
.\build-windows.ps1
```

The result is `dist\MarkShield.exe`.

If the project is published on GitHub, the included
`.github/workflows/build-windows.yml` workflow builds `MarkShield.exe` on a
Windows runner and uploads it as a downloadable artifact.
