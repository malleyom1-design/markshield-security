# Contributing to MarkShield

MarkShield is open-source software under the MIT License.

## Ground rules

- Never commit real malware samples. Use harmless test files such as EICAR or synthetic fixtures.
- Never commit passwords, API keys, signing certificates, private keys, or user data.
- Security-sensitive changes need tests and a clear explanation of the threat they address.
- Do not claim detection rates or “military grade” protection without reproducible independent testing.
- Keep the scanner safe by default: scanning must not execute suspicious files.
- Firewall and quarantine changes must be reversible and require explicit user action.

## Development

```bash
python -m py_compile markshield.py scanner.py definitions.py realtime.py firewall.py firewall_plan.py quarantine.py ransomware_guard.py
python -m pytest
python markshield.py --scan /path/to/test-folder --no-clamav
```

## Pull requests

Explain what changed, why it is safer or more useful, and how you tested it.
Small, focused changes are easier to review than large rewrites.
