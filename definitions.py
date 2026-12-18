# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mark O Malley and MarkShield contributors
"""Local threat definitions and update support for MarkShield."""
from __future__ import annotations

import hashlib
import json
import urllib.request
from pathlib import Path

DEFAULT_DEFINITIONS = Path(__file__).with_name("definitions.json")

def load_definitions(path: str | Path = DEFAULT_DEFINITIONS):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"version": "none", "known_bad_sha256": []}
    hashes = data.get("known_bad_sha256", [])
    data["known_bad_sha256"] = [str(item).lower() for item in hashes if isinstance(item, str)]
    return data

def update_definitions(url: str, destination: str | Path = DEFAULT_DEFINITIONS):
    """Download definitions JSON from an HTTPS URL and validate its basic shape.

    Production updates must also be cryptographically signed by the publisher.
    A checksum hosted beside the file is not a substitute for a signature.
    """
    if not url.lower().startswith("https://"):
        raise ValueError("Definitions updates must use HTTPS")
    request = urllib.request.Request(url, headers={"User-Agent": "MarkShield/0.2"})
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = response.read(5 * 1024 * 1024)
    data = json.loads(payload.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("known_bad_sha256", []), list):
        raise ValueError("Invalid definitions file")
    Path(destination).write_bytes(payload)
    return data

def is_known_bad(path: str | Path, definitions=None):
    definitions = definitions or load_definitions()
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().lower() in set(definitions.get("known_bad_sha256", []))
