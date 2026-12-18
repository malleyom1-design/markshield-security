# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mark O Malley and MarkShield contributors
"""Safe quarantine storage for MarkShield."""
from __future__ import annotations

import json
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

class Quarantine:
    def __init__(self, folder: str | Path):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.index_path = self.folder / "index.json"
        if not self.index_path.exists():
            self._save([])

    def _load(self):
        try:
            return json.loads(self.index_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []

    def _save(self, records):
        self.index_path.write_text(json.dumps(records, indent=2), encoding="utf-8")

    def add(self, source: str | Path, reason: str = ""):
        source_path = Path(source)
        item_id = uuid.uuid4().hex
        stored_name = item_id + ".quarantined"
        destination = self.folder / stored_name
        shutil.move(str(source_path), str(destination))
        record = {
            "id": item_id,
            "original_path": str(source_path),
            "stored_name": stored_name,
            "reason": reason,
            "quarantined_at": datetime.now(timezone.utc).isoformat(),
        }
        records = self._load()
        records.append(record)
        self._save(records)
        return record

    def list_items(self):
        return self._load()

    def restore(self, item_id: str):
        records = self._load()
        for record in records:
            if record["id"] == item_id:
                source = self.folder / record["stored_name"]
                destination = Path(record["original_path"])
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.exists():
                    raise FileExistsError(f"Cannot restore over existing file: {destination}")
                shutil.move(str(source), str(destination))
                records.remove(record)
                self._save(records)
                return record
        raise KeyError(item_id)

    def delete(self, item_id: str):
        records = self._load()
        for record in records:
            if record["id"] == item_id:
                (self.folder / record["stored_name"]).unlink(missing_ok=True)
                records.remove(record)
                self._save(records)
                return record
        raise KeyError(item_id)
