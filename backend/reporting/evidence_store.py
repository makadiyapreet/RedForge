"""
RedForge — Evidence Store
Request/response pair capture, storage, and retrieval for report generation.
"""

import os
import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path

from backend.config import settings


class EvidenceStore:
    """Manages evidence capture and storage linked to findings."""

    def __init__(self, storage_dir: str | None = None):
        self.storage_dir = Path(storage_dir or settings.evidence_storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)

    def store_evidence(
        self,
        scan_id: int,
        finding_title: str,
        request_raw: str,
        response_raw: str,
        notes: str = "",
    ) -> dict:
        """Store a request/response evidence pair and return metadata."""
        evidence_id = hashlib.md5(
            f"{scan_id}:{finding_title}:{datetime.now(timezone.utc).isoformat()}".encode()
        ).hexdigest()[:12]

        evidence_dir = self.storage_dir / str(scan_id)
        evidence_dir.mkdir(parents=True, exist_ok=True)

        evidence_data = {
            "id": evidence_id,
            "scan_id": scan_id,
            "finding_title": finding_title,
            "request_raw": request_raw,
            "response_raw": response_raw[:10000],  # Cap at 10KB
            "notes": notes,
            "captured_at": datetime.now(timezone.utc).isoformat(),
        }

        file_path = evidence_dir / f"{evidence_id}.json"
        with open(file_path, "w") as f:
            json.dump(evidence_data, f, indent=2)

        return evidence_data

    def get_evidence(self, scan_id: int, evidence_id: str) -> dict | None:
        """Retrieve a stored evidence record."""
        file_path = self.storage_dir / str(scan_id) / f"{evidence_id}.json"
        if not file_path.exists():
            return None
        with open(file_path, "r") as f:
            return json.load(f)

    def get_all_evidence(self, scan_id: int) -> list[dict]:
        """Retrieve all evidence for a scan."""
        evidence_dir = self.storage_dir / str(scan_id)
        if not evidence_dir.exists():
            return []

        evidence = []
        for file_path in sorted(evidence_dir.glob("*.json")):
            try:
                with open(file_path, "r") as f:
                    evidence.append(json.load(f))
            except Exception:
                continue
        return evidence
