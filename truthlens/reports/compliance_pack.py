"""Multi-artifact ZIP compliance evidence bundle builder with SHA-256 manifest."""

from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class ComplianceBundleResult:
    """Metadata and checksum manifest for a generated compliance ZIP archive."""

    bundle_path: Path
    file_count: int
    total_bytes: int
    manifest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_path": str(self.bundle_path),
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "manifest_sha256": self.manifest_sha256,
        }


class ComplianceEvidencePacker:
    """Packages verification dossiers, audit logs, and SHA-256 checksums into a ZIP bundle."""

    def create_bundle(
        self,
        *,
        output_zip: Path,
        artifacts: dict[str, str | bytes],
        metadata: dict[str, Any] | None = None,
    ) -> ComplianceBundleResult:
        if not artifacts:
            raise ValueError("At least one artifact is required to build a compliance bundle.")

        output_zip.parent.mkdir(parents=True, exist_ok=True)
        entries: list[dict[str, Any]] = []
        total_bytes = 0

        with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for arc_name in sorted(artifacts.keys()):
                raw = artifacts[arc_name]
                data = raw.encode("utf-8") if isinstance(raw, str) else raw
                digest = hashlib.sha256(data).hexdigest()
                zf.writestr(arc_name, data)
                total_bytes += len(data)
                entries.append(
                    {"path": arc_name, "bytes": len(data), "sha256": digest}
                )

            manifest = {
                "generated_at": datetime.now(UTC).isoformat(),
                "metadata": metadata or {},
                "files": entries,
            }
            manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
            manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
            zf.writestr("MANIFEST.json", manifest_bytes)

        return ComplianceBundleResult(
            bundle_path=output_zip,
            file_count=len(entries),
            total_bytes=total_bytes,
            manifest_sha256=manifest_sha,
        )

    def verify_bundle_integrity(self, bundle_zip: Path) -> bool:
        """Verify every archived file against MANIFEST.json SHA-256 digests."""
        with zipfile.ZipFile(bundle_zip, "r") as zf:
            if "MANIFEST.json" not in zf.namelist():
                return False
            manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
            for item in manifest.get("files", []):
                path = item["path"]
                expected_sha = item["sha256"]
                if path not in zf.namelist():
                    return False
                actual_sha = hashlib.sha256(zf.read(path)).hexdigest()
                if actual_sha != expected_sha:
                    return False
        return True
