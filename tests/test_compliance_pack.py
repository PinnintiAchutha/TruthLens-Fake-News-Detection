"""Unit tests for Phase 70 ZIP compliance evidence bundle builder."""

from __future__ import annotations

from pathlib import Path

from truthlens.reports.compliance_pack import ComplianceEvidencePacker


def test_compliance_bundle_creation_and_integrity_verification(tmp_path: Path) -> None:
    packer = ComplianceEvidencePacker()
    zip_path = tmp_path / "evidence_pack.zip"
    res = packer.create_bundle(
        output_zip=zip_path,
        artifacts={
            "dossier.md": "# Audit Dossier\nAll checks logged.\n",
            "result.json": '{"suspicion_score": 18.0}',
        },
        metadata={"org": "Civic Newsroom"},
    )
    assert res.file_count == 2
    assert zip_path.exists()
    assert packer.verify_bundle_integrity(zip_path) is True
    assert res.to_dict()["file_count"] == 2
