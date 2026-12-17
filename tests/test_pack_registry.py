"""Unit tests for Phase 92 extensible rule pack registry."""

from __future__ import annotations

import json

import pytest

from truthlens.monitoring.exceptions import ConflictError
from truthlens.verification.pack_registry import RulePackRegistry


def test_rule_pack_registry_import_and_export() -> None:
    reg = RulePackRegistry()
    assert len(reg.list_all()) == 5

    custom = reg.import_profile(
        {
            "slug": "climate_science",
            "name": "Climate & Energy Pack",
            "description": "Strict dataset citations for environmental reporting.",
            "weights": {"citation": 1.4, "temporal": 1.2},
            "stale_days_threshold": 180,
        }
    )
    assert custom.slug == "climate_science"
    assert reg.get("climate_science").citation_weight == 1.4
    exported = json.loads(reg.export_json())
    assert len(exported) == 6

    with pytest.raises(ConflictError):
        reg.import_profile({"slug": "climate_science", "name": "Dup"})
