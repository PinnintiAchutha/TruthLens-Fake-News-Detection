"""Unit tests for Phase 94 domain-tuned VerificationPipeline presets."""

from __future__ import annotations

from truthlens.verification.pipeline_presets import EXTENDED_PIPELINE_BUILDERS


def test_extended_pipeline_presets_resolve_dag_cleanly() -> None:
    assert set(EXTENDED_PIPELINE_BUILDERS.keys()) == {"wire_fast", "forensic_deep", "health_strict"}
    for name, builder in EXTENDED_PIPELINE_BUILDERS.items():
        pipe = builder()
        assert pipe.name == name
        order = pipe.execution_order
        assert order.index("DOMAIN_BLACKLIST") < order.index("DOMAIN_WHITELIST")
        assert len(order) >= 7
