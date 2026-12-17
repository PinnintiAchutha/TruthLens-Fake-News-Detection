"""Unit tests for Phase 76 tamper-evident audit hash-chain verifier."""

from __future__ import annotations

from dataclasses import replace

from truthlens.security.audit_integrity import AuditChainVerifier


def test_audit_chain_integrity_and_tamper_detection() -> None:
    verifier = AuditChainVerifier()
    chain = verifier.build_chain(
        [
            {"action": "auth.login", "resource_type": "user", "resource_id": "1", "actor": "admin"},
            {
                "action": "rule.update",
                "resource_type": "rule",
                "resource_id": "4",
                "actor": "admin",
            },
            {"action": "org.create", "resource_type": "org", "resource_id": "2", "actor": "admin"},
        ]
    )
    assert verifier.verify_chain(chain) == (True, None)

    tampered = list(chain)
    tampered[1] = replace(tampered[1], action="rule.delete")
    ok, failing_seq = verifier.verify_chain(tampered)
    assert ok is False
    assert failing_seq == 2
