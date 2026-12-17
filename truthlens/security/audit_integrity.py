"""Tamper-evident SHA-256 hash-chain verifier for AuditLog records."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class ChainedAuditEvent:
    """Single immutable audit entry linked to its predecessor via SHA-256."""

    seq: int
    action: str
    resource_type: str
    resource_id: str
    actor: str
    prev_hash: str
    entry_hash: str


def compute_audit_hash(
    *,
    seq: int,
    action: str,
    resource_type: str,
    resource_id: str,
    actor: str,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "seq": seq,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "actor": actor,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditChainVerifier:
    """Builds and cryptographically verifies tamper-evident audit chains."""

    def build_chain(self, records: list[dict[str, Any]]) -> list[ChainedAuditEvent]:
        chain: list[ChainedAuditEvent] = []
        prev = GENESIS_HASH
        for seq, rec in enumerate(records, start=1):
            action = str(rec.get("action") or "")
            rtype = str(rec.get("resource_type") or "")
            rid = str(rec.get("resource_id") or "")
            actor = str(rec.get("actor") or "system")
            h = compute_audit_hash(
                seq=seq,
                action=action,
                resource_type=rtype,
                resource_id=rid,
                actor=actor,
                prev_hash=prev,
            )
            chain.append(
                ChainedAuditEvent(
                    seq=seq,
                    action=action,
                    resource_type=rtype,
                    resource_id=rid,
                    actor=actor,
                    prev_hash=prev,
                    entry_hash=h,
                )
            )
            prev = h
        return chain

    def verify_chain(self, chain: list[ChainedAuditEvent]) -> tuple[bool, int | None]:
        """Return (True, None) if intact, or (False, failing_seq) on tampering."""
        expected_prev = GENESIS_HASH
        for expected_seq, ev in enumerate(chain, start=1):
            if ev.seq != expected_seq or ev.prev_hash != expected_prev:
                return False, ev.seq
            recomputed = compute_audit_hash(
                seq=ev.seq,
                action=ev.action,
                resource_type=ev.resource_type,
                resource_id=ev.resource_id,
                actor=ev.actor,
                prev_hash=ev.prev_hash,
            )
            if recomputed != ev.entry_hash:
                return False, ev.seq
            expected_prev = ev.entry_hash
        return True, None
