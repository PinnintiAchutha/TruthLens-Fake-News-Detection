"""Unit tests for Phase 57 claim provenance graph builder."""

from __future__ import annotations

import pytest

from truthlens.news.claim_graph import ClaimProvenanceGraph


def test_claim_graph_lineage_and_contested_detection() -> None:
    graph = ClaimProvenanceGraph()
    graph.add_node("claim:1", node_type="claim", label="Transit grant approved")
    graph.add_node("art:1", node_type="article", label="Original Dispatch")
    graph.add_node("art:2", node_type="article", label="Syndicated Echo")
    graph.add_node("ev:1", node_type="evidence", label="Minutes PDF")
    graph.add_node("ev:2", node_type="evidence", label="Audit Correction")

    graph.add_edge("art:2", "art:1", "echoes")
    graph.add_edge("art:1", "claim:1", "supports")
    graph.add_edge("ev:1", "claim:1", "supports")
    graph.add_edge("ev:2", "claim:1", "contradicts")

    summary = graph.summarize()
    assert summary.origin_article_ids == ["art:1"]
    assert summary.contested_claims == ["claim:1"]
    assert summary.connected_components == 1
    assert summary.cycles_detected is False
    assert summary.to_dict()["edge_count"] == 4

    with pytest.raises(ValueError):
        graph.add_edge("missing", "art:1", "supports")
