"""Unit tests for Phase 46 64-bit SimHash & LSH near-duplicate index."""

from __future__ import annotations

from truthlens.news.dedup_index import SimHashIndex, compute_simhash64, hamming_distance64


def test_simhash64_and_lsh_index_lookup() -> None:
    fp_a = compute_simhash64("Central bank announces monetary policy update for northern banks")
    fp_b = compute_simhash64("Central bank announces monetary policy update for southern banks")
    fp_c = compute_simhash64("Marine biologists map deep ocean coral reefs in pacific basin")

    assert hamming_distance64(fp_a, fp_a) == 0
    assert hamming_distance64(fp_a, fp_b) < hamming_distance64(fp_a, fp_c)

    idx = SimHashIndex()
    idx.add_document(
        doc_id=1,
        title="Central bank announces monetary policy update",
        content=(
            "Central bank announces monetary policy update for northern commercial banks today."
        ),
    )
    idx.add_document(
        doc_id=2,
        title="Deep ocean coral reef expedition",
        content="Marine biologists map deep ocean coral reefs across the pacific basin.",
    )
    assert idx.stats()["document_count"] == 2

    matches = idx.query(
        title="Central bank announces monetary policy update",
        content=(
            "Central bank announces monetary policy update for regional commercial banks today."
        ),
        max_hamming=24,
        min_jaccard=0.35,
    )
    assert len(matches) == 1
    assert matches[0].doc_id == 1
    assert matches[0].to_dict()["jaccard_similarity"] >= 0.35

    assert idx.remove_document(1) is True
    assert idx.remove_document(999) is False
    assert idx.stats()["document_count"] == 1
