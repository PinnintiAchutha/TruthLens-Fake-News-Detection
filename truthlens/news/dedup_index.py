"""Deterministic 64-bit SimHash and banded LSH near-duplicate news index (zero ML)."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from truthlens.verification.normalizer import tokenize_unicode_words
from truthlens.verification.similarity import build_word_ngrams, jaccard_similarity


def _hash64(token_tuple: tuple[str, ...]) -> int:
    raw = " ".join(token_tuple).encode("utf-8")
    digest = hashlib.blake2b(raw, digest_size=8).digest()
    return int.from_bytes(digest, byteorder="big", signed=False)


def compute_simhash64(text: str, *, ngram_size: int = 3) -> int:
    """Compute a deterministic 64-bit SimHash fingerprint over word n-grams."""
    tokens = tokenize_unicode_words(text or "")
    shingles = build_word_ngrams(tokens, n=ngram_size)
    if not shingles:
        return 0

    weights = [0] * 64
    for shingle in shingles:
        h = _hash64(shingle)
        for bit in range(64):
            if (h >> bit) & 1:
                weights[bit] += 1
            else:
                weights[bit] -= 1

    fingerprint = 0
    for bit in range(64):
        if weights[bit] >= 0:
            fingerprint |= 1 << bit
    return fingerprint


def hamming_distance64(a: int, b: int) -> int:
    """Count differing bits between two 64-bit fingerprints."""
    return (a ^ b).bit_count()


@dataclass(frozen=True, slots=True)
class IndexedDocument:
    """Stored document metadata and precomputed fingerprint/shingles."""

    doc_id: int
    title: str
    simhash: int
    shingles: frozenset[tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class DuplicateCandidate:
    """Near-duplicate match returned by SimHashIndex.query()."""

    doc_id: int
    title: str
    hamming_distance: int
    jaccard_similarity: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "title": self.title,
            "hamming_distance": self.hamming_distance,
            "jaccard_similarity": round(self.jaccard_similarity, 4),
        }


class SimHashIndex:
    """In-memory 4-band LSH SimHash index for fast near-duplicate article lookup."""

    def __init__(self, *, bands: int = 8, ngram_size: int = 3) -> None:
        if bands not in {4, 8}:
            raise ValueError("bands must be 4 or 8.")
        self.bands = bands
        self.band_bits = 64 // bands
        self.band_mask = (1 << self.band_bits) - 1
        self.ngram_size = ngram_size
        self._docs: dict[int, IndexedDocument] = {}
        self._buckets: dict[tuple[int, int], set[int]] = defaultdict(set)

    def _band_keys(self, fp: int) -> list[tuple[int, int]]:
        return [
            (band_idx, (fp >> (band_idx * self.band_bits)) & self.band_mask)
            for band_idx in range(self.bands)
        ]

    def add_document(self, *, doc_id: int, title: str, content: str) -> IndexedDocument:
        combined = f"{title or ''} {content or ''}".strip()
        tokens = tokenize_unicode_words(combined)
        shingles = frozenset(build_word_ngrams(tokens, n=self.ngram_size))
        fp = compute_simhash64(combined, ngram_size=self.ngram_size)

        if doc_id in self._docs:
            self.remove_document(doc_id)

        entry = IndexedDocument(
            doc_id=doc_id,
            title=title,
            simhash=fp,
            shingles=shingles,
        )
        self._docs[doc_id] = entry
        for key in self._band_keys(fp):
            self._buckets[key].add(doc_id)
        return entry

    def remove_document(self, doc_id: int) -> bool:
        entry = self._docs.pop(doc_id, None)
        if entry is None:
            return False
        for key in self._band_keys(entry.simhash):
            bucket = self._buckets.get(key)
            if bucket is not None:
                bucket.discard(doc_id)
        return True

    def query(
        self,
        *,
        title: str,
        content: str,
        max_hamming: int = 24,
        min_jaccard: float = 0.35,
        exclude_doc_id: int | None = None,
    ) -> list[DuplicateCandidate]:
        combined = f"{title or ''} {content or ''}".strip()
        tokens = tokenize_unicode_words(combined)
        q_shingles = set(build_word_ngrams(tokens, n=self.ngram_size))
        q_fp = compute_simhash64(combined, ngram_size=self.ngram_size)

        candidate_ids: set[int] = set()
        for key in self._band_keys(q_fp):
            candidate_ids.update(self._buckets.get(key, ()))

        # Pigeonhole guarantee only holds for max_hamming < bands; widen when threshold is higher.
        if max_hamming >= self.bands and len(self._docs) <= 1000:
            candidate_ids = set(self._docs.keys())

        results: list[DuplicateCandidate] = []
        for cid in candidate_ids:
            if exclude_doc_id is not None and cid == exclude_doc_id:
                continue
            doc = self._docs.get(cid)
            if doc is None:
                continue
            dist = hamming_distance64(q_fp, doc.simhash)
            if dist > max_hamming:
                continue
            sim = jaccard_similarity(q_shingles, set(doc.shingles))
            if sim >= min_jaccard:
                results.append(
                    DuplicateCandidate(
                        doc_id=doc.doc_id,
                        title=doc.title,
                        hamming_distance=dist,
                        jaccard_similarity=sim,
                    )
                )

        results.sort(key=lambda r: (-r.jaccard_similarity, r.hamming_distance, r.doc_id))
        return results

    def stats(self) -> dict[str, int]:
        active_buckets = sum(1 for ids in self._buckets.values() if ids)
        return {
            "document_count": len(self._docs),
            "active_buckets": active_buckets,
            "bands": self.bands,
        }
