"""Deterministic keyword-taxonomy multi-label news topic & beat classifier."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from truthlens.verification.normalizer import tokenize_unicode_words

TOPIC_TAXONOMY: dict[str, frozenset[str]] = {
    "politics": frozenset(
        {
            "parliament",
            "congress",
            "senate",
            "election",
            "ballot",
            "minister",
            "legislation",
            "lawmakers",
            "policy",
            "governor",
            "treaty",
            "diplomatic",
        }
    ),
    "health_science": frozenset(
        {
            "vaccine",
            "clinical",
            "hospital",
            "virus",
            "medicine",
            "patient",
            "epidemic",
            "researchers",
            "laboratory",
            "genome",
            "journal",
            "medical",
        }
    ),
    "finance_economy": frozenset(
        {
            "inflation",
            "central",
            "bank",
            "interest",
            "markets",
            "treasury",
            "crypto",
            "stocks",
            "gdp",
            "fiscal",
            "currency",
            "tariff",
        }
    ),
    "technology_cyber": frozenset(
        {
            "software",
            "cybersecurity",
            "ransomware",
            "encryption",
            "semiconductor",
            "algorithm",
            "server",
            "outage",
            "vulnerability",
            "cloud",
            "satellite",
            "protocol",
        }
    ),
    "climate_energy": frozenset(
        {
            "emissions",
            "climate",
            "wildfire",
            "flood",
            "solar",
            "grid",
            "renewable",
            "hurricane",
            "drought",
            "carbon",
            "glacier",
            "ocean",
        }
    ),
}


@dataclass(slots=True)
class TopicClassification:
    """Multi-label deterministic topic assignment and matched taxonomy terms."""

    primary_topic: str
    assigned_topics: list[str] = field(default_factory=list)
    topic_scores: dict[str, float] = field(default_factory=dict)
    matched_terms: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "primary_topic": self.primary_topic,
            "assigned_topics": list(self.assigned_topics),
            "topic_scores": {k: round(v, 3) for k, v in self.topic_scores.items()},
            "matched_terms": self.matched_terms,
        }


class TopicBeatClassifier:
    """Classifies news articles into editorial beats using deterministic lexicons."""

    def __init__(self, taxonomy: dict[str, frozenset[str]] | None = None) -> None:
        self.taxonomy = dict(taxonomy or TOPIC_TAXONOMY)

    def classify(self, *, title: str, content: str) -> TopicClassification:
        title_tokens = set(tokenize_unicode_words(title or ""))
        body_tokens = set(tokenize_unicode_words(content or ""))
        all_tokens = title_tokens | body_tokens

        scores: dict[str, float] = {}
        matched: dict[str, list[str]] = {}
        for topic, terms in self.taxonomy.items():
            hits = sorted(all_tokens & terms)
            if not hits:
                continue
            # Title matches weigh 2x body matches
            weighted = sum(2.0 if tok in title_tokens else 1.0 for tok in hits)
            scores[topic] = round(min(1.0, weighted / 6.0), 3)
            matched[topic] = hits

        if not scores:
            return TopicClassification(primary_topic="general")

        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        primary = ranked[0][0]
        assigned = [t for t, sc in ranked if sc >= 0.30] or [primary]
        return TopicClassification(
            primary_topic=primary,
            assigned_topics=assigned,
            topic_scores=dict(ranked),
            matched_terms=matched,
        )
