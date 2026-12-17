"""Deterministic media ownership conglomerate and transparency mapper."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from truthlens.security.url_guard import extract_registered_domain


@dataclass(frozen=True, slots=True)
class PublisherOwnershipRecord:
    """Structured publisher ownership, funding model, and transparency record."""

    domain: str
    publisher_name: str
    parent_group: str
    funding_model: str  # public_trust | subscriber_commercial | non_profit | opaque
    country: str
    transparency_policy: bool = True


DEFAULT_OWNERSHIP_CATALOG: tuple[PublisherOwnershipRecord, ...] = (
    PublisherOwnershipRecord(
        domain="reuters.com",
        publisher_name="Reuters",
        parent_group="Thomson Reuters Corporation",
        funding_model="subscriber_commercial",
        country="UK/CA",
        transparency_policy=True,
    ),
    PublisherOwnershipRecord(
        domain="apnews.com",
        publisher_name="Associated Press",
        parent_group="AP Cooperative",
        funding_model="non_profit",
        country="USA",
        transparency_policy=True,
    ),
    PublisherOwnershipRecord(
        domain="bbc.com",
        publisher_name="BBC News",
        parent_group="British Broadcasting Corporation",
        funding_model="public_trust",
        country="UK",
        transparency_policy=True,
    ),
    PublisherOwnershipRecord(
        domain="npr.org",
        publisher_name="NPR",
        parent_group="National Public Radio",
        funding_model="non_profit",
        country="USA",
        transparency_policy=True,
    ),
    PublisherOwnershipRecord(
        domain="nature.com",
        publisher_name="Nature Portfolio",
        parent_group="Springer Nature",
        funding_model="subscriber_commercial",
        country="UK/DE",
        transparency_policy=True,
    ),
)


@dataclass(slots=True)
class OwnershipOverlapReport:
    """Checks whether multiple corroborating domains share the same parent conglomerate."""

    domains_checked: list[str]
    distinct_parent_groups: list[str]
    shared_ownership_clusters: dict[str, list[str]] = field(default_factory=dict)
    opaque_domains: list[str] = field(default_factory=list)
    independence_score: float = 100.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "domains_checked": list(self.domains_checked),
            "distinct_parent_groups": list(self.distinct_parent_groups),
            "shared_ownership_clusters": self.shared_ownership_clusters,
            "opaque_domains": list(self.opaque_domains),
            "independence_score": round(self.independence_score, 2),
        }


class MediaOwnershipRegistry:
    """Maps publisher domains to parent conglomerates and measures source independence."""

    def __init__(
        self,
        records: tuple[PublisherOwnershipRecord, ...] = DEFAULT_OWNERSHIP_CATALOG,
    ) -> None:
        self._by_domain: dict[str, PublisherOwnershipRecord] = {
            extract_registered_domain(r.domain): r for r in records
        }

    def register(self, record: PublisherOwnershipRecord) -> None:
        self._by_domain[extract_registered_domain(record.domain)] = record

    def lookup(self, domain: str) -> PublisherOwnershipRecord | None:
        return self._by_domain.get(extract_registered_domain(domain))

    def evaluate_source_independence(self, domains: list[str]) -> OwnershipOverlapReport:
        clean_domains = list(
            dict.fromkeys(extract_registered_domain(d) for d in domains if d)
        )
        groups: dict[str, list[str]] = {}
        opaque: list[str] = []

        for dom in clean_domains:
            rec = self.lookup(dom)
            if rec is None or not rec.transparency_policy or rec.funding_model == "opaque":
                opaque.append(dom)
                owner_key = f"unknown:{dom}"
            else:
                owner_key = rec.parent_group
            groups.setdefault(owner_key, []).append(dom)

        shared = {g: doms for g, doms in groups.items() if len(doms) > 1}
        distinct_count = len(groups)
        total = max(1, len(clean_domains))
        raw_ind = (distinct_count / total) * 100.0 - len(opaque) * 10.0
        independence = round(max(0.0, min(100.0, raw_ind)), 2)

        return OwnershipOverlapReport(
            domains_checked=clean_domains,
            distinct_parent_groups=sorted(groups.keys()),
            shared_ownership_clusters=shared,
            opaque_domains=opaque,
            independence_score=independence,
        )
