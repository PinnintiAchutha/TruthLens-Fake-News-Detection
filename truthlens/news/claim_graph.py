"""Deterministic claim-to-article-to-evidence graph builder and lineage analyzer."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class ClaimNode:
    """Node inside a deterministic verification provenance graph."""

    node_id: str
    node_type: str  # claim | article | evidence | domain
    label: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ClaimEdge:
    """Directed relationship connecting claims, articles, domains, and evidence."""

    source_id: str
    target_id: str
    relation: str  # published_by | supports | contradicts | echoes


@dataclass(slots=True)
class ClaimGraphSummary:
    """Graph topology metrics, origin candidates, and contradiction clusters."""

    node_count: int
    edge_count: int
    origin_article_ids: list[str]
    contested_claims: list[str]
    connected_components: int
    cycles_detected: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_count": self.node_count,
            "edge_count": self.edge_count,
            "origin_article_ids": list(self.origin_article_ids),
            "contested_claims": list(self.contested_claims),
            "connected_components": self.connected_components,
            "cycles_detected": self.cycles_detected,
        }


class ClaimProvenanceGraph:
    """Builds and analyzes directed provenance graphs over claims, articles, and evidence."""

    def __init__(self) -> None:
        self.nodes: dict[str, ClaimNode] = {}
        self.edges: list[ClaimEdge] = []
        self._adj: dict[str, list[ClaimEdge]] = defaultdict(list)
        self._rev: dict[str, list[ClaimEdge]] = defaultdict(list)

    def add_node(
        self,
        node_id: str,
        *,
        node_type: str,
        label: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.nodes[node_id] = ClaimNode(
            node_id=node_id,
            node_type=node_type,
            label=label,
            metadata=dict(metadata or {}),
        )

    def add_edge(self, source_id: str, target_id: str, relation: str) -> None:
        if source_id not in self.nodes or target_id not in self.nodes:
            raise ValueError("Both source_id and target_id must exist in graph.")
        edge = ClaimEdge(source_id=source_id, target_id=target_id, relation=relation)
        self.edges.append(edge)
        self._adj[source_id].append(edge)
        self._rev[target_id].append(edge)

    def _has_cycle(self) -> bool:
        indegree = {nid: len(self._rev.get(nid, [])) for nid in self.nodes}
        queue = deque([nid for nid, deg in indegree.items() if deg == 0])
        visited = 0
        while queue:
            cur = queue.popleft()
            visited += 1
            for edge in self._adj.get(cur, []):
                indegree[edge.target_id] -= 1
                if indegree[edge.target_id] == 0:
                    queue.append(edge.target_id)
        return visited != len(self.nodes)

    def _connected_components(self) -> int:
        undirected: dict[str, set[str]] = defaultdict(set)
        for edge in self.edges:
            undirected[edge.source_id].add(edge.target_id)
            undirected[edge.target_id].add(edge.source_id)
        seen: set[str] = set()
        comps = 0
        for nid in self.nodes:
            if nid in seen:
                continue
            comps += 1
            q = deque([nid])
            seen.add(nid)
            while q:
                cur = q.popleft()
                for nxt in undirected.get(cur, ()):
                    if nxt not in seen:
                        seen.add(nxt)
                        q.append(nxt)
        return comps

    def summarize(self) -> ClaimGraphSummary:
        origins: list[str] = []
        contested: list[str] = []

        for nid, node in self.nodes.items():
            if node.node_type == "article":
                incoming_echoes = [
                    e for e in self._rev.get(nid, []) if e.relation == "echoes"
                ]
                outgoing_echoes = [
                    e for e in self._adj.get(nid, []) if e.relation == "echoes"
                ]
                if not outgoing_echoes and (incoming_echoes or self._adj.get(nid)):
                    origins.append(nid)
            elif node.node_type == "claim":
                rels = {e.relation for e in self._rev.get(nid, [])}
                if "supports" in rels and "contradicts" in rels:
                    contested.append(nid)

        return ClaimGraphSummary(
            node_count=len(self.nodes),
            edge_count=len(self.edges),
            origin_article_ids=sorted(origins),
            contested_claims=sorted(contested),
            connected_components=self._connected_components(),
            cycles_detected=self._has_cycle(),
        )
