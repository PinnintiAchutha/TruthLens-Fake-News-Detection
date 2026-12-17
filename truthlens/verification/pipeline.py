"""Configurable verification pipeline with rule priorities and dependency graph."""

from __future__ import annotations

import heapq
import time
from dataclasses import dataclass
from typing import Any

from truthlens.monitoring.exceptions import ValidationError
from truthlens.verification.rules import (
    ALL_VERIFICATION_RULES,
    BaseVerificationRule,
    RuleEvaluation,
    VerificationContext,
)


@dataclass(frozen=True, slots=True)
class PipelineStage:
    """Single rule stage inside a configurable verification pipeline."""

    rule_code: str
    priority: int = 50
    depends_on: tuple[str, ...] = ()
    skip_if_dependency_triggered: bool = False
    require_dependency_triggered: bool = False
    weight_multiplier: float = 1.0
    enabled: bool = True


@dataclass(slots=True)
class StageExecutionRecord:
    """Execution status for each stage in a pipeline run."""

    rule_code: str
    priority: int
    status: str  # executed | skipped_dependency | disabled | missing_rule
    skipped_reason: str | None = None
    evaluation: RuleEvaluation | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_code": self.rule_code,
            "priority": self.priority,
            "status": self.status,
            "skipped_reason": self.skipped_reason,
            "evaluation": self.evaluation.to_dict() if self.evaluation else None,
        }


@dataclass(slots=True)
class PipelineExecutionReport:
    """Complete result from running a VerificationPipeline."""

    pipeline_name: str
    execution_order: list[str]
    stages: list[StageExecutionRecord]
    evaluations: list[RuleEvaluation]
    total_delta: float
    execution_ms: float


class VerificationPipeline:
    """Executes verification rules in priority + dependency topological order."""

    def __init__(
        self,
        name: str,
        stages: list[PipelineStage],
        rule_registry: dict[str, BaseVerificationRule] | None = None,
    ) -> None:
        self.name = name
        self.stages = stages
        self.rule_registry = rule_registry or {r.rule_code: r for r in ALL_VERIFICATION_RULES}
        self._resolved_stages = self._resolve_order(stages)

    @staticmethod
    def _resolve_order(stages: list[PipelineStage]) -> list[PipelineStage]:
        """Topologically sort stages using Kahn's algorithm with priority tie-breaking."""
        by_code: dict[str, PipelineStage] = {}
        for st in stages:
            if st.rule_code in by_code:
                raise ValidationError(f"Duplicate rule_code '{st.rule_code}' in pipeline.")
            by_code[st.rule_code] = st

        indegree: dict[str, int] = {code: 0 for code in by_code}
        dependents: dict[str, list[str]] = {code: [] for code in by_code}

        for code, st in by_code.items():
            for dep in st.depends_on:
                if dep not in by_code:
                    raise ValidationError(
                        f"Pipeline stage '{code}' depends on unknown stage '{dep}'."
                    )
                indegree[code] += 1
                dependents[dep].append(code)

        # Min-heap ordered by (priority, rule_code)
        heap: list[tuple[int, str]] = [
            (by_code[code].priority, code) for code, deg in indegree.items() if deg == 0
        ]
        heapq.heapify(heap)

        ordered: list[PipelineStage] = []
        while heap:
            _, code = heapq.heappop(heap)
            ordered.append(by_code[code])
            for child in dependents[code]:
                indegree[child] -= 1
                if indegree[child] == 0:
                    heapq.heappush(heap, (by_code[child].priority, child))

        if len(ordered) != len(by_code):
            raise ValidationError("Circular dependency detected in verification pipeline.")
        return ordered

    @property
    def execution_order(self) -> list[str]:
        return [s.rule_code for s in self._resolved_stages]

    def run(self, ctx: VerificationContext) -> PipelineExecutionReport:
        started = time.perf_counter()
        results_by_code: dict[str, RuleEvaluation] = {}
        records: list[StageExecutionRecord] = []
        evaluations: list[RuleEvaluation] = []
        total_delta = 0.0

        for stage in self._resolved_stages:
            if not stage.enabled:
                records.append(
                    StageExecutionRecord(
                        rule_code=stage.rule_code,
                        priority=stage.priority,
                        status="disabled",
                        skipped_reason="Stage disabled in pipeline configuration.",
                    )
                )
                continue

            rule = self.rule_registry.get(stage.rule_code)
            if rule is None:
                records.append(
                    StageExecutionRecord(
                        rule_code=stage.rule_code,
                        priority=stage.priority,
                        status="missing_rule",
                        skipped_reason=f"Rule '{stage.rule_code}' not registered.",
                    )
                )
                continue

            skip_reason = self._check_dependencies(stage, results_by_code)
            if skip_reason is not None:
                records.append(
                    StageExecutionRecord(
                        rule_code=stage.rule_code,
                        priority=stage.priority,
                        status="skipped_dependency",
                        skipped_reason=skip_reason,
                    )
                )
                continue

            ev = rule.evaluate(ctx)
            if ev is None:
                records.append(
                    StageExecutionRecord(
                        rule_code=stage.rule_code,
                        priority=stage.priority,
                        status="disabled",
                        skipped_reason="Rule disabled in database configuration.",
                    )
                )
                continue

            if stage.weight_multiplier != 1.0:
                ev.score_delta = round(ev.score_delta * stage.weight_multiplier, 2)
            results_by_code[stage.rule_code] = ev
            evaluations.append(ev)
            total_delta += ev.score_delta
            records.append(
                StageExecutionRecord(
                    rule_code=stage.rule_code,
                    priority=stage.priority,
                    status="executed",
                    evaluation=ev,
                )
            )

        elapsed = round((time.perf_counter() - started) * 1000.0, 3)
        return PipelineExecutionReport(
            pipeline_name=self.name,
            execution_order=self.execution_order,
            stages=records,
            evaluations=evaluations,
            total_delta=round(total_delta, 2),
            execution_ms=elapsed,
        )

    @staticmethod
    def _check_dependencies(
        stage: PipelineStage, completed: dict[str, RuleEvaluation]
    ) -> str | None:
        if not stage.depends_on:
            return None
        for dep in stage.depends_on:
            dep_eval = completed.get(dep)
            if dep_eval is None:
                return f"Dependency '{dep}' did not execute."
            if stage.skip_if_dependency_triggered and dep_eval.triggered:
                return f"Skipped because '{dep}' already triggered."
            if stage.require_dependency_triggered and not dep_eval.triggered:
                return f"Skipped because required dependency '{dep}' did not trigger."
        return None


DEFAULT_PIPELINE_STAGES: list[PipelineStage] = [
    PipelineStage("DOMAIN_BLACKLIST", priority=10),
    PipelineStage(
        "DOMAIN_WHITELIST",
        priority=15,
        depends_on=("DOMAIN_BLACKLIST",),
        skip_if_dependency_triggered=True,
    ),
    PipelineStage("SOURCE_RELIABILITY", priority=20, depends_on=("DOMAIN_BLACKLIST",)),
    PipelineStage("URL_STRUCTURE", priority=25),
    PipelineStage("SUSPICIOUS_KEYWORDS", priority=30),
    PipelineStage("EXCESSIVE_PUNCTUATION", priority=35),
    PipelineStage("REPEATED_PHRASES", priority=40),
    PipelineStage("HEADLINE_CONSISTENCY", priority=45),
    PipelineStage("DUPLICATE_JACCARD", priority=50),
    PipelineStage("PUBLICATION_DATE", priority=55),
    PipelineStage("METADATA_COMPLETENESS", priority=60),
]

FAST_TRIAGE_STAGES: list[PipelineStage] = [
    PipelineStage("DOMAIN_BLACKLIST", priority=10),
    PipelineStage(
        "DOMAIN_WHITELIST",
        priority=15,
        depends_on=("DOMAIN_BLACKLIST",),
        skip_if_dependency_triggered=True,
    ),
    PipelineStage("URL_STRUCTURE", priority=20),
    PipelineStage("SUSPICIOUS_KEYWORDS", priority=25),
    PipelineStage("EXCESSIVE_PUNCTUATION", priority=30),
]

STRICT_URL_STAGES: list[PipelineStage] = [
    PipelineStage("DOMAIN_BLACKLIST", priority=10, weight_multiplier=1.2),
    PipelineStage(
        "DOMAIN_WHITELIST",
        priority=15,
        depends_on=("DOMAIN_BLACKLIST",),
        skip_if_dependency_triggered=True,
    ),
    PipelineStage("URL_STRUCTURE", priority=20, weight_multiplier=1.25),
    PipelineStage("SOURCE_RELIABILITY", priority=25),
    PipelineStage("PUBLICATION_DATE", priority=30),
    PipelineStage("METADATA_COMPLETENESS", priority=35),
    PipelineStage("SUSPICIOUS_KEYWORDS", priority=40),
    PipelineStage("HEADLINE_CONSISTENCY", priority=45),
    PipelineStage("DUPLICATE_JACCARD", priority=50),
]


def get_preset_pipeline(name: str = "default") -> VerificationPipeline:
    """Return a configured preset pipeline ('default', 'fast_triage', or 'strict_url')."""
    presets: dict[str, list[PipelineStage]] = {
        "default": DEFAULT_PIPELINE_STAGES,
        "fast_triage": FAST_TRIAGE_STAGES,
        "strict_url": STRICT_URL_STAGES,
    }
    key = name.strip().lower()
    if key not in presets:
        raise ValidationError(f"Unknown verification pipeline '{name}'.")
    return VerificationPipeline(name=key, stages=presets[key])


def build_pipeline_from_config(
    name: str, stage_dicts: list[dict[str, Any]]
) -> VerificationPipeline:
    """Construct a VerificationPipeline from serialized JSON/dict stage definitions."""
    stages = [
        PipelineStage(
            rule_code=str(item["rule_code"]),
            priority=int(item.get("priority", 50)),
            depends_on=tuple(item.get("depends_on", ())),
            skip_if_dependency_triggered=bool(item.get("skip_if_dependency_triggered", False)),
            require_dependency_triggered=bool(item.get("require_dependency_triggered", False)),
            weight_multiplier=float(item.get("weight_multiplier", 1.0)),
            enabled=bool(item.get("enabled", True)),
        )
        for item in stage_dicts
    ]
    return VerificationPipeline(name=name, stages=stages)
