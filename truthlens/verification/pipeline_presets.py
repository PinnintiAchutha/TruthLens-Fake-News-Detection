"""Domain-tuned VerificationPipeline presets with topological DAG validation."""

from __future__ import annotations

from truthlens.verification.pipeline import PipelineStage, VerificationPipeline


def build_wire_fast_pipeline() -> VerificationPipeline:
    """Fast editorial triage pipeline prioritizing domain registries and duplicates."""
    stages = [
        PipelineStage("DOMAIN_BLACKLIST", priority=10),
        PipelineStage(
            "DOMAIN_WHITELIST",
            priority=12,
            skip_if_dependency_triggered=True,
            depends_on=("DOMAIN_BLACKLIST",),
        ),
        PipelineStage("SOURCE_RELIABILITY", priority=20),
        PipelineStage("DUPLICATE_JACCARD", priority=25),
        PipelineStage("SUSPICIOUS_KEYWORDS", priority=30),
        PipelineStage("URL_STRUCTURE", priority=40),
        PipelineStage("HEADLINE_CONSISTENCY", priority=50),
    ]
    return VerificationPipeline("wire_fast", stages)


def build_forensic_deep_pipeline() -> VerificationPipeline:
    """Full 11-rule forensic verification pipeline with amplified keyword & date weights."""
    stages = [
        PipelineStage("DOMAIN_BLACKLIST", priority=10, weight_multiplier=1.15),
        PipelineStage(
            "DOMAIN_WHITELIST",
            priority=12,
            depends_on=("DOMAIN_BLACKLIST",),
            skip_if_dependency_triggered=True,
        ),
        PipelineStage("SOURCE_RELIABILITY", priority=20),
        PipelineStage("SUSPICIOUS_KEYWORDS", priority=25, weight_multiplier=1.25),
        PipelineStage("URL_STRUCTURE", priority=30, weight_multiplier=1.15),
        PipelineStage("DUPLICATE_JACCARD", priority=35),
        PipelineStage("REPEATED_PHRASES", priority=40),
        PipelineStage("EXCESSIVE_PUNCTUATION", priority=45),
        PipelineStage("HEADLINE_CONSISTENCY", priority=50, weight_multiplier=1.2),
        PipelineStage("PUBLICATION_DATE", priority=55, weight_multiplier=1.25),
        PipelineStage("METADATA_COMPLETENESS", priority=60),
    ]
    return VerificationPipeline("forensic_deep", stages)


def build_health_strict_pipeline() -> VerificationPipeline:
    """Strict medical/health misinformation pipeline emphasizing sources and metadata."""
    stages = [
        PipelineStage("DOMAIN_BLACKLIST", priority=10, weight_multiplier=1.2),
        PipelineStage(
            "DOMAIN_WHITELIST",
            priority=12,
            depends_on=("DOMAIN_BLACKLIST",),
            skip_if_dependency_triggered=True,
        ),
        PipelineStage("SOURCE_RELIABILITY", priority=15, weight_multiplier=1.3),
        PipelineStage("SUSPICIOUS_KEYWORDS", priority=20, weight_multiplier=1.35),
        PipelineStage("METADATA_COMPLETENESS", priority=25, weight_multiplier=1.3),
        PipelineStage("PUBLICATION_DATE", priority=30),
        PipelineStage("HEADLINE_CONSISTENCY", priority=35),
        PipelineStage("URL_STRUCTURE", priority=40),
    ]
    return VerificationPipeline("health_strict", stages)


EXTENDED_PIPELINE_BUILDERS = {
    "wire_fast": build_wire_fast_pipeline,
    "forensic_deep": build_forensic_deep_pipeline,
    "health_strict": build_health_strict_pipeline,
}
