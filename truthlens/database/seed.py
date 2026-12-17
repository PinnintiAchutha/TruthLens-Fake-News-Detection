"""Idempotent seed helpers for TruthLens roles, rules, sources, and keywords."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    BlockedDomain,
    NewsCategory,
    NewsSource,
    Permission,
    Role,
    SuspiciousKeyword,
    SystemSetting,
    TrustedDomain,
    User,
    VerificationRule,
)
from truthlens.security.hashing import hash_password

DEFAULT_PERMISSIONS: list[tuple[str, str]] = [
    ("verify:news", "Submit articles or URLs for rule-based verification"),
    ("view:history", "View verification history and detailed rule breakdowns"),
    ("manage:sources", "Manage trusted domains, blocked domains, and news sources"),
    ("manage:keywords", "Manage suspicious keyword dictionaries and weights"),
    ("moderate:news", "Moderate flagged articles and review user feedback"),
    ("export:reports", "Generate and download PDF and CSV verification reports"),
    ("view:analytics", "View platform-wide analytics and trend dashboards"),
    ("manage:users", "Manage user accounts and role assignments"),
    ("manage:system", "Configure system settings, backups, and verification rules"),
    ("view:audit", "View security audit logs and error tracking records"),
]

DEFAULT_ROLES: dict[str, tuple[str, list[str]]] = {
    "admin": ("Full platform administrator", [code for code, _ in DEFAULT_PERMISSIONS]),
    "moderator": (
        "Content & source registry moderator",
        [
            "verify:news",
            "view:history",
            "manage:sources",
            "manage:keywords",
            "moderate:news",
            "export:reports",
            "view:analytics",
        ],
    ),
    "analyst": (
        "Verification analyst",
        ["verify:news", "view:history", "export:reports", "view:analytics"],
    ),
    "viewer": ("Read-only viewer", ["view:history"]),
}

DEFAULT_CATEGORIES: list[tuple[str, str, str]] = [
    ("Politics", "politics", "Government, elections, policy, and legislation news"),
    ("Health & Science", "health-science", "Medical research and public health reports"),
    ("Technology", "technology", "Cybersecurity, software, and digital infrastructure"),
    ("Finance & Economy", "finance-economy", "Markets, central banks, and macroeconomic data"),
    ("World Affairs", "world-affairs", "International diplomacy and global institutions"),
    ("Social Media Viral", "social-viral", "Viral claims circulating across social platforms"),
    ("General", "general", "Uncategorized or cross-topic articles"),
]

DEFAULT_TRUSTED_DOMAINS: list[tuple[str, str, float, str]] = [
    ("reuters.com", "Reuters", 25.0, "Wire Service"),
    ("apnews.com", "Associated Press", 25.0, "Wire Service"),
    ("bbc.com", "BBC News", 22.0, "Public Broadcaster"),
    ("npr.org", "NPR", 22.0, "Public Broadcaster"),
    ("nature.com", "Nature Portfolio", 28.0, "Scientific Journal"),
    ("who.int", "World Health Organization", 28.0, "Public Health Authority"),
    ("cdc.gov", "Centers for Disease Control and Prevention", 28.0, "Public Health Authority"),
    ("pbs.org", "PBS", 20.0, "Public Broadcaster"),
]

DEFAULT_BLOCKED_DOMAINS: list[tuple[str, str, str, float]] = [
    (
        "clickbait-alerts.example",
        "Known fabricated viral hoax aggregator",
        "critical",
        45.0,
    ),
    (
        "secret-truth-exposed.example",
        "Repeatedly publishes unverified conspiracy hoaxes without attribution",
        "high",
        40.0,
    ),
    (
        "miracle-cure-daily.example",
        "Unverified medical misinformation storefront",
        "critical",
        45.0,
    ),
]

DEFAULT_SOURCES: list[tuple[str, str, str, str, float, bool, bool]] = [
    ("Reuters", "reuters.com", "UK/Global", "established_wire", 94.0, True, True),
    ("Associated Press", "apnews.com", "USA/Global", "established_wire", 94.0, True, True),
    ("BBC News", "bbc.com", "UK", "public_broadcaster", 90.0, True, True),
    ("Nature", "nature.com", "UK/Global", "peer_reviewed", 96.0, True, True),
    ("World Health Organization", "who.int", "Global", "official_agency", 95.0, True, True),
]

DEFAULT_KEYWORDS: list[tuple[str, str, float, bool, str]] = [
    ("shocking truth they don't want you to know", "conspiracy", 16.0, False, "Conspiracy framing"),
    ("100% proven miracle cure", "health_hoax", 18.0, False, "Absolute medical claim"),
    ("doctors hate this", "clickbait", 14.0, False, "Classic clickbait pattern"),
    ("share before it gets deleted", "urgency", 15.0, False, "Artificial viral urgency"),
    ("exposed!!", "sensationalism", 10.0, False, "Sensationalist exclamation marker"),
    ("mainstream media won't tell you", "conspiracy", 14.0, False, "Anti-institutional framing"),
    ("guaranteed overnight", "financial_scam", 15.0, False, "Implausible financial promise"),
    ("breaking exclusive leaked", "sensationalism", 11.0, False, "Unattributed leak claim"),
    ("forward this to everyone", "urgency", 12.0, False, "Chain-message viral trigger"),
    ("secret elites", "conspiracy", 13.0, False, "Vague conspiratorial attribution"),
    ("zero side effects", "health_hoax", 14.0, False, "Absolute medical safety claim"),
    ("you won't believe what happened next", "clickbait", 12.0, False, "Clickbait curiosity gap"),
]

DEFAULT_RULES: list[tuple[str, str, str, str, float, float, float]] = [
    (
        "DOMAIN_BLACKLIST",
        "Blocked Domain Check",
        "Applies high suspicion penalty when source domain matches the blocked domain registry.",
        "source",
        40.0,
        45.0,
        1.0,
    ),
    (
        "DOMAIN_WHITELIST",
        "Trusted Domain Verification",
        "Reduces suspicion score when source domain is in the verified trusted registry.",
        "source",
        25.0,
        25.0,
        1.0,
    ),
    (
        "SOURCE_RELIABILITY",
        "Source Metadata & Reliability Registry",
        "Adjusts score based on registered publisher reliability and editorial transparency.",
        "source",
        15.0,
        20.0,
        60.0,
    ),
    (
        "SUSPICIOUS_KEYWORDS",
        "Suspicious Keyword & Phrase Detection",
        "Matches article title and body against the configurable suspicious keyword dictionary.",
        "linguistic",
        10.0,
        35.0,
        1.0,
    ),
    (
        "URL_STRUCTURE",
        "URL Structure & Obfuscation Check",
        "Flags URL shorteners, IP-literal hosts, suspicious TLDs, and excessive query depth.",
        "technical",
        15.0,
        25.0,
        1.0,
    ),
    (
        "DUPLICATE_JACCARD",
        "Duplicate & Jaccard Content Similarity",
        "Detects exact content hashes and high 3-gram Jaccard overlap with prior submissions.",
        "similarity",
        15.0,
        25.0,
        0.65,
    ),
    (
        "REPEATED_PHRASES",
        "Repeated Phrase & Boilerplate Detection",
        "Identifies abnormal n-gram repetition indicative of template-generated spam or clickbait.",
        "linguistic",
        12.0,
        18.0,
        0.18,
    ),
    (
        "EXCESSIVE_PUNCTUATION",
        "Excessive Punctuation & ALL-CAPS Heuristic",
        "Flags abnormal exclamation/question mark density and shouting uppercase token ratios.",
        "linguistic",
        12.0,
        18.0,
        0.12,
    ),
    (
        "HEADLINE_CONSISTENCY",
        "Headline and Content Consistency Check",
        "Measures token overlap between headline and body to catch clickbait mismatches.",
        "consistency",
        15.0,
        20.0,
        0.20,
    ),
    (
        "PUBLICATION_DATE",
        "Publication Date & Recency Validation",
        "Flags missing publication timestamps, future-dated timestamps, or implausible years.",
        "metadata",
        10.0,
        15.0,
        1.0,
    ),
    (
        "METADATA_COMPLETENESS",
        "Author & Publisher Metadata Completeness",
        "Checks presence of author attribution, canonical URL, and baseline article length.",
        "metadata",
        10.0,
        15.0,
        2.0,
    ),
]

DEFAULT_SETTINGS: list[tuple[str, str, str, str]] = [
    ("site_title", "TruthLens", "string", "Display title in navbar and reports"),
    ("low_suspicion_max", "29.99", "float", "Upper bound for Low suspicion assessment"),
    ("medium_suspicion_max", "59.99", "float", "Upper bound for Medium suspicion assessment"),
    ("min_words_full_check", "25", "int", "Minimum word count for full rule assessment"),
    ("jaccard_duplicate_threshold", "0.65", "float", "3-gram Jaccard threshold for duplicates"),
    ("allow_public_registration", "true", "bool", "Allow self-service analyst registration"),
]


def seed_defaults(session: Session, *, create_demo_users: bool = False) -> dict[str, int]:
    """Idempotently populate baseline roles, permissions, rules, sources, and keywords."""
    created_counts: dict[str, int] = {}

    perm_map: dict[str, Permission] = {}
    perm_added = 0
    for code, desc in DEFAULT_PERMISSIONS:
        perm = session.scalar(select(Permission).where(Permission.code == code))
        if perm is None:
            perm = Permission(code=code, description=desc)
            session.add(perm)
            perm_added += 1
        perm_map[code] = perm
    session.flush()
    created_counts["permissions"] = perm_added

    role_map: dict[str, Role] = {}
    role_added = 0
    for role_name, (desc, perm_codes) in DEFAULT_ROLES.items():
        role = session.scalar(select(Role).where(Role.name == role_name))
        if role is None:
            role = Role(name=role_name, description=desc, is_system=True)
            role.permissions = [perm_map[c] for c in perm_codes]
            session.add(role)
            role_added += 1
        role_map[role_name] = role
    session.flush()
    created_counts["roles"] = role_added

    cat_added = 0
    for name, slug, desc in DEFAULT_CATEGORIES:
        if session.scalar(select(NewsCategory).where(NewsCategory.slug == slug)) is None:
            session.add(NewsCategory(name=name, slug=slug, description=desc))
            cat_added += 1
    created_counts["categories"] = cat_added

    td_added = 0
    for domain, org, weight, cat in DEFAULT_TRUSTED_DOMAINS:
        if session.scalar(select(TrustedDomain).where(TrustedDomain.domain == domain)) is None:
            session.add(
                TrustedDomain(
                    domain=domain,
                    organization_name=org,
                    trust_weight=weight,
                    category=cat,
                )
            )
            td_added += 1
    created_counts["trusted_domains"] = td_added

    bd_added = 0
    for domain, reason, sev, penalty in DEFAULT_BLOCKED_DOMAINS:
        if session.scalar(select(BlockedDomain).where(BlockedDomain.domain == domain)) is None:
            session.add(
                BlockedDomain(
                    domain=domain,
                    reason=reason,
                    severity=sev,
                    penalty_weight=penalty,
                )
            )
            bd_added += 1
    created_counts["blocked_domains"] = bd_added

    src_added = 0
    for name, domain, country, tier, rel, has_policy, has_contact in DEFAULT_SOURCES:
        if session.scalar(select(NewsSource).where(NewsSource.domain == domain)) is None:
            session.add(
                NewsSource(
                    name=name,
                    domain=domain,
                    country=country,
                    editorial_tier=tier,
                    reliability_score=rel,
                    has_editorial_policy=has_policy,
                    has_contact_info=has_contact,
                )
            )
            src_added += 1
    created_counts["news_sources"] = src_added

    kw_added = 0
    for phrase, cat, weight, is_regex, desc in DEFAULT_KEYWORDS:
        exists = session.scalar(
            select(SuspiciousKeyword).where(SuspiciousKeyword.phrase == phrase)
        )
        if exists is None:
            session.add(
                SuspiciousKeyword(
                    phrase=phrase,
                    category=cat,
                    weight=weight,
                    is_regex=is_regex,
                    description=desc,
                )
            )
            kw_added += 1
    created_counts["suspicious_keywords"] = kw_added

    rule_added = 0
    for code, name, desc, cat, weight, max_imp, threshold in DEFAULT_RULES:
        exists = session.scalar(
            select(VerificationRule).where(VerificationRule.rule_code == code)
        )
        if exists is None:
            session.add(
                VerificationRule(
                    rule_code=code,
                    name=name,
                    description=desc,
                    category=cat,
                    weight=weight,
                    max_impact=max_imp,
                    threshold_value=threshold,
                )
            )
            rule_added += 1
    created_counts["verification_rules"] = rule_added

    setting_added = 0
    for key, val, val_type, desc in DEFAULT_SETTINGS:
        if session.scalar(select(SystemSetting).where(SystemSetting.setting_key == key)) is None:
            session.add(
                SystemSetting(
                    setting_key=key,
                    setting_value=val,
                    value_type=val_type,
                    description=desc,
                )
            )
            setting_added += 1
    created_counts["system_settings"] = setting_added

    users_added = 0
    if create_demo_users:
        demo_accounts = [
            ("admin", "admin@truthlens.local", "System Administrator", "AdminPass!2026", "admin"),
            ("moderator", "mod@truthlens.local", "Lead Moderator", "ModPass!2026", "moderator"),
            (
                "analyst",
                "analyst@truthlens.local",
                "Verification Analyst",
                "AnalystPass!2026",
                "analyst",
            ),
        ]
        for username, email, full_name, pwd, rname in demo_accounts:
            if session.scalar(select(User).where(User.username == username)) is None:
                session.add(
                    User(
                        username=username,
                        email=email,
                        full_name=full_name,
                        password_hash=hash_password(pwd),
                        role_id=role_map[rname].id,
                    )
                )
                users_added += 1
    created_counts["users"] = users_added

    session.commit()
    return created_counts
