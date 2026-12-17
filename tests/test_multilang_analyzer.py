"""Unit tests for multi-language stopword, script, and spoofing analysis."""

from __future__ import annotations

from truthlens.verification.multilang import MultiLanguageAnalyzer


def test_multilang_detection_across_languages_and_scripts() -> None:
    analyzer = MultiLanguageAnalyzer()

    en = analyzer.analyze(
        "The central bank reported that inflation would ease after the policy review."
    )
    assert en.detected_language == "en"
    assert en.confidence >= 0.7

    es = analyzer.analyze(
        "Los ministros dijeron que esta medida tiene apoyo para todos los ciudadanos."
    )
    assert es.detected_language == "es"
    assert es.stopword_hits.get("es", 0) >= 3

    fr = analyzer.analyze(
        "Les chercheurs ont explique que cette etude avec des donnees est fiable."
    )
    assert fr.detected_language == "fr"

    de = analyzer.analyze(
        "Der Bericht und die Analyse sind nach der Sitzung nicht mehr geheim."
    )
    assert de.detected_language == "de"

    hi = analyzer.analyze("यह समाचार आधिकारिक रिपोर्ट के अनुसार सत्यापित किया गया है।")
    assert hi.detected_language == "hi"
    assert hi.script_counts.get("DEVANAGARI", 0) > 10


def test_multilang_obfuscation_and_region_mismatch() -> None:
    analyzer = MultiLanguageAnalyzer()

    # Mix Cyrillic 'а' (\u0430) and zero-width space inside English text
    spoofed = "Sh\u200bocking cl\u0430im from the secret report that they hid."
    res = analyzer.analyze(spoofed, declared_language="fr", declared_region="FR")

    assert res.zero_width_chars >= 1
    assert res.homoglyph_count >= 1
    assert res.mixed_script_tokens >= 1
    assert res.region_mismatch is True
    assert res.risk_score >= 25.0
    assert res.to_dict()["region_mismatch"] is True
