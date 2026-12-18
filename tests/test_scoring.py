from phishguard.models import Severity, Signal, Verdict
from phishguard.scoring import finalize, score_signals, verdict_for


def signal(identifier: str, weight: int, severity: Severity = Severity.MEDIUM) -> Signal:
    return Signal(
        id=identifier,
        title=identifier,
        severity=severity,
        category="test",
        description="test",
        weight=weight,
    )


def test_score_is_capped_and_deduplicated():
    signals = [signal("a", 60), signal("a", 80), signal("b", 50)]
    assert score_signals(signals) == 100


def test_verdict_thresholds():
    assert verdict_for(0, []) is Verdict.UNKNOWN
    assert verdict_for(0, [signal("info", 0, Severity.INFO)]) is Verdict.LIKELY_SAFE
    assert verdict_for(35, [signal("medium", 35)]) is Verdict.SUSPICIOUS
    assert verdict_for(70, [signal("high", 70)]) is Verdict.MALICIOUS


def test_finalize_sets_summary_and_recommendations():
    result = finalize(
        type(
            "Result",
            (),
            {
                "signals": [signal("credentials", 40, Severity.HIGH)],
                "metadata": {"url": "https://example.com"},
                "summary": "",
                "recommendations": [],
                "error": None,
                "analyzer": "test",
                "target": "test",
                "score": 0,
                "verdict": Verdict.UNKNOWN,
                "confidence": 0.0,
            },
        )()
    )
    assert result.score == 40
    assert result.verdict is Verdict.SUSPICIOUS
    assert result.summary
    assert result.recommendations


def test_duplicate_effective_weight():
    from dataclasses import replace

    first = replace(
        signal("duplicate", 60),
        confidence=0.5
    )
    second = signal("duplicate", 50)

    assert score_signals([first, second]) == 50
    assert score_signals([second, first]) == 50


def test_duplicate_score_not_inflated():
    indicator = signal("duplicate", 20)

    assert score_signals([indicator] * 10) == 20


def test_duplicate_confidence_not_inflated():
    from phishguard.scoring import confidence_for

    indicator = signal("confidence", 30)

    assert confidence_for([indicator]) == confidence_for(
        [indicator] * 10
    )


def test_verdict_boundary_values():
    for score, expected in [
        (34, Verdict.LIKELY_SAFE),
        (35, Verdict.SUSPICIOUS),
        (69, Verdict.SUSPICIOUS),
        (70, Verdict.MALICIOUS),
    ]:
        assert verdict_for(
            score, [signal("boundary", score)]
        ) is expected


def test_weak_critical_duplicate_does_not_escalate():
    from phishguard.models import AnalysisResult

    result = AnalysisResult(
        analyzer="test",
        target="synthetic-test"
    )

    result.add(signal("duplicate", 55, Severity.MEDIUM))
    result.add(signal("duplicate", 5, Severity.CRITICAL))

    finalize(result)

    assert result.score == 55
    assert result.verdict is Verdict.SUSPICIOUS


def test_genuine_critical_signal_escalates():
    indicator = signal("critical", 55, Severity.CRITICAL)

    assert verdict_for(55, [indicator]) is Verdict.MALICIOUS


def test_failed_analysis_returns_unknown():
    from phishguard.models import AnalysisResult

    result = AnalysisResult(
        analyzer="test",
        target="synthetic-test",
        error="Simulated analysis failure"
    )

    result.add(signal("critical", 85, Severity.CRITICAL))

    finalize(result)

    assert result.score == 0
    assert result.verdict is Verdict.UNKNOWN
    assert result.confidence == 0.0
    assert result.error
