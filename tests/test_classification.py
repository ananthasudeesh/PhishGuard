from phishguard.models import (
    AnalysisResult,
    Signal,
    Severity,
    Verdict,
)
from phishguard.classification import classify_incident
from phishguard.mitre import get_technique, list_techniques


def make_result(
    analyzer="URL",
    verdict=Verdict.SUSPICIOUS,
    signal_id="url.financial_credential_context",
    weight=35,
):
    result = AnalysisResult(
        analyzer=analyzer,
        target="https://example.org",
        verdict=verdict,
        score=weight,
    )

    result.add(
        Signal(
            id=signal_id,
            title="Synthetic test indicator",
            severity=Severity.MEDIUM,
            category="credentials",
            description="Controlled test evidence",
            weight=weight,
        )
    )

    return result


def test_mitre_registry():
    technique = get_technique("T1056.003")

    assert technique["name"] == "Web Portal Capture"
    assert technique["tactic_id"] == "TA0006"


def test_unknown_technique():
    assert get_technique("INVALID") is None


def test_registry_unique_ids():
    ids = [
        item["technique_id"]
        for item in list_techniques()
    ]

    assert len(ids) == len(set(ids))


def test_low_risk_classification():
    result = make_result(verdict=Verdict.LIKELY_SAFE)

    classification = classify_incident(result)

    assert classification["category"] == "low_risk"
    assert classification["mitre_techniques"] == []


def test_credential_phishing():
    classification = classify_incident(make_result())

    assert classification["category"] == "credential_phishing"

    assert any(
        item["technique_id"] == "T1056.003"
        for item in classification["mitre_techniques"]
    )


def test_brand_impersonation():
    result = make_result(
        signal_id="url.brand_lookalike"
    )

    assert (
        classify_incident(result)["category"]
        == "impersonation"
    )


def test_suspicious_file():
    result = make_result(
        analyzer="File",
        signal_id="file.double_extension",
    )

    classification = classify_incident(result)

    assert classification["category"] == "suspicious_file"

    assert any(
        item["technique_id"] == "T1036"
        for item in classification["mitre_techniques"]
    )


def test_nested_email_link():
    result = make_result(
        analyzer="Email",
        signal_id=(
            "email.url_1.url.financial_credential_context"
        ),
    )

    classification = classify_incident(result)

    ids = {
        item["technique_id"]
        for item in classification["mitre_techniques"]
    }

    assert "T1566.002" in ids
    assert "T1056.003" in ids


def test_zero_weight_signal():
    result = make_result(weight=0)

    classification = classify_incident(result)

    assert classification["mitre_techniques"] == []


def test_failed_analysis():
    result = make_result()
    result.error = "Synthetic analysis failure"

    classification = classify_incident(result)

    assert classification["category"] == "inconclusive"
    assert classification["mitre_techniques"] == []


def test_potential_mapping_only():
    classification = classify_incident(make_result())

    assert all(
        item["assessment"] == "potential"
        for item in classification["mitre_techniques"]
    )


def test_recommendations_available():
    classification = classify_incident(make_result())

    assert classification["recommendations"]
