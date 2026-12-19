"""Automated tests for SOC analytics and history."""

import csv
import io

from datetime import datetime, timezone

import pytest

from backend.analytics import get_analytics
from backend.analytics_export import (
    export_investigations,
    safe_cell,
)
from backend.investigation_history import get_history
from backend.case_manager import create_case
from phishguard.models import AnalysisResult, Verdict


@pytest.fixture
def populated_db(tmp_path):

    db = tmp_path / "analytics.sqlite3"

    classification = {
        "category": "credential_phishing",
        "label": "Suspected Credential Phishing",
        "mitre_techniques": [
            {
                "technique_id": "T1056.003",
                "name": "Web Portal Capture",
            },
            {
                "technique_id": "T1056.003",
                "name": "Web Portal Capture",
            },
        ],
    }

    create_case(
        AnalysisResult(
            analyzer="URL",
            target="https://example.org/login?token=secret",
            score=45,
            verdict=Verdict.SUSPICIOUS,
            confidence=0.75,
        ),
        db_path=db,
        classification=classification,
    )

    create_case(
        AnalysisResult(
            analyzer="File",
            target="private-document.txt",
            score=0,
            verdict=Verdict.LIKELY_SAFE,
            confidence=0.80,
        ),
        db_path=db,
    )

    return db


def test_empty_analytics(tmp_path):
    data = get_analytics(tmp_path / "empty.sqlite3")
    assert data["summary"]["total_investigations"] == 0
    assert data["summary"]["resolution_rate"] == 0


def test_total_investigations(populated_db):
    data = get_analytics(populated_db)
    assert data["summary"]["total_investigations"] == 2


def test_verdict_distribution(populated_db):
    data = get_analytics(populated_db)
    assert data["summary"]["suspicious_cases"] == 1
    assert data["summary"]["likely_safe_cases"] == 1


def test_average_risk(populated_db):
    data = get_analytics(populated_db)
    assert data["summary"]["average_risk_score"] == 22.5


def test_active_cases(populated_db):
    data = get_analytics(populated_db)
    assert data["summary"]["active_cases"] == 2


def test_mitre_deduplication(populated_db):
    data = get_analytics(populated_db)
    techniques = data["top_mitre_techniques"]

    assert len(techniques) == 1
    assert techniques[0]["technique_id"] == "T1056.003"
    assert techniques[0]["count"] == 1


def test_timeline(populated_db):
    data = get_analytics(populated_db)
    assert len(data["timeline"]) == 30
    assert sum(day["count"] for day in data["timeline"]) == 2


def test_analyzer_filter(populated_db):
    data = get_history(
        analyzer="url",
        db_path=populated_db,
    )

    assert data["total"] == 1
    assert data["investigations"][0]["analyzer"] == "url"


def test_verdict_filter(populated_db):
    data = get_history(
        verdict="suspicious",
        db_path=populated_db,
    )

    assert data["total"] == 1


def test_category_filter(populated_db):
    data = get_history(
        category="credential_phishing",
        db_path=populated_db,
    )

    assert data["total"] == 1


def test_pagination(populated_db):
    first = get_history(
        page=1,
        limit=1,
        db_path=populated_db,
    )

    second = get_history(
        page=2,
        limit=1,
        db_path=populated_db,
    )

    assert first["total_pages"] == 2
    assert len(first["investigations"]) == 1

    assert (
        first["investigations"][0]["case_id"]
        != second["investigations"][0]["case_id"]
    )


def test_date_filter(populated_db):
    today = datetime.now(timezone.utc).date().isoformat()

    data = get_history(
        start_date=today,
        end_date=today,
        db_path=populated_db,
    )

    assert data["total"] == 2


def test_invalid_date_range(populated_db):
    with pytest.raises(ValueError):
        get_history(
            start_date="2026-12-31",
            end_date="2026-12-01",
            db_path=populated_db,
        )


def test_csv_privacy(populated_db):
    content = export_investigations(populated_db)

    reader = csv.DictReader(io.StringIO(content))
    rows = list(reader)

    assert len(rows) == 2
    assert "target" not in reader.fieldnames
    assert "analyst_notes" not in reader.fieldnames
    assert "token=secret" not in content
    assert "private-document.txt" not in content


def test_csv_formula_protection():
    for value in (
        "=1+1",
        "+123",
        "-123",
        "@SUM(A1)",
        "  =1+1",
        "\t=1+1",
    ):
        assert safe_cell(value).startswith("'")

    assert safe_cell(45) == 45
    assert safe_cell("suspicious") == "suspicious"
