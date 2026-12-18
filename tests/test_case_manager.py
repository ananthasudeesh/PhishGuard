import pytest

from backend.case_manager import (
    create_case,
    get_case,
    list_cases,
    update_case,
    sanitize_target,
)
from phishguard.models import AnalysisResult, Verdict


@pytest.fixture
def db(tmp_path):
    return tmp_path / "cases.sqlite3"


@pytest.fixture
def result():
    return AnalysisResult(
        analyzer="URL",
        target="https://example.org/login?token=secret",
        score=45,
        verdict=Verdict.SUSPICIOUS,
        confidence=0.75,
    )


def test_case_creation(db, result):
    case = create_case(result, db_path=db)
    assert case["status"] == "open"
    assert case["risk_score"] == 45
    assert case["priority"] == "P3"
    assert case["severity"] == "medium"


def test_target_sanitization(db, result):
    case = create_case(result, db_path=db)
    assert case["target"] == "example.org"
    assert "secret" not in case["target"]


def test_case_retrieval(db, result):
    case = create_case(result, db_path=db)
    retrieved = get_case(case["case_id"], db_path=db)
    assert retrieved == case


def test_case_listing(db, result):
    create_case(result, db_path=db)
    assert len(list_cases(db_path=db)) == 1


def test_status_transition(db, result):
    case = create_case(result, db_path=db)
    updated = update_case(
        case["case_id"],
        status="investigating",
        db_path=db,
    )
    assert updated["status"] == "investigating"


def test_invalid_transition(db, result):
    case = create_case(result, db_path=db)

    with pytest.raises(ValueError):
        update_case(
            case["case_id"],
            status="closed",
            db_path=db,
        )


def test_analyst_notes(db, result):
    case = create_case(result, db_path=db)

    update_case(
        case["case_id"],
        analyst_notes="Investigation completed.",
        db_path=db,
    )

    saved = get_case(case["case_id"], db_path=db)
    assert saved["analyst_notes"] == (
        "Investigation completed."
    )


def test_status_filter(db, result):
    create_case(result, db_path=db)
    assert len(list_cases(status="open", db_path=db)) == 1
    assert list_cases(
        status="closed", db_path=db
    ) == []


def test_missing_case(db):
    assert get_case("PG-NOT-FOUND", db_path=db) is None


def test_qr_privacy():
    assert sanitize_target(
        "qr", "private QR content"
    ) == "[QR code investigation]"
