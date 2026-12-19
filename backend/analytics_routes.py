"""SOC analytics REST API."""

from fastapi import APIRouter

from backend.analytics import get_analytics

router = APIRouter(
    prefix="/api/analytics",
    tags=["SOC Analytics"],
)


@router.get("/summary")
def analytics_summary():
    """Return aggregated SOC investigation metrics."""

    return get_analytics()


from fastapi.responses import Response
from backend.analytics_export import export_investigations


@router.get("/export/csv")
def download_investigation_csv():

    return Response(
        content=export_investigations(),
        media_type="text/csv",
        headers={
            "Content-Disposition":
                'attachment; filename="phishguard-investigations.csv"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


from datetime import date
from typing import Literal

from fastapi import HTTPException, Query
from backend.investigation_history import get_history


@router.get("/history")
def investigation_history(
    analyzer: Literal[
        "url", "email", "qr", "file", "social"
    ] | None = None,

    verdict: Literal[
        "likely_safe", "suspicious",
        "malicious", "unknown"
    ] | None = None,

    severity: Literal[
        "low", "medium", "high",
        "critical", "unknown"
    ] | None = None,

    status: Literal[
        "open", "investigating", "escalated",
        "resolved", "closed"
    ] | None = None,

    category: str | None = Query(
        default=None, max_length=100
    ),

    start_date: date | None = None,
    end_date: date | None = None,

    page: int = Query(default=1, ge=1, le=100000),
    limit: int = Query(default=25, ge=1, le=100),
):

    try:
        return get_history(
            analyzer=analyzer,
            verdict=verdict,
            severity=severity,
            status=status,
            category=category,
            start_date=(
                start_date.isoformat()
                if start_date else None
            ),
            end_date=(
                end_date.isoformat()
                if end_date else None
            ),
            page=page,
            limit=limit,
        )

    except (ValueError, OverflowError) as exc:
        raise HTTPException(
            status_code=422,
            detail="Invalid history filter or date range.",
        ) from exc
