"""REST API for SOC investigation management."""

from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from backend.case_manager import (
    list_cases,
    get_case,
    update_case
)

router = APIRouter(
    prefix="/api/cases",
    tags=["SOC Case Management"]
)

CaseStatus = Literal[
    "open",
    "investigating",
    "escalated",
    "resolved",
    "closed"
]


class CaseUpdateRequest(BaseModel):

    status: CaseStatus | None = None

    analyst_notes: str | None = Field(
        default=None,
        max_length=5000
    )


@router.get("")
def retrieve_cases(
    status: CaseStatus | None = None,
    limit: int = Query(default=100, ge=1, le=500)
):

    cases = list_cases(
        status=status,
        limit=limit
    )

    return {
        "count": len(cases),
        "cases": cases
    }


@router.get("/{case_id}")
def retrieve_case(case_id: str):

    case = get_case(case_id)

    if case is None:
        raise HTTPException(
            status_code=404,
            detail="Investigation case not found."
        )

    return case


@router.patch("/{case_id}")
def modify_case(
    case_id: str,
    request: CaseUpdateRequest
):

    if (
        request.status is None
        and request.analyst_notes is None
    ):
        raise HTTPException(
            status_code=422,
            detail="No case updates supplied."
        )

    try:

        case = update_case(
            case_id,
            status=request.status,
            analyst_notes=request.analyst_notes
        )

    except ValueError as exc:

        raise HTTPException(
            status_code=409,
            detail=str(exc)
        ) from exc

    if case is None:
        raise HTTPException(
            status_code=404,
            detail="Investigation case not found."
        )

    return case


from backend.investigation_store import save_investigation


class CaseCreateRequest(BaseModel):

    investigation_token: str = Field(
        min_length=32,
        max_length=128
    )


@router.post("", status_code=201)
def create_investigation_case(
    request: CaseCreateRequest
):

    case = save_investigation(
        request.investigation_token
    )

    if case is None:
        raise HTTPException(
            status_code=404,
            detail=(
                "Investigation token is invalid, "
                "expired or already used."
            )
        )

    return case
