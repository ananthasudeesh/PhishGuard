from fastapi import APIRouter, Depends, HTTPException

from backend.authorization import get_current_identity
from backend.user_profile import get_user_profile

router = APIRouter(
    prefix="/api/auth",
    tags=["User Profile"],
)


@router.get("/profile")
def read_profile(
    identity=Depends(get_current_identity),
):
    if identity.get("role") != "user":
        raise HTTPException(
            status_code=403,
            detail="Registered user access required.",
        )

    profile = get_user_profile(identity["user_id"])

    if profile is None:
        raise HTTPException(
            status_code=404,
            detail="Profile unavailable.",
        )

    return profile
