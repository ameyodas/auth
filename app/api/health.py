from fastapi import APIRouter

from app.core.config import get_project_version

router = APIRouter()


@router.get("", tags=["health"])
def health_check():
    return {"status": "healthy", "version": get_project_version()}
