from fastapi import Request

from app.core.config import permissions
from app.core.exceptions import ForbiddenError, UnauthorizedError


class PermissionChecker:
    def __init__(self, required_permission: str):
        self.required_permission = required_permission

    def __call__(self, request: Request) -> dict:
        # Check if this is an M2M (Machine-to-Machine) service request
        is_service = getattr(request.state, "is_service", False)
        if is_service:
            scopes = getattr(request.state, "scopes", [])
            if self.required_permission not in scopes:
                raise ForbiddenError(
                    "Service does not have permission to perform this action."
                )
            return {
                "sub": getattr(request.state, "client_id", ""),
                "is_service": True,
                "scopes": scopes,
            }

        # Otherwise, fall back to Human User verification
        user = getattr(request.state, "user", None)
        if not user:
            raise UnauthorizedError("Not authenticated")

        user_role = user.get("role")
        user_permissions = permissions.role_permissions.get(user_role, [])

        if self.required_permission not in user_permissions:
            raise ForbiddenError("You do not have permission to perform this action.")
        return user
