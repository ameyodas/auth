from fastapi import status


class AppServiceError(Exception):
    """Base class for all application/service domain errors."""

    def __init__(
        self, detail: str, status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    ):
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


class NotFoundError(AppServiceError):
    def __init__(self, detail: str = "Resource not found"):
        super().__init__(detail=detail, status_code=status.HTTP_404_NOT_FOUND)


class ForbiddenError(AppServiceError):
    def __init__(self, detail: str = "Forbidden"):
        super().__init__(detail=detail, status_code=status.HTTP_403_FORBIDDEN)


class UnauthorizedError(AppServiceError):
    def __init__(self, detail: str = "Unauthorized"):
        super().__init__(detail=detail, status_code=status.HTTP_401_UNAUTHORIZED)


class ConflictError(AppServiceError):
    def __init__(self, detail: str = "Conflict"):
        super().__init__(detail=detail, status_code=status.HTTP_409_CONFLICT)


class BadRequestError(AppServiceError):
    def __init__(self, detail: str = "Bad Request"):
        super().__init__(detail=detail, status_code=status.HTTP_400_BAD_REQUEST)


class ServiceUnavailableError(AppServiceError):
    def __init__(self, detail: str = "Service Unavailable"):
        super().__init__(detail=detail, status_code=status.HTTP_503_SERVICE_UNAVAILABLE)
