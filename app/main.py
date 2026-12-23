import asyncio
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import auth_router, health_router
from app.core.config import get_project_version, settings
from app.core.exceptions import AppServiceError
from app.core.middleware import GatewayAuthMiddleware
from app.core.tasks import cleanup_expired_tokens_loop


@asynccontextmanager
async def lifespan(app: FastAPI):
    cleanup_task = asyncio.create_task(
        cleanup_expired_tokens_loop(interval_seconds=3600)
    )
    yield
    cleanup_task.cancel()


app = FastAPI(
    title="Auth API",
    version=get_project_version(),
    lifespan=lifespan,
)
app.add_middleware(GatewayAuthMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_error_code(status_code: int) -> str:
    mapping = {
        status.HTTP_400_BAD_REQUEST: "BAD_REQUEST",
        status.HTTP_401_UNAUTHORIZED: "UNAUTHORIZED",
        status.HTTP_403_FORBIDDEN: "FORBIDDEN",
        status.HTTP_404_NOT_FOUND: "NOT_FOUND",
        status.HTTP_409_CONFLICT: "CONFLICT",
        status.HTTP_422_UNPROCESSABLE_CONTENT: "VALIDATION_ERROR",
        status.HTTP_500_INTERNAL_SERVER_ERROR: "INTERNAL_SERVER_ERROR",
        status.HTTP_502_BAD_GATEWAY: "BAD_GATEWAY",
        status.HTTP_503_SERVICE_UNAVAILABLE: "SERVICE_UNAVAILABLE",
    }
    return mapping.get(status_code, "ERROR")


@app.exception_handler(AppServiceError)
async def app_service_exception_handler(request: Request, exc: AppServiceError):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "status": "error",
            "error_code": get_error_code(exc.status_code),
            "detail": exc.detail,
        },
    )


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "status": "error",
            "error_code": get_error_code(exc.status_code),
            "detail": exc.detail,
        },
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={
            "status": "error",
            "error_code": "VALIDATION_ERROR",
            "detail": "Request validation error",
        },
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "status": "error",
            "error_code": "INTERNAL_SERVER_ERROR",
            "detail": str(exc),
        },
    )


app.include_router(auth_router, prefix="/auth", tags=["auth"])
app.include_router(health_router, prefix="/health")


def main():
    uvicorn.run("app.main:app", host="0.0.0.0", port=settings.master.SERVICE_PORT)


if __name__ == "__main__":
    main()
