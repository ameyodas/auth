from auth_client import PermissionChecker, ServiceAuthMiddleware
from fastapi import Depends, FastAPI

app = FastAPI(title="Service A")

# Register the central verification middleware
app.add_middleware(
    ServiceAuthMiddleware,
    auth_service_url="http://localhost:8010",
    public_paths=["/docs", "/health"],
)


@app.get("/api/do-work")
def do_work(auth_context: dict = Depends(PermissionChecker("resource:read"))):
    return {
        "status": "success",
        "msg": "Job completed successfully by Service A",
        "caller_type": "Service" if auth_context["is_service"] else "User",
        "subject": auth_context["sub"],
        "scopes": auth_context["scopes"],
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8020)
