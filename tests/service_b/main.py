import httpx2
from auth_client import M2MAuth
from fastapi import FastAPI, HTTPException

app = FastAPI(title="Service B")

AUTH_URL = "http://localhost:8010/auth"
SERVICE_A_URL = "http://localhost:8020"

# Same as registered in the auth service
M2M_CLIENT_ID = "test-service-b"
M2M_CLIENT_SECRET = "super-secret-key-b"

# Instantiate the M2MAuth handler
m2m_auth = M2MAuth(M2M_CLIENT_ID, M2M_CLIENT_SECRET, f"{AUTH_URL}/token")


@app.post("/api/trigger-a")
async def trigger_a():
    # Calling Service A is now clean: the M2MAuth class handles token fetching,
    # expiration, caching, and authorization headers automatically.
    async with httpx2.AsyncClient(auth=m2m_auth) as client:
        try:
            response = await client.get(f"{SERVICE_A_URL}/api/do-work")
            response.raise_for_status()
            return response.json()
        except httpx2.HTTPStatusError as e:
            raise HTTPException(
                status_code=e.response.status_code,
                detail=f"Service A returned an error: {e.response.text}",
            ) from e
        except Exception as e:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to call Service A via automated M2M: {e}",
            ) from e


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8030)
