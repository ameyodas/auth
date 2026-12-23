import asyncio
import logging
from datetime import UTC, datetime

from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.user import UserRefreshToken

logger = logging.getLogger(__name__)


def delete_expired_tokens_sync(db: Session = None) -> int:
    """Synchronous function to delete expired tokens from the DB."""
    session = db or SessionLocal()
    try:
        now = datetime.now(UTC)
        # Find and delete all expired tokens
        deleted_count = (
            session.query(UserRefreshToken)
            .filter(UserRefreshToken.expires_at < now)
            .delete(synchronize_session=False)
        )
        session.commit()
        if deleted_count > 0:
            logger.info(f"Cleaned up {deleted_count} expired refresh tokens.")
        return deleted_count
    except Exception as e:
        session.rollback()
        logger.error(f"Error cleaning up expired tokens: {e}")
        return 0
    finally:
        if db is None:
            session.close()


async def cleanup_expired_tokens_loop(interval_seconds: int = 3600):
    """
    Background asyncio task that periodically cleans up expired tokens.
    Designed to run during the FastAPI lifespan.
    """
    logger.info(f"Starting expired token cleanup task (interval: {interval_seconds}s)")
    try:
        while True:
            # Execute the sync DB deletion in a threadpool to avoid blocking the event loop
            await run_in_threadpool(delete_expired_tokens_sync)
            await asyncio.sleep(interval_seconds)
    except asyncio.CancelledError:
        logger.info("Expired token cleanup task was cancelled.")
        raise
    except Exception as e:
        logger.error(f"Expired token cleanup task encountered an error: {e}")
