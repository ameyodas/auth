from datetime import UTC, datetime, timedelta

from app.core.tasks import delete_expired_tokens_sync
from app.models.user import User, UserRefreshToken


def test_delete_expired_tokens_sync(db_session):
    # 1. Setup mock user
    user = User(
        id="test-user-1",
        email="test1@example.com",
        password_hash="hashed",
        role="user",
    )
    db_session.add(user)
    db_session.commit()

    # 2. Add an expired token
    expired_token = UserRefreshToken(
        user_id="test-user-1",
        token_hash="expired-hash",
        expires_at=datetime.now(UTC) - timedelta(days=1),
    )
    db_session.add(expired_token)

    # 3. Add a valid token
    valid_token = UserRefreshToken(
        user_id="test-user-1",
        token_hash="valid-hash",
        expires_at=datetime.now(UTC) + timedelta(days=1),
    )
    db_session.add(valid_token)
    db_session.commit()

    # 4. Run cleanup using the test db_session
    deleted_count = delete_expired_tokens_sync(db=db_session)
    assert (
        deleted_count >= 1
    )  # May be more if other tests left tokens, but at least ours

    # 5. Verify database state for our specific user
    remaining_tokens = (
        db_session.query(UserRefreshToken)
        .filter(UserRefreshToken.user_id == "test-user-1")
        .all()
    )
    assert len(remaining_tokens) == 1
    assert remaining_tokens[0].token_hash == "valid-hash"
