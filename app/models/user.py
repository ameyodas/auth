from datetime import UTC, datetime

from sqlalchemy import ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(unique=True)
    password_hash: Mapped[str]
    role: Mapped[str]

    # Relationship to social identities
    social_identities: Mapped[list["UserSocialIdentity"]] = relationship(
        "UserSocialIdentity", back_populates="user", cascade="all, delete-orphan"
    )


class UserRefreshToken(Base):
    __tablename__ = "user_refresh_tokens"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(unique=True, index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(nullable=False)


class UserSocialIdentity(Base):
    __tablename__ = "user_social_identities"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(nullable=False)  # 'google'
    provider_user_id: Mapped[str] = mapped_column(nullable=False)  # Google unique sub
    linked_at: Mapped[datetime] = mapped_column(default=datetime.now(UTC))

    user: Mapped["User"] = relationship("User", back_populates="social_identities")
