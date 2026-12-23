import argparse
import sys
import uuid

from app.core.config import permissions
from app.core.database import SessionLocal, init_db
from app.core.security import hash_password
from app.models import User


def provision_user():
    parser = argparse.ArgumentParser(
        description="Provision a user with a specific role."
    )
    parser.add_argument("--email", required=True, help="User email")
    parser.add_argument("--password", required=True, help="User password")
    parser.add_argument("--role", required=True, help="User role")
    args = parser.parse_args()

    email = args.email.strip()
    password = args.password
    role = args.role.strip().lower()

    if role not in permissions.role_permissions:
        valid_roles = ", ".join(permissions.role_permissions.keys())
        print(f"Error: Invalid role '{role}'. Must be one of: {valid_roles}")
        sys.exit(1)

    try:
        init_db()
        db = SessionLocal()
        try:
            existing = db.query(User).filter(User.email == email).first()
            if existing:
                print(f"User {email} already exists.")
                sys.exit(0)

            admin_user = User(
                id=str(uuid.uuid4()),
                email=email,
                password_hash=hash_password(password),
                role=role,
            )
            db.add(admin_user)
            db.commit()
            print(f"Provisioned user: {email} with role: {role}")
        finally:
            db.close()
    except Exception as e:
        print(f"Error provisioning user: {e}")
        sys.exit(1)


if __name__ == "__main__":
    provision_user()
