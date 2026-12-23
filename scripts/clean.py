import argparse
import os
import shutil
import subprocess
import sys

# Ensure backend root is in PYTHONPATH
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import MetaData

from app.core.config import settings
from app.core.database import engine


def clean_db():
    print("[*] Cleaning database...")
    db_url = settings.db.DATABASE_URL or "sqlite:///./.db/auth.db"

    if db_url.startswith("sqlite"):
        # For SQLite, the most robust way to clean is to delete the file.
        db_path = db_url.replace("sqlite:///", "")
        if os.path.exists(db_path):
            os.remove(db_path)
            print(f"[+] Deleted SQLite database file: {db_path}")
        else:
            print(f"[-] SQLite database file not found: {db_path}")
    else:
        # For PostgreSQL/MySQL, reflect all existing tables and drop them.
        print("[*] Reflecting database schema and dropping all tables...")
        meta = MetaData()
        meta.reflect(bind=engine)
        meta.drop_all(bind=engine)
        print("[+] All tables dropped.")


def clean_cache():
    print("[*] Cleaning cache directories...")
    backend_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    removed_count = 0

    for root, dirs, files in os.walk(backend_root):
        for d in [".pytest_cache", "__pycache__", ".ruff_cache", "auth.egg-info"]:
            if d in dirs:
                dir_path = os.path.join(root, d)
                shutil.rmtree(dir_path)
                removed_count += 1
                dirs.remove(d)  # Prevent descending into the deleted directory

        # Delete coverage files or pytest logs
        for f in [".coverage"]:
            if f in files:
                file_path = os.path.join(root, f)
                os.remove(file_path)
                removed_count += 1

    print(f"[+] Removed {removed_count} cache directories/files.")


def init_db():
    print("[*] Initializing database via Alembic...")
    try:
        subprocess.run(
            ["uv", "run", "alembic", "upgrade", "head"],
            check=True,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        )
        print("[+] Database initialized successfully.")
    except subprocess.CalledProcessError as e:
        print(f"[!] Alembic initialization failed: {e}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Clean backend database and local cache."
    )
    parser.add_argument("--db", action="store_true", help="Clean the database.")
    parser.add_argument(
        "--cache",
        action="store_true",
        help="Clean cache directories (__pycache__, .pytest_cache).",
    )
    parser.add_argument(
        "--all", action="store_true", help="Clean both database and cache."
    )
    parser.add_argument(
        "--init",
        action="store_true",
        help="Re-initialize the database using Alembic after cleaning.",
    )

    args = parser.parse_args()

    if args.all:
        args.db = True
        args.cache = True

    if not (args.db or args.cache):
        parser.print_help()
        print("\n[!] Please specify at least one flag to execute, e.g., --all")
        sys.exit(0)

    if args.cache:
        clean_cache()

    if args.db:
        clean_db()
        if args.init:
            init_db()


if __name__ == "__main__":
    main()
