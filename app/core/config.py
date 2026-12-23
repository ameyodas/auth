from __future__ import annotations

import json
import os
from dataclasses import dataclass, is_dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

CONFIG_DIR = Path(os.getenv("CONFIG_DIR", ".config"))


@dataclass
class Settings:
    @dataclass
    class Master:
        SERVICE_PORT: int = 8010
        AUTO_GENERATE_KEYS: bool = False

    @dataclass
    class Auth:
        JWT_PRIVATE_KEY_PATH: str | None = ".keys/private_key.pem"
        JWT_PUBLIC_KEY_PATH: str | None = ".keys/public_key.pem"
        JWT_ALGORITHM: str = "RS256"
        JWT_EXPIRE_HOURS: int = 8
        COOKIE_SECURE: bool = True
        COOKIE_HTTPONLY: bool = True

    @dataclass
    class Db:
        DATABASE_URL: str | None = None
        DB_ENCRYPTION_KEY_PATH: str | None = ".keys/db_encryption.key"

    @dataclass
    class Tenant:
        ID: str | None = "default"

    @dataclass
    class Socials:
        GOOGLE: str | None = None

    def __init__(self, path: Path = CONFIG_DIR / "settings.json") -> None:
        super().__init__()
        self.path = path
        self._instantiate()
        self._load()

    def _instantiate(self) -> None:
        for name in dir(self.__class__):
            if name.startswith("__") or name.startswith("_"):
                continue
            attr = getattr(self.__class__, name)
            if isinstance(attr, type) and is_dataclass(attr):
                setattr(self, name.lower(), attr())

    def _load(self) -> None:
        try:
            if self.path.exists():
                with open(self.path, encoding="utf-8") as f:
                    data = json.load(f)

                env_prefix = "{{env:"
                env_suffix = "}}"

                for cls, cls_data in data.items():
                    if hasattr(self, cls):
                        cls_obj = getattr(self, cls)
                        if is_dataclass(cls_obj):
                            for k, v in cls_data.items():
                                upper_k = k.upper()
                                if (
                                    isinstance(v, str)
                                    and v.startswith(env_prefix)
                                    and v.endswith(env_suffix)
                                ):
                                    env_key = v[
                                        len(env_prefix) : -len(env_suffix)
                                    ].strip()
                                    v = os.getenv(env_key, v) if env_key else v
                                if hasattr(cls_obj, upper_k):
                                    setattr(cls_obj, upper_k, v)

        except Exception as e:
            print(f"Error loading {self.path}: {e}")


class Permissions:
    def __init__(self, path: Path = CONFIG_DIR / "security.json") -> None:
        self.path = path
        self.role_permissions: dict = {}
        self.clients: dict = {}
        self._load()

    def _load(self) -> None:
        try:
            if self.path.exists():
                with open(self.path, encoding="utf-8") as f:
                    permissions_data = json.load(f)
                self.role_permissions = permissions_data.get("role_permissions", {})
                self.clients = permissions_data.get("clients", {})

        except Exception as e:
            print(f"Error loading {self.path}: {e}")


settings = Settings()
permissions = Permissions()


def reload_config() -> None:
    global settings
    settings = Settings()
    global permissions
    permissions = Permissions()


def get_project_version() -> str:
    import tomllib

    try:
        pyproject_path = (
            Path(__file__).resolve().parent.parent.parent / "pyproject.toml"
        )
        with open(pyproject_path, "rb") as f:
            data = tomllib.load(f)
        return data["project"]["version"]
    except Exception:
        return "0.1.0"
