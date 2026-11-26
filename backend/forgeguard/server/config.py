from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def load_dotenv() -> None:
    """Load KEY=value lines from ./.env and backend/.env without overriding real env vars."""
    here = Path(__file__).resolve().parents[2]
    for f in (Path.cwd() / ".env", here / ".env"):
        if not f.exists():
            continue
        for line in f.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            v = v.split(" #", 1)[0].strip().strip('"').strip("'")
            os.environ.setdefault(k.strip(), v)


def _db_url(raw: str) -> tuple[str, dict]:
    """Accept Railway/Heroku style postgres:// URLs and translate sslmode for asyncpg."""
    connect_args: dict = {}
    if raw.startswith(("postgres://", "postgresql://")):
        raw = "postgresql+asyncpg://" + raw.split("://", 1)[1]
    if raw.startswith("postgresql+asyncpg://"):
        parts = urlsplit(raw)
        q = dict(parse_qsl(parts.query))
        mode = q.pop("sslmode", None)
        if mode and mode != "disable":
            connect_args["ssl"] = "require"
        raw = urlunsplit(parts._replace(query=urlencode(q)))
    return raw, connect_args


@dataclass
class Settings:
    database_url: str = ""
    connect_args: dict = field(default_factory=dict)
    admin_token: str = ""
    agent_token: str = ""
    cors_origins: list[str] = field(default_factory=lambda: ["*"])
    capability_secret: bytes = b""
    live_packages: bool = True
    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-120b"
    github_token: str = ""
    github_webhook_secret: str = ""
    webhook_label: str = "forgeguard"
    workdir: str = "./workspaces"
    max_turns: int = 40
    context_chars: int = 22000  # ~6k tokens/request: fits Groq free tier (8k TPM)
    public_url: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        url, args = _db_url(os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///./forgeguard.db"))
        admin = os.environ.get("FG_ADMIN_TOKEN", "")
        secret = os.environ.get("FG_CAPABILITY_SECRET") or (admin + "|forgeguard-capabilities")
        return cls(
            database_url=url,
            connect_args=args,
            admin_token=admin,
            agent_token=os.environ.get("FG_AGENT_TOKEN", ""),
            cors_origins=[o.strip() for o in os.environ.get("FG_CORS_ORIGINS", "*").split(",") if o.strip()],
            capability_secret=hashlib.sha256(secret.encode()).digest(),
            live_packages=os.environ.get("FG_OFFLINE", "").lower() not in ("1", "true", "yes"),
            groq_api_key=os.environ.get("GROQ_API_KEY", ""),
            groq_model=os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b"),
            github_token=os.environ.get("GITHUB_TOKEN", ""),
            github_webhook_secret=os.environ.get("FG_GITHUB_WEBHOOK_SECRET", ""),
            webhook_label=os.environ.get("FG_GITHUB_LABEL", "forgeguard"),
            workdir=os.environ.get("FG_WORKDIR", "./workspaces"),
            max_turns=int(os.environ.get("FG_AGENT_MAX_TURNS", "40")),
            context_chars=int(os.environ.get("FG_AGENT_CONTEXT_CHARS", "22000")),
            public_url=os.environ.get("FG_PUBLIC_URL", "").rstrip("/"),
        )
