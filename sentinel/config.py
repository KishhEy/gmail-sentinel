"""Configuration loader for Gmail Sentinel."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv_if_present(env_path: Path) -> None:
    """Minimal .env loader so the bot works even without python-dotenv installed."""
    if not env_path.is_file():
        return
    try:
        from dotenv import load_dotenv  # type: ignore

        load_dotenv(env_path)
        return
    except ImportError:
        pass

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    mode: str = "demo"
    credentials_file: Path = Path("credentials.json")
    token_file: Path = Path("token.json")
    enable_labeling: bool = False
    db_path: Path = Path("gmail_sentinel.db")
    reports_dir: Path = Path("reports")
    security_alert_threshold: int = 50
    ai_provider: str = "none"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2"

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> "Config":
        root = base_dir or Path.cwd()
        _load_dotenv_if_present(root / ".env")
        return cls(
            mode=os.getenv("SENTINEL_MODE", "demo").strip().lower(),
            credentials_file=Path(os.getenv("GMAIL_CREDENTIALS_FILE", "credentials.json")),
            token_file=Path(os.getenv("GMAIL_TOKEN_FILE", "token.json")),
            enable_labeling=_as_bool(os.getenv("GMAIL_ENABLE_LABELING"), False),
            db_path=Path(os.getenv("SENTINEL_DB_PATH", "gmail_sentinel.db")),
            reports_dir=Path(os.getenv("SENTINEL_REPORTS_DIR", "reports")),
            security_alert_threshold=int(os.getenv("SECURITY_ALERT_THRESHOLD", "50")),
            ai_provider=os.getenv("AI_PROVIDER", "none").strip().lower(),
            gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
            gemini_model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip(),
            ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").strip().rstrip("/"),
            ollama_model=os.getenv("OLLAMA_MODEL", "llama3.2").strip(),
        )
