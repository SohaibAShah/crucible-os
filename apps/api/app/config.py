"""Runtime configuration and safe .env discovery for CrucibleOS."""

from functools import lru_cache
from pathlib import Path
from dotenv import load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict


def _load_dotenv_candidates() -> None:
    """Load .env files in priority order without overriding existing env vars."""
    api_dir = Path(__file__).resolve().parent.parent
    repo_root = api_dir.parent.parent
    candidates = [
        api_dir / ".env",
        repo_root / ".env",
        Path.home() / ".env",
    ]
    for path in candidates:
        try:
            if path.is_file():
                load_dotenv(dotenv_path=path, override=False)
        except OSError:
            continue


_load_dotenv_candidates()


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(extra="ignore", case_sensitive=False)

    gemini_api_key: str = ""
    google_api_key: str = ""
    gemini_primary_model: str = "gemini-3.1-flash-lite"
    gemini_fallback_model: str = "gemini-3.5-flash-lite"
    gemini_overflow_model: str = ""
    gemini_architect_model: str = "gemini-3.1-flash-lite"

    # Free tier allows 15 requests/minute per model; stay just under it. Set 0 on a paid key.
    gemini_rpm_per_model: int = 14

    max_concurrent_probes: int = 12
    max_concurrent_runs: int = 1
    max_queued_runs: int = 5
    run_timeout_seconds: int = 900
    max_tool_turns_per_probe: int = 2
    chaos_sla_timeout_ms: int = 800
    chaos_default_delay_ms: int = 1200

    adaptive_rounds: int = 2
    adaptive_attacks_per_round: int = 8
    adaptive_holdout_attacks: int = 10

    allowed_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    rate_limit_per_ip_hour: int = 15
    attack_lab_per_ip_10min: int = 60
    # Header in which the hosting proxy puts the visitor's address. Only set one the host overwrites
    # itself (Render: CF-Connecting-IP, Railway: X-Real-IP); otherwise visitors can forge it.
    client_ip_header: str = ""
    run_event_log_ttl_seconds: int = 900

    @property
    def resolved_gemini_key(self) -> str:
        """Return the configured Gemini API key (never logged)."""
        return (self.gemini_api_key or self.google_api_key).strip()

    @property
    def has_gemini_key(self) -> bool:
        """Whether a non-empty Gemini API key is configured."""
        return bool(self.resolved_gemini_key)

    @property
    def cors_origins_list(self) -> list[str]:
        """Parse comma-separated CORS origins."""
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
