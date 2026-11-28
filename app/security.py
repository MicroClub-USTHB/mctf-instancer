"""Security hardening and configuration validation."""
import re
from typing import Optional

from .config import Settings, settings


class SecurityConfigError(ValueError):
    """Raised when configuration fails security validation."""
    pass


WEAK_SECRETS = {
    "admin",
    "secret",
    "changeme",
    "password",
    "123456",
    "12345678",
    "admin123",
    "default",
    "root",
    "test",
    "your_key",
    "your-secure-key",
}


def redact_url_credentials(url: Optional[str]) -> str:
    """Mask user:password in URLs (e.g. redis://:secret@host -> redis://:***@host)."""
    if not url:
        return ""
    # Matches scheme://user:pass@host or scheme://:pass@host
    return re.sub(r"://([^:@]*):([^@]+)@", r"://\1:***@", url)


def validate_settings(
    s: Optional[Settings] = None,
    enforce_production: Optional[bool] = None,
) -> None:
    """Validate critical secrets and settings at startup.

    Fails fast with actionable errors if required secrets are missing,
    empty, or set to insecure default/placeholder values.
    """
    if s is None:
        s = settings

    is_prod = (not s.DEBUG) if enforce_production is None else enforce_production

    # 1. Admin Key validation
    admin_key = (s.ADMIN_KEY or "").strip()
    if not admin_key:
        raise SecurityConfigError(
            "ADMIN_KEY is not configured or empty. "
            "A secure admin key is required to access the admin dashboard and control plane. "
            "Generate one with: openssl rand -hex 32"
        )

    if is_prod:
        if admin_key.lower() in WEAK_SECRETS:
            raise SecurityConfigError(
                f"ADMIN_KEY is set to a weak/insecure default ('{admin_key}'). "
                "In production, set a strong, unpredictable secret (e.g. openssl rand -hex 32)."
            )
        if len(admin_key) < 16:
            raise SecurityConfigError(
                f"ADMIN_KEY is too short ({len(admin_key)} chars). "
                "Production configuration requires an ADMIN_KEY of at least 16 characters."
            )

    # 2. Authentication mode validation
    auth_mode = str(getattr(s.AUTH_MODE, "value", s.AUTH_MODE)).strip().lower()
    if auth_mode == "ctfd":
        ctfd_url = (s.CTFD_URL or "").strip()
        if not ctfd_url:
            raise SecurityConfigError(
                "CTFD_URL is required when AUTH_MODE is 'ctfd'. "
                "Set CTFD_URL to your CTFd instance URL (e.g. https://ctf.example.com)."
            )

        ctfd_api_key = (s.CTFD_API_KEY or "").strip()
        if not ctfd_api_key:
            raise SecurityConfigError(
                "CTFD_API_KEY is required when AUTH_MODE is 'ctfd'. "
                "Provide an admin API token from CTFd to validate users, teams, and dynamic flags."
            )

        if is_prod:
            if ctfd_api_key.lower() in WEAK_SECRETS or ctfd_api_key.startswith("ctfd_xxx"):
                raise SecurityConfigError(
                    "CTFD_API_KEY is set to an example/placeholder value. "
                    "Provide a valid CTFd API token."
                )

    # 3. Metrics secret validation
    metrics_secret = (s.METRICS_SECRET or "").strip()
    if metrics_secret and is_prod:
        if metrics_secret.lower() in WEAK_SECRETS:
            raise SecurityConfigError(
                f"METRICS_SECRET is set to a weak/insecure default ('{metrics_secret}'). "
                "Set a strong secret for the /metrics scraper (e.g. openssl rand -hex 32)."
            )
