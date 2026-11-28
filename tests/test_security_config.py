"""Tests for startup settings validation and credential redaction."""
import pytest
from app.config import Settings
from app.security import SecurityConfigError, redact_url_credentials, validate_settings


def test_redact_url_credentials():
    assert redact_url_credentials(None) == ""
    assert redact_url_credentials("") == ""
    assert redact_url_credentials("redis://localhost:6379/0") == "redis://localhost:6379/0"
    assert redact_url_credentials("redis://:mysecretpass@redis.internal:6379/0") == "redis://:***@redis.internal:6379/0"
    assert redact_url_credentials("postgresql://user:pass123@db.internal:5432/mctf") == "postgresql://user:***@db.internal:5432/mctf"


def test_validate_settings_rejects_missing_admin_key():
    s = Settings(ADMIN_KEY="")
    with pytest.raises(SecurityConfigError, match="ADMIN_KEY is not configured or empty"):
        validate_settings(s, enforce_production=False)


def test_validate_settings_rejects_weak_admin_key_in_production():
    for weak in ["admin", "secret", "password", "12345678", "changeme", "default"]:
        s = Settings(ADMIN_KEY=weak)
        with pytest.raises(SecurityConfigError, match="ADMIN_KEY is set to a weak/insecure default"):
            validate_settings(s, enforce_production=True)


def test_validate_settings_rejects_short_admin_key_in_production():
    s = Settings(ADMIN_KEY="short-key-1234")  # 14 chars < 16
    with pytest.raises(SecurityConfigError, match="ADMIN_KEY is too short"):
        validate_settings(s, enforce_production=True)


def test_validate_settings_rejects_missing_ctfd_config_when_ctfd_mode():
    s = Settings(
        ADMIN_KEY="super-long-secure-admin-key-123456",
        AUTH_MODE="ctfd",
        CTFD_URL=None,
        CTFD_API_KEY="some_key",
    )
    with pytest.raises(SecurityConfigError, match="CTFD_URL is required when AUTH_MODE is 'ctfd'"):
        validate_settings(s, enforce_production=False)

    s2 = Settings(
        ADMIN_KEY="super-long-secure-admin-key-123456",
        AUTH_MODE="ctfd",
        CTFD_URL="https://ctf.example.com",
        CTFD_API_KEY=None,
    )
    with pytest.raises(SecurityConfigError, match="CTFD_API_KEY is required when AUTH_MODE is 'ctfd'"):
        validate_settings(s2, enforce_production=False)


def test_validate_settings_rejects_placeholder_ctfd_key_in_production():
    s = Settings(
        ADMIN_KEY="super-long-secure-admin-key-123456",
        AUTH_MODE="ctfd",
        CTFD_URL="https://ctf.example.com",
        CTFD_API_KEY="ctfd_xxxxxxxxxxxx",
    )
    with pytest.raises(SecurityConfigError, match="CTFD_API_KEY is set to an example/placeholder value"):
        validate_settings(s, enforce_production=True)


def test_validate_settings_rejects_weak_metrics_secret_in_production():
    s = Settings(
        ADMIN_KEY="super-long-secure-admin-key-123456",
        AUTH_MODE="none",
        METRICS_SECRET="secret",
    )
    with pytest.raises(SecurityConfigError, match="METRICS_SECRET is set to a weak/insecure default"):
        validate_settings(s, enforce_production=True)


def test_validate_settings_accepts_valid_production_config():
    s = Settings(
        ADMIN_KEY="super-long-secure-admin-key-123456",
        AUTH_MODE="ctfd",
        CTFD_URL="https://ctf.example.com",
        CTFD_API_KEY="real_valid_ctfd_token_987654321",
        METRICS_SECRET="metrics-token-9876543210-abcdef",
    )
    # Should not raise any exception
    validate_settings(s, enforce_production=True)


def test_validate_settings_accepts_none_auth_mode():
    s = Settings(
        ADMIN_KEY="super-long-secure-admin-key-123456",
        AUTH_MODE="none",
    )
    validate_settings(s, enforce_production=True)
