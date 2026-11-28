"""Functional wiring tests for the extracted admin router (/admin/api/*).

Mounted on a bare FastAPI app (no lifespan). Tests authentication enforcement,
constant-time key verification, rate-limiting, and basic endpoint responses.
"""
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import admin_auth
from app.routers.admin import router


def client():
    app = FastAPI()
    app.include_router(router)
    return TestClient(app, raise_server_exceptions=False)


def test_admin_routes_require_key(monkeypatch):
    monkeypatch.setattr(admin_auth.settings, "ADMIN_KEY", "super-secret-admin-key-123456")
    for path in ["/admin/api/stats", "/admin/api/instances", "/admin/api/settings", "/admin/api/flags"]:
        r = client().get(path)
        assert r.status_code == 401, f"{path} did not reject unauthenticated request"
        assert r.json()["detail"] == "Invalid admin key"


def test_admin_routes_reject_invalid_key(monkeypatch):
    monkeypatch.setattr(admin_auth.settings, "ADMIN_KEY", "super-secret-admin-key-123456")
    headers = {"X-Admin-Key": "wrong-key"}
    r = client().get("/admin/api/stats", headers=headers)
    assert r.status_code == 401
    assert r.json()["detail"] == "Invalid admin key"


def test_admin_routes_fail_500_when_key_unconfigured(monkeypatch):
    monkeypatch.setattr(admin_auth.settings, "ADMIN_KEY", None)
    headers = {"X-Admin-Key": "any-key"}
    r = client().get("/admin/api/stats", headers=headers)
    assert r.status_code == 500
    assert r.json()["detail"] == "Admin key not configured"


def test_admin_routes_accept_valid_key(monkeypatch):
    secret = "super-secret-admin-key-123456"
    monkeypatch.setattr(admin_auth.settings, "ADMIN_KEY", secret)
    headers = {"X-Admin-Key": secret}

    # Test instances endpoint
    r = client().get("/admin/api/instances", headers=headers)
    assert r.status_code == 200
    assert "instances" in r.json()

    # Test settings endpoint
    r = client().get("/admin/api/settings", headers=headers)
    assert r.status_code == 200
    assert isinstance(r.json(), dict)


def test_admin_rate_limiting(monkeypatch):
    secret = "super-secret-admin-key-123456"
    monkeypatch.setattr(admin_auth.settings, "ADMIN_KEY", secret)
    monkeypatch.setattr(admin_auth.settings, "ADMIN_RATE_LIMIT", 5)
    admin_auth._admin_rate_limit.clear()

    headers = {"X-Admin-Key": secret}
    c = client()

    for _ in range(5):
        r = c.get("/admin/api/instances", headers=headers)
        assert r.status_code == 200

    # 6th request must exceed rate limit
    r = c.get("/admin/api/instances", headers=headers)
    assert r.status_code == 429
    assert "Rate limit exceeded" in r.json()["detail"]
