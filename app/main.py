"""Main FastAPI application for the CTF Docker Instancer."""
import asyncio
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from .admin_auth import verify_admin_key
from .auth import init_auth, init_team_mode, is_team_mode
from .config import settings
from .database.connection import close_database, init_database
from .distributed_lock import close_lock_manager, init_lock_manager
from .flag_manager import get_flag_manager
from .logger import EventType, get_event_logger, init_event_logger
from .models import Instance
from .routers.admin import router as admin_router
from .routers.challenges import router as challenges_router
from .routers.instances import router as instances_router
from .routers.me import router as me_router
from .routers.metrics import router as metrics_router
from .routers.system import router as system_router
from .routers.ws import router as ws_router
from .runtime import STATIC_DIR, docker_manager, port_manager
from .security import redact_url_credentials, validate_settings
from .traefik_redis import close_traefik_provider, init_traefik_provider
from .websocket import get_ws_manager

# Re-export for backward compatibility
__all__ = ["app", "verify_admin_key"]

# Background task for auto-checking submissions
_submission_check_task: Optional[asyncio.Task] = None
SUBMISSION_CHECK_INTERVAL = 60  # Check every 60 seconds (1 minute)


async def _load_settings_from_db():
    """Load persisted settings overrides from database on startup."""
    _SETTING_TYPES = {
        "INSTANCE_TIMEOUT": int,
        "MAX_INSTANCES_PER_USER": int,
        "MAX_INSTANCES_PER_TEAM": int,
        "CONTAINER_MAX_MEMORY": str,
        "CONTAINER_MAX_CPU": float,
        "CONTAINER_PIDS_LIMIT": int,
        "PORT_RANGE_START": int,
        "PORT_RANGE_END": int,
        "DYNAMIC_FLAGS_ENABLED": lambda v: str(v).lower() in ("true", "1", "yes"),
        "FLAG_PREFIX": str,
        "NETWORK_ISOLATION_ENABLED": lambda v: str(v).lower() in ("true", "1", "yes"),
        "NETWORK_ICC_DISABLED": lambda v: str(v).lower() in ("true", "1", "yes"),
        "FORENSICS_AUTO_CAPTURE": lambda v: str(v).lower() in ("true", "1", "yes"),
        "FORENSICS_RETENTION_HOURS": int,
        "PUBLIC_HOST": str,
        "TRAEFIK_REDIS_ENABLED": lambda v: str(v).lower() in ("true", "1", "yes"),
        "TRAEFIK_REDIS_URL": str,
        "TRAEFIK_BASE_DOMAIN": str,
        "TRAEFIK_BACKEND_HOST": str,
        "TRAEFIK_HTTP_ENTRYPOINT": str,
        "TRAEFIK_TCP_ENTRYPOINT": str,
        "TRAEFIK_TCP_EXTERNAL_PORT": int,
        "TRAEFIK_HTTP_TLS_OPTIONS": str,
        "TRAEFIK_TCP_TLS_OPTIONS": str,
        "TRAEFIK_BLOCK_ALL_ADDRESS": str,
        "TRAEFIK_DASHBOARD_USERS": str,
        "TRAEFIK_PERMANENT_KEYS_FILE": str,
        "TRAEFIK_PERMANENT_KEYS_JSON": str,
        "AUTH_MODE": str,
        "CTFD_URL": str,
        "CTFD_API_KEY": str,
        "DISCORD_WEBHOOK_URL": str,
    }
    try:
        from sqlalchemy import select
        from .database.connection import get_async_session
        from .database.models import WhaleySettings as WhaleySettingsModel

        async with get_async_session() as session:
            result = await session.execute(select(WhaleySettingsModel))
            count = 0
            for row in result.scalars().all():
                if row.key in _SETTING_TYPES:
                    try:
                        cast_fn = _SETTING_TYPES[row.key]
                        setattr(settings, row.key, cast_fn(row.value))
                        count += 1
                    except Exception as e:
                        print(f"[Settings] Warning: Failed to apply {row.key}: {e}")
        if count > 0:
            print(f"[Settings] Loaded {count} setting overrides from database")
    except Exception as e:
        print(f"[Settings] Warning: Failed to load settings from DB: {e}")


async def _auto_check_submissions():
    """Background task to automatically check submissions for cheating."""
    print(f"[AutoCheck] Starting automatic submission checker (interval: {SUBMISSION_CHECK_INTERVAL}s)")

    while True:
        try:
            await asyncio.sleep(SUBMISSION_CHECK_INTERVAL)

            flag_manager = await get_flag_manager()

            if len(flag_manager.flag_lookup) == 0:
                continue

            print("[AutoCheck] Running automatic submission check...")
            new_suspicious = await flag_manager.check_submissions()

            if new_suspicious:
                print(f"[AutoCheck] Found {len(new_suspicious)} new suspicious submissions!")
                for sus in new_suspicious:
                    print(f"[AutoCheck] ⚠️ {sus.submitter_username} submitted flag of {sus.flag_owner_username}")
            else:
                print("[AutoCheck] No new suspicious submissions found")

        except asyncio.CancelledError:
            print("[AutoCheck] Submission checker stopped")
            break
        except Exception as e:
            print(f"[AutoCheck] Error during submission check: {e}")
            import traceback
            traceback.print_exc()
            await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    global _submission_check_task

    # Startup - Security & Configuration Validation
    if not settings.DEBUG:
        validate_settings()

    # Startup - Initialize infrastructure
    print("[Startup] Initializing database...")
    await init_database()

    print("[Startup] Initializing distributed lock manager...")
    await init_lock_manager(settings.REDIS_URL)

    print("[Startup] Initializing event logger...")
    event_logger = await init_event_logger()

    print("[Startup] Initializing port manager...")
    await port_manager.initialize()

    init_auth()
    docker_manager.load_challenges()
    await docker_manager.load_challenge_settings()

    # Load settings overrides from database
    await _load_settings_from_db()

    # Prune flag mappings for challenges that disable dynamic flags
    disabled_ids = docker_manager.get_disabled_flag_challenge_ids()
    if disabled_ids:
        flag_mgr = await get_flag_manager()
        removed = await flag_mgr.prune_mappings_for_disabled_challenges(disabled_ids)
        if removed > 0:
            print(f"[Startup] Pruned {removed} flag mapping(s) for challenges with disabled dynamic flags")

    print("[Startup] Initializing Traefik Redis provider...")
    await init_traefik_provider()

    print("[Startup] Cleaning stale Whaley challenge containers...")
    await docker_manager.cleanup_stale_instances_on_startup()

    await docker_manager.start_cleanup_task()

    # Register WebSocket lifecycle hook
    _register_ws_lifecycle_hook()
    print("[Startup] WebSocket lifecycle hook registered")

    # Initialize team mode
    team_mode_enabled = await init_team_mode()

    # Start auto submission checker
    _submission_check_task = asyncio.create_task(_auto_check_submissions())

    await event_logger.log(
        EventType.SYSTEM_START,
        f"Instancer started with {len(docker_manager.challenges)} challenges"
    )

    print(f"Instancer started on {settings.HOST}:{settings.PORT}")
    print(f"Auth mode: {settings.AUTH_MODE}")
    print(f"Team mode: {'enabled' if team_mode_enabled else 'disabled'} (setting: {settings.TEAM_MODE})")
    print(f"Loaded {len(docker_manager.challenges)} challenges")
    print(f"Database: {redact_url_credentials(settings.DATABASE_URL) if settings.DATABASE_URL else 'SQLite (default)'}")
    print(f"Redis: {redact_url_credentials(settings.REDIS_URL) if settings.REDIS_URL else 'Not configured (using local locks)'}")
    print(f"Traefik Redis provider: {'enabled' if settings.TRAEFIK_REDIS_ENABLED else 'disabled'}")
    if settings.TRAEFIK_REDIS_ENABLED:
        print(f"Traefik Redis URL: {redact_url_credentials(settings.get_traefik_redis_url())}")
        print(f"Instance domain suffix: {settings.TRAEFIK_BASE_DOMAIN}")
    print(
        "Discord webhook: "
        f"{'enabled (URL hidden)' if (settings.DISCORD_WEBHOOK_URL or '').strip() else 'disabled'}"
    )
    print(f"Network isolation: {'enabled' if settings.NETWORK_ISOLATION_ENABLED else 'disabled'}")
    print(f"Auto submission check: enabled (every {SUBMISSION_CHECK_INTERVAL}s)")

    yield

    # Shutdown
    event_logger = get_event_logger()
    await event_logger.log(EventType.SYSTEM_STOP, "Instancer shutting down")

    # Stop submission checker
    if _submission_check_task:
        _submission_check_task.cancel()
        try:
            await _submission_check_task
        except asyncio.CancelledError:
            pass

    await docker_manager.stop_cleanup_task()

    print("[Shutdown] Closing Traefik Redis provider...")
    await close_traefik_provider()

    print("[Shutdown] Closing lock manager...")
    await close_lock_manager()

    print("[Shutdown] Closing database...")
    await close_database()

    print("Instancer shut down complete.")


app = FastAPI(
    title="CTF Docker Instancer",
    description="Dedicated Docker instancer for CTF challenges",
    version="1.0.0",
    lifespan=lifespan
)

# Extracted route groups (see app/routers/).
app.include_router(system_router)
app.include_router(instances_router)
app.include_router(challenges_router)
app.include_router(me_router)
app.include_router(metrics_router)
app.include_router(ws_router)
app.include_router(admin_router)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Security headers middleware
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to all responses."""

    async def dispatch(self, request, call_next):
        response: Response = await call_next(request)

        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        return response


app.add_middleware(SecurityHeadersMiddleware)

# Mount static files
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# =============================================================================
# WebSocket broadcasts — the /ws routes live in app/routers/ws.py
# =============================================================================

async def _ws_lifecycle_hook(event: str, instance: Instance, **extra: Any) -> None:
    """Forward lifecycle events to WebSocket clients."""
    wsm = get_ws_manager()
    instance_data = instance.model_dump()

    owner_ids = []
    if instance.user_id:
        owner_ids.append(instance.user_id)
    if instance.team_id:
        owner_ids.append(instance.team_id)

    if owner_ids:
        await wsm.broadcast_to_owners(owner_ids, event, instance_data)
    await wsm.broadcast_admin(event, instance_data)


def _register_ws_lifecycle_hook() -> None:
    """Register the WebSocket lifecycle hook on the DockerManager."""
    docker_manager.add_lifecycle_hook(_ws_lifecycle_hook)


@app.get("/config")
async def get_config():
    """Get public configuration for the frontend."""
    return {
        "team_mode": is_team_mode(),
        "max_instances_per_user": settings.MAX_INSTANCES_PER_USER,
        "max_instances_per_team": settings.MAX_INSTANCES_PER_TEAM,
        "instance_timeout": settings.INSTANCE_TIMEOUT,
        "auth_mode": settings.AUTH_MODE.value if hasattr(settings.AUTH_MODE, 'value') else str(settings.AUTH_MODE),
        "ctfd_url": settings.CTFD_URL or None,
    }


@app.get(f"/{settings.ADMIN_PATH}")
async def admin_dashboard():
    """Serve the admin dashboard UI at the configurable ADMIN_PATH route.

    The path defaults to ``/admin`` but can be set to e.g. ``/admin-<hex>``
    via the ADMIN_PATH env var to keep the dashboard URL off the wordlists
    indexed by attackers. This is URL-obscurity only; ADMIN_KEY remains the
    real auth gate on /admin/api/*.
    """
    return FileResponse(str(STATIC_DIR / "admin.html"))
