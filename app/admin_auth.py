"""Admin authentication and per-IP rate limiting."""
import hmac
import time
from collections import defaultdict
from typing import Dict, List, Optional

from fastapi import Header, HTTPException, Request

from .config import settings
from .logger import EventType, get_event_logger
from .request_utils import get_client_ip

# Rate limiting storage for admin endpoints
# Format: {ip: [(timestamp, count), ...]}
_admin_rate_limit: Dict[str, List[float]] = defaultdict(list)


def verify_admin_key(
    request: Request,
    x_admin_key: Optional[str] = Header(None)
) -> bool:
    """Verify admin key from header with rate limiting and constant-time check."""
    if not settings.ADMIN_KEY:
        raise HTTPException(status_code=500, detail="Admin key not configured")

    # Rate limiting check
    client_ip = get_client_ip(request)
    current_time = time.time()
    window_start = current_time - 60  # 1 minute window

    # Clean old entries and count recent requests
    _admin_rate_limit[client_ip] = [
        ts for ts in _admin_rate_limit[client_ip]
        if ts > window_start
    ]

    if len(_admin_rate_limit[client_ip]) >= settings.ADMIN_RATE_LIMIT:
        get_event_logger().log_sync(
            EventType.AUTH_FAILURE,
            f"Admin rate limit exceeded from IP {client_ip}"
        )
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Max {settings.ADMIN_RATE_LIMIT} requests per minute."
        )

    # Record this request
    _admin_rate_limit[client_ip].append(current_time)

    # Constant-time comparison to prevent timing side-channel attacks
    if not x_admin_key or not hmac.compare_digest(x_admin_key, settings.ADMIN_KEY):
        get_event_logger().log_sync(
            EventType.AUTH_FAILURE,
            f"Invalid admin key attempt from IP {client_ip}"
        )
        raise HTTPException(status_code=401, detail="Invalid admin key")

    return True
