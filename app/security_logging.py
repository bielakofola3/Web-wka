import json
import logging
from datetime import datetime, timezone

from fastapi import Request


logger = logging.getLogger("mycoforum.security")


def log_security_event(
    event: str,
    request: Request,
    *,
    username: str | None = None,
    status_code: int | None = None,
    level: int = logging.INFO,
) -> None:
    client = request.client
    payload: dict[str, str | int | None] = {
        "event": event,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "username": username[:128] if username else None,
        "client_ip": client.host if client else None,
        "method": request.method,
        "path": request.url.path,
    }
    if status_code is not None:
        payload["status_code"] = status_code
    logger.log(level, json.dumps(payload, separators=(",", ":"), ensure_ascii=True))