import json
import logging
import os
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

from fastapi import Request


logger = logging.getLogger("mycoforum.security")


class PrivateRotatingFileHandler(RotatingFileHandler):
    def _open(self):
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(self.baseFilename, flags, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            return os.fdopen(
                descriptor,
                self.mode,
                encoding=self.encoding,
                errors=self.errors,
            )
        except Exception:
            os.close(descriptor)
            raise


def configure_security_logging(
    log_file: str | Path | None = None,
) -> PrivateRotatingFileHandler:
    configured_path = Path(
        log_file or os.getenv("SECURITY_LOG_FILE", "logs/security.log")
    ).expanduser()
    configured_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    absolute_path = str(configured_path.resolve())

    for existing_handler in logger.handlers:
        if getattr(existing_handler, "_security_log_path", None) == absolute_path:
            return existing_handler

    handler = PrivateRotatingFileHandler(
        absolute_path,
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler._security_log_path = absolute_path
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return handler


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