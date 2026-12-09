import os


def _positive_timeout(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        return default
    return max(60, value)


SESSION_IDLE_TIMEOUT_SECONDS = _positive_timeout("SESSION_IDLE_TIMEOUT_SECONDS", 15 * 60)
SESSION_MAX_AGE_SECONDS = _positive_timeout("SESSION_MAX_AGE_SECONDS", 60 * 60)