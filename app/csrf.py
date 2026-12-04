import secrets

from fastapi import HTTPException, Request


def get_csrf_token(request: Request) -> str:
    token = request.session.get("csrf_token")
    if not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


def verify_csrf_token(request: Request, submitted_token: str) -> None:
    expected_token = request.session.get("csrf_token")
    if not isinstance(expected_token, str) or not secrets.compare_digest(expected_token, submitted_token):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")