from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import os
import logging
from dotenv import load_dotenv

load_dotenv()

from .models import init_db
from .routes import router
from .session_security import SESSION_MAX_AGE_SECONDS
from .security_logging import configure_security_logging, log_security_event

app = FastAPI(title="MycoForum", docs_url=None, redoc_url=None, debug=False)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("mycoforum")
SENSITIVE_QUERY_PARAMETERS = {
    "password",
    "passwd",
    "pwd",
    "current_password",
    "new_password",
    "confirm_password",
    "token",
    "csrf_token",
    "access_token",
    "refresh_token",
    "id_token",
    "secret",
    "client_secret",
    "api_key",
}


def has_sensitive_query_parameter(request: Request) -> bool:
    return any(
        name.lower().replace("-", "_") in SENSITIVE_QUERY_PARAMETERS
        for name in request.query_params.keys()
    )


def add_security_headers(response: Response) -> Response:
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "object-src 'none'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none'"
    )
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled server error for %s %s", request.method, request.url.path)
    return PlainTextResponse("Internal Server Error", status_code=500)

# Sekrety z env (nigdy w kodzie)
SECRET_KEY = os.getenv("SECRET_KEY", "change-me-in-production-use-strong-random")

# Sesje: Secure, HttpOnly, SameSite
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    session_cookie="myco_session",
    max_age=SESSION_MAX_AGE_SECONDS,
    same_site="lax",
    https_only=False,  # W prod True; lokalnie ustaw False jeśli HTTP
    path="/",
)

# Rate limiting
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Security headers middleware
@app.middleware("http")
async def security_headers(request: Request, call_next):
    if ".git" in request.url.path.lower().split("/"):
        response = PlainTextResponse("Not Found", status_code=404)
    else:
        response = await call_next(request)
    access_denied = response.status_code in {401, 403} or (
        response.status_code in {302, 303}
        and response.headers.get("location") == "/login"
    )
    if access_denied:
        session = request.scope.get("session", {})
        username = session.get("username") if isinstance(session, dict) else None
        log_security_event(
            "access_denied",
            request,
            username=username if isinstance(username, str) else None,
            status_code=response.status_code,
            level=logging.WARNING,
        )
    return add_security_headers(response)

app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

app.include_router(router)

@app.on_event("startup")
def startup():
    configure_security_logging()
    init_db()

# Redirect HTTP→HTTPS jeśli za proxy (w prod ustawić)
@app.middleware("http")
async def https_redirect(request: Request, call_next):
    if has_sensitive_query_parameter(request):
        response = PlainTextResponse(
            "Sensitive values are not accepted in URLs",
            status_code=400,
        )
        return add_security_headers(response)
    if os.getenv("FORCE_HTTPS", "false").lower() == "true":
        if request.url.scheme == "http":
            url = request.url.replace(scheme="https")
            return RedirectResponse(url, status_code=301)
    return await call_next(request)
