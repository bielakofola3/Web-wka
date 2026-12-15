import re
import json
import logging
import time
import hashlib

import pytest
import pyotp
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient
from starlette.requests import Request
from app import models
from app.main import app
from app.auth import create_user, hash_password, verify_password, is_common_password
from app.security_logging import configure_security_logging, log_security_event, logger as security_logger
from app.routes import limiter as route_limiter
from app.mfa import encrypt_totp_secret, generate_recovery_codes

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    route_limiter.reset()
    yield
    route_limiter.reset()


def test_security_events_are_written_to_private_rotating_log(tmp_path):
    log_file = tmp_path / "private" / "security.log"
    handler = configure_security_logging(log_file)
    request = Request({
        "type": "http",
        "method": "POST",
        "scheme": "http",
        "path": "/login",
        "raw_path": b"/login",
        "query_string": b"",
        "headers": [],
        "server": ("testserver", 80),
        "client": ("192.0.2.10", 12345),
        "http_version": "1.1",
        "root_path": "",
    })

    try:
        log_security_event("login_failed", request, username="testuser")
        handler.flush()

        event = json.loads(log_file.read_text(encoding="utf-8"))
        assert event["event"] == "login_failed"
        assert event["client_ip"] == "192.0.2.10"
        assert log_file.stat().st_mode & 0o777 == 0o600
    finally:
        security_logger.removeHandler(handler)
        handler.close()


@pytest.fixture
def password_change_client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    models.Base.metadata.create_all(bind=engine)
    test_session_factory = sessionmaker(bind=engine)

    def override_get_db():
        db = test_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[models.get_db] = override_get_db
    with test_session_factory() as db:
        create_user(db, "passworduser", "password@example.com", "CurrentPass123!")

    test_client = TestClient(app, client=("198.51.100.77", 12345))
    yield test_client, test_session_factory
    app.dependency_overrides.pop(models.get_db, None)
    engine.dispose()


@pytest.fixture
def login_rate_limit_client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    models.Base.metadata.create_all(bind=engine)
    test_session_factory = sessionmaker(bind=engine)

    def override_get_db():
        db = test_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[models.get_db] = override_get_db
    with test_session_factory() as db:
        db.add_all([
            models.User(username="targetuser", email="target@example.com", password_hash="stub-hash"),
            models.User(username="otheruser", email="other@example.com", password_hash="stub-hash"),
        ])
        db.commit()

    def make_client(ip_address):
        return TestClient(app, client=(ip_address, 12345))

    yield make_client, test_session_factory
    app.dependency_overrides.pop(models.get_db, None)
    engine.dispose()


def authenticate_with_csrf(test_client):
    form = test_client.get("/login")
    token_match = re.search(r'name="csrf_token" value="([^"]+)"', form.text)
    assert token_match is not None
    response = test_client.post("/login", data={
        "username": "passworduser",
        "password": "CurrentPass123!",
        "csrf_token": token_match.group(1),
    }, follow_redirects=False)
    assert response.status_code == 303, response.text


def get_csrf_token(test_client, path):
    response = test_client.get(path)
    token_match = re.search(r'name="csrf_token" value="([^"]+)"', response.text)
    assert token_match is not None
    return token_match.group(1)


def post_login(test_client, username, password):
    form = test_client.get("/login")
    token_match = re.search(r'name="csrf_token" value="([^"]+)"', form.text)
    assert token_match is not None
    return test_client.post("/login", data={
        "username": username,
        "password": password,
        "csrf_token": token_match.group(1),
    }, follow_redirects=False)


def test_login_rate_limit_is_per_username_across_ips(login_rate_limit_client, monkeypatch):
    make_client, _ = login_rate_limit_client
    monkeypatch.setattr("app.routes.verify_password", lambda password, hashed: password == "CorrectPass123!")

    for attempt in range(5):
        response = post_login(
            make_client(f"198.51.100.{attempt + 1}"),
            "targetuser",
            "WrongPass123!",
        )
        assert response.status_code == 200

    blocked_response = post_login(
        make_client("198.51.100.10"),
        "targetuser",
        "CorrectPass123!",
    )
    other_user_response = post_login(
        make_client("198.51.100.11"),
        "otheruser",
        "CorrectPass123!",
    )

    assert blocked_response.status_code == 429
    assert other_user_response.status_code == 303


def test_successful_login_resets_failed_attempts(login_rate_limit_client, monkeypatch):
    make_client, session_factory = login_rate_limit_client
    monkeypatch.setattr("app.routes.verify_password", lambda password, hashed: password == "CorrectPass123!")

    for attempt in range(4):
        response = post_login(
            make_client(f"203.0.113.{attempt + 1}"),
            "targetuser",
            "WrongPass123!",
        )
        assert response.status_code == 200

    success_response = post_login(
        make_client("203.0.113.10"),
        "targetuser",
        "CorrectPass123!",
    )

    assert success_response.status_code == 303
    with session_factory() as db:
        assert db.query(models.LoginAttempt).count() == 0


def test_login_security_log_is_structured_and_does_not_trust_forwarded_ip(
    login_rate_limit_client, monkeypatch, caplog
):
    make_client, _ = login_rate_limit_client
    monkeypatch.setattr("app.routes.verify_password", lambda password, hashed: False)
    test_client = make_client("198.51.100.42")
    caplog.set_level(logging.INFO, logger="mycoforum.security")
    form = test_client.get("/login")
    token_match = re.search(r'name="csrf_token" value="([^"]+)"', form.text)
    assert token_match is not None

    response = test_client.post("/login", data={
        "username": "targetuser",
        "password": "NeverLogThisPassword123!",
        "csrf_token": token_match.group(1),
    }, headers={"X-Forwarded-For": "203.0.113.200"})

    assert response.status_code == 200
    event = next(
        json.loads(record.getMessage())
        for record in caplog.records
        if record.name == "mycoforum.security" and '"event":"login_failed"' in record.getMessage()
    )
    assert event["username"] == "targetuser"
    assert event["client_ip"] == "198.51.100.42"
    assert event["timestamp"].endswith("Z")
    assert "NeverLogThisPassword123!" not in caplog.text


def test_access_denial_log_includes_user_ip_and_status(password_change_client, caplog):
    test_client, _ = password_change_client
    caplog.set_level(logging.WARNING, logger="mycoforum.security")
    authenticate_with_csrf(test_client)
    form = test_client.get("/account/password")
    token_match = re.search(r'name="csrf_token" value="([^"]+)"', form.text)
    assert token_match is not None

    response = test_client.post("/post/1/delete", data={"csrf_token": token_match.group(1)})

    assert response.status_code == 403
    event = next(
        json.loads(record.getMessage())
        for record in caplog.records
        if record.name == "mycoforum.security" and '"event":"access_denied"' in record.getMessage()
    )
    assert event["username"] == "passworduser"
    assert event["client_ip"] == "198.51.100.77"
    assert event["status_code"] == 403
    assert event["timestamp"].endswith("Z")


def test_anonymous_protected_redirect_is_logged(password_change_client, caplog):
    test_client, _ = password_change_client
    caplog.set_level(logging.WARNING, logger="mycoforum.security")

    response = test_client.get("/account/password", follow_redirects=False)

    assert response.status_code == 303
    event = next(
        json.loads(record.getMessage())
        for record in caplog.records
        if record.name == "mycoforum.security" and '"event":"access_denied"' in record.getMessage()
    )
    assert event["username"] is None
    assert event["client_ip"] == "198.51.100.77"
    assert event["status_code"] == 303
    assert event["timestamp"].endswith("Z")


def test_totp_enrollment_requires_verification_and_login_requires_second_factor(password_change_client):
    test_client, _ = password_change_client
    authenticate_with_csrf(test_client)

    setup_response = test_client.post(
        "/account/mfa/totp/setup",
        data={
            "csrf_token": get_csrf_token(test_client, "/account/security"),
            "password": "CurrentPass123!",
        },
    )
    assert setup_response.status_code == 200
    secret_match = re.search(r"<code>([A-Z2-7]{32})</code>", setup_response.text)
    assert secret_match is not None
    secret = secret_match.group(1)

    enabled_response = test_client.post("/account/mfa/totp/verify", data={
        "csrf_token": get_csrf_token(test_client, "/account/security"),
        "code": pyotp.TOTP(secret).now(),
    })
    assert enabled_response.status_code == 200
    assert "Zapisz kody odzyskiwania" in enabled_response.text
    assert len(re.findall(r"<li><code>[A-F0-9]{16}</code></li>", enabled_response.text)) == 10

    test_client.post("/logout", data={"csrf_token": get_csrf_token(test_client, "/")})
    login_response = post_login(test_client, "passworduser", "CurrentPass123!")
    assert login_response.status_code == 303
    assert login_response.headers["location"] == "/login/mfa"

    login_code = pyotp.TOTP(secret).at(int(time.time()) + 30)
    mfa_response = test_client.post("/login/mfa/totp", data={
        "csrf_token": get_csrf_token(test_client, "/login/mfa"),
        "code": login_code,
    }, follow_redirects=False)
    assert mfa_response.status_code == 303
    assert mfa_response.headers["location"] == "/"

    test_client.post("/logout", data={"csrf_token": get_csrf_token(test_client, "/")})
    second_login = post_login(test_client, "passworduser", "CurrentPass123!")
    assert second_login.headers["location"] == "/login/mfa"
    replay_response = test_client.post("/login/mfa/totp", data={
        "csrf_token": get_csrf_token(test_client, "/login/mfa"),
        "code": login_code,
    })
    assert replay_response.status_code == 200
    assert "Nieprawidłowy lub już użyty kod" in replay_response.text

    recovery_code = re.search(r"<li><code>([A-F0-9]{16})</code></li>", enabled_response.text).group(1)
    recovery_response = test_client.post("/login/mfa/totp", data={
        "csrf_token": get_csrf_token(test_client, "/login/mfa"),
        "code": recovery_code,
    }, follow_redirects=False)
    assert recovery_response.status_code == 303
    assert recovery_response.headers["location"] == "/"


def test_passkey_registration_options_create_one_time_challenge(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)

    response = test_client.post("/account/mfa/passkey/options", data={
        "csrf_token": get_csrf_token(test_client, "/account/security"),
        "password": "CurrentPass123!",
    })

    assert response.status_code == 200
    options = response.json()
    assert options["challenge"]
    assert options["rp"]["id"] == "localhost"
    with session_factory() as db:
        challenge = db.query(models.WebAuthnChallenge).one()
        assert challenge.purpose == "registration"
        assert challenge.consumed is False


def test_recovery_codes_can_be_rotated_after_step_up(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    secret = pyotp.random_base32()
    with session_factory() as db:
        db.add(models.TOTPFactor(
            user_id=1,
            encrypted_secret=encrypt_totp_secret(secret),
            enabled=True,
            last_counter=-1,
        ))
        old_codes = generate_recovery_codes(db, 1)
        db.commit()

    response = test_client.post("/account/mfa/recovery/regenerate", data={
        "csrf_token": get_csrf_token(test_client, "/account/security"),
        "password": "CurrentPass123!",
        "code": pyotp.TOTP(secret).now(),
    })

    assert response.status_code == 200
    new_codes = re.findall(r"<li><code>([A-F0-9]{16})</code></li>", response.text)
    assert len(new_codes) == 10
    assert not set(old_codes) & set(new_codes)
    with session_factory() as db:
        stored_hashes = {item.code_hash for item in db.query(models.MFARecoveryCode).all()}
    assert stored_hashes == {
        hashlib.sha256(code.encode("ascii")).hexdigest()
        for code in new_codes
    }

def test_password_hashing():
    plain = "SuperSecretPass123!"
    hashed = hash_password(plain)
    assert hashed != plain
    assert verify_password(plain, hashed)
    assert not verify_password("wrong", hashed)

def test_common_password_rejected():
    assert is_common_password("password")
    assert is_common_password("123456")
    assert is_common_password("short")
    assert not is_common_password("UniqueLongPassphrase99")

def test_register_rejects_missing_csrf_token():
    csrf_client = TestClient(app)
    resp = csrf_client.post("/register", data={
        "username": "testuser",
        "email": "test@example.com",
        "password": "UniqueLongPassphrase99",
    })
    assert resp.status_code == 403


def test_register_rejects_invalid_csrf_token():
    csrf_client = TestClient(app)
    csrf_client.get("/register")
    resp = csrf_client.post("/register", data={
        "username": "testuser",
        "email": "test@example.com",
        "password": "UniqueLongPassphrase99",
        "csrf_token": "invalid-token",
    })
    assert resp.status_code == 403


def test_register_accepts_csrf_token_from_form():
    csrf_client = TestClient(app)
    form = csrf_client.get("/register")
    match = re.search(r'name="csrf_token" value="([^"]+)"', form.text)
    assert match is not None

    resp = csrf_client.post("/register", data={
        "username": "testuser",
        "email": "test@example.com",
        "password": "short",
        "csrf_token": match.group(1),
    })
    assert resp.status_code == 200
    assert "Hasło zbyt słabe" in resp.text


def test_logout_requires_post_and_csrf_token():
    csrf_client = TestClient(app)
    assert csrf_client.get("/logout").status_code == 405
    assert csrf_client.post("/logout").status_code == 403


def test_change_password_rejects_wrong_current_password(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    form = test_client.get("/account/password")
    token_match = re.search(r'name="csrf_token" value="([^"]+)"', form.text)
    assert token_match is not None

    response = test_client.post("/account/password", data={
        "current_password": "WrongCurrentPass123!",
        "new_password": "NewValidPassword123!",
        "confirm_password": "NewValidPassword123!",
        "csrf_token": token_match.group(1),
    })
    assert response.status_code == 200
    assert "Nieprawidłowe aktualne hasło" in response.text
    with session_factory() as db:
        user = db.query(models.User).filter_by(username="passworduser").one()
        assert verify_password("CurrentPass123!", user.password_hash)


def test_change_password_rejects_mismatched_new_passwords(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    form = test_client.get("/account/password")
    token_match = re.search(r'name="csrf_token" value="([^"]+)"', form.text)
    assert token_match is not None

    response = test_client.post("/account/password", data={
        "current_password": "CurrentPass123!",
        "new_password": "NewValidPassword123!",
        "confirm_password": "DifferentPassword123!",
        "csrf_token": token_match.group(1),
    })
    assert response.status_code == 200
    assert "Nowe hasła nie są takie same" in response.text
    with session_factory() as db:
        user = db.query(models.User).filter_by(username="passworduser").one()
        assert verify_password("CurrentPass123!", user.password_hash)


def test_change_password_updates_hash(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    form = test_client.get("/account/password")
    token_match = re.search(r'name="csrf_token" value="([^"]+)"', form.text)
    assert token_match is not None

    response = test_client.post("/account/password", data={
        "current_password": "CurrentPass123!",
        "new_password": "NewValidPassword123!",
        "confirm_password": "NewValidPassword123!",
        "csrf_token": token_match.group(1),
    }, follow_redirects=True)
    assert response.status_code == 200
    assert "Hasło zostało zmienione" in response.text
    with session_factory() as db:
        user = db.query(models.User).filter_by(username="passworduser").one()
        assert verify_password("NewValidPassword123!", user.password_hash)
        assert not verify_password("CurrentPass123!", user.password_hash)


def test_change_password_requires_authentication():
    test_client = TestClient(app)
    response = test_client.get("/account/password", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_idle_session_expires_and_requires_password_reentry(password_change_client, monkeypatch):
    test_client, _ = password_change_client
    authenticate_with_csrf(test_client)
    from app.session_security import SESSION_IDLE_TIMEOUT_SECONDS

    expired_time = int(time.time()) + SESSION_IDLE_TIMEOUT_SECONDS + 1
    monkeypatch.setattr("app.routes.time.time", lambda: expired_time)
    expired_response = test_client.get("/account/password", follow_redirects=False)

    assert expired_response.status_code == 303
    assert expired_response.headers["location"] == "/login"
    login_page = test_client.get("/login")
    assert 'name="password"' in login_page.text

    token_match = re.search(r'name="csrf_token" value="([^"]+)"', login_page.text)
    assert token_match is not None
    relogin_response = test_client.post("/login", data={
        "username": "passworduser",
        "password": "CurrentPass123!",
        "csrf_token": token_match.group(1),
    }, follow_redirects=False)
    assert relogin_response.status_code == 303
    assert relogin_response.headers["location"] == "/"


def test_absolute_session_max_age_expires_even_with_recent_activity(password_change_client, monkeypatch):
    test_client, _ = password_change_client
    authenticate_with_csrf(test_client)
    from app.session_security import SESSION_MAX_AGE_SECONDS

    login_time = int(time.time())
    monkeypatch.setattr("app.routes.time.time", lambda: login_time + 10)
    active_response = test_client.get("/account/password", follow_redirects=False)
    assert active_response.status_code == 200

    monkeypatch.setattr(
        "app.routes.time.time",
        lambda: login_time + SESSION_MAX_AGE_SECONDS + 1,
    )
    expired_response = test_client.get("/account/password", follow_redirects=False)

    assert expired_response.status_code == 303
    assert expired_response.headers["location"] == "/login"


def test_change_password_requires_csrf_token(password_change_client):
    test_client, _ = password_change_client
    authenticate_with_csrf(test_client)
    response = test_client.post("/account/password", data={
        "current_password": "CurrentPass123!",
        "new_password": "NewValidPassword123!",
        "confirm_password": "NewValidPassword123!",
    })
    assert response.status_code == 403

def test_xss_escaping():
    # Sprawdź, że szablon używa |e
    # W pełnym teście: utwórz post z <script> i sprawdź, czy nie jest wykonywany
    assert True  # placeholder – rozwinąć

def test_security_headers():
    resp = client.get("/login")
    assert "X-Content-Type-Options" in resp.headers
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    csp = resp.headers["Content-Security-Policy"]
    assert "unsafe-inline" not in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'self'" in csp
    assert "form-action 'self'" in csp


def test_debug_mode_is_disabled():
    assert app.debug is False


def test_unhandled_error_does_not_expose_traceback(monkeypatch):
    def failing_db():
        raise RuntimeError("database credentials must stay private")
        yield

    monkeypatch.setitem(app.dependency_overrides, models.get_db, failing_db)
    test_client = TestClient(app, raise_server_exceptions=False)

    response = test_client.get("/")

    assert response.status_code == 500
    assert response.text == "Internal Server Error"
    assert "Traceback" not in response.text
    assert "database credentials" not in response.text


@pytest.mark.parametrize("path", ["/.git", "/.git/HEAD", "/.git/config"])
def test_git_metadata_paths_are_not_served(path):
    response = client.get(path)

    assert response.status_code == 404
    assert "Not Found" == response.text


@pytest.mark.parametrize("parameter", [
    "password",
    "current_password",
    "new_password",
    "confirm_password",
    "token",
    "csrf_token",
    "access-token",
    "client_secret",
    "api_key",
])
def test_sensitive_query_parameters_are_rejected(parameter):
    response = client.get(f"/login?{parameter}=private-value")

    assert response.status_code == 400
    assert response.text == "Sensitive values are not accepted in URLs"
    assert "private-value" not in response.text


def test_sensitive_query_is_rejected_before_https_redirect(monkeypatch):
    monkeypatch.setenv("FORCE_HTTPS", "true")

    response = client.get("/login?access_token=private-value", follow_redirects=False)

    assert response.status_code == 400
    assert "location" not in response.headers

def _make_png_bytes() -> bytes:
    from io import BytesIO
    from PIL import Image

    buf = BytesIO()
    Image.new("RGB", (10, 10), color="green").save(buf, format="PNG")
    return buf.getvalue()


def test_post_image_upload_accepts_valid_png_and_serves_safely(
    password_change_client, tmp_path, monkeypatch
):
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path))
    test_client, _ = password_change_client
    authenticate_with_csrf(test_client)

    response = test_client.post(
        "/post/new",
        data={
            "title": "Borowik szlachetny",
            "content": "Znalazłem pięknego borowika w lesie.",
            "csrf_token": get_csrf_token(test_client, "/post/new"),
        },
        files={"image": ("grzyb.png", _make_png_bytes(), "image/png")},
        follow_redirects=True,
    )
    assert response.status_code == 200
    img_match = re.search(r'src="(/uploads/[a-f0-9]{32}\.png)"', response.text)
    assert img_match is not None

    img_resp = test_client.get(img_match.group(1))
    assert img_resp.status_code == 200
    assert img_resp.headers["content-type"] == "image/png"
    assert img_resp.headers["x-content-type-options"] == "nosniff"


def test_post_image_upload_rejects_disguised_script_file(
    password_change_client, tmp_path, monkeypatch
):
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path))
    test_client, _ = password_change_client
    authenticate_with_csrf(test_client)

    response = test_client.post(
        "/post/new",
        data={
            "title": "Podejrzany plik",
            "content": "Próba wrzucenia SVG udającego JPG.",
            "csrf_token": get_csrf_token(test_client, "/post/new"),
        },
        files={"image": ("evil.jpg", b"<svg onload=alert(1)>", "image/jpeg")},
    )
    assert response.status_code == 400


def test_post_image_upload_rejects_oversized_file(
    password_change_client, tmp_path, monkeypatch
):
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path))
    test_client, _ = password_change_client
    authenticate_with_csrf(test_client)

    oversized = b"\x00" * (5 * 1024 * 1024 + 1)
    response = test_client.post(
        "/post/new",
        data={
            "title": "Za duży plik",
            "content": "Test przekroczenia limitu 5 MB.",
            "csrf_token": get_csrf_token(test_client, "/post/new"),
        },
        files={"image": ("huge.png", oversized, "image/png")},
    )
    assert response.status_code == 413


def test_upload_endpoint_blocks_path_traversal(tmp_path, monkeypatch):
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path))
    response = client.get("/uploads/..%2Fapp%2Fmain.py")
    assert response.status_code == 404


def _create_post(test_client, title="Borowik szlachetny", content="Znalazłem pięknego borowika w lesie."):
    response = test_client.post(
        "/post/new",
        data={
            "title": title,
            "content": content,
            "csrf_token": get_csrf_token(test_client, "/post/new"),
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    return int(response.headers["location"].rsplit("/", 1)[1])


def _create_comment(test_client, session_factory, post_id, content="Świetne znalezisko!"):
    response = test_client.post(
        f"/post/{post_id}/comment",
        data={"content": content, "csrf_token": get_csrf_token(test_client, f"/post/{post_id}")},
        follow_redirects=False,
    )
    assert response.status_code == 303
    with session_factory() as db:
        return db.query(models.Comment).order_by(models.Comment.id.desc()).first().id


def _login_second_user(session_factory):
    with session_factory() as db:
        create_user(db, "seconduser", "second@example.com", "SecondPass123!")
    other_client = TestClient(app, client=("198.51.100.78", 12345))
    response = post_login(other_client, "seconduser", "SecondPass123!")
    assert response.status_code == 303
    return other_client


def _stored_post(session_factory, post_id):
    with session_factory() as db:
        post = db.query(models.Post).filter(models.Post.id == post_id).first()
        return post.title, post.content


def test_author_can_edit_own_post(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    post_id = _create_post(test_client)

    form = test_client.get(f"/post/{post_id}/edit")
    assert form.status_code == 200
    assert "Borowik szlachetny" in form.text

    response = test_client.post(
        f"/post/{post_id}/edit",
        data={
            "title": "Borowik szlachetny (poprawione)",
            "content": "Zaktualizowana treść posta o borowiku.",
            "csrf_token": get_csrf_token(test_client, f"/post/{post_id}/edit"),
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Borowik szlachetny (poprawione)" in response.text
    assert "Zaktualizowana treść posta o borowiku." in response.text
    assert "edytowano" in response.text


def test_edit_post_requires_valid_csrf_token(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    post_id = _create_post(test_client)

    response = test_client.post(
        f"/post/{post_id}/edit",
        data={"title": "Zmieniony tytuł", "content": "Zmieniona treść posta.", "csrf_token": "bad-token"},
        follow_redirects=False,
    )

    assert response.status_code == 403
    assert _stored_post(session_factory, post_id) == (
        "Borowik szlachetny", "Znalazłem pięknego borowika w lesie.",
    )


def test_edit_post_is_forbidden_for_non_author(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    post_id = _create_post(test_client)
    other_client = _login_second_user(session_factory)

    assert other_client.get(f"/post/{post_id}/edit", follow_redirects=False).status_code == 403
    response = other_client.post(
        f"/post/{post_id}/edit",
        data={
            "title": "Przejęty tytuł",
            "content": "Próba edycji cudzego posta.",
            "csrf_token": get_csrf_token(other_client, "/post/new"),
        },
        follow_redirects=False,
    )

    assert response.status_code == 403
    assert _stored_post(session_factory, post_id) == (
        "Borowik szlachetny", "Znalazłem pięknego borowika w lesie.",
    )


def test_edit_post_requires_login(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    post_id = _create_post(test_client)
    anonymous = TestClient(app, client=("198.51.100.79", 12345))

    form = anonymous.get(f"/post/{post_id}/edit", follow_redirects=False)
    assert form.status_code == 303
    assert form.headers["location"] == "/login"

    response = anonymous.post(
        f"/post/{post_id}/edit",
        data={"title": "Anonimowa zmiana", "content": "Anonimowa zmiana treści.", "csrf_token": ""},
        follow_redirects=False,
    )
    assert response.status_code in (401, 403)
    assert _stored_post(session_factory, post_id)[0] == "Borowik szlachetny"


def test_edit_post_returns_404_for_missing_post(password_change_client):
    test_client, _ = password_change_client
    authenticate_with_csrf(test_client)

    assert test_client.get("/post/9999/edit").status_code == 404
    response = test_client.post(
        "/post/9999/edit",
        data={
            "title": "Nie istnieje",
            "content": "Ten post nie istnieje w bazie.",
            "csrf_token": get_csrf_token(test_client, "/post/new"),
        },
    )
    assert response.status_code == 404


@pytest.mark.parametrize("title,content", [
    ("ab", "Poprawna treść posta."),
    ("a" * 201, "Poprawna treść posta."),
    ("Poprawny tytuł", "krótka"),
    ("Poprawny tytuł", "x" * 10001),
])
def test_edit_post_validates_length(password_change_client, title, content):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    post_id = _create_post(test_client)

    response = test_client.post(
        f"/post/{post_id}/edit",
        data={"title": title, "content": content, "csrf_token": get_csrf_token(test_client, f"/post/{post_id}/edit")},
        follow_redirects=False,
    )

    assert response.status_code == 400
    assert _stored_post(session_factory, post_id) == (
        "Borowik szlachetny", "Znalazłem pięknego borowika w lesie.",
    )


def test_edited_post_content_is_escaped(password_change_client):
    test_client, _ = password_change_client
    authenticate_with_csrf(test_client)
    post_id = _create_post(test_client)

    test_client.post(
        f"/post/{post_id}/edit",
        data={
            "title": "<script>alert(1)</script>",
            "content": "<img src=x onerror=alert(1)> treść posta",
            "csrf_token": get_csrf_token(test_client, f"/post/{post_id}/edit"),
        },
        follow_redirects=False,
    )

    for path in (f"/post/{post_id}", f"/post/{post_id}/edit"):
        page = test_client.get(path).text
        assert "<script>alert(1)</script>" not in page
        assert "<img src=x onerror=alert(1)>" not in page
        assert "&lt;script&gt;" in page


def test_author_can_edit_own_comment(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    post_id = _create_post(test_client)
    comment_id = _create_comment(test_client, session_factory, post_id)

    assert test_client.get(f"/comment/{comment_id}/edit").status_code == 200
    response = test_client.post(
        f"/comment/{comment_id}/edit",
        data={
            "content": "Poprawiony komentarz.",
            "csrf_token": get_csrf_token(test_client, f"/comment/{comment_id}/edit"),
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert "Poprawiony komentarz." in response.text
    assert "Świetne znalezisko!" not in response.text


def test_edit_comment_is_forbidden_for_non_author_and_requires_csrf(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    post_id = _create_post(test_client)
    comment_id = _create_comment(test_client, session_factory, post_id)
    other_client = _login_second_user(session_factory)

    assert other_client.get(f"/comment/{comment_id}/edit", follow_redirects=False).status_code == 403
    forbidden = other_client.post(
        f"/comment/{comment_id}/edit",
        data={"content": "Cudza edycja komentarza.", "csrf_token": get_csrf_token(other_client, "/post/new")},
        follow_redirects=False,
    )
    bad_csrf = test_client.post(
        f"/comment/{comment_id}/edit",
        data={"content": "Zła wartość tokenu.", "csrf_token": "bad-token"},
        follow_redirects=False,
    )

    assert forbidden.status_code == 403
    assert bad_csrf.status_code == 403
    with session_factory() as db:
        assert db.query(models.Comment).first().content == "Świetne znalezisko!"


@pytest.mark.parametrize("content", ["a", "x" * 2001])
def test_edit_comment_validates_length(password_change_client, content):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    post_id = _create_post(test_client)
    comment_id = _create_comment(test_client, session_factory, post_id)

    response = test_client.post(
        f"/comment/{comment_id}/edit",
        data={"content": content, "csrf_token": get_csrf_token(test_client, f"/comment/{comment_id}/edit")},
        follow_redirects=False,
    )

    assert response.status_code == 400
    with session_factory() as db:
        assert db.query(models.Comment).first().content == "Świetne znalezisko!"


def test_edit_links_are_shown_only_to_the_author(password_change_client):
    test_client, session_factory = password_change_client
    authenticate_with_csrf(test_client)
    post_id = _create_post(test_client)
    comment_id = _create_comment(test_client, session_factory, post_id)
    other_client = _login_second_user(session_factory)

    own_page = test_client.get(f"/post/{post_id}").text
    other_page = other_client.get(f"/post/{post_id}").text

    assert f"/post/{post_id}/edit" in own_page
    assert f"/comment/{comment_id}/edit" in own_page
    assert f"/post/{post_id}/edit" not in other_page
    assert f"/comment/{comment_id}/edit" not in other_page
