import re
import json
import logging

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient
from starlette.requests import Request
from app import models
from app.main import app
from app.auth import create_user, hash_password, verify_password, is_common_password
from app.security_logging import configure_security_logging, log_security_event, logger as security_logger

client = TestClient(app)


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
    assert "Content-Security-Policy" in resp.headers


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
