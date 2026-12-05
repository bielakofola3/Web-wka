import re

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient
from app import models
from app.main import app
from app.auth import create_user, hash_password, verify_password, is_common_password

client = TestClient(app)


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

    test_client = TestClient(app)
    yield test_client, test_session_factory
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
