import json
import logging
import time

from fastapi import APIRouter, Depends, Request, Form, HTTPException, File, UploadFile
from fastapi.responses import RedirectResponse, HTMLResponse, JSONResponse, FileResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from slowapi import Limiter
from slowapi.util import get_remote_address
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from .models import (
    get_db, User, Post, Comment, TOTPFactor, WebAuthnCredential,
    MFARecoveryCode, WebAuthnChallenge,
)
from .csrf import get_csrf_token, verify_csrf_token
from .auth import (
    hash_password, verify_password, get_user_by_username, get_user_by_email,
    create_user, is_common_password, is_login_locked, record_failed_login,
    reset_login_attempts,
)
from .security_logging import log_security_event
from .mfa import (
    consume_recovery_code,
    consume_webauthn_challenge,
    credential_transports,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    get_webauthn_settings,
    has_mfa_factors,
    make_webauthn_challenge,
    verify_totp,
)
from .uploads import save_post_image, resolve_upload_path, delete_post_image

router = APIRouter()
templates = Jinja2Templates(directory="templates")

limiter = Limiter(key_func=get_remote_address)

POST_TITLE_MIN, POST_TITLE_MAX = 3, 200
POST_CONTENT_MIN, POST_CONTENT_MAX = 10, 10000
COMMENT_MIN, COMMENT_MAX = 2, 2000


def get_current_user(request: Request, db: Session = Depends(get_db)):
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    now = int(time.time())
    authenticated_at = request.session.get("authenticated_at")
    last_activity_at = request.session.get("last_activity_at")
    from .session_security import SESSION_IDLE_TIMEOUT_SECONDS, SESSION_MAX_AGE_SECONDS

    if (
        not isinstance(authenticated_at, int)
        or not isinstance(last_activity_at, int)
        or now < last_activity_at
        or now - last_activity_at > SESSION_IDLE_TIMEOUT_SECONDS
        or now - authenticated_at > SESSION_MAX_AGE_SECONDS
    ):
        username = request.session.get("username")
        request.session.clear()
        log_security_event(
            "session_expired",
            request,
            username=username if isinstance(username, str) else None,
        )
        return None
    request.session["last_activity_at"] = now
    return db.query(User).filter(User.id == user_id).first()


def _pending_mfa_user(request: Request, db: Session) -> User | None:
    user_id = request.session.get("mfa_pending_user_id")
    pending_at = request.session.get("mfa_pending_at")
    if (
        not isinstance(user_id, int)
        or not isinstance(pending_at, (int, float))
        or time.time() - pending_at > 300
    ):
        request.session.pop("mfa_pending_user_id", None)
        request.session.pop("mfa_pending_at", None)
        request.session.pop("webauthn_login_token", None)
        return None
    return db.get(User, user_id)


def _establish_login_session(request: Request, user: User) -> None:
    now = int(time.time())
    request.session.clear()
    request.session["user_id"] = user.id
    request.session["username"] = user.username
    request.session["authenticated_at"] = now
    request.session["last_activity_at"] = now
    get_csrf_token(request)
    log_security_event("login_succeeded", request, username=user.username)


def _complete_login(request: Request, user: User) -> RedirectResponse:
    _establish_login_session(request, user)
    return RedirectResponse("/", status_code=303)


def _render_mfa_login(
    request: Request,
    db: Session,
    error: str | None = None,
    status_code: int = 200,
):
    user = _pending_mfa_user(request, db)
    if user is None:
        request.session.pop("mfa_pending_user_id", None)
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, "mfa_login.html", {
        "user": user,
        "error": error,
        "csrf_token": get_csrf_token(request),
        "has_totp": db.query(TOTPFactor.user_id).filter_by(user_id=user.id, enabled=True).first() is not None,
        "has_passkeys": db.query(WebAuthnCredential.id).filter_by(user_id=user.id).first() is not None,
    }, status_code=status_code)


def _record_mfa_recovery_codes(db: Session, user: User) -> list[str] | None:
    existing_codes = db.query(MFARecoveryCode.id).filter_by(user_id=user.id).first()
    if existing_codes is not None:
        return None
    return generate_recovery_codes(db, user.id)


@router.get("/", response_class=HTMLResponse)
def index(request: Request, db: Session = Depends(get_db)):
    posts = db.query(Post).order_by(Post.created_at.desc()).limit(20).all()
    user = get_current_user(request, db)
    return templates.TemplateResponse(request, "index.html", {
        "posts": posts, "user": user, "csrf_token": get_csrf_token(request)
    })


@router.get("/register", response_class=HTMLResponse)
def register_form(request: Request):
    return templates.TemplateResponse(request, "register.html", {
        "error": None, "csrf_token": get_csrf_token(request)
    })


@router.post("/register")
def register(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db)
):
    verify_csrf_token(request, csrf_token)
    if is_common_password(password):
        return templates.TemplateResponse(request, "register.html", {
            "error": "Hasło zbyt słabe lub popularne (min. 8 znaków)",
            "csrf_token": get_csrf_token(request)
        })
    if get_user_by_username(db, username) or get_user_by_email(db, email):
        return templates.TemplateResponse(request, "register.html", {
            "error": "Użytkownik lub email już istnieje",
            "csrf_token": get_csrf_token(request)
        })
    user = create_user(db, username, email, password)
    log_security_event("registration_succeeded", request, username=user.username)
    return RedirectResponse("/login", status_code=303)


@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return templates.TemplateResponse(request, "login.html", {
        "error": None, "csrf_token": get_csrf_token(request)
    })


@router.post("/login")
@limiter.limit("5/minute")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db)
):
    verify_csrf_token(request, csrf_token)
    if is_login_locked(db, username):
        log_security_event(
            "login_blocked",
            request,
            username=username,
            status_code=429,
            level=logging.WARNING,
        )
        return templates.TemplateResponse(request, "login.html", {
            "error": "Nieprawidłowy login lub hasło",
            "csrf_token": get_csrf_token(request)
        }, status_code=429)
    user = get_user_by_username(db, username)
    if not user or not verify_password(password, user.password_hash):
        record_failed_login(db, username)
        log_security_event("login_failed", request, username=username, level=logging.WARNING)
        return templates.TemplateResponse(request, "login.html", {
            "error": "Nieprawidłowy login lub hasło",
            "csrf_token": get_csrf_token(request)
        })
    reset_login_attempts(db, username)
    if has_mfa_factors(db, user.id):
        request.session.clear()
        request.session["mfa_pending_user_id"] = user.id
        request.session["mfa_pending_at"] = time.time()
        get_csrf_token(request)
        log_security_event("mfa_challenge_issued", request, username=user.username)
        return RedirectResponse("/login/mfa", status_code=303)
    return _complete_login(request, user)


@router.get("/login/mfa", response_class=HTMLResponse)
def mfa_login_form(request: Request, db: Session = Depends(get_db)):
    return _render_mfa_login(request, db)


@router.post("/login/mfa/totp")
@limiter.limit("5/minute")
def verify_login_mfa(
    request: Request,
    code: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = _pending_mfa_user(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    if is_login_locked(db, user.username):
        log_security_event("mfa_verification_blocked", request, username=user.username, level=logging.WARNING)
        return _render_mfa_login(request, db, "Logowanie czasowo zablokowane.", status_code=429)

    factor = db.get(TOTPFactor, user.id)
    verified = factor is not None and verify_totp(db, factor, code)
    if not verified:
        verified = consume_recovery_code(db, user.id, code)
    if not verified:
        db.rollback()
        record_failed_login(db, user.username)
        log_security_event("mfa_verification_failed", request, username=user.username, level=logging.WARNING)
        return _render_mfa_login(request, db, "Nieprawidłowy lub już użyty kod.")

    db.commit()
    reset_login_attempts(db, user.username)
    log_security_event("mfa_verification_succeeded", request, username=user.username)
    return _complete_login(request, user)


@router.post("/login/mfa/passkey/options")
@limiter.limit("5/minute")
def login_passkey_options(
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = _pending_mfa_user(request, db)
    if user is None:
        raise HTTPException(status_code=401)
    if is_login_locked(db, user.username):
        raise HTTPException(status_code=429, detail="Login temporarily blocked")
    credentials = db.query(WebAuthnCredential).filter_by(user_id=user.id).all()
    if not credentials:
        raise HTTPException(status_code=400, detail="No passkeys are enrolled")
    rp_id, _, _, _ = get_webauthn_settings()
    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(item.credential_id))
            for item in credentials
        ],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    request.session["webauthn_login_token"] = make_webauthn_challenge(
        db, user.id, "login", options.challenge
    )
    return JSONResponse(json.loads(options_to_json(options)))


@router.post("/login/mfa/passkey/verify")
@limiter.limit("5/minute")
async def login_passkey_verify(request: Request, db: Session = Depends(get_db)):
    verify_csrf_token(request, request.headers.get("x-csrf-token", ""))
    user = _pending_mfa_user(request, db)
    challenge_token = request.session.pop("webauthn_login_token", None)
    if user is None or not isinstance(challenge_token, str):
        raise HTTPException(status_code=401)
    if is_login_locked(db, user.username):
        raise HTTPException(status_code=429, detail="Login temporarily blocked")
    challenge = consume_webauthn_challenge(db, challenge_token, user.id, "login")
    if challenge is None:
        raise HTTPException(status_code=400, detail="Expired or used passkey challenge")
    try:
        credential_data = await request.json()
        credential_id = credential_data.get("id")
        stored_credential = db.query(WebAuthnCredential).filter_by(
            user_id=user.id,
            credential_id=credential_id,
        ).first()
        if stored_credential is None:
            raise ValueError("Unknown passkey")
        rp_id, _, origins, _ = get_webauthn_settings()
        verified = verify_authentication_response(
            credential=credential_data,
            expected_challenge=challenge,
            expected_rp_id=rp_id,
            expected_origin=origins,
            credential_public_key=base64url_to_bytes(stored_credential.public_key),
            credential_current_sign_count=stored_credential.sign_count,
            require_user_verification=True,
        )
    except Exception:
        record_failed_login(db, user.username)
        log_security_event("mfa_verification_failed", request, username=user.username, level=logging.WARNING)
        return JSONResponse({"detail": "Passkey verification failed"}, status_code=400)

    stored_credential.sign_count = verified.new_sign_count
    db.commit()
    reset_login_attempts(db, user.username)
    log_security_event("mfa_verification_succeeded", request, username=user.username)
    _establish_login_session(request, user)
    return JSONResponse({"redirect": "/"})


@router.get("/account/security", response_class=HTMLResponse)
def account_security(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, "security.html", {
        "user": user,
        "csrf_token": get_csrf_token(request),
        "totp_enabled": db.query(TOTPFactor.user_id).filter_by(user_id=user.id, enabled=True).first() is not None,
        "passkeys": db.query(WebAuthnCredential).filter_by(user_id=user.id).all(),
        "recovery_count": db.query(MFARecoveryCode.id).filter_by(user_id=user.id).count(),
    })


@router.post("/account/mfa/totp/setup", response_class=HTMLResponse)
def setup_totp(
    request: Request,
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    if not verify_password(password, user.password_hash):
        return RedirectResponse("/account/security", status_code=303)
    factor = db.get(TOTPFactor, user.id)
    if factor is not None and factor.enabled:
        return RedirectResponse("/account/security", status_code=303)

    import pyotp

    secret = pyotp.random_base32()
    if factor is None:
        factor = TOTPFactor(user_id=user.id, encrypted_secret=encrypt_totp_secret(secret))
        db.add(factor)
    else:
        factor.encrypted_secret = encrypt_totp_secret(secret)
        factor.last_counter = -1
    db.commit()
    _, rp_name, _, _ = get_webauthn_settings()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=rp_name)
    return templates.TemplateResponse(request, "mfa_totp_setup.html", {
        "user": user,
        "csrf_token": get_csrf_token(request),
        "secret": secret,
        "provisioning_uri": uri,
    })


@router.post("/account/mfa/totp/verify", response_class=HTMLResponse)
@limiter.limit("5/minute")
def verify_totp_setup(
    request: Request,
    code: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    factor = db.get(TOTPFactor, user.id)
    if factor is None or factor.enabled:
        return RedirectResponse("/account/security", status_code=303)
    had_mfa = has_mfa_factors(db, user.id)
    factor.enabled = True
    verified = verify_totp(db, factor, code)
    if not verified:
        factor.enabled = False
        db.rollback()
        return templates.TemplateResponse(request, "mfa_totp_setup.html", {
            "user": user,
            "csrf_token": get_csrf_token(request),
            "secret": decrypt_totp_secret(factor.encrypted_secret),
            "provisioning_uri": "",
            "error": "Nieprawidłowy kod. Zeskanuj sekret i spróbuj ponownie.",
        }, status_code=400)
    recovery_codes = None if had_mfa else _record_mfa_recovery_codes(db, user)
    db.commit()
    log_security_event("mfa_totp_enabled", request, username=user.username)
    if recovery_codes:
        return templates.TemplateResponse(request, "mfa_recovery.html", {
            "user": user,
            "csrf_token": get_csrf_token(request),
            "recovery_codes": recovery_codes,
        })
    return RedirectResponse("/account/security", status_code=303)


def _verify_step_up(user: User, password: str, code: str, db: Session) -> bool:
    if not verify_password(password, user.password_hash):
        return False
    factor = db.get(TOTPFactor, user.id)
    if factor is not None and factor.enabled and verify_totp(db, factor, code):
        return True
    return consume_recovery_code(db, user.id, code)


@router.post("/account/mfa/recovery/regenerate", response_class=HTMLResponse)
@limiter.limit("5/minute")
def regenerate_recovery_codes(
    request: Request,
    password: str = Form(...),
    code: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    if not has_mfa_factors(db, user.id) or not _verify_step_up(user, password, code, db):
        db.rollback()
        log_security_event("mfa_recovery_regeneration_denied", request, username=user.username, level=logging.WARNING)
        return RedirectResponse("/account/security", status_code=303)
    recovery_codes = generate_recovery_codes(db, user.id)
    db.commit()
    log_security_event("mfa_recovery_codes_regenerated", request, username=user.username)
    return templates.TemplateResponse(request, "mfa_recovery.html", {
        "user": user,
        "csrf_token": get_csrf_token(request),
        "recovery_codes": recovery_codes,
    })


@router.post("/account/mfa/totp/disable")
@limiter.limit("5/minute")
def disable_totp(
    request: Request,
    password: str = Form(...),
    code: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    factor = db.get(TOTPFactor, user.id)
    if factor is None or not factor.enabled or not _verify_step_up(user, password, code, db):
        db.rollback()
        log_security_event("mfa_factor_removal_denied", request, username=user.username, level=logging.WARNING)
        return RedirectResponse("/account/security", status_code=303)
    db.delete(factor)
    db.flush()
    if not has_mfa_factors(db, user.id):
        db.query(MFARecoveryCode).filter_by(user_id=user.id).delete()
    db.commit()
    log_security_event("mfa_totp_disabled", request, username=user.username)
    return RedirectResponse("/account/security", status_code=303)


@router.post("/account/mfa/passkey/options")
@limiter.limit("5/minute")
def passkey_registration_options(
    request: Request,
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if user is None:
        raise HTTPException(status_code=401)
    if not verify_password(password, user.password_hash):
        raise HTTPException(status_code=403, detail="Current password is incorrect")
    rp_id, rp_name, _, _ = get_webauthn_settings()
    credentials = db.query(WebAuthnCredential).filter_by(user_id=user.id).all()
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name=rp_name,
        user_id=user.id.to_bytes(8, "big"),
        user_name=user.username,
        user_display_name=user.username,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(item.credential_id))
            for item in credentials
        ],
    )
    request.session["webauthn_registration_token"] = make_webauthn_challenge(
        db, user.id, "registration", options.challenge
    )
    return JSONResponse(json.loads(options_to_json(options)))


@router.post("/account/mfa/passkey/verify")
@limiter.limit("5/minute")
async def passkey_registration_verify(request: Request, db: Session = Depends(get_db)):
    verify_csrf_token(request, request.headers.get("x-csrf-token", ""))
    user = get_current_user(request, db)
    challenge_token = request.session.pop("webauthn_registration_token", None)
    if user is None or not isinstance(challenge_token, str):
        raise HTTPException(status_code=401)
    challenge = consume_webauthn_challenge(db, challenge_token, user.id, "registration")
    if challenge is None:
        raise HTTPException(status_code=400, detail="Expired or used passkey challenge")
    try:
        credential_data = await request.json()
        rp_id, _, origins, _ = get_webauthn_settings()
        verified = verify_registration_response(
            credential=credential_data,
            expected_challenge=challenge,
            expected_rp_id=rp_id,
            expected_origin=origins,
            require_user_verification=True,
        )
    except Exception:
        log_security_event("mfa_passkey_registration_failed", request, username=user.username, level=logging.WARNING)
        return JSONResponse({"detail": "Passkey registration failed"}, status_code=400)

    credential_id = bytes_to_base64url(verified.credential_id)
    if db.query(WebAuthnCredential.id).filter_by(credential_id=credential_id).first() is not None:
        return JSONResponse({"detail": "Passkey is already registered"}, status_code=409)
    had_mfa = has_mfa_factors(db, user.id)
    transports = credential_data.get("response", {}).get("transports", [])
    safe_transports = [item for item in transports if item in {"usb", "nfc", "ble", "internal", "hybrid"}]
    db.add(WebAuthnCredential(
        user_id=user.id,
        credential_id=credential_id,
        public_key=bytes_to_base64url(verified.credential_public_key),
        sign_count=verified.sign_count,
        transports=",".join(safe_transports) or None,
        label=(credential_data.get("name") or "Passkey")[:80],
    ))
    recovery_codes = None if had_mfa else _record_mfa_recovery_codes(db, user)
    db.commit()
    log_security_event("mfa_passkey_registered", request, username=user.username)
    if recovery_codes:
        return JSONResponse({"recovery_codes": recovery_codes})
    return JSONResponse({"redirect": "/account/security"})


@router.post("/account/mfa/passkey/{credential_id}/delete")
@limiter.limit("5/minute")
def delete_passkey(
    request: Request,
    credential_id: str,
    password: str = Form(...),
    code: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    credential = db.query(WebAuthnCredential).filter_by(
        id=int(credential_id), user_id=user.id
    ).first()
    if credential is None or not _verify_step_up(user, password, code, db):
        db.rollback()
        log_security_event("mfa_factor_removal_denied", request, username=user.username, level=logging.WARNING)
        return RedirectResponse("/account/security", status_code=303)
    db.delete(credential)
    db.flush()
    if not has_mfa_factors(db, user.id):
        db.query(MFARecoveryCode).filter_by(user_id=user.id).delete()
    db.commit()
    log_security_event("mfa_passkey_removed", request, username=user.username)
    return RedirectResponse("/account/security", status_code=303)


@router.post("/logout")
def logout(request: Request, csrf_token: str = Form("")):
    verify_csrf_token(request, csrf_token)
    username = request.session.get("username")
    request.session.clear()
    log_security_event(
        "logout_succeeded",
        request,
        username=username if isinstance(username, str) else None,
    )
    return RedirectResponse("/", status_code=303)


@router.get("/account/password", response_class=HTMLResponse)
def change_password_form(request: Request, changed: bool = False, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, "change_password.html", {
        "user": user,
        "csrf_token": get_csrf_token(request),
        "error": None,
        "changed": changed,
    })


@router.post("/account/password")
@limiter.limit("5/minute")
def change_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db)
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)

    error = None
    if not verify_password(current_password, user.password_hash):
        error = "Nieprawidłowe aktualne hasło."
    elif new_password != confirm_password:
        error = "Nowe hasła nie są takie same."
    elif is_common_password(new_password):
        error = "Nowe hasło jest zbyt słabe lub popularne (minimum 8 znaków)."

    if error:
        log_security_event(
            "password_change_denied",
            request,
            username=user.username,
            level=logging.WARNING,
        )
        return templates.TemplateResponse(request, "change_password.html", {
            "user": user,
            "csrf_token": get_csrf_token(request),
            "error": error,
            "changed": False,
        })

    user.password_hash = hash_password(new_password)
    db.commit()
    request.session.pop("csrf_token", None)
    get_csrf_token(request)
    return RedirectResponse("/account/password?changed=true", status_code=303)


@router.get("/post/new", response_class=HTMLResponse)
def new_post_form(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, "new_post.html", {
        "user": user, "csrf_token": get_csrf_token(request), "error": None
    })


@router.post("/post/new")
def create_post(
    request: Request,
    title: str = Form(...),
    content: str = Form(...),
    csrf_token: str = Form(""),
    image: UploadFile | None = File(None),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401)
    if len(title) < 3 or len(title) > 200 or len(content) < 10:
        raise HTTPException(status_code=400, detail="Nieprawidłowe dane")

    image_filename = None
    if image is not None and image.filename:
        image_filename = save_post_image(image)

    post = Post(
        title=title.strip(),
        content=content.strip(),
        image_filename=image_filename,
        author_id=user.id,
    )
    db.add(post)
    db.commit()
    return RedirectResponse(f"/post/{post.id}", status_code=303)


@router.get("/uploads/{filename}")
def serve_upload(filename: str):
    file_path, media_type = resolve_upload_path(filename)
    return FileResponse(
        path=file_path,
        media_type=media_type,
        headers={"Content-Disposition": f'inline; filename="{filename}"'},
    )


@router.get("/post/{post_id}", response_class=HTMLResponse)
def view_post(request: Request, post_id: int, db: Session = Depends(get_db)):
    post = db.query(Post).filter(Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404)
    user = get_current_user(request, db)
    return templates.TemplateResponse(request, "post.html", {
        "post": post, "user": user, "comments": post.comments,
        "csrf_token": get_csrf_token(request)
    })


@router.post("/post/{post_id}/comment")
def add_comment(
    request: Request,
    post_id: int,
    content: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db)
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401)
    if len(content) < 2:
        raise HTTPException(status_code=400)
    comment = Comment(content=content.strip(), author_id=user.id, post_id=post_id)
    db.add(comment)
    db.commit()
    return RedirectResponse(f"/post/{post_id}", status_code=303)


@router.get("/post/{post_id}/edit", response_class=HTMLResponse)
def edit_post_form(request: Request, post_id: int, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    post = db.query(Post).filter(Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404)
    if post.author_id != user.id:
        raise HTTPException(status_code=403)
    return templates.TemplateResponse(request, "edit_post.html", {
        "user": user, "post": post, "title": post.title, "content": post.content,
        "csrf_token": get_csrf_token(request), "error": None,
    })


@router.post("/post/{post_id}/edit")
def edit_post(
    request: Request,
    post_id: int,
    title: str = Form(...),
    content: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401)
    post = db.query(Post).filter(Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404)
    if post.author_id != user.id:
        raise HTTPException(status_code=403)

    title = title.strip()
    content = content.strip()
    if not (POST_TITLE_MIN <= len(title) <= POST_TITLE_MAX) or not (
        POST_CONTENT_MIN <= len(content) <= POST_CONTENT_MAX
    ):
        return templates.TemplateResponse(request, "edit_post.html", {
            "user": user, "post": post, "title": title, "content": content,
            "csrf_token": get_csrf_token(request),
            "error": (
                f"Tytuł: {POST_TITLE_MIN}-{POST_TITLE_MAX} znaków, "
                f"treść: {POST_CONTENT_MIN}-{POST_CONTENT_MAX} znaków."
            ),
        }, status_code=400)

    post.title = title
    post.content = content
    db.commit()
    return RedirectResponse(f"/post/{post.id}", status_code=303)


@router.get("/comment/{comment_id}/edit", response_class=HTMLResponse)
def edit_comment_form(request: Request, comment_id: int, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=303)
    comment = db.query(Comment).filter(Comment.id == comment_id).first()
    if not comment:
        raise HTTPException(status_code=404)
    if comment.author_id != user.id:
        raise HTTPException(status_code=403)
    return templates.TemplateResponse(request, "edit_comment.html", {
        "user": user, "comment": comment, "content": comment.content,
        "csrf_token": get_csrf_token(request), "error": None,
    })


@router.post("/comment/{comment_id}/edit")
def edit_comment(
    request: Request,
    comment_id: int,
    content: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401)
    comment = db.query(Comment).filter(Comment.id == comment_id).first()
    if not comment:
        raise HTTPException(status_code=404)
    if comment.author_id != user.id:
        raise HTTPException(status_code=403)

    content = content.strip()
    if not (COMMENT_MIN <= len(content) <= COMMENT_MAX):
        return templates.TemplateResponse(request, "edit_comment.html", {
            "user": user, "comment": comment, "content": content,
            "csrf_token": get_csrf_token(request),
            "error": f"Komentarz: {COMMENT_MIN}-{COMMENT_MAX} znaków.",
        }, status_code=400)

    comment.content = content
    db.commit()
    return RedirectResponse(f"/post/{comment.post_id}", status_code=303)


@router.post("/post/{post_id}/delete")
def delete_post(
    request: Request,
    post_id: int,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    verify_csrf_token(request, csrf_token)
    user = get_current_user(request, db)
    post = db.query(Post).filter(Post.id == post_id).first()
    if not post or not user or post.author_id != user.id:
        raise HTTPException(status_code=403)
    image_filename = post.image_filename
    db.delete(post)
    db.commit()
    delete_post_image(image_filename)
    return RedirectResponse("/", status_code=303)