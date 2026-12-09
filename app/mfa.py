import hashlib
import hmac
import os
import secrets
import time
from datetime import datetime, timezone

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import update
from sqlalchemy.orm import Session

from .models import MFARecoveryCode, TOTPFactor, WebAuthnChallenge, WebAuthnCredential


def _fernet() -> Fernet:
    configured_key = os.getenv("MFA_ENCRYPTION_KEY")
    if configured_key:
        return Fernet(configured_key.encode("ascii"))
    session_key = os.getenv("SECRET_KEY", "change-me-in-production-use-strong-random")
    derived_key = hashlib.sha256(
        b"mycoforum-mfa-encryption\0" + session_key.encode("utf-8")
    ).digest()
    import base64

    return Fernet(base64.urlsafe_b64encode(derived_key))


def encrypt_totp_secret(secret: str) -> str:
    return _fernet().encrypt(secret.encode("ascii")).decode("ascii")


def decrypt_totp_secret(encrypted_secret: str) -> str:
    try:
        return _fernet().decrypt(encrypted_secret.encode("ascii")).decode("ascii")
    except (InvalidToken, UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Could not decrypt TOTP secret") from exc


def verify_totp(
    db: Session,
    factor: TOTPFactor,
    submitted_code: str,
    now: int | None = None,
) -> bool:
    if not factor.enabled or not submitted_code.isdigit() or len(submitted_code) != 6:
        return False
    secret = decrypt_totp_secret(factor.encrypted_secret)
    totp = pyotp.TOTP(secret)
    current_counter = int((time.time() if now is None else now) // totp.interval)
    for counter in range(current_counter - 1, current_counter + 2):
        if counter <= factor.last_counter:
            continue
        if hmac.compare_digest(totp.generate_otp(counter), submitted_code):
            result = db.execute(
                update(TOTPFactor)
                .where(
                    TOTPFactor.user_id == factor.user_id,
                    TOTPFactor.last_counter < counter,
                )
                .values(last_counter=counter)
                .execution_options(synchronize_session=False)
            )
            if result.rowcount == 1:
                factor.last_counter = counter
                return True
            return False
    return False


def generate_recovery_codes(db: Session, user_id: int) -> list[str]:
    db.query(MFARecoveryCode).filter(MFARecoveryCode.user_id == user_id).delete()
    codes = [secrets.token_hex(8).upper() for _ in range(10)]
    db.add_all([
        MFARecoveryCode(
            user_id=user_id,
            code_hash=hashlib.sha256(code.encode("ascii")).hexdigest(),
        )
        for code in codes
    ])
    return codes


def consume_recovery_code(db: Session, user_id: int, submitted_code: str) -> bool:
    normalized_code = "".join(submitted_code.split()).upper()
    if len(normalized_code) != 16:
        return False
    candidate_hash = hashlib.sha256(normalized_code.encode("ascii", errors="ignore")).hexdigest()
    codes = db.query(MFARecoveryCode).filter(MFARecoveryCode.user_id == user_id).all()
    for recovery_code in codes:
        if hmac.compare_digest(recovery_code.code_hash, candidate_hash):
            db.delete(recovery_code)
            return True
    return False


def has_mfa_factors(db: Session, user_id: int) -> bool:
    totp_enabled = db.query(TOTPFactor.user_id).filter_by(user_id=user_id, enabled=True).first()
    passkey_exists = db.query(WebAuthnCredential.id).filter_by(user_id=user_id).first()
    return totp_enabled is not None or passkey_exists is not None


def get_webauthn_settings() -> tuple[str, str, list[str], str]:
    rp_id = os.getenv("WEBAUTHN_RP_ID", "localhost").strip()
    rp_name = os.getenv("WEBAUTHN_RP_NAME", "MycoForum").strip()
    origins = [
        origin.strip()
        for origin in os.getenv("WEBAUTHN_ORIGIN", f"http://{rp_id}:8000").split(",")
        if origin.strip()
    ]
    if not rp_id or not origins:
        raise ValueError("WEBAUTHN_RP_ID and WEBAUTHN_ORIGIN must be configured")
    return rp_id, rp_name, origins, origins[0]


def make_webauthn_challenge(db: Session, user_id: int, purpose: str, challenge: bytes) -> str:
    from webauthn.helpers import bytes_to_base64url

    token = secrets.token_urlsafe(32)
    db.add(WebAuthnChallenge(
        token=token,
        user_id=user_id,
        purpose=purpose,
        challenge=bytes_to_base64url(challenge),
        expires_at=int(datetime.now(timezone.utc).timestamp()) + 300,
    ))
    db.commit()
    return token


def consume_webauthn_challenge(
    db: Session,
    token: str,
    user_id: int,
    purpose: str,
) -> bytes | None:
    from webauthn.helpers import base64url_to_bytes
    from .models import WebAuthnChallenge

    now = int(time.time())
    challenge_record = db.get(WebAuthnChallenge, token)
    if (
        challenge_record is None
        or challenge_record.user_id != user_id
        or challenge_record.purpose != purpose
        or challenge_record.consumed
        or challenge_record.expires_at < now
    ):
        return None
    result = db.execute(
        update(WebAuthnChallenge)
        .where(
            WebAuthnChallenge.token == token,
            WebAuthnChallenge.user_id == user_id,
            WebAuthnChallenge.purpose == purpose,
            WebAuthnChallenge.consumed.is_(False),
            WebAuthnChallenge.expires_at >= now,
        )
        .values(consumed=True)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        db.rollback()
        return None
    challenge = base64url_to_bytes(challenge_record.challenge)
    db.commit()
    return challenge


def credential_transports(credential: WebAuthnCredential) -> list[str] | None:
    if not credential.transports:
        return None
    return [transport for transport in credential.transports.split(",") if transport]