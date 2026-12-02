"""Password hashing, signed user tokens, and collector credential utilities."""

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from uuid import UUID

from logsentry.backend.config import BackendSettings

_PASSWORD_ITERATIONS = 600_000
_TOKEN_ISSUER = "logsentry"
_PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def hash_password(password: str) -> str:
    """Hash a password with a per-password salt and PBKDF2-HMAC-SHA256."""
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PASSWORD_ITERATIONS
    )
    return "$".join(
        (
            "pbkdf2_sha256",
            str(_PASSWORD_ITERATIONS),
            _b64encode(salt),
            _b64encode(derived),
        )
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password hash without exposing parsing details to callers."""
    try:
        scheme, iterations, salt_value, digest_value = stored_hash.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        salt = _b64decode(salt_value)
        expected = _b64decode(digest_value)
        derived = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(iterations)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(derived, expected)


def issue_user_token(user_id: UUID, settings: BackendSettings) -> str:
    """Create a short-lived HMAC-signed bearer token for a workspace user."""
    issued_at = datetime.now(timezone.utc)
    claims = {
        "iss": _TOKEN_ISSUER,
        "sub": str(user_id),
        "iat": int(issued_at.timestamp()),
        "exp": int(
            (
                issued_at + timedelta(minutes=settings.access_token_ttl_minutes)
            ).timestamp()
        ),
    }
    header = {"alg": "HS256", "typ": "JWT"}
    unsigned = f"{_json_segment(header)}.{_json_segment(claims)}"
    signature = hmac.new(
        settings.secret_key.encode(), unsigned.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{unsigned}.{_b64encode(signature)}"


def verify_user_token(token: str, settings: BackendSettings) -> UUID | None:
    """Validate token signature, issuer, expiration, and subject."""
    try:
        header_value, claims_value, signature_value = token.split(".")
        unsigned = f"{header_value}.{claims_value}"
        expected = hmac.new(
            settings.secret_key.encode(), unsigned.encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected, _b64decode(signature_value)):
            return None
        header = json.loads(_b64decode(header_value))
        claims = json.loads(_b64decode(claims_value))
        if header != {"alg": "HS256", "typ": "JWT"}:
            return None
        if claims.get("iss") != _TOKEN_ISSUER:
            return None
        now = int(datetime.now(timezone.utc).timestamp())
        if type(claims.get("exp")) is not int or claims["exp"] <= now:
            return None
        if type(claims.get("iat")) is not int or claims["iat"] > now + 60:
            return None
        return UUID(claims["sub"])
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        return None


def create_collector_credential() -> str:
    """Generate an opaque high-entropy collector bearer credential."""
    return f"ls_col_{secrets.token_urlsafe(32)}"


def hash_collector_credential(credential: str) -> str:
    """Hash a collector credential for database lookup/storage."""
    return hashlib.sha256(credential.encode("utf-8")).hexdigest()


def create_pairing_user_code() -> str:
    """Generate a short human-readable pairing code (XXXX-XXXX)."""
    chars = "".join(secrets.choice(_PAIRING_ALPHABET) for _ in range(8))
    return f"{chars[:4]}-{chars[4:]}"


def normalize_pairing_user_code(value: str) -> str:
    """Normalize user-entered pairing codes with or without hyphens."""
    cleaned = "".join(ch for ch in value.strip().upper() if ch.isalnum())
    if len(cleaned) == 8:
        return f"{cleaned[:4]}-{cleaned[4:]}"
    return value.strip().upper()


def create_pairing_device_code() -> str:
    """Generate a high-entropy secret device polling token."""
    return f"ls_pair_{secrets.token_urlsafe(32)}"


def seal_ephemeral_secret(plaintext: str, secret_key: str) -> str:
    """Protect a short-lived secret at rest using authenticated stream encryption."""
    nonce = secrets.token_bytes(16)
    data = plaintext.encode("utf-8")
    enc_key = hmac.new(
        secret_key.encode("utf-8"), b"logsentry-pair-enc" + nonce, hashlib.sha256
    ).digest()
    mac_key = hmac.new(
        secret_key.encode("utf-8"), b"logsentry-pair-mac" + nonce, hashlib.sha256
    ).digest()
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(data):
        keystream.extend(
            hmac.new(enc_key, counter.to_bytes(4, "big"), hashlib.sha256).digest()
        )
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(data, keystream, strict=False))
    tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    return f"v1.{_b64encode(nonce)}.{_b64encode(ciphertext)}.{_b64encode(tag)}"


def unseal_ephemeral_secret(sealed: str, secret_key: str) -> str:
    """Verify and decrypt an ephemeral secret created by seal_ephemeral_secret."""
    version, nonce_b64, cipher_b64, tag_b64 = sealed.split(".")
    if version != "v1":
        raise ValueError("unsupported sealed secret version")
    nonce = _b64decode(nonce_b64)
    ciphertext = _b64decode(cipher_b64)
    tag = _b64decode(tag_b64)
    mac_key = hmac.new(
        secret_key.encode("utf-8"), b"logsentry-pair-mac" + nonce, hashlib.sha256
    ).digest()
    expected_tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("sealed secret authentication failed")
    enc_key = hmac.new(
        secret_key.encode("utf-8"), b"logsentry-pair-enc" + nonce, hashlib.sha256
    ).digest()
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(ciphertext):
        keystream.extend(
            hmac.new(enc_key, counter.to_bytes(4, "big"), hashlib.sha256).digest()
        )
        counter += 1
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, keystream, strict=False))
    return plaintext.decode("utf-8")


def _json_segment(value: dict[str, object]) -> str:
    """Encode deterministic compact JSON as a base64url token segment."""
    payload = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    return _b64encode(payload)


def _b64encode(value: bytes) -> str:
    """Encode bytes without base64 padding."""
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    """Decode a base64url value while restoring its required padding."""
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
