"""Access tokens for the patient API."""

import time

import jwt

from app import config

ALGORITHM = "RS256"

with open(config.TOKEN_PUBLIC_KEY_PATH, "rb") as handle:
    _PUBLIC_KEY = handle.read()


def issue_access_token(private_key: bytes, patient_id: str) -> str:
    now = int(time.time())
    claims = {"sub": patient_id, "iat": now, "exp": now + config.ACCESS_TOKEN_TTL}
    return jwt.encode(claims, private_key, algorithm=ALGORITHM)


def verify_access_token(token: str) -> dict:
    """Check the signature and expiry of an access token."""
    return jwt.decode(token, _PUBLIC_KEY, algorithms=[ALGORITHM])
