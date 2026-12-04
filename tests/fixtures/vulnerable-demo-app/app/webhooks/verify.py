"""Verification of lab-result webhooks."""

import hashlib
import hmac

from app import config


def is_authentic(body: bytes, signature_header: str) -> bool:
    expected = hmac.new(config.LAB_WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)
