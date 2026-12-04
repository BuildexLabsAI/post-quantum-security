"""Yearly export of clinical records to the regional registry.

The registry keeps each archive for 10 years.
"""

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import config


def _registry_key():
    with open(config.REGISTRY_PUBLIC_KEY_PATH, "rb") as handle:
        return serialization.load_pem_public_key(handle.read())


def build_archive(records: bytes) -> dict:
    """Encrypt the export for the registry."""
    archive_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    body = AESGCM(archive_key).encrypt(nonce, records, None)
    wrapped_key = _registry_key().encrypt(
        archive_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return {"wrapped_key": wrapped_key, "nonce": nonce, "body": body}
