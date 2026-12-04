"""Field-level encryption for clinical notes."""

import os

import boto3
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import config

_kms = boto3.client("kms")


def encrypt_field(plaintext: bytes, record_id: str) -> dict:
    """Encrypt one field under a fresh 256-bit data key."""
    data_key = _kms.generate_data_key(KeyId=config.FIELD_KMS_KEY_ID, KeySpec="AES_256")
    nonce = os.urandom(12)
    ciphertext = AESGCM(data_key["Plaintext"]).encrypt(nonce, plaintext, record_id.encode())
    return {
        "wrapped_key": data_key["CiphertextBlob"],
        "nonce": nonce,
        "ciphertext": ciphertext,
    }


def decrypt_field(blob: dict, record_id: str) -> bytes:
    data_key = _kms.decrypt(CiphertextBlob=blob["wrapped_key"], KeyId=config.FIELD_KMS_KEY_ID)
    return AESGCM(data_key["Plaintext"]).decrypt(blob["nonce"], blob["ciphertext"], record_id.encode())
