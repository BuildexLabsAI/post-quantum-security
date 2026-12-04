"""Settings for the Tidewater Clinic Portal API."""

import os

DATABASE_URL = os.environ["DATABASE_URL"]

# Token lifetimes, in seconds.
ACCESS_TOKEN_TTL = 15 * 60
SESSION_TTL = 12 * 60 * 60

# Signs the web session cookie.
SESSION_SIGNING_KEY = "tidewater-portal-session-key-2021"

# Shared secret for the lab-results webhook, set per environment.
LAB_WEBHOOK_SECRET = os.environ["LAB_WEBHOOK_SECRET"]

# Symmetric KMS key that protects the field-encryption data keys.
FIELD_KMS_KEY_ID = os.environ["FIELD_KMS_KEY_ID"]

# Public key of the regional registry. Record archives are encrypted for it.
REGISTRY_PUBLIC_KEY_PATH = os.environ.get("REGISTRY_PUBLIC_KEY_PATH", "/etc/tidewater/registry_rsa_pub")

# Public key that verifies access tokens.
TOKEN_PUBLIC_KEY_PATH = os.environ.get("TOKEN_PUBLIC_KEY_PATH", "/etc/tidewater/token_pub")
