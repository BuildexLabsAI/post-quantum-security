"""Update verification for Tidewater Desk, the desktop companion app.

Every release package is signed with the release root key. The root key pair
was created in 2026 and is valid until 2036. Installed apps cannot change the
root without a manual reinstall.
"""

import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

RELEASE_ROOT_PUBLIC_KEY = base64.b64decode("7Qm2pVh0c1yT3uJ9sXkLw4aZb8NfRgE5dC6oHtIiUvA=")


def is_trusted_release(package: bytes, signature: bytes) -> bool:
    root = Ed25519PublicKey.from_public_bytes(RELEASE_ROOT_PUBLIC_KEY)
    try:
        root.verify(signature, package)
    except InvalidSignature:
        return False
    return True
