"""HTTP caching helpers for static lab-report PDFs."""

import hashlib


def etag_for(content: bytes) -> str:
    """A short cache validator. Not a security control."""
    return '"' + hashlib.md5(content, usedforsecurity=False).hexdigest() + '"'


def checksum(content: bytes) -> str:
    """Integrity checksum shown next to each download."""
    return hashlib.sha256(content).hexdigest()
