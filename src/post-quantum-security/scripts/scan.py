#!/usr/bin/env python3
"""Find candidate lines for a cryptographic inventory.

Read-only. Walks a repository and lists lines that mention algorithms, cryptographic APIs,
TLS and SSH settings, key material, pins, signing tools and size-limited fields that may
hold keys or signatures. A hit is a lead for a person or an agent to open and read. It is
never a finding by itself.

Usage:
    python3 scan.py /path/to/repository
    python3 scan.py /path/to/repository --out candidates.json

Standard library only. The output gives the place of each candidate and the names of the
patterns that matched there. It never contains the text of a line, so it cannot carry a
secret from inside a file. File paths are printed as they are. Files that hold secrets by their name (`.env`, private-key files, keystores) are not
opened; their paths are listed. Linked git worktrees inside the folder are skipped and listed.
The `--out` file must be new and outside the scanned folder.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party",
    ".venv", "venv", "env", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache",
    "dist", "build", "out", "target", ".next", ".nuxt", ".cache", "coverage",
    ".terraform", ".gradle", ".idea", ".vscode", "Pods", "DerivedData",
}

SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip", ".gz", ".tgz",
    ".bz2", ".xz", ".7z", ".jar", ".war", ".class", ".so", ".dylib", ".dll", ".exe", ".bin",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".wasm",
    ".min.js", ".min.css", ".map", ".lock", ".sum",
)

SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock"}

MAX_FILE_BYTES = 1_000_000

I = re.IGNORECASE

# (category, pattern id, compiled pattern). Order matters only for the report.
PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    # Weak today, with or without a quantum computer.
    ("retired", "md5", re.compile(r"(?<![a-z0-9])md5(?![a-z0-9])", I)),
    ("retired", "sha1", re.compile(r"(?<![a-z0-9])sha-?1(?![0-9a-z])", I)),
    ("retired", "old-cipher", re.compile(r"(?<![a-z])(3des|des3|des-ede|triple.?des|rc4|arcfour|blowfish)(?![a-z])|\bDES\.new|\bMODE_ECB\b|/ECB/|-ecb\b", I)),
    ("retired", "old-tls", re.compile(r"\bSSLv[23]\b|\bTLSv1(\.[01])?(?![.\d])|TLS1_[01]\b|tls1\.[01]\b|VersionTLS1[01]\b|PROTOCOL_TLSv1(_1)?\b", I)),
    ("retired", "no-verify", re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CERT_NONE|check_hostname\s*=\s*False|sslmode=disable|--insecure\b", I)),
    ("retired", "small-key", re.compile(r"key_?size\s*[=:]\s*(512|768|1024)\b|\bbits\s*[=:]\s*(512|768|1024)\b|modulusLength\s*:\s*(512|768|1024)\b|\brsa:(512|768|1024)\b", I)),
    ("retired", "weak-random", re.compile(r"\bMath\.random\(\)|\brandom\.(random|randint|choice)\(", I)),
    # Public-key algorithms that a large quantum computer breaks.
    ("public-key", "rsa", re.compile(r"(?<![a-z])rsa(?![a-z])|RSA-OAEP|RSASSA|\bPKCS1", I)),
    ("public-key", "elliptic", re.compile(r"(?<![a-z])(ecdsa|ecdh|ecdhe|ecies|eddsa|ed25519|ed448|x25519|x448|curve25519|secp256k1|secp256r1|secp384r1|prime256v1|bls12)(?![a-z])|\bP-?(256|384|521)\b|\bNIST ?P\d{3}\b", I)),
    ("public-key", "diffie-hellman", re.compile(r"diffie|dhparam|\bffdhe\d+|\bDHE-|(?<![a-z-])dsa(?![a-z])|\bmodp\d+", I)),
    ("public-key", "key-object", re.compile(r"public_?key|private_?key|key_?pair|generate_private_key|load_pem_|from_public_bytes", I)),
    ("public-key", "pem", re.compile(r"-----BEGIN [A-Z ]*(PRIVATE KEY|PUBLIC KEY|CERTIFICATE)-----")),
    ("public-key", "hybrid-encryption", re.compile(r"\b(pgp|gpg|gnupg|openpgp|hpke|sealed_?box|crypto_box)\b|ECDH-ES|RSA-OAEP", I)),
    # Tokens and sign-in.
    ("tokens", "jwt-asymmetric", re.compile(r"\b(RS|PS|ES)(256|384|512)\b|\bEdDSA\b|\bES256K\b")),
    ("tokens", "jwt-symmetric", re.compile(r"\bHS(256|384|512)\b")),
    ("tokens", "jwt-use", re.compile(r"\b(jwt|jws|jwe|jwk|jwks|jose)\b|algorithms?\s*[=:]\s*[\[\"']", I)),
    ("sign-in", "federated", re.compile(r"\b(oauth2?|oidc|openid|saml|id_token)\b", I)),
    ("sign-in", "passkeys", re.compile(r"webauthn|passkey|fido2?|pubKeyCredParams|COSEAlgorithm|\balg\"?\s*:\s*-(7|8|257)\b", I)),
    ("sign-in", "wallet-signature", re.compile(r"\bsiwe\b|recoverMessageAddress|recoverTypedDataAddress|recoverAddress|verifyMessage|verifyTypedData|signMessage|signTypedData|personal_sign|eth_sign|\becrecover\b|ECDSA\.recover|privateKeyToAccount|mnemonic", I)),
    ("sign-in", "session-cookie", re.compile(r"iron-session|express-session|cookie-session|next-auth|sealData|unsealData|signed_?cookies?|cookie_?secret|session_?secret", I)),
    # Transport settings.
    ("transport", "tls-config", re.compile(r"ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_prefer_server_ciphers|SSLProtocol|SSLCipherSuite|SSLOpenSSLConfCmd|min_?(tls_?)?version|minimum_protocol_version|MinVersion|ssl_policy|security_policy|tls_?(min|max)_?version|CurvePreferences|set1_groups|ecdhCurve|named_?groups?|supported_?groups", I)),
    ("transport", "db-tls", re.compile(r"sslmode\s*=|sslrootcert|ssl\s*=\s*(true|false)|tls\s*=\s*(true|false)|rediss?://|useSSL=", I)),
    ("transport", "ssh-vpn", re.compile(r"KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|\bCiphers\s|wireguard|\bipsec\b|\bike(v2)?\b|openvpn|ssh-(rsa|ed25519|dss)|ssh-keyscan|StrictHostKeyChecking|UserKnownHostsFile|known_hosts", I)),
    # Stored data and keys.
    ("storage", "symmetric", re.compile(r"(?<![a-z])aes(?![a-z])|chacha20|poly1305|xsalsa20|secretbox|\bfernet\b|\bGCM\b", I)),
    ("storage", "mac", re.compile(r"\bhmac\b", I)),
    ("hash", "hash", re.compile(r"sha-?(224|256|384|512)\b|sha3|blake2|blake3|keccak", I)),
    ("storage", "password-hash", re.compile(r"argon2|bcrypt|scrypt|pbkdf2", I)),
    ("storage", "key-management", re.compile(r"\bkms\b|\bhsm\b|key_?vault|key_?ring|secrets?_?manager|(un)?wrap(ped|ping)?_?key|key_?(un)?wrap|GenerateDataKey|envelope[ _-]?(encrypt|key)|data_?key|key_?spec|customer_master_key_spec|key_usage", I)),
    ("storage", "encrypt-call", re.compile(r"\b(en|de)crypt(ion|ed)?\b|\bcipher\b|createCipheriv|createDecipheriv|\bseal\(|\bopen\(.*nonce", I)),
    ("secrets", "private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("secrets", "literal", re.compile(r"(secret|passw(or)?d|api_?key|private_?key|signing_?key|access_?token|auth_?token|client_?secret)\w*\s*[=:]\s*[\"'][^\"'\s$<{][^\"']{5,}[\"']", I)),
    # Things that block a later change.
    ("pins", "pinning", re.compile(r"pin-sha256|sha256/[A-Za-z0-9+/]{20,}|spki|certificate_?pin|pinned_?(cert|key|public)|public_?key_?pins|TrustKit|ssl_?pinning|pinning", I)),
    ("signing", "release-signing", re.compile(r"codesign|cosign|sigstore|minisign|signtool|jarsigner|notaris|update_?(root|key|pub)|verify_?(signature|update|release)|signature_?verif|firmware.*sign|sign.*firmware|\.verify\(", I)),
    ("size", "sized-field", re.compile(r"(key|sig|signature|cert|certificate|token|jwt|fingerprint|credential)\w*[\"'`]?\s+(var)?(char|binary|varbinary)\s*\(\s*\d+\s*\)|(var)?(char|binary)\s*\(\s*\d+\s*\).*\b(key|sig|signature|cert|token)\b|max_?length\s*[=:]\s*\d+.*\b(key|sig|signature|cert|token)|\b(key|sig|signature|cert|token)\w*.*max_?length\s*[=:]\s*\d+|\b(uint8_t|unsigned char|byte)\s+\w*(key|sig|signature)\w*\s*\[\s*\d+\s*\]|\[(32|64|65|256)\]byte", I)),
    ("signing", "contract-authority", re.compile(r"\bonlyOwner\b|\bOwnable|transferOwnership|DEFAULT_ADMIN_ROLE|address\s+(public\s+|private\s+|internal\s+)?immutable", I)),
    # Already post-quantum.
    ("post-quantum", "pq-algorithm", re.compile(r"ml-?kem|ml-?dsa|slh-?dsa|kyber|dilithium|sphincs|falcon-?(512|1024)|\bhqc\b|X25519MLKEM768|mlkem768x25519|sntrup761|\blms\b|\bxmss\b", I)),
]

# Files that hold secrets by convention. The scanner never opens them. It lists their paths,
# so the audit can record that they exist. Templates with placeholder values are read.
SECRET_FILE = re.compile(
    r"^(\.env(\..+)?|\.npmrc|\.netrc|\.pgpass|wallet\.dat|id_(rsa|dsa|ecdsa|ed25519)"
    r"|.+\.(pem|key|p12|pfx|jks|keystore|kdbx|session|seco|ppk))$",
    I,
)
SECRET_FILE_TEMPLATE = re.compile(r"^\.env\.(example|sample|template|dist|defaults)$", I)


def is_secret_file(name: str) -> bool:
    return bool(SECRET_FILE.match(name)) and not SECRET_FILE_TEMPLATE.match(name)


def is_linked_worktree(path: str) -> bool:
    """A second checkout of the same repository: its `.git` is a file that points at
    `<main>/.git/worktrees/<name>`. Scanning it would list every line twice."""
    marker = os.path.join(path, ".git")
    if not os.path.isfile(marker):
        return False
    try:
        with open(marker, "rb") as handle:
            return b"/worktrees/" in handle.read(400)
    except OSError:
        return False


def is_skipped_file(name: str) -> bool:
    lower = name.lower()
    return name in SKIP_NAMES or lower.endswith(SKIP_SUFFIXES)


def iter_files(root: str, skipped_worktrees: list[str], secret_files: list[str]):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep = []
        for name in sorted(dirnames):
            if name in SKIP_DIRS:
                continue
            if is_linked_worktree(os.path.join(dirpath, name)):
                skipped_worktrees.append(os.path.relpath(os.path.join(dirpath, name), root))
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            if is_secret_file(name):
                secret_files.append(os.path.relpath(os.path.join(dirpath, name), root))
                continue
            if is_skipped_file(name):
                continue
            path = os.path.join(dirpath, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            # Regular files only: a link may point outside the folder, and opening a named
            # pipe or a device would wait for ever.
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
                continue
            yield path


def scan_file(path: str, root: str) -> list[dict]:
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError:
        return []
    if b"\x00" in raw[:8192]:
        return []  # binary file
    text = raw.decode("utf-8", errors="replace")
    rel = os.path.relpath(path, root)
    hits: list[dict] = []
    in_private_key = False
    for number, line in enumerate(text.splitlines(), start=1):
        if "PRIVATE KEY-----" in line:
            in_private_key = line.lstrip().startswith("-----BEGIN")
            if not in_private_key:
                continue
        elif in_private_key:
            continue  # the body of a key block is not a candidate
        if len(line) > 4000:
            continue  # minified or generated
        matched: list[tuple[str, str]] = []
        for category, pattern_id, pattern in PATTERNS:
            if pattern.search(line):
                matched.append((category, pattern_id))
        if not matched:
            continue
        # The text of the line is never kept: no rule can tell a secret from other text with
        # certainty. A hit is the place and the names of the patterns that matched there.
        hits.append(
            {
                "file": rel,
                "line": number,
                "categories": sorted({c for c, _ in matched}),
                "patterns": [p for _, p in matched],
            }
        )
    return hits


def refuse_output_path(out_path: str, root: str) -> str | None:
    """Why the candidates file must not be written at this path, or None if it may."""
    real_out = os.path.realpath(out_path)
    real_root = os.path.realpath(root)
    if real_out == real_root or real_out.startswith(real_root + os.sep):
        return "the output file is inside the scanned folder; the scan must not write there"
    if os.path.lexists(out_path):
        return "the output file exists already; remove it or choose another name"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("root", help="repository or folder to scan (read-only)")
    parser.add_argument("--out", help="write the candidates as JSON to this file")
    args = parser.parse_args(argv)

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print(f"error: not a folder: {root}", file=sys.stderr)
        return 2

    out_path = os.path.abspath(args.out) if args.out else None
    if out_path:
        reason = refuse_output_path(out_path, root)
        if reason:
            print(f"error: {reason}: {out_path}", file=sys.stderr)
            return 2

    candidates: list[dict] = []
    files_read = 0
    skipped_worktrees: list[str] = []
    secret_files: list[str] = []
    for path in iter_files(root, skipped_worktrees, secret_files):
        files_read += 1
        candidates.extend(scan_file(path, root))

    by_category: dict[str, int] = {}
    for hit in candidates:
        for category in hit["categories"]:
            by_category[category] = by_category.get(category, 0) + 1

    result = {
        "root": root,
        "files_read": files_read,
        "candidate_lines": len(candidates),
        "by_category": dict(sorted(by_category.items())),
        "skipped_linked_worktrees": skipped_worktrees,
        "secret_files_not_opened": secret_files,
        "note": (
            "Candidates are leads. Each one gives a place and the patterns that matched, never "
            "the text of the line. Open each line in context before you call it a finding."
        ),
        "candidates": candidates,
    }

    if out_path:
        # "x" fails if the path appeared after the check above: never overwrite.
        with open(out_path, "x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
            handle.write("\n")
        print(f"{len(candidates)} candidate lines in {files_read} files -> {out_path}")
        for category, count in result["by_category"].items():
            print(f"  {category:13} {count}")
    else:
        for hit in candidates:
            print(f"{hit['file']}:{hit['line']}  [{', '.join(hit['categories'])}]  {', '.join(hit['patterns'])}")
        print(f"\n{len(candidates)} candidate lines in {files_read} files", file=sys.stderr)
    for path in skipped_worktrees:
        print(f"skipped a linked git worktree (a second checkout): {path}", file=sys.stderr)
    for path in secret_files:
        print(f"not opened, a secret file by its name: {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
