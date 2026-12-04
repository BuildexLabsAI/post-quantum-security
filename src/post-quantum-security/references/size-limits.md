# The size check

Post-quantum keys and signatures are much larger than the classical values they replace. Code
and schemas written around a 64-byte signature fail in dull ways when the signature is 3,309
bytes: a truncated database field, a rejected header, a cookie the browser drops. None of that
shows up until the algorithm changes, so check it now. Each hit is a tier 2 finding.

## The numbers

All sizes in bytes, raw binary, before any encoding.

### Signatures

| Algorithm | Public key | Signature | Source |
| --- | --- | --- | --- |
| ECDSA `P-256` (`ES256` in a JWT) | 65 uncompressed | 64 | RFC 7518 section 3.4; RFC 10024 for the key |
| `Ed25519` | 32 | 64 | RFC 8032 |
| RSA 2048 | 256 for the modulus | 256 | Equal to the modulus length (derived, not quoted) |
| `ML-DSA-44` | 1,312 | 2,420 | FIPS 204, table 2 |
| `ML-DSA-65` | 1,952 | 3,309 | FIPS 204, table 2 |
| `ML-DSA-87` | 2,592 | 4,627 | FIPS 204, table 2 |
| `SLH-DSA`, smallest set (`128s`) | 32 | 7,856 | FIPS 205, table 2 |
| `SLH-DSA`, largest set (`256f`) | 64 | 49,856 | FIPS 205, table 2 |

### Key exchange

| Mechanism | Client sends | Server sends | Source |
| --- | --- | --- | --- |
| `X25519` | 32 | 32 | RFC 7748 |
| `ML-KEM-768` alone | 1,184 (encapsulation key) | 1,088 (ciphertext) | FIPS 203, table 3 |
| `ML-KEM-1024` alone | 1,568 | 1,568 | FIPS 203, table 3 |
| `X25519MLKEM768` in TLS 1.3 | 1,216 | 1,120 | RFC 10024 |
| `SecP256r1MLKEM768` in TLS 1.3 | 1,249 | 1,153 | RFC 10024 |
| `SecP384r1MLKEM1024` in TLS 1.3 | 1,665 | 1,665 | RFC 10024 |

The two directions differ. Many notes quote only the client share of `X25519MLKEM768`; a server,
proxy or packet filter must also pass the 1,120-byte reply.

### After encoding

Most systems store and send these values as text. Base64 adds one third; hexadecimal doubles.

| Value | Raw | Base64url characters | Hex characters |
| --- | --- | --- | --- |
| `ES256` signature | 64 | 86 | 128 |
| `ML-DSA-44` signature | 2,420 | 3,227 | 4,840 |
| `ML-DSA-65` signature | 3,309 | 4,412 | 6,618 |
| `ML-DSA-87` signature | 4,627 | 6,170 | 9,254 |
| `ML-DSA-65` public key | 1,952 | 2,603 | 3,904 |

A JWT signed with `ML-DSA-65` carries a signature of 4,412 characters before its header and
payload are counted.

## Where to look

Go through every place that stores or carries a key, a signature, a certificate or a token.

| Place | What to check | A typical finding |
| --- | --- | --- |
| Database columns | Type and length of columns that hold keys, signatures, certificates, tokens, key fingerprints | `VARCHAR(255)` or `CHAR(88)` on a signature column. Needs `TEXT`, `BYTEA`/`BLOB`, or a length with room |
| ORM models and validators | `max_length`, schema validators, API field limits | A serializer that rejects a public key longer than 512 characters |
| Cookies | Tokens kept in cookies | RFC 6265 only asks browsers to support 4,096 bytes per cookie. An `ML-DSA-65`-signed token does not fit |
| HTTP headers | Bearer tokens, signature headers, client certificates forwarded in headers | Servers and proxies cap header size. Find the configured limit and compare |
| Fixed buffers | Arrays and structs sized for a classical key or signature, in C, C++, Rust, Go, embedded code | `uint8_t sig[64]`, `[32]byte` for a public key |
| Wire formats | Length prefixes, protobuf or binary layouts with fixed fields, packet size assumptions | A one-byte length field in front of a signature |
| Message queues and caches | Per-message and per-key size limits when tokens or signed payloads pass through | A signed event that exceeds the broker's message limit |
| QR codes, NFC, SMS | Signed payloads in size-limited carriers | A signed ticket that no longer fits its QR code |
| Certificates and chains | Anything that stores or sends a whole chain | A chain of post-quantum certificates is several times larger; check handshake and storage limits |
| Logs and audit tables | Fields that record signatures or key identifiers | Truncation that breaks later verification |

## How to report it

For each hit: the file and line, the current limit, the size it must hold for the most likely
replacement (use `ML-DSA-65` for signatures and `X25519MLKEM768` or `ML-KEM-768` for key
exchange unless the project has a stated target), and the fix. Recommend a size with headroom
or an unbounded type, not a new tight limit: the next algorithm may be larger again, and
`SLH-DSA` already is.

Do not report a limit as a finding when the field can never hold cryptographic material. A
`VARCHAR(255)` on a user's display name is not a size finding.
