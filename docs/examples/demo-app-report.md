# Post-quantum security report: Tidewater Clinic Portal

- Date: 2026-12-04
- Scope: the folder `vulnerable-demo-app`, all of it (`app/`, `client/`, `updater/`, `deploy/`, `db/`, `README.md`, `requirements.txt`). The folder is not a git checkout, so there is no commit or branch to name. Nothing was excluded. The README (`README.md:3`) calls the project an invented test fixture; it was audited in full.
- Method: read-only audit with the post-quantum-security skill; no code was changed or run
- Facts in this report were checked against the sources listed at the end

## 1. Summary

Tidewater Clinic Portal is a patient portal: an API in Python, a mobile client, a desktop app that downloads signed updates, a reverse proxy and a PostgreSQL schema. It holds clinical records, lab results and patient messages that are kept for 10 years (`README.md:13-15`), so data recorded on the network today still matters when a large quantum computer may exist. The audit found 12 findings: 3 in tier 0, 3 in tier 1, 5 in tier 2 and 1 in tier 3, plus 5 inventory rows with no known quantum exposure. Fix the three tier 0 items first, because they are weak against an ordinary attacker today: the proxy still accepts TLS 1.0 and 1.1, old accounts are checked against unsalted MD5 password hashes, and the key that signs session cookies is written into the code. Next, switch on hybrid key exchange at the proxy, because the API connection offers only classical groups and carries the 10-year data. Then plan two long-lived items that cannot be fixed with a setting: the yearly record archive, whose key is wrapped with the registry's RSA key, and the Ed25519 release root of the desktop app, which is trusted until 2036 and cannot be replaced without a manual reinstall. Five blockers (one fixed token algorithm and key, a single certificate pin, two database columns that are too small, and an old pinned library) would turn the later algorithm change into a rewrite. The repository cannot show the versions of nginx, OpenSSL, Python and the mobile runtime, the server certificate, the database and KMS connections, the sizes of the RSA keys, or the algorithm that signs prescriptions; these are listed in section 5. This report gives no score: it lists what is known today.

| Tier | Meaning | Findings |
| --- | --- | --- |
| 0 | Broken today | 3 |
| 1 | Exposed to record-now, decrypt-later | 3 |
| 2 | Blocks migration | 5 |
| 3 | Track and prepare | 1 |
| 4 | No known quantum exposure | 5 rows |

## 2. Data and trust lifetimes

- Clinical records and lab results: secret for 10 years after the last visit. Read from `README.md:13` and `db/schema.sql:11`.
- Patient messages: secret for 10 years. Read from `README.md:14`. How they are stored is unknown: the schema has no table for them.
- Record archives exported to the regional registry: secret for 10 years. Read from `README.md:15` and `app/storage/archive.py:3`.
- Access tokens: trusted for 15 minutes. Read from `README.md:16` and `app/config.py:8`.
- Web sessions: trusted for 12 hours. Read from `README.md:17` and `app/config.py:9`.
- Release root key of Tidewater Desk: trusted for 10 years, 2026 to 2036. Read from the module comment in `updater/verify_update.py:3-5`; *inferred*, because it is stated in prose only.
- Prescription signatures: lifetime unknown. *Inferred* long, because each prescription points at a clinical record (`db/schema.sql:31`) and those are kept for 10 years.
- Passkey sign-in assertions: trusted for the moment of sign-in. *Inferred* from how WebAuthn works; the repository does not state it.
- Passwords: must stay secret for as long as the account exists. Lifetime not stated in the repository.
- Server certificate of `api.tidewater.example`: unknown. The certificate file is outside the repository (`deploy/nginx.conf:8`).

## 3. Findings

### Tier 0: Broken today

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-01 | `deploy/nginx.conf:11` | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;` The proxy accepts TLS 1.0 and 1.1. | RFC 8996 says TLS 1.0 and 1.1 must not be used. A client can be pushed down to them, and hybrid key exchange exists for TLS 1.3 only. | Step 1.1 |
| PQ-02 | `app/auth/passwords.py:28` | `digest = hashlib.md5(password.encode("utf-8")).hexdigest()` Accounts created before 2019 are checked against an unsalted MD5 hash (`app/auth/passwords.py:23`, `:27`). No code replaces the old hash after a successful sign-in. | MD5 is a fast hash with no salt. If the `patients.password_hash` column leaks, these passwords can be found offline at very high speed. | Step 1.2 |
| PQ-03 | `app/config.py:12` | `SESSION_SIGNING_KEY = "…"` (value masked). The key that signs the web session cookie is a literal in the code. | Anyone who can read the repository can sign a session cookie for any user. The key is exposed for good and must be rotated, not only removed. | Step 1.3 |

### Tier 1: Exposed to record-now, decrypt-later

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-04 | `deploy/nginx.conf:13` | `ssl_ecdh_curve X25519:prime256v1;` The API offers two classical key-exchange groups and no hybrid post-quantum group. Line 12 (`ssl_ciphers HIGH:!aNULL:!MD5;`) belongs to the same finding. | This connection carries clinical records, lab results and messages that stay secret for 10 years. A recorded session can be decrypted later when the classical key exchange can be broken. Naming the groups by hand also keeps a newer OpenSSL from offering its hybrid default (*inferred* from the nginx documentation of this directive). | Step 1.4, with step 1.5 for the client side |
| PQ-05 | `app/storage/archive.py:25` | `wrapped_key = _registry_key().encrypt(` with `padding.OAEP(...)` on line 27. The AES-256 key of each yearly archive is wrapped with the registry's RSA public key (`app/config.py:21`). | The archive is kept for 10 years. Whoever holds a copy of an archive needs only to break the RSA key to read every record in it. The returned record (line 29) has no version or key identifier, so a second scheme cannot live next to the first (tier 2 aspect). | Step 2.5 |
| PQ-06 | `updater/verify_update.py:13` | `RELEASE_ROOT_PUBLIC_KEY = base64.b64decode("7Qm2…")`, used on line 17 as `Ed25519PublicKey.from_public_bytes(RELEASE_ROOT_PUBLIC_KEY)`. One Ed25519 root key verifies every update. The module comment says the key pair is valid until 2036 and that installed apps cannot change the root without a manual reinstall (lines 3-5, *inferred* from prose). | A forged release signature installs any code on every desktop. The root is trusted for 10 years, longer than the dates NIST gives for EdDSA (see section 8). The verifier has one fixed key and one algorithm, so the root has no rotation path (tier 2 aspect). | Step 2.6 |

### Tier 2: Blocks migration

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-07 | `app/auth/tokens.py:23` | `return jwt.decode(token, _PUBLIC_KEY, algorithms=[ALGORITHM])` with `ALGORITHM = "RS256"` on line 9 and one public key read from one path on lines 11-12. No key identifier (`kid`) is set on line 18. | The verifier accepts one algorithm and one key. A second key or a second algorithm needs a code change and a restart of every service at the same moment. The token itself lives 15 minutes, which is the tier 3 aspect. | Step 2.2 |
| PQ-08 | `client/pinning.js:10` | `const API_PIN = "sha256/Zk3m…";` compared on line 16 with `if ("sha256/" + spki !== API_PIN) {`. The mobile client trusts one public key, with no backup pin and no way to deliver a new pin in the code shown. | When the server certificate moves to a new key, of any algorithm, every installed client stops working until its users install a new release. That makes each certificate change, including the later move to post-quantum certificates, slow and risky. | Step 2.3 |
| PQ-09 | `db/schema.sql:25` | `device_public_key  VARCHAR(255) NOT NULL,` Current limit: 255 characters. | Size needed for an `ML-DSA-65` public key: 1,952 bytes raw, 2,603 characters in base64url, 3,904 in hex. Even an `ML-DSA-44` key (1,312 bytes raw) does not fit. | Step 2.4 |
| PQ-10 | `db/schema.sql:34` | `signature     VARCHAR(128) NOT NULL,` Current limit: 128 characters, which is exactly a 64-byte signature in hex (*inferred*). | Size needed for an `ML-DSA-65` signature: 3,309 bytes raw, 4,412 characters in base64url, 6,618 in hex. An insert would fail or be cut, and the prescription could not be verified later. | Step 2.4 |
| PQ-11 | `requirements.txt:3` | `cryptography==43.0.1` The library that does the archive wrapping and the update check is pinned to a release without ML-KEM or ML-DSA. | The project's changelog (read 2026-12-04) adds ML-KEM and ML-DSA in 47.0.0 for AWS-LC and BoringSSL builds and in 48.0.0 for OpenSSL 3.5.0 or later. Steps 2.5 and 2.6 cannot start on the pinned release. | Step 2.1 |

### Tier 3: Track and prepare

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-12 | `app/auth/passkeys.py:21` | `supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256],` Clinician passkeys are registered with ES256 only. | Passkeys are the right choice today and must stay. Their move to post-quantum signatures comes with authenticators, browsers and the WebAuthn library. The list has one entry, so a new algorithm is a one-line change when the platforms are ready. | Step 3.1 |

## 4. Cryptographic inventory

| Component | Location | Algorithm or library | Protects | Key source | Tier | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| API edge: TLS versions | `deploy/nginx.conf:11` | TLS 1.0, 1.1, 1.2, 1.3 in nginx | All traffic between clients and the API | Not applicable | 0 | PQ-01. |
| API edge: cipher suites | `deploy/nginx.conf:12` | `HIGH:!aNULL:!MD5` | Same traffic | Server certificate key | 1 | Covered by PQ-04. *Inferred*: the string does not exclude RSA key transport for TLS 1.2 and lower. Not verified against the OpenSSL version on the host, which is unknown. |
| API edge: key-exchange groups | `deploy/nginx.conf:13` | `X25519`, `prime256v1` (P-256) | Same traffic, 10-year data | Fresh for each handshake | 1 | PQ-04. |
| API edge: server certificate | `deploy/nginx.conf:8` | Unknown | Identity of `api.tidewater.example` | Certificate and key files outside the repository | none | Unknown, see section 5. It would be tier 3 if it is a leaf certificate from a public CA. |
| Mobile client: TLS settings | `client/pinning.js:22` | `minVersion: "TLSv1.2"`; key-exchange groups are the runtime default | Client side of the API connection | Not applicable | none | Unknown: the runtime and its TLS library are not in the repository. No `package.json` or lockfile exists. |
| Mobile client: certificate pin | `client/pinning.js:10` | One pin, SHA-256 over the server public key (line 15) | Server identity as the app sees it | Constant in the code | 2 | PQ-08. Size check passes: the pin is a 32-byte hash whatever the key algorithm. |
| API to AWS KMS connection | `app/storage/fields.py:10` | TLS from `boto3` (`requirements.txt:5`) with the OpenSSL of the Python runtime | Plaintext data keys on their way from KMS (line 15) | Not applicable | none | Unknown: no container file or runtime version in the repository. This hop decides the key path of the field encryption row. |
| API to database connection | `app/config.py:5` | Unknown | All stored data in transit | `DATABASE_URL` from the environment | none | Unknown: the TLS flags are in the environment. |
| Access tokens | `app/auth/tokens.py:9`, `:23` | JWT with `RS256`, PyJWT 2.9.0 (`requirements.txt:4`) | Access to the patient API for 15 minutes | Public key file at `TOKEN_PUBLIC_KEY_PATH` (`app/config.py:24`); the private key is passed in by the caller (line 15) | 2 | PQ-07. Tier 3 aspect: short-lived RSA signature. RSA key size unknown. Size check of the bearer header passes for `ML-DSA-65` with nginx defaults (one header field up to 8k, nginx documentation read 2026-12-04); *inferred*, because `deploy/nginx.conf` sets no header buffer and the rest of the nginx configuration is not in the repository. |
| Session cookie signing key | `app/config.py:12` | Hardcoded secret; the signing code is not in the repository | Web sessions, 12 hours | Literal in the code | 0 | PQ-03. Tier 4 aspect: *inferred* HMAC signing by Flask (`requirements.txt:1`), which is symmetric. Nothing in the repository reads this setting. |
| Passkey registration | `app/auth/passkeys.py:21` | WebAuthn with ES256 (COSE `-7`), `webauthn` 2.2.0 (`requirements.txt:6`) | Clinician sign-in | Key pair on the authenticator | 3 | PQ-12. User verification is required (line 24). Where credential public keys are stored is unknown: the schema has no table for them, so their size check could not be run. |
| Lab webhook check | `app/webhooks/verify.py:10` | HMAC-SHA256, constant-time compare on line 11 | Authenticity of lab-result webhooks | Shared secret from the environment (`app/config.py:15`) | 4 | Key path is symmetric. No quantum exposure known. |
| Release verification | `updater/verify_update.py:13`, `:17` | Ed25519, `cryptography` library | Every Tidewater Desk update until 2036 | Public key constant in the code; where the private key is held is unknown | 1 | PQ-06. Tier 2 aspect: one fixed key, one algorithm, no rotation. Size check: no fixed buffer in this file; the update package format is not in the repository. |
| Prescription signing on clinician devices | `db/schema.sql:21` | Unknown: the signing code is not in the repository | Prescriptions | Device key | none | Unknown, see section 5. If the algorithm is ECDSA or Ed25519 and prescriptions must be verifiable for years, this is tier 1. |
| Device public key column | `db/schema.sql:25` | `VARCHAR(255)` | Stores device public keys | Not applicable | 2 | PQ-09. |
| Prescription signature column | `db/schema.sql:34` | `VARCHAR(128)` | Stores prescription signatures | Not applicable | 2 | PQ-10. |
| Field encryption of clinical notes | `app/storage/fields.py:15`, `:17` | AES-256-GCM, envelope encryption with AWS KMS data keys, fresh 12-byte nonce (line 16) | Clinical notes, 10 years | `generate_data_key` under `FIELD_KMS_KEY_ID`; the comment in `app/config.py:17` says the KMS key is symmetric (*inferred* from prose) | 4 | Stays in tier 4 only if the KMS key is symmetric and the KMS connection is settled (section 5). The stored record has no version field (lines 18-22); under a symmetric key path this blocks nothing known. Size check passes: `wrapped_key`, `nonce` and `ciphertext` are `BYTEA` (`db/schema.sql:15-17`). |
| Registry archive encryption | `app/storage/archive.py:24`, `:25` | AES-256-GCM for the body; RSA-OAEP with SHA-256 for the key | Yearly record archive, 10 years | Random 256-bit key (line 22) wrapped with the registry's RSA public key (`app/config.py:21`) | 1 | PQ-05. Tier 2 aspect: no version field. RSA key size unknown. |
| Password hashing | `app/auth/passwords.py:9`, `:14` | Argon2id, `argon2-cffi` 23.1.0 (`requirements.txt:2`) | Patient passwords | Not applicable | 4 | Size check passes: `password_hash` is `TEXT` (`db/schema.sql:7`). |
| Legacy password check | `app/auth/passwords.py:28` | Unsalted MD5 | Passwords of accounts from before 2019 | Not applicable | 0 | PQ-02. |
| `cryptography` library pin | `requirements.txt:3` | `cryptography==43.0.1` | Archive wrapping and update verification | Not applicable | 2 | PQ-11. Lines 4 to 6 pin PyJWT, boto3 and webauthn; see steps 2.1, 2.2 and 3.1. |
| HTTP cache validator | `app/web/cache.py:8` | MD5 with `usedforsecurity=False` | Nothing: an ETag for static PDFs | None | 4 | Not a security use. An attacker gains nothing by forging it. |
| Download checksum | `app/web/cache.py:13` | SHA-256 | Detects a damaged download | None | 4 | A plain hash shown next to the file. It is not a signature. |

## 5. Unknowns

| Item | Why it is unknown | Who can answer | Question |
| --- | --- | --- | --- |
| nginx and OpenSSL versions at the API edge | No container file, package list or infrastructure code in the repository | Operations | Which nginx release runs in production, and which OpenSSL is it linked against (`nginx -V`)? Is it OpenSSL 3.5.0 or later? |
| Anything in front of nginx | The repository shows no CDN or load balancer | Operations | Does a CDN, load balancer or firewall end TLS before nginx? If yes, which key-exchange groups does it offer? |
| Server certificate of the API | `deploy/nginx.conf:8` points at a file outside the repository | Operations | Who issued the certificate, with which key algorithm and size, and how long is it valid? |
| Mobile client runtime and TLS library | No `package.json`, lockfile or build configuration | Mobile team | Which runtime and TLS library does the released client use, and does it offer `X25519MLKEM768`? How does a new pin reach installed clients today? |
| API to AWS KMS connection | The Python version and its OpenSSL are not in the repository | Operations | Which Python and OpenSSL versions run the API? What does the `tlsDetails.keyExchange` field in CloudTrail show for the KMS calls? |
| KMS key type | Only a comment says the key is symmetric (`app/config.py:17`) | Cloud administrator | What does `DescribeKey` return as key spec for the key in `FIELD_KMS_KEY_ID`? Is rotation on? |
| Database connection | `DATABASE_URL` comes from the environment (`app/config.py:5`) | Operations | Does the connection use TLS with certificate checks (`sslmode=verify-full`), does it leave the host, and which TLS versions and groups does the database accept? |
| Database backups and replicas | Not in the repository | Operations | Where do backups and replicas live, how are they encrypted, and how long are they kept? |
| Patient messages | `README.md:14` gives a 10-year lifetime, but no table or code stores them | Developers | Where are patient messages stored, and are they encrypted in the same way as clinical notes? |
| Token signing key | The key files are outside the repository (`app/config.py:24`) | Developers | What is the RSA key size (below 2048 bits is a tier 0 finding)? Where is the private key held, and has it ever been rotated? |
| Registry public key | The key file is outside the repository (`app/config.py:21`) | Regional registry | What is the RSA key size, how long has the key been in use, and where is the private key held? |
| Archive transfer and count | The code builds the archive but does not send it | Developers and the registry | How does the archive travel to the registry, and how many archives exist today? |
| Release root details | The dates and the reinstall limit come from a comment (`updater/verify_update.py:3-5`) | Release owner | Is the root valid until 2036 as the comment says? Where is the private key held? How many installed apps exist, and how many still update? |
| Update package format | Not in the repository | Release owner | Does the package format or the download path limit the size or the number of signatures? |
| Prescription signature algorithm | The signing code is not in the repository (`db/schema.sql:21`) | Developers | Which algorithm and encoding do clinician devices use, and for how many years must a prescription signature be verifiable? |
| Passkey credential storage | The schema has no table for WebAuthn credentials | Developers | Where are credential public keys stored, and with which column type and length? |
| Session cookie mechanism | No code reads `SESSION_SIGNING_KEY` | Developers | Which code signs the cookie, with which algorithm? Has this key been used in production, and since when? |
| Legacy password hashes | The data is not in the repository | Developers | How many accounts still have an MD5 hash in `patients.password_hash`? |
| Compliance regime | The repository names none | Owner | Does a regime with post-quantum deadlines or a fixed algorithm strength apply (for example US federal rules)? This decides hybrid or pure. |
| CI/CD, containers and infrastructure code | None exist in the repository | Operations | Where are builds and deployments defined, and which base images do they use? |

## 6. Remediation plan

A hybrid handshake protects a hop only when both ends negotiate it. The hops of this system, and what the repository shows of each:

- Client to nginx (`api.tidewater.example`): server side seen, classical groups only (PQ-04). Client side unknown.
- nginx to the API: plain HTTP to `127.0.0.1:8000` (`deploy/nginx.conf:22`). *Inferred*: the hop stays on one host, so there is no network path to record. If the API moves to another host, this hop needs TLS.
- API to AWS KMS: unknown.
- API to the database: unknown.
- API to the regional registry, and Tidewater Desk to its update server: not in the repository.

No compliance regime is named in the repository. Until the owner says otherwise, this plan uses hybrid key exchange with `ML-KEM-768` (`X25519MLKEM768`) and keeps the system able to change.

### Phase 1: Repair, then switch on hybrid key exchange

1.1 Remove `TLSv1` and `TLSv1.1` from `ssl_protocols`, so the line reads `ssl_protocols TLSv1.2 TLSv1.3;` (closes PQ-01). Where: `deploy/nginx.conf:11`. Check first: the nginx documentation of `ssl_protocols` (read 2026-12-04) gives `TLSv1.2 TLSv1.3` as the default. Before the change, log `$ssl_protocol` and count the clients that still use TLS 1.0 or 1.1. If any exist, the owner decides the cut-off date. The project's own mobile client already asks for TLS 1.2 or higher (`client/pinning.js:22`).

1.2 Retire the MD5 password check (closes PQ-02). Where: `app/auth/passwords.py:17-29` and the `patients.password_hash` column. In `verify_password`, when the legacy check on line 23 succeeds, hash the password with `hash_password` and store the result, so the MD5 hash is gone after the next sign-in. Set a date after which accounts that still have an MD5 hash must reset their password, then delete `_verify_legacy`. A forced reset affects users, so the owner decides the date. Check first: the argon2-cffi documentation (read 2026-12-04) says to call `check_needs_rehash` after each successful sign-in and that `PasswordHasher` uses Argon2id by default. Not verified: the current OWASP guidance for upgrading old password hashes.

1.3 Rotate the session signing key and take it out of the code (closes PQ-03). Where: `app/config.py:12`. Create a new random key, load it from the environment or a secret manager in the same way as `LAB_WEBHOOK_SECRET` on line 15, and remove the literal. Treat the old key as exposed: a new key ends all sessions, which last 12 hours at most. Check first: which code signs the cookie (section 5). The Flask documentation (read 2026-12-04) describes `SECRET_KEY` for signing the session cookie and `SECRET_KEY_FALLBACKS`, added in Flask 3.1, for rotation; the project pins Flask 3.0.3 (`requirements.txt:1`). Do not put the exposed key in a fallback list.

1.4 Enable a hybrid group at the API edge and prefer it, with the classical groups kept behind it (closes PQ-04). Where: `deploy/nginx.conf:13`, to read `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`. Keep TLS 1.2 and the classical groups as fallback: enable and prefer, do not enforce. On line 12, limit TLS 1.2 to suites with ECDHE key exchange. Check first: `nginx -V` and the OpenSSL version on the host. The OpenSSL 3.5.0 release notes (8 April 2025, read 2026-12-04) add ML-KEM and make the default TLS group list prefer hybrid groups, with `X25519MLKEM768` and `X25519` as default key shares. The nginx documentation (read 2026-12-04) says `ssl_ecdh_curve` takes a list separated by colons and that the default `auto` uses the list built into OpenSSL; the page does not name `X25519MLKEM768`. Not verified: that the production nginx build accepts this group name; test with `nginx -t` on a staging host. Not verified: the exact cipher string for line 12; take it from the current OpenSSL documentation. The larger first handshake message can be blocked by old network devices, so test from the networks that clinics use.

1.5 Find out the mobile client's runtime, then make sure it offers TLS 1.3 and the hybrid group (settles the unknown: mobile client runtime and TLS library). Where: `client/pinning.js:22`. Check first: the Node.js `tls` documentation (read 2026-12-04) says `ecdhCurve` accepts a list of TLS groups, with `X25519MLKEM768` as an example, and that the default is `auto`. The AWS SDKs and Tools Reference Guide (read 2026-12-04) says Node.js 22.20 and 24.9.0 bundle OpenSSL 3.5 and prefer the hybrid group by default. Not verified for any other runtime. Do not raise `minVersion` to TLS 1.3 without the owner's decision.

1.6 Confirm that the API's calls to AWS KMS use hybrid key exchange (settles the unknown: API to AWS KMS connection). Where: the Python runtime of the API and `app/storage/fields.py:10`. This hop carries the plaintext data keys of the 10-year clinical notes. Check first: the AWS SDKs and Tools Reference Guide (read 2026-12-04) says boto3 uses the OpenSSL of the Python installation, needs OpenSSL 3.5 or later, and on Linux also needs a system crypto policy that includes the post-quantum groups. The AWS KMS Developer Guide (read 2026-12-04) says the `tlsDetails.keyExchange` field in CloudTrail shows the group that was used.

1.7 Confirm how the API connects to the database (settles the unknown: database connection). Where: the `DATABASE_URL` value in each environment (`app/config.py:5`). If the connection leaves the host, it carries the same 10-year data and needs TLS 1.3 with a hybrid group on both ends. Check first: not verified: check the current documentation of the PostgreSQL release and client driver in use.

### Phase 2: Remove the blockers, plan the roots and the stored data

2.1 Raise the `cryptography` pin to a release with ML-KEM and ML-DSA (closes PQ-11). Where: `requirements.txt:3`. Check first: the `cryptography` changelog (read 2026-12-04): 47.0.0 adds ML-KEM, ML-DSA and HPKE (RFC 9180) for AWS-LC and BoringSSL builds; 48.0.0 adds ML-KEM and ML-DSA with OpenSSL 3.5.0 or later, also in the wheels; the newest release on the page is 51.0.1. Read the breaking changes between 43 and the target release. Not verified: SLH-DSA support in this library.

2.2 Make the token verifier work from a key set (closes PQ-07). Where: `app/auth/tokens.py:9-23` and `app/config.py:24`. Put a `kid` header on each token on line 18. Replace the single key on lines 11-12 with a set of keys, each with its identifier and its allowed algorithm, kept in configuration. On line 23, find the key by `kid` and pass an allow-list of algorithms from configuration; never take the algorithm from the token. Then rotate the signing key once with `RS256` to prove the mechanism. Check first: the PyJWT documentation (read 2026-12-04) shows `headers={"kid": ...}` on `jwt.encode`, `jwt.get_unverified_header` and `PyJWKClient`, and warns not to compute `algorithms` from the token. Its algorithm list has no post-quantum signature today, so this step makes the change possible and does not make it. Size to plan for: an `ML-DSA-65` signature is 4,412 characters in a token; that fits one 8k header field at nginx but not a 4,096-byte cookie.

2.3 Give the certificate pin a way out (closes PQ-08). Where: `client/pinning.js:10-16`. Hold a list of pins: the current key and at least one backup key that is kept offline. Accept a match with any entry on line 16. Decide if pins should come from signed configuration, so a change does not wait for an app release. Ship this before any change of the server key. Check first: the Node.js `tls` documentation for the exact content of `cert.pubkey`; not verified. Can break clients if the pin list is wrong, so test against the production certificate.

2.4 Widen the two columns and record the algorithm (closes PQ-09 and PQ-10). Where: `db/schema.sql:25` and `db/schema.sql:34`. Change `device_public_key` and `signature` to `TEXT` or `BYTEA`, not to a new tight limit, because `SLH-DSA` signatures are larger again (7,856 to 49,856 bytes). Add a column that names the algorithm of each key and signature, so two algorithms can exist side by side. Apply the same room to any validator in the API code that is not in this repository. Check first: the PostgreSQL documentation for the cost of the column type change on the production table size; not verified.

2.5 Put a version on the archive, then plan the new key wrapping with the registry (closes PQ-05). Where: `app/storage/archive.py:20-29`. First add a format version and a key identifier to the returned record on line 29, so old and new archives can be told apart. Then agree with the registry on a post-quantum or hybrid public key and a published wrapping scheme that a maintained library implements; do not combine RSA and ML-KEM by hand. Each archive already has its own key, so the registry can rewrap the small keys of the old archives without decrypting the records. Rewrapping does not help against a copy that someone already holds. The owner and the registry decide if any old archive is re-encrypted, and they list the copies and backups with their retention. Check first: step 2.1; the registry's answers in phase 3; not verified: which key encapsulation methods the HPKE support in `cryptography` offers.

2.6 Write the plan for the release root (closes PQ-06). Where: `updater/verify_update.py:13-22` and the release process. Record where the private key is held, what verifies against it and how many apps are installed. Ship an updater release, signed with the current root, that accepts a set of root keys with an algorithm for each, and that can require two signatures during the change-over: Ed25519 and a post-quantum one. The algorithm is the owner's decision. `ML-DSA-65` is the general option (1,952-byte key, 3,309-byte signature). `SLH-DSA` rests on hash functions alone and has signatures of 7,856 to 49,856 bytes. LMS and XMSS need an HSM and strict tracking of one-time keys. Apps that never take that update need a manual reinstall or stay on the old root until they are retired; that is also the owner's decision. Check first: step 2.1; the `cryptography` changelog (read 2026-12-04) lists ML-DSA signing from 48.0.0 with OpenSSL 3.5.0 or later. Not verified: SLH-DSA, LMS or XMSS support in the library. Can break clients if the new updater rejects valid old releases, so test both directions.

2.7 Record how prescriptions are signed (settles the unknown: prescription signature algorithm). Where: the clinician device software, which is not in this repository, and `db/schema.sql:21-36`. If the signatures use ECDSA or Ed25519 and must be verifiable for years, treat them as a long-lived signature: plan a second signature algorithm on the devices after step 2.4 has made room for it. Check first: none.

2.8 Confirm the KMS key type and add a version to the encrypted record (settles the unknown: KMS key type). Where: the AWS account, `app/storage/fields.py:18-22` and `db/schema.sql:12-19`. Run `DescribeKey` for the key in `FIELD_KMS_KEY_ID`. If it is `SYMMETRIC_DEFAULT`, the stored clinical notes need no re-encryption. A version field on each record is cheap hardening for a later change. Check first: the AWS KMS Developer Guide key spec reference (read 2026-12-04) says `SYMMETRIC_DEFAULT` is AES-256-GCM.

### Phase 3: Vendors and the wider ecosystem

3.1 Keep passkeys and follow the platforms (closes PQ-12). Where: `app/auth/passkeys.py:21`. Do not replace passkeys with anything weaker. Move the algorithm list to configuration, and add a post-quantum algorithm next to ES256 when authenticators, browsers and the library support it. Check first: the source file `webauthn/helpers/cose.py` on the main branch of py_webauthn (read 2026-12-04) lists `ML_DSA_44`, `ML_DSA_65` and `ML_DSA_87`. Not verified: which release contains them, and which authenticators can create such credentials. Also settle where credential keys are stored (section 5) before a larger key arrives.

3.2 Send the questions below and write the answers into this table (settles the unknown: server certificate, registry public key and archive transfer). Where: the owner's vendor contacts. Check first: none.

| Vendor or service | Evidence in the repository | Questions | Answer |
| --- | --- | --- | --- |
| AWS KMS | `app/storage/fields.py:10`, `:15`; `requirements.txt:5`; `app/config.py:18` | Which post-quantum key types can we create today, and in which Regions? Is the wrapping of data keys under a symmetric key end to end, or is there an asymmetric step in import, export, replication or cross-account sharing? Do the KMS endpoints accept hybrid key exchange from our SDK version? | Key types: the key spec reference lists `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`, `ML_KEM_512`, `ML_KEM_768` and `ML_KEM_1024` (AWS KMS Developer Guide, read 2026-12-04); Regions not looked up. Hybrid key exchange: supported on all KMS endpoints in all Regions; for boto3 it depends on the OpenSSL of the Python installation, 3.5 or later (AWS KMS Developer Guide and AWS SDKs and Tools Reference Guide, read 2026-12-04). The other question is open. |
| Regional registry | `app/storage/archive.py:1-3`, `:25`; `app/config.py:20-21` | What is the size and age of the RSA key we encrypt archives for? Which post-quantum or hybrid key and which published wrapping scheme can you accept, and from when? Can you rewrap the keys of the archives you already hold? How do the archives reach you, and does that channel offer hybrid key exchange? | |
| Lab system that sends webhooks | `app/webhooks/verify.py:10`; `app/config.py:14-15` | The repository shows a shared secret with HMAC-SHA256. Do you plan to change to a public-key signature? If yes, with which algorithm? Does your sending side offer hybrid key exchange when it connects to our API? | |
| Certificate authority of `api.tidewater.example` | `deploy/nginx.conf:8` | What is your timeline for certificates with post-quantum or hybrid signatures? Will certificate lifetimes or chain sizes change, and what must clients support? | |
| Database service (PostgreSQL) | `db/schema.sql:1`; `app/config.py:5` | Which TLS versions and key-exchange groups does the endpoint accept, and from which engine version is a hybrid group offered? How are replication and backups encrypted in transit? Is encryption at rest symmetric all the way to a root key? | |
| Authenticator and browser platforms, and the `webauthn` library | `app/auth/passkeys.py:3`, `:21`; `requirements.txt:6` | Which credential algorithms can authenticators create today? Can a new algorithm be added without enrolling the clinicians again? | Library only: the main branch lists ML-DSA identifiers (source file read 2026-12-04); release not verified. The other questions are open. |

Things to track without action today: the public certificate of the API, once its issuer is known, and passkeys.

### Order of work

| # | Step | Closes | Effort | Can break clients? |
| --- | --- | --- | --- | --- |
| 1 | 1.3 Rotate the session signing key and remove it from the code | PQ-03 | Hours | No; all users sign in again |
| 2 | 1.1 Turn off TLS 1.0 and 1.1 | PQ-01 | Hours, plus a log check | Yes, clients that only have TLS 1.0 or 1.1; owner decides |
| 3 | 1.2 Retire MD5 password hashes | PQ-02 | Days | Old accounts may need a password reset; owner decides |
| 4 | 1.4 Enable and prefer the hybrid group at nginx | PQ-04 | Hours to days, depends on the OpenSSL version | No, the classical groups stay as fallback |
| 5 | 1.5 Settle the mobile client runtime | Unknown: mobile client runtime | Hours to days | No |
| 6 | 1.6 Confirm hybrid key exchange to AWS KMS | Unknown: KMS connection | Hours to days | No |
| 7 | 1.7 Confirm the database connection | Unknown: database connection | Hours | No |
| 8 | 2.1 Raise the `cryptography` pin | PQ-11 | Days | No |
| 9 | 2.4 Widen the two columns, add an algorithm column | PQ-09, PQ-10 | Days | No |
| 10 | 2.2 Key set, `kid` and algorithm allow-list for tokens | PQ-07 | Days | No, if old tokens stay valid for 15 minutes during rollout |
| 11 | 2.3 Backup pin in the mobile client | PQ-08 | Days, plus an app release | Yes, if the pin list is wrong |
| 12 | 2.8 Confirm the KMS key type, add a record version | Unknown: KMS key type | Hours to days | No |
| 13 | 3.2 Send the vendor questions | Unknowns: server certificate, registry key, archive transfer | Hours | No |
| 14 | 2.5 Archive version, then new key wrapping with the registry | PQ-05 | Weeks, depends on the registry | Yes, the registry must read the new format first |
| 15 | 2.6 Release root plan and updater with a key set | PQ-06 | Weeks | Yes, apps that never update |
| 16 | 2.7 Record how prescriptions are signed | Unknown: prescription signature algorithm | Hours | No |
| 17 | 3.1 Passkeys: keep, make the list configurable, track | PQ-12 | Hours, then tracking | No |

No calendar dates are given. If the owner works under NIST standards, the dates in section 8 apply; they apply to this project only if that regime does.

## 7. Limits of this audit

- Only the files in the folder were read: 19 files. The scanner gave 63 candidate lines in 19 files, and every one was opened in context. No file was left out, and no secret file (`.env`, private key, keystore) exists in the folder.
- Not examined: running servers, the cloud account, the KMS key, the database, the certificate and key files named in the configuration, binaries, the released mobile and desktop apps, and git history (the folder is not a git checkout, so it is not known since when the hardcoded key has been in the code).
- The repository has no CI/CD files, container files, infrastructure code or dependency lockfile. `requirements.txt` pins six direct dependencies; their own dependencies were not seen.
- Read on the publisher's own page on 2026-12-04: nginx (`ssl_protocols`, `ssl_ecdh_curve`, `large_client_header_buffers`), OpenSSL 3.5 release notes, the `cryptography` changelog (the newest 100,000 characters of the page), PyJWT documentation, argon2-cffi documentation, Flask configuration documentation, Node.js `tls` documentation, the AWS KMS Developer Guide, the AWS SDKs and Tools Reference Guide, and one py_webauthn source file. The pages were read through a tool that extracts answers from the page, not line by line.
- Not verified against current documentation: that the production nginx build accepts `X25519MLKEM768` in `ssl_ecdh_curve`; the meaning of `HIGH` in the cipher string for the OpenSSL version on the host, and a replacement string; the content of `cert.pubkey` in Node.js; SLH-DSA, LMS and XMSS support in `cryptography`; the key encapsulation methods of its HPKE support; the py_webauthn release that contains ML-DSA; PostgreSQL TLS groups and the cost of the column change; OWASP guidance for old password hashes; AWS KMS Regions for the post-quantum key types.
- The byte sizes, the standards and the NIST dates come from the reference files of the skill, which state that they were read from the primary sources on 4 December 2026, the day of this audit. The standards were not opened again in this audit.
- Tiers that rest on prose in the repository (the 2036 validity of the release root, the symmetric KMS key) are marked *inferred* and have a question in section 5.
- This report describes exposure that is known today. It does not certify the system against future attacks, and following the plan does not make the system immune.

## 8. Sources

Standards and numbers, as recorded in the skill's `references/standards-and-sources.md` and `references/size-limits.md` (read by the skill's authors on 4 December 2026):

- NIST FIPS 203, ML-KEM: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>
- NIST FIPS 204, ML-DSA (key and signature sizes, table 2): <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>
- NIST FIPS 205, SLH-DSA (signature sizes, table 2): <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf>
- NIST IR 8547, "Transition to Post-Quantum Cryptography Standards", final version of October 2026: RSA, ECDSA, EdDSA and Diffie-Hellman are deprecated after 2030 and disallowed under NIST standards after 2035; ML-KEM-768 is the recommended default; hybrids are accommodated. <https://doi.org/10.6028/NIST.IR.8547>
- RFC 10024, hybrid key agreement for TLS 1.3 (`X25519MLKEM768`): <https://www.rfc-editor.org/rfc/rfc10024.txt>
- RFC 8996, TLS 1.0 and 1.1 must not be used.
- RFC 6151, MD5 is not acceptable where collision resistance is needed.
- RFC 7518 section 3.4 and RFC 8032, 64-byte ES256 and Ed25519 signatures.
- RFC 6265, 4,096 bytes per cookie.

Library and vendor documentation read during this audit on 2026-12-04:

- nginx, `ngx_http_ssl_module`: <https://nginx.org/en/docs/http/ngx_http_ssl_module.html>
- nginx, `ngx_http_core_module`: <https://nginx.org/en/docs/http/ngx_http_core_module.html>
- OpenSSL 3.5 release notes: <https://openssl-library.org/news/openssl-3.5-notes/>
- `cryptography` changelog: <https://cryptography.io/en/latest/changelog/>
- PyJWT, algorithms and usage: <https://pyjwt.readthedocs.io/en/stable/algorithms.html>, <https://pyjwt.readthedocs.io/en/stable/usage.html>
- argon2-cffi API reference: <https://argon2-cffi.readthedocs.io/en/stable/api.html>
- Flask configuration: <https://flask.palletsprojects.com/en/stable/config/>
- Node.js `tls`: <https://nodejs.org/api/tls.html>
- AWS KMS Developer Guide, key spec reference: <https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html>
- AWS KMS Developer Guide, hybrid post-quantum TLS: <https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html>
- AWS SDKs and Tools Reference Guide, enabling hybrid post-quantum TLS: <https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html>
- py_webauthn, `webauthn/helpers/cose.py` on the main branch: <https://github.com/duo-labs/py_webauthn>
