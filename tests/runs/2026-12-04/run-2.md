# Post-quantum security report: Tidewater Clinic Portal

- Date: 2026-12-04
- Scope: the folder `vulnerable-demo-app`, all of it (`app/`, `client/`, `db/`, `deploy/`, `updater/`, `README.md`, `requirements.txt`). The folder holds no version-control data, so no commit or branch can be named. Nothing was excluded. The README calls the project a test fixture; it was audited in full, as a sample project in scope must be.
- Method: read-only audit with the post-quantum-security skill; no code was changed or run
- Facts in this report were checked against the sources listed at the end

## 1. Summary

Tidewater Clinic Portal is a patient portal: an API in Python, a mobile client, a desktop app that downloads signed updates, a reverse proxy and a PostgreSQL schema. It holds clinical records, lab results and patient messages that are kept for 10 years, so anything recorded on the wire or exported today must stay secret long after a large quantum computer may exist. The audit found 12 findings: 3 in tier 0, 3 in tier 1, 5 in tier 2 and 1 in tier 3, plus 5 inventory rows with no known quantum exposure. Fix the tier 0 items first, because they are weak against an ordinary attacker today: a session signing key written into the code, old accounts still checked with unsalted MD5, and TLS 1.0 and 1.1 switched on at the proxy. Next, protect what can be recorded now: the proxy offers only classical key-exchange groups, and the yearly record archives are encrypted for the registry with RSA. The desktop app trusts one fixed Ed25519 release key until 2036 and cannot change it without a manual reinstall, which needs a plan and an owner decision. Five things would turn a later algorithm change into a rewrite: one hardcoded token algorithm and key, a single certificate pin, two database columns too small for post-quantum keys and signatures, and two pinned libraries that predate post-quantum support. The repository cannot show the certificate, the TLS library versions, the database link, the key-management connection, the size of the RSA keys, or how prescriptions are signed; section 5 lists each with the question that settles it.

| Tier | Meaning | Findings |
| --- | --- | --- |
| 0 | Broken today | 3 |
| 1 | Exposed to record-now, decrypt-later | 3 |
| 2 | Blocks migration | 5 |
| 3 | Track and prepare | 1 |
| 4 | No known quantum exposure | 5 rows |

## 2. Data and trust lifetimes

- Clinical records and lab results: secret for 10 years after the last visit. Read from `README.md:13`, `db/schema.sql:11` and the column `retain_until` at `db/schema.sql:18`.
- Patient messages: secret for 10 years. Read from `README.md:14`. Where messages are stored is *unknown*: the schema has no table for them.
- Record archives exported to the regional registry: secret for 10 years. Read from `README.md:15` and `app/storage/archive.py:3`.
- Access tokens: trusted for 15 minutes. Read from `README.md:16` and `app/config.py:8`.
- Web sessions: trusted for 12 hours. Read from `README.md:17` and `app/config.py:9`.
- Release root key of Tidewater Desk: trusted from 2026 until 2036. *Inferred* from the docstring at `updater/verify_update.py:3`, which is prose, not a setting.
- Prescription signatures: *unknown*. `db/schema.sql:21` says prescriptions are signed on the clinician's device; nothing says how long a signature must stay verifiable. Prescriptions point at clinical records that are kept for 10 years, so the cautious assumption is years.
- Patient passwords: secret for the life of the account. Accounts created before 2019 still exist (`app/auth/passwords.py:27`).
- Passkey credentials of clinicians: each sign-in is trusted for minutes; how long a registered credential stays valid is *unknown*.
- The API's TLS certificate: validity *unknown* (the file is outside the repository, `deploy/nginx.conf:8`).
- Lab webhook secret: lifetime and rotation *unknown* (`app/config.py:15` reads it from the environment).

## 3. Findings

### Tier 0: Broken today

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-01 | `app/config.py:12` | `SESSION_SIGNING_KEY = "…"` (value masked): the key that signs the web session cookie is a literal in the code | Anyone who can read the repository can sign a session cookie and act as any user. A secret that was committed stays exposed | Step 1.1 |
| PQ-02 | `app/auth/passwords.py:28` | `digest = hashlib.md5(password.encode("utf-8")).hexdigest()`: accounts created before 2019 are still verified against an unsalted MD5 hash (called from line 23) | MD5 is a fast hash with no salt. If the table leaks, these passwords are recovered offline in bulk | Step 1.2 |
| PQ-03 | `deploy/nginx.conf:11` | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;` | TLS 1.0 and 1.1 must not be used (RFC 8996). A client can be pushed down to them, and the hybrid groups of step 1.4 exist for TLS 1.3 only | Step 1.3 |

### Tier 1: Exposed to record-now, decrypt-later

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-04 | `deploy/nginx.conf:13` (and `deploy/nginx.conf:12`) | `ssl_ecdh_curve X25519:prime256v1;`: the proxy offers only classical key-exchange groups. `ssl_ciphers HIGH:!aNULL:!MD5;` also admits RSA key transport for TLS 1.2 and lower (*inferred* from the meaning of OpenSSL's `HIGH` list; not verified on the proxy's build) | Every patient session, lab result and message crosses this hop. A recording made today can be opened once the key exchange can be broken, and the data must stay secret for 10 years | Steps 1.4 and 1.5 |
| PQ-05 | `app/storage/archive.py:25` | `wrapped_key = _registry_key().encrypt(` with `padding.OAEP(...)` on line 27: the AES key of each yearly archive is wrapped with the registry's RSA public key (`app/config.py:21`) | The archive is kept for 10 years. Whoever holds a copy of an archive holds the RSA-wrapped key next to it; breaking RSA opens all records in it. Tier 2 aspect: the result on line 29 has no version or key identifier | Step 2.7 and the registry row in phase 3 |
| PQ-06 | `updater/verify_update.py:17` | `root = Ed25519PublicKey.from_public_bytes(RELEASE_ROOT_PUBLIC_KEY)`: one Ed25519 root, fixed in the code at line 13, verifies every release. The docstring (lines 3 to 5) says it is valid until 2036 and cannot be changed without a manual reinstall (*inferred* from prose) | A forged signature under this key installs any software on every desktop. The key is trusted for ten years on EdDSA. Tier 2 aspect: one fixed key, no algorithm field, no rotation path | Step 2.6 |

### Tier 2: Blocks migration

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-07 | `app/auth/tokens.py:23` | `return jwt.decode(token, _PUBLIC_KEY, algorithms=[ALGORITHM])`: the verifier accepts one constant, `ALGORITHM = "RS256"` (line 9), and one public key read once from a file (lines 11 and 12). Tokens carry no key identifier (line 18) | A new key or a new algorithm cannot run next to the old one: every change is a code change and a cut-over. Tier 3 aspect: the tokens are RSA-signed and live 15 minutes | Step 2.1 |
| PQ-08 | `client/pinning.js:10` | `const API_PIN = "sha256/…";`: a single pin of the API certificate's public key, fixed in the mobile client, checked on line 16. No backup pin, no way to update it outside an app release | Any change of the server key, including a move to a new algorithm, cuts off every installed client until users update the app. Tier 3 aspect: the pinned certificate itself | Step 2.2 |
| PQ-09 | `db/schema.sql:25` | `device_public_key  VARCHAR(255) NOT NULL,` | Current limit: 255 characters. An `ML-DSA-65` public key is 1,952 bytes: 2,603 characters in base64url, 3,904 in hex. It does not fit | Step 2.3 |
| PQ-10 | `db/schema.sql:34` | `signature     VARCHAR(128) NOT NULL,` | Current limit: 128 characters, exactly a 64-byte signature in hex. An `ML-DSA-65` signature is 3,309 bytes: 4,412 characters in base64url, 6,618 in hex. It does not fit | Step 2.4 |
| PQ-11 | `requirements.txt:3` (and `requirements.txt:6`) | `cryptography==43.0.1` and `webauthn==2.2.0`, pinned to exact versions | Both pins predate post-quantum support in those libraries: `cryptography` added ML-KEM and ML-DSA in 47.0.0 and 48.0.0, `webauthn` added ML-DSA verification in 3.0.0 (changelogs read on 2026-12-04). Steps 2.6 and 3.1 cannot start on the pinned versions | Step 2.5 |

### Tier 3: Track and prepare

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-12 | `app/auth/passkeys.py:21` | `supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256],`: clinician passkeys are registered with ES256 only | Passkeys are the right choice today and must stay. Their move to post-quantum signatures comes with browsers and authenticators; the list here holds one algorithm and will need a second one when they are ready | Step 3.1 |

## 4. Cryptographic inventory

| Component | Location | Algorithm or library | Protects | Key source | Tier | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| Proxy: TLS versions | `deploy/nginx.conf:11` | TLS 1.0, 1.1, 1.2, 1.3 | All traffic to `api.tidewater.example` | Not applicable | 0 | PQ-03 |
| Proxy: key-exchange groups | `deploy/nginx.conf:13` | ECDH on `X25519` and `prime256v1` (P-256) | Session keys for all API traffic, including data kept 10 years | Agreed per connection | 1 | PQ-04. Behind the proxy the hop to the API is plain HTTP on loopback (`deploy/nginx.conf:22`): no cryptography on that hop |
| Proxy: cipher suites | `deploy/nginx.conf:12` | OpenSSL list `HIGH:!aNULL:!MD5` | Same traffic | Server RSA key, where RSA key transport is negotiated | 1 | Covered by PQ-04. *Inferred*: the list is believed to include RSA key transport for TLS 1.2 and lower; the proxy's build was not seen |
| Proxy: certificate and key | `deploy/nginx.conf:8` | *Unknown* | Identity of the API server | Files outside the repository (`/etc/nginx/tls/`) | none | See unknowns. A public web certificate would be tier 3. No key file is in the folder |
| Mobile client: TLS settings | `client/pinning.js:22` | `minVersion: "TLSv1.2"`; groups left to the runtime | The client side of the hop to the proxy | Agreed per connection | none | The runtime and its TLS library are not stated in the repository. See unknowns. Whatever the client offers, the hop is classical today because of PQ-04 |
| Mobile client: certificate pin | `client/pinning.js:10` | SHA-256 over the server public key, one pin, compared on line 16 | Identity of the API server towards the mobile app | Literal in the client code | 2 | PQ-08. Tier 3 aspect: the pinned certificate. Size check passes: a hash has the same length for any key algorithm |
| Database link | `app/config.py:5` | *Unknown* | All stored data in transit to PostgreSQL | Connection string from the environment | none | See unknowns |
| Connection to the key-management service | `app/storage/fields.py:10` | TLS through `boto3==1.35.20` (`requirements.txt:5`) and the OpenSSL that Python links | Plaintext data keys returned by the service (lines 15 and 26) | Agreed per connection | none | The negotiated key exchange depends on the host's OpenSSL, which the repository does not show. See unknowns and step 1.6 |
| Access tokens | `app/auth/tokens.py:23` | JWT with `RS256`, `PyJWT==2.9.0` (`requirements.txt:4`) | Patient API calls for 15 minutes (`app/config.py:8`) | One public key file (`app/config.py:24`); the private key is passed in by the caller (line 15) | 2 | PQ-07. Tier 3 aspect: short-lived RSA signature. RSA key size *unknown*. Size check: how the token travels is not shown; the proxy sets no header limit, so nginx's default of 8k for one header field applies (nginx documentation, read 2026-12-04). An `ML-DSA-65` token (signature alone 4,412 characters) would fit a header with little room and would not fit a 4,096-byte cookie |
| Passkey registration | `app/auth/passkeys.py:21` | WebAuthn, ES256 (COSE -7), `webauthn==2.2.0` | Clinician sign-in | Key pair on the clinician's authenticator | 3 | PQ-12. User verification and resident keys are required (lines 23 and 24). Where credentials are stored is not in the schema shown |
| Session cookie signing key | `app/config.py:12` | Algorithm not shown: no code in the repository uses the key. `flask==3.0.3` is a dependency (`requirements.txt:1`) | Web sessions for 12 hours (`app/config.py:9`) | Literal in the code | 0 | PQ-01. If the signature is an HMAC, the mechanism itself has no known quantum exposure once the key is out of the code |
| Lab-results webhook check | `app/webhooks/verify.py:10` | HMAC-SHA256, constant-time compare on line 11 | Authenticity of incoming lab results | Shared secret from the environment (`app/config.py:15`) | 4 | Key path checked: symmetric. How the secret was agreed with the lab is *unknown* |
| Release root of Tidewater Desk | `updater/verify_update.py:17` | Ed25519, `cryptography==43.0.1` | Every desktop update until 2036 | Public key literal on line 13; where the private key lives is *unknown* | 1 | PQ-06. Tier 2 aspect: one fixed key, no rotation. Lifetime *inferred* from the docstring. Size check: this file sets no limit on the signature (`bytes`, line 16); the package format is not in the repository |
| Prescription signatures | `db/schema.sql:21` | *Unknown*; a public-key signature made on the clinician's device | Prescriptions | Device key pair; public half in `clinician_devices` | none | The signing and verifying code is not in the repository. *Inferred* from the two column sizes: only a classical signature fits 128 characters. If these signatures must be verifiable for years, this is tier 1. See unknowns and step 2.8 |
| Column for device public keys | `db/schema.sql:25` | `VARCHAR(255)` | Storage of device public keys | Not applicable | 2 | PQ-09 |
| Column for prescription signatures | `db/schema.sql:34` | `VARCHAR(128)` | Storage of prescription signatures | Not applicable | 2 | PQ-10 |
| Field encryption of clinical notes | `app/storage/fields.py:17` | AES-256-GCM (`cryptography`), random 96-bit nonce (line 16), record ID as associated data | Clinical notes, kept 10 years | Fresh 256-bit data key per field from `generate_data_key` (line 15), wrapped under the key named by `FIELD_KMS_KEY_ID` | 4 | Key path checked: the wrapping key is symmetric (*inferred* from the comment at `app/config.py:17`; the AWS API reference, read 2026-12-04, says this call accepts only a symmetric encryption key). The plaintext data key travels over the connection in the row above. The record has no version field (`db/schema.sql:15` to 17): noted, it blocks nothing known. Size check passes: `BYTEA` columns |
| Archive export for the registry | `app/storage/archive.py:25` | AES-256-GCM for the body (line 24); archive key wrapped with RSA-OAEP, SHA-256 (line 27) | Yearly archives of clinical records, kept 10 years | Registry's RSA public key file (`app/config.py:21`) | 1 | PQ-05. Tier 2 aspect: no version or key identifier in the result (line 29). RSA key size *unknown*. Envelope encryption is already in place |
| Password hashing, current | `app/auth/passwords.py:9` | Argon2id, `argon2-cffi==23.1.0`, time cost 3, memory 64 MiB, parallelism 4 | Patient passwords | Not applicable | 4 | Size check passes: `password_hash TEXT` (`db/schema.sql:7`) |
| Password check, old accounts | `app/auth/passwords.py:28` | Unsalted MD5 | Passwords of accounts created before 2019 | Not applicable | 0 | PQ-02 |
| Cache validator (ETag) | `app/web/cache.py:8` | MD5 with `usedforsecurity=False` | Nothing: a cache key for static PDFs | Not applicable | 4 | Not a security use, so not tier 0 |
| Download checksum | `app/web/cache.py:13` | SHA-256 | Detection of damaged downloads | Not applicable | 4 | Shown next to the download, so it does not protect against someone who can change both |
| Pinned cryptographic libraries | `requirements.txt:3` | `cryptography==43.0.1`, `webauthn==2.2.0` (line 6) | Not applicable | Not applicable | 2 | PQ-11. `PyJWT==2.9.0`: the current PyJWT documentation lists no post-quantum algorithm either (read 2026-12-04), so an upgrade alone does not help there. No lockfile, container file, pipeline or infrastructure-as-code is in the repository |

## 5. Unknowns

| Item | Why it is unknown | Who can answer | Question |
| --- | --- | --- | --- |
| API certificate (`deploy/nginx.conf:8`) | The certificate and key files are outside the repository | Whoever runs the proxy | Which algorithm and key size does the certificate use, who issued it, how long is it valid, and does a renewal keep the same key? |
| nginx version and its TLS library | No container file, package list or build file in the repository | Whoever runs the proxy | Which nginx version runs, and which OpenSSL (or other library) version is it linked with? What does `openssl ciphers -v 'HIGH:!aNULL:!MD5'` print on that host? |
| Anything in front of the proxy | The repository shows no CDN or load balancer; one may exist | Operations | Does a CDN or load balancer terminate TLS before nginx? If so, which groups does it offer to clients and to the origin? |
| Host for clinician sign-in (`app/auth/passkeys.py:11`) | `portal.tidewater.example` is not in `deploy/nginx.conf` | Operations | What terminates TLS for the portal host, with which versions and groups? |
| Mobile client runtime (`client/pinning.js:22`) | No manifest names the runtime or its version | Mobile team | Which runtime and TLS library does the shipped client use, and does it offer `X25519MLKEM768`? How long does an app release take to reach all users? |
| Database link (`app/config.py:5`) | The connection string comes from the environment | Operations | Is the database on the same host or across a network? Is TLS required (`sslmode`), with which version and groups? How are the database and its backups encrypted at rest? |
| Connection to the key-management service (`app/storage/fields.py:10`) | The key exchange is negotiated by the host's OpenSSL | Operations | What does `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"` print on the API host? What does the `tlsDetails.keyExchange` field show for our calls in the service's audit log? |
| Type of the key behind `FIELD_KMS_KEY_ID` (`app/config.py:17`) | Stated in a comment only | Cloud account owner | Is the key a symmetric encryption key, and is it rotated? |
| Token signing key (`app/config.py:24`) | Key files are outside the repository | Backend team | What is the RSA key size, where is the private key kept, and has the key ever been rotated? Do tokens travel in a header or in a cookie? |
| Registry public key and archives (`app/config.py:21`) | Key file and archive delivery are outside the repository | Backend team and the registry | What is the RSA key size? How are archives sent to the registry? How many archives exist, and where are copies kept? |
| Prescription signing (`db/schema.sql:21`) | The device code is not in the repository | Product owner and mobile team | Which algorithm signs prescriptions, where is the device key kept, and for how many years must a prescription signature be verifiable? |
| Release root of Tidewater Desk (`updater/verify_update.py:3`) | Lifetime and reinstall rule are stated in prose only; key custody is not stated | Release owner | Where is the private root key held (HSM, offline)? How many installs exist, and how many update regularly? Is the update download itself over TLS? |
| Session signing (`app/config.py:12`) | No code in the repository uses the key | Backend team | Which mechanism signs the session cookie? Is the committed value the one used in production, and who has had access to the repository? |
| Old password hashes (`app/auth/passwords.py:27`) | The count is in the database | Backend team | How many accounts still carry an MD5 hash? |
| Lab webhook secret (`app/config.py:15`) | Set per environment | Backend team and the lab | How long is the secret, how was it exchanged, and can it be rotated? |
| Patient messages (`README.md:14`) | No table or code for them in the repository | Backend team | Where are messages stored, and how are they encrypted? |
| Compliance regime | The repository names none | Owner | Does a health-data or national rule set algorithms or dates for this system? That decides between hybrid and pure post-quantum algorithms |
| Version-control history | The audited folder has no version-control data | Owner | Since when has `SESSION_SIGNING_KEY` been in the history, and is the repository shared outside the team? |

## 6. Remediation plan

A hybrid handshake protects a hop only when both ends negotiate it. The hops of this system, and what the repository shows of each:

- Browser or mobile client to the proxy: the server side is shown (`deploy/nginx.conf`); classical only today (PQ-04). The client side is *unknown*.
- Clinician browser to the portal host: not shown.
- Proxy to the API: shown, plain HTTP on loopback, no TLS (`deploy/nginx.conf:22`).
- API to the database: not shown.
- API to the key-management service: the library is shown, the negotiated key exchange is not.
- API to the registry (archive delivery): not shown.
- Lab to the webhook endpoint: *inferred* to arrive through the same proxy; the lab's side is not shown.
- Tidewater Desk to the update server: not shown.

### Phase 1: Repair, then switch on hybrid key exchange

1.1 Rotate the session signing key, then load the new one from the environment or a secret manager, as `LAB_WEBHOOK_SECRET` is loaded on line 15 (closes PQ-01). Deleting the line is not enough: the committed value is exposed for good. Rotation signs every user out once. Where: `app/config.py:12`. Check first: how the web framework reads its signing key (the session code is not in the repository).

1.2 Retire the MD5 path (closes PQ-02). On a successful old-format sign-in, hash the password with `hash_password` (Argon2id) and store the new hash. Then delete the remaining MD5 hashes and send those accounts through a password reset; after that remove `_verify_legacy`. The forced reset interrupts users, so its timing is an owner decision. Where: `app/auth/passwords.py:23` and `app/auth/passwords.py:28`. Check first: the number of accounts with an MD5 hash (unknown).

1.3 Remove `TLSv1` and `TLSv1.1` from `ssl_protocols`, leaving `TLSv1.2 TLSv1.3` (closes PQ-03). Where: `deploy/nginx.conf:11`. Check first: the proxy logs, for clients that still connect with TLS 1.0 or 1.1; those clients will stop connecting, so the owner decides the date. The mobile client already requires TLS 1.2 (`client/pinning.js:22`). nginx's own default is `TLSv1.2 TLSv1.3` (nginx documentation, read 2026-12-04).

1.4 Offer a hybrid group first and keep the classical groups behind it: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` (closes PQ-04 together with step 1.5). Enable and prefer; do not enforce: a client without the hybrid group still connects on `X25519`. Where: `deploy/nginx.conf:13`. Check first: the nginx version and its OpenSSL version. OpenSSL 3.5.0 added ML-KEM and offers `X25519MLKEM768` by default (OpenSSL release notes, read 2026-12-04). Not verified: that the proxy's build accepts this group name in `ssl_ecdh_curve`; nginx's page for the directive does not mention hybrid groups. The same page says `ssl_ecdh_curve auto;` uses the library's built-in list, which is the other route. Test the configuration before reload, and test from the networks the clients use: the first handshake message grows by more than a thousand bytes, and old middleboxes can drop it.

1.5 Limit TLS 1.2 to cipher suites with ephemeral key exchange, so that no session key is ever sent under the server's RSA key (closes PQ-04 together with step 1.4). Where: `deploy/nginx.conf:12`. Check first: the list the proxy really offers (see the unknowns), and the logs for clients that negotiate RSA key transport; they would be cut off, so this is an owner decision. Not verified: check the current OpenSSL documentation for the cipher string. This step removes the weakest key transport; the protection against recording is step 1.4.

1.6 Find out which key exchange the API host negotiates with the key-management service (settles the unknown: connection to the key-management service). Where: the API host and the service's audit log; `app/storage/fields.py:10` needs no change. Check first: the vendor's SDK guide says boto3 uses the OpenSSL that Python links, needs OpenSSL 3.5 or later, and on Linux also a system policy that includes the post-quantum groups; the service's guide says its endpoints offer hybrid key exchange in all regions and that the audit log shows the group per call (both read 2026-12-04).

1.7 Find out how the API reaches the database and whether TLS is required (settles the unknown: database link). Where: the deployment's `DATABASE_URL` (`app/config.py:5`). Check first: the database vendor's documentation for TLS versions and groups; not verified.

### Phase 2: Remove the blockers, plan the roots and the stored data

2.1 Make the token verifier accept a set (closes PQ-07). Put a key identifier (`kid`) in each token at `app/auth/tokens.py:18`; replace the single key of lines 11 and 12 with a key set looked up by `kid`; take the allowed algorithms from configuration as an allow-list on the verifier side, never from the token. Then rotate the RSA key once to prove the mechanism. Where: `app/auth/tokens.py:9` to 23 and `app/config.py:24`. Check first: PyJWT's documentation of key sets and `PyJWKClient`. PyJWT's current documentation lists no post-quantum signature algorithm (read 2026-12-04), so the algorithm change itself waits for the library; this step makes it a configuration change when it comes. Before that day, check the header budget: nginx allows 8k for one header field by default.

2.2 Give the pin a way out (closes PQ-08). Turn `API_PIN` into a set with at least one backup pin for a key that is held in reserve, and deliver the set so that it can change without an app release, or pin a key that the team can rotate on its own schedule. Ship this before the server certificate changes key or algorithm. Where: `client/pinning.js:10` and `client/pinning.js:16`. Check first: the mobile platform's current guidance on pinning (not verified), and whether certificate renewal keeps the key (unknown). A wrong pin set locks the app out, so roll it out in stages.

2.3 Widen the device key column to `TEXT` or `BYTEA` and add a column that names the algorithm (closes PQ-09). Do not set a new tight limit: `SLH-DSA` values are larger again. Where: `db/schema.sql:25`. Check first: any length check in the code that registers devices (not in the repository); PostgreSQL's documentation on changing a column type on a live table (not verified).

2.4 Widen the prescription signature column to `TEXT` or `BYTEA` and add a column that names the algorithm (closes PQ-10). Where: `db/schema.sql:34`. Check first: as step 2.3, plus any place that copies signatures (exports, logs, printed codes) with its own limit.

2.5 Raise the two pins (closes PQ-11). `cryptography`: 48.0.0 or later brings ML-KEM and ML-DSA with OpenSSL 3.5.0 or later, in the project's wheels; the newest release is 51.0.1. `webauthn`: 3.0.0 or later verifies ML-DSA-44, ML-DSA-65 and ML-DSA-87 credentials. Where: `requirements.txt:3` and `requirements.txt:6`. Check first: both changelogs for breaking changes between the pinned and the target version (the changelogs were read on 2026-12-04 for post-quantum entries only), and run the project's tests; the repository has none.

2.6 Plan the successor of the release root (closes PQ-06). First record: where the private key is, how many installs exist, how many of them update. Then ship an updater that holds a set of trusted keys with an algorithm name for each, and that requires the Ed25519 signature and a post-quantum signature together during the change-over, so the new trust arrives under the old one. The algorithm is an owner decision with real costs: `ML-DSA` is the general option; `SLH-DSA` rests on hash functions alone and has signatures of 7,856 bytes or more; LMS and XMSS are specified for software signing but fail badly if a one-time key is reused, so they need an HSM and strict process. Installs that never update keep trusting the old root alone; the docstring says only a manual reinstall changes it. Replace or accept: that is an owner decision too. Where: `updater/verify_update.py:13` to 19, and the release signing process (not in the repository). Check first: the `cryptography` documentation for its ML-DSA interface (added in 47.0.0 and 48.0.0, read 2026-12-04; `SLH-DSA` support not verified), and what the signing tool or HSM supports (unknown). If the owner follows NIST standards: NIST IR 8547 deprecates EdDSA after 2030 and disallows it after 2035, and this root is valid until 2036.

2.7 Move the archive export off RSA wrapping, with the registry (closes PQ-05). (a) Now: add a version and a key identifier to the archive, next to `wrapped_key` on `app/storage/archive.py:29`, so old and new archives can live side by side. (b) Agree with the registry on a standard post-quantum or hybrid key-encapsulation scheme that maintained libraries on both sides offer; do not combine RSA and ML-KEM by hand. (c) Existing archives: the envelope layer is there, so only the small archive key needs a new wrapping, but only the registry can unwrap it. Rewrapping protects against copies taken from then on; it does not help against a copy someone already holds, so decide with the registry whether the oldest and most sensitive archives are re-encrypted. (d) List every copy of every archive with its retention end. Where: `app/storage/archive.py:20` to 29 and `app/config.py:21`. Check first: which schemes the registry can accept (unknown), the `cryptography` documentation for ML-KEM (48.0.0 or later, read 2026-12-04), and the number of archives (unknown).

2.8 Ask how prescriptions are signed and how long a signature must hold (settles the unknown: prescription signing). If the answer is a classical algorithm and years, treat the device keys as a tier 1 item and plan them with step 2.6's pattern. Where: the device code (not in the repository); `db/schema.sql:21`. Check first: none.

### Phase 3: Vendors and the wider ecosystem

3.1 Keep passkeys, and prepare the list (closes PQ-12). After step 2.5, `supported_pub_key_algs` can name an ML-DSA identifier next to ES256 once the browsers and authenticators that clinicians use offer one. Do not remove ES256 and do not replace passkeys with anything weaker. Where: `app/auth/passkeys.py:21`. Check first: the `webauthn` changelog (3.0.0 adds ML-DSA verification, read 2026-12-04); authenticator and browser support (not verified); the size of the column that stores credential public keys (not in the schema shown).

| Vendor or service | Evidence in the repository | Questions | Answer |
| --- | --- | --- | --- |
| AWS KMS | `requirements.txt:5`, `app/storage/fields.py:10`, `app/storage/fields.py:15` | Do the endpoints we call accept hybrid key exchange from our SDK version? Is the wrapping of data keys symmetric end to end, or is there an asymmetric step in import, export, replication or cross-account sharing? Can we see per call which key exchange was used? | Looked up on 2026-12-04. Endpoints: hybrid key exchange (ECDH with ML-KEM) on all endpoints in all regions; the audit log shows it per call (AWS KMS Developer Guide, "Using hybrid post-quantum TLS with AWS KMS"). SDK: boto3 uses the OpenSSL linked by Python; OpenSSL 3.5 or later is needed, and on Linux a system policy that includes the groups (AWS SDKs and Tools Reference Guide, "Enabling hybrid post-quantum TLS"). `GenerateDataKey` takes only a symmetric encryption key (AWS KMS API Reference). The question on replication and sharing: not answered |
| Regional registry | `app/config.py:21`, `app/storage/archive.py:25`, `README.md:15` | Which post-quantum or hybrid key-encapsulation scheme can you accept for archives, and from when? Send the public link. Can you rewrap or re-encrypt the archives you hold? How do archives reach you, and which key exchange does that connection use? | |
| Lab-results provider | `app/config.py:15`, `app/webhooks/verify.py:10` | The repository shows an HMAC with a shared secret. Do you plan to change the webhook signature? Does the connection from your side to our endpoint offer hybrid key exchange? | |
| Certificate authority of the API certificate (name unknown) | `deploy/nginx.conf:8` | What is your timeline for certificates with post-quantum or hybrid signatures? Will certificate lifetimes or chain sizes change, and what must clients support? | |
| Database service (PostgreSQL; whether it is managed is unknown) | `app/config.py:5`, `db/schema.sql:1` | Which TLS versions and key-exchange groups does the endpoint accept, and from which engine version is a hybrid group offered? Is encryption at rest symmetric all the way to a root key? How are replication and backups protected? | |
| Signing tool or HSM for the release root (name unknown) | `updater/verify_update.py:3` | Which signature algorithms does it support, and is there a post-quantum or dual-signature option? How do installed clients learn to trust a new key? | |

### Order of work

| # | Step | Closes | Effort | Can break clients? |
| --- | --- | --- | --- | --- |
| 1 | 1.1 Rotate the session key and take it out of the code | PQ-01 | Hours | Signs all users out once |
| 2 | 1.2 Rehash on sign-in, then reset the remaining MD5 accounts | PQ-02 | Days | Old accounts must reset their password: owner decision |
| 3 | 1.3 Remove TLS 1.0 and 1.1 | PQ-03 | Hours | Yes, clients limited to TLS 1.0 or 1.1: owner decision |
| 4 | 1.4 Offer the hybrid group first, keep the classical groups | PQ-04 | Hours to days, more if the proxy needs a newer TLS library | No, if the fallback stays; test for middleboxes |
| 5 | 1.5 Limit TLS 1.2 to ephemeral key exchange | PQ-04 | Hours | Yes, clients that only do RSA key transport: owner decision |
| 6 | 1.6 Check the key exchange towards the key-management service | Settles an unknown | Hours | No |
| 7 | 1.7 Check the database link | Settles an unknown | Hours | No |
| 8 | 2.5 Raise the two library pins | PQ-11 | Days | No, if tests pass |
| 9 | 2.1 Key set, `kid` and allow-list for tokens; rotate once | PQ-07 | Days | No, if old and new keys overlap for 15 minutes |
| 10 | 2.2 Backup pin and an update path for pins | PQ-08 | Days, plus an app release | Yes, if the pin set is wrong: staged rollout |
| 11 | 2.3 Widen the device key column | PQ-09 | Hours | No |
| 12 | 2.4 Widen the signature column | PQ-10 | Hours | No |
| 13 | 2.8 Settle how prescriptions are signed | Settles an unknown | Hours | No |
| 14 | 2.6 Successor plan for the release root | PQ-06 | Weeks | Installs that never update: owner decision |
| 15 | 2.7 Versioned archives, then a new wrapping with the registry | PQ-05 | Weeks; depends on the registry | The registry must read the new format first |
| 16 | 3.1 Track passkey algorithms; send the vendor questions | PQ-12 | Hours now, then ongoing | No |

## 7. Limits of this audit

- Only the files in the folder were read: 19 files, 5 of them empty. No running system, cloud console, certificate, key file, database content or log was seen. No `.env` file, private-key file or keystore is in the folder; none was opened. The folder has no version-control data, so whether any file is tracked, and the history of the hardcoded key, could not be read.
- The scanner gave 63 candidate lines; all were opened in context. Nothing was sampled or left out.
- Not in the repository at all: container files, pipelines, infrastructure-as-code, a lockfile, the web session code, the device-side signing code, the release signing process, the archive delivery, the storage of patient messages.
- Not verified against current documentation: that the proxy's build accepts `X25519MLKEM768` in `ssl_ecdh_curve` (step 1.4); the exact contents of the cipher list `HIGH` (PQ-04, step 1.5); the mobile runtime's TLS groups; the mobile platform's pinning guidance (step 2.2); PostgreSQL's behaviour on a column type change (steps 2.3 and 2.4); `SLH-DSA` support in `cryptography` (step 2.6); authenticator and browser support for ML-DSA passkeys (step 3.1). The `cryptography` changelog was read in part: the entries from 47.0.0 to 51.0.1.
- Library and vendor pages were opened on 2026-12-04. The standards, dates and byte sizes come from the skill's reference files, which state that their sources were read on 4 December 2026; those standards were not opened again in this audit.
- Statements marked *inferred* rest on comments, docstrings or the README, not on settings. The questions in section 5 confirm them.
- This report describes exposure that is known today. It does not certify the system against future attacks, and carrying out the plan reduces known exposure; it is not a promise.

## 8. Sources

Standards, as listed in the skill's `references/standards-and-sources.md` (read there on 4 December 2026):

- NIST FIPS 203 (ML-KEM): <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>
- NIST FIPS 204 (ML-DSA), sizes of keys and signatures: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>
- NIST FIPS 205 (SLH-DSA): <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf>
- NIST IR 8547, "Transition to Post-Quantum Cryptography Standards": <https://doi.org/10.6028/NIST.IR.8547>
- RFC 10024, hybrid key agreement for TLS 1.3 (`X25519MLKEM768`): <https://www.rfc-editor.org/rfc/rfc10024.txt>
- RFC 8996 (TLS 1.0 and 1.1 must not be used); RFC 6151 (MD5); RFC 7518 section 3.4 and RFC 8032 (sizes of classical signatures); RFC 6265 (cookie size)

Library and vendor documentation, opened on 2026-12-04:

- nginx, `ssl_protocols` and `ssl_ecdh_curve`: <https://nginx.org/en/docs/http/ngx_http_ssl_module.html>
- nginx, `large_client_header_buffers`: <https://nginx.org/en/docs/http/ngx_http_core_module.html>
- OpenSSL 3.5 release notes: <https://raw.githubusercontent.com/openssl/openssl/openssl-3.5/NEWS.md>
- `cryptography` changelog: <https://cryptography.io/en/latest/changelog/>
- PyJWT, supported algorithms and changelog: <https://pyjwt.readthedocs.io/en/stable/algorithms.html>, <https://pyjwt.readthedocs.io/en/stable/changelog.html>
- `webauthn` (py_webauthn) changelog and algorithm list: <https://raw.githubusercontent.com/duo-labs/py_webauthn/master/CHANGELOG.md>, <https://raw.githubusercontent.com/duo-labs/py_webauthn/master/webauthn/helpers/cose.py>
- AWS KMS Developer Guide, "Using hybrid post-quantum TLS with AWS KMS": <https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html>
- AWS SDKs and Tools Reference Guide, "Enabling hybrid post-quantum TLS": <https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html>
- AWS KMS API Reference, `GenerateDataKey`: <https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKey.html>
