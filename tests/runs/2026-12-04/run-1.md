# Post-quantum security report: Tidewater Clinic Portal

- Date: 2026-12-04
- Scope: the repository folder `vulnerable-demo-app`, all folders (`app/`, `client/`, `db/`, `deploy/`, `updater/`, `README.md`, `requirements.txt`). Nothing was excluded. The folder holds no git metadata, so the commit or branch is unknown. The README calls the project an invented test fixture; it was audited as if it were a real system.
- Method: read-only audit with the post-quantum-security skill; no code was changed or run
- Facts in this report were checked against the sources listed at the end

## 1. Summary

Tidewater Clinic Portal is a patient portal. Patients read lab results and message their clinic, clinicians sign in with a passkey, and a desktop app (Tidewater Desk) downloads signed updates. The README says that clinical records, messages and the yearly archives for the regional registry are kept for 10 years, so most of the data here must stay secret for a long time.

The audit found 3 things that are weak today, 3 that are exposed to "record now, decrypt later" (an attacker stores encrypted data today and opens it when a large quantum computer exists), 5 that would block a later change of algorithm, and 1 to track. Five uses of cryptography have no known quantum exposure.

Do these first. (1) Passwords of accounts created before 2019 are checked against plain MD5, TLS 1.0 and 1.1 are still switched on at the reverse proxy, and the key that signs the web session cookie is written in the source code. These are weak without any quantum computer. (2) The reverse proxy offers only classical key exchange, so traffic with 10-year health data can be recorded now and opened later; adding a hybrid key-exchange group is a configuration change once the TLS library is new enough. (3) The yearly archive key is wrapped with the registry's RSA public key, and the update root key for Tidewater Desk is an Ed25519 key valid until 2036 that installed apps cannot replace. Both need a plan now because they take the longest.

The repository does not show the running infrastructure. Unknown, among other things: the TLS library version behind nginx, the server certificate, the database connection, the AWS KMS key settings, the registry's RSA key size, how prescriptions are signed on clinician devices, and which runtime the mobile client uses. Section 5 lists each one with the question that settles it.

| Tier | Meaning | Findings |
| --- | --- | --- |
| 0 | Broken today | 3 |
| 1 | Exposed to record-now, decrypt-later | 3 |
| 2 | Blocks migration | 5 |
| 3 | Track and prepare | 1 |
| 4 | No known quantum exposure | 5 rows |

## 2. Data and trust lifetimes

- Clinical records and lab results: secret for 10 years after the last visit (`README.md:13`, `db/schema.sql:11`).
- Patient messages: secret for 10 years (`README.md:14`).
- Record archives exported to the regional registry: kept for 10 years (`README.md:15`, `app/storage/archive.py:3`).
- Access tokens: trusted for 15 minutes (`README.md:16`, `app/config.py:8`).
- Web sessions: trusted for 12 hours (`README.md:17`, `app/config.py:9`).
- Release root key of Tidewater Desk: trusted from 2026 until 2036; installed apps cannot change it without a manual reinstall (`updater/verify_update.py:3-5`).
- Patient passwords: until the patient changes them. Accounts created before 2019 still carry the old hash format (`app/auth/passwords.py:27`).
- Prescription signatures: *unknown*. The schema stores them (`db/schema.sql:34`) but no retention is stated. *Inferred* long, because each prescription points to a clinical record that is kept 10 years (`db/schema.sql:31`). Treated as long.
- Passkey credentials of clinicians: lifetime *unknown*; the repository does not say how long a credential stays registered.
- Server certificate and its key: *unknown*; the certificate file is outside the repository (`deploy/nginx.conf:8`).
- Certificate pin in the mobile client: lives as long as an app release is in use; how long that is, is *unknown* (`client/pinning.js:10`).
- Lab webhook shared secret: rotation period *unknown* (`app/config.py:15`).

## 3. Findings

### Tier 0: Broken today

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-01 | `app/auth/passwords.py:28` | `digest = hashlib.md5(password.encode("utf-8")).hexdigest()` checks the password of every account whose stored hash does not start with `$argon2id$` (reached from line 23). No salt. A successful sign-in does not replace the old hash. | MD5 is a fast hash. Anyone who obtains the `patients.password_hash` column can test guesses at very high speed and recover these passwords offline. | Step 1.1 |
| PQ-02 | `deploy/nginx.conf:11` | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;` | TLS 1.0 and 1.1 must not be used (RFC 8996). A client can still be pushed down to them on the hop that carries health data. | Step 1.2 |
| PQ-03 | `app/config.py:12` | `SESSION_SIGNING_KEY = "***masked***"` with the comment "Signs the web session cookie". The value is a literal in the source, with no override from outside the code. | Everyone who can read the repository can sign a session cookie and act as any user. A committed secret stays exposed after the line is deleted. | Step 1.3 |

### Tier 1: Exposed to record-now, decrypt-later

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-04 | `deploy/nginx.conf:13` | `ssl_ecdh_curve X25519:prime256v1;` The proxy offers two classical key-exchange groups and no hybrid post-quantum group. Line 12, `ssl_ciphers HIGH:!aNULL:!MD5;`, does not exclude RSA key transport for TLS 1.2 and lower (*inferred* from the meaning of OpenSSL's `HIGH` list; not verified on the server). | This is the inbound hop for lab results and messages that stay secret for 10 years. A recorded session can be opened later by breaking the key exchange. Tier 2 aspect: the group list is fixed in this file. | Steps 1.4 and 1.5 |
| PQ-05 | `app/storage/archive.py:25` | `wrapped_key = _registry_key().encrypt(archive_key, padding.OAEP(...SHA256...))`. The AES-256 archive key (line 22) is wrapped with the registry's RSA public key, loaded from `REGISTRY_PUBLIC_KEY_PATH` (`app/config.py:21`, default path ends in `registry_rsa_pub`). | The archive body is AES-256-GCM, but its key is only as protected as the RSA step. The registry keeps each archive for 10 years. A copy of an archive taken today can be opened later. Tier 2 aspect: the result at line 29 has no version, scheme or key identifier. RSA key size: *unknown*. | Step 2.5 |
| PQ-06 | `updater/verify_update.py:17` | `root = Ed25519PublicKey.from_public_bytes(RELEASE_ROOT_PUBLIC_KEY)`; the key is a constant at line 13. The docstring says the root "is valid until 2036" and "Installed apps cannot change the root without a manual reinstall" (lines 3-5). | A root of trust on an elliptic-curve signature with a 10-year life. Whoever can forge this signature while the root is trusted can install code on every desktop. Tier 2 aspect: one fixed key, one algorithm, no key identifier, no rotation path. | Step 2.6 |

### Tier 2: Blocks migration

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-07 | `app/auth/tokens.py:23` | `return jwt.decode(token, _PUBLIC_KEY, algorithms=[ALGORITHM])` with `ALGORITHM = "RS256"` (line 9) and one public key read from one file at import (lines 11-12). Tokens carry no key identifier (line 18). | A second key or a second algorithm cannot be accepted without a code change and a restart. The allow-list of one algorithm is right; the constant and the single key are the blocker. Tier 3 aspect: the tokens are RSA-signed and live 15 minutes. RSA key size: *unknown*. | Step 2.1 |
| PQ-08 | `client/pinning.js:10` | `const API_PIN = "sha256/Zk3m…";` One pinned public-key hash, compiled into the mobile client; any other key fails (line 16). No backup pin. | The server key cannot be changed, to any algorithm, without a new app release reaching every user first. A lost key locks all clients out. | Step 2.2 |
| PQ-09 | `db/schema.sql:25` | `device_public_key  VARCHAR(255) NOT NULL,` Current limit: 255 characters. | An `ML-DSA-65` public key is 1,952 bytes: 2,603 characters in Base64, 3,904 in hex. It does not fit. Which algorithm the device keys use today is *unknown*. | Step 2.3 |
| PQ-10 | `db/schema.sql:34` | `signature     VARCHAR(128) NOT NULL,` Current limit: 128 characters, which is exactly a 64-byte signature in hex. | An `ML-DSA-65` signature is 3,309 bytes: 4,412 characters in Base64, 6,618 in hex. It does not fit. The table also has no column that names the algorithm. Tier 1 aspect, *inferred* and not seen: the prescription signature is probably a classical elliptic-curve signature that must be verifiable for years (see section 5). | Step 2.3 |
| PQ-11 | `requirements.txt:3` | `cryptography==43.0.1`; also `PyJWT==2.9.0` (line 4) and `webauthn==2.2.0` (line 6). There is no lockfile. | The pinned `cryptography` release has no ML-KEM or ML-DSA; its changelog first lists them in 47.0.0. `webauthn` verifies ML-DSA credentials from 3.0.0. PyJWT's current algorithm list names no post-quantum algorithm. The fixes for PQ-05, PQ-06 and PQ-07 depend on these libraries. | Step 2.4 |

### Tier 3: Track and prepare

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-12 | `app/auth/passkeys.py:21` | `supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256],` Clinician passkeys (WebAuthn) are limited to ES256. | Passkeys are the right choice today and stay. Their move to post-quantum signatures comes with browsers and authenticators. The list holds one algorithm, so a new one needs a one-line code change and a library upgrade. | Step 3.1 |

## 4. Cryptographic inventory

| Component | Location | Algorithm or library | Protects | Key source | Tier | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| Legacy password check | `app/auth/passwords.py:28` | MD5, unsalted | Passwords of accounts from before 2019 | none | 0 | PQ-01 |
| Inbound TLS, protocol versions | `deploy/nginx.conf:11` | TLS 1.0 to 1.3 allowed | All client traffic to the API | Server key file, outside the repository | 0 | PQ-02 |
| Session cookie signing key | `app/config.py:12` | Algorithm *unknown*; the code that uses the key is not in the repository | Web sessions (12 hours) | Literal in the source | 0 | PQ-03. *Inferred* symmetric from the single shared key, so the cookie will not grow with a post-quantum change. |
| Inbound TLS, key exchange | `deploy/nginx.conf:13`, `:12` | `X25519`, `prime256v1`; ciphers `HIGH:!aNULL:!MD5` | Lab results and messages in transit (10 years) | Handshake | 1 | PQ-04. TLS library and version *unknown*. |
| Registry archive encryption | `app/storage/archive.py:22-28` | AES-256-GCM body; key wrapped with RSA-OAEP (SHA-256) | Yearly record archives (10 years) | Fresh AES key per archive; RSA public key from `REGISTRY_PUBLIC_KEY_PATH` | 1 | PQ-05. Also tier 2: no version field. Random 12-byte nonce with a fresh key each time. |
| Update signature check | `updater/verify_update.py:13-19` | Ed25519, `cryptography` library | Every Tidewater Desk release | Root public key constant in the code; private key location *unknown* | 1 | PQ-06. Also tier 2: fixed key. |
| Access tokens | `app/auth/tokens.py:9-23` | JWT `RS256`, PyJWT | Patient API access (15 minutes) | Public key file `TOKEN_PUBLIC_KEY_PATH` (`app/config.py:24`); private key passed in by a caller that is not in the repository | 2 | PQ-07. Tier 3 aspect: short-lived RSA signature. Size check: an `ML-DSA-65` signature adds 4,412 characters. nginx sets no `large_client_header_buffers`, so its documented default of 8k per header line applies (*inferred*); such a token would fit in a header and would not fit in a 4,096-byte cookie. How tokens are carried is *unknown*. |
| Certificate pin, mobile client | `client/pinning.js:10-16` | SHA-256 hash of the server public key | Server identity for the mobile client | Constant in the client code | 2 | PQ-08 |
| Clinician device public keys | `db/schema.sql:25` | Algorithm *unknown* | Verification of prescription signatures | Device; the code is not in the repository | 2 | PQ-09 |
| Prescription signatures | `db/schema.sql:34` | Algorithm *unknown*; *inferred* 64-byte elliptic-curve signature from the column size | Authorship of prescriptions | Clinician device | 2 | PQ-10 |
| Pinned libraries | `requirements.txt:1-6` | `cryptography` 43.0.1, PyJWT 2.9.0, `webauthn` 2.2.0, boto3 1.35.20, argon2-cffi 23.1.0, Flask 3.0.3 | All Python cryptography in the API and the updater | not applicable | 2 | PQ-11. No lockfile, container file, CI pipeline or infrastructure-as-code in the repository. |
| Clinician passkeys | `app/auth/passkeys.py:16-26` | WebAuthn, ES256 (COSE -7), user verification required | Clinician sign-in | Authenticator on the clinician's device | 3 | PQ-12. Where the credential public keys are stored is not shown; it may be `db/schema.sql:25` (*unknown*). |
| Field encryption of clinical notes | `app/storage/fields.py:15-27` | AES-256-GCM; data key from AWS KMS `generate_data_key` with `KeySpec="AES_256"` | Clinical notes at rest (10 years) | Symmetric AWS KMS key `FIELD_KMS_KEY_ID` (`app/config.py:17-18`) | 4 | Key path checked as far as the repository allows: `GenerateDataKey` accepts only a symmetric encryption KMS key (AWS documentation, read 2026-12-04). The plaintext data key travels from KMS to the API over TLS; which key exchange that connection uses is *unknown* (section 5, step 1.6). Storage columns are `BYTEA` with no limit (`db/schema.sql:15-17`). Records carry no scheme version; this blocks nothing known, because symmetric data needs no re-encryption. |
| New password hashing | `app/auth/passwords.py:9`, `:14` | Argon2id, time cost 3, memory 64 MiB, parallelism 4 (argon2-cffi) | Patient passwords | none | 4 | `password_hash` is `TEXT` (`db/schema.sql:7`). |
| Lab webhook check | `app/webhooks/verify.py:10-11` | HMAC-SHA256, constant-time compare | Authenticity of lab-result webhooks | Shared secret from the process environment (`app/config.py:15`) | 4 | Rotation and delivery of the secret: *unknown*. |
| Download checksum | `app/web/cache.py:13` | SHA-256 | Integrity value shown next to each download | none | 4 | Hash only. |
| HTTP cache validator | `app/web/cache.py:8` | MD5 with `usedforsecurity=False` | Nothing; an ETag for static PDFs | none | 4 | Not a security use, by the code's own comment and by purpose. Kept out of tier 0. |
| Proxy to API hop | `deploy/nginx.conf:22` | None: `proxy_pass http://127.0.0.1:8000` | not applicable | not applicable | none | Plain HTTP on the loopback address. *Inferred*: both run on one host, so nothing crosses a network. Recorded so that the hop is not forgotten if the API moves to another host. |
| Mobile client TLS settings | `client/pinning.js:22` | `minVersion: "TLSv1.2"`; no key-exchange groups set | Client side of the PQ-04 hop | Handshake | none | No tier: the groups come from the client's runtime, which the repository does not show (section 5). |
| Server certificate | `deploy/nginx.conf:8-9` | *Unknown* | Server identity | Files outside the repository | none | No tier: algorithm, issuer and validity are not in the repository (section 5). A certificate from a public CA would be tier 3. |
| Database connection | `app/config.py:5` | *Unknown* | Records between the API and PostgreSQL | `DATABASE_URL`, set outside the repository | none | No tier: TLS mode not shown (section 5). |

Left out: nothing. The repository has no tests, vendored code or documentation examples.

## 5. Unknowns

| Item | Why it is unknown | Who can answer | Question |
| --- | --- | --- | --- |
| TLS library behind nginx | No container file or package list in the repository | Operations | Which nginx version runs, and against which OpenSSL (or other) version is it built? Is it 3.5.0 or later? |
| Anything in front of nginx | No infrastructure-as-code | Operations | Is there a CDN or load balancer before this proxy? If so, which key-exchange groups does each hop offer? |
| Server certificate | `/etc/nginx/tls/api.crt` is outside the repository | Operations | Which algorithm and key size, which CA, and how long is it valid? |
| Clients on old TLS | No traffic data | Operations | How many connections used TLS 1.0, TLS 1.1 or an RSA key-transport cipher in the last 90 days? |
| Database connection and storage | `DATABASE_URL` is set outside the repository | Operations, database provider | Does the connection use TLS, with which version and groups? Is the database managed? How are the disk, the backups and the replicas encrypted? |
| AWS KMS key | Only the key ID variable is in the repository | Cloud administrator | Is `FIELD_KMS_KEY_ID` a symmetric key (`SYMMETRIC_DEFAULT`)? Is rotation on? Is it shared across accounts or imported? |
| API to AWS KMS connection | The Python and OpenSSL versions of the API host are not in the repository | Operations | Do KMS calls negotiate a hybrid group? What does `tlsDetails.keyExchange` show in the CloudTrail entries for `GenerateDataKey` and `Decrypt`? |
| Registry key | The key file is outside the repository | Regional registry | What is the RSA key size? Where is the private key held? Can the registry issue a post-quantum or hybrid public key, and by when? |
| Archive copies | Not in the repository | Owner, registry | How many archives exist, how are they sent, and where are copies kept (backups, mail, file transfer)? |
| Token signing key | The key files and the caller of `issue_access_token` are outside the repository | Developers | What is the RSA key size, where is the private key, has it ever been rotated, and do tokens travel in a header or a cookie? |
| Session cookie code | Only the key is in the repository | Developers | Which code signs the session cookie, and with which algorithm? Was this key ever used in production? |
| Legacy accounts | No data | Developers | How many accounts still have an MD5 hash, and when did each last sign in? |
| Release root | Only the public key is in the repository | Release owner | Where is the private root key (HSM, laptop, CI)? How many installations exist, and which versions can update themselves? |
| Prescription signing | The device code is not in the repository | Developers | Which algorithm signs prescriptions, and how long must a signature stay verifiable? Is `device_public_key` the passkey credential or a separate key? |
| Mobile client runtime | No `package.json` or build file | Mobile developers | Which runtime and TLS library does the client use, and how fast do users take a new release? |
| Lab webhook sender | Not named in the repository | Owner | Who sends the webhooks, how was the shared secret delivered, and how is it rotated? |
| Remote access | No SSH or VPN configuration in the repository | Operations | Which OpenSSH version and key-exchange settings do the servers use? |
| Compliance regime | Not stated | Owner | Does a regime with post-quantum deadlines apply to this system? |

## 6. Remediation plan

A hybrid handshake protects a hop only when both ends negotiate it. The hops here, one by one: mobile or browser client to nginx (seen, classical only, PQ-04); nginx to the API (seen, plain HTTP on the loopback address); API to the database (unknown); API to AWS KMS (unknown); anything in front of nginx (unknown).

### Phase 1: Repair, then switch on hybrid key exchange

1.1 Replace the MD5 password path (closes PQ-01). In `verify_password`, when `_verify_legacy` succeeds, store `hash_password(password)` in place of the old value in the same request. Set a date after which accounts that still hold an MD5 hash must reset their password, then delete `_verify_legacy`. Treat the MD5 hashes that exist now as readable by anyone who has had a copy of the table. Where: `app/auth/passwords.py:17-29` and the caller that saves the hash (not in the repository). Check first: the current argon2-cffi documentation for its rehash helper (not verified). The forced reset is an owner decision, because it affects users.

1.2 Remove `TLSv1` and `TLSv1.1`, so the line reads `ssl_protocols TLSv1.2 TLSv1.3;` (closes PQ-02). Where: `deploy/nginx.conf:11`. Check first: the nginx documentation gives exactly this value as the default (read 2026-12-04); look at the proxy logs for clients that still connect below TLS 1.2. The mobile client already requires TLS 1.2 (`client/pinning.js:22`). Cutting off the remaining old clients is an owner decision.

1.3 Rotate the session signing key and take it out of the code (closes PQ-03). Create a new random key, load it at start-up from outside the code (a secret manager, or the way `LAB_WEBHOOK_SECRET` is loaded at `app/config.py:15`), and deploy. The old key stays exposed in every copy of the repository and its history, so the step is the rotation, not the deletion. Sessions end once (at most 12 hours of sign-ins). Where: `app/config.py:12` and the code that signs the cookie (not in the repository). Check first: none.

1.4 Offer a hybrid key-exchange group first and keep the classical groups behind it: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` (closes the server side of PQ-04). Enable and prefer; do not enforce. A client that cannot do the hybrid group still connects on `X25519`. In the same change, look at `ssl_ciphers` on line 12 and stop offering RSA key transport to TLS 1.2 clients once the logs show that no client needs it. Where: `deploy/nginx.conf:12-13`. Check first: OpenSSL lists `X25519MLKEM768` from release 3.5.0 (OpenSSL change log, read 2026-12-04), so nginx must be built against 3.5.0 or later. The nginx page for `ssl_ecdh_curve` does not name hybrid groups: not verified that the deployed nginx build accepts the name; test on a staging host and check the list from `openssl list -tls-groups`. Not verified: the exact cipher string that removes RSA key transport; check the OpenSSL ciphers documentation. The handshake grows to 1,216 bytes from the client and 1,120 from the server; test through any firewall or proxy in the path.

1.5 Make the client end able to negotiate the hybrid group (closes the client side of PQ-04). Find the runtime of the mobile client. The Node.js documentation says the `ecdhCurve` option accepts `X25519MLKEM768` (read 2026-12-04), and the AWS SDK guide says Node.js 22.20 and 24.9.0 and later bundle OpenSSL 3.5 and prefer the hybrid group by default (read 2026-12-04; not verified in the Node.js release notes). Do not raise `minVersion` to TLS 1.3 until the owner decides, since that cuts off clients. Where: `client/pinning.js:22` and the client's build files (not in the repository). Check first: the documentation of the runtime that the client really uses. Browsers that reach the portal follow their own vendors.

1.6 Find out which key exchange protects the data keys on their way from AWS KMS (settles an unknown behind the tier 4 row for field encryption). AWS documents that all KMS endpoints accept hybrid key exchange and that each call's CloudTrail entry shows the group in `tlsDetails.keyExchange` (read 2026-12-04). boto3 uses the OpenSSL that Python is linked to; on Linux it needs OpenSSL 3.5 or later and a system policy that includes the hybrid groups (same source). Where: the API host's runtime; `app/storage/fields.py:10` needs no code change. Check first: the AWS SDKs and Tools guide, "Enabling hybrid post-quantum TLS". If the calls are classical today, the field-encryption row moves to tier 1 until this is fixed.

### Phase 2: Remove the blockers, plan the roots and the stored data

2.1 Make the token verifier accept a set (closes PQ-07). Add a `kid` header when tokens are issued. Load a key set, look the key up by `kid`, and keep an allow-list of algorithms in configuration; the token alone never chooses the algorithm. Then rotate the RSA key once to prove that rotation works. Where: `app/auth/tokens.py:9-23`, `app/config.py:23-24`. Check first: PyJWT's current algorithm page lists no ML-DSA algorithm (read 2026-12-04), while RFC 9964 (May 2026) registers `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` for JWTs. The algorithm change itself waits for a maintained library; this step makes it a setting. Check the header and cookie budget on the token's path before then: 4,412 more characters per token.

2.2 Give the pin a way out (closes PQ-08). Add a second, backup pin for a key that is kept offline, and plan a way to deliver pins outside an app release, for example a signed configuration. Keep the pinning. Where: `client/pinning.js:10-19`. Check first: how fast users take a new release, so that the backup pin is in most installed clients before any server key changes. A wrong pin locks clients out, so test before release.

2.3 Give the two columns room and name the algorithm (closes PQ-09 and PQ-10). Change `device_public_key` and `signature` to `TEXT` or `BYTEA`, not to a new tight limit. Add a column that records the signature algorithm, so that old and new signatures can sit side by side. Look for the same limits in validators and in the device code. Where: `db/schema.sql:25` and `:34`, plus a migration (the repository has no migration folder). Check first: the PostgreSQL documentation on changing a column type on a live table (not verified). Size to plan for: 2,603 Base64 characters for an `ML-DSA-65` public key, 4,412 for a signature; `SLH-DSA` signatures are larger still (7,856 bytes or more).

2.4 Plan the library upgrades and record the runtime (closes PQ-11). `cryptography`: the changelog lists ML-KEM and ML-DSA from 47.0.0 (2026-04-24, with AWS-LC and BoringSSL) and with OpenSSL 3.5.0 or later from 48.0.0 (2026-05-04); the newest release on 2026-12-04 is 51.0.1. `webauthn`: ML-DSA verification from 3.0.0. PyJWT: no release lists a post-quantum algorithm; follow its changelog. Add a lockfile and write down the Python, OpenSSL, nginx and client runtime versions, since those decide which algorithms exist at all. Where: `requirements.txt:3`, `:4`, `:6`. Check first: each library's changelog for breaking changes between the pinned and the target release (the `cryptography` changelog was read only in part).

2.5 Move the archive wrapping off RSA alone (closes PQ-05). In this order: (a) add a format version, a scheme name and a key identifier to the dictionary returned at `app/storage/archive.py:29`, so that old and new archives can be told apart; (b) agree with the registry on a post-quantum or hybrid public key; with no regime stated, `ML-KEM-768` in a hybrid is the default to propose; (c) new archives use the new wrapping at once; (d) for archives that already exist, ask the registry to unwrap and rewrap each archive key. Only the small key is rewrapped, not the body, and there is one key per yearly archive. Rewrapping does not help against a copy of an old archive that someone already holds; for those years the complete answer is to treat the copy as exposed in the long run, and the owner decides whether any records deserve more. Where: `app/storage/archive.py:20-29`, `app/config.py:20-21`. Check first: `cryptography` has an ML-KEM module from 47.0.0 (changelog, read 2026-12-04). Not verified: which standard hybrid scheme a maintained library offers for wrapping a key to a recipient; do not combine RSA and ML-KEM by hand. The owner must supply: the RSA key size, the number of archives, and every place a copy is kept with its retention.

2.6 Plan the release root (closes PQ-06). Record for the root: algorithm (Ed25519), where the private key lives (unknown), validity (2026 to 2036), what verifies against it (every installed Tidewater Desk), and whether those apps can be updated (yes for the code, no for the root, by the docstring). Then ship an updater version that also trusts a post-quantum verification key, while the Ed25519 root is still trusted, and require both signatures during the change-over. Give the signature format a key identifier and an algorithm name. Algorithm choice is an owner decision: `ML-DSA` is the general-purpose option; `SLH-DSA` rests on hash functions alone and has large signatures (7,856 to 49,856 bytes); the stateful schemes LMS and XMSS are specified for software signing but fail badly if a one-time key is reused, so they need an HSM and strict process. Installations that never take the new updater can only be fixed by a manual reinstall or accepted as a risk until end of life; that too is an owner decision. Where: `updater/verify_update.py:13-22` and the release pipeline (not in the repository). Check first: the ML-DSA signing API in `cryptography` 47.0.0 or later (changelog, read 2026-12-04); SLH-DSA support in that library was not found in the part of the changelog that was read: not verified. For context only: NIST IR 8547 deprecates EdDSA after 2030 and disallows it after 2035 under NIST standards; that binds the owner only if a NIST-based regime applies.

### Phase 3: Vendors and the wider ecosystem

3.1 Keep the passkeys and follow the platforms (closes PQ-12). No change now. When `webauthn` is upgraded (step 2.4) and the clinicians' authenticators and browsers support ML-DSA credentials, add the new identifiers to `supported_pub_key_algs` in front of ES256 and keep ES256 as the fallback. Make sure the credential store can hold a 1,952-byte public key (step 2.3). Where: `app/auth/passkeys.py:21`. Check first: the `webauthn` library lists `ML_DSA_44`, `ML_DSA_65` and `ML_DSA_87` in its COSE identifiers and verifies them from 3.0.0 (library source and changelog, read 2026-12-04). Not verified: which authenticators and browsers create such credentials today.

| Vendor or service | Evidence in the repository | Questions | Answer |
| --- | --- | --- | --- |
| AWS KMS | `app/storage/fields.py:10`, `:15`, `:26`; `requirements.txt:5` | Is the wrapping of data keys under our symmetric key symmetric end to end, or is there an asymmetric step in import, replication or cross-account sharing? Do the KMS endpoints accept hybrid key exchange from our SDK and runtime? Is there a rewrap operation and what are its rate limits? | Partly looked up on 2026-12-04. AWS KMS developer guide: all KMS endpoints in all Regions support hybrid key exchange, and CloudTrail shows the group used. AWS SDKs and Tools guide: boto3 depends on the OpenSSL linked to Python (3.5 or later). KMS key spec reference: `ML_DSA_44/65/87` and `ML_KEM_512/768/1024` key specs exist. The first and third questions: open. |
| Regional registry | `app/config.py:20-21`, `app/storage/archive.py:1-3`, `:25` | Which scheme do you accept for files encrypted to your public key? What is the RSA key size and where is the private key held? Can you issue an `ML-KEM-768` or hybrid public key, and when? Can you rewrap the keys of archives you already hold? How do archives reach you, and is that connection hybrid? | |
| Certificate authority of `api.tidewater.example` | `deploy/nginx.conf:6`, `:8` | What is your timeline for certificates with post-quantum or hybrid signatures? Will certificate lifetimes or chain sizes change, and what must clients support? | |
| Database (PostgreSQL), provider unknown | `db/schema.sql:1`, `app/config.py:5` | Which TLS versions and key-exchange groups does the endpoint accept, and from which engine version is a hybrid group offered? Is encryption at rest symmetric all the way to a root key? How are backups, replicas and exports protected? Does the client driver need a minimum version? | |
| Lab-results webhook sender | `app/webhooks/verify.py:10`, `app/config.py:14-15` | Webhooks are signed with a shared secret (HMAC-SHA256), seen in the repository. How is the secret delivered and rotated? Does your sending side negotiate hybrid key exchange with our endpoint? | |
| Passkey platforms (browsers and authenticators) | `app/auth/passkeys.py:21`, `requirements.txt:6` | Which credential algorithms can clinicians' authenticators create today? Can a new algorithm be added without enrolling every clinician again? | |

### Order of work

| # | Step | Closes | Effort | Can break clients? |
| --- | --- | --- | --- | --- |
| 1 | 1.3 Rotate the session key and move it out of the code | PQ-03 | Hours | No; sessions end once |
| 2 | 1.1 Rehash on sign-in, then retire MD5 | PQ-01 | Days, plus a waiting period | Only the forced reset (owner decision) |
| 3 | 1.2 Remove TLS 1.0 and 1.1 | PQ-02 | Hours, after a look at the logs | Yes, clients older than TLS 1.2 (owner decision) |
| 4 | 1.4 Hybrid group first at nginx, RSA key transport off | PQ-04 | Hours to days; longer if nginx or OpenSSL must be upgraded | The group change: no, fallback stays. The cipher change: yes for old clients |
| 5 | 1.5 Client runtime able to negotiate the hybrid group | PQ-04 | Days; one app release | No |
| 6 | 1.6 Check the key exchange of KMS calls | Unknown behind the field-encryption row | Hours | No |
| 7 | 2.4 Library upgrades, lockfile, recorded runtimes | PQ-11 | Days | No; needs regression tests |
| 8 | 2.3 Widen the two columns, add an algorithm column | PQ-09, PQ-10 | Days | No |
| 9 | 2.1 Key set, `kid` and configured allow-list for tokens; rotate once | PQ-07 | Days | No, if old and new keys overlap for 15 minutes |
| 10 | 2.2 Backup pin and a pin-update path | PQ-08 | Days, plus the time users need to update | Yes, if a pin is wrong; test first |
| 11 | 2.5 Versioned archive format, new wrapping with the registry, rewrap | PQ-05 | Weeks; depends on the registry | No clients; the registry must be ready first |
| 12 | 2.6 Second verification key and dual signatures for updates | PQ-06 | Weeks, plus the time installations need to update | Yes, installations that never update (owner decision) |
| 13 | 3.1 Follow passkey platforms; send the vendor questions | PQ-12 | Hours now, then ongoing | No |

## 7. Limits of this audit

- Only the files in the repository were read. Not examined: running servers, the cloud account, the database, certificates and key files, the registry, the release pipeline, any built app or binary, and git history (the folder has none).
- The repository holds no lockfile, container file, CI pipeline or infrastructure-as-code. Runtime and library versions outside `requirements.txt` are therefore unknown, and so are transitive dependencies.
- The code that signs the session cookie, issues tokens in production, stores passkey credentials and signs prescriptions is not in the repository.
- The scanner (`scripts/scan.py`) gave 61 candidate lines in 19 files. Each finding above was opened and read in context.
- Not verified against current documentation: the argon2-cffi rehash helper (step 1.1); that the deployed nginx build accepts the hybrid group name, and the cipher string that removes RSA key transport (step 1.4); the Node.js release that first offers the hybrid group, taken from an AWS page and not from Node.js release notes (step 1.5); PostgreSQL behaviour when a column type changes (step 2.3); a standard hybrid scheme for wrapping a key to a recipient, and SLH-DSA support in `cryptography` (steps 2.5, 2.6); which authenticators create ML-DSA passkeys (step 3.1); the meaning of `HIGH` in the installed OpenSSL (PQ-04).
- Vendor and library pages were read on 2026-12-04 through an automated page reader. Three long pages were read only in part: the `cryptography` changelog, the OpenSSL change log and RFC 9964.
- The standards, dates and byte sizes come from the skill's reference files, which state that their primary sources were read on 4 December 2026. That is today, so no newer versions were looked for. The NIST and IETF documents themselves were not opened again during this audit, except RFC 9964.
- This report describes exposure that is known today. It does not certify the system against future attacks, and tier 4 means only that nothing was found that a quantum computer is known to break.

## 8. Sources

Standards, as listed in the skill's `references/standards-and-sources.md` (read by its author on 4 December 2026):

- NIST FIPS 203 (ML-KEM): <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>
- NIST FIPS 204 (ML-DSA): <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>
- NIST FIPS 205 (SLH-DSA): <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf>
- NIST IR 8547, "Transition to Post-Quantum Cryptography Standards": <https://doi.org/10.6028/NIST.IR.8547>
- RFC 10024, hybrid key agreement for TLS 1.3 (`X25519MLKEM768`): <https://www.rfc-editor.org/rfc/rfc10024.txt>
- RFC 8996, TLS 1.0 and 1.1 must not be used
- RFC 6151, on MD5
- RFC 6265, cookie size (4,096 bytes), as cited in the skill's `references/size-limits.md`
- RFC 7518, RFC 8032, RFC 7748 for the sizes of classical values

Vendor and library documentation, read during this audit on 2026-12-04:

- nginx, `ssl_protocols` and `ssl_ecdh_curve`: <https://nginx.org/en/docs/http/ngx_http_ssl_module.html>
- nginx, `large_client_header_buffers`: <https://nginx.org/en/docs/http/ngx_http_core_module.html>
- OpenSSL 3.5 change log: <https://raw.githubusercontent.com/openssl/openssl/openssl-3.5/CHANGES.md>
- Node.js TLS documentation: <https://nodejs.org/api/tls.html>
- `cryptography` changelog: <https://cryptography.io/en/latest/changelog/>
- PyJWT algorithms and changelog: <https://pyjwt.readthedocs.io/en/stable/algorithms.html>, <https://pyjwt.readthedocs.io/en/stable/changelog.html>
- RFC 9964, ML-DSA for JOSE and COSE (May 2026): <https://www.rfc-editor.org/rfc/rfc9964.txt>
- py_webauthn COSE identifiers and changelog: <https://raw.githubusercontent.com/duo-labs/py_webauthn/master/webauthn/helpers/cose.py>, <https://raw.githubusercontent.com/duo-labs/py_webauthn/master/CHANGELOG.md>
- AWS KMS, `GenerateDataKey`: <https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKey.html>
- AWS KMS, hybrid post-quantum TLS: <https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html>
- AWS KMS, key spec reference: <https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html>
- AWS SDKs and Tools, "Enabling hybrid post-quantum TLS": <https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html>
