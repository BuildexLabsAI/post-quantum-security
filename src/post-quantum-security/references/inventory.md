# The cryptographic inventory

The inventory answers one question: where does this system use cryptography, and with which
algorithm? It is the project's cryptographic bill of materials (CBOM). Build it before you judge
anything. A use you did not find cannot be migrated.

Two families matter, and the whole audit turns on telling them apart:

- **Public-key (asymmetric) cryptography**: RSA, Diffie-Hellman (DH), DSA, and elliptic-curve
  cryptography (ECC) on any curve, including `P-256`, `P-384`, `X25519`, `Ed25519`, `secp256k1`
  and pairing-friendly curves such as BLS12-381. Shor's algorithm on a large quantum computer
  solves the mathematics under all of them. NIST calls these algorithms quantum-vulnerable.
- **Symmetric cryptography and hashing**: the ciphers `AES-256` and `ChaCha20-Poly1305`, the
  message authentication code `HMAC`, the hashes `SHA-256` and `SHA-3`, and the password hashes
  `Argon2`, `bcrypt` and `scrypt`. No practical quantum break is
  known for these at normal key sizes.

The catch is the link between the two. A symmetric key is only as protected as the way it was
agreed or stored. If an AES key was exchanged in a TLS handshake that used only `X25519`, or
wrapped with an RSA public key, the data inherits the weakness of the public-key step. So every
symmetric use gets one follow-up question: **where does the key come from?**

## How to work

1. Run `scripts/scan.py` on the repository, or search by hand with the patterns below.
2. Open every candidate in context. Read enough lines around it to know what the code does.
3. Read the files that no single line gives away: dependency manifests and lockfiles,
   infrastructure-as-code (Terraform, CloudFormation, Pulumi, Helm, Kubernetes manifests),
   container files, CI/CD pipelines, reverse-proxy and web-server configuration.
4. Write one row per real use: component, file and line, algorithm or library, and what it
   protects.
5. Write down what the repository cannot tell you. Settings that live in a cloud console, a CDN
   dashboard or an identity provider are unknown until someone shows them. List them; do not
   guess.

**Triage for a large result.** When the scanner gives more candidates than you can open one
by one (several hundred or more), work by file:

- Group the hits by file and category. Drop generated output, build folders and second
  checkouts, and say in the report that you did.
- Open every hit in the categories `retired`, `public-key`, `secrets`, `transport`, `tokens`,
  `sign-in`, `pins`, `signing` and `size`.
- For `storage` and `hash`, open each file once and read the hits together. A plain hash of
  content needs one inventory row for each purpose, not one for each line.
- Say in the limits section what you sampled and what you left out.

Ignore test fixtures, vendored third-party code and documentation examples as findings, but say
that you left them out. This means such folders inside a project. When the repository in scope
is itself a sample or a test project, audit it in full. A dependency's own internal cryptography is covered by the row for that
dependency.

## Area 1: Connections

Every hop where data travels. Record the TLS versions allowed, the key-exchange groups offered,
and the library that terminates the connection.

| Look at | Typical places |
| --- | --- |
| Inbound edge | Load balancer, CDN and reverse-proxy configuration; `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, `SSLProtocol`, listener policies in infrastructure-as-code |
| Edge to origin | Origin TLS mode in CDN or proxy configuration |
| Service to service | Mutual TLS (mTLS) in a service mesh, gRPC channel credentials, internal certificates |
| Database and cache links | Connection strings and their TLS flags (`sslmode`, `tls=true`, `rediss://`) |
| Outbound calls | HTTP and gRPC clients with a custom TLS context, minimum version or curve list |
| Remote access | SSH server and client configuration (`KexAlgorithms`, `HostKeyAlgorithms`), how deploy scripts and pipelines learn a host key (`known_hosts`, `ssh-keyscan`, `StrictHostKeyChecking`), VPN configuration (WireGuard, IPsec/IKE, OpenVPN) |
| Runtime | The TLS library and its version: OpenSSL, BoringSSL, LibreSSL, Go `crypto/tls`, Rustls, the Node.js or JDK built-in stack. The version decides which key-exchange groups exist at all |

What to note: any hop limited to TLS 1.2 or lower; a curve or group list that names only
classical groups; a client that disables certificate checks; SSH restricted to classical key
exchange.

## Area 2: Identity and signatures

Everything that proves who someone is or that data was not changed.

| Look at | Typical places |
| --- | --- |
| Tokens | JWT libraries and the `alg` they sign and accept: `RS256`/`RS384`/`RS512`, `PS*`, `ES256`/`ES384`, `EdDSA` (public-key) or `HS256`/`HS512` (symmetric HMAC) |
| Federated sign-in | OAuth 2.0 and OpenID Connect (OIDC) clients, SAML, the identity provider's (IdP) SDK, JWKS endpoints |
| Passwordless sign-in | Passkeys, WebAuthn, FIDO2: the COSE algorithm list (`-7` is ES256, `-8` is EdDSA, `-257` is RS256) |
| Request signing | API request signatures, signed URLs, signed cookies |
| Webhooks | HMAC with a shared secret, or a public-key signature from the sender |
| Signed releases | Code signing, auto-update signature checks, firmware signing, container image signing, package signing, licence keys |
| Certificates you issue | A private certificate authority, client certificates, device certificates |
| Blockchain keys | Wallet and transaction signing (`secp256k1`, `Ed25519`), where the project holds or verifies them: sign-in with a wallet signature, the keys that own or operate a smart contract, addresses fixed in contract code |

What to note for each: the algorithm; how long the signature must stay trusted (minutes for an
access token, years for a firmware root); whether the verifier can accept a second algorithm or
a second key (`kid`, key sets) without a code change.

## Area 3: Stored data and keys

| Look at | Typical places |
| --- | --- |
| Encryption at rest | Application-level field or file encryption, database encryption settings, backup encryption |
| Key management | KMS and HSM use in code and in infrastructure-as-code. Separate two cases: a **symmetric** KMS key (envelope encryption with AES) and an **asymmetric** KMS key (RSA or ECC, used to wrap or sign) |
| Envelope encryption | How the data key is wrapped: with a symmetric key, or with someone's RSA or ECC public key |
| Hybrid encryption schemes | ECIES, HPKE, PGP/GPG, `age`, sealed boxes, JWE with `RSA-OAEP` or `ECDH-ES`: all use a public-key step |
| Password storage | `Argon2`, `bcrypt`, `scrypt`, PBKDF2, or something weaker |
| Secrets in the repository | Keys, tokens and passwords written into code or committed configuration |
| Pins | Pinned certificates or public-key hashes in mobile apps, clients and agents |

## Area 4: Retired cryptography

Weak today, with or without a quantum computer. These go to tier 0.

- `MD5` or `SHA-1` used for a security purpose: signatures, certificates, password hashing,
  token generation, integrity against an attacker.
- RSA or DH keys below 2048 bits; DSA; export-grade or anonymous cipher suites; static DH.
- TLS 1.0, TLS 1.1, any SSL version.
- `DES`, `3DES`, `RC4`, `Blowfish` for new data; ECB mode; a fixed or reused nonce or IV.
- Password hashing with a plain or salted fast hash.
- Hand-written cryptographic algorithms or protocols; "encryption" by XOR or encoding.
- Random values for keys or tokens from a non-cryptographic generator.
- Hardcoded keys, secrets and passwords.

**Judge by purpose.** `MD5` as a cache key or an HTTP ETag, or `SHA-1` as a git object name, is
not a security use. Record it in the inventory as tier 4 with a note and keep it out of tier 0,
unless an attacker gains something by forging it.

## Search patterns

The scanner uses patterns like these. They are grouped so that a manual sweep with a search tool
covers the same ground. All are case-insensitive.

```text
Algorithms     rsa|ecdsa|ecdh|ed25519|x25519|secp256k1|p-?256|p-?384|prime256v1|dsa|diffie|dh_?param
               aes|chacha20|hmac|sha-?1|sha-?256|sha-?3|md5|3des|des-|rc4|blowfish|argon2|bcrypt|scrypt|pbkdf2
               ml-?kem|ml-?dsa|slh-?dsa|kyber|dilithium|sphincs|mlkem
Tokens         jwt|jws|jwe|jwk|rs256|rs384|rs512|ps256|es256|es384|eddsa|hs256|hs512|algorithms?\s*[:=]
Sign-in        oauth|oidc|openid|saml|webauthn|passkey|fido|pubKeyCredParams
               siwe|verifyMessage|recoverMessageAddress|signTypedData|ecrecover|iron-session|cookie_?secret
TLS and SSH    ssl_protocols|ssl_ciphers|ssl_ecdh_curve|tlsv1|min_?version|minimum_protocol_version
               sslmode|rejectUnauthorized|verify\s*=\s*false|InsecureSkipVerify|KexAlgorithms|HostKeyAlgorithms
               ssh-keyscan|StrictHostKeyChecking|known_hosts
Keys           BEGIN [A-Z ]*PRIVATE KEY|BEGIN CERTIFICATE|BEGIN PUBLIC KEY|secret|api_?key|private_?key
               kms|hsm|keyvault|key_?ring|encrypt|decrypt|wrap_?key|unwrap|pin(ned|ning)?|spki
Signing        codesign|cosign|sigstore|gpg|minisign|signtool|update.*signature|verify_?signature
               onlyOwner|Ownable|transferOwnership|address\s+immutable
Storage size   varchar\(\d+\)|char\(\d+\)|binary\(\d+\)|max_?length|maxlength  (near: key, signature, sig, cert, token)
```

A hit proves only that a word appears. The finding is what the code around it does.
