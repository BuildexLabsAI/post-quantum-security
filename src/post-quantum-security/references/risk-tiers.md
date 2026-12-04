# Risk tiers

Every inventory row gets exactly one tier, with one exception: a row whose algorithm or setting
lives outside the repository gets no tier (tie-break 3). The tiers are an order of work: tier 0
first, tier 4 needs no change. The order follows one idea. A recorded secret can be opened later, so secrets
with a long life are urgent now. A forged signature needs the attacker to break the key while it
is still trusted, so short-lived signatures can wait, and long-lived ones cannot.

## The lifetime question

Before you assign tier 1 or tier 3, answer for each row: **how long must this stay secret, or
stay trusted?**

- **Secret for years:** health, financial, legal and identity data, private messages, source
  code, credentials and long-lived keys, anything under a retention law.
- **Secret for minutes or days:** a one-time code, a public price list, a session whose content
  has no value tomorrow.
- **Trusted for years:** a firmware or update signing root, a private certificate authority, a
  signed legal document, a licence, a long-validity certificate.
- **Trusted for minutes or hours:** an access token, a short-lived leaf certificate, a sign-in
  assertion.

Take the answer from the repository when it says (data model, retention settings, README,
privacy documentation). When it does not say, write "lifetime unknown", assume the long case,
and put the question in the report for the owner.

## Tier 0: Broken today

Weak now, against an ordinary attacker. Quantum computers do not enter into it. A migration built
on top of these is built on sand, so they come first.

Belongs here:

- `MD5` or `SHA-1` used where an attacker gains by forging (signatures, certificates, password
  hashing, tokens).
- RSA or Diffie-Hellman keys below 2048 bits, DSA, legacy or static DH groups.
- TLS below 1.2, any SSL version, disabled certificate verification.
- An SSH host key accepted without a check: the key is fetched from the network at connection
  time (`ssh-keyscan` output written to `known_hosts`), or checking is switched off.
- `DES`, `3DES`, `RC4`, ECB mode, reused nonces.
- Passwords stored with a fast hash.
- Hand-written cryptography of any kind.
- Keys, secrets or passwords written into the repository.

Does not belong here: a non-security use of an old hash (see `inventory.md`, "Judge by purpose").

## Tier 1: Exposed to record-now, decrypt-later

The data or the trust has a long life, and it rests on a quantum-vulnerable public-key
algorithm. The attack on confidentiality has two halves, and the first half, recording, can
happen today. This is the "harvest now, decrypt later" (HNDL) case.

Belongs here:

- A connection that carries long-lived secrets and whose key exchange offers only classical
  groups (RSA key transport, DH, ECDH on `X25519`, `P-256` and similar) with no hybrid
  post-quantum group. Applies to TLS, SSH, VPN and any custom channel.
- Stored data whose key is wrapped or agreed with RSA or ECC: asymmetric envelope encryption, an
  asymmetric KMS key used for wrapping, ECIES, PGP, JWE with `RSA-OAEP` or `ECDH-ES`, sealed
  boxes. Backups and exports count.
- Long-lived signing keys and roots of trust on RSA, ECDSA or EdDSA: firmware, auto-update and
  code-signing roots, a private certificate authority, certificates valid for several years,
  signatures on documents that must be verifiable for years. Devices that cannot be updated in
  the field are the hardest case, because the key outlives every software fix.
- Blockchain and wallet keys that guard value over years, where the project holds them.

If the same connection carries only short-lived, low-value data, it drops to tier 3. Say why.

## Tier 2: Blocks migration

Nothing here is exposed by itself. Each item makes the future algorithm change a rewrite when it
could be a setting. The property wanted is crypto-agility: the system can add a second algorithm,
run both, and retire the first, without downtime.

Belongs here:

- One algorithm written into the code path with no way to accept another: a verifier that
  allows a single `alg`, no key identifier (`kid`), one fixed public key, no version field on
  encrypted records whose key is wrapped or agreed with a public-key algorithm. A record under
  a purely symmetric key path stays in tier 4 without a version field: note the missing field,
  because it blocks nothing known.
- Pinned certificates or public keys with no backup pin and no way to update the pin outside an
  app release.
- Fixed sizes that a post-quantum key or signature will not fit: database columns, protocol
  fields, header and cookie budgets, buffers, QR codes, message-queue limits. Run
  `size-limits.md`.
- Runtimes, TLS libraries, HSMs or SDKs too old to offer post-quantum algorithms, pinned in a
  lockfile, base image or build configuration.
- Serialization that cannot carry a larger or a second signature or key.
- Keys with no rotation path at all.

A row can be in tier 3 for what it is and still hold a tier 2 problem. Example: a short-lived
JWT signed with `RS256` is tier 3; a verifier for it that accepts exactly one hardcoded key is
tier 2. Give the row the more urgent tier, which is 2, and name the tier 3 aspect in the notes.

## Tier 3: Track and prepare

Public-key signatures and sign-in flows with a short life. An attacker would need a quantum
computer while the key is still valid. The migration here is led by others: browsers,
certificate authorities, identity providers, standards bodies. The owner's job is to follow
those rollouts and to have no tier 2 blockers when they arrive.

Belongs here:

- Short-lived JWTs and other tokens signed with RSA, ECDSA or EdDSA.
- Public web certificates (WebPKI leaf certificates) issued by a public CA.
- Passkeys, WebAuthn and FIDO2 credentials.
- OAuth, OIDC and SAML flows run by an identity provider.
- Webhook signatures from a sender that uses public-key signing.

Do not recommend replacing passkeys or other phishing-resistant sign-in with something weaker.
They are the right choice today, and their move to post-quantum signatures comes with the
platforms.

## Tier 4: No known quantum exposure

Symmetric cryptography and hashing with adequate sizes, where the key path is also symmetric or
already post-quantum.

Belongs here:

- `AES-256-GCM`, `ChaCha20-Poly1305` and other modern authenticated encryption, with keys from a
  symmetric KMS key, a secret manager or a key-derivation function.
- `HMAC-SHA256` and similar message authentication, including HMAC-signed tokens (`HS256`) and
  HMAC webhooks.
- `SHA-256`, `SHA-384`, `SHA-512`, `SHA-3` as hashes.
- `Argon2`, `bcrypt`, `scrypt` for passwords.
- Anything already using ML-KEM, ML-DSA, SLH-DSA or an approved hybrid.

The row stays in tier 4 only after you checked the key path. If the symmetric key reaches the
system through a classical public-key step that this repository controls, the row moves to
tier 1 or 3 by the lifetime question. Tier 4 means "nothing found that a quantum computer is
known to break". It is not a certificate.

AES-128 and other 128-bit symmetric keys: NIST places them in its lowest post-quantum category,
not below it. Record them in tier 4 and note the key size; moving to 256-bit keys is a low-cost
hardening step for long-lived data, not an urgent finding.

## Tie-breaks

1. Two tiers fit: take the lower number. Name the other in the notes.
2. Lifetime unknown: assume long. When this assumption alone puts a row in tier 1, say so in
   the row, and say that it drops to tier 3 if the owner confirms a short lifetime.
3. The setting lives outside the repository: do not assign a tier. This holds also when a line
   in the repository points at it (a certificate path, a connection string from the
   environment). Keep the inventory row, write "none" in its tier column, and list the item
   under unknowns with the question that would settle it. A limit that the repository does
   show, such as a column size, is tiered as usual.
4. A version or setting that the repository states only in prose (a README, a runbook, a
   comment): tier the row, mark it *inferred*, and put the question that confirms it under
   unknowns.
5. Not sure the line is a real use (dead code, a test, an example): say so in the notes, and do
   not raise the tier to be safe. A wrong alarm costs the reader trust in the whole report.
