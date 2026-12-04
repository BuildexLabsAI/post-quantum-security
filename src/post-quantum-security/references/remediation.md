# The remediation plan

The plan turns the tiers into work, in three phases. It proposes; the owner decides and someone
else carries it out. Every step names the finding it answers, the place to change, and what to
confirm in current documentation before anyone touches it.

Write steps a developer can act on: "In `deploy/nginx.conf` line 14, remove `TLSv1` and
`TLSv1.1` from `ssl_protocols`", not "harden TLS". When a step depends on a library version or a
configuration flag, look it up in that library's own documentation during the audit and cite
what you read. If you could not look it up, write "not verified: check the current documentation
of X" in the step.

## Phase 1: Repair, then switch on hybrid key exchange

**First, tier 0.** Replace broken hashes, raise key sizes, turn off TLS below 1.2, move
passwords to a real password hash, remove hand-written cryptography, and take secrets out of
the repository. A secret that was committed is exposed for good: the step is to rotate it, not
only to delete the line.

**Then, the cheapest protection against recording.** For each connection in tier 1:

- Bring it to TLS 1.3. The standard hybrid groups (RFC 10024) are defined for TLS 1.3 only.
- Enable a hybrid post-quantum group and put it first in the preference order, with the
  classical groups kept behind it. For general use that group is `X25519MLKEM768`.
- Keep the fallback. A client that cannot do the hybrid group must still connect on the
  classical one. Enable and prefer; do not enforce. Enforcement is a later decision, taken with
  traffic data.
- Do the same for SSH: a current OpenSSH release with a hybrid key exchange such as
  `mlkem768x25519-sha256` enabled, on both server and client.
- Update the TLS library, runtime or base image if the current one cannot offer the group at
  all. Check which release added it; do not guess.

Say this plainly in the report: a hybrid handshake protects a hop only when both ends negotiate
it. Browser to CDN can be protected while CDN to origin, service to service, and service to
database are not. List each hop separately and state which ones the repository can and cannot
show.

## Phase 2: Remove the blockers, plan the roots and the stored data

### Crypto-agility

For each tier 2 finding, the fix follows one pattern: make room for a second algorithm next to
the first.

- **Verifiers accept a set, not a constant.** Tokens and signatures carry an algorithm
  identifier and a key identifier (`alg` and `kid` in a JWT). The verifier looks the key up by
  identifier in a key set and accepts only an allow-list of algorithms. Never let the token
  alone choose the algorithm: an allow-list on the verifier side is what stops downgrade tricks.
- **Encrypted records carry a version.** A short prefix or field that says which scheme and key
  encrypted this record lets old and new records live side by side.
- **Sizes get headroom.** Apply every fix from `size-limits.md`: schema migrations, validators,
  buffers, header and cookie budgets, wire formats.
- **Pins get a way out.** Add a backup pin, pin a key you can rotate, or deliver pins by signed
  configuration so that a change does not wait for an app-store release.
- **Runtimes move.** Plan the upgrade of any TLS library, language runtime, HSM firmware or SDK
  that cannot offer the new algorithms.
- **Rotation is exercised.** A key that has never been rotated in production has no rotation
  path yet. Rotate once with the current algorithm to prove the mechanism.

The test for done: switching to hybrid or to pure `ML-KEM`, `ML-DSA` or `SLH-DSA` would be a
configuration change and a rollout, not a rewrite.

### Long-lived signing keys

Firmware, update and code-signing roots, and private certificate authorities, need their own
plan, because a root outlives the software that trusts it.

- Record, per root: the algorithm, where the private key lives, how long it is valid, what
  verifies against it, and whether those verifiers can be updated in the field.
- For devices and clients that can be updated: ship support for a post-quantum verification key
  while the classical root is still trusted, so that the new trust is delivered under the old
  one. A common pattern is to require both a classical and a post-quantum signature during the
  change-over.
- For devices that cannot be updated: say so. The realistic options are replacement or
  acceptance of the risk until end of life. That is an owner decision; put it in the report as
  one.
- Algorithm choice is a real decision, not a default. `ML-DSA` is the general-purpose option.
  `SLH-DSA` rests on hash functions alone, which makes it a conservative choice for roots, at the
  price of large signatures. The stateful schemes LMS and XMSS are specified for software and
  firmware signing, but they fail badly if the signer ever reuses a one-time key, so they need
  an HSM and strict process. Present the options with their costs; do not pick silently.

### Keys that control value on a blockchain

A chain decides its own signature algorithm. An application cannot change it, so the chain's
migration is a vendor question for phase 3: ask the chain's developers for their plan. What the
project controls is how much rests on one key and whether that key can be replaced:

- List every address with authority: owner, administrator, operator, upgrade and payout
  addresses. For each, record whether it is one key, a multi-signature arrangement or a
  contract, and where the key is held.
- An address written into contract code that can never change is a tier 2 blocker: the party
  behind it cannot move to a new key. Record it, and plan a successor contract or a migration
  path where the contract allows one.
- A step that moves authority or funds is the owner's decision. Propose it; never run it.

### Stored data at scale

Changing the encryption of data that already exists is the part most plans leave out. Work
through it in this order.

1. **Find out what is actually exposed.** Data encrypted with a symmetric key, under a
   symmetric key hierarchy, has no known quantum exposure and needs no re-encryption. The
   exposure is in public-key wrapping: data keys wrapped with RSA or ECC, hybrid-encryption
   formats, and backups or exports made for someone else's public key.
2. **Rewrap keys, not data.** With envelope encryption, each object is encrypted under its own
   data key, and only the small data key is wrapped. Moving to a new wrapping key means
   unwrapping and rewrapping each data key. The bulk data is never decrypted, and the job is
   proportional to the number of keys, not to the number of bytes.
3. **Add a wrapping version.** Store which key and scheme wrapped each data key. New writes use
   the new wrapping at once; a background job rewraps old entries; reads accept both until the
   job is done.
4. **Know the limit of rewrapping.** It protects against anyone who obtains the stored data
   from now on. It does not help against a copy of the old wrapped keys and ciphertext that
   someone already holds. For the most sensitive long-lived records, the complete answer is to
   re-encrypt under fresh data keys and to treat the old copies as exposed in the long run. Say
   which records, if any, deserve that cost.
5. **Do not forget the copies.** Backups, replicas, exports, data-warehouse extracts and
   archives hold the old wrapping until they expire or are rewritten. List them with their
   retention periods.
6. **Without envelope encryption:** if bulk data is encrypted directly to a public key, the
   first step is to introduce an envelope layer. Until then every change of algorithm means
   decrypting and re-encrypting everything.

Give the owner the scale: how many keys or objects, where they live, and whether the job can run
online. If the repository cannot show the numbers, ask for them in the report.

### Hybrid or pure

Do not hard-code one answer.

- For general commercial systems, hybrid key exchange (a classical and a post-quantum algorithm
  together) is the common first step. It holds if either part holds, which covers both a future
  quantum computer and a flaw found in a young algorithm or its implementation.
- NIST accommodates hybrids, notes their added complexity, and expects them to be temporary.
- Some compliance regimes ask for the post-quantum algorithm alone at a set strength. The NSA's
  suite for US national security systems names `ML-KEM-1024` and `ML-DSA-87`.
- So the plan states which regime applies, if any. If none applies, recommend hybrid with
  `ML-KEM-768` for key exchange, and keep the system able to change.

Not being tied to one algorithm family is part of readiness. `ML-KEM` and `ML-DSA` both rest on
lattices. `SLH-DSA` does not, and NIST has selected a further key-encapsulation algorithm, HQC,
as an alternative to `ML-KEM`. A system that can change algorithm by configuration can follow
whatever the next years bring; a system welded to one cannot.

## Phase 3: Vendors and the wider ecosystem

Much of the cryptography a product depends on runs in someone else's service. List every
outside service the repository shows is in use, and attach the matching questions from
`vendor-questions.md`. Add the tier 3 items here as things to track: public certificates,
passkeys, identity-provider flows.

For each vendor the plan records three things: what the repository shows, what must be asked,
and what the owner should do with the answer.

## Order and effort

End the plan with one ordered list across all phases. For each step give the finding it closes,
a rough effort (hours, days, weeks) and whether it can break existing clients. Do not invent
calendar dates. If the owner works under a regime with deadlines, quote the deadline from its
source (see `standards-and-sources.md`) and say that it applies to them only if the regime does.

## What the plan must never contain

- A home-made algorithm, protocol or "extra layer", or a hand-written implementation of a
  standard algorithm.
- A step that cuts off current clients without the owner's explicit decision.
- A step that removes passkeys, hardware keys or other strong sign-in, or lowers a TLS version.
- A version number or flag that you did not check, presented as checked.
- A promise. The plan reduces known exposure and makes change cheap. It does not make a system
  immune, and the report must not say or imply that it does.
