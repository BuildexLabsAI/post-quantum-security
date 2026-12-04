# Standards and sources

Every standard, date and number that this skill states, with the document it was read from.

**Read on: 4 December 2026.** If today is more than six months later, open the sources again
before you rely on a number, and say in the report what changed. Standards in this field move:
between the first draft of the NIST transition report and its final version, two federal
deadlines were added.

## The three post-quantum standards

| Standard | Algorithm | Purpose | Built on | Published |
| --- | --- | --- | --- | --- |
| NIST FIPS 203 | ML-KEM | Key encapsulation: two parties agree on a secret key | Module lattices | 13 August 2024 |
| NIST FIPS 204 | ML-DSA | Digital signatures | Module lattices | 13 August 2024 |
| NIST FIPS 205 | SLH-DSA | Digital signatures | Hash functions only, stateless | 13 August 2024 |

Parameter sets and the security category NIST claims for each (1 is the lowest of five, 5 the
highest):

| Parameter set | Category | Source |
| --- | --- | --- |
| ML-KEM-512, ML-KEM-768, ML-KEM-1024 | 1, 3, 5 | FIPS 203, section 8 |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | 2, 3, 5 | FIPS 204, table 1 |
| SLH-DSA, 12 sets: SHA2 or SHAKE, 128/192/256, `s` (small) or `f` (fast) | 1, 3, 5 | FIPS 205, table 2 |

Byte sizes are in `size-limits.md`.

Sources:

- FIPS 203: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>
- FIPS 204: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>
- FIPS 205: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf>

## What NIST says about the transition

Source: NIST IR 8547, "Transition to Post-Quantum Cryptography Standards", final version of
October 2026, <https://doi.org/10.6028/NIST.IR.8547>. It replaced the draft of November 2024.

- **Quantum-vulnerable public-key algorithms get an end date.** RSA, ECDSA, EdDSA, finite-field
  Diffie-Hellman and elliptic-curve Diffie-Hellman are deprecated after 2030 and disallowed
  under NIST standards after 2035 (tables 2 and 4). This applies to key establishment and to
  signatures.
- **Some US federal systems must move earlier.** The report cites Executive Order 14412 and OMB
  Memorandum M-26-15: high value assets and high impact systems adopt post-quantum key
  establishment by 31 December 2030 and post-quantum signatures by 31 December 2031. Those two
  documents were not opened for this skill; the dates are quoted from the NIST report.
- **Why confidentiality comes first.** The report describes "harvest now, decrypt later": an
  adversary stores encrypted data now and decrypts it when the technology exists. Signatures are
  not exposed in that way, but the report calls their transition urgent as well, because it takes
  longer and needs more parties.
- **Default parameter set.** NIST recommends ML-KEM-768 as the default.
- **A second key-encapsulation algorithm is coming.** NIST selected HQC as an alternative to
  ML-KEM; its standard was still in development when this was read.
- **Symmetric cryptography is in a different position.** NIST-approved symmetric primitives with
  at least 128 bits of classical security are believed to meet at least category 1. The few
  standards at the 112-bit level are disallowed in 2030.
- **Hybrids.** A hybrid combines a post-quantum algorithm with a classical one so that the result
  holds if either part holds. NIST accommodates hybrids, notes that they add complexity, and
  expects them to be temporary. TLS 1.3 with hybrid key exchange is named as the practical
  near-term path.
- **Stateful hash-based signatures.** LMS and XMSS (NIST SP 800-208) resist quantum attack but
  need strict tracking of one-time keys. The report says they are not for general use but may fit
  software and firmware signing.

Also read: NIST's post-quantum FAQ, <https://csrc.nist.gov/projects/post-quantum-cryptography/faqs>.
On AES it says that Grover's algorithm is likely to give little or no practical advantage, under
the assumption that no new weakness is found in AES.

## Hybrid key exchange in TLS and SSH

- **TLS 1.3:** RFC 10024 (August 2026), "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement
  Mechanisms for TLS 1.3", <https://www.rfc-editor.org/rfc/rfc10024.txt>. It defines
  `X25519MLKEM768` (code point 4588, `0x11EC`), `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
  Before August 2026 this was the Internet-Draft `draft-ietf-tls-ecdhe-mlkem`; older tools and
  articles use that name.
- **SSH:** OpenSSH's own page, <https://www.openssh.org/pq.html>. Post-quantum key agreement has
  been offered by default since release 9.0 (April 2022). `mlkem768x25519-sha256` was added in
  9.9 and became the default in 10.0 (April 2025). Release 10.1 warns when a connection does not
  use a post-quantum key exchange.

## US national security systems (CNSA 2.0)

The NSA's Commercial National Security Algorithm Suite 2.0 consists of ML-KEM-1024, ML-DSA-87,
SHA-384, SHA-512, AES-256, LMS and XMSS. Source: the Internet-Draft
`draft-becker-cnsa2-tls-profile-06` (30 October 2026), written by NSA staff,
<https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/>. That profile uses ML-KEM-1024
alone for TLS key establishment, not a hybrid.

**Not verified:** the NSA's own CNSA 2.0 advisory and FAQ, and its transition dates. The NSA site
refused automated reading on 4 December 2026. Do not quote CNSA 2.0 dates from this skill; open
the NSA documents.

## Retired classical cryptography

| Item | What the source says | Source |
| --- | --- | --- |
| TLS 1.0 and 1.1 | Must not be used | RFC 8996 (March 2021) |
| MD5 and SHA-1 in TLS 1.2 signatures | Must not be used | RFC 9155 (December 2021) |
| MD5 | Not acceptable where collision resistance is needed; must not be used for digital signatures | RFC 6151 |
| SHA-1 | NIST: phase out by 31 December 2030 | NIST news release, 15 December 2022 |
| RSA below 2048 bits | Disallowed for signature generation | NIST SP 800-131A revision 2, table 2 |

SP 800-131A revision 2 dates from 2019. A newer revision may exist: check before you cite a
detail from it.

## Sizes of classical values

| Value | Size | Source |
| --- | --- | --- |
| ECDSA P-256 signature in a JWT (`ES256`) | 64 bytes | RFC 7518, section 3.4 |
| Ed25519 signature | 64 bytes | RFC 8032 |
| X25519 public value | 32 bytes | RFC 7748 |

## Events of December 2026, for context only

The audit does not depend on these. They explain why many readers arrive in December 2026.

- **2 December 2026, joint statement** of the US Office of the National Cyber Director, the NSA
  and CISA: <https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>.
  It says that American companies that build frontier models (the statement calls the field
  "Super Intelligence (SI)") disclosed discoveries that affect the security of "some
  cryptography currently in use", and that the current assessment is no immediate and widespread
  threat. It names no algorithm and no product.
- **2 December 2026, NSA press release** advising owners of national security systems to
  accelerate the move to post-quantum cryptography and to prioritise CNSA 2.0. Read through a
  search index's copy of the nsa.gov page, because the page refused automated reading.
- **Joint company statement** published on anthropic.com
  (<https://www.anthropic.com/news/joint-statement-post-quantum-cryptography>): nine companies
  support the US government guidance to move to the NIST post-quantum standards.

Nothing in these statements changes which algorithms the standards above approve. If a later
statement names a specific weakness, it overrides this file: check for one.

## Cryptographic bill of materials

A cryptographic bill of materials (CBOM) is a machine-readable inventory of algorithms, keys and
certificates. CycloneDX describes its CBOM capability at
<https://cyclonedx.org/capabilities/cbom/>. This skill's inventory table holds the same kind of
information in a readable form. The CycloneDX schema itself was not opened for this skill, so the
skill does not claim that its output is a valid CycloneDX file.
