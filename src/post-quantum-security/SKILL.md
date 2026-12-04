---
name: post-quantum-security
description: Read-only audit of a codebase for quantum-vulnerable cryptography and post-quantum readiness. Finds every use of cryptography (TLS and SSH settings, JWT and token signing, passkeys, webhooks, code and update signing, KMS and envelope encryption, password hashing, hardcoded keys), puts each finding in one of five urgency tiers with file and line evidence, checks where larger post-quantum keys and signatures will not fit, and writes a phased remediation and migration plan with vendor questions. Use when the user asks whether a project is ready for quantum computers, mentions post-quantum cryptography, PQC, "harvest now, decrypt later", crypto-agility, a cryptographic inventory or CBOM, ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768, FIPS 203, FIPS 204, FIPS 205 or CNSA 2.0, or asks which encryption, signing or key management a repository uses and what to change. "Crypto" here means cryptography, not cryptocurrency.
---

# Post-Quantum Security

Audit one repository for cryptography that a large quantum computer could break, and for the
things that would make a later algorithm change slow or risky. The result is one report: an
inventory with evidence, a tier for each finding, and a remediation plan in phases.

The skill reads. It does not change the audited project.

## Rules that hold for the whole audit

1. **Read-only, and secret files stay closed.** Do not edit, format, commit, deploy or run
   migrations in the audited project. Do not start its services. Write only the report, and only
   where step 6 says. Do not open `.env` files, private-key files, keystores or wallet files:
   take from the file listing that they exist and whether version control tracks them, and
   never print a secret value. A template such as `.env.example` holds placeholders and may be
   read; a real value in one is a tier 0 finding, reported with the value masked.
2. **Evidence or it is not a finding.** Each finding names a file and a line that you opened and
   read. A pattern hit from the scanner is a lead, not a finding. One exception: a secret file
   that should not be in the repository is a finding by its path alone, with no line, because
   rule 1 keeps it closed.
3. **Nothing invented.** When a tier or an inventory area has no findings, write "None found in
   this repository". Do not fill it.
4. **Three kinds of statement, kept apart.** *Seen in the repository* (file and line), *inferred*
   (say from what), and *unknown* (lives outside the repository: cloud console, CDN, identity
   provider, key-management service, load balancer). Never present the second or third as the
   first.
5. **No overclaiming.** Do not describe any system, library or plan as "quantum-safe" or
   "quantum-proof", and do not use those two terms in the report at all. Nobody can prove that
   property. Use the tier names, and say "no known quantum exposure" where that is what you found.
6. **Standard algorithms through maintained libraries only.** Never propose home-made
   cryptography, a private variant of a standard, or a hand-written implementation of ML-KEM,
   ML-DSA or SLH-DSA.
7. **Do not break existing clients.** Recommend that new key-exchange groups and algorithms are
   enabled and preferred, with fallback, before anything is made mandatory. A change that locks
   out current users needs its own decision by the owner.
8. **Never weaken what works.** Do not recommend removing phishing-resistant sign-in (passkeys,
   hardware keys), lowering a TLS version, or replacing a sound algorithm with a weaker one to
   make a migration easier.
9. **Check current documentation before you name a version or a setting.** Library support for
   post-quantum algorithms changes every few months. Look up the library's or vendor's own
   documentation during the audit. If you could not check, write "not verified" next to the
   recommendation. If you saw only a search summary of the page, write "read as a summary
   only".
10. **Facts carry their date.** The numbers and standards in `references/` were read from primary
    sources on the date in `references/standards-and-sources.md`. If that date is more than six
    months old, check the listed sources for newer versions first and say in the report what
    changed.

## Workflow

### 1. Scope

Confirm which repository and which folders are in scope. Ask one question only if it is unclear.
Find out, from the README, the data model and the configuration, what data the system holds and
how long it must stay secret or trusted. That lifetime decides urgency (see
`references/risk-tiers.md`, "The lifetime question"). If the repository does not say, record it as
unknown and classify with the cautious assumption.

### 2. Sweep

Run the scanner from the skill folder. It only reads files and prints candidates:

```bash
python3 scripts/scan.py /path/to/repository --out /path/to/candidates.json
```

The `--out` file must be new and outside the audited repository. The scanner finds lines that
mention algorithms, cryptographic APIs, TLS and SSH settings, key material, and storage fields
that may be too small. For each one it gives the file, the line number and the names of the
patterns that matched, never the text of the line. It lists secret files by path and does not
open them. It cannot judge anything. If Python is not
available, do the same sweep with the search patterns in `references/inventory.md`.

### 3. Inventory

Read `references/inventory.md`. Go through its four areas and open every candidate in context
(for a large result, use its triage rule):

- **Connections**: every hop that carries data.
- **Identity and signatures**: tokens, sign-in, webhooks, signed releases.
- **Stored data and keys**: encryption at rest, key management, secrets in code.
- **Retired cryptography**: algorithms and protocol versions that are weak today.

Also read what the scanner cannot see in a single line: dependency manifests and lockfiles,
infrastructure-as-code, container files, CI/CD pipelines and deployment configuration. For each
real use of cryptography, write one inventory row. Rows with no quantum exposure are part of the
inventory too.

### 4. Classify

Read `references/risk-tiers.md` and give every row exactly one tier. A row whose setting lives
outside the repository gets none and goes under unknowns:

| Tier | Name | Short meaning |
| --- | --- | --- |
| 0 | Broken today | Weak without any quantum computer. Fix first. |
| 1 | Exposed to record-now, decrypt-later | Long-lived secrets or long-lived trust that rest on RSA, elliptic curves or Diffie-Hellman. |
| 2 | Blocks migration | Works today, but makes the algorithm change slow or impossible. |
| 3 | Track and prepare | Short-lived signatures and sign-in flows that follow browser, CA and vendor rollouts. |
| 4 | No known quantum exposure | Symmetric encryption, hashing and password hashing, once the key path is checked. |

When one line fits two tiers, give it the more urgent tier (the lower number) and name the other
in the notes. Then run the size check in `references/size-limits.md` on every place that stores or
carries a key, a signature or a certificate.

### 5. Plan

Read `references/remediation.md` and `references/vendor-questions.md`. Write the plan in three
phases: repair what is weak today and switch on hybrid key exchange where both ends support it;
remove the blockers and plan the long-lived signing keys and the stored data; then the questions
for each outside vendor that the repository shows is in use. Every finding in tiers 0 to 3 gets
at least one concrete step. Every step says what to change, where, and what must be checked in
current documentation first.

### 6. Report

Write the report in the format of `references/report-format.md`. Default location: a new file
named `post-quantum-security-report-YYYY-MM-DD.md` in a folder the user names, or shown in the
conversation if they name none. Do not write it into the audited repository unless the user asks.
Then give the user the summary in plain language: what was found, what is urgent, what is unknown.

Before you hand over, check the report against rules 2 to 5: each finding has a file and line
that exists (a secret file has its path alone), empty tiers say so, unknowns are listed, and the two forbidden terms do not appear.

## Reference files

| File | Read it when |
| --- | --- |
| `references/inventory.md` | Step 3: what to look for in each area, with search patterns |
| `references/risk-tiers.md` | Step 4: tier definitions, the lifetime question, tie-breaks |
| `references/size-limits.md` | Step 4: byte sizes of classical and post-quantum keys and signatures |
| `references/remediation.md` | Step 5: the three phases, stored data at scale, signing roots, hybrid or pure |
| `references/vendor-questions.md` | Step 5: questions for cloud, CDN, key management, database and identity vendors |
| `references/report-format.md` | Step 6: the report layout |
| `references/standards-and-sources.md` | Any time you state a standard, a date or a number |
