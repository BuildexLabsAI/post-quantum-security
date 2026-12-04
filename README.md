# Post-Quantum Security

A Claude Code skill, `post-quantum-security`, that audits a repository for cryptography that a large quantum computer can break, and writes a fix plan in phases.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/locks-dark.svg">
  <img alt="Two boxes show key-pair locks that break and single-key locks that hold, unless their key travels through a key-pair lock." src="docs/images/locks-light.svg" width="840">
</picture>

Encryption has two kinds of locks. A quantum computer is a threat to only one kind. [The explainer](docs/explainer.md) gives the idea in plain language, for a reader who is not a developer.

## What is at risk, and what the audit proposes

The audit finds each of these items in your code, with the file and the line. Then it proposes the fix. It does not change the code.

| What your app uses | Why it is at risk | What the audit proposes |
|---|---|---|
| The key exchange of TLS, SSH and VPN connections (`X25519`, `P-256`, Diffie-Hellman, RSA key transport) | A person can record the traffic today and decrypt it when a large quantum computer exists. | Enable the hybrid group `X25519MLKEM768` and prefer it. Keep the classical groups as a fallback. |
| Stored data with a key that RSA or an elliptic curve protects (envelope encryption, PGP, JWE) | A copy of the data stays readable for a person who breaks that key later. | Wrap the data keys again with ML-KEM or a hybrid. Add a version to each record. |
| Long-lived signing keys (update, firmware and code-signing roots, a private certificate authority) | A forged signature installs software on each device that trusts the key. | Add a second signature with ML-DSA or SLH-DSA while the old key is trusted. |
| Short-lived signatures (a JWT with `RS256` or `ES256`, passkeys, public web certificates) | An attack is possible only while the key is valid. | Keep them. Follow the rollouts of browsers, certificate authorities and vendors. |
| Fixed sizes and fixed keys (a `VARCHAR(255)` column for a key, one pinned certificate, one hardcoded algorithm) | Post-quantum keys and signatures are larger. A fixed place makes the change a rewrite. | Make the fields wider. Add a key identifier and a backup pin. |
| Old cryptography (`MD5`, `SHA-1`, TLS 1.0 and 1.1, keys in the source code) | It is weak today, without a quantum computer. | Repair it first. |
| Symmetric encryption and hashing (`AES-256-GCM`, `HMAC-SHA256`, `Argon2`, `bcrypt`) | No quantum break is known today. | No change, if the key does not travel through RSA or an elliptic curve. |

The rows are the five tiers of the audit, from the most urgent work to no change. ML-KEM, ML-DSA and SLH-DSA are the NIST post-quantum standards FIPS 203, 204 and 205. RFC 10024 defines the hybrid group `X25519MLKEM768`.

## See it in action

The demo app is an invented patient portal in `tests/fixtures/vulnerable-demo-app/`. It has 19 files, with 10 planted problems and 6 correct uses of cryptography. The answer key and the pass rule are in `tests/expected/demo-app.json`. Both existed before the first run.

Three new agents, each with the skill, audited a copy of the demo app on 4 December 2026. All three used the model `claude-fable-5-2`. They ran one after the other, with fixes to the skill between the runs. No agent saw the answer key. Each run found all 10 planted problems at the correct file and line. Each run put each problem in the tier of the answer key and gave it a step in the plan. No run reported a finding at a place that does not exist, or on a correct use.

The report of run 3, made with the final skill, is the sample: [docs/examples/demo-app-report.md](docs/examples/demo-app-report.md). Its summary table:

| Tier | Meaning | Findings |
| --- | --- | --- |
| 0 | Broken today | 3 |
| 1 | Exposed to record-now, decrypt-later | 3 |
| 2 | Blocks migration | 5 |
| 3 | Track and prepare | 1 |
| 4 | No known quantum exposure | 5 rows |

Two rows of its findings:

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-01 | `deploy/nginx.conf:11` | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;` The proxy accepts TLS 1.0 and 1.1. | RFC 8996 says TLS 1.0 and 1.1 must not be used. A client can be pushed down to them, and hybrid key exchange exists for TLS 1.3 only. | Step 1.1 |
| PQ-09 | `db/schema.sql:25` | `device_public_key  VARCHAR(255) NOT NULL,` Current limit: 255 characters. | Size needed for an `ML-DSA-65` public key: 1,952 bytes raw, 2,603 characters in base64url, 3,904 in hex. Even an `ML-DSA-44` key (1,312 bytes raw) does not fit. | Step 2.4 |

The grader checks the place, the tier and the plan step of each finding. It does not judge the text of a finding, so the agent that ran the test also read each report in full. The reports, the scores and the prompts of all runs are in `tests/runs/2026-12-04/`. The versions and settings of libraries in the sample come from the lookups that the agent made on that day. To grade the sample again, run this command from the repository folder:

```bash
python3 tests/grade_report.py docs/examples/demo-app-report.md
```

## Install

```bash
git clone https://github.com/BuildexLabsAI/post-quantum-security.git
mkdir -p ~/.claude/skills
ln -s "$PWD/post-quantum-security/src/post-quantum-security" ~/.claude/skills/post-quantum-security
```

Then start a new Claude Code session. A `git pull` in the clone updates the skill.

## Usage

Open the project in Claude Code and ask in your own words:

```
Is this project ready for quantum computers? Run a post-quantum security audit.
```

```
Which encryption, signing and key management does this repository use, and what must change?
```

If the scope is not clear, the skill asks one question. Then it writes one report: `post-quantum-security-report-YYYY-MM-DD.md`, in a folder that you name. If you name no folder, the skill shows the report in the conversation. It does not write into the audited repository unless you ask.

"Crypto" in this skill is cryptography, not cryptocurrency. Each app with a login, an encrypted connection or a database is in scope.

You can also run the scanner of the skill without Claude. It only reads files. For each candidate line, it prints the file, the line number and the names of the patterns that matched. It never prints the text of a line, and it does not open secret files such as `.env`. The `--out` file must be new and outside the scanned folder.

```bash
python3 ~/.claude/skills/post-quantum-security/scripts/scan.py /path/to/repository --out candidates.json
```

## What it does

```mermaid
flowchart TD
    A[1 Scope: repository, data, lifetimes] --> B[2 Sweep: scripts/scan.py]
    B -- candidate lines --> C[3 Inventory: four areas]
    C -- one row for each use --> D[4 Classify: five tiers and the size check]
    D -- findings with file and line --> E[5 Plan: three phases and vendor questions]
    E --> F[6 Report: one Markdown file]
```

- Finds how long the data must stay secret and how long each signature must stay trusted. These lifetimes set the urgency.
- Runs a scanner that lists the places of candidate lines: algorithms, TLS and SSH settings, tokens, wallet signatures, pins, key material and size-limited fields.
- Opens each candidate in context and makes an inventory in four areas: connections, identity and signatures, stored data and keys, and retired cryptography.
- Gives each inventory row one of five tiers:

| Tier | Name | Short meaning |
| --- | --- | --- |
| 0 | Broken today | Weak without a quantum computer. Fix first. |
| 1 | Exposed to record-now, decrypt-later | Long-lived secrets or long-lived trust on RSA, elliptic curves or Diffie-Hellman. |
| 2 | Blocks migration | Works today, but makes the algorithm change slow or impossible. |
| 3 | Track and prepare | Short-lived signatures and sign-in flows that follow browser, CA and vendor rollouts. |
| 4 | No known quantum exposure | Symmetric encryption, hashing and password hashing, after a check of the key path. |

- Does a size check on each place that stores or carries a key, a signature or a certificate. Post-quantum keys and signatures are larger.
- Writes a plan in three phases. Phase 1 repairs what is weak today and enables hybrid key exchange where both ends support it. Phase 2 removes the blockers and plans the long-lived keys and the stored data. Phase 3 lists questions for each vendor that the repository uses.
- Separates three kinds of statement in the report: seen in the repository, inferred, and unknown.

## What it does not do

- It does not change the audited project. It does not run, deploy or start the project.
- It does not open `.env` files, private-key files, keystores or wallet files. It never prints a secret value.
- It makes no promise. The report never uses the terms "quantum-safe" or "quantum-proof", because nobody can prove that property.
- It gives no score, grade or percentage. No accepted scale exists.
- It cannot see settings that are outside the repository: a cloud console, a CDN, an identity provider, a key-management service. It lists them as unknowns, each with a question for the owner.
- It is not a penetration test and not a general security review.
- It does not write cryptographic code and never proposes home-made cryptography.

## Sources, and what the skill gives you

The authors wrote the skill from primary sources. They read the sources on 4 December 2026:

- NIST FIPS 203, 204 and 205: the three post-quantum standards (ML-KEM, ML-DSA, SLH-DSA).
- NIST IR 8547: the transition report with the end dates for RSA and elliptic-curve algorithms.
- RFC 10024: hybrid key agreement for TLS 1.3 (`X25519MLKEM768`).
- The post-quantum page of OpenSSH.
- An Internet-Draft by NSA staff, for the algorithm list of CNSA 2.0.
- The joint statement of 2 December 2026 on the CISA website.

`src/post-quantum-security/references/standards-and-sources.md` gives the source of each number, date and algorithm name. It also names the sources that the authors did not open. For example, the authors did not open the NSA documents with the CNSA 2.0 dates. Thus the skill gives no CNSA 2.0 date.

The skill gives each audit these things:

- **A fixed scale.** Each audit uses the same five tiers and the same tie-break rules, so you can compare two audits.
- **Facts with a source and a date.** Each number, date and algorithm name in the skill has a primary source and the date when the authors read it.
- **A scanner.** A program lists the places of the candidate lines, so the sweep is the same on each run. The tests make sure that the scanner flags all 10 planted lines and prints no text from the files.
- **Rules for an honest report.** Each finding has a file and a line. The report separates what the agent saw, what it inferred and what is unknown.
- **A plan that names each finding.** Each finding in tiers 0 to 3 has a step. Each step says what to look up in current documentation first.

## Requirements

- Claude Code.
- Python 3.9 or later for the scanner and the tests. Both use only the standard library. The authors ran both with Python 3.9, 3.12 and 3.13. If Python is not available, the skill does the sweep with its search patterns.
- Web access is optional. The skill uses it to look up current library and vendor documentation. Without web access, the report marks those items "not verified".

## Run it locally

The tests use the demo app and do not use the network or a model:

```bash
cd post-quantum-security
bash .github/scripts/check-standard.sh
python3 tests/run_all.py
```

`run_all.py` takes about one second. It skips one check, the originality check, which runs only on the machine of the owner. The last line must be `7 of 7 checks passed`.

## Deploy

There is no server. To install the skill, link `src/post-quantum-security/` to `~/.claude/skills/post-quantum-security` (see Install).

## Media and large files

The two pictures of the explainer are in `docs/images/`: one for the light theme and one for the dark theme. There are no large files.

## First-time setup

Once per clone, activate the check that runs before each commit:

```bash
git config core.hooksPath .github/hooks
```

## License

MIT. See [LICENSE](LICENSE).

## Owner

@eskokoivula
