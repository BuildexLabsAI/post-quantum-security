# Decisions

Choices that neither the code nor the git log shows, newest first. One line each:
`YYYY-MM-DD: the decision, and why.`

2026-12-18: The demo app has its own osv-scanner.toml that skips its PyPI packages: nothing installs them, and the sample report and the saved runs describe these exact versions, so an upgrade would change the test. osv-scanner reads its settings only from the lockfile's own folder, so the file has to sit inside the fixture.
2026-12-05: The repository, the product and the skill share one name, post-quantum-security: the owner wanted one name and one repository to share and to update, so nothing can be mixed up.
2026-12-04: The published sample report is run 3, made with the final skill after the fixes from the first runs, one private real-project audit and two outside reviews; runs 1 and 2 stay in tests/runs/ as the record of the earlier attempts.
2026-12-04: The scanner gives the place and the pattern names of a candidate and never the text of the line, and it does not open secret files: the real-project audit found private keys in its candidates file, and an outside review showed that no masking rule catches every secret.
2026-12-04: The grader says in its output that it checks places, tiers and plan steps and not the wording of a finding: a program cannot judge that, so a PASS still needs a reader.
2026-12-04: Plain hash mentions have their own scanner category, so the storage count stays readable on a large repository.
2026-12-04: The skill is written fresh from primary sources (NIST, IETF, CISA, NSA-authored drafts), not adapted from any existing prompt: the owner wanted our own structure and wording.
2026-12-04: Five tiers numbered 0 to 4, where the lower number is more urgent, with one tie-break (take the lower number), so two auditors give the same line the same tier.
2026-12-04: The report gives no readiness score and never uses "quantum-safe" or "quantum-proof": nobody can prove that property, and a number would imply a scale that does not exist.
2026-12-04: The skill ships a deterministic scanner (standard-library Python) for the sweep, so recall does not depend on the model; the scanner only lists candidates and never decides.
2026-12-04: The inventory is a readable table, not a CycloneDX CBOM file: the CycloneDX schema was not opened, so conformance is not claimed.
2026-12-04: The demo app lives in tests/fixtures/, not in a top-level examples/ folder, because the org standard allows only src, tests, docs and scripts at the root.
2026-12-04: CNSA 2.0 transition dates are left out: the NSA site refused automated reading, so only the algorithm list (from the NSA-authored IETF draft) is stated.
