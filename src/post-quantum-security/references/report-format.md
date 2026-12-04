# Report format

One Markdown file. Keep the section order: a reader who has seen one report can find things in
the next. Write for two readers at once: the summary for an owner who is not a cryptographer,
the tables for the developer who will do the work.

File name: `post-quantum-security-report-YYYY-MM-DD.md`.

## Rules for the whole report

- Each finding has an ID (`PQ-01`, `PQ-02`, in tier order), a file path and a line number. A
  secret file that was not opened is cited by its path alone.
- Every inventory row in tiers 0 to 3 is a finding with its own ID, or its Notes column names
  the finding that covers it. Several rows with one cause and one fix may share a finding.
- Quote the evidence line, shortened if long, so the reader can check without opening the file.
  **Never print a secret value.** For a hardcoded key or password, quote the variable name and
  mask the value.
- Empty sections stay in, with the words "None found in this repository."
- Mark every statement that is not read from a file as *inferred* (and from what) or *unknown*.
- Do not use the terms "quantum-safe" or "quantum-proof". Do not write a score, a grade or a
  percentage of readiness: there is no accepted scale, and a number would suggest one.
- Paths are relative to the repository root.
- A size check that passes is not a finding. Write its result in the Notes column of the
  inventory row.
- A plan step may settle an unknown and close no finding. Write "(settles the unknown: <item>)"
  where other steps write "(closes PQ-nn)".
- A row with no tier (see `risk-tiers.md`, tie-break 3) has "none" in the Tier column.

## Layout

```markdown
# Post-quantum security report: <project name>

- Date: YYYY-MM-DD
- Scope: <repository, commit or branch, folders included and excluded>
- Method: read-only audit with the post-quantum-security skill; no code was changed or run
- Facts in this report were checked against the sources listed at the end

## 1. Summary

Five to ten sentences in plain language:
what the system is and what data it holds; how many findings in each tier;
the two or three things to do first and why; what could not be seen from the repository.

| Tier | Meaning | Findings |
| --- | --- | --- |
| 0 | Broken today | n |
| 1 | Exposed to record-now, decrypt-later | n |
| 2 | Blocks migration | n |
| 3 | Track and prepare | n |
| 4 | No known quantum exposure | n rows |

## 2. Data and trust lifetimes

What the system protects and for how long, with where that was read.
One line per kind of data or signature. "Unknown" where the repository does not say.

## 3. Findings

### Tier 0: Broken today

| ID | Location | What is there | Why it matters | Fix (plan step) |
| --- | --- | --- | --- | --- |
| PQ-01 | `path/file.py:42` | `hashlib.md5(password)` stores password hashes | MD5 is fast and broken; hashes can be cracked offline | Step 1.1 |

### Tier 1: Exposed to record-now, decrypt-later
(same table)

### Tier 2: Blocks migration
(same table; size findings state the current limit and the size needed)

### Tier 3: Track and prepare
(same table)

## 4. Cryptographic inventory

Every use found, including those with no exposure. This is the bill of materials.

| Component | Location | Algorithm or library | Protects | Key source | Tier | Notes |
| --- | --- | --- | --- | --- | --- | --- |

## 5. Unknowns

What the repository cannot show, and the question that would settle each item.

| Item | Why it is unknown | Who can answer | Question |
| --- | --- | --- | --- |

## 6. Remediation plan

### Phase 1: Repair, then switch on hybrid key exchange
1.1 <step> (closes PQ-01). Where: `path`. Check first: <documentation to confirm, or "none">.

### Phase 2: Remove the blockers, plan the roots and the stored data
2.1 ...

### Phase 3: Vendors and the wider ecosystem

| Vendor or service | Evidence in the repository | Questions | Answer |
| --- | --- | --- | --- |

### Order of work

| # | Step | Closes | Effort | Can break clients? |
| --- | --- | --- | --- | --- |

## 7. Limits of this audit

What was not examined (running infrastructure, vendor settings, binaries, excluded folders),
which recommendations were not verified against current documentation,
and the date of the facts used. State that the report describes exposure that is known today
and does not certify the system against future attacks.

## 8. Sources

The standards and documents the findings rely on, with links.
```

## The summary for the conversation

After writing the file, tell the user in a few plain sentences:

1. How many findings, by tier.
2. The first things to fix, in order.
3. What the repository could not show.
4. Where the report is.

No jargon without a short explanation. No reassurance that the audit did not earn.
