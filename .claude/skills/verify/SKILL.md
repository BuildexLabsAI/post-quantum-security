---
name: verify
description: Run before every commit in this repository and before anything from it is shown to Esko (the README, the explainer picture, a sample report). Says which checks to run for which kind of change, what counts as a pass, and what to do when a check fails.
---

# Verify: post-quantum-intelligence

Run every command from the repository root.

## Which part for which change

| Change | Run |
| --- | --- |
| Documents only (README, docs/, DECISIONS.md) | Part A, then Part C if Esko will see it |
| Tests or the answer key only | Part A and Part B |
| A small fix in the skill (one reference file, one pattern) | Part A and Part B |
| More of the skill, the scanner or the demo app | Part A and Part B, then a fresh skill run on the demo app (Part D) |
| Anything a reader sees on GitHub | Part A, Part B and Part C |

## Part A: the org standard (2 seconds)

```bash
bash .github/scripts/check-standard.sh
```

Pass: the last line is `check-standard: OK` with 0 errors.

## Part B: the repository's own checks (a few seconds, no network)

```bash
python3 tests/run_all.py
```

Pass: every line starts with `ok` (or `skip` for the originality check when
`PQ_PRIVATE_SOURCE` is not set) and the last line reports no failed check. On Esko's Mac, set
`PQ_PRIVATE_SOURCE` to the private source notes so the originality check runs too.

## Part C: before Esko sees it

Look at the thing itself, not at its source:

- README: open it rendered on GitHub (the branch page), in the light and the dark theme. Check
  that both theme versions of the picture load, that tables are not cut, and that every command
  in it was run and still works.
- Explainer picture: open both files in `docs/images/` and read every label.
- Sample report: read `docs/examples/demo-app-report.md` from top to bottom, then run
  `python3 tests/run_all.py` and confirm the `sample-run` line is `ok`.

## Part D: a fresh skill run (uses a subagent)

Give a fresh subagent only this: the path of `src/post-quantum-security/SKILL.md` to follow, the
path of `tests/fixtures/vulnerable-demo-app` to audit, and a path outside the fixture for the
report. Never show it `tests/expected/`. Then grade what it wrote; the pass rule is in
`tests/expected/demo-app.json` and is never changed after a run.

## Log

After each run, add one line to `outputs/verify-log.txt` (git ignores it): the time, which
parts ran, and PASS or FAIL.

## When a check fails

Find the cause, fix it, and run the check again. Never skip a check, weaken a pattern or edit
the answer key to get a pass. After three failed fix rounds on the same check, stop and report
what was tried.
