# Post-Quantum Security

A public Claude Code skill, `post-quantum-security`: a read-only audit of a repository for
quantum-vulnerable cryptography, with urgency tiers, a size check and a remediation plan.

## Commands

- Sanity check: `bash .github/scripts/check-standard.sh`
- All tests: `python3 tests/run_all.py` (no network, no model, a few seconds)
- Scanner by hand: `python3 src/post-quantum-security/scripts/scan.py tests/fixtures/vulnerable-demo-app`
- Grade a report of the demo app: `python3 tests/grade_report.py REPORT.md`
- Originality check, owner's machine only: set `PQ_PRIVATE_SOURCE` to the private source notes, then run the tests.

## Project conventions

- **Layout.** The skill is `src/post-quantum-security/` (`SKILL.md` at its root). Only that folder is
  installed as the skill. The demo app is a test fixture in `tests/fixtures/vulnerable-demo-app/`;
  its answer key is `tests/expected/demo-app.json` and must stay outside the fixture folder.
- **Every fact has a source.** A number, date or algorithm claim goes into the skill only with a
  primary source in `references/standards-and-sources.md`, read on the date that file states.
  What was not opened is marked "not verified" or left out.
- **No promise of safety.** Never describe anything as "quantum-safe" or "quantum-proof". The
  skill forbids both terms in its reports, and `tests/run_all.py` checks the repository's wording.
- **Own words.** The skill is written from primary sources. No text, layout or image from any
  third-party prompt goes into this repository, and no third-party author is named.
- **Nothing private.** Reports of real projects stay in the gitignored `outputs/`. Public examples
  come from the demo app only.
- **The demo app is deliberately weak.** Do not "fix" the fixture, and do not add comments that
  give its planted problems away: a test run must find them unaided.
- **Who writes text.** README.md: the readme-generator skill, then simple-english. Any other text
  written to be read (the explainer) is written by GPT from a brief. Skill files are not copy.

<!-- buildexlabs-standard:start (copy of src/agents-block.md in BuildexLabsAI/.github; edit it there, not here) -->
## BuildexLabsAI repository standard

Every repository in the BuildexLabsAI organization follows these rules. The full version, with
the reasons, is CONTRIBUTING.md in the BuildexLabsAI/.github repository.

- **Layout.** The top level holds README.md, AGENTS.md, CLAUDE.md, DECISIONS.md, .gitignore,
  src/, tests/, docs/, scripts/, tool config files, and folders a tool requires at the root
  (such as public/ or supabase/). All code lives in src/. Inside src/ the framework's own
  convention wins: src/app/ for Next.js, src/<package>/ for Python.
- **Names.** Lowercase kebab-case (`athlete-model.md`) for the repository, the top level and
  everything in docs/. Everywhere: no spaces, no non-ASCII characters, and no two names that
  differ only by letter case. Inside src/, tests/ and scripts/, follow the language's own
  convention (`snake_case.py`, `Button.tsx`).
- **Never commit** secrets (.env files, keys, tokens). Media, documents and large files may go
  into git; GitHub itself refuses any file over 100 MiB. Small assets the app ships (icons,
  fonts, wasm) belong in src/ or public/.
- **Exceptions** go in `.github/standard-exceptions`, one path per line with its reason:
  `prisma  # Prisma reads its schema from a folder at the root`.
- **Branches.** Never commit to main directly. Name branches `feat/…`, `fix/…`, `docs/…`,
  `chore/…`, `refactor/…` or `test/…`. Agent tools' own prefixes (`claude/…`, `codex/…`) are
  accepted.
- **Commits and pull request titles** follow Conventional Commits:
  `feat(api): add athlete height endpoint`. Pull requests are squash-merged, so the title
  becomes the commit on main.
- **Decisions** that the code and git log cannot show go in DECISIONS.md, one dated line each.
- **README.md** is written with the readme-generator skill: its sections for the project type,
  plus the template's Run it locally, Deploy, Media and large files, First-time setup and Owner.
  Then the simple-english skill makes one Simplified Technical English (STE) pass over all prose,
  in its default mode. Run every command before it goes in and keep only the ones that work.
  Codex reviews it at high reasoning effort before it reaches main.
- **Check before you push:** `bash .github/scripts/check-standard.sh`. CI runs the same check
  on every pull request.
<!-- buildexlabs-standard:end -->
