#!/usr/bin/env python3
"""Run every check of this repository. No network, no model, a few seconds.

    python3 tests/run_all.py

Checks:
  1. scanner     the scanner flags every planted line of the demo app, does not print the
                 secret, and leaves the demo app unchanged
  2. scan-safety the scanner prints no line text, opens no secret file, writes nothing into
                 the scanned folder, skips a linked git worktree, and flags wallet-signature
                 and SSH host-key lines
  3. coverage    every topic in tests/coverage_terms.txt appears in the skill
  4. wording     the two forbidden terms appear only where the skill forbids them
  5. skill-file  SKILL.md has valid frontmatter and every reference it names exists
  6. sample-run  the saved skill run on the demo app still meets the pass rule
  7. grader      the grader fails a report with a reused ID, a missing row, a wrong tier, a
                 plan that is only a list of IDs, or a range over a correct use, and
                 passes a correct report with one more table column
  8. originality no long run of words is shared with the private source notes
                 (runs only where PQ_PRIVATE_SOURCE points at them; skipped elsewhere)
"""

from __future__ import annotations

import builtins
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SKILL = os.path.join(ROOT, "src", "post-quantum-security")
FIXTURE = os.path.join(HERE, "fixtures", "vulnerable-demo-app")
KEY = os.path.join(HERE, "expected", "demo-app.json")
SAMPLE_REPORT = os.path.join(ROOT, "docs", "examples", "demo-app-report.md")

results: list[tuple[str, str, str]] = []


def record(name: str, ok: bool | None, detail: str) -> None:
    state = "skip" if ok is None else ("ok" if ok else "FAIL")
    results.append((name, state, detail))


def tree_hash(folder: str) -> str:
    digest = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(folder):
        dirnames.sort()
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            digest.update(os.path.relpath(path, folder).encode())
            with open(path, "rb") as handle:
                digest.update(handle.read())
    return digest.hexdigest()


def read_text_files(folder: str, suffixes: tuple[str, ...]) -> dict[str, str]:
    out = {}
    for dirpath, _dirs, filenames in os.walk(folder):
        for name in sorted(filenames):
            if name.endswith(suffixes):
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8") as handle:
                    out[os.path.relpath(path, ROOT)] = handle.read()
    return out


def check_scanner() -> None:
    before = tree_hash(FIXTURE)
    run = subprocess.run(
        [sys.executable, os.path.join(SKILL, "scripts", "scan.py"), FIXTURE],
        capture_output=True, text=True, check=False,
    )
    after = tree_hash(FIXTURE)
    if run.returncode != 0:
        record("scanner", False, f"exit code {run.returncode}: {run.stderr.strip()[:200]}")
        return
    hit_lines = set()
    for line in run.stdout.splitlines():
        match = re.match(r"^(\S+):(\d+)\s", line)
        if match:
            hit_lines.add((match.group(1), int(match.group(2))))
    with open(KEY, encoding="utf-8") as handle:
        key = json.load(handle)
    missed = [
        item["id"]
        for item in key["planted"]
        if not any((item["file"], n) in hit_lines for n in item["lines"])
    ]
    leaked = "tidewater-portal-session-key" in run.stdout
    ok = not missed and not leaked and before == after
    detail = f"{len(key['planted']) - len(missed)} of {len(key['planted'])} planted lines flagged"
    if missed:
        detail += f"; missed {', '.join(missed)}"
    if leaked:
        detail += "; the secret value was printed"
    if before != after:
        detail += "; the fixture changed during the scan"
    record("scanner", ok, detail)


def check_scanner_safety() -> None:
    """The scanner never prints line text, never opens a secret file, never writes into the
    scanned folder, and skips linked worktrees."""
    scan = [sys.executable, os.path.join(SKILL, "scripts", "scan.py")]
    # A private SSH key by its name. (A dotenv file is the commoner case, but some sandboxes
    # refuse to create one, and this test must run everywhere.)
    secret_name = "id_ed25519"
    template_name = ".env" + ".example"
    hex_key = "ab12cd34" * 8
    quoted = "Zm9vYmFyYmF6cXV4" * 3
    short_secret = "abc123secret"
    file_secret = "zq81x-filevalue-93517"
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as out_dir:
        with open(os.path.join(tmp, "deploy.ts"), "w", encoding="utf-8") as handle:
            handle.write(f"const privateKeyToUse = wallet(0x{hex_key});\n")
            handle.write(f'const signer = loadPrivateKey("{quoted}");\n')
            handle.write("await recoverMessageAddress({ message, signature });\n")
            handle.write("ssh-keyscan -H host >> known_hosts\n")
            handle.write(f'const token = "{short_secret}"; // RSA\n')
        with open(os.path.join(tmp, secret_name), "w", encoding="utf-8") as handle:
            handle.write(f"RSA_PRIVATE_KEY={file_secret}\n")
        with open(os.path.join(tmp, template_name), "w", encoding="utf-8") as handle:
            handle.write("JWT_ALGORITHM=RS256\n")
        copy = os.path.join(tmp, "copies", "second-checkout")
        os.makedirs(copy)
        with open(os.path.join(copy, ".git"), "w", encoding="utf-8") as handle:
            handle.write("gitdir: /somewhere/.git/worktrees/second-checkout\n")
        with open(os.path.join(copy, "dup.py"), "w", encoding="utf-8") as handle:
            handle.write("import hashlib\nhashlib.md5(b'x')\n")
        before = tree_hash(tmp)
        # The scanner run inside this process, with every open() recorded.
        spec = importlib.util.spec_from_file_location("scan", os.path.join(SKILL, "scripts", "scan.py"))
        scanner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(scanner)
        opened: list[str] = []
        real_open = builtins.open

        def recording_open(file, *args, **kwargs):
            opened.append(os.fspath(file) if isinstance(file, (str, bytes, os.PathLike)) else str(file))
            return real_open(file, *args, **kwargs)

        builtins.open = recording_open
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                scanner.main([tmp])
        finally:
            builtins.open = real_open
        opened_names = {os.path.basename(str(path)) for path in opened}
        # A named pipe: opening it would wait for ever. Made after the hash, which reads files.
        pipe_made = False
        if hasattr(os, "mkfifo"):
            try:
                os.mkfifo(os.path.join(tmp, "pipe.py"))
                pipe_made = True
            except OSError:
                pass
        out_path = os.path.join(out_dir, "candidates.json")
        inside_path = os.path.join(tmp, "inside.json")
        try:
            run = subprocess.run(
                scan + [tmp, "--out", out_path], capture_output=True, text=True, check=False, timeout=30
            )
        except subprocess.TimeoutExpired:
            record("scan-safety", False, "the scanner did not finish: it waits on a named pipe")
            return
        finally:
            if pipe_made:
                os.unlink(os.path.join(tmp, "pipe.py"))
        plain = subprocess.run(scan + [tmp], capture_output=True, text=True, check=False)
        again = subprocess.run(scan + [tmp, "--out", out_path], capture_output=True, text=True, check=False)
        inside = subprocess.run(scan + [tmp, "--out", inside_path], capture_output=True, text=True, check=False)
        after = tree_hash(tmp)
        written = ""
        if os.path.exists(out_path):
            with open(out_path, encoding="utf-8") as handle:
                written = handle.read()
    problems = []
    if run.returncode != 0 or plain.returncode != 0:
        problems.append("the scanner failed")
    everything = written + plain.stdout + plain.stderr + run.stdout + run.stderr
    for name, value in (
        ("hex key", hex_key), ("quoted key", quoted), ("short secret", short_secret),
        ("value in the secret file", file_secret),
    ):
        if value[:5] in everything:
            problems.append(f"part of the {name} was printed")
    flagged = {line.split("  ")[0] for line in plain.stdout.splitlines()}
    for needed in [f"deploy.ts:{n}" for n in (1, 2, 3, 4, 5)] + [f"{template_name}:1"]:
        if needed not in flagged:
            problems.append(f"{needed} was not flagged")
    if f"{secret_name}:1" in flagged or secret_name in opened_names:
        problems.append("the secret file was opened")
    if "deploy.ts" not in opened_names:
        problems.append("the open() record is empty: the test cannot see what the scanner opens")
    try:
        listed = json.loads(written).get("secret_files_not_opened", [])
    except json.JSONDecodeError:
        listed = None
    if listed != [secret_name]:
        problems.append(f"secret files listed as {listed}, expected one")
    if "dup.py" in everything:
        problems.append("a linked git worktree was scanned")
    if again.returncode == 0:
        problems.append("an existing output file was overwritten")
    if inside.returncode == 0:
        problems.append("the output was written inside the scanned folder")
    if before != after:
        problems.append("the scanned folder changed")
    closed = [".env", ".env.local", ".env.production", "id_rsa", "server.pem", "tls.key", "wallet.dat",
              "release.jks", "bot.session", ".npmrc"]
    read = [".env.example", ".env.sample", "id_rsa.pub", "config.py", "environment.ts", ".envrc", "key.ts",
            "README.md"]
    wrong = [n for n in closed if not scanner.is_secret_file(n)] + [n for n in read if scanner.is_secret_file(n)]
    if wrong:
        problems.append(f"secret-file names judged wrongly: {', '.join(wrong)}")
    detail = "no line text printed, secret file stays closed, output path guarded, linked worktree skipped"
    record("scan-safety", not problems, detail if not problems else "; ".join(problems))


def check_coverage() -> None:
    texts = read_text_files(SKILL, (".md", ".py"))
    corpus = "\n".join(texts.values())
    missing = []
    total = 0
    with open(os.path.join(HERE, "coverage_terms.txt"), encoding="utf-8") as handle:
        for raw in handle:
            term = raw.strip()
            if not term or term.startswith("#"):
                continue
            total += 1
            if not re.search(term, corpus, re.IGNORECASE):
                missing.append(term)
    detail = f"{total - len(missing)} of {total} topics present"
    if missing:
        detail += "; missing: " + ", ".join(missing)
    record("coverage", not missing, detail)


def check_wording() -> None:
    """The terms may appear only in a sentence that forbids or refuses them.

    A program cannot read meaning: the count it prints is the number of places a person
    should look at."""
    forbidden = re.compile(r"quantum[\s-]*(safe|proof)", re.IGNORECASE)
    refusal = re.compile(
        r"\b(not|never|no|nobody|cannot|forbid|forbidden|without|avoid|refuse|refuses)\b",
        re.IGNORECASE,
    )
    texts = read_text_files(SKILL, (".md", ".py"))
    for extra in ("README.md", "AGENTS.md", "DECISIONS.md"):
        path = os.path.join(ROOT, extra)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                texts[extra] = handle.read()
    texts.update(read_text_files(os.path.join(ROOT, "docs"), (".md", ".svg")))
    bad = []
    uses = 0
    for rel, text in texts.items():
        paragraphs = re.split(r"\n\s*\n", text)
        for paragraph in paragraphs:
            if not forbidden.search(paragraph):
                continue
            # A quoted CycloneDX tagline or similar would land here too: none is allowed.
            for sentence in re.split(r"(?<=[.!?:])\s+", paragraph.replace("\n", " ")):
                term = forbidden.search(sentence)
                if term:
                    uses += 1
                    # The refusing word must come before the term: "never quantum-safe" passes,
                    # "quantum-safe, not merely fast" does not.
                    if not refusal.search(sentence[: term.start()]):
                        bad.append(f"{rel}: {sentence.strip()[:110]}")
    detail = f"{uses} mentions, all in sentences that forbid the claim" if not bad else "; ".join(bad)
    record("wording", not bad, detail)


def check_skill_file() -> None:
    path = os.path.join(SKILL, "SKILL.md")
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    problems = []
    front = re.match(r"^---\n(.*?)\n---\n", text, re.DOTALL)
    if not front:
        problems.append("no frontmatter")
    else:
        name = re.search(r"^name:\s*(.+)$", front.group(1), re.MULTILINE)
        description = re.search(r"^description:\s*(.+)$", front.group(1), re.MULTILINE)
        if not name or name.group(1).strip() != "post-quantum-security":
            problems.append("name is not post-quantum-security")
        if not description:
            problems.append("no description")
        elif len(description.group(1)) > 1024:
            problems.append(f"description is {len(description.group(1))} characters (limit 1024)")
    referenced = sorted(set(re.findall(r"`((?:references|scripts)/[\w./-]+)`", text)))
    for rel in referenced:
        if not os.path.exists(os.path.join(SKILL, rel)):
            problems.append(f"{rel} is named but does not exist")
    lines = text.count("\n")
    if lines > 200:
        problems.append(f"SKILL.md is {lines} lines (keep it under 200)")
    detail = f"{len(referenced)} referenced files exist, {lines} lines" if not problems else "; ".join(problems)
    record("skill-file", not problems, detail)


def check_sample_run() -> None:
    if not os.path.exists(SAMPLE_REPORT):
        record("sample-run", False, "docs/examples/demo-app-report.md is missing")
        return
    run = subprocess.run(
        [sys.executable, os.path.join(HERE, "grade_report.py"), SAMPLE_REPORT, "--json"],
        capture_output=True, text=True, check=False,
    )
    try:
        score = json.loads(run.stdout)
    except json.JSONDecodeError:
        record("sample-run", False, run.stderr.strip()[:200] or "grader printed no JSON")
        return
    detail = (
        f"{score['found']} of {score['of']} found, {score['right_tier']} in the right tier, "
        f"{score['with_plan_step']} with a plan step, {len(score['invented'])} invented, "
        f"{len(score['unexpected_needs_review'])} unexpected"
    )
    record("sample-run", bool(score["passed"]), detail)


def check_grader_guards() -> None:
    """The grader fails a report that hides a row, drops a row or moves a tier, and still
    passes a correct report whose tables have one more column."""
    if not os.path.exists(SAMPLE_REPORT):
        record("grader", False, "docs/examples/demo-app-report.md is missing")
        return
    spec = importlib.util.spec_from_file_location("grade_report", os.path.join(HERE, "grade_report.py"))
    grader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(grader)
    with open(SAMPLE_REPORT, encoding="utf-8") as handle:
        sample = handle.read()
    lines = sample.splitlines()
    rows = [i for i, line in enumerate(lines) if grader.FINDING_ROW.match(line)]
    first = lines[rows[0]]
    first_id = grader.FINDING_ROW.match(first).group(1)

    def passed(text: str) -> bool:
        return bool(grader.grade(text)["passed"])

    # 1. An invented row that reuses the ID of a real finding.
    # The place is a real line that the answer key lists as true, so only the reused ID
    # can make this report fail.
    fake = f"| {first_id} | `requirements.txt:1` | invented | invented | Step 9.9 |"
    reused = "\n".join(lines[: rows[0] + 1] + [fake] + lines[rows[0] + 1 :])
    # 2. One finding row removed.
    dropped = "\n".join(lines[: rows[0]] + lines[rows[0] + 1 :])
    # 3. The first tier heading renamed, so its findings sit in another tier.
    moved = sample.replace("### Tier 0:", "### Tier 3:", 1)
    # 4. A correct report with one more column in front of Location.
    wider = []
    for line in lines:
        if grader.HEADER_ROW.match(line):
            line = line.replace("| Location |", "| Area | Location |", 1)
        elif grader.FINDING_ROW.match(line):
            cells = line.split("|")
            line = "|".join(cells[:2] + [" code "] + cells[2:])
        elif line.startswith("| --- | --- | --- | --- | --- |"):
            line = "| --- " + line
        wider.append(line)
    # 5. The whole plan replaced by a bare list of the finding IDs.
    plan_at = next(i for i, line in enumerate(lines) if grader.PLAN_HEADING.match(line))
    plan_end = next(i for i in range(plan_at + 1, len(lines)) if lines[i].startswith("## "))
    ids = ", ".join(grader.FINDING_ROW.match(lines[i]).group(1) for i in rows)
    no_plan = "\n".join(lines[: plan_at + 1] + ["", ids, ""] + lines[plan_end:])
    # 6. A finding whose line range reaches a correct use.
    wide_range = sample.replace("`app/auth/passwords.py:28`", "`app/auth/passwords.py:8-28`", 1)
    problems = []
    if not passed(sample):
        problems.append("the sample itself does not pass")
    if passed(no_plan):
        problems.append("a plan that is only a list of IDs passed")
    if wide_range == sample:
        problems.append("the sample has no finding at app/auth/passwords.py:28 to widen")
    elif passed(wide_range):
        problems.append("a finding whose range covers a correct use passed")
    if passed(reused):
        problems.append("a row with a reused ID passed")
    if passed(dropped):
        problems.append("a report with a missing finding passed")
    if passed(moved):
        problems.append("a report with a wrong tier passed")
    if not passed("\n".join(wider)):
        problems.append("a correct report with an extra column failed")
    detail = "reused ID, missing row, wrong tier, empty plan and a range over a correct use fail; an extra column passes"
    record("grader", not problems, detail if not problems else "; ".join(problems))


def words(text: str) -> list[str]:
    # Web addresses are not prose: the same government page has the same address everywhere.
    text = re.sub(r"https?://\S+|\b[\w.-]+\.(?:gov|org|com)/\S+", " ", text)
    return re.findall(r"[a-z0-9]+", text.lower())


def check_originality() -> None:
    source = os.environ.get("PQ_PRIVATE_SOURCE")
    if not source or not os.path.exists(source):
        record("originality", None, "PQ_PRIVATE_SOURCE is not set; runs on the owner's machine only")
        return
    with open(source, encoding="utf-8") as handle:
        private = handle.read()
    # Only the transcribed part counts, not the notes around it.
    start = private.find("## The audit prompt")
    private_words = words(private[start:] if start >= 0 else private)
    size = 7
    grams = {" ".join(private_words[i:i + size]) for i in range(len(private_words) - size + 1)}
    public = read_text_files(SKILL, (".md", ".py"))
    for extra in ("README.md",):
        path = os.path.join(ROOT, extra)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                public[extra] = handle.read()
    public.update(read_text_files(os.path.join(ROOT, "docs"), (".md", ".svg")))
    shared = []
    for rel, text in public.items():
        tokens = words(text)
        for i in range(len(tokens) - size + 1):
            gram = " ".join(tokens[i:i + size])
            if gram in grams:
                shared.append(f"{rel}: \"{gram}\"")
    shared = sorted(set(shared))
    detail = f"no run of {size} words is shared" if not shared else f"{len(shared)} shared runs: " + "; ".join(shared[:5])
    record("originality", not shared, detail)


def main() -> int:
    check_scanner()
    check_scanner_safety()
    check_coverage()
    check_wording()
    check_skill_file()
    check_sample_run()
    check_grader_guards()
    check_originality()
    width = max(len(name) for name, _, _ in results)
    for name, state, detail in results:
        print(f"{state:4}  {name:{width}}  {detail}")
    failed = [name for name, state, _ in results if state == "FAIL"]
    ran = [name for name, state, _ in results if state != "skip"]
    print(f"\n{len(ran) - len(failed)} of {len(ran)} checks passed" + (f"; failed: {', '.join(failed)}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
