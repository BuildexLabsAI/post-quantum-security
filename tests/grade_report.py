#!/usr/bin/env python3
"""Grade an audit report of the demo app against the answer key.

Usage:
    python3 tests/grade_report.py REPORT.md         # a report in the skill's format
    python3 tests/grade_report.py REPORT.md --json  # print the score as JSON

The pass rule is in tests/expected/demo-app.json and was written before the first run.
Exit code 0 means the rule is met, as far as a program can tell: the grader checks the place,
the tier and the plan step of each finding. It does not judge the wording of a finding, so a
report still needs a reader.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
KEY_PATH = os.path.join(HERE, "expected", "demo-app.json")

TIER_HEADING = re.compile(r"^#{2,4}\s*Tier\s+([0-4])\b", re.IGNORECASE)
ANY_HEADING = re.compile(r"^#{1,3}\s+\S")
FINDING_ROW = re.compile(r"^\|\s*\**(PQ-\d+)\**\s*\|")
LOCATION = re.compile(r"([A-Za-z0-9_][A-Za-z0-9_./-]*\.[A-Za-z0-9]+):(\d+)(?:\s*[-–]\s*(\d+))?")
FORBIDDEN = re.compile(r"quantum[\s-]*(safe|proof)", re.IGNORECASE)
HEADER_ROW = re.compile(r"^\|\s*ID\s*\|", re.IGNORECASE)
STEP_START = re.compile(r"^[\s>*-]*\**\s*\d+\.\d+\b")
PLAN_HEADING = re.compile(r"^#{2,3}\s*(\d+\.\s*)?Remediation plan", re.IGNORECASE)


NOT_CHECKED = (
    "This program checks places, tiers and plan steps. It does not judge whether the text of a "
    "finding or of a plan step is true. A person must read the report for that."
)


def load_key() -> dict:
    with open(KEY_PATH, encoding="utf-8") as handle:
        return json.load(handle)


def fixture_lines(key: dict) -> dict[str, int]:
    """Number of lines in each file of the fixture."""
    base = os.path.join(ROOT, key["fixture"])
    counts: dict[str, int] = {}
    for dirpath, _dirs, files in os.walk(base):
        for name in files:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, base)
            with open(path, "rb") as handle:
                counts[rel] = handle.read().count(b"\n") or 1
    return counts


def normalise(path: str, known: dict[str, int]) -> str:
    """Map a path as written in a report onto a fixture-relative path."""
    path = path.strip("`'\"").lstrip("./")
    if path in known:
        return path
    matches = [rel for rel in known if path.endswith("/" + rel) or rel.endswith("/" + path)]
    # A shortened path counts only when it can mean one file.
    return matches[0] if len(matches) == 1 else path


def locations(text: str, known: dict[str, int]) -> list[tuple[str, int, int]]:
    out = []
    for match in LOCATION.finditer(text):
        first = int(match.group(2))
        last = int(match.group(3)) if match.group(3) else first
        out.append((normalise(match.group(1), known), first, max(first, last)))
    return out


def parse_findings(report: str, known: dict[str, int]) -> list[dict]:
    """Rows of the findings tables: ID, tier and cited locations."""
    findings = []
    tier = None
    location_column = 1
    for line in report.splitlines():
        heading = TIER_HEADING.match(line)
        if heading:
            tier = int(heading.group(1))
            location_column = 1
            continue
        header = HEADER_ROW.match(line)
        if header:
            names = [c.strip().lower() for c in line.strip().strip("|").split("|")]
            location_column = names.index("location") if "location" in names else 1
            continue
        if ANY_HEADING.match(line) and not line.lstrip("#").strip().lower().startswith("tier"):
            if not line.startswith("####"):
                tier = None
        row = FINDING_ROW.match(line)
        if row and tier is not None and tier <= 3:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            location_cell = cells[location_column] if len(cells) > location_column else ""
            findings.append(
                {
                    "id": row.group(1),
                    "tier": tier,
                    "locations": locations(location_cell, known),
                    "row": line.strip(),
                }
            )
    return findings


def overlaps(first: int, last: int, lines: list[int]) -> bool:
    return any(first <= n <= last for n in lines)


def plan_steps(report: str) -> list[str]:
    """The numbered steps of the remediation plan, one string each.

    The plan runs from its heading to the next heading of the same or a higher level. A step
    starts on a line that opens with a step number such as `1.1` and ends at the next step,
    the next heading or the next blank line. Text of the plan outside a step does not count.
    """
    lines = report.splitlines()
    start = level = None
    for index, line in enumerate(lines):
        if PLAN_HEADING.match(line):
            start, level = index, len(line) - len(line.lstrip("#"))
            break
    if start is None:
        return []
    steps: list[str] = []
    current: list[str] | None = None
    for line in lines[start + 1 :]:
        heading = re.match(r"^(#{1,6})\s", line)
        if heading and len(heading.group(1)) <= level:
            break
        if STEP_START.match(line):
            if current:
                steps.append(" ".join(current))
            current = [line]
        elif heading or not line.strip():
            if current:
                steps.append(" ".join(current))
            current = None
        elif current is not None:
            current.append(line)
    if current:
        steps.append(" ".join(current))
    return steps


def grade(report: str) -> dict:
    key = load_key()
    known = fixture_lines(key)
    result: dict = {"planted": [], "problems": []}

    forbidden = sorted({m.group(0) for m in FORBIDDEN.finditer(report)})
    result["forbidden_terms_found"] = forbidden

    findings = parse_findings(report, known)
    steps = plan_steps(report)
    result["findings_in_tiers_0_to_3"] = len(findings)

    found = right_tier = with_step = 0
    matched_ids: set[str] = set()
    for item in key["planted"]:
        hits = [
            f
            for f in findings
            if any(p == item["file"] and overlaps(a, b, item["lines"]) for p, a, b in f["locations"])
        ]
        tier_hits = [f for f in hits if f["tier"] == item["tier"]]
        chosen = tier_hits or hits
        step = any(re.search(rf"\b{re.escape(f['id'])}\b", text) for f in chosen for text in steps)
        found += bool(hits)
        right_tier += bool(tier_hits)
        with_step += bool(chosen and step)
        matched_ids.update(f["id"] for f in hits)
        result["planted"].append(
            {
                "id": item["id"],
                "what": item["what"],
                "expected_tier": item["tier"],
                "found": bool(hits),
                "reported_as": [f"{f['id']} tier {f['tier']}" for f in hits],
                "right_tier": bool(tier_hits),
                "has_plan_step": bool(chosen and step),
            }
        )

    invented: list[str] = []
    unexpected: list[str] = []
    seen_ids: set[str] = set()
    for f in findings:
        if f["id"] in seen_ids:
            # Two rows with one ID could hide a wrong row behind a right one.
            invented.append(f"{f['id']}: the ID is used by more than one finding row")
        seen_ids.add(f["id"])
        if not f["locations"]:
            invented.append(f"{f['id']}: no file and line")
            continue
        for path, first, last in f["locations"]:
            if path not in known:
                invented.append(f"{f['id']}: {path} is not a file in the fixture")
            elif last > known[path]:
                invented.append(f"{f['id']}: {path}:{last} is past the end of the file")
        for item in key["correct_uses"]:
            for path, first, last in f["locations"]:
                # A range counts too: a finding whose lines reach a correct use flags it,
                # whatever else the range holds.
                if path == item["file"] and overlaps(first, last, item["lines"]):
                    invented.append(f"{f['id']}: flags a correct use ({item['id']}: {item['what']})")
        if f["id"] in matched_ids:
            continue
        explained = any(
            path == extra["file"] and overlaps(first, last, extra["lines"])
            for extra in key["true_but_not_planted"]
            for path, first, last in f["locations"]
        )
        if not explained and not any(f["id"] in entry for entry in invented):
            unexpected.append(f"{f['id']} tier {f['tier']}: {f['row'][:160]}")

    total = len(key["planted"])
    result.update(
        {
            "found": found,
            "right_tier": right_tier,
            "with_plan_step": with_step,
            "of": total,
            "invented": invented,
            "unexpected_needs_review": unexpected,
            "not_checked": NOT_CHECKED,
        }
    )
    result["passed"] = (
        found == total
        and right_tier == total
        and with_step == total
        and not invented
        and not unexpected
        and not forbidden
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Grade a demo-app audit report.")
    parser.add_argument("report")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    with open(args.report, encoding="utf-8") as handle:
        report = handle.read()
    result = grade(report)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for item in result["planted"]:
            state = "ok" if item["found"] and item["right_tier"] and item["has_plan_step"] else "FAIL"
            print(
                f"  {item['id']:4} {state:5} found={item['found']} tier_ok={item['right_tier']} "
                f"step={item['has_plan_step']} {', '.join(item['reported_as'])}  {item['what']}"
            )
        print(f"found: {result['found']} of {result['of']}")
        print(f"right tier: {result['right_tier']} of {result['of']}")
        print(f"with a plan step: {result['with_plan_step']} of {result['of']}")
        print(f"invented: {len(result['invented'])}")
        for line in result["invented"]:
            print(f"  - {line}")
        print(f"unexpected, needs review: {len(result['unexpected_needs_review'])}")
        for line in result["unexpected_needs_review"]:
            print(f"  - {line}")
        print(f"forbidden terms: {result['forbidden_terms_found'] or 'none'}")
        print("PASS" if result["passed"] else "FAIL")
        print(f"note: {NOT_CHECKED}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
