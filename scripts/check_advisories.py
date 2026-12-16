#!/usr/bin/env python3
"""check_advisories.py: every check an advisory has to pass, run BEFORE merge.

Used by the pull request check (`ingest.py check-pr`) and, in --soft mode, by
the ingest workflow's Validate step.

For each advisory JSON given (in incoming/ or csaf_files/):

  Hard errors (always fail, cannot be waived):
    - readable: UTF-8, <= 50 MiB, a JSON object, no duplicate keys
    - strict CSAF 2.0 schema + every mandatory test (§6.1)
    - the publishing rules (csaf_rules.py): required fields, allowed TLP, not
      draft, VA id format, feed routing, no dates in the future, version format
    - where it will land: incoming/ files must be directly in incoming/ or
      incoming/<IT|OT|VA>/; csaf_files/ files must be at the path their id,
      TLP and initial_release_date give, in the right feed (VA -> IT)
    - against the copy already published (on the base branch): identical, or a
      proper revision (later current_release_date, higher version, same id and
      initial_release_date, revision history only added to)
    - its id is not already published under another feed, TLP or year
  Findings (fail until fixed or confirmed in waivers/<file name>.json):
    - every optional test (§6.2) and informative test (§6.3), incl. URL
      checks and spell check
    - publisher namespace not in csaf-policy.json's allow-list

Waiver file waivers/<advisory file name>.json (see waivers/README.md):
  {"advisory": "<tracking.id>", "sha512": "<sha512 of the exact advisory JSON>",
   "confirmed": [{"test": "...", "path": "... or *", "message": "... (optional)",
                  "reason": "why this is correct / can't be fixed"}]}
The sha512 ties the confirmation to the exact file: any change to the
advisory needs a fresh confirmation.

Usage:  check_advisories.py [--base REF] [--soft] file.json [...]
  --base REF   compare with the published copies on REF (e.g. origin/develop);
               default: the files in the working tree
  --soft       findings are warnings, not failures (ingest; the PR check
               enforces them)
Writes a Markdown report to $GITHUB_STEP_SUMMARY when set.
Exit: 0 OK, 1 something failed.
"""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from csaf_rules import (FEEDS, RuleError, destination, document_errors, load_policy,  # noqa: E402
                        policy_findings, revision_errors, route, same_id_elsewhere, sha512_hex,
                        strict_loads)

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
CSAF_ROOT = os.environ.get("CSAF_ROOT", "csaf_files")
WAIVERS_DIR = os.environ.get("CSAF_WAIVERS", "waivers")


def base_bytes(ref, path):
    if ref is None:
        try:
            with open(path, "rb") as f:
                return f.read()
        except OSError:
            return None
    r = subprocess.run(["git", "show", f"{ref}:{path}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return r.stdout if r.returncode == 0 else None


def location(path, doc, id_):
    """(feed, dest, errors) for where this file is or will be published."""
    parts = os.path.normpath(path).split(os.sep)
    if parts[0] == "incoming":
        if len(parts) == 2:
            feed_arg = "AUTO"
        elif len(parts) == 3 and parts[1] in FEEDS:
            feed_arg = parts[1]
        else:
            return None, None, [f"{path} is not directly in incoming/ or incoming/<IT|OT|VA>/, "
                                "so the pipeline would never process it"]
        feed = route(id_, feed_arg)
        return feed, destination(CSAF_ROOT, doc, feed), []
    if parts[0] == os.path.normpath(CSAF_ROOT) and len(parts) == 5:
        feed = parts[1]
        if feed not in FEEDS:
            return None, None, [f"{path}: '{feed}' is not a feed (IT, OT or VA)"]
        errors = []
        routed = route(id_, feed)
        if routed != feed:
            errors.append(f"{id_} belongs in the {routed} feed, not {feed}")
        dest = destination(CSAF_ROOT, doc, routed)
        if os.path.normpath(dest) != os.path.normpath(path):
            errors.append(f"should be at {dest} (from its id, TLP and initial_release_date)")
        return routed, dest, errors
    return None, None, [f"{path} is not under incoming/ or {CSAF_ROOT}/<FEED>/<tlp>/<year>/"]


def load_waivers(dest, raw):
    """(confirmed entries, problems, notes, waiver path) for the advisory published at dest."""
    path = os.path.join(WAIVERS_DIR, os.path.basename(dest))
    if not os.path.isfile(path):
        return [], [], [], path
    try:
        with open(path, encoding="utf-8") as f:
            w = json.load(f)
    except (OSError, ValueError) as e:
        return [], [f"{path}: unreadable ({e})"], [], path
    problems = []
    if w.get("sha512") != sha512_hex(raw):
        return [], [], [f"{path} confirms a different version of this advisory (sha512 mismatch), "
                        "so none of its confirmations apply; any findings must be confirmed again"], path
    confirmed = []
    for i, c in enumerate(w.get("confirmed") or []):
        reason = str(c.get("reason", "")).strip()
        if not c.get("test") or not c.get("path"):
            problems.append(f"{path}: confirmed[{i}] needs 'test' and 'path'")
        elif not reason or reason.upper().startswith("TODO"):
            problems.append(f"{path}: confirmed[{i}] ({c['test']} {c['path']}) has no reason")
        else:
            confirmed.append(c)
    return confirmed, problems, [], path


def is_confirmed(finding, confirmed):
    for c in confirmed:
        if c["test"] != finding["test"]:
            continue
        if c["path"] not in ("*", finding["path"]):
            continue
        if c.get("message") and c["message"] != finding["message"]:
            continue
        return c
    return None


def main(argv):
    base, soft, files = None, False, []
    i = 0
    while i < len(argv):
        if argv[i] == "--base":
            base = argv[i + 1]
            i += 2
            continue
        if argv[i] == "--soft":
            soft = True
        else:
            files.append(argv[i])
        i += 1
    if not files:
        sys.exit("usage: check_advisories.py [--base REF] [--soft] file.json [...]")
    policy = load_policy()

    # Schema, mandatory, optional and informative tests in one node run.
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "v.json")
        subprocess.run(["node", os.path.join(SCRIPTS, "validate_csaf.mjs"), "--all", "--json", out, *files],
                       stdout=subprocess.DEVNULL)
        try:
            with open(out, encoding="utf-8") as f:
                validator = {r["file"]: r for r in json.load(f)}
        except (OSError, ValueError):
            validator = {}

    failed = False
    report = ["## CSAF advisory checks", ""]
    for path in files:
        errors, findings, notes = [], [], []
        raw = open(path, "rb").read()
        doc = None
        try:
            doc = strict_loads(raw)
        except RuleError as e:
            errors.append(str(e))

        v = validator.get(path)
        if v is None:
            errors.append("validator did not run (is `npm ci` done?)")
        else:
            errors += [f"{e['test']} {e['path']}: {e['message']}" for e in v["errors"]]
            findings += v["findings"]
            if v.get("skipped"):
                notes.append(f"skipped on purpose (CSAF_SKIP_TESTS): {', '.join(v['skipped'])}")

        dest = None
        if doc is not None:
            doc_errors, id_ = document_errors(doc, policy)
            errors += doc_errors
            if not doc_errors:
                try:
                    _, dest, loc_errors = location(path, doc, id_)
                    errors += loc_errors
                except RuleError as e:
                    errors.append(str(e))
            if dest:
                old = base_bytes(base, dest)
                if old is not None and old != raw:
                    try:
                        errors += [f"replacing published {dest}: {e}"
                                   for e in revision_errors(doc, strict_loads(old))]
                    except RuleError as e:
                        errors.append(f"published copy {dest} is unreadable: {e}")
                elif old == raw and path != dest:
                    notes.append(f"identical to the published {dest}")
                for other in same_id_elsewhere(CSAF_ROOT, id_, dest):
                    errors.append(f"{id_} is also published at {other}; the feed, TLP and "
                                  "initial_release_date must not change between revisions")
            findings += policy_findings(doc, policy)

        confirmed, waiver_problems, waiver_notes, waiver_path = (
            load_waivers(dest, raw) if dest else ([], [], [], None))
        errors += waiver_problems
        notes += waiver_notes
        open_findings, ok_findings = [], []
        for f in findings:
            c = is_confirmed(f, confirmed)
            (ok_findings if c else open_findings).append((f, c))

        bad = bool(errors) or (bool(open_findings) and not soft)
        failed |= bad
        status = "FAIL" if bad else ("OK (with warnings)" if open_findings else "OK")
        print(f"{status:<18} {path}")
        for e in errors:
            print(f"::error file={path}::{e}")
        for f, _ in open_findings:
            level = "warning" if soft else "error"
            print(f"::{level} file={path}::{f['test']} {f['path']}: {f['message']}"
                  + ("" if soft else " (fix it, or confirm it in " + str(waiver_path) + ")"))
        for f, c in ok_findings:
            print(f"::notice file={path}::confirmed: {f['test']} {f['path']}: {f['message']} — {c['reason']}")
        for n in notes:
            print(f"::notice file={path}::{n}")

        report += [f"### {'❌' if bad else '✅'} `{path}`", ""]
        if errors:
            report += ["**Errors (must be fixed):**", ""] + [f"- {e}" for e in errors] + [""]
        if open_findings:
            report += [f"**Unconfirmed findings ({'warnings at ingest' if soft else 'fix, or confirm in'} "
                       f"`{waiver_path}`):**", ""]
            report += [f"- `{f['test']}` `{f['path']}`: {f['message']}" for f, _ in open_findings] + [""]
        if ok_findings:
            report += ["**Confirmed by a maintainer:**", ""]
            report += [f"- `{f['test']}` `{f['path']}`: {f['message']} — _{c['reason']}_" for f, c in ok_findings]
            report += [""]
        if open_findings and not errors and dest and not soft:
            suggestion = {
                "advisory": doc["document"]["tracking"]["id"],
                "sha512": sha512_hex(raw),
                "confirmed": confirmed + [{"test": f["test"], "path": f["path"], "message": f["message"],
                                           "reason": "TODO: why this is correct or can't be fixed"}
                                          for f, _ in open_findings],
            }
            text = json.dumps(suggestion, indent=2, ensure_ascii=False)
            report += [f"To confirm these, a maintainer commits `{waiver_path}` with a real reason for each:",
                       "", "```json", text, "```", ""]
            print(f"--- to confirm, commit {waiver_path} with a reason for each entry:\n{text}\n---")

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n".join(report) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
