#!/usr/bin/env python3
"""publish_csaf.py: place validated CSAF documents into this repo's layout,
then sign and hash them. This is what the old "black box" did after validation.

It does NOT touch the shared files (index.txt, changes.csv, the ROLIE feed,
CHANGELOG.md). Those are regenerated from csaf_files/ by build_feeds.py after
each merge to develop, so pull requests for different advisories never
conflict and can be approved and merged in any order.

Usage:   python3 scripts/publish_csaf.py <FEED> advisory.json [more.json ...]
         FEED = IT | OT | VA | auto   (auto: ICSA-/ICSMA- ids -> OT)
         VA- ids always go to IT, whatever FEED says.

The rules themselves live in csaf_rules.py and are the same ones the pull
request check (check_advisories.py) applies before merge.

Environment:
  CSAF_ROOT      repo folder holding the feeds  (default: csaf_files)
  CSAF_POLICY    policy file                    (default: csaf-policy.json)
  ALLOWED_TLP    space-separated TLP labels     (default: from the policy, WHITE)
  GPG_KEY_ID     key/fingerprint to sign with   (default: gpg's default key)
  CSAF_MANIFEST  if set, append one JSON line per input file describing what
                 happened (read by `ingest.py commit`)

Produces:
  csaf_files/<FEED>/<tlp>/<year>/<id>.json  (+ .asc, .sha512)

An input that is byte-identical to the advisory already at that path is
reported as "unchanged" and nothing is re-signed (so re-running the pipeline,
or a file left behind in incoming/, is harmless). A different file with the
same or an older current_release_date, a version that isn't higher, a
changed initial_release_date or rewritten revision history is refused, and
so is an id already published under another feed, TLP or year. The new
signature must verify against a public key committed in keys/.

Needs Python 3.11+ and gpg. No other tools.
"""
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from csaf_rules import (FEEDS, KeyRing, RuleError, destination, document_errors,  # noqa: E402,F401
                        file_name, load_policy, parse_time, revision_errors, route,
                        same_id_elsewhere, sha512_line, strict_loads)

CSAF_ROOT = os.environ.get("CSAF_ROOT", "csaf_files")
GPG_KEY_ID = os.environ.get("GPG_KEY_ID", "")


def die(msg):
    print(f"::error::{msg}", file=sys.stderr, flush=True)
    sys.exit(1)


def sign(dest):
    """Detached, ASCII-armored OpenPGP signature, then verify it."""
    asc = dest + ".asc"
    if os.path.exists(asc):
        os.remove(asc)
    args = ["gpg", "--batch", "--yes", "--armor", "--detach-sign"]
    if GPG_KEY_ID:
        args += ["--local-user", GPG_KEY_ID]
    if subprocess.run(args + ["--output", asc, dest]).returncode != 0:
        die(f"gpg could not sign {dest}")
    v = subprocess.run(["gpg", "--batch", "--verify", asc, dest],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in v.stdout.splitlines():
        print("  " + line)
    if v.returncode != 0:
        die(f"signature on {dest} does not verify")


def record(entry):
    path = os.environ.get("CSAF_MANIFEST")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


def publish(src, feed_arg, policy, keys):
    print(f"::group::Publishing {src}", flush=True)
    if keys.error:
        die(keys.error)
    try:
        with open(src, "rb") as f:
            raw = f.read()
        doc = strict_loads(raw)
    except (OSError, RuleError) as e:
        die(f"{src}: {e}")

    errors, id_ = document_errors(doc, policy)
    if errors:
        die(f"{src}: " + "; ".join(errors))
    try:
        feed = route(id_, feed_arg)
    except RuleError as e:
        die(f"{src}: {e}")

    dest = destination(CSAF_ROOT, doc, feed)
    files = [dest, dest + ".asc", dest + ".sha512"]
    entry = {"src": src, "id": id_, "feed": feed, "dest": dest, "files": files}

    elsewhere = same_id_elsewhere(CSAF_ROOT, id_, dest)
    if elsewhere:
        die(f"{src}: {id_} is already published at {', '.join(elsewhere)}; it would go to {dest}. "
            "The feed, TLP and initial_release_date must not change between revisions.")

    if os.path.isfile(dest):
        with open(dest, "rb") as f:
            old_raw = f.read()
        if old_raw == raw:
            print(f"{dest} is already published with identical content; nothing to do")
            record({**entry, "status": "unchanged"})
            print("::endgroup::", flush=True)
            return
        errors = revision_errors(doc, strict_loads(old_raw))
        if errors:
            die(f"{src}: replacing {dest}: " + "; ".join(errors))
        print(f"Updating {dest} (-> {doc['document']['tracking']['current_release_date']})")

    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.realpath(src) != os.path.realpath(dest):
        shutil.copyfile(src, dest)
    with open(dest + ".sha512", "w", encoding="utf-8") as f:
        f.write(sha512_line(dest))
    sign(dest)
    problem = keys.verify(dest)
    if problem:
        die(f"{dest}: {problem}. Is the key in keys/ the one in CSAF_GPG_PRIVATE_KEY?")
    record({**entry, "status": "published"})
    print(f"Published {dest}")
    print("::endgroup::", flush=True)


def main(argv):
    if len(argv) < 2:
        die(f"usage: {sys.argv[0]} <IT|OT|VA|auto> file.json [file.json ...]")
    if shutil.which("gpg") is None:
        die("gpg is required")
    feed_arg = argv[0].upper()
    policy = load_policy()
    keys = KeyRing(policy["keys_dir"])
    for src in argv[1:]:
        publish(src, feed_arg, policy, keys)


if __name__ == "__main__":
    main(sys.argv[1:])
