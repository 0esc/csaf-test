#!/usr/bin/env python3
"""build_feeds.py: regenerate every shared feed file from the advisories in
csaf_files/. Run after each merge to develop (.github/workflows/csaf-feeds.yml).

Because these files are rebuilt from scratch from what is actually in the
tree, they never need to be edited in a pull request, the output is the same
whatever order PRs are merged in, and running it twice changes nothing.

For each csaf_files/<FEED>/<tlp>/ that holds advisories, writes:
  index.txt                          one path per line, reverse-sorted
  changes.csv                        <path>,<current_release_date>, newest first
                                     (IT unquoted, OT/VA quoted, as cisagov/CSAF)
  cisa-csaf-<feed>-feed-tlp-<tlp>.json   ROLIE feed, newest first
  CHANGELOG.md                       one row per revision_history entry
                                     (skipped when WRITE_CHANGELOG=false)
A folder with no advisories left gets those files removed.

Every advisory is checked first: file name and year folder match its id and
initial_release_date, TLP matches its folder and is allowed by
csaf-policy.json, status is not draft, VA ids sit in IT, no id is published
twice, the .sha512 matches, and the .asc is a good signature by one of the
public keys committed in keys/. Any problem stops the run before anything is
written.

Usage:   python3 scripts/build_feeds.py           check, then write
         python3 scripts/build_feeds.py --check   check only (no RAW_BASE needed)

Environment:
  CSAF_ROOT        default csaf_files
  RAW_BASE         public URL of CSAF_ROOT used in ROLIE links (required to write)
  METADATA_BASE    public URL of the repo root, for provider-metadata.json links
                   (default: RAW_BASE without the trailing /csaf_files)
  CSAF_METADATA    where provider-metadata.json is written
                   (default: .well-known/csaf/provider-metadata.json; only written
                   when csaf-policy.json has a provider_metadata section)
  FAIL_KEY_DAYS    fail when a key in keys/ expires within this many days
                   (otherwise expiring keys are a warning, key_expiry_warn_days)
  WRITE_CHANGELOG  "false" to skip CHANGELOG.md (default true)

Prints the paths it changed. Exit 0 = OK, 1 = a check failed.
"""
import datetime
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from csaf_rules import FEEDS, KeyRing, file_name, load_policy, parse_time, sha512_line  # noqa: E402

CSAF_ROOT = os.environ.get("CSAF_ROOT", "csaf_files")
METADATA = os.environ.get("CSAF_METADATA", ".well-known/csaf/provider-metadata.json")
EPOCH = datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)
SCHEMA = "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json"


def generated_names(feed, tlp):
    return ("index.txt", "changes.csv", f"cisa-csaf-{feed.lower()}-feed-tlp-{tlp}.json", "CHANGELOG.md")


def is_generated(path):
    """True for the bot-owned files: csaf_files/<FEED>/<tlp>/ indexes and provider-metadata.json."""
    if os.path.normpath(path) == os.path.normpath(METADATA):
        return True
    parts = os.path.normpath(path).split(os.sep)
    if len(parts) != 4 or parts[0] != os.path.normpath(CSAF_ROOT) or parts[1] not in FEEDS:
        return False
    return parts[3] in generated_names(parts[1], parts[2])


def ts(value):
    return parse_time(value) or EPOCH


def load_advisories(tlp_dir, feed, tlp, errors, keys):
    advisories = []
    for path in sorted(glob.glob(os.path.join(tlp_dir, "*", "*.json"))):
        rel = os.path.relpath(path, tlp_dir).replace(os.sep, "/")
        try:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
            d = doc["document"]
            tr = d["tracking"]
            id_, title = tr["id"], d["title"]
            initial, current = tr["initial_release_date"], tr["current_release_date"]
            label = d["distribution"]["tlp"]["label"]
        except (OSError, ValueError, KeyError, TypeError) as e:
            errors.append(f"{path}: not a readable CSAF document ({e})")
            continue
        if rel != f"{initial[:4]}/{file_name(id_)}":
            errors.append(f"{path}: should be at {tlp_dir}/{initial[:4]}/{file_name(id_)} "
                          f"(id {id_}, initial_release_date {initial})")
        if label.lower() != tlp:
            errors.append(f"{path}: TLP {label} does not match folder '{tlp}'")
        if tr.get("status") == "draft":
            errors.append(f"{path}: tracking.status is 'draft'")
        if id_.upper().startswith("VA-") and feed != "IT":
            errors.append(f"{path}: VA advisories belong in the IT feed")
        problem = keys.verify(path)
        if problem:
            errors.append(f"{path}: {problem}")
        try:
            with open(path + ".sha512", encoding="utf-8") as f:
                if f.read().strip() != sha512_line(path):
                    errors.append(f"{path}: .sha512 does not match the file")
        except OSError:
            errors.append(f"{path}: missing .sha512")
        advisories.append({"rel": rel, "id": id_, "title": title, "initial": initial,
                           "current": current, "doc": doc})
    return advisories


def render_index(advs):
    return "".join(r + "\n" for r in sorted((a["rel"] for a in advs), reverse=True))


def render_changes(advs, feed):
    q = "" if feed == "IT" else '"'
    rows = sorted(advs, key=lambda a: (ts(a["current"]), a["rel"]), reverse=True)
    return "".join(f'{q}{a["rel"]}{q},{q}{a["current"]}{q}\n' for a in rows)


def render_rolie(advs, feed, tlp, raw_base):
    name = f"cisa-csaf-{feed.lower()}-feed-tlp-{tlp}"
    rows = sorted(advs, key=lambda a: (ts(a["current"]), a["id"]), reverse=True)
    entries = []
    for a in rows:
        url = f"{raw_base}/{feed}/{tlp}/{a['rel']}"
        entries.append({
            "id": a["id"],
            "title": a["title"],
            "link": [
                {"href": url, "rel": "self"},
                {"href": url + ".asc", "rel": "signature"},
                {"href": url + ".sha512", "rel": "hash"},
            ],
            "published": a["initial"],
            "updated": a["current"],
            "content": {"src": url, "type": "application/json"},
            "format": {"schema": SCHEMA, "version": "2.0"},
        })
    feed_doc = {"feed": {
        "id": name,
        "title": f"CISA CSAF {feed} feed (TLP:{tlp.upper()})",
        "link": [{"rel": "self", "href": f"{raw_base}/{feed}/{tlp}/{name}.json"}],
        "category": [{"scheme": "urn:ietf:params:rolie:category:information-type", "term": "csaf"}],
        # Newest advisory date, not "now": keeps the output identical on re-runs.
        "updated": rows[0]["current"],
        "entry": entries,
    }}
    return json.dumps(feed_doc, indent=2, ensure_ascii=False) + "\n"


def render_changelog(advs, feed, tlp):
    cell = lambda s: re.sub(r"\s+", " ", str(s)).replace("|", "\\|").strip()
    rows = []
    for a in advs:
        for r in a["doc"]["document"]["tracking"].get("revision_history") or []:
            rows.append((ts(r.get("date")), a["id"], str(r.get("number", "")),
                         "| {} | [{}]({}) | {} | {} | {} |".format(
                             cell(str(r.get("date", ""))[:10]), cell(a["id"]), a["rel"],
                             cell(a["title"]), cell(r.get("number", "")), cell(r.get("summary", "")))))
    rows.sort(key=lambda r: r[:3], reverse=True)
    header = [
        f"# CISA CSAF {feed} feed changelog (TLP:{tlp.upper()})", "",
        "Generated by `scripts/build_feeds.py` from each advisory's revision history. "
        "Newest first. Do not edit by hand.", "",
        "| Date | Advisory | Title | Version | Change |",
        "|---|---|---|---|---|",
    ]
    return "\n".join(header + [r[3] for r in rows]) + "\n"


def render_provider_metadata(plans, raw_base, policy, keys):
    """CSAF 2.0 provider-metadata.json (§7.1.7): who publishes, where the ROLIE
    feeds are, and which public keys sign. Consumers and aggregators start here.
    Deterministic: last_updated is the newest advisory date, so a rebuild with
    nothing new changes nothing."""
    pm = policy["provider_metadata"]
    repo_base = os.environ.get("METADATA_BASE", "").rstrip("/") or raw_base.rsplit("/" + CSAF_ROOT, 1)[0]
    feeds, newest = [], EPOCH
    for feed, tlp, tlp_dir, advs in plans:
        if not advs:
            continue
        newest = max(newest, max(parse_time(a["current"]) for a in advs))
        feeds.append({"summary": f"{feed} advisories (TLP:{tlp.upper()})", "tlp_label": tlp.upper(),
                      "url": f"{raw_base}/{feed}/{tlp}/{generated_names(feed, tlp)[2]}"})
    doc = {
        "canonical_url": f"{repo_base}/{METADATA}",
        "last_updated": (newest if newest != EPOCH else datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc))
                        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "list_on_CSAF_aggregators": bool(pm.get("list_on_CSAF_aggregators", False)),
        "metadata_version": "2.0",
        "mirror_on_CSAF_aggregators": bool(pm.get("mirror_on_CSAF_aggregators", False)),
        "public_openpgp_keys": [{"fingerprint": k["fingerprint"], "url": f"{repo_base}/{k['file']}"}
                                for k in keys.info],
        "publisher": pm["publisher"],
        "role": pm.get("role", "csaf_trusted_provider"),
    }
    if feeds:
        doc["distributions"] = [{"rolie": {"feeds": feeds}}]
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def metadata_errors(policy):
    pm = policy.get("provider_metadata")
    if not pm:
        return []
    pub = pm.get("publisher") or {}
    errors = [f"csaf-policy.json: provider_metadata.publisher.{k} is missing"
              for k in ("category", "name", "namespace") if not pub.get(k)]
    if pm.get("role", "csaf_trusted_provider") not in ("csaf_publisher", "csaf_provider", "csaf_trusted_provider"):
        errors.append("csaf-policy.json: provider_metadata.role must be csaf_publisher, csaf_provider "
                      "or csaf_trusted_provider")
    if pub.get("category") not in (None, "coordinator", "discoverer", "other", "translator", "user", "vendor"):
        errors.append("csaf-policy.json: provider_metadata.publisher.category must be one of coordinator, "
                      "discoverer, other, translator, user, vendor")
    return errors


def write_if_changed(path, text, changed):
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            if f.read() == text:
                return
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)
    changed.append(path)


def main(argv):
    # --fail-key-days N: fail (not just warn) when a committed key expires
    # within N days. The weekly scheduled run uses it so GitHub emails you.
    fail_days = int(os.environ["FAIL_KEY_DAYS"]) if os.environ.get("FAIL_KEY_DAYS") else None
    if "--fail-key-days" in argv:
        i = argv.index("--fail-key-days")
        fail_days = int(argv[i + 1])
        argv = argv[:i] + argv[i + 2:]
    check_only = argv == ["--check"]
    if argv and not check_only:
        sys.exit(f"usage: {sys.argv[0]} [--check] [--fail-key-days N]")
    raw_base = os.environ.get("RAW_BASE", "").rstrip("/")
    if not check_only and not raw_base:
        print("::error::RAW_BASE (public URL of csaf_files/) must be set", file=sys.stderr)
        sys.exit(1)
    write_changelog = os.environ.get("WRITE_CHANGELOG", "true") != "false"

    policy = load_policy()
    allowed = {t.lower() for t in policy["allowed_tlp"]}
    keys = KeyRing(policy["keys_dir"])
    errors, plans = [], []
    for feed in FEEDS:
        for tlp_dir in sorted(glob.glob(os.path.join(CSAF_ROOT, feed, "*/"))):
            tlp_dir = tlp_dir.rstrip("/" + os.sep)
            tlp = os.path.basename(tlp_dir)
            advs = load_advisories(tlp_dir, feed, tlp, errors, keys)
            if advs and tlp not in allowed:
                errors.append(f"{tlp_dir}: TLP folder '{tlp}' is not allowed by csaf-policy.json "
                              f"({' '.join(sorted(allowed))})")
            plans.append((feed, tlp, tlp_dir, advs))
    seen = {}
    for feed, tlp, tlp_dir, advs in plans:
        for a in advs:
            where = f"{tlp_dir}/{a['rel']}"
            if a["id"] in seen:
                errors.append(f"{a['id']} is published twice: {seen[a['id']]} and {where}")
            seen.setdefault(a["id"], where)
    errors += metadata_errors(policy)
    for days, msg in keys.expiry_problems(int(policy["key_expiry_warn_days"])):
        if fail_days is not None and days <= fail_days:
            errors.append(msg)
        else:
            print(f"::warning::{msg}", file=sys.stderr)
    for e in errors:
        print(f"::error::{e}", file=sys.stderr)
    if errors:
        sys.exit(1)
    n = sum(len(p[3]) for p in plans)
    if check_only:
        print(f"OK: {n} advisories checked")
        return

    changed = []
    for feed, tlp, tlp_dir, advs in plans:
        names = generated_names(feed, tlp)
        paths = {name: os.path.join(tlp_dir, name) for name in names}
        if not advs:
            for p in paths.values():
                if os.path.exists(p):
                    os.remove(p)
                    changed.append(p)
            continue
        write_if_changed(paths["index.txt"], render_index(advs), changed)
        write_if_changed(paths["changes.csv"], render_changes(advs, feed), changed)
        write_if_changed(paths[names[2]], render_rolie(advs, feed, tlp, raw_base), changed)
        if write_changelog:
            write_if_changed(paths["CHANGELOG.md"], render_changelog(advs, feed, tlp), changed)
        elif os.path.exists(paths["CHANGELOG.md"]):
            os.remove(paths["CHANGELOG.md"])
            changed.append(paths["CHANGELOG.md"])
    if policy.get("provider_metadata"):
        os.makedirs(os.path.dirname(METADATA) or ".", exist_ok=True)
        write_if_changed(METADATA, render_provider_metadata(plans, raw_base, policy, keys), changed)
    for p in changed:
        print(f"updated {p}")
    print(f"{n} advisories, {len(changed)} feed file(s) changed")


if __name__ == "__main__":
    main(sys.argv[1:])
