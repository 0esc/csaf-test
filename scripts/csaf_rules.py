#!/usr/bin/env python3
"""csaf_rules.py: the publishing rules shared by publish_csaf.py (at signing
time), check_advisories.py (the pull request check) and build_feeds.py (the
whole-tree check). Keeping them in one place means a PR is refused for exactly
the reasons the pipeline would refuse it later.

Two kinds of result:
  hard errors   never allowed (wrong TLP, draft, bad revision, bad signature...)
  findings      recommended-practice problems that a maintainer may confirm
                in waivers/<file name>.json (see waivers/README.md)

Policy comes from csaf-policy.json in the repo root (CSAF_POLICY overrides the
path). The ALLOWED_TLP environment variable, if set, overrides allowed_tlp.
"""
import datetime
import glob
import hashlib
import json
import os
import re
import subprocess
import tempfile

FEEDS = ("IT", "OT", "VA")
MAX_BYTES = 50 * 1024 * 1024  # 50 MiB, same limit as the coordinator download
DEFAULT_POLICY = {
    "allowed_tlp": ["WHITE"],
    "allowed_publisher_namespaces": [],
    "max_future_minutes": 10,
    "keys_dir": "keys",
    "key_expiry_warn_days": 90,
    "provider_metadata": None,
}


class RuleError(Exception):
    pass


# ---- basics ------------------------------------------------------------------
def load_policy():
    path = os.environ.get("CSAF_POLICY", "csaf-policy.json")
    policy = dict(DEFAULT_POLICY)
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            policy.update(json.load(f))
    if os.environ.get("ALLOWED_TLP"):
        policy["allowed_tlp"] = os.environ["ALLOWED_TLP"].split()
    if os.environ.get("CSAF_KEYS_DIR"):
        policy["keys_dir"] = os.environ["CSAF_KEYS_DIR"]
    return policy


def parse_time(ts):
    """ISO 8601 -> aware datetime (naive values are taken as UTC), or None."""
    try:
        t = datetime.datetime.fromisoformat(ts)
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)


def file_name(id_):
    """CSAF 2.0 §5.1 file name: lowercase id, anything outside [+-a-z0-9] -> '_'."""
    return re.sub(r"[^+a-z0-9-]", "_", id_.lower()) + ".json"


def sha512_hex(raw):
    return hashlib.sha512(raw).hexdigest()


def sha512_line(path):
    """Same format as cisagov/CSAF .sha512 files: "<hash>  <name>", no newline."""
    with open(path, "rb") as f:
        return f"{sha512_hex(f.read())}  {os.path.basename(path)}"


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise RuleError(f"duplicate JSON key '{k}' (tools disagree on which value wins)")
        out[k] = v
    return out


def strict_loads(raw):
    """Parse advisory bytes: UTF-8, at most 50 MiB, a JSON object, no duplicate keys."""
    if len(raw) > MAX_BYTES:
        raise RuleError(f"file is larger than {MAX_BYTES} bytes")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise RuleError(f"not UTF-8 ({e})")
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicates)
    except ValueError as e:
        raise RuleError(f"not valid JSON ({e})")
    if not isinstance(doc, dict):
        raise RuleError("not a CSAF document (top level is not an object)")
    return doc


def get(doc, *path):
    cur = doc
    for key in path:
        cur = cur.get(key) if isinstance(cur, dict) else None
    return cur


# ---- routing -------------------------------------------------------------------
def route(id_, feed_arg):
    """Feed an advisory goes to. VA- ids always go to IT; with AUTO, ICSA-/ICSMA- -> OT."""
    feed = feed_arg.upper()
    if id_.upper().startswith("VA-"):
        return "IT"
    if feed == "AUTO":
        if id_.upper().startswith(("ICSA-", "ICSMA-")):
            return "OT"
        raise RuleError(f"can't tell the feed from id '{id_}'; pass IT, OT or VA explicitly")
    if feed not in FEEDS:
        raise RuleError(f"unknown feed '{feed}' (expected IT, OT or VA)")
    return feed


def destination(root, doc, feed):
    """csaf_files/<FEED>/<tlp>/<year of initial_release_date>/<id>.json"""
    tr = doc["document"]["tracking"]
    tlp = doc["document"]["distribution"]["tlp"]["label"].lower()
    return os.path.join(root, feed, tlp, tr["initial_release_date"][:4], file_name(tr["id"]))


# ---- hard rules ------------------------------------------------------------------
def _version_key(v):
    """CSAF version: integer ("3") or semantic ("1.2.0"). Returns a comparable tuple."""
    v = str(v)
    if re.fullmatch(r"[0-9]+", v):
        return ("int", (int(v),))
    m = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?", v)
    if m:
        # a pre-release sorts before its release
        return ("semver", (int(m[1]), int(m[2]), int(m[3]), 0 if m[4] else 1, m[4] or ""))
    return None


def document_errors(doc, policy, now=None):
    """Rules on one document by itself. Returns (errors, id) where id may be None."""
    errors = []
    tr = get(doc, "document", "tracking") or {}
    id_ = tr.get("id") if isinstance(tr.get("id"), str) else None
    for label, value in (("/document/tracking/id", id_),
                         ("/document/title", get(doc, "document", "title")),
                         ("/document/distribution/tlp/label", get(doc, "document", "distribution", "tlp", "label")),
                         ("/document/tracking/initial_release_date", tr.get("initial_release_date")),
                         ("/document/tracking/current_release_date", tr.get("current_release_date")),
                         ("/document/tracking/version", tr.get("version"))):
        if not isinstance(value, str) or not value:
            errors.append(f"missing {label}")
    if errors:
        return errors, id_

    if id_.upper().startswith("VA-") and not re.fullmatch(r"VA-[0-9]+(-[0-9]+)*", id_.upper()):
        errors.append(f"VA id '{id_}' must be 'VA-' followed by numbers separated by '-' (e.g. VA-26-302-01)")
    tlp = doc["document"]["distribution"]["tlp"]["label"]
    if tlp not in policy["allowed_tlp"]:
        errors.append(f"TLP '{tlp}' is not allowed (allowed: {' '.join(policy['allowed_tlp'])})")
    if tr.get("status") == "draft":
        errors.append("tracking.status is 'draft'; only final or interim advisories are published")

    now = now or datetime.datetime.now(datetime.timezone.utc)
    limit = now + datetime.timedelta(minutes=int(policy["max_future_minutes"]))
    dates = [("initial_release_date", tr["initial_release_date"]),
             ("current_release_date", tr["current_release_date"])]
    dates += [(f"revision_history[{i}].date", r.get("date"))
              for i, r in enumerate(tr.get("revision_history") or []) if isinstance(r, dict)]
    for label, value in dates:
        t = parse_time(value)
        if t is None:
            errors.append(f"{label} '{value}' is not an ISO 8601 date-time")
        elif t > limit:
            errors.append(f"{label} {value} is in the future")
    if _version_key(tr["version"]) is None:
        errors.append(f"tracking.version '{tr['version']}' is neither an integer nor semantic version")
    return errors, id_


def revision_errors(new, old):
    """Rules for replacing a published copy `old` with `new` (both parsed docs)."""
    errors = []
    nt, ot = new["document"]["tracking"], old["document"]["tracking"]
    if nt["id"] != ot["id"]:
        errors.append(f"tracking.id changed from '{ot['id']}' to '{nt['id']}'")
    if parse_time(nt["initial_release_date"]) != parse_time(ot.get("initial_release_date")):
        errors.append(f"initial_release_date changed from {ot.get('initial_release_date')} to "
                      f"{nt['initial_release_date']}; it must stay the same across revisions")
    old_cur = parse_time(ot.get("current_release_date"))
    if old_cur is not None and parse_time(nt["current_release_date"]) <= old_cur:
        errors.append(f"current_release_date {nt['current_release_date']} is not later than the published "
                      f"copy's ({ot.get('current_release_date')}). Bump the revision before re-publishing.")
    nv, ov = _version_key(nt["version"]), _version_key(ot.get("version", ""))
    if nv and ov:
        if nv[0] != ov[0]:
            errors.append(f"tracking.version changed scheme ('{ot['version']}' -> '{nt['version']}')")
        elif nv[1] <= ov[1]:
            errors.append(f"tracking.version '{nt['version']}' is not higher than the published "
                          f"'{ot['version']}'")
    key = lambda r: (str(r.get("number")), parse_time(r.get("date")))
    old_hist = [key(r) for r in ot.get("revision_history") or [] if isinstance(r, dict)]
    new_hist = [key(r) for r in nt.get("revision_history") or [] if isinstance(r, dict)]
    missing = [n for n, d in old_hist if (n, d) not in new_hist]
    if missing:
        errors.append(f"revision_history entries {', '.join(missing)} from the published copy were removed "
                      "or had their number/date changed; revisions may only add entries")
    return errors


def same_id_elsewhere(root, id_, dest):
    """Other advisory files under root with the same tracking.id (any feed, TLP or year)."""
    hits = []
    for path in glob.glob(os.path.join(root, "*", "*", "*", "*.json")):
        if os.path.normpath(path) == os.path.normpath(dest):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                if get(json.load(f), "document", "tracking", "id") == id_:
                    hits.append(path)
        except (OSError, ValueError):
            continue
    return hits


# ---- findings (confirmable) ------------------------------------------------------------
def policy_findings(doc, policy):
    ns = get(doc, "document", "publisher", "namespace")
    allowed = policy.get("allowed_publisher_namespaces") or []
    if not allowed:
        return [{"test": "policy_publisher", "path": "/document/publisher/namespace",
                 "message": "allowed_publisher_namespaces is empty in csaf-policy.json; publisher not checked"}]
    if ns not in allowed:
        return [{"test": "policy_publisher", "path": "/document/publisher/namespace",
                 "message": f"publisher namespace '{ns}' is not in allowed_publisher_namespaces"}]
    return []


# ---- signatures ------------------------------------------------------------------------
class KeyRing:
    """The public keys committed in keys/*.asc, in a throwaway keyring, so a
    signature is only accepted if it was made by one of them."""

    def __init__(self, keys_dir):
        self.keys = sorted(glob.glob(os.path.join(keys_dir, "*.asc")))
        self.error = None
        self.info = []
        self._tmp = tempfile.TemporaryDirectory()
        self.ring = os.path.join(self._tmp.name, "keys.gpg")
        if not self.keys:
            self.error = (f"no public signing key in {keys_dir}/ (commit the output of "
                          f"'gpg --armor --export <fingerprint>' as {keys_dir}/<name>.asc)")
            return
        data = b"".join(open(k, "rb").read() for k in self.keys)
        p = subprocess.run(["gpg", "--batch", "--quiet", "--homedir", self._tmp.name, "--dearmor"],
                           input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if p.returncode != 0 or not p.stdout:
            self.error = f"could not read the public keys in {keys_dir}/: {p.stderr.decode(errors='replace')}"
            return
        with open(self.ring, "wb") as f:
            f.write(p.stdout)
        # Primary key of each file: fingerprint and expiry (None = never expires).
        for k in self.keys:
            q = subprocess.run(["gpg", "--batch", "--homedir", self._tmp.name, "--with-colons", "--show-keys", k],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            pub = None
            for line in q.stdout.splitlines():
                f = line.split(":")
                if f[0] == "pub":
                    pub = {"file": k, "expires": int(f[6]) if f[6] else None, "fingerprint": None}
                    self.info.append(pub)
                elif f[0] == "fpr" and pub and pub["fingerprint"] is None:
                    pub["fingerprint"] = f[9]

    def expiry_problems(self, warn_days, now=None):
        """[(days_left, message)] for committed keys that expire within warn_days (or already have)."""
        now = (now or datetime.datetime.now(datetime.timezone.utc)).timestamp()
        out = []
        for k in self.info:
            if k["expires"] is None:
                continue
            days = int((k["expires"] - now) // 86400)
            when = datetime.datetime.fromtimestamp(k["expires"], datetime.timezone.utc).date()
            if days < 0:
                out.append((days, f"signing key {k['fingerprint']} ({k['file']}) EXPIRED on {when}; "
                                  "extend it, then update the secret and keys/"))
            elif days <= warn_days:
                out.append((days, f"signing key {k['fingerprint']} ({k['file']}) expires on {when} "
                                  f"({days} days); extend it, then update the secret and keys/"))
        return out

    def verify(self, path):
        """None if path.asc is a good signature on path by a committed key, else the reason."""
        if self.error:
            return self.error
        if not os.path.isfile(path + ".asc"):
            return "missing .asc signature"
        p = subprocess.run(["gpgv", "--homedir", self._tmp.name, "--keyring", self.ring, "--status-fd", "1",
                            path + ".asc", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if p.returncode == 0 and "[GNUPG:] VALIDSIG" in p.stdout:
            return None
        return "signature (.asc) does not verify against the keys in keys/"
