# Confirmed findings (waivers)

`check-pr` runs every CSAF 2.0 test on each advisory a pull request adds or
changes. The schema, the mandatory tests (§6.1) and the publishing rules must
pass. Nothing can waive them.

The optional tests (§6.2), the informative tests (§6.3: URL checks, spell
check and so on) and the publisher allow-list produce **findings**. A finding
also fails the check until it is either fixed in the advisory or confirmed
here by a maintainer, for a false positive or something that is correct as
it is.

## How to confirm

The failing `check-pr` run prints a ready-made file in its log and job
summary. Commit it as `waivers/<advisory file name>.json` to the PR's branch,
replacing every `TODO` with the real reason:

```json
{
  "advisory": "VA-26-314-90",
  "sha512": "<sha512 of the exact advisory JSON>",
  "confirmed": [
    {
      "test": "informativeTest_6_3_8",
      "path": "/document/notes/0/text",
      "message": "\"Fortinet\" is misspelled",
      "reason": "Vendor name, spelled correctly"
    }
  ]
}
```

- `test` and `path` must match the finding. Use `"path": "*"` to confirm every
  finding from that test in this advisory. `message` is optional. If you give
  it, it must match exactly.
- `reason` is required. An empty reason, or one starting with `TODO`, fails
  the check.
- `sha512` ties the confirmation to that exact file. If the advisory changes,
  including a new revision, the old confirmations no longer apply and any
  findings have to be confirmed again.

Errors can never be confirmed. A file here is reviewed like any other change.
With "Require review from Code Owners" on, a maintainer has to approve it.
