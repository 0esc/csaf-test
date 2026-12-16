# Public signing keys

Every `.asc` signature in `csaf_files/` must verify against one of the public
keys in this folder (`*.asc`). The PR check (`check-pr`), the feed rebuild and
the publish job all refuse a signature that doesn't.

Add your key once:

```bash
gpg --armor --export <FINGERPRINT> > keys/csaf-signing-public.asc
```

Only the **public** key goes here. Never commit the private key.

When you rotate keys, add the new public key next to the old one and keep the
old one as long as advisories signed with it are still published. Changes to
this folder need a code owner's review (`.github/CODEOWNERS`).
