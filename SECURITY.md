# Security policy

Please report vulnerabilities **privately**, not in a public issue or pull request:
use GitHub's "Report a vulnerability" button on the Security tab of this repository (private vulnerability reporting).

Useful in a report: the file and function, an input that shows the problem, what you expected and what happened,
and the commit you tested.

In scope: a seal, key file, JWS or COSE input that `verify` accepts when SPEC.md says it must be refused (or the
reverse); a layer that can be stripped, added, reordered or reused under other keys without every layer failing; a
crash or hang on untrusted input; a time-stamp accepted for another seal, data or keys, or ignored without a word; a liboqs that computes SLH-DSA wrongly and is still used; a private key written where
it should not be; content that SPEC §1.1 refuses (certificates, keys) and that `sign` signs anyway.

There is no bug bounty.

Supported versions: the latest commit of the default branch (no release has been tagged yet).

Platforms in the CI (`.github/workflows/ci.yml`): Linux x64 and ARM64 and Windows x64 with Python 3.10 to
3.14, macOS ARM and Intel with 3.10 and 3.14, Windows ARM64 with 3.11 and 3.14, with and without the optional parts (SLH-DSA, time-stamp); liboqs built from source on the same systems.
What the last run showed is on the Actions tab; this file does not claim it.
