# omega-sigillo-strati

**Problem:** a signature made today with one algorithm stops protecting your data the day that algorithm breaks — a
curve falls to a quantum computer, a lattice scheme falls to a new attack. Two signatures side by side do not fix it if
an attacker can strip one, swap a key, or relabel the bundle as a weaker one.

This repository is a **layered bound seal (LBS)** over data: 2 or 3 independent signatures of different families
(Ed25519, ML-DSA, SLH-DSA), each in its own field, all over bytes bound to **every** public key, every algorithm id and
the profile. Valid only if **every** layer verifies. Specification: [SPEC.md](SPEC.md) v0.2.0 (closed by construction).

## Demo (30 seconds)

```bash
pip install .                      # needs only "cryptography" (>= 48); for the SLH-DSA profile: liboqs (C) or ".[lungo]"
sigillo keygen --profile base --out keys.json --public pub.json
echo "invoice 42, total 100.00 EUR" > invoice.txt
sigillo sign   --keys keys.json --in invoice.txt --out invoice.oss
sigillo verify --public pub.json --in invoice.txt --seal invoice.oss      # VALID [OK] ... exit 0
echo "invoice 42, total 900.00 EUR" > invoice.txt
sigillo verify --public pub.json --in invoice.txt --seal invoice.oss      # NOT VALID [LAYER_INVALID] ... exit 1
```

Same seal in standard containers: `sigillo sign --format jws` (RFC 7515 JSON General Serialization, two signatures)
or `--format cose` (RFC 9052 COSE_Sign, tag 98). `verify` detects the format.

## When was it sealed: a time-stamp (since 0.2.0)

A seal says who signed, not when. With the reply of an RFC 3161 time-stamping authority (TSA) the seal, the data and the
keys are shown to have existed by that time (SPEC §10), and that stays true if an algorithm of the seal falls later:

```bash
pip install ".[time]"              # pq-scitt 0.5.0 reads and checks the token, offline
sigillo time-request --public pub.json --in invoice.txt --seal invoice.oss --out invoice.tsq
curl -H 'Content-Type: application/timestamp-query' --data-binary @invoice.tsq "$TSA_URL" -o invoice.tsr
sigillo time-attach --public pub.json --in invoice.txt --seal invoice.oss --reply invoice.tsr --tsa-ca tsa-root.pem --out invoice.ost
sigillo verify --public pub.json --in invoice.txt --seal invoice.ost --tsa-ca tsa-root.pem
```

The TSA receives a hash, not the data. `--tsa-ca` is the root certificate of the TSA you trust. A stamped seal verified
without it is `TIME_NOT_CHECKED` (exit 74), a seal without a stamp verified with it is `TIME_MISSING` (exit 1): neither is
valid. On 2026-12-29 a seal stamped by DigiCert's public TSA (`medio`, 9 447 bytes with the token) verified here, and
`openssl ts -verify` accepted the same token over the bytes SPEC §10 describes.

In Python:

```python
from sigillo_strati import generate, sign, verify, verify_stamped
keys = generate("base")
seal = sign(data, keys)
r = verify(data, seal, keys.public)      # r.ok, r.profile, r.layers, r.code, r.reason
r = verify_stamped(data, stamped, keys.public, open("tsa-root.pem", "rb").read())   # and r.time, r.tsa
```

Exit codes: 0 valid, 1 not valid, 2 malformed input, 74 check not executable (optional library missing, a time-stamp not checked, a
`cryptography` without ML-DSA, a file that exists but cannot be read or written, or any other failure such as out of
memory: a crash is never reported as "not valid").

## Profiles

| profile | layers | seal bytes | still unforgeable if (measured, bench) |
|---|---|---:|---|
| `base` | Ed25519 + ML-DSA-44 | 2 496 | curves fall, or lattices fall |
| `medio` | Ed25519 + ML-DSA-65 | 3 385 | curves fall, or lattices fall |
| `lungo` | Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s | 11 244 | curves **and** lattices fall (the hash-based layer holds) |

## Bench (measured 2026-12-29, `bench/bench.py` → `bench/results.json`)

One x86_64 machine, Python 3.11.2, cryptography 51.0.1, with other work running on it (load 3.8 on 8 cores; the medians of
a second run were up to 1.65 times these): compare the rows, they are not the speed of an idle machine. Medians of 300
runs (single algorithms), 100 (combined) or, with SLH-DSA, 3 signing and 5 verification runs (10 with liboqs 0.17.0),
message 1 KiB; p25–p75 in `results.json`. Each verifier passed a positive control first (valid accepted, tampered refused).

| scheme | public key B | signature B | sign ms | verify ms |
|---|---:|---:|---:|---:|
| ECDSA P-256 | 65 | 71 | 0.048 | 0.126 |
| ECDSA P-384 | 97 | 103 | 0.677 | 1.61 |
| Ed25519 | 32 | 64 | 0.049 | 0.136 |
| ML-DSA-44 | 1 312 | 2 420 | 0.245 | 0.080 |
| ML-DSA-65 | 1 952 | 3 309 | 0.389 | 0.127 |
| ML-DSA-87 | 2 592 | 4 627 | 0.482 | 0.210 |
| SLH-DSA-SHA2-128s (pure Python) | 32 | 7 856 | 3 714 | 4.16 |
| SLH-DSA-SHA2-128f (pure Python) | 32 | 17 088 | 172 | 10.53 |
| Composite RFC 10073 MLDSA65-ECDSA-P384 (cryptovalid) | 2 049 | 3 413 | 6.18 ¹ | 1.79 |
| Composite RFC 10073 MLDSA65-Ed25519 | 1 984 | 3 373 | 0.426 | 0.448 |
| cryptovalid SPEC §15 two-field hybrid Ed25519+ML-DSA-65 | 1 984 | 3 373 | 0.417 | 0.248 |
| **LBS base** | 1 344 | 2 496 | 1.03 ¹ | 0.686 |
| **LBS medio** | 1 984 | 3 385 | 1.27 ¹ | 0.807 |
| **LBS lungo** (SLH-DSA pure Python) | 2 016 | 11 244 | 3 938 ¹ | 4.94 |
| SLH-DSA-SHA2-128s (liboqs C) | 32 | 7 856 | 676 | 0.587 |
| **LBS lungo** (SLH-DSA liboqs) | 2 016 | 11 244 | 629 ¹ | 1.74 |

¹ includes the verification the signer runs before returning the seal.

1 MiB message (median ms, sign / verify): Composite MLDSA65-Ed25519 2.47 / 2.60; LBS medio 22.59 / 10.30;
LBS base 19.49 / 10.17. LBS signs the data in full with each algorithm (no shared prehash): on large data it is slower.

Attacks run against each verifier (the attacker holds the private key of the broken family and forges on new data):

| attack | single alg | composite RFC 10073 | §15 two fields | LBS base/medio | LBS lungo |
|---|---|---|---|---|---|
| curve broken | accepted (Ed25519, P-384) | refused | refused if PQ pinned; accepted if not, as its SPEC §15 rule 4 states | refused | refused |
| lattice broken | accepted (ML-DSA-65) | refused | refused | refused | refused |
| curve **and** lattice broken | — | **accepted** | — | **accepted** | refused |
| one layer stripped and relabelled to a lower profile | — | n/a | accepted without pin (stated, §15 rule 4) | n/a | refused |
| a component used alone as a signature of the data | — | refused | accepted without pin (stated, §15 rule 4) | refused | refused |
| shared message prehash collision-broken (16-bit simulation) | — | **accepted** (SHA-512 prehash) | **accepted** (SHA-256 self_hash) | not simulated ² | not simulated ² |

The §15 column is a model written from cryptovalid's SPEC §15 text, not its verifier; that SPEC already states (rule 4)
that a removed post-quantum signature is refused only by the verifier's pin or by a pack manifest that claims it. These
rows restate a documented design choice of cryptovalid, not a defect found here.

² LBS has no shared prehash, so the bench had nothing to weaken: the LBS row is the colliding pair checked with the real
hashes, the same as the composite's control row. Why LBS resists a collision attack on SHA-512 is by design, not measured:
its Ed25519 layer hashes the signer's fresh `R` before the data (RFC 8032), so a collision found in advance does not
move it. Its ML-DSA layer hashes a public prefix and the data (FIPS 204 `mu`, SHAKE256): a SHAKE256 collision would
move that layer, and then only the Ed25519 layer (and the SLH-DSA layer in `lungo`) would stand.

## Verdict per profile (only what the numbers above say)

- **LBS base vs composite:** RFC 10073 also defines `id-MLDSA44-Ed25519-SHA512` (read 2026-12-11); by the RFC's
  encoding (`mldsaSig || tradSig`) its signature is 2 420 + 64 = 2 484 B, 12 B less than LBS base. Not run here
  (cryptovalid verifies only the ML-DSA-65/87 composites), so no time comparison for that pair. Same break
  resistance for one family.
- **LBS medio vs composite MLDSA65-Ed25519 (same two algorithms):** 12 bytes larger (format header), slower
  (above); no shared prehash whose collision moves both layers (by design, ² above: the simulation was run on the
  composite only); **wins** on carriage: JWS and COSE have registered
  identifiers for its layers (RFC 9864, RFC 9964), none exist for composite signatures in the IANA JOSE/COSE registries
  read 2026-12-11. **Loses** on standardisation: RFC 10073 is an IETF Proposed Standard, LBS is a format of this
  repository.
- **LBS lungo:** the only scheme measured here that refuses forgery when curves and lattices both fall; it costs 11 244
  B and 629 ms to sign with liboqs (3 938 ms with the pure-Python library). No JOSE/COSE identifier exists for SLH-DSA yet, so
  `lungo` is native format only.
- **vs the §15 two-field hybrid:** same bytes and speed class; LBS refuses stripping and component reuse by
  construction; §15 does it when the verifier pins the PQ key or a manifest claims it, as its rule 4 states.

## What is verified, and how

- 134 Python tests with both SLH-DSA backends and pq-scitt, none skipped (132 without liboqs, 8 of them skipped; 128
  with `cryptography` alone, 19 of them skipped; counted 2026-12-29), unit + generative (every truncation, every value of every header byte, random bit
  flips, layer removal/duplication/swap/transplant, key substitution, profile downgrade, key-file mutations at every level,
  JWS/COSE structure mutations, CBOR round trips). Mutation run: **55 of 55 mutants killed** (`tools/mutants.py`,
  result in `tools/mutants_result.json`); the review of 2026-12-11 ran 51 more mutants by hand: the 9 that survived
  for lack of a test now have one (`tests/test_review_20261211.py`), 3 are equivalent; the review of 2026-12-12 ran
  30 more on the liboqs lines and on its own fixes: the 9 that survived now have a test
  (`tests/test_review_20261212.py`), none is left alive.
- Published vectors `vectors/oss-0.1.0.json` (test keys derived from a published rule) and `vectors/oss-0.2.0.json` (keys of
  small and mixed order, `R` outside the subgroup, stamped seals) are verified by an **independent verifier in JavaScript**
  (`interop/js/verify.mjs`, @noble/curves + @noble/post-quantum): 41 of 41 expectations met, including the SLH-DSA layer
  produced by a different SLH-DSA implementation.
- Run on macOS ARM64 (2026-12-29): Python 3.10 to 3.14, with `cryptography` alone and with slh-dsa and pq-scitt; on
  Linux x86_64 (2026-12-29): Python 3.11 with liboqs 0.17.0 (built with SLH-DSA-SHA2-128s only), slh-dsa and pq-scitt.
- Version 0.1.0, run locally on Linux x86_64 (2026-12-12): Python 3.10, 3.11, 3.13 and 3.14 with liboqs 0.16.0 and slh-dsa,
  Python 3.11 with liboqs 0.17.0 (the version the CI builds) and slh-dsa, and Python 3.11 without any SLH-DSA backend. The CI workflow (`.github/workflows/ci.yml`) is set to run on every push to
  any branch, on pull requests and every Thursday: Linux x64/ARM and Windows x64 with Python 3.10–3.14, macOS ARM/Intel
  with 3.10 and 3.14 (the author runs the versions between on a Mac before a release), Windows ARM with 3.11 and 3.14,
  with and without the optional part, and liboqs built from source on each of those systems (job `veloce`). Its run
  49401932862 (commit 342ddf6, the one before this paragraph was written) ended on 2026-12-15 with 59 of 59 jobs
  green, at its second attempt: in the first, 3 macOS jobs were cancelled before they started. What the last run
  showed is on the Actions tab; this file does not claim it.

## Limits

- Not a standard; nothing else reads the native format. The JWS/COSE forms carry a critical `oss` header: generic
  JOSE/COSE libraries reject it unless told to accept it, by design (the binding must not be dropped silently).
- SLH-DSA (profile `lungo`) runs on liboqs (C, MIT; its SLH-DSA code is slhdsa-c of PQ Code Package, whose upstream
  maintenance liboqs lists as "Best effort", OQS support tier 3) when its shared library is found (`OSS_LIBOQS` =
  path, or the system search), else on `slh-dsa` 0.2.5 (pure Python, LGPL-3.0-or-later, slow). `OSS_SLH_BACKEND=liboqs|pure` forces one. Neither is claimed
  constant-time here. Both pass the NIST ACVP vectors of SLH-DSA-SHA2-128s kept in `vectors/` (keyGen 10, sigGen 14,
  sigVer 14; on liboqs, keyGen by feeding the NIST seeds as its randomness) and verify each other's seals; the
  library is opened with ctypes, never downloaded or built by this package (the liboqs-python binding would fetch and build liboqs at import when it is missing, so it is not used).
  Before a liboqs is used it must verify one NIST answer and refuse its tampered copy: a liboqs 0.16.0 built on Windows
  without its toolchain file computes SLH-DSA with the wrong byte order (it refuses valid NIST signatures and even its
  own); such a library is not used (auto falls back to pure Python; forced liboqs gives `BACKEND_UNAVAILABLE`).
  liboqs 0.17.0 assumes little-endian under MSVC by itself; the check stays, for any build.
  A signature that is not 7856 bytes long is refused before liboqs sees it (liboqs 0.16.0 read out of bounds on a
  short SLH-DSA signature, fixed in 0.17.0, its PR #2587).
- The "hash broken" rows are simulations (a 16-bit truncation of the prehash) of the composite and of the §15 model
  only, not an attack on SHA-2; nothing in LBS was weakened (note ² above).
- Times come from one machine and one run of the bench. An LBS verification includes the check of `R` in Python (SPEC §7);
  the check of a public key runs once per key and process, and is not in these medians.
- A seal signs data only. It refuses to sign certificates, certificate requests, public keys, JWKs, OpenSSH keys and
  certificates and its own key files in the forms SPEC §1.1 lists; other forms are not recognised (SPEC §1.1 rule 4),
  and ordinary text that quotes a PEM header line in its first 64 KiB is refused.
- No key management or revocation: the verifier must pin the right public keys.
- The time of a stamped seal rests on the TSA, whose signature is classical (RSA, for the DigiCert one tried). Its
  certificates are not checked for revocation, and a stamp is not renewed. The JWS and COSE forms carry no stamp, and the
  JavaScript verifier does not read the token: for a stamped seal whose seal is valid it answers `TIME_NOT_CHECKED`.

Licence: Apache-2.0 (see LICENSE, NOTICE).
