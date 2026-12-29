# omega-sigillo-strati — Layered Bound Seal (LBS), specification v0.2.0

Status: draft of this repository, 2026-12-29. v0.2.0 adds the stamped seal of §10; seals, key files and containers are
those of v0.1.0, and the version they carry stays `0.1.0`. v0.2.0 refuses more: an Ed25519 key of mixed order (§6), an
Ed25519 `R` that is not canonical or of small order (§7), JSON nested deeper than 512 levels (§6). Not an IETF or NIST document. The native format is OURS and therefore
**closed by construction**: anything this text does not allow is refused with a named reason.

The key words MUST, MUST NOT, SHOULD are used as in RFC 2119 / RFC 8174.

## 1. Purpose and scope

A seal is N >= 2 independent signatures over the same **data**, by algorithms of different families, each under its own
key and in its own field, all bound to the full set of public keys, algorithm identifiers and the profile. A seal is valid
**only if every layer verifies** (N of N). There is no threshold and no "one is enough" mode.

### 1.1 Data only — never keys, never certificates (NORMATIVE)

1. A seal signs data. It MUST NOT be used to sign, attest or certify a public key of another party, a certificate, a
   certificate signing request, or any field of a certificate. A seal is not a certificate and carries no certificate.
2. There is no certification authority: the verifier obtains the trusted public keys by other means (pinned file).
3. An implementation MUST refuse to sign, and MUST refuse to report as valid, content that it recognises as one of:
   an X.509 certificate or CRL or certificate request (DER, also followed by other bytes, as OpenSSL reads it; or PEM
   armour `CERTIFICATE`, `X509 CERTIFICATE`, `X509 CRL`, `CERTIFICATE REQUEST`, `NEW CERTIFICATE REQUEST`,
   `TRUSTED CERTIFICATE`); a SubjectPublicKeyInfo (DER, same rule, or PEM `PUBLIC KEY`); any other PEM armour whose label
   ends in `PUBLIC KEY`; a JWK or JWK Set (JSON object, also after a UTF-8 BOM, with member `kty`, or with member `keys`
   whose array holds such objects); OpenSSH public keys or certificates (content whose every line, comments and blank
   lines aside, carries a key type followed by a blob of that type, options allowed as in `authorized_keys`); a key file
   of this format (§6). Refusal reason: `CONTENT_REFUSED`.
4. Recognition is best effort, only for the forms of rule 3 ("where recognisable"). A PEM armour with one of those
   labels is refused anywhere in the first 64 KiB, also inside other text: ordinary text that quotes such a header line
   is refused, and a JSON object with a top-level `kty` member is refused even when it is not a key. Not recognised:
   such an object after the first 64 KiB, nested deeper than 512 levels, inside an archive, a document, a JSON array or nested member, in another
   encoding (bare base64, UTF-16, PKCS#7) or in formats not listed (OpenPGP keys, RFC 4716 `SSH2 PUBLIC KEY` files);
   rule 1 still applies to the user.

## 2. Algorithm registry (closed)

| id (u8) | name | standard in force (checked 2026-12-29) | public key | signature |
|---:|---|---|---:|---:|
| 1 | `ed25519` | RFC 8032 §5.1 (pure Ed25519); FIPS 186-5 | 32 | 64 |
| 2 | `ml-dsa-44` | FIPS 204 (13 Aug 2024), pure ML-DSA, hedged | 1312 | 2420 |
| 3 | `ml-dsa-65` | FIPS 204 | 1952 | 3309 |
| 5 | `slh-dsa-sha2-128s` | FIPS 205 (13 Aug 2024), pure SLH-DSA, hedged | 32 | 7856 |

Any other id is `UNKNOWN_ALG`. Id 4 is reserved and refused. FN-DSA (Falcon) is NOT in the registry: FIPS 206 is not a
final standard on 2026-12-29 (the NIST CSRC FIPS list shows FIPS 205, 204, 203 as the newest final FIPS; the page
`/pubs/fips/206/final` returns 404) and the installed `cryptography` 51.0.1 has no FN-DSA.

## 3. Profiles (closed)

| id (u8) | name | layers, in this order | why (see bench/results.json) |
|---:|---|---|---|
| 1 | `base` | ed25519, ml-dsa-44 | smallest signature of the classical+lattice pairs measured (2 484 B of signatures) |
| 2 | `medio` | ed25519, ml-dsa-65 | same layers as RFC 10073 `id-MLDSA65-Ed25519-SHA512`, NIST category 3 for the lattice layer |
| 3 | `lungo` | ed25519, ml-dsa-65, slh-dsa-sha2-128s | a third family that relies only on hash functions: still holds if curves and lattices both fall |

Ed25519 is the classical layer of every profile: measured smaller than ECDSA P-256/P-384, much faster than P-384 and
close to P-256 (two runs of the bench: Ed25519 verification 0.136 and 0.122 ms, P-256 0.126 and 0.110 ms), deterministic
(no per-signature nonce from the RNG), one signature encoding (no `(r, n-s)` malleability of ECDSA).
`slh-dsa-sha2-128s` was preferred to `-128f` for size (7 856 vs 17 088 B); signing is slower (bench).

A profile fixes the number, the order and the algorithms of the layers. Any other id is `UNKNOWN_PROFILE`.

## 4. Binding and signed bytes

All integers are unsigned big-endian. `||` is concatenation. `P` = profile id (u8), `n` = number of layers.

    B   = SHA-512( "OSS-v1/bind" || u8(P) || u8(n) || for i in 0..n-1: u8(alg_i) || u16(len(pk_i)) || pk_i )
    M_i = "OSS-v1/msg" || 0x00 || u8(P) || u8(i) || u8(alg_i) || B || data
    ctx_i = "OSS-v1/" || name(alg_i)        (ASCII; used as the FIPS 204 / FIPS 205 context string)

Layer i signs `M_i` with algorithm `alg_i` (Ed25519: no context; ML-DSA and SLH-DSA: pure mode with context `ctx_i`).
Layers are independent: no signature contains, encrypts, nests or signs another signature.

- **Anti-stripping / anti-addition:** removing or adding a layer changes `n` and `B`, so every remaining layer fails.
- **Anti-downgrade:** the profile id is in `B` and in every `M_i`; the verifier takes the profile from its pinned public
  keys (§6) and refuses a seal of another profile (`PROFILE_MISMATCH`).
- **Anti-key-substitution:** every public key is in `B`; replacing any key changes `B` for every layer.
- **Domain separation:** the prefix, the profile, the layer index, the algorithm id and the context differ from any
  other use of the same keys; a layer is not a valid signature of the bare data.
- **No prehash:** `data` is signed in full by each algorithm (each one applies its own hashing). The seal does not
  depend on the collision resistance of one shared message digest (contrast RFC 10073 §2.1, which signs SHA-512(M)).
  Cost: each layer reads the whole data (bench measures 1 KiB and 1 MiB).

## 5. Native seal encoding (closed)

    seal  = "OSS" || 0x01 || u8(P) || u8(n) || layer_0 || ... || layer_{n-1}
    layer = u8(alg_i) || u16(len(sig_i)) || sig_i

Rules, each with its refusal reason:
- fewer than 6 bytes or a layer cut short: `TRUNCATED`; first three bytes not `OSS`: `BAD_MAGIC`; version byte not 1:
  `BAD_VERSION`; profile not in §3: `UNKNOWN_PROFILE`; `n` not equal to the profile's layer count: `BAD_LAYER_COUNT`;
  algorithm id not in §2: `UNKNOWN_ALG`; algorithm id not the one the profile has at that position (reordered, swapped,
  duplicated layers): `LAYER_ORDER`; `len(sig_i)` not the fixed size of §2: `BAD_SIG_LENGTH`; bytes after the last
  layer: `TRAILING_BYTES`.
- A seal is at most 65 535 bytes per layer by construction (u16) and has exactly one encoding.

## 6. Key files (closed JSON)

UTF-8 JSON object, no duplicate member names, no other members, base64url without padding (RFC 4648 §5), canonical
(re-encoding the decoded bytes gives the same text). JSON is read closed, here and in §8.1: also refused are a byte order
mark, more than 512 nested levels, an integer of more than 4 300 digits, a number that is not finite, a lone surrogate or a
noncharacter in a string.

Public keys: `{"format": "oss-public-keys", "version": "0.1.0", "profile": <name>, "keys": {<alg name>: <b64url pk>}}`
— `keys` has exactly the algorithms of the profile, each of the length of §2.

Private keys: `{"format": "oss-private-keys", "version": "0.1.0", "profile": <name>, "keys": {<alg name>: <b64url>}}`
with Ed25519: the 32-byte private key; ML-DSA: the 32-byte seed (FIPS 204 `xi`); SLH-DSA: the 64-byte FIPS 205
private key `SK.seed || SK.prf || PK.seed || PK.root` (the root is recomputed and must match).
Private files are written with mode 0600 (POSIX); on Windows, while the file is still empty, its inherited entries
are removed and full control is granted to OWNER RIGHTS (S-1-3-4), SYSTEM and Administrators only, never to an
account named by the environment. A seal never contains private key bytes.

Wrong member, type, length, encoding, profile or algorithm: `BAD_KEYS` with the reason in the text. An Ed25519 public
key is `BAD_KEYS` when it does not decode as RFC 8032 §5.1.3 says (y >= 2^255 - 19, x = 0 with the sign bit set, not on
the curve), when its point has order 1, 2, 4 or 8, and when its point is outside the subgroup of order L (mixed order).
Under a key of small order a signature can verify for data nobody signed (with the identity point, R = identity and S = 0
verify for any data). Under a key of mixed order its owner can make a seal that is valid for a library on the cofactored
equation of RFC 8032 §5.1.7 and not valid for one on the cofactorless equation.

## 7. Verification

Input: data (bytes), seal, pinned public keys. Steps in this order; the first failure decides the reason:
1. parse the public keys (§6) → `BAD_KEYS`;
2. parse the seal (§5) → reasons of §5;
3. seal profile equal to the keys' profile → else `PROFILE_MISMATCH`;
4. content rule §1.1 → `CONTENT_REFUSED`;
5. verify every layer i over `M_i` with `pk_i` → any failure: `LAYER_INVALID` (the result lists every layer's outcome).
   ed25519: `S < L`, `R` decodes as RFC 8032 §5.1.3 says and is not of small order, and the cofactorless equation
   `[S]B = R + [k]A` holds. With A in the subgroup of order L (§6), a verifier on the cofactored equation gives the same
   answer when it also refuses an `R` outside that subgroup;
6. if a layer's algorithm cannot be evaluated here (no SLH-DSA backend, or a `cryptography` whose backend has no
   ML-DSA) → `BACKEND_UNAVAILABLE` (never "valid", never "not valid").

Result: `ok`, `profile`, `layers` (list of `[name, true|false|null]`), `code` (`OK` or the reason), `reason` (text).

## 8. Standard containers (same keys, same binding B)

Native format stays the reference. The same seal can be carried in two standard envelopes so that existing tools can
transport and parse it. In the containers the rules of the container apply to unknown content (below).

Identifiers (IANA registries read 2026-12-29):

| layer | JOSE `alg` | COSE `alg` |
|---|---|---|
| ed25519 | `Ed25519` (RFC 9864 §2.2) | -19 (RFC 9864 §2.2) |
| ml-dsa-44 | `ML-DSA-44` (RFC 9964) | -48 (RFC 9964) |
| ml-dsa-65 | `ML-DSA-65` (RFC 9964) | -49 (RFC 9964) |
| slh-dsa-sha2-128s | **not assigned** | **not assigned** (draft-ietf-cose-sphincs-plus-13, 2026-12-20, read 2026-12-29; IESG state since 2026-12-20 "Approved-announcement to be sent::AD Followup", not an RFC; it requests -61, still TBD) |

So the profile `lungo` has no standard container: refused with `NO_IANA_ID`. RFC 9964: the ML-DSA context MUST be empty
in JOSE/COSE; domain separation there comes from the protected header, which carries B. The draft for SLH-DSA has the
same rule (§5 of -13: "ctx MUST be the empty string" for the algorithms it registers).

### 8.1 JWS JSON General Serialization (RFC 7515 §7.2.1)

    {"payload": b64url(data), "signatures": [{"protected": b64url(H_i), "signature": b64url(sig_i)}, ...]}
    H_i = {"alg": <JOSE alg>, "crit": ["oss"], "oss": {"bind": b64url(B), "profile": <name>, "v": "0.1.0"}}

Each signature is the JWS signature of `ASCII(protected_i || "." || payload)`. `oss` is listed in `crit` (RFC 7515
§4.1.11): a JWS library that does not understand it MUST reject — the binding cannot be silently dropped.
Verifier rules: exactly one signature per profile layer, identified by `alg`, in any order; `oss` equal in every
header and equal to the B computed from the pinned keys; a `crit` member naming a parameter other than `oss`:
refused (RFC 7515 §4.1.11); other unprotected or protected parameters not in `crit`: ignored as RFC 7515 requires, and
**reported** in the result notes; duplicate member names: refused (RFC 7515 §5.2 allows rejection).

### 8.2 COSE_Sign (RFC 9052 §4.1), tag 98

    COSE_Sign = 98([ bstr(body_protected), {}, bstr(data), [ [ bstr({1: alg}), {}, bstr(sig_i) ], ... ] ])
    body_protected = {2: ["oss"], "oss": {"bind": B, "profile": <name>, "v": "0.1.0"}}

Each signature is over `Sig_structure = ["Signature", body_protected, sign_protected, h'', data]` (RFC 9052 §4.4).
CBOR is deterministically encoded (RFC 8949 §4.2.1). Decoder: definite lengths only (indefinite: `UNSUPPORTED_CBOR`),
duplicate map keys refused, unknown header labels not in `crit` ignored and reported, unknown label in `crit` refused.

## 9. Security claims and limits

- Against an attacker who breaks one family (has its private key), a seal of any profile stays unforgeable as long as
  any other layer's algorithm holds; `lungo` holds if both curves and lattices fall, as long as SHA-2 holds.
- Not claimed: protection if the verifier's pinned keys are wrong; key management; revocation; the time of a seal without a
  stamp of §10.
- SLH-DSA (only needed for `lungo`) is computed by liboqs (C) when its shared library is found, else by the optional
  pure-Python `slh-dsa` 0.2.5 (LGPL-3.0-or-later). The format does not depend on which: both pass the NIST ACVP vectors
  in `vectors/` and verify each other's seals. Every SLH-DSA signature is verified by the signer before it is returned
  (a fault while signing a hash-based scheme can leak a forgery); if it does not verify: `BACKEND_UNAVAILABLE`.
  A private key read with liboqs is checked by signing and verifying once under `PK.seed || PK.root` (same `BAD_KEYS`
  rule as §6). A liboqs is used only after it verifies one NIST ACVP answer and refuses its tampered copy.
  Neither backend is claimed constant-time here.

## 10. Stamped seal: proof of time (v0.2.0)

A seal says who signed, not when. A stamped seal carries one RFC 3161 time-stamp token of a time-stamping authority
(TSA): the data, the seal and the keys it is bound to existed at the time of the token. It is what is left to show that
a seal was made before an algorithm of its layers fell. The seal inside is the native one of §5, unchanged; the JWS and
COSE forms are not stamped by this version.

    stamped = "OST" || 0x01 || u32(len(token)) || token || seal
    T       = 0x58 0xCB || "OSS-v1/time" || B || SHA-512(data) || SHA-512(seal)

`token` is the DER `TimeStampToken` (RFC 3161 §2.4.2), 1 to 1 048 576 bytes; its `messageImprint` is the hash of T
(SHA-512 in the requests made here; SHA-256 and SHA-384 are read too). B is the one of §4 for the pinned keys. T hashes
the data and the keys again: the stamp holds them also if every signature of the seal can be forged later. The bytes
58 CB are the CBOR head of the 203 that follow, as RFC 9921 §3.1.1 stamps a byte string.

Verification, with the trust anchors of the TSA (PEM) given by the verifier:
1. first four bytes `OST` 0x01, else the input is read as a seal; fewer than 8 bytes or a token cut short: `TRUNCATED`;
   a token of 0 or of more than 1 048 576 bytes: `TIME_INVALID`;
2. the seal is verified as §7 says; a seal that is not valid gives its own reason;
3. the token: DER, one signer whose certificate is only for time-stamping, a chain to one of the anchors valid at the
   time of the token, keys still admitted on the day of the check, imprint of T, a time not more than 300 seconds after the clock of the check: else `TIME_INVALID`. Anchors that are not
   readable PEM certificates: `BAD_ANCHORS`. The token and its path follow rule 6 of `docs/TIMESTAMP.md` of pq-scitt
   0.5.0, which does this check;
4. a stamped seal verified without anchors: `TIME_NOT_CHECKED`, and a seal without a stamp verified with anchors:
   `TIME_MISSING`. Neither is "valid". Without pq-scitt installed: `BACKEND_UNAVAILABLE`. An implementation that does not
   read tokens, as `interop/js`, does steps 1 and 2 and answers `TIME_NOT_CHECKED`, never `OK`.

A violation that is proved comes before a check that is missing: the result is `TIME_INVALID`, not
`BACKEND_UNAVAILABLE`, when the token is wrong and a layer cannot be evaluated. The result adds `time` (the time of the
token plus its accuracy when stated, rounded up to the second, UTC: the seal existed by then) and `tsa` (the name in the
signer's certificate), only when the token holds.

Limits: the TSA is trusted for the time, and its own signature is classical (RSA or ECDSA) for the TSAs known here. No
revocation check of its certificates. No renewal: a stamp is worth as long as its algorithms and keys are admitted, and a
later stamp over the stamped file is not part of this format.
