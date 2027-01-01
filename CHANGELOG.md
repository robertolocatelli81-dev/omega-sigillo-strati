# Changelog

## 0.2.1 (2027-01-01)

- Security: a private key given to `sigillo` by mistake as an argument, in the place of a file's name, of a value or of a subcommand, was
  repeated in the error, so on the screen and in the log of a CI; 0.2.0 has the defect. Now it is a usage error, exit 2, nothing is read or
  written and the key is not repeated. The form of a key: a PEM, 43 or more hexadecimal or base64 digits, a list of 31 or more bytes, a secret
  seed of Stellar; what is not recognised is in the README. A name with that form that is not there is refused too; for a file write `./` before it.
- The same for the programs of this repository: `interop/js/verify.mjs`, `tools/` and `bench/`. `tools/make_vectors.py` and
  `tools/make_refusals.py` wrote a file with the key as its name.
- `src/sigillo_strati/_nucleo` is omega-nucleo-comune 0.11.2, with its `arguments.py`. Seals and the other exit codes do not change, nor do the
  verdicts, but on a Python without the C module of `json`, up to 3.11: there a key file or a JWS with a digit that is not 0-9 or an escape as
  `\u+061`, which is not JSON (RFC 8259), was read; now it is `BAD_KEYS` or `MALFORMED_JWS`, as it was on every other Python.
- The extra `time` is pq-scitt 0.7.1 (was 0.6.0): with another version, 0.6.0 too, a stamped seal is `BACKEND_UNAVAILABLE`, so install the extra again.
- CI: the release build runs at every push, without the release, so a bad pin of its tools is seen before a tag.

## 0.2.0 (2026-12-30): a seal with a proof of time

The first version meant for a release. Seals, key files, JWS and COSE forms of 0.1.0 (never released, on the default
branch since December 2026) are read and written as before: the version they carry stays `0.1.0`, and the published
vectors have not changed.

- New: the stamped seal of SPEC §10, a native seal with one RFC 3161 time-stamp token over the data, the seal and the
  public keys. `time_request`, `attach_stamp`, `verify_stamped`; `sigillo time-request`, `time-attach` and
  `verify --tsa-ca`. The token is checked by pq-scitt 0.6.0 (extra `time`; with another version `BACKEND_UNAVAILABLE`). Results have two more members, `time` and
  `tsa`, null without a verified stamp.
- Changed: the command line refuses (exit 2) an option given twice, where the last one won in silence, and an option
  written by a prefix.
- Security: an Ed25519 public key of mixed order (outside the subgroup of order L) is `BAD_KEYS`, and an Ed25519 `R` of small
  order is not valid. With such a key, or with an `R` outside the subgroup under a good key, the owner of the key could make
  one seal that the Python verifier refused and the JavaScript one of this repository accepted. Someone without the private
  key could not make a seal with it. The check is the one of omega-nucleo-comune 0.11.0, copied in
  `src/sigillo_strati/_nucleo`. Tests: `vectors/oss-0.2.0.json`, read by both verifiers.
- `interop/js` refuses the same keys and the same `R`; for a small-order key it now answers `BAD_KEYS`, before
  `LAYER_INVALID`. It verifies the seal
  inside a stamped seal and answers `TIME_NOT_CHECKED`: it does not read tokens.
- Security: `interop/js` applies every rule of the SPEC with the same reasons as the Python verifier, and is a module
  (`lbs.mjs`) with `verify.mjs` as its runner. Before, it answered `OK` where Python refuses: a JWS with a member twice or
  with `alg` in the unprotected header too, which anyone can write from a valid JWS; a COSE_Signature whose unprotected
  header is not a map; key files whose base64url is not canonical; content that §1.1 refuses.
  `tools/differential.py` compares the two on generated inputs, in the CI.
- Security: a CBOR map key `true` was read by the Python verifier as the label 1 (`alg`); only integers and text are labels
  now. A COSE `crit` in an unprotected header is `MALFORMED_COSE` (RFC 9052 §3.1).
- Security: every certificate named by the signing-certificate attributes of a time-stamp token must be of the path of its
  signer, as `openssl ts -verify` asks, and an attribute that names others leaves out none of the path below the anchor,
  which `openssl ts -verify` does not ask; pq-scitt 0.6.0 checks both, 0.5.0 read the first name only.
- Changed: certificates, CRLs, requests and public keys in DER are recognised by their shape (SPEC §1.1 rule 5), no more by
  what the installed `cryptography` can load: more is refused, whatever the algorithm, and an RSAPublicKey is named; one
  whose modulus is under 1 024 bits, which 0.1.x refused when the installed library loaded it, is no more refused (an
  ECDSA signature has the same shape).
  SPEC §8 lists the reasons of the two containers in their order.
- `verify_stamped` with a clock that is not an integer of seconds is `MALFORMED_INPUT`, no more `TIME_INVALID`. An empty
  argument on the command line (`--tsa-ca=`) is refused (exit 2).
- JSON is read with the same limits on every Python (512 levels, SPEC §6); before, the depth was the one at which the
  Python in use gave up.
- The command line reads regular files only, up to 4 GiB, and standard input up to the same length: a FIFO without a
  writer blocked it for ever.
- SPEC §8 read again on draft-ietf-cose-sphincs-plus-13 (20 December 2026): SLH-DSA still has no assigned COSE or JOSE
  identifier, so `lungo` stays native only.
- Release and PyPI workflows (tag, SHA256SUMS, provenance attestation); `SOURCES.json` watches pq-scitt too.
