# Changelog

## 0.2.0 (unreleased): a seal with a proof of time

The first version meant for a release. Seals, key files, JWS and COSE forms of 0.1.0 (never released, on the default
branch since December 2026) are read and written as before: the version they carry stays `0.1.0`, and the published
vectors have not changed.

- New: the stamped seal of SPEC §10, a native seal with one RFC 3161 time-stamp token over the data, the seal and the
  public keys. `time_request`, `attach_stamp`, `verify_stamped`; `sigillo time-request`, `time-attach` and
  `verify --tsa-ca`. The token is checked by pq-scitt 0.5.0 (extra `time`). Results have two more members, `time` and
  `tsa`, null without a verified stamp.
- Changed: the command line refuses (exit 2) an option given twice, where the last one won in silence, and an option
  written by a prefix.
- Security: an Ed25519 public key of mixed order (outside the subgroup of order L) is `BAD_KEYS`, and an Ed25519 `R` of small
  order is not valid. With such a key, or with an `R` outside the subgroup under a good key, the owner of the key could make
  one seal that the Python verifier refused and the JavaScript one of this repository accepted. Someone without the private
  key could not make a seal with it. The check is the one of omega-nucleo-comune 0.10.0, copied in
  `src/sigillo_strati/_nucleo`. Tests: `vectors/oss-0.2.0.json`, read by both verifiers.
- `interop/js` refuses the same keys and the same `R`; for a small-order key it now answers `BAD_KEYS`, before
  `LAYER_INVALID`. It verifies the seal
  inside a stamped seal and answers `TIME_NOT_CHECKED`: it does not read tokens.
- JSON is read with the same limits on every Python (512 levels, SPEC §6); before, the depth was the one at which the
  Python in use gave up.
- The command line reads regular files only, up to 4 GiB, and standard input up to the same length: a FIFO without a
  writer blocked it for ever.
- SPEC §8 read again on draft-ietf-cose-sphincs-plus-13 (20 December 2026): SLH-DSA still has no assigned COSE or JOSE
  identifier, so `lungo` stays native only.
- Release and PyPI workflows (tag, SHA256SUMS, provenance attestation); `SOURCES.json` watches pq-scitt too.
