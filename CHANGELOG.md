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
- SPEC §8 read again on draft-ietf-cose-sphincs-plus-13 (20 December 2026): SLH-DSA still has no assigned COSE or JOSE
  identifier, so `lungo` stays native only.
- Release and PyPI workflows (tag, SHA256SUMS, provenance attestation); `SOURCES.json` watches pq-scitt too.
