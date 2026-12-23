# SHRINCS test data

These files are test data only; the Go implementation in the parent directory
does not read them at run time.

- `verify.csv` (156 rows: 66 valid, 90 invalid) and `verify_long.csv` (10 rows:
  2 valid, 8 invalid) are the published SHRINCS 0.2.0 verifier vectors from
  [`anthropics/crypto-notes`](https://github.com/anthropics/crypto-notes),
  `notes/000011-bitcoin-upgrade/scripts/vectors/`. They are dual-licensed by
  that repository under MIT or CC0 1.0. `TestPublishedVectors` runs every row,
  including the wrong-length fields and single-fault invalid signatures, and
  also checks that `VerifyStateless` refuses every stateful row.
- `reference_sign.json` was generated with the reference Python implementation
  in the same note (`scripts/shrincs/shrincs.py`, loaded through
  `reference.py`) and pins key generation and both signing modes byte for byte
  for four cases: balanced depth 2 (deterministic stateless, randomized
  stateless with an explicit `opt_rand`, and states 0–3), unbalanced depth 3
  with an empty message and context, and unbalanced depth 1 with a 200-byte
  message and the maximum 255-byte context. `TestReferenceSigner` reproduces
  every field, including the secret key, public key, signature bytes, and
  deterministic/randomized nonce behaviour.
