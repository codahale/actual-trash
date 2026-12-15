# Actual Trash v1 reference vectors

All keys and randomness here are public test data. Values are hexadecimal in
byte order, except for the ASCII passphrase and the two base64url key encodings.
Lengths use big-endian u64. Files of length `n` have byte `i % 251` at each
zero-based offset `i`.

- `keys.txt` gives the seed and resulting public and encrypted keys. The
  passphrase is already prepared.
- `sign-<n>.txt` uses that seed, the indicated file length in decimal and the
  supplied ML-DSA randomness. Each vector includes all leaf hashes, the root
  digest and the full detached signature.
- `dem.txt` uses a 1 MiB + 33 byte body. It records the first two segment keys,
  the key at index 2^28 − 1, the first 33 ciphertext bytes of each segment and
  SHA-512 of the complete ciphertext.

These values were generated independently of the Rust implementation with
Python's hashlib and hmac for SHA-512 and HKDF, and OpenSSL 4.1.0 for seeded
ML-KEM and ML-DSA key generation, ML-DSA signing with explicit test entropy,
Argon2id, AES-GCM and AES-CTR.
