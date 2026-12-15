# Actual Trash v1 reference vectors

All keys and randomness here are public test data. Values are hexadecimal in
byte order, except for the ASCII passphrase and the two base64url key encodings.
Lengths use big-endian u64. Files of length `n` have byte `i % 251` at each
zero-based offset `i`.

- `keys.txt` gives the seed and resulting public and encrypted keys. The
  passphrase is already in NFC.
- `sign-<n>.txt` uses that seed, the indicated file length in decimal and the
  supplied ML-DSA randomness. Each vector includes all leaf hashes, the root
  digest and the full detached signature.
- `dem.txt` uses a 1 MiB + 33 byte body. It records the first two segment keys,
  the key at index 2^28 − 1, the first 33 ciphertext bytes of each segment and
  SHA-512 of the complete ciphertext.
- `encrypt-<n>.txt` gives two recipient seeds in wire order, the sender seed,
  master secret and per-operation randomness. The header contains both
  ML-KEM ciphertexts. The complete message is the concatenation of the
  header, the DEM applied to the indicated file with the recorded keys,
  and the trailer. SHA-512 checksums cover the ciphertext and complete
  message so multi-megabyte strings need not be stored twice.

These values were generated independently of the Rust implementation with
Python's hashlib and hmac for SHA-512 and HKDF, and OpenSSL 4.1.0 for seeded
ML-KEM and ML-DSA key generation, ML-KEM encapsulation, ML-DSA signing with
explicit test entropy, Argon2id, AES-GCM and AES-CTR.

## Reproduction

Run `python3 vectors/generate.py` to check every text fixture byte for byte.
Use Python 3.9 or later and OpenSSL 4.1.0. Set `OPENSSL` to the executable
and `LIBCRYPTO` to the shared library if the system defaults differ.
For example, with Homebrew OpenSSL on Apple Silicon,

```sh
export OPENSSL=/opt/homebrew/bin/openssl
export LIBCRYPTO=/opt/homebrew/opt/openssl/lib/libcrypto.dylib
python3 vectors/generate.py
python3 vectors/generate.py --output /tmp/actual-trash-vectors
```

`--output` creates a new directory with the text fixtures and the full
`ciphertext-<n>.bin` and `message-<n>.bin` files. The latter are the exact
input bytes for decryption. Each ML-KEM ciphertext is the first 1568 bytes
of its 1680-byte block, starting at byte 67 of the message.

## Verification and decryption

S is the key from `keys.txt`. A and B are the keys derived from
`recipient_0` and `recipient_1` in each encryption vector. Lists below are
in caller order. The wire order is A, B.

| Operation | Input | Identities | Accepted senders or signers | Expected result |
|---|---|---|---|---|
| Verify | Each detached signature and its file | — | A, S, S | S at index 1 |
| Verify | Each detached signature and its file | — | A | Reject |
| Decrypt | Each complete message | B, A | B, S | S, A, original body |
| Decrypt | Each complete message | B | B, S | S, B, original body |
| Decrypt | Each complete message | B, A | B | Reject |
| Decrypt | Each complete message | S | B, S | Reject |
| Verify | Empty file and `signature` from `reject.txt` | — | A, S, S | Reject |
| Decrypt | Empty-body message with `trailer` from `reject.txt` | A | S | Reject |

The two signatures in `reject.txt` use the correct digest and the other
operation's ML-DSA context. The replacement trailer has a valid GCM tag.
Decryption rejection returns no plaintext or identities.
