# Actual Trash reference vectors

All keys and randomness are public test data. The [generator](generate.py)
uses Python and OpenSSL independently of the Rust implementation. The message
vectors follow [DESIGN.md §5](../DESIGN.md#5-encrypted-message-format).
The Rust tests check these frames with all three public receiver APIs.

Fields are hexadecimal bytes in wire order except for the ASCII passphrase
and base64url key encodings. File byte `i` is `i % 251`, starting at zero.
Numeric suffixes in field names are decimal indices.

## Reproduction

Run `cargo xtask vectors` to check every text fixture byte for byte.
Use Python 3.9 or later and OpenSSL 4.1.0. On macOS, `xtask` looks for
Homebrew's `openssl@4` when neither `OPENSSL` nor `LIBCRYPTO` is set.
To select an installation explicitly, set `OPENSSL` to the executable
and `LIBCRYPTO` to the shared library.
For example, with Homebrew OpenSSL on Apple Silicon,

```sh
export OPENSSL=/opt/homebrew/bin/openssl
export LIBCRYPTO=/opt/homebrew/opt/openssl/lib/libcrypto.dylib
cargo xtask vectors
cargo xtask vectors --output /tmp/actual-trash-vectors
```

`--output` creates a new directory containing the text fixtures and two
binary files per message. `ciphertext-<case>.bin` holds the encrypted tree
`C`. `message-<case>.bin` holds the complete frame, including padding.

## Keys and detached signatures

- `keys.txt` gives the seed, raw `pk = ek ‖ vk`, its 5547-character encoding
  `public` and two encrypted seeds. `stored` uses the default Argon2id costs
  (65536 KiB, 3 passes, 4 lanes). `stored_custom` uses 81921 KiB, 2 passes
  and 3 lanes. Both authenticate the three big-endian u32 costs and the salt
  as the 28-byte GCM header.
- `sign-<n>.txt` uses that seed and a file of `n` bytes. It records the
  public salt, signing randomness, leaf hashes, root and both encodings.
  `flat` is the first 4659 bytes of `indexed`. The remaining bytes are the
  big-endian file length, root and preorder pairs of child hashes.
  The context is `actual-trash-v1 detached-sig` followed by SHA-512 of `pk`.

## Encrypted messages

Each `encrypt-<case>.txt` records the complete header, intermediate values
and SHA-512 checksums of the tree, padding and complete message. The case
name gives the plaintext length in decimal. A and B have 32-byte seeds
filled with 01 and 02 respectively. A dash denotes a filler slot.

| Case | Slots in wire order | Padding bytes |
|---|---|---:|
| 0 | A | 0 |
| 0-padded | A | 155 |
| 1 | A | 0 |
| 17 | A | 0 |
| 1048575 | B, –, A | 1048591 |
| 1048576 | A | 0 |
| 1048577 | A | 0 |
| 2097152 | A, B | 0 |
| 4194304 | –, A, B, – | 1 |
| 4194305 | B, –, –, A | 0 |

- `sender`, `z` and `rnd` are the sender seed, master secret and signing
  randomness. `metadata` contains `u64(P) ‖ u64(L) ‖ u16(s)`. The sealed
  manifest occupies `header[64..4725]`.
- For each assigned slot `i`, `recipient_i` is the receiver seed, `m_i` the
  encapsulation input, `ct_i` the raw ML-KEM ciphertext and `coins_i` the
  Kemeleon test seed. The slot starts at `4725 + 2032·i` in `header`.
  Its first 1920 bytes must decode to `ct_i`. The header also contains
  every unused slot verbatim.
- For [Kemeleon](https://www.ietf.org/archive/id/draft-irtf-cfrg-kemeleon-02.html#section-4.1)
  the generator enumerates compression preimages in ascending residue order
  and uses the representative bound from [§5.2](../DESIGN.md#52-message-keys-and-recipient-slots).
  For each draw from `[0,n)`, interpret SHA-512 of `coins_i ‖ u64(j)`
  as a big-endian integer. Start `j` at zero per slot and increment after
  every attempt. Reject values at or above `floor(2^512/n)·n` and reduce
  accepted values modulo `n`. Draw once per coefficient, even for a single
  preimage, then once for the representative of each vector.
- `draws_i` records those choices for replay without the Python sampler.
  Each of the five vectors contributes 256 one-byte preimage indices in
  coefficient order followed by the 10-byte little-endian multiplier `m`.
- Node and leaf offsets are relative to the complete frame. Node indices
  follow preorder. Each hash covers the corresponding ciphertext with the
  domain and framing in §5.3. `root` is the value used in the signed digest.
- `dem.txt` records segment keys and the first 33 and last 128 keystream
  bytes of selected 1 MiB segments. The last bytes of node segment 0 and
  first bytes of segment 1 exercise the transition at node 8192 without
  constructing a multi-gigabyte message.
- `discovery.bin` holds three compact benchmark fixtures for empty messages
  with 1,024 slots. Each record contains the 4,725-byte prefix followed by
  A's 2,032-byte slot. The zero-based slot indices are 0, 511 and 1,023.
  The benchmark regenerates the other slots with the same SHAKE256 inputs
  as the generator before timing authentication.

## Rejection and partial results

- `reject.txt` exchanges the signature contexts for the empty inputs.
  Verify must reject `flat` for the empty file. Replacing bytes
  `[64,4725)` of message 0 with `manifest` preserves the GCM tag's validity
  but must fail sender verification before any release.
- In case 4194304, flip the final padding byte or remove it. Complete
  verification must fail even if all plaintext has been released. Removing
  the final two bytes instead truncates the fourth leaf, so the receiver
  can release at most the first three leaves.
- In case 1048575, a receiver holding both identities must select B even
  when A comes first in its key list.
