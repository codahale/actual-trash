# Actual Trash reference vectors

All keys and randomness are public test data. The [generator](generate.py)
uses Python and OpenSSL independently of the Rust implementation. The message
vectors follow [DESIGN.md §5](../DESIGN.md#5-encrypted-message-format).
The Rust tests check these frames with all three public receiver APIs
(`decrypt`, `authenticate`, and `decrypt_reader`).

Fields are hexadecimal bytes in wire order except for the ASCII passphrase
and base64url key encodings. File byte `i` is `i % 251`, starting at zero.
Numeric suffixes in field names are decimal indices.

## Reproduction

Run `cargo xtask vectors` to check every text fixture and `discovery.bin` byte
for byte. Use Python 3.9 or later and OpenSSL 4.1.0. On macOS, `xtask` looks
for Homebrew's `openssl@4` when neither `OPENSSL` nor `LIBCRYPTO` is set.
To select an installation explicitly, set `OPENSSL` to the executable
and `LIBCRYPTO` to the shared library.
For example, with Homebrew OpenSSL on Apple Silicon,

```sh
export OPENSSL=/opt/homebrew/opt/openssl@4/bin/openssl
export LIBCRYPTO=/opt/homebrew/opt/openssl@4/lib/libcrypto.dylib
cargo xtask vectors
cargo xtask vectors --output /tmp/actual-trash-vectors
```

`--output` creates a new directory containing the text fixtures, `discovery.bin`,
and two binary files per message. `body-<case>.bin` holds the `B`-byte encrypted
body (`ct_0`, plus `chunk_1…chunk_{n-1}` when `L > 16 MiB`). `message-<case>.bin`
holds the complete frame, including header, body, padding, and trailer.

## Keys and detached signatures

- `keys.txt` gives the 64-byte seed (`00 01 … 3f`), raw `pk = ek ‖ vk`, its
  5547-character encoding `public`, and two 231-character encrypted seeds.
  `stored` uses the default Argon2id costs (65536 KiB, 3 passes, 4 lanes).
  `stored_custom` uses 81921 KiB, 2 passes, and 3 lanes. Both use at-rest format
  version `1`, the raw UTF-8 passphrase, a 29-byte header
  (`u8(1) ‖ u32(m) ‖ u32(t) ‖ u32(p) ‖ salt`), and a 64-byte key commitment
  `kcm`, authenticating `header ‖ kcm` as GCM associated data over the 64-byte
  seed (173 raw bytes).
- `sign-<n>.txt` uses that seed and a file of `n` bytes (1 MiB leaves). It
  records the public salt, signing randomness, leaf hashes, root, and both
  encodings. Leaf, internal node, and empty-file hashes are domain-separated by
  `actual-trash-v1 hash:detached:{leaf,node,empty}`, with `FileLeaf` framing
  `u64(i) ‖ u64(|X|) ‖ X`. `flat` is the first 4723 bytes of `indexed`
  (`pkh(pk) ‖ salt ‖ σ`, where `pkh(pk) = SHA-512("actual-trash hash:public-key" ‖ pk)`).
  The remaining bytes are the big-endian file length,
  root, and preorder pairs of child hashes. The signing context is
  `actual-trash-v1 sig:detached` followed by `pkh(pk)`.

## Encrypted messages

Each `encrypt-<case>.txt` records the complete header, intermediate values,
per-chunk headers and trailer (when multi-chunk), and SHA-512 checksums of the
body, padding, and complete message. The case name gives the plaintext length in
decimal. The sender uses the `keys.txt` seed (`00 01 … 3f`), while recipients
A and B have 64-byte seeds filled with `01` and `02`, respectively. A dash
denotes a dummy entry.

| Case | Entries in wire order | Padding bytes |
|---|---|---:|
| 0 | A | 0 |
| 0-padded | A | 214 |
| 1 | A | 0 |
| 17 | A | 0 |
| 16777215 | B, –, A | 16777231 |
| 16777216 | A | 0 |
| 16777217 | A | 0 |
| 33554432 | –, A, B, – | 1 |
| 33554433 | B, –, –, A | 0 |

- `sender`, `z`, and `rnd` are the 64-byte sender seed, 64-byte master secret,
  and 32-byte header signing randomness. `metadata_0` is 143 bytes:
  `pkh(pk_S) ‖ u16(s) ‖ u32(|ct_0|) ‖ u8(is_final) ‖ u64(p_if_final) ‖ H_0`.
  The 4786-byte sealed manifest occupies `header[64..4850]`.
- For each assigned entry `i`, `recipient_i` is the 64-byte receiver seed, `m_i`
  the encapsulation input, `ct_i` the raw ML-KEM ciphertext, and `coins_i` the
  Kemeleon test seed. The 2104-byte entry starts at `4850 + 2104·i` in `header`.
  Its first 1960 bytes must decode to `ct_i`. The header also contains every
  dummy entry verbatim.
- For [Kemeleon](https://www.ietf.org/archive/id/draft-irtf-cfrg-kemeleon-02.html#section-4.1)
  (`t = 140`, 392 bytes per polynomial) the generator enumerates compression
  preimages in ascending residue order and uses the representative bound from
  [§5.2](../DESIGN.md#52-message-keys-and-recipient-entries).
  For each draw from `[0,n)`, interpret SHA-512 of `coins_i ‖ u64(j)`
  as a big-endian integer. Start `j` at zero per entry and increment after
  every attempt. Reject values at or above `floor(2^512/n)·n` and reduce
  accepted values modulo `n`. Draw once per coefficient, even for a single
  preimage, then once for the representative of each vector.
- `draws_i` records those choices for replay without the Python sampler.
  Each of the five vectors contributes 256 one-byte preimage indices in
  coefficient order followed by the 18-byte little-endian multiplier `m`
  (1370 bytes total).
- Chunk offsets are relative to the complete frame. Chunk `0` records
  `chunk_body_key_0`, `chunk_offset_0`, and `h_0`. Multi-chunk cases
  (`L > 16 MiB`) also record `chunk_hdr_key_i`, `chunk_body_key_i`,
  `chunk_offset_i`, 13-byte `chunk_meta_i`, `chunk_d_i`, `chunk_rnd_i`,
  `chunk_sig_i`, and 4656-byte sealed `chunk_hdr_i` for `i ≥ 1`, along with
  `trailer_key`, `trailer_d`, `trailer_rnd`, `trailer_sig`, and the 4659-byte
  sealed `trailer`.
- `dem.txt` records the 32-byte stream key `k`, chunk header and body keys with
  the first 33 and last 128 keystream bytes of 16 MiB chunks `0`, `1`, and
  `2^24 − 1`, padding keys with the first 33 and last 128 keystream bytes of
  16 MiB padding segments `0`, `1`, and `2^25 − 1`, and `trailer_key`.
- `discovery.bin` holds three compact benchmark fixtures for empty messages
  with 1024 entries. Each record contains the 4850-byte prefix followed by
  A's 2104-byte entry (20862 bytes total). The zero-based entry indices are 0,
  511, and 1023. Before timing authentication, the benchmark regenerates each
  dummy entry `i` as 2104 bytes of `SHAKE256("filler" ‖ u64(i) ‖ "slot-<index>")`,
  matching the generator.

## Rejection and partial results

- `reject.txt` exchanges ML-DSA signing contexts while preserving valid GCM
  authentication tags:
  - `flat` signs the empty file with `actual-trash-v1 sig:header`
    instead of `"actual-trash-v1 sig:detached" ‖ pkh(pk)`. Verify must reject it.
  - Replacing bytes `header[64..4850]` of message `0` with `manifest` (signed with the
    detached context) or `manifest_chunk` (signed with `actual-trash-v1 sig:chunk`)
    preserves the manifest GCM tag's validity but must fail sender verification
    before any release.
  - Replacing bytes `msg[chunk_offset_1..chunk_offset_1 + 4656]` of message
    `16777217` with `chunk_hdr` (signed with `actual-trash-v1 sig:header`) preserves
    the chunk-header GCM tag but must fail chunk `1` verification, releasing at
    most chunk `0`.
  - Replacing the final 4659 bytes of message `16777217` with `trailer`
    (signed with `actual-trash-v1 sig:chunk`) preserves the trailer GCM tag but must
    fail trailer verification on completion and on range reads.
- In case `33554432`, flip the single padding byte immediately preceding the
  trailer or remove bytes from the trailer. Complete verification must fail
  even if all plaintext has been released. Corrupting or truncating chunk `1`
  allows the receiver to release at most chunk `0`.
- In case `16777215`, a receiver holding both identities must select B even
  when A comes first in its key list.
