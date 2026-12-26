# Actual Trash reference vectors

All keys and randomness are public test data. The [generator](generate.py)
uses Python and OpenSSL independently of the Rust implementation. The message
vectors follow [MESSAGES.md §5](../MESSAGES.md#5-encrypted-message-format), and
the key and keyring vectors follow [KEYS.md](../KEYS.md).
The Rust tests check these frames with all three public receiver APIs
(`decrypt`, `authenticate`, and `decrypt_reader`).

Fields are hexadecimal bytes in wire order except for the ASCII passphrase
and base64url key encodings. File byte `i` is `i % 251`, starting at zero.
Numeric suffixes in field names are decimal indices.

## Reproduction

Run `cargo xtask vectors` to check every text fixture and `discovery.bin` byte
for byte. Use Python 3.9 or later and OpenSSL 4.1.0 or later. On macOS, `xtask`
looks for Homebrew's `openssl@4` when neither `OPENSSL` nor `LIBCRYPTO` is set.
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
body (`ct_0`, plus `rec_1…rec_{n-1}` when `L > 16 MiB`). `message-<case>.bin`
holds the complete frame, including header, body, padding, and trailer.

## Keys and detached signatures

- `keys.txt` gives the 96-byte `SLH-DSA-SHAKE-256s` seed (`00 01 … 5f`), derived
  128-byte `sk` and 64-byte identity `vk`, two independent 64-byte `ML-KEM-1024`
  seeds (`kem_seed_0`, `kem_seed_1`) with validity windows and `pkh_kem` digests,
  the signed `.pub` public key sets (`public` with 2 KEM keys sorted in ascending
  `ek` byte order, and `public_signing_only` with `c = 0`), and encrypted
  keyring envelopes (`keyring_envelope` with default Argon2id 65536 KiB / 3
  passes / 4 lanes, `keyring_envelope_custom` with 81921 KiB / 2 passes / 3
  lanes, and `keyring_envelope_empty` for an empty payload, over the canonical
  v1 binary `keyring_payload` holding `sk`, both KEM seeds, and nickname
  `alice`).
- `sign-<n>.txt` uses the `keys.txt` identity key and a file of `n` bytes
  (1 MiB leaves). It records the public salt, `SLH-DSA` signing randomness
  `rnd`, leaf hashes, root, and both encodings. Leaf, internal node, and
  empty-file hashes are domain-separated by
  `actual-trash-v1 hash:detached:{leaf,node,empty}`, with `FileLeaf` framing
  `u64(i) ‖ u64(|X|) ‖ X`. `flat` is 29,889 bytes (`u8(0) ‖ vk ‖ salt ‖ σ`),
  and `indexed` replaces the leading tag with `u8(1)` and appends `u64(L) ‖
  root ‖ outboard`. The signing context is `actual-trash-v1 sig:detached`.

## Subkeys and WOTS+ hypertree

- `dem.txt` records the 32-byte stream key `k`, subtree certificate keys for
  `(1, 0)`, `(1, 63)`, `(2, 0)`, `(2, 4095)`, `(3, 0)`, `(3, 1)`, and
  `(3, 262143)`, chunk header and body keys with the first 33 and last 128
  keystream bytes of 16 MiB chunks `0`, `1`, and `2^24 − 1`, padding keys with
  the first 33 and last 128 keystream bytes of 16 MiB padding segments `0`, `1`,
  and `2^25 − 1`, and `trailer_key`.
- `hypertree.txt` records standalone ephemeral WOTS+ (`n = 32`, `w = 16`,
  `len = 67`) and 4-layer height-6 hypertree test vectors over `SHA-512_256t`,
  covering base-16 + checksum encoding, `PRF_sk`, `F`, `T_pk`, `H_node`,
  `ht_root = root(0, 0)`, `trailer_pk = wots_pk(0xFF, 0, 0)`, subtrees `(1, 0)`,
  `(2, 0)`, `(3, 0)`, and `(3, 1)` (exercising the `j = 64` layer-3 subtree
  rollover), and sealed boundary certificates.

## Encrypted messages

Each `encrypt-<case>.txt` records the complete header, intermediate values,
ephemeral hypertree boundary certificates, per-chunk headers and trailer (when
multi-chunk), and SHA-512 checksums of the body, padding, and complete message.
The case name gives the plaintext length in decimal. The sender uses the
`keys.txt` identity (`00 01 … 5f`). Recipient A has identity seed `01 × 96` and
KEM seed `01 × 64`, A2 shares A's identity with a second KEM seed `11 × 64`,
and recipient B has identity seed `02 × 96` and KEM seed `02 × 64`. A dash
denotes a dummy entry.

| Case | Entries in wire order | Padding bytes |
|---|---|---:|
| 0 | A | 0 |
| 0-padded | A | 521 |
| 1 | A | 0 |
| 17 | A | 0 |
| 16777215 | B, –, A | 16777231 |
| 16777216 | A | 0 |
| 16777217 | A | 0 |
| 33554432 | –, A, B, – | 1 |
| 33554433 | B, –, A2, A | 0 |

- `sender_slh_seed`, `vk_s`, `z`, and `rnd` are the 96-byte sender SLH-DSA
  seed, 64-byte sender identity, 64-byte master secret, and 32-byte header
  signing randomness. `metadata_0` is 271 bytes:
  `vk_S ‖ u16(s) ‖ u32(|ct_0|) ‖ u8(is_final) ‖ u64(p_if_final) ‖ H_R ‖ H_0 ‖ ht_root ‖ trailer_pk`.
  The 30,079-byte sealed manifest occupies `header[64..30143]`.
- For each assigned entry `i`, `recipient_vk_i` is the 64-byte recipient
  identity, `recipient_kem_seed_i` the 64-byte ML-KEM seed, `pkh_kem_i` the
  64-byte `pkh_kem(ek_R)`, `m_i` the encapsulation input, `ct_i` the raw ML-KEM
  ciphertext, and `coins_i` the Kemeleon test seed. The 2,104-byte entry starts
  at `30143 + 2104·i` in `header`. Its first 1,960 bytes must decode to `ct_i`.
  The header also contains every dummy entry verbatim.
- For [Kemeleon](https://www.ietf.org/archive/id/draft-irtf-cfrg-kemeleon-02.html#section-4.1)
  (`t = 140`, 392 bytes per polynomial) the generator enumerates compression
  preimages in ascending residue order and uses the representative bound from
  [§5.2](../MESSAGES.md#52-message-keys-and-recipient-entries).
  For each draw from `[0,n)`, interpret SHA-512 of `coins_i ‖ u64(j)`
  as a big-endian integer. Start `j` at zero per entry and increment after
  every attempt. Reject values at or above `floor(2^512/n)·n` and reduce
  accepted values modulo `n`. Draw once per coefficient, even for a single
  preimage, then once for the representative of each vector.
- `draws_i` records those choices for replay without the Python sampler.
  Each of the five vectors contributes 256 one-byte preimage indices in
  coefficient order followed by the 18-byte little-endian multiplier `m`
  (1,370 bytes total).
- Chunk offsets are relative to the complete frame. Chunk `0` records
  `chunk_body_key_0`, `chunk_offset_0`, and `h_0`. Multi-chunk cases
  (`L > 16 MiB`) also record `tree_seed`, `ht_root`, `trailer_pk`, sealed
  subtree certificates `cert_{l}_{t}` and roots `root_{l}_{t}`,
  `chunk_hdr_key_i`, `chunk_body_key_i`, `chunk_record_offset_i`,
  `chunk_hdr_offset_i`, 13-byte `chunk_meta_i`, 32-byte `chunk_salt_i`,
  32-byte `chunk_d_i`, 2,144-byte `chunk_wots_sig_i`, 192-byte
  `chunk_auth_path_i`, and 2,397-byte sealed `chunk_hdr_i` for `i ≥ 1`, along
  with `trailer_key`, 32-byte `trailer_d`, 2,144-byte `trailer_wots_sig`, and
  the 2,176-byte sealed `trailer`.
- `discovery.bin` holds three compact benchmark fixtures for empty messages
  with 1,024 entries. Each record contains the 30,143-byte prefix followed by
  A's 2,104-byte entry (96,741 bytes total). The zero-based entry indices are 0,
  511, and 1,023. Before timing authentication, the benchmark regenerates each
  dummy entry `i` as 2,104 bytes of `SHAKE256("filler" ‖ u64(i) ‖ "slot-<index>")`,
  matching the generator.

## Rejection and partial results

- `reject.txt` exercises domain-separation, identity-misbinding, and WOTS+
  address-separation rejections:
  - `flat_header_ctx` and `flat_pubkey_ctx` sign the empty file with
    `actual-trash-v1 sig:header` and `actual-trash sig:public-key` instead of
    `actual-trash-v1 sig:detached`. Detached verification must reject both.
  - `pub_detached_ctx` and `pub_header_ctx` sign a `.pub` public key set with
    `actual-trash-v1 sig:detached` and `actual-trash-v1 sig:header` instead of
    `actual-trash sig:public-key`. `PublicKeySet::decode` must reject both.
  - Replacing `header[64..30143]` of message `0` with `manifest_detached_ctx`
    or `manifest_pubkey_ctx` preserves the manifest GCM tag's validity but must
    fail sender verification before any release.
  - `misbound_frame` is a valid frame addressed to `(vk_B, ek_A)` (pairing A's
    encapsulation key with B's identity). Receiver A `(vk_A, dk_A)` must reject
    it even though its decapsulation key recovers the ML-KEM shared secret.
  - For message `16777217`: replacing `cert(3, 0)` with `cert_wrong_addr`,
    replacing `chunk_hdr_1` with `chunk_hdr_wrong_addr`, or replacing the final
    2,176 bytes with `trailer_wrong_addr` preserves the GCM tag's validity but
    must fail WOTS+/hypertree verification (releasing at most chunk `0` for
    `cert`/`chunk_hdr` corruption, and failing completion and range reads for
    trailer corruption).
- In case `33554432`, flip the single padding byte immediately preceding the
  trailer or remove bytes from the trailer. Complete verification must fail
  even if all plaintext has been released. Corrupting or truncating chunk `1`
  allows the receiver to release at most chunk `0`.
- In case `16777215`, a receiver holding both identities must select B even
  when A comes first in its key list.
- In case `33554433`, receiver A holding both KEM seeds (`A` and `A2`) must
  select `A2` at entry index 2 before `A` at entry index 3.
