# Actual Trash reference vectors

All keys and randomness are public test data. The [generator](generate.py)
uses Python and OpenSSL independently of the Rust implementation. All vectors
follow [MESSAGES.md](../MESSAGES.md) and [KEYS.md](../KEYS.md).
The Rust tests check these frames with all three public receiver APIs
(`decrypt`, `authenticate`, and `decrypt_reader`).

Fields are hexadecimal bytes in wire order except for `revoke_text` and
the event name lists in `reduction.txt`.
File byte `i` is `i % 251`,
starting at zero. Numeric suffixes in field names are decimal indices.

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
body (chunks interleaved with inline postorder tree nodes). `message-<case>.bin`
holds the complete frame, including header, body, padding, and trailer.

## Keys and detached signatures

- `keys.txt` gives the 32-byte `ML-DSA-87` seed (`00 01 … 1f`), derived
  2,592-byte verification key `vk`, 64-byte identity hash `id = pkh_mldsa(vk)`,
  and two independent 64-byte `ML-KEM-1024` seeds (`kem_seed_0`, `kem_seed_1`)
  with derived encapsulation keys (`ek_0`, `ek_1`) and `pkh_kem` digests
  (`pkh_kem_0`, `pkh_kem_1`).
- `sign-<n>.txt` uses the `keys.txt` identity key and a file of `n` bytes
  (1 MiB leaves). It records the public salt, `ML-DSA-87` signing randomness
  `rnd`, leaf hashes, root, and both encodings. Leaf, internal node, and
  empty-file hashes are domain-separated by
  `actual-trash-v1 hash:detached:{leaf,node,empty}`, with `FileLeaf` framing
  `u64(i) ‖ u64(|X|) ‖ X`. `flat` is 7,252 bytes (`u8(0) ‖ vk ‖ salt ‖ σ`),
  and `indexed` replaces the leading tag with `u8(1)` and appends `u64(L) ‖
  root ‖ outboard`. The signing context is `actual-trash-v1 sig:detached`.

## Key events

`key-events.txt` uses the identity and both encapsulation keys from `keys.txt`.
The first byte selects a signing-only publication (1), revocation (2) or
encryption-enabled publication (3). The publication transcript includes
the key presence byte derived from this tag.
Each event has its signing randomness (`_rnd`), pure ML-DSA signing transcript
(`_message`), full wire bytes, and raw event leaf hash (`_leaf`). The two
histories start with `register` (signing only) and `initial` (encryption
enabled). `enable` follows `register`. Either `retire` or `rotate` follows
`initial`, and `retire_after_rotate` follows `rotate`. To exercise the
difference between log and client policy, `reuse` returns to the original
key after `rotate`.

The sidewalk revocation vector uses `mldsa_seed` from `keys.txt` to sign
`revoke` independently of any publication history. `revoke_text` encodes
the same 7,220 bytes as 9,627 characters of unpadded URL-safe Base64.

`unchanged_key`, `unchanged_none`, `skipped`, and `wrong_previous` are valid
standalone events that extend history without changing the effective binding
when applied to the intended predecessor.
`nonzero_previous` and `invalid_key` have valid signatures over a nonzero
initial predecessor and an out-of-range ML-KEM coefficient respectively.
`wrong_context` signs the Revoke transcript under the Publish context.

`reduction.txt` lists event names for each history. The numbered fields
give the prior-leaf encoding after each zero-based occurrence. In
`competing`, the same signed rotation is ineffective at index 0 and
effective at index 5. `signing` starts with a signing-only identity and
`direct` revokes an unpublished identity.

`directory.txt` gives the genesis and empty leaf summaries, then the
root after each occurrence in `competing`. Each 88-byte summary contains
the three greatest history positions in descending order, padded on the
right with zeros, followed by the 64-byte digest. After a peer publication,
`root_peer` commits to both identities. `group` proves the root bucket.
`witness` opens the owner, `displaced` queries the owner's ID with its low
bit flipped, and `multi` queries both IDs and the peer. Each includes the
prior leaves in target order. `first` and `second` are the progressive
openings in descending modification order.

The `deep_*` fields use five history-only leaves with heads
`SHA-512(u64(i))` at positions 1 through 5. Their IDs start with hex
`20`, `e0`, `80`, `a0`, `a0` respectively. The remaining bits are zero
except for the final bit of the fourth ID. Opening the fifth ID visits
nonempty siblings at depths 512, 3, 2 and 1 in that order. At depth 512
`deep_witness` carries the fourth ID's raw leaf summary and `deep_opening`
carries its bound singleton summary.

The `split_*` fields use 1,600 history-only leaves and splits at positions
800 and 1,600. At position `i` the head is `SHA-512(u64(i))`. The first ID
is all zeros and the others are their heads with the high bit set.
`split_root` and `split_group` authenticate all four buckets, projecting
the first singleton from depth one. `split_first` opens it from depth two.
`split_witness` targets the peer and the last ID. `split_after_peer` is
the root after appending `peer_publish` at index 1,600.

`owners_root` uses 51,200 history-only leaves and seven splits. The first
three fingerprints repeat the bytes `00`, `80` and `a0` respectively.
All later fingerprints are their heads with the top two bits set.
`owners_outside` proves group `01` and discloses the first owner outside
that group. `owners_group` proves group `10` and discloses both other owners.

## Transparency log

`tlog.txt` uses the eight bytes of `u64(i)` as raw entry `i` to exercise
[KEYS.md §5](../KEYS.md#5-transparency-log) independently of event validity.
The Python generator computes roots directly by recursively splitting ranges.
`root_N` and `frontier_N` give the root and concatenated frontier hashes
(largest subtree first) for size `N`. The empty frontier is implicit.
The `uniform_*` roots use repeated empty entries so the generator can
memoize equal subtrees up to size 2^64 − 1.

`extension_M_N` concatenates complete aligned subtree roots covering
`[M,N)` in order. The interval from 1 to 2^64 − 1 uses identical empty
entries and exercises all 126 proof roots. The other intervals use the
indexed entries above.

## Checkpoints and witnesses

`provisioning.txt` gives a public test seed, its raw OpenSSL ML-DSA-87
verification key and the operator fingerprint `pkh_mldsa(vk)`. The
`changed_fingerprint` field uses the same key with the low bit of the
last byte flipped. The provisioning binary prints these fingerprints
as lowercase hexadecimal followed by a newline.

`certificates.txt` gives the log seed and verification key, then the
four witness seeds and verification keys in fingerprint order. The policy
requires three signatures and tolerates one faulty witness. Each
`body_N` commits to the first N events of the `directory.txt` history.
These checkpoints have bucket depth zero and a 232-byte body. At genesis
and after the peer publication, `quorum_N` contains the first three
signatures (bitmap `e0`) and `all_N` includes all four (bitmap `f0`).
The two equal timestamps at 100 and the later timestamps at 200 and 460
exercise freshness independently of certificate validity.

`group_checkpoint` is a synthetic depth-six checkpoint with two groups.
`group_left` authenticates one populated bucket (digest `group_bucket`) with
25,600 history-only leaves and 31 empty buckets. `group_right` authenticates
32 empty buckets with a single EMPTY tag and the left sibling. The generator
computes each subtree’s positions by sorting its leaves. The log root is
opaque so clients can test independent progress after a damaged group proof
or interrupted bucket read without a large log.

## Log admission

`admission.txt` describes ten-second windows for three histories.
Each starts with two one-byte caps (global and per identity), each applied
separately to publications and revocations. The six-byte records give
an operation byte, Unix time in seconds, big-endian u16 HTTP status, retry
delay in seconds (zero when absent) and admitted tree size. A retry of
identical admitted bytes succeeds without advancing the tree or charging
the window.

The low nibble indexes `initial` (0), `peer_publish` (1), `rotate` (5),
`reuse` (6), `peer_revoke` (7), `revoke` (8), `register` (9), `enable`
(10) or `retire` (11). Bit 4 flips the final signature bit. Bit 7 reopens
the log before submitting. These histories include signed publications
after revocation, quota exhaustion in each lane, rollover and clock
rollback.

## HTTPS transport

`https.txt` contains deterministic, public test credentials for localhost
and 127.0.0.1. The PEM fields `ca`, `chain` and `key` are hex encoded.
Never deploy them.

## Thin client and owner recovery

`client.txt` contains an independent identity `peer_id`, its first
encryption-enabled `peer_publish` and its permanent `peer_revoke`.

`client-local.txt` provides complete read responses for an owner using
the public test inputs in `keys.txt`. The four prefixes cover `initial`,
`rotate`, `retire_after_rotate` and `revoke` in that order. `authorized`
concatenates the three publication hashes in order. The contact and
UTF-8 nickname identify the peer. For each size N the fixture includes

- `checkpoint_N`, signed by the log and all four witnesses in
  `certificates.txt` at witness time 100.
- `group_N`, the root summary for testing the group proof codec. The
  client takes this summary directly from the checkpoint at depth zero.
- `bucket_N`, the newest record with its progressive opening at the zero-bit prefix.
- `extension_N` and `audit_N`, the compact extension and owner history
  interval from the immediately preceding size. Each audit record is a
  big-endian 64-bit index followed by the raw event.
- `extension_0_N` and `audit_0_N`, the corresponding responses starting
  at genesis for N greater than 1.

`authorizations.txt` covers the trusted local backup for this owner and
log. Each file starts with ASCII `ATKA`, version byte 1, the 64-byte log
ID and the 64-byte owner ID. It ends with SHA-512 of all preceding bytes.
The intervening 64-byte leaf hashes must be strictly increasing. `empty`,
`initial` and `both` contain zero, one or both authorizations for `initial`
and `rotate`. Both `duplicate` and `unordered` have correct checksums but
invalid sets.

## Command-line transcript

`cli.txt` defines consecutive invocations against one fresh client profile.
Each hex value contains four NUL-separated UTF-8 fields giving space-separated
arguments, decimal exit status, exact stdout and exact stderr. The arguments
in these examples contain no embedded spaces. The inputs are the signing
seed from `keys.txt`, the flat signature from `sign-0.txt`, an empty file,
and the canonical `revoke_text` from `key-events.txt` without a newline.
Importing the seed starts owner recovery. The transcript exercises
unsynchronized verification, automated rejection and an out-of-band
revocation before any directory contact. The Python generator computes
expectations without invoking the CLI.

## Offline Messages policy

`client-messages.txt` contains a complete encrypted `message` and 17-byte
`plaintext`. The `sender` is the owner from `keys.txt`. The `receiver` is
the peer from `client.txt`, with the secret key derived from `peer_kem_seed`.
The peer occupies slot 1 of eight. The same sender signs the empty and
two-leaf files in `sign-0.txt` and `sign-1048577.txt`.

Each decision has one byte for cold start, then one per verified checkpoint
from size 0 through 9. The events are `initial`, `peer_publish`, a second
`initial`, `wrong_previous`, `skipped`, `rotate`, `reuse`, `peer_revoke` and
`revoke`. The sender authorizes only `initial`. The unknown publication at
index 3 blocks outgoing operations even though it leaves the binding
unchanged. `sender_status` uses 00 for unchecked, 01 for valid and 02 for
revoked. `can_sign` and `can_encrypt_peer` use 01 for allowed and 00 for
refused.

## Subkeys

- `dem.txt` records the 32-byte stream key `k`, chunk header and body keys with
  the first 33 and last 128 keystream bytes of 1 MiB chunks `0`, `1`, and
  `2^28 − 1`, segmented tree-node keys (`kdf:tree`) with the first and last
  128-byte nodes of segments `0`, `1`, and `2^15 − 1`, and `trailer_key`.

## Encrypted messages

`layout.txt` records the unpadded and padded lengths `u64(M) ‖ u64(P)` for
each row of MESSAGES.md Appendix A, keyed by padded recipient count and
plaintext length. At `s = 448`, starting the second chunk crosses a Padmé
bucket boundary. These calculations require no payload allocation.

Each `encrypt-<case>.txt` records the complete header, intermediate values,
per-chunk headers and leaf digests, inline postorder tree-node offsets and
ciphertexts, `body_root`, `msg_transcript`, EOF signature `trailer_sig`,
sealed `trailer`, and SHA-512 checksums of the body, padding, and complete
message.
The case name gives the plaintext length in decimal. The sender uses the
`keys.txt` identity (`00 01 … 1f`). Recipient A has identity seed `01 × 32` and
KEM seed `01 × 64`, A2 shares A's identity with a second KEM seed `11 × 64`,
and recipient B has identity seed `02 × 32` and KEM seed `02 × 64`. A dash
denotes a dummy entry.

| Case | Entries in wire order (`s = 8`) | Chunks | Tree nodes | Padding bytes |
|---|---|---:|---:|---:|
| 0 | A, –, –, –, –, –, –, – | 1 | 0 | 206 |
| 1 | –, –, –, A, –, –, –, – | 1 | 0 | 205 |
| 17 | –, –, –, –, –, –, –, A | 1 | 0 | 189 |
| 206 | A, –, –, –, –, –, –, – | 1 | 0 | 0 |
| 1048575 | B, –, A, –, –, –, –, – | 1 | 0 | 8399 |
| 1048576 | A, –, –, –, –, –, –, – | 1 | 0 | 8398 |
| 1048577 | A, –, –, –, –, –, –, – | 2 | 1 | 8248 |
| 2097152 | –, A, B, –, –, –, –, – | 2 | 1 | 41017 |
| 2097153 | B, –, A2, A, –, –, –, – | 3 | 2 | 40867 |
| 4194305 | A, –, –, –, –, –, –, – | 5 | 4 | 106105 |

- `sender_mldsa_seed`, `vk_s`, `id_s`, `z`, and `rnd` are the 32-byte sender
  `ML-DSA-87` seed, 2,592-byte sender verification key, 64-byte sender identity
  `pkh_mldsa(vk_s)`, 64-byte master secret, and 32-byte EOF signing
  randomness. `manifest_meta` is 2,658 bytes: `vk_S ‖ u16(s) ‖ H_R`. The
  2,674-byte sealed manifest occupies `header[64..2738]`.
- For each assigned entry `i`, `recipient_id_i` is the 64-byte recipient
  identity `pkh_mldsa(vk_R)`, `recipient_kem_seed_i` the 64-byte ML-KEM seed,
  `pkh_kem_i` the 64-byte `pkh_kem(ek_R)`, `m_i` the encapsulation input,
  `ct_i` the raw ML-KEM ciphertext, and `coins_i` the Kemeleon test seed. The
  2,104-byte entry starts at `2738 + 2104·i` in `header`. Its first 1,960 bytes
  must decode to `ct_i`. The header also contains every dummy entry verbatim.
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
- Chunk and tree-node offsets are relative to the complete frame. Every case
  records `chunk_hdr_key_i`, `chunk_body_key_i`, `chunk_offset_i`, 5-byte
  `chunk_meta_i`, 21-byte sealed `chunk_hdr_i`, 64-byte `chunk_d_i` (when
  `L > 0`), `node_offset_j` and 128-byte `node_ct_j` for each inline postorder
  tree node, 64-byte `body_root`, 64-byte `padding_digest` (`H_pad`), 330-byte
  `msg_transcript`, `trailer_key`, 4,627-byte `trailer_sig` (`sig:message`),
  and the 4,779-byte sealed `trailer`. Public test-vector padding is generated
  deterministically as `SHAKE256("padding" ‖ "<case>")` of length
  `padding_length`.
- `discovery.bin` holds three compact benchmark fixtures for empty messages
  with 1,024 entries. Each record contains the 2,738-byte prefix, A's
  2,104-byte entry, and the post-header suffix (body, Padmé padding, and
  trailer). The zero-based entry indices are 0, 511, and 1,023. Before timing
  authentication, the benchmark regenerates each dummy entry `i` as 2,104 bytes
  of `SHAKE256("filler" ‖ u64(i) ‖ "slot-<index>")`, matching the generator.

## Rejection and partial results

- `reject.txt` exercises domain-separation, empty-root, and identity-misbinding
  rejections:
  - `flat_message_ctx` signs the empty file with `actual-trash-v1 sig:message`
    instead of `actual-trash-v1 sig:detached`. Detached verification must reject
    it.
  - Replacing the final 4,779 bytes of message `0` with `trailer_detached_ctx`
    preserves the trailer GCM tag's validity but signs `msg_transcript` under
    `sig:detached` instead of `sig:message`; all receivers must reject it.
  - Replacing the final 4,779 bytes of message `0` with
    `trailer_wrong_empty_root` carries a valid `sig:message` signature for
    `L = 0` with `body_root ≠ BodyEmpty`; both sequential and seekable
    receivers must reject it.
  - `misbound_frame` is a valid frame addressed to `(id_B, ek_A)` (pairing A's
    encapsulation key with B's identity). Receiver A `(id_A, dk_A)` must reject
    it even though its decapsulation key recovers the ML-KEM shared secret.
- In case `1048575`, a receiver holding both identities selects B in wire order
  even when A comes first in its key list (per [§6.2](../MESSAGES.md#62-decryptreceiver-pairs-acceptable-sender-identities-msg),
  any compliant receiver may select either matching entry and must recover the
  same sender and plaintext).
- In case `2097153`, receiver A holding both KEM seeds (`A` and `A2`) selects
  `A2` at entry index 2 before `A` at entry index 3 in wire order (any
  compliant receiver may select either matching entry).
