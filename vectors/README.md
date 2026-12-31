# Actual Trash reference vectors

All keys and randomness are public test data. The [generator](generate.py)
uses Python and OpenSSL independently of the Rust implementation. All vectors
follow [MESSAGES.md](../MESSAGES.md) and [KEYS.md](../KEYS.md).
The Rust tests check these frames with all three public receiver APIs
(`decrypt`, `authenticate`, and `decrypt_reader`).

Fields are hexadecimal bytes in wire order except for `revoke_text`.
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
root after each occurrence in `competing`. After a peer publication,
`root_peer` commits to both identities. The remaining fields give the
group proof, the owner's prior leaf and witness proof, and the two
progressive openings in descending modification order.

`certificates.txt` uses the same history. Each `body_N` commits to the
first N events. The four public witness keys are in fingerprint order.
At genesis and after the peer publication, `quorum_N` contains the first
three signatures and `all_N` includes all four. The two equal timestamps
at 100 and the later timestamps at 200 and 460 exercise freshness.

## Transparency log

`tlog.txt` uses the eight bytes of `u64(i)` as raw entry `i` to exercise
[KEYS.md §5](../KEYS.md#5-transparency-log) independently of event validity.
The Python generator computes roots directly by recursively splitting ranges.
`root_N` and `frontier_N` give the root and concatenated frontier hashes
(largest subtree first) for size `N`. The empty frontier is implicit.
`events_I_W` and `hashes_L_I_W` contain complete wire bytes at index `I`,
width `W`, and hash level `L`. Only event tiles include length prefixes.
`proof_M_N` concatenates the consistency hashes from size `M` to `N` in
bottom-up order. The `uniform_*` fields use zero-length entries throughout
so a 65-hash proof from 3 to 2^64 − 1 can be calculated by caching equal
subtrees.

`extension_M_N` concatenates complete aligned subtree roots covering
`[M,N)` in order. The interval ending at 2^64 − 1 uses identical empty
entries. The others use the indexed entries above.

## Checkpoints and witnesses

`provisioning.txt` gives a public test seed, its raw OpenSSL ML-DSA-87
verification key and the operator fingerprint `pkh_mldsa(vk)`. The
`changed_fingerprint` field uses the same key with the low bit of the
last byte flipped. The provisioning binary prints these fingerprints
as lowercase hexadecimal followed by a newline.

`checkpoints.txt` uses the first three entries of `tlog.txt`. The log and
three witnesses (`w0`, `w1`, `w2`) each have a separate public test seed and
verification key. `body_N` is the 136-byte checkpoint body, `log_N` its log
signature, and `wI_N` its timestamped reply by witness `I`. Each signature has a
corresponding `_rnd` field for deterministic replay. `body_fork` and `log_fork`
give a conflicting signed checkpoint at size 3.

`checkpoint` contains all three witness entries in order 2, 0, 1.
`cosign_0_3` and `cosign_2_3` are complete requests from genesis and size 2.
Each 4,635-byte reply includes time `100 + I` encoded as eight big-endian
bytes before the signature. `renewal` signs the same size-three body at
time 160 with witness 0. `last_signed` is its original durable record
containing the body, log signature and `w0_3`.

## Log admission and publication

`log-server.txt` uses the keys from `checkpoints.txt`. The ten big-endian
u16 `statuses` correspond to a single byte `ff`, `initial`, its replay,
`wrong_previous`, `rotate` with its last bit flipped, `peer_publish`,
`rotate`, `revoke`, `peer_revoke`, and a replay of `revoke`. Peer events
come from `client.txt` and the rest from `key-events.txt`.

`hashes` concatenates the five admitted leaf hashes in order. `roots` gives
the tree root after each successful append. `checkpoint_2` and `checkpoint_5`
are complete published checkpoints with witness entries 2 and 0 in order.
`log_N_rnd` supplies the signing randomness for each log signature.
`stale_2` is the binary 409 response from a witness at size two, and
`cosign_2_5` is the complete retry request for size five.

`admission.txt` describes independent ten-second windows for three log
histories. Each starts with two one-byte caps (global and per identity)
followed by six-byte records. Each record contains an operation byte, Unix
time in seconds, a big-endian u16 HTTP status, retry delay in seconds (zero
when absent), and committed tree size. The low nibble indexes `initial` (0),
`peer_publish` (1), `rotate` (5), `reuse` (6), `peer_revoke` (7), `revoke` (8)
or signing-only `register` (9). Bit 4 flips the final signature bit and
bit 7 reopens the log journal before submitting. The histories cover both
revocation classes, rejected attempts, window rollover and clock rollback.

## Offline log audit

`audit.txt` follows the five accepted events from `log-server.txt`.
`frontier_N` concatenates the perfect subtree roots in descending order of
subtree size for each nonempty prefix. `report_0` through `report_5` give
the exact UTF-8 command output from genesis through the first witness
reply at size five. Size two is published immediately and remains visible
through the partial round at five. `complete` is the report after the
second reply at five with the size-two checkpoint retained independently.
The audit tests also use the independently signed conflicting prefixes
in `client.txt`.

## Storage recovery

`storage-recovery.txt` follows the same two rounds across restarts.
`body_N` is the exact checkpoint committed before witness signing. The
other fields are SHA-512 digests of the protocol bytes at each boundary.
`pending_N` has no replies and `partial_N` has only witness 2. The log
continues to serve the previous published checkpoint until witness 0
completes the round. `retry_N` covers the equal-size cosign request after
an interrupted advance or lost reply. `signed_wI_N` covers witness I's
persisted signing record. The publication fixtures use time 100.

## HTTPS transport

`https.txt` contains deterministic, public test credentials for localhost
and 127.0.0.1. The PEM fields `ca`, `chain` and `key` are hex encoded.
Never deploy them. `witness_path` tests rejection of a GET on the witness.
`cosign_request` starts a witness at size two.
`stale_reply` is the eight-byte binary 409 body for that size.
`retry_request` advances it to size five. `cosign_reply` is the reference
timestamped reply by witness 0 for that checkpoint. Live signers use fresh randomness.

## Client freshening

`client.txt` uses the log and witnesses from `checkpoints.txt`. Entries in
order are `initial`, `peer_publish`, `initial` again, `wrong_previous`, a
single byte `ff`, `rotate`, `reuse`, `peer_revoke`, and `revoke`. The peer
events and `peer_id` are in this fixture. The other events are from
`key-events.txt`. Each `checkpoint_N` signs the first N entries with all
three witnesses at Unix time 1. `checkpoint_fork` swaps the first two entries at size 5.

With only `initial` authorized, `active_own_leaves` lists the three accepted
Publish hashes in order, and `active_peer_leaf` is the peer's sole Publish
hash. The last two events revoke the peer and then the owner.
`invalid_indices` concatenates zero-based big-endian u64 indices.
`unreviewed` concatenates (u64 index, 64-byte leaf hash) records, including
the conflicting but independently valid `wrong_previous` publication.

## HTTPS client

`client-sync.txt` uses the same history. `requests` lists the method and path
for the checkpoint and size 6 event tile, separated by a newline.
`event_bytes` and `event_digest` are the big-endian length and SHA-512
digest of the framed size 6 event tile. Starting from the verified size 2 prefix, `range_2_6`
and `content_range_2_6` give the Range and Content-Range header values.
`suffix_digest` covers just the four newly transferred frames. `publish_leaf`
and `revoke_leaf` bind the two submitted events to their exact wire bytes.

`checkpoint_255`, `checkpoint_256` and `checkpoint_257` sign prefixes of
a separate history with witnessing disabled.
`full_then_partial` fetches 256 one-byte entries with unknown tag `ff`
followed by one `initial` event. Only the last entry changes identity state.

## Client recovery

`authorizations.txt` covers the local backup for this owner and log.
Each file starts with ASCII `ATKA`, version byte 1, the 64-byte log ID
and the 64-byte owner ID. It ends with SHA-512 of all preceding bytes.
The intervening 64-byte leaf hashes must be strictly increasing.
`empty`, `initial` and `both` contain zero, one or both authorizations
for `initial` and `rotate`. `duplicate` and `unordered` have correct
checksums but invalid sets.

`client-recovery.txt` records logical state across restarts at sizes 2, 5,
6, 7 and 9 of the `client.txt` history. Authorize the initial Publish
before the first sync. After size 2 authorize the rotation and import the
peer's revocation. `authorized` lists both leaf hashes in authorization
order. `pending` hashes the signed rotation awaiting confirmation at size 5.
`imported` is the peer identity. The log catches up with this revocation at 8.

`frontier_N` concatenates complete subtree roots largest first.
`checkpoint_N` and `active_N` are SHA-512 digests of the signed checkpoint
and the locally active public encryption key. `alerts_N` concatenates
big-endian u64 indices and leaf hashes of unreviewed publications. The
unauthorized reuse at index 6 never replaces the locally active key.

`client-local.txt` covers private key recovery with witnessing disabled.
The three signed checkpoints cover `initial`, `rotate` and
`retire_after_rotate` from `key-events.txt`. The owner imports the signing
seed and two receiver seeds from `keys.txt` and pins the peer using the
UTF-8 nickname. `authorized` concatenates all three leaf hashes in order.
Each `before_N` and `after_N` records the roles of keys 0 and 1 on reopening
before and after confirmation. A byte of 0 means absent, 1 pending,
2 active and 3 retired. `pruned` follows a reduction to one retained key.
These seeds are public test inputs.

## Command-line transcript

`cli.txt` defines consecutive invocations against one fresh client profile.
Each hex value contains four NUL-separated UTF-8 fields giving space-separated
arguments, decimal exit status, exact stdout and exact stderr. The arguments
in these examples contain no embedded spaces. The inputs are the signing
seed from `keys.txt`, the flat signature from `sign-0.txt`, an empty file,
and the canonical `revoke_text` from `key-events.txt` without a newline.
The Python generator computes expectations without invoking the CLI.

## Offline Messages policy

`client-messages.txt` contains a complete encrypted `message` and 17-byte
`plaintext`. The `sender` is the owner from `keys.txt`. The `receiver` is
the peer from `client.txt`, with the secret key derived from `peer_kem_seed`.
The peer occupies slot 1 of eight. The same sender signs the empty and
two-leaf files in `sign-0.txt` and `sign-1048577.txt`.

Each decision has one byte for cold start, then one per verified checkpoint
from size 0 through 9. The sender authorizes only `initial` and never clears
alerts. `sender_status` uses 00 for unchecked, 01 for valid, and 02 for
revoked. `can_sign` and `can_encrypt_peer` use 01 for allowed and 00 for
refused. The conflicting publication at index 3 blocks outgoing operations
even while the sender's earlier signatures still verify.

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
