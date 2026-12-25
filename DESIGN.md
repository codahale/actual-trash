# Actual Trash — Protocol Design

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## Contents

- [1. Goals](#1-goals)
- [2. Threat model and security targets](#2-threat-model-and-security-targets)
- [3. Primitives](#3-primitives)
- [4. Keys](#4-keys)
- [5. Encrypted message format](#5-encrypted-message-format)
- [6. Procedures](#6-procedures)
- [7. Randomness](#7-randomness)
- [8. Versioning](#8-versioning)
- [9. References](#9-references)
- [Appendices A–H](#appendix-a-test-vectors): [Test vectors](#appendix-a-test-vectors) · [Supporting security arguments](#appendix-b-supporting-security-arguments) · [Confidentiality](#appendix-c-confidentiality) · [Recipient privacy](#appendix-d-recipient-privacy) · [Sender anonymity](#appendix-e-sender-anonymity) · [Ciphertext pseudorandomness](#appendix-f-ciphertext-pseudorandomness) · [Authenticity, binding, and consistency](#appendix-g-authenticity-binding-and-consistency) · [Detached signatures](#appendix-h-detached-signatures)

## 1. Goals

Actual Trash is a public-key protocol for signing and encrypting asynchronous messages and files. The protocol identifier and command name are both `actual-trash`.

Each participant has a stable, 64-byte post-quantum **identity** (`SLH-DSA-SHAKE-256s` verification key) and zero or more independent, rotating **confidentiality keys** (`ML-KEM-1024` encapsulation keys) with explicit validity windows. A signed public key set binds an identity to its current confidentiality keys.

The sender encrypts the file once and wraps the same master secret separately for each recipient encapsulation key. An encrypted manifest near the beginning of the message carries the sender's `SLH-DSA-SHAKE-256s` header signature, covering the message commitment, the recipient entries, the padded recipient count, the first 16 MiB chunk, and—for multi-chunk messages—an ephemeral hash-based hypertree root and one-time trailer verification key. Larger files stream as a flat sequence of independently authenticated 16 MiB chunks using ephemeral WOTS+ signatures ending with a signed trailer.

A receiver can verify the header signature first, then authenticate and decrypt chunks as they arrive on a pipe or seek directly to any chunk in `O(1)`.

- **Fixed suites.** Each version specifies its algorithms and encodings. Distinct protocol labels separate versions (§8).
- **Post-quantum only.** The public-key algorithms are exclusively post-quantum (`ML-KEM-1024` and `SLH-DSA-SHAKE-256s`, with ephemeral hash-based signatures for multi-chunk bodies). CNSA 2.0 [CNSA2] guides the choice of security level and symmetric primitives but is not a compliance requirement.
- **Standard primitives.** Use standard primitives wherever possible.
- **Decoupled identity and confidentiality.** A short, stable 64-byte `SLH-DSA-SHAKE-256s` public key identifies a participant across rotating, expiring `ML-KEM-1024` keys. Rotating and retiring old decapsulation keys limits compromise exposure without changing identities or breaking historical signature verification.
- **Signcryption.** Sign every encrypted message and encrypt the file only once, regardless of the number of recipient keys.
- **Metadata privacy.** To an outside observer, the complete message should look like random bytes of the same length. Hide other recipients' identities and their number from each recipient, subject to the information that the application's padding policies reveal (§§2.3, 2.5). Applications choose how to pad the recipient count and the message length independently (§5.1).
- **Incremental authentication.** Verify data as it arrives on a pipe. On seekable input, verify and decrypt a byte range in `O(1)` seeks without reading the whole message.
- **Single-pass pipe-to-pipe I/O.** Encryption and decryption each read the input once, use bounded memory, require no advance knowledge of the input length, and can run from pipe to pipe without seeking.

### 1.1 Operations

1. **Sign and encrypt a file** for one or more recipient `(identity, encapsulation key)` pairs (§6.1). A receiver can verify and decrypt the entire message (§6.2), verify it without decrypting the file contents (§6.2.1), or verify and decrypt a byte range (§6.2.2).
2. **Sign a file separately** under an identity key (§6.3). A flat signature authenticates the file as a whole. Appending an index to the same signature also supports incremental verification and authenticated range reads (§6.4).

A **frame** is the byte sequence occupied by one encrypted message. The caller supplies its boundary, either as an explicit length or as the end of the input. The **signed opening** is the header `msg[0..h]` needed to verify the sender's initial signature (§5).

### 1.2 Non-goals

- Online or interactive sessions. Real-time transport security and interactive group messaging belong on protocols such as TLS or MLS.
- Per-message forward secrecy. Compromising an active decapsulation key exposes every message encrypted to that encapsulation key; rotating and deleting expired decapsulation keys mitigates—but does not eliminate—this exposure.
- Deniability. A recipient can share the sender's signature with others.
- Hiding the total transmitted length, access patterns, execution timing (§2.5), endpoints, or repeated transmission of identical bytes.
- Resilience to a broken random bit generator (RBG).
- Replay protection and signed message timestamps.
- Key distribution, discovery servers, trust models, and revocation (handled outside this document; public key sets carry per-key validity windows only).
- Interoperability with OpenPGP or between protocol versions.
- A text encoding (armor) for messages.

## 2. Threat model and security targets

This section states the security goals and the limits on what the protocol can hide. Appendix B gives the supporting cryptographic arguments. Appendices C–H define the individual targets and give informal argument sketches under the stated assumptions.

### 2.1 Actors and keys

An **identity** is a 64-byte `SLH-DSA-SHAKE-256s` verification key `vk` (§4.1). A **confidentiality key** is a 1568-byte `ML-KEM-1024` encapsulation key `ek`, identified internally by `pkh_kem(ek)`. Each identity key pair and each confidentiality key pair is generated independently (§4.1).

A **recipient target** is a pair `(vk_R, ek_R)` to which the sender addresses a recipient entry. One identity `vk_R` may appear in multiple recipient targets with distinct encapsulation keys (for example, during an overlapping key rotation); each encapsulation key `ek_R` appears at most once in a message. A **receiver** processes a message with one or more local `(vk_R, dk_R)` pairs and a list of acceptable sender identities `vk_S`. The sender's identity may also appear among the recipients.

An **honest identity** keeps its `SLH-DSA-SHAKE-256s` signing key `sk` secret. A **protected confidentiality key** is honestly generated and keeps its KEM seed `(d, z)` and decapsulation key `dk` secret. A **protected recipient target** `(vk_R, ek_R)` uses a protected confidentiality key `ek_R` (even if `vk_R`'s signing key is disclosed).

- An **outside observer** sees the transmitted bytes, their total length, and all public keys. It has no access to the receiver's private results for the message under consideration.
- A **co-recipient** can decrypt a message addressed to its own `(vk_R, ek_R)` and share everything it learns with other recipients.
- A **malicious sender** can choose its own keys and construct arbitrary messages.

The adversary may generate its own identity and confidentiality key pairs arbitrarily, introduce dependencies between them, or pair an honest encapsulation key `ek` with an adversarial identity `vk`.

The adversary receives all public keys. Because identity keys and KEM keys are generated independently (§4.1), disclosing an honest participant's identity signing key `sk` reveals nothing about any of its decapsulation keys `dk`, and disclosing a decapsulation key `dk` reveals nothing about its identity signing key `sk` or any other decapsulation key.

- **Outsider** targets disclose no honest identity secrets and no protected KEM secrets.
- **Insider confidentiality (§C.3)** discloses every non-targeted KEM seed and every identity signing key (including the sender's and the targeted recipients' identity signing keys), while keeping each protected recipient target's KEM seed and `dk` secret.
- **Insider authenticity (§§G.1–G.2, Appendix H)** discloses every KEM seed (including the sender's own KEM seeds) and every other identity secret, while keeping the target sender's `sk_S` secret.
- **Sender anonymity (Appendix E)** discloses both candidate senders' identity signing keys (and any non-targeted KEM seeds), while keeping each protected recipient target's KEM seed and `dk` secret.

### 2.2 Adversary behavior and observations

The adversary knows the protocol and public keys. It may perform quantum computation and interacts with applications through classical inputs and outputs. It can adapt each request to earlier observations.

Where an honest sender offers encryption or detached signing, the adversary can request those operations on inputs of its choice. It can influence the padded recipient count and transmitted length when the application permits it.

The adversary can copy, delay, replace, truncate, and replay messages and supply arbitrary frames to a receiver. The application or its caller chooses decryption, authentication, or a range read and supplies two ordered lists: one of local `(vk_R, dk_R)` receiver pairs and one of acceptable sender identities `vk_S` (§6.2). The adversary can select them only when it controls the call.

Applications decide who can invoke receiver operations and who can observe the results. The adversary learns any plaintext, identities, keys, lengths, partial results, and completion status exposed to it.

### 2.3 Privacy targets

Consider an encrypted message of `P` bytes addressed to `r` distinct recipient targets `(vk_R, ek_R)`. Its header contains `s` **recipient entries**, one for each real recipient target and `s − r` dummy entries filled with random bytes. We call `s` the **padded recipient count**. The sender chooses `s` before reading the plaintext and `P` after reading it (§5.1).

The following targets concern the transmitted bytes for a given `P`. The application's padding policies can reveal additional information (§2.5).

- **Ciphertext pseudorandomness.** To an outside observer, an honest sender's message to protected recipient targets should be indistinguishable from `P` independent uniform bytes.
- **Confidentiality.** For a message addressed exclusively to protected recipient targets, an outsider should learn nothing about the plaintext or its length from the ciphertext beyond what `P` implies. The same protection should hold for an insider who knows all non-targeted KEM seeds and all identity signing keys (including the sender's).
- **Sender anonymity.** An outside observer should be unable to tell which of two senders encrypted the same plaintext to the same protected recipient targets, even given both senders' identity signing keys. Either sender's identity may also appear among the protected recipient targets.
- **Recipient anonymity.** For a given honest sender and plaintext, an outside observer should learn nothing about the identities, encapsulation keys, or number of protected recipient targets, or about `s`, beyond what the known plaintext and `P` imply.
- **Privacy against co-recipients.** Colluding recipients of an honest sender's message should learn neither the identities, encapsulation keys, nor number of other protected recipient targets beyond what the plaintext, `P`, `s`, and their own membership imply. This applies even if they choose their own keys and know the master secret `Z`, stream key `k`, and manifest key `a` (§5.2).

### 2.4 Authenticity, binding, and consistency targets

- **Authenticity.** A receiver should accept a complete message under an honest sender identity `vk_S` only if that sender produced those exact bytes for a recipient target set including the matched `(vk_R, ek_R)`. This applies to outsiders and to insiders who know every KEM seed and every other identity's secret key. Exact replays are allowed.
- **Incremental authenticity.** Whenever a receiver releases authenticated metadata or plaintext under an honest sender identity `vk_S`, all results so far in that operation should agree with a single message the sender produced for the matched `(vk_R, ek_R)`. This includes the exact signed opening (§5), sender identity, matched `(vk_R, ek_R)`, selected entry index, padded recipient count, any released lengths, and every released byte at its claimed plaintext offset. The guarantee covers metadata alone and successful empty ranges. It still applies if verification later fails.
- **Key binding.** For a given message commitment `cm`, a recipient entry should open for at most one `(vk_R, ek_R)` pair—preventing identity misbinding if an adversary republishes an honest `ek_R` under a different identity `vk_M`. The commitment `cm` should bind a unique pair `(Z, vk_S)` of master secret and sender identity (§§5.2, 6.2), even for adversarially chosen keys.
- **Multi-recipient consistency.** Receivers that accept the same complete frame should agree on the sender identity `vk_S`, `Z`, and the underlying plaintext. This holds even if the sender is malicious or the receivers verify the frame without decrypting the file contents. Other receivers may reject it.

### 2.5 Known limitations

- **Receiver exposure.** Applications control access to plaintext, metadata, and receiver operations. Even an opaque response to a replayed message can confirm a recipient's membership or the sender's identity. Similarly, returning a distinct out-of-range error on a range read (§6.2.2) reveals that authentication succeeded and exposes bounds on `L`.
- **Length.** The transmitted length bounds the possible plaintext lengths and recipient counts. Recipients learn the plaintext length and `s`. Knowing how the sender chooses `s` can narrow down `r`. For example, a sender that always sets `s = r` reveals the exact recipient target count to recipients; furthermore, because `M = h + B + T` includes `h = 30143 + 2104·s`, pairing `s = r` with `Padmé(M)` (§5.1) can reveal `r` to outside observers on short messages (`L ≪ h`). A malicious sender can also supply unusable entries. Omitting message padding (`P = M`) exposes the 11,725-byte overhead jump at `L = C_SIZE + 1` (three subtree certs, one chunk header, and the trailer), 2,397-byte jumps at each subsequent 16 MiB boundary, and (for `k ≥ 1`) additional 2,384-byte jumps per triggered subtree layer at `(64k + 1)·C_SIZE + 1` (`1 GiB + 16 MiB + 1` for `k = 1`), `(4096k + 1)·C_SIZE + 1` (`64 GiB + 16 MiB + 1`, two layers), and `(262144k + 1)·C_SIZE + 1` (`4 TiB + 16 MiB + 1`, three layers).
- **Partial results.** In streaming decryption and indexed detached verification (§6.4), verification can fail after a receiver releases authenticated bytes. A successful range read authenticates only part of the message or file. Applications and CLIs that require a complete, verified file should default to atomic/staged output (waiting for all checks to pass before making output available) and gate incremental streaming behind explicit opt-in, since Unix pipelines without `pipefail` can silently exit successfully after a partial release and an aborted sender can leave a valid signed prefix.
- **Timing.** Recipient search stops at the first matching candidate (§6.2), so execution time depends on whether a match exists, the matching entry index `i`, and the number of local decapsulation keys: `O((i + 1) · |local_keys|)` on a match (at most `O(s · |local_keys|)`, including early rejections when `s > max_recipients`), and up to `O(min(max_recipients, ⌊(frame_len − PREFIX) / RECIPIENT_ENTRY_SIZE⌋) · |local_keys|)` when no match exists (since `s` is hidden until a match opens the manifest). Constant-time comparisons on secret-derived checks (`rcm_i`, `cm′`, `kcm`, GCM tags, padding verification) prevent byte-by-byte tag or padding forging, but the protocol is not designed to hide execution timing or rejection latency from an online observer.
- **Availability and local failures.** Resource use and local I/O failures are outside these cryptographic targets.
- **Replay, reflection, and missing context.** An authentic message remains valid on replay, including when sent back to a sender who was also a recipient. A receiver's response can reveal membership or the sender's identity. Encrypted messages carry no protocol-level associated data, filename, path, purpose, intended audience/channel, file or application version, or timestamp binding and provide no rollback protection (for example, a co-recipient can forward a group message into a one-to-one channel because co-recipient privacy intentionally hides other recipients); applications requiring context, audience, or rollback defense (such as backup or messaging systems) should bind that metadata inside the plaintext envelope and verify it upon decryption (noting that naming other recipients in the plaintext trades off co-recipient privacy).
- **Detached signatures.** The signature authenticates the file's bytes and length. It provides no binding to a name, version, or time and no rollback protection. Both encodings begin with a 1-byte encoding tag followed by the signer's 64-byte identity `vk_S`, so detached signatures produced by the same identity are linkable and anyone can inspect `vk_S` or test a candidate file against either encoding.
- **Index disclosure.** A flat signature omits the file length and tree hashes. The index publishes both, so anyone can test guesses for individual leaves without the file. The public salt and leaf index prevent direct hash comparisons across signing operations and leaf positions. The flat and indexed encodings of the same signature remain linkable by their shared `vk_S ‖ salt ‖ σ`.
- **Key compromise and validity windows.** Public key set validity windows (`not_before`, `not_after`) are enforced by callers against local wall-clock time before encryption (§4.2) and are not embedded in messages. Compromising a single `dk` exposes only messages encrypted to its `ek`; moreover, because public key sets carry no revocation or freshness ordering, an older signed `.pub` containing a compromised `ek` remains syntactically valid until its `not_after` unless superseded out of band. Compromising an identity's `sk` allows forging signatures and signing fraudulent public key sets, and without external timestamping or revocation, signatures made before and after an identity compromise are indistinguishable.

## 3. Primitives

| Role | Algorithm | Standard |
|---|---|---|
| KEM | ML-KEM-1024 | [FIPS203] |
| KEM ciphertext encoding | Kemeleon (`t = 140`, 392 bytes per polynomial) | [Kemeleon] |
| Identity, header, public-key-set, and detached signatures | SLH-DSA-SHAKE-256s, pure, default hedged mode | [FIPS205] |
| Ephemeral multi-chunk and trailer signatures | WOTS+ (`n = 32`, `w = 16`, `len = 67`) and 4-layer, height-6 lazy hypertree (`64^4 = 2^24` leaves) over truncated SHA-512 | §5.3, [FIPS205], [RFC8391] |
| AEAD (recipient entries, manifest, subtree certs, chunk headers, trailer, secret key at rest) | AES-256-GCM, 96-bit nonce, 128-bit tag | [SP800-38D] |
| Stream cipher (chunk payloads and padding) | AES-256-CTR with HKDF-SHA-512 rekeying every 16 MiB | [FIPS197], [SP800-38A], [RFC5869] |
| Hash | SHA-512 (full 64-byte output, or truncated to first 32 bytes where specified) | [FIPS180-4] |
| KDF | HKDF-SHA-512 | [RFC5869] |
| Passphrase KDF | Argon2id, version 0x13 (raw UTF-8 passphrase) | [RFC9106] |
| Text encoding of key files | URL-safe base64, unpadded | [RFC4648] §5 |
| Randomness | The operating system's RBG | — |

Header signatures cover `cm ‖ metadata_0` (§5.4). Detached signatures cover `salt ‖ u64(L) ‖ root` (§6.3). Public key set signatures cover the canonical key set body (§4.2). All three use pure `SLH-DSA-SHAKE-256s` with domain-separated contexts [FIPS205, §10.2].

The fixed GCM nonce and initial CTR counter require a fresh key for each GCM encryption and each CTR segment (§7).

### 3.1 Constants, labels, and conventions

```
NAME                 = "actual-trash"
MAX_RECIPIENTS       = 65535
MAX_KEM_KEYS         = 255              ; max encapsulation keys per key set (§4.2)
MAX_LENGTH           = 2^48             ; plaintext bytes
MAX_MESSAGE          = 2^49             ; transmitted bytes
MAX_PASSPHRASE       = 4096             ; passphrase bytes (§4.3)
PREFIX               = 30143            ; cm (64) + sealed manifest (30079)
RECIPIENT_ENTRY_SIZE = 2104
C_SIZE               = 2^24             ; encrypted chunk and padding segment size, 16 MiB
HT_D                 = 4                ; ephemeral hypertree layers (0..3)
HT_H                 = 6                ; leaves per subtree = 2^6 = 64 (64^4 = 2^24)
WOTS_N               = 32               ; hash output bytes (first 32 bytes of SHA-512)
WOTS_W               = 16               ; Winternitz parameter (lg_w = 4)
WOTS_LEN             = 67               ; len_1 = 64, len_2 = 3
WOTS_SIG_SIZE        = 2144             ; 67 * 32
HT_AUTH_SIZE         = 192              ; 6 * 32
SUBTREE_CERT_SIZE    = 2384             ; sealed subtree root cert (32 + 2144 + 192 + 16)
CHUNK_HEADER_SIZE    = 2397             ; sealed header for chunk i >= 1 (13 + 32 + 2144 + 192 + 16)
TRAILER_SIZE         = 2176             ; sealed EOF trailer for multi-chunk messages (16 + 2144 + 16)
S                    = 2^20             ; detached tree leaf size, 1 MiB
D                    = 128              ; detached tree internal node size
ARGON2               = Argon2id v0x13, 16-byte salt, 32-byte tag, no secret,
                       empty associated data, costs m, t, and p from §4.3

Label(purpose) = NAME ‖ "-v1 " ‖ purpose            ; protocol v1 operations
K(purpose)     = NAME ‖ " " ‖ purpose               ; version-independent key operations
pkh_kem(ek)    = SHA-512(K("hash:kem-key") ‖ ek)
```

All `purpose` strings follow a `<role>:<name>` hierarchy (`kdf:`, `hash:`, or `sig:`, with colons for sub-roles) and are pairwise prefix-free across both `K` and `Label`:

| Scope | Primitive | Label | Purpose |
|---|---|---|---|
| `K` | HKDF | `kdf:secret-keyring` | Secret keyring commitment and wrap key `kcm ‖ kw` (§4.3) |
| `K` | SHA-512 | `hash:kem-key` | Encapsulation key hash `pkh_kem(ek)` (§4.4) |
| `K` | SLH-DSA | `sig:public-key` | Public key set signature context (§4.2) |
| `Label` | HKDF | `kdf:commitment` | Message commitment `cm` (§5.2) |
| `Label` | HKDF | `kdf:message` | Stream key and manifest key `k ‖ a` (§5.2) |
| `Label` | HKDF | `kdf:recipient` | Recipient commitment and wrap key `rcm_i ‖ w_i` (§5.2) |
| `Label` | HKDF | `kdf:subtree` | Subtree boundary certificate GCM key (§5.3) |
| `Label` | HKDF | `kdf:chunk` | Chunk header and body keys (§5.3) |
| `Label` | HKDF | `kdf:padding` | Padding segment CTR key (§5.3) |
| `Label` | HKDF | `kdf:trailer` | Multi-chunk trailer GCM key (§5.3) |
| `Label` | SHA-512 | `hash:recipients` | Recipient region digest `H_R` (§5.4) |
| `Label` | SHA-512 | `hash:chunks:first` | Chunk 0 ciphertext digest `H_0` (§5.4) |
| `Label` | SHA-512 | `hash:chunks:next` | Chunk `i ≥ 1` digest `d_i` (truncated to 32 bytes, §5.3) |
| `Label` | SHA-512 | `hash:trailer` | Multi-chunk trailer digest `d_end` (truncated to 32 bytes, §5.3) |
| `Label` | SHA-512 | `hash:wots:sk` | WOTS+ chain secret derivation `PRF_sk` (truncated to 32 bytes, §5.3) |
| `Label` | SHA-512 | `hash:wots:f` | WOTS+ chain step `F` (truncated to 32 bytes, §5.3) |
| `Label` | SHA-512 | `hash:wots:pk` | WOTS+ public key compression `T_pk` (truncated to 32 bytes, §5.3) |
| `Label` | SHA-512 | `hash:ht:node` | Hypertree Merkle internal node `H_node` (truncated to 32 bytes, §5.3) |
| `Label` | SHA-512 | `hash:detached:leaf` | Detached Merkle tree leaf hash (§6.3) |
| `Label` | SHA-512 | `hash:detached:node` | Detached Merkle tree internal node hash (§6.3) |
| `Label` | SHA-512 | `hash:detached:empty` | Detached Merkle tree empty-file hash (§6.3) |
| `Label` | SLH-DSA | `sig:header` | Header signature `σ_0` context (§5.4) |
| `Label` | SLH-DSA | `sig:detached` | Detached signature `σ` context (§6.3) |

Quoted strings are ASCII. The `MAX_MESSAGE` limit leaves room to round a maximum-length plaintext, its header, subtree certs, chunk headers, and trailer up to the next power of two.

- `|x|` is the length of `x` in bytes. Indexes and offsets start at zero. `x[a..b]` excludes byte `b`.
- `u8`, `u16`, `u32`, `u64`, `u96`, and `u128` are big-endian unsigned integers.
- `‖` denotes concatenation. Splitting a byte string uses the specified field widths.
- Length calculations use exact integers. Implementations MUST check bounds and prevent overflow and underflow before using lengths for allocation, indexing, or I/O.
- `HKDF` denotes HKDF-SHA-512 [RFC5869] with an empty salt in all calls.
- `SHA-512_256t(x)` denotes `SHA-512(x)[0..32]` (standard SHA-512 truncated to its first 32 bytes, preserving the standard SHA-512 initial value [FIPS180-4]).

**AES-256-GCM.**
- `AES-256-GCM.Seal(key, nonce, ad, plaintext)` returns `C ‖ tag`, the concatenation of SP 800-38D Algorithm 4's outputs, with a 16-byte tag.
- `AES-256-GCM.Open(key, nonce, ad, C ‖ tag)` returns the plaintext, or fails. It compares tags in constant time.
- The nonce `u96(0)` is twelve zero bytes.

**AES-256-CTR.** For segment key `k_j`, keystream byte `t` within the segment is byte `t mod 16` of `AES(k_j, u128(⌊t/16⌋))`. The counter spans the full 128-bit block and starts at zero in each segment.

**SLH-DSA.** `SLH-DSA-SHAKE-256s.Sign(sk, M, ctx)` MUST use the hedged pure variant of FIPS 205 Algorithm 22 (`slh_sign`) with 32 fresh random bytes for `addrnd` on every call (§7). `SLH-DSA-SHAKE-256s.Verify(vk, M, σ, ctx)` is FIPS 205 Algorithm 24 (`slh_verify`).

### 3.2 Sizes

| Item | Bytes |
|---|---|
| SLH-DSA-SHAKE-256s public key `vk` / secret key `sk` / signature `σ` | 64 / 128 / 29,792 |
| ML-KEM-1024 encapsulation key `ek` / ciphertext / shared secret / seed `d ‖ z` | 1,568 / 1,568 / 32 / 64 |
| Ephemeral hypertree seed `tree_seed` | 32 |
| Public key set `.pub` with `c` KEM keys (`0 ≤ c ≤ 255`) | `29,858 + 1,584·c` (39,811–578,371 base64 chars) |
| Encrypted keyring file (§4.3) | `115 + |plaintext|` (115 B to 64 MiB) |
| Master secret `Z` | 64 |
| Key hash `pkh_kem(ek)` / commitments `cm`, `rcm_i`, `kcm` / digests `H_R`, `H_0` | 64 each |
| WOTS+ digests `d_i`, `d_end` / `ht_root`, `trailer_pk`, subtree roots | 32 each |
| Kemeleon-encoded ciphertext | 1,960 |
| Recipient entry | 2,104 (`1,960 + 64 + 64 + 16`) |
| Sealed manifest | 30,079 (`271 + 29,792 + 16`) |
| Fixed prefix | 30,143 (`64 + 30,079`) |
| Header including the prefix (`1 ≤ s ≤ 65535`) | 32,247 through 137,915,783 in steps of 2,104 |
| Sealed subtree boundary certificate | 2,384 (`32 + 2,144 + 192 + 16`) |
| Sealed chunk header (`i ≥ 1`) | 2,397 (`13 + 32 + 2,144 + 192 + 16`) |
| Sealed multi-chunk trailer | 2,176 (`16 + 2,144 + 16`) |
| Smallest message (one recipient, empty body, no padding) | 32,247 |
| Largest message including padding | `2^49` |
| Detached internal node | 128 (`64 + 64`) |
| Flat detached signature | 29,889 (`1 + 64 + 32 + 29,792`) |
| Indexed detached signature for `n` leaves (§6.3) | `29,961 + 128·max(n − 1, 0)` |

## 4. Keys

Versions using the same algorithm pair share keys. Changing either algorithm requires a new key format. Identity keys and confidentiality keys are generated independently so that confidentiality keys can rotate and expire without changing the participant's identity.

### 4.1 Key generation

Generate the identity key pair and each confidentiality key pair directly using their standard FIPS 205 and FIPS 203 key generation procedures:

```
(vk, sk) = SLH-DSA-SHAKE-256s.KeyGen()                      ; vk = PK.seed ‖ PK.root (64 B), sk = SK.seed ‖ SK.prf ‖ vk (128 B)

d ‖ z    ← RBG(64)
(ek, dk) = ML-KEM-1024.KeyGen_internal(d, z)
```

- Each confidentiality key is stored as its standard 64-byte FIPS 203 seed `kem_seed = d ‖ z` [PQCFAQ] paired with a finite validity window `[not_before, not_after)` represented as big-endian `u64` Unix timestamps (seconds since `1970-01-01T00:00:00Z`) satisfying `not_before < not_after`.
- A participant holds one identity key pair `(vk, sk)` (where `vk = sk[64..128]`) and `c` confidentiality key pairs (`0 ≤ c ≤ MAX_KEM_KEYS`). Having `c = 0` represents a signing-only identity.

### 4.2 Public key set encoding and validation

A **public key set** binds a 64-byte `SLH-DSA-SHAKE-256s` identity `vk` to `c` (`0 ≤ c ≤ 255`) timed `ML-KEM-1024` encapsulation keys with an `SLH-DSA-SHAKE-256s` signature under `sk`:

```
entry_j = ek_j ‖ u64(not_before_j) ‖ u64(not_after_j)       ; 1584 bytes each
body    = u8(1) ‖ vk ‖ u8(c) ‖ entry_0 ‖ … ‖ entry_{c−1}
pub_sig = SLH-DSA-SHAKE-256s.Sign(sk, body, ctx=K("sig:public-key"))
pub     = body ‖ pub_sig
```

Encode `pub` as canonical unpadded URL-safe base64 [RFC4648, §5] with zero unused trailing bits. A file or stdin MUST contain exactly the encoded key set, optionally followed by a single LF (readers MUST bound input to at most `578,373` bytes—one byte beyond the maximum encoded length `578,371` plus optional LF—rejecting immediately if `578,373` bytes are read). All other whitespace, including CRLF, is invalid.

A **well-formed** public key set satisfies all of the following:

1. Canonical base64 decoding succeeds and yields at least `29,858` bytes with leading version byte `1`, exact total length `29,858 + 1,584·c` matching the `u8` count `c`, and a 64-byte `vk`.
2. For every `0 ≤ j < c`, `ek_j` passes the FIPS 203 §7.2 encapsulation-key check and `not_before_j < not_after_j`.
3. The entries are strictly sorted in ascending lexicographical byte order of `ek_j` (`ek_0 < ek_1 < … < ek_{c−1}`), which enforces canonical ordering and rejects duplicate encapsulation keys.
4. `SLH-DSA-SHAKE-256s.Verify(vk, body, pub_sig, ctx=K("sig:public-key"))` succeeds.

**Identity and validity windows.** An identity is authenticated by its complete 64-byte `vk`. Confirming `vk` with its owner over a trusted channel authenticates the entire signed public key set—a verified `pub_sig` binds every `ek_j` and its `[not_before_j, not_after_j)` window to `vk`. An encapsulation key `ek_j` is **active at `now`** if and only if `not_before_j ≤ now < not_after_j`. Verifying signatures (§6.2, §6.4) depends only on `vk` and ignores whether any `ek_j` in the sender's public key set has expired.

### 4.3 Encrypted keyring at rest

At-rest format 1 protects a single local keyring file—holding one or more 128-byte `SLH-DSA-SHAKE-256s` secret keys with their `0..=255` timed ML-KEM seeds, imported peer identities with their timed ML-KEM encapsulation keys, the default secret identity, and unique raw UTF-8 nicknames—under one passphrase, and is versioned independently of the protocol.

| Argon2id parameter | Minimum | Default | Maximum |
|---|---:|---:|---:|
| Memory in KiB (`m`) | 32768 | 65536 | 524288 |
| Iterations (`t`) | 2 | 3 | 8 |
| Lanes (`p`) | 1 | 4 | 16 |

The defaults follow the second recommended option in [RFC9106, §4]. Encryption stores the ASCII magic `"ATSKDB"`, format version `1`, and the selected Argon2id parameters in the header. Decryption checks that the magic equals `"ATSKDB"`, the version byte equals `1`, and reads the parameters from that header. Both operations MUST reject values outside the inclusive bounds above before allocating Argon2id memory or starting key derivation.

Pass the requested `m` to Argon2id even when the algorithm rounds the number of memory blocks down [RFC9106, §3.1].

```
salt     ← RBG(16)
header   = "ATSKDB" ‖ u8(1) ‖ u32(m) ‖ u32(t) ‖ u32(p) ‖ salt         ; 35 bytes
ikm      = Argon2id(password=UTF-8(passphrase), salt, m, t, p, ARGON2)
kcm ‖ kw = HKDF(IKM=ikm, info=K("kdf:secret-keyring") ‖ header, L=96)
sealed   = header ‖ kcm ‖ AES-256-GCM.Seal(kw, nonce=u96(0), ad=header ‖ kcm, plaintext)
```

**Passphrase input.** For a file or stdin, read up to `MAX_PASSPHRASE + 3` bytes, rejecting immediately if `MAX_PASSPHRASE + 3` bytes are read (since any valid raw input is at most `MAX_PASSPHRASE + 2` bytes including a trailing `\r\n`), and remove at most one trailing `\r\n` or `\n` at EOF (do not strip a lone trailing `\r` without `\n`). Any embedded newlines are preserved verbatim as part of the passphrase.

All passphrase inputs (whether from an API, terminal, file, or stdin) MUST be valid UTF-8, MUST NOT begin with a UTF-8 byte-order mark (`EF BB BF`, `U+FEFF`), and MUST have byte length `1 ≤ |passphrase| ≤ MAX_PASSPHRASE` (4096 bytes). Both encryption and decryption MUST use the raw UTF-8 bytes directly as the Argon2id password without Unicode normalization, trimming, or case folding.

**Envelope and record validation.** Generate a fresh salt on every write. The 35-byte header and 64-byte key commitment `kcm` are public; GCM authenticates `header ‖ kcm` as associated data. Before allocating Argon2id memory or starting key derivation on decryption, verify both the header magic, version, and Argon2id parameter bounds above and that the sealed envelope length satisfies `115 ≤ |sealed| ≤ 64 MiB`. Compare the derived `kcm` in constant time before opening GCM, and reject the keyring if either the commitment check or GCM authentication fails.

The authenticated plaintext is a canonical big-endian binary keyring payload (`payload_version = 1`) encoding:

```
payload         = u8(1)
                ‖ (u8(0) | u8(1) ‖ default_vk[64])
                ‖ u32(secret_count)   ‖ secret_record[secret_count]
                ‖ u32(peer_count)     ‖ peer_record[peer_count]
                ‖ u32(nickname_count) ‖ nickname_record[nickname_count]

secret_record   = sk[128] ‖ u64(created_at) ‖ u8(c) ‖ (kem_seed[64] ‖ u64(not_before) ‖ u64(not_after))[c]
peer_record     = vk[64]  ‖ u64(created_at) ‖ u32(k) ‖ (ek[1568] ‖ u64(not_before) ‖ u64(not_after))[k]
nickname_record = u8(len) ‖ utf8[len] ‖ vk[64]
```

Each stored secret identity holds a 128-byte `SLH-DSA-SHAKE-256s` secret key `sk` (`vk = sk[64..128]`) and `0..=255` timed 64-byte ML-KEM seeds satisfying `not_before_j < not_after_j` and distinct `d_j = kem_seed_j[0..32]` values per identity (since FIPS 203 `ek_j` depends only on `d_j`). Each imported peer identity is disjoint from secret identities and holds strictly ascending FIPS 203 §7.2 encapsulation keys with `not_before_j < not_after_j`. Every nickname is unique raw UTF-8 (`1..=128` bytes, no BOM, no leading/trailing whitespace, no control characters, and not a 128-character hex string) referencing an existing identity, and any `default_vk` MUST reference a stored secret identity. Key generation MUST ensure `sk` is a valid FIPS 205 `SLH-DSA-SHAKE-256s` secret key (`PK.root` consistent with `SK.seed` and `PK.seed`). Because the keyring is authenticated under the passphrase via AES-256-GCM, loading keys from an unlocked keyring NEED NOT recompute `PK.root` from `(SK.seed, PK.seed)` or expand ML-KEM seeds until needed, so signing operations need not expand any ML-KEM seeds and message decryption operations need not rerun `SLH-DSA` key generation. A later at-rest format—or any protocol version that changes the underlying key-generation algorithms (§4)—MUST increment the format version byte (§8) so keyrings are never silently reused across suites.

### 4.4 Encapsulation key hash

```
pkh_kem(ek) = SHA-512(K("hash:kem-key") ‖ ek)
```

Identities use the 64-byte `vk` directly without an additional hash layer. Applications that display a short human-readable fingerprint for an identity SHOULD derive it from `vk` (never from any `ek`).

## 5. Encrypted message format

One frame contains exactly one encrypted message. All offsets below are byte offsets from the start of that frame. The frame ends at EOF or at the boundary supplied by the caller (§6.2).

Files up to `C_SIZE` (16 MiB), including empty files, fit in a single chunk covered by the manifest's `SLH-DSA-SHAKE-256s` header signature with no subtree certificates, no chunk headers, and no trailer. Larger files stream as a sequence of `n = ceil(L / C_SIZE)` chunks (`n ≥ 2`), where chunks `1` through `n − 1` are authenticated by an ephemeral 4-layer WOTS+ hypertree (with boundary certificates at fixed subtree boundaries), followed by trailing padding and a fixed-size WOTS+-signed trailer at EOF.

```
Single-chunk (0 ≤ L ≤ C_SIZE, is_final = 1 in manifest):
  msg = cm ‖ manifest ‖ R ‖ ct_0 ‖ padding

Multi-chunk (L > C_SIZE, is_final = 0 in manifest):
  msg = cm ‖ manifest ‖ R ‖ ct_0 ‖ rec_1 ‖ … ‖ rec_{n−1} ‖ padding ‖ trailer

offset       length                    field
     0       64                        message commitment cm
    64       30063                     encrypted manifest metadata and header signature σ_0
 30127       16                        manifest GCM tag
 30143       s·RECIPIENT_ENTRY_SIZE    recipient region R
     h       B                         encrypted body (ct_0, plus rec_1…rec_{n−1} if n ≥ 2)
 h + B       p                         padding
 P − T       T                         trailer (T = 0 if L ≤ C_SIZE, T = TRAILER_SIZE otherwise)
     P       end                       of message
```

The **header** consists of the fixed prefix and the recipient region `R`. The prefix contains `cm` and the sealed manifest. Because the manifest always starts at offset 64 and has fixed length `30,079` bytes for both single-chunk and multi-chunk messages, the receiver can read it before searching for a matching recipient entry without learning whether the message is single- or multi-chunk. Opening the manifest gives `vk_S`, `s`, the first chunk's length, `H_R`, `H_0`, `ht_root`, `trailer_pk`, and whether additional chunks follow. The frame has no separate unencrypted fields for the actual recipient count, body offset, plaintext length, or padding length. The version is implicit (§8).

The **signed opening** is the header `msg[0..h]` for every message, whether empty, single-chunk, or multi-chunk. It never includes body ciphertext, subtree certificates, chunk headers, padding, or the trailer.

### 5.1 Lengths and padding

**Recipient padding.** For `r` distinct recipient targets `(vk_R, ek_R)`, the application chooses a padded recipient count `s` before reading any plaintext. Require `1 ≤ r ≤ s ≤ MAX_RECIPIENTS`. The sender writes `r` real recipient entries and `s − r` dummy entries (§5.2). This fixes the body offset `h` independently of the plaintext length.

```
h = PREFIX + s·RECIPIENT_ENTRY_SIZE
```

The receiver checks `1 ≤ s ≤ MAX_RECIPIENTS` and requires the selected entry index to be less than `s`. It need not determine which other entries are real.

**Subtree certificate counts.** For a multi-chunk message with `n ≥ 2` chunks (`m = n − 1` post-chunk-0 chunks, `1 ≤ m < 2^24`), each chunk `i ≥ 1` has 0-based hypertree leaf index `j = i − 1`. Subtree boundary certificates (§5.3) are emitted immediately before `chunk_hdr_i` at layer boundaries `64^3 = 262,144`, `64^2 = 4,096`, and `64^1 = 64`:

```
certs_at(j)     = [j mod 262144 = 0] + [j mod 4096 = 0] + [j mod 64 = 0]
certs_before(0) = 0
certs_before(j) = (⌊(j − 1) / 262144⌋ + 1) + (⌊(j − 1) / 4096⌋ + 1) + (⌊(j − 1) / 64⌋ + 1)   for j ≥ 1
total_certs(n)  = 0                                                                           if n ≤ 1
                  ⌈(n − 1) / 262144⌉ + ⌈(n − 1) / 4096⌉ + ⌈(n − 1) / 64⌉                      if n ≥ 2
```

Notice that `certs_before(j) + certs_at(j) = certs_before(j + 1)` and `certs_before(n − 1) = total_certs(n)` for all `n ≥ 2`.

**Body and trailer length.** Let `L` be the plaintext length in bytes and `n = ceil(L / C_SIZE)` the number of nonempty chunks. For `L ≤ C_SIZE`, the body contains only `ct_0` and no trailer is emitted (`T = 0`). For `L > C_SIZE` (`n ≥ 2`), each chunk `i ≥ 1` is preceded by `certs_at(i − 1)` sealed subtree certificates (`SUBTREE_CERT_SIZE` bytes each) and one `CHUNK_HEADER_SIZE`-byte sealed chunk header, and the frame ends with a `TRAILER_SIZE`-byte sealed trailer (`T = TRAILER_SIZE`). The header, body, and trailer together occupy `M` bytes before trailing padding.

```
0 ≤ L ≤ MAX_LENGTH
n = ceil(L / C_SIZE)
B = L                                                                                 if L ≤ C_SIZE
    L + (n − 1)·CHUNK_HEADER_SIZE + total_certs(n)·SUBTREE_CERT_SIZE                  if L > C_SIZE
T = 0                                                                                 if L ≤ C_SIZE
    TRAILER_SIZE                                                                      if L > C_SIZE
M = h + B + T
```

**Message padding.** At the end of the plaintext (before writing the final chunk), the sender knows `M`. The application chooses the total transmitted length `P`, any integer satisfying `M ≤ P ≤ MAX_MESSAGE`. The sender appends exactly `p = P − M` deterministic padding bytes after the final chunk ciphertext (§5.3), before the trailer if `T > 0`. Even an empty plaintext can have padding.

The receiver MUST check the bounds on lengths and the padded recipient count before using the derived layout. It MUST NOT require a particular rounding policy for either choice.

**Example policies.** An application can omit trailing padding (`P = M`), choose a fixed total length large enough for the message, or apply Padmé [PURBs, §4.4] once to `M`:

```
e = floor(log2 M)
b = floor(log2 e) + 1
q = 2^(e − b)
Padmé(M) = ceil(M / q)·q
```

For an empty plaintext and one entry, `M = 32,247`. Padmé selects `P = 32,768`. The 521 bytes of padding follow the recipient region.

### 5.2 Message keys and recipient entries

**Message keys.** Generate a fresh 64-byte master secret `Z`. Derive the 64-byte message commitment `cm` using the sender's 64-byte identity `vk_S`, and derive the 32-byte stream key `k` and 32-byte manifest key `a` under a distinct label. Both derivations share `PRK = HKDF-Extract("", Z)`.

```
Z     ← RBG(64)
cm    = HKDF(IKM=Z, info=Label("kdf:commitment") ‖ vk_S, L=64)
k ‖ a = HKDF(IKM=Z, info=Label("kdf:message"),           L=64)
```

**Real entries.** Assign the `r` recipient targets `(vk_R, ek_R)` (with distinct `ek_R`) to distinct positions among the `s` entries, choosing uniformly among all such assignments using unbiased rejection sampling (never naive modulo reduction). Entry `i` starts at frame offset `PREFIX + i·RECIPIENT_ENTRY_SIZE` for `0 ≤ i < s`. For each real entry, independently encapsulate a shared secret to `ek_R` and bind the recipient derivation to `cm`, the recipient's identity `vk_R`, and `pkh_kem(ek_R)`:

```
(ss_i, ct_i) = ML-KEM-1024.Encaps(ek_R)
ec_i         = Kemeleon.EncodeCtxt(ct_i)
rcm_i ‖ w_i  = HKDF(IKM=ss_i, info=Label("kdf:recipient") ‖ cm ‖ vk_R ‖ pkh_kem(ek_R), L=96)
wrapped_i    = AES-256-GCM.Seal(w_i, u96(0), cm ‖ rcm_i, Z)
entry_i      = ec_i ‖ rcm_i ‖ wrapped_i
```

| Offset within entry | Bytes | Field |
|---:|---:|---|
| 0 | 1960 | Kemeleon encoding `ec_i` |
| 1960 | 64 | Recipient commitment `rcm_i` |
| 2024 | 64 | Encrypted `Z` |
| 2088 | 16 | GCM tag |

**Dummy entries.** Fill each remaining position with `RECIPIENT_ENTRY_SIZE` random bytes (drawn directly from the OS RBG or expanded from a fresh ephemeral CSPRNG seed that is discarded immediately after writing `R`, allowing a single-pass encoder to hash dummy entries into `H_R` and re-emit them without buffering them). The recipient region `R = msg[PREFIX..h]` consists of exactly `s` entries in wire order. No marker distinguishes a real recipient entry from a dummy recipient entry.

**Kemeleon encoding.** Encode ML-KEM-1024 ciphertexts using the Kemeleon construction [Kemeleon, §§4.1, 4.3] parameterized with statistical-distance parameter `t = 140` (`b + t = 3136` bits, 392 bytes per polynomial) and fresh secret randomness, following the self-contained rules below. Public keys retain their §4.2 encoding.

1. Split the 1568-byte ML-KEM ciphertext into four 352-byte strings followed by one 160-byte string. Apply `ByteDecode_11` to each of the first four and `ByteDecode_5` to the last [FIPS203, Algorithm 6]. These are the compressed coefficients for `u[0], u[1], u[2], u[3], v`, in that order.
2. For each compressed coefficient `c` at width `d` (`d = 11` for `u[0..3]`, `d = 5` for `v`), sample `a[j]` independently and uniformly from its FIPS 203 preimage set `{y ∈ [0, q) : Compress_d(y) = c}` where `q = 3329` [FIPS203, Eq. 4.7], using unbiased rejection sampling (never naive modulo reduction; for `d = 11`, each set has size 1 or 2; for `d = 5`, `c = 0` has 105 preimages and every other value has 104).
3. For each vector of 256 coefficients, let `x = Σ a[j]·q^j` for `0 ≤ j < 256`. Sample `m` uniformly from `0` through `floor((2^3136 − 1 − x) / q^256)`, inclusive, using unbiased rejection sampling (never naive modulo reduction) so that `x + m·q^256` always fits in 392 bytes. Serialize that integer in exactly 392 little-endian bytes. Concatenate the five encodings in the order above. An encoding error MUST fail encryption.

**Kemeleon decoding.** Accept any 1960-byte string. Read five consecutive 392-byte little-endian unsigned integers `Y_0, …, Y_4`. For each `Y`, reduce `x = Y mod q^256` and expand `x` in base `q` into 256 coefficients `a[0], …, a[255] ∈ [0, q)` (least-significant digit first, `x = Σ a[j]·q^j`). For each of the first four vectors apply `Compress_11` followed by `ByteEncode_11`. For the last apply `Compress_5` followed by `ByteEncode_5` [FIPS203, Algorithm 5]. Concatenate the five results in the same order to obtain the 1568 bytes supplied to `ML-KEM-1024.Decaps`.

### 5.3 Ephemeral WOTS+ hypertree, signed chunks, padding, and trailer

**Ephemeral WOTS+ (`n = 32`, `w = 16`, `len = 67`).** For multi-chunk messages (`L > C_SIZE`), the sender draws a fresh 32-byte secret `tree_seed ← RBG(32)` (§7) that is never shared with recipients and is discarded at EOF. Let `pub_seed = cm[0..32]`. Every WOTS+ and hypertree hash uses `SHA-512_256t` with a distinct `Label(...)` prefix and only its active address fields:

```
PRF_sk(tree_seed, cm, layer, tree, leaf, chain) =
    SHA-512_256t(Label("hash:wots:sk") ‖ pub_seed ‖ tree_seed ‖ u8(layer) ‖ u32(tree) ‖ u8(leaf) ‖ u8(chain))

F(cm, layer, tree, leaf, chain, step, x) =
    SHA-512_256t(Label("hash:wots:f")  ‖ pub_seed ‖ u8(layer) ‖ u32(tree) ‖ u8(leaf) ‖ u8(chain) ‖ u8(step) ‖ x)

T_pk(cm, layer, tree, leaf, tips) =
    SHA-512_256t(Label("hash:wots:pk") ‖ pub_seed ‖ u8(layer) ‖ u32(tree) ‖ u8(leaf) ‖ tips)

H_node(cm, layer, tree, height, pos, left, right) =
    SHA-512_256t(Label("hash:ht:node") ‖ pub_seed ‖ u8(layer) ‖ u32(tree) ‖ u8(height) ‖ u8(pos) ‖ left ‖ right)
```

Both `PRF_sk` (99 bytes) and `F` (99 bytes) fit within a single 128-byte SHA-512 compression block (max 111 bytes before padding).

Define `chain(x, start, steps, cm, layer, tree, leaf, c)` by setting `y = x` and iterating `y = F(cm, layer, tree, leaf, c, start + r, y)` for `r = 0, …, steps − 1` (returning `x` when `steps = 0`).

- **Public key at `(layer, tree, leaf)`:** For `0 ≤ c < 67`, compute `tip_c = chain(PRF_sk(tree_seed, cm, layer, tree, leaf, c), 0, 15, cm, layer, tree, leaf, c)`. The 32-byte WOTS+ public key is `wots_pk = T_pk(cm, layer, tree, leaf, tip_0 ‖ … ‖ tip_66)`.
- **Base-16 digest encoding with checksum:** Given a 32-byte digest `M`, extract 64 nibbles `msg[2k] = M[k] >> 4` and `msg[2k + 1] = M[k] & 0x0f` for `0 ≤ k < 32`. Compute `csum = Σ_{k=0}^{63} (15 − msg[k])` (`0 ≤ csum ≤ 960`) and set `msg[64] = (csum >> 8) & 0x0f`, `msg[65] = (csum >> 4) & 0x0f`, and `msg[66] = csum & 0x0f`.
- **Signing `M` at `(layer, tree, leaf)`:** For `0 ≤ c < 67`, compute `sig_c = chain(PRF_sk(tree_seed, cm, layer, tree, leaf, c), 0, msg[c], cm, layer, tree, leaf, c)`. The 2,144-byte signature is `wots_sig = sig_0 ‖ … ‖ sig_66`. Each `(layer, tree, leaf)` MUST sign at most one digest.
- **Verifying `(M, wots_sig)` at `(layer, tree, leaf)`:** Split `wots_sig` into 67 32-byte elements `sig_0, …, sig_66`, compute `tip_c = chain(sig_c, msg[c], 15 − msg[c], cm, layer, tree, leaf, c)` for `0 ≤ c < 67`, and compute `pk′ = T_pk(cm, layer, tree, leaf, tip_0 ‖ … ‖ tip_66)`. For standalone verification against a committed public key `expected_pk` (such as `trailer_pk`), require `pk′ = expected_pk`.

**64-leaf subtrees and 4-layer lazy hypertree (`HT_D = 4`, `HT_H = 6`).** For any `(layer, tree)` with `layer ∈ {0, 1, 2, 3}` and `0 ≤ tree < 64^layer`:
- The 64 leaves are `node(0, pos) = wots_pk(layer, tree, pos)` for `0 ≤ pos < 64`.
- For `height = 1, …, 6` and `0 ≤ pos < 2^(6 − height)`: `node(height, pos) = H_node(cm, layer, tree, height, pos, node(height − 1, 2·pos), node(height − 1, 2·pos + 1))`.
- The subtree root is `root(layer, tree) = node(6, 0)` (32 bytes).
- The 192-byte authentication path `auth_path` for leaf `leaf ∈ [0, 64)` is `sib_0 ‖ … ‖ sib_5`, where `sib_r = node(r, (leaf >> r) ⊕ 1)`.
- To verify `(M, wots_sig, auth_path)` at `(layer, tree, leaf)` against an expected 32-byte `expected_root`, compute `acc = pk′` via WOTS+ verification above, then for `r = 0, …, 5` set `pos = leaf >> (r + 1)` and update `acc = H_node(cm, layer, tree, r + 1, pos, acc, sib_r)` if bit `r` of `leaf` is `0`, or `H_node(cm, layer, tree, r + 1, pos, sib_r, acc)` if bit `r` of `leaf` is `1`. Require `acc = expected_root`.

The hypertree root committed in `metadata_0` is `ht_root = root(0, 0)`. The dedicated one-time trailer verification key committed in `metadata_0` is `trailer_pk = wots_pk(0xFF, 0, 0)`.

**Chunking and layout offsets.** Split the plaintext into consecutive chunks of `C_SIZE` bytes (16 MiB). Chunk `i` holds plaintext bytes `[i·C_SIZE, min((i+1)·C_SIZE, L))`. For `L = 0`, `ct_0` is empty (`|ct_0| = 0`, `is_final = 1`). For `L > 0`, every non-final chunk (`is_final = 0`) MUST have length `C_SIZE`, and the final chunk (`is_final = 1`) MUST have length in `[1, C_SIZE]`.

Chunk `0` starts immediately after `R` at offset `h` and has no separate chunk header (`H_0` and `σ_0` live in the manifest, §5.4). For a multi-chunk file (`L > C_SIZE`), each post-chunk-0 record `rec_i` (`i ≥ 1`, hypertree index `j = i − 1`) consists of `certs_at(j)` subtree certificates in top-down order (`ℓ = 1`, then `ℓ = 2`, then `ℓ = 3`, emitting layer `ℓ` whenever `j mod 64^(4 − ℓ) = 0`), immediately followed by `chunk_hdr_i` and `ct_i`:

```
chunk_size(i)          = min(C_SIZE, L − i·C_SIZE)
chunk_record_offset(i) = h + C_SIZE + (i − 1)·(CHUNK_HEADER_SIZE + C_SIZE)
                         + certs_before(i − 1)·SUBTREE_CERT_SIZE               for i ≥ 1
chunk_hdr_offset(i)    = chunk_record_offset(i) + certs_at(i − 1)·SUBTREE_CERT_SIZE
```

For any chunk `i ≥ 1` (`j = i − 1`), let `t_3 = ⌊j / 64⌋`, `t_2 = ⌊j / 4096⌋`, and `t_1 = ⌊j / 262144⌋`. The exact offsets of the three subtree certificates authenticating chunk `i` are:

```
cert_offset(1, t_1) = chunk_record_offset(1 + t_1·262144)
cert_offset(2, t_2) = chunk_record_offset(1 + t_2·4096) + [t_2 mod 64 = 0]·SUBTREE_CERT_SIZE
cert_offset(3, t_3) = chunk_record_offset(1 + t_3·64)
                      + ([t_3 mod 4096 = 0] + [t_3 mod 64 = 0])·SUBTREE_CERT_SIZE
```

**Subkeys.** Derive per-subtree, per-chunk, per-padding-segment, and trailer keys from `k` using pairwise prefix-free HKDF labels [RFC5869, §3.2]:

```
subtree_cert_key(ℓ, t_ℓ)             = HKDF(IKM=k, info=Label("kdf:subtree") ‖ u8(ℓ) ‖ u32(t_ℓ), L=32)
chunk_hdr_key(i) ‖ chunk_body_key(i) = HKDF(IKM=k, info=Label("kdf:chunk")   ‖ u64(i),           L=64)
padding_key(b)                       = HKDF(IKM=k, info=Label("kdf:padding") ‖ u64(b),           L=32)
trailer_key                          = HKDF(IKM=k, info=Label("kdf:trailer"),                    L=32)
```

Chunk `0` uses `chunk_body_key(0)` and leaves `chunk_hdr_key(0)` unused.

**Chunk payload encryption.** Define `CTR(key, counter, X)` as AES-256-CTR applied to `X` starting at `u128(counter)` (§3.1):

```
ct_i = CTR(chunk_body_key(i), 0, plaintext_chunk(i))
```

Each chunk has its own key and at most `2^20` AES blocks.

**Subtree boundary certificates (`ℓ ∈ {1, 2, 3}`).** Whenever `j = i − 1` satisfies `j mod 64^(4 − ℓ) = 0`, let `t_ℓ = j / 64^(4 − ℓ)`, parent tree `p_tree = ⌊t_ℓ / 64⌋`, and parent leaf `p_leaf = t_ℓ mod 64`. Sign the 32-byte `root(ℓ, t_ℓ)` with WOTS+ at `(ℓ − 1, p_tree, p_leaf)` along with its 192-byte authentication path `auth_path` in `(ℓ − 1, p_tree)`, and seal under `subtree_cert_key(ℓ, t_ℓ)`:

```
cert_plain = root(ℓ, t_ℓ) ‖ wots_sig ‖ auth_path                                    ; 2368 bytes
cert(ℓ, t_ℓ) = AES-256-GCM.Seal(subtree_cert_key(ℓ, t_ℓ), u96(0), cm ‖ u8(ℓ) ‖ u32(t_ℓ), cert_plain)
```

**Chunk headers (`i ≥ 1`).** For each chunk `i ≥ 1` (`j = i − 1`, `t_3 = ⌊j / 64⌋`, `leaf = j mod 64`), `is_final` is `1` for chunk `n − 1` and `0` otherwise. Set `p_if_final = p` when `is_final = 1` and `0` otherwise. After reading `pt_i`, draw a fresh 32-byte `salt_i ← RBG(32)` (§7), compute the salted truncated ciphertext digest `d_i`, sign `d_i` with WOTS+ at `(3, t_3, leaf)` along with its 192-byte authentication path `auth_path_i` in `(3, t_3)`, and seal under `chunk_hdr_key(i)`:

```
chunk_meta_i = u32(|ct_i|) ‖ u8(is_final) ‖ u64(p_if_final)                         ; 13 bytes
salt_i       ← RBG(32)
d_i          = SHA-512_256t(Label("hash:chunks:next") ‖ cm ‖ u64(i) ‖ salt_i ‖ chunk_meta_i ‖ ct_i)
wots_sig_i   = WOTS+.Sign(tree_seed, cm, 3, t_3, leaf, d_i)
chunk_hdr_i  = AES-256-GCM.Seal(chunk_hdr_key(i), u96(0), cm ‖ u64(i), chunk_meta_i ‖ salt_i ‖ wots_sig_i ‖ auth_path_i)
```

**Padding.** For `0 ≤ b < ceil(p / C_SIZE)`, generate the following segments in order, with `zeroes(m)` denoting `m` zero bytes:

```
padding_segment(b) = CTR(padding_key(b), 0, zeroes(min(C_SIZE, p − b·C_SIZE)))
```

Concatenate the segments to form `padding`. For `p = 0` the string is empty. The last segment may end inside an AES block [SP800-38A, §6.5]. Complete acceptance requires regenerating and checking every byte (§6.2).

**Trailer (`L > C_SIZE` only).** After `padding`, a multi-chunk message ends with a `TRAILER_SIZE`-byte sealed trailer authenticating the total transmitted length `P` and plaintext length `L` using the one-time WOTS+ key `(0xFF, 0, 0)` committed by `trailer_pk`:

```
d_end        = SHA-512_256t(Label("hash:trailer") ‖ cm ‖ u64(P) ‖ u64(L))
wots_sig_end = WOTS+.Sign(tree_seed, cm, 0xFF, 0, 0, d_end)
trailer      = AES-256-GCM.Seal(trailer_key, u96(0), cm, u64(P) ‖ u64(L) ‖ wots_sig_end)
```

### 5.4 Manifest and header signature

The 30,063-byte manifest plaintext consists of `metadata_0` (271 bytes) and the 29,792-byte `SLH-DSA-SHAKE-256s` header signature `σ_0`. Set `is_final = 1`, `p_if_final = p`, `ht_root = 0^32`, and `trailer_pk = 0^32` when `0 ≤ L ≤ C_SIZE`; set `is_final = 0`, `|ct_0| = C_SIZE`, `p_if_final = 0`, `ht_root = root(0, 0)`, and `trailer_pk = wots_pk(0xFF, 0, 0)` when `L > C_SIZE`.

Compute the recipient digest `H_R` over `Label("hash:recipients")` followed by the exact wire bytes of `R`, including the original Kemeleon encodings and every dummy entry. Compute `H_0` over `Label("hash:chunks:first")` followed by `ct_0` (which is empty when `L = 0`). Placing both `H_R` and `H_0` inside `metadata_0` lets a seekable range reader verify `σ_0` without reading `ct_0` and binds `R` to the sealed manifest directly via SHA-512 collision resistance without relying on `SLH-DSA` message-boundness (§B.1).

```
H_R        = SHA-512(Label("hash:recipients") ‖ R)
H_0        = SHA-512(Label("hash:chunks:first") ‖ ct_0)
metadata_0 = vk_S ‖ u16(s) ‖ u32(|ct_0|) ‖ u8(is_final) ‖ u64(p_if_final) ‖ H_R ‖ H_0 ‖ ht_root ‖ trailer_pk
σ_0        = SLH-DSA-SHAKE-256s.Sign(sk_S, cm ‖ metadata_0, ctx=Label("sig:header"))
manifest   = AES-256-GCM.Seal(a, u96(0), cm, metadata_0 ‖ σ_0)
```

### 5.5 Security properties and concrete limits

**Binding.** Under the collision resistance assumptions in §B.1, `cm` binds `(Z, vk_S)` and each real entry's `rcm_i` binds `(ss_i, cm, vk_R, ek_R)`. Placing `H_R` inside `metadata_0` binds the sealed manifest directly to `R` under SHA-512 collision resistance even when `sk_S` is disclosed. For a fixed sender identity `vk_S`, `σ_0` signs `cm ‖ metadata_0` directly—binding `cm`, `vk_S`, `s`, `R`, the first chunk's metadata and `H_0`, `ht_root`, and `trailer_pk`. For multi-chunk messages, the ephemeral WOTS+ hypertree binds every subtree certificate, chunk header, `ct_i`, and trailer to `(ht_root, trailer_pk)`.

**Ciphertext pseudorandomness.** For protected recipient targets, the finished frame should be indistinguishable to an outsider from `P` uniform bytes (Appendix F). The argument uses ML-KEM strong pseudorandomness and Kemeleon encoding (§§B.2–B.3), idealized hash models for ML-KEM and HKDF (§§B.2, C.4), and AES pseudorandomness (§C.4).

**Concrete limits.** The Kemeleon encoding term scales with the actual number of real recipient entries `r` (`5·E[r]·δ` per side, §B.4), clearing 128-bit concrete statistical bounds (`≤ 2^-128`) up to `r ≤ 9736` in one-sided games (Appendix F) and `r ≤ 4868` in two-sided games (§C.4, Appendix E) or across two disjoint `r`-recipient sets (Appendix D). At `MAX_RECIPIENTS = 65535`, the Kemeleon encoding term is at most `2^-125.249` one-sided and `≤ 2^-124.249` two-sided (or across two disjoint 65,535-recipient sets). At the maximum frame size (`2^49` bytes), the total AES permutation-to-function switching term across all recipient wraps, the manifest, subtree certificates, chunk headers, chunk payloads, padding segments, and the trailer remains strictly below `2^-64` per frame (`< 2^-63` across two-sided full-frame comparisons, §B.4). Common-`s` recipient privacy (Appendix D) avoids bulk AES-CTR and manifest switching (incurring at most `~2^-107.09` in recipient-wrap GCM switching across two disjoint 65,535-recipient sets); sender anonymity (Appendix E) avoids bulk AES-CTR, chunk-header, subtree-cert, and trailer switching for **both** single-chunk and multi-chunk messages (incurring only manifest switching `~2^-107.25`, wrap switching `≤ 2^-108.09`, and the manifest GHASH integrity term `1880·Q/2^128` per side); and full-frame pseudorandomness at `2^49` bytes remains limited by AES-256's 128-bit block size (`< 2^-64`).

## 6. Procedures

An operation MUST fail on a read, write, seek, or flush error and on invalid input. Transient read/write interrupts (`EINTR`) MUST be retried. Partial output MUST NOT be reported as complete.

### 6.1 Encrypt(sender sk_S, recipient targets, plaintext, recipient padding policy, message padding policy)

Read the plaintext once, in order, and write the ciphertext once, in order. Neither input nor output needs to be seekable; encryption can run from pipe to pipe without knowing the plaintext length in advance and uses `O(C_SIZE + r·RECIPIENT_ENTRY_SIZE)` memory when dummy entries are re-generated from an ephemeral CSPRNG seed (§5.2)—one 16 MiB chunk buffer, the `r` real recipient entries needed to compute `H_R` before writing `manifest`, and active subtree state (or `O(C_SIZE + s·RECIPIENT_ENTRY_SIZE)` if all `s` entries are buffered directly).

**Initialization and first chunk.**

1. Validate every recipient target `(vk_R, ek_R)`: each `vk_R` is 64 bytes and each `ek_R` passes the FIPS 203 §7.2 encapsulation-key check. Require `1 ≤ r ≤ MAX_RECIPIENTS` targets and reject the operation if the list contains duplicate encapsulation keys `ek_R`. One identity `vk_R` MAY appear in multiple targets with distinct encapsulation keys. Include the sender's own `(vk_S, ek_S)` targets only if explicitly listed.
2. Apply the recipient padding policy to `r` to obtain the number of dummy entries, giving `s` with `r ≤ s ≤ MAX_RECIPIENTS`, and compute `h` (§5.1).
3. Extract `vk_S = sk_S[64..128]`, generate `Z`, derive `cm, k, a` (§5.2), and construct the `s` recipient entries `R` in wire order along with `H_R = SHA-512(Label("hash:recipients") ‖ R)`.
4. Read up to `C_SIZE` bytes of plaintext (accumulating short reads until `C_SIZE` bytes are filled or EOF), and if `C_SIZE` bytes were read, attempt to read one lookahead byte to determine whether more plaintext follows.
   - If EOF was reached with `0 ≤ |pt_0| ≤ C_SIZE` bytes (`is_final = 1`): encrypt `pt_0` into `ct_0`, compute `H_0`, set `L = |ct_0|`, `M = h + L`, apply the message padding policy to `M` to obtain `p` with `0 ≤ p ≤ MAX_MESSAGE − M`, set `P = M + p`, `p_if_final = p`, `ht_root = 0^32`, and `trailer_pk = 0^32`. Sign `σ_0` and seal `manifest` (§5.4). Write `cm ‖ manifest ‖ R ‖ ct_0`, then stream `p` padding bytes (§5.3) and flush. Done.
   - If a lookahead byte arrived (`is_final = 0`): draw fresh `tree_seed ← RBG(32)`, build root subtree `(0, 0)` to obtain `ht_root = root(0, 0)`, and compute `trailer_pk = wots_pk(0xFF, 0, 0)` (§5.3). Encrypt the full `C_SIZE`-byte `pt_0` into `ct_0`, compute `H_0`, set `p_if_final = 0`, sign `σ_0`, and seal `manifest` (§5.4). Write `cm ‖ manifest ‖ R ‖ ct_0`. Keep the lookahead byte as the first byte of chunk `1`, with running total `L = C_SIZE`.

**Subsequent chunks (`i = 1, 2, …`, multi-chunk only).**

1. Starting with the carried lookahead byte, accumulate up to `C_SIZE` plaintext bytes. Reject any byte that would push `L + |pt_i|` beyond `MAX_LENGTH`. If `C_SIZE` bytes were filled, attempt to read one lookahead byte; if `L + |pt_i| = MAX_LENGTH` and a lookahead byte arrives, fail encryption immediately before emitting chunk `i`.
2. Let `j = i − 1`. For `ℓ = 1, 2, 3` in order, if `j mod 64^(4 − ℓ) = 0`: lazily build subtree `(ℓ, t_ℓ)` where `t_ℓ = j / 64^(4 − ℓ)`, construct and seal `cert(ℓ, t_ℓ)` using the active parent subtree `(ℓ − 1, ⌊t_ℓ / 64⌋)`, and write `cert(ℓ, t_ℓ)` (§5.3).
3. Add `|pt_i|` to `L`, draw a fresh 32-byte `salt_i ← RBG(32)` (§7), and encrypt `pt_i` into `ct_i` under `chunk_body_key(i)` (§5.3).
4. If a lookahead byte arrived (`is_final = 0`), set `p_if_final = 0`, sign `d_i` with WOTS+ at `(3, ⌊j / 64⌋, j mod 64)`, seal `chunk_hdr_i`, write `chunk_hdr_i ‖ ct_i`, and continue to chunk `i + 1` with the lookahead byte.
5. Otherwise (`is_final = 1`, EOF reached with `n = i + 1` chunks):
   - Compute `B = L + (n − 1)·CHUNK_HEADER_SIZE + total_certs(n)·SUBTREE_CERT_SIZE` and `M = h + B + TRAILER_SIZE` (§5.1). Apply the message padding policy to `M` to obtain `p` with `0 ≤ p ≤ MAX_MESSAGE − M`. Set `P = M + p` and `p_if_final = p`.
   - Sign `d_i`, seal `chunk_hdr_i`, and write `chunk_hdr_i ‖ ct_i`.
   - Stream exactly `p` padding bytes (§5.3).
   - Sign `d_end` under `(0xFF, 0, 0)`, seal `trailer` (§5.3), write `trailer`, discard `tree_seed` and all ephemeral state, and flush.

Implementations MAY process independent chunks and subtree leaves in parallel while emitting subtree certificates and chunks in wire order. Each chunk key, CTR keystream position, and WOTS+ leaf MUST be used at most once. On failure, discard all single-use key material including `tree_seed`.

The completed frame occupies exactly `P` bytes.

### 6.2 Decrypt(receiver pairs, acceptable sender identities, msg)

Require a nonempty ordered list of local receiver pairs `(vk_R, kem_seed_R)` (or directly supplied `(vk_R, ek_R, dk_R)` triples, referred to as receiver pairs below) and a nonempty ordered list of 64-byte acceptable sender identities `vk_S`. Derive each receiver `(ek_R, dk_R)` using §4.1. Read one frame in order. The input may be a pipe and its length need not be known in advance.

**Bounds and rejection.** Validate caller arguments before reading from the input: nonempty key lists, `1 ≤ max_recipients ≤ MAX_RECIPIENTS`, 64-byte sender identities `vk_S`, and well-formed receiver pairs—each `(vk_R, kem_seed_R)` is `64 + 64` bytes, or each directly supplied `(vk_R, ek_R, dk_R)` has a 64-byte `vk_R`, `ek_R` passing FIPS 203 §7.2, `dk_R` passing the FIPS 203 §7.3 decapsulation-key check, and `ek_R = dk_R[1536..3104]`. The caller supplies the frame boundary (an explicit `frame_len` or EOF) and MAY optionally configure a maximum padded recipient count `1 ≤ max_recipients ≤ MAX_RECIPIENTS` (defaulting to `MAX_RECIPIENTS`). Lowering `max_recipients` bounds unauthenticated recipient-search work, but causes the receiver to reject valid messages padded with `s > max_recipients`. The lengths in the manifest or trailer do not define the boundary. Reject immediately with the opaque error if an explicit `frame_len` lies outside `[PREFIX + RECIPIENT_ENTRY_SIZE, MAX_MESSAGE]`, if an unframed input exceeds `MAX_MESSAGE`, or as soon as any check below fails.

**Recipient search.** Read `cm` and the sealed manifest. Index the acceptable sender identities `vk_S` in a set. Starting at `PREFIX`, examine at most `max_recipients` consecutive candidates (without crossing an explicit frame boundary). Accumulate short reads until each candidate contains `RECIPIENT_ENTRY_SIZE` bytes or the frame ends. Test only complete candidates. A partial candidate at the boundary ends the search without adding a match or invalidating an earlier one.

Until the receiver opens the manifest, it does not know where the recipient region ends. Because header verification requires `i < s`, every candidate `0..=i` up to a valid match lies inside `R = msg[PREFIX..h]`: a sequential search can hash each tested candidate directly into `H_R` and discard its bytes (using `O(RECIPIENT_ENTRY_SIZE)` search memory). Only a parallel or speculative read-ahead search that reads past the earliest unresolved candidate can cross `h` into chunk `0` or padding, and it MUST bound its read-ahead window and retain those speculative bytes (including any partial candidate) until `h` is known.

Split candidate `i` as in §5.2. Decode `ec_i` once, then try each local receiver pair `(vk_R, ek_R, dk_R)`. Compare commitments in constant time. If `rcm_i` fails to match or the unwrap fails, skip only this combination of candidate and receiver pair.

```
ct_i          = Kemeleon.DecodeCtxt(ec_i)
ss_i          = ML-KEM-1024.Decaps(dk_R, ct_i)
rcm_i′ ‖ w_i  = HKDF(IKM=ss_i, info=Label("kdf:recipient") ‖ cm ‖ vk_R ‖ pkh_kem(ek_R), L=96)
require rcm_i′ = rcm_i
Z             = AES-256-GCM.Open(w_i, u96(0), cm ‖ rcm_i, wrapped_i)
```

For each successful unwrap, derive the message keys, open the manifest, read `vk_S` from the first 64 bytes of `metadata_0`, check the message commitment against `vk_S`, and look up `vk_S` among the acceptable sender identities in `O(1)`. Every recipient knows `a`, so opening the manifest alone cannot authenticate the sender.

```
k ‖ a            = HKDF(IKM=Z, info=Label("kdf:message"), L=64)
metadata_0 ‖ σ_0 = AES-256-GCM.Open(a, u96(0), cm, manifest)
vk_S             = metadata_0[0..64]
cm′              = HKDF(IKM=Z, info=Label("kdf:commitment") ‖ vk_S, L=64)
require cm′ = cm
```

Count a match only if the manifest opens, `cm′ = cm` (compared in constant time), and `vk_S` appears in the acceptable sender identities.

Select the first match in order of entry index, then receiver pair. Parallel searches MUST preserve this order (a match at `(i, r_idx)` cannot be selected until every earlier pair has failed). Duplicate receiver pairs or acceptable sender identities have no effect. Reject if no match exists.

Once the receiver selects a match, discard all later speculative results. If any subsequent check fails, reject the message without trying another match.

**Header and sender verification.** Using the opened `metadata_0 = vk_S ‖ u16(s) ‖ u32(len_0) ‖ u8(is_final_0) ‖ u64(p_0) ‖ H_R_claimed ‖ H_0 ‖ ht_root ‖ trailer_pk` and selected `(i, (vk_R, ek_R), vk_S)`:

1. Require `1 ≤ s ≤ max_recipients`, `i < s`, and `is_final_0 ∈ {0, 1}`. Compute `h` (§5.1).
   - If `is_final_0 = 1`: require `len_0 ≤ C_SIZE`, `ht_root = 0^32`, `trailer_pk = 0^32`, set `L = len_0`, `M = h + L`, require `M ≤ MAX_MESSAGE` and `p_0 ≤ MAX_MESSAGE − M`, and set `P = M + p_0`. If `len_0 = 0`, also require `H_0 = SHA-512(Label("hash:chunks:first"))`. If the caller supplied an explicit frame length `frame_len`, require `frame_len = P`.
   - If `is_final_0 = 0`: require `len_0 = C_SIZE` and `p_0 = 0`. If the caller supplied an explicit frame length `frame_len`, require `h + C_SIZE + 3·SUBTREE_CERT_SIZE + CHUNK_HEADER_SIZE + 1 + TRAILER_SIZE ≤ frame_len ≤ MAX_MESSAGE`.
2. Finish computing `H_R = SHA-512(Label("hash:recipients") ‖ R)` over exactly `msg[PREFIX..h]`. Hash every byte once in wire order, including all dummy entries. If the search read past `h`, hash only the part before `h` and retain the remaining bytes for chunk, certificate, padding, and frame verification. Require `H_R = H_R_claimed`.
3. Require `SLH-DSA-SHAKE-256s.Verify(vk_S, cm ‖ metadata_0, σ_0, ctx=Label("sig:header"))`.

Steps 2 and 3 MAY be performed in either order (verifying `σ_0` before hashing the rest of `R` avoids reading up to `h` on a forged signature). Until all three steps succeed, implementations MUST NOT release plaintext, manifest metadata, a claimed sender, a matching receiver pair, or an entry index.

**Chunk verification and decryption.** Read using retained bytes first. Implementations MUST decrypt only chunk ciphertext verified in the same buffer. If an implementation pipelines chunk verification and decryption in parallel, it MUST NOT speculatively decrypt any chunk before its `H_0` or WOTS+/hypertree check passes, and it MUST release plaintext strictly in chunk index order `0, 1, 2, …`.

- **Chunk `0`:** Read exactly `len_0` bytes into `ct_0`. Require `SHA-512(Label("hash:chunks:first") ‖ ct_0) = H_0`. If `len_0 > 0`, decrypt `ct_0` under `chunk_body_key(0)` and release its plaintext.
- **Single-chunk completion (`is_final_0 = 1`):** Regenerate `p = p_0` padding bytes (§5.3) and compare every byte with the supplied suffix in constant time per buffer. Reject any mismatch, truncation, or trailing data; the frame MUST end at exact byte `P`.
- **Subsequent chunks (`is_final_0 = 0`):** Initialize `cur_root[0] = ht_root`, running plaintext length `L_seen = len_0`, and chunk count `n_seen = 1`. For `i = 1, 2, …` (`j = i − 1`) until a chunk has `is_final_i = 1`:
  1. For `ℓ = 1, 2, 3` in order, if `j mod 64^(4 − ℓ) = 0`: let `t_ℓ = j / 64^(4 − ℓ)`, read `SUBTREE_CERT_SIZE` bytes into `cert_bytes`, open `root_ℓ ‖ wots_sig ‖ auth_path = AES-256-GCM.Open(subtree_cert_key(ℓ, t_ℓ), u96(0), cm ‖ u8(ℓ) ‖ u32(t_ℓ), cert_bytes)`, verify `(root_ℓ, wots_sig, auth_path)` at `(ℓ − 1, ⌊t_ℓ / 64⌋, t_ℓ mod 64)` against `cur_root[ℓ − 1]` (§5.3), and set `cur_root[ℓ] = root_ℓ`.
  2. Read `CHUNK_HEADER_SIZE` bytes into `chunk_hdr_i`, derive `chunk_hdr_key(i) ‖ chunk_body_key(i)` (§5.3), and open `chunk_meta_i ‖ salt_i ‖ wots_sig_i ‖ auth_path_i = AES-256-GCM.Open(chunk_hdr_key(i), u96(0), cm ‖ u64(i), chunk_hdr_i)`.
  3. Parse `u32(len_i) ‖ u8(is_final_i) ‖ u64(p_i)`. Require `is_final_i ∈ {0, 1}`.
     - If `is_final_i = 0`: require `len_i = C_SIZE`, `p_i = 0`, `L_seen + len_i < MAX_LENGTH`, and (if an explicit `frame_len` was supplied) `h + (L_seen + C_SIZE) + (n_seen + 1)·CHUNK_HEADER_SIZE + total_certs(n_seen + 2)·SUBTREE_CERT_SIZE + 1 + TRAILER_SIZE ≤ frame_len`.
     - If `is_final_i = 1`: require `1 ≤ len_i ≤ C_SIZE`, `L_seen + len_i ≤ MAX_LENGTH`, compute `M = h + (L_seen + len_i) + n_seen·CHUNK_HEADER_SIZE + total_certs(n_seen + 1)·SUBTREE_CERT_SIZE + TRAILER_SIZE`, and require `M ≤ MAX_MESSAGE` and `p_i ≤ MAX_MESSAGE − M` (and `M + p_i = frame_len` if an explicit `frame_len` was supplied).
  4. Read exactly `len_i` bytes into `ct_i`. Recompute `d_i` (§5.3) and verify `(d_i, wots_sig_i, auth_path_i)` at `(3, ⌊j / 64⌋, j mod 64)` against `cur_root[3]` (§5.3).
  5. Decrypt `ct_i` from the verified buffer under `chunk_body_key(i)` and release its plaintext. Add `len_i` to `L_seen` and increment `n_seen`.
- **Multi-chunk completion (`is_final_0 = 0`):** Let `p = p_i` from the final chunk (`is_final_i = 1`), `B = L_seen + (n_seen − 1)·CHUNK_HEADER_SIZE + total_certs(n_seen)·SUBTREE_CERT_SIZE`, `M = h + B + TRAILER_SIZE`, and `P_expected = M + p` (already bounded by step 3 above).
  1. Regenerate all `p` padding bytes (§5.3) and compare every byte with the supplied suffix in constant time per buffer.
  2. Read `TRAILER_SIZE` bytes into `trailer`, open `u64(P) ‖ u64(L) ‖ wots_sig_end = AES-256-GCM.Open(trailer_key, u96(0), cm, trailer)`, recompute `d_end` (§5.3), and verify `(d_end, wots_sig_end)` at `(0xFF, 0, 0)` against `trailer_pk`.
  3. Require `L = L_seen`, `P = P_expected`, and that the supplied frame ends at exact byte `P`, with no trailing data.

An authenticated prefix MAY be released before the entire frame arrives. A caller requiring atomic publication must stage the result until completion. A sequential reader MUST finish all completion checks before reporting successful EOF, including for empty plaintext.

On complete success, return the plaintext, the authenticated sender identity `vk_S`, and the matching recipient target `(vk_R, ek_R)`. A caller that stops early has only a partial result.

All message rejections MUST give the same opaque error, including premature EOF (truncation mid-field or before an explicit `frame_len`). Implementations MAY report genuine operational I/O failures separately.

#### 6.2.1 Authentication without plaintext output

Follow §6.2 through completion, including subtree certificates, chunk WOTS+ proofs, padding, trailer (when multi-chunk), and frame boundary verification. Verify `H_0` over `ct_0` and every chunk's WOTS+/hypertree proof over `ct_i`, but skip AES-256-CTR decryption of the chunk payloads. Return `vk_S`, `(vk_R, ek_R)`, and `L` only on complete success.

#### 6.2.2 Authenticated range reads

On seekable input, all offsets and seeks below are relative to the frame's starting stream position `start_pos`; require `eof_pos ≥ start_pos`. On an unframed seekable input, `frame_len = eof_pos − start_pos`; on a framed seekable input, require `eof_pos − start_pos ≥ frame_len` (without overflowing `start_pos + frame_len`). Recipient search MUST NOT read past `frame_len`. First verify the header and sender (`σ_0`) as in §6.2 (including `H_0 = SHA-512(Label("hash:chunks:first"))` when `len_0 = 0`, and `frame_len ≤ MAX_MESSAGE`).

- **Single-chunk (`is_final_0 = 1`):** `L = len_0` and `P = h + L + p_0` are authenticated by `σ_0`. Require `frame_len = P`.
- **Multi-chunk (`is_final_0 = 0`):** Require `h + C_SIZE + 3·SUBTREE_CERT_SIZE + CHUNK_HEADER_SIZE + 1 + TRAILER_SIZE ≤ frame_len ≤ MAX_MESSAGE`. Seek to `frame_len − TRAILER_SIZE`, open `trailer` under `trailer_key` with AD `cm`, and verify `(d_end, wots_sig_end)` at `(0xFF, 0, 0)` against `trailer_pk` (§5.3). Require `C_SIZE < L ≤ MAX_LENGTH`, derive `n = ceil(L / C_SIZE)`, `B = L + (n − 1)·CHUNK_HEADER_SIZE + total_certs(n)·SUBTREE_CERT_SIZE`, and `M = h + B + TRAILER_SIZE`, and require `M ≤ P ≤ MAX_MESSAGE` and `P = frame_len`.

These checks apply even to an empty range. Until they (and the range-bound checks below) succeed, implementations MUST NOT release plaintext, identities, `P`, `L`, or manifest metadata.

A request specifies a plaintext byte offset `x` and an optional length. Check `0 ≤ x ≤ L` and `0 ≤ length ≤ L − x` only *after* header (and multi-chunk trailer) authentication succeeds—never short-circuiting on `x > MAX_LENGTH` before authentication. Require `0 ≤ x ≤ L` before computing `remaining = L − x`. An omitted length means `remaining`. Require `0 ≤ length ≤ remaining`. Reject an offset past EOF even for a zero-length request. Because header and trailer authentication have already succeeded for an authorized receiver, range-bound failures (`x > L` or `length > L − x`) MAY be reported as distinct out-of-range errors rather than opaque message rejections.

The requested bytes are `[x, x + length)`. A zero-length range, including one at `x = L`, returns an empty result after the checks above without reading any subtree certificate or chunk body. For a nonempty range (`length > 0`), for each chunk `i` from `floor(x / C_SIZE)` through `floor((x + length − 1) / C_SIZE)`, compute the requested slice within chunk `i`:

```
start_i = max(x, i·C_SIZE) − i·C_SIZE
end_i   = min(x + length, i·C_SIZE + chunk_size(i)) − i·C_SIZE
```

Decrypting `ct_i[start_i..end_i]` under `chunk_body_key(i)` uses AES-256-CTR keystream bytes `[start_i..end_i)` (starting at block `floor(start_i / 16)` and discarding the leading `start_i mod 16` keystream bytes of that block, §3.1):

- **Chunk `0`:** Read `len_0` bytes at offset `h`, verify `SHA-512(Label("hash:chunks:first") ‖ ct_0) = H_0`, and decrypt `ct_0[start_0..end_0]` from the same buffer under `chunk_body_key(0)`.
- **Chunk `i ≥ 1`:** Let `j = i − 1`, `t_3 = ⌊j / 64⌋`, `t_2 = ⌊j / 4096⌋`, `t_1 = ⌊j / 262144⌋`. For `ℓ = 1, 2, 3` in order, if `root(ℓ, t_ℓ)` is not already verified and cached, seek to `cert_offset(ℓ, t_ℓ)` (§5.3), read `SUBTREE_CERT_SIZE` bytes, open `cert(ℓ, t_ℓ)` under `subtree_cert_key(ℓ, t_ℓ)` with AD `cm ‖ u8(ℓ) ‖ u32(t_ℓ)`, verify its WOTS+ signature and authentication path at `(ℓ − 1, ⌊t_ℓ / 64⌋, t_ℓ mod 64)` against `root(ℓ − 1, ⌊t_ℓ / 64⌋)` (where `root(0, 0) = ht_root`), and cache `root(ℓ, t_ℓ)`. Then seek to `chunk_hdr_offset(i)` (§5.3), read and open `chunk_hdr_i` (`chunk_meta_i ‖ salt_i ‖ wots_sig_i ‖ auth_path_i`) under `chunk_hdr_key(i)` with AD `cm ‖ u64(i)`, and require `len_i = chunk_size(i)`, `is_final_i = 1` if `i = n − 1` else `0`, and `p_i = P − M` if `i = n − 1` else `0`. Read `len_i` bytes at `chunk_hdr_offset(i) + CHUNK_HEADER_SIZE`, recompute `d_i` with `salt_i`, verify `(d_i, wots_sig_i, auth_path_i)` at `(3, t_3, j mod 64)` against `root(3, t_3)`, and decrypt `ct_i[start_i..end_i]` from the same buffer under `chunk_body_key(i)`.

A reader MAY cache verified subtree roots and verified chunk buffers. It MUST reverify any reloaded ciphertext against `H_0` or `d_i`.

On success, return the requested plaintext bytes together with the authenticated sender identity `vk_S`, matching recipient target `(vk_R, ek_R)`, and authenticated plaintext length `L`. Range success authenticates only the requested range (plus the header, accessed subtree certificates, and trailer when multi-chunk). It does not check unread chunks or padding and MUST NOT be reported as verification of the complete message.

### 6.3 Sign(sk, file, encoding)

The signer computes one detached signature under its `SLH-DSA-SHAKE-256s` secret key `sk` (requiring no ML-KEM key) and chooses either the **flat** encoding (the default) or the **indexed** encoding. Anyone with the file can add the index later. Anyone can remove it.

**File tree.** Draw a fresh 32-byte public `salt` (§7). Read the file once, accumulating short reads until each leaf is full or the file ends. Let `L` be the file length in bytes and `n = floor(L / S) + [L mod S ≠ 0]` (`ceil(L / S)` computed without `u64` overflow). Require `0 ≤ L ≤ 2^64 − 1`. The smaller `MAX_LENGTH` limit applies only to encrypted bodies.

For `0 ≤ i < n`, leaf `i` contains the `min(S, L − i·S)` bytes `X_i` starting at file offset `i·S`. Use the same salt throughout the tree. Distinct `Label("hash:detached:*")` prefixes separate versions and distinguish leaves, internal nodes, and the empty file.

```
FileLeaf(i, X)        = SHA-512(Label("hash:detached:leaf")  ‖ salt ‖ u64(i) ‖ u64(|X|) ‖ X)
FileNode(left, right) = SHA-512(Label("hash:detached:node")  ‖ salt ‖ left ‖ right)
EmptyFile             = SHA-512(Label("hash:detached:empty") ‖ salt)
```

Use the compact tree shape of [RFC9162, §2.1.1]. The root of an empty file is `EmptyFile`. A subtree with one leaf has root `FileLeaf(i, X_i)`, using its index in the whole file. For a subtree of `m > 1` leaves, let `k` be the largest power of two strictly less than `m`. Split the subtree into the first `k` leaves and the remaining `m − k`. Its root is `FileNode(left, right)` over the two subtree roots in that order.

To compute the root without knowing `L` in advance, push each leaf hash onto a stack. After each push, while the top two subtrees have equal leaf counts, replace them with their parent, using the older subtree as the left child. At EOF, combine the remaining subtrees from right to left. Flat signing needs only the pending hashes and a leaf buffer.

**Signature.** Let `vk = sk[64..128]`. Sign the same 104 bytes in both encodings with `SLH-DSA-SHAKE-256s` under context `Label("sig:detached")`. Prefix each encoding with a 1-byte type tag (`u8(0)` for flat, `u8(1)` for indexed) followed by `vk` so a verifier can determine the encoding and locate the signer identity in `O(1)`.

```
σ       = SLH-DSA-SHAKE-256s.Sign(sk, salt ‖ u64(L) ‖ root, ctx=Label("sig:detached"))
flat    = u8(0) ‖ vk ‖ salt ‖ σ
indexed = u8(1) ‖ vk ‖ salt ‖ σ ‖ u64(L) ‖ root ‖ outboard
```

**Index.** The index begins at byte `29,889` with the big-endian file length and the 64-byte root. The `outboard` begins at byte `29,961`. It contains only the internal nodes, in preorder [Bao]. For each internal node, write the `D` bytes `left ‖ right`, followed by the nodes of the left subtree and then those of the right subtree. The file supplies the leaves. There are `max(n − 1, 0)` internal nodes, so the outboard is empty for both empty and single-leaf files.

For example, with three leaf hashes `a`, `b`, and `c`, let `p = FileNode(a, b)`. The root is `FileNode(p, c)` and the outboard is `p ‖ c ‖ a ‖ b`.

To strip the index, replace the leading `u8(1)` with `u8(0)` and keep bytes `[1..29889)` (`u8(0) ‖ vk ‖ salt ‖ σ`). To rebuild it, replace the leading `u8(0)` with `u8(1)`, use the `salt` from bytes `[65..97)`, recompute the tree from the file, and append `u64(L) ‖ root ‖ outboard`, preserving `vk` and `σ` unchanged. A signer or index builder reading a pipe can stage the child hash pairs until the final tree shape is known, then emit them in preorder.

### 6.4 Verify(acceptable signer identities, file, signature)

Require a nonempty ordered list of 64-byte acceptable signer identities `vk` (extracted from validated public key sets §4.2 or pinned directly) and one signature. Validity windows on any ML-KEM keys in a public key set do not affect signature verification. The caller supplies a separate boundary for the file and the signature, given by an explicit length (`file_len`, `sig_len`) or EOF; implementations MUST NOT read past an explicit boundary and MUST reject premature EOF before it.

**Signer lookup and encoding.** Index the acceptable signer identities `vk` in a set. If an explicit `sig_len` is supplied, reject immediately if `sig_len < 29,889` or `29,889 < sig_len < 29,961`. Read the 1-byte encoding tag (`0` = **flat**, `1` = **indexed**; reject any other value), then the 64-byte `vk_S`, 32-byte `salt`, and 29,792-byte `σ`. Require `vk_S` to appear in the acceptable signer identities. A verifier MUST NOT fall back to flat verification on an indexed tag (`1`).

```
SLH-DSA-SHAKE-256s.Verify(vk_S, salt ‖ u64(L) ‖ root, σ, ctx=Label("sig:detached"))
```

**Flat (tag `0`).** Require the signature to end at exact byte `29,889` (and `sig_len = 29,889` if an explicit `sig_len` was supplied, rejecting any trailing byte). Read the entire file once (without crossing an explicit `file_len`), counting bytes `L` and computing `root` as in §6.3 with `salt`. If an explicit `file_len` was supplied, require `L = file_len`. Verify the signature above using the resulting `L` and `root`. Until complete verification succeeds, the verifier MUST NOT release `L`, the signer identity, or any file bytes as authenticated.

**Indexed (tag `1`).** If an explicit `sig_len` was supplied, require `sig_len ≥ 29,961`. Read `u64(L)` and `root` from bytes `[29889..29961)` and verify the signature above. For `L = 0`, also require `root = EmptyFile`. If the caller supplied explicit `file_len` or `sig_len` boundaries, require `file_len = L` and `sig_len = 29961 + D·max(n − 1, 0)` before releasing any metadata or bytes. Until these checks succeed, the verifier MUST NOT release `L`, the signer identity, or any file bytes. The signed length determines the entire tree shape. For a nonempty file, traverse the tree in preorder starting with the signed root as the expected hash.

- **Internal node.** Read exactly `D` bytes from the outboard. Split them into `left` and `right` and require `FileNode(left, right)` to equal the expected hash before using either child. Visit the two subtrees in order with their respective expected hashes.
- **Leaf.** Read exactly `min(S, L − i·S)` bytes from the file into `X_i`. Require `FileLeaf(i, X_i)` to equal the expected hash. Release bytes only from the verified buffer.

Complete verification of an indexed signature requires every node and leaf to verify, exactly `L` file bytes, and exactly `29961 + D·max(n − 1, 0)` signature bytes. For `L = 0`, require an empty file and exactly `29,961` signature bytes. A sequential reader MUST finish these checks before reporting successful EOF, including for an empty file. A later failure does not invalidate an earlier authenticated release.

On complete success, return the authenticated signer identity `vk_S` (along with the file length and verified bytes).

#### 6.4.1 Authenticated range reads

Require seekable inputs and an indexed signature (encoding tag `1`); all seeks and offsets are relative to each input's starting stream position `start_pos`, requiring `eof_pos ≥ start_pos` for each stream. On unframed seekable inputs, `file_len` and `sig_len` are `eof_pos − start_pos`; on framed seekable inputs, require `eof_pos − start_pos ≥ file_len` (including when `file_len = 0`) and `eof_pos − start_pos ≥ sig_len` (without overflowing `start_pos + explicit_len`). Check that the leading tag is `1`, `vk_S` appears in the acceptable signer identities, verify the signature over `salt ‖ u64(L) ‖ root` as in §6.4 (including the `EmptyFile` check when `L = 0`), compute `n = floor(L / S) + [L mod S ≠ 0]` without overflow, and require `file_len = L` and `sig_len = 29961 + D·max(n − 1, 0)`. Until these checks (and the range-bound checks of §6.2.2) succeed, do not release metadata or accept an empty range. An empty range succeeds after these checks without traversal.

For each leaf intersecting the range, start at the signed root with outboard offset zero. At an internal node at offset `a`, verify the pair as in §6.4 and split the leaves as in §6.3. The left subtree starts at `a + D` and the right at `a + k·D`, since the left subtree contains `k − 1` internal nodes. Follow the child containing the requested leaf. A single leaf consumes no outboard bytes.

Read the entire leaf (`min(S, L − i·S)` bytes) at file offset `i·S`, verify `FileLeaf(i, X_i)` against the expected hash, and release the requested bytes from that same buffer. Reverify any reloaded data against the original signed root. On success, return the requested file bytes together with the authenticated signer identity `vk_S` and authenticated file length `L`. Range success authenticates only the requested range and its path and MUST NOT be reported as verification of the complete file or index.

## 7. Randomness

Use the operating system's random bit generator (RBG) for `SLH-DSA` key generation, every `kem_seed`, Argon2id salt, detached signature salt, master secret `Z`, ephemeral hypertree `tree_seed`, every per-chunk `salt_i` (drawn after reading `pt_i`), recipient placement, ML-KEM encapsulation, Kemeleon encoding, dummy entries (directly or via a fresh ephemeral CSPRNG seed, §5.2), and `SLH-DSA` hedged `addrnd`. Draw fresh randomness for each use. All uniform draws over non-power-of-two ranges (recipient placement and Kemeleon encoding) MUST use unbiased rejection sampling rather than naive modulo reduction. Each detached signing operation MUST draw its salt independently of `addrnd`. Adding or removing an index uses no randomness. Kemeleon encoding randomness MUST remain secret [Kemeleon, §6.2]. An RBG failure or short read MUST fail the operation.

The sender derives trailing padding deterministically from `k` (§5.3).

A sender MUST NOT reuse `Z`, `tree_seed`, ephemeral dummy-entry seeds, encapsulation state, or manifest/subtree/chunk encryption state, including after interrupted writes, retries, or VM snapshot rollbacks/clones. Reusing `Z` or any subkey breaks AES-GCM integrity and AES-CTR confidentiality (since every GCM seal uses `u96(0)` and every CTR stream starts at `u128(0)`), and reusing `tree_seed` with a different message or chunk breaks one-time WOTS+ unforgeability. Discard `tree_seed` and any ephemeral dummy-entry seed immediately upon completion or failure. Each CTR keystream position and each WOTS+ leaf is strictly single-use (§5.3).

## 8. Versioning

This specification defines version 1 (v1) of the encrypted message and detached signature formats. The sender and receiver select the protocol suite out of band. Neither encrypted frames nor detached signatures carry an in-band version byte (the detached signature's leading byte selects flat vs. indexed encoding only). Version-specific `Label` values (§3.1) distinguish all `kdf:`, `hash:`, and `sig:` domains across encrypted messages and detached signatures. Incompatible formats MUST use distinct version prefixes. Dual-version deployments sharing keys MUST NOT silently accept downgraded protocol versions when deprecating a version for security reasons.

Secret-keyring derivation, `pkh_kem(ek)`, and `.pub` signing use version-independent `K` labels (§3.1). All `K` and `Label` prefixes are pairwise prefix-free. Both the public key set format (§4.2) and the encrypted secret keyring format (§4.3) are versioned independently via their format version bytes, which MUST be incremented whenever their formats or underlying key-generation algorithms change.

## 9. References

### Standards

- **[FIPS180-4]** NIST. *Secure Hash Standard (SHS)*. FIPS 180-4, August 2015. https://doi.org/10.6028/NIST.FIPS.180-4
- **[FIPS197]** NIST. *Advanced Encryption Standard (AES)*. FIPS 197, November 2001, updated May 2023. https://doi.org/10.6028/NIST.FIPS.197-upd1
- **[FIPS203]** NIST. *Module-Lattice-Based Key-Encapsulation Mechanism Standard*. FIPS 203, August 2024. https://doi.org/10.6028/NIST.FIPS.203
- **[FIPS205]** NIST. *Stateless Hash-Based Digital Signature Standard*. FIPS 205, August 2024. https://doi.org/10.6028/NIST.FIPS.205
- **[SP800-38A]** M. Dworkin. *Recommendation for Block Cipher Modes of Operation: Methods and Techniques*. NIST SP 800-38A, December 2001. https://doi.org/10.6028/NIST.SP.800-38A
- **[SP800-38D]** M. Dworkin. *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*. NIST SP 800-38D, November 2007. https://doi.org/10.6028/NIST.SP.800-38D
- **[RFC2104]** H. Krawczyk, M. Bellare, R. Canetti. *HMAC: Keyed-Hashing for Message Authentication*. RFC 2104, February 1997. https://www.rfc-editor.org/rfc/rfc2104
- **[RFC2119]** S. Bradner. *Key words for use in RFCs to Indicate Requirement Levels*. BCP 14, RFC 2119, March 1997. https://www.rfc-editor.org/rfc/rfc2119
- **[RFC4648]** S. Josefsson. *The Base16, Base32, and Base64 Data Encodings*. RFC 4648, October 2006. https://www.rfc-editor.org/rfc/rfc4648
- **[RFC5869]** H. Krawczyk, P. Eronen. *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*. RFC 5869, May 2010. https://www.rfc-editor.org/rfc/rfc5869
- **[RFC8174]** B. Leiba. *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*. BCP 14, RFC 8174, May 2017. https://www.rfc-editor.org/rfc/rfc8174
- **[RFC8391]** A. Huelsing, D. Butin, S. Gazdag, J. Rijneveld, and A. Mohaisen. *XMSS: eXtended Merkle Signature Scheme*. RFC 8391, May 2018. https://www.rfc-editor.org/rfc/rfc8391
- **[RFC9106]** A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson. *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*. RFC 9106, September 2021. https://www.rfc-editor.org/rfc/rfc9106
- **[RFC9162]** B. Laurie, E. Messeri, and R. Stradling. *Certificate Transparency Version 2.0*. RFC 9162, December 2021, §2.1.1. https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.1
- **[CNSA2]** NSA. *Announcing the Commercial National Security Algorithm Suite 2.0*. Cybersecurity Advisory PP-22-1338, Ver. 1.0, September 2022. https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF
- **[PQCFAQ]** NIST. *Post-Quantum Cryptography FAQs*, seed formats for FIPS 203 and FIPS 205. https://csrc.nist.gov/projects/post-quantum-cryptography/faqs

### Papers, reports, and related specifications

- **[Kemeleon]** F. Günther, D. Stebila, and S. Veitch. [Kemeleon Encodings](https://www.ietf.org/archive/id/draft-irtf-cfrg-kemeleon-02.html). Internet-Draft, draft-irtf-cfrg-kemeleon-02, July 2026. This specification pins that revision.
- **[GSV24]** F. Günther, D. Stebila, and S. Veitch. *Obfuscated Key Exchange*. CCS 2024, [full version of 28 April 2026](https://opencryptology.org/2024/1086/versions/20260428T172000Z.pdf).
- **[Xag22]** K. Xagawa. *Anonymity of NIST PQC Round 3 KEMs*. EUROCRYPT 2022, [full version of 14 January 2024](https://opencryptology.org/2021/1323/versions/20240114T061328Z.pdf).
- **[AAB+24]** J. B. Almeida et al. *Formally Verifying Kyber, Episode V: Machine-Checked IND-CCA Security and Correctness of ML-KEM in EasyCrypt*. Cryptology ePrint Archive, 2024/843. https://eprint.iacr.org/2024/843
- **[Ste26]** D. Stehlé. *ML-KEM's Failure Probability is Tiny, Provably*. Cryptology ePrint Archive, 2026/3104. https://eprint.iacr.org/2026/3104
- **[BHK+19]** D. J. Bernstein, A. Hülsing, S. Kölbl, R. Niederhagen, J. Rijneveld, and P. Schwabe. *The SPHINCS+ Signature Framework*. CCS 2019. https://eprint.iacr.org/2019/1086
- **[PURBs]** K. Nikitin et al. [Reducing Metadata Leakage from Encrypted Files and Communication with PURBs](https://petsymposium.org/popets/2019/popets-2019-0056.pdf). PoPETs 2019, §4.4.
- **[Bao]** J. O'Connor. [Bao specification](https://github.com/oconnor663/bao/blob/master/docs/spec.md). Preorder traversal, outboard encoding, and verified streaming. Section 6.3 defines the detached tree shape, wire format, and hash functions for Actual Trash.
- **[AHU19]** A. Ambainis, M. Hamburg, and D. Unruh. [Quantum Security Proofs Using Semi-classical Oracles](https://www.shiftleft.org/papers/semiclassical/semiclassical.pdf). CRYPTO 2019.
- **[HI21]** A. Hosoyamada and T. Iwata. *On Tight Quantum Security of HMAC and NMAC in the Quantum Random Oracle Model*. Cryptology ePrint Archive, 2021/774, [full version of 14 January 2024](https://opencryptology.org/2021/774/versions/20240114T061328Z.pdf).
- **[BCFG25]** M. Backendal, S. Clermont, M. Fischlin, and F. Günther. [Key Derivation Functions Without a Grain of Salt](https://eprint.iacr.org/2025/657.pdf#page=45). EUROCRYPT 2025, full version, Appendix E.3.
- **[MV04]** D. A. McGrew and J. Viega. [The Security and Performance of the Galois/Counter Mode (GCM) of Operation](https://eprint.iacr.org/2004/193.pdf). Cryptology ePrint Archive, 2004/193, full version.

## Appendix A. Test vectors

The [reference vectors](vectors/README.md) cover key generation (§4.1), public key set encoding and signature validation (§4.2), encrypted secret keyring envelopes (§4.3), both encodings of detached signatures (§§6.3–6.4), stream subkeys (`dem.txt`), WOTS+/hypertree proofs, encrypted messages (§§5–6.2), recipient-discovery benchmark fixtures (`discovery.bin`), and context-separation rejections (`reject.txt`).

For detached signatures, record `sk`, `salt`, `SLH-DSA` `addrnd`, file length, leaf hashes, root, and both encodings. Include empty files, partial and full leaves, and trees with three and five leaves. Check that stripping and rebuilding the index reproduces the exact bytes. Test invalid indexes, wrong file lengths, ranges crossing a subtree boundary, and failure after a verified prefix.

To generate additional independent test vectors for encrypted messages, record enough information to reproduce each message:

- Record the sender `sk_S`, recipient targets `(vk_R, ek_R)` and positions, `Z`, `tree_seed` and each `salt_i` (when multi-chunk), encapsulation inputs, Kemeleon encoding randomness, dummy entry contents, `SLH-DSA` `addrnd` for `σ_0`, `P`, `L`, and `s`.
- Compare intermediate keys, `H_R`, `H_0`, `ht_root`, `trailer_pk`, subtree roots, boundary certificates, chunk offsets, chunk headers, ciphertext, padding, trailer, manifest, and complete message.
- Include empty files, partial and full single-chunk files (`L = C_SIZE`), multi-chunk boundaries (`L = C_SIZE + 1`, and a 64-chunk layer-3 subtree boundary at `L = 65·C_SIZE + 1`), identity-misbinding rejections (`ek_R` paired with wrong `vk_R`), corrupted subtree certificates, chunk headers, padding, or trailers, and truncation before and after the last plaintext byte.

These layout examples use byte lengths. At `L = C_SIZE` (16 MiB), the file fits in a single chunk with no subtree certificates, no chunk header, and no trailer; adding one plaintext byte transitions to multi-chunk mode, introducing three boundary certificates (`3 × 2,384 = 7,152` bytes), one chunk header (`2,397` bytes), and the trailer (`2,176` bytes). Crossing chunk `65` (`j = 64`, `L = 65·C_SIZE + 1`) adds one new layer-3 subtree certificate (`2,384` bytes).

| Padded recipient count s | Plaintext L | Header h | Chunks n | Subtree certs | Body B | Trailer T | Total P | Padding p |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 32247 | 0 | 0 | 0 | 0 | 32247 | 0 |
| 1 | 0 | 32247 | 0 | 0 | 0 | 0 | 32768 | 521 |
| 1 | 1 | 32247 | 1 | 0 | 1 | 0 | 32248 | 0 |
| 1 | 16777216 | 32247 | 1 | 0 | 16777216 | 0 | 16809463 | 0 |
| 1 | 16777217 | 32247 | 2 | 3 | 16786766 | 2176 | 16821189 | 0 |
| 4 | 1090519040 | 38559 | 65 | 3 | 1090679600 | 2176 | 1090720336 | 1 |
| 4 | 1090519041 | 38559 | 66 | 4 | 1090684382 | 2176 | 1090725117 | 0 |
| 65535 | 281474976710656 | 137915783 | 16777216 | 266304 | 281515826563747 | 2176 | 562949953421312 | 281433988939606 |

## Appendix B. Supporting security arguments

Appendices C–H use four supporting results. Section B.1 covers binding. Sections B.2 and B.3 explain how the analysis moves from ML-KEM ciphertexts to uniform wire bytes. Section B.4 gives the statistical losses for Kemeleon and AES. A formal proof of the protocol is outside the scope of this document.

### B.1 Commitment and signed opening binding

- **Binding with adversarial keys.** With a fixed extract salt, HKDF's first full output block binds the input secret and `info` under collision resistance of the underlying hash [BCFG25, Appendix E.3]. Each of `cm`, `rcm_i`, and `kcm` (§4.3) retains that entire 64-byte block [RFC5869, §2.3]. Since `info` includes raw `vk_S` for `cm`, `cm ‖ vk_R ‖ pkh_kem(ek_R)` for `rcm_i`, and `header` for `kcm`, SHA-512 collision resistance against the §2.2 adversary binds `cm` to `(Z, vk_S)`, `rcm_i` to `(ss_i, cm, vk_R, ek_R)`, and `kcm` to `(ikm, header)`, even for adversarially chosen inputs. Recipient and secret-keyring binding therefore require no GCM key commitment.
- **Signed opening without signature message-boundness.** `metadata_0` directly carries `H_R = SHA-512(Label("hash:recipients") ‖ R)` alongside `vk_S`, `s`, `|ct_0|`, `is_final`, `p_if_final`, `H_0`, `ht_root`, and `trailer_pk` (§5.4). Keeping the original sealed `manifest` (under fixed `a` and `cm`) therefore fixes `metadata_0` and `σ_0` by deterministic GCM opening, and `H_R` directly fixes the exact bytes of `R` under SHA-512 collision resistance—even when `sk_S` is disclosed—without relying on message-boundness of `SLH-DSA`'s `H_msg` compression. Conversely, for fixed `cm ‖ metadata_0` and `σ_0`, sealing `metadata_0 ‖ σ_0` under `(a, u96(0), cm)` reproduces the exact signed opening `msg[0..h]` (§C.2).
- **Ephemeral WOTS+ and hypertree binding.** For a fixed `cm` and fresh 32-byte `tree_seed`, each WOTS+ leaf `(layer, tree, leaf)` signs at most one 32-byte digest (`root(ℓ, t_ℓ)`, `d_i`, or `d_end`). Under PRF security of `PRF_sk`, tweakable one-wayness/undetectability and decisional second-preimage resistance of `F` (`SM-UD` and `SM-DSPR`), and tweakable second-preimage resistance (`SM-TCR`) of `F`, `T_pk`, and `H_node` [BHK+19] (all satisfied when `SHA-512_256t` is modeled as a QRO, with QRO programming of `cm = HKDF(Z, ...)` in insider authenticity where `Z` is disclosed), WOTS+ and the 4-layer hypertree are strongly unforgeable (SUF-CMA): given the one legitimate signature on `M`, forging a signature on `M′ ≠ M` requires either inverting a hidden chain step in `F` or finding a second preimage in `F`, `T_pk`, or `H_node`, and forging a distinct `(wots_sig′, auth_path′) ≠ (wots_sig, auth_path)` on the same `M` requires finding a second preimage in `F`, `T_pk`, or `H_node` under the fixed `cm[0..32]` and address.

### B.2 ML-KEM strong pseudorandomness

**Claim used in §C.4.** Strong pseudorandomness under chosen-ciphertext attack (SPR-CCA) allows the reduction to replace a fresh ML-KEM-1024 pair `(ct, ss)` with `(S_compr(), U)` for an independent uniform 32-byte `U` [GSV24, Definition 2.11]. The adversary sees the honest raw `ek` and has adaptive classical decapsulation access on every ciphertext except the challenge.

The key-independent simulator `S_compr` compresses five independent uniform polynomials over `ℤ_q` at widths `(11, 11, 11, 11, 5)` and serializes them as in [FIPS203, Algorithm 14] [GSV24, Lemma 2.15].

**Transform and model.** Model `G`, `J`, matrix expansion, and noise expansion as independent quantum random oracles (QROM) [FIPS203, §4.1] [Ste26, §2.2]. Input lengths separate key generation from encapsulation in `G` and distinguish `J` from the SHAKE256 noise expansion shared by key generation and encryption.

For fixed `ek`, the halves of `G(m ‖ H(ek))` independently supply the shared secret and deterministic encryption coins for a uniform 32-byte `m`. This realizes Xagawa's T followed by SXY, with re-encryption checking and implicit rejection via `J(z ‖ ct)` on the fixed space of 1568-byte ciphertexts [FIPS203, Algorithms 17–18] [Xag22, Figure 5].

**Ciphertext indistinguishability.** Adapt the randomized K-PKE hybrids of [AAB+24, §4.2] to rank four, assuming quantum hardness of decisional Module-LWE for the seeded matrix and its transpose augmented by one row, and quantum pseudorandomness of the seed and noise expansions.

The first hybrid makes the public polynomial vector uniform. The second adds the encoded message to uniform polynomials, so compression gives exactly `S_compr`. Since `S_compr` ignores `ek`, reverse the first hybrid to restore the honest public key. Count the public-key comparison twice and the ciphertext comparison once.

The same IND-CPA argument implies OW-CPA for uniform `m`, so [Xag22, Theorem D.1] carries ciphertext indistinguishability through T.

**Statistical disjointness.** Fix `ek` and the coins oracle. At most `2^256` ciphertexts can pass re-encryption. Each possible first compressed polynomial has at most `2^256` preimages since each 11-bit coefficient has at most two [FIPS203, Eq. 4.7]. For `S_compr` each preimage has probability `1/q^256`, so the probability of hitting the encryption image is at most `(4/q)^256`. Together with ciphertext indistinguishability this gives strong disjoint simulatability [Xag22, Definitions 2.5–2.6].

**Correctness and reduction losses.** For the average over keys of the maximum K-PKE failure probability over messages with fresh coins, [Ste26, §2.2 and Theorem 2] gives `2^-173.96` under independent sampling. Counting coincident key generation and encryption noise seeds as failures gives `δ_PKE ≤ 2^-173.96 + 2^-256`.

With these premises, [Xag22, Theorem 4.1] gives SPR-CCA. Apply the bounds of [Xag22, Theorems D.1 and 4.1] at each comparison, including the one-wayness, implicit rejection, and correctness losses. Count a query returning both halves of `G(m ‖ H(ek))` against both oracle budgets.

### B.3 Kemeleon ciphertext uniformity

**Recovering the coefficients.** For a uniform coefficient before compression in `S_compr` (§B.2), the probability of a compressed value with `h` preimages is `h/q`. Step 2 of §5.2 chooses each preimage in `[0, q)` with probability `1/h`. At 11 bits each compressed value has 1 or 2 preimages; at 5 bits, zero has 105 preimages and every other value has 104 [FIPS203, Eqs. 4.7–4.8]. Each recovered coefficient therefore has probability `1/q`. Independent sampling in §5.2 recovers five independent uniform vectors.

**Encoding each vector.** Let `U = q^256`, `V = 2^3136`, and `b = V mod U`. A uniform vector gives a uniform residue `x` modulo `U`. Section 5.2 chooses uniformly among its representatives in `[0, V)`. The first `b` residues have `floor(V/U) + 1` representatives and the rest have `floor(V/U)`.

Within each residue class the conditional distribution agrees with uniform bytes. Summing the excess probability over the `U − b` smaller classes gives exact statistical distance `δ = b·(U − b)/(U·V) ≈ 2^-143.571`. Fixed-width little-endian serialization preserves this distance.

### B.4 Concrete pseudorandomness bounds

**Kemeleon.** The encoding term (§B.3) is at most `5δ` per real recipient entry (approximately `2^-141.249`) and `5·E[r]·δ ≤ 5·MAX_RECIPIENTS·δ` per side for an adaptively chosen set of `r` recipient targets. Because §C.4 restores ordinary decapsulation under `S_compr` before switching all `r` selected encodings to uniform bytes in one step—and the pre-sample transcript is independent of those encodings—this term does not scale with the total number of eligible confidentiality keys `N`, and the single combined-event `Bad` coupling (§C.4) adds no extra factor of two. The exact maximum real recipient counts clearing 128-bit concrete statistical bounds (`≤ 2^-128`) are `r ≤ 9736` in one-sided games (`5·9736·δ ≈ 2^-128.000`) and `r ≤ 4868` in two-sided games or across two disjoint `r`-recipient sets in Appendix D (`10·4868·δ ≈ 2^-128.000`). At `MAX_RECIPIENTS = 65535`, the Kemeleon encoding bound is `≤ 2^-125.249` one-sided and `≤ 2^-124.249` two-sided (or across two disjoint 65,535-recipient sets).

**AES switching.** Let `b_j` count the AES blocks used under each `chunk_body_key` and `padding_key` segment. Each `b_j ≤ 2^20`, and the total across all payload and padding segments is at most `2^45` because `P ≤ 2^49` and the header exceeds the partial-block rounding allowances, contributing at most `2^45·(2^20 − 1)/2^129 = 2^-64 − 2^-84`. For GCM seals under independent keys:
- Each 64-byte recipient wrap uses 6 AES blocks (`6·5/2^129 ≈ 2^-124.09`, summing to `E[r]·30/2^129 ≤ 65535·30/2^129 ≈ 2^-108.09` per side without scaling with `N`).
- The 30,063-byte manifest uses 1,881 AES blocks (`1881·1880/2^129 ≈ 2^-107.25` per seal).
- Each sealed chunk header (`i ≥ 1`, at most `2^24 − 1` chunks) uses 151 AES blocks under `chunk_hdr_key(i)`, each sealed subtree certificate (at most `266,304` certificates) uses 150 AES blocks under `subtree_cert_key(ℓ, t_ℓ)`, and the trailer uses 137 AES blocks under `trailer_key`, contributing at most `((2^24 − 1)·151·150 + 266304·150·149 + 137·136)/2^129 < 2^-90.5`.

Because the `2^-84` margin absorbs all GCM switching terms, the combined permutation-to-function switching term per frame remains strictly below `2^-64`. (In the computational AES reduction, a `2^49`-byte frame uses up to `~2^26` independent AES-256 keys across payload, padding, chunk headers, and subtree certificates, incurring a `~2^26 · Adv_AES` multi-key factor.)

These terms accumulate across frames and across both sides of a two-sided comparison. Common-`s` recipient privacy (Appendix D) avoids bulk AES-CTR and manifest switching, incurring up to `131070·30/2^129 ≈ 2^-107.09` in recipient-wrap GCM switching across two disjoint 65,535-recipient sets. Sender anonymity (Appendix E) avoids bulk AES-CTR, chunk-header, subtree-certificate, and trailer switching for **both** single-chunk and multi-chunk messages (since the ephemeral hypertree is independent of the sender identity), incurring per side only manifest switching (`~2^-107.25`), wrap switching (`≤ 2^-108.09` at 65,535 recipients), and the manifest GHASH integrity term (`1880·Q/2^128` in `RF_{a*}`). Full-frame switching at `2^49` bytes remains `< 2^-64` per frame (`< 2^-63` across two-sided full-frame comparisons).

## Appendix C. Confidentiality

### C.1 Common setting

The definitions in Appendices C–H give the adversary the most permissive application access described in §2.2. The receiver restriction in §C.2 applies only to privacy comparisons.

**Sender operations.** The adversary can request fresh encryptions, detached signatures, and public-key-set signatures (§4.2) on chosen inputs under honestly generated keys. For encryption it can specify any valid padded recipient count `s` and total length `P` (§5.1). It sees the finished frame. Intermediate streaming writes before completion are outside the experiment.

**Receiver operations.** The adversary can request decryption, authentication, and range reads on complete frames of its choice. It chooses both ordered key lists and sees each operation's released metadata, plaintext, and completion or rejection status.

**Receiver pairs.** For each position in the receiver list, the adversary either pairs an identity `vk_R` with an honest confidentiality key whose `kem_seed` the experiment holds, or supplies a `kem_seed` of its own. Selecting an honest confidentiality key gives access to that decapsulation operation only. Recipient targets `(vk_R, ek_R)` for encryption and acceptable sender identities `vk_S` for verification may use any well-formed keys (§4.2).

**Request bound.** Let `Q` be a fixed positive integer bounding the total number of receiver requests over the entire interaction.

**Disclosure.** The adversary receives all public keys and retains its own key material (§2.1). The disclosures below concern honest identity secret keys `sk` and KEM seeds `(d, z)` generated independently under §4.1. Because they are independent, disclosing an identity signing key never reveals any KEM seed or `dk`, and disclosing a KEM seed never reveals any identity signing key or other KEM seed.

### C.2 Privacy comparisons

For each privacy target in Appendices C–F, the adversary chooses two valid alternatives with the same transmitted length `P`. It receives a fresh sample from one of them, chosen with equal probability. It can make requests before and after receiving the sample. The target is that it can do no better than guess which alternative was chosen, apart from a negligible advantage.

**Signed opening.** As defined in §5, the opening is the header `msg[0..h]` for every message, whether empty, single-chunk, or multi-chunk. Body ciphertext, subtree certificates, chunk headers, padding, and the trailer are outside the opening.

**Exclusion length.** Before sampling either alternative, set `t` to the shorter of the two signed opening lengths. For ciphertext pseudorandomness (Appendix F), use the opening length of the candidate encryption. In both cases the same `t` applies whichever alternative the experiment samples.

**Receiver access.** Exclude a request if its frame starts with the first `t` bytes of the sample, even if later bytes change or are missing. This applies to every key list and receiver operation, including empty ranges. An excluded request yields only the usual opaque rejection. Process a frame normally if it ends before `t` bytes or differs within those bytes.

This restriction applies only to privacy comparisons. Implementations follow §6.2 without the exclusion.

### C.3 Outsider and insider confidentiality

Fix an honest sender identity `vk_S` generated under §4.1. After seeing the public keys and making any initial requests (§C.1), the adversary chooses a nonempty set of protected recipient targets `(vk_R, ek_R)` (with distinct protected confidentiality keys `ek_R`). This choice fixes the recipient targets for both alternatives and determines the disclosures.

- **Outsider confidentiality.** The adversary receives no honest identity signing key or KEM seed.
- **Insider confidentiality.** The adversary receives every honest identity signing key (including the sender's and targeted recipients') and every non-targeted KEM seed. Only the KEM seeds and decapsulation keys `dk_R` of the protected recipient targets remain secret.

After these disclosures, the adversary chooses two plaintexts, a padded recipient count for each, and a common transmitted length `P`. The alternatives may differ in content, plaintext length, and padded recipient count as long as both layouts are valid (§5.1). The sample is an encryption of one alternative.

### C.4 Confidentiality argument sketches

#### Insider confidentiality

The insider knows every identity signing key, including the sender's. We cannot rely on signature unforgeability. Consider each candidate plaintext separately. The aim is to reach the same distribution for both, while preserving the adversary's view of receiver operations. All assumptions below concern the adversary in §2.2.

Because identity keys and KEM keys are generated independently (§4.1), the argument uses three direct replacements: hide the recipient entries, hide the message keys and manifest, then hide the body (chunks, subtree certificates, chunk headers, padding, and trailer).

**Accidental repetitions.** Throughout Appendices C–F, fresh draws are independent and may repeat. Each comparison specifies which computations share a replacement. Other honest encryptions proceed normally before and after the sample. Count the entire simulation, including local AES evaluations and public oracle queries, in each reduction's resource bounds.

#### HKDF comparisons

**Model.** Model the SHA-512 compression function `f(state, block)` as a public quantum random oracle from a 512-bit state and a 1024-bit block to a 512-bit state. All SHA-512 computations in the experiment share this oracle and retain the standard initial value `IV`, iteration, and padding [FIPS180-4]. Count all direct queries to `f` by the distinguisher and its simulation as `q_f` in each comparison.

**Extract.** Each comparison starts with a hidden uniform `w`-bit input `X` used only through this derivation, with `w = 256` for `ss_i` and `k`, and `w = 512` for `Z`. The empty salt gives an all-zero padded HMAC key [RFC5869, §2.2] [RFC2104, §2]. Let `I = f(IV, ipad)` and `O = f(IV, opad)`. Write `P_b(x)` for the single final block containing a `b`-bit suffix `x` and SHA-512 padding after one full prefix block. Then

```
Y   = f(I, P_w(X))
PRK = f(O, P_512(Y))
```

The final blocks encode total lengths of `1280` bits (`0x0500`, when `w = 256`) and `1536` bits (`0x0600`, for `Y` and when `w = 512`), whereas `ipad` and `opad` end in `0x3636` and `0x5c5c`. Thus the prefix inputs are always distinct from the final inputs. When `w = 256`, the two final blocks have distinct length suffixes; when `w = 512`, the two final inputs are distinct whenever `I ≠ O` (which fails with probability `2^-512`).

Sample `X`, two uniform 512-bit strings `Y` and `PRK`, and `f` independently. Only the Extract reduction receives `PRK` to compute Expand using `f`. It keeps `PRK` hidden from the protocol adversary.

Compare this with the same experiment after programming the two displayed inputs to return `Y` and `PRK`, respectively (conditioned on `I ≠ O` when `w = 512`). This gives real Extract. In the unprogrammed experiment the view is independent of `X` and `Y`. When `w = 256`, [AHU19, Theorem 3] bounds the change in acceptance probability by `2q_f·2^-128`; when `w = 512`, accounting for `I = O` bounds the change by `2q_f·2^-256 + 2^-512`. Both counts include compression calls made while computing Expand from `PRK`.

**Expand.** The Expand reduction has oracle access to HMAC-SHA-512 under a hidden `PRK` that is now uniform and independent of `f`. By [HI21, Proposition 6], replace that oracle by a random function independent of `f`. The longest HMAC message is the second recipient block, with 64 bytes of previous output, 221 bytes of `info` (`Label("kdf:recipient") ‖ cm ‖ vk_R ‖ pkh_kem(ek_R)`), and one counter byte (286 bytes total, fitting in three padded blocks after the key prefix). For this bounded length and `q_HMAC` calls to the keyed oracle, the advantage is at most `O(((q_f + q_HMAC)^(3/2) + q_f + q_HMAC)·2^-256)`.

**Composition.** Replace Extract once per independent draw of a secret and use one Expand random function for all derivations from that draw. The final counter byte separates blocks [RFC5869, §2.3], and fixed widths plus pairwise prefix-free labels separate all `info` strings:

- **Recipient keys (§5.2).** Under a uniform 32-byte `ss_i`, replace `rcm_i ‖ w_i` across all `(cm, vk_R, ek_R)` inputs by an independent random function of `Label("kdf:recipient") ‖ cm ‖ vk_R ‖ pkh_kem(ek_R)`.
- **Message keys (§5.2).** Under a uniform 64-byte `Z`, jointly replace `cm` (under `Label("kdf:commitment") ‖ vk_S`) and `k ‖ a` (under `Label("kdf:message")`) by independent uniform outputs.
- **Subtree, chunk, padding, and trailer keys (§5.3).** Under a uniform `k`, jointly replace all `subtree_cert_key(ℓ, t_ℓ)`, `chunk_hdr_key(i) ‖ chunk_body_key(i)`, `padding_key(b)`, and `trailer_key` outputs by independent uniform 32-byte keys.

#### GCM under an independent key

**AES comparison.** Assume AES-256 is a pseudorandom permutation against the §2.2 adversary with classical queries to the challenge oracle. Each wrap (6 blocks), subtree certificate (150 blocks), chunk header (151 blocks), trailer (137 blocks), manifest (1,881 blocks), or CTR segment (at most `2^20` blocks) uses its own independent key.

**Ciphertext and tag.** Switch the permutation to a random function, charging the switching cost (§B.4). With the 96-bit zero nonce, the GHASH key, tag mask, and payload masks use distinct AES inputs starting at counters 0, 1, and 2 [SP800-38D, Algorithms 4–5], making ciphertext and tag independent uniform bytes.

**Integrity.** In the random function comparison, apply the forgery bound for almost XOR universal hashing to GHASH after one seal at the same nonce [MV04, Lemmas 2 and 5]. Because every recorded manifest uses the same 64-byte associated data `cm*` and fixed 30,063-byte ciphertext length (1,879 padded blocks), the 4 associated-data blocks and length block cancel in the GHASH difference polynomial, giving forgery probability at most `1880·2^-128` per recorded manifest (or `1884·2^-128` without cancellation). Switching once and taking a union bound over all `≤ Q` recorded manifests gives `Adv_AES + 1881·1880/2^129 + 1880·Q/2^128`.

#### Key hiding and receiver simulation

Write `cm*`, `k*`, and `a*` for the sample's public commitment, stream key, and manifest key. Define the causal receiver simulator `G_1` relative to the real receiver (`G_0`, §C.2) as follows:
- **Pre-sample:** Run §6.2 normally on every receiver request and record its 64-byte commitment.
- **At sample time:** Once `vk_S*` is fixed and `cm*` is derived, if `cm*` matches any recorded pre-sample commitment (event `Pred`), abort the experiment outputting `0`.
- **Post-sample:** Reject every frame carrying `cm*` and run §6.2 normally for any other commitment. Privately record each post-sample complete sealed manifest submitted with `cm*` that differs from the sample's sealed manifest, and let `Bad` mean that any recorded manifest opens under `a*` with nonce `u96(0)` and associated data `cm*`.

This simulator is causal even when `vk_S*` is chosen adaptively after pre-sample requests (Appendices E and F), and guarantees `cm ≠ cm*` on every active receiver query in every non-aborted run.

**First observable difference.** Conditioned on `¬Pred`, `G_0` and `G_1` are identical before the sample. After the sample, up to their first observable difference, a permitted request carrying `cm*` would have to pass recipient search, `cm′ = cm*`, `H_R = H_R_claimed`, and header signature verification:

- Except with a SHA-512 collision, message binding (§B.1) forces `cm′ = cm*` to select `(Z*, vk_S*)` and hence `a*`.
- If a different sealed manifest opens under `a*`, `Bad` occurs.
- The original sealed manifest fixes `metadata_0*`—including `H_R*` directly—and `σ_0*`. Except with a SHA-512 collision on `H_R*`, `R*` is fixed byte for byte (§B.1). This reproduces the entire signed opening `msg*[0..h]`, so §C.2 excludes the request without relying on any signature message-boundness assumption.

**Commitment prediction and repetition.** Pre-sample commitment prediction (`Pred`) occurs with probability at most `Q·2^-512` plus one message derivation replacement; commitment repetition across `q_enc` other honest encryptions occurs with probability at most `q_enc·2^-512` plus message binding failure (§B.1).

#### Replacing the sample

Let `Win` be the adversary's output event (`b′ = 1`). Because `G_0` and `G_1` agree identically whenever `¬Bad` holds outside `Pred`, commitment repetition, and SHA-512 collisions (combined probability `ε_coll`), `Pr[Win ∧ ¬Bad in G_1] − ε_coll ≤ Pr[Win in G_0] ≤ Pr[Win ∨ Bad in G_1] + ε_coll` (where `Win` and `Bad` are `0` on `Pred` abort). Carry the hybrid chain below from `G_1` to the `RF_{a*}` world (`G_2`) separately for the single event `Win ∨ Bad` (upper bound) and `Win ∧ ¬Bad` (lower bound); because both events share the same single-distinguisher hop loss `Δ`, combining them yields `|Pr[Win in G_0] − Pr[Win in G_2]| ≤ Δ + Pr[Bad in G_2] + ε_coll` with only `1×` hop cost per side:

1. **Hide the recipient entries.** Order the `N` eligible honest confidentiality keys `ek` by key generation. Because each `ek` is generated directly from its own uniform 64-byte `(d, z)` independently of all identity keys and appears at most once per frame (§6.1), the reduction embeds target `ek` at generation and answers requests from the start with single-challenge SPR-CCA (§B.2) on `(c*, K*)` (routing receiver candidates with `DecodeCtxt(ec′) = c*` to `K*`, incurring real-branch ML-KEM failure `δ_PKE`). Once the adversary selects the recipient set, if target `ek` is unselected the reduction aborts outputting `0` before disclosing any non-targeted KEM seed (in the `S_compr` branch, the unseen `c*` is hit during pre-sample queries with probability at most `Q·MAX_RECIPIENTS·(2/q)^256`, outside which the adjacent hybrids coincide). Otherwise the target's KEM seed remains secret and the reduction discloses every identity signing key and non-targeted KEM seed. Keeping `c*`-routing active throughout, apply the recipient HKDF comparison forward (`HKDF(U, ·) → RF(·)`, where `G_1` guarantees `cm ≠ cm*` on every active receiver query in non-aborted runs, avoiding unwrap skipping), replace `rcm*` and `wrapped*` with uniform bytes, resample `RF` at `cm*`, and apply the **reverse** recipient HKDF comparison (`RF(·) → HKDF(U′, ·)` for a fresh uniform `U′` independent of the sample). Then restore ordinary decapsulation via two-step `RF_J` decoupling using [AHU19, Theorem 3]: (a) replace `J(z ‖ ct′)` on invalid `ct′ ≠ c*` with an independent random function `RF_J(ct′)` (`2·q_J·2^-128`, leaving `z` unused), (b) swap `U′` with `RF_J(c*)` (`0` loss), (c) restore `RF_J(·) → J(z ‖ ·)` for all invalid `ct′` including `c*` (`2·q_J·2^-128`), and (d) restore `ML-KEM.Decaps(dk, c*)` via statistical disjointness `(4/q)^256` (§B.2)—totaling `4·q_J·2^-128 + (4/q)^256`. After all `N` indices, switch all `r` selected `EncodeCtxt(S_compr())` encodings to uniform 1960-byte strings in one step (`≤ 5·E[r]·δ`, §B.4).
2. **Hide the message keys and manifest.** With every copy of `Z` hidden, replace `(cm*, k*, a*)` by independent uniform values via the message HKDF comparison. Switch `AES_{a*}` once to a random function `RF_{a*}` (costing `Adv_AES + 1881·1880/2^129`, arriving at `G_2`): in `G_2`, the sealed manifest is uniform random bytes and the manifest GHASH integrity argument above bounds `Pr[Bad in G_2] ≤ 1880·Q/2^128`. Drop the private `Bad` test for step 3.
3. **Hide the body, subtree certificates, chunk headers, padding, and trailer.** Apply the joint key replacement under uniform `k*` for all `subtree_cert_key(ℓ, t_ℓ)`, `chunk_hdr_key(i) ‖ chunk_body_key(i)`, `padding_key(b)`, and `trailer_key`, then replace every CTR stream and every GCM seal under its independent key by uniform random bytes (§B.4).

The entire frame becomes `P` independent uniform bytes even when one alternative is single-chunk and the other is multi-chunk. Summing the costs for both alternatives establishes insider confidentiality, and outsider confidentiality follows immediately by withholding the disclosed secrets.

## Appendix D. Recipient privacy

**Experiment.** Fix an honest sender identity `vk_S` and a plaintext. After seeing the public keys and making any initial requests, the adversary chooses two nonempty sets of recipient targets `A` and `B`, a valid padded recipient count for each, and a common transmitted length `P` (§C.2). Let `I = A ∩ B`. The sample is an encryption to either `A` or `B`.

- **Outsider (differing `s`).** Every target in `A ∪ B` uses a protected confidentiality key, and the padded recipient counts may differ. Apply §C.4 separately to each side through step 3 with the common shorter cutoff `t` (§C.2).
- **Common `s` (co-recipients or outsider).** Both alternatives use the same `s`, and every target in `A △ B` uses a protected confidentiality key. In the co-recipient case (`I ≠ ∅`), the adversary controls one or more targets in `I` (and knows `Z, k, a`, the plaintext, sender, `s`, and its own entry positions); in the common-`s` outsider case (`I` possibly empty, allowing two disjoint 65,535-target sets), no target in `A ∪ B` is controlled. Both cases use §§D.1–D.2 below.

### D.1 Receiver simulation (common `s`)

Take strong unforgeability under chosen-message attack (SUF-CMA) for hedged `SLH-DSA-SHAKE-256s` against the §2.2 adversary as a primitive assumption [FIPS205] (extending the EUF-CMA framework of [BHK+19]). The reduction answers signcryption header signatures (`Label("sig:header")`), public-key-set signatures (`K("sig:public-key")`), and detached signatures (`Label("sig:detached")`) via the hedged `SLH-DSA-SHAKE-256s` signing oracle.

Use §C.4's causal receiver simulator (running §6.2 normally on pre-sample requests, aborting at sample time if `cm*` matches any recorded pre-sample commitment, and rejecting every post-sample frame carrying `cm*`). Co-recipients know `a` and can seal manifests themselves, so post-sample rejection rests on `σ_0`:
- **Original signature `σ_0*`.** Message binding fixes `(Z*, vk_S*)` and `a*`. Since `σ_0*` was produced directly on `cm* ‖ metadata_0*`, matching `(cm* ‖ metadata_0*, σ_0*)` directly fixes `metadata_0*` (including `H_R*`, hence `R*` under SHA-512 collision resistance), and sealing `metadata_0* ‖ σ_0*` under `(a*, u96(0), cm*)` reproduces the exact signed opening `msg*[0..h]`, which §C.2 excludes.
- **New signature.** Outside pre-sample commitment prediction (`Q·2^-512` plus one message derivation replacement), commitment repetition, and binding failures, any other accepting frame carrying `cm*` yields a strong `SLH-DSA-SHAKE-256s` forgery in `Label("sig:header")` (distinct from `K("sig:public-key")` and `Label("sig:detached")`).

### D.2 Removing recipients and reducing to the intersection

Keep the simulated receiver from §D.1 and replace each real entry for a target in `A ∖ I` (on side `A`) or `B ∖ I` (on side `B`) with a uniform dummy entry using step 1 of §C.4 (SPR-CCA under `S_compr`, recipient HKDF comparison, wrap GCM replacement, implicit rejection restoration, and a single final Kemeleon encoding switch costing `≤ 5·E[|A △ B|]·δ ≤ 10·MAX_RECIPIENTS·δ` across both sides). Recompute `H_R`, `metadata_0`, `σ_0`, and `manifest` for each hybrid while keeping `s`, `L`, `P`, `k`, `tree_seed`, chunk `0`, all subtree certificates, chunk headers, chunks, padding, and the trailer identical.

By uniform placement, removing one recipient entry leaves the remaining placements uniform among the `s` entries. After replacing `A ∖ I` and `B ∖ I`, both sides have identical distributions (a fresh encryption to `I` at `(s, P)`, or all-uniform `R` if `I = ∅`).

## Appendix E. Sender anonymity

**Experiment.** Fix the plaintext. After seeing the public keys and making any initial requests (§C.1), the adversary chooses two honestly generated sender identities `vk_0` and `vk_1`, a nonempty set of protected recipient targets, a valid padded recipient count `s`, and a common transmitted length `P`. The adversary receives both senders' signing keys (`sk_0`, `sk_1`) and all non-targeted KEM seeds; only the protected recipient targets' KEM seeds remain secret. Either sender's identity may also appear among the protected recipient targets.

**Argument sketch.** Apply §C.4 through **step 2 only** for each candidate sender:

1. **Receiver simulation.** Use §C.4's causal simulator (normal §6.2 pre-sample, abort on pre-sample `cm*` match, reject post-sample frames carrying `cm*`, and track `Bad` on differing post-sample manifests). As in §C.4, keeping the original sealed manifest fixes `metadata_0*` (including `H_R*` and therefore `R*`) via SHA-512 collision resistance alone, reproducing the excluded opening `msg*[0..h]` without any signature assumption.
2. **Recipient entries (step 1).** Replace every protected recipient entry with uniform bytes as in §C.4 (`≤ 5·E[r]·δ` encoding loss per side).
3. **Message keys and manifest (step 2).** Replace `(cm*, k*, a*)` by independent uniform values, switch `AES_{a*}` to `RF_{a*}`, bound `Pr[Bad]` in `RF_{a*}`, and observe that the sealed manifest is uniform random bytes—hiding `vk_S`, `σ_0`, `ht_root`, and `trailer_pk` even given both `sk_0` and `sk_1`.

**Common distribution (single-chunk and multi-chunk).** Unlike schemes that sign chunks with the sender's long-term key, here every subtree certificate, chunk header, and trailer depends solely on `(plaintext, cm*, k*, tree_seed, {salt_i}, layout)` where `cm*`, `k*`, `tree_seed`, and every `salt_i` are uniform and completely independent of `vk_S` and `sk_S`. Both candidates therefore already have the **exact same joint distribution** on the entire frame, disclosed keys, and simulated receiver responses—for both single-chunk and multi-chunk messages—without replacing any chunk header, subtree certificate, trailer, or CTR stream.

## Appendix F. Ciphertext pseudorandomness

**Experiment.** After seeing the public keys and making any initial requests (§C.1), the adversary chooses an honest sender identity `vk_S`, a nonempty set of protected recipient targets, a plaintext, and valid `s` and `P`. Compare a fresh encryption with `P` independent uniform bytes under the §C.2 exclusion cutoff `h`.

**Argument sketch.** Apply §C.4 through all three steps so the candidate encryption becomes `P` independent uniform bytes under §C.4's causal simulated receiver (running §6.2 normally pre-sample, aborting at sample time if uniform `cm*` matches any recorded pre-sample commitment, and rejecting post-sample requests carrying `cm*`).

**Restoring the receiver.** Restore §6.2 subject to §C.2. Removing the pre-sample abort changes the outcome with probability at most `Q·2^-512` (since `cm*` is uniform and independent of pre-sample queries). On post-sample non-excluded requests carrying `cm*`, any observable difference requires recipient search to find a pair `(Z′, vk′)` whose §5.2 commitment derivation equals `cm*`. Use §C.4's message HKDF comparison with real or random `(cm*, k* ‖ a*)`: in the real branch, any first match whose derived `k′ ‖ a′` differs from `k* ‖ a*` exhibits a message-binding collision `(Z, vk_S) ≠ (Z′, vk′)` yielding `cm*` (§B.1); in the random branch, the withheld `k* ‖ a*` matches with probability `2^-512`. Adding the message derivation distinguishing advantage, binding failure, and `(Q + 1)·2^-512` restores the ordinary receiver.

## Appendix G. Authenticity, binding, and consistency

### G.1 Outsider and insider authenticity

**Experiment.** After seeing the public keys and making any initial requests (§C.1), the adversary selects one honest sender identity `vk_S`. There is no privacy exclusion on receiver requests. The adversary succeeds if a receiver completes decryption or authentication under `vk_S` and `vk_S` had not already produced that exact frame for a recipient target set including the matched `(vk_R, ek_R)`.

- **Outsider authenticity.** No honest secrets are disclosed.
- **Insider authenticity.** The adversary receives every KEM seed (including any KEM seeds associated with `vk_S`) and every other identity signing key; only `sk_S` remains secret.

#### Insider authenticity

**Adaptive sender selection.** For each of the `N` eligible honest identities `S`, target `S` at key generation, answer all requests using the hedged `SLH-DSA-SHAKE-256s` signing oracle (§D.1), and disclose all KEM seeds and all other identity signing keys when `S` is selected. Stop immediately at any violation for `S`, summing `Σ_S ε_S ≤ N·ε` across eligible senders.

For every encryption by `S`, record `cm`, `Z`, `tree_seed`, recipient targets, header `(cm ‖ metadata_0, σ_0)`, every subtree certificate `(ℓ, t_ℓ, cert(ℓ, t_ℓ))`, every chunk `(i, salt_i, d_i, chunk_hdr_i, ct_i)`, any trailer `(d_end, trailer)`, and the complete frame.

- **Header and signed opening.** Complete acceptance under `S` verifies `(cm ‖ metadata_0, σ_0)` in `Label("sig:header")`. If absent from `S`'s records, the reduction outputs a strong `SLH-DSA-SHAKE-256s` forgery. Otherwise fix the matching record. This directly fixes `cm` and `metadata_0` (`vk_S`, `s`, `|ct_0|`, `is_final`, `p_if_final`, `H_R`, `H_0`, `ht_root`, `trailer_pk`); `cm` binds `Z` (§B.1, fixing `k` and `a`); `H_R` fixes `R` byte for byte under SHA-512 collision resistance; and deterministic GCM sealing under `(a, u96(0), cm)` fixes `manifest`—hence the exact signed opening `msg[0..h]`.
- **Chunk `0` and single-chunk completion.** `H_0` fixes `ct_0` byte for byte (absent SHA-512 collision). When `is_final_0 = 1`, `metadata_0` fixes `L = |ct_0|` and `p = p_if_final`, `k` and `p` fix the exact padding bytes, and the frame boundary fixes `P`.
- **Multi-chunk body, subtree certificates, and trailer (`is_final_0 = 0`).** Across `q_enc` encryptions by `S`, outside a pairwise commitment collision (`q_enc·(q_enc − 1)/2 · 2^-512` plus binding failure), `cm` belongs to a unique encryption by `S` with a unique fresh secret `tree_seed` never shared with any recipient, and outside a pairwise 256-bit prefix collision on `pub_seed = cm[0..32]` (`q_enc·(q_enc − 1)/2 · 2^-256` plus message-derivation loss), distinct `pub_seed` values separate instances. Every WOTS+ leaf `(layer, tree, leaf)` in that message's hypertree and trailer key `(0xFF, 0, 0)` is used at most once. By WOTS+/hypertree SUF-CMA (§B.1, incurring at most a `q_enc` multi-instance factor and modeling `SHA-512` as a QRO so `cm = HKDF(Z, ...)` can be programmed even with `Z` disclosed):
  1. Each layer-1, layer-2, and layer-3 subtree certificate verifying against `ht_root` (inductively by layer) must match the recorded `(root(ℓ, t_ℓ), wots_sig, auth_path)`, and deterministic GCM sealing under `subtree_cert_key(ℓ, t_ℓ)` fixes `cert(ℓ, t_ℓ)` byte for byte.
  2. Each chunk `i ≥ 1` verifying against `root(3, ⌊(i − 1) / 64⌋)` must match the recorded `(d_i, wots_sig_i, auth_path_i)`. Because `salt_i` is drawn fresh after reading `pt_i` (in addition to `cm`), finding any differing `(salt_i′, chunk_meta_i′, ct_i′)` with the same 32-byte `d_i = SHA-512_256t(Label("hash:chunks:next") ‖ cm ‖ u64(i) ‖ salt_i ‖ chunk_meta_i ‖ ct_i)` across `T` total signed chunks requires breaking multi-target collision / second-preimage resistance of `SHA-512_256t` (256-bit classical / 128-bit quantum, scaling by `T` classically or `√T` quantumly), even if a co-recipient observes `cm` and influences `pt_i` during streaming. Outside that event, `salt_i`, `chunk_meta_i`, and `ct_i` are fixed, and deterministic GCM sealing under `chunk_hdr_key(i)` fixes `chunk_hdr_i` byte for byte.
  3. The `is_final = 1` chunk fixes `n`, `L`, and `p`, hence the exact deterministic padding bytes; verifying the trailer against `trailer_pk` fixes `(d_end, wots_sig_end)`, `P`, `L` (by target-collision / second-preimage resistance of `d_end` in §C.1's non-streaming model—and even in a streaming model where `cm` is observed before EOF, valid `(P, L)` pairs occupy `< 2^97` inputs), and the exact sealed `trailer` bytes under `trailer_key`.
  Checking the frame boundary forces complete byte-for-byte agreement with the recorded frame, even when payload decryption is skipped (§6.2.1).
- **Selected recipient target and dummy entries.** For a real entry `i < s`, reproducing `rcm_i` binds `(ss_i, cm, vk_R, ek_R)` (§B.1), so the matched `(vk_R, ek_R)` was an intended recipient target. For dummy entries, each dummy `rcm_i` is a fresh uniform 512-bit string independent of `ec_i` and `cm`, so matching it under any `(vk_R, ek_R, dk_R)` requires finding a 512-bit preimage on `HKDF-SHA-512`'s first output block (`O((q_f + 1)^2 · 2^-512)` per dummy entry in the §C.4 QRO model).

Outsider authenticity follows immediately by withholding the disclosed secrets.

### G.2 Incremental authenticity

**Success condition.** At every authenticated release (metadata, empty ranges, or partial plaintext), all results released so far must agree with a single earlier encryption by the claimed sender `vk_S` to the matched `(vk_R, ek_R)`, matching `msg[0..h]`, identities, entry position, `s`, any released `P` and `L`, and every released byte at its claimed offset.

**Argument sketch.** Run §G.1's insider reduction and check each release as it occurs. By the first release, `(cm ‖ metadata_0, σ_0)` has verified under `vk_S`, fixing one matching record, `msg[0..h]`, `k`, `H_0`, `ht_root`, `trailer_pk`, and the intended recipient target `(vk_R, ek_R)`. For multi-chunk range reads (§6.2.2), verifying `trailer` against `trailer_pk` fixes `P` and `L` before any empty or nonempty range release. Each verified chunk `0` (via `H_0`) or chunk `i ≥ 1` (via its verified subtree certificate chain from `ht_root` and its WOTS+/auth-path check on `d_i`) matches the same record's `ct_i` and is decrypted from the verified buffer at the exact CTR offset for chunk `i`.

### G.3 Binding and consistency

**Definitions** (allowing malicious senders and adversarial keys):
- **Recipient binding.** Given the same entry bytes and `cm`, it should be infeasible to exhibit two distinct `(vk_R, ek_R)` pairs that both pass the `rcm_i` and unwrap checks (§6.2)—preventing unknown key-share / identity misbinding even when an honest `ek_R` is republished under an adversarial `vk_M`.
- **Message binding.** It should be infeasible to exhibit two different pairs `(Z, vk_S)` yielding the same `cm` (§5.2).
- **Multi-recipient consistency.** Any two complete acceptances of the same frame (§6.2 or §6.2.1) should agree on `vk_S`, `Z`, and the underlying plaintext.

**Argument sketches.** By §B.1, SHA-512 collision resistance binds `rcm_i` to `(ss_i, cm, vk_R, ek_R)` (fixing `w_i` and `Z` on unwrap) and binds `cm` to `(Z, vk_S)` (fixing `k` and `a`). Two receivers accepting the same frame must reproduce the same `cm`, hence the same `vk_S`, `Z`, `k`, and `a`. Opening `manifest` under `a` fixes `metadata_0`, `h`, and chunk `0`; when `is_final_0 = 0`, opening every `cert(ℓ, t_ℓ)`, `chunk_hdr_i`, and `trailer` under the `k`-derived keys fixes every chunk boundary, `P`, `L`, and `p`, so both receivers decrypt the exact same ciphertext bytes under the exact same `chunk_body_key(i)` streams and verify the exact same padding suffix—without relying on signature unforgeability or honest senders.

## Appendix H. Detached signatures

### H.1 Security targets

Consider an honest signer identity `vk_S` generated under §4.1 in the §C.1 setting, with all KEM seeds and all other identity signing keys disclosed while `sk_S` remains secret.

- **Unforgeability.** A verifier (§6.4) should accept a file and detached signature (flat or indexed) under `vk_S` only if that signer previously produced the exact `(vk_S, salt, σ)` for that exact file. Exact replays and valid index additions or removals are allowed.
- **Incremental authenticity.** Every authenticated release by an indexed verifier (§6.4 or §6.4.1) must agree with a single file previously signed by `vk_S` (matching `vk_S`, `L`, `salt`, `σ`, `root`, and every released byte at its claimed offset).
- **Strip and rebuild equivalence.** Stripping an index from a valid indexed signature and rebuilding it from the authenticated file reproduces the exact indexed byte sequence.

### H.2 Argument sketches

**Signer selection and signature binding.** Apply §G.1's adaptive signer selection to target `S` using the hedged `SLH-DSA-SHAKE-256s` signing oracle. At acceptance (or before the first release for an indexed signature), the verifier has matched `vk_S` and verified `(salt ‖ u64(L) ‖ root, σ)` under `vk_S` and context `Label("sig:detached")` (which is disjoint from `Label("sig:header")` and `K("sig:public-key")`). If `(salt ‖ u64(L) ‖ root, σ)` is absent from `S`'s detached signing records, the reduction outputs a strong `SLH-DSA-SHAKE-256s` forgery. Otherwise fix one matching record.

**Tree and byte agreement.** The fixed record determines `salt`, `L`, and `root`, and `L` uniquely determines the compact RFC 9162 tree topology (§6.3). For `L = 0`, checking `root = EmptyFile` and exact indexed length `29,961` forces agreement with the recorded empty file. For `L > 0`, following the tree from `root` to each verified leaf under versioned `Label("hash:detached:*")` prefixes forces byte-for-byte agreement with the recorded file at every released leaf offset (else a SHA-512 collision).

**Strip and rebuild equivalence.** Both encodings share the `29,888`-byte `vk_S ‖ salt ‖ σ` body (prefixed with `u8(0)` for flat or `u8(1)` for indexed). Given `salt` and the authenticated file bytes, `L`, `root`, and every internal node pair in preorder are deterministic functions of the file and `salt` (§6.3), so stripping and rebuilding reproduce the exact indexed bytes without randomness.

**Selection loss and outsider case.** Summing over `N` eligible honest signers bounds insider success by `N·ε`, and withholding the extra secrets gives the same bound for outsiders.
