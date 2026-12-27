# Actual Trash — Message Protocol Design

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## Contents

- [1. Goals and design overview](#1-goals-and-design-overview)
- [2. Threat model and security targets](#2-threat-model-and-security-targets)
- [3. Primitives and conventions](#3-primitives-and-conventions)
- [4. Keys](#4-keys)
- [5. Encrypted message format](#5-encrypted-message-format)
- [6. Encrypted message procedures](#6-encrypted-message-procedures)
- [7. Detached signatures](#7-detached-signatures)
- [8. Randomness](#8-randomness)
- [9. Versioning](#9-versioning)
- [10. References](#10-references)
- [Appendices A–H](#appendix-a-test-vectors): [Test vectors](#appendix-a-test-vectors) · [Security model and supporting arguments](#appendix-b-security-model-and-supporting-arguments) · [Confidentiality](#appendix-c-confidentiality) · [Recipient privacy](#appendix-d-recipient-privacy) · [Sender anonymity](#appendix-e-sender-anonymity) · [Ciphertext pseudorandomness](#appendix-f-ciphertext-pseudorandomness) · [Authenticity, binding, and consistency](#appendix-g-authenticity-binding-and-consistency) · [Detached signatures](#appendix-h-detached-signatures)

## 1. Goals and design overview

Actual Trash is a post-quantum public-key protocol for signing and encrypting offline asynchronous messages and files, such as stored files, archives, and emails. This document specifies the encrypted-message and detached-signature wire formats and procedures, assuming the caller already holds trusted keys. Key generation, derivation, provenance, secret-key serialization, storage, distribution, trust management, rotation, and revocation are out of scope.

- **Fixed suites.** Each version specifies its algorithms and encodings. Distinct protocol labels separate versions (§9).
- **Post-quantum only.** The public-key algorithms are exclusively post-quantum (`ML-KEM-1024` and `SLH-DSA-SHAKE-256s`, with ephemeral hash-based signatures for chunk authentication). CNSA 2.0 [CNSA2] guides the choice of security level and symmetric primitives but is not a compliance requirement.
- **Standard primitives.** Use standard primitives wherever possible.
- **Decoupled identity and confidentiality.** A 64-byte `SLH-DSA-SHAKE-256s` verification key identifies a participant independently of `ML-KEM-1024` confidentiality keys, so signing and encryption keys can be rotated and managed separately.
- **Signcryption.** Sign every encrypted message and encrypt the file only once, regardless of the number of recipient keys.
- **Metadata privacy.** To an outside observer, a complete encrypted message should look like random bytes of the same length. Hide other recipients' identities and their exact number from each recipient, subject to Padmé padding of recipient counts and message lengths (§§2.3, 2.5, 5.1).
- **Incremental authentication.** Verify data as it arrives on a pipe. On seekable input, verify and decrypt (or verify) a byte range in `O(1)` seeks without reading the whole message or file.
- **Single-pass pipe-to-pipe I/O.** Encryption, decryption, and detached signing/verification each read the input once, use bounded memory, require no advance knowledge of the input length, and can run from pipe to pipe without seeking.

### 1.1 Design overview

**Encrypted messages (§§5–6).** The sender encrypts the plaintext once under a fresh master secret `Z` and wraps `Z` separately for each recipient target `(vk_R, ek_R)`. Four structural choices work together to satisfy the goals above:

- **Fixed-offset manifest before recipient entries.** The message begins with a 64-byte commitment `cm`, followed immediately by a fixed-size encrypted `manifest` carrying the sender's `SLH-DSA-SHAKE-256s` header signature `σ_hdr`, followed by the recipient entries `R`. Placing `manifest` at a fixed offset before `R` lets a streaming receiver buffer only ~30 KiB once instead of buffering up to 8.22 MiB of recipient entries while searching for its own entry.
- **Ephemeral WOTS+ hypertree for chunk authentication.** Because every recipient recovers the same symmetric stream key `k`, symmetric AEAD alone cannot prevent a malicious co-recipient from modifying chunks. Signing each 16 MiB chunk with `SLH-DSA` would add ~29 KiB per chunk and high signing latency. Instead, the sender commits in `manifest` to the root of a fresh 4-layer lazy WOTS+ hypertree whose secret `tree_seed` is never shared with recipients. Subtrees are built lazily as chunks stream through, boundary certificates are emitted inline at deterministic subtree boundaries for `O(1)` seekable verification, and because `tree_seed` is fresh and independent of the sender's long-term signing key, chunks leak nothing about the sender's identity.
- **Chunk `is_final` flag plus signed EOF trailer.** A streaming receiver learns where the plaintext ends from the final chunk's `is_final` flag, while a seekable range reader jumps straight to the fixed-size WOTS+-signed trailer at EOF (verified against `trailer_pk` in `manifest`) to authenticate the plaintext length `L` and total message length `P` in `O(1)` without scanning intermediate chunks.
- **Metadata privacy at rest and in transit.** Recipient entries use Kemeleon-encoded `ML-KEM-1024` ciphertexts padded with random dummy entries to a Padmé-rounded count `s = max(8, Padmé(r))`, and the finished message is padded with fresh random bit generator (`RBG`) bytes from its unpadded length `M` to `P = Padmé(M)` (authenticated via a SHA-512 digest `H_pad` in the signed trailer) so the entire message is indistinguishable from uniform random bytes of length `P` to an outside observer.

**Detached signatures (§7).** Unlike encrypted messages—which must sign and emit their header *before* reading the plaintext—detached signatures are emitted *after* reading the file. Detached signatures therefore hash the file into a salted 1 MiB binary compact Merkle tree [RFC9162] and sign the single root with `SLH-DSA-SHAKE-256s`. A **flat** signature omits the tree hashes; an **indexed** signature appends the internal nodes in preorder [Bao] to enable incremental streaming verification and `O(1)` authenticated range reads at 1 MiB granularity, and anyone holding the file can strip or rebuild the index without the signing key.

### 1.2 Operations

1. **Encrypted messages (§§5–6).** Sign and encrypt a file for one or more recipient `(identity, encapsulation key)` pairs (§6.1). A receiver can verify and decrypt the entire message (§6.2), verify it without decrypting the file contents (§6.2.1), or verify and decrypt a byte range or seekable stream (§6.2.2).
2. **Detached signatures (§7).** Sign a file separately under an identity key (§7.2). A flat signature authenticates the file as a whole (§7.3). Appending an index to the same signature (§7.1) also supports incremental verification (§7.3) and authenticated range reads (§7.3.1).

### 1.3 Non-goals

- Online or interactive sessions. Real-time transport security and interactive group messaging belong on protocols such as TLS or MLS.
- Per-message forward secrecy. Compromising a decapsulation key exposes every message encrypted to its encapsulation key.
- Deniability. A recipient can share the sender's signature with others.
- Hiding the total transmitted length, access patterns, execution timing, local or physical side channels (§§2.2, 2.5), endpoints, or repeated transmission of identical bytes.
- Resilience to a broken `RBG`.
- Replay protection and signed message timestamps.
- Key generation, derivation, provenance, encoding or storage at rest, trust management, key distribution, rotation, and revocation.
- Interoperability with OpenPGP or between protocol versions.
- A text encoding (armor) for messages.

## 2. Threat model and security targets

This section states the security goals and the limits on what the protocol can hide. Appendix B defines the common experiment model and supporting cryptographic arguments. Appendices C–H define the individual targets and give informal argument sketches under the stated assumptions.

### 2.1 Actors and keys

An **identity** is a 64-byte `SLH-DSA-SHAKE-256s` verification key `vk` (§4.1). A **confidentiality key** is a 1,568-byte `ML-KEM-1024` encapsulation key `ek`, identified internally by `pkh_kem(ek)` (§4.2).

A **recipient target** is a pair `(vk_R, ek_R)` to which the sender addresses a recipient entry. One identity `vk_R` may appear in multiple recipient targets with distinct encapsulation keys, and one encapsulation key `ek_R` may appear under distinct identities (sharing one `ek_R` across distinct principals forfeits confidentiality and co-recipient privacy among them); each recipient target `(vk_R, ek_R)` appears at most once in a message. A **receiver** processes an encrypted message with one or more local **receiver pairs** `(vk_R, dk_R)` (§4.1) and a list of acceptable sender identities `vk_S`. The sender's identity may also appear among the recipients.

Key generation and provenance are outside the protocol; the security targets below assume that each **honest identity** and each **honest confidentiality key** is drawn from (or computationally indistinguishable from) standard FIPS 205 or FIPS 203 key generation independently of every other key, with its signing key `sk` or decapsulation key `dk` (and any underlying derivation material) kept secret unless explicitly disclosed by an insider target. A **protected confidentiality key** is an honest confidentiality key whose `dk` (and any underlying derivation material) is never disclosed. A **protected recipient target** `(vk_R, ek_R)` uses a protected confidentiality key `ek_R` (even if `vk_R` is adversarial or its signing key is disclosed).

- An **outside observer** sees the transmitted bytes, their total length, and all public keys. It has no access to the receiver's private results for the message under consideration.
- A **co-recipient** can decrypt a message addressed to its own `(vk_R, ek_R)` and share everything it learns with other recipients.
- A **malicious sender** can choose its own keys and construct arbitrary messages.

The adversary may generate its own identity and confidentiality key pairs arbitrarily, introduce dependencies between them, or pair an honest encapsulation key `ek` with an adversarial identity `vk`.

The adversary receives all public keys. Under the independence assumption above, disclosing an honest identity's signing key `sk` reveals nothing about any decapsulation key `dk`, and disclosing an honest confidentiality key's decapsulation key `dk` reveals nothing about any identity signing key `sk` or any other confidentiality key. (If an external key-management layer derives multiple keys from a shared secret, insider targets hold only against disclosure of individual derived keys, not of the shared secret itself.)

- **Outsider** targets disclose no honest identity signing keys and no honest decapsulation keys.
- **Insider confidentiality (§C.1)** discloses every non-targeted decapsulation key and every identity signing key (including the sender's and the targeted recipients' identity signing keys), while keeping each protected recipient target's `dk` secret.
- **Insider authenticity (§§G.1–G.2, Appendix H)** discloses every decapsulation key and every other identity signing key, while keeping the target sender's `sk_S` secret.
- **Sender anonymity (Appendix E)** discloses both candidate senders' identity signing keys (and any non-targeted decapsulation keys), while keeping each protected recipient target's `dk` secret.

### 2.2 Adversary behavior and observations

The adversary knows the protocol and public keys. It may perform quantum computation and interacts with applications through classical inputs and outputs. It can adapt each request to earlier observations.

Where an honest sender offers encryption or detached signing, the adversary can request those operations offline on complete inputs of its choice (even when an implementation processes files via single-pass streaming I/O; observing the message commitment `cm` from an in-progress encryption and adaptively choosing later chunks of that same message is outside the threat model, §B.1). The padded recipient count and transmitted length are deterministic functions of the real recipient count and plaintext length (§5.1).

The adversary can copy, delay, replace, truncate, and replay messages and supply arbitrary inputs to a receiver. The application or its caller chooses decryption, authentication, or a range read and supplies a set of local `(vk_R, dk_R)` receiver pairs and a set of acceptable sender identities `vk_S` (§6.2). The adversary can select them only when it controls the call.

Applications decide who can invoke receiver operations and who can observe the results. The adversary learns any plaintext, identities, keys, lengths, partial results, and completion status exposed to it.

The security targets in §§2.3–2.4 and Appendices B–H model black-box I/O access only: execution timing, rejection latency, and local or physical side channels (such as cache, power, electromagnetic, or microarchitectural observations) are outside the protocol's threat model (§2.5).

### 2.3 Privacy targets

Consider an encrypted message of `P` bytes addressed to `r` distinct recipient targets `(vk_R, ek_R)`. Its header contains `s` **recipient entries**, one for each real recipient target and `s − r` dummy entries filled with random bytes. We call `s` the **padded recipient count**. The sender derives `s = max(8, Padmé(r))` before reading the plaintext and `P = Padmé(M)` after reading it (§5.1).

The following targets concern the transmitted bytes for a given `P`. The protocol's Padmé padding bounds the length and count information revealed (§2.5).

- **Ciphertext pseudorandomness (Appendix F).** To an outside observer, an honest sender's message to protected recipient targets should be indistinguishable from `P` independent uniform bytes.
- **Confidentiality (Appendix C).** For a message addressed exclusively to protected recipient targets, an outsider should learn nothing about the plaintext or its length from the ciphertext beyond what `P` implies. The same protection should hold for an insider who knows all non-targeted decapsulation keys and all identity signing keys (including the sender's).
- **Sender anonymity (Appendix E).** An outside observer should be unable to tell which of two senders encrypted the same plaintext to the same protected recipient targets, even given both senders' identity signing keys. Either sender's identity may also appear among the protected recipient targets.
- **Recipient anonymity (Appendix D).** For a given honest sender and plaintext, an outside observer should learn nothing about the identities, encapsulation keys, or number of protected recipient targets, or about `s`, beyond what the known plaintext and `P` imply.
- **Privacy against co-recipients (Appendix D).** Colluding recipients of an honest sender's message should learn neither the identities, encapsulation keys, nor number of other protected recipient targets beyond what the plaintext, `P`, `s`, and their own membership imply. This applies even if they choose their own keys and know the shared message secrets (§5.2).

### 2.4 Authenticity, binding, and consistency targets

**Encrypted messages (Appendix G):**

- **Authenticity.** A receiver should accept a complete message under an honest sender identity `vk_S` only if that sender produced those exact bytes for a recipient target set including the matched `(vk_R, ek_R)`. This applies to outsiders and to insiders who know every decapsulation key and every other identity's signing key. Exact replays are allowed.
- **Incremental authenticity.** Whenever a receiver releases authenticated metadata or plaintext under an honest sender identity `vk_S`, all results so far in that operation should agree with a single message the sender produced for the matched `(vk_R, ek_R)`. This includes the exact header (§5), sender identity, matched `(vk_R, ek_R)`, matched entry index, padded recipient count, any released lengths, and every released byte at its claimed plaintext offset. The guarantee covers metadata alone and successful empty ranges. It still applies if verification later fails.
- **Key binding.** For a given message commitment `cm`, a recipient entry should open for at most one `(vk_R, ek_R)` pair—preventing identity misbinding if an adversary republishes an honest `ek_R` under a different identity `vk_M`. The commitment `cm` should bind a unique pair `(Z, vk_S)` of master secret and sender identity (§§5.2, 6.2), even for adversarially chosen keys.
- **Multi-recipient consistency.** Receivers that accept the same complete message should agree on the sender identity `vk_S`, `Z`, and the underlying plaintext. This holds even if the sender is malicious or the receivers verify the message without decrypting the file contents. Other receivers may reject it.

**Detached signatures (Appendix H):**

- **Unforgeability.** A verifier (§7.3) should accept a file and detached signature (flat or indexed) under an honest signer identity `vk_S` only if that signer previously produced that exact signature for that exact file. Exact replays and valid index additions or removals are allowed.
- **Incremental authenticity.** Every authenticated release by an indexed verifier (§§7.3–7.3.1) should agree with a single file previously signed by `vk_S` (matching `vk_S`, the file length, salt, signature, root, and every released byte at its claimed offset).
- **Strip and rebuild equivalence.** Stripping an index from a valid indexed signature and rebuilding it from the authenticated file reproduces the exact indexed byte sequence (§7.1).

### 2.5 Known limitations

- **Receiver exposure.** Applications control access to plaintext, metadata, and receiver operations. Even an opaque response to a replayed message can confirm a recipient's membership or the sender's identity. Similarly, returning a distinct out-of-range error on an encrypted range read (§6.2.2) reveals that authentication succeeded and exposes bounds on the plaintext length `L`.
- **Length.** The transmitted length `P = Padmé(M)` bounds the possible plaintext lengths and recipient counts (leaking `O(log log M)` bits). Recipients learn the exact plaintext length `L` and the padded recipient count `s = max(8, Padmé(r))`, which groups `1 ≤ r ≤ 8` into `s = 8` and larger counts into Padmé buckets of size at least 2 (bounding `r` within that bucket). For short plaintexts much smaller than the header, distinct padded recipient counts `s` (i.e., real counts `r > 8`, as well as `s = 8` vs. `s = 10`) land in distinct `P` buckets for outside observers because each Padmé step in `s` increases the header size by more than the corresponding Padmé step in `P` (§5.1). Because message padding is always applied, per-chunk header and subtree-certificate overhead is absorbed within Padmé buckets except where an unpadded message sits right beside a bucket boundary (Appendix A). A malicious sender can also supply unusable recipient entries.
- **Partial results.** In streaming decryption (§6.2) and indexed detached verification (§7.3), verification can fail after a receiver releases authenticated bytes—for example, if the input is truncated or corrupted after a valid signed prefix. A successful range read authenticates only the requested range. Applications that require a complete, verified message or file should stage output and withhold it until all verification checks succeed.
- **Timing and side channels.** Execution timing, rejection latency, and local or physical side channels (such as cache, power, electromagnetic, or microarchitectural observations) are outside the protocol's threat model (§2.2). Both sender operations (such as real-entry encapsulations scaling with `r` and digest-dependent WOTS+ chain lengths) and receiver operations can leak timing information. In particular, recipient search stops once a matching entry is found (§6.2), so search time scales with the matching entry position (whether scanned sequentially or in parallel batches) and the number of local receiver pairs; when no match exists (since `s` is hidden until a match opens the manifest), search scans candidate entries up to EOF—capped at `MAX_RECIPIENTS` and, when message length is known, optionally capped at the largest valid padded recipient count that fits (§§6.2, 6.2.2). Constant-time comparisons on secret-derived checks (recipient commitments, message commitments, and GCM tags) are recommended as standard cryptographic implementation hygiene rather than a protocol-level timing or side-channel guarantee.
- **Availability and local failures.** Resource use and local I/O failures are outside these cryptographic targets.
- **Replay, reflection, and missing context.** An authentic message remains valid on replay, including when sent back to a sender who was also a recipient. A receiver's response can reveal membership or the sender's identity. Encrypted messages carry no protocol-level associated data, filename, path, purpose, intended audience/channel, file or application version, or timestamp binding and provide no rollback protection (for example, a co-recipient can forward a group message into a one-to-one channel because co-recipient privacy intentionally hides other recipients); applications requiring context, audience, or rollback defense (such as backup or messaging systems) should bind that metadata inside the plaintext envelope and verify it upon decryption (noting that naming other recipients in the plaintext trades off co-recipient privacy).
- **Detached signatures.** The signature authenticates the file's bytes and length. It provides no binding to a name, version, or time and no rollback protection. Both encodings begin with a 1-byte encoding tag followed by the signer's 64-byte identity `vk_S`, so detached signatures produced by the same identity are linkable and anyone can inspect `vk_S` or test a candidate file against either encoding.
- **Index disclosure.** A flat signature omits the file length and tree hashes. The index publishes both, so anyone can test guesses for individual leaves without the file. The public salt and leaf index prevent direct hash comparisons across signing operations and leaf positions. The flat and indexed encodings of the same signature remain linkable by their shared `vk_S ‖ salt ‖ σ`.
- **Key compromise and freshness.** Messages carry no key validity windows, revocation state, or signed timestamps; callers are responsible for choosing recipient keys and acceptable sender identities. Compromising a single `dk` exposes only messages encrypted to its `ek`. Compromising an identity's `sk` allows forging signatures, and without external timestamping or revocation, signatures made before and after an identity compromise are indistinguishable.

## 3. Primitives and conventions

| Role | Algorithm | Standard |
|---|---|---|
| KEM | ML-KEM-1024 | [FIPS203] |
| KEM ciphertext encoding | Kemeleon (`t = 140`, 392 bytes per polynomial) | [Kemeleon] |
| Identity, header, and detached signatures | SLH-DSA-SHAKE-256s, pure, default hedged mode | [FIPS205] |
| Ephemeral chunk and trailer signatures | WOTS+ (`n = 32`, `w = 16`, `len = 67`) and 4-layer, height-6 lazy hypertree (`64^4 = 2^24` leaves) over truncated SHA-512 | §5.3, [FIPS205], [RFC8391] |
| AEAD (recipient entries, manifest, subtree certs, chunk headers, trailer) | AES-256-GCM, 96-bit nonce, 128-bit tag | [SP800-38D] |
| Stream cipher (chunk payloads) | AES-256-CTR with HKDF-SHA-512 rekeying every 16 MiB | [FIPS197], [SP800-38A], [RFC5869] |
| Hash | SHA-512 (full 64-byte output, or truncated to first 32 bytes where specified) | [FIPS180-4] |
| KDF | HKDF-SHA-512 | [RFC5869] |
| Randomness | `RBG` (cryptographically secure random bit generator) | §8 |

Header signatures cover `cm ‖ manifest_meta` (§5.4). Detached signatures cover `salt ‖ u64(L) ‖ root` (§7.1). Both use pure `SLH-DSA-SHAKE-256s` with domain-separated contexts [FIPS205, §10.2].

The fixed GCM nonce and initial CTR counter require a fresh key for each GCM encryption and each CTR segment (§8).

### 3.1 Constants, labels, and conventions

```
; Protocol and recipient limits
NAME                  = "actual-trash"
MIN_PADDED_RECIPIENTS = 8                ; 2^3, minimum padded recipient count s
MAX_RECIPIENTS        = 4096             ; 2^12, maximum real and padded recipient count

; Encrypted message format
MAX_LENGTH            = 2^48             ; maximum encrypted plaintext bytes
PREFIX                = 30066            ; cm (64) + sealed manifest (30002)
RECIPIENT_ENTRY_SIZE  = 2104
C_SIZE                = 2^24             ; encrypted chunk size, 16 MiB
HT_D                  = 4                ; ephemeral hypertree layers (0..3)
HT_H                  = 6                ; leaves per subtree = 2^6 = 64 (64^4 = 2^24)
WOTS_N                = 32               ; hash output bytes (first 32 bytes of SHA-512)
WOTS_W                = 16               ; Winternitz parameter (lg_w = 4)
WOTS_LEN              = 67               ; len_1 = 64, len_2 = 3
WOTS_SIG_SIZE         = 2144             ; 67 * 32
HT_AUTH_SIZE          = 192              ; 6 * 32
SUBTREE_CERT_SIZE     = 2384             ; sealed subtree root cert (32 + 2144 + 192 + 16)
CHUNK_HEADER_SIZE     = 2357             ; sealed chunk header (5 + 2144 + 192 + 16)
TRAILER_SIZE          = 2232             ; sealed EOF trailer (8 + 64 + 2144 + 16)
MIN_MESSAGE           = 59392            ; Padmé(PREFIX + 8·RECIPIENT_ENTRY_SIZE + 3·SUBTREE_CERT_SIZE + CHUNK_HEADER_SIZE + TRAILER_SIZE), 58 KiB
MAX_MESSAGE           = 285873023221760  ; 65·2^42 (260 TiB), Padmé(M) at s = MAX_RECIPIENTS, L = MAX_LENGTH

; Detached signature format
S                     = 2^20             ; detached tree leaf size, 1 MiB
D                     = 128              ; detached tree internal node size

; Domain-separation helpers
Label(purpose)        = NAME ‖ "-v1 " ‖ purpose            ; protocol v1 operations
pkh_kem(ek)           = SHA-512(NAME ‖ " hash:kem-key" ‖ ek)
```

All `purpose` strings passed to `Label(...)` follow a `<role>:<name>` hierarchy (`kdf:`, `hash:`, or `sig:`, with colons for sub-roles) and are pairwise prefix-free. Only `pkh_kem(ek)` omits the version prefix so keys can be shared across versions using the same algorithm pair (§§4, 9).

| Primitive | Label expression | Purpose |
|---|---|---|
| HKDF | `Label("kdf:commitment")` | Message commitment `cm` (§5.2) |
| HKDF | `Label("kdf:message")` | Stream key and manifest key `k ‖ a` (§5.2) |
| HKDF | `Label("kdf:recipient")` | Recipient commitment and wrap key `rcm_i ‖ w_i` (§5.2) |
| HKDF | `Label("kdf:subtree")` | Subtree boundary certificate GCM key (§5.3) |
| HKDF | `Label("kdf:chunk")` | Chunk header and body keys (§5.3) |
| HKDF | `Label("kdf:trailer")` | Trailer GCM key (§5.3) |
| SHA-512 | `NAME ‖ " hash:kem-key"` | Encapsulation key hash `pkh_kem(ek)` (unversioned, §4.2) |
| SHA-512 | `Label("hash:recipients")` | Recipient region digest `H_R` (§5.4) |
| SHA-512 | `Label("hash:chunk")` | Chunk digest `d_i` (truncated to 32 bytes, §5.3) |
| SHA-512 | `Label("hash:padding")` | Trailing padding digest `H_pad` (§5.3) |
| SHA-512 | `Label("hash:trailer")` | Trailer digest `d_end` (truncated to 32 bytes, §5.3) |
| SHA-512 | `Label("hash:wots:sk")` | WOTS+ chain secret derivation `PRF_sk` (truncated to 32 bytes, §5.3) |
| SHA-512 | `Label("hash:wots:f")` | WOTS+ chain step `F` (truncated to 32 bytes, §5.3) |
| SHA-512 | `Label("hash:wots:pk")` | WOTS+ public key compression `T_pk` (truncated to 32 bytes, §5.3) |
| SHA-512 | `Label("hash:ht:node")` | Hypertree Merkle internal node `H_node` (truncated to 32 bytes, §5.3) |
| SHA-512 | `Label("hash:detached:leaf")` | Detached Merkle tree leaf hash (§7.1) |
| SHA-512 | `Label("hash:detached:node")` | Detached Merkle tree internal node hash (§7.1) |
| SHA-512 | `Label("hash:detached:empty")` | Detached Merkle tree empty-file hash (§7.1) |
| SLH-DSA | `Label("sig:header")` | Header signature `σ_hdr` context (§5.4) |
| SLH-DSA | `Label("sig:detached")` | Detached signature `σ` context (§7.1) |

Quoted strings are ASCII. `MIN_MESSAGE` and `MAX_MESSAGE` are the exact Padmé-padded sizes of the smallest (`s = 8`, `L = 0`) and largest (`s = MAX_RECIPIENTS`, `L = MAX_LENGTH`) valid encrypted messages (§5.1).

- `|x|` is the length of `x` in bytes. Indexes and offsets start at zero. `x[a..b]` is half-open (excludes byte `b`); `a..=b` is inclusive (includes `b`).
- `[P]` is the Iverson bracket: `1` if predicate `P` holds and `0` otherwise.
- `u8`, `u16`, `u32`, `u64`, `u96`, and `u128` are big-endian unsigned integers.
- `‖` denotes concatenation. Splitting a byte string uses the specified field widths.
- Length calculations use exact integers. Implementations MUST check bounds and prevent overflow and underflow before using lengths for allocation, indexing, or I/O.
- In normative procedures (§§5–7), imperative statements of the form "Require `X`" mean implementations MUST verify `X` and fail the operation if `X` does not hold.
- `HKDF(IKM=x, info=y, L=len)` denotes `HKDF-Expand(HKDF-Extract("", x), y, len)` using HKDF-SHA-512 [RFC5869] with an empty (zero-length) salt `""` in all calls.
- `SHA-512_256t(x)` denotes `SHA-512(x)[0..32]` (standard SHA-512 truncated to its first 32 bytes, preserving the standard SHA-512 initial value [FIPS180-4]).
- `RBG` denotes a cryptographically secure random bit generator (CSPRNG, such as the operating system's random bit generator; §8), and `RBG(n)` draws `n` fresh bytes from `RBG`.

**AES-256-GCM.**
- `AES-256-GCM.Seal(key, nonce, ad, plaintext)` returns `C ‖ tag`, the concatenation of SP 800-38D Algorithm 4's outputs, with a 16-byte tag.
- `AES-256-GCM.Open(key, nonce, ad, C ‖ tag)` returns the plaintext, or fails. Tag comparison SHOULD be constant-time.
- The nonce `u96(0)` is twelve zero bytes.

**AES-256-CTR.** `CTR(key, counter, X)` XORs `X` byte-for-byte with the AES-256-CTR keystream starting at block `u128(counter)`: byte `t` of the keystream (starting at `counter = 0`) is byte `t mod 16` of `AES(key, u128(counter + ⌊t / 16⌋))`. The counter spans the full 128-bit block and starts at zero in each chunk payload segment.

**SLH-DSA.** `SLH-DSA-SHAKE-256s.Sign(sk, M, ctx)` MUST use the hedged pure variant of FIPS 205 Algorithm 22 (`slh_sign`) with `addrnd ← RBG(32)` on every call (§8). `SLH-DSA-SHAKE-256s.Verify(vk, M, σ, ctx)` is FIPS 205 Algorithm 24 (`slh_verify`).

### 3.2 Sizes

| Item | Bytes |
|---|---|
| **Keys and primitives** | |
| SLH-DSA-SHAKE-256s verification key `vk` / signature `σ`, `σ_hdr` | 64 / 29,792 |
| ML-KEM-1024 encapsulation key `ek` / ciphertext / shared secret | 1,568 / 1,568 / 32 |
| Ephemeral hypertree seed `tree_seed` | 32 |
| Master secret `Z` | 64 |
| Key hash `pkh_kem(ek)` / commitments `cm`, `rcm_i` / digests `H_R`, `H_pad` | 64 each |
| WOTS+ digests `d_i`, `d_end` / `ht_root`, `trailer_pk`, subtree roots | 32 each |
| **Encrypted messages (§5)** | |
| Kemeleon-encoded ciphertext | 1,960 |
| Recipient entry | 2,104 (`1,960 + 64 + 64 + 16`) |
| Sealed manifest | 30,002 (`194 + 29,792 + 16`) |
| Fixed prefix | 30,066 (`64 + 30,002`) |
| Header including the prefix (`8 ≤ s ≤ 4,096`, `s = Padmé(s)`) | 46,898 through 8,648,050 |
| Sealed subtree boundary certificate | 2,384 (`32 + 2,144 + 192 + 16`) |
| Sealed chunk header | 2,357 (`5 + 2,144 + 192 + 16`) |
| Sealed trailer | 2,232 (`8 + 64 + 2,144 + 16`) |
| Smallest message (`s = 8`, empty plaintext, 753 B padding) | 59,392 (58 KiB) |
| Largest message (`s = 4,096`, `L = 2^48`, Padmé padding) | `65·2^42` (`285,873,023,221,760`, 260 TiB) |
| **Detached signatures (§7)** | |
| Detached internal node | 128 (`64 + 64`) |
| Flat detached signature | 29,889 (`1 + 64 + 32 + 29,792`) |
| Indexed detached signature for `n` leaves (§7.1) | `29,961 + 128·max(n − 1, 0)` |

## 4. Keys

Versions using the same algorithms can reuse the same keys; changing either algorithm requires keys for the new algorithm.

This specification treats `SLH-DSA-SHAKE-256s` and `ML-KEM-1024` keys abstractly by the cryptographic operations they perform—signing, verifying, encapsulating, and decapsulating—together with the canonical FIPS 205 and FIPS 203 public-key byte encodings needed for wire fields and hashes (§§4.2, 5.2, 5.4, 7.1). It does not serialize, parse, or inspect secret keys. How keys are generated, derived, represented, stored, distributed, trusted, rotated, or revoked (including whether secret keys are backed by raw FIPS encodings, seeds, or an HSM/KMS) is out of scope.

### 4.1 Key roles and well-formedness

- **Identity verification keys (`vk`):** A well-formed `SLH-DSA-SHAKE-256s` verification key `vk` has its standard 64-byte FIPS 205 public-key encoding [FIPS205] and supports `SLH-DSA-SHAKE-256s.Verify(vk, M, σ, ctx)`.
- **Identity signing keys (`sk`):** A signing key `sk` is an abstract handle or key corresponding to a well-formed verification key `vk` that supports hedged pure `SLH-DSA-SHAKE-256s.Sign(sk, M, ctx)` (§3.1) producing signatures verifiable under `vk`.
- **Confidentiality encapsulation keys (`ek`):** A well-formed `ML-KEM-1024` encapsulation key `ek` has its standard 1,568-byte FIPS 203 encoding passing the FIPS 203 §7.2 encapsulation-key check [FIPS203] and supports `ML-KEM-1024.Encaps(ek)`.
- **Confidentiality decapsulation keys (`dk`):** A decapsulation key `dk` is an abstract handle or key corresponding to a well-formed encapsulation key `ek` that supports `ML-KEM-1024.Decaps(dk, ct)` [FIPS203] for ciphertexts encapsulated to `ek`. The `ek` used in `pkh_kem(ek)` (§6.2) MUST be the encapsulation key corresponding to `dk`.
- **Recipient targets and receiver pairs:** A well-formed **recipient target** is a pair `(vk_R, ek_R)` of well-formed public keys. A well-formed **receiver pair** is a pair `(vk_R, dk_R)` of a well-formed identity `vk_R` and a confidentiality decapsulation key `dk_R` corresponding to a well-formed encapsulation key `ek_R`.
- Detached signing (§7.2) uses an identity signing key `sk_S` and detached verification (§7.3) uses acceptable verification keys `vk`; encryption (§6.1) uses a sender signing key `sk_S` and recipient targets `(vk_R, ek_R)`; decryption (§6.2) uses local receiver pairs `(vk_R, dk_R)` and acceptable sender identities `vk_S`.

### 4.2 Encapsulation key hash

```
pkh_kem(ek) = SHA-512(NAME ‖ " hash:kem-key" ‖ ek)
```

Identities use the 64-byte `vk` directly without an additional hash layer or truncated fingerprint.

## 5. Encrypted message format

An encrypted **message** `msg` is the byte sequence extending from the start of the input to EOF (callers reading a message embedded in a larger container bound the input stream or slice to that message). All offsets below are byte offsets from the start of `msg`.

Every encrypted message—including empty files—uses one uniform streaming layout of `n = max(1, ceil(L / C_SIZE))` chunk records (`1 ≤ n ≤ 2^24`), authenticated by an ephemeral 4-layer WOTS+ hypertree (with boundary certificates at fixed subtree boundaries), followed by trailing Padmé padding and a fixed-size WOTS+-signed trailer at EOF.

```
msg = cm ‖ manifest ‖ R ‖ rec_0 ‖ rec_1 ‖ … ‖ rec_{n−1} ‖ padding ‖ trailer

offset       length                    field
     0       64                        message commitment cm
    64       29986                     encrypted manifest_meta and header signature σ_hdr
 30050       16                        manifest GCM tag
 30066       s·RECIPIENT_ENTRY_SIZE    recipient region R
     h       B                         encrypted body (rec_0 … rec_{n−1})
 h + B       p                         padding
 P − T       T                         trailer (T = TRAILER_SIZE = 2232)
     P       —                         end of message
```

The **header** is `msg[0..h]`, consisting of the fixed prefix (`cm ‖ manifest`) and the recipient region `R`. Each chunk record `rec_i` consists of any boundary subtree certificates for chunk `i`, followed by `chunk_hdr_i` and ciphertext payload `ct_i` (§5.3). Because `manifest` always starts at offset 64 and has fixed length `30,002` bytes, a streaming receiver can read and buffer it once before searching `R` for a matching recipient entry. Opening `manifest` yields `vk_S`, `s`, `H_R`, `ht_root`, and `trailer_pk`. The message carries no unencrypted fields for the real recipient count, body offset, plaintext length, or padding length, and no explicit padding-length or total-length fields anywhere because both `s` and `P` are determined by Padmé (§5.1). The version is implicit (§9).

The subsections below follow cryptographic dependency order rather than wire order: lengths and Padmé padding (§5.1), message keys and recipient entries (§5.2), the ephemeral hypertree, chunks, padding, and trailer (§5.3), and the manifest that binds them (§5.4).

### 5.1 Lengths and padding

Both recipient counts and transmitted message lengths use the **Padmé** function [PURBs, §4.4], defined for all integers `x ≥ 0` by:

```
Padmé(x) = x                if x < 8
           ceil(x / q)·q    if x ≥ 8, where e = floor(log2 x), b = floor(log2 e) + 1, q = 2^(e − b)
```

`Padmé` is monotone, idempotent (`Padmé(Padmé(x)) = Padmé(x)`), and adds strictly less than 12% overhead (at most 6.25% for `x ≥ 256`, 3.125% for `x ≥ 65,536`, and 1.5625% for `x ≥ 2^32`).

**Recipient padding.** For `r` distinct recipient targets `(vk_R, ek_R)` with `1 ≤ r ≤ MAX_RECIPIENTS`, the sender computes the padded recipient count `s` before reading any plaintext by applying Padmé with a floor of `MIN_PADDED_RECIPIENTS = 8`:

```
s = max(MIN_PADDED_RECIPIENTS, Padmé(r))
h = PREFIX + s·RECIPIENT_ENTRY_SIZE
```

Because `Padmé(MAX_RECIPIENTS) = Padmé(2^12) = 2^12`, `s` always satisfies `8 ≤ s ≤ MAX_RECIPIENTS` and `s = Padmé(s)`. Flooring at 8 groups `1 ≤ r ≤ 8` into `s = 8`, ensuring every valid `r` shares its bucket with at least one other count (since raw `Padmé` leaves `1..=8` as singletons). The sender writes `r` real recipient entries and `s − r` dummy entries (§5.2), fixing the body offset `h` independently of the plaintext length.

The receiver MUST check `MIN_PADDED_RECIPIENTS ≤ s ≤ MAX_RECIPIENTS`, `s = Padmé(s)`, and that the selected entry index is less than `s`. It need not determine which other entries are real.

**Subtree certificate counts.** The 4-layer, 64-ary ephemeral hypertree (§5.3) emits subtree boundary certificates immediately before `chunk_hdr_i` whenever chunk index `i ∈ [0, n)` starts a new subtree at layer 1 (`64^3 = 262,144`), layer 2 (`64^2 = 4,096`), or layer 3 (`64^1 = 64`):

```
certs_at(i)     = [i mod 262144 = 0] + [i mod 4096 = 0] + [i mod 64 = 0]
certs_before(0) = 0
certs_before(i) = (⌊(i − 1) / 262144⌋ + 1) + (⌊(i − 1) / 4096⌋ + 1) + (⌊(i − 1) / 64⌋ + 1)   for i ≥ 1
total_certs(n)  = ⌈n / 262144⌉ + ⌈n / 4096⌉ + ⌈n / 64⌉                                        for n ≥ 1
```

Notice that `certs_before(i) + certs_at(i) = certs_before(i + 1)` and `certs_before(n) = total_certs(n)` for all `n ≥ 1`.

**Body and trailer length.** Let `L` be the plaintext length in bytes and `n = max(1, ceil(L / C_SIZE))` the number of chunk records (`n = 1` for an empty plaintext, whose single record `rec_0` carries an empty `ct_0`). Each chunk `i` is preceded by `certs_at(i)` sealed subtree certificates (`SUBTREE_CERT_SIZE` bytes each) and one `CHUNK_HEADER_SIZE`-byte sealed chunk header, and every message ends with a `TRAILER_SIZE`-byte sealed trailer (`T = TRAILER_SIZE`). The header, body, and trailer together occupy `M` bytes before trailing padding:

```
0 ≤ L ≤ MAX_LENGTH
n = max(1, ceil(L / C_SIZE))
B = L + n·CHUNK_HEADER_SIZE + total_certs(n)·SUBTREE_CERT_SIZE
T = TRAILER_SIZE
M = h + B + T
```

**Message padding.** At the end of the plaintext (after writing the final chunk), the sender knows `M` and derives the total transmitted length `P` and trailing padding length `p` deterministically:

```
P = Padmé(M)
p = P − M
```

The sender appends exactly `p` fresh `RBG` padding bytes after the final chunk ciphertext (§5.3), immediately before the trailer. For an empty plaintext with `1 ≤ r ≤ 8` recipients (`s = 8`), `h = 46,898`, `B = 9,509` (`3` boundary certificates plus `chunk_hdr_0`), `T = 2,232`, `M = 58,639`, `P = Padmé(58,639) = 59,392` (`MIN_MESSAGE`), and `p = 753`. For the maximum valid message (`s = 4,096`, `L = 2^48`), `M = 281,515,164,127,786` and `P = Padmé(M) = 65·2^42 = 285,873,023,221,760` (`MAX_MESSAGE`), so every valid message satisfies `MIN_MESSAGE ≤ P ≤ MAX_MESSAGE` and `p < 2^42`.

Because `P` and `p` are deterministic functions of `(s, L)`, neither is carried on the wire; the receiver derives `P = Padmé(M)` and `p = P − M` itself and MUST reject any message whose length or authenticated padding digest `H_pad` does not match.

### 5.2 Message keys and recipient entries

**Message keys.** Generate a fresh 64-byte master secret `Z`. Derive the 64-byte message commitment `cm` using the sender's 64-byte identity `vk_S`, and derive the 32-byte stream key `k` and 32-byte manifest key `a` under a distinct label. Both derivations share `PRK = HKDF-Extract("", Z)`.

```
Z     ← RBG(64)
cm    = HKDF(IKM=Z, info=Label("kdf:commitment") ‖ vk_S, L=64)
k ‖ a = HKDF(IKM=Z, info=Label("kdf:message"),           L=64)
```

**Real entries.** Assign the `r` distinct recipient targets `(vk_R, ek_R)` to distinct positions among the `s` entries, choosing uniformly among all such assignments from `RBG` (for example, via unbiased rejection sampling rather than naive modulo reduction). Entry `i` starts at message offset `PREFIX + i·RECIPIENT_ENTRY_SIZE` for `0 ≤ i < s`. For each real entry, independently encapsulate a shared secret to `ek_R` and derive the 64-byte recipient commitment `rcm_i` and 32-byte wrap key `w_i`, binding the derivation to `cm`, the recipient's identity `vk_R`, and `pkh_kem(ek_R)`:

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

**Dummy entries.** Fill each remaining position with `RBG(RECIPIENT_ENTRY_SIZE)` (§8). The recipient region `R = msg[PREFIX..h]` consists of exactly `s` entries in wire order. No marker distinguishes a real recipient entry from a dummy recipient entry.

**Kemeleon encoding.** Encode ML-KEM-1024 ciphertexts using the Kemeleon construction [Kemeleon, §§4.1, 4.3] parameterized with statistical-distance parameter `t = 140` (`⌈256·log2(3329)⌉ + t = 2996 + 140 = 3136` bits, 392 bytes per polynomial), drawing all sampling randomness from `RBG` (§8) and following the self-contained rules below. Encapsulation keys are not Kemeleon-encoded and retain their standard FIPS 203 encoding (§4.1).

1. Split the 1,568-byte ML-KEM ciphertext into four 352-byte strings followed by one 160-byte string. Apply `ByteDecode_11` to each of the first four and `ByteDecode_5` to the last [FIPS203, Algorithm 6]. These are the compressed coefficients for `u[0], u[1], u[2], u[3], v`, in that order.
2. For each compressed coefficient `c` at width `d` (`d = 11` for `u[0..3]`, `d = 5` for `v`), sample `a[j]` independently and uniformly from its FIPS 203 preimage set `{y ∈ [0, q) : Compress_d(y) = c}` where `q = 3329` [FIPS203, Eq. 4.7] (for example, via unbiased rejection sampling rather than naive modulo reduction; for `d = 11`, each set has size 1 or 2; for `d = 5`, `c = 0` has 105 preimages and every other value has 104).
3. For each vector of 256 coefficients, let `x = Σ a[j]·q^j` for `0 ≤ j < 256`. Sample `m` uniformly from `0` through `floor((2^3136 − 1 − x) / q^256)`, inclusive (for example, via unbiased rejection sampling rather than naive modulo reduction), so that `x + m·q^256` always fits in 392 bytes. Serialize that integer in exactly 392 little-endian bytes. Concatenate the five encodings in the order above. An encoding error (such as an `RBG` failure) MUST fail encryption.

**Kemeleon decoding.** Accept any 1,960-byte string. Read five consecutive 392-byte little-endian unsigned integers `Y_0, …, Y_4`. For each `Y`, reduce `x = Y mod q^256` and expand `x` in base `q` into 256 coefficients `a[0], …, a[255] ∈ [0, q)` (least-significant digit first, `x = Σ a[j]·q^j`). For each of the first four vectors apply `Compress_11` followed by `ByteEncode_11`. For the last apply `Compress_5` followed by `ByteEncode_5` [FIPS203, Algorithm 5]. Concatenate the five results in the same order to obtain the 1,568 bytes supplied to `ML-KEM-1024.Decaps`.

### 5.3 Ephemeral WOTS+ hypertree, chunks, padding, and trailer

**Ephemeral WOTS+ (`n = 32`, `w = 16`, `len = 67`).** For every message, the sender draws a fresh 32-byte secret `tree_seed ← RBG(32)` (§8) that is never shared with recipients and is discarded at EOF. Let `pub_seed = cm[0..32]`. Every WOTS+ and hypertree hash uses `SHA-512_256t` with a distinct `Label(...)` prefix and only its active address fields:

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

- **Public key `wots_pk(tree_seed, cm, layer, tree, leaf)`:** For `0 ≤ c < 67`, compute `tip_c = chain(PRF_sk(tree_seed, cm, layer, tree, leaf, c), 0, 15, cm, layer, tree, leaf, c)`. The 32-byte WOTS+ public key is `T_pk(cm, layer, tree, leaf, tip_0 ‖ … ‖ tip_66)`.
- **Base-16 digest encoding with checksum:** Given a 32-byte digest `digest`, extract 64 nibbles `digits[2j] = digest[j] >> 4` and `digits[2j + 1] = digest[j] & 0x0f` for `0 ≤ j < 32`. Compute `csum = Σ_{j=0}^{63} (15 − digits[j])` (`0 ≤ csum ≤ 960`) and set `digits[64] = (csum >> 8) & 0x0f`, `digits[65] = (csum >> 4) & 0x0f`, and `digits[66] = csum & 0x0f`.
- **Signing `WOTS+.Sign(tree_seed, cm, layer, tree, leaf, digest)`:** For `0 ≤ c < 67`, compute `sig_c = chain(PRF_sk(tree_seed, cm, layer, tree, leaf, c), 0, digits[c], cm, layer, tree, leaf, c)`. The 2,144-byte signature is `wots_sig = sig_0 ‖ … ‖ sig_66`. Each `(layer, tree, leaf)` MUST sign at most one digest.
- **Verifying `(digest, wots_sig)` at `(layer, tree, leaf)`:** Split `wots_sig` into 67 32-byte elements `sig_0, …, sig_66`, compute `tip_c = chain(sig_c, digits[c], 15 − digits[c], cm, layer, tree, leaf, c)` for `0 ≤ c < 67`, and compute `pk′ = T_pk(cm, layer, tree, leaf, tip_0 ‖ … ‖ tip_66)`. For standalone verification against a committed public key `expected_pk` (such as `trailer_pk`), require `pk′ = expected_pk`.

**64-leaf subtrees and 4-layer lazy hypertree (`HT_D = 4`, `HT_H = 6`).** For any `(layer, tree)` with `layer ∈ {0, 1, 2, 3}` and `0 ≤ tree < 64^layer`:
- The 64 leaves are `node(0, pos) = wots_pk(tree_seed, cm, layer, tree, pos)` for `0 ≤ pos < 64`.
- For `height = 1, …, 6` and `0 ≤ pos < 2^(6 − height)`: `node(height, pos) = H_node(cm, layer, tree, height, pos, node(height − 1, 2·pos), node(height − 1, 2·pos + 1))`.
- The subtree root is `root(layer, tree) = node(6, 0)` (32 bytes).
- The 192-byte authentication path `auth_path` for leaf `leaf ∈ [0, 64)` is `sib_0 ‖ … ‖ sib_5`, where `sib_r = node(r, (leaf >> r) ⊕ 1)`.
- To verify `(digest, wots_sig, auth_path)` at `(layer, tree, leaf)` against an expected 32-byte `expected_root`, compute `acc = pk′` via WOTS+ verification above, then for `r = 0, …, 5` set `pos = leaf >> (r + 1)` and update `acc = H_node(cm, layer, tree, r + 1, pos, acc, sib_r)` if `((leaf >> r) & 1) = 0`, or `H_node(cm, layer, tree, r + 1, pos, sib_r, acc)` if `((leaf >> r) & 1) = 1`. Require `acc = expected_root`.

The hypertree root committed in `manifest_meta` is `ht_root = root(0, 0)`. The dedicated one-time trailer verification key committed in `manifest_meta` is `trailer_pk = wots_pk(tree_seed, cm, 0xFF, 0, 0)`.

**Chunking and layout offsets.** Split the plaintext into `n = max(1, ceil(L / C_SIZE))` consecutive chunks of up to `C_SIZE` bytes (16 MiB). Chunk `i` (`0 ≤ i < n`) holds plaintext bytes `[i·C_SIZE, min((i+1)·C_SIZE, L))` and is authenticated by hypertree leaf `i` (`layer = 3`, `tree = ⌊i / 64⌋`, `leaf = i mod 64`). For `L = 0`, `n = 1` and `ct_0` is empty (`|ct_0| = 0`, `is_final = 1`). For `L > 0`, every non-final chunk (`is_final = 0`) MUST have length `C_SIZE`, and the final chunk (`is_final = 1`) MUST have length in `[1, C_SIZE]` (so `|ct_i| = 0` is permitted only when `i = 0` and `is_final = 1`).

Each chunk record `rec_i` (`0 ≤ i < n`) consists of `certs_at(i)` subtree certificates in top-down order (`ℓ = 1`, then `ℓ = 2`, then `ℓ = 3`, emitting layer `ℓ` whenever `i mod 64^(4 − ℓ) = 0`), immediately followed by `chunk_hdr_i` and `ct_i`:

```
; Defined for 0 ≤ i < n
chunk_size(i)          = min(C_SIZE, L − i·C_SIZE)
chunk_record_offset(i) = h + i·(CHUNK_HEADER_SIZE + C_SIZE) + certs_before(i)·SUBTREE_CERT_SIZE
chunk_hdr_offset(i)    = chunk_record_offset(i) + certs_at(i)·SUBTREE_CERT_SIZE
```

For any chunk `i`, let `t_3 = ⌊i / 64⌋`, `t_2 = ⌊i / 4096⌋`, and `t_1 = ⌊i / 262144⌋`. The exact offsets of the three subtree certificates authenticating chunk `i` are:

```
cert_offset(1, t_1) = chunk_record_offset(t_1·262144)
cert_offset(2, t_2) = chunk_record_offset(t_2·4096) + [t_2 mod 64 = 0]·SUBTREE_CERT_SIZE
cert_offset(3, t_3) = chunk_record_offset(t_3·64)
                      + ([t_3 mod 4096 = 0] + [t_3 mod 64 = 0])·SUBTREE_CERT_SIZE
```

**Subkeys.** Derive 32-byte per-subtree, per-chunk (`chunk_hdr_key(i)` and `chunk_body_key(i)`), and trailer keys from `k` using pairwise prefix-free HKDF labels [RFC5869, §3.2]:

```
subtree_cert_key(ℓ, t_ℓ)             = HKDF(IKM=k, info=Label("kdf:subtree") ‖ u8(ℓ) ‖ u32(t_ℓ), L=32)
chunk_hdr_key(i) ‖ chunk_body_key(i) = HKDF(IKM=k, info=Label("kdf:chunk")   ‖ u64(i),           L=64)
trailer_key                          = HKDF(IKM=k, info=Label("kdf:trailer"),                    L=32)
```

**Chunk payload encryption.** Using `CTR(key, counter, X)` (§3.1):

```
ct_i = CTR(chunk_body_key(i), 0, plaintext_chunk(i))
```

Each chunk has its own key and at most `2^20` AES blocks.

**Subtree boundary certificates (`ℓ ∈ {1, 2, 3}`).** Whenever `i` satisfies `i mod 64^(4 − ℓ) = 0`, let `t_ℓ = i / 64^(4 − ℓ)`, parent tree `p_tree = ⌊t_ℓ / 64⌋`, and parent leaf `p_leaf = t_ℓ mod 64`. Sign the 32-byte `root(ℓ, t_ℓ)` with WOTS+ at `(ℓ − 1, p_tree, p_leaf)` along with its 192-byte authentication path `auth_path` in `(ℓ − 1, p_tree)`, and seal under `subtree_cert_key(ℓ, t_ℓ)`:

```
wots_sig     = WOTS+.Sign(tree_seed, cm, ℓ − 1, p_tree, p_leaf, root(ℓ, t_ℓ))
cert_plain   = root(ℓ, t_ℓ) ‖ wots_sig ‖ auth_path                                    ; 2368 bytes
cert(ℓ, t_ℓ) = AES-256-GCM.Seal(subtree_cert_key(ℓ, t_ℓ), u96(0), cm ‖ u8(ℓ) ‖ u32(t_ℓ), cert_plain)
```

| Offset within `cert` | Bytes | Field |
|---:|---:|---|
| 0 | 32 | Encrypted subtree root `root(ℓ, t_ℓ)` |
| 32 | 2144 | Encrypted `wots_sig` |
| 2176 | 192 | Encrypted `auth_path` |
| 2368 | 16 | GCM tag |

**Chunk headers.** For each chunk `i` (`t_3 = ⌊i / 64⌋`, `leaf = i mod 64`), `is_final` is `1` for chunk `n − 1` and `0` otherwise. Compute the truncated ciphertext digest `d_i`, sign `d_i` with WOTS+ at `(3, t_3, leaf)` along with its 192-byte authentication path `auth_path_i` in `(3, t_3)`, and seal under `chunk_hdr_key(i)`:

```
chunk_meta_i = u32(|ct_i|) ‖ u8(is_final)                                             ; 5 bytes
d_i          = SHA-512_256t(Label("hash:chunk") ‖ cm ‖ u64(i) ‖ chunk_meta_i ‖ ct_i)
wots_sig_i   = WOTS+.Sign(tree_seed, cm, 3, t_3, leaf, d_i)
chunk_hdr_i  = AES-256-GCM.Seal(chunk_hdr_key(i), u96(0), cm ‖ u64(i), chunk_meta_i ‖ wots_sig_i ‖ auth_path_i)
```

| Offset within `chunk_hdr` | Bytes | Field |
|---:|---:|---|
| 0 | 4 | Encrypted chunk length `u32(len_i)` |
| 4 | 1 | Encrypted `u8(is_final)` |
| 5 | 2144 | Encrypted `wots_sig_i` |
| 2149 | 192 | Encrypted `auth_path_i` |
| 2341 | 16 | GCM tag |

**Padding.** Draw `p` fresh random bytes from `RBG` (§8) and hash them into the 64-byte padding digest `H_pad` (when `p = 0`, `padding` is empty and `H_pad = SHA-512(Label("hash:padding") ‖ cm)`):

```
padding ← RBG(p)
H_pad   = SHA-512(Label("hash:padding") ‖ cm ‖ padding)
```

Complete acceptance requires hashing all `p` padding bytes and checking `H_pad` against the signed trailer (§6.2).

**Trailer.** After `padding`, every message ends with a `TRAILER_SIZE`-byte sealed trailer authenticating the plaintext length `L` (which together with `s` determines `M`, `P = Padmé(M)`, and `p = P − M`) and the padding digest `H_pad` using the one-time WOTS+ key `(0xFF, 0, 0)` committed by `trailer_pk`:

```
d_end        = SHA-512_256t(Label("hash:trailer") ‖ cm ‖ u64(L) ‖ H_pad)
wots_sig_end = WOTS+.Sign(tree_seed, cm, 0xFF, 0, 0, d_end)
trailer      = AES-256-GCM.Seal(trailer_key, u96(0), cm, u64(L) ‖ H_pad ‖ wots_sig_end)
```

| Offset within `trailer` | Bytes | Field |
|---:|---:|---|
| 0 | 8 | Encrypted `u64(L)` |
| 8 | 64 | Encrypted `H_pad` |
| 72 | 2144 | Encrypted `wots_sig_end` |
| 2216 | 16 | GCM tag |

### 5.4 Manifest and header signature

The 29,986-byte manifest plaintext consists of `manifest_meta` (194 bytes) and the 29,792-byte `SLH-DSA-SHAKE-256s` header signature `σ_hdr`, committing to `ht_root = root(0, 0)` and `trailer_pk = wots_pk(tree_seed, cm, 0xFF, 0, 0)`.

Compute the recipient digest `H_R` over `Label("hash:recipients")` followed by the exact wire bytes of `R`, including the original Kemeleon encodings and every dummy entry. Placing `H_R` inside `manifest_meta` binds `R` to the sealed manifest directly via SHA-512 collision resistance without relying on `SLH-DSA` message-boundness (§B.3), and because `manifest_meta` does not depend on any plaintext bytes, the sender can sign and emit the entire header before reading the body.

```
H_R           = SHA-512(Label("hash:recipients") ‖ R)
manifest_meta = vk_S ‖ u16(s) ‖ H_R ‖ ht_root ‖ trailer_pk
σ_hdr         = SLH-DSA-SHAKE-256s.Sign(sk_S, cm ‖ manifest_meta, ctx=Label("sig:header"))
manifest      = AES-256-GCM.Seal(a, u96(0), cm, manifest_meta ‖ σ_hdr)
```

| Offset within `manifest` | Bytes | Field |
|---:|---:|---|
| 0 | 64 | Encrypted sender identity `vk_S` |
| 64 | 2 | Encrypted `u16(s)` |
| 66 | 64 | Encrypted recipient digest `H_R` |
| 130 | 32 | Encrypted `ht_root` |
| 162 | 32 | Encrypted `trailer_pk` |
| 194 | 29792 | Encrypted header signature `σ_hdr` |
| 29986 | 16 | GCM tag |

Under a malicious sender, the header `msg[0..h]` binds `(Z, vk_S, R, ht_root, trailer_pk)` without committing to the body ciphertext (a malicious sender retaining `tree_seed` could produce two distinct bodies sharing one header); multi-recipient consistency therefore applies to receivers accepting the same complete message (§§2.4, G.3). Supporting security arguments and concrete cryptographic bounds for encrypted messages are given in Appendices B–G.

## 6. Encrypted message procedures

An operation MUST fail on an I/O error and on invalid input. Partial output MUST NOT be reported as complete.

### 6.1 Encrypt(sender sk_S, recipient targets, plaintext)

Read the plaintext once, in order, and write the ciphertext once, in order. Neither input nor output needs to be seekable; encryption can run from pipe to pipe without knowing the plaintext length in advance using bounded memory (`O(C_SIZE + s·RECIPIENT_ENTRY_SIZE)`).

**Header.**

1. Require a sender signing key `sk_S` with a well-formed associated verification key `vk_S` and well-formed recipient targets `(vk_R, ek_R)` (§4.1). Require `1 ≤ r ≤ MAX_RECIPIENTS` targets and reject the operation if the list contains duplicate recipient targets `(vk_R, ek_R)`. One identity `vk_R` MAY appear in multiple targets with distinct encapsulation keys, and one encapsulation key `ek_R` MAY appear under distinct identities. Include the sender as a recipient only if explicitly listed.
2. Compute `s = max(MIN_PADDED_RECIPIENTS, Padmé(r))` and `h = PREFIX + s·RECIPIENT_ENTRY_SIZE` (§5.1).
3. Using `sk_S`'s associated verification key `vk_S`, generate `Z`, derive `cm, k, a` (§5.2), and construct the `s` recipient entries `R` in wire order along with `H_R = SHA-512(Label("hash:recipients") ‖ R)`.
4. Draw fresh `tree_seed ← RBG(32)`, build root subtree `(0, 0)` to obtain `ht_root = root(0, 0)`, and compute `trailer_pk = wots_pk(tree_seed, cm, 0xFF, 0, 0)` (§5.3). Sign `σ_hdr`, seal `manifest` (§5.4), and write `cm ‖ manifest ‖ R`.

**Chunks (`i = 0, 1, …`), padding, and trailer.** Partition the plaintext (total length `L`, rejecting any input exceeding `MAX_LENGTH`) into `n = max(1, ceil(L / C_SIZE))` consecutive chunks `pt_0, …, pt_{n−1}` (§5.3), with `is_final = 1` for chunk `n − 1` and `is_final = 0` otherwise. (On a non-seekable input of unknown length, an implementation can detect whether a full `C_SIZE`-byte chunk is final by reading one lookahead byte before emitting it.)

For each chunk `i = 0, …, n − 1`:

1. For `ℓ = 1, 2, 3` in order, if `i mod 64^(4 − ℓ) = 0`: build subtree `(ℓ, t_ℓ)` where `t_ℓ = i / 64^(4 − ℓ)`, construct and seal `cert(ℓ, t_ℓ)` using the active parent subtree `(ℓ − 1, ⌊t_ℓ / 64⌋)`, and write `cert(ℓ, t_ℓ)` (§5.3).
2. Encrypt `pt_i` into `ct_i` under `chunk_body_key(i)` (§5.3).
3. Sign `d_i` with WOTS+ at `(3, ⌊i / 64⌋, i mod 64)`, seal `chunk_hdr_i`, and write `chunk_hdr_i ‖ ct_i`.

After emitting the final chunk (`i = n − 1`):

4. Compute `B = L + n·CHUNK_HEADER_SIZE + total_certs(n)·SUBTREE_CERT_SIZE`, `M = h + B + TRAILER_SIZE`, `P = Padmé(M)`, and `p = P − M` (§5.1).
5. Stream `p` fresh `RBG` padding bytes in bounded chunks, writing `padding` while updating `H_pad = SHA-512(Label("hash:padding") ‖ cm ‖ padding)` (§5.3).
6. Sign `d_end` over `u64(L) ‖ H_pad` under `(0xFF, 0, 0)`, seal `trailer` (§5.3), and write `trailer`.

Implementations MAY process independent chunks and subtree leaves in parallel while emitting subtree certificates and chunks in wire order. Each chunk key, CTR keystream position, and WOTS+ leaf MUST be used at most once. On completion or failure, implementations MUST NOT reuse (and SHOULD zeroize) any single-use key material, including `Z`, `tree_seed`, and derived keys.

The completed message occupies exactly `P` bytes.

### 6.2 Decrypt(receiver pairs, acceptable sender identities, msg)

Require a nonempty list of well-formed local receiver pairs `(vk_R, dk_R)` and a nonempty list of well-formed acceptable sender identities `vk_S` (§4.1), rejecting the operation (as a local caller-argument error) if either list contains duplicates—specifically duplicate `(vk_R, ek_R)` pairs (where `ek_R` is the encapsulation key associated with `dk_R`) or duplicate `vk_S`. Read one message in order. The input may be a pipe and its length need not be known in advance.

**Bounds and rejection.** The message ends at EOF; the lengths in the manifest or trailer do not define its boundary. Reject with the opaque error if the message length is known up front and lies outside `[MIN_MESSAGE, MAX_MESSAGE]` or fails `msg_len = Padmé(msg_len)`, if the input exceeds `MAX_MESSAGE`, or if any check below fails.

**Recipient search.** Read `cm` and the sealed manifest. Starting at `PREFIX`, examine at most `MAX_RECIPIENTS` consecutive complete `RECIPIENT_ENTRY_SIZE`-byte candidates up to EOF. When `msg_len` is known up front, recipient search MAY stop earlier after the largest valid padded recipient count `s` satisfying `Padmé(PREFIX + s·RECIPIENT_ENTRY_SIZE + 3·SUBTREE_CERT_SIZE + CHUNK_HEADER_SIZE + TRAILER_SIZE) ≤ msg_len`. A partial candidate at EOF ends the search without adding a match or invalidating an earlier one.

Until the receiver opens the manifest, it does not know where the recipient region ends. Because header verification requires `i < s`, every candidate `0..=i` up to a valid match lies inside `R = msg[PREFIX..h]`: a sequential search can hash each tested candidate directly from memory into `H_R` and discard its bytes without re-reading it from the input. A parallel or speculative read-ahead search that reads past `h` MUST retain any bytes read past `h` (including any partial candidate) for subsequent certificate, chunk, padding, trailer, and EOF verification.

For candidate `i` (split as in §5.2) and each local receiver pair `(vk_R, dk_R)` (with `ek_R` the encapsulation key associated with `dk_R`), compare `rcm_i′ = rcm_i` (which SHOULD be constant-time); if the commitment check or unwrap fails, skip only this combination of candidate and receiver pair.

```
ct_i          = Kemeleon.DecodeCtxt(ec_i)
ss_i          = ML-KEM-1024.Decaps(dk_R, ct_i)
rcm_i′ ‖ w_i  = HKDF(IKM=ss_i, info=Label("kdf:recipient") ‖ cm ‖ vk_R ‖ pkh_kem(ek_R), L=96)
require rcm_i′ = rcm_i
Z             = AES-256-GCM.Open(w_i, u96(0), cm ‖ rcm_i, wrapped_i)
```

For each successful unwrap, derive the message keys, open the manifest, read `vk_S` from the first 64 bytes of `manifest_meta`, and check the message commitment against `vk_S`. Every recipient knows `a`, so opening the manifest alone cannot authenticate the sender.

```
k ‖ a                 = HKDF(IKM=Z, info=Label("kdf:message"), L=64)
manifest_meta ‖ σ_hdr = AES-256-GCM.Open(a, u96(0), cm, manifest)
vk_S                  = manifest_meta[0..64]
s                     = u16(manifest_meta[64..66])
cm′                   = HKDF(IKM=Z, info=Label("kdf:commitment") ‖ vk_S, L=64)
require cm′ = cm
```

A candidate `i` is a **valid match** if the manifest opens, `cm′ = cm` (which SHOULD be compared in constant time), and `i < s`. Candidates whose opened manifest has `i ≥ s` are not valid matches and MUST NOT be selected (in particular, a parallel searcher inspecting a candidate at `i ≥ s` ignores it rather than aborting before an earlier candidate at `i < s` is checked). When multiple entries at indices `< s` match local receiver pairs, all open the same `(Z, vk_S)` and plaintext by message binding (§G.3), so the receiver MAY select any valid match; sequential search stops at the first valid match. Reject if no valid match exists. Once a valid match is selected, if any subsequent check fails, the receiver MUST reject the message without trying another match.

**Header and sender verification.** Using the opened `manifest_meta = vk_S ‖ u16(s) ‖ H_R_claimed ‖ ht_root ‖ trailer_pk` and selected `(i, (vk_R, ek_R), vk_S)`:

1. Require `vk_S` to be in the acceptable sender set, `MIN_PADDED_RECIPIENTS ≤ s ≤ MAX_RECIPIENTS`, `s = Padmé(s)`, and `i < s`. Compute `h` (§5.1).
2. Finish computing `H_R = SHA-512(Label("hash:recipients") ‖ R)` over exactly `msg[PREFIX..h]`. Hash every byte once in wire order, including all dummy entries. For candidates `0..=i`, `H_R` MUST hash the exact in-memory bytes read and tested during recipient search; implementations MUST NOT seek back and re-read already-tested candidates (especially the matched `entry_i`) from a seekable input. If the search read past `h`, hash only the part before `h` and retain the remaining bytes for certificate, chunk, padding, trailer, and EOF verification. Require `H_R = H_R_claimed`.
3. Require `SLH-DSA-SHAKE-256s.Verify(vk_S, cm ‖ manifest_meta, σ_hdr, ctx=Label("sig:header"))`.

Steps 2 and 3 MAY be performed in either order (verifying `σ_hdr` before finishing `H_R` over the remaining tail of `R` past entry `i` avoids reading up to `h` on a forged signature). Until all three steps succeed, implementations MUST NOT release plaintext, manifest metadata, a claimed sender, a matching receiver pair, or an entry index.

**Chunk verification and decryption.** Read using retained bytes first. Implementations MUST decrypt only chunk ciphertext verified in the same buffer. If an implementation pipelines chunk verification and decryption in parallel, it MUST NOT speculatively decrypt any chunk before its full WOTS+/hypertree check passes—including verification of every ancestor subtree certificate from `ht_root` through `root(3, ⌊i / 64⌋)` (never treating an unverified GCM-opened `root_ℓ` as valid)—and it MUST release plaintext strictly in chunk index order `0, 1, 2, …`.

Initialize `cur_root[0] = ht_root` and running plaintext length `L_seen = 0`. For `i = 0, 1, …` (`i < 2^24`) until a chunk has `is_final_i = 1`:
1. For `ℓ = 1, 2, 3` in order, if `i mod 64^(4 − ℓ) = 0`: let `t_ℓ = i / 64^(4 − ℓ)`, read `SUBTREE_CERT_SIZE` bytes into `cert_bytes`, open `root_ℓ ‖ wots_sig ‖ auth_path = AES-256-GCM.Open(subtree_cert_key(ℓ, t_ℓ), u96(0), cm ‖ u8(ℓ) ‖ u32(t_ℓ), cert_bytes)`, verify `(root_ℓ, wots_sig, auth_path)` at `(ℓ − 1, ⌊t_ℓ / 64⌋, t_ℓ mod 64)` against `cur_root[ℓ − 1]` (§5.3), and set `cur_root[ℓ] = root_ℓ`.
2. Read `CHUNK_HEADER_SIZE` bytes into `chunk_hdr_i`, derive `chunk_hdr_key(i) ‖ chunk_body_key(i)` (§5.3), and open `chunk_meta_i ‖ wots_sig_i ‖ auth_path_i = AES-256-GCM.Open(chunk_hdr_key(i), u96(0), cm ‖ u64(i), chunk_hdr_i)`.
3. Parse `u32(len_i) ‖ u8(is_final_i)`. Require `is_final_i ∈ {0, 1}`:
   - If `is_final_i = 0`: require `len_i = C_SIZE` and `i < 2^24 − 1` (so `(i + 1)·C_SIZE < MAX_LENGTH`).
   - If `is_final_i = 1`: require `(i = 0 ∨ len_i > 0)` and `len_i ≤ C_SIZE` (so `i·C_SIZE + len_i ≤ MAX_LENGTH`).
4. Read exactly `len_i` bytes into `ct_i`. Recompute `d_i` (§5.3) and verify `(d_i, wots_sig_i, auth_path_i)` at `(3, ⌊i / 64⌋, i mod 64)` against `cur_root[3]` (§5.3).
5. If `len_i > 0`, decrypt `ct_i` from the verified buffer under `chunk_body_key(i)` and release its plaintext. Add `len_i` to `L_seen`.

**Completion.** Let `n = max(1, ceil(L_seen / C_SIZE))` (equal to the number of verified chunks), `B = L_seen + n·CHUNK_HEADER_SIZE + total_certs(n)·SUBTREE_CERT_SIZE`, `M = h + B + TRAILER_SIZE`, `P = Padmé(M)`, and `p = P − M` (§5.1).
1. Stream all `p` padding bytes in bounded chunks while computing `H_pad′ = SHA-512(Label("hash:padding") ‖ cm ‖ padding)` (§5.3).
2. Read `TRAILER_SIZE` bytes into `trailer`, open `u64(L) ‖ H_pad ‖ wots_sig_end = AES-256-GCM.Open(trailer_key, u96(0), cm, trailer)`, recompute `d_end` over `u64(L) ‖ H_pad` (§5.3), and verify `(d_end, wots_sig_end)` at `(0xFF, 0, 0)` against `trailer_pk`.
3. Require `L = L_seen`, require `H_pad′ = H_pad`, and confirm EOF immediately after byte `P` with no trailing data (both zero unconsumed retained bytes and EOF on the underlying input).

An authenticated prefix MAY be released before the entire message arrives; callers requiring atomic publication should stage the result until completion (§2.5). A sequential reader MUST finish all completion checks before reporting successful EOF, including for empty plaintext.

On complete success, the authenticated plaintext, plaintext length `L`, sender identity `vk_S`, and matched recipient target `(vk_R, ek_R)` are available to the caller. A caller that stops early has only a partial result.

All message format and cryptographic rejections MUST produce the same opaque error, including premature EOF and invalid message lengths. Local caller-argument and operational I/O errors are outside this opaque-rejection requirement.

#### 6.2.1 Authentication without plaintext output

Follow §6.2 through completion, including subtree certificates, chunk WOTS+ proofs, padding, trailer, and EOF verification. Verify every chunk's WOTS+/hypertree proof over `ct_i`, skipping AES-256-CTR decryption of the chunk payloads. Expose `vk_S`, `(vk_R, ek_R)`, and `L` only on complete success.

#### 6.2.2 Authenticated range reads

Require well-formed, duplicate-free receiver pairs and acceptable sender identities as in §6.2. On seekable input, the message extends from the current stream position to EOF, with total length `msg_len` and all offsets below relative to the start of the message. An invalid starting position (such as a stream positioned past EOF) is an operational I/O error rather than a cryptographic or format rejection; implementations MAY report diagnostic details for it outside the opaque-rejection requirement.

Require `MIN_MESSAGE ≤ msg_len ≤ MAX_MESSAGE` and `msg_len = Padmé(msg_len)` before recipient search. Because `msg_len` is known, recipient search MAY apply the §6.2 length-based cap on candidate entries. First verify the header and sender (`σ_hdr`) as in §6.2, computing `H_R` over the in-memory bytes of tested candidates `0..=i` without re-reading them from the input.

Then seek to `msg_len − TRAILER_SIZE`, open `u64(L) ‖ H_pad ‖ wots_sig_end` from `trailer` under `trailer_key` with AD `cm`, and verify `(d_end, wots_sig_end)` over `u64(L) ‖ H_pad` at `(0xFF, 0, 0)` against `trailer_pk` (§5.3) without reading `padding`. Require `0 ≤ L ≤ MAX_LENGTH`, derive `n = max(1, ceil(L / C_SIZE))`, `B = L + n·CHUNK_HEADER_SIZE + total_certs(n)·SUBTREE_CERT_SIZE`, `M = h + B + TRAILER_SIZE`, and `P = Padmé(M)`, and require `msg_len = P`.

These checks apply even to an empty range. Until header, trailer, and message-length authentication succeed, implementations MUST NOT release plaintext, identities, `P`, `L`, or manifest metadata, or return a distinct out-of-range error.

Validate the requested plaintext byte range `[x, x + length)` (requiring `0 ≤ x ≤ L` and `0 ≤ length ≤ L − x`, rejecting offsets past `L` even when `length = 0`) strictly *after* header, trailer, and message-length authentication succeed; implementations MUST NOT short-circuit on out-of-range requests before authentication. Post-authentication range-bound failures are outside the opaque-rejection requirement (noting the length-exposure caveat in §2.5), provided no plaintext, identities, or manifest metadata are released.

A zero-length range, including one at `x = L`, succeeds with an empty result after the checks above without reading any subtree certificate or chunk body. For a nonempty range (`length > 0`), process each chunk `i` from `floor(x / C_SIZE)` through `floor((x + length − 1) / C_SIZE)` as follows:

1. **Slice bounds.** Compute the requested byte slice within chunk `i`:
   ```
   start_i = max(x, i·C_SIZE) − i·C_SIZE
   end_i   = min(x + length, i·C_SIZE + chunk_size(i)) − i·C_SIZE
   ```
2. **Subtree certificates.** Let `t_3 = ⌊i / 64⌋`, `t_2 = ⌊i / 4096⌋`, and `t_1 = ⌊i / 262144⌋`. For `ℓ = 1, 2, 3` in order, if `root(ℓ, t_ℓ)` is not already verified and cached, seek to `cert_offset(ℓ, t_ℓ)` (§5.3), read `SUBTREE_CERT_SIZE` bytes, open `cert(ℓ, t_ℓ)` under `subtree_cert_key(ℓ, t_ℓ)` with AD `cm ‖ u8(ℓ) ‖ u32(t_ℓ)`, verify its WOTS+ signature and authentication path at `(ℓ − 1, ⌊t_ℓ / 64⌋, t_ℓ mod 64)` against `root(ℓ − 1, ⌊t_ℓ / 64⌋)` (where `root(0, 0) = ht_root`), and cache `root(ℓ, t_ℓ)`.
3. **Chunk header and payload verification.** Seek to `chunk_hdr_offset(i)` (§5.3), read and open `chunk_hdr_i` (`chunk_meta_i ‖ wots_sig_i ‖ auth_path_i`) under `chunk_hdr_key(i)` with AD `cm ‖ u64(i)`, and require `len_i = chunk_size(i)` and `is_final_i = [i = n − 1]`. Read `len_i` bytes at `chunk_hdr_offset(i) + CHUNK_HEADER_SIZE`, recompute `d_i`, and verify `(d_i, wots_sig_i, auth_path_i)` at `(3, t_3, i mod 64)` against `root(3, t_3)`.
4. **Partial decryption.** Decrypt `ct_i[start_i..end_i]` from the same verified buffer under `chunk_body_key(i)` using AES-256-CTR keystream bytes `[start_i..end_i)` (starting at block `floor(start_i / 16)` and discarding the leading `start_i mod 16` keystream bytes of that block, §3.1).

On success, the requested plaintext bytes, authenticated sender identity `vk_S`, matched recipient target `(vk_R, ek_R)`, and authenticated plaintext length `L` are available to the caller. Range success authenticates only the requested range (plus the header, accessed subtree certificates, and trailer); it does not check unread chunks or padding and MUST NOT be reported as verification of the complete message.

**Caching and stateful range readers.** Implementations MAY cache verified subtree roots, chunk digests, or verified chunk data, and MAY expose authenticated range access through a stateful seekable reader. Any such reader MUST complete header, sender (`σ_hdr`), trailer, and message-length authentication before exposing metadata or plaintext, MUST serve every returned chunk from a verified buffer—either a cached verified buffer, or when reloading `ct_i` from the input, by recomputing `d_i` over the reloaded buffer and matching the cached verified `(chunk_meta_i, d_i)` under an authenticated `root(3, t_3)` before decrypting from that same buffer—and MUST NOT serve unverified bytes after any cache reuse, authentication failure, or I/O failure. As with one-shot range reads, a stateful reader verifies only the subtree certificates and chunks actually read and skips padding even when read through `L`.

## 7. Detached signatures

Detached signatures authenticate a file separately under an `SLH-DSA-SHAKE-256s` identity key pair `(vk_S, sk_S)` without any ML-KEM confidentiality key. As in §6, every operation MUST fail on an I/O error and on invalid input, and MUST NOT report partial output as complete.

### 7.1 File tree and wire formats

**File tree.** Let `L` be the file length in bytes with `0 ≤ L ≤ 2^64 − 1` (the smaller `MAX_LENGTH` limit applies only to encrypted bodies), and let `n = ceil(L / S)`. Draw a fresh 32-byte public `salt ← RBG(32)` (§8) and use it throughout the tree. For `0 ≤ i < n`, leaf `i` contains the `min(S, L − i·S)` bytes `X_i` starting at file offset `i·S`. Distinct `Label("hash:detached:*")` prefixes separate versions and distinguish leaves, internal nodes, and the empty file:

```
FileLeaf(i, X)        = SHA-512(Label("hash:detached:leaf")  ‖ salt ‖ u64(i) ‖ u64(|X|) ‖ X)
FileNode(left, right) = SHA-512(Label("hash:detached:node")  ‖ salt ‖ left ‖ right)
EmptyFile             = SHA-512(Label("hash:detached:empty") ‖ salt)
```

Use the compact tree shape of [RFC9162, §2.1.1]. The root of an empty file is `EmptyFile`. A subtree with one leaf has root `FileLeaf(i, X_i)`, using its index in the whole file. For a subtree of `m > 1` leaves, let `k` be the largest power of two strictly less than `m`. Split the subtree into the first `k` leaves and the remaining `m − k`. Its root is `FileNode(left, right)` over the two subtree roots in that order.

For example, to compute the root in a single pass without knowing `L` in advance, an implementation can push each leaf hash onto a stack, repeatedly combining the top two subtrees whenever they have equal leaf counts (older subtree on the left), and combine any remaining subtrees from right to left at EOF.

**Wire encodings.** Sign the same 104-byte transcript `salt ‖ u64(L) ‖ root` in both encodings under context `Label("sig:detached")`. Prefix each encoding with a 1-byte type tag (`u8(0)` for **flat**, `u8(1)` for **indexed**) followed by `vk_S` so a verifier can determine the encoding and locate the signer identity in `O(1)`:

```
σ       = SLH-DSA-SHAKE-256s.Sign(sk_S, salt ‖ u64(L) ‖ root, ctx=Label("sig:detached"))
flat    = u8(0) ‖ vk_S ‖ salt ‖ σ
indexed = u8(1) ‖ vk_S ‖ salt ‖ σ ‖ u64(L) ‖ root ‖ outboard
```

| Offset | Bytes | Field | Encoding |
|---:|---:|---|---|
| 0 | 1 | Encoding tag (`0` = flat, `1` = indexed) | both |
| 1 | 64 | Signer verification key `vk_S` | both |
| 65 | 32 | Public `salt` | both |
| 97 | 29792 | Signature `σ` | both |
| 29889 | 8 | File length `u64(L)` | indexed |
| 29897 | 64 | File tree `root` | indexed |
| 29961 | `D·max(n − 1, 0)` | Preorder internal nodes `outboard` | indexed |

**Outboard index.** In the indexed encoding, the index begins at byte `29,889` with `u64(L)` and the 64-byte `root`. The `outboard` begins at byte `29,961` and contains only the internal nodes, in preorder [Bao]. For each internal node, write the `D`-byte pair `left ‖ right`, followed by the nodes of the left subtree and then those of the right subtree. The file supplies the leaves. There are `max(n − 1, 0)` internal nodes, so the outboard is empty for both empty and single-leaf files, giving total indexed length `29,961 + D·max(n − 1, 0)` bytes.

For example, with three leaf hashes `a`, `b`, and `c`, let `p = FileNode(a, b)`. The root is `FileNode(p, c)` and the outboard is `p ‖ c ‖ a ‖ b`.

**Stripping and rebuilding the index.** Anyone holding the file can add or remove the index without the signing key and without randomness (§8):
- **Stripping:** Read the 29,889-byte prefix, require the leading encoding tag to be `u8(1)` (or `u8(0)` idempotently; reject any other value), replace the leading byte with `u8(0)`, and emit `u8(0) ‖ vk_S ‖ salt ‖ σ`. Stripping does not require the file and need not verify `σ` or inspect any trailing index bytes.
- **Rebuilding:** Accept either a flat encoding (`u8(0)`) or an already-indexed encoding (`u8(1)`) idempotently, rejecting any other leading tag. For `u8(0)`, require EOF immediately after byte `29,889` with no trailing data; for `u8(1)`, require a well-formed indexed header and exact total length `29961 + D·max(ceil(L_hdr / S) − 1, 0)` (with `L_hdr` read from bytes `[29889..29897)`). Extract `vk_S` (`[1..65)`), `salt` (`[65..97)`), and `σ` (`[97..29889)`), recompute `L`, `root`, and `outboard` from the file using `salt` (for `u8(1)`, also require `L = L_hdr` and `root` to match bytes `[29897..29961)`), and verify `SLH-DSA-SHAKE-256s.Verify(vk_S, salt ‖ u64(L) ‖ root, σ, ctx=Label("sig:detached"))` before emitting `u8(1) ‖ vk_S ‖ salt ‖ σ ‖ u64(L) ‖ root ‖ outboard` (failing without reporting output as complete if verification fails). A signer or index builder reading a pipe can stage the child hash pairs until the final tree shape is known, then emit them in preorder.

### 7.2 Sign(sk_S, file, encoding)

Require a signing key `sk_S` with a well-formed associated verification key `vk_S` (§4.1) and an encoding choice (**flat** or **indexed**). Draw a fresh 32-byte `salt ← RBG(32)` (§8). Read the file once to EOF, counting `L` (`0 ≤ L ≤ 2^64 − 1`) and computing `root` (and `outboard` if indexed) as in §7.1. Using `vk_S`, compute `σ` and emit `flat` or `indexed` (§7.1).

### 7.3 Verify(acceptable signer identities, file, signature)

Require a nonempty set of well-formed acceptable signer identities `vk` (§4.1; duplicate entries MAY be accepted) and one signature. Both `file` and `signature` extend from their starting positions to EOF (callers verifying embedded data bound each input accordingly).

**Signer lookup and encoding.** Read the 1-byte encoding tag (`0` = **flat**, `1` = **indexed**; reject any other value), then the 64-byte `vk_S`, 32-byte `salt`, and 29,792-byte `σ`. Require `vk_S` to be in the acceptable signer set. A verifier MUST NOT fall back to flat verification on an indexed tag (`1`).

```
SLH-DSA-SHAKE-256s.Verify(vk_S, salt ‖ u64(L) ‖ root, σ, ctx=Label("sig:detached"))
```

**Flat (tag `0`).** Require EOF on `signature` immediately after byte `29,889` with no trailing data. Read the entire file once to EOF, counting bytes `L` and computing `root` as in §7.1 with `salt`. Verify the signature above using the resulting `L` and `root`. Until complete verification succeeds, the verifier MUST NOT release `L`, the signer identity, or any file bytes as authenticated.

**Indexed (tag `1`).** Read `u64(L)` and `root` from bytes `[29889..29961)` and verify the signature above. For `L = 0`, also require `root = EmptyFile`. Compute `n = ceil(L / S)` (with `max(n − 1, 0) = 0` when `n = 0`). Until these checks succeed, the verifier MUST NOT release `L`, the signer identity, or any file bytes. The signed length determines the entire tree shape. For a nonempty file, traverse the tree in preorder starting with the signed root as the expected hash:

- **Internal node.** Read exactly `D` bytes from the outboard. Split them into `left` and `right` and require `FileNode(left, right)` to equal the expected hash before using either child. Visit the two subtrees in order with their respective expected hashes.
- **Leaf.** Read exactly `min(S, L − i·S)` bytes from the file into `X_i`. Require `FileLeaf(i, X_i)` to equal the expected hash. Release bytes only from the verified buffer.

Complete verification of an indexed signature requires every node and leaf to verify, exactly `L` file bytes, and exactly `29961 + D·max(n − 1, 0)` signature bytes. For `L = 0`, require an empty file and exactly `29,961` signature bytes. A sequential reader MUST finish these checks before reporting successful EOF, including for an empty file. A later failure does not invalidate an earlier authenticated release.

On complete success, the authenticated signer identity `vk_S`, file length `L`, and verified bytes are available to the caller.

**Single-pass streaming and staging.** Both `file` and `signature` MAY be read sequentially in a single pass from non-seekable streams without buffering either input in memory. Flat signatures cannot authenticate any bytes until EOF, whereas indexed signatures authenticate each leaf incrementally as it is verified. Callers that need to retain a non-seekable stream atomically should stage the bytes privately while verifying and discard staged data on any error (§2.5).

**Error reporting.** Because detached signatures carry public `vk_S`, encoding tag, and (when indexed) `L` with no confidentiality or recipient-privacy goal, verifiers are not required to collapse rejections into a single opaque error; every failure MUST still fail without reporting partial output as complete.

#### 7.3.1 Authenticated range reads

Require well-formed acceptable signer identities as in §7.3, seekable inputs, and an indexed signature (encoding tag `1`). Each input extends from its starting position to EOF, with total lengths `file_len` and `sig_len` and all offsets below relative to the start of `file` and `signature`, respectively. An invalid starting position on either seekable stream (such as a stream positioned past EOF) is an operational I/O error rather than a cryptographic or format failure, and implementations MAY return diagnostic details for it.

1. **Header, signature, and lengths.** Require the leading tag to be `1` and `vk_S` to be in the acceptable signer set. Verify the signature over `salt ‖ u64(L) ‖ root` as in §7.3 (including `root = EmptyFile` when `L = 0`), compute `n = ceil(L / S)`, and require `file_len = L` and `sig_len = 29961 + D·max(n − 1, 0)`.
2. **Post-authentication range validation.** Validate the requested file byte range `[x, x + length)` (requiring `0 ≤ x ≤ L` and `0 ≤ length ≤ L − x`, rejecting offsets past `L` even when `length = 0`) strictly *after* step 1 succeeds; implementations MUST NOT short-circuit on out-of-range requests using an unauthenticated `L` or release metadata before authentication succeeds. As in §7.3, verifiers MAY distinguish post-authentication out-of-bounds range failures from signature or index verification failures, provided signature authentication runs first.
3. **Empty ranges.** A zero-length range (`length = 0`, including at `x = L`) succeeds after steps 1–2 without tree traversal.

For a nonempty range (`length > 0`), visit each leaf `i` from `floor(x / S)` through `floor((x + length − 1) / S)`. Start at the signed root (`base = 0`, `m = n` leaves, outboard offset `a = 0`, signature byte offset `29,961 + a`). At an internal node covering leaves `[base, base + m)` with `m > 1` at outboard offset `a`, verify the pair as in §7.3 and split the subtree into `k` and `m − k` leaves as in §7.1:
- The left subtree covers `[base, base + k)` and starts at outboard offset `a + D` (with `k` leaves and `k − 1` internal nodes).
- The right subtree covers `[base + k, base + m)` and starts at outboard offset `a + k·D` (with `m − k` leaves).

Follow the left child if `i < base + k` (setting `m = k`, `a = a + D`); otherwise follow the right child (setting `base = base + k`, `m = m − k`, `a = a + k·D`). A single leaf (`m = 1`) consumes no outboard bytes.

Read the entire leaf (`leaf_len = min(S, L − i·S)` bytes) at file offset `i·S`, verify `FileLeaf(i, X_i)` against the expected hash, and release the requested slice `[max(x, i·S) − i·S .. min(x + length, i·S + leaf_len) − i·S)` from that same buffer. Implementations MAY cache verified internal node hashes authenticated under the signed root, and MUST reverify any reloaded leaf or node data against its authenticated hash or the original signed root before releasing bytes. On success, the requested file bytes, authenticated signer identity `vk_S`, and authenticated file length `L` are available to the caller. Range success authenticates only the requested range and its path and MUST NOT be reported as verification of the complete file or index.

## 8. Randomness

- **Required `RBG` draws.** All unpredictable protocol values—detached signature `salt`, master secret `Z`, ephemeral hypertree `tree_seed`, recipient placement, ML-KEM encapsulation, Kemeleon encoding, dummy entries (§5.2), trailing message padding (§5.3), and `SLH-DSA` hedged `addrnd`—MUST be drawn freshly from `RBG` (§3.1). Each detached signing operation MUST draw its `salt` independently of `addrnd`. Adding or removing an index uses no randomness. An `RBG` failure (including insufficient output) MUST fail the operation.
- **Unbiased non-power-of-two sampling.** All uniform draws over non-power-of-two ranges (recipient placement and Kemeleon encoding) MUST be unbiased (for example, via rejection sampling from `RBG` rather than naive modulo reduction).
- **Kemeleon randomness.** Drawing Kemeleon encoding randomness from `RBG` (rather than a public or deterministic source) satisfies [Kemeleon, §6.2]. Because `a[j]` and `m` are deterministically recoverable from the public wire bytes `ec_i`, Kemeleon encoding does not require constant-time arithmetic; predictable or biased Kemeleon randomness (or exposing which slots invoke Kemeleon) affects only ciphertext pseudorandomness and recipient privacy (outsider recipient anonymity and privacy against co-recipients, by distinguishing real entries from uniform dummy entries), not confidentiality, sender anonymity, or authenticity.

A sender MUST NOT reuse `Z`, `tree_seed`, encapsulation state, or manifest/subtree/chunk encryption state, including after interrupted writes, retries, or VM snapshot rollbacks/clones. Reusing `Z` or any subkey breaks AES-GCM integrity and AES-CTR confidentiality (since every GCM seal uses `u96(0)` and every CTR stream starts at `u128(0)`), and reusing `tree_seed` with a different message or chunk breaks one-time WOTS+ unforgeability. Implementations MUST NOT reuse (and SHOULD zeroize) `tree_seed` and other single-use key material after completion or failure. Each CTR keystream position and each WOTS+ leaf is strictly single-use (§5.3).

## 9. Versioning

This specification defines version 1 (v1) of the encrypted message and detached signature formats. The sender and receiver select the protocol suite out of band. Neither encrypted messages nor detached signatures carry an in-band version byte (the detached signature's leading byte selects flat vs. indexed encoding only). Version-specific `Label` values (§3.1) distinguish all `kdf:`, `hash:`, and `sig:` domains across encrypted messages and detached signatures. Incompatible formats MUST use distinct version prefixes. Dual-version deployments sharing keys MUST NOT silently accept downgraded protocol versions when deprecating a version for security reasons.

## 10. References

### Standards

- **[FIPS180-4]** NIST. *Secure Hash Standard (SHS)*. FIPS 180-4, August 2015. https://doi.org/10.6028/NIST.FIPS.180-4
- **[FIPS197]** NIST. *Advanced Encryption Standard (AES)*. FIPS 197, November 2001, updated May 2023. https://doi.org/10.6028/NIST.FIPS.197-upd1
- **[FIPS203]** NIST. *Module-Lattice-Based Key-Encapsulation Mechanism Standard*. FIPS 203, August 2024. https://doi.org/10.6028/NIST.FIPS.203
- **[FIPS205]** NIST. *Stateless Hash-Based Digital Signature Standard*. FIPS 205, August 2024. https://doi.org/10.6028/NIST.FIPS.205
- **[SP800-38A]** M. Dworkin. *Recommendation for Block Cipher Modes of Operation: Methods and Techniques*. NIST SP 800-38A, December 2001. https://doi.org/10.6028/NIST.SP.800-38A
- **[SP800-38D]** M. Dworkin. *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*. NIST SP 800-38D, November 2007. https://doi.org/10.6028/NIST.SP.800-38D
- **[RFC2104]** H. Krawczyk, M. Bellare, R. Canetti. *HMAC: Keyed-Hashing for Message Authentication*. RFC 2104, February 1997. https://www.rfc-editor.org/rfc/rfc2104
- **[RFC2119]** S. Bradner. *Key words for use in RFCs to Indicate Requirement Levels*. BCP 14, RFC 2119, March 1997. https://www.rfc-editor.org/rfc/rfc2119
- **[RFC5869]** H. Krawczyk, P. Eronen. *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*. RFC 5869, May 2010. https://www.rfc-editor.org/rfc/rfc5869
- **[RFC8174]** B. Leiba. *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*. BCP 14, RFC 8174, May 2017. https://www.rfc-editor.org/rfc/rfc8174
- **[RFC8391]** A. Huelsing, D. Butin, S. Gazdag, J. Rijneveld, and A. Mohaisen. *XMSS: eXtended Merkle Signature Scheme*. RFC 8391, May 2018. https://www.rfc-editor.org/rfc/rfc8391
- **[RFC9162]** B. Laurie, E. Messeri, and R. Stradling. *Certificate Transparency Version 2.0*. RFC 9162, December 2021, §2.1.1. https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.1
- **[CNSA2]** NSA. *Announcing the Commercial National Security Algorithm Suite 2.0*. Cybersecurity Advisory PP-22-1338, Ver. 1.0, September 2022. https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF

### Papers, reports, and related specifications

- **[Kemeleon]** F. Günther, D. Stebila, and S. Veitch. *Kemeleon Encodings*. Internet-Draft, draft-irtf-cfrg-kemeleon-02, July 2026 (pinned revision). https://www.ietf.org/archive/id/draft-irtf-cfrg-kemeleon-02.html
- **[GSV24]** F. Günther, D. Stebila, and S. Veitch. *Obfuscated Key Exchange*. CCS 2024, full version of 28 April 2026. https://opencryptology.org/2024/1086/versions/20260428T172000Z.pdf
- **[Xag22]** K. Xagawa. *Anonymity of NIST PQC Round 3 KEMs*. EUROCRYPT 2022, full version of 14 January 2024. https://opencryptology.org/2021/1323/versions/20240114T061328Z.pdf
- **[AAB+24]** J. B. Almeida et al. *Formally Verifying Kyber, Episode V: Machine-Checked IND-CCA Security and Correctness of ML-KEM in EasyCrypt*. Cryptology ePrint Archive, 2024/843. https://eprint.iacr.org/2024/843
- **[Ste26]** D. Stehlé. *ML-KEM's Failure Probability is Tiny, Provably*. Cryptology ePrint Archive, 2026/3104. https://eprint.iacr.org/2026/3104
- **[BHK+19]** D. J. Bernstein, A. Hülsing, S. Kölbl, R. Niederhagen, J. Rijneveld, and P. Schwabe. *The SPHINCS+ Signature Framework*. CCS 2019. https://eprint.iacr.org/2019/1086
- **[HK22]** A. Hülsing and M. Kudinov. *Recovering the Tight Security Proof of SPHINCS+*. ASIACRYPT 2022. https://eprint.iacr.org/2022/346
- **[BDH+24]** M. Barbosa, F. Dupressoir, A. Hülsing, M. Meijers, and P.-Y. Strub. *A Tight Security Proof for SPHINCS+, Formally Verified*. ASIACRYPT 2024. https://eprint.iacr.org/2024/910
- **[KWW26]** M. Kudinov, B. Wagner, and E. Wambsgans. *The Exact Bit Security of Hash-Based Signatures*. Cryptology ePrint Archive, 2026/2626. https://eprint.iacr.org/2026/2626
- **[PURBs]** K. Nikitin et al. *Reducing Metadata Leakage from Encrypted Files and Communication with PURBs*. PoPETs 2019, §4.4. https://petsymposium.org/popets/2019/popets-2019-0056.pdf
- **[Bao]** J. O'Connor. *Bao specification*. Preorder traversal, outboard encoding, and verified streaming (Section 7.1 defines the detached tree shape, wire format, and hash functions for Actual Trash). https://github.com/oconnor663/bao/blob/master/docs/spec.md
- **[AHU19]** A. Ambainis, M. Hamburg, and D. Unruh. *Quantum Security Proofs Using Semi-classical Oracles*. CRYPTO 2019. https://www.shiftleft.org/papers/semiclassical/semiclassical.pdf
- **[HI21]** A. Hosoyamada and T. Iwata. *On Tight Quantum Security of HMAC and NMAC in the Quantum Random Oracle Model*. Cryptology ePrint Archive, 2021/774, full version of 14 January 2024. https://opencryptology.org/2021/774/versions/20240114T061328Z.pdf
- **[BCFG25]** M. Backendal, S. Clermont, M. Fischlin, and F. Günther. *Key Derivation Functions Without a Grain of Salt*. EUROCRYPT 2025, full version, Appendix E.3. https://eprint.iacr.org/2025/657.pdf#page=45
- **[MV04]** D. A. McGrew and J. Viega. *The Security and Performance of the Galois/Counter Mode (GCM) of Operation*. Cryptology ePrint Archive, 2004/193, full version. https://eprint.iacr.org/2004/193.pdf

## Appendix A. Test vectors

Test vector suites should cover both encodings of detached signatures (§7), stream subkeys (§5.3), WOTS+/hypertree proofs (§5.3), complete encrypted messages (§§5–6), and domain/context-separation rejections.

For detached signatures, record the signer key pair `(vk, sk)`, `salt`, `SLH-DSA` `addrnd`, file length, leaf hashes, root, and both encodings. Include empty files, partial and full leaves, and trees with three and five leaves. Check that stripping and rebuilding the index reproduces the exact bytes. Test invalid indexes, wrong file lengths, ranges crossing a subtree boundary, and failure after a verified prefix.

To generate additional independent test vectors for encrypted messages, record enough information to reproduce each message:

- Record the sender key pair `(vk_S, sk_S)`, recipient targets `(vk_R, ek_R)` and positions, `Z`, `tree_seed`, encapsulation inputs (the 32-byte FIPS 203 `m` for `ML-KEM-1024.Encaps_internal`), Kemeleon encoding randomness, dummy entry contents, trailing padding bytes (or deterministic public generator), `SLH-DSA` `addrnd` for `σ_hdr`, `P`, `L`, and `s`.
- Compare intermediate keys, `H_R`, `ht_root`, `trailer_pk`, subtree roots, boundary certificates, chunk offsets, chunk headers, ciphertext, padding, `H_pad`, trailer, manifest, and complete message.
- Include empty files, an exact zero-padding boundary (`L = 753` at `s = 8`), partial and full chunk boundaries (`L = C_SIZE` and `L = C_SIZE + 1`), a 64-chunk layer-3 subtree boundary (`L = 64·C_SIZE + 1`), identity-misbinding rejections (`ek_R` paired with wrong `vk_R`), corrupted subtree certificates, chunk headers, padding, or trailers, and truncation before and after the last plaintext byte.

These layout examples use byte lengths with mandatory Padmé padding (`s = max(8, Padmé(r))` and `P = Padmé(M)`). Adding one plaintext byte at `L = C_SIZE` (16 MiB) introduces only a new chunk header (`2,357` bytes), absorbed within the same 512 KiB Padmé bucket (`P = 17,301,504`). Crossing chunk `64` (`L = 64·C_SIZE + 1`) adds one new layer-3 subtree certificate (`2,384` bytes) and chunk header (`2,357` bytes), also absorbed within the same 32 MiB Padmé bucket (`P = 1,107,296,256`).

| Padded recipient count s | Plaintext L | Header h | Chunks n | Subtree certs | Body B | Trailer T | Unpadded M | Total P | Padding p |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 8 | 0 | 46898 | 1 | 3 | 9509 | 2232 | 58639 | 59392 | 753 |
| 8 | 753 | 46898 | 1 | 3 | 10262 | 2232 | 59392 | 59392 | 0 |
| 8 | 16777216 | 46898 | 1 | 3 | 16786725 | 2232 | 16835855 | 17301504 | 465649 |
| 8 | 16777217 | 46898 | 2 | 3 | 16789083 | 2232 | 16838213 | 17301504 | 463291 |
| 10 | 1073741824 | 51106 | 64 | 3 | 1073899824 | 2232 | 1073953162 | 1107296256 | 33343094 |
| 10 | 1073741825 | 51106 | 65 | 4 | 1073904566 | 2232 | 1073957904 | 1107296256 | 33338352 |
| 4096 | 281474976710656 | 8648050 | 16777216 | 266304 | 281515155477504 | 2232 | 281515164127786 | 285873023221760 | 4357859093974 |

## Appendix B. Security model and supporting arguments

This appendix defines the common experiment setting (§B.1) and privacy comparison framework (§B.2) shared across Appendices C–H, followed by four supporting cryptographic results: binding and signature unforgeability (§B.3), ML-KEM strong pseudorandomness (§B.4), Kemeleon ciphertext uniformity (§B.5), and concrete pseudorandomness bounds (§B.6). A formal proof of the protocol is outside the scope of this document.

### B.1 Common experiment setting

The definitions in Appendices C–H give the adversary the most permissive application access described in §2.2. The receiver restriction in §B.2 applies only to privacy comparisons.

**Sender operations.** The adversary can request fresh encryptions and detached signatures offline on complete inputs of its choice under honest identity keys. The padded recipient count `s` and total length `P` are determined by §5.1 from the recipient target count and plaintext length. It sees the finished message. Intermediate streaming writes before completion are outside the experiment.

**Receiver operations.** The adversary can request decryption, authentication, and range reads on complete messages of its choice. It chooses both key sets and sees each operation's released metadata, plaintext, and completion or rejection status.

**Receiver pairs.** For each receiver pair, the adversary either pairs a well-formed identity `vk_R` with an honest confidentiality key held by the experiment (granting access to its decapsulation operation only) or supplies its own `ML-KEM-1024` decapsulation key `dk_R` and associated well-formed `ek_R` (§4.1). Recipient targets `(vk_R, ek_R)` for encryption and acceptable sender identities `vk_S` for verification may use any well-formed public keys (§4.1).

**Request bound.** Let `Q` be a fixed positive integer bounding the total number of receiver requests over the entire interaction (with each request's local receiver-pair count counted in the total simulation query budgets of §C.2).

**Keys and disclosure.** As assumed in §2.1, the experiment models each honest identity key pair and each honest confidentiality key pair as an independent draw from standard FIPS 205 or FIPS 203 key generation. The adversary receives all public keys and retains its own key material. Because honest keys are independent, disclosing an identity signing key `sk` reveals nothing about any decapsulation key `dk`, and disclosing a decapsulation key `dk` reveals nothing about any identity signing key `sk` or any other confidentiality key.

### B.2 Privacy comparisons

For each privacy target in Appendices C–F, the adversary chooses two valid alternatives with the same transmitted length `P`. It receives a fresh sample from one of them, chosen with equal probability. It can make requests before and after receiving the sample. The target is that it can do no better than guess which alternative was chosen, apart from a negligible advantage.

**Header cutoff.** As defined in §5, the header is `msg[0..h]` (excluding body ciphertext, subtree certificates, chunk headers, padding, and the trailer). Before sampling either alternative, set `t` to the shorter of the two header lengths `h`. For ciphertext pseudorandomness (Appendix F), set `t = h` for the candidate encryption. In both cases the same `t` applies whichever alternative the experiment samples.

**Receiver access.** Exclude a request if its input starts with the first `t` bytes of the sample, even if later bytes change or are missing. This applies to every key set and receiver operation, including empty ranges. An excluded request yields only the usual opaque rejection. Process a message normally if it ends before `t` bytes or differs within those bytes.

This restriction applies only to privacy comparisons. Implementations follow §6.2 without the exclusion.

### B.3 Binding and signature unforgeability

- **Binding with adversarial keys.** With a fixed extract salt, HKDF's first full output block binds the input secret and `info` under collision resistance of the underlying hash [BCFG25, Appendix E.3]. Both `cm` and `rcm_i` retain that entire 64-byte block [RFC5869, §2.3]. Since `info` includes raw `vk_S` for `cm` and `cm ‖ vk_R ‖ pkh_kem(ek_R)` for `rcm_i`, SHA-512 collision resistance against the §2.2 adversary binds `cm` to `(Z, vk_S)` and `rcm_i` to `(ss_i, cm, vk_R, ek_R)`, even for adversarially chosen inputs. Recipient binding therefore requires no GCM key commitment.
- **Header binding without signature message-boundness.** `manifest_meta` directly carries `H_R = SHA-512(Label("hash:recipients") ‖ R)` alongside `vk_S`, `s`, `ht_root`, and `trailer_pk` (§5.4). Keeping the original sealed `manifest` (under fixed `a` and `cm`) therefore fixes `manifest_meta` and `σ_hdr` by deterministic GCM opening, and `H_R` directly fixes the exact bytes of `R` under SHA-512 collision resistance—even when `sk_S` is disclosed—without relying on message-boundness of `SLH-DSA`'s `H_msg` compression. Conversely, for fixed `cm ‖ manifest_meta` and `σ_hdr`, sealing `manifest_meta ‖ σ_hdr` under `(a, u96(0), cm)` reproduces the exact header `msg[0..h]` (§B.2).
- **Ephemeral WOTS+ and hypertree binding.** For a fixed `cm` and fresh 32-byte `tree_seed`, each WOTS+ leaf `(layer, tree, leaf)` signs at most one 32-byte digest (`root(ℓ, t_ℓ)`, `d_i`, or `d_end`). Under PRF security of `PRF_sk`, tweakable one-wayness/undetectability and decisional second-preimage resistance of `F` (`SM-UD` and `SM-DSPR`), and tweakable second-preimage resistance (`SM-TCR`) of `F`, `T_pk`, and `H_node` [BHK+19] [HK22] [BDH+24] (all satisfied when `SHA-512_256t` is modeled as a QRO, with QRO programming of `cm = HKDF(Z, ...)` in insider authenticity where co-recipients recover `Z`), WOTS+ and the 4-layer hypertree are strongly unforgeable (SUF-CMA): given the one legitimate signature on `M`, forging a signature on `M′ ≠ M` requires either inverting a hidden chain step in `F` or finding a second preimage in `F`, `T_pk`, or `H_node`, and forging a distinct `(wots_sig′, auth_path′) ≠ (wots_sig, auth_path)` on the same `M` requires finding a second preimage in `F`, `T_pk`, or `H_node` under the fixed `cm[0..32]` and address.
- **Hedged `SLH-DSA-SHAKE-256s` strong unforgeability (SUF-CMA).** Tight existential unforgeability (EUF-CMA) of `SLH-DSA-SHAKE-256s` [FIPS205] against the §2.2 adversary follows from [BHK+19], [HK22], and [BDH+24], with FIPS 205 pure-mode framing `M′ = u8(0) ‖ u8(|ctx|) ‖ ctx ‖ M` separating `Label("sig:header")` from `Label("sig:detached")` (see also [KWW26] for machine-checked classical-ROM SUF-CMA bit-security bounds on SLH-DSA). Modeling `SHAKE256` as a QRO, hedged pure `SLH-DSA-SHAKE-256s` lifts from EUF-CMA to SUF-CMA across `q_sig` signing queries producing `(M_j, ctx_j, σ_j)` with `σ_j = (R_j, SIG_FORS_j, SIG_HT_j)`. Consider any valid forgery `(M*, ctx*, σ*)` absent from the log, with `M*′` its framed message and `σ* = (R*, SIG_FORS*, SIG_HT*)`:
  1. If `(M*, ctx*) ≠ (M_j, ctx_j)` for all `j`, `(M*, ctx*, σ*)` is directly an EUF-CMA forgery [HK22] [BDH+24].
  2. If `(M*, ctx*) = (M_j, ctx_j)` for some `j` and `R* ≠ R_j` for every query `j` on `(M*, ctx*)`, fresh `addrnd ← RBG(32)` per signing call (§§3.1, 8) makes each `(addrnd, M_j′)` distinct outside `addrnd` collisions (`≤ q_sig·(q_sig − 1)/2 · 2^-256`), so after PRF replacement of `PRF_msg` the `R_j` are i.i.d. uniform (repeating with probability at most `q_sig·(q_sig − 1)/2 · 2^-256`). Thus `(R*, M*′)` is a fresh input to `H_msg(R, PK.seed, PK.root, M′)` outside `{(R_j, M_j′)}`, reducing identically to the EUF-CMA proof's interleaved target subset resilience (`ITSR`) of `H_msg` and FORS/hypertree unforgeability (with step 3 covering a differing `SIG_HT*` on an already-signed FORS root at `(idx_tree*, idx_leaf*)`).
  3. If `(M*, ctx*) = (M_j, ctx_j)` and `R* = R_j` for a recorded query `j`, then `H_msg(R*, PK.seed, PK.root, M*′)` deterministically fixes the same `(md, idx_tree, idx_leaf)` as `σ_j`, so `SIG_FORS* ‖ SIG_HT* ≠ SIG_FORS_j ‖ SIG_HT_j`. In FIPS 205 `slh_verify`, verifying `SIG_FORS` (`10,560` bytes) and `SIG_HT` (`19,200` bytes) for fixed `(PK.seed, md, idx_tree, idx_leaf)` evaluates a deterministic hash DAG over every byte of `SIG_FORS ‖ SIG_HT` (with no unverified padding bits in `σ`) terminating at `PK.root`. Tracing upward from the first differing input yields a tweakable second preimage (`SM-TCR` [BHK+19]) in `F`, `H`, `T_22`, or `T_67`—all 256-bit `SHAKE256` calls under distinct `(PK.seed, ADRS)` tweaks, with QROM bound `O(q^2/2^256)`.

### B.4 ML-KEM strong pseudorandomness

**Claim used in §C.2.** Strong pseudorandomness under chosen-ciphertext attack (SPR-CCA) allows the reduction to replace a fresh ML-KEM-1024 output `(ss, ct)` with `(U, S_compr())` for an independent uniform 32-byte `U` [GSV24, Definition 2.11]. The adversary sees the honest raw `ek` and has adaptive classical decapsulation access on every ciphertext except the challenge.

The key-independent simulator `S_compr` compresses five independent uniform polynomials over `ℤ_q` at widths `(11, 11, 11, 11, 5)` and serializes them as in [FIPS203, Algorithm 14] [GSV24, Lemma 2.15].

**Transform and model.** Model `G`, `J`, matrix expansion, and noise expansion as independent quantum random oracles (QROM) [FIPS203, §4.1] [Ste26, §2.2]. Input lengths separate key generation from encapsulation in `G`, distinguish `J` from the SHAKE256 noise expansion shared by key generation and encryption, and—for this protocol's fixed-size signed transcripts (258 B header and 104 B detached)—separate ML-KEM-1024's SHAKE256 inputs (33 bytes for noise expansion and 1,600 bytes for `J`) from SLH-DSA-SHAKE-256s's SHAKE256 inputs (96–2,208 bytes, never 33 or 1,600).

For fixed `ek`, the halves of `G(m ‖ H(ek))` independently supply the shared secret and deterministic encryption coins for a uniform 32-byte `m`. This realizes Xagawa's T followed by SXY, with re-encryption checking and implicit rejection via `J(z ‖ ct)` on the fixed space of 1,568-byte ciphertexts [FIPS203, Algorithms 17–18] [Xag22, Figure 5].

**Ciphertext indistinguishability.** Adapt the randomized K-PKE hybrids of [AAB+24, §4.2] to rank four, assuming quantum hardness of decisional Module-LWE for the seeded matrix and its transpose augmented by one row, and quantum pseudorandomness of the seed and noise expansions.

The first hybrid makes the public polynomial vector uniform. The second adds the encoded message to uniform polynomials, so compression gives exactly `S_compr`. Since `S_compr` ignores `ek`, reverse the first hybrid to restore the honest public key. Count the public-key comparison twice and the ciphertext comparison once.

The same IND-CPA argument implies OW-CPA for uniform `m`, so [Xag22, Theorem D.1] carries ciphertext indistinguishability through T.

**Statistical disjointness.** Fix `ek` and the coins oracle. At most `2^256` ciphertexts can pass re-encryption. Each possible first compressed polynomial has at most `2^256` preimages since each 11-bit coefficient has at most two [FIPS203, Eq. 4.7]. For `S_compr` each preimage has probability `1/q^256`, so the probability of hitting the encryption image is at most `(4/q)^256`. Together with ciphertext indistinguishability this gives strong disjoint simulatability [Xag22, Definitions 2.5–2.6].

**Correctness and reduction losses.** For the average over keys of the maximum K-PKE failure probability over messages with fresh coins, [Ste26, §2.2 and Theorem 2] gives `2^-173.96` under independent sampling. Counting coincident key generation and encryption noise seeds as failures gives `δ_PKE ≤ 2^-173.96 + 2^-256`.

With these premises, [Xag22, Theorem 4.1] gives SPR-CCA. Apply the bounds of [Xag22, Theorems D.1 and 4.1] at each comparison, including the one-wayness, implicit rejection, and correctness losses. Count a query returning both halves of `G(m ‖ H(ek))` against both oracle budgets.

### B.5 Kemeleon ciphertext uniformity

**Recovering the coefficients.** For a uniform coefficient before compression in `S_compr` (§B.4), the probability of a compressed value with `h` preimages is `h/q`. Step 2 of §5.2 chooses each preimage in `[0, q)` with probability `1/h`. At 11 bits each compressed value has 1 or 2 preimages; at 5 bits, zero has 105 preimages and every other value has 104 [FIPS203, Eqs. 4.7–4.8]. Each recovered coefficient therefore has probability `1/q`. Independent sampling in §5.2 recovers five independent uniform vectors.

**Encoding each vector.** Let `U = q^256`, `V = 2^3136`, and `b = V mod U`. A uniform vector gives a uniform residue `x` modulo `U`. Section 5.2 chooses uniformly among its representatives in `[0, V)`. The first `b` residues have `floor(V/U) + 1` representatives and the rest have `floor(V/U)`.

Within each residue class the conditional distribution agrees with uniform bytes. Summing the excess probability over the `U − b` smaller classes gives exact statistical distance `δ = b·(U − b)/(U·V) ≈ 2^-143.571`. Fixed-width little-endian serialization preserves this distance.

### B.6 Concrete pseudorandomness bounds

**Kemeleon.** The encoding term (§B.5) is at most `5δ` per real recipient entry (approximately `2^-141.249`) and `5·E[r]·δ ≤ 5·MAX_RECIPIENTS·δ` per side for an adaptively chosen set of `r` recipient targets. Because §C.2 restores ordinary decapsulation under `S_compr` before switching all `r` selected encodings to uniform bytes in one step—and the pre-sample transcript is independent of those encodings—this term does not scale with the total number of eligible confidentiality keys `N`, and the single combined-event `Bad` coupling (§C.2) adds no extra factor of two. At `MAX_RECIPIENTS = 4096`, every valid message clears 128-bit concrete statistical bounds (`≤ 2^-128`): the Kemeleon encoding bound is at most `5·4096·δ ≈ 2^-129.249` one-sided (Appendix F) and `≤ 10·4096·δ ≈ 2^-128.249` two-sided (§C.2, Appendix E, or across two disjoint 4,096-recipient sets in Appendix D).

**AES switching.** Let `b_j` count the AES blocks used under each `chunk_body_key` segment (trailing padding is drawn directly from `RBG` and uses no AES calls). Each `b_j ≤ 2^20`, and the total across all `≤ 2^24` payload chunks is at most `2^44` (`L ≤ 2^48`), contributing at most `2^44·(2^20 − 1)/2^129 = 2^-65 − 2^-85`. For GCM seals under independent keys:
- Each 64-byte recipient wrap uses 6 AES blocks (`6·5/2^129 ≈ 2^-124.09`, summing to `E[r]·30/2^129 ≤ 4096·30/2^129 ≈ 2^-112.09` per side without scaling with `N`).
- The 29,986-byte manifest uses 1,877 AES blocks (`1877·1876/2^129 ≈ 2^-107.25` per seal).
- Each sealed chunk header (at most `2^24` chunks) uses 149 AES blocks under `chunk_hdr_key(i)`, each sealed subtree certificate (at most `266,304` certificates) uses 150 AES blocks under `subtree_cert_key(ℓ, t_ℓ)`, and the trailer uses 141 AES blocks under `trailer_key`, contributing at most `(2^24·149·148 + 266304·150·149 + 141·140)/2^129 < 2^-90.5`.

Because the `2^-85` margin absorbs all GCM switching terms, the combined permutation-to-function switching term per message remains strictly below `2^-65`. (In the computational AES reduction, a `65·2^42`-byte message uses up to `~2^25.0` independent AES-256 keys across recipient wraps, manifest, payload, chunk headers, subtree certificates, and trailer, incurring a `~2^25.0 · Adv_AES` multi-key factor.)

These terms accumulate across messages and across both sides of a two-sided comparison. Common-`s` recipient privacy (Appendix D) avoids bulk AES-CTR and manifest switching, incurring up to `8192·30/2^129 ≈ 2^-111.09` in recipient-wrap GCM switching across two disjoint 4,096-recipient sets. Sender anonymity (Appendix E) avoids bulk AES-CTR, chunk-header, subtree-certificate, and trailer switching (since the ephemeral hypertree and `RBG` padding are independent of the sender identity), incurring per side only manifest switching (`~2^-107.25`), wrap switching (`≤ 2^-112.09` at 4,096 recipients), and the manifest GHASH integrity term (`1876·Q/2^128` in `RF_{a*}`). Full-message pseudorandomness at `65·2^42` bytes remains limited by AES-256's 128-bit block size (`< 2^-65` per message, `< 2^-64` across two-sided full-message comparisons).

## Appendix C. Confidentiality

### C.1 Outsider and insider confidentiality

Fix an honest sender identity `vk_S` (§B.1). After seeing the public keys and making any initial requests (§B.1), the adversary chooses a nonempty set of distinct protected recipient targets `(vk_R, ek_R)`. This choice fixes the recipient targets for both alternatives and determines the disclosures.

- **Outsider confidentiality.** The adversary receives no honest identity signing key or decapsulation key.
- **Insider confidentiality.** The adversary receives every honest identity signing key (including the sender's and targeted recipients') and every non-targeted decapsulation key. Only the decapsulation keys `dk_R` of the protected recipient targets remain secret.

After these disclosures, the adversary chooses two plaintexts whose unpadded message sizes `M_0, M_1` map to the same transmitted length `P = Padmé(M_0) = Padmé(M_1)` under the fixed recipient target set (§5.1). The alternatives may differ in content and plaintext length as long as both yield the same `P`. The sample is an encryption of one alternative (§B.2).

### C.2 Confidentiality argument sketches

#### Insider confidentiality

The insider knows every identity signing key, including the sender's. We cannot rely on signature unforgeability. Consider each candidate plaintext separately. The aim is to reach the same distribution for both, while preserving the adversary's view of receiver operations. All assumptions below concern the adversary in §2.2.

Because honest identity keys and confidentiality keys are independent (§B.1), the argument uses three direct replacements: hide the recipient entries, hide the message keys and manifest, then hide the body (chunks, subtree certificates, chunk headers, padding, and trailer).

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
- **Subtree, chunk, and trailer keys (§5.3).** Under a uniform `k`, jointly replace all `subtree_cert_key(ℓ, t_ℓ)`, `chunk_hdr_key(i) ‖ chunk_body_key(i)`, and `trailer_key` outputs by independent uniform 32-byte keys.

#### GCM under an independent key

**AES comparison.** Assume AES-256 is a pseudorandom permutation against the §2.2 adversary with classical queries to the challenge oracle. Each wrap (6 blocks), subtree certificate (150 blocks), chunk header (149 blocks), trailer (141 blocks), manifest (1,877 blocks), or chunk CTR stream (at most `2^20` blocks) uses its own independent key.

**Ciphertext and tag.** Switch the permutation to a random function, charging the switching cost (§B.6). With the 96-bit zero nonce, the GHASH key, tag mask, and payload masks use distinct AES inputs starting at counters 0, 1, and 2 [SP800-38D, Algorithms 4–5], making ciphertext and tag independent uniform bytes.

**Integrity.** In the random function comparison, apply the forgery bound for almost XOR universal hashing to GHASH after one seal at the same nonce [MV04, Lemmas 2 and 5]. Because every recorded manifest uses the same 64-byte associated data `cm*` and fixed 29,986-byte ciphertext length (1,875 padded blocks), the 4 associated-data blocks and length block cancel in the GHASH difference polynomial, giving forgery probability at most `1876·2^-128` per recorded manifest (or `1880·2^-128` without cancellation). Switching once and taking a union bound over all `≤ Q` recorded manifests gives `Adv_AES + 1877·1876/2^129 + 1876·Q/2^128`.

#### Key hiding and receiver simulation

Write `cm*`, `k*`, and `a*` for the sample's public commitment, stream key, and manifest key. Define the causal receiver simulator `G_1` relative to the real receiver (`G_0`, §B.2) as follows:
- **Pre-sample:** Run §6.2 normally on every receiver request and record its 64-byte commitment.
- **At sample time:** Once `vk_S*` is fixed and `cm*` is derived, if `cm*` matches any recorded pre-sample commitment (event `Pred`), abort the experiment outputting `0`.
- **Post-sample:** Reject every message carrying `cm*` and run §6.2 normally for any other commitment. Privately record each post-sample complete sealed manifest submitted with `cm*` that differs from the sample's sealed manifest, and let `Bad` mean that any recorded manifest opens under `a*` with nonce `u96(0)` and associated data `cm*`.

This simulator is causal even when `vk_S*` is chosen adaptively after pre-sample requests (Appendices E and F), and guarantees `cm ≠ cm*` on every active receiver query in every non-aborted run.

**First observable difference.** Conditioned on `¬Pred`, `G_0` and `G_1` are identical before the sample. After the sample, up to their first observable difference, a permitted request carrying `cm*` would have to pass recipient search, `cm′ = cm*`, `H_R = H_R_claimed`, and header signature verification:

- Except with a SHA-512 collision, message binding (§B.3) forces `cm′ = cm*` to select `(Z*, vk_S*)` and hence `a*` (even if the query used an adversarial or malformed `dk_R`).
- If a different sealed manifest opens under `a*`, `Bad` occurs.
- The original sealed manifest fixes `manifest_meta*`—including `H_R*` directly—and `σ_hdr*`. Except with a SHA-512 collision on `H_R*`, `R*` is fixed byte for byte (§B.3). This reproduces the entire header `msg*[0..h]` (and thus `msg*[0..t]`, since `t ≤ h`), so §B.2 excludes the request without relying on any signature message-boundness assumption.

**Commitment prediction and secret repetition.** Pre-sample commitment prediction (`Pred`) occurs with probability at most `Q·2^-512` plus one message derivation replacement; master-secret `Z` repetition or commitment repetition across `q_enc` other honest encryptions occurs with probability at most `q_enc·2^-512` plus message binding failure (§B.3).

#### Replacing the sample

Let `Win` be the adversary's output event (`b′ = 1`). Because `G_0` and `G_1` agree identically whenever `¬Bad` holds outside `Pred`, `Z`/commitment repetition, and SHA-512 collisions (combined probability `ε_coll`), `Pr[Win ∧ ¬Bad in G_1] − ε_coll ≤ Pr[Win in G_0] ≤ Pr[Win ∨ Bad in G_1] + ε_coll` (where `Win` and `Bad` are `0` on `Pred` abort). Carry the hybrid chain below from `G_1` to the `RF_{a*}` world (`G_2`) separately for the single event `Win ∨ Bad` (upper bound) and `Win ∧ ¬Bad` (lower bound); because both events share the same single-distinguisher hop loss `Δ`, combining them yields `|Pr[Win in G_0] − Pr[Win in G_2]| ≤ Δ + Pr[Bad in G_2] + ε_coll` with only `1×` hop cost per side:

1. **Hide the recipient entries.**
   - **1a. Hybrid ordering and SPR-CCA embedding.** Order the `N` eligible honest confidentiality keys `ek` by key generation and, for each `ek`, order any distinct targets `(vk_R, ek)` using that key canonically by `vk_R` (occurrences `1, …, m ≤ MAX_RECIPIENTS`). Because each honest `ek` is drawn from standard FIPS 203 `ML-KEM-1024` key generation independently of all other keys (§B.1) and every recipient entry uses independent ML-KEM encapsulation randomness (§5.2), step through `(ek, occurrence)` pairs:
     - Embed the target `ek` at generation and answer requests from the start with single-challenge SPR-CCA (§B.4) on `(K*, c*)` for the active occurrence: already-processed occurrences for `ek` use `S_compr()` with detached uniform `(rcm*, w*)` sealing `Z*`, later occurrences for `ek` encapsulate normally using public `ek`, and receiver candidates with `DecodeCtxt(ec′) = c*` route to `K*` (incurring real-branch ML-KEM failure `δ_PKE`).
     - Once the adversary selects the recipient set, if the targeted `(ek, occurrence)` is absent (`¬E_k`), adjacent outer hybrids coincide identically (canceling `Pr[· ∧ ¬E_k]`), so all inner sub-hybrids abort outputting `0` on `¬E_k` before disclosing any non-targeted decapsulation key. Otherwise, the target's decapsulation key remains secret and the reduction discloses every identity signing key and non-targeted decapsulation key.
     - In the `S_compr` branch, the unseen `c*` is hit during pre-sample receiver queries, earlier `S_compr()` occurrences in the sample, or any honest encapsulation to `ek` (later occurrences in the sample or any of the `q_enc` other honest encryptions, all of which lie inside `ek`'s encryption image covered by `(4/q)^256`) with probability at most `(Q + 1)·MAX_RECIPIENTS·(2/q)^256 + (4/q)^256`.
   - **1b. Forward/reverse HKDF and detaching `(rcm*, w*)`.** Keeping `c*`-routing active throughout, apply the recipient HKDF comparison forward (`HKDF(U, ·) → RF(·)`, where `G_1` guarantees `cm ≠ cm*` on every active receiver query in non-aborted runs, avoiding unwrap skipping), detach `(rcm*, w*)` as fresh independent uniform values while keeping `wrapped* = AES-256-GCM.Seal(w*, u96(0), cm* ‖ rcm*, Z*)`, resample `RF` at `cm*`, and apply the **reverse** recipient HKDF comparison (`RF(·) → HKDF(U′, ·)` for a fresh uniform `U′` independent of the sample).
   - **1c. Restoring ordinary decapsulation via `RF_J`.** Restore ordinary decapsulation via two-step `RF_J` decoupling using [AHU19, Theorem 3] (excluding collisions between the target key's FIPS 203 implicit-rejection value `z` and any other honest decapsulation key's `z′`, probability `(N − 1)·2^-256`): (i) replace `J(z ‖ ct′)` on invalid `ct′ ≠ c*` with an independent random function `RF_J(ct′)` (`2·q_J·2^-128`, leaving `z` unused), (ii) swap `U′` with `RF_J(c*)` (`0` loss), (iii) restore `RF_J(·) → J(z ‖ ·)` for all invalid `ct′ ≠ c*` and unconditionally for `c*` (`2·q_J·2^-128`), and (iv) replace `J(z ‖ c*)` with `ML-KEM.Decaps(dk, c*)` via statistical disjointness `(4/q)^256` (§B.4)—totaling `4·q_J·2^-128 + (4/q)^256 + (N − 1)·2^-256`.
   - **1d. Post-loop wrap and Kemeleon replacement.** After all `(ek, occurrence)` hybrids (at most `N·MAX_RECIPIENTS`, or `N` when each `ek` appears at most once), replace all `r` selected recipient wraps under their now-independent uniform keys `w_1, …, w_r` by uniform 80-byte strings in one pass (costing at most `MAX_RECIPIENTS·Adv_AES + E[r]·30/2^129`, without scaling with `N`) and switch all `r` selected `EncodeCtxt(S_compr())` encodings to uniform 1,960-byte strings in one step (`≤ 5·E[r]·δ`, §B.6).
2. **Hide the message keys and manifest.** With every copy of `Z` hidden, replace `(cm*, k*, a*)` by independent uniform values via the message HKDF comparison. Switch `AES_{a*}` once to a random function `RF_{a*}` (costing `Adv_AES + 1877·1876/2^129`, arriving at `G_2`): in `G_2`, the sealed manifest is uniform random bytes and the manifest GHASH integrity argument above bounds `Pr[Bad in G_2] ≤ 1876·Q/2^128`. Drop the private `Bad` test for step 3.
3. **Hide the body, subtree certificates, chunk headers, and trailer.** Apply the joint key replacement under uniform `k*` for all `subtree_cert_key(ℓ, t_ℓ)`, `chunk_hdr_key(i) ‖ chunk_body_key(i)`, and `trailer_key`, then replace every chunk CTR stream and every GCM seal under its independent key by uniform random bytes (§B.6). Trailing padding is already `p` independent uniform bytes from `RBG`.

The entire message becomes `P` independent uniform bytes. Summing the costs for both alternatives establishes insider confidentiality, and outsider confidentiality follows immediately by withholding the disclosed secrets.

## Appendix D. Recipient privacy

**Experiment.** Fix an honest sender identity `vk_S` and a plaintext. After seeing the public keys and making any initial requests (§B.1), the adversary chooses two nonempty sets of recipient targets `A` and `B` whose layouts under §5.1 yield the same transmitted length `P = Padmé(M_A) = Padmé(M_B)` (§B.2). Let `I = A ∩ B`. The sample is an encryption to either `A` or `B`.

- **Outsider (differing `s`).** Every target in `A ∪ B` uses a protected confidentiality key, and `s_A = max(8, Padmé(|A|))` may differ from `s_B = max(8, Padmé(|B|))` when both still land in the same `P` bucket. Apply §C.2 separately to each side through step 3 with the common shorter cutoff `t` (§B.2).
- **Common `s` (co-recipients or outsider).** `|A|` and `|B|` fall in the same recipient Padmé bucket (`s_A = s_B = s`), and every target in `A △ B` uses a protected confidentiality key. In the co-recipient case (`I ≠ ∅`), the adversary controls one or more targets in `I`—that is, holds their decapsulation keys `dk_R` (so those `ek_R` are not protected and cannot appear in `A △ B`), and knows `Z, k, a`, the plaintext, sender, `s`, and its own entry positions; in the common-`s` outsider case (`I` possibly empty, allowing two disjoint 4,096-target sets), no target in `A ∪ B` is controlled. Both cases use §§D.1–D.2 below.

### D.1 Receiver simulation (common `s`)

By §B.3, hedged pure `SLH-DSA-SHAKE-256s` is strongly unforgeable (SUF-CMA) against the §2.2 adversary. To move from the real receiver (`G_0`) to a causal simulated receiver (`G_1`—as in §C.2 without the `Bad` manifest test: running §6.2 normally on pre-sample requests, aborting at sample time if `cm*` matches any recorded pre-sample commitment, and rejecting every post-sample message carrying `cm*`), the reduction answers signcryption header signatures (`Label("sig:header")`) and detached signatures (`Label("sig:detached")`) via the hedged `SLH-DSA-SHAKE-256s` signing oracle.

Co-recipients know `a` and can seal manifests themselves, so post-sample rejection rests on `σ_hdr`:
- **Original signature `σ_hdr*`.** Message binding fixes `(Z*, vk_S*)` and `a*`. Since `σ_hdr*` was produced directly on `cm* ‖ manifest_meta*`, matching `(cm* ‖ manifest_meta*, σ_hdr*)` directly fixes `manifest_meta*` (including `H_R*`, hence `R*` under SHA-512 collision resistance), and sealing `manifest_meta* ‖ σ_hdr*` under `(a*, u96(0), cm*)` reproduces the exact header `msg*[0..h]`, which §B.2 excludes.
- **New signature.** Outside pre-sample commitment prediction (`Q·2^-512` plus one message derivation replacement), commitment repetition, and binding failures, any other accepting message carrying `cm*` yields a strong `SLH-DSA-SHAKE-256s` forgery in `Label("sig:header")` (distinct from `Label("sig:detached")`).

### D.2 Removing recipients and reducing to the intersection

Once inside the simulated receiver `G_1` from §D.1 (which unconditionally rejects post-sample `cm*` queries, so the reduction can hold `sk_S` internally without disclosing it to re-sign `σ_hdr` across hybrids), replace each real entry for a target in `A ∖ I` (on side `A`) or `B ∖ I` (on side `B`) with a uniform dummy entry using step 1 of §C.2—scoping the `(ek, occurrence)` ordering strictly to `A ∖ I` (resp. `B ∖ I`) and leaving any `(vk_I, ek) ∈ I` untouched as normal encapsulations using public `ek` (SPR-CCA under `S_compr`, recipient HKDF comparison, detaching uniform `(rcm*, w*)`, implicit rejection restoration, and a single post-loop pass replacing all `|A ∖ I|` (resp. `|B ∖ I|`) wraps and Kemeleon encodings, costing `≤ 5·E[|A △ B|]·δ ≤ 10·MAX_RECIPIENTS·δ` in encoding loss across both sides). Recompute `H_R`, `manifest_meta`, `σ_hdr`, and `manifest` for each hybrid while keeping `s`, `L`, `P`, `k`, `tree_seed`, all subtree certificates, chunk headers, chunks, padding, and the trailer identical.

By uniform placement, removing one recipient entry leaves the remaining placements uniform among the `s` entries. After replacing `A ∖ I` and `B ∖ I`, both sides have identical distributions (a fresh encryption to `I` at `(s, P)`, or all-uniform `R` if `I = ∅`).

## Appendix E. Sender anonymity

**Experiment.** Fix the plaintext. After seeing the public keys and making any initial requests (§B.1), the adversary chooses two honest sender identities `vk_0` and `vk_1` and a nonempty set of protected recipient targets (which fixes `s` and `P` under §5.1). The adversary receives both senders' signing keys (`sk_0`, `sk_1`) and all non-targeted decapsulation keys; only the protected recipient targets' decapsulation keys remain secret. Either sender's identity may also appear among the protected recipient targets.

**Argument sketch.** Apply §C.2 through **step 2 only** for each candidate sender:

1. **Receiver simulation.** Use §C.2's causal simulator (normal §6.2 pre-sample, abort on pre-sample `cm*` match, reject post-sample messages carrying `cm*`, and track `Bad` on differing post-sample manifests). As in §C.2, keeping the original sealed manifest fixes `manifest_meta*` (including `H_R*` and therefore `R*`) via SHA-512 collision resistance alone, reproducing the excluded header `msg*[0..h]` without any signature assumption.
2. **Recipient entries (step 1).** Replace every protected recipient entry with uniform bytes as in §C.2 (`≤ 5·E[r]·δ` encoding loss per side).
3. **Message keys and manifest (step 2).** Replace `(cm*, k*, a*)` by independent uniform values, switch `AES_{a*}` to `RF_{a*}`, bound `Pr[Bad]` in `RF_{a*}`, and observe that the sealed manifest is uniform random bytes—hiding `vk_S`, `σ_hdr`, `ht_root`, and `trailer_pk` even given both `sk_0` and `sk_1`.

**Common distribution.** Unlike schemes that sign chunks with the sender's long-term key, here every subtree certificate, chunk header, and trailer depends solely on `(plaintext, padding, cm*, k*, tree_seed, layout)` where `padding`, `cm*`, `k*`, and `tree_seed` are uniform and completely independent of `vk_S` and `sk_S`. Both candidates therefore already have the **exact same joint distribution** on the entire message, disclosed keys, and simulated receiver responses without replacing any chunk header, subtree certificate, trailer, or CTR stream.

## Appendix F. Ciphertext pseudorandomness

**Experiment.** After seeing the public keys and making any initial requests (§B.1), the adversary chooses an honest sender identity `vk_S`, a nonempty set of protected recipient targets, and a plaintext (fixing `s` and `P` under §5.1). Compare a fresh encryption with `P` independent uniform bytes under the §B.2 header cutoff `h`.

**Argument sketch.** Apply §C.2 through all three steps so the candidate encryption becomes `P` independent uniform bytes under §C.2's causal simulated receiver (running §6.2 normally pre-sample, aborting at sample time if uniform `cm*` matches any recorded pre-sample commitment, and rejecting post-sample requests carrying `cm*`).

**Restoring the receiver.** Restore §6.2 subject to §B.2. Removing the pre-sample abort changes the outcome with probability at most `Q·2^-512` (since `cm*` is uniform and independent of pre-sample queries). On post-sample non-excluded requests carrying `cm*`, any observable difference requires recipient search to find a pair `(Z′, vk′)` whose §5.2 commitment derivation equals `cm*`. Use §C.2's message HKDF comparison with real or random `(cm*, k* ‖ a*)`, testing `k′ ‖ a′ = k* ‖ a*` on the first such match: in the real branch, a match whose derived `k′ ‖ a′` differs from `k* ‖ a*` exhibits a message-binding collision `(Z, vk_S) ≠ (Z′, vk′)` yielding `cm*` (§B.3); in the random branch, the withheld `k* ‖ a*` matches with probability `2^-512`. Adding the message derivation distinguishing advantage, binding failure, and `(Q + 1)·2^-512` restores the ordinary receiver.

## Appendix G. Authenticity, binding, and consistency

### G.1 Outsider and insider authenticity

**Experiment.** After seeing the public keys and making any initial requests (§B.1), the adversary selects one honest sender identity `vk_S`. There is no privacy exclusion on receiver requests. The adversary succeeds if a receiver completes decryption or authentication under `vk_S` and `vk_S` had not already produced that exact message for a recipient target set including the matched `(vk_R, ek_R)`.

- **Outsider authenticity.** No honest secrets are disclosed.
- **Insider authenticity.** The adversary receives every decapsulation key and every other identity signing key; only `sk_S` remains secret.

#### Insider authenticity

**Adaptive sender selection.** For each of the `N` eligible honest identities `S`, target `S` at key generation, answer all requests using the hedged `SLH-DSA-SHAKE-256s` signing oracle (§D.1), and disclose all decapsulation keys and all other identity signing keys when `S` is selected. Stop immediately at any violation for `S`, summing `Σ_S ε_S ≤ N·ε` across eligible senders.

For every encryption by `S`, record `cm`, `Z`, `tree_seed`, recipient targets, header `(cm ‖ manifest_meta, σ_hdr)`, every subtree certificate `(ℓ, t_ℓ, cert(ℓ, t_ℓ))`, every chunk `(i, d_i, chunk_hdr_i, ct_i)`, padding `(padding, H_pad)`, trailer `(d_end, trailer)`, and the complete message.

- **Header.** Complete acceptance under `S` verifies `(cm ‖ manifest_meta, σ_hdr)` in `Label("sig:header")`. If absent from `S`'s records, the reduction outputs a strong `SLH-DSA-SHAKE-256s` forgery (§B.3). Otherwise fix the matching record. This directly fixes `cm` and `manifest_meta` (`vk_S`, `s`, `H_R`, `ht_root`, `trailer_pk`); `cm` binds `Z` (§B.3, fixing `k` and `a`); `H_R` fixes `R` byte for byte under SHA-512 collision resistance; and deterministic GCM sealing under `(a, u96(0), cm)` fixes `manifest`—hence the exact header `msg[0..h]`.
- **Body, subtree certificates, padding, and trailer.** Across `q_enc` encryptions by `S`, for fixed `vk_S` each `cm_j = HKDF(Z_j, Label("kdf:commitment") ‖ vk_S)` is a non-interactive function of i.i.d. uniform `Z_j` independent of the adversary. In §C.2's SHA-512 compression-function QRO, pairwise commitment collisions occur with probability at most `q_enc·(q_enc − 1)/2 · 2^-512` plus binding failure, and pairwise 256-bit prefix collisions on `pub_seed = cm[0..32]` occur with probability at most `q_enc·(q_enc − 1)/2 · (2^-256 + 2^-512)`. Outside these collisions, each `cm` belongs to a unique encryption by `S` with a unique fresh secret `tree_seed` never shared with any recipient, distinct `pub_seed` values separate instances, and every WOTS+ leaf `(layer, tree, leaf)` in that message's hypertree and trailer key `(0xFF, 0, 0)` is used at most once. Programming the final compression block of the 192-byte outer HMAC input `(PRK* ‖ 0^64) ⊕ opad ‖ inner*` to `pub_seed* ‖ tail*` in the compression-function QRO embeds each challenge `pub_seed*` even with `Z` disclosed—that input is unconditionally disjoint in length from WOTS+/hypertree inputs, and disjoint from other 192-byte `HKDF` and variable-length protocol `SHA-512` inputs per encryption outside `PRK* = 0^512`, prefix/hash collisions (`≤ 2^-207`), and the O2H pre-query term `O(q_f·2^-256)`. By WOTS+/hypertree SUF-CMA (§B.3, incurring at most a `q_enc` multi-instance factor):
  1. Each layer-1, layer-2, and layer-3 subtree certificate verifying against `ht_root` (inductively by layer) must match the recorded `(root(ℓ, t_ℓ), wots_sig, auth_path)`, and deterministic GCM sealing under `subtree_cert_key(ℓ, t_ℓ)` fixes `cert(ℓ, t_ℓ)` byte for byte.
  2. Each chunk `i` verifying against `root(3, ⌊i / 64⌋)` must match the recorded `(d_i, wots_sig_i, auth_path_i)`. Because `cm` is freshly derived after the plaintext is fixed (§B.1) and `(cm, u64(i))` uniquely tweaks each chunk across all `q_chunk` signed chunks, finding any differing `(chunk_meta_i′, ct_i′)` with the same 32-byte `d_i = SHA-512_256t(Label("hash:chunk") ‖ cm ‖ u64(i) ‖ chunk_meta_i ‖ ct_i)` requires breaking distinct-tweak multi-target target-collision resistance (`SM-TCR` [BHK+19]) of `SHA-512_256t`—whose QROM advantage is `q/2^256` classically and `O(q^2/2^256)` quantumly, independent of `q_chunk`. Outside that event, `chunk_meta_i` and `ct_i` are fixed, and deterministic GCM sealing under `chunk_hdr_key(i)` fixes `chunk_hdr_i` byte for byte.
  3. The `is_final = 1` chunk fixes `n` and `L`, and hence `M`, `P = Padmé(M)`, and `p = P − M`. Verifying the trailer against `trailer_pk` fixes `(d_end, wots_sig_end)`, fixes `(L, H_pad)` (by target-collision resistance `SM-TCR` of `d_end` under the fresh `cm` in §B.1's offline model), fixes `padding` byte for byte via `H_pad = SHA-512(Label("hash:padding") ‖ cm ‖ padding)` (by SHA-512 collision resistance and `SM-TCR` under `cm`), and deterministic GCM sealing under `trailer_key` fixes the exact sealed `trailer` bytes.
  Checking EOF at byte `P` forces complete byte-for-byte agreement with the recorded message, even when payload decryption is skipped (§6.2.1).
- **Selected recipient target and dummy entries.** For a real entry `i < s`, reproducing `rcm_i` binds `(ss_i, cm, vk_R, ek_R)` (§B.3), so the matched `(vk_R, ek_R)` was an intended recipient target (even if the receiver supplied an adversarial `dk_R`). For dummy entries, each dummy `rcm_i` is a fresh uniform 512-bit string independent of `ec_i` and `cm`, so matching it under any `(vk_R, dk_R)` requires finding a 512-bit preimage on `HKDF-SHA-512`'s first output block (`O((q_f + 1)^2 · 2^-512)` per dummy entry in the §C.2 QRO model).

Outsider authenticity follows immediately by withholding the disclosed secrets.

### G.2 Incremental authenticity

**Success condition.** At every authenticated release (metadata, empty ranges, or partial plaintext), all results released so far must agree with a single earlier encryption by the claimed sender `vk_S` to the matched `(vk_R, ek_R)`, matching the header `msg[0..h]`, identities, entry position, `s`, any released `P` and `L`, and every released byte at its claimed offset.

**Argument sketch.** Run §G.1's insider reduction and check each release as it occurs. By the first release, `(cm ‖ manifest_meta, σ_hdr)` has verified under `vk_S`, fixing one matching record, `msg[0..h]`, `k`, `ht_root`, `trailer_pk`, and the intended recipient target `(vk_R, ek_R)`. For range reads (§6.2.2), verifying `trailer` against `trailer_pk` fixes `P` and `L` before any empty or nonempty range release. Each verified chunk `i` (via its verified subtree certificate chain from `ht_root` and its WOTS+/auth-path check on `d_i`) matches the same record's `ct_i` and is decrypted from the verified buffer at the exact CTR offset for chunk `i`.

### G.3 Binding and consistency

**Definitions** (allowing malicious senders and adversarial keys):
- **Recipient binding.** Given the same entry bytes and `cm`, it should be infeasible to exhibit two distinct `(vk_R, ek_R)` pairs that both pass the `rcm_i` and unwrap checks (§6.2)—preventing unknown key-share / identity misbinding even when an honest `ek_R` is republished under an adversarial `vk_M`.
- **Message binding.** It should be infeasible to exhibit two different pairs `(Z, vk_S)` yielding the same `cm` (§5.2).
- **Multi-recipient consistency.** Any two complete acceptances of the same message (§6.2 or §6.2.1) should agree on `vk_S`, `Z`, and the underlying plaintext.

**Argument sketches.** By §B.3, SHA-512 collision resistance binds `rcm_i` to `(ss_i, cm, vk_R, ek_R)` (fixing `w_i` and `Z` on unwrap) and binds `cm` to `(Z, vk_S)` (fixing `k` and `a`). Two receivers accepting the same message must reproduce the same `cm`, hence the same `vk_S`, `Z`, `k`, and `a`. Opening `manifest` under `a` fixes `manifest_meta` and `h`, and opening every `cert(ℓ, t_ℓ)`, `chunk_hdr_i`, and `trailer` under the `k`-derived keys fixes every chunk boundary, `L` (and thus `M`, `P = Padmé(M)`, and `p = P − M`), and `H_pad`, so both receivers decrypt the exact same ciphertext bytes under the exact same `chunk_body_key(i)` streams and check the exact same padding digest—without relying on signature unforgeability or honest senders.

## Appendix H. Detached signatures

### H.1 Security targets

Consider an honest signer identity `vk_S` in the §B.1 setting, with all decapsulation keys and all other identity signing keys disclosed while `sk_S` remains secret.

- **Unforgeability.** A verifier (§7.3) should accept a file and detached signature (flat or indexed) under `vk_S` only if that signer previously produced the exact `(vk_S, salt, σ)` for that exact file. Exact replays and valid index additions or removals are allowed.
- **Incremental authenticity.** Every authenticated release by an indexed verifier (§§7.3–7.3.1) must agree with a single file previously signed by `vk_S` (matching `vk_S`, `L`, `salt`, `σ`, `root`, and every released byte at its claimed offset).
- **Strip and rebuild equivalence.** Stripping an index from a valid indexed signature and rebuilding it from the authenticated file reproduces the exact indexed byte sequence.

### H.2 Argument sketches

**Signer selection and signature binding.** Apply §G.1's adaptive signer selection to target `S` using the hedged `SLH-DSA-SHAKE-256s` signing oracle. At acceptance (or before the first release for an indexed signature), the verifier has matched `vk_S` and verified `(salt ‖ u64(L) ‖ root, σ)` under `vk_S` and context `Label("sig:detached")` (which is disjoint from `Label("sig:header")`). If `(salt ‖ u64(L) ‖ root, σ)` is absent from `S`'s detached signing records, the reduction outputs a strong `SLH-DSA-SHAKE-256s` forgery (§B.3). Otherwise fix one matching record.

**Tree and byte agreement.** The fixed record determines `salt`, `L`, and `root`, and `L` uniquely determines the compact RFC 9162 tree topology (§7.1). For `L = 0`, checking `root = EmptyFile` and exact indexed length `29,961` forces agreement with the recorded empty file. For `L > 0`, following the tree from `root` to each verified leaf under versioned `Label("hash:detached:*")` prefixes forces byte-for-byte agreement with the recorded file at every released leaf offset (else a SHA-512 collision).

**Strip and rebuild equivalence.** Both encodings share the `29,888`-byte `vk_S ‖ salt ‖ σ` body (prefixed with `u8(0)` for flat or `u8(1)` for indexed). Given `salt` and the authenticated file bytes, `L`, `root`, and every internal node pair in preorder are deterministic functions of the file and `salt` (§7.1), so stripping and rebuilding reproduce the exact indexed bytes without randomness.

**Selection loss and outsider case.** Summing over `N` eligible honest signers bounds insider success by `N·ε`, and withholding the extra secrets gives the same bound for outsiders.
