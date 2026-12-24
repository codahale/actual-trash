# Actual Trash — Protocol Design

The key words "MUST", "MUST NOT", and "MAY" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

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

Actual Trash is a public-key protocol for signing and encrypting files. The protocol identifier and command name are both `actual-trash`.

The sender encrypts the file once and wraps the same master secret separately for each recipient. An encrypted manifest near the beginning of the message carries the sender's header signature, covering the message commitment, the recipient entries, the padded recipient count, and the first 16 MiB chunk. Larger files stream as a flat sequence of independently signed 16 MiB chunks ending with a signed trailer.

A receiver can verify the header signature first, then authenticate and decrypt chunks as they arrive on a pipe or seek directly to any chunk in `O(1)`.

- **Fixed suites.** Each version specifies its algorithms and encodings. Distinct protocol labels separate versions (§8).
- **Post-quantum only.** The public-key algorithms are exclusively post-quantum. CNSA 2.0 [CNSA2] guides the choice of algorithms but is not a compliance requirement.
- **Standard primitives.** Use standard primitives wherever possible.
- **Signcryption.** Sign every encrypted message and encrypt the file only once, regardless of the number of recipients.
- **Metadata privacy.** To an outside observer, the complete message should look like random bytes of the same length. Hide other recipients' identities and their number from each recipient, subject to the information that the application's padding policies reveal (§§2.3, 2.5). Applications choose how to pad the recipient count and the message length independently (§5.1).
- **Incremental authentication.** Verify data as it arrives on a pipe. On seekable input, verify and decrypt a byte range in `O(1)` seeks without reading the whole message.
- **Single-pass pipe-to-pipe I/O.** Encryption and decryption each read the input once, use bounded memory, require no advance knowledge of the input length, and can run from pipe to pipe without seeking.

### 1.1 Operations

1. **Sign and encrypt a file** for one or more recipients (§6.1). A receiver can verify and decrypt the entire message (§6.2), verify it without decrypting the file contents (§6.2.1), or verify and decrypt a byte range (§6.2.2).
2. **Sign a file separately** (§6.3). A flat signature authenticates the file as a whole. Appending an index to the same signature also supports incremental verification and authenticated range reads (§6.4).

A **frame** is the byte sequence occupied by one encrypted message. The caller supplies its boundary, either as an explicit length or as the end of the input. The **signed opening** is the header `msg[0..h]` needed to verify the sender's initial signature (§5).

### 1.2 Non-goals

- Forward secrecy. Compromising a recipient's secret key exposes every message ever sent to that key.
- Deniability. A recipient can share the sender's signature with others.
- Hiding the total transmitted length, transport framing, network/transport/rejection timing (§2.5), endpoints, or repeated transmission of identical bytes.
- Resilience to a broken random bit generator (RBG).
- Replay protection and signed timestamps.
- Key fingerprints, key distribution, trust models, revocation, and expiry.
- Interoperability with OpenPGP or between protocol versions.
- A text encoding (armor) for messages.

## 2. Threat model and security targets

This section states the security goals and the limits on what the protocol can hide. Appendix B gives the supporting cryptographic arguments. Appendices C–H define the individual targets and give informal argument sketches under the stated assumptions.

### 2.1 Actors and keys

An **identity** is the complete public key `pk = ek ‖ vk` (§4.2). A **recipient** is an identity to which the sender addresses the message. A **receiver** processes a message with one or more secret keys. The sender can also be a recipient.

Honest participants derive both key pairs from a fresh seed (§4.1). An **honest sender** keeps its seed and signing key secret. A **protected receiver** has an honestly generated key and keeps its seed and decapsulation key secret.

- An **outside observer** sees the transmitted bytes, their total length, and the public keys. It has no access to the receiver's private results for the message under consideration.
- A **co-recipient** can decrypt a message addressed to its own key and share everything it learns with other recipients.
- A **malicious sender** can choose its own keys and construct arbitrary messages.

The adversary may generate its own key pairs independently, derive them from a common seed, or introduce other dependencies. Distinct identities may share `ek` or `vk`.

The adversary receives all public keys. For confidentiality and authenticity (§§C.3, G.1–G.2), corrupting an honestly generated identity reveals its seed and therefore both private keys. An outsider receives no honest participant's seed. An insider receives every such seed except those the target protects.

Only the following targets allow disclosure of a single component of a sender's secret key. In each case the sender's seed and other component remain secret.

| Target | Component disclosed |
|---|---|
| Insider confidentiality (§C.3) | The sender's signing key if the sender is a recipient |
| Insider authenticity (§§G.1–G.2, Appendix H) | The sender's decapsulation key, including when the sender is a recipient |
| Sender anonymity (Appendix E) | Both candidate senders' signing keys, including when either is a recipient |

Disclosure of a component affects every identity that uses it.

### 2.2 Adversary behavior and observations

The adversary knows the protocol and public keys. It may perform quantum computation and interacts with applications through classical inputs and outputs. It can adapt each request to earlier observations, including partial results from an operation still in progress.

Where an honest sender offers encryption or detached signing, the adversary can request those operations on inputs of its choice. It can influence the padded recipient count and transmitted length when the application permits it.

The adversary can copy, delay, replace, truncate, and replay messages, control transport framing, and supply arbitrary bytes to a receiver. The application or its caller chooses decryption, authentication, or a range read and supplies two ordered lists, one of receiver identities and one of acceptable sender keys (§6.2). The adversary can select them only when it controls the call.

Applications decide who can invoke receiver operations and who can observe the results. The adversary learns any plaintext, identities, lengths, partial results, and completion status exposed to it.

### 2.3 Privacy targets

Consider an encrypted message of `P` bytes addressed to `r` distinct recipients. Its header contains `s` **recipient entries**, one for each real recipient and `s − r` dummy entries filled with random bytes. We call `s` the **padded recipient count**. The sender chooses `s` before reading the plaintext and `P` after reading it (§5.1).

The following targets concern the transmitted bytes for a given `P`. The application's padding policies can reveal additional information (§2.5).

- **Ciphertext pseudorandomness.** To an outside observer, an honest sender's message to protected receivers should be indistinguishable from `P` independent uniform bytes.
- **Confidentiality.** For a message addressed exclusively to protected receivers, an outsider should learn nothing about the plaintext or its length from the ciphertext beyond what `P` implies. The same protection should hold for an insider who knows all nonrecipient seeds and, when the sender is a recipient, its signing key.
- **Sender anonymity.** An outside observer should be unable to tell which of two senders encrypted the same plaintext to the same protected receivers, even with both signing keys. Both senders' seeds and decapsulation keys remain secret. Either sender may also be a recipient.
- **Recipient anonymity.** For a given honest sender and plaintext, an outside observer should learn nothing about the identities or number of protected receivers, or about `s`, beyond what the known plaintext and `P` imply.
- **Privacy against co-recipients.** Colluding recipients of an honest sender's message should learn neither the identities nor the number of other protected receivers beyond what the plaintext, `P`, `s`, and their own membership imply. This applies even if they choose their own keys and know the master secret `Z`, stream key `k`, and manifest key `a` (§5.2).

### 2.4 Authenticity, binding, and consistency targets

- **Authenticity.** A receiver should accept a complete message from an honest sender only if that sender produced those exact bytes for a recipient set including that receiver. This applies to outsiders and to insiders who know every other participant's seed and the sender's decapsulation key. Exact replays are allowed.
- **Incremental authenticity.** Whenever a receiver releases authenticated metadata or plaintext under an honest sender's identity, all results so far in that operation should agree with a single message the sender produced for that receiver. This includes the exact signed opening (§5), both identities, the selected entry index, the padded recipient count, any released lengths, and every released byte at its claimed plaintext offset. The guarantee covers metadata alone and successful empty ranges. It still applies if verification later fails.
- **Key binding.** For a given message commitment `cm`, a recipient entry should open for at most one receiver identity. The commitment should bind a unique pair `(Z, pk_S)` of master secret and sender identity (§§5.2, 6.2), even for adversarially chosen keys.
- **Multi-recipient consistency.** Receivers that accept the same complete frame should agree on the sender identity, `Z`, and the underlying plaintext. This holds even if the sender is malicious or the receivers verify the frame without decrypting the file contents. Other receivers may reject it.

### 2.5 Known limitations

- **Receiver exposure.** Applications control access to plaintext, metadata, and receiver operations. Even an opaque response to a replayed message can confirm a recipient's membership or the sender's identity.
- **Length.** The transmitted length bounds the possible plaintext lengths and recipient counts. Recipients learn the plaintext length and `s`. Knowing how the sender chooses `s` can narrow down `r`. For example, a sender that always sets `s = r` reveals the exact recipient count to recipients; furthermore, because `M = h + B + T` includes `h = 4850 + 2104·s`, pairing `s = r` with `Padmé(M)` (§5.1) reveals `r` to outside observers on short messages (`L ≪ h`). A malicious sender can also supply unusable entries. The choice of `P` can reveal information to outsiders: omitting padding (`P = M`) exposes the 9315-byte overhead jump at `L = C_SIZE + 1` and 4656-byte jumps at each subsequent 16 MiB boundary.
- **Partial results.** In streaming decryption and indexed detached verification (§6.4), verification can fail after a receiver releases authenticated bytes; in encrypted streaming, a post-signature failure after release also reveals that the signed opening verified and can expose layout boundaries to an active stream adversary. A successful range read authenticates only part of the message or file. Applications and CLIs that require a complete, verified file should default to atomic/staged output (waiting for all checks to pass before making output available) and gate incremental streaming behind explicit opt-in, since Unix pipelines without `pipefail` can silently exit successfully after a partial release and an aborted streaming sender can leave a valid signed prefix. Non-releasing modes (§6.2.1 and atomic decryption) drain the frame before reporting any rejection.
- **Timing.** Recipient search stops at the first matching candidate (§6.2), so rejection and acceptance timing can reveal membership, the matching entry index, receiver-key index, or acceptable senders—and an active attacker can amplify per-entry work by pairing a captured or crafted entry with up to `max_recipients − 1` dummy or repeated entries (up to `MAX_RECIPIENTS − 1` by default, §6.2). Even in non-releasing modes (§6.2.1 and atomic decryption), frames that pass header verification perform chunk hashing, `ML-DSA-87.Verify`, padding generation, and trailer checks before rejecting on a corrupted suffix, taking measurably longer than header rejections. Constant-time comparisons (`rcm_i`, `cm′`, `kcm`, GCM tags) and draining pre-release rejections to the frame boundary prevent byte-by-byte tag forging and early stream-cutoff leaks, but applications exposed to online timing observers must defend at the application or transport layer (for example, through caller authentication, rate limiting, or response pacing).
- **Observable writes.** The privacy targets cover the finished frame (§C.1). Observing the sender's write sizes or timing during streaming encryption can reveal the body offset, padded recipient count, chunk boundaries, and plaintext length even when the sender pads the message.
- **Observable reads (range reads).** When authenticated range reads (§6.2.2) run over remote or observed storage (such as object storage or HTTP Range), read patterns reveal whether the receiver accepted the header (non-matching receivers stop before fetching the trailer or any chunk), the matching entry index `i` if candidate entries are fetched incrementally, whether a message is single- or multi-chunk (whether the trailer is fetched), the body offset `h` (and thus `s`), the accessed chunk indices, and—when the final chunk is read—the plaintext length `L` and padding length `p`.
- **Availability and local failures.** Resource use and local I/O failures are outside these cryptographic targets.
- **Replay, reflection, and missing context.** An authentic message remains valid on replay, including when sent back to a sender who was also a recipient. A receiver's response can reveal membership or the sender's identity. Encrypted messages carry no protocol-level associated data, filename, path, purpose, intended audience/channel, file or application version, or timestamp binding and provide no rollback protection (for example, a co-recipient can forward a group message into a one-to-one channel because co-recipient privacy intentionally hides other recipients); applications requiring context, audience, or rollback defense (such as backup or messaging systems) should bind that metadata inside the plaintext envelope and verify it upon decryption (noting that naming other recipients in the plaintext trades off co-recipient privacy).
- **Detached signatures.** The signature authenticates the file's bytes and length. It provides no binding to a name, version, or time and no rollback protection. Both encodings carry `pkh(pk)`, so detached signatures produced by the same key are trivially linkable even without knowing `pk`, anyone can test a candidate signing public key without the file, and anyone with the public key can test a candidate file against either encoding.
- **Index disclosure.** A flat signature omits the file length and tree hashes. The index publishes both, so anyone can test guesses for individual leaves without the file. The public salt and leaf index prevent direct hash comparisons across signing operations and leaf positions. The flat and indexed encodings of the same signature remain linkable by their shared prefix.
- **Signing keys.** The checks in §4.2 do not establish honest key generation. A degenerate verification key or a disclosed signing secret can make attribution meaningless. Without timestamps, signatures made before and after a compromise are indistinguishable.

## 3. Primitives

| Role | Algorithm | Standard |
|---|---|---|
| KEM | ML-KEM-1024 | [FIPS203] |
| KEM ciphertext encoding | Kemeleon (`t = 140`, 392 bytes per polynomial) | [Kemeleon] |
| Signatures (message and detached) | ML-DSA-87, pure, default hedged mode | [FIPS204] |
| AEAD (recipient entries, manifest, chunk headers, trailer, secret key at rest) | AES-256-GCM, 96-bit nonce, 128-bit tag | [SP800-38D] |
| Stream cipher (chunk payloads and padding) | AES-256-CTR with HKDF-SHA-512 rekeying every 16 MiB | [FIPS197], [SP800-38A], [RFC5869] |
| Hash | SHA-512 | [FIPS180-4] |
| KDF | HKDF-SHA-512 | [RFC5869] |
| Passphrase KDF | Argon2id, version 0x13 (raw UTF-8 passphrase) | [RFC9106] |
| Text encoding of keys | URL-safe base64, unpadded | [RFC4648] §5 |
| Randomness | The operating system's RBG | [SP800-90A] |

Message signatures cover the digests in §§5.3–5.4. Detached signatures cover a salt, file length, and Merkle root (§6.3). Both use application-level hashing [FIPS204, §5.4]. Verification MUST follow final FIPS 204, including rejection of non-canonical hints.

The fixed GCM nonce and initial CTR counter require a fresh key for each GCM encryption and each CTR segment (§7).

### 3.1 Constants, labels, and conventions

```
NAME                 = "actual-trash"
MAX_RECIPIENTS       = 65535            ; 2^16 - 1
MAX_LENGTH           = 2^48             ; plaintext bytes
MAX_MESSAGE          = 2^49             ; transmitted bytes
MAX_PASSPHRASE       = 4096             ; passphrase bytes (§4.3)
PREFIX               = 4850
RECIPIENT_ENTRY_SIZE = 2104
C_SIZE               = 2^24             ; encrypted chunk and padding segment size, 16 MiB
CHUNK_HEADER_SIZE    = 4656             ; sealed header for chunk i >= 1
TRAILER_SIZE         = 4659             ; sealed EOF trailer for multi-chunk messages
S                    = 2^20             ; detached tree leaf size, 1 MiB
D                    = 128              ; detached tree internal node size
ARGON2               = Argon2id v0x13, 16-byte salt, 32-byte tag, no secret,
                       empty associated data, costs m, t and p from §4.3

Label(purpose) = NAME ‖ "-v1 " ‖ purpose          ; protocol v1 operations
K(purpose)     = NAME ‖ " " ‖ purpose             ; version-independent key operations
pkh(pk)        = SHA-512(K("hash:public-key") ‖ pk) ; pk = ek ‖ vk
```

All `purpose` strings follow a `<role>:<name>` hierarchy (`kdf:`, `hash:`, or `sig:`, with colons for sub-roles) and are pairwise prefix-free across both `K` and `Label`:

| Scope | Primitive | Label | Purpose |
|---|---|---|---|
| `K` | HKDF | `kdf:ml-kem-1024` | ML-KEM-1024 keygen seed `d ‖ z` (§4.1) |
| `K` | HKDF | `kdf:ml-dsa-87` | ML-DSA-87 keygen seed `ξ` (§4.1) |
| `K` | HKDF | `kdf:stored-key` | Stored-key commitment and wrap key `kcm ‖ kw` (§4.3) |
| `K` | SHA-512 | `hash:public-key` | Public key hash `pkh(pk)` (§4.2) |
| `Label` | HKDF | `kdf:commitment` | Message commitment `cm` (§5.2) |
| `Label` | HKDF | `kdf:message` | Stream key and manifest key `k ‖ a` (§5.2) |
| `Label` | HKDF | `kdf:recipient` | Recipient commitment and wrap key `rcm_i ‖ w_i` (§5.2) |
| `Label` | HKDF | `kdf:chunk` | Chunk header and body keys (§5.3) |
| `Label` | HKDF | `kdf:padding` | Padding segment CTR key (§5.3) |
| `Label` | HKDF | `kdf:trailer` | Multi-chunk trailer GCM key (§5.3) |
| `Label` | SHA-512 | `hash:recipients` | Recipient region digest `H_R` (§5.4) |
| `Label` | SHA-512 | `hash:chunks:first` | Chunk 0 ciphertext digest `H_0` (§5.4) |
| `Label` | SHA-512 | `hash:chunks:next` | Chunk `i ≥ 1` signature digest `d_i` (§5.3) |
| `Label` | SHA-512 | `hash:header` | Header signature digest `d_0` (§5.4) |
| `Label` | SHA-512 | `hash:trailer` | Multi-chunk trailer signature digest `d_end` (§5.3) |
| `Label` | SHA-512 | `hash:detached:leaf` | Detached Merkle tree leaf hash (§6.3) |
| `Label` | SHA-512 | `hash:detached:node` | Detached Merkle tree internal node hash (§6.3) |
| `Label` | SHA-512 | `hash:detached:empty` | Detached Merkle tree empty-file hash (§6.3) |
| `Label` | ML-DSA | `sig:header` | Header signature `σ_0` context (§5.4) |
| `Label` | ML-DSA | `sig:chunk` | Chunk `i ≥ 1` signature `σ_i` context (§5.3) |
| `Label` | ML-DSA | `sig:trailer` | Trailer signature `σ_end` context (§5.3) |
| `Label` | ML-DSA | `sig:detached` | Detached signature `σ` context prefix (§6.3) |

Quoted strings are ASCII. The `MAX_MESSAGE` limit leaves room to round a maximum-length plaintext, its header, chunk headers, and trailer up to the next power of two.

- `|x|` is the length of `x` in bytes. Indexes and offsets start at zero. `x[a..b]` excludes byte `b`.
- `u8`, `u16`, `u32`, `u64`, `u96`, and `u128` are big-endian unsigned integers.
- `‖` denotes concatenation. Splitting a byte string uses the specified field widths.
- Length calculations use exact integers. Implementations MUST check bounds and prevent overflow and underflow before using lengths for allocation, indexing, or I/O.
- `HKDF` denotes HKDF-SHA-512 [RFC5869] with an empty salt in all calls.

**AES-256-GCM.**
- `AES-256-GCM.Seal(key, nonce, ad, plaintext)` returns `C ‖ tag`, the concatenation of SP 800-38D Algorithm 4's outputs, with a 16-byte tag.
- `AES-256-GCM.Open(key, nonce, ad, C ‖ tag)` returns the plaintext, or fails. It compares tags in constant time.
- The nonce `u96(0)` is twelve zero bytes.

**AES-256-CTR.** For segment key `k_j`, keystream byte `t` within the segment is byte `t mod 16` of `AES(k_j, u128(⌊t/16⌋))`. The counter spans the full 128-bit block and starts at zero in each segment.

**ML-DSA.** `ML-DSA-87.Sign(sk, M, ctx)` MUST use the hedged variant of FIPS 204 Algorithm 2 with 32 fresh random bytes for `rnd` on every call (§7). `ML-DSA-87.Verify(vk, M, σ, ctx)` is FIPS 204 Algorithm 3.

### 3.2 Sizes

| Item | Bytes |
|---|---|
| ML-KEM-1024 encapsulation key / ciphertext / shared secret | 1568 / 1568 / 32 |
| ML-DSA-87 public key / signature | 2592 / 4627 |
| Public key `pk = ek ‖ vk` | 4160 (5547 base64 characters) |
| Secret key `seed` | 64 |
| Encrypted secret key | 173 (231 base64 characters) |
| Master secret `Z` | 64 |
| Public key hash `pkh(pk)` / commitments `cm`, `rcm_i`, `kcm` / digests `H_R`, `H_0`, `d_0`, `d_i`, `d_end` | 64 each |
| Kemeleon-encoded ciphertext | 1960 |
| Recipient entry | 2104 (1960 + 64 + 64 + 16) |
| Sealed manifest | 4786 (64 + 2 + 4 + 1 + 8 + 64 + 4627 + 16) |
| Fixed prefix | 4850 (64 + 4786) |
| Header including the prefix | 6954 through 137890490 in steps of 2104 |
| Sealed chunk header (`i ≥ 1`) | 4656 (4 + 1 + 8 + 4627 + 16) |
| Sealed multi-chunk trailer | 4659 (8 + 8 + 4627 + 16) |
| Smallest message (one recipient, empty body, no padding) | 6954 |
| Largest message including padding | 2^49 |
| Detached internal node | 128 (64 + 64) |
| Flat detached signature | 4723 (64 + 32 + 4627) |
| Indexed detached signature for `n` leaves (§6.3) | 4795 + 128·max(n − 1, 0) |

## 4. Keys

Versions using the same algorithm pair share keys. Changing either algorithm requires a new key format. The protocol defines the labels for message signatures and detached signatures independently (§8).

### 4.1 Key generation

Derive the ML-KEM and ML-DSA key pairs from one uniformly random seed. The labels distinguish the inputs to the two key generators.

```
seed ← RBG(64)
d ‖ z  = HKDF(IKM=seed, info=K("kdf:ml-kem-1024"), L=64)
ξ      = HKDF(IKM=seed, info=K("kdf:ml-dsa-87"),   L=32)
(ek, dk) = ML-KEM-1024.KeyGen_internal(d, z)
(vk, sk) = ML-DSA-87.KeyGen_internal(ξ)
```

- The **secret key** is the 64-byte `seed`.
- The **public key** is `ek ‖ vk` (1568 + 2592 = 4160 bytes).

NIST permits storage and import of the individual algorithms' seeds and use of their internal key generation functions for this purpose [PQCFAQ]. Deriving both algorithms' inputs from one 64-byte seed via HKDF is a separate choice of this protocol. This document makes no FIPS compliance claim.

### 4.2 Public key encoding and validation

Encode `pk = ek ‖ vk` as exactly 5547 characters of canonical unpadded URL-safe base64 [RFC4648, §5]. The two unused bits in the final character MUST be zero. A file or stdin MUST contain exactly the encoded key, optionally followed by a single LF (readers should bound input to at most 5549 bytes, rejecting immediately if 5549 bytes are read). All other whitespace, including CRLF, is invalid.

A **well-formed** public key decodes under these rules to a 1568-byte `ek` followed by a 2592-byte `vk`, and `ek` passes the FIPS 203 §7.2 encapsulation-key check. Every public key supplied to a procedure in §6 MUST be well-formed. An operation MUST reject the entire list if any key is invalid.

**Identity and trust.** Equality, duplicate detection, and `pkh` use all 4160 bytes of `pk`. Authenticating either component alone leaves the other unauthenticated. For example, a sender who checks only the intended recipient's `vk` could accept that `vk` paired with someone else's `ek` and encrypt to the wrong recipient. Applications that display a short key identifier or fingerprint should derive it from `pkh(pk)` rather than from either component alone.

### 4.3 Secret key at rest

At-rest format 1 protects the seed locally and is versioned independently of the protocol.

| Argon2id parameter | Minimum | Default | Maximum |
|---|---:|---:|---:|
| Memory in KiB (`m`) | 32768 | 65536 | 524288 |
| Iterations (`t`) | 2 | 3 | 8 |
| Lanes (`p`) | 1 | 4 | 16 |

The defaults follow the second recommended option in [RFC9106, §4]. Encryption stores format version `1` and the selected Argon2id parameters in the header. Decryption checks that the version byte equals `1` and reads the parameters from that header. Both operations MUST reject values outside the inclusive bounds above before allocating Argon2id memory or starting key derivation.

Pass the requested `m` to Argon2id even when the algorithm rounds the number of memory blocks down [RFC9106, §3.1].

```
salt     ← RBG(16)
header   = u8(1) ‖ u32(m) ‖ u32(t) ‖ u32(p) ‖ salt
ikm      = Argon2id(password=UTF-8(passphrase), salt, m, t, p, ARGON2)
kcm ‖ kw = HKDF(IKM=ikm, info=K("kdf:stored-key") ‖ header, L=96)
encrypted_secret_key = header ‖ kcm ‖ AES-256-GCM.Seal(kw, nonce=u96(0), ad=header ‖ kcm, seed)
```

**Passphrase input.** For a file or stdin, read up to `MAX_PASSPHRASE + 3` bytes, rejecting immediately if `MAX_PASSPHRASE + 3` bytes are read (since any valid raw input is at most `MAX_PASSPHRASE + 2` bytes including a trailing `\r\n`), and remove at most one trailing `\r\n` or `\n` at EOF (do not strip a lone trailing `\r` without `\n`). Any embedded newlines are preserved verbatim as part of the passphrase.

All passphrase inputs (whether from an API, terminal, file, or stdin) MUST be valid UTF-8, MUST NOT begin with a UTF-8 byte-order mark (`EF BB BF`, `U+FEFF`), and MUST have byte length `1 ≤ |passphrase| ≤ MAX_PASSPHRASE` (4096 bytes). Both encryption and decryption MUST use the raw UTF-8 bytes directly as the Argon2id password without Unicode normalization, trimming, or case folding. Because no normalization is performed, canonically equivalent encodings (such as NFC `"café"` and NFD `"cafe\u{301}"`) and differing internal line endings (`\r\n` vs. `\n`, or accidental trailing blank lines in passphrase files) derive different keys; users transferring passphrase files across platforms should keep this in mind.

**Stored key.** Generate a fresh salt for each encryption. The 29-byte header and 64-byte key commitment `kcm` are public; GCM authenticates `header ‖ kcm` as associated data. They are followed by the 64-byte encrypted seed and a 16-byte tag. On decryption, compare the derived `kcm` in constant time before opening GCM, and reject the key if either the commitment check or GCM authentication fails.

Encode the result as exactly 231 characters of unpadded URL-safe base64 using the canonical encoding and file framing rules of §4.2 (bounding file/stdin reads to at most 233 bytes). The two unused bits in the final character MUST be zero. A later at-rest format—or any protocol version that changes the underlying key-generation algorithms (§4)—MUST increment the leading version byte or use a distinct framing prefix so seeds are never silently reused across suites.

## 5. Encrypted message format

One frame contains exactly one encrypted message. All offsets below are byte offsets from the start of that frame. The frame ends at EOF or at the boundary supplied by the caller (§6.2).

Files up to `C_SIZE` (16 MiB), including empty files, fit in a single chunk covered by the header signature with no chunk headers and no trailer. Larger files stream as a sequence of `n = ceil(L / C_SIZE)` signed chunks (`n ≥ 2`), followed by trailing padding and a fixed-size signed trailer at EOF.

```
Single-chunk (0 ≤ L ≤ C_SIZE, is_final = 1 in manifest):
  msg = cm ‖ manifest ‖ R ‖ ct_0 ‖ padding

Multi-chunk (L > C_SIZE, is_final = 0 in manifest):
  msg = cm ‖ manifest ‖ R ‖ ct_0 ‖ chunk_1 ‖ … ‖ chunk_{n−1} ‖ padding ‖ trailer

offset       length                    field
     0       64                        message commitment cm
    64       4770                      encrypted manifest metadata and header signature σ_0
  4834       16                        manifest GCM tag
  4850       s·RECIPIENT_ENTRY_SIZE    recipient region R
     h       B                         encrypted body (ct_0, plus chunk_1…chunk_{n−1} if n ≥ 2)
 h + B       p                         padding
   P − T     T                         trailer (T = 0 if L ≤ C_SIZE, T = TRAILER_SIZE otherwise)
     P       end                       of message
```

The **header** consists of the fixed prefix and the recipient region `R`. The prefix contains `cm` and the sealed manifest. Because the manifest always starts at offset 64, the receiver can read it before searching for a matching recipient entry. Opening the manifest gives `pkh(pk_S)`, `s`, the first chunk's length and hash `H_0`, and whether additional chunks follow. The frame has no separate unencrypted fields for the actual recipient count, body offset, plaintext length, or padding length. The version is implicit (§8).

The **signed opening** is the header `msg[0..h]` for every message, whether empty, single-chunk, or multi-chunk. It never includes body ciphertext, padding, or the trailer.

### 5.1 Lengths and padding

**Recipient padding.** For `r` distinct recipients, the application chooses how many dummy entries to add before reading any plaintext, yielding a padded recipient count `s` with `1 ≤ r ≤ s ≤ MAX_RECIPIENTS`. The sender writes `r` real recipient entries and `s − r` dummy entries (§5.2). This fixes the body offset `h` independently of the plaintext length.

```
h = PREFIX + s·RECIPIENT_ENTRY_SIZE
```

For example, an application can add no dummy entries (`s = r`), add `min(Padmé(r), MAX_RECIPIENTS) − r` dummy entries (below), add an explicit number of dummy entries, or round `r` up to a power of two. The receiver checks `1 ≤ s ≤ max_recipients` (where `max_recipients ≤ MAX_RECIPIENTS`, §6.2) and requires the selected entry index to be less than `s`. It need not determine which other entries are real.

**Body and trailer length.** Let `L` be the plaintext length in bytes and `n = ceil(L / C_SIZE)` the number of nonempty chunks. For `L ≤ C_SIZE`, the body contains only `ct_0` and no trailer is emitted (`T = 0`). For `L > C_SIZE` (`n ≥ 2`), chunks `1` through `n − 1` each carry a `CHUNK_HEADER_SIZE`-byte sealed header, and the frame ends with a `TRAILER_SIZE`-byte sealed trailer (`T = TRAILER_SIZE`). The header, body, and trailer together occupy `M` bytes before trailing padding.

```
0 ≤ L ≤ MAX_LENGTH
n = ceil(L / C_SIZE)
B = L                                   if L ≤ C_SIZE
    L + (n − 1)·CHUNK_HEADER_SIZE       if L > C_SIZE
T = 0                                   if L ≤ C_SIZE
    TRAILER_SIZE                        if L > C_SIZE
M = h + B + T
```

**Message padding.** At the end of the plaintext (before writing the final chunk), the sender knows `M`. The application's message padding policy chooses the number of trailing padding bytes `p` to append, any integer satisfying `0 ≤ p ≤ MAX_MESSAGE − M`, giving total transmitted length `P = M + p`. The sender appends exactly `p` deterministic padding bytes after the final chunk ciphertext (§5.3), before the trailer if `T > 0`. Even an empty plaintext can have padding.

The receiver MUST check the bounds on lengths and the padded recipient count before using the derived layout. It MUST NOT require a particular rounding policy for either choice.

**Example policies.** A padding policy maps an actual count or unpadded size `N` to the number of extra dummy entries or padding bytes to add: `0` (no padding), an explicit count, a Padmé [PURBs, §4.4] policy adding `Padmé(N) − N` (clamped to `MAX_RECIPIENTS` for recipient counts, so `63489 ≤ r ≤ 65535` yields `s = 65535`), or another application-specific function.

```
Padmé(N) = N                    if N < 8
e        = floor(log2 N)        if N ≥ 8
b        = floor(log2 e) + 1
q        = 2^(e − b)
Padmé(N) = ceil(N / q)·q
```

For an empty plaintext and one entry, `M = 6954`. The Padmé policy computes `Padmé(6954) = 7168` and appends `p = 214` bytes of padding after the recipient region.

### 5.2 Message keys and recipient entries

**Message keys.** Generate a fresh 64-byte master secret `Z`. Derive the 64-byte message commitment `cm` using the sender's complete public key `pk_S`, and derive the 32-byte stream key `k` and 32-byte manifest key `a` under a distinct label. Both derivations share `PRK = HKDF-Extract("", Z)`.

```
Z     ← RBG(64)
cm    = HKDF(IKM=Z, info=Label("kdf:commitment") ‖ pkh(pk_S), L=64)
k ‖ a = HKDF(IKM=Z, info=Label("kdf:message"),                L=64)
```

**Real entries.** Assign the `r` recipients to distinct positions among the `s` entries, choosing uniformly among all such assignments. Entry `i` starts at frame offset `PREFIX + i·RECIPIENT_ENTRY_SIZE` for `0 ≤ i < s`. For each real entry, independently encapsulate a shared secret for the assigned recipient with public key `pk_R` and bind the recipient derivation to `cm`.

```
(ss_i, ct_i) = ML-KEM-1024.Encaps(ek_R)
ec_i         = Kemeleon.EncodeCtxt(ct_i)
rcm_i ‖ w_i  = HKDF(IKM=ss_i, info=Label("kdf:recipient") ‖ cm ‖ pkh(pk_R), L=96)
wrapped_i    = AES-256-GCM.Seal(w_i, u96(0), cm ‖ rcm_i, Z)
entry_i      = ec_i ‖ rcm_i ‖ wrapped_i
```

| Offset within entry | Bytes | Field |
|---:|---:|---|
| 0 | 1960 | Kemeleon encoding `ec_i` |
| 1960 | 64 | Recipient commitment `rcm_i` |
| 2024 | 64 | Encrypted `Z` |
| 2088 | 16 | GCM tag |

**Dummy entries.** Fill each remaining position with `RECIPIENT_ENTRY_SIZE` fresh random bytes. The recipient region `R = msg[PREFIX..h]` consists of exactly `s` entries in wire order. No marker distinguishes a real recipient entry from a dummy recipient entry.

**Kemeleon encoding.** Encode ML-KEM-1024 ciphertexts using the Kemeleon construction [Kemeleon, §§4.1, 4.3] parameterized with statistical-distance parameter `t = 140` (`b + t = 3136` bits, 392 bytes per polynomial) and fresh secret randomness, following the self-contained rules below. Public keys retain their §4.2 encoding.

1. Split the 1568-byte ML-KEM ciphertext into four 352-byte strings followed by one 160-byte string. Apply `ByteDecode_11` to each of the first four and `ByteDecode_5` to the last [FIPS203, Algorithm 6]. These are the compressed coefficients for `u[0], u[1], u[2], u[3], v`, in that order.
2. For each compressed coefficient `c` at width `d` (`d = 11` for `u[0..3]`, `d = 5` for `v`), sample `a[j]` independently and uniformly from its FIPS 203 preimage set `{y ∈ [0, q) : Compress_d(y) = c}` where `q = 3329` [FIPS203, Eq. 4.7]. (For `d = 11`, each set has size 1 or 2; for `d = 5`, `c = 0` has 105 preimages and every other value has 104.)
3. For each vector of 256 coefficients, let `x = Σ a[j]·q^j` for `0 ≤ j < 256`. Sample `m` uniformly from `0` through `floor((2^3136 − 1 − x) / q^256)`, inclusive, using unbiased rejection sampling (never naive modulo reduction) so that `x + m·q^256` always fits in 392 bytes. Serialize that integer in exactly 392 little-endian bytes. Concatenate the five encodings in the order above. An encoding error MUST fail encryption.

**Kemeleon decoding.** Accept any 1960-byte string. Read five consecutive 392-byte little-endian unsigned integers `Y_0, …, Y_4`. For each `Y`, reduce `x = Y mod q^256` and expand `x` in base `q` into 256 coefficients `a[0], …, a[255] ∈ [0, q)` (least-significant digit first, `x = Σ a[j]·q^j`). For each of the first four vectors apply `Compress_11` followed by `ByteEncode_11`. For the last apply `Compress_5` followed by `ByteEncode_5` [FIPS203, Algorithm 5]. Concatenate the five results in the same order to obtain the 1568 bytes supplied to `ML-KEM-1024.Decaps`.

### 5.3 Signed chunks, padding, and trailer

**Chunking.** Split the plaintext into consecutive chunks of `C_SIZE` bytes (16 MiB). Chunk `i` holds plaintext bytes `[i·C_SIZE, min((i+1)·C_SIZE, L))`. For `L = 0`, `ct_0` is the empty string (`|ct_0| = 0`, `is_final = 1`). For `L > 0`, every non-final chunk (`is_final = 0`) MUST have length exactly `C_SIZE`, and the final chunk (`is_final = 1`) MUST have length in `[1, C_SIZE]`.

Chunk `0` starts immediately after the recipient region at offset `h` and has no separate chunk header (its metadata, ciphertext hash `H_0`, and signature `σ_0` live in the manifest, §5.4). For a multi-chunk file (`L > C_SIZE`), each chunk `i ≥ 1` consists of a `CHUNK_HEADER_SIZE`-byte sealed chunk header immediately followed by `ct_i`, starting at the fixed frame offset:

```
chunk_offset(0) = h
chunk_offset(i) = h + C_SIZE + (i − 1)·(CHUNK_HEADER_SIZE + C_SIZE)   for i ≥ 1
chunk_size(i)   = min(C_SIZE, L − i·C_SIZE)
```

**Subkeys.** Derive one AES-256-CTR body key and one AES-256-GCM header key per chunk, one AES-256-CTR key per `C_SIZE` padding segment, and one AES-256-GCM trailer key from `k` using distinct HKDF labels [RFC5869, §3.2].

```
chunk_hdr_key(i) ‖ chunk_body_key(i) = HKDF(IKM=k, info=Label("kdf:chunk")   ‖ u64(i), L=64)
padding_key(b)                       = HKDF(IKM=k, info=Label("kdf:padding") ‖ u64(b), L=32)
trailer_key                          = HKDF(IKM=k, info=Label("kdf:trailer"),          L=32)
```

Chunk `0` uses `chunk_body_key(0)` and leaves `chunk_hdr_key(0)` unused.

**Chunk payload encryption.** Define `CTR(key, counter, X)` as AES-256-CTR applied to `X` starting at `u128(counter)` (§3.1).

```
ct_i = CTR(chunk_body_key(i), 0, plaintext_chunk(i))
```

Each chunk has its own key and at most `2^20` AES blocks.

**Chunk headers (`i ≥ 1`).** For each chunk `i ≥ 1` in a multi-chunk message, `is_final` is `1` for chunk `n − 1` and `0` otherwise. Set `p_if_final = p` when `is_final = 1` and `0` otherwise. Sign the ciphertext directly and seal the chunk metadata and signature under `chunk_hdr_key(i)`:

```
chunk_meta_i = u32(|ct_i|) ‖ u8(is_final) ‖ u64(p_if_final)
d_i          = SHA-512(Label("hash:chunks:next") ‖ cm ‖ u64(i) ‖ chunk_meta_i ‖ ct_i)
σ_i          = ML-DSA-87.Sign(sk_S, d_i, ctx=Label("sig:chunk"))
chunk_hdr_i  = AES-256-GCM.Seal(chunk_hdr_key(i), u96(0), cm ‖ u64(i), chunk_meta_i ‖ σ_i)
chunk_i      = chunk_hdr_i ‖ ct_i
```

**Padding.** For `0 ≤ b < ceil(p / C_SIZE)`, generate the following segments in order, with `zeroes(m)` denoting `m` zero bytes.

```
padding_segment(b) = CTR(padding_key(b), 0, zeroes(min(C_SIZE, p − b·C_SIZE)))
```

Concatenate the segments to form `padding`. For `p = 0` the string is empty. The last segment may end inside an AES block [SP800-38A, §6.5]. Complete acceptance requires regenerating and checking every byte (§6.2).

**Trailer (`L > C_SIZE` only).** After `padding`, a multi-chunk message ends with a `TRAILER_SIZE`-byte sealed trailer authenticating the total transmitted length `P` and plaintext length `L`:

```
d_end   = SHA-512(Label("hash:trailer") ‖ cm ‖ u64(P) ‖ u64(L))
σ_end   = ML-DSA-87.Sign(sk_S, d_end, ctx=Label("sig:trailer"))
trailer = AES-256-GCM.Seal(trailer_key, u96(0), cm, u64(P) ‖ u64(L) ‖ σ_end)
```

### 5.4 Manifest and header signature

The 4770-byte manifest plaintext consists of `metadata_0` (143 bytes) and the 4627-byte header signature `σ_0`. Set `is_final = 1` and `p_if_final = p` when `0 ≤ L ≤ C_SIZE`; set `is_final = 0`, `|ct_0| = C_SIZE`, and `p_if_final = 0` when `L > C_SIZE`.

Compute the recipient digest `H_R` over `Label("hash:recipients")` followed by the exact wire bytes of `R`, including the original Kemeleon encodings and every dummy entry. Compute `H_0` over `Label("hash:chunks:first")` followed by `ct_0` (which is empty when `L = 0`). All domain prefixes across `K` and `Label` are pairwise prefix-free (§3.1). Including `H_0` inside `metadata_0` lets a seekable range reader verify `σ_0` without reading `ct_0`.

```
H_R        = SHA-512(Label("hash:recipients") ‖ R)
H_0        = SHA-512(Label("hash:chunks:first") ‖ ct_0)
metadata_0 = pkh(pk_S) ‖ u16(s) ‖ u32(|ct_0|) ‖ u8(is_final) ‖ u64(p_if_final) ‖ H_0
d_0        = SHA-512(Label("hash:header") ‖ cm ‖ H_R ‖ metadata_0)
σ_0        = ML-DSA-87.Sign(sk_S, d_0, ctx=Label("sig:header"))
manifest   = AES-256-GCM.Seal(a, u96(0), cm, metadata_0 ‖ σ_0)
```

### 5.5 Security properties and concrete limits

**Binding.** Under the collision resistance assumptions in §B.1, `cm` binds `(Z, pk_S)` and each real entry's `rcm_i` binds `(ss_i, cm, pk_R)`. For a fixed sender verification key, `σ_0` binds `cm`, every byte of the recipient region, `pkh(pk_S)`, `s`, the first chunk's metadata, and `H_0`; each `σ_i` (`i ≥ 1`) binds `cm`, `i`, `chunk_meta_i`, and `ct_i`; and `σ_end` binds `cm`, `P`, and `L`.

**Ciphertext pseudorandomness.** For protected receivers, the finished frame should be indistinguishable to an outsider from `P` uniform bytes (Appendix F). The argument uses ML-KEM strong pseudorandomness and Kemeleon encoding (§§B.2–B.3), idealized hash models for ML-KEM and HKDF (§§B.2, C.4), and AES pseudorandomness (§C.4).

**Concrete limits.** The Kemeleon encoding term scales with the actual number of real recipients `r` (`5·E[r]·δ`, §B.4), clearing 128-bit concrete statistical bounds (`≤ 2^-128`) up to `r ≤ 9736` per frame per test, `r ≤ 4868` per frame with `Bad` or across two disjoint `r`-recipient sets (Appendix D), and `r ≤ 2434` across two-sided games with `Bad`. At the maximum recipient count (`MAX_RECIPIENTS = 65535`, even when chosen adaptively), the Kemeleon encoding term is at most `2^-125.249` per frame per test (`≤ 2^-124.249` per frame with `Bad` or across two disjoint 65535-recipient sets, and `≤ 2^-123.249` across two-sided games with `Bad`). At the maximum frame size (`2^49` bytes), the total AES permutation-to-function switching term across all recipient wraps, the manifest, chunk payloads, padding segments, chunk headers, and the trailer remains strictly below `2^-64` per frame (`< 2^-63` across two-sided full-frame comparisons, §B.4). Co-recipient privacy for a common `s` avoids bulk AES-CTR and manifest switching (incurring at most `~2^-107.1` in recipient-wrap GCM switching across two disjoint 65535-recipient sets, or `~2^-113.1` at 1024 recipients); single-chunk sender anonymity (`L ≤ C_SIZE`) avoids chunk-header, trailer, and bulk CTR switching (incurring `~2^-112.5` per manifest seal plus up to `~2^-108.1` in wrap switching and GHASH integrity, per side and test); multi-chunk sender anonymity additionally incurs the chunk-header/trailer GCM switching term (`< 2^-88.6` per side at `2^24` chunks); and full-frame pseudorandomness at `2^49` bytes remains limited by AES-256's 128-bit block size (`< 2^-64`).

## 6. Procedures

An operation MUST fail on a read, write, seek, or flush error and on invalid input. Transient read/write interrupts (`EINTR`) MUST be retried. Partial output MUST NOT be reported as complete.

### 6.1 Encrypt(sender seed, recipient public keys, plaintext, recipient padding policy, message padding policy)

Read the plaintext once, in order, and write the ciphertext once, in order. Neither input nor output needs to be seekable; encryption can run from pipe to pipe without knowing the plaintext length in advance and uses `O(C_SIZE)` memory (one 16 MiB chunk buffer plus header state).

**Initialization and first chunk.**

1. Validate the public keys (§4.2). Require `1 ≤ r ≤ MAX_RECIPIENTS` recipients and reject the operation if the list contains duplicate public keys (comparing all 4160 bytes of `pk`, §4.2). Include the sender only if explicitly listed.
2. Apply the recipient padding policy to `r` to obtain the number of dummy entries, giving `s` with `r ≤ s ≤ MAX_RECIPIENTS`, and compute `h` (§5.1).
3. Derive the sender keys (§4.1), generate `Z`, derive `cm, k, a` (§5.2) and construct the `s` recipient entries `R` in wire order along with `H_R = SHA-512(Label("hash:recipients") ‖ R)`.
4. Read up to `C_SIZE` bytes of plaintext (accumulating short reads until `C_SIZE` bytes are filled or EOF), and if `C_SIZE` bytes were read, attempt to read one lookahead byte to determine whether more plaintext follows.
   - If EOF was reached with `0 ≤ |pt_0| ≤ C_SIZE` bytes (`is_final = 1`): encrypt `pt_0` into `ct_0`, compute `H_0`, set `L = |ct_0|`, `M = h + L`, apply the message padding policy to `M` to obtain `p` with `0 ≤ p ≤ MAX_MESSAGE − M`, and set `P = M + p` and `p_if_final = p`. Sign `σ_0` and seal `manifest` (§5.4). Write `cm ‖ manifest ‖ R ‖ ct_0`, then stream `p` padding bytes (§5.3) and flush. Done.
   - If a lookahead byte arrived (`is_final = 0`): encrypt the full `C_SIZE`-byte `pt_0` into `ct_0`, compute `H_0`, set `p_if_final = 0`, sign `σ_0` and seal `manifest` (§5.4). Write `cm ‖ manifest ‖ R ‖ ct_0`. Keep the lookahead byte as the first byte of chunk `1`, with running total `L = C_SIZE`.

**Subsequent chunks (`i = 1, 2, …`, multi-chunk only).**

1. Starting with the carried lookahead byte, accumulate up to `C_SIZE` plaintext bytes. Reject any byte that would push `L + |pt_i|` beyond `MAX_LENGTH`. If `C_SIZE` bytes were filled, attempt to read one lookahead byte; if `L + |pt_i| = MAX_LENGTH` and a lookahead byte arrives, fail encryption immediately before emitting chunk `i`.
2. Add `|pt_i|` to `L` and encrypt `pt_i` into `ct_i` under `chunk_body_key(i)` (§5.3).
3. If a lookahead byte arrived (`is_final = 0`), set `p_if_final = 0`, sign `σ_i`, seal `chunk_hdr_i`, write `chunk_hdr_i ‖ ct_i`, and continue to chunk `i + 1` with the lookahead byte.
4. Otherwise (`is_final = 1`, EOF reached with `n = i + 1` chunks):
   - Compute `B = L + (n − 1)·CHUNK_HEADER_SIZE` and `M = h + B + TRAILER_SIZE` (§5.1). Apply the message padding policy to `M` to obtain `p` with `0 ≤ p ≤ MAX_MESSAGE − M`. Set `P = M + p` and `p_if_final = p`.
   - Sign `σ_i`, seal `chunk_hdr_i`, and write `chunk_hdr_i ‖ ct_i`.
   - Stream exactly `p` padding bytes (§5.3).
   - Sign `σ_end`, seal `trailer` (§5.3), write `trailer`, and flush.

Implementations MAY process independent chunks in parallel (e.g., pipelining encryption and signing across worker threads) while emitting chunks in wire order. Each chunk key and CTR keystream position MUST be used at most once. On failure, discard all single-use key material.

The completed frame occupies exactly `P` bytes.

### 6.2 Decrypt(recipient seeds, acceptable sender public keys, msg)

Require a nonempty ordered list of receiver identities and a nonempty ordered list of well-formed acceptable sender keys. Derive the receiver keys using §4.1. Read one frame in order. The input may be a pipe and its length need not be known in advance.

**Reporting rejection.** Validate caller arguments (nonempty key lists, well-formed acceptable sender keys, and `1 ≤ max_recipients ≤ MAX_RECIPIENTS`) before reading from the input; invalid caller arguments fail immediately without reading or draining. The caller supplies the frame boundary (an explicit `frame_len` or EOF on an unframed stream), MAY optionally configure a public maximum padded recipient count `1 ≤ max_recipients ≤ MAX_RECIPIENTS` (defaulting to `MAX_RECIPIENTS`), and MAY optionally configure a public maximum frame size `max_frame ≤ MAX_MESSAGE` (defaulting to `MAX_MESSAGE`). The value `P` in the manifest or trailer does not define the boundary.

- If an explicit `frame_len` is outside `[PREFIX + RECIPIENT_ENTRY_SIZE, max_frame]`, the receiver MAY reject immediately with the opaque error without reading or draining (since `frame_len` and `max_frame` are public). On an unframed stream, reading byte `max_frame + 1` MUST always fail immediately with the opaque error regardless of parser state (both during normal parsing and during rejection draining), and `max_frame` replaces `MAX_MESSAGE` in every layout check below so that no stream-cutoff difference exists between valid and invalid frames.
- Otherwise, if the receiver rejects before releasing any authenticated metadata or plaintext to the caller (including every pre-signature rejection, signature verification failure, atomic/buffered decryption failure, and §6.2.1 authentication failure), it MUST wait until the end of the supplied frame (or byte `max_frame + 1` on an unframed stream) to report the opaque rejection, discarding any unread input up to that boundary. A receiver that already has the entire frame can report rejection immediately.
- Only in streaming-release decryption, after authenticated output has already been emitted to the caller, MAY the receiver report a subsequent failure as soon as it detects it.

**Recipient search.** Read `cm` and the sealed manifest. Index the acceptable sender keys by `pkh(pk_S)` (preserving the first occurrence if duplicates appear). Starting at `PREFIX`, examine at most `max_recipients` consecutive candidates (without crossing an explicit frame boundary). Accumulate short reads until each candidate contains `RECIPIENT_ENTRY_SIZE` bytes or the frame ends. Test only complete candidates. A partial candidate at the boundary ends the search without adding a match or invalidating an earlier one.

Until the receiver opens the manifest, it does not know where the recipient region ends. A search can read ahead into dummy entries, chunk `0`, or padding. Keep those bytes, including any partial candidate, until the layout is known.

Split candidate `i` as in §5.2. Decode `ec_i` once, then try each receiver identity with public key `pk_R` and decapsulation key `dk_R`. Compare commitments in constant time. If `rcm_i` fails to match or the unwrap fails, skip only this combination of candidate and receiver identity.

```
ct_i          = Kemeleon.DecodeCtxt(ec_i)
ss_i          = ML-KEM-1024.Decaps(dk_R, ct_i)
rcm_i′ ‖ w_i  = HKDF(IKM=ss_i, info=Label("kdf:recipient") ‖ cm ‖ pkh(pk_R), L=96)
require rcm_i′ = rcm_i
Z             = AES-256-GCM.Open(w_i, u96(0), cm ‖ rcm_i, wrapped_i)
```

For each successful unwrap, derive the message keys, open the manifest, read `pkh_S` from the first 64 bytes of `metadata_0`, check the message commitment against `pkh_S`, and look up the acceptable sender key in `O(1)`. Every recipient knows `a`, so opening the manifest alone cannot authenticate the sender.

```
k ‖ a            = HKDF(IKM=Z, info=Label("kdf:message"), L=64)
metadata_0 ‖ σ_0 = AES-256-GCM.Open(a, u96(0), cm, manifest)
pkh_S            = metadata_0[0..64]
cm′              = HKDF(IKM=Z, info=Label("kdf:commitment") ‖ pkh_S, L=64)
require cm′ = cm
```

Look up `pk_S` with `pkh(pk_S) = pkh_S` among the acceptable sender keys. Count a match only if the manifest opens, `cm′ = cm` (compared in constant time) and a matching acceptable sender key exists.

Select the first match in order of entry index, then receiver identity. Parallel searches MUST preserve this order (a match at `(i, r_idx)` cannot be selected until every earlier pair has failed). Duplicate identities or acceptable sender keys have no effect. Reject if no match exists.

Once the receiver selects a match, discard all later speculative results. If any subsequent check fails, reject the message without trying another match.

**Header and sender verification.** Using the opened `metadata_0 = pkh_S ‖ u16(s) ‖ u32(len_0) ‖ u8(is_final_0) ‖ u64(p_0) ‖ H_0` and selected `(i, pk_R, pk_S)`:

1. Require `1 ≤ s ≤ max_recipients`, `i < s`, and `is_final_0 ∈ {0, 1}`. Compute `h` (§5.1).
   - If `is_final_0 = 1`: require `len_0 ≤ C_SIZE`, set `L = len_0`, `M = h + L`, require `p_0 ≤ max_frame − M`, and set `P = M + p_0`. If `len_0 = 0`, also require `H_0 = SHA-512(Label("hash:chunks:first"))`. If the caller supplied an explicit frame length `frame_len`, require `frame_len = P`.
   - If `is_final_0 = 0`: require `len_0 = C_SIZE` and `p_0 = 0`. If the caller supplied an explicit frame length `frame_len`, require `h + C_SIZE + CHUNK_HEADER_SIZE + 1 + TRAILER_SIZE ≤ frame_len ≤ max_frame`.
2. Finish computing `H_R = SHA-512(Label("hash:recipients") ‖ R)` over exactly `msg[PREFIX..h]`. Hash every byte once in wire order, including all dummy entries. If the search read past `h`, hash only the part before `h` and retain the remaining bytes for chunk, padding, and frame verification.
3. Recompute `d_0` (§5.4) and require `ML-DSA-87.Verify(vk_S, d_0, σ_0, ctx=Label("sig:header"))`.

Until this verification succeeds, implementations MUST NOT release plaintext, manifest metadata, a claimed sender, a matching identity, or an entry index.

**Chunk verification and decryption.** Read using retained bytes first. Implementations MUST decrypt only chunk ciphertext verified in the same buffer. If an implementation pipelines chunk verification and decryption in parallel, it MUST NOT speculatively decrypt any chunk before its `H_0` or `σ_i` check passes, and it MUST release plaintext strictly in chunk index order `0, 1, 2, …`.

- **Chunk `0`:** Read exactly `len_0` bytes into `ct_0`. Require `SHA-512(Label("hash:chunks:first") ‖ ct_0) = H_0`. If `len_0 > 0`, decrypt `ct_0` under `chunk_body_key(0)` and release its plaintext.
- **Single-chunk completion (`is_final_0 = 1`):** Regenerate `p = p_0` padding bytes (§5.3) and compare every byte with the supplied suffix. Reject any mismatch, truncation, or trailing data; the frame MUST end at exact byte `P`.
- **Subsequent chunks (`is_final_0 = 0`):** Set running plaintext length `L_seen = len_0` and chunk count `n_seen = 1`. For `i = 1, 2, …` until a chunk has `is_final_i = 1`:
  1. Read `CHUNK_HEADER_SIZE` bytes into `chunk_hdr_i`, derive `chunk_hdr_key(i) ‖ chunk_body_key(i)` (§5.3), and open `chunk_meta_i ‖ σ_i = AES-256-GCM.Open(chunk_hdr_key(i), u96(0), cm ‖ u64(i), chunk_hdr_i)`.
  2. Parse `u32(len_i) ‖ u8(is_final_i) ‖ u64(p_i)`. Require `is_final_i ∈ {0, 1}`.
     - If `is_final_i = 0`: require `len_i = C_SIZE`, `p_i = 0`, `L_seen + len_i < MAX_LENGTH`, and (if an explicit `frame_len` was supplied) `h + (L_seen + C_SIZE) + (n_seen + 1)·CHUNK_HEADER_SIZE + 1 + TRAILER_SIZE ≤ frame_len`.
     - If `is_final_i = 1`: require `1 ≤ len_i ≤ C_SIZE`, `L_seen + len_i ≤ MAX_LENGTH`, compute `M = h + (L_seen + len_i) + n_seen·CHUNK_HEADER_SIZE + TRAILER_SIZE`, and require `p_i ≤ max_frame − M` (and `M + p_i = frame_len` if an explicit `frame_len` was supplied).
  3. Read exactly `len_i` bytes into `ct_i`. Recompute `d_i` (§5.3) and require `ML-DSA-87.Verify(vk_S, d_i, σ_i, ctx=Label("sig:chunk"))`.
  4. Decrypt `ct_i` from the verified buffer under `chunk_body_key(i)` and release its plaintext. Add `len_i` to `L_seen` and increment `n_seen`.
- **Multi-chunk completion (`is_final_0 = 0`):** Let `p = p_i` from the final chunk (`is_final_i = 1`), `B = L_seen + (n_seen − 1)·CHUNK_HEADER_SIZE`, `M = h + B + TRAILER_SIZE`, and `P_expected = M + p` (already bounded by step 2 above).
  1. Regenerate all `p` padding bytes (§5.3) and compare every byte with the supplied suffix.
  2. Read `TRAILER_SIZE` bytes into `trailer`, open `u64(P) ‖ u64(L) ‖ σ_end = AES-256-GCM.Open(trailer_key, u96(0), cm, trailer)`, and verify `ML-DSA-87.Verify(vk_S, d_end, σ_end, ctx=Label("sig:trailer"))`.
  3. Require `L = L_seen`, `P = P_expected`, and that the supplied frame ends at exact byte `P`, with no trailing data.

An authenticated prefix MAY be released before the entire frame arrives. A caller requiring atomic publication must stage the result until completion. A sequential reader MUST finish all completion checks before reporting successful EOF, including for empty plaintext.

On complete success, return the plaintext, the authenticated sender's identity, and the matching receiver's identity. A caller that stops early has only a partial result.

All message rejections visible to a potential attacker MUST give the same opaque error. Premature EOF (truncation mid-field or before an explicit `frame_len`, including during rejection draining) MUST map to that opaque error. Implementations MAY report genuine operational I/O failures separately.

#### 6.2.1 Authentication without plaintext output

Follow §6.2 through completion, including chunk signatures, padding, trailer (when multi-chunk), and frame boundary verification. Verify `H_0` over `ct_0` and every `σ_i` over `ct_i`, but skip AES-256-CTR decryption of the chunk payloads. Because no output is released before completion, any rejection (before or after signature verification) MUST drain the frame to its boundary (up to `max_frame + 1` on unframed streams, or rejecting immediately if an explicit `frame_len` lies outside `[PREFIX + RECIPIENT_ENTRY_SIZE, max_frame]`) before reporting the opaque error. Return the identities and plaintext length only on complete success.

#### 6.2.2 Authenticated range reads

On seekable input, all offsets and seeks below are relative to the frame's starting stream position; on an unframed seekable input, `frame_len` is the number of bytes from that start position to EOF. Recipient search MUST NOT read past `frame_len`. First verify the header and sender (`σ_0`) as in §6.2 (including `H_0 = SHA-512(Label("hash:chunks:first"))` when `len_0 = 0`, and `frame_len ≤ max_frame`).

- **Single-chunk (`is_final_0 = 1`):** `L = len_0` and `P = h + L + p_0` are authenticated by `σ_0`. Require `frame_len = P`.
- **Multi-chunk (`is_final_0 = 0`):** Require `h + C_SIZE + CHUNK_HEADER_SIZE + 1 + TRAILER_SIZE ≤ frame_len ≤ max_frame`. Seek to `frame_len − TRAILER_SIZE`, open `trailer` under `trailer_key`, and verify `σ_end` (§5.3). Require `C_SIZE < L ≤ MAX_LENGTH`, derive `n = ceil(L / C_SIZE)`, `B = L + (n − 1)·CHUNK_HEADER_SIZE`, and `M = h + B + TRAILER_SIZE`, and require `M ≤ P ≤ max_frame` and `P = frame_len`.

These checks apply even to an empty range. Until they (and the range-bound checks below) succeed, implementations MUST NOT release plaintext, identities, `P`, `L`, or manifest metadata.

A request specifies a plaintext byte offset `x` and an optional length. Require `0 ≤ x ≤ L` before computing `remaining = L − x`. An omitted length means `remaining`. Require `0 ≤ length ≤ remaining`. Reject an offset past EOF even for a zero-length request. Any failure of these range-bound checks (`x > L` or `length > L − x`) depends on the secret plaintext length `L` and MUST return the same opaque rejection error as other §6.2 message rejections whenever rejections are visible to a potential attacker.

The requested bytes are `[x, x + length)`. A zero-length range, including one at `x = L`, returns an empty result after the checks above without reading any chunk body. For a nonempty range (`length > 0`), for each chunk `i` from `floor(x / C_SIZE)` through `floor((x + length − 1) / C_SIZE)`, compute the requested slice within chunk `i`:

```
start_i = max(x, i·C_SIZE) − i·C_SIZE
end_i   = min(x + length, i·C_SIZE + chunk_size(i)) − i·C_SIZE
```

Decrypting `ct_i[start_i..end_i]` under `chunk_body_key(i)` uses AES-256-CTR keystream bytes `[start_i..end_i)` (starting at block `floor(start_i / 16)` and discarding the leading `start_i mod 16` keystream bytes of that block, §3.1):

- **Chunk `0`:** Read `len_0` bytes at offset `h`, verify `SHA-512(Label("hash:chunks:first") ‖ ct_0) = H_0`, and decrypt `ct_0[start_0..end_0]` from the same buffer under `chunk_body_key(0)`.
- **Chunk `i ≥ 1`:** Read `chunk_hdr_i` at `chunk_offset(i)` (§5.3), open it under `chunk_hdr_key(i)` with associated data `cm ‖ u64(i)`, and require `len_i = chunk_size(i)`, `is_final_i = 1` if `i = n − 1` else `0`, and `p_i = P − M` if `i = n − 1` else `0`. Read `len_i` bytes at `chunk_offset(i) + CHUNK_HEADER_SIZE`, verify `σ_i` over `d_i`, and decrypt `ct_i[start_i..end_i]` from the same buffer under `chunk_body_key(i)`.

A reader MAY cache verified chunk buffers. It MUST reverify any reloaded ciphertext against `H_0` or `σ_i`.

On success, return the requested plaintext bytes together with the authenticated sender identity, matching receiver identity, and authenticated plaintext length `L`. Range success authenticates only the requested range (plus the header and, when multi-chunk, the trailer). It does not check unread chunks or padding and MUST NOT be reported as verification of the complete message.

### 6.3 Sign(seed, file, encoding)

The signer computes one detached signature and chooses either the **flat** encoding (the default) or the **indexed** encoding. Anyone with the file can add the index later. Anyone can remove it.

**File tree.** Draw a fresh 32-byte public `salt` (§7). Read the file once, accumulating short reads until each leaf is full or the file ends. Let `L` be the file length in bytes and `n = floor(L / S) + [L mod S ≠ 0]` (`ceil(L / S)` computed without `u64` overflow, since `(L + S − 1) / S` overflows near `2^64 − 1`). Require `0 ≤ L ≤ 2^64 − 1`. The smaller `MAX_LENGTH` limit applies only to encrypted bodies.

For `0 ≤ i < n`, leaf `i` contains the `min(S, L − i·S)` bytes `X_i` starting at file offset `i·S`. Use the same salt throughout the tree. Distinct `Label("hash:detached:*")` prefixes separate versions and distinguish leaves, internal nodes, and the empty file.

```
FileLeaf(i, X)        = SHA-512(Label("hash:detached:leaf")  ‖ salt ‖ u64(i) ‖ u64(|X|) ‖ X)
FileNode(left, right) = SHA-512(Label("hash:detached:node")  ‖ salt ‖ left ‖ right)
EmptyFile             = SHA-512(Label("hash:detached:empty") ‖ salt)
```

Use the compact tree shape of [RFC9162, §2.1.1]. The root of an empty file is `EmptyFile`. A subtree with one leaf has root `FileLeaf(i, X_i)`, using its index in the whole file. For a subtree of `m > 1` leaves, let `k` be the largest power of two strictly less than `m`. Split the subtree into the first `k` leaves and the remaining `m − k`. Its root is `FileNode(left, right)` over the two subtree roots in that order.

To compute the root without knowing `L` in advance, push each leaf hash onto a stack. After each push, while the top two subtrees have equal leaf counts, replace them with their parent, using the older subtree as the left child. At EOF, combine the remaining subtrees from right to left. Flat signing needs only the pending hashes and a leaf buffer.

**Signature.** Derive `pk = ek ‖ vk` and `sk` from the seed (§4.1). Sign the same 104 bytes in both encodings. Prefix the flat signature with `pkh(pk)` so a verifier can locate the signer key in `O(1)`.

```
ctx     = Label("sig:detached") ‖ pkh(pk)
σ       = ML-DSA-87.Sign(sk, salt ‖ u64(L) ‖ root, ctx)
flat    = pkh(pk) ‖ salt ‖ σ
indexed = flat ‖ u64(L) ‖ root ‖ outboard
```

Including `pkh(pk)` in the context binds both `ek` and `vk`. Distinct context labels separate detached signatures from message signatures.

**Index.** The index begins at byte 4723 with the big-endian file length and the 64-byte root. The `outboard` begins at byte 4795. It contains only the internal nodes, in preorder [Bao]. For each internal node, write the `D` bytes `left ‖ right`, followed by the nodes of the left subtree and then those of the right subtree. The file supplies the leaves. There are `max(n − 1, 0)` internal nodes, so the outboard is empty for both empty and single-leaf files.

For example, with three leaf hashes `a`, `b`, and `c`, let `p = FileNode(a, b)`. The root is `FileNode(p, c)` and the outboard is `p ‖ c ‖ a ‖ b`.

To strip the index, keep the first 4723 bytes. To rebuild it, use the `salt` from bytes `[64..96)` and recompute the tree from the file, preserving `pkh(pk)` and `σ` unchanged. A signer or index builder reading a pipe can stage the child hash pairs until the final tree shape is known, then emit them in preorder.

### 6.4 Verify(acceptable signer public keys, file, signature)

Require a nonempty ordered list of well-formed public keys (§4.2) and one signature. The caller supplies a separate boundary for the file and the signature, given by a length or EOF.

**Signer lookup and encoding.** Index the acceptable public keys by `pkh(pk)` (preserving the first occurrence if duplicates appear). Read the 64-byte `pkh_S`, 32-byte `salt`, and 4627-byte `σ`. Look up the acceptable key `pk = ek ‖ vk` with `pkh(pk) = pkh_S` and reject if none matches. If the signature ends at byte 4723, it is **flat**. Any additional byte requires the **indexed** encoding. A verifier MUST NOT fall back to flat verification on an invalid index.

```
ML-DSA-87.Verify(vk, salt ‖ u64(L) ‖ root, σ, Label("sig:detached") ‖ pkh(pk))
```

**Flat.** Read the entire file once, counting bytes `L` and computing `root` as in §6.3 with `salt`. Verify the signature above using the resulting `L` and `root`. Until complete verification succeeds, the verifier MUST NOT release `L`, the signer identity, or any file bytes as authenticated.

**Indexed.** Read `u64(L)` and `root` from bytes `[4723..4795)` and verify the signature above. For `L = 0`, also require `root = EmptyFile`. Until these checks succeed, the verifier MUST NOT release `L`, the signer identity, or any file bytes. The signed length determines the entire tree shape. For a nonempty file, traverse the tree in preorder starting with the signed root as the expected hash.

- **Internal node.** Read exactly `D` bytes from the outboard. Split them into `left` and `right` and require `FileNode(left, right)` to equal the expected hash before using either child. Visit the two subtrees in order with their respective expected hashes.
- **Leaf.** Read exactly `min(S, L − i·S)` bytes from the file into `X_i`. Require `FileLeaf(i, X_i)` to equal the expected hash. Release bytes only from the verified buffer.

Complete verification of an indexed signature requires every node and leaf to verify, exactly `L` file bytes, and exactly `4795 + D·max(n − 1, 0)` signature bytes. For `L = 0`, require an empty file and exactly 4795 signature bytes. A sequential reader MUST finish these checks before reporting successful EOF, including for an empty file. A later failure does not invalidate an earlier authenticated release.

On complete success, return the authenticated signer's identity `pk` (along with the file length and verified bytes).

#### 6.4.1 Authenticated range reads

Require seekable inputs and an indexed signature; all seeks and offsets are relative to each input's starting stream position. Look up `pk` from `pkh_S`, verify the signature over `salt ‖ u64(L) ‖ root` as in §6.4 (including the `EmptyFile` check when `L = 0`), compute `n = floor(L / S) + [L mod S ≠ 0]` without overflow, and check that the file length equals `L` and the signature length equals `4795 + D·max(n − 1, 0)`. Apply the range bounds of §6.2.2. An empty range succeeds after these checks without traversal.

For each leaf intersecting the range, start at the signed root with outboard offset zero. At an internal node at offset `a`, verify the pair as in §6.4 and split the leaves as in §6.3. The left subtree starts at `a + D` and the right at `a + k·D`, since the left subtree contains `k − 1` internal nodes. Follow the child containing the requested leaf. A single leaf consumes no outboard bytes.

Read the entire leaf (`min(S, L − i·S)` bytes) at file offset `i·S`, verify `FileLeaf(i, X_i)` against the expected hash, and release the requested bytes from that same buffer. Reverify any reloaded data against the original signed root. On success, return the requested file bytes together with the authenticated signer identity `pk` and authenticated file length `L`. Range success authenticates only the requested range and its path and MUST NOT be reported as verification of the complete file or index.

## 7. Randomness

Use the operating system's random bit generator (RBG) for every seed, Argon2id salt, detached signature salt, master secret `Z`, recipient placement, ML-KEM encapsulation, Kemeleon encoding, dummy entry, and ML-DSA `rnd`. Draw fresh randomness for each use. Each detached signing operation MUST draw its salt independently of `rnd`. Adding or removing an index uses no randomness. Kemeleon encoding randomness MUST remain secret [Kemeleon, §6.2]. An RBG failure or short read MUST fail the operation.

The sender derives trailing padding deterministically from `k` (§5.3).

A sender MUST NOT reuse `Z`, encapsulation state, or manifest/chunk encryption state, including after interrupted writes, resumable-upload checkpoints, parallel worker retries, or VM snapshot rollbacks/clones. Because every AES-GCM seal uses `u96(0)` and every AES-CTR stream starts at `u128(0)`, reusing `Z` or any chunk key—even on identical plaintext, since hedged ML-DSA produces distinct signatures on retry—breaks both confidentiality and GCM integrity. Each CTR keystream position is single-use for encryption (§5.3).

## 8. Versioning

This specification defines version 1 (v1) of the encrypted message and detached signature formats. The sender and receiver select the protocol suite out of band. Neither encrypted frames nor detached signatures carry an in-band version byte. Version-specific `Label` values (§3.1) distinguish all `kdf:`, `hash:`, and `sig:` domains across encrypted messages and detached signatures. Incompatible formats MUST use distinct version prefixes. Dual-version deployments sharing keys MUST NOT silently accept downgraded protocol versions when deprecating a version for security reasons.

Key derivation and `pkh(pk)` use version-independent `K` labels (§3.1). All `K` and `Label` prefixes are pairwise prefix-free. The stored-key format (§4.3) is versioned independently via its leading version byte, which MUST be incremented whenever the stored-key format or underlying key-generation algorithms change.

## 9. References

### Standards

- **[FIPS180-4]** NIST. *Secure Hash Standard (SHS)*. FIPS 180-4, August 2015. https://doi.org/10.6028/NIST.FIPS.180-4
- **[FIPS197]** NIST. *Advanced Encryption Standard (AES)*. FIPS 197, November 2001, updated May 2023. https://doi.org/10.6028/NIST.FIPS.197-upd1
- **[FIPS203]** NIST. *Module-Lattice-Based Key-Encapsulation Mechanism Standard*. FIPS 203, August 2024. https://doi.org/10.6028/NIST.FIPS.203
- **[FIPS204]** NIST. *Module-Lattice-Based Digital Signature Standard*. FIPS 204, August 2024. https://doi.org/10.6028/NIST.FIPS.204
- **[SP800-38A]** M. Dworkin. *Recommendation for Block Cipher Modes of Operation: Methods and Techniques*. NIST SP 800-38A, December 2001. https://doi.org/10.6028/NIST.SP.800-38A
- **[SP800-38D]** M. Dworkin. *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*. NIST SP 800-38D, November 2007. https://doi.org/10.6028/NIST.SP.800-38D
- **[SP800-90A]** E. Barker, J. Kelsey. *Recommendation for Random Number Generation Using Deterministic Random Bit Generators*. NIST SP 800-90A Rev. 1, June 2015. https://doi.org/10.6028/NIST.SP.800-90Ar1
- **[RFC2104]** H. Krawczyk, M. Bellare, R. Canetti. *HMAC: Keyed-Hashing for Message Authentication*. RFC 2104, February 1997. https://www.rfc-editor.org/rfc/rfc2104
- **[RFC2119]** S. Bradner. *Key words for use in RFCs to Indicate Requirement Levels*. BCP 14, RFC 2119, March 1997. https://www.rfc-editor.org/rfc/rfc2119
- **[RFC4648]** S. Josefsson. *The Base16, Base32, and Base64 Data Encodings*. RFC 4648, October 2006. https://www.rfc-editor.org/rfc/rfc4648
- **[RFC5869]** H. Krawczyk, P. Eronen. *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*. RFC 5869, May 2010. https://www.rfc-editor.org/rfc/rfc5869
- **[RFC8174]** B. Leiba. *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*. BCP 14, RFC 8174, May 2017. https://www.rfc-editor.org/rfc/rfc8174
- **[RFC9106]** A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson. *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*. RFC 9106, September 2021. https://www.rfc-editor.org/rfc/rfc9106
- **[RFC9162]** B. Laurie, E. Messeri and R. Stradling. *Certificate Transparency Version 2.0*. RFC 9162, December 2021, §2.1.1. https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.1
- **[RFC9881]** J. Massimo, P. Kampanakis and S. Turner. *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA)*. RFC 9881, October 2025. https://www.rfc-editor.org/rfc/rfc9881.html#section-9
- **[CNSA2]** NSA. *Announcing the Commercial National Security Algorithm Suite 2.0*. Cybersecurity Advisory PP-22-1338, Ver. 1.0, September 2022. https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF
- **[PQCFAQ]** NIST. *Post-Quantum Cryptography FAQs*, seed formats for FIPS 203 and FIPS 204. https://csrc.nist.gov/projects/post-quantum-cryptography/faqs

### Papers, reports, and related specifications

- **[Kemeleon]** F. Günther, D. Stebila and S. Veitch. [Kemeleon Encodings](https://www.ietf.org/archive/id/draft-irtf-cfrg-kemeleon-02.html). Internet-Draft, draft-irtf-cfrg-kemeleon-02, July 2026. This specification pins that revision.
- **[GSV24]** F. Günther, D. Stebila and S. Veitch. *Obfuscated Key Exchange*. CCS 2024, [full version of 28 April 2026](https://opencryptology.org/2024/1086/versions/20260428T172000Z.pdf).
- **[Xag22]** K. Xagawa. *Anonymity of NIST PQC Round 3 KEMs*. EUROCRYPT 2022, [full version of 14 January 2024](https://opencryptology.org/2021/1323/versions/20240114T061328Z.pdf).
- **[AAB+24]** J. B. Almeida et al. *Formally Verifying Kyber, Episode V: Machine-Checked IND-CCA Security and Correctness of ML-KEM in EasyCrypt*. Cryptology ePrint Archive, 2024/843. https://eprint.iacr.org/2024/843
- **[Ste26]** D. Stehlé. *ML-KEM's Failure Probability is Tiny, Provably*. Cryptology ePrint Archive, 2026/3104. https://eprint.iacr.org/2026/3104
- **[PURBs]** K. Nikitin et al. [Reducing Metadata Leakage from Encrypted Files and Communication with PURBs](https://petsymposium.org/popets/2019/popets-2019-0056.pdf). PoPETs 2019, §4.4.
- **[Bao]** J. O'Connor. [Bao specification](https://github.com/oconnor663/bao/blob/master/docs/spec.md). Preorder traversal, outboard encoding and verified streaming. Section 6.3 defines the detached tree shape, wire format and hash functions for Actual Trash.
- **[AHU19]** A. Ambainis, M. Hamburg and D. Unruh. [Quantum Security Proofs Using Semi-classical Oracles](https://www.shiftleft.org/papers/semiclassical/semiclassical.pdf). CRYPTO 2019.
- **[HI21]** A. Hosoyamada and T. Iwata. *On Tight Quantum Security of HMAC and NMAC in the Quantum Random Oracle Model*. Cryptology ePrint Archive, 2021/774, [full version of 14 January 2024](https://opencryptology.org/2021/774/versions/20240114T061328Z.pdf).
- **[BCFG25]** M. Backendal, S. Clermont, M. Fischlin and F. Günther. [Key Derivation Functions Without a Grain of Salt](https://eprint.iacr.org/2025/657.pdf#page=45). EUROCRYPT 2025, full version, Appendix E.3.
- **[CDFFJ21]** C. Cremers, S. Düzlü, R. Fiedler, M. Fischlin and C. Janson. [BUFFing signature schemes beyond unforgeability and the case of post-quantum signatures](https://publications.cispa.saarland/3417/1/Buff.pdf#page=19). Version 1.2, April 2021.
- **[MV04]** D. A. McGrew and J. Viega. [The Security and Performance of the Galois/Counter Mode (GCM) of Operation](https://eprint.iacr.org/2004/193.pdf). Cryptology ePrint Archive, 2004/193, full version.

## Appendix A. Test vectors

The [reference vectors](vectors/README.md) cover key generation (§4.1), public key encoding (§4.2), stored keys (§4.3), both encodings of detached signatures (§§6.3–6.4), stream subkeys (`dem.txt`), encrypted messages (§§5–6.2), recipient-discovery benchmark fixtures (`discovery.bin`), and context-separation rejections (`reject.txt`).

For detached signatures, record the seed, salt, ML-DSA `rnd`, file length, leaf hashes, root, and both encodings. Include empty files, partial and full leaves, and trees with three and five leaves. Check that stripping and rebuilding the index reproduces the exact bytes. Test invalid indexes, wrong file lengths, ranges crossing a subtree boundary, and failure after a verified prefix.

To generate additional independent test vectors for encrypted messages, record enough information to reproduce each message.

- Record the sender seed, recipient identities and positions, `Z`, encapsulation inputs, Kemeleon encoding randomness, dummy entry contents, signing randomness (`σ_0`, each `σ_i`, `σ_end`), `P`, `L`, and `s`.
- Compare intermediate keys, hash inputs, chunk offsets, chunk headers, ciphertext, padding, trailer, manifest, and complete message.
- Include empty files, partial and full single-chunk files (`L = C_SIZE`), multi-chunk boundaries (`L = C_SIZE + 1`), corrupted chunk headers or padding, corrupted trailers, and truncation before and after the last plaintext byte.

These layout examples use byte lengths. At `L = C_SIZE` (16 MiB), the file fits in a single chunk with no chunk header and no trailer; adding one plaintext byte transitions to multi-chunk mode, introducing one chunk header (4656 bytes) and the trailer (4659 bytes).

| Padded recipient count s | Plaintext L | Header h | Chunks n | Body B | Trailer T | Total P | Padding p |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 6954 | 0 | 0 | 0 | 6954 | 0 |
| 1 | 0 | 6954 | 0 | 0 | 0 | 7168 | 214 |
| 1 | 1 | 6954 | 1 | 1 | 0 | 6955 | 0 |
| 1 | 16777216 | 6954 | 1 | 16777216 | 0 | 16784170 | 0 |
| 1 | 16777217 | 6954 | 2 | 16781873 | 4659 | 16793486 | 0 |
| 4 | 67108864 | 13266 | 4 | 67122832 | 4659 | 67140758 | 1 |
| 4 | 67108865 | 13266 | 5 | 67127489 | 4659 | 67145414 | 0 |
| 65535 | 281474976710656 | 137890490 | 16777216 | 281553091423696 | 4659 | 562949953421312 | 281396724102467 |

## Appendix B. Supporting security arguments

Appendices C–H use four supporting results. Section B.1 covers binding. Sections B.2 and B.3 explain how the analysis moves from ML-KEM ciphertexts to uniform wire bytes. Section B.4 gives the statistical losses for Kemeleon and AES. A formal proof of the protocol is outside the scope of this document.

### B.1 Commitment and signed opening binding

- **Binding with adversarial keys.** With a fixed extract salt, HKDF's first full output block binds the input secret and `info` under collision resistance of the underlying hash [BCFG25, Appendix E.3]. Each of `cm`, `rcm_i`, and `kcm` (§4.3) retains that entire 64-byte block [RFC5869, §2.3]. Since `info` includes `pkh(pk)` (and `cm` for recipient entries; `header` for stored keys), SHA-512 collision resistance against the §2.2 adversary binds `cm` to `(Z, pk_S)`, `rcm_i` to `(ss_i, cm, pk_R)`, and `kcm` to `(ikm, header)`, even for adversarially chosen inputs. Recipient and stored-key binding therefore require no GCM key commitment.
- **Fixed signature and digest.** ML-DSA provides message-bound signatures [RFC9881, §9] [CDFFJ21, proof of Proposition 5.1 for Dilithium]. For fixed `vk_S` and any of the three signcryption contexts (`sig:header`, `sig:chunk`, `sig:trailer`), a signature binds its digest even with the signing key disclosed, assuming collision resistance of ML-DSA-87's 64-byte SHAKE256 outputs against the §2.2 adversary [FIPS204, Algorithm 8].
- **Signed opening.** Under SHA-512 collision resistance, `d_0` binds `cm`, the exact bytes of `R`, and `metadata_0` (§5.4), which fixes `pkh(pk_S)`, `s`, `h`, `|ct_0|`, `is_final`, `p_if_final`, and `H_0`.

  The digest omits the signature. With `σ_0` and the manifest key `a` fixed, sealing the same `metadata_0` and `σ_0` with nonce `u96(0)` and associated data `cm` reproduces the same manifest. This fixes the entire signed opening `msg[0..h]` (§C.2).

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

**Kemeleon.** The encoding term (§B.3) is at most `5δ` per real recipient entry (approximately `2^-141.249`) and `5·E[r]·δ ≤ 5·MAX_RECIPIENTS·δ` per frame per test for an adaptively chosen set of `r` recipients. Because §C.4 restores ordinary decapsulation under `S_compr` before switching all `r` selected encodings to uniform bytes in one step—and the pre-sample transcript is independent of those encodings—this term does not scale with the total number of eligible receivers `N`. The exact maximum real recipient counts clearing 128-bit concrete statistical bounds (`≤ 2^-128`) are `r ≤ 9736` per frame per test (`5·9736·δ ≈ 2^-128.000`), `r ≤ 4868` per frame with `Bad` or across two disjoint `r`-recipient sets in Appendix D (`10·4868·δ ≈ 2^-128.000`), and `r ≤ 2434` across two-sided games with `Bad` (`20·2434·δ ≈ 2^-128.000`). At `MAX_RECIPIENTS = 65535`, the Kemeleon encoding bound is `≤ 2^-125.249` per frame per test (`≤ 2^-124.249` with `Bad` or across two disjoint 65535-recipient sets; `≤ 2^-123.249` across two-sided games with `Bad`).

**AES switching.** Let `b_j` count the AES blocks used under each `chunk_body_key` and `padding_key` segment. Each `b_j ≤ 2^20`, and the total across all payload and padding segments is at most `2^45` because `P ≤ 2^49` and the header exceeds the partial-block rounding allowances, contributing at most `2^45·(2^20 − 1)/2^129 = 2^-64 − 2^-84`. For GCM seals under independent keys: each 64-byte recipient wrap uses 6 AES blocks (`6·5/2^129 ≈ 2^-124.09`, summing `Pr[E_j]·30/2^129` over eligible receivers to `E[r]·30/2^129 ≤ 65535·30/2^129 ≈ 2^-108.09` per frame per test without scaling with `N`); the 4770-byte manifest uses 301 AES blocks (`301·300/2^129 ≈ 2^-112.54` per seal); each sealed chunk header (`i ≥ 1`, at most `2^24 − 1` chunks) uses 292 AES blocks under its own `chunk_hdr_key(i)` and the trailer uses 293 blocks under `trailer_key`, contributing at most `((2^24 − 1)·292·291 + 293·292)/2^129 < 2^-88.6`. Because the `2^-84` margin absorbs all GCM switching terms (including the `Bad` track), the combined permutation-to-function switching term per frame remains strictly below `2^-64`.

These terms accumulate across frames and across both sides of a two-sided comparison. The Kemeleon encoding term clears 128-bit concrete statistical bounds up to `r ≤ 9736` per frame per test (`r ≤ 4868` with `Bad` or across two disjoint `r`-recipient sets in Appendix D; `r ≤ 2434` across two-sided games with `Bad`), and at `MAX_RECIPIENTS = 65535` achieves `≤ 2^-125.249` (`≤ 2^-124.249` with `Bad` or two disjoint sets; `≤ 2^-123.249` two-sided with `Bad`). Co-recipient privacy for a common `s` (Appendix D) avoids bulk AES-CTR and manifest switching but incurs up to `131070·30/2^129 ≈ 2^-107.09` in recipient-wrap GCM switching across two disjoint 65535-recipient sets; single-chunk sender anonymity (`L ≤ C_SIZE`, Appendix E) avoids chunk-header, trailer, and bulk CTR switching but incurs manifest (`301·300/2^129 ≈ 2^-112.54` per seal) and wrap GCM switching (`≤ 2^-108.09` at 65535 recipients) plus the manifest GHASH integrity term (`300·Q/2^128`) on each side (with wrap and manifest switching counted for both the guess and `Bad`); multi-chunk sender anonymity additionally incurs chunk-header/trailer GCM switching (`< 2^-88.6` per side at `2^24` chunks); and full-frame switching at `2^49` bytes remains `< 2^-64` per frame (`< 2^-64` for single-frame pseudorandomness, `< 2^-63` across two-sided full-frame comparisons).

## Appendix C. Confidentiality

### C.1 Common setting

The definitions in Appendices C–H give the adversary the most permissive application access described in §2.2. The receiver restriction in §C.2 applies only to privacy comparisons.

**Sender operations.** The adversary can request fresh encryptions and detached signatures on chosen inputs under honestly generated keys. For encryption it can specify any valid padded recipient count `s` and total length `P` (§5.1). It sees the finished frame. Intermediate streaming writes before completion are outside the experiment.

**Receiver operations.** The adversary can request decryption, authentication, and range reads on inputs of its choice. It chooses both ordered key lists. It sees each result as the receiver releases it, including metadata, partial plaintext, and eventual rejection. It can choose its next input after seeing a result, even during a read.

**Receiver identities.** For each position in the receiver list, the adversary either names a participant whose seed the experiment holds or supplies a seed of its own. The receiver uses the identity and decapsulation key derived together from that seed (§§4.1, 6.2). Selecting an honest receiver gives access to that operation only. It does not let the caller pair the receiver's decapsulation key with a different public identity. Recipient public keys for encryption and acceptable sender keys for verification may be any well-formed keys (§4.2), including keys with shared components.

**Request bound.** Let `Q` be a fixed positive integer bounding the total number of receiver requests over the entire interaction. Count each decryption, authentication, or range request once when it starts, including streams that remain pending or end early.

**Disclosure.** The adversary receives all public keys and retains its own key material (§2.1). The disclosures below concern keys generated by honest participants under §4.1. Those keys remain secret unless a definition specifies otherwise. Restrictions on disclosure apply throughout, including to key components shared across identities.

### C.2 Privacy comparisons

For each privacy target in Appendices C–F, the adversary chooses two valid alternatives with the same transmitted length `P`. It receives a fresh sample from one of them, chosen with equal probability. It can make requests before and after receiving the sample. The target is that it can do no better than guess which alternative was chosen, apart from a negligible advantage.

**Signed opening.** As defined in §5, the opening is the header `msg[0..h]` for every message, whether empty, single-chunk, or multi-chunk. Body ciphertext, padding, and the trailer are outside the opening.

**Exclusion length.** Before sampling either alternative, set `t` to the shorter of the two signed opening lengths. For ciphertext pseudorandomness (Appendix F), use the opening length of the candidate encryption. In both cases the same `t` applies whichever alternative the experiment samples.

**Receiver access.** Exclude a request if its frame starts with the first `t` bytes of the sample, even if later bytes change or are missing. This applies to every key list and receiver operation, including pending streams and empty ranges. An excluded request yields only the usual opaque rejection. Process a frame normally if it ends before `t` bytes or differs within those bytes.

This restriction applies only to privacy comparisons. Implementations follow §6.2 without the exclusion.

### C.3 Outsider and insider confidentiality

Fix a sender identity generated from a fresh §4.1 seed. After seeing the public keys and making any initial requests (§C.1), the adversary chooses a nonempty set of protected receivers. This choice fixes the recipients for both alternatives and determines the disclosures.

- **Outsider confidentiality.** The adversary receives no participant's secret key.
- **Insider confidentiality.** The adversary receives every nonrecipient's seed, including the sender's if the sender is a nonrecipient. If the sender is a recipient, the adversary receives the sender's signing key while the sender's seed and decapsulation key remain secret.

After these disclosures, the adversary chooses two plaintexts, a padded recipient count for each, and a common transmitted length `P`. The alternatives may differ in content, plaintext length, and padded recipient count as long as both layouts are valid (§5.1). The sample is an encryption of one alternative.

### C.4 Confidentiality argument sketches

#### Insider confidentiality

The insider knows the sender's signing key, either through the seed or by direct disclosure when the sender is a recipient. We cannot rely on signature unforgeability. Consider each candidate plaintext separately. The aim is to reach the same distribution for both, while preserving the adversary's view of receiver operations. All assumptions below concern the adversary in §2.2.

The argument uses three replacements. First hide the recipient entries, then the message keys and manifest, then the chunks, chunk headers, padding, and trailer. The receiver simulation must remain valid as those replacements take effect. In particular, the argument defers the integrity bound for the manifest until step 2 makes its key independent.

**Accidental repetitions.** Throughout Appendices C–F, fresh draws are independent and may repeat. Each comparison specifies which computations share a replacement. Other honest encryptions proceed normally before and after the sample. Count the entire simulation, including local AES evaluations and public oracle queries, in each reduction's resource bounds.

#### HKDF comparisons

**Model.** Model the SHA-512 compression function `f(state, block)` as a public quantum random oracle from a 512-bit state and a 1024-bit block to a 512-bit state. All SHA-512 computations in the experiment share this oracle and retain the standard initial value `IV`, iteration, and padding [FIPS180-4]. Count all direct queries to `f` by the distinguisher and its simulation as `q_f` in each comparison.

**Extract.** Each comparison starts with a hidden uniform `w`-bit input `X` used only through this derivation, with `w = 256` for `ss_i` and `k`, and `w = 512` for `seed` and `Z`. The empty salt gives an all-zero padded HMAC key [RFC5869, §2.2] [RFC2104, §2]. Let `I = f(IV, ipad)` and `O = f(IV, opad)`. Write `P_b(x)` for the single final block containing a `b`-bit suffix `x` and SHA-512 padding after one full prefix block. Then

```
Y   = f(I, P_w(X))
PRK = f(O, P_512(Y))
```

The final blocks encode total lengths of `1280` bits (`0x0500`, when `w = 256`) and `1536` bits (`0x0600`, for `Y` and when `w = 512`), whereas `ipad` and `opad` end in `0x3636` and `0x5c5c`. Thus the prefix inputs are always distinct from the final inputs. When `w = 256`, the two final blocks have distinct length suffixes; when `w = 512`, the two final inputs are distinct whenever `I ≠ O` (which fails with probability `2^-512`).

Sample `X`, two uniform 512-bit strings `Y` and `PRK`, and `f` independently. Only the Extract reduction receives `PRK` to compute Expand using `f`. It keeps `PRK` hidden from the protocol adversary.

Compare this with the same experiment after programming the two displayed inputs to return `Y` and `PRK`, respectively (conditioned on `I ≠ O` when `w = 512`). This gives real Extract. Conditional on the two public prefix evaluations, the inner point receives a fresh uniform value and that value selects a distinct outer point which also receives a fresh uniform value.

In the unprogrammed experiment the view is independent of `X` and `Y`. When `w = 256`, a measured query can match at most one of the two final block formats, so its probability of hitting either point is at most `2^-256`; [AHU19, Theorem 3] bounds the change in acceptance probability by `2q_f·2^-128`. When `w = 512` and `I ≠ O`, a measured query has a single chaining value matching at most one of `I` or `O`, so its probability of hitting either point is at most `2^-512`; accounting for `I = O` bounds the change by `2q_f·2^-256 + 2^-512`. Both counts include compression calls made while computing Expand from the supplied `PRK`.

**Expand.** The Expand reduction has oracle access to HMAC-SHA-512 under a hidden `PRK` that is now uniform and independent of `f`. By [HI21, Proposition 6], replace that oracle by a random function independent of `f`. The block, state, and key lengths are 1024, 512, and 512 bits. SHA-512 padding is injective and appends bits determined by the input length. The longest HMAC message is the second recipient block, with 64 bytes of previous output, 157 bytes of `info` (`Label("kdf:recipient") ‖ cm ‖ pkh(pk_R)`), and one counter byte (222 bytes total). It takes two padded blocks after the key prefix.

For this bounded length and `q_HMAC` calls to the keyed oracle, the advantage is at most `O(((q_f + q_HMAC)^(3/2) + q_f + q_HMAC)·2^-256)`. The theorem allows quantum access to both oracles.

**Composition.** Replace Extract once per independent draw of a secret and use one Expand random function for all derivations from that draw. Other derivations use the same public `f`. In the respective real branches, a repeated `X` gives the same `PRK` and a repeated `PRK` gives the same HMAC function. The distinguishing bounds cover any loss of this agreement.

Charge both losses for each such comparison. The Extract bound grows linearly with the query budget and the Expand bound hides constants, so these estimates alone give no fixed concrete security level.

The final counter byte separates the first and second HMAC inputs [RFC5869, §2.3]. Within each block the fixed widths and distinct labels separate the specified `info` strings. Distinct strings therefore give independent uniform outputs in the comparison and repeated calls agree.

- **Key generation (§4.1).** For an identity whose 64-byte seed remains secret, replace the two derivations together by independent uniform inputs to the two key generators. The reduction can then disclose the resulting signing key when required.
- **Recipient keys (§5.2).** Under a uniform 32-byte `ss_i`, replace `rcm_i ‖ w_i` across all `(cm, pk_R)` inputs by an independent random function of `Label("kdf:recipient") ‖ cm ‖ pkh(pk_R)`. Distinct `cm` values therefore receive independent uniform `(rcm_i, w_i)` pairs.
- **Message keys (§5.2).** Under a uniform 64-byte `Z`, jointly replace `cm` (under `Label("kdf:commitment") ‖ pkh(pk_S)`) and `k ‖ a` (under `Label("kdf:message")`) by independent uniform outputs. Because the two labels are distinct under the same `PRK`, the reduction can publish `cm` while using `k` and `a` as independent keys in the comparison.
- **Chunk, padding, and trailer keys (§5.3).** Under a uniform `k`, jointly replace all `chunk_hdr_key(i) ‖ chunk_body_key(i)`, `padding_key(b)`, and `trailer_key` outputs by independent uniform 32-byte keys. Their three labels and fixed-width indices give distinct inputs. Reuse each key only for its assigned chunk header, chunk payload, padding segment, or trailer.

#### GCM under an independent key

**AES comparison.** Assume AES-256 is a pseudorandom permutation against the §2.2 adversary with classical queries to the challenge oracle. Each wrap (6 blocks), chunk header (292 blocks), trailer (293 blocks), manifest (301 blocks), or CTR segment (at most `2^20` blocks) uses its own independent key; for the manifest comparison the reduction uses the oracle for the single genuine seal (and testing any recorded manifests for integrity needs only the same `H = AES(a*, 0)` and `AES(a*, J_0)` evaluations). If a locally derived key equals the hidden uniform key, local AES evaluations agree with the real oracle automatically. The AES distinguishing advantage covers losing that agreement when the oracle becomes an independent random permutation, even across GCM and CTR.

**Ciphertext and tag.** Switch the permutation to a random function, charging the switching cost. With the 96-bit zero nonce, the GHASH key, tag mask, and payload masks use distinct AES inputs starting at counters 0, 1, and 2, respectively [SP800-38D, Algorithms 4–5]. Independent payload masks give uniform ciphertext even for known plaintext. The independent tag mask makes the full tag uniform given that ciphertext and the associated data.

**Integrity.** In the random function comparison, apply the forgery bound for almost XOR universal hashing to GHASH after one seal at the same nonce [MV04, Lemmas 2 and 5]. Because every recorded manifest uses the same 64-byte associated data `cm*` and fixed 4770-byte ciphertext length (299 padded blocks), the 4 associated-data blocks and length block cancel in the GHASH difference polynomial, giving forgery probability at most `300·2^-128` per recorded manifest (or `304·2^-128` without cancellation). Switching the permutation to a random function once and applying a union bound over all `≤ Q` recorded manifests gives `Adv_AES + 301·300/2^129 + 300·Q/2^128` without multiplying the AES or switching costs by `Q`.

#### Key hiding and receiver simulation

Write `cm*`, `k*`, and `a*` for the sample's public commitment, stream key, and manifest key. Compare the receiver in §C.2 with a simulator that rejects every frame carrying `cm*` and runs §6.2 normally for any other commitment. The exclusion in §C.2 still covers only frames matching the first `t` bytes. We will bound the cost of this change while hiding the sample keys.

In the simulated execution, privately record each complete sealed manifest submitted with `cm*` that differs from the sample's sealed manifest. Include requests that stop immediately after that field.

**The event `Bad`.** Let `Bad` mean that any recorded manifest opens under `a*` with nonce `u96(0)` and associated data `cm*`. This test needs only the submitted bytes and the manifest key. It can be evaluated after the interaction and never affects the answers.

**First observable difference.** Run both executions with the same randomness up to their first observable difference. A permitted request carrying `cm*` would have to pass recipient search, the message commitment check, and header signature verification to release any authenticated result.

- Except with a SHA-512 collision, message binding (§B.1) makes a successful commitment check `cm′ = cm*` select the original `(Z*, pk_S*)` and hence `a*`, regardless of the selected entry.
- If a different sealed manifest opens under `a*`, the simulator has already recorded it by the time of that first difference. This implies `Bad`. We have yet to bound its probability.
- The original sealed manifest fixes `metadata_0*` and `σ_0*`. Except with the SHAKE256 and SHA-512 collisions described in §B.1, verifying `σ_0*` then fixes `R*` byte for byte. This reproduces the entire signed opening `msg*[0..h]`, so §C.2 excludes the request.

Subject to these properties and the stream handling below, the probability of a first difference is bounded by the probability of `Bad` in the simulated execution. This also covers metadata released before any plaintext and successful empty ranges.

**When rejection is observable.** Under §6.2, if the receiver rejects before releasing any authenticated output (including every pre-signature rejection, signature failure, and §6.2.1 authentication failure), it reports rejection only at the end of the supplied frame (or at the public §6.2 `max_frame + 1` ceiling on an unframed stream, or immediately if an explicit `frame_len` lies outside `[PREFIX + RECIPIENT_ENTRY_SIZE, max_frame]`). The comparison follows the same rule for excluded requests (§C.2) and the simulator follows it for every request carrying `cm*`. If the adversary pauses the stream before that boundary, neither execution has returned a result. At that boundary both return the same opaque rejection.

Keep the state of each pending request across the sample choice. A stream still supplying its commitment can be classified when those bytes arrive. For commitments different from `cm*`, preserve the ordered search, every release, and any later failure, including when the adversary interleaves operations.

**Commitment prediction.** At most `Q` receiver requests have supplied a complete commitment before the sample (§C.1), including completed requests. Run a separate comparison up to the sample choice, test whether the chosen sender's fresh `cm*` matches any of those commitments, and stop before constructing the wraps.

This test uses `Z` only through the message derivation, even in Appendix D where co-recipients later learn `Z`. By the HKDF comparison above, the match probability is at most the cost of one message derivation replacement plus `Q·2^-512` for an independent uniform commitment.

**Commitment repetition.** Let `q_enc` bound the number of other honest encryptions over the interaction. If one of them produces `cm*`, message binding (§B.1) forces the same sender identity and `Z` except for a binding failure. For earlier encryptions the sample draws 64-byte `Z` independently of all prior secrets. For later encryptions each fresh draw is independent of the sample even if its secret has been disclosed. The probability of any such repeat is at most `q_enc·2^-512` plus the message binding failure probability.

#### Replacing the sample

Keep using the simulator. Through step 1 and the key derivation in step 2, track both the adversary's guess and the private test for `Bad`.

1. **Hide the recipient entries.** For each protected recipient in turn, replace `(ec_i, ss_i)` with `(EncodeCtxt(S_compr()), U)`, replace `rcm_i` and `wrapped_i` by independent random bytes, and restore ordinary decapsulation. After all `N` indices have been processed, replace all `r` selected encodings `ec_i` from `EncodeCtxt(S_compr())` with independent 1960-byte uniform strings in one step. The dummy entries are already uniform. After this step, the entire recipient region is uniform.
2. **Hide the message keys.** With every copy of `Z` hidden, use the message key argument above to replace `cm`, `k`, and `a` by independent random values. Keep the genuine GCM seal under the resulting `a*` until the integrity argument below is complete. Then drop the private test and replace the sealed manifest with random bytes. The seal replacement uses the GCM comparison above.
3. **Hide the body, chunk headers, padding, and trailer.** Apply the joint key replacement above for all `chunk_hdr_key(i)`, `chunk_body_key(i)`, `padding_key(b)`, and `trailer_key`. Use the AES comparison one key at a time, switching each resulting permutation to an independent random function and charging the distinguishing advantages and switching costs (§B.4).

   For each chunk `i`, the payload `ct_i` receives independent CTR mask bytes (making `ct_i` uniform). For each `i ≥ 1` (and for `trailer` when `L > C_SIZE`), the single GCM seal under its independent key becomes uniform random bytes, hiding all chunk metadata, `σ_i`, `P`, `L`, and `σ_end`. The padding stream encrypts zeroes under independent masks, so its `p` bytes are uniform independently of the chunks and trailer, including for `L = 0`. The simulator rejects `cm*` and needs none of these keys to answer other requests. Thus the entire frame becomes `P` independent uniform bytes even when one candidate is single-chunk (`L ≤ C_SIZE`) and the other is multi-chunk (`L > C_SIZE`).

#### Step 1 with adaptive receiver selection

Order the `N` eligible honest receivers by key generation, including the sender if eligible. Compare successive experiments that replace the entries of selected recipients with `(EncodeCtxt(S_compr()), uniform rcm, uniform wrap)` in that order. Both endpoints of each entry comparison use §4.1 for every honest identity. Every disclosed seed must reproduce its public key.

At each index, the reduction embeds the target key at generation and generates the other honest identities normally. It handles requests from the start. If the adversary omits the target, the two endpoints agree on those runs. The reduction can therefore return zero before any seed disclosure. On the remaining runs the target's seed stays secret, and the reduction can supply every required nonrecipient seed and the sender's signing key, even when the sender is the target.

For this index alone, separate the target's keys at generation, replace its entry as below, and reverse key separation after restoring ordinary decapsulation. Use the same rule for omitted targets throughout these comparisons.

This bounds the change in each test (the adversary's guess or the indicator of `Bad`) without conditioning on selection. For each test and each plaintext, sum over all `N` indices, counting both directions of key separation per index. Once all `N` indices are replaced, every selected real entry holds `EncodeCtxt(S_compr())` alongside independent uniform `rcm` and `wrap` bytes, and ordinary decapsulation is active everywhere; conditioning on the pre-sample transcript (which fixes `r` independently of the encodings) and switching all `r` selected encodings to uniform 1960-byte strings in a single final step costs at most `5·E[r]·δ ≤ 5·MAX_RECIPIENTS·δ` per test (§§B.3–B.4), independent of `N`.

#### Step 1 for a single recipient entry

**Joint replacement.** Apply the SPR-CCA argument with `S_compr` (§B.2), counting its reduction losses per index and test. After key separation the reduction can publish the supplied raw `ek` alongside its independently generated `vk`. Given the challenge `(c*, K*)`, encode `c*` once with fresh §5.2 randomness to obtain `ec*`. Use `(ec*, K*)` for the target entry if selected.

**Decapsulation queries.** From the start of the interaction, use `K*` whenever a candidate for the target key decodes to `c*`, regardless of its encoding or position. Refer only other decoded ciphertexts for that key to the decapsulation oracle. Keep the original wire bytes for hashing and preserve the order of candidate and receiver checks. In the real branch this agrees with ordinary processing up to ML-KEM correctness error.

The reduction runs every other encapsulation locally, including those under the same `ek`. The sender uses the secret returned by that encapsulation even if the ciphertext repeats `c*` or the secret repeats `K*`. The receiver rule above applies in both branches, so the SPR-CCA comparison includes the effects of either repetition.

**Hiding `rcm*` and `wrapped*` without unwrap skipping.** Before beginning step 1, introduce a single hybrid that aborts if the commitment prediction event above occurs; after step 2 (where `cm*` is already uniform and independent of pre-sample queries), remove that abort on the adversary-guess track (at cost `Q·2^-512`; on the `Bad` track no removal is needed). In the simulated branch, `K*` is uniform and independent of `c* ← S_compr()`. Apply the recipient HKDF comparison above to replace `HKDF(K*, Label("kdf:recipient") ‖ cm ‖ pkh(pk_R))` by a private random function `H(cm, pk_R)`.

Because pre-sample commitment prediction has been ruled out and post-sample requests carrying `cm*` are rejected by the simulator, every receiver request reaching recipient search carries a commitment `cm ≠ cm*`. Its HKDF `info` string is therefore disjoint from the sample's `Label("kdf:recipient") ‖ cm* ‖ pkh(pk_R)`. Consequently, `(rcm*, w*) = H(cm*, pk_R)` is uniform and completely independent of every receiver query. Replace the sample's GCM wrap under `w*` with 80 uniform random bytes using the GCM comparison above (requiring no unwrap-integrity reduction). The sample's `rcm*` is already independent uniform bytes.

Now resample `H(cm*, pk_R)` independently (no query ever touches `cm*` again) and apply the recipient HKDF comparison in reverse to replace `H` with `HKDF(K**, ·)` for a fresh uniform 32-byte secret `K**` independent of the sample. This restores ordinary HKDF evaluation on `c*` with zero unwrap-skipping loss.

#### Restoring ordinary decapsulation in step 1

**Implicit rejection.** After key separation the target receiver's hidden 256-bit `z` is uniform and independent of its other key material. Ordinary decapsulation returns `J(z ‖ c)` when re-encryption fails [FIPS203, Algorithm 18]. In the QROM of §B.2, apply [Xag22, Lemma 2.2 and Appendix B.2, Game 0 to Game 1] to replace these rejection outputs for `c ≠ c*` by a private random function `F(c)` with 32-byte outputs. The adversary retains quantum access to `J`. The receiver uses the same function throughout the interaction, including before the sample, and indexes it by decoded ciphertext.

The fresh shared secret `K**` used for `c*` is independent of all other values of `F`, so take it as `F(c*)`. Now run the ordinary re-encryption check on every candidate, using `F` on rejection. This changes an answer only if `c*` passes the check. Since `c*` comes from `S_compr()` independently of the target key and coins oracle, the statistical disjointness bound in §B.2 applies, giving probability at most `(4/q)^256`. Apply the same comparison in reverse on the full domain to restore `J(z ‖ c)` and hence ordinary decapsulation.

**Cost.** Each direction costs at most `2(q_J + q_D)·2^-128`, where `q_J` and `q_D` bound public queries to `J` and classical decapsulations under the target key, respectively. Count both directions per index and test, separately from the rejection term inside the SPR-CCA reduction (§B.2).

#### Bounding `Bad` in step 2

The reductions for step 1 choose `Z` and derive `a*` themselves. A separate reduction for the message derivation instead receives the entire real or random `(cm*, k*, a*)` for a hidden random 64-byte `Z`. All published wraps are already random and ordinary decapsulation has been restored, so this reduction can construct the sample and run the simulated receiver without `Z`.

Both kinds of reduction can run the private test for `Bad`. A change in its probability contributes at most the corresponding replacement costs, just as a change in the adversary's guess would.

**Integrity reduction.** Now `a*` is independent of the other keys and the simulator never needs it to answer requests. Because testing `Bad` across all `≤ Q` recorded manifests (§C.1) needs only the single genuine seal's `H = AES(a*, 0)` and `AES(a*, J_0)` evaluations, applying the manifest integrity argument above directly bounds `Pr[Bad]` by `Adv_AES + 301·300/2^129 + 300·Q/2^128` (a single AES comparison and switching cost, with only the GHASH union bound scaling with `Q`).

The cost of changing the receiver is therefore bounded by this manifest integrity bound, the cost of carrying the private test through the replacements, and the terms for hash collisions and predicting or repeating `cm*`.

#### Concluding the insider argument

After step 1 the receiver needs no record of the real entries. After steps 2 and 3 the entire sample consists of `P` independent uniform bytes, even when the candidates differ in padded recipient count, single- vs. multi-chunk layout or padding length. Both alternatives use the same cutoff. Given the same observations so far, the next adaptive request therefore has the same distribution too.

For each candidate, include both the cost of changing the receiver and the cost of replacing the sample. Count the shared steps in each bound. The conclusion is conditional on the assumptions above. Section B.4 quantifies some of the losses.

#### Outsider confidentiality

An insider can run any outsider using the same public keys and operations, withholding the extra seeds and signing key from it. The two plaintexts, padded recipient counts, transmitted length, and receiver restriction are unchanged. The outsider's advantage therefore cannot exceed the insider's.

## Appendix D. Recipient privacy

**Experiment.** Fix an honest sender and a plaintext. After seeing the public keys and making any initial requests, the adversary chooses two nonempty recipient sets `A` and `B`, a valid padded recipient count for each, and a common transmitted length `P` (§C.2). Let `I = A ∩ B`. The sample is an encryption to either `A` or `B`.

At a common padded recipient count, equal set sizes isolate the privacy of recipient identities. Allowing different set sizes also tests whether the message hides the number of recipients.

- **Outsider.** Every receiver in either set is protected. The adversary belongs to neither set. The padded recipient counts may differ.
- **Co-recipients.** Both alternatives use the same `s` because opening the manifest reveals it. The adversary controls one or more recipients in `I`. They may choose their own keys, pool their secrets, and see the plaintext, sender, `s`, their own entry positions, and `Z, k, a`. Every receiver whose membership differs is protected.

**Different padded recipient counts (outsiders only).** Apply §C.4 separately to each side through step 3, using the same shorter cutoff for both (§C.2). Every real entry on that side belongs to a protected receiver. Withhold any extra insider disclosures. The receiver simulation and replacements thus give the same `P` uniform bytes and simulated responses on both sides.

Sum the two §C.4 costs, including the comparisons for `Bad`. This argument does not require the boundaries of `R`, chunks, padding, and the trailer to coincide.

**Same padded recipient count.** Sections D.1–D.3 cover both adversaries when `s` is the same on both sides. The argument must work even for co-recipients who know the message keys.

### D.1 Key separation and receiver simulation

**Common key hybrid.** Apply §C.4's key separation argument at key generation, before the adversary chooses `A` and `B`. Include the fixed sender and every honestly generated identity eligible to be a protected receiver, even those eventually in neither set. Their seeds remain secret in this comparison.

Replace the §4.1 outputs once per distinct identity and keep the resulting keys fixed throughout. Use the same hybrid on both sides and leave adversary-generated keys unchanged.

**Signing oracle.** We take strong unforgeability under chosen-message attack (SUF-CMA) for hedged ML-DSA-87 against the §2.2 adversary as a primitive assumption [FIPS204, §§1 and 3.1]. The reduction generates the sender's ML-KEM key pair independently of the supplied ML-DSA verification key. It obtains signcryption signatures from the hedged signing oracle under `Label("sig:header")`, `Label("sig:chunk")`, and `Label("sig:trailer")` (§§5.3–5.4), and detached signatures under `Label("sig:detached") ‖ pkh(pk)` (§6.3).

**Receiver simulation.** For each alternative, change the receiver to reject every request carrying the sample's `cm`. Process other commitments normally. Use §C.4's handling of pending streams, commitment prediction, and rejection at frame end. Here co-recipients know `a` and can seal manifests themselves, so the justification for rejection must come from the sender's header signature.

**Original signature.** By message binding (§B.1), the sample's `cm` fixes `Z` and the sender identity. The original header signature `σ_0` fixes `d_0`, `R`, and `metadata_0`. With the same keys, nonce, and associated data, sealing the same `metadata_0` and `σ_0` reproduces the original manifest. The entire signed opening `msg*[0..h]` then matches, so §C.2 excludes the request.

**New signature.** Outside the commitment repetition and binding events bounded in §C.4, any other successful verification with that commitment requires a new valid header signature `σ_0`. This uses strong unforgeability under the honest sender's key, including for a second signature on the same digest. Chunk, trailer, and detached signatures all use separate contexts.

### D.2 Removing one recipient

Keep the key hybrid and simulated receiver from §D.1. Consider the eligible receivers in key generation order. On each side, replace a receiver's real entry with a dummy entry of independent uniform bytes only if that receiver belongs to the chosen set on that side but not to `I`. This removes the recipient without changing `s`.

For each index, compare the experiments immediately before and after its entry replacement. They coincide whenever the chosen sets skip that index. The reduction embeds the target key at generation and handles requests from the start as in §C.4. Once the sets are known, it returns zero if the index is skipped and otherwise continues the comparison. This bounds the difference without conditioning on the adversary's choice.

**Replacing the entry.** Apply step 1 of §C.4, including its handling of requests with other commitments and the return to ordinary decapsulation. This uses the SPR-CCA argument with `S_compr`, the recipient HKDF argument (which avoids unwrap skipping because `cm` is in `info`), and the same AES assumption. The wrap replacement holds even when the co-recipients know `Z`.

Include the SPR-CCA reduction losses (§B.2), both directions of the recipient HKDF comparison, the wrap seal replacement, and both implicit rejection comparisons (§C.4). After all `N` indices on a side have been processed, switch the `|A ∖ I|` (or `|B ∖ I|`) replaced entries from `EncodeCtxt(S_compr())` to independent uniform 1960-byte strings in a single step, costing at most `5·E[|A ∖ I|]·δ` (or `5·E[|B ∖ I|]·δ`) (§§B.3–B.4).

Compute `σ_0` and the sealed manifest from the resulting `R` in each comparison. Keep `s`, `L`, and `P` fixed throughout, even if the sender's usual policy would choose a smaller padded recipient count for fewer recipients. Chunk `0` (`ct_0` and `H_0`), all subsequent chunks (`chunk_1 … chunk_{n−1}`), deterministic padding, and the trailer (when `L > C_SIZE`) remain unchanged under the same `k` (§§5.1–5.4).

**Distribution of positions.** With `r` recipients before removal, each placement of the remaining `r−1` recipients has exactly `s−r+1` extensions to the original set, one for each position the removed recipient could have occupied. The remaining placement is therefore uniform. Conditioning on the colluding recipients' positions leaves the others uniformly assigned among the remaining entries.

### D.3 Reduction to the intersection

Replace the real entries for recipients in `A ∖ I` on one side and `B ∖ I` on the other with dummy entries. Within the common key hybrid of §D.1—keeping the abort-on-commitment-prediction hybrid introduced before step 1 active on both sides (valid because commitment prediction depends only on the pre-sample transcript and fresh `cm*` of the fixed sender, charging the prediction bound once per side)—both sides now have exactly the same joint distribution of public keys, frames, and simulated receiver responses.

For nonempty `I`, the frame has the distribution of a fresh encryption to `I` under those keys at the original `s` and `P`. If `I` is empty, the recipient region consists entirely of independent uniform bytes. This intermediate distribution need not be a valid encryption under §6.1.

**Cost.** On each side, count key separation once per distinct identity in §D.1 and the receiver change once. Across both sides, `|A △ B|` real entries become dummy entries, incurring a total Kemeleon encoding loss of at most `5·E[|A △ B|]·δ ≤ 10·MAX_RECIPIENTS·δ` (at most `2^-128` for up to 4868 recipients per set, and at most `2^-124.249` even for two disjoint 65535-recipient sets).

For adaptive selection, sum the per-index computational/QROM bounds over all eligible indices on each side (plus the single `5·E[|A △ B|]·δ` encoding term). With `N` eligible receivers and a common per-index bound `ε`, this costs at most `2N·ε + 5·E[|A △ B|]·δ` across both sides. This covers both targets for a common `s`. In the outsider case, the adversary controls no recipient in `I`.

## Appendix E. Sender anonymity

**Experiment.** Fix the plaintext. After seeing the public keys and making any initial requests (§C.1), the adversary chooses two honestly generated sender identities, a nonempty set of protected receivers, a valid padded recipient count `s`, and a transmitted length `P` that fits this layout.

The adversary receives both signing keys. Either or both senders may be recipients. Their seeds and decapsulation keys remain secret. Both alternatives use the chosen receivers, `s`, and `P`. Only the sender differs.

**Argument sketch.** The choice of sender affects the frame through `cm` (§5.2), `manifest` (`pkh(pk_S)` and `σ_0`, §5.4), and, when `L > C_SIZE`, the per-chunk signatures `σ_i` (`i ≥ 1`) and trailer signature `σ_end` (§5.3). Compare each candidate to the same experiment by applying §C.4 through step 2, plus replacing the chunk-header and trailer GCM seals when `L > C_SIZE`. The common plaintext, `s`, and `P` give both candidates the same layout and exclusion cutoff `h` (§C.2).

**Key separation.** No seeds are disclosed here. As in §D.1, separate the keys of every honest identity at generation, before the adversary chooses the senders or receivers. Keep these keys fixed in both comparisons. The reduction knows the signing keys of all honest identities, so it can disclose both chosen signing keys whether or not either sender is a recipient.

**Receiver simulation.** Use §C.4's receiver simulation for each candidate. Reject requests carrying the sample's `cm` at frame end and preserve the handling of pending streams and other commitments. Message binding fixes the selected sender identity even if a request lists both senders.

With the original manifest, a verifying request reproduces the excluded signed opening `msg*[0..h]` (§B.1). For a different manifest, carry the private test for `Bad` through the entry and message key replacements as in §C.4. This argument requires no signature unforgeability.

**Recipient entries.** Apply step 1 in generation order as in §D.2. For each index, return zero in the reduction if the adversary omits that receiver. Otherwise replace its entry under `S_compr` and restore ordinary decapsulation. Sum the per-index bounds over all eligible receivers for both the adversary's guess and the private test for `Bad`, then switch all `r` selected encodings to uniform bytes in one step (`5·E[r]·δ ≤ 5·MAX_RECIPIENTS·δ` per test). The common key hybrid lets us count key separation just once per honest identity on each side.

**Message keys, manifest, and multi-chunk headers/trailer.** After step 1 hides every copy of `Z`, apply step 2 with `Label("kdf:commitment") ‖ pkh(pk_S)` and `Label("kdf:message")` as the two HKDF `info` strings. The replacement values for `cm`, `k`, and `a` are uniform and independent of the selected sender. Bound `Bad` under the independent manifest key before replacing the sealed manifest by uniform bytes. This hides `pkh(pk_S)` and `σ_0` even given both signing keys.

If `L > C_SIZE`, additionally apply §C.4's key replacement under the uniform `k` so each `chunk_hdr_key(i)` (`i ≥ 1`) and `trailer_key` is uniform and independent of `chunk_body_key(i)` and `padding_key(b)`, then replace every `chunk_hdr_i` and `trailer` GCM seal by independent uniform random bytes (incurring the HKDF comparison under `k`, the AES PRP advantages, and the `< 2^-88.6` chunk-header/trailer GCM switching cost, §B.4). This hides every `σ_i` and `σ_end` even given both signing keys.

**Common distribution.** The two candidates now have identical distributions on `cm`, `manifest`, `R`, any chunk headers and trailer, and use identically distributed `k` (or, for `L > C_SIZE`, independent `chunk_body_key(i)` and `padding_key(b)` keys). The chunk payloads and padding are deterministic given those keys, the common plaintext, and the common layout (§5.3). Thus the frame, disclosed keys, and simulated receiver responses have the same joint distribution for both candidates.

Sum the key separation, receiver simulation, and sample replacement costs on each side, including the costs of tracking `Bad` as in §C.4. Bulk AES-CTR switching on chunk payloads and padding is unnecessary here (and for `L ≤ C_SIZE`, no chunk-header or trailer replacement occurs either).

## Appendix F. Ciphertext pseudorandomness

**Experiment.** After seeing the public keys and making any initial requests (§C.1), the adversary chooses an honest sender, a nonempty set of protected receivers, a plaintext, and valid `s` and `P`.

Compare a fresh encryption with `P` independent uniform bytes. The comparison covers the entire frame, including the encrypted padded recipient count, dummy entries, and deterministic padding. For either sample, apply the receiver restriction in §C.2 using the layout of the candidate encryption.

**Argument sketch.** Apply §C.4 to the candidate encryption through all three steps. Step 3 replaces every chunk payload, chunk header, padding segment, and trailer (when present), including padding when `L = 0`. A uniform suffix need not pass a padding or trailer check because the simulated receiver rejects the sample commitment before any release.

**Adaptive choice of keys.** Use §C.4's adaptive receiver selection argument for both the adversary's guess and the private test for `Bad`. At each eligible index the reduction knows every honest sender's signing key, so it can sign for the chosen sender even when that sender is the target receiver. Count the receiver change and sample replacement costs for this one encryption, including the losses in §§B.2–B.4.

**Restoring the receiver.** The sample is now uniform, but the simulator still rejects every request carrying its first 64 bytes `cm*`. Restore §6.2 subject to §C.2. Excluded requests still yield opaque rejection at frame end.

For any other request carrying `cm*`, the first observable difference requires recipient search to find a pair `(Z′, pk′)` whose §5.2 message commitment derivation yields `cm*`. Otherwise §6.2 reports the same rejection at frame end. Preserve pending streams as in §C.4.

At most `Q` requests have supplied a complete commitment before the sample (§C.1). Since `cm*` is uniform and independent of those commitments, the probability that any equals it is at most `Q·2^-512`.

**Testing for a match.** Use §C.4's HKDF comparison for the message keys. The HKDF distinguisher receives a real or random `(cm*, k* ‖ a*)` for the chosen sender without learning the 64-byte `Z`. It uses only `cm*` in the sample and fills the remaining `P − 64` bytes independently at random.

Run the simulated receiver and privately perform recipient search on every request carrying `cm*`, without waiting to classify it under §C.2. Counting matches even on excluded requests only increases the bound. At the first match (an unwrapped `Z′` whose opened manifest yields a `pkh_S′` matching an acceptable sender key `pk′` and reproducing `cm*`), compare the derived `k′ ‖ a′` with the withheld `k* ‖ a*`. Return one if they differ and zero if they agree or no match occurs.

- **Real derivation.** A separate binding reduction samples a uniform 64-byte `Z` itself and derives `cm*` and `k* ‖ a*` for the chosen sender under §5.2. It runs the same test with exactly the real branch's distribution. If the test returns one, it outputs `(Z, pk_S)` and the first match `(Z′, pk′)`. Both yield `cm*`, and the different suffixes imply distinct input pairs. Message binding (§B.1) therefore bounds the probability of returning one, even for adversarial choices of acceptable sender keys.
- **Random derivation.** The sample has exactly the uniform distribution above. The first match is independent of the withheld 64 bytes `k* ‖ a*`, so given a match the suffixes agree with probability `2^-512`.

**Cost.** The HKDF distinguishing advantage bounds the change in the probability of returning one between these branches. Thus restoring the receiver adds at most the message derivation distinguishing advantage, the binding failure probability, and `(Q + 1)·2^-512` for prior commitments and accidental suffix equality. The resulting experiment uses the ordinary receiver with exactly the same exclusion cutoff as the encryption experiment.

## Appendix G. Authenticity, binding, and consistency

### G.1 Outsider and insider authenticity

**Experiment.** After seeing the public keys and making any initial requests (§C.1), the adversary selects one honest sender. It then receives the disclosures below and may continue making requests. There is no privacy exclusion on receiver requests.

Count all acceptances under the selected sender, including those before selection. In §G.2 count every release on the same basis. Evaluate each event against the sender's records at that instant, even for an operation spanning selection.

**Success condition.** The adversary succeeds if a receiver completes decryption or authentication under the selected sender's identity and that sender had not already produced the exact accepted frame for a recipient set including the selected receiver. This is strong unforgeability. A frame the sender never produced counts as a forgery even if the sender previously encrypted the same plaintext. An exact replay to an intended receiver is allowed.

- **Outsider authenticity.** The adversary receives no participant's secret key.
- **Insider authenticity.** The adversary receives every participant's seed except the sender's, as well as the sender's decapsulation key. The sender's seed and signing key remain secret even when the sender is a recipient.

#### Insider authenticity

**Adaptive sender selection.** For each eligible honest sender `S`, bound the joint probability that the adversary selects `S` and succeeds. The reduction targets `S` at key generation and handles requests from the start.

The reduction can stop at the first violation for `S` even before selection. Counting that event regardless of the eventual choice upper-bounds its contribution and lets the reduction report a forgery immediately. If another sender is selected before any such violation, the reduction returns zero before disclosing any secrets.

**Key separation.** Apply §C.4's HKDF comparison for key generation to the hidden seed of `S` before publishing any keys. Replace both §4.1 derivations together by independent uniform inputs to ML-KEM and ML-DSA key generation. The reduction can now generate the KEM key pair of `S` independently of the supplied verification key.

The reduction generates all other honest identities normally and can run every receiver operation, including those with `S` as a receiver. When the adversary selects `S`, the reduction discloses `dk_S` and every other honest participant's seed.

**Signature.** Use the hedged ML-DSA-87 signing oracle and strong unforgeability assumption of §D.1. For every encryption by `S`, including those before sender selection, record `cm`, `Z`, recipient placement, encapsulated shared secrets, header `(d_0, σ_0)`, every chunk `(i, d_i, σ_i, chunk_i)`, any trailer `(d_end, σ_end)`, and the complete frame.

At complete acceptance under the target sender, the receiver has verified `(d_0, σ_0)` in the `sig:header` context. If the pair is absent from the sender's records, the reduction has a strong forgery, including when only the signature is new. Chunk, trailer, and detached signatures all use distinct contexts. If the pair is present, use a single matching record for all remaining checks.

**Signed opening.** By §B.1, `d_0` binds `cm`, `R`, and `metadata_0` (`pkh(pk_S)`, `s`, `|ct_0|`, `is_final`, `p_if_final`, `H_0`). The commitment binds the recovered `Z` and sender identity, fixing `k` and `a`. Under the same key, nonce, and associated data, the only GCM ciphertext and tag that open to the recorded `metadata_0` and `σ_0` are those produced by sealing them [SP800-38D, Algorithms 4–5]. This fixes the signed opening `msg[0..h]` even for an insider who knows `a`.

**Chunks, padding, and trailer.** `H_0` fixes `ct_0` byte for byte except for a SHA-512 collision.
- **Single-chunk (`is_final_0 = 1`):** `metadata_0` fixes `L = |ct_0|` and `p = p_if_final`. Since `k` is fixed, `k` and `p` determine exactly one padding string (§5.3), and complete acceptance checks every suffix byte and the frame boundary `P`.
- **Multi-chunk (`is_final_0 = 0`):** Every encryption by `S` draws an independent 64-byte `Z`, so across `q_enc` encryptions by `S`, outside a pairwise commitment collision (`q_enc·(q_enc − 1)/2 · 2^-512` plus binding failure), no two recorded encryptions by `S` share `cm`. For each chunk `i ≥ 1`, verifying `(d_i, σ_i)` in `sig:chunk` must therefore match the same encryption's recorded chunk `i` (else a strong ML-DSA-87 forgery). By §B.1, `d_i` binds `cm`, `i`, `chunk_meta_i`, and `ct_i` (absent SHA-512 collision), and deterministic GCM sealing under `chunk_hdr_key(i)` with associated data `cm ‖ u64(i)` fixes `chunk_hdr_i` byte for byte. The `is_final = 1` chunk fixes `n`, `L`, and `p`; `k` and `p` fix the deterministic padding bytes; and verifying `(d_end, σ_end)` in `sig:trailer` must match the same encryption's recorded trailer (else a strong forgery), fixing `P`, `L`, and the exact sealed `trailer` bytes under `trailer_key`. Checking the frame boundary forces complete byte-for-byte agreement with the recorded frame, even when payload decryption is skipped (§6.2.1).

**Selected receiver.** The receiver has checked that the selected index lies in the recipient region (`i < s`, §6.2). For a real entry, both the sender's recorded inputs and the receiver's inputs to the recipient derivation yield the same `rcm_i`. By §B.1 this commitment binds the shared secret, `cm`, and the complete recipient identity, even when identities share a key component. The selected receiver was therefore an intended recipient.

**Dummy entries.** A dummy entry has no intended recipient. To bound the probability that a receiver matches its random commitment field, adapt the test in Appendix F to the recipient derivation (§5.2).

1. Number the dummy entries across the sender's encryptions in order of production and fix one index.
2. For a fixed honest public key and the frame's `cm`, obtain a real or random `rcm ‖ w` under a hidden uniform 32-byte shared secret. Use `rcm` as the entry's 64-byte commitment field. Sample the rest of the entry independently and sign the resulting frame normally.
3. At the first match on that entry, return one if the derived wrapping key differs from the withheld `w`. Return zero otherwise, including if the index is never reached or no match occurs.

Compare the two branches as in Appendix F.

- **Real derivation.** A separate reduction samples the shared secret itself. Different wrapping keys exhibit distinct input pairs with the same recipient commitment (§B.1).
- **Random derivation.** The dummy entry has its ordinary distribution. The first match is independent of `w`, so the keys agree given a match with probability `2^-256`.

Sum the recipient derivation distinguishing advantage, commitment binding term, and `2^-256` over all possible dummy entry indices across the sender's encryptions. Outside these events and the failures above, acceptance reproduces an earlier frame for the selected receiver.

**Selection loss.** Let `ε_S` bound the probability of a violation in the reduction for `S`, including key separation, strong unforgeability, binding, collisions, and dummy entries. Summing over the disjoint choices of sender bounds insider success by `Σ_S ε_S`. With `N` eligible senders and a common bound `ε`, this is at most `N·ε`.

#### Outsider authenticity

An insider can run an outsider, select the same sender when the outsider does, and withhold the extra seeds and `dk_S`. The public keys, available operations, and acceptance condition are unchanged. The insider bound already accounts for adaptive sender selection and applies directly to the outsider.

### G.2 Incremental authenticity

**Success condition.** Apply both authenticity targets at every release. All metadata and plaintext authenticated so far in one operation must agree with a single earlier encryption by the claimed sender to the selected receiver. Match the signed opening (§C.2), identities, entry position, `s`, any released `P` and `L`, and every released byte at its claimed plaintext offset. This includes metadata released before the first plaintext byte and successful empty ranges.

A later rejection or an early stop leaves those obligations intact. A range read makes no claim about unread chunks or the padding bytes. Only complete acceptance requires the entire frame to match.

**Argument sketch.** Run the insider reduction of §G.1 and check each release as it occurs, starting with the initial requests. Keep the same record across sender selection for any operation already in progress.

By the first release, §6.2 has verified `(d_0, σ_0)` in `sig:header`. If the sender's records at that instant contain no matching `(d_0, σ_0)`, the reduction has a strong forgery. Otherwise fix one matching record for the rest of this operation, even as other requests add records.

**Opening, metadata, and trailer.** The signed opening and selected receiver arguments in §G.1 need only the header bytes already checked. Outside the binding, collision, and dummy entry events, `msg[0..h]` matches the record exactly and the sender assigned the selected entry to the selected receiver. This fixes both identities, the entry position, `s`, `|ct_0|`, `is_final_0`, `H_0`, and `k` (and `P`, `L` immediately when `is_final_0 = 1`). For a multi-chunk range read (§6.2.2), verifying `(d_end, σ_end)` in `sig:trailer` under the same `cm` matches the same record's trailer (outside commitment repetition and strong forgery), fixing `P` and `L` even for an empty range.

**Plaintext.** For chunk `0`, verifying `H_0` over `ct_0` forces byte-for-byte agreement with the record's `ct_0` (absent SHA-512 collision). For any chunk `i ≥ 1` (in sequential streaming or range reads), verifying `(d_i, σ_i)` in `sig:chunk` under the same `cm` matches the same record's chunk `i` (outside commitment repetition, strong forgery, and SHA-512 collision), fixing `chunk_meta_i` and `ct_i`.

The receiver verifies the entire chunk and decrypts from that same buffer under `chunk_body_key(i)`. The chunk index and position within that chunk fix the key, keystream position, and plaintext offset of every released byte (§§5.3, 6.2.2). Thus each release extends agreement with the same record, regardless of how unread bytes are chosen or whether they arrive.

The reduction can stop at the first inconsistent release. The sender selection loss and outsider argument carry over from §G.1.

### G.3 Binding and consistency

**Definitions.** These targets allow a malicious sender and adversarially chosen well-formed keys, including keys with shared components.

- **Recipient binding.** Given the same entry bytes and `cm`, it should be infeasible to exhibit two distinct receiver identities that both pass the recipient commitment and unwrap checks (§6.2).
- **Message binding.** It should be infeasible to exhibit two different pairs `(Z, pk_S)` that yield the same `cm` (§5.2).
- **Multi-recipient consistency.** Any two complete acceptances of the same frame under §6.2 or §6.2.1 should agree on the sender identity, `Z`, and underlying plaintext, even with different receiver and acceptable sender lists. For authentication alone, compare the plaintext that decryption would yield. The receiver can still skip chunk payload decryption. The selected receivers may differ. Other receivers may reject.

#### Argument sketches

Both commitments use the full first block of HKDF-Expand (§5.2). Under SHA-512 collision resistance against the §2.2 adversary, §B.1 binds `cm` to its 64-byte master secret and the complete sender identity, and binds `rcm_i` to its 32-byte shared secret, `cm`, and the complete recipient identity. This applies even when the sender chooses the inputs.

**Recipient binding.** Two successful openings of the same entry under the same `cm` must reproduce its `rcm_i`. By §B.1 the two decapsulation results must agree, as must both components of the receiver identity `ek ‖ vk`. The wrapping key `w_i` is then fixed. With the same `cm ‖ rcm_i`, nonce, and wrapped bytes, both successful unwraps return the same `Z`.

**Message binding.** Two distinct pairs `(Z, pk_S)` giving the same `cm` would yield a SHA-512 collision in `pkh`, HKDF-Extract, or the first expand block (§B.1). Thus a successful commitment check fixes both the sender identity and `Z`, and hence the remaining outputs `k` and `a`.

**Multi-recipient consistency.** Two receivers may select different entries, but both must reproduce the same frame's `cm`. Message binding therefore gives them the same sender identity, `Z`, `k`, and `a`. Opening the same manifest under `a` with the same nonce and associated data gives identical `metadata_0` (`pkh(pk_S)`, `s`, `|ct_0|`, `is_final`, `p_if_final`, `H_0`), which fixes `h` and chunk `0`.

When `is_final_0 = 0`, opening each `chunk_hdr_i` under `chunk_hdr_key(i)` and `trailer` under `trailer_key` yields identical chunk boundaries, `P`, `L`, and padding length `p`. Both receivers decrypt identical ciphertext bytes `ct_i` under the same `chunk_body_key(i)` at identical CTR positions, giving the exact same `L` plaintext bytes (including when `L = 0`), and check the same deterministic padding suffix. The same plaintext is determined for a receiver that skips payload decryption (§6.2.1). The argument requires neither an honest sender nor signature unforgeability.

## Appendix H. Detached signatures

### H.1 Security targets

Consider an honest signer generated from a fresh §4.1 seed in the §C.1 setting, with the insider disclosure of §G.1 (every other participant's seed and the signer's decapsulation key `dk_S`, while `seed_S` and `sk_S` remain secret).

- **Unforgeability.** A verifier (§6.4) should accept a file and detached signature (flat or indexed) under the honest signer's identity only if that signer previously produced the exact `(pkh(pk_S), salt, σ)` prefix for that exact file. Exact replays and valid index additions or removals are allowed.
- **Incremental authenticity.** Whenever an indexed verifier (§6.4 or §6.4.1) releases a signer identity, file length `L`, or file bytes under an honest signer's identity, all released results so far in that operation must agree with a single file previously signed by that signer—matching the identity, `L`, `salt`, `σ`, `root`, and every released byte at its claimed file offset. This includes empty ranges and releases before a later failure.
- **Strip and rebuild equivalence.** Stripping an index from a valid indexed signature and rebuilding it from the authenticated file reproduces the exact indexed byte sequence.

### H.2 Argument sketches

**Signer selection and key separation.** Apply §G.1's adaptive signer selection and §4.1 key separation to the target signer `S`. The reduction holds `dk_S` and every other honest seed, and obtains signcryption signatures under `Label("sig:header")`, `Label("sig:chunk")`, and `Label("sig:trailer")` (§§5.3–5.4) and detached signatures under `Label("sig:detached") ‖ pkh(pk_S)` (§6.3) from the hedged ML-DSA-87 signing oracle. Record `(salt, L, root, σ, file)` for every detached signing call.

**Signature and identity binding.** At acceptance (or before the first release for an indexed signature), the verifier has matched `pkh_S = pkh(pk_S)` and verified `(salt ‖ u64(L) ‖ root, σ)` under `vk_S` and context `Label("sig:detached") ‖ pkh(pk_S)`. Signcryption uses distinct context labels, and SHA-512 collision resistance binds `pkh(pk_S)` to the complete identity `ek_S ‖ vk_S` even if another identity shares `vk_S`. If `(salt ‖ u64(L) ‖ root, σ)` is absent from the recorded detached signatures for `S`, the reduction outputs a strong ML-DSA-87 forgery (§D.1). Otherwise fix a single matching signing record for the rest of the operation.

**Tree and byte agreement.** The fixed record determines `salt`, `L`, and `root`, and `L` uniquely determines the compact RFC 9162 tree topology (§6.3). For `L = 0`, checking `root = EmptyFile` and an empty file (plus exact indexed length 4795) forces agreement with the recorded empty file. For `L > 0`, follow the tree from `root` to each verified leaf (whether computing bottom-up in flat verification or walking top-down in indexed streaming or range reads). The versioned `Label("hash:detached:leaf")`, `Label("hash:detached:node")`, and `Label("hash:detached:empty")` prefixes separate leaves, internal nodes, empty files, and protocol versions, and `FileLeaf` binds both the leaf index `i` and exact leaf byte length `|X_i|`. At the first internal node or leaf whose bytes differ from the recorded file's tree while matching the expected hash, the reduction extracts a SHA-512 collision.

Because an indexed verifier checks every node on the path and verifies the entire leaf before releasing bytes from that same buffer (§§6.4, 6.4.1), every released byte agrees with the recorded file at its claimed offset, even if a later leaf or the outboard fails. Complete verification checks all `max(n − 1, 0)` internal nodes, all `n` leaves, exact file length `L`, and exact signature length, forcing complete file agreement.

**Strip and rebuild equivalence.** Both encodings share the 4723-byte prefix `pkh(pk_S) ‖ salt ‖ σ`. Given `salt` and the authenticated file bytes, `L`, `root`, and every internal node pair in preorder are deterministic functions of the file and `salt` (§6.3), so stripping and rebuilding reproduce the exact indexed bytes without randomness.

**Selection loss and outsider case.** Summing over `N` eligible honest signers bounds insider success by `N·ε` as in §G.1. An insider can run any outsider with the extra secrets withheld, so the same bound applies to outsiders.
