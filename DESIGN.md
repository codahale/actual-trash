# Actual Trash — Protocol Design

The key words "MUST" and "MUST NOT" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## 1. Goals

Actual Trash is a public-key protocol for signing and encrypting files. The protocol identifier and command name are both `actual-trash`.

The sender encrypts the file once and wraps the same master secret separately for each recipient. An encrypted manifest near the beginning of the message carries the sender's signature. The signature covers the message commitment, the recipient entries, the lengths, the padded recipient count and the root of an encrypted Merkle tree.

Each internal node precedes the data it authenticates. A receiver can verify the signature first, then authenticate and decrypt the file as it arrives.

- **Fixed suites.** Each version specifies its algorithms and encodings. Distinct protocol labels separate versions (§8).
- **Post-quantum only.** The public-key algorithms are exclusively post-quantum. CNSA 2.0 [CNSA2] guides the choice of algorithms but is not a compliance requirement.
- **Standard primitives.** Use standard primitives wherever possible.
- **Signcryption.** Sign every encrypted message and encrypt the file only once, regardless of the number of recipients.
- **Metadata privacy.** To an outside observer, the complete message should look like random bytes of the same length. Hide other recipients' identities and their number from each recipient, subject to the information that the application's padding policies reveal (§§2.3, 2.5). Applications choose how to pad the recipient count and the message length independently (§5.1).
- **Incremental authentication.** Verify data as it arrives on a pipe. On seekable input, verify and decrypt a byte range without reading the whole message.
- **Single-pass input.** Encryption and decryption each read the input once, use bounded memory and require no advance knowledge of its length. Encryption requires a seekable destination. Decryption can run from pipe to pipe.

### 1.1 Operations

1. **Sign and encrypt a file** for one or more recipients (§6.1). A receiver can verify and decrypt the entire message (§6.2), verify it without decrypting the file contents (§6.2.1), or verify and decrypt a byte range (§6.2.2).
2. **Sign a file separately** (§6.3). A flat signature authenticates the file as a whole. Appending an index to the same signature also supports incremental verification and authenticated range reads (§6.4).

A **frame** is the byte sequence occupied by one encrypted message. The caller supplies its boundary, either as an explicit length or as the end of the input. The **signed opening** is the prefix needed to verify the sender's signature. It consists of the header and, for a nonempty file, the encrypted root node (§5).

### 1.2 Non-goals

- Forward secrecy. Compromising a recipient's secret key exposes every message ever sent to that key.
- Deniability. A recipient can share the sender's signature with others.
- Hiding the total transmitted length, transport framing, timing, endpoints or repeated transmission of identical bytes.
- Writing ciphertext directly to a pipe. A sender can copy the completed frame to a pipe after finishing it on seekable storage.
- Resilience to a broken random bit generator (RBG).
- Replay protection and signed timestamps.
- Key fingerprints, key distribution, trust models, revocation and expiry.
- Interoperability with OpenPGP or between protocol versions.
- A text encoding (armor) for messages.

## 2. Threat model and security targets

This section states the security goals and the limits on what the protocol can hide. Appendix B gives the supporting cryptographic arguments. Appendices C–G define the individual targets and give informal argument sketches under the stated assumptions.

### 2.1 Actors and keys

An **identity** is the complete public key `pk = ek ‖ vk` (§4.2). A **recipient** is an identity to which the sender addresses the message. A **receiver** processes a message with one or more secret keys. The sender can also be a recipient.

Honest participants derive both key pairs from a fresh seed (§4.1). An **honest sender** keeps its seed and signing key secret. A **protected receiver** has an honestly generated key and keeps its seed and decapsulation key secret.

- An **outside observer** sees the transmitted bytes, their total length and the public keys. It has no access to the receiver's private results for the message under consideration.
- A **co-recipient** can decrypt a message addressed to its own key and share everything it learns with other recipients.
- A **malicious sender** can choose its own keys and construct arbitrary messages.

The adversary may generate its own key pairs independently, derive them from a common seed or introduce other dependencies. Distinct identities may share `ek` or `vk`.

The adversary receives all public keys. For confidentiality and authenticity (§§C.3, G.1–G.2), corrupting an honestly generated identity reveals its seed and therefore both private keys. An outsider receives no honest participant's seed. An insider receives every such seed except those the target protects.

Only the following targets allow disclosure of a single component of a sender's secret key. In each case the sender's seed and other component remain secret.

| Target | Component disclosed |
|---|---|
| Insider confidentiality (§C.3) | The sender's signing key if the sender is a recipient |
| Insider authenticity (§§G.1–G.2) | The sender's decapsulation key, including when the sender is a recipient |
| Sender anonymity (Appendix E) | Both candidate senders' signing keys, including when either is a recipient |

Disclosure of a component affects every identity that uses it.

### 2.2 Adversary behavior and observations

The adversary knows the protocol and public keys. It may perform quantum computation and interacts with applications through classical inputs and outputs. It can adapt each request to earlier observations, including partial results from an operation still in progress.

Where an honest sender offers encryption or detached signing, the adversary can request those operations on inputs of its choice. It can influence the padded recipient count and transmitted length when the application permits it.

The adversary can copy, delay, replace, truncate and replay messages, control transport framing and supply arbitrary bytes to a receiver. The application or its caller chooses decryption, authentication or a range read and supplies two ordered lists, one of receiver identities and one of acceptable sender keys (§6.2). The adversary can select them only when it controls the call.

Applications decide who can invoke receiver operations and who can observe the results. The adversary learns any plaintext, identities, lengths, partial results and completion status exposed to it.

### 2.3 Privacy targets

Consider an encrypted message of `P` bytes addressed to `r` distinct recipients. Its header contains `s` **recipient entries**, one for each real recipient and `s − r` dummy entries filled with random bytes. We call `s` the **padded recipient count**. The sender chooses `s` before reading the plaintext and `P` after reading it (§5.1).

The following targets concern the transmitted bytes for a given `P`. The application's padding policies can reveal additional information (§2.5).

- **Ciphertext pseudorandomness.** To an outside observer, an honest sender's message to protected receivers should be indistinguishable from `P` independent uniform bytes.
- **Confidentiality.** For a message addressed exclusively to protected receivers, an outsider should learn nothing about the plaintext or its length from the ciphertext beyond what `P` implies. The same protection should hold for an insider who knows all nonrecipient seeds and, when the sender is a recipient, its signing key.
- **Sender anonymity.** An outside observer should be unable to tell which of two senders encrypted the same plaintext to the same protected receivers, even with both signing keys. Both senders' seeds and decapsulation keys remain secret. Either sender may also be a recipient.
- **Recipient anonymity.** For a given honest sender and plaintext, an outside observer should learn nothing about the identities or number of protected receivers, or about `s`, beyond what the known plaintext and `P` imply.
- **Privacy against co-recipients.** Colluding recipients of an honest sender's message should learn neither the identities nor the number of other protected receivers beyond what the plaintext, `P`, `s` and their own membership imply. This applies even if they choose their own keys and know the master secret `Z`, stream key `k` and manifest key `a` (§5.2).

### 2.4 Authenticity, binding and consistency targets

- **Authenticity.** A receiver should accept a complete message from an honest sender only if that sender produced those exact bytes for a recipient set including that receiver. This applies to outsiders and to insiders who know every other participant's seed and the sender's decapsulation key. Exact replays are allowed.
- **Incremental authenticity.** Whenever a receiver releases authenticated metadata or plaintext under an honest sender's identity, all results so far in that operation should agree with a single message the sender produced for that receiver. This includes the exact signed opening (§5), both identities, the selected entry index, the padded recipient count, both lengths and every released byte at its claimed plaintext offset. The guarantee covers metadata alone and successful empty ranges. It still applies if verification later fails.
- **Key binding.** For a given message commitment `cm`, a recipient entry should open for at most one receiver identity. The commitment should bind a unique pair `(Z, pk_S)` of master secret and sender identity (§§5.2, 6.2), even for adversarially chosen keys.
- **Multi-recipient consistency.** Receivers that accept the same complete frame should agree on the sender identity, `Z` and the underlying plaintext. This holds even if the sender is malicious or the receivers verify the frame without decrypting the file contents. Other receivers may reject it.

### 2.5 Known limitations

- **Receiver exposure.** Applications control access to plaintext, metadata and receiver operations. Even an opaque response to a replayed message can confirm a recipient's membership or the sender's identity.
- **Length.** The transmitted length bounds the possible plaintext lengths and recipient counts. Recipients learn the plaintext length and `s`. Knowing how the sender chooses `s` can narrow down `r`. For example, a sender that always sets `s = r` reveals the exact recipient count to recipients. A malicious sender can also supply unusable entries. The choice of `P` can reveal information to outsiders.
- **Partial results.** Verification can fail after a receiver releases plaintext. A successful range read authenticates only part of the message. Applications that require a complete, verified file must wait for all checks to pass before making the output available.
- **Timing.** The time a receiver takes to find a match or report rejection can reveal membership, the matching entry index or acceptable senders. A receiver can open an entry before it authenticates the manifest and tree.
- **Observable writes.** The privacy targets cover the finished frame (§C.1). Observing the sender's seeks and writes during encryption can reveal the body offset, padded recipient count and plaintext length even when the sender pads the message.
- **Availability and local failures.** Resource use and local I/O failures are outside these cryptographic targets.
- **Replay and reflection.** An authentic message remains valid on replay, including when sent back to a sender who was also a recipient. A receiver's response can reveal membership or the sender's identity.
- **Detached signatures.** The signature authenticates the file's bytes and length. It provides no binding to a name, version or time and no rollback protection. Anyone with the public key can test a candidate file against either encoding.
- **Index disclosure.** A flat signature omits the file length and tree hashes. The index publishes both, so anyone can test guesses for individual leaves or check a candidate signing public key without the file. The public salt and leaf index prevent direct hash comparisons across signing operations and leaf positions. The flat and indexed encodings of the same signature remain linkable by their shared prefix.
- **Signing keys.** The checks in §4.2 do not establish honest key generation. A degenerate verification key or a disclosed signing secret can make attribution meaningless. Without timestamps, signatures made before and after a compromise are indistinguishable.

## 3. Primitives

| Role | Algorithm | Standard |
|---|---|---|
| KEM | ML-KEM-1024 | [FIPS203] |
| KEM ciphertext encoding | Kemeleon, default encoding | [Kemeleon] |
| Signatures (message and detached) | ML-DSA-87, pure, default hedged mode | [FIPS204] |
| AEAD (recipient entries, manifest, secret key at rest) | AES-256-GCM, 96-bit nonce, 128-bit tag | [SP800-38D] |
| Stream cipher (leaves, nodes and padding) | AES-256-CTR with HKDF-SHA-512 rekeying every 1 MiB | [FIPS197], [SP800-38A], [RFC5869] |
| Hash | SHA-512 | [FIPS180-4] |
| KDF | HKDF-SHA-512 | [RFC5869] |
| Passphrase KDF | Argon2id, version 0x13 | [RFC9106] |
| Passphrase normalization | Unicode 18.0.0 Normalization Form C (NFC) | [UAX15] |
| Text encoding of keys | URL-safe base64, unpadded | [RFC4648] §5 |
| Randomness | The operating system's RBG | [SP800-90A] |

Message signatures cover the digest in §5.4. Detached signatures cover a salt, file length and Merkle root (§6.3). Both use application-level hashing [FIPS204, §5.4]. Verification MUST follow final FIPS 204, including rejection of non-canonical hints.

The fixed GCM nonce and initial CTR counter require a fresh key for each GCM encryption and each CTR segment (§7).

### 3.1 Constants, labels and conventions

```
NAME                 = "actual-trash"
MAX_RECIPIENTS       = 1024
MAX_LENGTH           = 2^48             ; plaintext bytes
MAX_MESSAGE          = 2^49             ; transmitted bytes
PREFIX               = 4725
RECIPIENT_ENTRY_SIZE = 2032
S                    = 2^20             ; segment size, 1 MiB
D                    = 128              ; internal node size
W                    = 28               ; encrypted tree height in edges
ARGON2               = Argon2id v0x13, 16-byte salt, 32-byte tag, no secret,
                       empty associated data, costs m, t and p from §4.3

Label(purpose) = NAME ‖ "-v1 " ‖ purpose
DETACHED       = NAME ‖ "-v1 detached-sig"
K(purpose)     = NAME ‖ " " ‖ purpose
pkh(pk)        = SHA-512(pk)     ; pk = ek ‖ vk
```

Quoted strings are ASCII. The `MAX_MESSAGE` limit leaves room to round a maximum-length plaintext, its header and its tree up to the next power of two.

- `|x|` is the length of `x` in bytes. Indexes and offsets start at zero. `x[a..b]` excludes byte `b`.
- `u8`, `u16`, `u32`, `u64`, `u96` and `u128` are big-endian unsigned integers.
- `‖` denotes concatenation. Splitting a byte string uses the specified field widths.
- Length calculations use exact integers. Implementations MUST check bounds and prevent overflow and underflow before using lengths for allocation, indexing or I/O.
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
| Encrypted secret key | 76 (102 base64 characters) |
| Master secret `Z` | 32 |
| Message commitment `cm` / recipient commitment `rcm_i` / digest `d` | 64 each |
| Kemeleon-encoded ciphertext | 1920 |
| Recipient entry | 2032 (1920 + 64 + 32 + 16) |
| Sealed manifest | 4661 (8 + 8 + 2 + 4627 + 16) |
| Fixed prefix | 4725 (64 + 4661) |
| Header including the prefix | 6757 through 2085493 in steps of 2032 |
| Internal node | 128 (64 + 64) |
| Smallest message (one recipient, empty body, no padding) | 6757 |
| Largest message including padding | 2^49 |
| Flat detached signature | 4659 (32 + 4627) |
| Indexed detached signature for `n` leaves (§6.3) | 4731 + 128·max(n − 1, 0) |

## 4. Keys

Versions using the same algorithm pair share keys. Changing either algorithm requires a new key format. The protocol defines the labels for message signatures and detached signatures independently (§8).

### 4.1 Key generation

Derive the ML-KEM and ML-DSA key pairs from one uniformly random seed. The labels distinguish the inputs to the two key generators.

```
seed ← RBG(32)
d ‖ z  = HKDF-SHA-512(IKM=seed, salt="", info=K("ml-kem-1024"), L=64)
ξ      = HKDF-SHA-512(IKM=seed, salt="", info=K("ml-dsa-87"),   L=32)
(ek, dk) = ML-KEM.KeyGen_internal(d, z)
(vk, sk) = ML-DSA.KeyGen_internal(ξ)
```

- The **secret key** is the 32-byte `seed`.
- The **public key** is `ek ‖ vk` (1568 + 2592 = 4160 bytes).

NIST permits storage and import of the individual algorithms' seeds and use of their internal key generation functions for this purpose [PQCFAQ]. Deriving both algorithms' inputs from one 32-byte seed via HKDF is a separate choice of this protocol. This document makes no FIPS compliance claim.

### 4.2 Public key encoding and validation

Encode `pk = ek ‖ vk` as exactly 5547 characters of canonical unpadded URL-safe base64 [RFC4648, §5]. The two unused bits in the final character MUST be zero. A file or stdin must contain exactly the encoded key, optionally followed by a single LF. All other whitespace, including CRLF, is invalid.

A **well-formed** public key decodes under these rules to a 1568-byte `ek` followed by a 2592-byte `vk`, and `ek` passes the FIPS 203 §7.2 encapsulation-key check. Every public key supplied to a procedure in §6 MUST be well-formed. An operation MUST reject the entire list if any key is invalid.

**Identity and trust.** Equality, duplicate detection and `pkh` use all 4160 bytes of `pk`. Authenticating either component alone leaves the other unauthenticated. For example, a sender who checks only the intended recipient's `vk` could accept that `vk` paired with someone else's `ek` and encrypt to the wrong recipient.

### 4.3 Secret key at rest

At-rest format 1 protects the seed locally and is versioned independently of the protocol.

| Argon2id parameter | Minimum | Default | Maximum |
|---|---:|---:|---:|
| Memory in KiB (`m`) | 8192 | 65536 | 2097152 |
| Iterations (`t`) | 1 | 3 | 16 |
| Lanes (`p`) | 1 | 4 | 16 |

The defaults follow the second recommended option in [RFC9106, §4]. Encryption stores the selected Argon2id parameters in the header. Decryption reads them from that header. Both operations MUST reject values outside the inclusive bounds above before allocating Argon2id memory or starting key derivation.

Pass the requested `m` to Argon2id even when the algorithm rounds the number of memory blocks down [RFC9106, §3.1].

```
salt   ← RBG(16)
header = u32(m) ‖ u32(t) ‖ u32(p) ‖ salt
kw     = Argon2id(password=UTF-8(NFC(passphrase)), salt, m, t, p, ARGON2)
encrypted_secret_key = header ‖ AES-256-GCM.Seal(kw, nonce=u96(0), ad=header, seed)
```

**Passphrase input.** For a file or stdin, take the bytes preceding the first LF, or the entire input if there is no LF. Remove one trailing CR if present. The result MUST be valid UTF-8 without an initial byte-order mark (EF BB BF).

Both encryption and decryption MUST normalize the passphrase to NFC using Unicode 18.0.0 [UAX15] and use its UTF-8 encoding as the Argon2id password. They MUST reject the normalized UTF-8 encoding if it is empty or exceeds `2^32 − 1` bytes [RFC9106, §3.1]. Code points unassigned in Unicode 18.0.0 retain their unassigned normalization properties. No other mapping, trimming or case folding applies.

**Stored key.** Generate a fresh salt for each encryption. The 28-byte header is public. GCM authenticates it as associated data. The header is followed by the 32-byte encrypted seed and a 16-byte tag. Reject the key if GCM authentication fails.

Encode the result as exactly 102 characters of unpadded URL-safe base64 using the canonical encoding and file framing rules of §4.2. Unused bits in the final character MUST be zero. Format 1 has no version marker. A later format MUST differ in encoded length or start with a character outside the URL-safe base64 alphabet.

## 5. Encrypted message format

One frame contains exactly one encrypted message. All offsets below are byte offsets from the start of that frame. The frame ends at EOF or at the boundary supplied by the caller (§6.2).

```
msg = cm ‖ manifest ‖ R ‖ C ‖ padding

offset   length                    field
     0   64                        message commitment cm
    64   4645                      encrypted lengths, padded recipient count and signature
  4709   16                        manifest GCM tag
  4725   s·RECIPIENT_ENTRY_SIZE    recipient region R
     h   B                         encrypted tree C, including leaves
 h + B   p                         padding
     P   end                       of message
```

The **header** consists of the fixed prefix and the recipient region `R`. The prefix contains `cm` and the sealed manifest. Because the manifest always starts at offset 64, the receiver can read it before searching for a matching recipient entry. Opening the manifest gives the receiver the lengths needed to locate the body and padding. The frame has no separate fields for the actual recipient count, body offset, root hash or padding length. The version is implicit (§8).

The **signed opening** comprises the header `msg[0..h]` and the ciphertext needed to reconstruct the root (§5.3). Its length is `h` for an empty plaintext and `h + D` otherwise, even for a single leaf. It never includes padding.

### 5.1 Lengths and padding

**Recipient padding.** For `r` distinct recipients, the application chooses a padded recipient count `s` before reading any plaintext. Require `1 ≤ r ≤ s ≤ MAX_RECIPIENTS`. The sender writes `r` real recipient entries and `s − r` dummy entries (§5.2). This fixes the body offset `h` independently of the plaintext length.

```
h = PREFIX + s·RECIPIENT_ENTRY_SIZE
```

For example, an application can round `r` up to a power of two or always use 1024 entries. Choosing `s = r` omits recipient padding. The receiver checks `1 ≤ s ≤ MAX_RECIPIENTS` and requires the selected entry index to be less than `s`. It need not determine which other entries are real.

**Body length.** Let `L` be the plaintext length in bytes, `n` the number of leaves and `N(n)` the number of internal nodes in the populated tree (§5.3). The encrypted body occupies `B` bytes. The header and body together occupy `M` bytes before trailing padding. The function `popcount` counts the set bits in a nonnegative integer.

```
0 ≤ L ≤ MAX_LENGTH
n    = ceil(L / S)
N(0) = 0
N(n) = W + n − 1 − popcount(n − 1)    for n > 0
B    = L + D·N(n)
M    = h + B
```

**Message padding.** After reading all the plaintext, the sender knows `M`. The application chooses the total transmitted length `P`, any integer satisfying `M ≤ P ≤ MAX_MESSAGE`. The sender appends exactly `p = P − M` bytes after the tree (§5.3). Padding adds no nodes or leaves. Even an empty plaintext can have padding.

The receiver MUST check the bounds on lengths and the padded recipient count before using the derived layout. It MUST NOT require a particular rounding policy for either choice.

**Example policies.** An application can omit trailing padding (`P = M`), choose a fixed total length large enough for the message, or apply Padmé [PURBs, §4.4] once to `M`.

```
e = floor(log2 M)
b = floor(log2 e) + 1
q = 2^(e − b)
Padmé(M) = ceil(M / q)·q
```

For an empty plaintext and one entry, `M = 6757`. Padmé selects `P = 6912`. The 155 bytes of padding follow the recipient region.

<a id="52-message-keys-and-recipient-slots"></a>

### 5.2 Message keys and recipient entries

**Message keys.** Generate a fresh master secret `Z`. Derive the 64-byte message commitment `cm`, 32-byte stream key `k` and 32-byte manifest key `a` using the sender's complete public key `pk_S`.

```
Z ← RBG(32)
cm ‖ k ‖ a = HKDF(IKM=Z, info=Label("message") ‖ pkh(pk_S), L=128)
```

**Real entries.** Assign the `r` recipients to distinct positions among the `s` entries, choosing uniformly among all such assignments. Entry `i` starts at frame offset `PREFIX + i·RECIPIENT_ENTRY_SIZE` for `0 ≤ i < s`. For each real entry, independently encapsulate a shared secret for the assigned recipient with public key `pk_R`.

```
(ss_i, ct_i) = ML-KEM.Encaps(ek_R)
ec_i         = Kemeleon.EncodeCtxt(ct_i)
rcm_i ‖ w_i  = HKDF(IKM=ss_i, info=Label("recipient") ‖ pkh(pk_R), L=96)
wrapped_i    = AES-256-GCM.Seal(w_i, u96(0), cm ‖ rcm_i, Z)
entry_i      = ec_i ‖ rcm_i ‖ wrapped_i
```

| Offset within entry | Bytes | Field |
|---:|---:|---|
| 0 | 1920 | Kemeleon encoding `ec_i` |
| 1920 | 64 | Recipient commitment `rcm_i` |
| 1984 | 32 | Encrypted `Z` |
| 2016 | 16 | GCM tag |

**Dummy entries.** Fill each remaining position with `RECIPIENT_ENTRY_SIZE` fresh random bytes. The recipient region `R = msg[PREFIX..h]` consists of exactly `s` entries in wire order. No marker distinguishes a real recipient entry from a dummy recipient entry.

**Kemeleon encoding.** Encode ML-KEM-1024 ciphertexts using the default encoding in [Kemeleon, §§4.1, 4.3] with fresh secret randomness and the conventions below. Public keys retain their §4 encoding.

1. Split the 1568-byte ML-KEM ciphertext into four 352-byte strings followed by one 160-byte string. Apply `ByteDecode_11` to each of the first four and `ByteDecode_5` to the last [FIPS203, Algorithm 6]. These are the compressed coefficients for `u[0], u[1], u[2], u[3], v`, in that order.
2. After decompression and `SamplePreimage`, reduce each result modulo `q = 3329` to its representative in `[0, q)` before `VectorEncode`. For example, `−1` becomes `3328`.
3. For each vector of 256 coefficients, let `x = Σ a[j]·q^j` for `0 ≤ j < 256`. Sample `m` uniformly from `0` through `floor((2^3072 − 1 − x) / q^256)`, inclusive. This upper bound replaces the one in [Kemeleon] so that `x + m·q^256` always fits in 384 bytes. Serialize that integer in exactly 384 little-endian bytes. Concatenate the five encodings in the order above. An encoding error MUST fail encryption.

**Kemeleon decoding.** Accept any 1920-byte string. Read five consecutive 384-byte little-endian integers and apply `VectorDecode` to each. For each of the first four vectors apply `Compress_11` followed by `ByteEncode_11`. For the last apply `Compress_5` followed by `ByteEncode_5` [FIPS203, Algorithm 5]. Concatenate the five results in the same order to obtain the 1568 bytes supplied to `ML-KEM.Decaps`.

### 5.3 Fixed-depth tree and padding

**Shape.** For `L = 0` the tree is empty. Otherwise populate the first `n` leaves of a perfect binary tree of depth `W` from left to right. Every leaf is at depth 28, giving a limit of `2^28` leaves or `2^48` plaintext bytes.

Omit each subtree that contains no populated leaf. Retain every ancestor of a populated leaf, even when it has only one child. Serialize in preorder, visiting the parent, the left subtree and then any right subtree [Bao].

Leaf `i` holds plaintext bytes `[i·S, min((i+1)·S, L))` for `0 ≤ i < n`. Each internal node contains the left child hash followed by the right child hash. Use 64 zero bytes for an absent right child. The shape follows from `L` alone. A hash value never indicates whether a child exists.

For illustration, a depth-four tree with six leaves has the following layout. Brackets group the internal nodes immediately preceding each leaf.

```
             A
            /
           B
         /   \
        C     D
       / \   /
      E   F G
     / \ / \ / \
     0 1 2 3 4 5

[A B C E] leaf 0
          leaf 1
      [F] leaf 2
          leaf 3
    [D G] leaf 4
          leaf 5
```

**Positions.** Number leaves and internal nodes separately in wire order, starting at zero. The first leaf introduces `W` internal nodes. Each later leaf `i` introduces one node for each trailing zero bit of `i`, the levels at which a new subtree starts. Write `ctz` for this count on positive integers. Summing these counts gives `N(n)` in §5.1.

```
nodes(0)       = W
nodes(i)       = ctz(i)                  for i > 0
leaf_offset(i) = h + i·S + D·N(i+1)
leaf_size(i)   = min(S, L − i·S)
```

An internal node at height `t` above the leaves, `1 ≤ t ≤ W`, spans a subtree whose first leaf `i` is a multiple of `2^t`. In preorder, `N(i+1)` counts all internal nodes before leaf `i`. The last `t` of them form the path from this node down to the leaf's parent. Subtracting `t` gives the node's zero-based index.

```
node_index(i, t)  = N(i+1) − t
node_offset(i, t) = h + i·S + D·node_index(i, t)
```

The sender can calculate the offsets of a leaf and its ancestors before it knows the final file size. The root of every nonempty tree is node zero at offset `h`.

In the depth-four example, seven internal nodes precede leaf 4 (`A B C E F D G`). Node `D` has height 2 and starts at leaf 4, so its index is `N(5) − 2 = 7 − 2 = 5`. Its byte offset is `h + 4·S + 5·128`. Node `G` follows at index 6.

**Encryption.** Use separate CTR streams for leaves, internal nodes and padding, with distinct HKDF labels [RFC5869, §3.2]. Each stream starts at segment zero and rekeys every `S` bytes of that stream. Interleaving the three streams on the wire advances only the stream being written.

Define `CTR(key, counter, X)` as AES-256-CTR applied to `X` starting at `u128(counter)` (§3.1).

```
leaf_key(i)    = HKDF(IKM=k, info=Label("leaf-segment")    ‖ u64(i), L=32)
node_key(b)    = HKDF(IKM=k, info=Label("node-segment")    ‖ u64(b), L=32)
padding_key(b) = HKDF(IKM=k, info=Label("padding-segment") ‖ u64(b), L=32)

leaf_ciphertext(i) = CTR(leaf_key(i), 0, plaintext_leaf(i))
node_ciphertext(j) = CTR(node_key(floor(j / 8192)), 8·(j mod 8192),
                         left_hash ‖ right_hash)
```

Each leaf has its own key. Each node occupies eight AES blocks in a segment of at most 8192 nodes. The node index determines the counter even when the sender writes nodes out of order.

**Hashing.** Hash the exact ciphertext bytes `X` of each object. Compute each parent after its populated children. The parent encrypts the pair of child hashes, so its own ciphertext hash covers both children.

```
Leaf(i, X) = SHA-512(Label("leaf") ‖ u64(i) ‖ u64(|X|) ‖ X)
Node(X)    = SHA-512(Label("node") ‖ X)
Empty      = SHA-512(Label("empty"))

root = Empty              if L = 0
       Node(C[0..D])      otherwise
```

**Padding.** For `0 ≤ b < ceil(p / S)`, generate the following segments in order, with `zeroes(m)` denoting `m` zero bytes.

```
padding_segment(b) = CTR(padding_key(b), 0, zeroes(min(S, p − b·S)))
```

Concatenate the segments to form `padding`. For `p = 0` the string is empty. The last segment may end inside an AES block [SP800-38A, §6.5]. Padding is outside the tree. Complete acceptance requires regenerating and checking every byte (§6.2).

### 5.4 Manifest and signed transcript

The 4645-byte manifest plaintext consists of the transmitted length `P`, plaintext length `L`, padded recipient count `s` and 4627-byte signature, in that order.

Compute the recipient digest over the exact wire bytes of `R`, including the original Kemeleon encodings and every dummy entry. The receiver reconstructs this digest and the root. Neither occupies a separate field in the manifest.

```
metadata = u64(P) ‖ u64(L) ‖ u16(s)
d        = SHA-512(Label("manifest") ‖ cm ‖ SHA-512(R) ‖ metadata ‖ root)
σ        = ML-DSA-87.Sign(sk_S, d, ctx=Label("signcryption"))
manifest = AES-256-GCM.Seal(a, u96(0), cm, metadata ‖ σ)
```

### 5.5 Security properties and concrete limits

**Binding.** Under the collision resistance assumptions in §B.1, `cm` binds `(Z, pk_S)` and each real entry's `rcm_i` binds `(ss_i, pk_R)`. For a fixed sender verification key, the signature binds `cm`, every byte of the recipient region, both lengths, the padded recipient count and the tree root.

**Ciphertext pseudorandomness.** For protected receivers, the finished frame should be indistinguishable to an outsider from `P` uniform bytes (Appendix F). The argument uses ML-KEM strong pseudorandomness and Kemeleon encoding (§§B.2–B.3), idealized hash models for ML-KEM and HKDF (§§B.2, C.4), and AES pseudorandomness (§C.4).

**Concrete limits.** For a fixed set of 1024 recipients, the upper bound on the encoding term is approximately `2^-66.554`. At the maximum frame size the AES-CTR switching term is below `2^-68`. These are two contributions to the overall bound (§B.4). The sketch does not establish 128-bit concrete ciphertext pseudorandomness at these limits.

## 6. Procedures

An operation MUST fail on a read, write, seek or flush error. It MUST also fail on invalid input, except that an invalid detached signature or index disqualifies only that signature (§6.4). Partial output MUST NOT be reported as complete.

<a id="61-encryptsender-seed-recipient-public-keys-body-capacity-policy-length-policy"></a>

### 6.1 Encrypt(sender seed, recipient public keys, plaintext, padded recipient count, length policy)

Read the plaintext once, in order. The sender must be able to write and seek in the destination. It can start without knowing the plaintext length and never needs to read back the ciphertext. To send the result through a pipe, the caller can first write the message to a seekable file.

**Header.** Reserve space for the manifest so that the body can start at a known offset even though the signed lengths and tree root are still unknown.

1. Validate the public keys (§4.2). Require `1 ≤ r ≤ MAX_RECIPIENTS` distinct recipients. Include the sender only if explicitly listed.
2. Check the application's padded recipient count `r ≤ s ≤ MAX_RECIPIENTS` and compute `h` (§5.1) before reading any plaintext.
3. Derive the sender keys (§4.1), generate `Z` and derive `cm, k, a` (§5.2).
4. Write `cm`, seek past the sealed manifest and write all `s` recipient entries. Compute `SHA-512(R)` as the entries are written, in wire order.

**Tree.** Start with `L = 0` and an empty stack. The stack holds at most `W` incomplete nodes. For each node, record its position in the tree and the hash of its left child once available.

1. Read up to `S` bytes of plaintext. Accumulate short reads until the leaf is full or the input ends. At EOF, process any nonempty final leaf before finishing the tree. Reject any byte beyond `MAX_LENGTH`, even if the previous leaf was full.
2. For each nonempty leaf `i`, add its size to `L`. Reserve `nodes(i)` node positions immediately before the leaf by seeking past them. Push those nodes in preorder, from highest to lowest, using §5.3 to determine their positions.
3. Encrypt the leaf under `leaf_key(i)`, write it at `leaf_offset(i)` and compute `Leaf(i, X)` over the ciphertext. Supply the hash to its parent.
4. If the hash belongs to a left child, store it. If it belongs to a right child, pop the parent, encrypt the pair of hashes at the parent's assigned node stream position and write the ciphertext at the reserved offset. Pass the parent's hash up the stack. Repeat until a left child hash is stored or the root is complete. Resume sequential writes just after the leaf.

At EOF, finish the remaining nodes from the bottom up. Supply 64 zero bytes for each absent right child. If a completed subtree is itself a right child, combine it with the stored left hash as in step 4. For `L = 0`, use `Empty`.

Implementations may process independent objects in parallel. Each object MUST be encrypted only once at its assigned keystream position. Reserving space for a node consumes no keystream.

In the depth-four example (§5.3), leaf 5 completes `G`. At EOF the stack holds `A`, `B` and `D`, with `D` on top. Complete `D` with the hash of `G` and 64 zero bytes. Since `D` is the right child of `B`, combine the stored hash of `C` with the new hash of `D` to complete `B`. Finally, complete `A` with the hash of `B` and 64 zero bytes.

**Finalization.** Once the root is known, finish the message in this order.

1. Compute `B` and `M` (§5.1). Apply the application's length policy to `M` and require `M ≤ P ≤ MAX_MESSAGE`.
2. Starting at offset `M`, write exactly `P − M` padding bytes (§5.3).
3. Sign and seal the manifest (§5.4). Write it at offset 64, seek back to `P` and flush.

The completed frame occupies exactly `P` bytes. On failure, discard the incomplete output and all single-use key material.

**Output framing.** Seeking to `P` does not truncate a file. The caller MUST use an empty destination, truncate the file at the end of the completed frame, or externally delimit the frame to exactly `P` bytes (§5).

### 6.2 Decrypt(recipient seeds, acceptable sender public keys, msg)

Require a nonempty ordered list of receiver identities and a nonempty ordered list of well-formed acceptable sender keys. Derive the receiver keys using §4.1. Read one frame in order. The input may be a pipe and its length need not be known in advance.

**Reporting rejection.** The caller supplies the frame boundary. On an unframed stream, that boundary is EOF. The value `P` in the manifest does not define the boundary.

- If the receiver rejects before the sender's signature verifies, including when verification itself fails, it MUST wait until the end of the supplied frame to report the opaque rejection. Discard any unread input up to that boundary. A receiver that already has the entire frame can report rejection immediately.
- After successful signature verification, the receiver may report failures as soon as it detects them.

**Recipient search.** Read `cm` and the sealed manifest. Starting at `PREFIX`, examine at most `MAX_RECIPIENTS` consecutive candidates. Accumulate short reads until the candidate contains `RECIPIENT_ENTRY_SIZE` bytes or the frame ends. Test only complete candidates. A partial candidate at the boundary ends the search without adding a match or invalidating an earlier one.

Until the receiver opens the manifest, it does not know where the recipient region ends. A search can read ahead into dummy entries, the tree or padding. Keep those bytes, including any partial candidate, until the layout is known.

Split candidate `i` as in §5.2. Decode `ec_i` once, then try each receiver identity with public key `pk_R` and decapsulation key `dk_R`. Compare commitments in constant time. If `rcm_i` fails to match or the unwrap fails, skip only this combination of candidate and receiver identity.

```
ct_i          = Kemeleon.DecodeCtxt(ec_i)
ss_i          = ML-KEM.Decaps(dk_R, ct_i)
rcm_i′ ‖ w_i  = HKDF(IKM=ss_i, info=Label("recipient") ‖ pkh(pk_R), L=96)
require rcm_i′ = rcm_i
Z             = AES-256-GCM.Open(w_i, u96(0), cm ‖ rcm_i, wrapped_i)
```

For each successful unwrap, try each acceptable sender key `pk_S`. Derive the message keys as in §5.2 and count a match only if `cm′ = cm`.

```
cm′ ‖ k ‖ a = HKDF(IKM=Z, info=Label("message") ‖ pkh(pk_S), L=128)
require cm′ = cm
```

Select the first match in order of entry index, then receiver identity, then sender key. Parallel searches MUST preserve this order. Duplicate identities or acceptable sender keys have no effect. Reject if no match exists.

Once the receiver selects a match, discard all later speculative results. If any subsequent check fails, reject the message without trying another match.

**Manifest and sender.** Open the manifest with the selected key `a` and parse its fixed-width fields. Every recipient knows `a`, so opening the manifest alone cannot authenticate the sender.

```
u64(P) ‖ u64(L) ‖ u16(s) ‖ σ = AES-256-GCM.Open(a, u96(0), cm, manifest)
```

1. Reject if the manifest fails to open. Require `1 ≤ s ≤ MAX_RECIPIENTS`, `i < s` for the selected entry and `L ≤ MAX_LENGTH`. Derive `h`, `n`, `B` and `M` (§5.1). Require `M ≤ P ≤ MAX_MESSAGE` before computing `p = P − M`.
2. Finish computing `SHA-512(R)` over exactly `msg[PREFIX..h]`. Hash every byte once in wire order, including all dummy entries. If a read crossed `h`, hash only the part before `h`. Keep the remaining bytes for tree, padding and frame verification regardless of the search results.
3. For `L = 0`, use `Empty` as the root. Otherwise hash the first `D` bytes of `C` as a node (§5.3) and retain those same bytes for traversal.
4. Recompute `d` (§5.4) and require `ML-DSA-87.Verify(vk_S, d, σ, ctx=Label("signcryption"))`.

Until this verification succeeds, implementations MUST NOT release plaintext, manifest metadata (`P`, `L` or `s`), a claimed sender, a matching identity or an entry index.

**Incremental verification.** Skip traversal for `L = 0`. Otherwise push the signed root onto an empty stack with height `W` and first leaf index zero. Traverse the tree in wire order (§5.3).

For each object, pop its expected hash and position. Read the entire object into a buffer, using retained bytes first. Compute the hash over the ciphertext and reject if it differs from the expected hash.

- **Internal node.** For a node starting at leaf `i` with height `t > 0`, decrypt the verified `D` bytes using `node_index(i, t)`. The right subtree starts at `i + 2^(t−1)`. If that index is less than `n`, push the right hash and its position. Otherwise require the right field to be 64 zero bytes. Push the left hash and its position last so the receiver processes it first. Both children have height `t−1`.
- **Leaf.** At height zero, the hash to verify is `Leaf(i, X)` over exactly `leaf_size(i)` bytes. Decrypt the verified leaf under `leaf_key(i)` and release its plaintext.

Implementations MUST decrypt only bytes verified in the same buffer. An authenticated prefix may be released before the entire frame arrives. A caller requiring atomic publication must stage the result until completion.

**Completion.** At offset `M`, require an empty stack and exactly `N(n)` internal nodes, `n` leaves and `L` plaintext bytes accounted for. Regenerate the padding stream (§5.3) and compare all `p` bytes with the supplied suffix. Reject any mismatch, truncation or trailing data. The supplied frame must end at exactly `P`, including when EOF delimits the frame.

A sequential reader MUST finish these checks before reporting successful EOF, including for empty plaintext. A caller that reads exactly `L` bytes must read through EOF or invoke an equivalent finalization operation to obtain a complete result.

On complete success, return the plaintext, the authenticated sender's identity and the matching receiver's identity. A caller that stops early has only a partial result.

All message rejections visible to a potential attacker MUST give the same opaque error. Implementations may report operational I/O failures separately.

#### 6.2.1 Authentication without plaintext output

Follow §6.2 through completion, including padding and frame verification. Decrypt the verified internal nodes to obtain child hashes. Verify every leaf ciphertext but skip leaf decryption. Return the identities and plaintext length only on complete success.

#### 6.2.2 Authenticated range reads

On seekable input, first verify the manifest and sender as in §6.2 and check the frame length against `P`. These checks apply even to an empty range.

A request specifies a plaintext byte offset `x` and an optional length. Require `0 ≤ x ≤ L` before computing `remaining = L − x`. An omitted length means `remaining`. Require `0 ≤ length ≤ remaining`. Reject an offset past EOF even for a zero-length request.

The requested bytes are `[x, x + length)`. A zero-length range, including one at `x = L`, returns an empty result after the checks above without any further leaf lookup. For a plaintext position `x < L`:

```
i = floor(x / S)
offset_in_leaf = x mod S
```

For each requested leaf `i`, follow the `W` bits of `i` from most to least significant, starting at the signed root. At height `t` the ancestor's first leaf is `j = floor(i / 2^t)·2^t`. Read at `node_offset(j, t)`, verify the node, decrypt it using `node_index(j, t)` and check any absent right field as in §6.2. Bit `t−1` selects the left hash for zero and the right hash for one.

At `leaf_offset(i)`, verify the entire leaf before decrypting the requested bytes from the same buffer. Start at the corresponding keystream position within the leaf (§3.1). A reader may cache authenticated hashes and verified buffers. It MUST reverify any reloaded ciphertext against the original authenticated tree.

Range success authenticates only the requested range and its path. It does not check padding and MUST NOT be reported as verification of the complete message.

### 6.3 Sign(seed, file, encoding)

The signer computes one detached signature and chooses either the **flat** encoding (the default) or the **indexed** encoding. Anyone with the file can add the index later. Anyone can remove it.

**File tree.** Draw a fresh 32-byte public `salt` (§7). Read the file once, accumulating short reads until each leaf is full or the file ends. Let `L` be the file length in bytes and `n = ceil(L / S)`. Require `0 ≤ L ≤ 2^64 − 1`. The smaller `MAX_LENGTH` limit applies only to encrypted bodies.

For `0 ≤ i < n`, leaf `i` contains the `min(S, L − i·S)` bytes `X_i` starting at file offset `i·S`. Use the same salt throughout the tree. The first byte of each hash input distinguishes leaves, internal nodes and the empty file.

```
FileLeaf(i, X)        = SHA-512(0x00 ‖ salt ‖ u64(i) ‖ X)
FileNode(left, right) = SHA-512(0x01 ‖ salt ‖ left ‖ right)
EmptyFile             = SHA-512(0x02 ‖ salt)
```

Use the compact tree shape of [RFC9162, §2.1.1]. The root of an empty file is `EmptyFile`. A subtree with one leaf has root `FileLeaf(i, X_i)`, using its index in the whole file. For a subtree of `m > 1` leaves, let `k` be the largest power of two strictly less than `m`. Split the subtree into the first `k` leaves and the remaining `m − k`. Its root is `FileNode(left, right)` over the two subtree roots in that order.

To compute the root without knowing `L` in advance, push each leaf hash onto a stack. After each push, while the top two subtrees have equal leaf counts, replace them with their parent, using the older subtree as the left child. At EOF, combine the remaining subtrees from right to left. Flat signing needs only the pending hashes and a leaf buffer.

**Signature.** Derive `pk = ek ‖ vk` and `sk` from the seed (§4.1). Sign the same 104 bytes in both encodings.

```
ctx     = DETACHED ‖ pkh(pk)
σ       = ML-DSA-87.Sign(sk, salt ‖ u64(L) ‖ root, ctx)
flat    = salt ‖ σ
indexed = flat ‖ u64(L) ‖ root ‖ outboard
```

Including `pkh(pk)` in the context binds both `ek` and `vk`. Distinct context labels separate detached signatures from message signatures.

**Index.** The index begins at byte 4659 with the big-endian file length and the 64-byte root. The `outboard` begins at byte 4731. It contains only the internal nodes, in preorder [Bao]. For each internal node, write the `D` bytes `left ‖ right`, followed by the nodes of the left subtree and then those of the right subtree. The file supplies the leaves. There are `max(n − 1, 0)` internal nodes, so the outboard is empty for both empty and single-leaf files.

For example, with three leaf hashes `a`, `b` and `c`, let `p = FileNode(a, b)`. The root is `FileNode(p, c)` and the outboard is `p ‖ c ‖ a ‖ b`.

To strip the index, keep the first 4659 bytes. To rebuild it, use the salt from those bytes and recompute the tree from the file. Preserve `σ` unchanged. A signer or index builder reading a pipe can stage the child hash pairs until the final tree shape is known, then emit them in preorder.

### 6.4 Verify(acceptable signer public keys, file, signatures, threshold t)

Require a nonempty ordered list of well-formed public keys (§4.2), one or more signatures and an integer threshold `t ≥ 1`. The threshold MUST NOT exceed the number of signatures or the number of distinct acceptable public keys. For a single signature, `t = 1`. The caller supplies a separate boundary for the file and each signature, given by a length or EOF.

**Per-signature checks.** Read the 32-byte salt and 4627-byte `σ`. If the signature ends here, it is flat. Any additional byte requires the indexed encoding. For either encoding, select the first acceptable `pk = ek ‖ vk` for which this check succeeds.

```
ML-DSA-87.Verify(vk, salt ‖ u64(L) ‖ root, σ, DETACHED ‖ pkh(pk))
```

If no key matches or any check of the signature or its index fails, disqualify only that signature for the rest of the operation. This includes a truncated index, a hash mismatch or trailing data. A verifier MUST NOT fall back to flat verification on an invalid index. An I/O error still fails the operation (§6).

**Flat.** Read the entire file, counting bytes and computing the root as in §6.3 with the supplied salt. Use the resulting `L` and root to check the signature. A flat signature counts only after complete verification against the file.

**Indexed.** Read `u64(L)` and `root` from the index and check the signature. For `L = 0`, also require `root = EmptyFile`. These checks authenticate the signer and length. The signed length determines the entire tree shape. For a nonempty file, traverse the tree in preorder starting with the signed root as the expected hash.

- **Internal node.** Read exactly `D` bytes from the outboard. Split them into `left` and `right` and require `FileNode(left, right)` to equal the expected hash before using either child. Visit the two subtrees in order with their respective expected hashes.
- **Leaf.** Read exactly `min(S, L − i·S)` bytes from the file into `X_i`. Require `FileLeaf(i, X_i)` to equal the expected hash.

Complete verification of an indexed signature requires every node and leaf to verify, exactly `L` file bytes and exactly `4731 + D·max(n − 1, 0)` signature bytes. For `L = 0`, require an empty file and exactly 4731 signature bytes.

**Threshold and release.** A verifier can check a mixture of encodings in one pass over the same file bytes. Compute leaf hashes separately for each distinct salt and check each index against its own signed root. Count each matching `pk` once, even when both encodings of a signature are supplied.

The verifier MUST NOT release a file length, signer identity or file bytes until at least `t` distinct acceptable keys qualify. A key qualifies only if one signature under that key authenticates the common file length `L` and all file bytes already released or about to be released, each at its file offset. The first release fixes `L` for the rest of the operation. Report only qualifying identities.

For each counted indexed signature, verify the path from its signed root to each required leaf and verify the entire leaf. Release bytes only from the buffer checked under all counted signatures. A later failure does not invalidate an earlier authenticated result.

**Whole-file completion.** The verifier MUST NOT report success or successful EOF until signatures from at least `t` distinct acceptable keys have each passed complete verification against the same file of length `L`. This applies even to an empty file. If fewer qualify, fail. On success, return the distinct keys whose signatures passed complete verification.

#### 6.4.1 Authenticated range reads

Require seekable inputs. Only indexed signatures count for a range read. For each, verify the signature over the salt, length and root as in §6.4, including the root check for an empty file. Check the file and signature lengths against that signed layout. Require at least `t` distinct acceptable keys to pass these checks for the same `L` before releasing any result. Apply the range bounds of §6.2.2. An empty range succeeds after these checks without traversal.

For each leaf intersecting the range, start at the signed root with outboard offset zero. At an internal node at offset `a`, verify the pair as in §6.4 and split the leaves as in §6.3. The left subtree starts at `a + D` and the right at `a + k·D`, since the left subtree contains `k − 1` internal nodes. Follow the child containing the requested leaf. A single leaf consumes no outboard bytes.

Read the entire leaf at file offset `i·S` and apply the release rule of §6.4 to the requested bytes. Reverify any reloaded data against each counted signature's original signed root. Range success requires at least `t` distinct acceptable keys, each with one signature authenticating every leaf intersecting the range. It MUST NOT be reported as verification of the complete file or index.

## 7. Randomness

Use the operating system's random bit generator (RBG) for every seed, Argon2id salt, detached signature salt, master secret `Z`, recipient placement, ML-KEM encapsulation, Kemeleon encoding, dummy entry and ML-DSA `rnd`. Draw fresh randomness for each use. Each detached signing operation MUST draw its salt independently of `rnd`. Adding or removing an index uses no randomness. Kemeleon encoding randomness MUST remain secret [Kemeleon, §6.2]. An RBG failure or short read MUST fail the operation.

The sender derives trailing padding deterministically from `k` (§5.3).

A sender MUST NOT reuse `Z`, encapsulation state or manifest encryption state, including after interrupted writes or retries. Each CTR keystream position is single-use for encryption (§5.3).

## 8. Versioning

This specification defines version 1 (v1) of the encrypted message format. The sender and receiver select the encrypted message suite out of band. The message carries no version byte. Version-specific `Label` values distinguish the message and recipient key schedules, the three CTR streams, the tree hashes, the signed transcript and the signcryption context. Incompatible message formats MUST use distinct labels.

Key derivation uses version-independent `K` labels. Both detached signature encodings use the same `DETACHED` context prefix from §3.1. The stored-key format (§4.3) is versioned independently.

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
- **[UAX15]** Unicode Consortium. *Unicode Normalization Forms*. Unicode Standard Annex #15, revision 58, Unicode 18.0.0. https://www.unicode.org/reports/tr15/tr15-58.html
- **[RFC9106]** A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson. *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*. RFC 9106, September 2021. https://www.rfc-editor.org/rfc/rfc9106
- **[RFC9162]** B. Laurie, E. Messeri and R. Stradling. *Certificate Transparency Version 2.0*. RFC 9162, December 2021, §2.1.1. https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.1
- **[CNSA2]** NSA. *Announcing the Commercial National Security Algorithm Suite 2.0*. Cybersecurity Advisory PP-22-1338, Ver. 1.0, September 2022. https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF
- **[RFC9771]** *Properties of Authenticated Encryption with Associated Data (AEAD) Algorithms*. RFC 9771, 2025. https://www.rfc-editor.org/rfc/rfc9771.html
- **[RFC9881]** J. Massimo, P. Kampanakis and S. Turner. *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA)*. RFC 9881, October 2025. https://www.rfc-editor.org/rfc/rfc9881.html#section-9
- **[PQCFAQ]** NIST. *Post-Quantum Cryptography FAQs*, seed formats for FIPS 203 and FIPS 204. https://csrc.nist.gov/projects/post-quantum-cryptography/faqs

### Papers, reports and related specifications

- **[Kemeleon]** F. Günther, D. Stebila and S. Veitch. [Kemeleon Encodings](https://www.ietf.org/archive/id/draft-irtf-cfrg-kemeleon-02.html). Internet-Draft, draft-irtf-cfrg-kemeleon-02, July 2026. This specification pins that revision.
- **[GSV24]** F. Günther, D. Stebila and S. Veitch. *Obfuscated Key Exchange*. CCS 2024, [full version of 28 April 2026](https://opencryptology.org/2024/1086/versions/20260428T172000Z.pdf).
- **[Xag22]** K. Xagawa. *Anonymity of NIST PQC Round 3 KEMs*. EUROCRYPT 2022, [full version of 14 January 2024](https://opencryptology.org/2021/1323/versions/20240114T061328Z.pdf).
- **[AAB+24]** J. B. Almeida et al. *Formally Verifying Kyber, Episode V: Machine-Checked IND-CCA Security and Correctness of ML-KEM in EasyCrypt*. Cryptology ePrint Archive, 2024/843. https://eprint.iacr.org/2024/843
- **[Ste26]** D. Stehlé. *ML-KEM’s Failure Probability is Tiny, Provably*. Cryptology ePrint Archive, 2026/3104. https://eprint.iacr.org/2026/3104
- **[PURBs]** K. Nikitin et al. [Reducing Metadata Leakage from Encrypted Files and Communication with PURBs](https://petsymposium.org/popets/2019/popets-2019-0056.pdf). PoPETs 2019, §4.4.
- **[Bao]** J. O’Connor. [Bao specification](https://github.com/oconnor663/bao/blob/master/docs/spec.md). Preorder traversal, outboard encoding and verified streaming. Sections 5.3 and 6.3 define the respective tree shapes, wire formats and hash functions for Actual Trash.
- **[AHU19]** A. Ambainis, M. Hamburg and D. Unruh. [Quantum Security Proofs Using Semi-classical Oracles](https://www.shiftleft.org/papers/semiclassical/semiclassical.pdf). CRYPTO 2019.
- **[HI21]** A. Hosoyamada and T. Iwata. *On Tight Quantum Security of HMAC and NMAC in the Quantum Random Oracle Model*. Cryptology ePrint Archive, 2021/774, [full version of 14 January 2024](https://opencryptology.org/2021/774/versions/20240114T061328Z.pdf).
- **[BCFG25]** M. Backendal, S. Clermont, M. Fischlin and F. Günther. [Key Derivation Functions Without a Grain of Salt](https://eprint.iacr.org/2025/657.pdf#page=45). EUROCRYPT 2025, full version, Appendix E.3.
- **[CDFFJ21]** C. Cremers, S. Düzlü, R. Fiedler, M. Fischlin and C. Janson. [BUFFing signature schemes beyond unforgeability and the case of post-quantum signatures](https://publications.cispa.saarland/3417/1/Buff.pdf#page=19). Version 1.2, April 2021.
- **[MV04]** D. A. McGrew and J. Viega. [The Security and Performance of the Galois/Counter Mode (GCM) of Operation](https://eprint.iacr.org/2004/193.pdf). Cryptology ePrint Archive, 2004/193, full version.
- **[BjD06]** T. E. Bjørstad and A. W. Dent. *Building Better Signcryption Schemes with Tag-KEMs*. PKC 2006. https://eprint.iacr.org/2005/405
- **[CRYPTREC]** PQShield. *CRYPTREC: ML-KEM Evaluation Report*, §4. https://www.cryptrec.go.jp/exreport/cryptrec-ex-3502-2025.pdf
- **[MX23]** V. Maram and K. Xagawa. *Post-Quantum Anonymity of Kyber*. Cryptology ePrint Archive, 2022/1696. https://eprint.iacr.org/2022/1696
- **[ZCJ+26]** B. Zhou, J. Chen, H. Jiang, R. Chen and Y. Zhao. *Tightly Secure and Modular Post-Quantum TLS Handshakes*. Cryptology ePrint Archive, 2026/2864. https://eprint.iacr.org/2026/2864

## Appendix A. Test vectors

The [reference vectors](vectors/README.md) cover key generation (§4.1) and stored keys (§4.3). For §4.2, encode the raw `pk` from `vectors/keys.txt`. The detached signature fixtures do not yet cover the salted tree in §§6.3–6.4.

For detached signatures, record the seed, salt, ML-DSA `rnd`, file length, leaf hashes, root and both encodings. Include empty files, partial and full leaves, and trees with three and five leaves. Check that stripping and rebuilding the index reproduces the exact bytes. Test invalid indexes, wrong file lengths, ranges crossing a subtree boundary and failure after a verified prefix.

For `t = 2`, use three indexed signatures with the same signed length. If only A and B match the first leaf and only B and C match the second, a sequential reader can release only the first leaf. Separately, check that two complete matches suffice despite a third signature's invalid index. Exercise the threshold for metadata, empty files and empty ranges.

To generate independent test vectors for encrypted messages, record enough information to reproduce each message.

- Record the sender seed, recipient identities and positions, `Z`, encapsulation inputs, Kemeleon encoding randomness, dummy entry contents, signing randomness, `P`, `L` and `s`.
- Compare intermediate keys, hash inputs, object offsets, ciphertext, padding, manifest and complete message.
- Include partial and full leaves, absent right children, node stream rekeying, corrupted padding, and truncation before and after the last plaintext byte.

These layout examples use byte lengths. At four full leaves, adding one padding byte leaves the tree unchanged. Adding one plaintext byte instead introduces two internal nodes and a fifth leaf.

| Padded recipient count s | Plaintext L | Header h | Leaves n | Nodes N(n) | Body B | Total P | Padding p |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 6757 | 0 | 0 | 0 | 6757 | 0 |
| 1 | 0 | 6757 | 0 | 0 | 0 | 6912 | 155 |
| 1 | 1 | 6757 | 1 | 28 | 3585 | 10342 | 0 |
| 1 | 1048576 | 6757 | 1 | 28 | 1052160 | 1058917 | 0 |
| 1 | 1048577 | 6757 | 2 | 28 | 1052161 | 1058918 | 0 |
| 4 | 4194304 | 12853 | 4 | 29 | 4198016 | 4210870 | 1 |
| 4 | 4194305 | 12853 | 5 | 31 | 4198273 | 4211126 | 0 |
| 1024 | 281474976710656 | 2085493 | 268435456 | 268435455 | 281509336448896 | 562949953421312 | 281440614886923 |

## Appendix B. Supporting security arguments

Appendices C–G use four supporting results. Section B.1 covers binding. Sections B.2 and B.3 explain how the analysis moves from ML-KEM ciphertexts to uniform wire bytes. Section B.4 gives the statistical losses for Kemeleon and AES-CTR. A formal proof of the protocol is outside the scope of this document.

### B.1 Commitment and signed opening binding

- **Binding with adversarial keys.** With a fixed extract salt, HKDF's first full output block binds the input secret and `info` under collision resistance of the underlying hash [BCFG25, Appendix E.3]. Both `cm` and `rcm_i` retain that entire 64-byte block [RFC5869, §2.3]. Since `info` includes `pkh(pk)`, SHA-512 collision resistance against the §2.2 adversary binds `cm` to `(Z, pk_S)` and `rcm_i` to `(ss_i, pk_R)` even for adversarially chosen identities. Recipient binding requires no GCM key commitment.
- **Fixed signature and digest.** ML-DSA provides message-bound signatures [RFC9881, §9] [CDFFJ21, proof of Proposition 5.1 for Dilithium]. For fixed `vk_S` and signcryption context, `σ` binds the digest even with the signing key disclosed, assuming collision resistance of ML-DSA-87's 64-byte SHAKE256 outputs against the §2.2 adversary [FIPS204, Algorithm 8].
- **Signed opening.** Under SHA-512 collision resistance, `d` binds `cm`, the exact bytes of `R`, `P`, `L`, `s` and the root (§5.4). The padded recipient count fixes `h` and `L` determines whether the opening includes an encrypted root node. When present, its hash binds all `D` bytes.

  The digest omits the signature. With `σ` and the manifest key `a` fixed, sealing the same metadata and signature with nonce `u96(0)` and associated data `cm` reproduces the same manifest. This fixes the entire signed opening (§C.2).

### B.2 ML-KEM strong pseudorandomness

**Claim used in §C.4.** Strong pseudorandomness under chosen-ciphertext attack (SPR-CCA) allows the reduction to replace a fresh ML-KEM-1024 pair `(ct, ss)` with `(S_compr(), U)` for an independent uniform 32-byte `U` [GSV24, Definition 2.11]. The adversary sees the honest raw `ek` and has adaptive classical decapsulation access on every ciphertext except the challenge.

The key-independent simulator `S_compr` compresses five independent uniform polynomials over `ℤ_q` at widths `(11, 11, 11, 11, 5)` and serializes them as in [FIPS203, Algorithm 14] [GSV24, Lemma 2.15].

**Transform and model.** Model `G`, `J`, matrix expansion and noise expansion as independent quantum random oracles (QROM) [FIPS203, §4.1] [Ste26, §2.2]. Input lengths separate key generation from encapsulation in `G` and distinguish `J` from the SHAKE256 noise expansion shared by key generation and encryption.

For fixed `ek`, the halves of `G(m ‖ H(ek))` independently supply the shared secret and deterministic encryption coins for a uniform 32-byte `m`. This realizes Xagawa's T followed by SXY, with re-encryption checking and implicit rejection via `J(z ‖ ct)` on the fixed space of 1568-byte ciphertexts [FIPS203, Algorithms 17–18] [Xag22, Figure 5].

**Ciphertext indistinguishability.** Adapt the randomized K-PKE hybrids of [AAB+24, §4.2] to rank four, assuming quantum hardness of decisional Module-LWE for the seeded matrix and its transpose augmented by one row, and quantum pseudorandomness of the seed and noise expansions.

The first hybrid makes the public polynomial vector uniform. The second adds the encoded message to uniform polynomials, so compression gives exactly `S_compr`. Since `S_compr` ignores `ek`, reverse the first hybrid to restore the honest public key. Count the public-key comparison twice and the ciphertext comparison once.

The same IND-CPA argument implies OW-CPA for uniform `m`, so [Xag22, Theorem D.1] carries ciphertext indistinguishability through T.

**Statistical disjointness.** Fix `ek` and the coins oracle. At most `2^256` ciphertexts can pass re-encryption. Each possible first compressed polynomial has at most `2^256` preimages since each 11-bit coefficient has at most two [FIPS203, Eq. 4.7]. For `S_compr` each preimage has probability `1/q^256`, so the probability of hitting the encryption image is at most `(4/q)^256`. Together with ciphertext indistinguishability this gives strong disjoint simulatability [Xag22, Definitions 2.5–2.6].

**Uniform wire bytes.** When §C.4 decodes independent uniform wire bytes, the first 384-byte integer reduced modulo `q^256` gives each preimage probability at most `ceil(2^3072/q^256)/2^3072 ≤ 2/q^256`. The corresponding bound is `2·(4/q)^256`.

**Correctness and reduction losses.** For the average over keys of the maximum K-PKE failure probability over messages with fresh coins, [Ste26, §2.2 and Theorem 2] gives `2^-173.96` under independent sampling. Counting coincident key generation and encryption noise seeds as failures gives `δ_PKE ≤ 2^-173.96 + 2^-256`.

With these premises, [Xag22, Theorem 4.1] gives SPR-CCA. Apply the bounds of [Xag22, Theorems D.1 and 4.1] at each comparison, including the one-wayness, implicit rejection and correctness losses. Count a query returning both halves of `G(m ‖ H(ek))` against both oracle budgets.

### B.3 Kemeleon ciphertext uniformity

**Recovering the coefficients.** For a uniform coefficient before compression in `S_compr` (§B.2), the probability of a compressed value with `h` preimages is `h/q`. After reduction modulo `q`, `SamplePreimage` [Kemeleon, §4.1] chooses each of them with probability `1/h`. At 11 bits the preimages are the decompressed value and at most one adjacent residue. At 5 bits, zero has 105 preimages and every other value has 104 [FIPS203, Eqs. 4.7–4.8]. Each recovered coefficient therefore has probability `1/q`. Independent sampling in §5.2 recovers five independent uniform vectors.

**Encoding each vector.** Let `U = q^256`, `V = 2^3072` and `b = V mod U`. A uniform vector gives a uniform residue `x` modulo `U`. Section 5.2 chooses uniformly among its representatives in `[0, V)`. The first `b` residues have `floor(V/U) + 1` representatives and the rest have `floor(V/U)`.

Within each residue class the conditional distribution agrees with uniform bytes. Summing the excess probability over the `U − b` smaller classes gives exact statistical distance `δ = b·(U − b)/(U·V) ≈ 2^-78.876`. Fixed-width little-endian serialization preserves this distance.

### B.4 Concrete pseudorandomness bounds

**Kemeleon.** The encoding term (§B.3) is at most `5δ` per real recipient entry (approximately `2^-76.554`) and `5·r·δ` for a fixed set of `r` recipients (approximately `2^-66.554` at 1024 recipients). Section C.4 accounts separately for adaptive receiver selection, repeated comparisons and restoring ordinary decapsulation in the same QROM.

**AES-CTR.** Let `b_j` count the blocks used under each segment key across all three streams. Each `b_j ≤ 2^16`. The total is `ceil(L/16) + 8·N(n) + ceil(p/16) ≤ 2^45` because `P ≤ 2^49` and the header exceeds the two partial-block rounding allowances. The permutation-to-function switching term per frame is at most `Σ_j b_j·(b_j−1)/2^129 < 2^-68`.

These terms accumulate across frames. At the stated maxima, this sketch does not substantiate a 128-bit concrete uniform-byte bound.

## Appendix C. Confidentiality

### C.1 Common setting

The definitions in Appendices C–G give the adversary the most permissive application access described in §2.2. The receiver restriction in §C.2 applies only to privacy comparisons.

**Sender operations.** The adversary can request fresh encryptions and detached signatures on chosen inputs under honestly generated keys. For encryption it can specify any valid padded recipient count `s` and total length `P` (§5.1). It sees the finished frame. Intermediate writes to the sender's seekable destination are outside the experiment.

**Receiver operations.** The adversary can request decryption, authentication and range reads on inputs of its choice. It chooses both ordered key lists. It sees each result as the receiver releases it, including metadata, partial plaintext and eventual rejection. It can choose its next input after seeing a result, even during a read.

**Receiver identities.** For each position in the receiver list, the adversary either names a participant whose seed the experiment holds or supplies a seed of its own. The receiver uses the identity and decapsulation key derived together from that seed (§§4.1, 6.2). Selecting an honest receiver gives access to that operation only. It does not let the caller pair the receiver's decapsulation key with a different public identity. Recipient public keys for encryption and acceptable sender keys for verification may be any well-formed keys (§4.2), including keys with shared components.

**Request bound.** Let `Q` be a fixed positive integer bounding the total number of receiver requests over the entire interaction. Count each decryption, authentication or range request once when it starts, including streams that remain pending or end early.

**Disclosure.** The adversary receives all public keys and retains its own key material (§2.1). The disclosures below concern keys generated by honest participants under §4.1. Those keys remain secret unless a definition specifies otherwise. Restrictions on disclosure apply throughout, including to key components shared across identities.

### C.2 Privacy comparisons

For each privacy target in Appendices C–F, the adversary chooses two valid alternatives with the same transmitted length `P`. It receives a fresh sample from one of them, chosen with equal probability. It can make requests before and after receiving the sample. The target is that it can do no better than guess which alternative was chosen, apart from a negligible advantage.

**Signed opening.** As defined in §5, the opening starts with `msg[0..h]`. Its length is `h` for `L = 0` and `h + D` for `L > 0`, since every nonempty tree has an encrypted root node. Padding is outside the opening.

**Exclusion length.** Before sampling either alternative, set `t` to the shorter of the two signed opening lengths. For ciphertext pseudorandomness (Appendix F), use the opening length of the candidate encryption. In both cases the same `t` applies whichever alternative the experiment samples.

**Receiver access.** Exclude a request if its frame starts with the first `t` bytes of the sample, even if later bytes change or are missing. This applies to every key list and receiver operation, including pending streams and empty ranges. An excluded request yields only the usual opaque rejection. Process a frame normally if it ends before `t` bytes or differs within those bytes.

This restriction applies only to privacy comparisons. Implementations follow §6.2 without the exclusion.

### C.3 Outsider and insider confidentiality

Fix a sender identity generated from a fresh §4.1 seed. After seeing the public keys and making any initial requests (§C.1), the adversary chooses a nonempty set of protected receivers. This choice fixes the recipients for both alternatives and determines the disclosures.

- **Outsider confidentiality.** The adversary receives no participant's secret key.
- **Insider confidentiality.** The adversary receives every nonrecipient's seed, including the sender's if the sender is a nonrecipient. If the sender is a recipient, the adversary receives the sender's signing key while the sender's seed and decapsulation key remain secret.

After these disclosures, the adversary chooses two plaintexts, a padded recipient count for each and a common transmitted length `P`. The alternatives may differ in content, plaintext length and padded recipient count as long as both layouts are valid (§5.1). The sample is an encryption of one alternative.

### C.4 Confidentiality argument sketches

#### Insider confidentiality

The insider knows the sender's signing key, either through the seed or by direct disclosure when the sender is a recipient. We cannot rely on signature unforgeability. Consider each candidate plaintext separately. The aim is to reach the same distribution for both, while preserving the adversary's view of receiver operations. All assumptions below concern the adversary in §2.2.

The argument uses three replacements. First hide the recipient entries, then the message keys and manifest, then the tree and padding. The receiver simulation must remain valid as those replacements take effect. In particular, the argument defers the integrity bound for the manifest until step 2 makes its key independent.

**Accidental repetitions.** Throughout Appendices C–F, fresh draws are independent and may repeat. Each comparison specifies which computations share a replacement. Other honest encryptions proceed normally before and after the sample. Count the entire simulation, including local AES evaluations and public oracle queries, in each reduction's resource bounds.

#### HKDF comparisons

**Model.** Model the SHA-512 compression function `f(state, block)` as a public quantum random oracle from a 512-bit state and a 1024-bit block to a 512-bit state. All SHA-512 computations in the experiment share this oracle and retain the standard initial value `IV`, iteration and padding [FIPS180-4]. Count all direct queries to `f` by the distinguisher and its simulation as `q_f` in each comparison.

**Extract.** Each comparison starts with a hidden uniform 256-bit input `X` used only through this derivation. The empty salt gives an all-zero padded HMAC key [RFC5869, §2.2] [RFC2104, §2]. Let `I = f(IV, ipad)` and `O = f(IV, opad)`. Write `P_b(x)` for the single final block containing a `b`-bit suffix `x` and SHA-512 padding after one full prefix block. Then

```
Y   = f(I, P_256(X))
PRK = f(O, P_512(Y))
```

The final blocks encode total lengths of 1280 and 1536 bits. Their last two bytes are `0x0500` and `0x0600`, whereas `ipad` and `opad` end in `0x3636` and `0x5c5c`. All four compression inputs are therefore distinct even if chaining values coincide.

Sample `X`, two uniform 512-bit strings `Y` and `PRK`, and `f` independently. Only the Extract reduction receives `PRK` to compute Expand using `f`. It keeps `PRK` hidden from the protocol adversary.

Compare this with the same experiment after programming the two displayed inputs to return `Y` and `PRK`, respectively. This gives exactly real Extract. Conditional on the two public prefix evaluations, the inner point receives a fresh uniform value and that value selects a distinct outer point which also receives a fresh uniform value.

In the unprogrammed experiment the view is independent of `X` and `Y`. A measured query can have at most one of the two final block formats, so its probability of hitting either point is at most `2^-256`. Counting queries sequentially, the one-way-to-hiding theorem [AHU19, Theorem 3] bounds the change in acceptance probability by `2q_f·2^-128`. This includes compression calls made while computing Expand from the supplied `PRK`.

**Expand.** The Expand reduction has oracle access to HMAC-SHA-512 under a hidden `PRK` that is now uniform and independent of `f`. By [HI21, Proposition 6], replace that oracle by a random function independent of `f`. The block, state and key lengths are 1024, 512 and 512 bits. SHA-512 padding is injective and appends bits determined by the input length. The longest HMAC message is the second recipient block, with 64 bytes of previous output, 89 bytes of `info` and one counter byte. It takes two padded blocks after the key prefix.

For this bounded length and `q_HMAC` calls to the keyed oracle, the advantage is at most `O(((q_f + q_HMAC)^(3/2) + q_f + q_HMAC)·2^-256)`. The theorem allows quantum access to both oracles.

**Composition.** Replace Extract once per independent draw of a secret and use one Expand random function for all derivations from that draw. Other derivations use the same public `f`. In the respective real branches, a repeated `X` gives the same `PRK` and a repeated `PRK` gives the same HMAC function. The distinguishing bounds cover any loss of this agreement.

Charge both losses for each such comparison. The Extract bound grows linearly with the query budget and the Expand bound hides constants, so these estimates alone give no fixed concrete security level.

The final counter byte separates the first and second HMAC inputs [RFC5869, §2.3]. Within each block the fixed widths and distinct labels separate the specified `info` strings. Distinct strings therefore give independent uniform outputs in the comparison and repeated calls agree.

- **Key generation (§4.1).** For an identity whose seed remains secret, replace the two derivations together by independent uniform inputs to the two key generators. The reduction can then disclose the resulting signing key when required.
- **Recipient and message keys (§5.2).** Replace all 96 bytes of `rcm_i ‖ w_i` together under a uniform `ss_i`, and all 128 bytes of `cm ‖ k ‖ a` together under a uniform `Z`, with the respective identities known. This lets the reduction publish either commitment while using the remaining bytes as independent keys in the comparison.
- **Segment keys (§5.3).** Under a uniform `k`, jointly replace the 32-byte keys for all leaf, node and padding segments. Their three labels and fixed-width indices give distinct inputs even at the same index in different streams. Use one independent uniform key per distinct (stream, index) pair and reuse it for every block of that segment.

#### GCM under an independent key

**AES comparison.** Assume AES-256 is a pseudorandom permutation against the §2.2 adversary with classical queries to the challenge oracle. For each wrap or manifest comparison, the reduction uses that oracle for at most one seal and, for integrity, one verification attempt. If a locally derived key equals the hidden uniform key, local AES evaluations agree with the real oracle automatically. The AES distinguishing advantage covers losing that agreement when the oracle becomes an independent random permutation, even across GCM and CTR.

**Ciphertext and tag.** Switch the permutation to a random function, charging the switching cost. With the 96-bit zero nonce, the GHASH key, tag mask and payload masks use distinct AES inputs starting at counters 0, 1 and 2 respectively [SP800-38D, Algorithms 4–5]. Independent payload masks give uniform ciphertext even for known plaintext. The independent tag mask makes the full tag uniform given that ciphertext and the associated data.

**Integrity.** In the random function comparison, apply the single-attempt forgery bound for almost XOR universal hashing to GHASH after one seal at the same nonce [MV04, Lemmas 2 and 5]. The 4645-byte manifest ciphertext occupies 291 padded blocks. Counting padded associated data, padded ciphertext and the length block gives `(8 + 2 + 1)·2^-128 = 11·2^-128` for a wrap and `(4 + 291 + 1)·2^-128 = 296·2^-128` for a manifest. With no prior seal the probability is `2^-128`. Include the AES and switching costs in both cases.

#### Key hiding and receiver simulation

Write `cm*` and `a*` for the sample's public commitment and manifest key. Compare the receiver in §C.2 with a simulator that rejects every frame carrying `cm*` and runs §6.2 normally for any other commitment. The exclusion in §C.2 still covers only frames matching the first `t` bytes. We will bound the cost of this change while hiding the sample keys.

In the simulated execution, privately record each complete sealed manifest submitted with `cm*` that differs from the sample's sealed manifest. Include requests that stop immediately after that field.

**The event `Bad`.** Let `Bad` mean that any recorded manifest opens under `a*` with nonce `u96(0)` and associated data `cm*`. This test needs only the submitted bytes and the manifest key. It can be evaluated after the interaction and never affects the answers.

**First observable difference.** Run both executions with the same randomness up to their first observable difference. A permitted request carrying `cm*` would have to pass signature verification to release any authenticated result.

- Except with a SHA-512 collision, message binding (§B.1) makes a successful commitment check select the original `(Z, pk_S)` and hence `a*`, regardless of the selected entry.
- If a different sealed manifest opens, the simulator has already recorded it by the time of that first difference. This implies `Bad`. We have yet to bound its probability.
- The original sealed manifest fixes `P`, `L`, `s` and the signature. Except with the SHAKE256 and SHA-512 collisions described in §B.1, verification then fixes the recipient region and root object byte for byte. This reproduces the entire signed opening, so §C.2 excludes the request.

Subject to these properties and the stream handling below, the probability of a first difference is bounded by the probability of `Bad` in the simulated execution. This also covers metadata released before any plaintext and successful empty ranges.

**When rejection is observable.** Under §6.2, if the signature never verifies, the receiver reports rejection only at the end of the supplied frame (EOF for an unframed stream). The comparison follows the same rule for excluded requests (§C.2) and the simulator follows it for every request carrying `cm*`. If the adversary pauses the stream before frame end, neither execution has returned a result. At frame end both return the same opaque rejection.

Keep the state of each pending request across the sample choice. A stream still supplying its commitment can be classified when those bytes arrive. For commitments different from `cm*`, preserve the ordered search, every release and any later failure, including when the adversary interleaves operations.

**Commitment prediction.** At most `Q` receiver requests have supplied a complete commitment before the sample (§C.1), including completed requests. Run a separate comparison up to the sample choice, test whether the chosen sender's fresh `cm*` matches any of those commitments and stop before constructing the wraps.

This test uses `Z` only through the message derivation, even in Appendix D where co-recipients later learn `Z`. By the HKDF comparison above, the match probability is at most the cost of one message derivation replacement plus `Q·2^-512` for an independent uniform commitment.

**Commitment repetition.** Let `q_enc` bound the number of other honest encryptions over the interaction. If one of them produces `cm*`, message binding (§B.1) forces the same sender identity and `Z` except for a binding failure. For earlier encryptions the sample draws `Z` independently of all prior secrets. For later encryptions each fresh draw is independent of the sample even if its secret has been disclosed. The probability of any such repeat is at most `q_enc·2^-256` plus the message binding failure probability.

#### Replacing the sample

Keep using the simulator. Through step 1 and the key derivation in step 2, track both the adversary's guess and the private test for `Bad`.

1. **Hide the recipient entries.** For each protected recipient in turn, jointly replace `(ec_i, ss_i)` with independent uniform strings of 1920 and 32 bytes. Use the HKDF comparison above to replace `rcm_i ‖ w_i` with independent random values. Replace the GCM seal of `Z`, including its tag, by random bytes. The receiver argument below explains how to restore ordinary decapsulation after each entry. The dummy entries are already uniform. After the last replacement, the entire recipient region is uniform.
2. **Hide the message keys.** With every copy of `Z` hidden, use the message key argument above to replace `cm ‖ k ‖ a` by independent random values. Keep the genuine GCM seal under the resulting `a*` until the integrity argument below is complete. Then drop the private test and replace the sealed manifest with random bytes. Both seal replacements use the GCM comparison above.
3. **Hide the body and padding.** Apply the joint segment key replacement above. Use the same AES comparison one segment at a time, querying the challenge oracle only for that segment's counters. Switch each resulting permutation to an independent random function. Charge the distinguishing advantages and the switching cost across all three streams (§B.4). Within a segment, the assigned counter ranges are disjoint and every block supplies fresh mask bytes. This holds for nodes even though the sender writes them out of order.

   Generate the tree from the leaves up. The plaintext leaves receive independent masks. Once the populated children are fixed, each parent encrypts a fixed pair of hashes, with zeroes in any absent right field, under unused mask bytes. Thus even the chain above a single leaf has uniform ciphertext. Interleaving the objects in their predetermined order preserves uniformity. The padding stream encrypts zeroes under independent masks, so its first `p` bytes are uniform independently of the tree, including for `L = 0`. The simulator rejects `cm*` and needs none of these masks to answer other requests.

#### Step 1 with adaptive receiver selection

Order the `N` eligible honest receivers by key generation, including the sender if eligible. Compare successive experiments that replace the entries of selected recipients in that order. Both endpoints of each entry comparison use §4.1 for every honest identity. Every disclosed seed must reproduce its public key.

At each index, the reduction embeds the target key at generation and generates the other honest identities normally. It handles requests from the start. If the adversary omits the target, the two endpoints agree on those runs. The reduction can therefore return zero before any seed disclosure. On the remaining runs the target's seed stays secret, and the reduction can supply every required nonrecipient seed and the sender's signing key, even when the sender is the target.

For this index alone, separate the target's keys at generation, replace its entry as below and reverse key separation after restoring ordinary decapsulation. Use the same rule for omitted targets throughout these comparisons.

This bounds the change in each test (the adversary's guess or the indicator of `Bad`) without conditioning on selection. For each test and each plaintext, sum over all `N` indices, counting both directions of key separation per index.

#### Step 1 for a single recipient entry

**Joint replacement.** Apply the SPR-CCA argument with `S_compr` (§B.2), counting its reduction losses per index and test. After key separation the reduction can publish the supplied raw `ek` alongside its independently generated `vk`. Given the challenge `(c*, K*)`, encode `c*` once with fresh §5.2 randomness to obtain `ec*`. Use `(ec*, K*)` for the target entry if selected.

**Decapsulation queries.** From the start of the interaction, use `K*` whenever a candidate for the target key decodes to `c*`, regardless of its encoding or position. Refer only other decoded ciphertexts for that key to the decapsulation oracle. Keep the original wire bytes for hashing and preserve the order of candidate, receiver and sender checks. In the real branch this agrees with ordinary processing up to ML-KEM correctness error.

The reduction runs every other encapsulation locally, including those under the same `ek`. The sender uses the secret returned by that encapsulation even if the ciphertext repeats `c*` or the secret repeats `K*`. The receiver rule above applies in both branches, so the SPR-CCA comparison includes the effects of either repetition.

**Uniform encoding.** In the simulated branch `K*` is independent and `c*` comes from `S_compr`. Since `DecodeCtxt(ec*) = c*`, the reduction can equivalently sample the receiver's keys itself and derive the special-case ciphertext by decoding `ec*`.

Replace `ec*` by 1920 uniform bytes and recompute `c*` from them before processing any requests. All subsequent processing, including the special case and the private test, is the same function of the encoding and independent state in both experiments. By §§B.3–B.4, this costs at most `5δ` per index and test, even with adaptive receiver access.

**Removing the special case.** The uniform branch still uses `K*` for `c*`. First remove its connection to the published entry. Use the same replacement of `rcm_i ‖ w_i` for the sample and every matching candidate for that identity.

Apart from the commitment prediction event above, requests reaching recipient search have different wrap associated data from the sample. Skip unwraps for the target identity and decoded ciphertext `c*` and continue the ordered search. The first change in an answer requires a successful skipped unwrap. The sample wrap can now be replaced by random bytes.

Resume checks for that pair with a fresh independent shared secret, fixed across requests. This costs the recipient derivation and unwrap integrity terms again, this time with no seal through the challenge oracle. It remains to show that this independent secret can stand in for ordinary decapsulation of `c*`.

**Cost of skipping unwraps.** For each of these two changes, record the skipped attempts in the simulation that always skips them. Count each candidate separately, including those processed before the sample and on pending streams. For the target identity, at most `MAX_RECIPIENTS` candidates per request can reach the check (§6.2). A uniform guess among `Q·MAX_RECIPIENTS` positions therefore bounds the cost of each change by that factor times the single-attempt integrity bound, with one seal for the first change and none for the second. An unused position counts as failure. This cost applies per entry comparison wherever step 1 is used.

#### Restoring ordinary decapsulation in step 1

**Implicit rejection.** After key separation the target receiver's hidden 256-bit `z` is uniform and independent of its other key material. Ordinary decapsulation returns `J(z ‖ c)` when re-encryption fails [FIPS203, Algorithm 18]. In the QROM of §B.2, apply [Xag22, Lemma 2.2 and Appendix B.2, Game 0 to Game 1] to replace these rejection outputs for `c ≠ c*` by a private random function `F(c)` with 32-byte outputs. The adversary retains quantum access to `J`. The receiver uses the same function throughout the interaction, including before the sample, and indexes it by decoded ciphertext.

The fresh shared secret used for `c*` is independent of all other values of `F`, so take it as `F(c*)`. Now run the ordinary re-encryption check on every candidate, using `F` on rejection. This changes an answer only if `c*` passes the check. Since `ec*` is uniform and independent of the target key and coins oracle, the bound for uniform bytes in §B.2 applies, giving probability at most `2·(4/q)^256`. Apply the same comparison in reverse on the full domain to restore `J(z ‖ c)` and hence ordinary decapsulation.

**Cost.** Each direction costs at most `2(q_J + q_D)·2^-128`, where `q_J` and `q_D` bound public queries to `J` and classical decapsulations under the target key, respectively. Count both directions per index and test, separately from the rejection term inside the SPR-CCA reduction (§B.2).

#### Bounding `Bad` in step 2

The reductions for step 1 choose `Z` and derive `a*` themselves. A separate reduction for the message derivation instead receives the entire real or random `cm* ‖ k ‖ a*` for a hidden random `Z`. All published wraps are already random and ordinary decapsulation has been restored, so this reduction can construct the sample and run the simulated receiver without `Z`.

Both kinds of reduction can run the private test for `Bad`. A change in its probability contributes at most the corresponding replacement costs, just as a change in the adversary's guess would.

**Integrity reduction.** Now `a*` is independent of the other keys and the simulator never needs it to answer requests. An integrity reduction can obtain the sample's one genuine seal, run the interaction and submit one of the recorded manifests for verification. Each request contributes at most one record, so there are at most `Q` records (§C.1). Choosing a uniform index among `Q` positions succeeds with probability at least `Pr[Bad] / Q` in this comparison. An unused position counts as failure.

The cost of changing the receiver is therefore bounded by `Q` times the single-attempt GCM integrity bound, the cost of carrying the private test through the replacements, and the terms for hash collisions and predicting or repeating `cm*`.

#### Concluding the insider argument

After step 1 the receiver needs no record of the real entries. After steps 2 and 3 the entire sample consists of `P` independent uniform bytes, even when the candidates use different padded recipient counts, tree sizes or padding lengths. Both alternatives use the same cutoff. Given the same observations so far, the next adaptive request therefore has the same distribution too.

For each candidate, include both the cost of changing the receiver and the cost of replacing the sample. Count the shared steps in each bound. The conclusion is conditional on the assumptions above. Section B.4 quantifies some of the losses.

#### Outsider confidentiality

An insider can run any outsider using the same public keys and operations, withholding the extra seeds and signing key from it. The two plaintexts, padded recipient counts, transmitted length and receiver restriction are unchanged. The outsider's advantage therefore cannot exceed the insider's.

## Appendix D. Recipient privacy

**Experiment.** Fix an honest sender and a plaintext. After seeing the public keys and making any initial requests, the adversary chooses two nonempty recipient sets `A` and `B`, a valid padded recipient count for each and a common transmitted length `P` (§C.2). Let `I = A ∩ B`. The sample is an encryption to either `A` or `B`.

At a common padded recipient count, equal set sizes isolate the privacy of recipient identities. Allowing different set sizes also tests whether the message hides the number of recipients.

- **Outsider.** Every receiver in either set is protected. The adversary belongs to neither set. The padded recipient counts may differ.
- **Co-recipients.** Both alternatives use the same `s` because opening the manifest reveals it. The adversary controls one or more recipients in `I`. They may choose their own keys, pool their secrets and see the plaintext, sender, `s`, their own entry positions and `Z, k, a`. Every receiver whose membership differs is protected.

**Different padded recipient counts (outsiders only).** Apply §C.4 separately to each side through step 3, using the same shorter cutoff for both (§C.2). Every real entry on that side belongs to a protected receiver. Withhold any extra insider disclosures. The receiver simulation and replacements thus give the same `P` uniform bytes and simulated responses on both sides.

Sum the two §C.4 costs, including the comparisons for `Bad`. This argument does not require the boundaries of `R`, `C` and padding to coincide.

**Same padded recipient count.** Sections D.1–D.3 cover both adversaries when `s` is the same on both sides. The argument must work even for co-recipients who know the message keys.

### D.1 Key separation and receiver simulation

**Common key hybrid.** Apply §C.4's key separation argument at key generation, before the adversary chooses `A` and `B`. Include the fixed sender and every honestly generated identity eligible to be a protected receiver, even those eventually in neither set. Their seeds remain secret in this comparison.

Replace the §4.1 outputs once per distinct identity and keep the resulting keys fixed throughout. Use the same hybrid on both sides and leave adversary-generated keys unchanged.

**Signing oracle.** We take strong unforgeability under chosen-message attack (SUF-CMA) for hedged ML-DSA-87 against the §2.2 adversary as a primitive assumption [FIPS204, §§1 and 3.1]. The reduction generates the sender's ML-KEM key pair independently of the supplied ML-DSA verification key. It obtains signcryption and detached signatures from the same hedged signing oracle under `Label("signcryption")` (§5.4) and `DETACHED ‖ pkh(pk)` (§6.3), respectively.

**Receiver simulation.** For each alternative, change the receiver to reject every request carrying the sample's `cm`. Process other commitments normally. Use §C.4's handling of pending streams, commitment prediction and rejection at frame end. Here co-recipients know `a` and can seal manifests themselves, so the justification for rejection must come from the sender's signature.

**Original signature.** By message binding (§B.1), the sample's `cm` fixes `Z` and the sender identity. The original signature fixes the digest, recipient region, `P`, `L`, `s` and root object. With the same keys, nonce and associated data, sealing the same metadata and signature reproduces the original manifest. The entire signed opening then matches, so §C.2 excludes the request.

**New signature.** Outside the commitment repetition and binding events bounded in §C.4, any other successful verification with that commitment requires a new valid signature. This uses strong unforgeability under the honest sender's key, including for a second signature on the same digest. Detached signatures use a separate context.

### D.2 Removing one recipient

Keep the key hybrid and simulated receiver from §D.1. Consider the eligible receivers in key generation order. On each side, replace a receiver's real entry with a dummy entry of independent uniform bytes only if that receiver belongs to the chosen set on that side but not to `I`. This removes the recipient without changing `s`.

For each index, compare the experiments immediately before and after its entry replacement. They coincide whenever the chosen sets skip that index. The reduction embeds the target key at generation and handles requests from the start as in §C.4. Once the sets are known, it returns zero if the index is skipped and otherwise continues the comparison. This bounds the difference without conditioning on the adversary's choice.

**Replacing the entry.** Apply step 1 of §C.4, including its handling of requests with other commitments and the return to ordinary decapsulation. This uses the SPR-CCA argument with `S_compr`, the HKDF argument for recipient keys and the same AES assumption. The wrap replacement must hold even when the co-recipients know `Z`.

Include the SPR-CCA reduction losses and `5δ` encoding term (§§B.2–B.4), both HKDF losses, the wrap verification costs and both implicit rejection comparisons (§C.4).

Compute the signature and sealed manifest from the resulting `R` in each comparison. Keep `s`, `L` and `P` fixed throughout, even if the sender's usual policy would choose a smaller padded recipient count for fewer recipients. The body and deterministic padding remain unchanged under the same `k` (§§5.1–5.3).

**Distribution of positions.** With `r` recipients before removal, each placement of the remaining `r−1` recipients has exactly `s−r+1` extensions to the original set, one for each position the removed recipient could have occupied. The remaining placement is therefore uniform. Conditioning on the colluding recipients' positions leaves the others uniformly assigned among the remaining entries.

### D.3 Reduction to the intersection

Replace the real entries for recipients in `A ∖ I` on one side and `B ∖ I` on the other with dummy entries. Within the common key hybrid of §D.1, both sides now have exactly the same joint distribution of public keys, frames and simulated receiver responses.

For nonempty `I`, the frame has the distribution of a fresh encryption to `I` under those keys at the original `s` and `P`. If `I` is empty, the recipient region consists entirely of independent uniform bytes. This intermediate distribution need not be a valid encryption under §6.1.

**Cost.** On each side, count key separation once per distinct identity in §D.1 and the receiver change once. For any chosen sets, exactly `|A △ B|` real entries become dummy entries across both sides.

For adaptive selection, sum the single-recipient bounds over all eligible indices on each side. With `N` eligible receivers and a common per-index bound `ε`, this costs at most `2N·ε` across both sides. This covers both targets for a common `s`. In the outsider case, the adversary controls no recipient in `I`.

## Appendix E. Sender anonymity

**Experiment.** Fix the plaintext. After seeing the public keys and making any initial requests (§C.1), the adversary chooses two honestly generated sender identities, a nonempty set of protected receivers, a valid padded recipient count `s` and a transmitted length `P` that fits this layout.

The adversary receives both signing keys. Either or both senders may be recipients. Their seeds and decapsulation keys remain secret. Both alternatives use the chosen receivers, `s` and `P`. Only the sender differs.

**Argument sketch.** The choice of sender affects the frame through the public key hash in §5.2 and the signature in §5.4. Compare each candidate to the same experiment by applying §C.4 through step 2. The common plaintext, `s` and `P` give both candidates the same layout and exclusion cutoff (§C.2).

**Key separation.** No seeds are disclosed here. As in §D.1, separate the keys of every eligible honest receiver at generation, before the adversary chooses the senders or receivers. Keep these keys fixed in both comparisons. The reduction knows the signing keys of all eligible receivers and generates the other honest identities normally, so it can disclose both chosen signing keys even when both senders are recipients.

**Receiver simulation.** Use §C.4's receiver simulation for each candidate. Reject requests carrying the sample's `cm` at frame end and preserve the handling of pending streams and other commitments. Message binding fixes the selected sender identity even if a request lists both senders.

With the original manifest, a verifying request reproduces the excluded signed opening (§B.1). For a different manifest, carry the private test for `Bad` through the entry and message key replacements as in §C.4. This argument requires no signature unforgeability.

**Recipient entries.** Apply step 1 in generation order as in §D.2. For each index, return zero in the reduction if the adversary omits that receiver. Otherwise replace its entry. Sum the bounds over all eligible receivers for both the adversary's guess and the private test for `Bad`. The common key hybrid lets us count key separation just once per eligible identity on each side.

**Message keys and manifest.** After step 1 hides every copy of `Z`, apply step 2 with `Label("message") ‖ pkh(pk_S)` as the public HKDF `info`. The replacement values for `cm ‖ k ‖ a` are uniform and independent of the selected sender. Bound `Bad` under the independent manifest key before replacing the sealed manifest by uniform bytes. This last replacement hides the signature even given both signing keys.

**Common distribution.** The two candidates now use identically distributed independent keys `k`. The body and padding are deterministic given `k`, the common plaintext and the common layout (§5.3). Thus the frame, disclosed keys and simulated receiver responses have the same joint distribution for both candidates.

Sum the key separation, receiver simulation and sample replacement costs through step 2 on each side, including the costs of tracking `Bad` as in §C.4. Step 3 and its CTR switching term are unnecessary here.

## Appendix F. Ciphertext pseudorandomness

**Experiment.** After seeing the public keys and making any initial requests (§C.1), the adversary chooses an honest sender, a nonempty set of protected receivers, a plaintext and valid `s` and `P`.

Compare a fresh encryption with `P` independent uniform bytes. The comparison covers the entire frame, including the encrypted padded recipient count, dummy entries and deterministic padding. For either sample, apply the receiver restriction in §C.2 using the layout of the candidate encryption.

**Argument sketch.** Apply §C.4 to the candidate encryption through all three steps. Step 3 replaces the padding stream even when there is no tree. A uniform suffix need not pass a padding check because the simulated receiver rejects the sample commitment before any release.

**Adaptive choice of keys.** Use §C.4's adaptive receiver selection argument for both the adversary's guess and the private test for `Bad`. At each eligible index the reduction knows every honest sender's signing key, so it can sign for the chosen sender even when that sender is the target receiver. Count the receiver change and sample replacement costs for this one encryption, including the losses in §§B.2–B.4.

**Restoring the receiver.** The sample is now uniform, but the simulator still rejects every request carrying its first 64 bytes `cm*`. Restore §6.2 subject to §C.2. Excluded requests still yield opaque rejection at frame end.

For any other request carrying `cm*`, the first observable difference requires recipient search to find a pair `(Z′, pk′)` whose §5.2 derivation starts with `cm*`. Otherwise §6.2 reports the same rejection at frame end. Preserve pending streams as in §C.4.

At most `Q` requests have supplied a complete commitment before the sample (§C.1). Since `cm*` is uniform and independent of those commitments, the probability that any equals it is at most `Q·2^-512`.

**Testing for a match.** Use §C.4's HKDF comparison for the message keys. The HKDF distinguisher receives a real or random `cm* ‖ k* ‖ a*` for the chosen sender without learning `Z`. It uses only `cm*` in the sample and fills the remaining `P − 64` bytes independently at random.

Run the simulated receiver and privately perform recipient search on every request carrying `cm*`, without waiting to classify it under §C.2. Counting matches even on excluded requests only increases the bound. At the first match, compare the derived `k′ ‖ a′` with the withheld `k* ‖ a*`. Return one if they differ and zero if they agree or no match occurs.

- **Real derivation.** A separate binding reduction samples a uniform 32-byte `Z` itself and derives `cm* ‖ k* ‖ a*` for the chosen sender under §5.2. It runs the same test with exactly the real branch's distribution. If the test returns one, it outputs `(Z, pk_S)` and the first match `(Z′, pk′)`. Both yield `cm*`, and the different suffixes imply distinct input pairs. Message binding (§B.1) therefore bounds the probability of returning one, even for adversarial choices of acceptable sender keys.
- **Random derivation.** The sample has exactly the uniform distribution above. The first match is independent of the withheld 64 bytes, so given a match the suffixes agree with probability `2^-512`.

**Cost.** The HKDF distinguishing advantage bounds the change in the probability of returning one between these branches. Thus restoring the receiver adds at most the message derivation distinguishing advantage, the binding failure probability and `(Q + 1)·2^-512` for prior commitments and accidental suffix equality. The resulting experiment uses the ordinary receiver with exactly the same exclusion cutoff as the encryption experiment.

## Appendix G. Authenticity, binding and consistency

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

**Signature.** Use the hedged ML-DSA-87 signing oracle and strong unforgeability assumption of §D.1. For every encryption by `S`, including those before sender selection, record the digest, signature, frame, `Z`, recipient placement and encapsulated shared secrets.

At complete acceptance under the target sender, the receiver has verified `(d, σ)` in the signcryption context. If the pair is absent from the sender's records, the reduction has a strong forgery, including when only the signature is new. Detached signatures use a distinct context. If the pair is present, use a single matching record for all remaining checks.

**Signed opening.** By §B.1, the digest binds `cm`, `P`, `L`, `s`, the recipient region and the root. The commitment binds the recovered `Z` and sender identity, fixing `k` and `a`. Under the same key, nonce and associated data, the only GCM ciphertext and tag that open to the recorded metadata and signature are those produced by sealing them [SP800-38D, Algorithms 4–5]. This fixes the signed opening even for an insider who knows `a`.

**Encrypted tree.** The padded recipient count fixes the body offset and `L` fixes the populated subtree, including every absent right child. Starting at the root, equal expected hashes force equal ciphertext bytes at each verified object except for a SHA-512 collision. Equal internal nodes decrypt at identical node stream positions under the same keys and supply the same child hashes. Complete acceptance checks every populated node and leaf, even when leaf decryption is skipped (§6.2.1).

**Padding.** The signed metadata fixes `p = P − h − B`. The commitment fixes `k`, so `k` and `p` determine exactly one padding string (§5.3). Complete acceptance compares every suffix byte with that string and checks the frame boundary, so the accepted suffix equals the recorded one even if the insider knows `k`. This also covers an empty tree and a zero-length suffix.

**Selected receiver.** The receiver has checked that the selected index lies in the recipient region (`i < s`, §6.2). For a real entry, both the sender's recorded inputs and the receiver's inputs to the recipient derivation yield the same `rcm_i`. By §B.1 this commitment binds the shared secret and the complete recipient identity, even when identities share a key component. The selected receiver was therefore an intended recipient.

**Dummy entries.** A dummy entry has no intended recipient. To bound the probability that a receiver matches its random commitment field, adapt the test in Appendix F to the recipient derivation (§5.2).

1. Number the dummy entries across the sender's encryptions in order of production and fix one index.
2. For a fixed honest public key, obtain a real or random `rcm ‖ w` under a hidden uniform shared secret. Use `rcm` as the entry's 64-byte commitment field. Sample the rest of the entry independently and sign the resulting frame normally.
3. At the first match on that entry, return one if the derived wrapping key differs from the withheld `w`. Return zero otherwise, including if the index is never reached or no match occurs.

Compare the two branches as in Appendix F.

- **Real derivation.** A separate reduction samples the shared secret itself. Different wrapping keys exhibit distinct input pairs with the same recipient commitment (§B.1).
- **Random derivation.** The dummy entry has its ordinary distribution. The first match is independent of `w`, so the keys agree given a match with probability `2^-256`.

Sum the recipient derivation distinguishing advantage, commitment binding term and `2^-256` over all possible dummy entry indices across the sender's encryptions. Outside these events and the failures above, acceptance reproduces an earlier frame for the selected receiver.

**Selection loss.** Let `ε_S` bound the probability of a violation in the reduction for `S`, including key separation, strong unforgeability, binding, collisions and dummy entries. Summing over the disjoint choices of sender bounds insider success by `Σ_S ε_S`. With `N` eligible senders and a common bound `ε`, this is at most `N·ε`.

#### Outsider authenticity

An insider can run an outsider, select the same sender when the outsider does and withhold the extra seeds and `dk_S`. The public keys, available operations and acceptance condition are unchanged. The insider bound already accounts for adaptive sender selection and applies directly to the outsider.

### G.2 Incremental authenticity

**Success condition.** Apply both authenticity targets at every release. All metadata and plaintext authenticated so far in one operation must agree with a single earlier encryption by the claimed sender to the selected receiver. Match the signed opening (§C.2), identities, entry position, `P`, `L`, `s` and every released byte at its claimed plaintext offset. This includes metadata released before the first plaintext byte and successful empty ranges.

A later rejection or an early stop leaves those obligations intact. A range read makes no claim about unread subtrees or the padding bytes. Only complete acceptance requires the entire frame to match.

**Argument sketch.** Run the insider reduction of §G.1 and check each release as it occurs, starting with the initial requests. Keep the same record across sender selection for any operation already in progress.

By the first release, §6.2 has verified the signature over the reconstructed digest. If the sender's records at that instant contain no matching `(d, σ)`, the reduction has a strong forgery. Otherwise fix one matching record for the rest of this operation, even as other requests add records.

**Opening and metadata.** The signed opening and selected receiver arguments in §G.1 need only the bytes already checked. Outside the binding, collision and dummy entry events, the opening matches the record exactly and the sender assigned the selected entry to the selected receiver. This fixes both identities, the entry position, `P`, `L`, `s`, the root and `k`.

This covers a release of metadata alone. An empty range also checks the frame length and the requested offset against the authenticated lengths (§6.2.2).

**Plaintext.** Follow the path from the signed root to each leaf used for a release. At the first object differing from the record, the expected hash still agrees with the record, so successful verification gives a SHA-512 collision. Otherwise each verified internal node uses the recorded node index and key. It supplies the same child hashes, and `L` determines which children are present. This applies equally to the sequential stack and to range paths, including cached hashes and reverified reads.

The receiver verifies the entire leaf and decrypts from that same buffer. The leaf index and position within that leaf fix the key, keystream position and plaintext offset of every released byte (§§5.3, 6.2.2). Thus each release extends agreement with the same record, regardless of how the remaining input is chosen or whether it arrives.

The reduction can stop at the first inconsistent release. The sender selection loss and outsider argument carry over from §G.1.

### G.3 Binding and consistency

**Definitions.** These targets allow a malicious sender and adversarially chosen well-formed keys, including keys with shared components.

- **Recipient binding.** Given the same entry bytes and `cm`, it should be infeasible to exhibit two distinct receiver identities that both pass the recipient commitment and unwrap checks (§6.2).
- **Message binding.** It should be infeasible to exhibit two different pairs `(Z, pk_S)` that yield the same `cm` (§5.2).
- **Multi-recipient consistency.** Any two complete acceptances of the same frame under §6.2 or §6.2.1 should agree on the sender identity, `Z` and underlying plaintext, even with different receiver and acceptable sender lists. For authentication alone, compare the plaintext that decryption would yield. The receiver can still skip leaf decryption. The selected receivers may differ. Other receivers may reject.

#### Argument sketches

Both commitments use the full first block of HKDF-Expand (§5.2). Under SHA-512 collision resistance against the §2.2 adversary, §B.1 binds each commitment to its 32-byte input secret and the complete public key for that derivation. This applies even when the sender chooses the inputs.

**Recipient binding.** Two successful openings of the same entry must reproduce its `rcm_i`. By §B.1 the two decapsulation results must agree, as must both components of the receiver identity `ek ‖ vk`. The wrapping key `w_i` is then fixed. With the same `cm ‖ rcm_i`, nonce and wrapped bytes, both successful unwraps return the same `Z`.

**Message binding.** Two distinct pairs `(Z, pk_S)` giving the same `cm` would yield a SHA-512 collision in `pkh`, HKDF-Extract or the first expand block (§B.1). Thus a successful commitment check fixes both the sender identity and `Z`, and hence the remaining outputs `k` and `a`.

**Multi-recipient consistency.** Two receivers may select different entries, but both must reproduce the same frame's `cm`. Message binding therefore gives them the same sender identity, `Z`, `k` and `a`. Opening the same manifest under `a` with the same nonce and associated data gives identical `P`, `L` and `s`. These fix the body offset, populated tree, leaf boundaries and padding length (§§5.1–5.3).

Both receivers use the same node and leaf keys at the same stream positions on identical ciphertext bytes. The concatenated decrypted leaves give exactly the same `L` plaintext bytes, including when `L = 0`. Both check the same deterministic suffix separately. The same plaintext is determined for a receiver that skips leaf decryption (§6.2.1). The argument requires neither an honest sender nor signature unforgeability.
