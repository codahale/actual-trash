# Actual Trash — Protocol Design

**Draft for review.** This document specifies the proposed encrypted message format. The implementation and encrypted message fixtures still use the format with a version byte, a recipient count and a trailing signature. Keys, stored keys and detached signatures are unchanged. Sections marked **TK** await security analysis.

The key words "MUST" and "MUST NOT" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## 1. Goals

Actual Trash is a public-key protocol for encrypting and signing files. The command and protocol identifier are both `actual-trash`.

- **Fixed suites.** Each version fixes the algorithms and encodings. Protocol labels separate versions (§8).
- **Post-quantum only.** The public-key algorithms are exclusively post-quantum. CNSA 2.0 [CNSA2] guides the choice of algorithms but is not a compliance requirement.
- **Standard primitives** wherever one exists.
- **Signcryption.** Encrypt once for all recipients. Every encrypted message carries the sender's signature.
- **Metadata privacy.** Target ciphertexts indistinguishable from random bytes of the same length to outside observers (§2). Let applications select the transmitted length. Hide other recipients' identities and their count from each recipient.
- **Incremental authentication.** Authenticate and decrypt a pipe in one forward pass. Support authenticated range reads on seekable input.
- **Bounded memory.** Process the body in 1 MiB segments. Encryption may require temporary storage.

### 1.1 Operations

1. **Encrypt** to one or more recipients. Decrypt the whole message, authenticate it without releasing plaintext, or read an authenticated range.
2. **Detached signature** over a file.

### 1.2 Non-goals

- Forward secrecy. Compromising a recipient's secret key exposes every message ever sent to that key.
- Deniability. A recipient can share the sender's signature with others.
- Hiding the total transmitted length, transport framing, timing, endpoints or repeated transmission of identical bytes.
- Single-pass encryption from an unknown-length input to a pipe without staging.
- Resilience to a broken random bit generator (RBG).
- Replay protection and signed timestamps.
- Key fingerprints, key distribution, trust models, revocation and expiry.
- Interoperability with OpenPGP or between protocol versions.
- A text encoding (armor) for messages.

## 2. Threat model and security targets

This section describes the people who may handle an encrypted message, what they can do and observe, and the intended protections. Security arguments for these targets remain open (§5.5 and Appendices B–F).

### 2.1 Actors and keys

An **honest sender** has an honestly generated key (§4.1) and keeps its seed and signing key secret. A **protected receiver** has an honestly generated key and keeps its seed and decapsulation key secret. A sender may also be a receiver.

An **outside observer** sees transmitted bytes, their total length, and public keys, but does not see a receiver's private results for the message under consideration. A **co-recipient** can decrypt a message addressed to its own key and share everything it learns with other recipients. A **malicious sender** can choose its own keys and construct arbitrary messages.

An identity is the complete `pk = ek ‖ vk`, excluding the self-signature (§4.2). Anyone can publish a well-formed public key, including one that shares `ek` or `vk` with another identity. Registration requires no proof of possession of the corresponding secret keys. A different self-signature on the same `pk` does not create a new identity.

A signing key, decapsulation key and seed can be disclosed separately. Disclosure of a seed reveals both keys. Disclosure of a signing key alone leaves the decapsulation key secret, including when the sender is also a recipient. A disclosed key component affects every identity that uses it.

### 2.2 Adversary behavior and observations

An adversary may perform quantum computation and interact with applications through classical inputs and outputs. It can choose requests and inputs adaptively based on earlier observations, including partial results from an ongoing operation. It knows the protocol and public keys. It can generate its own keys, seek messages or detached signatures on inputs it chooses where an honest sender offers those operations, and influence the transmitted length when the application allows it.

The adversary can copy, delay, replace, truncate and replay messages. It can control transport framing and supply arbitrary bytes to a receiver. The application or its caller selects the ordered receiver and acceptable sender lists and requests decryption, authentication or a range read (§6.2). The adversary can select these inputs only when it controls the invocation. Applications determine who can make those calls and who can observe their outputs. Any plaintext, identities, lengths, partial results or completion status exposed to an adversary become information available to it.

### 2.3 Privacy targets

These targets concern information available from a message's transmitted bytes at a given total length `P`. An application's choice of `P` may disclose more (§2.5).

- **Ciphertext pseudorandomness.** To an outside observer, an honest sender's message to protected receivers should be indistinguishable from `P` independent uniform bytes.
- **Insider confidentiality.** For a message addressed exclusively to protected receivers, an adversary who knows the sender's signing key should learn nothing about the plaintext or its length from the ciphertext beyond what `P` implies.
- **Sender anonymity.** An outside observer should be unable to tell which of two senders encrypted the same plaintext to the same protected receivers, even with both signing keys. Both senders' seeds and decapsulation keys remain secret. Either sender may also be a recipient.
- **Recipient anonymity.** For a given honest sender and plaintext, an outside observer should learn neither the identities nor the number of protected receivers beyond what the known plaintext and `P` imply. In particular, `L` and `P` together determine the available slot count `s` (§5.1).
- **Privacy against co-recipients.** Colluding recipients of an honest sender's message should learn neither the identities nor the number of other protected receivers beyond what the plaintext, `P` and their own membership imply. This applies even when the colluding recipients choose their own keys and know `Z, k, a`.

### 2.4 Authenticity, binding and consistency targets

- **Insider strong unforgeability.** Even colluding recipients who know `Z` should be unable to make a receiver accept a complete message from an honest sender unless that sender produced those exact bytes for a recipient set including that receiver. Exact replays are allowed.
- **Incremental authenticity.** For each receiver operation, all authenticated metadata and plaintext released under an honest sender's identity should agree with a single message that sender produced for the selected receiver. This covers the selected identities, slot position, authenticated lengths and every byte of a prefix or range at its claimed offset. It applies even if verification fails before any plaintext is released or after a partial release, and to successful empty ranges.
- **Key binding.** For a given `cm`, a slot should open for at most one receiver identity. The commitment `cm` should bind a unique pair `(Z, pk_S)` (§§5.2, 6.2), even for adversarially chosen keys.
- **Multi-recipient consistency.** Even with a malicious sender, all receivers that accept the same complete frame should agree on the sender identity, `Z` and plaintext. Other receivers may reject.

### 2.5 Known limitations

- **Receiver exposure.** Anyone who observes a receiver's plaintext or metadata output learns that information. Even an opaque response to a replayed message can confirm membership or the sender's identity. Applications control access to receiver operations and their results.
- **Length.** The total length bounds the possible plaintext lengths and recipient counts. A padding policy can reveal more, including a recognizable pattern of lengths. Recipients learn the plaintext length and available slot count. A sender can fill slots with unusable data.
- **Partial results.** A valid prefix can be followed by an error. A range read does not establish completeness. Applications requiring all-or-nothing output must wait for complete verification.
- **Timing.** Discovery and rejection timing can reveal membership, slot position or acceptable senders. A slot can open before the manifest and tree are authenticated.
- **Availability and local failures.** Resource use and local I/O failures are outside these cryptographic targets.
- **Replay and reflection.** An authentic message remains valid on replay, including when sent back to a sender who was also a recipient. A receiver's response can reveal membership or the sender's identity.
- **Detached signatures.** The signature covers file contents alone. It provides no binding to a name, version or time and no rollback protection.
- **Signing keys.** The checks in §4.2 do not establish honest key generation. A degenerate verification key or a disclosed signing secret can make attribution meaningless. Without timestamps, signatures made before and after a compromise are indistinguishable.

## 3. Primitives

| Role | Algorithm | Standard |
|---|---|---|
| KEM | ML-KEM-1024 | [FIPS203] |
| KEM ciphertext encoding | Kemeleon, default encoding | [Kemeleon] |
| Signatures (message and detached) | ML-DSA-87, pure, default hedged mode | [FIPS204] |
| Public key self-signature | ML-DSA-87, pure, deterministic mode | [FIPS204] |
| AEAD (recipient slots, manifest, secret key at rest) | AES-256-GCM, 96-bit nonce, 128-bit tag | [SP800-38D] |
| Stream cipher (tree and leaves) | AES-256-CTR with HKDF-SHA-512 rekeying every 1 MiB | [FIPS197], [SP800-38A], [RFC5869] |
| Hash | SHA-512 | [FIPS180-4] |
| KDF | HKDF-SHA-512 | [RFC5869] |
| Passphrase KDF | Argon2id, version 0x13 | [RFC9106] |
| Passphrase normalization | Unicode 18.0.0 Normalization Form C (NFC) | [UAX15] |
| Text encoding of keys | URL-safe base64, unpadded | [RFC4648] §5 |
| Randomness | The operating system's RBG | [SP800-90A] |

Message and detached signatures cover an application-level digest. The self-signature covers `pk` directly. Verification MUST follow final FIPS 204, including rejection of non-canonical hints.

The fixed GCM nonce and initial CTR counter require a fresh key for each GCM encryption and each CTR segment (§7).

### 3.1 Constants, labels and conventions

```
NAME          = "actual-trash"
MAX_BLOCKS    = 1024
MAX_LENGTH    = 2^48             ; plaintext bytes
MAX_MESSAGE   = 2^49             ; transmitted bytes, proposed limit
MAX_HEADER    = 2^21             ; 2 MiB including the prefix
PREFIX        = 4723
SLOT          = 2032
S             = 2^20             ; segment size, 1 MiB
D             = 128              ; internal node size
ARGON2        = Argon2id v0x13, 16-byte salt, 32-byte tag, no secret,
                empty associated data, costs m, t and p from §4.3

Label(purpose) = NAME ‖ "-v2 " ‖ purpose
DETACHED       = NAME ‖ "-v1 detached-sig"
K(purpose)     = NAME ‖ " " ‖ purpose
pkh(pk)        = SHA-512(pk)     ; pk = ek ‖ vk
```

Quoted strings are ASCII. The proposed message labels, Kemeleon byte order (§5.2), maximum transmitted length and segment boundary rule (§5.1) are choices for review. The transmitted limit accommodates rounding a maximum-length plaintext with its header and tree up to a power of two.

- `|x|` is the length of `x` in bytes. Indexes and offsets start at zero. `x[a..b]` excludes byte `b`.
- `u8`, `u16`, `u32`, `u64`, `u96` and `u128` are big-endian unsigned integers.
- `‖` denotes concatenation. Splitting a byte string uses the specified field widths.
- Length calculations use exact integers. Implementations MUST check bounds and prevent overflow and underflow before using lengths for allocation, indexing or I/O.
- `HKDF` denotes HKDF-SHA-512 [RFC5869] with an empty salt in all calls.

**Detached digest.** Divide the file into consecutive nonempty segments of `S` bytes. Only the last may be shorter. Hash the segments independently and combine their digests in order.

```
h_j          = SHA-512(0x00 ‖ X_j)
Digest(file) = SHA-512(0x01 ‖ h_0 ‖ … ‖ h_{n−1})
```

An empty file has no segments and digest `SHA-512(0x01)`. The domain bytes and segment digests are not transmitted. Encrypted messages use the tree in §5.3.

**AES-256-GCM.**
- `AES-256-GCM.Seal(key, nonce, ad, plaintext)` returns `C ‖ tag`, the concatenation of SP 800-38D Algorithm 4's outputs, with a 16-byte tag.
- `AES-256-GCM.Open(key, nonce, ad, C ‖ tag)` returns the plaintext, or fails. It compares tags in constant time.
- The nonce `u96(0)` is twelve zero bytes.

**AES-256-CTR.** For segment key `k_j`, keystream byte `t` within the segment is byte `t mod 16` of `AES(k_j, u128(⌊t/16⌋))`. The counter spans the full 128-bit block and starts at zero in each segment.

**ML-DSA.** `ML-DSA-87.Sign(sk, M, ctx)` and `ML-DSA-87.Verify(vk, M, σ, ctx)` are FIPS 204 Algorithms 2 and 3. `ML-DSA-87.SignDeterministic` uses the deterministic variant of Algorithm 2 with `rnd` set to 32 zero bytes.

### 3.2 Sizes

| Item | Bytes |
|---|---|
| ML-KEM-1024 encapsulation key / ciphertext / shared secret | 1568 / 1568 / 32 |
| ML-DSA-87 public key / signature | 2592 / 4627 |
| Public key identity `pk = ek ‖ vk` | 4160 |
| Signed public key `pk ‖ σ_pk` | 8787 (11716 base64 characters) |
| Encrypted secret key | 76 (102 base64 characters) |
| Master secret `Z` | 32 |
| Message commitment `cm` / recipient commitment `rcm_i` / digest `d` | 64 each |
| Kemeleon-encoded ciphertext | 1920 |
| Recipient slot | 2032 (1920 + 64 + 32 + 16) |
| Sealed manifest | 4659 (8 + 8 + 4627 + 16) |
| Fixed prefix | 4723 (64 + 4659) |
| Header including the prefix | 6755 through 2097152 |
| Internal node | 128 (64 + 64) |
| Smallest message (one recipient, empty body, no padding) | 6755 |
| Largest message including padding | 2^49 |
| Detached signature | 4627 |

## 4. Keys

Protocol versions that use the same algorithm pair share keys and self-signatures. Changing either algorithm requires a new key format. Message and detached signature labels are defined independently (§8).

### 4.1 Key generation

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

### 4.2 Public key self-signature, encoding and validation

When exporting a public key from a seed, implementations MUST sign the identity bytes directly using the deterministic variant of ML-DSA-87 and the keys derived in §4.1.

```
pk        = ek ‖ vk
σ_pk      = ML-DSA-87.SignDeterministic(sk, pk, ctx=K("self-sig"))
signed_pk = pk ‖ σ_pk
```

The same seed always produces the same `signed_pk`. For an honestly generated, uncompromised signing key, the self-signature records the signing key holder's endorsement of `ek ‖ vk`. It does not establish possession of `dk` or derivation of both key pairs from a common seed.

The public key encoding is the canonical unpadded URL-safe base64 encoding of `signed_pk` [RFC4648, §5], exactly 11716 characters. The only permitted file or stdin framing is the encoded key followed by an optional single LF. All other whitespace, including CRLF, is invalid.

A public key is **well-formed** if it decodes under these rules into `ek ‖ vk ‖ σ_pk` with the lengths in §3.2, `ek` passes the FIPS 203 §7.2 encapsulation-key check and the self-signature verifies.

```
ML-DSA-87.Verify(vk, ek ‖ vk, σ_pk, ctx=K("self-sig"))
```

Verification cannot distinguish deterministic and hedged signatures [RFC9881, §9]. When re-encoding an imported public key, implementations MUST preserve the supplied `σ_pk`. Every public key supplied to a procedure in §6 MUST be well-formed. An operation MUST reject the entire list if any key is invalid, even if another entry has the same identity.

Public keys are equal when their `pk` values are byte-for-byte equal. Equality, duplicate detection and `pkh` exclude `σ_pk`. Decrypt and Verify may return a complete signed public key object. Only `ek ‖ vk` determines the identity it represents.

### 4.3 Secret key at rest

At-rest format 1 protects the seed locally and is versioned independently of the protocol.

| Argon2id parameter | Minimum | Default | Maximum |
|---|---:|---:|---:|
| Memory in KiB (`m`) | 8192 | 65536 | 2097152 |
| Iterations (`t`) | 1 | 3 | 16 |
| Lanes (`p`) | 1 | 4 | 16 |

The defaults follow the second recommended option in [RFC9106, §4]. Encryption stores the selected costs. Decryption reads the costs from the header. Both operations MUST reject values outside the inclusive bounds above before allocating Argon2id memory or starting key derivation. Use the requested `m` as the Argon2id input, including when the algorithm rounds the number of memory blocks down [RFC9106, §3.1].

```
salt   ← RBG(16)
header = u32(m) ‖ u32(t) ‖ u32(p) ‖ salt
kw     = Argon2id(password=UTF-8(NFC(passphrase)), salt, m, t, p, ARGON2)
encrypted_secret_key = header ‖ AES-256-GCM.Seal(kw, nonce=u96(0), ad=header, seed)
```

**Passphrase.** For file or stdin input, the passphrase consists of the bytes before the first LF or the entire input if there is no LF. One trailing CR, if present, is excluded. The result MUST be valid UTF-8 without an initial byte-order mark (EF BB BF).

Both encryption and decryption MUST normalize the passphrase to NFC using Unicode 18.0.0 [UAX15] and use its UTF-8 encoding as the Argon2id password. They MUST reject the normalized UTF-8 encoding if it is empty or exceeds `2^32 − 1` bytes [RFC9106, §3.1]. Code points unassigned in Unicode 18.0.0 retain their unassigned normalization properties. No other mapping, trimming or case folding applies.

**Stored key.** Each encryption uses a fresh salt. The 28-byte header is public and authenticated as GCM associated data. The encrypted seed occupies 32 bytes followed by a 16-byte tag. GCM authentication failure rejects the key. The encoding is exactly 102 characters of unpadded URL-safe base64 under the canonical encoding and file framing rules of §4.2. Unused bits in the final character MUST be zero. Format 1 has no version marker. A later format MUST differ in encoded length or start with a character outside the URL-safe base64 alphabet.

## 5. Encrypted message format

A message occupies one file or externally delimited byte sequence. The prefix and recipient region form the header. The body interleaves encrypted tree nodes and encrypted leaves in a single stream.

```
msg = cm ‖ manifest ‖ R ‖ C

offset     length     field
     0         64     message commitment cm
    64       4643     encrypted lengths and signature
  4707         16     manifest GCM tag
  4723     h−4723     recipient region R, including filler
     h        P−h     encrypted body C, including tree and padding
     P                end of message
```

The manifest carries only the total message length `P`, plaintext length `L` and signature. The version is implicit (§8). There is no recipient count, body offset, padding length, serialized root or trailer. A receiver locates the manifest before discovery and learns the layout after opening it.

### 5.1 Lengths and padding

**Minimum length.** For `r` distinct recipients and `L` plaintext bytes, require `1 ≤ r ≤ MAX_BLOCKS` and `0 ≤ L ≤ MAX_LENGTH`. A tree with `m ≥ 1` leaves has `m−1` internal nodes, so `m` full segments hold `m·S − (m−1)·D` plaintext bytes. Compute the minimum serialized body length `B` and minimum message length `M`.

```
if L = 0:
    B = 0
else:
    m = 1 + ceil(max(0, L − S) / (S − D))
    B = L + (m − 1)·D

H = PREFIX + r·SLOT
M = H + B
```

**Application policy.** The sender chooses any integer `P` with `M ≤ P ≤ MAX_MESSAGE`. The receiver MUST NOT require a particular rounding policy. The recommended library and CLI default is Padmé [PURBs, §4.4] applied once to `M`. An application can instead choose `M` itself, a power of two or a fixed capacity.

```
e = floor(log2 M)
b = floor(log2 e) + 1
q = 2^(e − b)
Padmé(M) = ceil(M / q)·q
```

For example, an empty message for one recipient has `M = 6755`. Padmé selects `P = 6912`. All 157 extra bytes go in the recipient region.

**Wire layout.** Both parties derive the same layout from `P` and `L`. Require `L ≤ MAX_LENGTH`, compute `B` as above and require `PREFIX + SLOT + B ≤ P ≤ MAX_MESSAGE`. Allocate padding to the header first, then to the body. Let `h` be the body offset, `E` the serialized body length, `n` the number of segments and `T` the total size of their internal nodes.

```
h = min(P − B, MAX_HEADER)
E = P − h
n = ceil(E / S)
T = D·max(0, n − 1)
```

**Proposed segment boundary rule.** With arbitrary lengths, adding a partial segment can consume more bytes for an additional node than the extra space provides. If `E < L + T`, move exactly the shortfall from header filler to the body.

```
if E < L + T:
    delta = L + T − E
    h = h − delta
    E = E + delta

s = min(MAX_BLOCKS, floor((h − PREFIX) / SLOT))
body_padding = E − T − L
```

For example, `L = S` and `P = MAX_HEADER + S + 1` initially give two segments with just one byte beyond `S`. The new node takes 128 bytes. Moving 127 bytes gives `E = S + 128`, exactly enough. This adjustment only occurs at the header cap, fits within the 11661 bytes available there even with 1024 recipients, and leaves `n` unchanged.

Require `PREFIX + SLOT ≤ h ≤ MAX_HEADER`, `E = P − h`, `n = ceil(E / S)` and `E ≥ T + L`. The sender requires `r ≤ s`. The receiver checks that its matching slot is among the first `s`. It does not need to determine which other slots are occupied.

### 5.2 Message keys and recipient slots

Generate a fresh master secret and derive a 64-byte message commitment, 32-byte stream key and 32-byte manifest key.

```
Z ← RBG(32)
cm ‖ k ‖ a = HKDF(IKM=Z, info=Label("message") ‖ pkh(pk_S), L=128)
```

Choose a uniformly random assignment of the `r` recipients to distinct slots among the `s` available. Each slot begins at message offset `PREFIX + i·SLOT` for `0 ≤ i < s`. For the recipient with public key `pk_R` assigned to slot `i`, perform an independent encapsulation.

```
(ss_i, ct_i) = ML-KEM.Encaps(ek_R)
ec_i         = Kemeleon.EncodeCtxt(ct_i)
rcm_i ‖ w_i  = HKDF(IKM=ss_i, info=Label("recipient") ‖ pkh(pk_R), L=96)
wrapped_i    = AES-256-GCM.Seal(w_i, u96(0), cm ‖ rcm_i, Z)
slot_i       = ec_i ‖ rcm_i ‖ wrapped_i
```

| Slot offset | Bytes | Field |
|---:|---:|---|
| 0 | 1920 | Kemeleon encoding `ec_i` |
| 1920 | 64 | Recipient commitment `rcm_i` |
| 1984 | 32 | Encrypted `Z` |
| 2016 | 16 | GCM tag |

Fill each unused slot and all bytes from the end of slot `s−1` to offset `h` with fresh random bytes. The recipient region `R = msg[PREFIX..h]` includes this filler. No marker distinguishes a slot from filler.

**Kemeleon encoding.** Use the default ML-KEM-1024 ciphertext encoding in [Kemeleon, §§4.1, 4.3] with fresh secret encoding randomness. Public keys keep their §4 encoding. The following conventions fix the arithmetic and byte representation for this protocol.

1. Split the 1568-byte ML-KEM ciphertext into four 352-byte strings followed by one 160-byte string. Apply `ByteDecode_11` to each of the first four and `ByteDecode_5` to the last [FIPS203, Algorithm 6]. These are the compressed coefficients for `u[0], u[1], u[2], u[3], v`, in that order.
2. After decompression and `SamplePreimage`, reduce each result modulo `q = 3329` to its representative in `[0, q)` before `VectorEncode`. For example, `−1` becomes `3328`.
3. For each vector of 256 coefficients, let `x = Σ a[j]·q^j` for `0 ≤ j < 256`. Sample `m` uniformly from `0` through `floor((2^3072 − 1 − x) / q^256)`, inclusive. This upper bound replaces the one in the draft so that `x + m·q^256` always fits in 384 bytes. Serialize that integer in exactly 384 little-endian bytes. Concatenate the five encodings in the order above. An encoding error MUST fail encryption.

**Kemeleon decoding.** Accept any 1920-byte string. Read five consecutive 384-byte little-endian integers and apply `VectorDecode` to each. For each of the first four vectors apply `Compress_11` followed by `ByteEncode_11`. For the last apply `Compress_5` followed by `ByteEncode_5` [FIPS203, Algorithm 5]. Concatenate the five results in the same order to obtain the 1568 bytes supplied to `ML-KEM.Decaps`.

### 5.3 Segments and encrypted Merkle tree

**Shape.** An empty serialized body has no tree. Otherwise the tree has one leaf per segment. For a subtree with `m > 1` leaves, the right child has the largest power of two strictly less than `m` leaves and the left child has the remainder. Serialize in preorder, visiting the parent, left subtree and right subtree [Bao]. Each internal node holds its two child hashes in left-to-right order.

**Packing.** Group each leaf with all internal nodes immediately preceding it since the previous leaf or start of the body. Place each group in exactly one segment. The last segment may be short. For eight leaves, the objects before encryption are as follows. Each bracketed pair occupies 128 bytes.

```
0   [H0123 H4567] [H01 H23] [H0 H1]   leaf 0
1                                      leaf 1
2                           [H2 H3]   leaf 2
3                                      leaf 3
4                 [H45 H67] [H4 H5]   leaf 4
5                                      leaf 5
6                           [H6 H7]   leaf 6
7                                      leaf 7
```

For `0 ≤ i < n`, the byte ranges follow directly from the tree shape. `popcount` counts set bits and `ctz` counts trailing zero bits of a positive integer.

```
start(i) = h + i·S
size(i)  = min(S, E − i·S)
nodes(i) = popcount(n − 1)    if i = 0
           ctz(n − i)        otherwise
leaf_size(i) = size(i) − D·nodes(i)
```

The first `D·nodes(i)` bytes of segment `i` hold its internal nodes. The remaining bytes hold its leaf. Fill the concatenation of leaves with exactly `L` plaintext bytes followed by `body_padding` fresh random bytes. A padded empty plaintext can have a nonempty tree. Padding can span entire leaves. The transmitted length limit allows at most 2^29 segments and a tree depth of at most 29.

**Encryption.** For each segment derive a fresh key. Apply one continuous CTR keystream (§3.1) across its nodes and leaf, starting at counter zero. Reset the counter only at a segment boundary.

```
k_i = HKDF(IKM=k, info=Label("segment") ‖ u64(i), L=32)
C_i = AES-256-CTR(k_i, node_bytes_i ‖ leaf_bytes_i)
C   = C_0 ‖ … ‖ C_{n−1}
```

**Hashing.** Hash each object's exact ciphertext bytes `X` at its assigned position. The leaf hash excludes its preceding nodes. A node hash covers exactly one encrypted pair of child hashes.

```
Leaf(i, X) = SHA-512(Label("leaf") ‖ u64(i) ‖ u64(|X|) ‖ X)
Node(X)    = SHA-512(Label("node") ‖ X)
Empty      = SHA-512(Label("empty"))
```

Construct the tree bottom-up. Encrypt each leaf at its assigned offset and hash the result. For each parent, concatenate the child hashes, encrypt the pair at the parent's assigned offset and hash the result. CTR permits these writes out of order. An implementation MUST NOT encrypt placeholder bytes and later reuse the same keystream to encrypt the final bytes.

The receiver reconstructs the root from the beginning of `C`.

```
n = 0    root = Empty
n = 1    root = Leaf(0, C_0)
n > 1    root = Node(C_0[0..128])
```

### 5.4 Manifest and signed transcript

The manifest plaintext contains two 8-byte lengths and the 4627-byte signature. The lengths are the total transmitted length and the unpadded plaintext length, in that order. The recipient digest covers the original bytes in wire order, including Kemeleon encodings and every filler byte. Neither the digest nor the root occupies a separate field.

```
lengths  = u64(P) ‖ u64(L)
d        = SHA-512(Label("manifest") ‖ cm ‖ SHA-512(R) ‖ lengths ‖ root)
σ        = ML-DSA-87.Sign(sk_S, d, ctx=Label("signcryption"))
manifest = AES-256-GCM.Seal(a, u96(0), cm, lengths ‖ σ)
```

### 5.5 Security questions for analysis

**TK.** Cover the exact signed bytes, commitment and recipient binding, agreement on layout and plaintext, and insider unforgeability for complete and partial results.

- **Binding with adversarial keys.** Determine whether the HKDF-derived `cm` and `rcm_i` bind their claimed secrets and full public-key identities when an adversary chooses key material and registers well-formed keys that share components. In particular, establish the claimed unique `(Z, pk_S)` for a `cm` and at most one receiver identity per slot. Ordinary AES-GCM integrity does not provide key commitment [RFC9771, §4.3.3].
- **Concrete ciphertext pseudorandomness.** Bound the deviation of a complete message from uniform bytes at `MAX_BLOCKS` recipients and `MAX_MESSAGE` transmitted bytes, and across multiple encryptions. Account for the Kemeleon draft's `VectorEncode` distance of at most `2^-76` per 384-byte vector [Kemeleon, §4.1], five vectors per slot, and the AES-CTR, AES-GCM and key-schedule terms. Determine the resulting security margin.

## 6. Procedures

An operation MUST fail on invalid input or a read or write error. Partial output MUST NOT be reported as complete.

### 6.1 Encrypt(sender seed, recipient public keys, body, padding policy)

1. Validate the recipient list (§4.2). Require 1 to 1024 distinct identities. The sender receives a slot only if explicitly included. Determine `L` and reject oversized input. The sender MUST consume exactly the declared plaintext, rejecting short or excess input.
2. Obtain `P` from the application and compute the layout (§5.1). The padding policy is local to the sender.
3. Derive the sender keys (§4.1). Generate `Z`, derive `cm, k, a`, construct the recipient region (§5.2) and hash it in wire order.
4. Construct the encrypted body and compute its root (§5.3). Segments can be processed in parallel subject to the child hash dependencies.
5. Sign and seal the manifest (§5.4). Return `cm ‖ manifest ‖ R ‖ C`. Discard partial output and all single-use key material on failure.

With known-length input and seekable output, reserve the prefix, write the recipient region and reserve space for nodes as the leaves are written. Fill the reserved positions as their contents become available. With a pipe as output, stage the encrypted message until the prefix is ready. With unknown-length input, determine the length first, for example by staging the input. Implementations MUST protect temporary plaintext as sensitive data and discard staging data after use.

### 6.2 Decrypt(recipient seeds, acceptable sender public keys, msg)

Require a nonempty ordered list of receiver identities and a nonempty ordered list of well-formed acceptable sender keys. Derive receiver keys using §4.1. The input may be a pipe. One message occupies the entire supplied frame, ending at EOF for an unframed stream.

**Discovery.** Read `cm` and the sealed manifest. Starting at `PREFIX`, examine at most `MAX_BLOCKS` consecutive candidate slots. Only a complete `SLOT`-byte candidate can be tested. Accumulate short reads until the candidate is complete or the frame ends. A partial candidate at the frame boundary ends the scan without adding a match. Preserve any earlier match.

The end of the recipient region is unknown until a match opens the manifest. Read-ahead can include filler and body bytes. Retain these bytes, including any partial candidate, for processing according to the derived layout.

For each candidate slot `i`, split it as in §5.2 and decode `ec_i` once. Try each receiver identity with public key `pk_R` and decapsulation key `dk_R`. A commitment mismatch or failed unwrap skips that candidate and identity. Compare commitments in constant time.

```
ct_i          = Kemeleon.DecodeCtxt(ec_i)
ss_i          = ML-KEM.Decaps(dk_R, ct_i)
rcm_i′ ‖ w_i  = HKDF(IKM=ss_i, info=Label("recipient") ‖ pkh(pk_R), L=96)
require rcm_i′ = rcm_i
Z             = AES-256-GCM.Open(w_i, u96(0), cm ‖ rcm_i, wrapped_i)
```

For each acceptable sender key `pk_S`, derive the message keys as in §5.2. A matching `cm` selects the sender and keys.

```
cm′ ‖ k ‖ a = HKDF(IKM=Z, info=Label("message") ‖ pkh(pk_S), L=128)
require cm′ = cm
```

Select the earliest match by slot index, then identity order, then sender order. Parallel searches MUST preserve this order. Duplicate identities or acceptable sender keys have no effect. Reject if no match exists. Once a match is selected, discard all later speculative discovery results. Failure to validate the selected match or the message rejects the message without trying another match.

**Manifest and sender.** Open the manifest and parse the fixed-width fields.

```
u64(P) ‖ u64(L) ‖ σ = AES-256-GCM.Open(a, u96(0), cm, manifest)
```

1. Reject if the manifest fails to open. Check both length limits, derive and validate the layout (§5.1) and require `i < s` for the selected slot. A recipient knows `a`, so successful opening alone does not authenticate the sender.
2. Complete `SHA-512(R)` over exactly `msg[PREFIX..h]` in wire order. Include each byte once, including filler. If a speculative read crosses `h`, hash only the part before `h`. Preserve bytes from `h` onward for body and frame verification regardless of any speculative slot test results.
3. Reconstruct the root (§5.3). Retain those same bytes for tree processing. Recompute `d` (§5.4) and require `ML-DSA-87.Verify(vk_S, d, σ, ctx=Label("signcryption"))`.
4. Before this verification succeeds, implementations MUST NOT release plaintext, either length from the manifest (`P` or `L`), a claimed sender, a matching identity or a slot position.

**Incremental verification.** For a nonempty tree, initialize a stack with the signed root. Follow the shape in §5.3, independent of the contents of any decrypted node. At each object, pop its expected hash and compare it with the hash of the buffered ciphertext. Reject on mismatch.

- For an internal node, decrypt the verified 128 bytes at their segment offset. Push the right child hash, then the left.
- For a leaf, decrypt the verified bytes at their segment offset and release only the part within the first `L` bytes of the concatenated leaves. Discard padding. Entire padding leaves still require verification.

Implementations MUST decrypt only bytes verified in the same buffer. An authenticated prefix may be released before the entire frame arrives. A caller requiring atomic publication must stage the result until completion.

**Completion.** Require an empty stack, exactly `n` leaves and `T` node bytes, exactly `L` plaintext bytes accounted for, all padding verified and the frame ending exactly at byte `P`. For an empty tree consume no body bytes. Truncation, trailing bytes and authentication failures reject the message, even after the last plaintext byte. Reading exactly `L` plaintext bytes alone does not establish completion.

A sequential plaintext reader MUST finish these checks before reporting successful EOF, including when `L = 0`. For example, `L = 0` and `P = MAX_HEADER + 1` give a single leaf containing one padding byte that must be authenticated. A caller that has read exactly `L` bytes must read through EOF or use an explicit finalization operation that performs the same checks to obtain a complete result.

On complete success return the plaintext, authenticated sender and matching receiver identities. All message rejections visible to a potential attacker MUST give the same opaque error. Implementations may report operational I/O failures separately. A caller that stops early has only a partial result.

#### 6.2.1 Authentication without plaintext output

Follow §6.2 through completion. Verify every leaf ciphertext and decrypt the internal nodes to obtain child hashes. Leaf decryption can be skipped. Return the identities and plaintext length only on complete success.

#### 6.2.2 Authenticated range reads

On seekable input, verify the manifest and sender as in §6.2 and check the frame length against `P`, even for an empty range. A request specifies a plaintext byte offset `x` and an optional length. Require `0 ≤ x ≤ L` before computing `remaining = L − x`. An omitted length means `remaining`. Require `0 ≤ length ≤ remaining`. Reject an offset past EOF even for a zero-length request.

The requested bytes are `[x, x + length)`. A zero-length range, including one at `x = L`, returns an empty result after the checks above without any further leaf lookup. For a nonempty range, the plaintext offset of leaf `i` is

```
offset(0) = 0
offset(i) = i·(S − D) − D·(popcount(n − i) − 1)    for 0 < i < n
```

For a plaintext position `0 ≤ x < L`, start at `i = min(floor(x / (S − D)), n − 1)`. If `i + 1 < n` and `x ≥ offset(i + 1)`, advance once. Since `n ≤ 2^29`, the subtracted correction is at most `28·D = 3584` bytes, less than the divisor `S − D`. Thus one advance suffices even when the last leaf is short. The segment begins at `h + i·S`. Its leaf begins `D·nodes(i)` bytes later.

For each requested leaf, verify the path from the signed root and the entire leaf before decrypting the requested bytes. A subtree starting at leaf `j` begins in segment `j`. Its left child immediately follows its parent. Its right child starts at the beginning of the segment for that child's first leaf. Use the assigned segment keystream positions even when skipping earlier objects.

A reader may cache authenticated hashes and verified buffers. It MUST reverify any reloaded ciphertext against the original authenticated tree. Range success authenticates only the requested range and its path. It MUST NOT be reported as verification of the complete message.

### 6.3 Sign(seed, file)

Sign requires `|file| ≤ 2^64 − 1` bytes. The smaller `MAX_LENGTH` limit applies only to encrypted bodies.

```
pk  = ek ‖ vk, re-derived from seed (§4.1)
ctx = DETACHED ‖ pkh(pk)        ; 92 bytes
d   = Digest(file)
σ   = ML-DSA-87.Sign(sk, d, ctx)
signature = σ                   ; exactly 4627 raw bytes
```

FIPS 204 §5.4 permits hashing at the application level. The digest commits to the entire file (§3.1).

### 6.4 Verify(acceptable signer public keys, file, signature)

Verify requires `|file| ≤ 2^64 − 1` bytes, a nonempty ordered list of well-formed public keys (§4.2) and a signature `σ` of exactly 4627 bytes. It returns the first key `pk = ek ‖ vk` for which the following holds, or rejects if none qualifies.

```
ML-DSA-87.Verify(vk, Digest(file), σ, DETACHED ‖ pkh(pk))
```

Including `pkh(pk)` in the context binds both `ek` and `vk`. Distinct context labels separate detached signatures from message signatures.

## 7. Randomness

The operating system's RBG supplies fresh randomness for each seed, Argon2id salt, `Z`, slot assignment, ML-KEM encapsulation, Kemeleon encoding, header filler, body padding and ML-DSA `rnd` for message and detached signatures. Only public key self-signatures use deterministic signing (§4.2). Kemeleon encoding randomness MUST remain secret [Kemeleon, §6.2]. An RBG failure or short read MUST fail the operation.

A sender MUST NOT reuse `Z`, encapsulation state or manifest encryption state, including after interrupted writes or retries. Each CTR keystream position is single-use for encryption (§5.3).

## 8. Versioning

The encrypted message suite is selected out of band. The message carries no version byte. The version-specific `Label` values separate the key schedules, tree hashes, signed transcript and signcryption context. Incompatible message formats MUST use distinct labels.

Keys and self-signatures use version-independent `K` labels. Detached signatures retain the exact `DETACHED` context prefix from §3.1. The stored-key format (§4.3) is versioned independently.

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
- **[CNSA2]** NSA. *Announcing the Commercial National Security Algorithm Suite 2.0*. Cybersecurity Advisory PP-22-1338, Ver. 1.0, September 2022. https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF
- **[RFC9771]** *Properties of Authenticated Encryption with Associated Data (AEAD) Algorithms*. RFC 9771, 2025. https://www.rfc-editor.org/rfc/rfc9771.html
- **[RFC9881]** *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA)*. RFC 9881, October 2025. https://www.rfc-editor.org/rfc/rfc9881.html#section-9
- **[PQCFAQ]** NIST. *Post-Quantum Cryptography FAQs*, seed formats for FIPS 203 and FIPS 204. https://csrc.nist.gov/projects/post-quantum-cryptography/faqs

### Papers, reports and related specifications

- **[Kemeleon]** F. Günther, D. Stebila and S. Veitch. [Kemeleon Encodings](https://www.ietf.org/archive/id/draft-irtf-cfrg-kemeleon-02.html). Internet-Draft, draft-irtf-cfrg-kemeleon-02, July 2026. This specification pins that revision.
- **[PURBs]** K. Nikitin et al. [Reducing Metadata Leakage from Encrypted Files and Communication with PURBs](https://petsymposium.org/popets/2019/popets-2019-0056.pdf). PoPETs 2019, §4.4.
- **[Bao]** J. O’Connor. [Bao specification](https://github.com/oconnor663/bao/blob/master/docs/spec.md). Preorder encoding and verified streaming. Section 5.3 defines the tree shape, packing and hash functions for Actual Trash.
- **[BBGS23]** M. Backendal, M. Bellare, F. Günther and M. Scarlata. *When Messages Are Keys: Is HMAC a Dual-PRF?* CRYPTO 2023, full version. https://eprint.iacr.org/2023/861
- **[BjD06]** T. E. Bjørstad and A. W. Dent. *Building Better Signcryption Schemes with Tag-KEMs*. PKC 2006. https://eprint.iacr.org/2005/405
- **[CRYPTREC]** PQShield. *CRYPTREC: ML-KEM Evaluation Report*, §4. https://www.cryptrec.go.jp/exreport/cryptrec-ex-3502-2025.pdf
- **[MX23]** V. Maram and K. Xagawa. *Post-Quantum Anonymity of Kyber*. Cryptology ePrint Archive, 2022/1696. https://eprint.iacr.org/2022/1696
- **[ZCJ+26]** B. Zhou, J. Chen, H. Jiang, R. Chen and Y. Zhao. *Tightly Secure and Modular Post-Quantum TLS Handshakes*. Cryptology ePrint Archive, 2026/2864. https://eprint.iacr.org/2026/2864

## Appendix A. Test vectors

The existing [key and detached signature fixtures](vectors/README.md) cover the unchanged operations in §§4, 6.3 and 6.4. The existing encryption and stream fixtures use different message labels and framing.

**TK.** Add independent encrypted message vectors after review. Record the sender seed, recipient identities and slot assignment, `Z`, encapsulation inputs, Kemeleon encoding randomness, filler, body padding, signing randomness, `P` and `L`. Check intermediate keys, hash inputs, object offsets, ciphertext, manifest and complete message. Include empty and single-leaf trees, uneven trees, the header cap, the segment boundary adjustment, and rejection or incomplete results on truncated streams.

The following layout examples use one recipient. The two middle columns give the derived header and encrypted body lengths. The final column excludes internal nodes.

| Plaintext L | Total P | Header h | Body E | Leaves n | Body padding |
|---:|---:|---:|---:|---:|---:|
| 0 | 6755 | 6755 | 0 | 0 | 0 |
| 0 | 6912 | 6912 | 0 | 0 | 0 |
| 1024 | 7936 | 6912 | 1024 | 1 | 0 |
| 1048576 | 1081344 | 32768 | 1048576 | 1 | 0 |
| 1048576 | 3145729 | 2097025 | 1048704 | 2 | 0 |
| 1048576 | 4194304 | 2097152 | 2097152 | 2 | 1048448 |

## Appendix B. Insider confidentiality

**Formal experiment.** TK. Include unequal plaintext lengths at the same transmitted length and specify the challenge restrictions for streaming and range queries.

**Security argument.** TK. Address observational equivalence of exclusion and ordinary rejection, including prior releases and when rejection becomes observable.

## Appendix C. Recipient privacy

**Formal experiments.** TK. Cover recipient identities and counts for both outsiders and colluding recipients.

**Security arguments.** TK.

## Appendix D. Sender anonymity

**Formal experiment.** TK.

**Security argument.** TK.

## Appendix E. Ciphertext pseudorandomness

**Formal experiment.** TK.

**Security argument.** TK.

## Appendix F. Authenticity, binding and consistency

**Formal experiments.** TK. Cover complete messages, incremental authentication, range reads, key binding and agreement among receivers.

**Security arguments.** TK.
