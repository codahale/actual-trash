# Actual Trash — Protocol Design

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

This section describes the people who may handle an encrypted message, what they can do and observe, and the intended protections. Appendices B–F define each security target and sketch why the construction meets it under the stated assumptions.

### 2.1 Actors and keys

Honest participants generate their keys from fresh seeds as in §4.1. An **honest sender** keeps its seed and signing key secret. A **protected receiver** has an honestly generated key and keeps its seed and decapsulation key secret. A sender may also be a receiver.

An **outside observer** sees transmitted bytes, their total length, and public keys, but does not see a receiver's private results for the message under consideration. A **co-recipient** can decrypt a message addressed to its own key and share everything it learns with other recipients. A **malicious sender** can choose its own keys and construct arbitrary messages.

An identity is the complete public key `pk = ek ‖ vk` (§4.2).

The adversary may use any key generation procedure. The two key pairs need not come from a common seed or be generated independently. Identities may share `ek` or `vk`.

For confidentiality and authenticity (§§B.3, F.1–F.2), the adversary receives everyone's public keys. Corrupting an honestly generated identity discloses its seed and therefore both secret keys. An outsider receives no seeds. An insider receives all such seeds except those protected by the particular target.

Only targets that explicitly allow it consider disclosure of a single component. Insider confidentiality (§B.3) discloses the sender's signing key when the sender is also a recipient. Insider authenticity (§§F.1–F.2) discloses the sender's decapsulation key. Sender anonymity (Appendix D) discloses the candidate senders' signing keys, even when either is also a recipient. In each case the sender's seed and other key component remain secret. A disclosed key component affects every identity that uses it.

### 2.2 Adversary behavior and observations

An adversary may perform quantum computation and interact with applications through classical inputs and outputs. It can choose requests and inputs adaptively based on earlier observations, including partial results from an ongoing operation. It knows the protocol and public keys. It can generate its own keys, seek messages or detached signatures on inputs it chooses where an honest sender offers those operations, and influence the transmitted length when the application allows it.

The adversary can copy, delay, replace, truncate and replay messages. It can control transport framing and supply arbitrary bytes to a receiver. The application or its caller selects the ordered receiver and acceptable sender lists and requests decryption, authentication or a range read (§6.2). The adversary can select these inputs only when it controls the invocation. Applications determine who can make those calls and who can observe their outputs. Any plaintext, identities, lengths, partial results or completion status exposed to an adversary become information available to it.

### 2.3 Privacy targets

These targets concern information available from a message's transmitted bytes at a given total length `P`. An application's choice of `P` may disclose more (§2.5).

- **Ciphertext pseudorandomness.** To an outside observer, an honest sender's message to protected receivers should be indistinguishable from `P` independent uniform bytes.
- **Confidentiality.** For a message addressed exclusively to protected receivers, an outsider should learn nothing about the plaintext or its length from the ciphertext beyond what `P` implies. The same protection should hold for an insider who knows all nonrecipient seeds and, when the sender is a recipient, its signing key.
- **Sender anonymity.** An outside observer should be unable to tell which of two senders encrypted the same plaintext to the same protected receivers, even with both signing keys. Both senders' seeds and decapsulation keys remain secret. Either sender may also be a recipient.
- **Recipient anonymity.** For a given honest sender and plaintext, an outside observer should learn neither the identities nor the number of protected receivers beyond what the known plaintext and `P` imply. In particular, `L` and `P` together determine the available slot count `s` (§5.1).
- **Privacy against co-recipients.** Colluding recipients of an honest sender's message should learn neither the identities nor the number of other protected receivers beyond what the plaintext, `P` and their own membership imply. This applies even when the colluding recipients choose their own keys and know `Z, k, a`.

### 2.4 Authenticity, binding and consistency targets

- **Authenticity.** A receiver should accept a complete message from an honest sender only if that sender produced those exact bytes for a recipient set including that receiver. This applies to outsiders and to insiders who know every other participant's seed and the sender's decapsulation key. Exact replays are allowed.
- **Incremental authenticity.** At each release under an honest sender's identity, the exact signed opening (§B.2) and all authenticated metadata and plaintext released so far in that operation should match a single message that sender produced for the selected receiver. This covers the selected identities, slot position, authenticated lengths and every released byte at its claimed offset. It applies even if verification later fails, including after a metadata-only release, and to successful empty ranges.
- **Key binding.** For a given `cm`, a slot should open for at most one receiver identity. The commitment `cm` should bind a unique pair `(Z, pk_S)` (§§5.2, 6.2), even for adversarially chosen keys.
- **Multi-recipient consistency.** Even with a malicious sender, all receivers that accept the same complete frame through decryption or authentication alone should agree on the sender identity, `Z` and underlying plaintext. Other receivers may reject.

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
| AEAD (recipient slots, manifest, secret key at rest) | AES-256-GCM, 96-bit nonce, 128-bit tag | [SP800-38D] |
| Stream cipher (tree and leaves) | AES-256-CTR with HKDF-SHA-512 rekeying every 1 MiB | [FIPS197], [SP800-38A], [RFC5869] |
| Hash | SHA-512 | [FIPS180-4] |
| KDF | HKDF-SHA-512 | [RFC5869] |
| Passphrase KDF | Argon2id, version 0x13 | [RFC9106] |
| Passphrase normalization | Unicode 18.0.0 Normalization Form C (NFC) | [UAX15] |
| Text encoding of keys | URL-safe base64, unpadded | [RFC4648] §5 |
| Randomness | The operating system's RBG | [SP800-90A] |

Message and detached signatures cover an application-level digest. Verification MUST follow final FIPS 204, including rejection of non-canonical hints.

The fixed GCM nonce and initial CTR counter require a fresh key for each GCM encryption and each CTR segment (§7).

### 3.1 Constants, labels and conventions

```
NAME          = "actual-trash"
MAX_BLOCKS    = 1024
MAX_LENGTH    = 2^48             ; plaintext bytes
MAX_MESSAGE   = 2^49             ; transmitted bytes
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

Quoted strings are ASCII. The transmitted limit accommodates rounding a maximum-length plaintext with its header and tree up to a power of two.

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
| Recipient slot | 2032 (1920 + 64 + 32 + 16) |
| Sealed manifest | 4659 (8 + 8 + 4627 + 16) |
| Fixed prefix | 4723 (64 + 4659) |
| Header including the prefix | 6755 through 2097152 |
| Internal node | 128 (64 + 64) |
| Smallest message (one recipient, empty body, no padding) | 6755 |
| Largest message including padding | 2^49 |
| Detached signature | 4627 |

## 4. Keys

Protocol versions that use the same algorithm pair share keys. Changing either algorithm requires a new key format. Message and detached signature labels are defined independently (§8).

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

### 4.2 Public key encoding and validation

Encode `pk = ek ‖ vk` as canonical unpadded URL-safe base64 [RFC4648, §5], exactly 5547 characters. The two unused bits in the final character MUST be zero. The only permitted file or stdin framing is the encoded key followed by an optional single LF. All other whitespace, including CRLF, is invalid.

A public key is **well-formed** if it decodes under these rules into a 1568-byte `ek` followed by a 2592-byte `vk` and `ek` passes the FIPS 203 §7.2 encapsulation-key check. Every public key supplied to a procedure in §6 MUST be well-formed. An operation MUST reject the entire list if any key is invalid.

Equality, duplicate detection and `pkh` use all 4160 bytes of `pk`. Authenticating either component alone does not authenticate the complete identity. For example, a sender who checks only the intended recipient's `vk` could accept that `vk` paired with someone else's `ek` and encrypt to the wrong recipient.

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

**Segment boundary rule.** With arbitrary lengths, adding a partial segment can consume more bytes for an additional node than the extra space provides. If `E < L + T`, move exactly the shortfall from header filler to the body.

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
3. For each vector of 256 coefficients, let `x = Σ a[j]·q^j` for `0 ≤ j < 256`. Sample `m` uniformly from `0` through `floor((2^3072 − 1 − x) / q^256)`, inclusive. This upper bound replaces the one in [Kemeleon] so that `x + m·q^256` always fits in 384 bytes. Serialize that integer in exactly 384 little-endian bytes. Concatenate the five encodings in the order above. An encoding error MUST fail encryption.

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

### 5.5 Security arguments and concrete limits

This section develops the arguments shared by Appendices B–F and quantifies selected security losses. The appendices give informal argument sketches. A formal proof of the protocol is outside the scope of this document.

- **Binding with adversarial keys.** With a fixed extract salt, HKDF's first full output block binds the input secret and `info` under collision resistance of the underlying hash [BCFG25, Appendix E.3]. Both `cm` and `rcm_i` retain that entire 64-byte block [RFC5869, §2.3]. Since `info` includes `pkh(pk)`, SHA-512 collision resistance against the §2.2 adversary binds `cm` to `(Z, pk_S)` and `rcm_i` to `(ss_i, pk_R)` even for adversarially chosen identities. Recipient binding requires no GCM key commitment.
- **Fixed signature and digest.** ML-DSA provides message-bound signatures [RFC9881, §9] [CDFFJ21, proof of Proposition 5.1 for Dilithium]. For fixed `vk_S` and signcryption context, `σ` binds the digest even with the signing key disclosed, assuming collision resistance of ML-DSA-87's 64-byte SHAKE256 outputs against the §2.2 adversary [FIPS204, Algorithm 8].
- **Signed opening.** Under SHA-512 collision resistance, `d` binds `cm`, the exact bytes of `R`, both lengths and the root (§5.4). The lengths determine the tree shape, so the root binds the bytes needed to reconstruct it (§5.3). The digest omits the signature. With `σ` and the manifest key `a` fixed, sealing the same lengths and signature with nonce `u96(0)` and associated data `cm` reproduces the same manifest. This fixes the entire signed opening (§B.2).

**ML-KEM strong pseudorandomness under chosen-ciphertext attack (SPR-CCA).** Given an honestly generated raw `ek` and adaptive classical access to decapsulation except on the challenge ciphertext, compare a fresh ML-KEM-1024 pair `(ct, ss)` with `(S_compr(), U)` for an independent uniform 32-byte `U` [GSV24, Definition 2.11 and Lemma 2.15]. The simulator samples five independent uniform polynomials over `ℤ_q`, compresses the first four at 11 bits and the last at 5 bits, and serializes them as in [FIPS203, Algorithm 14]. The following sketch instantiates [Xag22, Theorems D.1 and 4.1] for this simulator.

**Transform and model.** Model `G`, `J`, matrix expansion (SHAKE128) and noise expansion (SHAKE256) as independent random oracles with quantum query access (QROM) [FIPS203, §4.1] [Ste26, §2.2]. Within ML-KEM, input lengths separate key generation from encapsulation in `G` and noise expansion from implicit rejection in SHAKE256. Key generation and encryption share the same noise expansion oracle. For fixed `ek`, the two halves of `G(m ‖ H(ek))` give independent random functions of the uniform 32-byte message `m`. The first supplies the shared secret. The second supplies the encryption coins, making K-PKE deterministic given `m` and the oracle, as in Xagawa's transform T. Decapsulation checks by re-encryption and returns `J(z ‖ ct)` on failure, as in the SXY transform [FIPS203, Algorithms 17–18] [Xag22, Figure 5]. The ciphertext space is always the set of 1568-byte strings.

**Strong disjoint simulatability.** The simulator ignores `ek`. Two properties remain [Xag22, Definitions 2.5–2.6].

- **Ciphertext indistinguishability.** Start with randomized K-PKE. Assume quantum hardness of decisional Module-LWE for the K-PKE matrix and its transpose augmented by one row, with the specified seeded matrix generation, and quantum pseudorandomness of the seed and noise expansions. Adapt the K-PKE hybrids of [AAB+24, §4] to rank four. Replace the public polynomial vector by a uniform vector, then replace the uncompressed ciphertext polynomials by uniform values before adding the encoded message. Adding a fixed message preserves uniformity, so compression and serialization give exactly `S_compr`. Reverse the public-key replacement, since the simulated ciphertext is independent of the key. Count the public-key comparison twice and the ciphertext comparison once. The same hybrids give IND-CPA security and hence OW-CPA security for uniform `m`. By [Xag22, Theorem D.1], deriving the coins with T preserves ciphertext indistinguishability in the QROM.
- **Statistical disjointness.** Fix the key and the coins oracle. Deterministic encryption has at most `2^256` outputs. Each coefficient of the simulator's first compressed polynomial has point probability at most `2/q` because each 11-bit value has at most two preimages. Independence bounds the probability of hitting the image by `2^256·(2/q)^256 = (4/q)^256`.

**Correctness and reduction losses.** For each key pair, maximize the K-PKE failure probability over messages, using fresh encryption coins. Average these maxima over key generation [Xag22, Definition 2.2 and proof of Theorem 4.1 in Appendix B.2]. For ML-KEM-1024, [Ste26, Theorem 2] bounds this average by `2^-173.96` under the independent sampling model of [Ste26, §2.2]. That model sets aside the event that key generation and encryption use the same 32-byte noise seed. Counting a failure whenever the seeds coincide gives `δ_PKE ≤ 2^-173.96 + 2^-256` for every use of the correctness bound below. With this model and the premises above, Theorem 4.1 gives the SPR-CCA comparison used in §B.4.

Theorem D.1 adds `2q_T·√Adv_OW-CPA` to the randomized K-PKE ciphertext comparison. Here `Adv_OW-CPA` is the probability of recovering a uniform message under randomized K-PKE and `q_T` counts queries to the encryption randomness oracle by the distinguisher from Theorem 4.1. In Theorem 4.1 let `q_G`, `q_H` and `q_J` count queries to the coins, shared-secret and rejection oracles respectively, and `q_D` count decapsulations. Besides ciphertext indistinguishability and disjointness, charge `4(q_J + q_D)·2^-128` and `[4 + 16(q_G + q_D + 2)² + 16(q_G + q_H + 2)²]·δ_PKE`. A query obtaining both halves of the FIPS 203 output counts against both oracle budgets. These losses apply to each use of the comparison.

**Kemeleon ciphertext uniformity.** For a uniform coefficient of `S_compr`, the probability of a compressed value with `h` preimages is `h/q`. After reduction modulo `q`, `SamplePreimage` [Kemeleon, §4.1] chooses each of them with probability `1/h`. At 11 bits the preimages are the decompressed value and at most one adjacent residue. At 5 bits, zero has 105 preimages and every other value has 104 [FIPS203, Eqs. 4.7–4.8]. Each recovered coefficient therefore has probability `1/q`. Independent sampling in §5.2 recovers five independent uniform vectors.

Let `M = q^256`, `W = 2^3072` and `b = W mod M`. A uniform vector gives a uniform residue `x` modulo `M`. Section 5.2 chooses uniformly among its representatives in `[0, W)`. The first `b` residues have `floor(W/M) + 1` representatives and the rest have `floor(W/M)`. Within each residue class the conditional distribution agrees with uniform bytes. Summing the excess probability over the `M − b` smaller classes gives exact statistical distance `δ = b·(M − b)/(M·W) ≈ 2^-78.876`. Fixed-width little-endian serialization preserves this distance.

**Concrete ciphertext pseudorandomness.** The encoding term is at most `5δ` per slot (approximately `2^-76.554`) and `5·r·δ` for a fixed set of `r` recipients (approximately `2^-66.554` at 1024 recipients). Section B.4 accounts separately for adaptive receiver selection, repeated comparisons and restoring ordinary decapsulation in the same QROM. For AES-CTR, at most `2^29` segments of at most `2^16` blocks each give a permutation-to-function switching term below `2^-68` per frame. These terms accumulate across frames. At the stated maxima, this sketch does not substantiate a 128-bit concrete uniform-byte bound.

## 6. Procedures

An operation MUST fail on invalid input or a read or write error. Partial output MUST NOT be reported as complete.

### 6.1 Encrypt(sender seed, recipient public keys, body, padding policy)

1. Validate the recipient list (§4.2). Require 1 to 1024 distinct identities. The sender receives a slot only if explicitly included. Determine `L` and reject oversized input. The sender MUST consume exactly the declared plaintext, rejecting short or excess input.
2. Obtain `P` from the application and compute the layout (§5.1). The padding policy is local to the sender.
3. Derive the sender keys (§4.1). Generate `Z`, derive `cm, k, a`, construct the recipient region (§5.2) and hash it in wire order.
4. Construct the encrypted body and compute its root (§5.3). Segments can be processed in parallel subject to the child hash dependencies.
5. Sign and seal the manifest (§5.4). Return `cm ‖ manifest ‖ R ‖ C`.

On failure, report the error and discard staged output and all single-use key material. Treat any bytes already emitted, including bytes written to a pipe, as incomplete output.

With known-length input and seekable output, reserve the prefix, write the recipient region and reserve space for nodes as the leaves are written. Fill the reserved positions as their contents become available. With a pipe as output, stage the encrypted message until the prefix is ready. With unknown-length input, determine the length first, for example by staging the input. Implementations MUST protect temporary plaintext as sensitive data and discard staging data after use.

### 6.2 Decrypt(recipient seeds, acceptable sender public keys, msg)

Require a nonempty ordered list of receiver identities and a nonempty ordered list of well-formed acceptable sender keys. Derive receiver keys using §4.1. The input may be a pipe. One message occupies the entire supplied frame, ending at EOF for an unframed stream.

**Reporting rejection.** If the receiver rejects a message before the sender's signature verifies, including when the signature check itself fails, it MUST wait until the end of the supplied frame to report the opaque rejection. On a stream, discard the remaining input up to the external frame boundary or, for an unframed stream, until EOF. The manifest's `P` does not determine that boundary. A receiver with the complete frame already available can report rejection immediately. Failures after successful signature verification may be reported as soon as detected.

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

The operating system's RBG supplies fresh randomness for each seed, Argon2id salt, `Z`, slot assignment, ML-KEM encapsulation, Kemeleon encoding, header filler, body padding and ML-DSA `rnd` for every signature. Kemeleon encoding randomness MUST remain secret [Kemeleon, §6.2]. An RBG failure or short read MUST fail the operation.

A sender MUST NOT reuse `Z`, encapsulation state or manifest encryption state, including after interrupted writes or retries. Each CTR keystream position is single-use for encryption (§5.3).

## 8. Versioning

The encrypted message suite is selected out of band. The message carries no version byte. The version-specific `Label` values separate the key schedules, tree hashes, signed transcript and signcryption context. Incompatible message formats MUST use distinct labels.

Key derivation uses version-independent `K` labels. Detached signatures use the `DETACHED` context prefix from §3.1. The stored-key format (§4.3) is versioned independently.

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
- **[RFC9881]** J. Massimo, P. Kampanakis and S. Turner. *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA)*. RFC 9881, October 2025. https://www.rfc-editor.org/rfc/rfc9881.html#section-9
- **[PQCFAQ]** NIST. *Post-Quantum Cryptography FAQs*, seed formats for FIPS 203 and FIPS 204. https://csrc.nist.gov/projects/post-quantum-cryptography/faqs

### Papers, reports and related specifications

- **[Kemeleon]** F. Günther, D. Stebila and S. Veitch. [Kemeleon Encodings](https://www.ietf.org/archive/id/draft-irtf-cfrg-kemeleon-02.html). Internet-Draft, draft-irtf-cfrg-kemeleon-02, July 2026. This specification pins that revision.
- **[GSV24]** F. Günther, D. Stebila and S. Veitch. *Obfuscated Key Exchange*. CCS 2024, [full version of 28 April 2026](https://opencryptology.org/2024/1086/versions/20260428T172000Z.pdf).
- **[Xag22]** K. Xagawa. *Anonymity of NIST PQC Round 3 KEMs*. EUROCRYPT 2022, [full version of 14 January 2024](https://opencryptology.org/2021/1323/versions/20240114T061328Z.pdf).
- **[AAB+24]** J. B. Almeida et al. *Formally Verifying Kyber, Episode V: Machine-Checked IND-CCA Security and Correctness of ML-KEM in EasyCrypt*. Cryptology ePrint Archive, 2024/843. https://eprint.iacr.org/2024/843
- **[Ste26]** D. Stehlé. *ML-KEM’s Failure Probability is Tiny, Provably*. Cryptology ePrint Archive, 2026/3104. https://eprint.iacr.org/2026/3104
- **[PURBs]** K. Nikitin et al. [Reducing Metadata Leakage from Encrypted Files and Communication with PURBs](https://petsymposium.org/popets/2019/popets-2019-0056.pdf). PoPETs 2019, §4.4.
- **[Bao]** J. O’Connor. [Bao specification](https://github.com/oconnor663/bao/blob/master/docs/spec.md). Preorder encoding and verified streaming. Section 5.3 defines the tree shape, packing and hash functions for Actual Trash.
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

The [reference vectors](vectors/README.md) cover key generation (§4.1), stored keys (§4.3) and detached signatures (§§6.3–6.4). For §4.2, encode the raw `pk` from `vectors/keys.txt`.

For independent encrypted message vectors, record the sender seed, recipient identities and slot assignment, `Z`, encapsulation inputs, Kemeleon encoding randomness, filler, body padding, signing randomness, `P` and `L`. Check intermediate keys, hash inputs, object offsets, ciphertext, manifest and complete message. Include empty and single-leaf trees, uneven trees, the header cap, the segment boundary adjustment, and rejection or incomplete results on truncated streams.

The following layout examples use one recipient. The two middle columns give the derived header and encrypted body lengths. The final column excludes internal nodes.

| Plaintext L | Total P | Header h | Body E | Leaves n | Body padding |
|---:|---:|---:|---:|---:|---:|
| 0 | 6755 | 6755 | 0 | 0 | 0 |
| 0 | 6912 | 6912 | 0 | 0 | 0 |
| 1024 | 7936 | 6912 | 1024 | 1 | 0 |
| 1048576 | 1081344 | 32768 | 1048576 | 1 | 0 |
| 1048576 | 3145729 | 2097025 | 1048704 | 2 | 0 |
| 1048576 | 4194304 | 2097152 | 2097152 | 2 | 1048448 |

## Appendix B. Confidentiality

### B.1 Common setting

The definitions in Appendices B–F assume the most permissive application access described in §2.2, subject to the receiver restriction in §B.2 for privacy comparisons only. The adversary can request fresh encryptions and detached signatures on chosen inputs under honestly generated keys. It can also request decryption, authentication or range reads on inputs of its choice, choosing both ordered key lists. It sees each result as the receiver releases it, including any metadata, partial plaintext and eventual rejection. It can choose its next input after seeing a result, even during a read.

A receiver list names participants whose seeds the experiment holds or supplies seeds chosen by the adversary. Each entry uses the identity and decapsulation key derived together from that seed (§§4.1, 6.2). Selecting an honest receiver gives access to that operation only. It does not let the caller pair the receiver's decapsulation key with a different public identity. Recipient public keys for encryption and acceptable sender keys for verification may be any well-formed keys (§4.2), including keys with shared components.

Let `Q` be a fixed positive integer bounding the total number of receiver requests over the entire interaction. Count each decryption, authentication or range request once when it starts, including streams that remain pending or end early.

The adversary receives all public keys and retains its own key material (§2.1). The disclosures below concern keys generated by honest participants under §4.1. Those keys remain secret unless a definition specifies otherwise. Restrictions on disclosure apply throughout, including to key components shared across identities.

### B.2 Privacy comparisons

For each privacy target in Appendices B–E, the adversary chooses two valid alternatives with the same transmitted length `P`. It receives a fresh sample from one of them, chosen with equal probability. It can make requests before and after receiving the sample. The target is that it can do no better than guess which alternative was chosen, apart from a negligible advantage.

**Signed opening.** The signed opening consists of the header `msg[0..h]` and the ciphertext needed to reconstruct the root (§5.3). That adds no bytes for an empty tree, the entire encrypted leaf for a single leaf, or the first 128 body bytes otherwise.

**Receiver access.** Before choosing which alternative to sample, set `t` to the shorter of the two signed opening lengths. Use the same `t` for either choice. For ciphertext pseudorandomness (Appendix E), use the opening length of the candidate encryption for both alternatives.

Exclude any receiver request whose frame starts with the first `t` bytes of the sample, even if later bytes change or are missing. Apply this rule to every key list and receiver operation, including pending streams and empty ranges. An excluded request yields only the usual opaque rejection. Process a frame normally if it ends before `t` bytes or differs within those bytes. This restriction applies only to privacy comparisons. It does not change §6.2.

### B.3 Outsider and insider confidentiality

Fix a sender identity generated from a fresh §4.1 seed. After seeing the public keys and making any initial requests (§B.1), the adversary chooses a nonempty set of protected receivers. This choice fixes the recipients for both alternatives and determines the disclosures.

- **Outsider confidentiality.** The adversary receives no participant's secret key.
- **Insider confidentiality.** The adversary receives every nonrecipient's seed, including the sender's if the sender is a nonrecipient. If the sender is a recipient, the adversary receives the sender's signing key while the sender's seed and decapsulation key remain secret.

After these disclosures, the adversary chooses two plaintexts and a common transmitted length `P`. The plaintexts may differ in content and length as long as both fit `P` (§5.1). The sample is an encryption of one of them.

### B.4 Confidentiality argument sketches

**Insider.** The insider knows the sender's signing key, either through the seed or by direct disclosure when the sender is a recipient. We cannot rely on signature unforgeability. Consider each candidate plaintext separately. The aim is to reach the same distribution for both, while preserving the adversary's view of receiver operations. All assumptions below concern the adversary in §2.2.

**HKDF model.** Model the SHA-512 compression function `f(state, block)` as a public quantum random oracle from a 512-bit state and a 1024-bit block to a 512-bit state. All SHA-512 computations in the experiment share this oracle and retain the standard initial value `IV`, iteration and padding [FIPS180-4]. Count all direct queries to `f` by the distinguisher and its simulation as `q_f` in each comparison.

**Extract.** Each comparison starts with a hidden uniform 256-bit input `X` used only through this derivation. The empty salt gives an all-zero padded HMAC key [RFC5869, §2.2] [RFC2104, §2]. Let `I = f(IV, ipad)` and `O = f(IV, opad)`. Write `P_b(x)` for the single final block containing a `b`-bit suffix `x` and SHA-512 padding after one full prefix block. Then

```
Y   = f(I, P_256(X))
PRK = f(O, P_512(Y))
```

The final blocks encode total lengths of 1280 and 1536 bits. Their last two bytes are `0x0500` and `0x0600`, whereas `ipad` and `opad` end in `0x3636` and `0x5c5c`. All four compression inputs are therefore distinct even if chaining values coincide.

Sample `X`, two uniform 512-bit strings `Y` and `PRK`, and `f` independently. Only the Extract reduction receives `PRK` to compute Expand using `f`. It keeps `PRK` hidden from the protocol adversary. Compare this with the same experiment after programming the two displayed inputs to return `Y` and `PRK`, respectively. This gives exactly real Extract. Conditional on the two public prefix evaluations, the inner point receives a fresh uniform value and that value selects a distinct outer point which also receives a fresh uniform value.

In the unprogrammed experiment the view is independent of `X` and `Y`. A measured query can have at most one of the two final block formats, so its probability of hitting either point is at most `2^-256`. Counting queries sequentially, the one-way-to-hiding theorem [AHU19, Theorem 3] bounds the change in acceptance probability by `2q_f·2^-128`. This includes compression calls made while computing Expand from the supplied `PRK`.

**Expand.** The Expand reduction has oracle access to HMAC-SHA-512 under a hidden `PRK` that is now uniform and independent of `f`. By [HI21, Proposition 6], replace that oracle by a random function independent of `f`. The block, state and key lengths are 1024, 512 and 512 bits. SHA-512 padding is injective and appends bits determined by the input length. The longest HMAC message is the second recipient block, with 64 bytes of previous output, 89 bytes of `info` and one counter byte. It takes two padded blocks after the key prefix. For this bounded length and `q_HMAC` calls to the keyed oracle, the advantage is at most `O(((q_f + q_HMAC)^(3/2) + q_f + q_HMAC)·2^-256)`. The theorem allows quantum access to both oracles.

**Composition.** Replace Extract once per independent secret and use one Expand random function for all calls under the resulting key. Charge both losses for each such comparison. The Extract bound grows linearly with the query budget and the Expand bound hides constants, so these estimates alone give no fixed concrete security level. The final counter byte separates the first and second HMAC inputs [RFC5869, §2.3]. Within each block the fixed widths and distinct labels separate the specified `info` strings. Distinct strings therefore give independent uniform outputs in the comparison and repeated calls agree. This gives the following replacements.

- **Key generation (§4.1).** For an identity whose seed remains secret, replace the two derivations together by independent uniform inputs to the two key generators. The reduction can then disclose the resulting signing key when required.
- **Recipient and message keys (§5.2).** Replace all 96 bytes of `rcm_i ‖ w_i` together under a uniform `ss_i`, and all 128 bytes of `cm ‖ k ‖ a` together under a uniform `Z`, with the respective identities known. This lets the reduction publish either commitment while using the remaining bytes as independent keys in the comparison.
- **Segment keys (§5.3).** Under a uniform `k`, replace the 32-byte keys for all segment indices used in the frame by independent uniform keys.

**GCM under an independent key.** For each wrap or manifest comparison below, the key is uniform and used for at most one seal. Replace AES-256 under that key by a random permutation and then a random function, charging the AES distinguishing advantage and the permutation switching cost. With the 96-bit zero nonce, the GHASH key, tag mask and payload masks use distinct AES inputs starting at counters 0, 1 and 2 respectively [SP800-38D, Algorithms 4–5]. Independent payload masks give uniform ciphertext even for known plaintext. The independent tag mask makes the full tag uniform given that ciphertext and the associated data.

In the random function comparison, apply the single-attempt forgery bound for almost XOR universal hashing to GHASH after one seal at the same nonce [MV04, Lemmas 2 and 5]. Counting padded associated data, padded ciphertext and the length block gives `(8 + 2 + 1)·2^-128 = 11·2^-128` for a wrap and `(4 + 291 + 1)·2^-128 = 296·2^-128` for a manifest. With no prior seal the probability is `2^-128`. Include the AES and switching costs in both cases.

**Key hiding and receiver simulation.** Write `cm*` and `a*` for the sample's public commitment and manifest key. Compare the receiver in §B.2 with a simulator that rejects every frame carrying `cm*` and runs §6.2 normally for any other commitment. The exclusion in §B.2 still covers only frames matching the first `t` bytes. We will bound the cost of this change while hiding the sample keys.

In the simulated execution, privately record each complete sealed manifest submitted with `cm*` that differs from the sample's sealed manifest. Include requests that stop immediately after that field. Let `Bad` mean that any recorded manifest opens under `a*` with nonce `u96(0)` and associated data `cm*`. This test needs only the submitted bytes and the manifest key. It can be evaluated after the interaction and never affects the answers.

Run both executions with the same randomness up to their first observable difference. A permitted request carrying `cm*` would have to pass signature verification to release any authenticated result.

- Except with a SHA-512 collision, message binding (§5.5) makes a successful commitment check select the original `(Z, pk_S)` and hence `a*`, regardless of the selected slot.
- If a different sealed manifest opens, the simulator has already recorded it by the time of that first difference. This implies `Bad`. We have yet to bound its probability.
- The original sealed manifest fixes both lengths and the signature. Except with the SHAKE256 and SHA-512 collisions described in §5.5, verification then fixes the recipient region and root object byte for byte. This reproduces the entire signed opening, so §B.2 excludes the request.

Subject to these properties and the stream handling below, the probability of a first difference is bounded by the probability of `Bad` in the simulated execution. This also covers metadata released before any plaintext and successful empty ranges.

**When rejection is observable.** Under §6.2, if the signature never verifies, the receiver reports rejection only at the end of the supplied frame (EOF for an unframed stream). The comparison follows the same rule for excluded requests (§B.2) and the simulator follows it for every request carrying `cm*`. If the adversary pauses the stream before frame end, neither execution has returned a result. At frame end both return the same opaque rejection.

Keep the state of each pending request across the sample choice. A stream still supplying its commitment can be classified when those bytes arrive. For commitments different from `cm*`, preserve the ordered search, every release and any later failure, including when the adversary interleaves operations.

**Commitment prediction.** At most `Q` receiver requests have supplied a complete commitment before the sample (§B.1), including completed requests. Run a separate comparison up to the sample choice, test whether the chosen sender's fresh `cm*` matches any of those commitments and stop before constructing the wraps. This test uses `Z` only through the message derivation, even in Appendix C where co-recipients later learn `Z`. By the HKDF comparison above, the match probability is at most the cost of one message derivation replacement plus `Q·2^-512` for an independent uniform commitment.

**Commitment repetition.** Let `q_enc` bound the number of other honest encryptions over the interaction. If one of them produces `cm*`, message binding (§5.5) forces the same sender identity and `Z` except for a binding failure. For earlier encryptions the sample draws `Z` independently of all prior secrets. For later encryptions each fresh draw is independent of the sample even if its secret has been disclosed. The probability of any such repeat is at most `q_enc·2^-256` plus the message binding failure probability.

**Replacing the sample.** Keep using the simulator. Through step 1 and the key derivation in step 2, track both the adversary's guess and the private test for `Bad`.

1. **Hide the recipient slots.** One protected recipient at a time, jointly replace `(ec_i, ss_i)` with independent uniform strings of 1920 and 32 bytes. Use the HKDF comparison above to replace `rcm_i ‖ w_i` with independent random values. Replace the GCM seal of `Z`, including its tag, by random bytes. The receiver argument below explains how to restore ordinary decapsulation after each slot. Once all occupied slots look like filler, the entire recipient region is uniform in this comparison.
2. **Hide the message keys.** With every copy of `Z` hidden, use the message key argument above to replace `cm ‖ k ‖ a` by independent random values. Keep the genuine GCM seal under the resulting `a*` until the integrity argument below is complete. Then drop the private test and replace the sealed manifest with random bytes. Both seal replacements use the GCM comparison above.
3. **Hide the body.** Replace the segment keys by independent keys using pseudorandomness of the indexed derivation. Under the AES pseudorandom permutation assumption, switch to random permutations and then to random functions, accounting for the switching cost per segment. Distinct counter inputs now give independent random blocks. Follow the construction order in §5.3. Each leaf uses fresh keystream bytes. Once both child ciphertexts are fixed, their hashes are fixed too, and the parent encrypts that pair with still unused bytes. Thus the entire body is uniform in this comparison, including the single-leaf case. An empty body contributes no bytes.

**Adaptive receiver selection in step 1.** Order the `N` eligible honest receivers by key generation, including the sender if eligible. Compare successive experiments that replace the slots of selected recipients in that order. Both endpoints of each slot comparison use §4.1 for every honest identity. Every disclosed seed must reproduce its public key.

At each index, the reduction embeds the target key at generation and generates the other honest identities normally. It handles requests from the start. If the adversary omits the target, the two endpoints agree on those runs. The reduction can therefore return zero before any seed disclosure. On the remaining runs the target's seed stays secret, and the reduction can supply every required nonrecipient seed and the sender's signing key, even when the sender is the target.

For this index alone, separate the target's keys at generation, replace its slot as below and reverse key separation after restoring ordinary decapsulation. Use the same rule for omitted targets throughout these comparisons. This bounds the change in each test (the adversary's guess or the indicator of `Bad`) without conditioning on selection. For each test and each plaintext, sum over all `N` indices, counting both directions of key separation per index.

**Joint replacement in step 1.** Apply the SPR-CCA argument with `S_compr` (§5.5), counting its reduction losses per index and test. After key separation the reduction can publish the supplied raw `ek` alongside its independently generated `vk`. Given the challenge `(c*, K*)`, encode `c*` once with fresh §5.2 randomness to obtain `ec*`. Use `(ec*, K*)` for the target slot if selected.

From the start of the interaction, use `K*` whenever a candidate for the target key decodes to `c*`, regardless of its encoding or position. Refer only other decoded ciphertexts for that key to the decapsulation oracle. Keep the original wire bytes for hashing and preserve the order of candidate, receiver and sender checks. In the real branch this agrees with ordinary processing up to ML-KEM correctness error.

In the simulated branch `K*` is independent and `c*` comes from `S_compr`. Since `DecodeCtxt(ec*) = c*`, the reduction can equivalently sample the receiver's keys itself and derive the special-case ciphertext by decoding `ec*`. Replace `ec*` by 1920 uniform bytes and recompute `c*` from them before processing any requests. All subsequent processing, including the special case and the private test, is the same function of the encoding and independent state in both experiments. By §5.5 this costs at most `5δ` per index and test, even with adaptive receiver access.

**Removing the special case.** The uniform branch still uses `K*` for `c*`. First remove its connection to the published slot. Use the same replacement of `rcm_i ‖ w_i` for the sample and every matching candidate for that identity. Apart from the commitment prediction event above, requests reaching discovery have different wrap associated data from the sample. Skip unwraps under this independent key and continue the ordered search. The first change in an answer requires a successful skipped unwrap. The sample wrap can now be replaced by random bytes.

Resume checks for that pair with a fresh independent shared secret, fixed across requests. This changes the view only up to the recipient derivation and unwrap integrity terms again, since no seal under the fresh key was published. It remains to show that this independent secret can stand in for ordinary decapsulation of `c*`.

For each of these two changes, record the skipped attempts in the simulation that always skips them. Count each candidate separately, including those processed before the sample and on pending streams. For the target identity, at most `MAX_BLOCKS` candidates per request can reach the check (§6.2). A uniform guess among `Q·MAX_BLOCKS` positions therefore bounds the cost of each change by that factor times the single-attempt integrity bound, with one seal for the first change and none for the second. An unused position counts as failure. This cost applies per slot comparison wherever step 1 is used.

**Implicit rejection.** After key separation the target receiver's hidden 256-bit `z` is uniform and independent of its other key material. Ordinary decapsulation returns `J(z ‖ c)` when re-encryption fails [FIPS203, Algorithm 18]. In the QROM of §5.5, apply [Xag22, Lemma 2.2 and Appendix B.2, Game 0 to Game 1] to replace these rejection outputs for `c ≠ c*` by a private random function `F(c)` with 32-byte outputs. The adversary retains quantum access to `J`. The receiver uses the same function throughout the interaction, including before the sample, and indexes it by decoded ciphertext.

The fresh shared secret used for `c*` is independent of all other values of `F`, so take it as `F(c*)`. Now run the ordinary re-encryption check on every candidate, using `F` on rejection. This changes an answer only if `c*` passes the check. Apply the same comparison in reverse on the full domain to restore `J(z ‖ c)` and hence ordinary decapsulation.

Each direction costs at most `2(q_J + q_D)·2^-128`, using that comparison's bounds on public queries to `J` and classical decapsulations under the target key. Count both directions per index and test, separately from the rejection term inside the SPR-CCA reduction (§5.5).

To bound the exception, fix the target encapsulation key. Re-encryption is determined by a 32-byte message, so at most `2^256` ciphertexts can pass [FIPS203, Algorithms 17–18]. For a uniform 384-byte block the probability of any one residue modulo `q^256` is at most `2/q^256`. Each 11-bit compressed coefficient has at most two preimages [FIPS203, Eq. 4.7]. Thus even considering only the first vector, the probability of matching any of those ciphertexts is at most `2^256 · 2^256 · 2/q^256 = 2·(4/q)^256`, with `q = 3329`. This uses independence of the uniform encoding from the target key.

**Bounding `Bad` at step 2.** The reductions for step 1 choose `Z` and derive `a*` themselves. A separate reduction for the message derivation instead receives the entire real or random `cm* ‖ k ‖ a*` for a hidden random `Z`. All published wraps are already random and ordinary decapsulation has been restored, so this reduction can construct the sample and run the simulated receiver without `Z`. Both kinds of reduction can run the private test for `Bad`. A change in its probability contributes at most the corresponding replacement costs, just as a change in the adversary's guess would.

Now `a*` is independent of the other keys and the simulator never needs it to answer requests. An integrity reduction can obtain the sample's one genuine seal, run the interaction and submit one of the recorded manifests for verification. Each request contributes at most one record, so there are at most `Q` records (§B.1). Choosing a uniform index among `Q` positions succeeds with probability at least `Pr[Bad] / Q` in this comparison. An unused position counts as failure.

The cost of changing the receiver is therefore bounded by `Q` times the single-attempt GCM integrity bound, the cost of carrying the private test through the replacements, and the terms for hash collisions and predicting or repeating `cm*`.

**Conclusion.** After step 1 the receiver needs no record of the occupied slots. After steps 2 and 3 the entire sample consists of `P` independent uniform bytes, even when the two plaintext lengths imply different slot capacities and body offsets. Both alternatives use the same cutoff. Given the same observations so far, the next adaptive request therefore has the same distribution too. For each candidate, include both the cost of changing the receiver and the cost of replacing the sample. Count the shared steps in each bound. The conclusion is conditional on the assumptions above. Section 5.5 quantifies some of the losses.

**Outsider.** An insider can run any outsider using the same public keys and operations, withholding the extra seeds and signing key from it. The two plaintexts, transmitted length and receiver restriction are unchanged. The outsider's advantage therefore cannot exceed the insider's.

## Appendix C. Recipient privacy

Fix an honest sender and a plaintext. After seeing the public keys and making any initial requests, the adversary chooses two nonempty recipient sets `A` and `B` that fit the same transmitted length `P` (§B.2). Let `I = A ∩ B`. The sample is an encryption to either `A` or `B`. Equal sizes isolate identity privacy. Allowing different sizes also covers count privacy. Both comparisons reveal the slot capacity implied by `L` and `P`.

- **Outsider.** Every receiver in either set is protected. The adversary belongs to neither set.
- **Co-recipients.** The adversary controls one or more recipients in `I`. They may choose their own keys, pool their secrets and see the plaintext, sender, their own slot positions and `Z, k, a`. Every receiver whose membership differs is protected.

### C.1 Key separation and receiver simulation

**Common key hybrid.** Apply §B.4's key separation argument at key generation, before the adversary chooses `A` and `B`. Include the fixed sender and every honestly generated identity eligible to be a protected receiver, even those eventually in neither set. Their seeds remain secret in this comparison. Replace the §4.1 outputs once per distinct identity and keep the resulting keys fixed throughout. Use the same hybrid on both sides and leave adversary-generated keys unchanged.

**Signing oracle.** We take strong unforgeability under chosen-message attack (SUF-CMA) for hedged ML-DSA-87 against the §2.2 adversary as a primitive assumption [FIPS204, §§1 and 3.1]. The reduction generates the sender's ML-KEM key pair independently of the supplied ML-DSA verification key. It obtains signcryption and detached signatures from the same hedged signing oracle under `Label("signcryption")` (§5.4) and `DETACHED ‖ pkh(pk)` (§6.3), respectively.

**Receiver simulation.** For each alternative, change the receiver to reject every request carrying the sample's `cm`. Process other commitments normally. Use §B.4's handling of pending streams, commitment prediction and rejection at frame end. Here co-recipients know `a` and can seal manifests themselves, so the justification for rejection must come from the sender's signature.

By message binding (§5.5), the sample's `cm` fixes `Z` and the sender identity. The original signature fixes the digest, recipient region, lengths and root object. With the same keys, nonce and associated data, sealing the same lengths and signature reproduces the original manifest. The entire signed opening then matches, so §B.2 excludes the request.

Outside the commitment repetition and binding events bounded in §B.4, any other successful verification with that commitment requires a new valid signature. This uses strong unforgeability under the honest sender's key, including for a second signature on the same digest. Detached signatures use a separate context.

### C.2 Removing one recipient

Keep the key hybrid and simulated receiver from §C.1. Order the eligible receivers by key generation. On each side, consider them in that order and replace a slot with independent uniform filler only if its receiver belongs to that side's set outside `I`.

For each index, compare the experiments immediately before and after its slot replacement. They coincide whenever the chosen sets skip that index. The reduction embeds the target key at generation and handles requests from the start as in §B.4. Once the sets are known, it returns zero if the index is skipped and otherwise continues the comparison. This bounds the difference without conditioning on the adversary's choice.

Apply step 1 of §B.4, including its handling of requests with other commitments and the return to ordinary decapsulation. This uses the SPR-CCA argument with `S_compr`, the HKDF argument for recipient keys and the same AES assumption. Include the SPR-CCA reduction losses and `5δ` encoding term (§5.5), both HKDF losses, the wrap verification costs and both implicit rejection comparisons (§B.4). The wrap replacement must hold for known plaintext `Z`.

Compute the signature and sealed manifest from the resulting `R` in each comparison. Fixed `L` and `P` leave the layout unchanged (§5.1). With `r` recipients before removal, each placement of the remaining `r−1` recipients has exactly `s−r+1` extensions to the original set, one per free slot. The remaining placement is therefore uniform. Conditioning on the colluding recipients' positions leaves the others uniformly assigned among the remaining slots.

### C.3 Reduction to the intersection

Remove the recipients in `A ∖ I` on one side and `B ∖ I` on the other. Within the common key hybrid of §C.1, both sides now have exactly the same joint distribution of public keys, frames and simulated receiver responses. For nonempty `I`, the frame has the distribution of a fresh encryption to `I` under those keys at the original `P`. If `I` is empty, the entire recipient region is uniform filler. This intermediate distribution need not be a valid encryption under §6.1.

On each side, count key separation once per distinct identity in §C.1 and the receiver change once. For any chosen sets, exactly `|A △ B|` slots are removed across both sides. For adaptive selection, sum the single-recipient bounds over all eligible indices on each side. With `N` eligible receivers and a common per-index bound `ε`, this costs at most `2N·ε` across both sides. The argument covers both privacy targets, with no controlled common recipients in the outsider case.

## Appendix D. Sender anonymity

Fix the plaintext. After seeing the public keys and making any initial requests (§B.1), the adversary chooses two honestly generated sender identities, a nonempty set of protected receivers and a valid transmitted length `P`. It receives both signing keys. Either or both senders may be recipients. Their seeds and decapsulation keys remain secret. Both alternatives use the chosen receivers and `P`. Only the sender differs.

**Argument sketch.** The choice of sender affects the frame through the public key hash in §5.2 and the signature in §5.4. Compare each candidate to the same experiment by applying §B.4 through step 2. The common plaintext and transmitted length `P` give both candidates the same layout and exclusion cutoff (§B.2).

No seeds are disclosed here. As in §C.1, separate the keys of every eligible honest receiver at generation, before the adversary chooses the senders or receivers. Keep these keys fixed in both comparisons. The reduction knows the signing keys of all eligible receivers and generates the other honest identities normally, so it can disclose both chosen signing keys even when both senders are recipients.

Use §B.4's receiver simulation for each candidate. Reject requests carrying the sample's `cm` at frame end and preserve the handling of pending streams and other commitments. Message binding fixes the selected sender identity even if a request lists both senders. With the original manifest, a verifying request reproduces the excluded signed opening (§5.5). For a different manifest, carry the private test for `Bad` through the slot and message key replacements as in §B.4. This argument requires no signature unforgeability.

Apply step 1 in generation order as in §C.2. For each index, return zero in the reduction if the adversary omits that receiver. Otherwise replace its slot. Sum the bounds over all eligible receivers for both the adversary's guess and the private test for `Bad`. The common key hybrid lets us count key separation just once per eligible identity on each side.

After step 1 hides every copy of `Z`, apply step 2 with `Label("message") ‖ pkh(pk_S)` as the public HKDF `info`. The replacement values for `cm ‖ k ‖ a` are uniform and independent of the selected sender. Bound `Bad` under the independent manifest key before replacing the sealed manifest by uniform bytes. This last replacement hides the signature even given both signing keys.

The body can remain unchanged. It encrypts the same plaintext under an independent `k` with the same padding distribution (§5.3). Thus the frame, disclosed keys and simulated receiver responses have the same joint distribution for both candidates. Sum the key separation, receiver simulation and sample replacement costs through step 2 on each side, including the costs of tracking `Bad` as in §B.4. Step 3 and its CTR switching term are unnecessary here.

## Appendix E. Ciphertext pseudorandomness

After seeing the public keys and making any initial requests (§B.1), the adversary chooses an honest sender, a nonempty set of protected receivers, a plaintext and a valid `P`. Compare a fresh encryption with `P` independent uniform bytes. The comparison covers the entire frame, including all slots, filler and padding. For either sample, apply the receiver restriction in §B.2 using the layout of the candidate encryption.

**Argument sketch.** Apply §B.4 to the candidate encryption through all three steps. Use its adaptive receiver selection argument for both the adversary's guess and the private test for `Bad`. At each eligible index the reduction knows every honest sender's signing key, so it can sign for the chosen sender even when that sender is the target receiver. Count the receiver change and sample replacement costs for this one encryption, including the losses in §5.5.

**Restoring the receiver.** The sample is now uniform, but the simulator still rejects every request carrying its first 64 bytes `cm*`. Restore §6.2 subject to §B.2. Excluded requests still yield opaque rejection at frame end. For any other request carrying `cm*`, the first observable difference requires discovery to find a pair `(Z′, pk′)` whose §5.2 derivation starts with `cm*`. Otherwise §6.2 reports the same rejection at frame end. Preserve pending streams as in §B.4. At most `Q` requests have supplied a complete commitment before the sample (§B.1). Since `cm*` is uniform and independent of those commitments, the probability that any equals it is at most `Q·2^-512`.

To bound the probability of a match, use §B.4's HKDF comparison for the message keys. The HKDF distinguisher receives a real or random `cm* ‖ k* ‖ a*` for the chosen sender without learning `Z`. It uses only `cm*` in the sample and fills the remaining `P − 64` bytes independently at random. Run the simulated receiver and privately perform discovery on every request carrying `cm*`, without waiting to classify it under §B.2. Counting matches even on excluded requests only increases the bound. At the first match, compare the derived `k′ ‖ a′` with the withheld `k* ‖ a*`. Return one if they differ and zero if they agree or no match occurs.

- For the real branch, a separate binding reduction samples a uniform 32-byte `Z` itself and derives `cm* ‖ k* ‖ a*` for the chosen sender under §5.2. It runs the same test with exactly the real branch's distribution. If the test returns one, it outputs `(Z, pk_S)` and the first match `(Z′, pk′)`. Both yield `cm*`, and the different suffixes imply distinct input pairs. Message binding (§5.5) therefore bounds the probability of returning one, even for adversarial choices of acceptable sender keys.
- With a random derivation, the sample has exactly the uniform distribution above. The first match is independent of the withheld 64 bytes, so given a match the suffixes agree with probability `2^-512`.

The HKDF distinguishing advantage bounds the change in the probability of returning one between these branches. Thus restoring the receiver adds at most the message derivation distinguishing advantage, the binding failure probability and `(Q + 1)·2^-512` for prior commitments and accidental suffix equality. The resulting experiment uses the ordinary receiver with exactly the same exclusion cutoff as the encryption experiment.

## Appendix F. Authenticity, binding and consistency

### F.1 Outsider and insider authenticity

After seeing the public keys and making any initial requests (§B.1), the adversary selects one honest sender. It then receives the disclosures below and may continue making requests. There is no privacy exclusion on receiver requests. Count all acceptances under the selected sender, including those before selection. In §F.2 count every release on the same basis. Evaluate each event against the sender's records at that instant, even for an operation spanning selection.

The adversary succeeds if a receiver completes decryption or authentication under the selected sender's identity and that sender had not already produced the exact accepted frame for a recipient set including the selected receiver. This is strong unforgeability. A frame the sender never produced counts as a forgery even if the sender previously encrypted the same plaintext. An exact replay to an intended receiver is allowed.

- **Outsider authenticity.** The adversary receives no participant's secret key.
- **Insider authenticity.** The adversary receives every participant's seed except the sender's, as well as the sender's decapsulation key. The sender's seed and signing key remain secret even when the sender is a recipient.

**Insider argument.** For each eligible honest sender `S`, bound the joint probability that the adversary selects `S` and succeeds. The reduction targets `S` at key generation and handles requests from the start. It can stop at the first violation for `S` even before selection. Counting that event regardless of the eventual choice upper-bounds its contribution and lets the reduction report a forgery immediately. If another sender is selected before any such violation, the reduction returns zero before disclosing any secrets.

Apply §B.4's HKDF comparison for key generation to the hidden seed of `S` before publishing any keys. Replace both §4.1 derivations together by independent uniform inputs to ML-KEM and ML-DSA key generation. The reduction can now generate the KEM key pair of `S` independently of the supplied verification key. It generates all other honest identities normally and can run every receiver operation, including those with `S` as a receiver. When the adversary selects `S`, the reduction discloses `dk_S` and every other honest participant's seed.

**Signature.** Use the hedged ML-DSA-87 signing oracle and strong unforgeability assumption of §C.1. For every encryption by `S`, including those before sender selection, record the digest, signature, frame, `Z`, slot assignment and encapsulated shared secrets. At complete acceptance under the target sender, the receiver has verified `(d, σ)` in the signcryption context. If the pair is absent from the sender's records, the reduction has a strong forgery, including when only the signature is new. Detached signatures use a distinct context. If the pair is present, use a single matching record for all remaining checks.

**Exact frame.** By §5.5, the digest binds `cm`, both lengths, the recipient region and the root. The commitment binds the recovered `Z` and sender identity, fixing `k` and `a`. Under the same key, nonce and associated data, the only GCM ciphertext and tag that open to the recorded lengths and signature are those produced by sealing them [SP800-38D, Algorithms 4–5]. This fixes the signed opening even for an insider who knows `a`.

The lengths fix the tree shape and all offsets. Starting at the root, equal expected hashes force equal ciphertext bytes at each verified object except for a SHA-512 collision. Equal internal nodes decrypt under the same segment keys at the same offsets and therefore supply the same child hashes. Complete acceptance checks every leaf, including padding, and the exact frame boundary. This covers empty and single-leaf trees and authentication without leaf decryption (§6.2.1).

**Selected receiver.** The selected slot lies among the first `s` slots (§6.2). For an assigned slot, both the sender's recorded inputs and the receiver's inputs to the recipient derivation yield the same `rcm_i`. By §5.5 this commitment binds the shared secret and the complete recipient identity, even when identities share a key component. The selected receiver was therefore an intended recipient.

**Unused slots.** Filler has no assigned receiver. Bound the probability of matching its random commitment field by adapting Appendix E's test to the recipient derivation (§5.2). Number unused slots in the sender's encryptions in order of production and fix one index. For a fixed honest public key, obtain a real or random `rcm ‖ w` under a hidden uniform shared secret. Use only `rcm` for that slot's 64-byte commitment field, sample the rest of the filler independently and sign the resulting frame normally. At the first match on that slot, return one if the derived wrapping key differs from the withheld `w`. Return zero otherwise, including if the index is never reached or no match occurs.

- In the real branch a separate reduction samples the shared secret itself. Different wrapping keys exhibit distinct input pairs with the same recipient commitment (§5.5).
- In the random branch the filler has its ordinary distribution. The first match is independent of `w`, so the keys agree given a match with probability `2^-256`.

Sum the recipient derivation distinguishing advantage, commitment binding term and `2^-256` over all possible unused slot indices across the sender's encryptions. Outside these events and the failures above, acceptance reproduces an earlier frame for the selected receiver.

**Selection loss.** Let `ε_S` bound the probability of a violation in the reduction for `S`, including key separation, strong unforgeability, binding, collisions and unused slots. Summing over the disjoint choices of sender bounds insider success by `Σ_S ε_S`. With `N` eligible senders and a common bound `ε`, this is at most `N·ε`.

**Outsider argument.** An insider can run an outsider, select the same sender when the outsider does and withhold the extra seeds and `dk_S`. The public keys, available operations and acceptance condition are unchanged. The insider bound already accounts for adaptive sender selection and applies directly to the outsider.

### F.2 Incremental authenticity

Apply both authenticity targets at every release. All metadata and plaintext authenticated so far in one operation must agree with a single earlier encryption by the claimed sender to the selected receiver. Match the signed opening (§B.2), identities, slot position, lengths and every released byte at its claimed plaintext offset. This includes metadata released before the first plaintext byte and successful empty ranges.

A later rejection or an early stop leaves those obligations intact. A range read makes no claim about unread subtrees. Only complete acceptance requires the entire frame to match.

**Argument sketch.** Run the insider reduction of §F.1 and check each release as it occurs, starting with the initial requests. Keep the same record across sender selection for any operation already in progress. By the first release, §6.2 has verified the signature over the reconstructed digest. If the sender's records at that instant contain no matching `(d, σ)`, the reduction has a strong forgery. Otherwise fix one matching record for the rest of this operation, even as other requests add records.

**Opening and metadata.** The signed opening and selected receiver arguments in §F.1 need only the bytes already checked. Outside the binding, collision and unused slot events, the opening matches the record exactly and the sender assigned the selected slot to the selected receiver. This fixes both identities, the slot position, `P`, `L`, the root and `k`. It covers a metadata-only release. An empty range also checks the frame length and the requested offset against the authenticated lengths (§6.2.2).

**Plaintext.** Follow the path from the signed root to each leaf used for a release. At the first object differing from the record, the expected hash still agrees with the record, so successful verification gives a SHA-512 collision. Otherwise each verified internal node decrypts at the same segment offset under the same key and supplies the recorded child hashes. This applies equally to the sequential stack and to range paths, including cached hashes and reverified reads.

The receiver verifies the entire leaf and decrypts from that same buffer. The authenticated layout fixes the keystream position and plaintext offset of every released byte (§§5.3, 6.2.2). Thus each release extends agreement with the same record, regardless of how the remaining input is chosen or whether it arrives. The reduction can stop at the first inconsistent release. The sender selection loss and outsider argument carry over from §F.1.

### F.3 Binding and consistency

These targets allow a malicious sender and adversarially chosen well-formed keys, including keys with shared components.

- **Recipient binding.** Given the same slot bytes and `cm`, it should be infeasible to exhibit two distinct receiver identities that both pass the recipient commitment and unwrap checks (§6.2).
- **Message binding.** It should be infeasible to exhibit two different pairs `(Z, pk_S)` that yield the same `cm` (§5.2).
- **Multi-recipient consistency.** Any two complete acceptances of the same frame under §6.2 or §6.2.1 should agree on the sender identity, `Z` and underlying plaintext, even with different receiver and acceptable sender lists. For authentication alone, compare the plaintext that decryption would yield. The receiver can still skip leaf decryption. The selected receivers may differ. Other receivers may reject.

**Argument sketches.** Both commitments use the full first block of HKDF-Expand (§5.2). Under SHA-512 collision resistance against the §2.2 adversary, §5.5 binds each commitment to its 32-byte input secret and the complete public key for that derivation. This applies even when the sender chooses the inputs.

**Recipient binding.** Two successful openings of the same slot must reproduce its `rcm_i`. By §5.5 the two decapsulation results must agree, as must both components of the receiver identity `ek ‖ vk`. The wrapping key `w_i` is then fixed. With the same `cm ‖ rcm_i`, nonce and wrapped bytes, both successful unwraps return the same `Z`.

**Message binding.** Two distinct pairs `(Z, pk_S)` giving the same `cm` would yield a SHA-512 collision in `pkh`, HKDF-Extract or the first expand block (§5.5). Thus a successful commitment check fixes both the sender identity and `Z`, and hence the remaining outputs `k` and `a`.

**Multi-recipient consistency.** Two receivers may select different slots, but both must reproduce the same frame's `cm`. Message binding therefore gives them the same sender identity, `Z`, `k` and `a`. Opening the same manifest under `a` with the same nonce and associated data gives identical lengths. These fix the body offset, tree shape and leaf boundaries (§§5.1–5.3).

Both receivers consequently use the same segment keys and keystream positions on identical ciphertext bytes. Taking the first `L` bytes of the concatenated decrypted leaves gives the same plaintext, including when `L = 0`. This also fixes the plaintext for a receiver that skips leaf decryption (§6.2.1). The argument requires neither an honest sender nor signature unforgeability.
