# Actual Trash — Protocol Design (v1)

Status: draft.

The key words "MUST" and "MUST NOT" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## 1. Goals

Actual Trash is a public-key protocol for encrypting and signing files. The command and protocol identifier are both `actual-trash`.

- **Fixed suites.** Each version fixes the algorithms and encodings. Protocol labels separate versions (§8).
- **Post-quantum only.** The public-key algorithms are exclusively post-quantum. CNSA 2.0 [CNSA2] guides the choice of algorithms but is not a compliance requirement.
- **Standard primitives** wherever one exists.
- **Signcryption.** Encrypt once for all recipients. Target multi-user, multi-recipient insider confidentiality (IND-CCA) and insider strong unforgeability.
- **Identity privacy.** Hide the sender and recipient keys from outsiders and the other recipient keys from each recipient. The version, block count and exact body length are public.
- **Streaming encryption.** The sender can encrypt a body of unknown length in one pass.

### 1.1 Operations

1. **Encrypt** to one or more recipients. Every message requires a sender signature.
2. **Detached signature** over a file.

### 1.2 Non-goals

- Forward secrecy. Compromising a recipient's secret key exposes every message ever sent to that key.
- Deniability. A recipient can share the sender's signature with others.
- Hiding the format, block count or body length.
- Hiding what a receiver's timing reveals (§2.2).
- Resilience to a broken random bit generator (RBG).
- Replay protection and signed timestamps.
- Key fingerprints, key distribution, trust models, revocation and expiry.
- Interoperability with OpenPGP or between protocol versions.
- A text encoding (armor) for messages.

## 2. Security properties

These are the security targets for the multi-recipient signcryption tag-KEM in §5 and its use for file encryption. Sender and recipient identities are the public key bytes `pk = ek ‖ vk`, excluding the self-signature (§4.2). One person can control several identities.

| Property | Target |
|---|---|
| Insider confidentiality | Even given the sender's signing key and access to decryption, an adversary cannot distinguish encryptions of equal-length bodies to the same honest recipients. The exact challenge message is excluded at every challenge recipient. |
| Insider strong unforgeability | Even a co-recipient who knows the master secret `Z` cannot produce a byte string accepted as an honest sender's message unless that sender previously emitted those exact bytes for a set containing the accepting recipient key. |
| Sender anonymity | For the same body and recipient keys, an outsider given both candidate senders' ML-DSA signing keys and adaptive access to decryption cannot distinguish which sender encrypted the message. An accepting recipient learns the sender's public key. |
| Recipient anonymity | For the same sender, body and block count, an outsider cannot distinguish two sets of recipient keys. |
| Recipient privacy | For the same sender, body and block count, even a recipient cannot distinguish two recipient sets that agree on the membership of every key it controls. |
| Key binding | Each recipient commitment binds its block to the recipient's full public key. The message commitment and signature bind the message to the sender's full public key. Neither binding proves possession of both corresponding secret keys. |
| Multi-recipient consistency | Even for a malicious sender, all recipients who accept the same bytes agree on the sender, master secret and body. The sender may cause some recipients to reject. |

Confidentiality assumes honestly generated recipient keys and secret recipient decryption keys. The sender's seed yields both the signing key and the decryption key. Disclosure of the seed therefore also exposes messages addressed to the sender.

Anonymity and recipient privacy assume honest generation of the candidate keys and no observable replay outcome (§2.2). In the recipient comparisons, the adversary lacks the private keys of recipients whose membership differs. With adaptive access to decryption in those comparisons, the challenge sender must also be honest and its signing key secret (Appendix C).

In the sender comparison, all seeds and decapsulation keys remain secret, even when a candidate sender is also a recipient. The exact challenge message is excluded at every recipient (Appendix D).

Authenticity assumes an honest sender key. Consistency allows any well-formed keys. All targets assume the release and error rules in §6.2.

### 2.1 Assumptions

The adversary may perform quantum computation but makes classical queries to the protocol and pseudorandom function (PRF) oracles.

- **ML-KEM-1024.** Assume IND-CCA security and negligible probability `δ` that honest decapsulation fails to recover the encapsulated secret [FIPS203, §3.2]. For recipient anonymity and privacy, also assume that an ML-KEM ciphertext hides which of two honestly generated encapsulation keys was used, under chosen-ciphertext attack [CRYPTREC, §4.2].
- **ML-DSA-87.** Assume strong unforgeability under chosen-message attack with strict verification. The same key produces the public deterministic self-signature and hedged signatures for signcryption and detached signing, each in a distinct context. The assumption covers this combination. For detached signatures (§6.4), also assume exclusive ownership and message binding. Both properties rely on collision resistance of ML-DSA's internal SHAKE256 hashes [RFC9881, §9].
- **AES-256-GCM.** Assume nonce-respecting IND-CPA confidentiality and INT-CTXT integrity covering both ciphertext and associated data [RFC9771, §4.2]. Appendix B needs at most one encryption per independent uniform key, with potentially many verification attempts. Agreement and recipient binding rely on the commitments in §5.4 and require neither GCM key commitment nor full commitment [RFC9771, §4.3].
- **SHA-512.** Assume collision resistance for the transcript and commitment binding arguments (§5.4).
- **HMAC-SHA-512 for extraction.** Assume multi-user swap-PRF security of `F_X(s) = HMAC-SHA-512(s, X)` for independent uniform 32-byte secrets `X` and fixed-length 64-byte public inputs `s`. HKDF-Extract uses only the all-zero input `s` [RFC5869, §2.2].
- **HMAC-SHA-512 for expansion.** Assume multi-user PRF security of `G_K(m) = HMAC-SHA-512(K, m)` for independent uniform 64-byte keys `K`. Appendix B.2 derives joint pseudorandomness of the v1 key schedules from these two HMAC assumptions.
- **AES-256-CTR.** Assume multi-user pseudorandom permutation (PRP) security of AES-256 under independent uniform keys. Rekeying every 1 MiB limits each segment key to 2^16 AES blocks. For at most 2^28 segments, the permutation-to-function switching term is bounded by `2^28 · (2^16)² / 2^129 = 2^−69` per message. This term accumulates across messages. Appendix B.5 accounts separately for key derivation and AES PRP security.
- **Randomness.** The operating system's random bit generator (RBG) is sound (§7).

For recipient privacy with adaptive decryption queries, Appendix C also assumes that a fresh encapsulation for an independent key passes the ML-KEM re-encryption check with negligible probability under the candidate key, and that `ct ↦ J(z ‖ ct)` is a PRF for uniform secret `z`. Section C.3 motivates both assumptions and explains where they enter the argument.

Backendal et al. [BBGS23, Theorems 10–11] analyze both HMAC properties in the standard model under assumptions on the underlying compression function. Zhou et al. [ZCJ+26, §6] give multi-user bounds with quantum access to an idealized hash function and classical PRF queries. For SHA-512's 128-byte block size, the 64-byte salt falls within the 127-byte limit in [ZCJ+26, Theorem 6.5]. We assume both properties for HMAC-SHA-512.

[BjD06, §3] describes how to combine a signcryption tag-KEM with a passively secure data encryption mechanism (DEM). Its composition result covers one sender and one receiver. Its tag-KEM confidentiality game gives the adversary a real or random candidate payload key before it chooses the tag. In §5 that key is `k`, and the master secret `Z` stays private. Appendix B sketches the confidentiality argument for a fixed set of recipients with the sender's signing key disclosed.

### 2.2 Known limitations

- **Metadata.** The block count and message length reveal the exact body length (§5). A malicious sender can repeat a recipient or supply unusable blocks, so the count need not equal the number of distinct recipients.
- **Timing.** Even a rejected message can reveal membership, block position or acceptable senders through timing. A block can open independently of the other blocks and the trailer.
- **Replay and reflection.** A genuine message remains valid on replay, including when sent back to a sender who was also a recipient. A receiver's response can reveal membership or the sender's identity.
- **Unlisted senders.** A recipient's block may open even though no acceptable sender matches `cm`. In that case Decrypt rejects the message.
- **Detached signatures.** The signature covers file contents alone. It provides no binding to a name, version or time and no rollback protection.
- **Signing keys.** The checks in §4.2 do not establish honest key generation. A degenerate verification key or a disclosed signing secret can make attribution meaningless. Without timestamps, signatures made before and after a compromise are indistinguishable.

## 3. Primitives

| Role | Algorithm | Standard |
|---|---|---|
| KEM | ML-KEM-1024 | [FIPS203] |
| Signatures (message and detached) | ML-DSA-87, pure, default hedged mode | [FIPS204] |
| Public key self-signature | ML-DSA-87, pure, deterministic mode | [FIPS204] |
| AEAD (recipient blocks, signature, secret key at rest) | AES-256-GCM, 96-bit nonce, 128-bit tag | [SP800-38D] |
| Stream cipher (payload) | AES-256-CTR with HKDF-SHA-512 rekeying every 1 MiB | [FIPS197], [SP800-38A], [RFC5869] |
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
NAME         = "actual-trash"
PROTO        = NAME ‖ "-v1"
VERSION      = 0x01
MAX_BLOCKS   = 1024
MAX_LENGTH   = 2^48 bytes            ; maximum body length
SEGMENT_SIZE = 2^20 bytes            ; 1 MiB
ARGON2       = Argon2id v0x13, 16-byte salt, 32-byte tag, no secret,
               empty associated data, costs m, t and p from §4.3

P(purpose)   = PROTO ‖ " " ‖ purpose ; message and detached signature labels (version-bound)
K(purpose)   = NAME  ‖ " " ‖ purpose ; key labels (version-independent, §4)

pkh(pk)      = SHA-512(pk)           ; pk = ek ‖ vk
```

Quoted strings in cryptographic expressions denote ASCII bytes.

- `|x|` is the length of `x` in bytes. In particular, `|msg|` is the total length of a message and `|body|` the length of its plaintext.
- `u8`, `u16`, `u32`, `u64`, `u96` and `u128` are big-endian unsigned integers.
- `‖` denotes concatenation.
- Lengths and offsets use exact integer arithmetic.
- `HKDF` denotes HKDF-SHA-512 [RFC5869] with an empty salt in all calls.

**Segmentation.** The DEM and `Digest` divide `X` into consecutive nonempty segments `X_0` through `X_{n−1}` of `SEGMENT_SIZE` bytes. Only the last segment may be shorter. Empty input has no segments.

**Digest.** Each segment is hashed independently. The single bytes `0x00` and `0x01` separate the inner and outer hash domains, so no segment hash input can equal an outer hash input.

```
h_j               = SHA-512(0x00 ‖ X_j)
Digest(prefix, X) = SHA-512(0x01 ‖ prefix ‖ h_0 ‖ … ‖ h_{n−1})
```

Signcryption uses the header as the prefix and the ciphertext as `X`. Detached signatures use the empty prefix and the file as `X`. The prefix is never segmented. For empty input, `Digest(prefix, "") = SHA-512(0x01 ‖ prefix)`. The domain bytes and segment digests are not transmitted.

Within each operation the prefix boundary is unambiguous. The remaining bytes of the outer hash input split uniquely into 64-byte digests in segment order. If two distinct `(prefix, X)` pairs for that operation yield the same digest, there is a SHA-512 collision at one of the two levels.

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
| Recipient block | 1680 (1568 + 64 + 32 + 16) |
| Header | 67 + 1680·r |
| Trailer | 4643 (4627 + 16) |
| Smallest message (one recipient, empty body) | 6390 |
| Largest message (1024 recipients, maximum body) | 2^48 + 1725030 |
| Detached signature | 4627 |

## 4. Keys

Protocol versions that use the same algorithm pair share keys and self-signatures. Changing either algorithm requires a new key format. Protocol labels separate messages and detached signatures across versions (§8).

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

A message occupies one file or externally delimited byte sequence. The first byte is the version and the next two bytes give the recipient block count `r`.

```
msg     = header ‖ C ‖ trailer
header  = u8(VERSION) ‖ u16(r) ‖ cm ‖ block[0] ‖ … ‖ block[r−1]
h       = 67 + 1680·r
|C|     = |body|
|msg|   = 4710 + 1680·r + |body|
```

A v1 message MUST have version `0x01`, `1 ≤ r ≤ MAX_BLOCKS` and `h + 4643 ≤ |msg| ≤ h + 4643 + MAX_LENGTH`.

The header occupies the first `h` bytes. Each 1680-byte block contains a 1568-byte ML-KEM ciphertext, a 64-byte recipient commitment and a 48-byte wrapped secret. The trailer occupies the last 4643 bytes. All bytes between the header and trailer form `C`, which may be empty. There is no padding or encoded body length.

The signcryption tag-KEM encapsulates one payload key `k` for all recipients. Its encapsulation is the pair `(header, trailer)`. Its tag `τ` is the entire ciphertext `C`, distinct from the 16-byte authentication tags that GCM appends. Only the trailer depends on `τ`, so the sender can emit the header before reading the body.

### 5.1 Sym — prepare the encapsulation

Each recipient block wraps the same fresh master secret `Z`. The sender and recipients derive the message commitment `cm`, payload key `k` and trailer key `a` from `Z` and the sender's public key `pk_S`. Only `k` goes to the DEM.

```
Z ← RBG(32)
cm ‖ k ‖ a = HKDF(IKM=Z, info=P("message") ‖ pkh(pk_S), L=128)
```

The first 64 bytes of the HKDF output form `cm`, the next 32 form `k` and the last 32 form `a`.

For each recipient `R` in position `i` (§6.1), Sym generates an independent encapsulation. The first 64 bytes of the HKDF output form the recipient commitment `rcm_i` and the last 32 form the wrapping key `w_i`.

```
(ss_i, ct_i) = ML-KEM.Encaps(ek_R)
rcm_i ‖ w_i  = HKDF(IKM=ss_i, info=P("recipient") ‖ pkh(pk_R), L=96)
wrapped_i    = AES-256-GCM.Seal(w_i, u96(0), cm ‖ rcm_i, Z)
block[i]     = ct_i ‖ rcm_i ‖ wrapped_i
```

Sym supplies `(header, a, sk_S)` as single-use state to Encap.

### 5.2 DEM and Encap — encrypt and authenticate

`DEM(k, X)` uses the segmentation in §3.1. Empty input yields empty output.

```
k_j       = HKDF(IKM=k, info=P("segment") ‖ u64(j), L=32)
Y_j       = AES-256-CTR(k_j, X_j)
DEM(k, X) = Y_0 ‖ … ‖ Y_{n−1}    ; n segments
```

CTR preserves segment lengths and XORs each segment with its keystream, so `DEM(k, DEM(k, X)) = X`.

```
C       = DEM(k, body)
τ       = C
d       = Digest(header, τ)
σ       = ML-DSA-87.Sign(sk_S, d, ctx=P("signcryption"))
trailer = AES-256-GCM.Seal(a, u96(0), d, σ)
```

Encap MUST NOT reuse its state, even after failure.

### 5.3 Decap — recover and verify

A block `i`, receiver identity `R` and acceptable sender `S` match if both commitment checks succeed and the wrap opens.

```
ss_i          = ML-KEM.Decaps(dk_R, ct_i)
rcm_i′ ‖ w_i  = HKDF(IKM=ss_i, info=P("recipient") ‖ pkh(pk_R), L=96)
require rcm_i′ = rcm_i
Z             = AES-256-GCM.Open(w_i, u96(0), cm ‖ rcm_i, wrapped_i)
cm′ ‖ k ‖ a   = HKDF(IKM=Z, info=P("message") ‖ pkh(pk_S), L=128)
require cm′ = cm
```

For the match defined in §6.2, Decap authenticates the transcript with `τ = C`.

```
d = Digest(header, τ)
σ = AES-256-GCM.Open(a, u96(0), d, trailer)
require ML-DSA-87.Verify(vk_S, d, σ, ctx=P("signcryption"))
```

Decap returns `k` only if the trailer opens and the signature verifies. Otherwise it rejects the message.

### 5.4 What binds the message

- **Transcript.** The first three bytes determine the header length. Thus `Digest(header, τ)` binds the version, count, message commitment, ordered recipient blocks and entire ciphertext (§3.1).
- **Commitments.** Both `cm` and `rcm_i` use the entire first HKDF-Expand block, `T(1)`. The keys come from `T(2)`. For fixed-length HMAC keys and full SHA-512 outputs, a collision in distinct (key, message) pairs implies a collision in the outer or inner SHA-512 invocation. Applying this to Expand, Extract and `pkh` binds `cm` to `(Z, pk_S)` and `rcm_i` to `(ss_i, pk_R)` [RFC2104] [RFC5869].
- **Agreement.** Barring a SHA-512 collision, every match gives the same `Z`, sender, `k` and `a`. The common header fixes the ciphertext boundaries, so every accepting recipient recovers the same body.
- **Recipient binding.** Matching the same block under two distinct public keys would require a collision in `rcm_i`, even if the keys share `ek_R` or the recipient knows `Z` and `w_i`. Each wrap authenticates `Z` with `cm ‖ rcm_i` as associated data. The signed transcript binds the block's position and the other blocks.
- **Insider strong unforgeability.** A co-recipient knows `Z` and can seal a trailer. Unless the accepted pair `(d, σ)` is a strong forgery, the honest sender previously produced `σ` by signing `d` in the signcryption context. Barring a hash collision, `d` fixes the original header and ciphertext, and `cm` fixes the sender and `Z`. This fixes `a`, so deterministic GCM sealing with the same nonce, digest and signature reproduces the original trailer. The accepted bytes are therefore exactly those the sender emitted. Recipient binding identifies the accepting key as the one for which the sender created the matching block.
- **Holders of the signing key.** Sealing the signature hides it from outsiders. Using `d` as associated data binds the trailer to the transcript under `a`. Even someone who can sign and knows the payload key `k` still needs to authenticate the trailer under `a`.

## 6. Procedures

An operation MUST fail on invalid input or a read or write error. Partial output MUST NOT be reported as complete.

### 6.1 Encrypt(sender seed, recipient public keys, body)

The list of `r` recipient keys MUST contain only well-formed keys and no duplicates. Encrypt requires `1 ≤ r ≤ MAX_BLOCKS` and `|body| ≤ MAX_LENGTH`. The body length need not be known in advance.

The sender key pair is derived from the seed (§4.1). Encrypt returns the message defined in §5 using Sym (§5.1) and Encap (§5.2). Each recipient appears exactly once in a uniformly random permutation. The sender receives a block only if included in the recipient list.

### 6.2 Decrypt(recipient seeds, acceptable sender public keys, msg)

Decrypt requires a message framed according to §5, at least one receiver identity and at least one acceptable sender. Each identity is the key pair derived from a supplied seed (§4.1). Every acceptable sender key MUST be well-formed (§4.2).

The caller MUST supply a seekable input and keep its contents and length unchanged throughout decryption. For a stream, the message extends from the current position to the end of the supplied input. Decrypt authenticates the message on the first pass and relies on the same ciphertext being available on the second. If the input changes between passes, decryption can succeed and return unauthenticated plaintext.

Among the matches defined in §5.3, the earliest block in wire order takes precedence, followed by identity order and then acceptable sender order in the supplied lists. Duplicate identities or acceptable keys have no effect.

Decrypt MUST reject if there is no match or if Decap fails for the selected match. By §5.4 all matches give the same verification inputs. On success Decrypt returns `body = DEM(k, C)` (§5.2), the sender's public key `pk_S` and the matching identity's public key `pk_R`.

Decrypt MUST authenticate the entire message before decrypting the payload `C`. Decrypt MUST NOT release plaintext, the claimed sender, the matching identity or the block position before acceptance.

All message rejections visible to a potential attacker MUST give the same opaque error. This includes malformed or truncated messages, empty key lists, missing matches and failed authentication. Implementations may report operational I/O failures separately, including read, seek, write and flush errors.

### 6.3 Sign(seed, file)

Sign requires `|file| ≤ 2^64 − 1` bytes. The smaller `MAX_LENGTH` limit applies only to encrypted bodies.

```
pk  = ek ‖ vk, re-derived from seed (§4.1)
ctx = P("detached-sig") ‖ pkh(pk)                      ; 92 bytes
d   = Digest("", file)
σ   = ML-DSA-87.Sign(sk, d, ctx)
signature = σ                                          ; exactly 4627 raw bytes
```

FIPS 204 §5.4 permits hashing at the application level. The digest commits to the entire file (§3.1).

### 6.4 Verify(acceptable signer public keys, file, signature)

Verify requires `|file| ≤ 2^64 − 1` bytes, a nonempty ordered list of well-formed public keys (§4.2) and a signature `σ` of exactly 4627 bytes. It returns the first key `pk = ek ‖ vk` for which the following holds, or rejects if none qualifies.

```
ML-DSA-87.Verify(vk, Digest("", file), σ, P("detached-sig") ‖ pkh(pk))
```

Including `pkh(pk)` in the context binds both `ek` and `vk`. Distinct context labels separate detached signatures from message signatures.

## 7. Randomness

The operating system's RBG supplies fresh randomness for each seed, Argon2id salt, `Z`, recipient permutation, ML-KEM encapsulation and ML-DSA `rnd` for message and detached signatures. Only public key self-signatures use deterministic signing (§4.2). An RBG failure or short read MUST fail the operation.

Reusing `Z` with the same sender repeats `cm`, the CTR keystream at every shared segment index and the trailer GCM key and nonce, regardless of recipient list or body length. Any recipient holding `Z` can derive the keys again. Reusing an encapsulation for the same recipient repeats `rcm_i`, the wrapping key and the GCM nonce. Neither interrupted writes nor retries permit reuse.

## 8. Versioning

The signed transcript covers the version byte. The `P` labels bind the message key schedule and the signcryption and detached signature contexts to v1. Detached signatures carry their version only in the context.

Key derivation and public key self-signatures use version-independent `K` labels (§4). Accepting older versions exposes shared keys to those versions' weaknesses. The at-rest format (§4.3) has its own version.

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

### Papers and reports

- **[BBGS23]** M. Backendal, M. Bellare, F. Günther and M. Scarlata. *When Messages Are Keys: Is HMAC a Dual-PRF?* CRYPTO 2023, full version. https://eprint.iacr.org/2023/861
- **[BjD06]** T. E. Bjørstad and A. W. Dent. *Building Better Signcryption Schemes with Tag-KEMs*. PKC 2006. https://eprint.iacr.org/2005/405
- **[CRYPTREC]** PQShield. *CRYPTREC: ML-KEM Evaluation Report*, §4. https://www.cryptrec.go.jp/exreport/cryptrec-ex-3502-2025.pdf
- **[MX23]** V. Maram and K. Xagawa. *Post-Quantum Anonymity of Kyber*. Cryptology ePrint Archive, 2022/1696. https://eprint.iacr.org/2022/1696
- **[ZCJ+26]** B. Zhou, J. Chen, H. Jiang, R. Chen and Y. Zhao. *Tightly Secure and Modular Post-Quantum TLS Handshakes*. Cryptology ePrint Archive, 2026/2864. https://eprint.iacr.org/2026/2864

## Appendix A. Test vectors

Each vector gives the operation's inputs and expected result, including rejection where applicable. Integers are big-endian hexadecimal.

| Operation | Inputs |
|---|---|
| Key generation | Seed |
| Public key validation | Encoded signed public key |
| Secret key at rest | Seed, passphrase bytes, Argon2id costs and salt |
| DEM | Payload key `k` and body |
| Encrypt | Sender seed, recipient keys in shuffled order, body, `Z`, ML-KEM input `m` per block and ML-DSA `rnd` |
| Decrypt | Ordered receiver seeds, ordered acceptable sender keys and message bytes |
| Sign | Signer seed, file and ML-DSA `rnd` |
| Verify | Ordered acceptable signer keys, file and signature |

Key generation vectors include `pk`, `σ_pk` and the encoded signed public key. Validation vectors cover missing and invalid self-signatures and changes to either key component. Encrypt vectors check that two entries with the same `pk` and different valid self-signatures are rejected as duplicate recipients.

The [standalone DEM vector](vectors/dem.txt) uses a body of `SEGMENT_SIZE + 33` bytes. It records the first two segment keys, the first 33 ciphertext bytes of each segment and the SHA-512 checksum of the complete ciphertext. It also gives the key for the last permitted segment index, `2^28 − 1`.

Encryption and detached signing vectors include each segment digest `h_j`, the final digest `d` and σ. Both cover input lengths of 0, `SEGMENT_SIZE − 1`, `SEGMENT_SIZE`, `SEGMENT_SIZE + 1` and `2·SEGMENT_SIZE` bytes. The two full segments of `X` in the last case are distinct.

Encryption vectors also include `cm`, `k`, `a`, each `ss_i`, `rcm_i`, `w_i` and `wrapped_i`, each segment key `k_j`, the serialized header and the trailer. The header contains each `ct_i`. The checked-in fixtures record SHA-512 checksums of `C` and the complete message. The [vector generator](vectors/README.md#reproduction) writes both byte strings to binary files when run with `--output`.

## Appendix B. Insider confidentiality of the tag-KEM

This informal sketch adapts the game in [BjD06, §3.2] to one sender and a fixed set of `r` honest recipients. The main question is how to answer decapsulation queries that reuse parts of the challenge. The simulator below is only a device for the argument. Implementations follow §§5–6.

### B.1 Challenge and oracles

An asterisk marks challenge values. The adversary knows the public keys and the sender's ML-DSA signing key `sk_S`. Every recipient's seed and decapsulation key remain secret, including the sender's if the sender is a recipient.

Since the recipient set is fixed, the challenger can run challenge Sym (§5.1) privately before the first oracle query. This changes no observable distribution and lets the simulator recognize challenge ciphertexts from the outset.

1. At the adversary's request, the challenger gives it either `k*` or an independent uniform 32-byte key, chosen by a fair coin. The challenge state stays private.
2. The adversary chooses `τ*`. The challenger runs Encap once and returns `(header*, trailer*)`.
3. The adversary guesses which key it received.

The adversary can make adaptive queries before, between and after the first two steps. An ordinary Sym query returns a fresh payload key and stores the corresponding state separately from the challenge. An ordinary Encap query consumes that state and returns the encapsulation for a supplied tag.

Decapsulation queries specify a header, tag, trailer, an ordered list of receiver identities from the fixed set and an ordered list of acceptable senders. The oracle follows the selection and error rules in §6.2, returning the payload key and matching identities on success or `⊥` on rejection. Timing is outside the model (§2.2).

After step 2, only the exact triple `(header*, τ*, trailer*)` is excluded at every challenge recipient, regardless of the supplied lists.

### B.2 Replacing HKDF outputs

Let `X` be an independent uniform 32-byte secret. Once the experiment uses `X` only through its v1 HKDF calls, we can replace their outputs jointly with independent uniform strings, one per distinct `info` value. Repeated calls with the same `X` and `info` reuse the same string. Each v1 label fixes the output length.

First replace `PRK = HMAC-SHA-512(0^512, X)` with a uniform 64-byte key by swap-PRF security (§2.1). Use the same replacement for every expansion from that input. Then replace HMAC under `PRK` with a random function by ordinary PRF security. The longest v1 expansion uses two blocks [RFC5869, §2.3].

```
T(1) = HMAC-SHA-512(PRK, info ‖ 0x01)
T(2) = HMAC-SHA-512(PRK, T(1) ‖ info ‖ 0x02)
```

The final byte separates the two calls. For each block number, distinct `info` values give distinct inputs because the prefix is either empty or exactly 64 bytes. The second call therefore evaluates the random function at a fresh input even given `T(1)`. Publishing `T(1)` as a commitment leaves `T(2)` uniform in this experiment. Truncating a block or splitting it into disjoint fields preserves joint uniformity.

**First application (§4.1).** For each honest identity, replace `d ‖ z` and `ξ` with independent uniform strings under the two key generation labels. The experiment never discloses the seed. The simulator can now pair an ML-KEM challenge public key with an independently generated ML-DSA key pair, produce the §4.2 self-signature and disclose `sk_S` even if the sender is a recipient.

### B.3 Simulating decapsulation

Starting with the first query, partition well-framed decapsulation queries by the message commitment. Two private flags, initially clear, record events that could make the simulation diverge from real decapsulation. Setting a flag never changes an answer.

| Query | Simulated answer | Event to record |
|---|---|---|
| `cm = cm*` | Reject the whole query. | Set `BadTrailer` if GCM under `a*` accepts a pair `(Digest(header, τ), trailer)` that challenge Encap has not already produced. |
| `cm ≠ cm*` | Skip each pair of a challenge ciphertext `ct_i*` and its corresponding receiver `R_i`, wherever it occurs. Continue the ordinary search in §6.2 order. | Set `BadWrap` if a skipped pair has `rcm = rcm_i*` and its wrap opens under `w_i*` with associated data `cm ‖ rcm`. |

**Same commitment.** By §5.4, every real match gives `Z*`, the challenge sender and therefore `a*`, regardless of which match comes first. The trailer monitor checks GCM even if no block matches or the signature would fail. Before challenge Encap, any successful opening sets the flag. Afterward, reusing the original `(d*, trailer*)` requires the original header and tag or a digest collision. The original triple is excluded.

**Different commitment.** For a skipped pair, honest ML-KEM decapsulation recovers `ss_i*` except on a correctness failure. A match then requires the challenge recipient commitment and a valid wrap under changed associated data. If no skipped pair matches, the first match among the remaining pairs is unchanged. In particular, a query containing a copied ciphertext can still succeed through another block.

Fix either value of the challenge coin. Let `Real` and `Sim` denote the adversary's output bit with ordinary and simulated decapsulation, respectively. Both experiments use the independent key generation inputs from §B.2. The message and recipient commitments still use the original construction, so §5.4 applies. With the same randomness, the answers agree until a flag is set, a binding collision occurs or a challenge encapsulation fails to decapsulate correctly. Thus

```
|Pr[Real = 1] − Pr[Sim = 1]|
    ≤ Pr_Sim[BadWrap ∨ BadTrailer] + ε_binding + ε_correctness
```

Here `ε_binding` bounds the probability of a commitment or transcript digest collision. A union bound over the `r` challenge encapsulations gives `ε_correctness ≤ r · δ`. Under the heuristic estimate `δ ≈ 2^−174.8` [FIPS203, §3.2, Table 1], the resulting bound at 1024 recipients is about `2^−164.8` per challenge.

### B.4 Bounding the two events

For each value of the challenge coin, track the adversary's guess and the flags together. Each replacement changes the probability of any event on these bits by at most the corresponding distinguishing advantage. This lets us bound both the flag probabilities in §B.3 and the change in the simulated adversary's output probability. Once an event's probability is bounded, we can stop tracking it because the oracle never consults the flag.

1. **Replace the challenge shared secrets.** Apply ML-KEM IND-CCA one recipient at a time. The simulator receives the challenge ciphertext and a real or random shared secret. It can derive the wrap and evaluate `BadWrap` from that candidate. Neither branch in §B.3 needs to ask the underlying ML-KEM oracle to decapsulate its challenge ciphertext under the target key. Other ciphertexts under that key use the ordinary ML-KEM oracle.
2. **Replace the recipient HKDF outputs.** Each uniform `ss_i*` now appears only in the recipient derivation. Apply §B.2 to replace each `rcm_i* ‖ w_i*` with 96 uniform bytes. Both values remain available to the wrap monitor.
3. **Bound `BadWrap`.** Each independent wrapping key has authenticated one wrap. Every monitored attempt uses different associated data because `cm ≠ cm*`. A successful opening therefore constitutes a GCM integrity forgery. Account for attempts across all recipients, then drop the wrap monitor.
4. **Hide the wrapped master secret.** Replace each encryption of `Z*` with an encryption of 32 zero bytes under the same associated data, one recipient at a time. The simulator knows both candidate plaintexts. GCM confidentiality suffices because neither the simulated answers nor the remaining monitor needs the wrapping key. The simulator still knows `a*` and can check `BadTrailer`.
5. **Replace the message HKDF output.** The challenge wraps now contain zeros. The only remaining use of `Z*` is to derive `cm* ‖ k* ‖ a*`. Apply §B.2 to replace the whole tuple with 128 uniform bytes. The simulator uses the supplied `cm*` to partition queries and `a*` to generate the trailer and run its monitor.
6. **Bound `BadTrailer`.** The trailer key is now uniform and independent of the candidate payload key. Challenge Encap uses it at most once. A successful opening for any new pair of digest and trailer constitutes a GCM integrity forgery, even when the adversary can sign. Drop the trailer monitor.

Both integrity arguments must cover all verification attempts. With a single-attempt integrity game, a reduction can guess which attempt to submit and stop there. It can answer all earlier queries without knowing the integrity key because the simulated answers ignore the monitor.

### B.5 From the payload key to the file

In the final game, the challenger uses `k*` only as a possible candidate key. The two choices have identical distributions, even though the adversary chooses the tag after seeing the candidate. The argument uses trailer integrity without relying on ML-DSA unforgeability.

For file encryption, obtain two equal-length bodies before requesting the candidate key. Use that key to encrypt one of the bodies chosen uniformly at random and submit the resulting `C` as the tag. Answer ordinary decryption queries using the payload key returned by the decapsulation oracle. The real candidate gives §5 encryption. With an independent candidate, distinguishing the bodies reduces to passive security of the DEM [BjD06, §3.3].

In the independent case, the candidate key stays private from the file adversary and appears only in the segment derivations. Apply §B.2 to obtain independent uniform segment keys, one per distinct `u64(j)`. Use multi-user PRP security to replace AES under those keys with independent random permutations, then switch to independent random functions. Each segment uses distinct counter blocks, so the resulting keystream is uniform and the ciphertext has the same distribution for either body.

For one challenge file, let `Adv_DEM` be the absolute difference between the probability of guessing the chosen body correctly and `1/2`. Measure each replacement cost as a difference in acceptance probabilities. Then

```
Adv_DEM ≤ Adv_HKDF + Adv_AES-PRP + ε_switch
```

`Adv_HKDF` accounts for the two HMAC replacements in the segment derivation, `Adv_AES-PRP` covers all segment keys together and `ε_switch ≤ 2^−69` is the switching term from §2.1.

The per-recipient replacements incur losses across `r` blocks. This sketch leaves a full concrete bound and adaptive selection of challenge users open. Anonymity and recipient privacy are separate targets.

## Appendix C. Recipient privacy

This informal sketch gives a co-recipient adaptive access to decryption. The co-recipient already knows the plaintext of every wrap and can authenticate a trailer. The argument uses the sender's signature and the integrity of the wraps. It needs no confidentiality from GCM or the DEM.

### C.1 Challenge and oracles

Fix an honest sender and two equal-sized recipient sets. Start with sets that differ in one position before shuffling, occupied by Alice in one set and Bob in the other. Both candidates have independently generated honest keys. Their seeds and private keys stay secret, as do the sender's seed and signing key. The sender may also be a recipient. The adversary may control any common recipients consistent with these restrictions.

The adversary chooses a body. The challenger picks a set by a fair coin, runs §6.1 and returns the message together with `Z*`, `k*` and `a*`. The adversary guesses the coin. Use the same random permutation in both experiments so that the differing block occupies the same random position.

Before and after the challenge, the adversary can request ordinary encryptions by the sender with fresh randomness and detached signatures under §6.3. It can query §6.2 with ordered receiver lists including either or both candidates and arbitrary acceptable sender lists. After the challenge, exclude the exact challenge bytes in every query whose receiver list includes either candidate. All other queries remain available, including those that reuse individual blocks. Only the specified results are visible (§2.2).

### C.2 Simulating decryption

Apply §B.2 to the honest identities whose seeds stay secret. This separates the sender's signing key from its decapsulation key even when the sender is a candidate. As in §B.1, sample challenge Sym privately before the first query. Write `ct*` for the ML-KEM ciphertext in the differing block.

Answer queries that include neither candidate normally. For queries including either or both candidates, use the same rules whichever set the challenger chose.

- If `cm = cm*`, reject the whole query.
- If `cm ≠ cm*`, skip every occurrence of `(Alice, ct*)` and `(Bob, ct*)`. Continue the search in §6.2 order. Another block or identity can still yield an answer.

Suppose the challenge is for Alice. As in §B.3, record three private events without changing any answer.

| Event | When to record it |
|---|---|
| `BadSignature` | A query rejected by the first rule would have passed ordinary §6.2 decryption. |
| `BadWrap` | A pair skipped under Alice has `rcm = rcm*` and its wrap opens under `w*` with associated data `cm ‖ rcm`. |
| `BadCommitment` | A pair skipped under Bob supplies the recipient commitment derived from `Decaps(dk_B, ct*)` and Bob's public key. |

The first rule changes an answer only on `BadSignature`. Under the second rule, any skipped match sets one of the other two flags unless Alice's honest decapsulation fails (probability at most `δ`). Without a skipped match, the first match is unchanged. For a challenge to Bob, exchange the roles of Alice and Bob.

Fix either value of the challenge coin. Let `Real` and `Sim` denote the adversary's output bit with ordinary and simulated decryption, respectively. Both experiments use the independent key generation inputs from §B.2. With the same randomness, the answers agree until one of the three events occurs or the intended recipient fails to decapsulate `ct*` correctly. A union bound gives

```
|Pr[Real = 1] − Pr[Sim = 1]|
    ≤ Pr_Sim[BadSignature] + Pr_Sim[BadWrap] + Pr_Sim[BadCommitment] + δ
```

Since the monitors never affect answers, we can bound each event separately in the simulation, omitting the other monitors.

### C.3 Bounding the three events

**BadSignature.** The co-recipient knows `a*`, so §B.3's trailer integrity argument is unavailable. By §5.4, acceptance with `cm = cm*` requires the challenge sender and `Z*`, barring a binding collision. An ordinary encryption can supply a signature for such a transcript only if it repeats `Z*`, with probability at most `q_enc / 2^256` over `q_enc` requests. The other signature contexts are distinct. Before challenge signing, any remaining acceptance gives a forgery. Afterward, a new digest or a different valid signature on the challenge digest gives a strong forgery. Reusing both digest and signature fixes the entire message, including the deterministic GCM trailer, so the replay exclusion applies.

**BadWrap.** Follow steps 1–3 of §B.4 for Alice's block alone. Track the adversary's guess and this flag together. Replace `ss*` with an independent uniform secret using ML-KEM IND-CCA, then `rcm* ‖ w*` with 96 uniform bytes using §B.2. Keep sealing the real `Z*`. Every monitored attempt uses different associated data from the challenge wrap, so GCM integrity bounds the event even given the plaintext.

**BadCommitment.** For this bound, generate Alice's encapsulation honestly. Assume negligible probability that `ct*` passes Bob's re-encryption check [FIPS203, Algorithm 18]. This concerns two independent honest keys and one fresh encapsulation. Ordinary correctness concerns the intended key and gives no bound here.

To motivate this assumption, consider just this sampling experiment with ideal hashes. Bob decrypts `ct*` to `m′` before deriving re-encryption coins from `G(m′ ‖ H(ek_B))`. Barring a public key or key hash collision, this input differs from Alice's encapsulation input. Key generation uses shorter inputs to `G`. The re-encryption seed is therefore fresh. Apart from seed collisions, the SHAKE256 calls expanding it at distinct counters give independent noise samples.

Condition on the matrix and ephemeral vector in [FIPS203, Algorithm 14]. Each of the 1024 coefficients of `u` still has independent additive noise with probabilities `(1, 4, 6, 4, 1) / 16`. Compression from modulus 3329 to 11 bits maps at most two residues to any output [FIPS203, Eq. (4.7), Table 2]. The two largest masses sum to `10/16`. The probability of reproducing even the first component of `ct*` is at most `(10/16)^1024` in this idealized calculation, apart from the collisions above.

On a failed check Bob returns `J(z_B ‖ ct*)`. Assume this secret-prefix use of SHAKE256 is a PRF on 1568-byte inputs with a uniform 32-byte key and 32-byte output. The analogous ideal hash result is [MX23, Lemma 2]. After §B.2, `z_B` is independent of Bob's K-PKE key. A simulator can run every re-encryption check itself and use one PRF oracle for all of Bob's failed checks, including the monitor's. Replace that oracle by a random function.

Only the monitor uses the value at `ct*`, since the simulation skips that ciphertext under Bob. By §B.2, replace the resulting commitment by a single uniform 64-byte string independent of the visible transcript. With at most `q` skipped occurrences under Bob, the hit probability is at most `q / 2^512` after the replacements. These replacements apply only to the event bound.

### C.4 Switching recipients

Keep the simulated answers and drop all monitors. Use the replacements from the `BadWrap` argument on each side. The differing block now contains `ct*`, an independent uniform `rcm*` and a genuine wrap of `Z*` under an independent uniform `w*`. Form the signature and trailer over each experiment's actual transcript.

Switch `ct*` directly from Alice to Bob by ML-KEM ANO-CCA [MX23, Fig. 3]. The simulator ignores the supplied shared secret. It never needs to decapsulate `ct*` under either candidate and can query the KEM oracles for all other ciphertexts. Reversing the replacements and simulation for Bob completes the comparison.

For larger set differences, pair the keys and change one pair at a time. Exclude the exact challenge at every identity in either difference throughout. The distinguishing costs add over the pairs. This gives the fixed-set recipient privacy argument and covers recipient anonymity by withholding the co-recipient's secrets. Without decryption queries, the shared secret and HKDF replacements followed by the same ciphertext switch suffice. No event bounds or additional assumptions from §C.3 are needed.

## Appendix D. Sender anonymity

This informal sketch reuses Appendix B's decryption simulation. Once the simulation no longer needs the trailer key, one GCM confidentiality step hides the sender's signature.

### D.1 Challenge and oracles

Fix two distinct senders and a common set of honest recipients. Generate each distinct identity honestly and independently. Either or both senders may be recipients. Give the adversary all public keys and both senders' ML-DSA signing keys before its first query. Keep every seed and decapsulation key secret.

The adversary chooses a body. The challenger chooses one sender by a fair coin, runs §6.1 with fresh randomness and returns the message. The adversary guesses the sender.

Before and after the challenge, the adversary may query §6.2 with any ordered list of identities from the recipient set and any acceptable sender list, including a list containing only one candidate. After the challenge, exclude only the exact challenge bytes regardless of the lists. Timing is outside the model (§2.2).

### D.2 Hiding the sender

Fix either sender. Apply the key generation replacement in §B.2 once per distinct identity. This lets the simulator disclose both signing keys even when it embeds an ML-KEM challenge key in a sender's identity. Sample challenge Sym privately before the first query. When the adversary supplies the body, compute `C* = DEM(k*, body)` and use `C*` as the challenge tag. The simulator keeps `k*` private from the file adversary.

Apply §§B.3–B.4 with the real payload key for this sender. Use the payload key from each successful simulated decapsulation to return the body and matching identities as in §6.2. The `BadWrap` and `BadTrailer` bounds hold even when the adversary can sign for either candidate. After the replacements the wraps contain zeros and `cm*`, `k*` and `a*` are independent uniform strings. Both monitors can now be dropped.

The recipient set is fixed and the payload key is independent of the sender choice. The simulator can therefore use the same `header*` and `C*` for both senders. It computes both signatures with fresh randomness.

```
d* = Digest(header*, C*)
σ₀ = ML-DSA-87.Sign(sk₀, d*, ctx=P("signcryption"))
σ₁ = ML-DSA-87.Sign(sk₁, d*, ctx=P("signcryption"))
```

Submit `σ₀` and `σ₁` as the two 4627-byte plaintexts in a single GCM IND-CPA challenge with nonce `u96(0)` and associated data `d*`. Use the returned ciphertext and authentication tag as the trailer. The simulator rejects all queries with `cm = cm*` and can answer every other query without knowing `a*` or which signature was sealed.

Each choice of GCM plaintext gives exactly the corresponding simulated sender experiment. One GCM IND-CPA advantage therefore bounds the difference between the probabilities that the adversary guesses sender 1 in these two experiments. The argument requires no ML-DSA unforgeability, ML-KEM anonymity or DEM confidentiality.
