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
| Sender anonymity | For the same body and recipient keys, an outsider cannot distinguish which of two candidate senders encrypted the message. An accepting recipient learns the sender's public key. |
| Recipient anonymity | For the same sender, body and block count, an outsider cannot distinguish two sets of recipient keys. |
| Recipient privacy | For the same sender, body and block count, even a recipient cannot distinguish two recipient sets that agree on the membership of every key it controls. |
| Key binding | Each recipient commitment binds its block to the recipient's full public key. The message commitment and signature bind the message to the sender's full public key. Neither binding proves possession of both corresponding secret keys. |
| Multi-recipient consistency | Even for a malicious sender, all recipients who accept the same bytes agree on the sender, master secret and body. The sender may cause some recipients to reject. |

Confidentiality assumes honestly generated recipient keys and secret recipient decryption keys. The sender's seed yields both the signing key and the decryption key. Disclosure of the seed therefore also exposes messages addressed to the sender.

Anonymity and recipient privacy assume honest generation of the candidate keys and no observable replay outcome (§2.2). The adversary lacks the private keys of the candidate senders in the sender comparison and of the recipients whose membership differs in the recipient comparisons.

Authenticity assumes an honest sender key. Consistency allows any well-formed keys. All targets assume the release and error rules in §6.2.

### 2.1 Assumptions

- **ML-KEM-1024.** Assume IND-CCA security. Recipient anonymity and privacy additionally require anonymity under chosen-ciphertext attack, including when a recipient knows the wrapped secret. [CRYPTREC, §4] discusses the underlying anonymity and robustness assumptions.
- **ML-DSA-87.** Assume strong unforgeability under chosen-message attack with strict verification and distinct contexts for self-signatures, signcryption and detached signatures. For detached signatures (§6.4), also assume exclusive ownership and message binding. Both properties rely on collision resistance of ML-DSA's internal SHAKE256 hashes [RFC9881, §9].
- **AES-256-GCM.** Assume confidentiality and ciphertext integrity, including authentication of associated data, for fresh secret keys. Agreement and recipient binding rely on the commitments in §5.4 and require neither GCM key commitment nor full commitment [RFC9771, §4.3].
- **SHA-512 and HKDF.** Assume collision resistance of SHA-512 and pseudorandomness of HKDF-SHA-512 on secret inputs. Revealing `cm` must leave `k` and `a` jointly pseudorandom. Revealing `rcm_i` must leave `w_i` pseudorandom. With empty salt, this assumes HKDF-Extract produces pseudorandom output with a fixed HMAC key and the secret in the message input. The binding argument for both commitments is separate (§5.4).
- **AES-256-CTR.** Assume AES-256 is a secure permutation and HKDF outputs for distinct segment indices are jointly pseudorandom. Rekeying every 1 MiB limits each segment key to 2^16 AES blocks. With independent uniform segment keys, the permutation-to-function switching term for at most 2^28 segments is bounded by `2^28 · (2^16)² / 2^129 = 2^−69` per message. This term accumulates across messages and excludes the cost of replacing the derived keys with uniform keys.
- **Randomness.** The operating system's random bit generator (RBG) is sound (§7).

[BjD06, §3] describes how to combine a signcryption tag-KEM with a passively secure data encryption mechanism (DEM). Its composition result covers one sender and one receiver. Its tag-KEM confidentiality game gives the adversary a real or random candidate payload key before it chooses the tag. In §5 that key is `k`, and the master secret `Z` stays private. This protocol additionally targets confidentiality under disclosure of the sender's signing key and access to multiple recipients' decryption oracles.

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
ARGON2       = Argon2id v0x13, t=3, m=65536 KiB, p=4, 16-byte salt, 32-byte tag,
               no secret, empty associated data     ; RFC 9106 second recommended option

P(purpose)   = PROTO ‖ " " ‖ purpose ; message and detached signature labels (version-bound)
K(purpose)   = NAME  ‖ " " ‖ purpose ; key labels (version-independent, §4)

pkh(pk)      = SHA-512(pk)           ; pk = ek ‖ vk
```

Quoted strings in cryptographic expressions denote ASCII bytes.

- `|x|` is the length of `x` in bytes. In particular, `|msg|` is the total length of a message and `|body|` the length of its plaintext.
- `u8`, `u16`, `u64`, `u96` and `u128` are big-endian unsigned integers.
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
| Encrypted secret key | 64 (86 base64 characters) |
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

Exporters MUST sign the identity bytes directly using the deterministic variant of ML-DSA-87 and the keys derived in §4.1.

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

Verification cannot distinguish deterministic and hedged signatures [RFC9881, §9]. Every public key supplied to a procedure in §6 MUST be well-formed. An operation MUST reject the entire list if any key is invalid, even if another entry has the same identity.

Public keys are equal when their `pk` values are byte-for-byte equal. Equality, duplicate detection, `pkh` and the identities returned by §6 all exclude `σ_pk`.

### 4.3 Secret key at rest

At-rest format 1 protects the seed locally and is versioned independently of the protocol.

```
salt ← RBG(16)
kw   = Argon2id(password=UTF-8(NFC(passphrase)), salt, ARGON2)
encrypted_secret_key = salt ‖ AES-256-GCM.Seal(kw, nonce=u96(0), ad="", seed)   ; 16 + 32 + 16 = 64 bytes
```

**Passphrase.** For file or stdin input, the passphrase consists of the bytes before the first LF or the entire input if there is no LF. One trailing CR, if present, is excluded. The result MUST be valid UTF-8 without an initial byte-order mark (EF BB BF).

Both encryption and decryption MUST normalize the passphrase to NFC using Unicode 18.0.0 [UAX15], reject an empty result and use its UTF-8 encoding as the Argon2id password. Code points unassigned in Unicode 18.0.0 retain their unassigned normalization properties. No other mapping, trimming or case folding applies.

**Stored key.** Each encryption uses a fresh salt. GCM authentication failure rejects the key. The encoding is exactly 86 characters of unpadded URL-safe base64 under the canonical encoding and file framing rules of §4.2. Unused bits in the final character MUST be zero. Format 1 has no version marker. A later format MUST differ in encoded length or start with a character outside the URL-safe base64 alphabet.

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
- **Co-recipients.** A recipient knows `Z` and can seal a trailer. The sender's signature authenticates `d`. Changing the transcript changes `d` barring a hash collision. Producing a different valid signature on the same digest requires a strong forgery. With the same key, nonce, digest and signature, GCM sealing is deterministic.
- **Holders of the signing key.** Sealing the signature hides it from outsiders. Using `d` as associated data binds the trailer to the transcript under `a`. Even someone who can sign and knows the payload key `k` still needs to authenticate the trailer under `a`.

## 6. Procedures

An operation MUST fail on invalid input or a read or write error. Partial output MUST NOT be reported as complete.

### 6.1 Encrypt(sender seed, recipient public keys, body)

The list of `r` recipient keys MUST contain only well-formed keys and no duplicates. Encrypt requires `1 ≤ r ≤ MAX_BLOCKS` and `|body| ≤ MAX_LENGTH`. The body length need not be known in advance.

The sender key pair is derived from the seed (§4.1). Encrypt returns the message defined in §5 using Sym (§5.1) and Encap (§5.2). Each recipient appears exactly once in a uniformly random permutation. The sender receives a block only if included in the recipient list.

### 6.2 Decrypt(recipient seeds, acceptable sender public keys, msg)

Decrypt requires a message framed according to §5, at least one receiver identity and at least one acceptable sender. Each identity is the key pair derived from a supplied seed (§4.1). Every acceptable sender key MUST be well-formed (§4.2).

The caller MUST supply a seekable input and keep its contents and length unchanged throughout decryption. Decrypt authenticates the message on the first pass and relies on the same ciphertext being available on the second. If the input changes between passes, decryption can succeed and return unauthenticated plaintext.

Among the matches defined in §5.3, the earliest block in wire order takes precedence, followed by identity order and then acceptable sender order in the supplied lists. Duplicate identities or acceptable keys have no effect.

Decrypt MUST reject if there is no match or if Decap fails for the selected match. By §5.4 all matches give the same verification inputs. On success Decrypt returns `body = DEM(k, C)` (§5.2), the sender's public key `pk_S` and the matching identity's public key `pk_R`.

Decrypt MUST authenticate the entire message before decrypting the payload `C`. Decrypt MUST NOT release plaintext, the claimed sender, the matching identity or the block position before acceptance. All rejections visible to a potential attacker MUST give the same opaque error.

### 6.3 Sign(seed, file)

```
pk  = ek ‖ vk, re-derived from seed (§4.1)
ctx = P("detached-sig") ‖ pkh(pk)                      ; 92 bytes
d   = Digest("", file)
σ   = ML-DSA-87.Sign(sk, d, ctx)
signature = σ                                          ; exactly 4627 raw bytes
```

FIPS 204 §5.4 permits hashing at the application level. The digest commits to the entire file (§3.1).

### 6.4 Verify(acceptable signer public keys, file, signature)

Verify requires a nonempty ordered list of well-formed public keys (§4.2) and a signature `σ` of exactly 4627 bytes. It returns the first key `pk = ek ‖ vk` for which the following holds, or rejects if none qualifies.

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
- **[RFC9771]** *Properties of Authenticated Encryption with Associated Data (AEAD) Algorithms*. RFC 9771, 2025. https://www.rfc-editor.org/rfc/rfc9771.html#section-4.3
- **[RFC9881]** *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA)*. RFC 9881, October 2025. https://www.rfc-editor.org/rfc/rfc9881.html#section-9
- **[PQCFAQ]** NIST. *Post-Quantum Cryptography FAQs*, seed formats for FIPS 203 and FIPS 204. https://csrc.nist.gov/projects/post-quantum-cryptography/faqs

### Papers and reports

- **[BjD06]** T. E. Bjørstad and A. W. Dent. *Building Better Signcryption Schemes with Tag-KEMs*. PKC 2006. https://eprint.iacr.org/2005/405
- **[CRYPTREC]** PQShield. *CRYPTREC: ML-KEM Evaluation Report*, §4. https://www.cryptrec.go.jp/exreport/cryptrec-ex-3502-2025.pdf

## Appendix A. Test vectors

Each vector gives the operation's inputs and expected result, including rejection where applicable. Integers are big-endian hexadecimal.

| Operation | Inputs |
|---|---|
| Key generation | Seed |
| Public key validation | Encoded signed public key |
| Secret key at rest | Seed, passphrase bytes and Argon2id salt |
| Encrypt | Sender seed, recipient keys in shuffled order, body, `Z`, ML-KEM input `m` per block and ML-DSA `rnd` |
| Decrypt | Ordered receiver seeds, ordered acceptable sender keys and message bytes |
| Sign | Signer seed, file and ML-DSA `rnd` |
| Verify | Ordered acceptable signer keys, file and signature |

Key generation vectors include `pk`, `σ_pk` and the encoded signed public key. Validation vectors cover missing and invalid self-signatures and changes to either key component. Encrypt vectors check that two entries with the same `pk` and different valid self-signatures are rejected as duplicate recipients.

Encryption and detached signing vectors include each segment digest `h_j`, the final digest `d` and σ. Both cover input lengths of 0, `SEGMENT_SIZE − 1`, `SEGMENT_SIZE`, `SEGMENT_SIZE + 1` and `2·SEGMENT_SIZE` bytes. The two full segments of `X` in the last case are distinct.

Encryption vectors also include `cm`, `k`, `a`, each `ct_i`, `ss_i`, `rcm_i`, `w_i` and `wrapped_i`, the serialized header, each segment key `k_j`, `C`, the trailer and the complete message.
