# Actual Trash — Key Management Design

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## Contents

- [1. Goals and architecture](#1-goals-and-architecture)
- [2. Threat model and security targets](#2-threat-model-and-security-targets)
- [3. Model](#3-model)
- [4. Operations](#4-operations)
- [5. Primitives, constants, and domain separation](#5-primitives-constants-and-domain-separation)
- [6. Encrypted keyring at rest](#6-encrypted-keyring-at-rest)
- [7. Key events](#7-key-events)
- [8. Versioning](#8-versioning)
- [9. References](#9-references)

## 1. Goals and architecture

[MESSAGES.md](MESSAGES.md) defines Actual Trash's message encryption and detached signature formats assuming the caller already holds trusted keys. This document defines how participants create, store, name, trust, refresh, reset, revoke, and burn those keys, and defines the self-authenticating **key events** that represent public key lifecycle transitions.

This document does not define how key events are stored, indexed, discovered, or transported. Instead, it starts from a single assumption about the layer above it: **every participant observes a (possibly stale) monotonically non-decreasing prefix of a single global, totally ordered sequence of key events, and emitting a key event does not return until the participant's prefix includes at least that event.**

The design rests on four core principles:

- **Per-identity trust boundaries.** One **keyring** represents one persona: a single always-locked, passphrase-encrypted envelope holding exactly one `SLH-DSA-SHAKE-256s` identity, its timed `ML-KEM-1024` decapsulation keys, and that persona's trust book. Multiple personas use separate keyrings with independent passphrases and independent trust books so distinct social graphs and signing contexts cannot cross-contaminate.
- **Nicknames are trust.** Another participant's identity is trusted if and only if it has a nickname in the keyring. Adding a nickname establishes local trust; renaming changes the human label while preserving trust; removing the nickname revokes local trust. There are no unnamed trusted identities and no unauthenticated trust stores.
- **Confidentiality subkeys are invisible to users.** The `ML-KEM-1024` confidentiality keys that provide encryption and rotation are an internal mechanism. Users interact with a single **identity** and its lifecycle—creating, routinely refreshing, emergency-resetting, revoking, or burning it—without ever selecting, naming, or individually managing subkeys.
- **Anonymous public key events.** Public key events contain cryptographic material keyed solely by anonymous 64-byte `vk` values—never usernames, email addresses, or social graphs. Binding an anonymous `vk` to a real-world person happens out of band and is recorded privately inside each participant's encrypted keyring.

### 1.1 Non-goals

- Key distribution, key directories, transparency logs, discovery servers, network transport, query privacy (hiding key-lookup access patterns against an external distribution layer), event ordering, and multi-device keyring synchronization.
- Global namespaces, human-readable usernames, or certificate-authority identity verification.
- Multi-identity keyrings or shared trust books across personas.
- Active storage rollback attacks, hostile local-clock manipulation, at-rest keyring size/length hiding, and compromised live-endpoint defense.
- Online key-agreement protocols or interactive session state.
- User-interface or command-line conventions (operations in §4 are independent of how an application exposes them).
- Recovering a lost passphrase or decrypting a keyring without its passphrase.

## 2. Threat model and security targets

### 2.1 Keyring at rest

The keyring is the sole local store of irreplaceable private state: the participant's identity key (either the 128-byte `SLH-DSA-SHAKE-256s` secret key `sk` for a software-backed keyring, or the 64-byte `vk` plus a hardware provider identifier and opaque key handle for a hardware-backed keyring), timed `ML-KEM-1024` decapsulation seeds `kem_seed`, and private `nickname ↔ vk` trust associations.

- **Confidentiality and social-graph privacy.** Because public key events are anonymous, the keyring's nickname map is the only local record binding anonymous identities to human names. Encrypting the entire keyring as one authenticated envelope protects both secret key material and those name associations against passive disclosure at rest (for example, a stolen device or backup). Hiding the byte length of the sealed keyring envelope at rest and hiding key-lookup access patterns against an external distribution layer are outside the threat model (§1.1).
- **Corruption and integrity checks.** Authenticating the entire keyring envelope with AES-256-GCM detects accidental corruption and unauthorized edits to secrets or nicknames without the passphrase. Rollback of the entire sealed envelope by an active storage attacker is outside the threat model (§1.1).
- **Passphrase strength and key commitment.** Key derivation uses Argon2id with minimum memory/time floors and a fresh random salt on every write (§6). A 64-byte HKDF key commitment `kcm` binds the derived key to `(ikm, header)` under SHA-512 collision resistance (and to the raw passphrase input via Argon2id) without relying on AES-GCM key commitment.

### 2.2 Key events

Every key event is self-authenticating: signed by the subject identity's `sk` under a domain-separated context (and for burns, additionally proving knowledge of `SK.seed`).

- **Event forgery.** An adversary without `sk` cannot forge a valid `Add`, `Reset`, `RevokeIdentity`, or `BurnIdentity` event for an honest identity `vk` (and for `BurnIdentity`, even a compromised hardware signing oracle that cannot export `SK.seed` cannot forge a burn because `PK.root` is recomputed from `(SK.seed, PK.seed)`).
- **Cross-domain signature replay.** Message signatures (`Label("msg:sig:*")` in [MESSAGES.md](MESSAGES.md)) and distinct key-event types (`K("key:event:*")`) use disjoint signing contexts and cannot be substituted for one another.
- **Invalid or unbounded confidentiality keys.** Every `Add` and `Reset` enforces FIPS 203 §7.2 encapsulation-key validity and `0 < not_after − not_before ≤ MAX_KEY_LIFETIME` (each individual `ek` is valid for at most 1 year).
- **Cheap rejection of unauthenticated burn floods for honest identities.** Checking the `SLH-DSA` signature on `BurnIdentity` before recomputing `PK.root` prevents an adversary without `sk` from forcing expensive `SLH-DSA` key generation against an honest `vk`, and omitting unconstrained `SK.prf` keeps the published burn seed canonical. (Because an attacker can cheaply craft a malformed `vk_fake` that passes `SLH-DSA.Verify` before failing `PK.root` recomputation, implementations SHOULD evaluate `BurnIdentity`'s `PK.root` check lazily only for relevant `vk`s rather than eagerly across arbitrary unqueried identities in a stream.)
- **Stale event prefixes and clocks.** Key validity windows (`[not_before, not_after)`) and expiry-based pruning assume reasonably accurate local clocks (`now`, §1.1). Because a participant's prefix of the global event sequence may be stale (for example, while offline or if event delivery lags), finite `[not_before, not_after)` windows bound how long each individual `ek` remains usable for new encryptions. Conversely, because `vk` does not expire, a stale prefix that has not yet received a `RevokeIdentity` or `BurnIdentity` event will continue to treat `vk` as valid until the prefix catches up—and once a `BurnIdentity` event is published, anyone holds `SK.seed` and can forge signatures for `vk` against any stale prefix that has not yet observed the burn.
- **Assumptions delegated above.** Total ordering, per-client prefix monotonicity, completeness (non-omission), non-equivocation (anti-split-view), and freshness are properties of the external event-distribution layer (§1.1); that layer may also perform deduplication, rate limiting, and post-retirement spam filtering (client-side resolution in §7 independently enforces `Burned > Revoked > Active` and ignores duplicate event bodies; any external filter treating `BurnIdentity` as retiring `vk` MUST verify `PK.root` as well as `SLH-DSA.Verify` so a compromised hardware signing oracle cannot block legitimate revocation with a bogus burn). Active in-flight withholding of unpublished events is outside the threat model.

### 2.3 Compromise scenarios

- **Local keyring compromise or loss with intact signing key (hardware-backed `sk`).** If a keyring holding `ML-KEM-1024` decapsulation seeds is compromised or lost while a stateful hardware device holding `sk` remains safe (with an authentication boundary independent of the compromised host), the participant performs an **identity reset** (§4.1): emitting a `Reset` event that invalidates all previously published confidentiality keys for `vk` and publishes a fresh one—without needing to know the lost keys and without changing `vk`. (For hardware backends whose key handle is a host-wrapped blob stored in the keyring, recovering from keyring loss requires a backup of that handle; and for software-backed keyrings where `sk` was co-located with `kem_seed`s, `Reset` does not recover from keyring compromise—the identity must be revoked or burned. Total keyring loss also loses the private nickname map, which must be restored from backup or re-established out of band.) Messages encrypted to the compromised confidentiality keys remain exposed to whoever holds those seeds, but senders stop encrypting new messages to them once the reset appears in their event prefix.
- **Full identity compromise (`sk` exposed).** Compromising `sk` (or a hardware signing oracle) allows an adversary to forge message signatures, detached signatures, and fraudulent key events—including forging `Reset` or `Add` events with attacker-controlled `ek`s to break confidentiality for future messages encrypted to `vk`. Recovery requires permanently retiring `vk` via **revocation** (using `sk` or an offline pre-generated revocation certificate) or **burning** (publishing `SK.seed` so compromise is undeniable, noting that anyone can forge signatures for `vk` against stale prefixes that have not yet seen the burn). Once `vk` is known to be revoked or burned, it is a non-key as a public key—never signed with, never encrypted to, and never accepted as a sender or signer—while retained local `kem_seed`s remain usable in decrypt-only mode for reading historical messages from unrevoked senders.
- **Forward secrecy via local pruning.** Compromising an active or retained `kem_seed` exposes past messages encrypted to its `ek`. Periodically refreshing the identity and locally destroying expired `kem_seed`s (§4.2) limits the window of past ciphertexts exposed by a future keyring theft.

## 3. Model

| Concept | Scope | Properties |
|---|---|---|
| **Identity (`vk`, `sk`)** | Cryptographic root | 64-byte `SLH-DSA-SHAKE-256s` public key `vk` and 128-byte secret key `sk` ([MESSAGES.md §4.1](MESSAGES.md#41-key-generation)). Applications display `vk` directly (no truncated display fingerprints). Stable across routine refreshes and resets; permanent until revoked or burned. |
| **Timed confidentiality key** | Internal mechanism | 64-byte `ML-KEM-1024` seed `kem_seed = d ‖ z` (deriving 1,568-byte `ek` and `dk`) paired with a finite validity window `[not_before, not_after)` as big-endian `u64` Unix timestamps (`0 < not_after − not_before ≤ MAX_KEY_LIFETIME`, at most 1 year). Managed automatically by identity lifecycle operations. |
| **Nickname (trust entry)** | Private, inside keyring | A 1-to-1 unique raw UTF-8 association `nickname ↔ vk`. Presence in the map *is* local trust in `vk`. The keyring's own identity is implicitly trusted and needs no nickname entry. |
| **Keyring** | Private, always locked at rest | A single passphrase-encrypted byte envelope transitioning between **locked** (at rest in any byte storage) and **unlocked** (decrypted in memory, zeroized on lock/drop). Holds the participant's single identity backing (**software-backed** `sk`, or **hardware-backed** `vk` + `provider` + opaque `handle`), local lifecycle `status`, retained timed `kem_seed`s, and the `nickname ↔ vk` trust map. The keyring does not store `ML-KEM-1024` public keys, and `ek` is never derived from local `kem_seed`s for encryption (only when emitting key events or performing local decapsulation/diagnostics). |
| **Key event** | Public, anonymous, self-authenticating | A canonical signed (and for burns, self-proving) lifecycle record bound to `vk` (`Add`, `Reset`, `RevokeIdentity`, or `BurnIdentity`). An ordered prefix of key events resolves any `vk`'s status (`Unknown`, `Active`, `Revoked`, or `Burned`) and active confidentiality keys at a timestamp `now` without unlocking any keyring. |
| **Revocation certificate** | Optional offline artifact | Simply a pre-signed `RevokeIdentity` key event generated at identity creation and held offline in reserve; activating it requires no keyring. |

**Nickname rules.** Nicknames are matched as raw UTF-8 bytes without case folding or Unicode normalization. Every nickname MUST:
1. Be valid UTF-8 of length `1 ≤ |nickname| ≤ 128` bytes.
2. Not begin with a UTF-8 byte-order mark (`U+FEFF`).
3. Have no leading or trailing Unicode `White_Space` and contain no Unicode General Category `Cc` control characters (`U+0000..=U+001F`, `U+007F..=U+009F`) or `Cf` format characters (including zero-width and bidirectional override characters).
4. Not be a 128-character ASCII hexadecimal string (reserved for literal 64-byte `vk` references).
5. Be unique within the keyring and map 1-to-1 to a distinct `vk` (excluding the keyring's own `vk`).

## 4. Operations

Operations are partitioned cleanly by the boundary they cross: **identity lifecycle** emits public key events, **keyring maintenance** and **nickname management** emit no key events, and **key selection** derives key material for [MESSAGES.md](MESSAGES.md) from the keyring and the participant's ordered prefix of key events.

### 4.1 Identity lifecycle *(emits public key events)*

Every operation below acts on the participant's cryptographic identity and emits one or more self-authenticating key events (§7). Emitting a key event does not return until the participant's event prefix is updated to include at least that event; if signing or emission fails, the operation returns an error:

1. **Create identity.** Generate a fresh `SLH-DSA-SHAKE-256s` key pair `(vk, sk)`—either in software or on a hardware security device—and an initial timed `ML-KEM-1024` confidentiality key pair. Sign the initial `Add` key event in memory (and optionally pre-sign an offline **revocation certificate**, an unpublished `RevokeIdentity` key event), initialize and persist the new encrypted keyring (`status = Active`, discarding the signed event if persistence fails), and emit the `Add` key event publishing `vk` and its initial confidentiality key. (Although signing-only identities are not a first-class user-facing mode, an identity with zero active confidentiality keys—for example, after all retained keys expire and are pruned—remains valid for signing and verification, though others cannot encrypt to it.)
2. **Refresh identity.** Routine, non-disruptive maintenance. MUST return an error if the identity is `Revoked` or `Burned` (checking both local `status` and the ordered event prefix) or if the keyring already holds `MAX_KEM_KEYS` (65,535) retained seeds. Generate a fresh timed `ML-KEM-1024` confidentiality key whose validity window overlaps the current active key (or begins at or before `now` if no active key currently exists), sign the `Add` key event in memory (via software `sk` or the referenced hardware device), persist the updated keyring (discarding the signed event if persistence fails), and emit the `Add` key event. Existing active keys remain valid until their `not_after` so senders transition seamlessly.
3. **Reset identity.** Emergency recovery without changing `vk` (for local keyring compromise or total loss of local `kem_seed`s while `sk` remains intact on stateful hardware; NOT applicable after a software-backed keyring compromise where `sk` was also exposed). MUST return an error if the identity is `Revoked` or `Burned` (checking both local `status` when present and the ordered event prefix) or if retaining prior seeds on an existing keyring would exceed `MAX_KEM_KEYS` (65,535). Generate a fresh timed `ML-KEM-1024` confidentiality key with `not_before ≤ now < not_after`, sign the `Reset` key event in memory, persist the keyring with the new `kem_seed` (for an existing keyring, leaving retained prior seeds untouched until emission succeeds—or removing prior seeds first if explicitly discarding them; for fresh hardware recovery after total keyring loss, initializing a new hardware-backed keyring with `created_at = now`; discarding the signed event if persistence fails), and emit the `Reset` key event invalidating all confidentiality keys appearing earlier in the global sequence and activating the new key. Once emission succeeds on an existing keyring that retained prior seeds, mark those prior seeds `decrypt_only` and persist the keyring. Because invalidation applies to all prior keys rather than enumerating them, resetting requires no knowledge of the lost keys.
4. **Revoke identity.** Permanently retire `vk` by emitting a signed `RevokeIdentity` key event—either freshly signed using `sk` (in software or via hardware, including directly via a surviving hardware device without a keyring if both the keyring and offline revocation certificate are lost; MUST refuse if already `Revoked` or `Burned` locally when a keyring is present or in the event prefix), or by releasing a pre-generated offline revocation certificate without touching any keyring. Once emission succeeds (the event prefix includes `RevokeIdentity`), record `status = Revoked` and mark all retained local `kem_seed`s `decrypt_only` in the local keyring (when present). Once `vk` is known to be revoked, it is a non-key as a public key: it MUST NOT be used to sign, encrypt, or be accepted as a sender or signer (with the sole exception that a revoked `sk` MAY still sign a `BurnIdentity` key event upgrading `Revoked` to `Burned`, §7). Retained local `kem_seed`s remain usable in decrypt-only mode for reading historical messages from unrevoked senders and can be destroyed with **Prune decapsulation keys**.
5. **Burn identity.** Terminal repudiation or undeniable compromise signaling (permitted from `Active` or `Revoked`; MUST refuse if already `Burned` locally or in the event prefix). Sign the self-proving `BurnIdentity` key event publishing the identity's signing seed (`SK.seed`, `PK.seed`, `PK.root`) in memory; before transmitting it, if local `status` is `Active`, persist `status = Revoked` and mark all retained local `kem_seed`s `decrypt_only` (failing closed locally against offline signing/encryption if a timeout or crash occurs after `SK.seed` leaves the host, while still permitting **Burn identity** retries); emit the `BurnIdentity` event; and once emission succeeds, advance local `status` to `Burned` and persist the keyring. Because publishing the signing seed requires access to `sk`, burning is supported for software-backed identities (and any hardware device that explicitly allows exporting `sk`); non-exportable hardware identities MUST use **Revoke identity** instead. Once `vk` is known to be burned, it is a non-key as a public key (never signed with, encrypted to, or accepted as a sender or signer), while retained local `kem_seed`s remain usable in decrypt-only mode for reading historical messages from unrevoked senders and can be pruned.

### 4.2 Keyring maintenance *(private; emits no key events)*

1. **Unlock / Lock.** Transition a locked keyring envelope into decrypted in-memory state by validating the envelope header, verifying the passphrase and key commitment, and authenticating the payload. Locking (or dropping) an unlocked keyring zeroizes all secret key material in memory. Any mutation seals a new envelope with a fresh random salt for the backing store to persist atomically.
2. **Change passphrase (rekey).** Re-encrypt the keyring under a new passphrase and/or new Argon2id parameters (§6) using a fresh 16-byte random salt, atomically replacing the stored envelope without modifying any cryptographic identity or emitting key events.
3. **Inspect status.** Report the keyring's `vk`, local `status`, the freshness and upcoming expiry of its published active confidentiality keys (from the ordered event prefix when available, or from active non-`decrypt_only` local seeds otherwise, indicating when a refresh is due), and the stored trust entries. When an ordered prefix of key events is available, implementations SHOULD also reconcile local state against the prefix—advancing local `status` monotonically to `Revoked` or `Burned` and marking retained `kem_seed`s `decrypt_only` when an external retirement is observed, and marking local `kem_seed`s superseded by an observed `Reset` as `decrypt_only`—and when the identity is `Active` both locally and in the event prefix, SHOULD check that every unexpired `ek` (`not_after > now`) added at or after the latest `Reset` (§7) matches an active local `kem_seed`, alerting on any unexpected key.
4. **Prune decapsulation keys.** Locally destroy expired `ML-KEM-1024` `kem_seed`s whose `not_after` has passed—and optionally `decrypt_only` seeds, seeds whose `ek` has been superseded by a `Reset` or retired by `RevokeIdentity`/`BurnIdentity` in the event prefix, or unpublished seeds from failed emissions confirmed not to have been transmitted—when the participant no longer needs to decrypt historical messages addressed to those keys and prefers stronger forward secrecy.

### 4.3 Nickname and trust management *(private, local only; emits no key events)*

Because nicknames *are* trust, managing nicknames is managing the keyring's trust book:

1. **Add nickname (`vk` → `nickname`).** Record local trust in `vk` under a unique validated nickname.
2. **Rename (`old_nickname` → `new_nickname`).** Change the nickname associated with a trusted `vk` without changing trust.
3. **Remove nickname (`nickname`).** Delete the mapping, revoking local trust in the associated `vk`.
4. **List nicknames.** Enumerate all trusted `(nickname, vk)` associations in deterministic order.

### 4.4 Selecting keys from the keyring and key events

Message operations in [MESSAGES.md](MESSAGES.md) take keys derived from the keyring and the participant's ordered prefix of key events. All key-selection rules operate on whatever event prefix the participant currently holds. Once an identity `vk` is known to be `Revoked` or `Burned`—either from its key events or from the keyring's local `status`—it is a non-key as a public key:

- **Inspecting resolved state (`vk`, `now`).** Applications and diagnostic tooling MAY inspect the resolved status (`Unknown`, `Active`, `Revoked`, or `Burned`), active confidentiality keys, and verified events for any `vk` without unlocking a keyring.
- **Selecting a signing key.** Return the keyring's signing capability (software `sk` or hardware signer). MUST return an error if the keyring's local `status` or resolved event status is `Revoked` or `Burned`.
- **Selecting recipient encryption keys (`now`).**
  - First require the keyring's own identity not to be `Revoked` or `Burned` (return an error otherwise).
  - Resolve each requested recipient to its `vk` (from the keyring's nickname map for nicknamed contacts, or own `vk` for self-encryption), deduplicating repeated identical `vk`s and requiring `1 ≤ r ≤ MAX_RECIPIENTS` (65,535; [MESSAGES.md §3.1](MESSAGES.md#31-constants-labels-and-conventions)).
  - For every recipient `vk` (including own `vk` for self-encryption—never deriving `ek` from local `kem_seed`s for encryption or verifying local `kem_seed` ownership during encryption; checking for unexpected keys on own `vk` is left to **Inspect status**, §4.2), resolve `vk` at `now` against the ordered event prefix. MUST return an explicit error if any recipient `vk` is `Revoked`, `Burned`, `Unknown`, or has no active `ek` (never silently dropping a bad recipient). Otherwise select one active `ek` for `vk` (SHOULD prefer the newest active key, e.g., latest `not_before`, breaking ties by latest position in the prefix).
- **Selecting decryption receiver keys and acceptable sender identities.**
  - Presence in the key-event prefix is not a trust or approval requirement: verifying or decrypting requires only `vk` (accepting `Unknown` alongside `Active` and rejecting only identities known to be `Revoked` or `Burned`).
  - Decryption MUST return an error if no decapsulation keys (`c = 0`) are retained; it remains permitted in decrypt-only mode even when the keyring's own `vk` is `Revoked` or `Burned`. Pass all retained local decapsulation keys (including expired and `decrypt_only` ones) as receiver pairs.
  - Acceptable sender identities are either a caller-specified subset of trusted identities (nicknamed `vk`s and/or own `vk`) or all nicknamed `vk`s plus own `vk`. Regardless of whether implementations filter the candidate set up front (returning an error if no acceptable senders remain) or check the matched `vk_S` via a sender-acceptance predicate upon opening the manifest ([MESSAGES.md §6.2](MESSAGES.md#62-decryptreceiver-pairs-acceptable-sender-identities-msg)), a message MUST NOT be accepted (and no plaintext or metadata released) if the matched `vk_S` is `Revoked` or `Burned` in the key events (or if `vk_S` is the keyring's own `vk` and local `status` is `Revoked` or `Burned`).
- **Selecting acceptable signer identities for verification.**
  - Acceptable signer identities are either the keyring's nicknamed `vk`s (plus own `vk`) or an explicit caller-specified set of `vk`s (bypassing any keyring).
  - Regardless of whether implementations filter the candidate set up front (returning an error if no acceptable signers remain) or check the matched `vk_S` via a signer-acceptance predicate upon reading the signature header ([MESSAGES.md §6.4](MESSAGES.md#64-verifyacceptable-signer-identities-file-signature)), a signature MUST NOT be accepted (and no verified bytes or metadata released) if the matched `vk_S` is `Revoked` or `Burned` in the key events (or if `vk_S` is the keyring's own `vk` and local `status` is `Revoked` or `Burned`). An unrelated `Revoked` or `Burned` identity in the candidate set does not prevent verifying a valid signature from an unrevoked `vk_S`.

## 5. Primitives, constants, and domain separation

Key management reuses the cryptographic primitives of [MESSAGES.md §3](MESSAGES.md#3-primitives) plus the following key-storage primitives:

| Role | Algorithm | Standard |
|---|---|---|
| Passphrase KDF | Argon2id, version `0x13` (raw UTF-8 passphrase) | [RFC9106] |
| Keyring AEAD | AES-256-GCM, 96-bit nonce, 128-bit tag | [SP800-38D] |
| Keyring KDF | HKDF-SHA-512 (empty salt) | [RFC5869] |
| Randomness | The operating system's RBG | — |

```
MAX_KEM_KEYS     = 65535        ; max retained confidentiality seeds per keyring (§6.1)
MAX_KEY_LIFETIME = 31536000     ; max confidentiality key lifetime in seconds (365 days, §3)
MAX_PASSPHRASE   = 4096         ; passphrase bytes (§6)
MAX_NICKNAME     = 128          ; nickname UTF-8 bytes (§3)
ARGON2           = Argon2id v0x13, 16-byte salt, 32-byte tag, no secret,
                   empty associated data, costs m, t, and p from §6

K(purpose)       = "actual-trash " ‖ purpose
```

**Domain separation.** All key-management labels use `K(purpose)` with a `key:` prefix and MUST remain pairwise prefix-free with each other and with all `Label("msg:*")` strings in [MESSAGES.md](MESSAGES.md):

| Primitive | Label | Purpose |
|---|---|---|
| HKDF | `key:keyring` | Encrypted keyring commitment and wrap key `kcm ‖ kw` (§6) |
| SLH-DSA | `key:event:add` | `Add` key event signature context (§7) |
| SLH-DSA | `key:event:reset` | `Reset` key event signature context (§7) |
| SLH-DSA | `key:event:revoke` | `RevokeIdentity` key event signature context (§7) |
| SLH-DSA | `key:event:burn` | `BurnIdentity` key event signature context (§7) |

| Item | Bytes |
|---|---|
| Sealed keyring envelope (§6) | `115 + |plaintext|` (115 B to 64 MiB) |
| Key commitment `kcm` (§6) | 64 |
| `Add` / `Reset` key event (§7) | 31,442 (`1,650` body + `29,792` `σ`) |
| `RevokeIdentity` key event (§7) | 29,858 (`66` body + `29,792` `σ`) |
| `BurnIdentity` key event (§7) | 29,890 (`98` body + `29,792` `σ`) |

## 6. Encrypted keyring at rest

At-rest format 1 protects a keyring as a self-contained binary envelope under one passphrase and is versioned independently of the message protocol. The locked envelope is storage-agnostic and MAY be persisted in a file, a database column, an object store, or any other byte storage; backing stores SHOULD serialize concurrent writers and replace the envelope atomically on mutation.

| Argon2id parameter | Minimum | Default |
|---|---:|---:|
| Memory in KiB (`m`) | 32768 | 65536 |
| Iterations (`t`) | 2 | 3 |
| Lanes (`p`) | 1 | 4 |

The defaults follow the second recommended option in [RFC9106, §4]. Encryption stores the ASCII magic `"ATKRNG"`, format version `1`, and the selected Argon2id parameters in the header. Decryption checks that the magic equals `"ATKRNG"`, the version byte equals `1`, and reads the parameters from that header. Both operations MUST require `t ≥ 2`, `1 ≤ p ≤ 2^24 − 1`, `m ≥ 8·p` (evaluated without integer overflow), and effective allocated memory `4·p·⌊m / (4·p)⌋ ≥ 32768` [RFC9106, §§3.1–3.2] before allocating Argon2id memory or starting key derivation (ensuring Argon2id's downward block rounding cannot drop actual allocated memory below 32 MiB). The format imposes no upper caps tighter than [RFC9106, §3.1]; implementations MAY enforce local resource limits before allocating memory when opening untrusted envelopes.

Pass the requested `m` to Argon2id even when the algorithm rounds the number of memory blocks down [RFC9106, §3.1].

```
salt     ← RBG(16)
header   = "ATKRNG" ‖ u8(1) ‖ u32(m) ‖ u32(t) ‖ u32(p) ‖ salt         ; 35 bytes
ikm      = Argon2id(password=UTF-8(passphrase), salt, m, t, p, ARGON2)
kcm ‖ kw = HKDF(IKM=ikm, info=K("key:keyring") ‖ header, L=96)
sealed   = header ‖ kcm ‖ AES-256-GCM.Seal(kw, nonce=u96(0), ad=header ‖ kcm, plaintext)
```

**Passphrase rules.** A passphrase MUST be valid UTF-8, MUST NOT begin with a UTF-8 byte-order mark (`EF BB BF`, `U+FEFF`), and MUST have byte length `1 ≤ |passphrase| ≤ MAX_PASSPHRASE` (4096 bytes). Both encryption and decryption MUST use the raw UTF-8 bytes directly as the Argon2id password without Unicode normalization, trimming, or case folding.

**Envelope validation and key commitment.** Generate a fresh 16-byte random salt from the OS RBG on every write; an RBG failure or short read MUST fail sealing. Encryption MUST reject sealing if `115 + |plaintext| > 64 MiB`. Implementations MUST NOT cache or reuse `salt`, `ikm`, or `kw` across writes (including retries and multi-mutation unlocked sessions), since AES-256-GCM uses fixed `nonce = u96(0)`. The 35-byte `header` and 64-byte key commitment `kcm` are public; AES-256-GCM authenticates `header ‖ kcm` as associated data. Before allocating Argon2id memory or starting key derivation on decryption, verify the header magic, version, Argon2id parameter rules (and any local resource limits), passphrase rules, and that the sealed envelope length satisfies `115 ≤ |sealed| ≤ 64 MiB`. Compare the derived `kcm` in constant time before opening GCM, and reject the keyring if either the commitment check or GCM authentication fails. Because `kcm` retains the entire first 64-byte HKDF output block with `info = K("key:keyring") ‖ header` [RFC5869, §2.3], SHA-512 collision resistance binds `kcm` to `(ikm, header)` without relying on AES-GCM key commitment [BCFG25, Appendix E.3].

### 6.1 Keyring payload

The authenticated plaintext is a canonical big-endian binary structure (`payload_version = 1`) holding strictly irreplaceable private state for a single identity, supporting both software-backed and hardware-backed signing keys:

```
payload          = u8(1)
                 ‖ u8(status)
                 ‖ identity_key
                 ‖ u64(created_at)
                 ‖ u16(c) ‖ (kem_seed[64] ‖ u64(not_before) ‖ u64(not_after) ‖ u8(flags))[c]
                 ‖ u32(nickname_count) ‖ nickname_record[nickname_count]

identity_key     = u8(0) ‖ sk[128]                                         ; software-backed (vk = sk[64..128])
                 | u8(1) ‖ vk[64]
                         ‖ u8(provider_len) ‖ provider[provider_len]
                         ‖ u16(handle_len)  ‖ handle[handle_len]           ; hardware-backed (sk stays on hardware)

nickname_record  = u8(len) ‖ utf8[len] ‖ vk[64]
```

Decoders MUST reject any payload violating any constraint below, including any `payload_version ≠ 1` or any trailing bytes after the last `nickname_record`, and MUST bound pre-allocation for `c` and `nickname_count` against the remaining payload length:

- `status` records the keyring's local lifecycle status: `0` (`Active`), `1` (`Revoked`), or `2` (`Burned`). Locally executing `Revoke` or `Burn` (or recording an externally observed revocation or burn) advances `status` monotonically (`Active → Revoked → Burned`, never downgrading) and marks all retained `kem_seed`s `decrypt_only`, so local signing and encryption refuse immediately (except signing a `BurnIdentity` upgrade from `Revoked`) while historical decryption remains possible.
- `identity_key` selects how the keyring's single `SLH-DSA-SHAKE-256s` identity is backed:
  - **Software-backed (tag `0`):** stores the 128-byte `SLH-DSA-SHAKE-256s` secret key `sk` (`vk = sk[64..128]`).
  - **Hardware-backed (tag `1`):** stores the 64-byte public identity `vk`, a non-empty printable ASCII `provider` identifier (`1 ≤ provider_len ≤ 64` bytes, ASCII `0x21..=0x7E`, e.g., identifying a PKCS#11 HSM, KMS, or other PQC hardware security module), and an opaque backend-defined `handle` (`1 ≤ handle_len ≤ 4096` bytes). Keeping `handle` opaque accommodates both stateful hardware (token serial, slot ID, PKCS#11 URI, KMS resource ID) and stateless/wrapped-key hardware (derivation paths or device-wrapped private key blobs) without coupling the keyring format to any specific hardware protocol.
    - The signing secret `sk` and any hardware PINs or user-verification secrets MUST NOT be stored in the keyring; PINs and physical presence are handled interactively by the hardware provider at sign time.
    - Any hardware signing backend MUST support pure `SLH-DSA-SHAKE-256s` with caller-supplied FIPS 205 context strings and mandatory hedged mode (using fresh device randomness for `addrnd`, failing rather than falling back to deterministic signing; [MESSAGES.md §3.1](MESSAGES.md#31-constants-labels-and-conventions)). Every signature in Actual Trash covers a small fixed-size payload (header metadata, detached tree root, or a key event), never a raw file stream.
    - When delegating a signature to hardware, the client MUST verify that the selected hardware key matches the keyring's pinned `vk` before signing (whenever exposed by the provider) **and** MUST always verify the produced `SLH-DSA-SHAKE-256s` signature against `vk` before releasing it (defending against both cross-persona slot confusion and fault-injection key recovery).
  - Any other backing tag MUST be rejected.
- `created_at` is the identity's creation timestamp (Unix seconds).
- The `c` (`0 ≤ c ≤ MAX_KEM_KEYS`) retained confidentiality entries store 64-byte FIPS 203 seeds `kem_seed = d ‖ z`, finite validity windows (`not_before_j < not_after_j` and `not_after_j − not_before_j ≤ MAX_KEY_LIFETIME`), and `flags`: `0` (`active`) or `1` (`decrypt_only`, set on retained prior keys during `Reset` and on all retained keys during `Revoke` or `Burn` so they are marked prunable while remaining usable for decryption until pruned); when `status ∈ {1, 2}`, every retained entry MUST have `flags = 1`. Entries MUST be sorted strictly ascending by `d_j = kem_seed_j[0..32]` (enforcing both canonical serialization and distinct `d_j` values, since FIPS 203 `ek_j` depends only on `d_j`). Both software-backed and hardware-backed keyrings store their `ML-KEM-1024` decapsulation seeds locally so decryption and verification do not require signing hardware.
- Each `nickname_record` encodes a validated raw UTF-8 nickname (§3) and its trusted 64-byte `vk`. Nicknames MUST be sorted strictly ascending by raw UTF-8 bytes, and the mapping MUST be 1-to-1 with every `vk` distinct and different from the keyring's own `vk`.

For software-backed keyrings, key generation MUST ensure `sk` is a valid FIPS 205 `SLH-DSA-SHAKE-256s` secret key (`PK.root` consistent with `SK.seed` and `PK.seed`). Because the keyring is authenticated under the passphrase via AES-256-GCM, loading keys from an unlocked keyring NEED NOT recompute `PK.root` from `(SK.seed, PK.seed)` or expand ML-KEM seeds until needed, so signing operations need not expand any ML-KEM seeds and message decryption operations need not rerun `SLH-DSA` key generation.

## 7. Key events

Public lifecycle transitions for an identity `vk` are represented as canonical big-endian, self-authenticating **key events** (format version `1`). Every event consists of a fixed-width signed `body` beginning with the uniform 66-byte header `u8(1) ‖ u8(kind) ‖ vk[64]` followed immediately by its 29,792-byte `SLH-DSA-SHAKE-256s` signature `σ` over `body`:

```
event          = body ‖ σ[29792]

Add            : body = u8(1) ‖ u8(1) ‖ vk[64] ‖ ek[1568] ‖ u64(not_before) ‖ u64(not_after)   ; 1,650 B
                 σ    = SLH-DSA-SHAKE-256s.Sign(sk, body, ctx=K("key:event:add"))

Reset          : body = u8(1) ‖ u8(2) ‖ vk[64] ‖ ek[1568] ‖ u64(not_before) ‖ u64(not_after)   ; 1,650 B
                 σ    = SLH-DSA-SHAKE-256s.Sign(sk, body, ctx=K("key:event:reset"))

RevokeIdentity : body = u8(1) ‖ u8(3) ‖ vk[64]                                                 ; 66 B
                 σ    = SLH-DSA-SHAKE-256s.Sign(sk, body, ctx=K("key:event:revoke"))

BurnIdentity   : body = u8(1) ‖ u8(4) ‖ vk[64] ‖ SK.seed[32]                                   ; 98 B
                 σ    = SLH-DSA-SHAKE-256s.Sign(sk, body, ctx=K("key:event:burn"))
```

**Event validation.** Decoders MUST reject any event with `version ≠ 1`, unknown `kind`, wrong total length, or trailing bytes:

- **`Add` (`kind = 1`) and `Reset` (`kind = 2`):** Require `ek` to pass the FIPS 203 §7.2 encapsulation-key check, `not_before < not_after`, `not_after − not_before ≤ MAX_KEY_LIFETIME`, and `SLH-DSA-SHAKE-256s.Verify(vk, body, σ, ctx=K("key:event:add" | "key:event:reset"))`.
- **`RevokeIdentity` (`kind = 3`):** Require `SLH-DSA-SHAKE-256s.Verify(vk, body, σ, ctx=K("key:event:revoke"))`.
- **`BurnIdentity` (`kind = 4`):** Parse `PK.seed = vk[0..32]` and `PK.root = vk[32..64]` from the header (`body[2..66)`) and `SK.seed = body[66..98)` (omitting unconstrained `SK.prf` keeps the burn seed canonical). First verify `SLH-DSA-SHAKE-256s.Verify(vk, body, σ, ctx=K("key:event:burn"))` for fast rejection against honest `vk`s, and then verify self-proof by recomputing `PK.root` from `(SK.seed, PK.seed)` via FIPS 205 and requiring it to equal `PK.root`.

**State resolution rules.** Given a totally ordered prefix of verified events for `vk` and a timestamp `now`:
- **Duplicate event bodies:** If an event with an identical `body` appears more than once in the prefix, only its first occurrence takes effect; later duplicates are ignored (preventing exact replay of an already-published `Add` or `Reset` after a newer `Reset`).
- **Unknown vs. Active vs. Terminal states:** If the prefix contains no verified events for `vk`, its status is `Unknown`. Otherwise `Burned` dominates `Revoked`, which dominates `Active`. Neither `Revoked` nor `Burned` can ever transition back to `Active`.
- **Reset:** A `Reset` event invalidates every confidentiality key appearing earlier in the prefix without enumerating prior keys, and activates its fresh confidentiality key.
- **Active confidentiality keys:** If `vk` is `Active`, its active confidentiality keys at `now` are all `ek`s added at or after the latest effective `Reset` in the prefix (if any) satisfying `not_before ≤ now < not_after`. If `vk` is `Unknown`, `Revoked`, or `Burned`, its active confidentiality key set is empty.
- **Offline revocation certificates:** A revocation certificate produced during identity creation is simply a pre-signed `RevokeIdentity` event (independent of any prior `Add` or `Reset` event) stored offline and published only if needed.

## 8. Versioning

The encrypted keyring envelope (§6), keyring payload (§6.1), and key event format (§7) are each versioned independently via their own format version bytes and domain-separated `K` labels (§5), decoupled from the message protocol version in [MESSAGES.md §8](MESSAGES.md#8-versioning).

Any change to the underlying identity or confidentiality key algorithms (`SLH-DSA-SHAKE-256s` or `ML-KEM-1024`) MUST increment the keyring envelope and payload version bytes and allocate new event format versions so keys are never silently reused across suites.

## 9. References

- **[FIPS203]** NIST. *Module-Lattice-Based Key-Encapsulation Mechanism Standard*. FIPS 203, August 2024. https://doi.org/10.6028/NIST.FIPS.203
- **[FIPS205]** NIST. *Stateless Hash-Based Digital Signature Standard*. FIPS 205, August 2024. https://doi.org/10.6028/NIST.FIPS.205
- **[SP800-38D]** M. Dworkin. *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*. NIST SP 800-38D, November 2007. https://doi.org/10.6028/NIST.SP.800-38D
- **[RFC2119]** S. Bradner. *Key words for use in RFCs to Indicate Requirement Levels*. BCP 14, RFC 2119, March 1997. https://www.rfc-editor.org/rfc/rfc2119
- **[RFC5869]** H. Krawczyk, P. Eronen. *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*. RFC 5869, May 2010. https://www.rfc-editor.org/rfc/rfc5869
- **[RFC8174]** B. Leiba. *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*. BCP 14, RFC 8174, May 2017. https://www.rfc-editor.org/rfc/rfc8174
- **[RFC9106]** A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson. *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*. RFC 9106, September 2021. https://www.rfc-editor.org/rfc/rfc9106
- **[BCFG25]** M. Backendal, S. Clermont, M. Fischlin, and F. Günther. [Key Derivation Functions Without a Grain of Salt](https://eprint.iacr.org/2025/657.pdf#page=45). EUROCRYPT 2025, full version, Appendix E.3.
