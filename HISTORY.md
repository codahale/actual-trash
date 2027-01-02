# Actual Trash — Key Histories

## 1. Purpose

A **key history** is an unordered set of authenticated statements for a single [identity](IDENTITY.md). An **event** carries a statement and the signature that authenticates it. The owner registers or rotates an ML-KEM key by signing an **update** with a sequence number. The owner can permanently revoke the ML-DSA key by releasing a revocation certificate prepared in advance.

Given an authenticated key identifier, a relying party can verify each event independently. An owner audits the entire visible history against the statements they expected to be published. A sender checks the current status to decide whether to encrypt to the key or accept a signature made with it (§6).

Relying parties reconcile histories `A` and `B` for the same ML-DSA key by taking their union. The resulting status is `status(A ∪ B)`. The union retains conflicting statements without giving precedence to the first one received.

## 2. Design goals

1. **Self-authentication.** Given an authenticated key identifier, a relying party can authenticate the corresponding ML-DSA public key and verify its history without additional trusted information.
2. **Owner authority.** Only a party with signing authority for the ML-DSA key can authorize statements in its history.
3. **Encryption key rotation.** An owner can replace their ML-KEM key without changing their ML-DSA key or its identifier.
4. **Permanent revocation.** Any history containing a revocation statement has revoked status regardless of the sequence numbers of any updates.
5. **Pre-signed revocation.** An owner can prepare a revocation certificate for later release without further access to the ML-DSA secret key. The certificate remains valid indefinitely, regardless of intervening events, including those authorized after compromise.
6. **Compromise containment.** Compromise of an ML-KEM secret key neither compromises other independently generated keys nor confers authority to produce key events.
7. **Cross-protocol isolation.** Signatures obtained through other supported uses of an ML-DSA key cannot be repurposed to authorize key events, or vice versa.
8. **Order-independent semantics.** All conforming implementations derive the same status from the same set of authenticated statements, regardless of event delivery order, duplication, or grouping. This holds even when statements conflict.
9. **Bounded incremental status checks.** A sender can process events in any order in a single pass with retained state per ML-DSA key independent of history size. Incorporating the statements in history `B` into the status derived from history `A` yields the same result as evaluating `A ∪ B` from scratch.
10. **Hardware and software signing.** Owners can produce events using hardware-backed or software-based ML-DSA keys, including non-exportable signing keys.
11. **Transport independence.** Event production and verification require no interaction with distribution infrastructure.
12. **Post-quantum security.** Authentication and integrity guarantees withstand computationally bounded quantum adversaries.
13. **Owner audits.** An owner can identify missing and unexpected statements in the supplied history, including updates that no longer affect the current status.

## 3. Non-goals

- Establishing the real-world identity of a key owner.
- Maintaining identity continuity across different ML-DSA keys.
- Delegating authority to produce key events.
- Restoring control of a lost or compromised ML-DSA key.
- Reversing an authorized revocation, including one released accidentally or prematurely.
- Supporting hardware-backed ML-KEM keys.
- Distributing or discovering events.
- Establishing the completeness, freshness, or globally authoritative ordering of a supplied history.
- Preventing a key owner from producing conflicting histories.
- Establishing when an event was produced.
- Determining the historical validity of messages or signatures following revocation.
- Protecting the confidentiality of published events or their relationships.
- Specifying the storage or protection of secret keys or unreleased revocation certificates.

## 4. Threat model

### 4.1 Participants

- **Owner.** The original holder of the ML-DSA signing credential.
- **Relying party.** A party possessing an authenticated key identifier and evaluating a supplied history. Both owners auditing their own histories and senders checking another party's key status act as relying parties.
- **Adversary.** A party attempting to influence a relying party's interpretation of a key history.

### 4.2 Adversary capabilities

We assume the adversary can exercise any combination of the following capabilities.

- Observe all public keys and published events.
- Generate arbitrary ML-DSA and ML-KEM key pairs.
- Produce arbitrary events for keys they control.
- Supply arbitrary byte sequences to a relying party.
- Insert, omit, reorder, duplicate, modify, and combine events for different keys.
- Present different histories to different relying parties.
- Compromise any number of ML-KEM secret keys.
- Compromise an ML-DSA secret key or obtain temporary signing access without learning the secret key.
- Obtain and prematurely release a pre-signed revocation certificate.
- Obtain signatures on adversary-chosen messages through other supported uses of an ML-DSA key.
- Act as a malicious key owner, including producing contradictory authorized events.
- Perform computationally feasible classical and quantum computations.

### 4.3 Assumptions

- The relying party possesses an authentic identifier for the ML-DSA key of interest.
- The owner maintains a record of expected publications independently of the history being audited.
- Honest owners generate replacement ML-KEM keys independently using adequate cryptographic randomness.
- Honest participants execute the protocol correctly.
- A relying party performing incremental verification retains the integrity of its previously derived state.
- The underlying cryptographic assumptions hold.

### 4.4 Consequences of compromise

| Compromised material | Consequences |
|---|---|
| ML-KEM secret key | Messages encrypted to that key may lose confidentiality. The adversary gains no authority over the key history. |
| ML-DSA signing authority | Even temporary access lets the adversary sign statements for later release, exhaust the sequence number space (§5.4), or revoke the key. They cannot invalidate a previously produced revocation certificate or reverse an observed revocation. |
| Unreleased revocation certificate | The adversary can cause premature permanent revocation by releasing the certificate. They gain no authority to issue updates. |

### 4.5 Limits of verification

A relying party can authenticate statements in the supplied events and derive key status from those statements. The relying party cannot establish that the supplied history is complete, current, unique, or consistent with the history observed by any other party.

The highest observed sequence number establishes precedence among the supplied updates. It gives no assurance that an update is recent or that a higher number has never been issued.

Following compromise of ML-DSA signing authority, a relying party cannot distinguish the owner's events from the adversary's by their signatures alone. A valid revocation certificate remains effective whenever encountered, regardless of which party produced it.

## 5. Key history state machine

### 5.1 Events

#### 5.1.1 Field types and constraints

The protocol uses only ML-DSA-87 and ML-KEM-1024. Events contain no version or algorithm identifiers.

| Type | Constraint |
|---|---|
| `VerificationKey` | ML-DSA-87 verifying key in the standard 2,592-byte [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) encoding |
| `EncapsulationKey` | ML-KEM-1024 encapsulation key in the standard 1,568-byte [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) encoding, passing the encapsulation key check in FIPS 203 §7.2, including the modulus check |
| `Signature` | ML-DSA-87 signature in the standard 4,627-byte FIPS 204 encoding |
| `Sequence` | Unsigned 64-bit integer in the inclusive range 0 through 2⁶⁴ − 1 |
| `KeyID` | 64-byte identity derived from `vk` using [`key_id(vk)`](IDENTITY.md#key-identifier) |

Events omit the key identifier because each statement carries `vk`.

#### 5.1.2 Abstract event types

```text
Update {
    vk: VerificationKey
    sequence: Sequence
    ek: EncapsulationKey
}

Revocation {
    vk: VerificationKey
}

Statement = Update | Revocation

Event {
    statement: Statement
    signature: Signature
}

History = Set<Statement>
```

Registration and rotation both use `Update`. A signed `Revocation` is a revocation certificate.

Statements are equal when their types and all fields are equal. Key equality uses the standard encoded bytes. Multiple signatures over the same statement contribute just one element to a history. Two updates conflict if their `vk` and `sequence` fields agree and their `ek` fields differ.

#### 5.1.3 Validity predicates

- **Well-formedness.** A statement is well-formed if it has one of the two types in §5.1.2 and its fields satisfy §5.1.1.
- **Authenticity.** An event is authentic if its statement is well-formed and its signature verifies under `statement.vk` over the statement digest with the context for its type (§7).
- **Eligibility.** An event can contribute its statement to a history for an authenticated identifier `id` exactly when the event is authentic and `key_id(event.statement.vk) = id`.

For a given set of supplied events, the history contains the statements of all eligible events in that set. An owner can sign and privately retain a revocation certificate without adding its statement to the published history. A relying party who receives and verifies the certificate includes the revocation in their own history.

Eligibility is independent of other events. Gaps, conflicts, supersession, and revocation do not affect it.

#### 5.1.4 Owner issuance rules

The owner signs each statement with the ML-DSA signing credential corresponding to `vk`. Each issuing device maintains a local record of updates it has issued or authenticated for that key.

- If the device has neither issued nor authenticated an update for this key, it may choose any `Sequence` value. Otherwise, the device must choose a sequence number greater than the highest one in its record for each new update, even the first one it issues. Gaps are permitted. If the maximum has been reached, §5.4 applies. Two devices can independently choose the same number. Retrying publication of an unchanged update uses its original sequence number.
- For routine rotation, the owner should generate a fresh ML-KEM key pair.
- Possess the ML-KEM decapsulation key corresponding to each `ek` at issuance. The verifier checks the encapsulation key and the owner's signature. The event carries no proof of possession of the decapsulation key.
- The owner may sign a revocation certificate at any time, including before the first update. Once the owner releases a certificate or learns that a valid certificate has been released, they cease issuing updates for that ML-DSA key.

These rules govern issuance. A verifier applies only the predicates in §5.1.3 and can authenticate an update without observing any earlier update.

### 5.2 Status determination

Evaluate the following rules in order over the history. The first matching rule determines the status.

| Condition | Status |
|---|---|
| The history contains a `Revocation` statement. | **Revoked** |
| The history is empty. | **Unknown** |
| Updates at the highest sequence number specify two or more distinct ML-KEM public keys. | **Conflicted** |
| Updates at the highest sequence number specify exactly one ML-KEM public key. | **Active** |

Only **Active** supplies a usable ML-KEM public key. A relying party uses the unique key at the highest sequence number. While **Conflicted**, it cannot select among competing keys or fall back to a lower sequence number.

**Unknown** means the relying party has observed no authenticated statements for the key. It makes no claim about whether the owner has registered the key.

### 5.3 Incremental status checks

For each authenticated key identifier, the verifier retains one of four states. In `Active(n, K)` and `Conflicted(n)`, `n` is the highest observed sequence number and `K` is the usable ML-KEM public key when active.

The initial state is `Unknown`. An authenticated `Revocation` changes any state to `Revoked`, which is terminal. Otherwise, apply each authenticated update `(m, K′)` as follows.

| Current state or condition | Result |
|---|---|
| `Unknown` | `Active(m, K′)` |
| `Active` or `Conflicted` with `m > n` | `Active(m, K′)` |
| `Active(n, K)` with `m = n` and `K′ ≠ K` | `Conflicted(n)` |
| All other cases | Unchanged |

For example, updates `(7, A)` and `(7, B)` for distinct keys produce `Conflicted(7)`. Adding `(9, C)` yields `Active(9, C)`. The result is the same if the verifier receives `(9, C)` first. No update at sequence number 8 is required.

### 5.4 Sequence number exhaustion

Sequence numbers never wrap or reset for the same ML-DSA key. A unique update at the maximum sequence number remains active unless a conflicting update at that number or a revocation certificate is observed. A conflict at the maximum cannot be resolved by another update.

An adversary with temporary signing access can issue an update at the maximum sequence number naming an ML-KEM key they control. The owner cannot supersede it, even after the adversary loses access. The protocol accepts this loss of rotation capability as a consequence of signing authority compromise. The owner can still revoke the ML-DSA key, including with a pre-signed certificate.

## 6. Using a key history

### 6.1 Owner audit

The owner compares the visible history `H` with the independently recorded set of statements they expected to be published, `E`. Include a pre-signed revocation statement in `E` only once the owner intends to publish it.

1. Identify missing statements (`E ∖ H`) and unexpected statements (`H ∖ E`) using statement equality (§5.1.2).
2. Identify every sequence number at which updates in `H` specify distinct ML-KEM keys, including conflicts superseded by later updates. A disagreement that appears only when combining `H` and `E` is reported through the missing and unexpected statements in step 1.
3. Compare the status and any active ML-KEM key derived from `H` with those the owner expected.

An unexpected statement warrants investigation even if the current status and encryption key match the owner's expectations. The audit covers only the history visible to the owner (§4.5). If the owner omits an intended publication from `E`, the audit cannot detect its absence and will flag it as unexpected if present.

### 6.2 Sender status check

The sender uses the bounded state in §5.3 to decide whether to encrypt to the key. The same status governs acceptance of signatures on messages and detached signatures. The sender relies on the distribution mechanism for any required assurances of freshness and completeness.

If a status check is interrupted, the sender may resume from the state derived from statements verified so far. The partial result cannot satisfy a requirement for a completed refresh. A verified revocation remains terminal.

Cryptographic verification determines whether a signature is valid for the signed content and the ML-DSA public key. Key status separately determines whether the sender may accept a valid signature. For a signature verified with `vk`, require `key_id(vk)` to equal the authenticated identifier whose status was checked. Reject an invalid signature or an identifier mismatch regardless of status. A signature can verify under a revoked key and still be unacceptable.

| Key status | Encrypt | Accept a cryptographically valid signature |
|---|---|---|
| **Unknown** | No | No |
| **Active** | Yes, using the ML-KEM key at the highest sequence number | Yes |
| **Conflicted** | No | Yes |
| **Revoked** | No | No |

A unique update at a higher sequence number clears the conflict. The earlier conflict remains visible in an owner audit.

## 7. Event encoding and signatures

### 7.1 Conventions and domain separation

Quoted strings are ASCII without a terminating NUL. `‖` denotes byte concatenation. `u8` and `u64` encode unsigned integers in one and eight bytes respectively, most significant byte first. Keys and signatures use the encodings in §5.1.1.

```text
NAME           = "actual-trash"
Label(purpose) = NAME ‖ " " ‖ purpose
```

The purpose strings follow the `role:scheme:use` convention and are pairwise prefix-free. Both statement types use the same hash label. The tag selects the signature label, which supplies the entire FIPS 204 context string `ctx`. The labels are implicit in the protocol and occupy no bytes on the wire.

| Tag | Statement | ML-DSA context |
|---|---|---|
| `0x00` | `Update` | `Label("sig:history:encryption-key")` |
| `0x01` | `Revocation` | `Label("sig:history:revocation")` |

### 7.2 Wire format

`M` is the complete encoded statement, including its tag. An event is exactly `M ‖ σ`, where `σ` is the 4,627-byte signature. There are no length fields or padding.

| Statement | Encoding `M` | Statement bytes | Event bytes |
|---|---|---:|---:|
| `Update` | `u8(0) ‖ vk ‖ u64(sequence) ‖ ek` | 4,169 | 8,796 |
| `Revocation` | `u8(1) ‖ vk` | 2,593 | 7,220 |

Both signing and verification compute the statement digest from `M`.

```text
D = SHA-512(Label("hash:history:statement") ‖ M)
```

Use all 64 bytes of `D` as the message input to pure ML-DSA-87. Do not use HashML-DSA or include `D` in the event.

### 7.3 Signing

1. Check the statement's well-formedness (§5.1.3) and apply the owner issuance rules (§5.1.4). Select `ctx` from §7.1, encode `M` and compute `D` as in §7.2.
2. Compute `σ = ML-DSA-87.Sign(sk, D, ctx)` using pure ML-DSA in hedged mode (FIPS 204 Algorithm 2). The signer draws 32 fresh bytes from a cryptographically secure random generator for each signature.
3. Verify the returned signature against the same `vk`, `D` and `ctx` as in §7.4. If any check, randomness generation or signing operation fails, return an error without emitting an event. Otherwise emit `M ‖ σ`.

### 7.4 Verification and errors

For one candidate event and an authenticated key identifier `id`, perform the following checks.

1. Read the tag. Reject a missing or unknown tag. Require the exact event length for that tag, rejecting truncation and trailing bytes.
2. Split the fields according to §7.2. Check the statement's well-formedness (§5.1.3), including the encapsulation key check when present. Require `key_id(vk) = id`.
3. Select `ctx` for the tag and compute `D` as in §7.2 using the exact statement bytes received. Require `ML-DSA-87.Verify(vk, D, σ, ctx)` to succeed (FIPS 204 Algorithm 3).

On success, return the authenticated statement. On failure or interruption, return an error without adding a statement or changing the key status.

## Appendix A. Conformance examples

### A.1 Reproducible encodings

For these test inputs only, `bytes(a..b)` denotes consecutive byte values from `a` inclusive to `b` exclusive. Use FIPS 204 `ML-DSA.KeyGen_internal` with seed `bytes(0..32)` and FIPS 203 `ML-KEM.KeyGen_internal` with `d = bytes(32..64)` and `z = bytes(64..96)`. Use the resulting `vk` for both events.

| Event | Sequence | FIPS 204 signing randomness `rnd` |
|---|---|---|
| Update with the generated `ek` | `0x0102030405060708` | `bytes(96..128)` |
| Revocation certificate | — | `bytes(128..160)` |

Expected values in hexadecimal follow. Each `D` is the signing input from §7.2. The last two values are test checksums over the complete encoded events, including their signatures.

```text
key_id(vk)             = b8aa35895bf47ab9146f29d464dc7888f3af64b0ac0d5b76d1019e92cab94b536d9c5252793a345ea4f3be25867c14e342d53842b4080df0c2f95a138f36eff5
D (update)             = 5239f66c0792a24c59878b9921b6cb633d173e6d829ee79035b7530b600220c52240acd313b2ea29d985a81887f88bd642fc4d943588b713babd4b503f7a4ab1
D (revocation)         = 1236800d28bec921c51af1e7a24d060f3f76c88cb0873a18867d8935a94ae0edaf2ffcc3b59289292f0af70699237683c6aa30f32079952e9ac6dfb51becc8a7
SHA-512(update)        = 87539276ef70dedcd80b9ceaa040ad1bd6347e90d9d45ab0a6c6070b0a75466fb98caa7aac194ff8ac2375c47f721be092aeff6c79e923be97eb456a318d6ae8
SHA-512(revocation)    = b4021ff53aa6719300d148e0ceef23f404003a31dc0b97eacc9898775b0fd6057bf3eb29b157649d8e93dce4e212b6385946034d1f1a01b3bda7c0030ce13bfb
```

### A.2 Expected outcomes

- The update alone yields `Active(0x0102030405060708, ek)`. Signing the same statement again with fresh randomness produces another event. Verifying both leaves one statement in the history.
- The revocation alone or both events in either order yield `Revoked`.
- Reject either event with a missing final byte, an appended zero byte, an unknown tag, a mismatched identifier, or a signature produced using the other event's context.
- Reject signatures over `M`, over unlabeled `SHA-512(M)`, or over a digest computed with the statement tag omitted.
- Reject the update if its sequence bytes are reversed without signing again. Reject a correctly signed update whose `ek` fails the modulus check.
- The example in §5.3 yields the same final status for every delivery order. An owner audit still reports the conflict at sequence 7.
