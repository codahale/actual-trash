# Actual Trash — Key Distribution Protocol Design

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## Contents

- [1. Goals and design overview](#1-goals-and-design-overview)
- [2. Threat model and security targets](#2-threat-model-and-security-targets)
- [3. Primitives and conventions](#3-primitives-and-conventions)
- [4. Key events and state machine](#4-key-events-and-state-machine)
- [5. Transparency log and verifiable prefix maps](#5-transparency-log-and-verifiable-prefix-maps)
- [6. Checkpoints and verifying witnesses](#6-checkpoints-and-verifying-witnesses)
- [7. Network protocol](#7-network-protocol)
- [8. Local state and Messages integration](#8-local-state-and-messages-integration)
- [9. Randomness and constant-time execution](#9-randomness-and-constant-time-execution)
- [10. Versioning](#10-versioning)
- [11. References](#11-references)
- [Appendices A–B](#appendix-a-test-vectors): [Test vectors](#appendix-a-test-vectors) · [Security model and supporting arguments](#appendix-b-security-model-and-supporting-arguments)

## 1. Goals and design overview

Actual Trash's message protocol ([MESSAGES.md](MESSAGES.md)) assumes senders and receivers already hold trusted `SLH-DSA-SHAKE-256s` identity keys (`vk`) and `ML-KEM-1024` confidentiality keys (`ek`, `dk`). This document specifies the key distribution layer on top of [MESSAGES.md](MESSAGES.md): how participants publish and rotate short-term `ML-KEM-1024` encapsulation keys for bounded forward secrecy, transfer, revoke, or burn long-term `SLH-DSA-SHAKE-256s` identities, burn compromised `ML-KEM-1024` keys, and synchronize key state asynchronously over a verifiable post-quantum transparency log.

- **Offline-first asynchronous operation.** Encrypting, decrypting, and verifying messages and detached signatures remain strictly offline operations against the client's locally cached, verified prefix of key state. Synchronizing with a key log ("freshening") is an independent, asynchronous operation; real-time interactive key agreement belongs on protocols such as TLS or MLS.
- **Post-quantum only.** User keys remain `SLH-DSA-SHAKE-256s` and `ML-KEM-1024` as in [MESSAGES.md](MESSAGES.md). Log operators and verifying witnesses use `ML-DSA-87` [FIPS204] for compact, fast Level-5 signatures on checkpoints and cosignatures.
- **Minimal metadata.** An identity at this layer is purely its 64-byte `vk`. Public events carry no human-readable names, timestamps, validity windows, device identifiers, or revocation reasons. Human-readable names live solely in each user's secret local trust map.
- **Bounded forward secrecy without trusted clocks.** Each identity exposes at most one active `ek` at a time and retains old `dk`s locally on an owner-chosen schedule to decrypt messages from senders with stale prefixes. Rotating to a new `ek` and later deleting old `dk`s bounds exposure without timestamps or validity windows.
- **Hardware-friendly long-term identities.** `SLH-DSA-SHAKE-256s` keys are expected to be hardware-backed (accessible for signing messages and key updates, though potentially non-exportable). All signed event transcripts are compact (64–136 bytes), pre-generated revocation certificates remain valid indefinitely, and the `Transfer → Revoke → Burn` precedence ladder lets a pre-generated revocation override a hijacked transfer even when `sk` cannot be exported to burn it.
- **Zero-trust authenticity and upfront non-omission.** Every bucket lookup returns self-verifying events (`SLH-DSA` signatures or raw key-burn proofs), so even a colluding log and witness quorum cannot forge keys, revocations, or burns. Verifying witnesses independently replay the append-only log and cosign both the log root and the deterministic prefix-map roots, blocking split views and omissions up front.
- **Private, CDN-friendly lookups at global scale.** Clients query hash-prefixed buckets over HTTPS with binary wire formats, deterministic anti-de-anonymization bucket depths, immutable static tiles, and a cryptographically verified unchanged-bucket fast path.

### 1.1 Design overview

The specification spans three coupled parts of one layer:

1. **Key events and state machine (§4).** Five self-contained, fixed-size binary events govern all public state:
   - `PublishEk`: sets an identity's active `ek` with a strictly incrementing per-identity sequence number `seq` (`0, 1, 2, …`).
   - `Transfer`: immediately ends `vk_old` and links it to a successor `vk_new`, countersigned by both keys under distinct contexts.
   - `Revoke`: immediately revokes `vk` with no successor (omitting `seq` so pre-generated revocation certificates stay valid indefinitely).
   - `BurnIdentity`: publishes `SK.seed` alongside `vk` (`PK.seed ‖ PK.root`), publicly proving total compromise of `vk` with no signature required.
   - `BurnEk`: publishes the 32-byte FIPS 203 seed `d` alongside `pkh_kem(ek)`, allowing anyone who discovers a leaked `dk` seed to burn `ek` without knowing which identity owns it.

   Identity states advance along a strictly monotonic four-tier ladder: `Absent / Active → Transferred → Revoked → Burned`. `BurnIdentity` overrides every prior state (including `Transferred` and `Revoked`); `Revoke` overrides `Active` and `Transferred` (killing any prior transfer); `Transfer` is valid only from `Absent` or `Active` (first transfer wins).

2. **Transparency log, verifiable prefix maps, and HTTPS protocol (§§5–7).** A log server maintains an append-only RFC 9162 compact Merkle tree (`tlog`) of raw events alongside two compressed binary Merkle Prefix Trees deterministically folded from the tlog: the **`vk` map** (mapping `vk` to its winning event) and the **`ek` map** (mapping burned `pkh_kem(ek)` to its `BurnEk` event). One `ML-DSA-87`-signed checkpoint commits to `(origin_hash(canonical_log_url), pkh_mldsa(log_vk), tree_size, log_root, vk_count, vk_map_root, ek_count, ek_map_root)`. Verifying witnesses stream raw event tiles, validate every event, reproduce all three roots independently, and cosign the checkpoint. Clients discover `log_vk` over HTTPS (`GET /key`), verify witnessed checkpoints and tlog consistency proofs, and fetch immutable hash-prefixed bucket proofs (`GET /bucket-proof/...`, ~1.5 KiB) before fetching full buckets (`GET /bucket/...`) only when a bucket's `subtree_hash` changed, at a deterministic depth `bucket_depth(count)` (targeting 32–64 entries per bucket). Submissions use a stateless 2-step online `ML-KEM-1024` proof of possession (PoP) for `PublishEk` and 1-step submission for all other events.

3. **Abstract local state and [MESSAGES.md](MESSAGES.md) integration (§8).** Local storage formats and encryption at rest are left to implementations. Logically, a client holds its own identity key, optional pre-generated `Revoke` cert, local `dk` set, per-log verified checkpoint and bucket hashes, and a secret nickname map storing full verified succession chains `[anchor_vk, …, current_vk]`. Tracking the full chain makes burn and post-transfer revocation tainting strictly path-relative to each user's trust anchor. Decrypting and verifying surface the distinction between *"revoked / rotated off"* and *"burned"* to the local user, and gate decryption of messages addressed to a burned `ek` behind an explicit user override.

### 1.2 Operations

1. **Key lifecycle publication (§§4, 7.3):** Publish/rotate an active `ek` (with online `ML-KEM` PoP), transfer an identity to a countersigned successor, revoke an identity (live or pre-generated), burn an identity (`SK.seed`), or burn an encapsulation key (`d`).
2. **Asynchronous freshening (§§6, 7.2, 8.2):** Fetch `log_vk` and the latest witnessed checkpoint, verify witness quorum and tlog consistency from the prior checkpoint, and refresh hash-prefixed `vk` and `ek` buckets for tracked contacts and local keys.
3. **Witness cosigning (§§6.2, 7.4):** Replay new event tiles, strictly validate every event and state transition, recompute `(log_root, vk_map_root, ek_map_root)`, and cosign matching checkpoints.
4. **Offline [MESSAGES.md](MESSAGES.md) operations (§8.3):** Resolve recipient `(current_vk, active_ek)` targets for encryption and enforce sender `vk_S` and recipient `ek_R` status checks during decryption and detached signature verification.

### 1.3 Non-goals

- Online or interactive key exchange, per-message forward secrecy, or group key management (use TLS or MLS).
- Human-readable global directories, usernames, profile metadata, key discovery / out-of-band identity verification, or web-of-trust endorsements.
- Multi-device key management or device identifiers.
- Trusted timestamps, signed key expiration / validity windows, or pre-published future key bundles.
- On-disk serialization, secret-key storage formats, or encryption at rest for local client state.
- Spam/DoS controls (rate limiting, authentication, proof-of-work / hashcash) and transport-layer anonymity (OHTTP, Tor, proxies)—both are out of scope of the core wire protocol and strongly recommended for deployments (§2.5).
- Hiding public write-side log activity (event insertion order, rotation cadence, and transfer graphs), non-secret operational or CDN cache timing, offline client timing, or local and physical side channels (§§2.2, 2.5).
- Federation or consensus across distinct logs (multiple independent logs are supported by pairing contacts with log URLs; cross-log federation is out of scope).
- Resilience to a broken `RBG` (§9).

## 2. Threat model and security targets

This section states the adversarial model, security targets, and known limitations of the key distribution layer. Appendix B collects the supporting cryptographic arguments.

### 2.1 Actors and keys

- **Participant (`vk`, `sk`, `ek`, `dk`):** An individual identified by a 64-byte `SLH-DSA-SHAKE-256s` verification key `vk` and holding zero or more `ML-KEM-1024` decapsulation key seeds `(d, z)` (with encapsulation keys `ek`). As in [MESSAGES.md](MESSAGES.md) §2.1, honest `SLH-DSA` and `ML-KEM` keys are generated independently from `RBG`.
- **Log operator (`log_vk`, `log_sk`, PoP token key):** Operates an HTTPS server that validates submissions (including online `ML-KEM` PoP for `PublishEk` using a server-only authenticated-encryption token key, §7.3.1), appends events to the tlog, computes the `vk` and `ek` prefix maps, signs checkpoints with `ML-DSA-87`, and serves tiles and buckets.
- **Verifying witness (`witness_vk`, `witness_sk`):** Independently streams raw event tiles from one or more configured logs, verifies every event and state transition, reproduces `(log_root, vk_count, vk_map_root, ek_count, ek_map_root)`, and cosigns checkpoints with `ML-DSA-87`. Each client configures its own trusted witness set and quorum policy locally; a log operator does not choose a client's witnesses.
- **Auditor / monitor:** Any third party or key owner that streams raw event tiles from the tlog to independently verify state folding or monitor for unexpected events affecting its own keys.
- **Outside observer:** Sees all public log tiles, checkpoints, bucket responses, and network traffic metadata (timing, IP addresses, sizes, and shared CDN/proxy cache timing).

### 2.2 Adversary behavior and observations

As in [MESSAGES.md](MESSAGES.md) §2.2, the adversary knows the protocol and all public keys, may perform quantum computation, and interacts classically and **adaptively** with honest participants, logs, witnesses, and network intermediaries—adapting each key choice, event submission, query, cosign request, corruption, and network action to all earlier observations. The adversary may:

- **Interact adaptively with online log and witness endpoints:** Submit arbitrary valid, malformed, forged, replayed, concurrent/racing, or out-of-order requests to any log endpoint (`GET` read paths, `POST /submit/ek/challenge`, `POST /submit/ek`, and `POST /submit/event`) and any witness endpoint (`GET /key` and `POST /cosign`). This includes interleaving PoP challenges and completions with competing state transitions, probing validation and state-transition responses, and (when controlling a log or network path) serving malformed, inconsistent, or delayed event tiles to witnesses during catch-up.
- **Interact adaptively with honest participants and keys:** Generate arbitrary adversarial `SLH-DSA` and `ML-KEM` keys (including prefix-colliding keys and arbitrary transfer graphs or cycles), induce or observe honest participants' key lifecycle events and freshening requests, and adapt subsequent actions to observed states.
- **Perform remote timing and cache-timing measurements:** Measure response latencies, HTTP status codes, and shared CDN/proxy cache timing across adaptive requests to online log servers, verifying witnesses, and (where exposed) online client operations.
- **Adaptively compromise the log operator:** Compromise `log_sk`, the server's PoP token key, and all server state at any point—including after clients have pinned `log_vk` and verified earlier checkpoints—attempting to forge user events, omit admitted events from buckets, alter `bucket_depth`, bypass PoP hygiene, or present conflicting checkpoints (split views) to different clients or witnesses.
- **Adaptively compromise witnesses:** Compromise a subset of witnesses over time based on prior observations. Per-client upfront safety (non-omission and valid map folding for a checkpoint) assumes fewer than that client's configured witness quorum are compromised at the time that checkpoint is cosigned. Cross-client split-view resistance between two clients additionally assumes **quorum intersection**: every witness quorum accepted by one client and every witness quorum accepted by the other share at least one honest witness at cosigning time (otherwise a malicious log can present conflicting forks to disjoint honest witness sets). Returning clients that have already verified an earlier checkpoint still detect post-hoc equivocation via RFC 9162 consistency proofs even if the witness quorum is adaptively compromised later; by contrast, a fresh client bootstrapping after a witness quorum has already been compromised has no prior `old_cp` and cannot detect a split view relative to earlier clients. Authenticity targets hold unconditionally even if the log operator and *all* witnesses collude from the start.
- **Adaptively compromise user keys:** Compromise individual `ML-KEM` decapsulation keys `dk` (without compromising `sk`), or compromise an identity's `SLH-DSA` signing access (either signing-only access to a hardware token, or full extraction of `SK.seed`), at any point—including after observing earlier honest rotations, transfers, or messages.
- **Actively control the network across all links:** Intercept, delay, drop, replay, or reorder network traffic between clients and logs, between logs and witnesses, and through CDNs or proxies (causing clients to operate on stale prefixes, delaying witness catch-up, or correlating traffic metadata).

**Timing and side-channel boundary:** Remote execution-timing attacks against secret-bearing cryptographic operations and secret comparisons on online endpoints (log servers, verifying witnesses, and online clients) are **in scope** (§§2.3, 2.5, 7.3.1, 9). By contrast, **local and physical side channels** (such as power, electromagnetic, fault injection, or co-resident microarchitectural/cache attacks), **non-secret operational and structural timing** (such as bucket sizes, public validation stages, or witness catch-up latency), **offline client operation timing** ([MESSAGES.md](MESSAGES.md) §2.5), and **server availability/DoS** remain outside the cryptographic threat model (§2.5).

### 2.3 Security targets

1. **Event authenticity (unconditional against adaptive adversaries and log + witness collusion).** Even against an adaptive adversary that interacts with honest participants and compromises the log operator and *every* witness, a client should accept a `PublishEk`, `Transfer`, or `Revoke` event for an honest `vk` only if `vk`'s signing key produced it (and for `Transfer`, only if `vk_new`'s signing key also countersigned it), `BurnIdentity` for `vk` only given a valid `SK.seed` generating `vk`, and `BurnEk` for `ek` only given a valid seed `d` generating `ek`.
2. **Rollback protection for `ek` updates.** For an honest `vk`, an adaptive adversary should not be able to replay or race an older valid `PublishEk` event to revert `vk` to an earlier `ek`, because `seq` advances by exactly `+1` from `0` and all readers/witnesses verify `seq` deterministically (and logs re-check §4.2 atomically under the append lock, §7.3).
3. **Upfront non-omission and split-view resistance.** Under an honest witness quorum for a client (fewer than its configured quorum compromised when a checkpoint is cosigned), a malicious log operator cannot adaptively omit any admitted event from a bucket response or serve a `vk_map_root` or `ek_map_root` that disagrees with the tlog fold. Between any two clients whose accepted witness quorums intersect in at least one honest witness at cosigning time, a malicious log cannot present conflicting checkpoints (split views). Furthermore, once a returning client accepts a checkpoint at `old_tree_size`, it rejects any later checkpoint that fails an RFC 9162 consistency proof from `old_log_root` (catching equivocation even if the witness quorum is adaptively compromised later; fresh clients bootstrapping after quorum compromise have no prior `old_cp` and rely on quorum honesty at bootstrap).
4. **Hardware-key hijack recovery (`Transfer → Revoke → Burn`).** If an adversary adaptively gains signing-only access to a non-exportable hardware `sk_old` and publishes `Transfer(vk_old → vk_evil)`, the owner's pre-generated `Revoke(vk_old)` certificate remains admissible and overrides `Transferred` to `Revoked`, tainting the succession link for every contact anchored at `vk_old` (or earlier). Publishing `BurnIdentity(vk_old)` always remains admissible and overrides `Active`, `Transferred`, and `Revoked`. Timely detection of unauthorized events on `vk_old` relies on the owner (or a monitor) periodically auditing `vk_old` on the log (§§2.5, 8.2).
5. **Path-relative chain integrity.** For a contact anchored at `anchor_vk` with chain `[vk_0, …, vk_m]`, if any `vk_j` (`0 ≤ j < m`) transitions to `Revoked` (overriding its `Transfer`) or `Burned`, the client detects that the chain is tainted and stops trusting `vk_m` via that anchor, while leaving contacts directly anchored at `vk_m` unaffected.
6. **Bounded forward secrecy.** Adaptively compromising a `dk` exposes only messages encapsulated to its `ek`. Once the owner publishes a new `ek`, senders freshen, and the owner deletes old `dk`s, past messages encrypted under deleted `dk`s remain confidential against future adaptive compromise of the owner's remaining `dk`s or `sk`. Burning a compromised `ek` prevents freshened senders from encrypting new messages to it (with no fallback to older `ek`s) and alerts receivers before decrypting messages addressed to it.
7. **Lookup k-anonymity (bounded by deterministic depth).** Because `bucket_depth(count)` is a deterministic function of the witnessed `vk_count` or `ek_count`, a malicious log operator cannot shrink bucket sizes below the deterministic target (~32–64 entries) to isolate a queried `vk` or `ek` without fabricating large numbers of Sybil entries (§2.5).
8. **Remote timing resistance for secret operations (implementation-dependent).** Adaptive remote timing measurements against honest log servers, verifying witnesses, or online clients should not reveal secret signing keys (`log_sk`, `witness_sk`, `sk`), decapsulation keys (`dk`), server PoP token keys, or PoP shared secrets (`ss`). Because wire formats alone cannot enforce execution timing, this target combines protocol-level hedged signing randomness with normative constant-time implementation requirements for secret-bearing operations and secret comparisons on online endpoints (§§2.5, 7.3.1, 9; Appendix B.1).

### 2.4 Non-repudiation of burns and admission checks

- **Anonymous sidewalk burns.** Any party holding a leaked `SK.seed` or `ML-KEM` seed `d` can construct and submit a valid `BurnIdentity` or `BurnEk` event without possessing any other key or knowing which identity owns `ek`.
- **Online `ML-KEM` PoP (server-enforced hygiene).** The 2-step PoP on `PublishEk` (§7.3.1) prevents a client from accidentally or maliciously publishing an `ek` for which it does not hold `dk` (including copying another user's `ek`). Because `ML-KEM` has no publicly verifiable non-interactive PoP, PoP verification relies on the log server at admission time; confidentiality and key binding in [MESSAGES.md](MESSAGES.md) §2.4 do not depend on PoP soundness.

### 2.5 Known limitations

**Availability, monitoring, and abuse:**
- **Log censorship.** Neither tlog proofs nor verifying witnesses can force a malicious log operator to admit a submitted event (such as a `Revoke`, `BurnIdentity`, or `BurnEk`). Because all five event types are self-contained and carry no log identifier, users can distribute a censored `Revoke` or burn out of band or submit it to another independent log.
- **Owner monitoring for unauthorized events.** Neither logs nor verifying witnesses can distinguish a legitimate signature from one produced via hijacked signing access to a user's `sk` (e.g., unauthorized hardware-token access). Discovering an unauthorized `PublishEk` or `Transfer` on `vk_self` in time to revoke or burn relies on the key owner—or an auditor/monitor—periodically freshening and auditing `vk_self` (§8.2).
- **Client staleness and eclipse.** Because this is an offline asynchronous protocol with no trusted timestamps, an adversary delaying or blocking a client's freshening keeps the client on a stale prefix—potentially causing it to encrypt to a rotated/burned `ek` or accept messages from a recently revoked/burned `vk` until it freshens. Similarly, delaying or disrupting tile traffic between a log and its witnesses can stall witness cosigning until connectivity is restored.
- **Sybil dilution and bucket-stuffing DoS.** Without submission controls, an adversary can register many dummy `vk`s to inflate `vk_count` (diluting real-user k-anonymity per bucket), grind `SLH-DSA` keys whose `vk_key(vk)` (§5.2) collides with a victim's `vk` bucket prefix and submit 97-byte `BurnIdentity` events to bloat that bucket, or grind `ML-KEM` seeds `d` whose `ek_key(pkh_kem(ek))` (§5.2) collides with a victim's `ek` bucket prefix and burn them to bloat that bucket. Log operators SHOULD deploy abuse and DoS mitigations (such as rate limiting, proof-of-work / hashcash, or admission policies) at the HTTP/submission layer.

**Privacy, timing, and side channels:**
- **Public write-side activity and succession metadata.** Although events carry no human-readable names or timestamps, the append-only tlog is globally public: any observer streaming event tiles can observe relative event insertion order, per-identity `ek` rotation cadence (`seq`), full `Transfer` succession chains (`vk_old → vk_new`), and revocation or burn activity across the log.
- **Cross-bucket query correlation, traffic metadata, and CDN cache timing.** Repeatedly refreshing the same set of bucket prefixes from one network origin allows the log operator or CDN to correlate those buckets as one user's contact set and link `PublishEk` submissions to lookup activity. Furthermore, because `/bucket-proof`, `/bucket`, and `/tile` responses are immutable and CDN-cacheable, an adversary probing the same CDN edge can use cache-hit vs. cache-miss timing to infer whether specific bucket prefixes were recently queried. Clients SHOULD use transport-layer privacy mechanisms (such as Oblivious HTTP [RFC9458], Tor, or shared proxies) when querying and submitting to public logs.
- **Timing and side channels.** Online endpoints mitigate remote timing attacks on secret-bearing operations via constant-time implementations and fresh `RBG` hedged signing randomness (§§7.3.1, 9); note that `ML-DSA-87` signing [FIPS204] still executes a variable-iteration rejection-sampling loop, so timing resistance relies on constant-time per-step execution combined with fresh hedged randomness per call. Outside secret-bearing operations, public and structural timing remains observable over the network—including HTTP validation vs. state-conflict stages (`400`, `404`, `409`), event tag/size processing, bucket sizes, CDN cache timing (above), and witness catch-up latency (`200 OK` vs. `202 Accepted` and tile-fetch/folding time). Local and physical side channels (power, electromagnetic, fault injection, or co-resident microarchitectural/cache attacks) and offline client operation timing remain outside this protocol's threat model (see [MESSAGES.md](MESSAGES.md) §2.5).
- **Local vs. remote rejection exposure.** Distinguishing *"sender revoked"*, *"sender burned"*, and *"recipient `ek` burned"* on encrypted messages MUST be surfaced only to the local user. Exposing distinct rejection causes to remote or unauthenticated callers violates the opaque-rejection guidance of [MESSAGES.md](MESSAGES.md) §2.5.

**Event and key semantics:**
- **No retroactive validity after transfer, revocation, or burn.** Because neither [MESSAGES.md](MESSAGES.md) nor this protocol carries trusted timestamps, transferring, revoking, or burning `vk` invalidates *all* messages and detached signatures from `vk`, including ones created before the event. Applications MUST clearly distinguish *"revoked / rotated off"* from *"burned"* to the local user (§8.3).
- **Seed-only `BurnEk`.** `BurnEk` requires the 32-byte FIPS 203 seed `d` rather than an expanded `dk` (`dk_PKE`). Implementations SHOULD store `ML-KEM-1024` private keys as FIPS 203 seeds `(d, z)` (as recommended by [FIPS203] §3.3). If an external system leaks only an expanded `dk` without `d`, the owner can still rotate to a new `ek` via `PublishEk`.
- **Cross-log event replay.** Because key events carry no log identifier, reusing one `vk` across multiple independent logs allows any party to replay `PublishEk`, `Transfer`, `Revoke`, `BurnIdentity`, or `BurnEk` events from one log into another. Users publishing to multiple logs SHOULD either treat those logs as mirrors of a single coherent `seq` history or use distinct `vk`s per log.

## 3. Primitives and conventions

| Role | Algorithm | Standard |
|---|---|---|
| User identity signatures | SLH-DSA-SHAKE-256s, pure, default hedged mode | [FIPS205] |
| User confidentiality KEM | ML-KEM-1024 | [FIPS203] |
| Log & witness signatures | ML-DSA-87, pure, default hedged mode | [FIPS204] |
| Hash | SHA-512 (full 64-byte output) | [FIPS180-4] |
| Randomness | `RBG` (cryptographically secure random bit generator) | §9 |

All `SLH-DSA-SHAKE-256s` and `ML-DSA-87` signatures use pure mode with domain-separated context strings ([FIPS205] §10.2, [FIPS204] §5.2) and fresh hedged randomness from `RBG` (§9).

### 3.1 Constants, labels, and conventions

```
; Protocol limits and parameters
NAME                = "actual-trash"
TILE_WIDTH          = 256      ; 2^8 hashes or events per full tile
TARGET_BUCKET       = 32       ; target minimum average entries per bucket (32..64)
MAX_BUCKET_DEPTH    = 32       ; maximum prefix depth p (bits)
MAX_CHAIN_DEPTH     = 32       ; maximum hops in a local contact succession chain
MAX_WITNESSES         = 256      ; maximum witness entries in WitnessedCheckpoint
MAX_INCLUSION_PROOF   = 64       ; maximum RFC 9162 inclusion proof hashes for u64 tree_size
MAX_CONSISTENCY_PROOF = 65       ; maximum RFC 9162 consistency proof hashes for u64 tree_size
MAX_TILE_LEVEL        = 7        ; maximum hash tile level L for u64 tree_size (2^(8·7) = 2^56)
MAX_POP_TOKEN         = 1024     ; maximum byte length of stateless PoP challenge token

; Domain-separation helpers (reusing MESSAGES.md §3.1)
Label(purpose)      = NAME ‖ "-v1 " ‖ purpose
pkh_kem(ek)         = SHA-512(NAME ‖ " hash:kem-key"   ‖ ek)   ; unversioned, identical to MESSAGES.md §4.2
pkh_mldsa(pk)       = SHA-512(NAME ‖ " hash:mldsa-key" ‖ pk)   ; unversioned
origin_hash(url)    = SHA-512(Label("hash:log:origin") ‖ url)  ; canonical HTTPS log URL (§6.1)
```

All `purpose` strings extend the pairwise prefix-free `<role>:<name>` hierarchy of [MESSAGES.md](MESSAGES.md) §3.1 and are pairwise prefix-free with every label in [MESSAGES.md](MESSAGES.md).

| Primitive | Label expression | Purpose |
|---|---|---|
| SHA-512 | `NAME ‖ " hash:kem-key"` | Encapsulation key hash `pkh_kem(ek)` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `NAME ‖ " hash:mldsa-key"` | Log/witness public-key hash `pkh_mldsa(pk)` (unversioned, §6.1) |
| SHA-512 | `Label("hash:log:origin")` | Canonical HTTPS log URL digest `origin_hash(url)` (§6.1) |
| SHA-512 | `Label("hash:tlog:empty")` | Empty tlog root `TLogEmpty` (§5.1) |
| SHA-512 | `Label("hash:tlog:leaf")` | Tlog event leaf hash `TLogLeaf` (§5.1) |
| SHA-512 | `Label("hash:tlog:node")` | Tlog internal node hash `TLogNode` (§5.1) |
| SHA-512 | `Label("hash:map:vk-key")` | 512-bit `vk` prefix-tree key hash (§5.2) |
| SHA-512 | `Label("hash:map:ek-key")` | 512-bit `ek` prefix-tree key hash (§5.2) |
| SHA-512 | `Label("hash:map:empty")` | Empty prefix-tree node `MapEmpty` (§5.2) |
| SHA-512 | `Label("hash:map:val")` | Prefix-tree event value hash `MapVal` (§5.2) |
| SHA-512 | `Label("hash:map:leaf")` | Prefix-tree leaf hash `MapLeaf` (§5.2) |
| SHA-512 | `Label("hash:map:node")` | Prefix-tree internal node `MapNode` (§5.2) |
| SHA-512 | `Label("hash:pop:ek")` | Online `ML-KEM` PoP response MAC `pop_mac` (§7.3.1) |
| SLH-DSA | `Label("sig:key:publish-ek")` | `PublishEk` signature context (§4.1) |
| SLH-DSA | `Label("sig:key:transfer-from")` | `Transfer` `vk_old` signature context (§4.1) |
| SLH-DSA | `Label("sig:key:transfer-to")` | `Transfer` `vk_new` signature context (§4.1) |
| SLH-DSA | `Label("sig:key:revoke")` | `Revoke` signature context (§4.1) |
| ML-DSA | `Label("sig:log:checkpoint")` | Log operator checkpoint signature context (§6.1) |
| ML-DSA | `Label("sig:log:witness")` | Witness checkpoint cosignature context (§6.1) |

Notation follows [MESSAGES.md](MESSAGES.md) §§3.1, 4.1 (including `SLH-DSA-SHAKE-256s` and `ML-KEM-1024` operations):
- `|x|` is the length of `x` in bytes; indexes and offsets start at zero. `x[a..b]` is a half-open slice (excludes index `b`); `x[a..]` slices from `a` to the end; `a..=b` is inclusive; `[a, b)` denotes a half-open integer interval.
- `u8`, `u16`, `u32`, `u64` are big-endian unsigned integers; `‖` denotes concatenation.
- `bit(x, d)` for a byte string `x` and `0 ≤ d < 8·|x|` is bit `(7 − (d mod 8))` of byte `x[⌊d / 8⌋]` (MSB-first ordering).
- `0^n` denotes `n` zero bytes.
- Length calculations use exact integers. Implementations MUST check bounds and prevent overflow and underflow before using lengths for allocation, indexing, or I/O.
- Imperative statements of the form "Require `X`" mean implementations MUST verify `X` and reject/fail if `X` does not hold.
- **ML-DSA-87:** `ML-DSA-87.Sign(sk, M, ctx)` MUST use the hedged pure variant of FIPS 204 Algorithm 2 (`ML-DSA.Sign`) with 32 bytes of fresh `RBG` randomness on every call (§9). `ML-DSA-87.Verify(pk, M, σ, ctx)` is FIPS 204 Algorithm 3 (`ML-DSA.Verify`).

### 3.2 Sizes

| Item | Bytes |
|---|---|
| **Keys and primitives** | |
| SLH-DSA-SHAKE-256s `vk` / `σ` / `SK.seed` | 64 / 29,792 / 32 |
| ML-KEM-1024 `ek` / `ct` / `ss` / seed `d` | 1,568 / 1,568 / 32 / 32 |
| ML-DSA-87 `pk` / `σ` | 2,592 / 4,627 |
| SHA-512 digests (`pkh_kem`, `pkh_mldsa`, tree hashes, `pop_mac`) | 64 each |
| **Key events (§4.1)** | |
| `PublishEk` (tag `1`) | 31,433 (`1 + 64 + 8 + 1,568 + 29,792`) |
| `Transfer` (tag `2`) | 59,713 (`1 + 64 + 64 + 29,792 + 29,792`) |
| `Revoke` (tag `3`) | 29,857 (`1 + 64 + 29,792`) |
| `BurnIdentity` (tag `4`) | 97 (`1 + 64 + 32`) |
| `BurnEk` (tag `5`) | 97 (`1 + 64 + 32`) |
| **Log, checkpoints, and tiles (§§5–7)** | |
| `checkpoint_body` | 344 (`64 + 64 + 8 + 64 + 8 + 64 + 8 + 64`) |
| Unsigned cosign request (`checkpoint_body ‖ log_sig`) | 4,971 (`344 + 4,627`) |
| Witness cosignature entry (`pkh_mldsa(witness_vk) ‖ witness_sig`) | 4,691 (`64 + 4,627`) |
| `WitnessedCheckpoint` with `w` witnesses (`0 ≤ w ≤ 256`) | `4,973 + 4,691·w` (e.g., 19,046 for `w = 3`) |
| Full hash tile (256 hashes) | 16,384 (`256 × 64`) |

## 4. Key events and state machine

All key-distribution state is derived deterministically by folding an ordered sequence of self-contained binary **key events**. Every event begins with a 1-byte type tag (`1..=5`) followed immediately by its 64-byte primary lookup key (`vk` for tags `1..=4`, `pkh_kem(ek)` for tag `5`) at bytes `[1..65]`, and has an exact fixed byte length determined by its tag. No event carries a log identifier, timestamp, or freeform metadata.

### 4.1 Event wire formats and standalone verification

A **standalone-valid** event passes the exact-length and cryptographic checks below (independent of log state). Trailing bytes MUST be rejected.

#### Tag `1`: `PublishEk` (`31,433` bytes)

Publishes a new active `ML-KEM-1024` encapsulation key `ek` for identity `vk` at sequence number `seq`.

```
PublishEk = u8(1) ‖ vk(64) ‖ u64(seq) ‖ ek(1568) ‖ σ(29792)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `1` |
| 1 | 64 | Identity verification key `vk` |
| 65 | 8 | Monotonic sequence number `u64(seq)` |
| 73 | 1568 | Encapsulation key `ek` |
| 1641 | 29792 | Signature `σ` |

**Standalone verification:**
1. Require exact length `31,433` bytes and tag `1`.
2. Require `ek` to pass the FIPS 203 §7.2 encapsulation-key check ([MESSAGES.md](MESSAGES.md) §4.1).
3. Require `SLH-DSA-SHAKE-256s.Verify(vk, vk ‖ u64(seq) ‖ pkh_kem(ek), σ, ctx=Label("sig:key:publish-ek"))`.

Signing `pkh_kem(ek)` keeps the signed transcript to 136 bytes (friendly to hardware signing tokens and avoiding SHAKE256 input-length overlap with ML-KEM's 1,600-byte `J` input, [MESSAGES.md](MESSAGES.md) §B.4).

#### Tag `2`: `Transfer` (`59,713` bytes)

Immediately ends `vk_old` and links it to a successor identity `vk_new`, countersigned by both keys.

```
Transfer = u8(2) ‖ vk_old(64) ‖ vk_new(64) ‖ σ_old(29792) ‖ σ_new(29792)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `2` |
| 1 | 64 | Outgoing identity `vk_old` |
| 65 | 64 | Successor identity `vk_new` |
| 129 | 29792 | Outgoing signature `σ_old` |
| 29921 | 29792 | Successor countersignature `σ_new` |

**Standalone verification:**
1. Require exact length `59,713` bytes and tag `2`.
2. Require `vk_old ≠ vk_new`.
3. Require `SLH-DSA-SHAKE-256s.Verify(vk_old, vk_old ‖ vk_new, σ_old, ctx=Label("sig:key:transfer-from"))`.
4. Require `SLH-DSA-SHAKE-256s.Verify(vk_new, vk_old ‖ vk_new, σ_new, ctx=Label("sig:key:transfer-to"))`.

Distinct context strings prevent swapping `σ_old` and `σ_new` to forge a reverse transfer.

#### Tag `3`: `Revoke` (`29,857` bytes)

Immediately revokes `vk` with no successor. Omits `seq` so a pre-generated revocation certificate created at identity generation time remains valid at any future log position.

```
Revoke = u8(3) ‖ vk(64) ‖ σ(29792)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `3` |
| 1 | 64 | Identity verification key `vk` |
| 65 | 29792 | Signature `σ` |

**Standalone verification:**
1. Require exact length `29,857` bytes and tag `3`.
2. Require `SLH-DSA-SHAKE-256s.Verify(vk, vk, σ, ctx=Label("sig:key:revoke"))`.

#### Tag `4`: `BurnIdentity` (`97` bytes)

Permanently burns `vk` by revealing its `SK.seed`. Anyone holding `SK.seed` (including a third party who discovers a leaked key) can construct and submit this event.

```
BurnIdentity = u8(4) ‖ vk(64) ‖ SK.seed(32)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `4` |
| 1 | 64 | Identity verification key `vk` (`PK.seed ‖ PK.root`) |
| 65 | 32 | Secret seed `SK.seed` |

**Standalone verification:**
1. Require exact length `97` bytes and tag `4`.
2. Split `PK.seed = vk[0..32]` and `PK.root = vk[32..64]`.
3. Run FIPS 205 Algorithm 18 `slh_keygen_internal(SK.seed, 0^32, PK.seed)` to obtain `vk' = PK.seed ‖ PK.root'`.
4. Require `PK.root' = PK.root`.

Omitting `SK.prf` makes `BurnIdentity` canonical and non-malleable: `PK.root` does not depend on `SK.prf`, while `SK.seed` alone suffices to forge arbitrary `SLH-DSA-SHAKE-256s` signatures under `vk`.

#### Tag `5`: `BurnEk` (`97` bytes)

Permanently burns an `ML-KEM-1024` encapsulation key `ek` by revealing its 32-byte FIPS 203 seed `d`, without identifying or requiring any `vk`.

```
BurnEk = u8(5) ‖ ek_hash(64) ‖ d(32)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `5` |
| 1 | 64 | Encapsulation key hash `ek_hash = pkh_kem(ek)` |
| 65 | 32 | FIPS 203 seed `d` |

**Standalone verification:**
1. Require exact length `97` bytes and tag `5`.
2. Run FIPS 203 Algorithm 16 `ML-KEM.KeyGen_internal(d, 0^32)` to obtain encapsulation key `ek'`.
3. Require `pkh_kem(ek') = ek_hash`.

Omitting the implicit-rejection seed `z` makes `BurnEk` canonical and non-malleable: `ek` and decapsulation of valid ciphertexts depend solely on `d`.

### 4.2 Deterministic state machine and precedence ladder

A log's reduced state `S = (VK, EK_BURNED)` consists of two finite partial maps:
- `VK`: maps a 64-byte `vk` to one of four states, together with its single **winning event** `ev`:
  - `Active(seq, ek, ev)` — `ev` is `PublishEk`
  - `Transferred(vk_new, ev)` — `ev` is `Transfer`
  - `Revoked(ev)` — `ev` is `Revoke`
  - `Burned(ev)` — `ev` is `BurnIdentity`
- `EK_BURNED`: maps a 64-byte `ek_hash = pkh_kem(ek)` to `Burned(ev)` where `ev` is `BurnEk`.

At `tree_size = 0`, `VK = ∅` and `EK_BURNED = ∅`. Identity states advance along a strictly monotonic precedence ladder (transitions MAY skip intermediate tiers directly to `Revoked` or `Burned`):

```
Absent / Active (seq = 0 → 1 → 2 → …)
        ↓  Transfer (first transfer wins)
   Transferred(vk_new)
        ↓  Revoke (from Absent, Active, or Transferred; kills/taints transfer)
     Revoked
        ↓  BurnIdentity (from Absent, Active, Transferred, or Revoked; terminal)
      Burned
```

Applying event `ev` at tlog index `i` to state `S_i = (VK, EK_BURNED)` MUST first verify that `ev` is standalone-valid (§4.1), and then require the state-transition rule for its tag:

1. **`PublishEk(vk, seq, ek, σ)`:**
   - Require `pkh_kem(ek) ∉ EK_BURNED`.
   - If `vk ∉ VK`: require `seq = 0`.
   - Else require `VK[vk] = Active(prev_seq, prev_ek, _)`, `prev_seq < 2^64 − 1`, `seq = prev_seq + 1`, and `ek ≠ prev_ek`. *(Only consecutive repetition of `prev_ek` is forbidden; republishing an earlier unburned `ek` is permitted so witnesses need not retain historical `ek` sets.)*
   - Update: `VK[vk] ← Active(seq, ek, ev)`.
2. **`Transfer(vk_old, vk_new, σ_old, σ_new)`:**
   - Require `vk_old ∉ VK` or `VK[vk_old] = Active(...)`. (Reject if `vk_old` is already `Transferred`, `Revoked`, or `Burned`.)
   - Update: `VK[vk_old] ← Transferred(vk_new, ev)`.
   - *(Note: `Transfer` intentionally does not inspect `VK[vk_new]`. Even if `vk_new` is already `Transferred`, `Revoked`, or `Burned`, local chain resolution in §8.2 handles multi-hop chains, cycles, and terminal states uniformly without cross-key coupling during tlog folding.)*
3. **`Revoke(vk, σ)`:**
   - Require `vk ∉ VK`, `VK[vk] = Active(...)`, or `VK[vk] = Transferred(...)`. (Reject if already `Revoked` or `Burned`.)
   - Update: `VK[vk] ← Revoked(ev)`.
4. **`BurnIdentity(vk, SK.seed)`:**
   - Require `vk ∉ VK` or `VK[vk] ≠ Burned(...)`. (Always valid unless already burned.)
   - Update: `VK[vk] ← Burned(ev)`.
5. **`BurnEk(ek_hash, d)`:**
   - Require `ek_hash ∉ EK_BURNED`. (Reject duplicate burn.)
   - Update: `EK_BURNED[ek_hash] ← Burned(ev)`.
   - *(Note: `BurnEk` does NOT mutate `VK`. If an identity's active `ek` is burned, its `VK` entry retains its `PublishEk` event and senders/receivers detect the burn via `EK_BURNED`, treating that identity as having no usable encryption key until it publishes a fresh unburned `ek`, §8.2.)*

Any event failing standalone verification or its state-transition rule is **invalid** and MUST NOT be admitted to the tlog; verifying witnesses MUST refuse to cosign any tlog containing an invalid event (§6.2).

### 4.3 Out-of-band text encodings

On the wire, all events and keys are raw binary. When exchanged as text (e.g., on the command line, in backups, or for out-of-band delivery):
- An identity verification key `vk` (`64` bytes) is encoded as `128` lowercase ASCII hexadecimal characters (`0–9`, `a–f`). Decoders MUST reject wrong lengths, uppercase letters, whitespace, or non-hex characters.
- A pre-generated `Revoke` certificate (`29,857` bytes, tag `3`) is encoded as unpadded URL-safe Base64 ([RFC4648, §5], alphabet `A–Z`, `a–z`, `0–9`, `-`, `_`, no `=` padding; exact length `39,810` characters). Decoders MUST reject non-canonical trailing bits, padding, or unexpected characters.

## 5. Transparency log and verifiable prefix maps

Every log maintains three deterministic `SHA-512` Merkle trees derived solely from the ordered sequence of valid events `ev_0, …, ev_{N−1}` (where `N = tree_size`):
1. The **event tlog** (`log_root`), committing to the append-only event sequence.
2. The **`vk` prefix map** (`vk_map_root`, count `vk_count = |VK|`), committing to the winning event of every `vk ∈ VK`.
3. The **`ek` prefix map** (`ek_map_root`, count `ek_count = |EK_BURNED|`), committing to the `BurnEk` event of every `ek_hash ∈ EK_BURNED`.

### 5.1 Append-only event tlog and tiles

The event tlog uses the compact Merkle tree shape of [RFC9162, §2.1.1] (identical to the detached-signature file tree in [MESSAGES.md](MESSAGES.md) §7.1):

```
TLogEmpty       = SHA-512(Label("hash:tlog:empty"))
TLogLeaf(ev)    = SHA-512(Label("hash:tlog:leaf") ‖ ev)
TLogNode(l, r)  = SHA-512(Label("hash:tlog:node") ‖ l ‖ r)
```

- For `N = 0`, `log_root = TLogEmpty`.
- For a subtree of `m = 1` event `ev_i`, the subtree hash is `TLogLeaf(ev_i)`.
- For a subtree of `m > 1` events, let `k` be the largest power of two strictly less than `m`; split into the first `k` events and the remaining `m − k` events, and combine their subtree hashes with `TLogNode(left, right)`.

**Inclusion and consistency proofs.** Inclusion proofs for `index` in `tree_size` (`0 ≤ index < tree_size`) and consistency proofs from `old_size` to `new_size` (`0 < old_size < new_size`) follow [RFC9162, §§2.1.3–2.1.4] using `TLogLeaf` and `TLogNode`, ordered bottom-up (deepest sibling first):

```
VerifyInclusion(index, tree_size, leaf_hash, proof, expected_root):
  Require 0 ≤ index < tree_size and |proof| ≤ MAX_INCLUSION_PROOF
  fn = index; sn = tree_size − 1; r = leaf_hash
  for p in proof:
    Require sn ≠ 0
    if (fn & 1) = 1 or fn = sn:
      r = TLogNode(p, r)
      while (fn & 1) = 0 and fn ≠ 0:
        fn >>= 1; sn >>= 1
    else:
      r = TLogNode(r, p)
    fn >>= 1; sn >>= 1
  Require sn = 0 and r = expected_root

VerifyConsistency(old_size, new_size, old_root, new_root, proof):
  Require 0 < old_size < new_size and 1 ≤ |proof| ≤ MAX_CONSISTENCY_PROOF
  fn = old_size − 1; sn = new_size − 1
  if (old_size & (old_size − 1)) = 0:     ; old_size is a power of two
    fr = old_root; sr = old_root; start_idx = 0
  else:
    fr = proof[0]; sr = proof[0]; start_idx = 1
  while (fn & 1) = 1:
    fn >>= 1; sn >>= 1
  for p in proof[start_idx..]:
    Require sn ≠ 0
    if (fn & 1) = 1 or fn = sn:
      fr = TLogNode(p, fr)
      sr = TLogNode(p, sr)
      while (fn & 1) = 0 and fn ≠ 0:
        fn >>= 1; sn >>= 1
    else:
      sr = TLogNode(sr, p)
    fn >>= 1; sn >>= 1
  Require sn = 0 and fr = old_root and sr = new_root
```

**Static tiles (`TILE_WIDTH = 256`).** Following the tile structure of [TLogTiles] (using plain base-10 integer indices in URL paths per §7.1, rather than zero-padded `x000/...` path splitting):
- **Hash tiles:** At level `L` (`0 ≤ L ≤ MAX_TILE_LEVEL`, tree height `8·L`; for `L > MAX_TILE_LEVEL`, no tiles exist for `u64` `tree_size`), tile index `I ≥ 0` stores **only complete power-of-two subtrees** of `2^(8·L)` events, starting at node offset `256·I`. Let `n_L = ⌊tree_size / 2^(8·L)⌋` be the total number of complete subtrees at level `L`. A tile `(L, I)` exists iff `256·I < n_L`; it is **complete** (`width = 256`, `16,384` bytes) whenever `256·I + 256 ≤ n_L`, and otherwise is served as a partial tile of width `w = n_L − 256·I` (`1 ≤ w ≤ 255`, `64·w` bytes) at `.p/{w}` (§7.2).
- **Event data tiles:** Tile index `I ≥ 0` holds the concatenation of raw events `ev_{256·I} ‖ … ‖ ev_{256·I + w − 1}`, where `w = min(256, tree_size − 256·I)` (`1 ≤ w ≤ 256`). Because each event begins with its 1-byte tag (`1..=5`) and has a fixed byte length per tag (§4.1), events in a data tile require no additional length prefixes.

**Reconstructing consistency proofs from hash tiles.** To verify consistency from `old_size` to `new_size`, a client computes the exact `(start, len)` coordinates of the RFC 9162 consistency proof and resolves each coordinate from `/tile/{L}/{I}[.p/{w}]`:

```
Subproof(m, start, len, b):
  if m = len:
    return [] if b else [(start, len)]
  k = largest power of two strictly less than len
  if m ≤ k:
    return Subproof(m, start, k, b) ‖ [(start + k, len − k)]
  else:
    return Subproof(m − k, start + k, len − k, false) ‖ [(start, k)]

ConsistencyProofCoords(old_size, new_size) = Subproof(old_size, 0, new_size, true)

TileSubtreeHash(tree_size, start, len):
  if len is a power of two 2^h:
    L = ⌊h / 8⌋; r = h mod 8
    node_idx = start / 2^(8·L)
    I = ⌊node_idx / 256⌋; off = node_idx mod 256
    tile = fetch hash tile (L, I) for tree_size
    fold tile[off .. off + 2^r] pairwise bottom-up with TLogNode and return root
  else:
    k = largest power of two strictly less than len
    return TLogNode(
      TileSubtreeHash(tree_size, start, k),
      TileSubtreeHash(tree_size, start + k, len − k)
    )
```

Passing `[TileSubtreeHash(new_size, s, l) for (s, l) in ConsistencyProofCoords(old_size, new_size)]` to `VerifyConsistency` verifies append-only consistency from `old_root` to `new_root`.

### 5.2 Compressed binary Merkle prefix maps

Both the `vk` map and the `ek` map use the same insertion-order-independent compressed binary Merkle Prefix Tree over 512-bit keys (walked MSB-first via `bit(key, d)` for `0 ≤ d < 512`):

```
vk_key(vk)      = SHA-512(Label("hash:map:vk-key") ‖ vk)
ek_key(ek_hash) = SHA-512(Label("hash:map:ek-key") ‖ ek_hash)

MapEmpty        = SHA-512(Label("hash:map:empty"))
MapVal(ev)      = SHA-512(Label("hash:map:val")  ‖ ev)
MapLeaf(k, vh)  = SHA-512(Label("hash:map:leaf") ‖ k ‖ vh)
MapNode(l, r)   = SHA-512(Label("hash:map:node") ‖ l ‖ r)
```

For any finite set `S` of distinct `(key, ev)` entries sharing a `d`-bit prefix (`0 ≤ d ≤ 512`), define `SubtreeHash(S, d)` recursively:

- If `|S| = 0`: return `MapEmpty`.
- If `|S| = 1` with `S = {(k, ev)}`: return `MapLeaf(k, MapVal(ev))`.
- If `|S| ≥ 2`: partition `S` into `S_0 = {(k, ev) ∈ S : bit(k, d) = 0}` and `S_1 = {(k, ev) ∈ S : bit(k, d) = 1}`, and return `MapNode(SubtreeHash(S_0, d + 1), SubtreeHash(S_1, d + 1))`.

*(A 512-bit collision `k_1 = k_2` for distinct inputs is impossible under `SHA-512` collision resistance; if encountered, folding fails.)*

The map roots are:
- `vk_map_root = SubtreeHash({(vk_key(vk), ev) : VK[vk] = _(…, ev)}, 0)`
- `ek_map_root = SubtreeHash({(ek_key(h), ev)  : EK_BURNED[h] = Burned(ev)}, 0)`

Because `SubtreeHash` depends only on the current set `S` and never on `bucket_depth`, incrementing `bucket_depth` as the log grows requires no tree rebuild.

### 5.3 Deterministic bucket depth and prefix encoding

To prevent a malicious log operator from shrinking bucket sizes to de-anonymize queries while keeping bucket downloads bounded at global scale, the required prefix depth `p` for a map of `count` entries (`vk_count` or `ek_count`) is defined deterministically using exact integer arithmetic (`TARGET_BUCKET = 32`):

```
bucket_depth(count) = 0                                                                 if count < 2·TARGET_BUCKET
                      min(MAX_BUCKET_DEPTH, floor_log2(⌊count / TARGET_BUCKET⌋))        if count ≥ 2·TARGET_BUCKET
```

where `floor_log2(x)` for positive integer `x` is the unique integer `e ≥ 0` with `2^e ≤ x < 2^(e+1)` (equivalently `bit_length(count >> 5) − 1`). This keeps expected bucket sizes smoothly in `[32, 64)` entries from `64` entries past `10^11` entries (for example: `p = 0` for `count < 64`, `p = 14` at `10^6`, `p = 21` at `10^8`, `p = 24` at `10^9`).

**URL prefix encoding (`prefix_hex`).** Given `depth = p` (`0 ≤ p ≤ 32`) and a 512-bit key `k`:
- If `p = 0`: `prefix_hex` is `"0"` (only `"0"` is valid).
- If `p > 0`: let `c = ⌈p / 4⌉` (`1 ≤ c ≤ 8`). Take the first `p` MSB-first bits of `k`, append `(4·c − p)` zero pad bits on the right to form `c` 4-bit nibbles, and encode them as `c` lowercase ASCII hex characters (`0–9`, `a–f`). For example, for `p = 5` and top bits `10110`, padding with three zero bits yields `10110000`, encoded as `"b0"`. Servers MUST reject any `prefix_hex` with wrong length, uppercase/non-hex characters, or non-zero pad bits with HTTP `400`.

### 5.4 Bucket completeness proofs

A bucket query targets a `depth`-bit prefix `P` at a witnessed checkpoint `(tree_size, map_root, count)` with `depth = bucket_depth(count)`. Let `d_proof` (`0 ≤ d_proof ≤ depth`) be the shallowest depth along `P` where the prefix tree stops (either `d_proof = depth`, or `d_proof < depth` if the subtree under `P[0..d_proof]` has `0` or `1` total entries and compressed early). Let `siblings[0..d_proof]` be the `d_proof` sibling hashes from depth `d_proof − 1` up to depth `0` (bottom-up).

A bucket lookup is split into two immutable, CDN-cacheable responses (§7.2):

1. **Bucket proof (`GET /bucket-proof/...`):**
   ```
   u8(d_proof) ‖ subtree_hash(64) ‖ siblings[0..d_proof] (64·d_proof)
   ```
   Require `d_proof ≤ depth`, exact byte length `65 + 64·d_proof`, and `MerkleWalk(P, d_proof, subtree_hash, siblings) = map_root`. If `subtree_hash` equals the client's cached `subtree_hash` for `(kind, depth, P)` **and** every currently tracked key mapping to `(kind, depth, P)` was already resolved when that cached bucket was fetched (§8.2), the bucket is cryptographically proven unchanged for those keys under the new `map_root` and no full bucket fetch is needed. If any newly tracked key maps to `(kind, depth, P)`, the client MUST fetch the full bucket.
2. **Full bucket (`GET /bucket/...`):**
   ```
   u8(d_proof) ‖ siblings[0..d_proof] (64·d_proof) ‖ body
   ```
   Require `d_proof ≤ depth`, exact consumption of all bytes, and compute `subtree_hash` according to `body`'s 1-byte tag:
   - **`body` tag `0` (normal bucket at `d_proof = depth`):**
     `u8(0) ‖ u32(n) ‖ ev_0 ‖ … ‖ ev_{n−1}`
     Require `d_proof = depth` (when `d_proof = depth`, tag `0` is always used, including for `n = 0` [`MapEmpty`] and `n = 1` [`MapLeaf`]). Parsers MUST bound `n` against remaining response bytes before allocating (each event is at least `97` bytes). Parse exactly `n` self-delimiting events (`ev_j` tag MUST be in `1..=4` for `vk` buckets or `5` for `ek` buckets). Compute each `k_j` from the 64-byte primary key `ev_j[1..65]` (`vk_key(ev_j[1..65])` for `vk`, i.e., `vk_old` for `Transfer`, or `ek_key(ev_j[1..65])` for `ek`), require every `k_j` to share the `depth`-bit prefix `P`, and require strictly ascending order `k_0 < k_1 < … < k_{n−1}` (lexicographic unsigned byte order, forbidding duplicates). Compute `subtree_hash = SubtreeHash({(k_j, ev_j)}, depth)`.
   - **`body` tag `1` (early-compressed empty subtree):**
     `u8(1)` (no further bytes)
     Require `d_proof < depth`. Set `subtree_hash = MapEmpty`. The bucket for `P` is proven empty.
   - **`body` tag `2` (early-compressed single leaf outside `P`):**
     `u8(2) ‖ key_L(64) ‖ val_h_L(64)`
     Require `d_proof < depth`, `key_L` matches `P` on bits `0..d_proof`, and `key_L` differs from `P` on at least one bit in `d_proof..depth`. Set `subtree_hash = MapLeaf(key_L, val_h_L)`. The bucket for `P` is proven empty without transferring an unrelated event.
   - **`body` tag `3` (early-compressed single leaf inside `P`):**
     `u8(3) ‖ ev_L`
     Require `d_proof < depth`, parse single event `ev_L` (tag in `1..=4` for `vk` or `5` for `ek`), compute `key_L` from `ev_L[1..65]` (`vk_key` or `ek_key`), and require `key_L` to match `P` on all `depth` bits. Set `subtree_hash = MapLeaf(key_L, MapVal(ev_L))`. The bucket for `P` contains the sole event `ev_L`.

Finally, verify the path to `map_root`:

```
MerkleWalk(P, d_proof, subtree_hash, siblings):
  node = subtree_hash
  for j = 0 .. d_proof:
    d = d_proof − 1 − j
    if bit(P, d) = 0:
      node = MapNode(node, siblings[j])
    else:
      node = MapNode(siblings[j], node)
  return node
```

Require `MerkleWalk(P, d_proof, subtree_hash, siblings) = map_root`.

**Targeted event verification.** After `MerkleWalk` succeeds, the client MUST perform full standalone cryptographic verification (§4.1) on every event in the bucket whose primary key (`ev[1..65]`, i.e., `vk` or `pkh_kem(ek)`) matches a key the client is looking up, before accepting or acting on that event. Clients are not required to verify signatures/seeds on unrelated bystander events in the same bucket (though they MUST hash every bystander event into `SubtreeHash` as above). Because discarded bystander events are not retained, any newly tracked key subsequently mapping to `(kind, depth, P)` MUST trigger a full `/bucket` fetch rather than relying on a cached `subtree_hash` (§8.2).

## 6. Checkpoints and verifying witnesses

### 6.1 Checkpoint wire format and verification

A log is identified by its **canonical HTTPS base URL** `canonical_log_url`:
- Lowercase `"https://"` scheme, lowercase ASCII host with no trailing dot (punycode/IDNA for internationalized domains; bracketed IPv6 literals MUST use canonical lowercase compressed form per [RFC5952], e.g., `[::1]`).
- Port MUST be omitted when `443`, and otherwise included as `:port` in canonical base-10 (`1..=65535`, no leading zeros).
- Root path MUST be empty (e.g., `https://log.example`, never `https://log.example/`); non-empty base paths MUST use ASCII path characters only, MUST begin with `/`, MUST NOT end with `/`, and MUST NOT contain empty segments (`//`) or dot-segments (`/./`, `/../`).
- Userinfo (`user@`), query strings (`?`), and fragments (`#`) MUST be rejected.

Clients discover the log's 2,592-byte `ML-DSA-87` verification key `log_vk` from `GET /key` (§7.2), pin it locally on first verified checkpoint, and MUST NOT silently overwrite a cached `log_vk` if `GET /key` later returns a different key.

```
checkpoint_body (344 B) =
    origin_hash(canonical_log_url) (64)
  ‖ pkh_mldsa(log_vk)              (64)
  ‖ u64(tree_size)                 ( 8)
  ‖ log_root                       (64)
  ‖ u64(vk_count)                  ( 8)
  ‖ vk_map_root                    (64)
  ‖ u64(ek_count)                  ( 8)
  ‖ ek_map_root                    (64)

WitnessedCheckpoint =
    checkpoint_body                                              (344 B)
  ‖ log_sig                                                      (4627 B)
  ‖ u16(n_witnesses)                                             (2 B)
  ‖ n_witnesses × (pkh_mldsa(witness_vk)(64) ‖ witness_sig(4627))
```

- `log_sig` is `ML-DSA-87.Sign(log_sk, checkpoint_body, ctx=Label("sig:log:checkpoint"))`.
- Each `witness_sig` is `ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))`. Witness entries MAY appear in any order provided their `pkh_mldsa(witness_vk)` values are pairwise distinct.
- Binding both `origin_hash(canonical_log_url)` and `pkh_mldsa(log_vk)` inside `checkpoint_body` prevents cross-log replay of witness cosignatures AND blocks cross-log substitution attacks during initial `GET /key` discovery (a TLS/CDN MITM on `log-a` cannot substitute a different witness-cosigned `log-b`).
- At `tree_size = 0`, the unique valid genesis `checkpoint_body` has `vk_count = 0`, `ek_count = 0`, `log_root = TLogEmpty`, `vk_map_root = MapEmpty`, and `ek_map_root = MapEmpty`.

**Client checkpoint verification.** Given a local witness policy (a set of trusted `(witness_vk, pkh_mldsa(witness_vk))` and a required quorum `Q ≥ 1`, or boolean quorum policy), a `canonical_log_url`, a discovered/cached `log_vk`, and an optional previously verified checkpoint `old_cp`:
1. Parse `WitnessedCheckpoint` with no trailing bytes and require `n_witnesses ≤ MAX_WITNESSES`.
2. Require `checkpoint_body[0..64] = origin_hash(canonical_log_url)` and `checkpoint_body[64..128] = pkh_mldsa(log_vk)`.
3. If `new.tree_size = 0`, require `vk_count = 0`, `ek_count = 0`, `log_root = TLogEmpty`, `vk_map_root = MapEmpty`, and `ek_map_root = MapEmpty`.
4. Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))`.
5. Require all `pkh_mldsa(witness_vk)` entries in the checkpoint to be pairwise distinct. Ignore entries not in the client's trusted witness set; for every entry matching a trusted witness, require `ML-DSA-87.Verify(witness_vk, checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))` (an invalid signature on *any* trusted witness MUST fail checkpoint verification, even if other trusted witnesses satisfy quorum). Require the set of verified trusted witnesses to satisfy the client's quorum policy.
6. If `old_cp` exists:
   - Require `new.tree_size ≥ old_cp.tree_size`.
   - If `new.tree_size = old_cp.tree_size`, require `new.checkpoint_body = old_cp.checkpoint_body` (a mismatch is cryptographic evidence of split-view / equivocation).
   - If `new.tree_size > old_cp.tree_size` and `old_cp.tree_size > 0`, fetch the required hash tiles (§7.2) and verify an RFC 9162 consistency proof from `(old_cp.tree_size, old_cp.log_root)` to `(new.tree_size, new.log_root)`. (When `old_cp.tree_size = 0`, the empty tree is trivially a prefix of any tree and no consistency proof is needed.)

### 6.2 Verifying witness procedure

Each verifying witness maintains persistent state per configured log (`canonical_log_url`, `log_vk`, `last_checkpoint_body`, tlog frontier, and reduced state `VK` + `EK_BURNED` with prefix-tree hashes). Witnesses do not need to retain historical raw events after folding them into `MapVal(ev)`, though retaining the leaf hashes of the current partial event tile (`old_size mod 256` hashes) allows verifying skipped prefix bytes below.

Upon receiving `checkpoint_body ‖ log_sig` (`4,971` bytes) at `POST /cosign` (§7.4):
1. Require exact length `4,971` bytes (otherwise reject with HTTP `400`). Look up the configured log matching `(checkpoint_body[0..64], checkpoint_body[64..128]) = (origin_hash(canonical_log_url), pkh_mldsa(log_vk))` (if not configured, reject with HTTP `404`). Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))` (otherwise reject with HTTP `400`).
2. Let `old_size = last_checkpoint_body.tree_size` (initially `0` with genesis roots).
   - If `new.tree_size < old_size`: reject with HTTP `409` (rollback).
   - If `new.tree_size = old_size`: require `new.checkpoint_body = last_checkpoint_body` (reject mismatch with HTTP `409` and alert on equivocation); return the witness's cosignature over `checkpoint_body`.
3. If `new.tree_size > old_size`:
   - If the catch-up delta `new.tree_size − old_size` exceeds the witness's synchronous request budget, the witness MAY return HTTP `202 Accepted` (optionally with `Retry-After`) and fold `[old_size, new.tree_size)` asynchronously in the background so a subsequent `POST /cosign` completes promptly.
   - Fetch event data tiles (`GET /tile/entries/{index}[.p/{w}]`, §7.2) covering indices `[old_size, new.tree_size)` across tile indices `I = ⌊old_size / 256⌋ ..= ⌊(new.tree_size − 1) / 256⌋`. For each tile `I`, fetch the full tile `/tile/entries/{I}` if `256·I + 256 ≤ new.tree_size`, else the partial tile `/tile/entries/{I}.p/{new.tree_size − 256·I}`. Require each fetched tile to parse cleanly into the exact expected count of self-delimiting events with no trailing bytes (otherwise discard staged state and reject with HTTP `502`). If `old_size mod 256 ≠ 0`, verify that the `TLogLeaf` hashes of the first `old_size mod 256` events in starting tile `I_start = ⌊old_size / 256⌋` match the witness's previously folded partial tile / tlog frontier (reject mismatch with HTTP `409`) before folding from `ev_{old_size}` onward.
   - Working on a staged copy of state, sequentially validate **every** event `ev_i` (`old_size ≤ i < new.tree_size`) against §4.1 and §4.2, appending `TLogLeaf(ev_i)` to the tlog frontier and updating `VK` or `EK_BURNED` and the corresponding prefix-tree hashes. If *any* event is invalid, discard staged state and reject with HTTP `409`.
   - Require the staged `(log_root, vk_count, vk_map_root, ek_count, ek_map_root)` to match `checkpoint_body` byte-for-byte; otherwise discard staged state and reject with HTTP `409`.
   - Atomically commit the staged state and `last_checkpoint_body ← checkpoint_body` to durable storage **before** signing (preventing split-view signing across crashes or restarts).
   - Compute and return `witness_sig = ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))` (`4,627` bytes).

## 7. Network protocol

### 7.1 Transport and encoding conventions

- All endpoints use **HTTPS** (TLS 1.3 [RFC8446] SHOULD be required; servers MUST present valid certificates for `<host>`).
- All log endpoint paths in §§7.2–7.3 are appended directly to `canonical_log_url` (§6.1); witness endpoint paths in §7.4 are appended directly to the witness's canonical HTTPS base URL.
- All binary request and response bodies use `Content-Type: application/octet-stream`.
- All path integers (`tree_size`, `level`, `index` as `u64`; `depth` as `0..=32`; `width` as `1..=255`) MUST match `"0"` or `[1-9][0-9]*` with no leading `+`, whitespace, leading zeros, or overflow; all hex path values MUST be lowercase ASCII hex (`0–9`, `a–f`). Invalid path syntax MUST be rejected with HTTP `400`. For hash tiles, `level > MAX_TILE_LEVEL` (`7`) MUST be rejected with HTTP `404` without shift overflow.
- Servers MUST reject unexpected trailing bytes in request bodies with HTTP `400`.
- HTTP `4xx` and `5xx` error response bodies are non-normative diagnostics (MAY be empty or plain text); clients MUST base protocol decisions solely on HTTP status codes.
- Abuse/DoS controls (rate limiting, proof-of-work, authentication) are operator-configured outside this core wire format (§2.5); if added, servers SHOULD use standard HTTP status codes (`401`, `403`, `429`).

### 7.2 Log read endpoints (`GET`)

| Method & Path | Response (`200 OK`) | Caching |
|---|---|---|
| `GET /key` | Raw `2,592`-byte `ML-DSA-87` `log_vk` | `immutable` / long TTL |
| `GET /checkpoint` | `WitnessedCheckpoint` (§6.1) | Short TTL / `no-cache` |
| `GET /bucket-proof/{kind}/{tree_size}/{depth}/{prefix_hex}` | Bucket proof `d_proof ‖ subtree_hash ‖ siblings` (§5.4) | `immutable` |
| `GET /bucket/{kind}/{tree_size}/{depth}/{prefix_hex}` | Full bucket `d_proof ‖ siblings ‖ body` (§5.4) | `immutable` |
| `GET /tile/{level}/{index}` | Full hash tile (`16,384` B, 256 hashes, §5.1) | `immutable` |
| `GET /tile/{level}/{index}.p/{width}` | Partial hash tile (`64·width` B, `1 ≤ width ≤ 255`) | `immutable` |
| `GET /tile/entries/{index}` | Full event tile (256 concatenated events, §5.1) | `immutable` |
| `GET /tile/entries/{index}.p/{width}` | Partial event tile (`1 ≤ width ≤ 255` events) | `immutable` |

**Bucket endpoint details (`GET /bucket-proof/...` and `GET /bucket/...`):**
- `kind` MUST be `"vk"` or `"ek"`.
- `tree_size` MUST be a checkpoint size retained by the server (logs SHOULD publish checkpoints on a discrete cadence—e.g., every few seconds to minutes—and retain recent checkpoint bucket snapshots long enough for multi-step client freshening; unknown or evicted `tree_size` returns `404`).
- `depth` MUST equal `bucket_depth(vk_count)` (for `vk`) or `bucket_depth(ek_count)` (for `ek`) at `tree_size`; otherwise the server MUST return `400`.
- `prefix_hex` MUST be canonically encoded per §5.3; otherwise `400`.
- Separating `/bucket-proof` from `/bucket` keeps both responses 100% immutable and CDN-cacheable with no `Vary` headers or [RFC9110] `304` conflicts. Clients holding a cached `subtree_hash` for `(kind, depth, prefix)` with no newly tracked keys mapping to that bucket (§8.2) fetch `/bucket-proof` first (~1.5 KiB), verify `MerkleWalk`, and fetch `/bucket` only if `subtree_hash` changed.

**Tile endpoint details (`GET /tile/...`):**
- Let `cur_size` be the log's current tlog size. For hash tiles at `level = L` (`0 ≤ L ≤ MAX_TILE_LEVEL`), let `n_L = ⌊cur_size / 2^(8·L)⌋` and let the available entry count in tile `(L, index)` be `avail = min(256, max(0, n_L − 256·index))`. For event tiles, let `avail = min(256, max(0, cur_size − 256·index))`.
- Full tile paths (`/tile/{level}/{index}` and `/tile/entries/{index}`) MUST return `200 OK` iff `avail = 256`, and `404` whenever `avail < 256` (servers MUST NOT return a short body for a full tile path).
- Partial tile paths (`/tile/{level}/{index}.p/{width}` and `/tile/entries/{index}.p/{width}`, with `1 ≤ width ≤ 255`) MUST return `200 OK` containing the first `width` hashes or events whenever `avail ≥ width`—including after the tile has grown wider than `width` or become full—and `404` whenever `avail < width`. Serving the prefix slice of any grown tile keeps every partial tile path genuinely immutable for CDN caching, client consistency proofs (§5.1), and witness catch-up (§6.2).

### 7.3 Log submission endpoints (`POST`)

Both submission flows return an **`InclusionReceipt`** on `200 OK`:

```
InclusionReceipt =
    u64(event_index)                                ( 8 B)
  ‖ u8(proof_len)                                   ( 1 B)
  ‖ proof_len × sibling_hash(64)                    (64·proof_len B)  ; RFC 9162 inclusion proof
  ‖ WitnessedCheckpoint                             (4,973 + 4,691·w B)
```

**Client receipt verification:**
1. Parse `InclusionReceipt` with no trailing bytes and require `proof_len ≤ MAX_INCLUSION_PROOF`.
2. Verify `WitnessedCheckpoint` per §6.1 steps 1–4 (`n_witnesses ≤ MAX_WITNESSES`, `origin_hash`, `pkh_mldsa(log_vk)`, genesis check if `tree_size = 0`, and `log_sig`) and step 5's pairwise-distinctness and signature verification for every present trusted witness (any invalid signature on a trusted witness MUST fail verification, even if quorum is not met).
3. If the client holds a previously verified `old_cp`, require `checkpoint.tree_size ≥ old_cp.tree_size`, and if equal, require `checkpoint.checkpoint_body = old_cp.checkpoint_body`.
4. Verify `VerifyInclusion(event_index, checkpoint.tree_size, TLogLeaf(ev), proof, checkpoint.log_root)` (§5.1) (which enforces `event_index < checkpoint.tree_size` and exact RFC 9162 proof length).
5. If the verified trusted witnesses satisfy the client's quorum policy (and consistency from `old_cp` is verified when `old_cp` exists and `0 < old_cp.tree_size < checkpoint.tree_size`), the submission is **witness-confirmed**. Otherwise (e.g., `n_witnesses = 0` on a log that witnesses asynchronously), the receipt is a **provisional log-signed receipt**: the client MUST NOT persist `checkpoint` as its verified `WitnessedCheckpoint`, and SHOULD confirm witness inclusion on a subsequent `GET /checkpoint`.

*(Interaction with checkpoint cadence: a log publishing bucket-snapshot checkpoints on a discrete cadence per §7.2 MAY either return a provisional `n_witnesses = 0` checkpoint in `InclusionReceipt`—without retaining a bucket snapshot for that intermediate `tree_size`—or wait for the next batched witnessed checkpoint before responding.)*

#### 7.3.1 `PublishEk` submission (2-step stateless `ML-KEM` PoP)

1. **Challenge (`POST /submit/ek/challenge`):**
   - **Request:** `PublishEk` (`31,433` bytes).
   - **Server checks:** Validate `PublishEk` against §4.1 (otherwise `400`) and current state §4.2 (otherwise `409`).
   - **Challenge generation:** Run `(ss, ct) ← ML-KEM-1024.Encaps(ek)` using `RBG`. Construct an opaque, authenticated-encrypted stateless `token` (`1 ≤ |token| ≤ MAX_POP_TOKEN`, e.g., `AES-256-GCM` under a server-only secret key) binding `(ss, TLogLeaf(PublishEk), expiry_timestamp)`. Challenge validity (`expiry_timestamp`) SHOULD be at least 30 seconds.
   - **Response (`200 OK`):**
     ```
     u16(|token|) ‖ token ‖ ct(1568)
     ```
     Clients MUST require exact byte length `2 + |token| + 1568` (no trailing bytes) and `1 ≤ |token| ≤ MAX_POP_TOKEN`.
2. **Completion (`POST /submit/ek`):**
   - **Client computation:** Decapsulate `ss ← ML-KEM-1024.Decaps(dk, ct)` and compute:
     ```
     pop_mac = SHA-512(Label("hash:pop:ek") ‖ ss ‖ u16(|token|) ‖ token ‖ TLogLeaf(PublishEk))
     ```
   - **Request:**
     ```
     PublishEk(31433) ‖ u16(|token|) ‖ token ‖ pop_mac(64)
     ```
   - **Server checks:** Require `1 ≤ |token| ≤ MAX_POP_TOKEN` and exact body length `31,499 + |token|`; open and authenticate `token` with constant-time AEAD tag verification (reject expired or invalid token with `400`); verify `TLogLeaf(PublishEk)` matches the token; verify `pop_mac` in constant time (otherwise `400`); atomically re-check §4.2 state rules under the log's append lock (reject stale `seq` or intervening revocation/burn with `409`); append `PublishEk` to the tlog; update `VK` and `vk_map_root`; return `200 OK` with `InclusionReceipt`.

#### 7.3.2 Direct event submission (`POST /submit/event`)

Used for `Transfer` (tag `2`), `Revoke` (tag `3`), `BurnIdentity` (tag `4`), and `BurnEk` (tag `5`).
- **Request:** Raw event bytes (§4.1). (Submitting tag `1` `PublishEk` here MUST be rejected with `400`.)
- **Server checks:** Validate §4.1 (otherwise `400`); atomically validate §4.2 under the append lock (reject invalid transitions or duplicate burns with `409`); append event to tlog; update maps; return `200 OK` with `InclusionReceipt`.

### 7.4 Witness endpoints (`GET`, `POST`)

- **`GET /key`** (hosted by each verifying witness):
  - **Response (`200 OK`, `Cache-Control: immutable`):** Raw `2,592`-byte `ML-DSA-87` `witness_vk` (for out-of-band operator/client configuration and verification; clients MUST still pin trusted witness keys locally per §8.1).
- **`POST /cosign`** (hosted by each verifying witness):
  - **Request:** `checkpoint_body (344) ‖ log_sig (4627)` (`4,971` bytes).
  - **Behavior:** Execute §6.2.
  - **Response:** `200 OK` with raw `4,627`-byte `witness_sig`, `202 Accepted` (optionally with `Retry-After`) while catching up asynchronously on a large tile delta, `400` on malformed request or invalid `log_sig`, `404` if the log is not configured on this witness, `409` on rollback, equivocation, invalid tlog event, or root mismatch, `502`/`503` if log tiles cannot be fetched or fail parsing.

## 8. Local state and Messages integration

This section specifies the abstract client state model and normative procedures connecting key distribution to [MESSAGES.md](MESSAGES.md). Concrete on-disk encodings, key wrapping, and database schemas are left to implementations.

### 8.1 Abstract local state

A client maintains five logical components:

1. **Own key material:**
   - One or more local identities `(vk_self, sk_self)` (e.g., hardware-backed `SLH-DSA-SHAKE-256s`), each optionally paired with:
     - A pre-generated `Revoke` certificate (stored safely offline in case the signing device is lost or compromised).
     - The home log URL and last known published `seq` (recoverable by querying `vk_self` in the log).
     - A local set of `ML-KEM-1024` decapsulation key seeds `(d, z)` (yielding `(ek, dk)` pairs): the currently active key plus retained stale keys (including pairs associated with historical own identities after a self-transfer) kept for decrypting messages from senders with stale log prefixes. Implementations SHOULD allow users to configure a retention/deletion policy (for bounded forward secrecy) and MUST zeroize/securely delete pruned seeds.
2. **Trusted witness configuration:**
   - A local set of trusted verifying witness `ML-DSA-87` public keys and a quorum rule (e.g., `k`-of-`n`). This policy MUST be configured locally and MUST NOT be taken dynamically from a log server.
3. **Per-log sync state** (for each referenced canonical log URL):
   - Pinned `log_vk` (2,592 bytes, fetched once via `GET /key`, verified via witness-cosigned `checkpoint_body`, and never silently replaced).
   - Highest verified `WitnessedCheckpoint` (`cp`).
   - Cached bucket hashes `(kind, depth, prefix) ↦ (subtree_hash, resolved_keys)` (recording which tracked keys were resolved under `subtree_hash`, or invalidating the cached entry whenever a newly tracked key maps to that bucket, for safe `/bucket-proof` skip checks) and the verified events for tracked `vk`s and `ek`s as of `cp.tree_size`.
4. **Locally imported out-of-band events (optional):**
   - Standalone-valid `Revoke`, `BurnIdentity`, or `BurnEk` events (§4.1, §4.3) received out of band (e.g., to defeat log censorship, §2.5). Locally imported events combine monotonically with log-fetched state along the §4.2 precedence ladder: a log bucket returning an absent or lower-precedence state MUST NOT overwrite a locally imported `Revoke`, `BurnIdentity`, or `BurnEk`.
5. **Secret nickname / trust-anchor map:**
   - Maps each local human-readable nickname (never published) to:
     - `log_url`: the log tracking this contact.
     - `chain = [vk_0, vk_1, …, vk_m]` (`0 ≤ m ≤ MAX_CHAIN_DEPTH` hops, i.e., `m + 1` keys), where `vk_0 = anchor_vk` is the identity originally pinned out of band by the user, `vk_m = current_vk`, and every `vk_j` (`0 ≤ j < m`) had a verified `Transfer(vk_j → vk_{j+1})` event.
     - All `vk_j` in `chain` MUST be pairwise distinct (cycles MUST be rejected).
   - Adding a nickname for `anchor_vk` registers `anchor_vk` in the client's **tracked set** for asynchronous freshening.

### 8.2 Asynchronous freshening and contact resolution

**Freshening** is an independent asynchronous procedure (never required synchronously during offline encrypt/decrypt/verify). To freshen a log:
1. If `log_vk` is not yet cached, fetch `GET /key` over HTTPS (do not persist it until step 2 verifies a witness-cosigned checkpoint binding `(origin_hash(canonical_log_url), pkh_mldsa(log_vk))`).
2. Fetch `GET /checkpoint` and verify it per §6.1 (including `origin_hash`, genesis check if `tree_size = 0`, witness quorum, and RFC 9162 consistency proof from the previous cached checkpoint, if any).
3. Compute `p_vk = bucket_depth(cp.vk_count)` and `p_ek = bucket_depth(cp.ek_count)`.
4. Collect the unique `p_vk`-bit prefixes for all tracked `vk`s on this log:
   - Every `vk_j` in every contact's `chain` (not only `current_vk`—so burns or post-transfer revocations of any ancestor are always detected!), and
   - Every local own identity `vk_self` associated with this log.
   For each prefix `P`, if a cached `subtree_hash` at the same `p_vk` exists **and** every tracked `vk` mapping to `P` was already resolved under that cached entry, fetch `GET /bucket-proof/vk/{tree_size}/{p_vk}/{prefix_hex}` and verify `MerkleWalk` (§5.4); if `subtree_hash` changed, no cache entry exists, or any newly tracked `vk` maps to `P`, fetch `GET /bucket/vk/{tree_size}/{p_vk}/{prefix_hex}`, verify `MerkleWalk`, and standalone-verify (§4.1) every matched tracked `vk` event. Alert the local user if any own `vk_self` shows an unexpected `PublishEk` (unknown `ek` or unexpected `seq`), `Transfer`, `Revoke`, or `BurnIdentity`.
5. **Chain advancement:** If any contact's `current_vk = vk_m` now resolves to `Transfer(vk_m → vk_{m+1})`, verify `vk_{m+1}` is not already in `chain` (cycle check) and `m < MAX_CHAIN_DEPTH`; if both hold, append `vk_{m+1}` to `chain` and fetch `vk_{m+1}`'s `vk` bucket in the same `tree_size` via full `GET /bucket/vk/...` (unless `vk_{m+1}` was already resolved in step 4 at this `tree_size`), repeating until reaching a non-`Transfer` state, a cycle, or `m = MAX_CHAIN_DEPTH` with `vk_m` still `Transferred`. Advancement continues even if an ancestor is already tainted so descendant keys are still discovered and flagged.
6. Collect the unique `p_ek`-bit prefixes for:
   - The active `ek` of every contact whose `current_vk` is `Active`, and
   - Every locally retained `ek` of the client's own `dk` set.
   For each prefix `P`, refresh via `/bucket-proof/ek/...` only if a cached `subtree_hash` at the same `p_ek` exists **and** every tracked `ek` mapping to `P` was already resolved under that cached entry; otherwise (or if `subtree_hash` changed), fetch `/bucket/ek/...`, verifying `MerkleWalk` (§5.4) and standalone-verifying (§4.1) any matched `BurnEk` event.
7. If any bucket or bucket-proof request in steps 4–6 returns HTTP `404` (snapshot evicted during freshening), discard staged progress and restart from step 2 with a fresh `GET /checkpoint`. Implementations SHOULD bound the number of `404` retries per freshening attempt to avoid infinite loops against a misconfigured or malicious server.
8. Merge log-fetched states monotonically with any locally imported out-of-band `Revoke`, `BurnIdentity`, and `BurnEk` events (§8.1), and atomically commit the pinned `log_vk`, new verified checkpoint, updated chains, bucket cache metadata, and resolved states to local state.

**Offline contact status resolution** (evaluated purely from cached local state):
Given a contact with `chain = [vk_0, …, vk_m]` (evaluated in the exact order below so **Burned** always takes precedence over **Revoked** and **InvalidChain**):
1. If `current_vk = vk_m` is `Burned`: status is **`Burned`**.
2. If any ancestor `vk_j` (`0 ≤ j < m`) is `Burned`: status is **`ChainTaintedBurned(vk_j)`**.
3. If `current_vk = vk_m` is `Revoked`: status is **`Revoked`**.
4. If any ancestor `vk_j` (`0 ≤ j < m`) is `Revoked` (overriding its earlier `Transfer`): status is **`ChainTaintedRevoked(vk_j)`**.
5. If `VK[vk_m] = Transferred(vk_next)` (i.e., a cycle `vk_next ∈ chain` or hop limit `m = MAX_CHAIN_DEPTH` halted advancement): status is **`InvalidChain`**.
6. If `VK[vk_m] = Active(_, ek, _)`:
   - If `pkh_kem(ek)` is in cached `EK_BURNED`: status is **`NoEncryptionKey(ek_burned=true)`** (valid for signatures; MUST NOT encrypt; MUST NOT fall back to an older `ek`).
   - Else: status is **`Ready(vk_m, ek)`**.
7. If `vk_m` is absent from `VK` (proven by a `vk` bucket) or the contact has not yet been freshened: status is **`NoEncryptionKey(ek_burned=false)`** (signing-only identity: valid for verifying signatures; MUST NOT encrypt). This likewise supports direct `vk`-only offline signature verification against an out-of-band `vk` without a persisted nickname or prior freshening (still honoring any locally cached or imported `Revoke`/`BurnIdentity` for that `vk`).

**Re-anchoring after taint.** Because taint is strictly path-relative to `anchor_vk`, a user whose contact enters `ChainTaintedBurned(vk_j)` or `ChainTaintedRevoked(vk_j)` MAY explicitly verify `vk_m` out of band and re-anchor the nickname directly to `[vk_m]`, clearing taint from earlier keys that the new trust anchor no longer depends on.

### 8.3 Integration with [MESSAGES.md](MESSAGES.md)

All [MESSAGES.md](MESSAGES.md) operations execute strictly **offline** against the client's cached local state.

**Per-sender verification rule (`resolve_sender(vk_S)`).** Because `vk_S` may appear as a non-tip ancestor of a contact's chain, across multiple local contacts (e.g., overlapping nicknames), or as one of the client's own local identities `vk_self`, sender verification evaluates each matching entry individually:
- For a contact whose `chain = [vk_0, …, vk_m]` contains `vk_S`:
  - **If `vk_S = vk_m` (`current_vk`):** use the contact's resolved status (§8.2): `Ready` or `NoEncryptionKey` → **Valid** for this contact; `Burned` or `ChainTaintedBurned` → **Burned**; `Revoked` or `ChainTaintedRevoked` → **Revoked**; `InvalidChain` → **Invalid**.
  - **If `vk_S = vk_j` with `j < m` (a non-tip ancestor):** `vk_S` is **never valid** (even when the contact itself resolved to `Ready(vk_m, ek_m)`). Inspect `VK[vk_S]` directly: if `Burned` → **Burned**; if `Revoked` or `Transferred` → **Revoked / rotated off**.
- For a client's own identity `vk_self = vk_S` (e.g., self-encrypted backups or self-signed files): inspect `VK[vk_self]` directly—absent or `Active` → **Valid**; `Burned` → **Burned**; `Revoked` or `Transferred` → **Revoked / rotated off**.
- For a direct `vk`-only signature verification without a persisted nickname (§8.2 step 7): inspect local `VK[vk_S]` (including any imported out-of-band `Revoke`/`BurnIdentity`)—absent or `Active` → **Valid**; `Burned` → **Burned**; `Revoked` or `Transferred` → **Revoked / rotated off**.
- If multiple contacts contain `vk_S`, implementations MUST evaluate and surface the status per matching contact (accepting `vk_S` only under contacts where `vk_S = current_vk` and status is **Valid**, while warning if another matching contact's path through `vk_S` is tainted or burned).

1. **Encrypting ([MESSAGES.md](MESSAGES.md) §6.1):**
   - Require the sender's own `vk_self` not to be `Transferred`, `Revoked`, or `Burned` in local state.
   - For each recipient contact, require status **`Ready(vk_R, ek_R)`**. Refuse to encrypt if any recipient is `NoEncryptionKey`, `Revoked`, `Burned`, `ChainTainted*`, or `InvalidChain`. If the sender explicitly includes itself as a recipient, require `vk_self` to be `Active(_, ek_self, _)` with `pkh_kem(ek_self) ∉ EK_BURNED`.
   - Deduplicate resolved `(vk_R, ek_R)` recipient targets across contacts (as required by [MESSAGES.md](MESSAGES.md) §6.1, which forbids duplicate recipient targets in a message).
   - Call [MESSAGES.md](MESSAGES.md) §6.1 `Encrypt(sk_self, recipient_targets, plaintext)`.

2. **Decrypting, authenticating, and range-reading encrypted messages ([MESSAGES.md](MESSAGES.md) §§6.2, 6.2.1, 6.2.2):**
   - Supply all locally retained receiver pairs `(vk_self, dk)` (including stale `dk`s, pairs for historical transferred own identities, and burned `dk`s if retained so burned-key warnings can be surfaced) and the set of all known contact `vk`s and own `vk_self` identities (including active, transferred, revoked, burned, and ancestor keys so the local user can be informed of the specific failure reason).
   - Run [MESSAGES.md](MESSAGES.md) §6.2 header opening and signature verification (`σ_hdr`) to obtain `(vk_S, (vk_R, ek_R))` **before decrypting or releasing any plaintext bytes, `L`, or manifest metadata** (including for §6.2.1 authentication without plaintext output and §6.2.2 authenticated range reads).
   - Evaluate `resolve_sender(vk_S)` and check whether `pkh_kem(ek_R)` is in `EK_BURNED`:
     - If no matching contact (or own identity) resolves `vk_S` as **Valid**: **REJECT** (release no plaintext or metadata) and report to the local user whether `vk_S` was **burned** (*anyone could have forged this message*) or **revoked / rotated off** (or tainted/invalid).
     - If `vk_S` is **Valid** (for at least one contact or own identity) and `pkh_kem(ek_R)` is **burned**: **REJECT by default** (release no plaintext or metadata) with a distinct warning that the recipient `ek_R` was **burned** (*message confidentiality was compromised*). Implementations SHOULD support an explicit user override (e.g., an opt-in flag acknowledging non-secrecy) to proceed with decryption/authentication/range reads while still enforcing full [MESSAGES.md](MESSAGES.md) §§6.2–6.2.2 authenticity checks.
     - If `vk_S` is **Valid** and `pkh_kem(ek_R)` is unburned: proceed with [MESSAGES.md](MESSAGES.md) §6.2 / §6.2.1 / §6.2.2 normally (still surfacing any warning if another local contact's chain through `vk_S` is tainted).
   - **Opaque remote errors:** Per [MESSAGES.md](MESSAGES.md) §2.5, the distinct rejection causes above MUST be shown only to the local human user or trusted local UI; any response exposed to a remote or unauthenticated caller MUST remain a single opaque rejection.

3. **Verifying detached signatures and range reads ([MESSAGES.md](MESSAGES.md) §§7.3, 7.3.1):**
   - Extract `vk_S` from bytes `[1..65]` and run [MESSAGES.md](MESSAGES.md) §7.3 (or §7.3.1 for authenticated range reads). If format or cryptographic verification fails, **REJECT** regardless of `vk_S`'s status.
   - For indexed detached signatures (§7.3 / §7.3.1), evaluate `resolve_sender(vk_S)` immediately after `σ` verifies and **before** releasing `L` or any streamed/ranged file bytes.
   - Report **Valid**, **Invalid (identity revoked / rotated off)**, or **Invalid (identity burned — anyone could have forged this signature)** per matching contact (or own / direct `vk`).

## 9. Randomness and constant-time execution

All unpredictable values—`SLH-DSA-SHAKE-256s` key generation and hedged signing `addrnd`, `ML-KEM-1024` seed generation `(d, z)` and PoP encapsulation randomness `m`, `ML-DSA-87` key generation and hedged signing randomness, and server PoP challenge-token nonces/keys—MUST be drawn freshly from `RBG` ([MESSAGES.md](MESSAGES.md) §8). An `RBG` failure MUST fail the operation.

To resist remote timing attacks (§§2.2, 2.3), online log servers, verifying witnesses, and clients MUST use constant-time implementations with respect to secret inputs for all secret-bearing cryptographic operations and secret comparisons—including `ML-DSA-87` signing steps, `SLH-DSA-SHAKE-256s` signing, `ML-KEM-1024` PoP encapsulation and decapsulation, PoP challenge-token AEAD decryption/authentication, and `pop_mac` verification (§7.3.1). For `ML-DSA-87` [FIPS204], whose signing algorithm uses a variable-iteration rejection-sampling loop, each step MUST execute without secret-dependent branches or memory indexing, and fresh `RBG` hedged randomness MUST be used on every call so an adaptive adversary cannot induce repeatable deterministic signing traces.

`BurnIdentity` verification, `BurnEk` verification, tlog hashing, prefix-map folding, and bucket proof verification operate solely on public inputs, are strictly deterministic, and use no randomness.

## 10. Versioning

This specification defines version 1 (v1) of the Actual Trash key distribution layer, matching v1 of [MESSAGES.md](MESSAGES.md). Protocol suite selection is out of band; all domain-separation labels use the `"actual-trash-v1 "` prefix (§3.1) except the unversioned public-key hashes `pkh_kem` and `pkh_mldsa`. Incompatible future versions MUST use distinct version prefixes and MUST NOT share `Label` namespaces with v1.

## 11. References

### Standards

- **[FIPS180-4]** NIST. *Secure Hash Standard (SHS)*. FIPS 180-4, August 2015. https://doi.org/10.6028/NIST.FIPS.180-4
- **[FIPS203]** NIST. *Module-Lattice-Based Key-Encapsulation Mechanism Standard*. FIPS 203, August 2024. https://doi.org/10.6028/NIST.FIPS.203
- **[FIPS204]** NIST. *Module-Lattice-Based Digital Signature Standard*. FIPS 204, August 2024. https://doi.org/10.6028/NIST.FIPS.204
- **[FIPS205]** NIST. *Stateless Hash-Based Digital Signature Standard*. FIPS 205, August 2024. https://doi.org/10.6028/NIST.FIPS.205
- **[RFC2119]** S. Bradner. *Key words for use in RFCs to Indicate Requirement Levels*. BCP 14, RFC 2119, March 1997. https://doi.org/10.17487/RFC2119
- **[RFC4648]** S. Josefsson. *The Base16, Base32, and Base64 Data Encodings*. RFC 4648, October 2006. https://doi.org/10.17487/RFC4648
- **[RFC5952]** S. Kawamura and M. Kawashima. *A Recommendation for IPv6 Address Text Representation*. RFC 5952, August 2010. https://doi.org/10.17487/RFC5952
- **[RFC8174]** B. Leiba. *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*. BCP 14, RFC 8174, May 2017. https://doi.org/10.17487/RFC8174
- **[RFC8446]** E. Rescorla. *The Transport Layer Security (TLS) Protocol Version 1.3*. RFC 8446, August 2018. https://doi.org/10.17487/RFC8446
- **[RFC9110]** R. Fielding, M. Nottingham, and J. Reschke, Eds. *HTTP Semantics*. STD 97, RFC 9110, June 2022. https://doi.org/10.17487/RFC9110
- **[RFC9162]** B. Laurie, E. Messeri, and R. Stradling. *Certificate Transparency Version 2.0*. RFC 9162, December 2021. https://doi.org/10.17487/RFC9162
- **[RFC9458]** M. Thomson and C. A. Wood. *Oblivious HTTP*. RFC 9458, January 2024. https://doi.org/10.17487/RFC9458

### Related specifications

- **[MESSAGES.md](MESSAGES.md)** *Actual Trash — Message Protocol Design*.
- **[TLogTiles]** F. Valsorda. *C2SP tlog-tiles Specification*. https://c2sp.org/tlog-tiles

## Appendix A. Test vectors

Test vector suites for this specification SHOULD cover:

1. **Key events (§4.1):**
   - Valid `PublishEk` (at `seq = 0`, `seq = 1`), `Transfer`, `Revoke`, `BurnIdentity`, and `BurnEk` encodings with deterministic seeds and `SLH-DSA` `addrnd`.
   - Rejections: malformed `ek` (coefficient `≥ 3329`), `Transfer` with `vk_old = vk_new`, swapped `σ_old`/`σ_new`, cross-context signature replay (e.g., `Revoke` sig under `sig:key:publish-ek`), `BurnIdentity` with mismatched `PK.root`, `BurnEk` with mismatched `ek_hash`, and trailing bytes.
2. **State machine (§4.2):**
   - Full lifecycle ladder: `Absent → Active(0) → Active(1) → Transferred(vk_2) → Revoked → Burned`.
   - Rejections: skipped `seq` (`0 → 2`), replayed `seq` (`1 → 0`), unchanged `ek`, `PublishEk` with an already-burned `ek`, second `Transfer` after `Transferred`, `PublishEk` after `Transferred`/`Revoked`/`Burned`, duplicate `Revoke`, duplicate `BurnIdentity`, duplicate `BurnEk`.
   - Orthogonality: `BurnEk` on an active `ek` leaves `VK[vk]` intact while adding `ek_hash` to `EK_BURNED`, followed by `PublishEk(seq + 1, ek_new)` restoring `Ready`.
3. **Merkle trees and bucket proofs (§5):**
   - Genesis checkpoint (`tree_size = 0`, `TLogEmpty`, `MapEmpty`) and `old_size = 0 → new_size > 0` transitions.
   - Tlog inclusion and consistency proofs across partial and full 256-entry tile boundaries (`tree_size = 1, 2, 3, 255, 256, 257, 513`), partial tile prefix slicing after tile growth (`.p/{w}` served after `avail > w`), and boundary proof lengths up to `MAX_INCLUSION_PROOF = 64` / `MAX_CONSISTENCY_PROOF = 65`.
   - Prefix-tree `vk_map_root` and `ek_map_root` invariance under insertion order.
   - Bucket completeness proofs covering all four `body` tags (`0`: normal with `n = 0, 1, 2, 64`; `1`: early-compressed empty; `2`: early-compressed stray leaf outside prefix; `3`: early-compressed single leaf inside prefix), plus `/bucket-proof` unchanged verification, plus rejections for unsorted/duplicate leaves, wrong prefix bits, wrong `depth`, and bad sibling hashes.
4. **Checkpoints, PoP, and local resolution (§§6–8):**
   - `WitnessedCheckpoint` verification with `ML-DSA-87` (quorum met, quorum unmet, duplicate witness IDs, invalid trusted-witness signature rejected even when remaining witnesses meet quorum, `n_witnesses > MAX_WITNESSES`, wrong `origin_hash`, wrong `pkh_mldsa(log_vk)`, malformed genesis at `tree_size = 0`).
   - `pop_mac` derivation for `POST /submit/ek` (and `|token| = 0` / `|token| > MAX_POP_TOKEN` rejections).
   - Local contact resolution: multi-hop chain `vk_1 → vk_2 → vk_3`, cycle rejection (`vk_1 → vk_2 → vk_1`), `MAX_CHAIN_DEPTH` overflow, `InvalidChain` clearing if `vk_m` is later revoked or burned, path-relative taint (`vk_1` revoked/burned taints `[vk_1, vk_2]` while leaving `[vk_2]` untouched), `Burned` taking precedence over `Revoked` across a chain (`vk_1` revoked + `vk_2` burned → `Burned`), newly tracked key in an unchanged bucket forcing full `/bucket` fetch, out-of-band `Revoke`/`BurnIdentity`/`BurnEk` overriding a censoring log, ancestor `vk_1` rejected when `[vk_1, vk_2]` is `Ready`, overlapping contacts resolving to the same `vk_S`, recipient deduplication, signing-only absent/unfreshened `vk`, direct `vk`-only signature verification, and burned-`ek` override gating.

## Appendix B. Security model and supporting arguments

This appendix summarizes the cryptographic assumptions and informal arguments supporting §2.3. A formal proof is outside the scope of this document.

### B.1 Cryptographic assumptions

- **EUF-CMA / SUF-CMA of `SLH-DSA-SHAKE-256s` [FIPS205]** and **`ML-DSA-87` [FIPS204]** in pure hedged mode against the adaptive quantum adversary of §2.2 (with adaptive chosen-message queries), with distinct pure-mode context strings separating every signing role across [MESSAGES.md](MESSAGES.md) and this document.
- **Collision resistance of `SHA-512` [FIPS180-4]** (full 64-byte output) against the quantum adversary, with pairwise prefix-free domain-separation labels separating all `hash:log:*`, `hash:tlog:*`, `hash:map:*`, `hash:pop:*`, `hash:kem-key`, and `hash:mldsa-key` inputs.
- **Preimage / key-recovery hardness of `SLH-DSA-SHAKE-256s` and `ML-KEM-1024` [FIPS203]:** finding `SK.seed` such that `slh_keygen_internal(SK.seed, 0^32, PK.seed)` yields `PK.root` (or finding `d` such that `pkh_kem(ML-KEM.KeyGen_internal(d, 0^32).ek) = ek_hash`) without compromising the respective secret seed requires breaking FIPS 205 key-recovery hardness (or `SHAKE256` preimage resistance) or FIPS 203 key-recovery / `SHA-512` preimage resistance.
- **Online `PublishEk` PoP hygiene assumptions:** PoP soundness against an adaptive submitter relies on `ML-KEM-1024` one-wayness/IND-CCA2 [FIPS203], AEAD confidentiality and integrity of the server's stateless PoP `token` (§7.3.1), and MAC/PRF security of `SHA-512` keyed by `ss` in `pop_mac`. (As noted in §2.4, [MESSAGES.md](MESSAGES.md) confidentiality and key binding do not depend on PoP soundness.)
- **Constant-time secret execution:** Online endpoints implement secret-bearing cryptographic operations and secret comparisons in constant time with respect to secret inputs and draw fresh `RBG` randomness (§9).

### B.2 Argument sketches

- **Event authenticity without trusting logs or witnesses.** Every `vk` and `ek` bucket response delivers the winning raw event bytes (§5.4), and clients run standalone verification (§4.1) directly on every matched event. Under `SLH-DSA` adaptive unforgeability, no adaptive adversary—even in collusion with the log operator and every witness—can fabricate `PublishEk`, `Transfer`, or `Revoke` for an honest `vk` (nor forge `Transfer` into an honest `vk_new` without `sk_new`). Under `SLH-DSA` and `ML-KEM` key-recovery hardness and `SHA-512` collision resistance, no coalition can fabricate `BurnIdentity` or `BurnEk` for an uncompromised key.
- **Prefix-map completeness and binding.** In `SubtreeHash` (§5.2), `MapEmpty`, `MapLeaf`, and `MapNode` use pairwise prefix-free domain labels, and `MapLeaf` commits to both the full 512-bit key `k` and `MapVal(ev)`. Under `SHA-512` collision resistance, a given `map_root` binds a unique finite set of `(k, ev)` pairs and a unique subtree hash at every `d`-bit prefix `P`. Consequently, any valid `MerkleWalk` proof (§5.4) commits to the exact complete subset of entries under `P`; omitting, adding, or altering any entry in bucket `P` requires a `SHA-512` collision. Likewise, an unchanged `subtree_hash` verified via `/bucket-proof` at the same `(kind, depth, P)` guarantees that the subset of entries under `P` is identical to the prior verified `/bucket` response, proving no state change for every key that was resolved from that prior response.
- **Upfront non-omission and split-view resistance.** Every verifying witness (§6.2) checks `log_sig`, verifies append-only growth from its durably committed `last_checkpoint_body`, streams and validates every event in `[old_size, new_size)`, and signs `checkpoint_body` only when its independently folded `(log_root, vk_count, vk_map_root, ek_count, ek_map_root)` matches byte-for-byte. Under `ML-DSA-87` adaptive unforgeability and an honest witness quorum for a client (fewer than its quorum compromised when a checkpoint is cosigned), a malicious log cannot adaptively obtain quorum cosignatures on a `map_root` that omits an admitted tlog event. Whenever every quorum accepted by Client A and every quorum accepted by Client B share at least one honest witness at cosigning time (quorum intersection), the log cannot obtain valid cosignatures on two conflicting checkpoints for A and B because that shared honest witness refuses to cosign forks. Client-side RFC 9162 consistency proofs (§6.1) provide defense-in-depth across checkpoints for returning clients even if the witness quorum is adaptively compromised later (whereas fresh clients bootstrapping after quorum compromise rely on quorum honesty at bootstrap).
- **Hardware-key hijack recovery.** Because `Transfer` only accepts transitions from `Absent` or `Active` (first transfer wins) while `Revoke` accepts transitions from `Absent`, `Active`, or `Transferred` (§4.2) and requires no `seq`, a pre-generated `Revoke` certificate remains valid even after an adversary with adaptive signing-only access to a hardware `sk_old` publishes `Transfer(vk_old → vk_evil)`. Once `Revoke(vk_old)` enters the log, `VK[vk_old]` transitions to `Revoked`; every contact whose local `chain` contains `vk_old` as an ancestor checks `vk_old`'s bucket during freshening (§8.2), detects `ChainTaintedRevoked(vk_old)`, and stops trusting `vk_evil`.
- **Bounded forward secrecy.** Each `PublishEk` increments `seq` by `+1` and replaces `vk`'s active `ek` in `VK` (re-checked atomically under the log's append lock against concurrent/racing submissions, §7.3.1). Replaying an earlier `PublishEk` fails the `seq = prev_seq + 1` check. Once senders freshen and the owner deletes old `(d, z)` seeds, messages encrypted to retired `ek`s cannot be decapsulated even if the owner's current `dk`s or `sk` are adaptively compromised later (as shown in [MESSAGES.md](MESSAGES.md) Appendix C).
- **Adaptive and remote-timing resilience.** Hedged pure-mode signing with fresh `RBG` randomness (§9) prevents an adaptive adversary from triggering repeatable deterministic signing traces across repeated queries to `SLH-DSA-SHAKE-256s` or `ML-DSA-87` signers, while constant-time execution of secret-bearing cryptographic operations, AEAD tag verification, and `pop_mac` checks (§§7.3.1, 9) prevents remote latency measurements from leaking secret keys or PoP shared secrets. Durable pre-signing witness commits (§6.2) and atomic log append locks (§7.3) prevent concurrent or racing online requests from inducing split-view signatures or invalid state transitions. Non-secret structural timing, CDN cache timing, and local/physical side channels remain outside these cryptographic guarantees (§2.5).
