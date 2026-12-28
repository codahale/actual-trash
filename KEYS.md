# Actual Trash — Key Distribution Protocol Design

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## Contents

- [1. Goals and design overview](#1-goals-and-design-overview)
- [2. Threat model and security targets](#2-threat-model-and-security-targets)
- [3. Primitives and conventions](#3-primitives-and-conventions)
- [4. Key events and state machine](#4-key-events-and-state-machine)
- [5. Transparency logs and periodic snapshots](#5-transparency-logs-and-periodic-snapshots)
- [6. Checkpoints and verifying witnesses](#6-checkpoints-and-verifying-witnesses)
- [7. Network protocol](#7-network-protocol)
- [8. Local state and Messages integration](#8-local-state-and-messages-integration)
- [9. Randomness and constant-time execution](#9-randomness-and-constant-time-execution)
- [10. Versioning](#10-versioning)
- [11. References](#11-references)
- [Appendices A–B](#appendix-a-test-vectors): [Test vectors](#appendix-a-test-vectors) · [Security model and supporting arguments](#appendix-b-security-model-and-supporting-arguments)

## 1. Goals and design overview

Actual Trash's message protocol ([MESSAGES.md](MESSAGES.md)) assumes senders and receivers already hold trusted `ML-DSA-87` identity keys (`vk`, identified compactly by 64-byte `id = pkh_mldsa(vk)`) and `ML-KEM-1024` confidentiality keys (`ek`, `dk`). This document specifies the key distribution layer on top of [MESSAGES.md](MESSAGES.md): how participants publish and rotate short-term `ML-KEM-1024` encapsulation keys for bounded forward secrecy, revoke long-term `ML-DSA-87` identities, and synchronize key state asynchronously with information-theoretic lookup privacy over a verifiable post-quantum transparency log.

- **Offline-first asynchronous operation.** Encrypting, decrypting, and verifying messages and detached signatures for tracked contacts operate offline against the client's locally cached, verified prefix of key state. Synchronizing with a key log ("freshening") is an independent, asynchronous operation (with optional online revocation-stream sync for `Unchecked` detached-signature signers and strictly offline handling for encrypted-message decryption, §8.3); real-time interactive key agreement belongs on protocols such as TLS or MLS.
- **Post-quantum only.** All signatures—user identities, log checkpoints, and witness cosignatures—use `ML-DSA-87` [FIPS204], and user confidentiality keys use `ML-KEM-1024` [FIPS203] as in [MESSAGES.md](MESSAGES.md).
- **Minimal metadata.** A participant's identity at this layer is purely its 64-byte hash `id = pkh_mldsa(vk)` (matching [MESSAGES.md](MESSAGES.md) §4.2). Public events carry no human-readable names, timestamps, validity windows, device identifiers, or revocation reasons. Human-readable names live solely in each user's secret local trust map.
- **Bounded forward secrecy without trusted clocks.** Each identity exposes at most one active `ek` at a time, rotates on a coarse schedule (recommended roughly quarterly, §8.1), and retains a small bounded set of old `dk`s locally to decrypt messages from senders with stale prefixes. Rotating to a new `ek` (including immediately after a suspected `dk` compromise) and later deleting old `dk`s bounds exposure without timestamps or validity windows.
- **Hardware-friendly long-term identities.** `ML-DSA-87` keys are expected to be hardware-backed (accessible for signing messages and key updates, though potentially non-exportable). Signed event transcripts are compact (64 or 200 bytes), and pre-generated `Revoke` certificates omit `seq` and `prev_hash` so they remain valid indefinitely even after unauthorized `Publish` rotations.
- **Zero-trust authenticity and upfront non-omission.** Every event in the log and in periodic snapshots is self-verifying (`ML-DSA-87` signature with embedded `vk`), so even a colluding log and witness quorum cannot forge keys or revocations. Verifying witnesses independently replay the append-only log, validate every event and state transition, and cosign checkpoints committing to the main event log, a revocation-only sub-log, and periodic compacted state snapshots.
- **Information-theoretic lookup privacy via CDN-friendly full-stream sync.** Clients never query the log by contact identifier or hash prefix. Instead, clients bootstrap from immutable periodic state snapshots and tail immutable event tiles (or, for verify-only and metered clients, the tiny revocation-only sub-log), folding `TLogLeaf` hashes into a local `≤ 4 KB` Merkle frontier. Every client downloads the same static CDN files, revealing zero bits about its contact list—even against an adaptive malicious log operator, CDN, or passive network observer—with no reliance on OHTTP/Tor circuit-isolation heuristics.
- **Bandwidth-bounded admission via anchored PoW.** Because every admitted event is downloaded by tailing clients, submissions carry an anchored SHA-512 proof-of-work envelope (verified before signature checks and discarded before entering the tlog), paired with dynamic difficulty, hard per-epoch admission caps, and a decoupled low-difficulty priority lane for revoking active identities.

### 1.1 Design overview

The specification spans three coupled parts of one layer:

1. **Key events and state machine (§4).** Two self-contained, fixed-size binary identity events govern all public state:
   - `Publish` (tag `1`, `8,860` bytes): embeds `vk` and sets `id = pkh_mldsa(vk)`'s active `ek` with a strictly incrementing per-identity sequence number `seq` (`0, 1, 2, …`) hash-chained via `prev_hash` (`0^64` at `seq = 0`, else `TLogLeaf(prev_ev)`).
   - `Revoke` (tag `2`, `7,220` bytes): embeds `vk` and permanently revokes `id = pkh_mldsa(vk)` with no reason field, omitting `seq` and `prev_hash` so pre-generated revocation certificates stay valid indefinitely and anyone holding leaked key material can revoke `id` without broadcasting the secret key.

   Identity states advance along a strictly monotonic two-tier ladder: `Absent → Active (seq = 0 → 1 → …) → Revoked` (with direct `Absent → Revoked` permitted for signing-only identities).

2. **Dual transparency logs, periodic snapshots, and HTTPS protocol (§§5–7).** A log server maintains:
   - The append-only RFC 9162 compact Merkle tree (`tlog`, root `log_root`) of all raw admitted events (`Publish` and `Revoke`), served as immutable 256-event tiles (`/tile/entries/...`).
   - A witness-verified **revocation-only sub-log** (`revoke_size`, `revoke_root`) containing solely the admitted `Revoke` events in exact main-tlog order, served as immutable tiles (`/revoke/tile/entries/...`) so verify-only or metered clients can track revocations for kilobytes per day.
   - **Periodic compacted state snapshots** (`snapshot_tree_size`, `snapshot_root`) storing only the current winning `Publish` event per `Active` identity (`/snapshot/{S}/active/*`) and `Revoke` event per `Revoked` identity (`/snapshot/{S}/revoked/*`) together with the exact RFC 9162 frontiers at `S`, so newly bootstrapping clients never replay years of superseded rotations.

   One `ML-DSA-87`-signed checkpoint commits to `(pkh_mldsa(log_vk), tree_size, log_root, revoke_size, revoke_root, snapshot_tree_size, snapshot_root)`. Verifying witnesses stream raw event tiles, validate every event, reproduce all three roots independently, cosign checkpoints, and expose both their latest cosigned checkpoint (`GET /checkpoint/{log_id}`) and a small sliding window of recent cosigned checkpoints (`GET /checkpoints/{log_id}`) so clients can detect selective freezing, catch forks across lagging witnesses, and assemble checkpoints directly from witnesses without trusted clocks. Submissions to `POST /submit/event` carry a lightweight `16`-byte anchored SHA-512 PoW wrapper (`u64(anchor_tree_size) ‖ u64(nonce)`), configured dynamically via `GET /submit/params`; `Publish` uses the identity owner's `ML-DSA-87` signature as a non-interactive statement of possession (following [RFC9883]) alongside [MESSAGES.md](MESSAGES.md) §2.4 key binding, avoiding any online `ML-KEM` decapsulation oracle.

3. **Abstract local state and [MESSAGES.md](MESSAGES.md) integration (§8).** Local storage formats and encryption at rest are left to implementations. Logically, a client holds its own identity key, optional pre-generated `Revoke` cert, local `dk` set, locally configured log `(log_url, log_vk)` and trusted witness policy, verified checkpoint and `≤ 4 KB` Merkle frontier(s), optional locally imported out-of-band `Revoke` events, and a secret nickname map pinning each contact's 64-byte `id`.

### 1.2 Operations

1. **Key lifecycle publication (§§4, 7.3):** Publish/rotate an active `ek` (`Publish`) or revoke an identity (`Revoke`, live, pre-generated, or derived from leaked key material), wrapped in an anchored SHA-512 submission PoW.
2. **Asynchronous freshening (§§5–6, 7.2, 8.2):** Fetch the latest witnessed checkpoint, cross-check at least `n − k + f + 1` trusted witnesses (checking consistency on lagging witnesses), bootstrap from a periodic snapshot when needed, and stream immutable `/tile/entries/...` (full sync) or `/revoke/tile/entries/...` (revocation-only sync) directly onto the client's local `≤ 4 KB` Merkle frontier.
3. **Witness cosigning (§§6.2, 7.4):** Replay new event tiles, strictly validate every event and state transition, recompute `(log_root, revoke_size, revoke_root, snapshot_root)`, and cosign matching checkpoints.
4. **Offline [MESSAGES.md](MESSAGES.md) operations (§8.3):** Resolve recipient `(id_R, active_ek)` targets for encryption, enforce active signing-identity checks for encryption and detached signing, and enforce sender `id_S = pkh_mldsa(vk_S)` status checks during decryption and detached signature verification.

### 1.3 Non-goals

- Online or interactive key exchange, per-message forward secrecy, or group key management (use TLS or MLS).
- Human-readable global directories, usernames, profile metadata, key discovery / out-of-band identity verification, in-band identity succession or transfers, revocation reasons, or web-of-trust endorsements.
- Retroactive deniability via secret-key publication (users wanting DKIM-style key-release deniability for an exportable key can revoke on the log and publish key material out of band).
- Multi-device key management or device identifiers.
- Trusted timestamps, signed key expiration / validity windows, or pre-published future key bundles.
- On-disk serialization, secret-key storage formats, or encryption at rest for local client state.
- Monolithic single logs serving `10^7+` active users without read-layer extensions: pure full-stream tailing targets community, organizational, or provider-scoped deployments (typically up to `~50K–100K+` active users per log at quarterly rotation, §2.5), while keeping the underlying tlog and snapshot format compatible with optional PIR read layers in future versions.
- Multi-log contact routing, federation, or consensus across distinct logs (each client/deployment configures a single log `(log_url, log_vk)` without locking the ecosystem to a single global provider; cross-log federation is out of scope).
- Hiding public write-side log activity (event insertion order and rotation cadence), client sync timestamps/IP addresses (transport-layer anonymizers like Tor/proxies remain optional operational layers), non-secret operational or CDN cache timing, offline client timing, or local and physical side channels (§§2.2, 2.5).
- Resilience to a broken `RBG` (§9).

## 2. Threat model and security targets

This section states the adversarial model, security targets, and known limitations of the key distribution layer. Appendix B collects the supporting cryptographic arguments.

### 2.1 Actors and keys

- **Participant (`id`, `vk`, `sk`, `ek`, `dk`):** An individual with an `ML-DSA-87` identity key pair `(vk, sk)` (generated from a 32-byte FIPS 204 seed `ξ`), identified compactly by its 64-byte identity `id = pkh_mldsa(vk)` (§3.1), and holding zero or more `ML-KEM-1024` decapsulation key seeds `(d, z)` (with encapsulation keys `ek`). As in [MESSAGES.md](MESSAGES.md) §2.1, honest `ML-DSA-87` and `ML-KEM-1024` keys are generated independently from `RBG`.
- **Log operator (`log_vk`, `log_sk`):** Operates an HTTPS server that enforces submission PoW and admission policies, validates events, appends admitted events to the main tlog (and `Revoke` events to the revocation sub-log), periodically builds compacted state snapshots, signs checkpoints with `ML-DSA-87`, and serves static immutable tiles and snapshots. Each client/deployment configures its single log's `(log_url, log_vk)` locally.
- **Verifying witness (`witness_vk`, `witness_sk`):** Independently streams raw event tiles from one or more configured logs (each pinned as `(log_url, log_vk)`), verifies every event and state transition, reproduces `(log_root, revoke_size, revoke_root, snapshot_root)`, and cosigns checkpoints with `ML-DSA-87`. Each client configures its own trusted witness set and quorum policy locally; a log operator does not choose a client's witnesses.
- **Auditor / monitor:** Any third party or key owner that streams raw event tiles from the tlog to independently verify state transitions or monitor for unexpected events affecting its own keys.
- **Outside observer:** Sees all public log tiles, snapshots, checkpoints, and network traffic metadata (timing, IP addresses, sizes, and shared CDN/proxy cache timing).

### 2.2 Adversary behavior and observations

As in [MESSAGES.md](MESSAGES.md) §2.2, the adversary knows the protocol and all public keys, may perform quantum computation, and interacts classically and **adaptively** with honest participants, logs, witnesses, and network intermediaries—adapting each key choice, event submission, query, cosign request, corruption, and network action to all earlier observations. The adversary may:

- **Interact adaptively with online log and witness endpoints:** Submit arbitrary valid, malformed, forged, replayed, concurrent/racing, or out-of-order requests to any log endpoint (`GET` read paths and `POST /submit/event`) and witness endpoints (`POST /cosign`, `GET /checkpoint/...`, `GET /checkpoints/...`). This includes racing competing state transitions, attempting PoW hoarding or spam floods, probing validation and state-transition responses, and (when controlling a log or network path) serving malformed, inconsistent, or delayed event tiles to witnesses during catch-up.
- **Interact adaptively with honest participants and keys:** Generate arbitrary adversarial `ML-DSA-87` and `ML-KEM-1024` keys, induce or observe honest participants' key lifecycle events and freshening requests, and adapt subsequent actions to observed states.
- **Perform remote timing and cache-timing measurements:** Measure response latencies, HTTP status codes, and shared CDN/proxy cache timing across adaptive requests to online log servers, verifying witnesses, and any online service that exposes signing operations under a participant's `sk`.
- **Adaptively compromise the log operator:** Compromise `log_sk` and all server state at any point—including after clients have verified earlier checkpoints—attempting to forge user events, omit admitted events from snapshots or the revocation sub-log, censor submissions, present conflicting checkpoints (split views) to different clients or witnesses, **selectively freeze** targeted clients on an older genuine witnessed checkpoint even after admitting newer `Publish`/`Revoke` events and advancing the log for witnesses and other clients, or stagger witness cosigning across distinct `tree_size` values to hinder witness-assembled checkpoints.
- **Adaptively compromise witnesses:** Compromise a subset of witnesses over time based on prior observations. Per-client upfront safety (valid revocation sub-log correspondence and snapshot completeness for a checkpoint) assumes fewer than that client's configured witness quorum are compromised at the time that checkpoint is cosigned. Cross-client split-view resistance between two clients additionally assumes **quorum intersection**: every witness quorum accepted by one client and every witness quorum accepted by the other share at least one witness that remains **honest (uncompromised and retaining its durable `last_checkpoint_body`) across both checkpoints' cosigning times** (for symmetric `k`-of-`n` policies tolerating `f` compromised witnesses, this requires `2k − n > f`, §6.1). Returning clients that tail event tiles directly onto their local `≤ 4 KB` Merkle frontier verify append-only consistency and complete non-omission over `[old_size, new_size)` directly from `log_root` without relying on witnesses, and detect post-hoc tlog forks (via RFC 9162 consistency proofs when jumping snapshots) and rollback or un-revocation of any previously observed `id` state (via local state monotonicity, §§6.1, 8.2) even if the witness quorum is adaptively compromised later; however, snapshot completeness at bootstrap, revocation-only sub-log completeness without full tailing, and fresh-client split-view resistance rely on witness quorum honesty at cosigning time. Authenticity targets hold unconditionally even if the log operator and *all* witnesses collude from the start.
- **Adaptively compromise user keys:** Compromise individual `ML-KEM` decapsulation keys `dk` (without compromising `sk`), or compromise an identity's `ML-DSA-87` signing capability at any point—including after observing earlier honest rotations or messages—via signing-only access to a hardware token holding `sk`, extraction of an expanded FIPS 204 `sk` (or `(ρ, s_1, s_2)` / `(vk, s_1)`), or full extraction of the 32-byte FIPS 204 seed `ξ`.
- **Actively control the network across all links:** Intercept, delay, drop, replay, or reorder network traffic between clients and logs, between logs and witnesses, and through CDNs or proxies (causing clients to operate on stale prefixes, delaying witness catch-up, or correlating traffic metadata).

**Timing and side-channel boundary:** Remote execution-timing attacks against secret-bearing cryptographic operations on online server endpoints (log servers and verifying witnesses, plus any online service exposing signing operations for `sk`) are **in scope** (§§2.3, 2.5, 9). By contrast, **local and physical side channels** (such as power, electromagnetic, fault injection, or co-resident microarchitectural/cache attacks), **non-secret operational and structural timing** (such as tile/snapshot sizes, public validation stages, or witness catch-up latency), **offline client operation timing** ([MESSAGES.md](MESSAGES.md) §2.5), and **server availability/DoS by a malicious log** remain outside the cryptographic threat model (§2.5).

### 2.3 Security targets

1. **Event authenticity (unconditional against adaptive adversaries and log + witness collusion).** Even against an adaptive adversary that interacts with honest participants and compromises the log operator and *every* witness, a client should accept a `Publish` or `Revoke` event for an honest identity `id = pkh_mldsa(vk)` only if `vk`'s signing key produced it.
2. **Rollback protection for `ek` updates and revocations.** For an honest identity `id`, an adaptive adversary should not be able to replay or race an older valid `Publish` event to revert `id` to an earlier `ek`, nor un-revoke a previously observed `id`: `seq` advances by exactly `+1` from `0` and each `Publish` hash-chains to `TLogLeaf(prev_ev)` via `prev_hash` (§4.1), logs re-check §4.2 atomically under the append lock (§7.3), witnesses verify every transition (§6.2), and returning clients enforce strict local monotonicity against previously log-verified state for every tracked `id` (§8.2)—catching rollback and un-revocation even under log + witness collusion.
3. **Upfront non-omission, split-view resistance, and selective-freeze resistance.** Returning full-sync clients streaming `/tile/entries/...` onto their local `≤ 4 KB` `log_frontier` directly verify complete non-omission over `[old_size, new_size)` against `log_root`. Under an honest witness quorum for a client (fewer than its configured quorum compromised when a checkpoint is cosigned), a malicious log operator cannot omit any admitted `Revoke` from the revocation sub-log (`revoke_root`) or omit/alter any admitted state in a periodic snapshot (`snapshot_root`). Between any two clients whose accepted witness quorums share at least one witness that remains honest (and retains durable state) across **both** checkpoints' cosigning times (`2k − n > f` for symmetric `k`-of-`n` policies against `f` compromised witnesses, §6.1), a malicious log cannot present conflicting checkpoints (split views). When clients cross-check at least `n − k + f + 1` trusted witnesses (or all `n` configured witnesses) via `GET /checkpoint/{log_id}` / `GET /checkpoints/{log_id}` and verify consistency proofs on lagging witnesses (§§7.4, 8.2), a malicious log also cannot **selectively freeze** a client on an older witnessed checkpoint while advancing any valid quorum of witnesses—without requiring trusted clocks or timestamps.
4. **Hardware-key hijack termination (`Active → Revoked`).** If an adversary adaptively gains signing-only access to a non-exportable hardware `sk` and publishes unauthorized `Publish` rotations, the owner's pre-generated `Revoke` certificate (which omits `seq` and `prev_hash`) remains admissible at any `seq` and immediately terminates `id` as `Revoked`. Because `Publish` hash-chains via `prev_hash = TLogLeaf(prev_ev)` (§§4.1–4.2), an honest rotation prevents dormant pre-signed `Publish` chains from succeeding later, **but** any suspected transient signing-only compromise of `sk` MUST still be remediated by immediately revoking `id` (because the adversary could also have pre-signed `Revoke` or blank-check [MESSAGES.md](MESSAGES.md) §5.4 `σ_hdr` headers delegating arbitrary future plaintexts via attacker-controlled `ephem_sk`). Timely detection of unauthorized events on `id` relies on the owner (or a monitor) periodically auditing `id` on the log (§§2.5, 8.2).
5. **Bounded forward secrecy.** Adaptively compromising a `dk` exposes only messages encapsulated to its `ek`. Once the owner publishes a new `ek` via `Publish` (recommended roughly quarterly, §8.1), senders freshen, and the owner deletes old `dk`s, past messages encrypted under deleted `dk`s remain confidential against future adaptive compromise of the owner's remaining `dk`s or `sk`. If a `dk` is suspected compromised, the owner rotates to a fresh `ek` via `Publish` immediately and deletes the compromised `dk`.
6. **Information-theoretic contact-list lookup privacy.** Because clients download only contact-independent static artifacts (witnessed checkpoints, periodic state snapshots, and sequential event or revocation tiles), neither a malicious log operator, a CDN, nor an active network/write-side adversary learns *which* identities a client tracks—or even how many contacts a client tracks—from its lookup requests, across arbitrary epochs and log growth, without requiring OHTTP or Tor.
7. **Remote timing resistance for secret operations (implementation-dependent).** Adaptive remote timing measurements against honest log servers, verifying witnesses, or online signing services should not reveal secret signing keys (`log_sk`, `witness_sk`, `sk`). Because wire formats alone cannot enforce execution timing, this target combines protocol-level hedged signing randomness and witness cosignature caching (§6.2) with normative constant-time implementation requirements for secret-bearing operations on online endpoints (§§2.5, 9; Appendix B.1).

### 2.4 Statement of possession and sidewalk revocation

- **Signed statement of possession for `Publish` (no online KEM PoP).** Because `ML-KEM-1024` cannot sign and an interactive decapsulation challenge-response would expose clients to a cross-protocol decapsulation oracle, require server-side PoP secrets, and prevent replaying `Publish` across mirror logs after deleting old `dk`s, `Publish` uses the identity owner's `ML-DSA-87` signature as a non-interactive statement of possession (following the dual-key attestation model of [RFC9883]). Explicit key binding in [MESSAGES.md](MESSAGES.md) §2.4 binds every recipient entry to `(id_R, pkh_kem(ek_R))`, so an adversary copying another user's `ek` into its own `Publish` cannot misbind, redirect, or decrypt messages—it only makes messages encrypted to its own `(id_M, ek)` undecryptable. Clients generating `Publish` MUST derive `ek` locally from a freshly generated `(d, z)` seed pair rather than signing arbitrary external `ek` bytes.
- **Sidewalk revocation without secret-key disclosure.** Any party holding a leaked 32-byte FIPS 204 seed `ξ`, an expanded 4,896-byte FIPS 204 `sk`, raw `(ρ, s_1, s_2)`, or `(vk, s_1)` can reconstruct a working temporary `ML-DSA-87` signing key (computing `t = ExpandA(ρ)·s_1 + s_2 mod q`—or normalizing minimal-magnitude `s_2` against `t_1` when starting from `(vk, s_1)`—together with `t_0`, `vk`, `tr = SHAKE256(vk, 64)`, and fresh `K' ← RBG(32)`), sign `Revoke(vk, σ)` under `Label("sig:key:revoke")`, and submit it to permanently revoke `id` without publishing secret key material to the public tlog.

### 2.5 Known limitations

**Availability, spam amplification, and monitoring:**
- **Full-stream bandwidth scaling and spam amplification.** Because every full-sync client downloads every admitted event in the tlog, spam admitted to an honest log amplifies client download bandwidth by `N × event_size`. At quarterly rotation (`4×/yr`), `Publish` (`8,860 B`) requires `~0.97 MB/day` at `10K` active users, `~4.85 MB/day` at `50K`, and `~9.71 MB/day` at `100K` (while the revocation-only sub-log is only `~40 KB/day` at `100K` users assuming 2% annual revocations). Honest logs defend against external spammers and GPU floods via anchored SHA-512 submission PoW with dynamic difficulty, hard per-epoch admission caps with highest-effort priority queuing, decoupled low-difficulty priority lanes for revoking `Active` identities, and per-identity `Publish` rotation escalation (§7.3). Clients SHOULD enforce configurable daily background sync byte caps (prioritizing the tiny revocation-only sub-log, §8.1). Single logs serving tens of millions of active users require future read-layer extensions (such as PIR over the same underlying tlog/snapshot) rather than pure full-stream tailing.
- **Log censorship.** Neither tlog proofs nor verifying witnesses can force a malicious log operator to admit a submitted event (such as `Revoke`). Because `Revoke` is self-contained and carries no log identifier or PoW fields, users can distribute a censored `Revoke` safely out of band for direct local import (§§4.3, 8.1) without disclosing any secret key material.
- **Owner monitoring for unauthorized events.** Neither logs nor verifying witnesses can distinguish a legitimate signature from one produced via hijacked signing access to a user's `sk` (e.g., unauthorized hardware-token access). Discovering an unauthorized `Publish` on `id_self` in time to revoke relies on the key owner—or an auditor/monitor—periodically freshening and auditing `id_self` (§8.2).
- **Client staleness, selective freezing, and eclipse.** Because this is an offline asynchronous protocol with no trusted timestamps, an adversary blocking a client's access to both the log and its witnesses keeps the client on a stale prefix—potentially causing it to encrypt to a rotated `ek` or accept messages from a recently revoked `id` until it freshens. Without witness-independent checkpoint cross-checking, a malicious log operator could also **selectively freeze** an unblocked client on an older genuine witnessed checkpoint while advancing a valid quorum of witnesses. Cross-checking at least `n − k + f + 1` trusted witnesses via `GET /checkpoint/{log_id}` / `GET /checkpoints/{log_id}` (§§7.4, 8.2) detects selective freezing whenever any newer witnessed checkpoint exists. Delaying or disrupting tile traffic between a log and its witnesses can stall witness cosigning until connectivity is restored.

**Privacy, timing, and side channels:**
- **Public write-side activity and sync timing metadata.** Although events carry no human-readable names or timestamps and full-stream sync hides a client's contact list completely, the append-only tlog is globally public: any observer can observe relative event insertion order, per-identity `ek` rotation cadence (`seq`), and revocation activity across the log. Furthermore, fetching `/tile/entries/{I}` or `/snapshot/{S}/...` over direct HTTPS still reveals to the log/CDN *when* a client IP syncs, its approximate `old_tree_size` (last sync point), and whether it is performing initial bootstrap vs. incremental tailing (plus linking `POST /submit/event` submissions to an IP if sent over the same origin). Users wanting transport-layer IP unlinkability MAY use Tor, VPNs, or shared proxies, though lookup contact-list privacy does not depend on them.
- **Timing and side channels.** Online log and witness endpoints mitigate remote timing attacks on secret-bearing operations via constant-time implementations, witness cosignature caching (§6.2), and fresh `RBG` hedged signing randomness (§9); note that `ML-DSA-87` signing [FIPS204] executes a variable-iteration rejection-sampling loop, so timing resistance relies on constant-time per-iteration execution (evaluating all rejection checks per iteration without secret-dependent branches) combined with fresh hedged randomness per call. Deployments that also expose a participant's `sk` to online timing measurements MUST apply the same constant-time `ML-DSA-87` implementation across both this layer and [MESSAGES.md](MESSAGES.md) (which treats offline client operation timing as out of scope, [MESSAGES.md](MESSAGES.md) §2.5). Outside secret-bearing operations, public and structural timing remains observable over the network—including HTTP validation vs. PoW vs. state-conflict stages (`400`, `404`, `409`, `429`), CDN cache timing, and witness catch-up latency (`200 OK` vs. `202 Accepted` and tile-fetch time). Local and physical side channels and offline client operation timing remain outside this protocol's threat model (see [MESSAGES.md](MESSAGES.md) §2.5); nonetheless, because rejecting a non-matching encrypted message of size `≥ ~8.4 MiB` scans up to `MAX_RECIPIENTS = 4,096` candidate entries against every locally retained `dk` ([MESSAGES.md](MESSAGES.md) §§2.5, 6.2), participants SHOULD rotate `ek` coarsely (recommended roughly quarterly) and keep retained stale `dk` counts small (§8.1).
- **Local vs. remote rejection exposure and synchronous remote decryption.** Distinguishing *"sender revoked"* on encrypted messages MUST be surfaced only to the local user. Exposing distinct rejection causes to remote or unauthenticated callers—or automatically initiating network log lookups conditioned on encrypted-message header verification succeeding for an `Unchecked` sender (§8.3)—violates [MESSAGES.md](MESSAGES.md) §2.5 and leaks sender/membership information. Moreover, as noted in [MESSAGES.md](MESSAGES.md) §2.5, opaque remote errors do **not** make synchronous unauthenticated remote decryption safe due to the ~500×–4,000× recipient-search early-exit latency gap; automated/remote receivers MUST decouple decryption asynchronously (accept-and-queue) or authenticate callers before decrypting (§8.3).

**Event and key semantics:**
- **No retroactive validity after revocation.** Because neither [MESSAGES.md](MESSAGES.md) nor this protocol carries trusted timestamps, revoking `id` invalidates *all* messages and detached signatures from `id`, including ones created before the revocation. Revocation carries no reason field (since a compromised key could falsely submit a benign reason and pre-generated certs cannot anticipate future causes); users communicating a clean transition to a successor identity already communicate out of band to pin the new `id`. For encrypted messages (where signcryption couples decryption and sender verification), local interactive clients SHOULD allow intentionally disabling sender identity status checks to recover historical messages without authenticity or integrity guarantees (§8.3).
- **Transient signing-only compromise requires revocation.** While `prev_hash` chaining on `Publish` prevents dormant pre-signed `Publish` events from succeeding after an honest rotation, brief signing-only access to `sk` still allows an adversary to pre-sign `Revoke` and blank-check [MESSAGES.md](MESSAGES.md) §5.4 `σ_hdr` headers (delegating arbitrary future plaintexts via attacker-controlled `ephem_sk`). Any suspected transient signing-only compromise of `sk` MUST therefore be treated as a full identity compromise requiring immediate `Revoke`.
- **No separate `ek` revocation event.** Compromised `ML-KEM-1024` decapsulation keys are recovered by publishing a fresh `ek` via `Publish` and deleting the compromised `dk` locally; a third party who discovers a leaked `ML-KEM` seed without the owner's `sk` cannot independently revoke that `ek` on the log.
- **Cross-deployment event replay.** Because key events carry no log identifier, reusing one identity across separate independent deployments/logs allows any party to replay `Publish` or `Revoke` events from one deployment's log into another (after computing the target log's submission PoW). Users participating in multiple deployments SHOULD use distinct identities per deployment (or treat separate logs as mirrors of one coherent `seq` history).

## 3. Primitives and conventions

| Role | Algorithm | Standard |
|---|---|---|
| User identity, log, and witness signatures | ML-DSA-87, pure, default hedged mode | [FIPS204] |
| User confidentiality KEM | ML-KEM-1024 | [FIPS203] |
| Hash and submission PoW | SHA-512 (full 64-byte output) | [FIPS180-4] |
| Randomness | `RBG` (cryptographically secure random bit generator) | §9 |

All `ML-DSA-87` signatures use pure mode with domain-separated context strings ([FIPS204] §5.2) and fresh hedged randomness `rnd ← RBG(32)` (§9).

### 3.1 Constants, labels, and conventions

```
; Protocol limits and parameters
NAME                   = "actual-trash"
TILE_WIDTH             = 256      ; 2^8 hashes or events per full tile
SNAPSHOT_CHUNK_ENTRIES = 256      ; 2^8 entries per full snapshot active/revoked chunk
MAX_WITNESSES          = 256      ; maximum witness entries in WitnessedCheckpoint
MAX_WITNESS_WINDOW     = 8        ; maximum recent checkpoints returned by GET /checkpoints/{log_id}
MAX_INCLUSION_PROOF    = 64       ; maximum RFC 9162 inclusion proof hashes for u64 tree_size
MAX_CONSISTENCY_PROOF  = 65       ; maximum RFC 9162 consistency proof hashes for u64 tree_size
MAX_TILE_LEVEL         = 7        ; maximum hash tile level L for u64 tree_size (2^(8·7) = 2^56)
MAX_POW_BITS           = 64       ; upper bound on advertised PoW difficulty bits (0..=64)

; Domain-separation helpers (reusing MESSAGES.md §3.1)
Label(purpose)         = NAME ‖ "-v1 " ‖ purpose
pkh_mldsa(vk)          = SHA-512(NAME ‖ " hash:mldsa-key" ‖ vk)   ; unversioned, identical to MESSAGES.md §4.2
pkh_kem(ek)            = SHA-512(NAME ‖ " hash:kem-key"   ‖ ek)   ; unversioned, identical to MESSAGES.md §4.2
```

All `purpose` strings extend the pairwise prefix-free `<role>:<name>` hierarchy of [MESSAGES.md](MESSAGES.md) §3.1 and are pairwise prefix-free with every label in [MESSAGES.md](MESSAGES.md). All five `ML-DSA-87` signing roles below sign compact fixed-size transcripts (`64`, `200`, and `280` bytes), yielding pure-mode SHAKE256 `μ` input lengths of `160`, `297`, `377`, `380`, and `381` bytes—all disjoint from `ML-KEM-1024`'s `33`- and `1,600`-byte SHAKE256 inputs ([MESSAGES.md](MESSAGES.md) §B.4).

| Primitive | Label expression | Purpose |
|---|---|---|
| SHA-512 | `NAME ‖ " hash:mldsa-key"` | Verification-key hash `pkh_mldsa(vk)` for user identities (`id`), `log_vk`, and `witness_vk` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `NAME ‖ " hash:kem-key"` | Encapsulation-key hash `pkh_kem(ek)` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `Label("hash:tlog:empty")` | Empty main tlog root `TLogEmpty` (§5.1) |
| SHA-512 | `Label("hash:tlog:leaf")` | Main tlog event leaf hash `TLogLeaf` (§5.1) |
| SHA-512 | `Label("hash:tlog:node")` | Main tlog internal node hash `TLogNode` (§5.1) |
| SHA-512 | `Label("hash:revoke:empty")` | Empty revocation sub-log root `RevokeEmpty` (§5.2) |
| SHA-512 | `Label("hash:revoke:leaf")` | Revocation sub-log leaf hash `RevokeLeaf` (§5.2) |
| SHA-512 | `Label("hash:revoke:node")` | Revocation sub-log internal node hash `RevokeNode` (§5.2) |
| SHA-512 | `Label("hash:snap:empty")` | Empty snapshot / empty section root `SnapshotEmpty` (§5.3) |
| SHA-512 | `Label("hash:snap:active")` | Snapshot `Active` entry leaf hash `SnapActiveLeaf` (§5.3) |
| SHA-512 | `Label("hash:snap:revoked")` | Snapshot `Revoked` entry leaf hash `SnapRevokedLeaf` (§5.3) |
| SHA-512 | `Label("hash:snap:node")` | Snapshot section internal node hash `SnapNode` (§5.3) |
| SHA-512 | `Label("hash:snap:header")` | Snapshot header commitment `snapshot_root` (§5.3) |
| SHA-512 | `Label("pow:submit")` | Anchored submission PoW digest (§7.3) |
| ML-DSA | `Label("sig:key:publish")` | `Publish` signature context (§4.1) |
| ML-DSA | `Label("sig:key:revoke")` | `Revoke` signature context (§4.1) |
| ML-DSA | `Label("sig:log:checkpoint")` | Log operator cosignable checkpoint signature context (§6.1) |
| ML-DSA | `Label("sig:log:provisional")` | Log operator provisional inclusion-receipt signature context (§7.3) |
| ML-DSA | `Label("sig:log:witness")` | Witness checkpoint cosignature context (§6.1) |

Notation follows [MESSAGES.md](MESSAGES.md) §§3.1, 4.1 (including `ML-DSA-87` and `ML-KEM-1024` operations):
- `|x|` is the length of `x` in bytes; indexes and offsets start at zero. `x[a..b]` is a half-open slice (excludes index `b`); `x[a..]` slices from `a` to the end; `a..=b` is inclusive; `[a, b)` denotes a half-open integer interval.
- `u8`, `u16`, `u32`, `u64` are big-endian unsigned integers; `‖` denotes concatenation.
- `popcount(x)` is the number of `1` bits in the unsigned integer `x` (`0 ≤ popcount(x) ≤ 64` for `u64`).
- `leading_zero_bits(x)` is the count of consecutive leading `0` bits of byte string `x` in MSB-first order (`0..=8·|x|`).
- `0^n` denotes `n` zero bytes.
- Length calculations use exact integers. Implementations MUST check bounds and prevent overflow and underflow before using lengths for allocation, indexing, or I/O.
- Imperative statements of the form "Require `X`" mean implementations MUST verify `X` and reject/fail if `X` does not hold.
- **ML-DSA-87:** `ML-DSA-87.KeyGen_internal(ξ)` is FIPS 204 Algorithm 6 (taking a 32-byte seed `ξ`). `ML-DSA-87.Sign(sk, M, ctx)` MUST use the hedged pure variant of FIPS 204 Algorithm 2 (`ML-DSA.Sign`) with 32 bytes of fresh randomness `rnd ← RBG(32)` on every call (§9). `ML-DSA-87.Verify(vk, M, σ, ctx)` is FIPS 204 Algorithm 3 (`ML-DSA.Verify`).

### 3.2 Sizes

| Item | Bytes |
|---|---|
| **Keys and primitives** | |
| ML-DSA-87 `vk` / `σ` / seed `ξ` | 2,592 / 4,627 / 32 |
| ML-KEM-1024 `ek` | 1,568 |
| SHA-512 digests (`id`, `pkh_mldsa`, `pkh_kem`, tree hashes) | 64 each |
| **Key events (§4.1)** | |
| `Publish` (tag `1`) | 8,860 (`1 + 2,592 + 8 + 64 + 1,568 + 4,627`) |
| `Revoke` (tag `2`) | 7,220 (`1 + 2,592 + 4,627`) |
| **Logs, snapshots, checkpoints, and PoW (§§5–7)** | |
| `checkpoint_body` | 280 (`64 + 8 + 64 + 8 + 64 + 8 + 64`) |
| Cosign request (`checkpoint_body ‖ log_sig`) / provisional receipt checkpoint (`checkpoint_body ‖ provisional_sig`) | 4,907 (`280 + 4,627`) |
| Witness checkpoint entry (`checkpoint_body ‖ log_sig ‖ witness_sig`, §7.4) | 9,534 (`280 + 4,627 + 4,627`) |
| Witness checkpoint window (`u8(c) ‖ c × entry`, `1 ≤ c ≤ 8`, §7.4) | `1 + 9,534·c` (at most 76,273) |
| Witness cosignature entry (`pkh_mldsa(witness_vk) ‖ witness_sig`) | 4,691 (`64 + 4,627`) |
| `WitnessedCheckpoint` with `w` witnesses (`0 ≤ w ≤ 256`) | `4,909 + 4,691·w` (e.g., 23,673 for `w = 4`) |
| `SubmitParams` (`GET /submit/params`, §7.3) | 76 (`8 + 64 + 1 + 1 + 1 + 1`) |
| `SubmitRequest` (`POST /submit/event`, §7.3) | `16 + |ev|` (8,876 for `Publish`, 7,236 for `Revoke`) |
| `SnapshotHeader` at `(S, R)` (§5.3) | `160 + 64·(popcount(S) + popcount(R))` (at most 8,352) |
| Full hash tile (256 hashes) | 16,384 (`256 × 64`) |
| Full snapshot active chunk (`256` `Publish` events) | 2,268,160 (`256 × 8,860`) |
| Full revocation event tile / snapshot revoked chunk (`256` `Revoke` events) | 1,848,320 (`256 × 7,220`) |

## 4. Key events and state machine

All key-distribution state is derived deterministically by folding an ordered sequence of self-contained binary **key events**. Every event begins with a 1-byte type tag (`1` or `2`), embeds the 2,592-byte `ML-DSA-87` verification key `vk` at `ev[1..2593]`, and has an exact fixed byte length determined by its tag. No event carries a log identifier, timestamp, revocation reason, PoW nonce, or freeform metadata.

Every event `ev` identifies a unique 64-byte participant identity:
```
event_id(ev) = pkh_mldsa(ev[1..2593])
```

### 4.1 Event wire formats and standalone verification

A **standalone-valid** event passes the exact-length and cryptographic checks below (independent of log state). Trailing bytes MUST be rejected.

#### Tag `1`: `Publish` (`8,860` bytes)

Publishes a new active `ML-KEM-1024` encapsulation key `ek` for identity `id = pkh_mldsa(vk)` at sequence number `seq`, hash-chained via `prev_hash` (`0^64` for `seq = 0`, else `TLogLeaf(prev_ev)` per §5.1).

```
Publish = u8(1) ‖ vk(2592) ‖ u64(seq) ‖ prev_hash(64) ‖ ek(1568) ‖ σ(4627)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `1` |
| 1 | 2592 | Identity verification key `vk` |
| 2593 | 8 | Monotonic sequence number `u64(seq)` |
| 2601 | 64 | Previous event leaf hash `prev_hash` (`0^64` if `seq = 0`, else `TLogLeaf(prev_ev)`) |
| 2665 | 1568 | Encapsulation key `ek` |
| 4233 | 4627 | Signature `σ` |

**Standalone verification:**
1. Require exact length `8,860` bytes and tag `1`.
2. If `seq = 0`, require `prev_hash = 0^64`.
3. Require `ek` to pass the FIPS 203 §7.2 encapsulation-key check ([MESSAGES.md](MESSAGES.md) §4.1).
4. Compute `id = pkh_mldsa(vk)` and require `ML-DSA-87.Verify(vk, id ‖ u64(seq) ‖ prev_hash ‖ pkh_kem(ek), σ, ctx=Label("sig:key:publish"))`.

Signing `id ‖ u64(seq) ‖ prev_hash ‖ pkh_kem(ek)` keeps the signed transcript to 200 bytes, friendly to hardware signing tokens, while chaining each rotation to `TLogLeaf(prev_ev)`.

#### Tag `2`: `Revoke` (`7,220` bytes)

Permanently revokes `id = pkh_mldsa(vk)` with no reason field. Omits `seq` and `prev_hash` so a pre-generated revocation certificate created at identity generation time remains valid at any future log position.

```
Revoke = u8(2) ‖ vk(2592) ‖ σ(4627)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `2` |
| 1 | 2592 | Identity verification key `vk` |
| 2593 | 4627 | Signature `σ` |

**Standalone verification:**
1. Require exact length `7,220` bytes and tag `2`.
2. Compute `id = pkh_mldsa(vk)` and require `ML-DSA-87.Verify(vk, id, σ, ctx=Label("sig:key:revoke"))`.

### 4.2 Deterministic state machine and precedence ladder

A log's reduced state `ID` is a finite partial map from a 64-byte identity `id` to one of two non-absent states, together with its single **winning event** `ev`:
- `Active(seq, ek, ev)` — `ev` is `Publish`
- `Revoked(ev)` — `ev` is `Revoke`

At `tree_size = 0`, `ID = ∅`. Identity states advance along a strictly monotonic two-tier precedence ladder (signing-only identities MAY transition directly from `Absent` to `Revoked`):

```
Absent / Active (seq = 0 → 1 → 2 → …)
        ↓  Revoke (from Absent or Active; terminal)
     Revoked
```

Applying event `ev` at tlog index `i` to state `ID` MUST first verify that `ev` is standalone-valid (§4.1), let `id = event_id(ev)`, and then require the state-transition rule for its tag:

1. **`Publish(vk, seq, prev_hash, ek, σ)`:**
   - If `id ∉ ID`: require `seq = 0` and `prev_hash = 0^64`.
   - Else require `ID[id] = Active(prev_seq, prev_ek, prev_ev)`, `prev_seq < 2^64 − 1`, `seq = prev_seq + 1`, `prev_hash = TLogLeaf(prev_ev)`, and `ek ≠ prev_ek`. *(Only consecutive repetition of `prev_ek` is forbidden; republishing an earlier `ek` is not rejected by log state so witnesses need not retain historical `ek` sets, though honest clients MUST generate fresh `(d, z)` seeds per §2.4.)*
   - Update: `ID[id] ← Active(seq, ek, ev)`.
2. **`Revoke(vk, σ)`:**
   - Require `id ∉ ID` or `ID[id] = Active(...)`. (Reject if already `Revoked`.)
   - Update: `ID[id] ← Revoked(ev)`.

Any event failing standalone verification or its state-transition rule is **invalid** and MUST NOT be admitted to the tlog; verifying witnesses MUST refuse to cosign any tlog containing an invalid event (§6.2).

### 4.3 Out-of-band text encodings

On the wire, all events and keys are raw binary. When exchanged as text (e.g., on the command line, in backups, or for out-of-band delivery):
- An identity `id = pkh_mldsa(vk)` (`64` bytes) is encoded as `128` lowercase ASCII hexadecimal characters (`0–9`, `a–f`). Decoders MUST reject wrong lengths, uppercase letters, whitespace, or non-hex characters.
- A pre-generated or out-of-band `Revoke` certificate (`7,220` bytes, tag `2`) is encoded as unpadded URL-safe Base64 ([RFC4648, §5], alphabet `A–Z`, `a–z`, `0–9`, `-`, `_`, no `=` padding; exact length `9,627` characters). Decoders MUST reject non-canonical trailing bits, padding, or unexpected characters.

## 5. Transparency logs and periodic snapshots

Every log maintains three deterministic `SHA-512` commitments derived solely from the ordered sequence of valid events `ev_0, …, ev_{N−1}` (where `N = tree_size`):
1. The **main event tlog** (`tree_size`, `log_root`), committing to every admitted `Publish` and `Revoke` event.
2. The **revocation-only sub-log** (`revoke_size`, `revoke_root`), committing to every admitted `Revoke` event in exact main-tlog admission order.
3. The **latest periodic compacted snapshot** (`snapshot_tree_size`, `snapshot_root`), committing to the sorted winning events in `ID` and the exact Merkle frontiers at `snapshot_tree_size`.

### 5.1 Append-only event tlog, frontiers, and tiles

The main event tlog uses the compact Merkle tree shape of [RFC9162, §2.1.1] (identical to the detached-signature file tree in [MESSAGES.md](MESSAGES.md) §7.1):

```
TLogEmpty       = SHA-512(Label("hash:tlog:empty"))
TLogLeaf(ev)    = SHA-512(Label("hash:tlog:leaf") ‖ ev)
TLogNode(l, r)  = SHA-512(Label("hash:tlog:node") ‖ l ‖ r)
```

- For `N = 0`, `log_root = TLogEmpty`.
- For a subtree of `m = 1` event `ev_i`, the subtree hash is `TLogLeaf(ev_i)`.
- For a subtree of `m > 1` events, let `k` be the largest power of two strictly less than `m`; split into the first `k` events and the remaining `m − k` events, and combine their subtree hashes with `TLogNode(left, right)`.

**Compact RFC 9162 Merkle frontier (`≤ 4 KB`).** Any compact Merkle tree of size `size` (parameterized by `(Empty, Node)`) is represented incrementally by its **frontier**: the ordered list `F = [h_0, h_1, …, h_{c−1}]` of `c = popcount(size)` subtree roots of the maximal power-of-two subtrees covering `[0, size)`, ordered from largest subtree (`h_0`, left) to smallest (`h_{c−1}`, right):

```
FrontierAppend(F, size, leaf_hash, Node):
  ; Advances frontier F from `size` to `size + 1`
  push leaf_hash onto right end of F
  s = size
  while (s & 1) = 1:
    right = pop right end of F
    left  = pop right end of F
    push Node(left, right) onto right end of F
    s >>= 1
  return (F, size + 1)

FrontierRoot(F, Empty, Node):
  if F is empty:
    return Empty
  acc = F[|F| − 1]
  for j = |F| − 2 down to 0:
    acc = Node(F[j], acc)
  return acc
```

A returning client holding `(F, old_size)` streams raw events `ev_{old_size}, …, ev_{new_size − 1}`, calls `FrontierAppend` on each `TLogLeaf(ev_i)`, and requires `FrontierRoot(F, TLogEmpty, TLogNode) = new_cp.log_root`. This simultaneously proves append-only consistency from `old_size` and complete non-omission of every event in `[old_size, new_size)` using at most `4,096` bytes of frontier state and zero hash-tile fetches.

**Inclusion and consistency proofs.** Inclusion proofs for `index` in `tree_size` (`0 ≤ index < tree_size`) and consistency proofs from `old_size` to `new_size` (`0 < old_size < new_size`) follow [RFC9162, §§2.1.3–2.1.4] (parameterized by `Node`, using `TLogNode` for the main tlog and `RevokeNode` for the revocation sub-log), ordered bottom-up (deepest sibling first):

```
VerifyInclusion(index, tree_size, leaf_hash, proof, expected_root, Node):
  Require 0 ≤ index < tree_size and |proof| ≤ MAX_INCLUSION_PROOF
  fn = index; sn = tree_size − 1; r = leaf_hash
  for p in proof:
    Require sn ≠ 0
    if (fn & 1) = 1 or fn = sn:
      r = Node(p, r)
      while (fn & 1) = 0 and fn ≠ 0:
        fn >>= 1; sn >>= 1
    else:
      r = Node(r, p)
    fn >>= 1; sn >>= 1
  Require sn = 0 and r = expected_root

VerifyConsistency(old_size, new_size, old_root, new_root, proof, Node):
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
      fr = Node(p, fr)
      sr = Node(p, sr)
      while (fn & 1) = 0 and fn ≠ 0:
        fn >>= 1; sn >>= 1
    else:
      sr = Node(sr, p)
    fn >>= 1; sn >>= 1
  Require sn = 0 and fr = old_root and sr = new_root
```

**Static tiles (`TILE_WIDTH = 256`).** Following the tile structure of [TLogTiles] (using plain base-10 integer indices in URL paths per §7.1):
- **Hash tiles:** At level `L` (`0 ≤ L ≤ MAX_TILE_LEVEL`, tree height `8·L`; for `L > MAX_TILE_LEVEL`, no tiles exist for `u64` `tree_size`), tile index `I ≥ 0` stores **only complete power-of-two subtrees** of `2^(8·L)` entries, starting at node offset `256·I`. Let `n_L = ⌊size / 2^(8·L)⌋`. A tile `(L, I)` exists iff `256·I < n_L`; it is **complete** (`width = 256`, `16,384` bytes) whenever `256·I + 256 ≤ n_L`, and otherwise is served as a partial tile of width `w = n_L − 256·I` (`1 ≤ w ≤ 255`, `64·w` bytes) at `.p/{w}` (§7.2).
- **Event data tiles:** Tile index `I ≥ 0` holds the concatenation of raw events `ev_{256·I} ‖ … ‖ ev_{256·I + w − 1}`, where `w = min(256, size − 256·I)` (`1 ≤ w ≤ 256`). Because each event begins with its 1-byte tag (`1` or `2`) and has a fixed byte length per tag (§4.1), events in a data tile require no additional length prefixes.

**Reconstructing consistency proofs from hash tiles** (used when jumping forward to a newer periodic snapshot, verifying witnessed `InclusionReceipt`s, or checking lagging witnesses per §8.2):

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

TileSubtreeHash(size, start, len, fetch_tile, Node):
  if len is a power of two 2^h:
    L = ⌊h / 8⌋; r = h mod 8
    node_idx = start / 2^(8·L)
    I = ⌊node_idx / 256⌋; off = node_idx mod 256
    tile = fetch_tile(L, I, size)
    fold tile[off .. off + 2^r] pairwise bottom-up with Node and return root
  else:
    k = largest power of two strictly less than len
    return Node(
      TileSubtreeHash(size, start, k, fetch_tile, Node),
      TileSubtreeHash(size, start + k, len − k, fetch_tile, Node)
    )
```

Passing `[TileSubtreeHash(new_size, s, l, fetch_tile, Node) for (s, l) in ConsistencyProofCoords(old_size, new_size)]` to `VerifyConsistency` verifies append-only consistency from `old_root` to `new_root`.

### 5.2 Revocation-only sub-log

To let verify-only, decrypt-only, and metered clients stay current on revocations without downloading `Publish` rotations, every log maintains a deterministic **revocation-only sub-log** containing the exact subsequence of admitted `Revoke` events (tag `2`) in main-tlog admission order:

```
RevokeEmpty       = SHA-512(Label("hash:revoke:empty"))
RevokeLeaf(ev)    = SHA-512(Label("hash:revoke:leaf") ‖ ev)
RevokeNode(l, r)  = SHA-512(Label("hash:revoke:node") ‖ l ‖ r)
```

Let `revoke_size` be the count of `Revoke` events among `ev_0, …, ev_{N−1}` (`0 ≤ revoke_size ≤ tree_size`), and `revoke_root` be the RFC 9162 compact Merkle tree root over those `Revoke` events (`RevokeEmpty` when `revoke_size = 0`). The revocation sub-log uses the exact same `TILE_WIDTH = 256` hash-tile and event-tile structure as §5.1, served under `/revoke/tile/...` (§7.2). Because every entry in a revocation event tile is a raw `7,220`-byte `Revoke` event, a full revocation tile is exactly `1,848,320` bytes and a partial tile of width `w` is `7,220·w` bytes.

Verifying witnesses MUST enforce exact 1-to-1 correspondence between `Revoke` events in the main tlog and entries in the revocation sub-log (§6.2). A revocation-only client maintains its own `≤ 4 KB` `revoke_frontier`, streams `/revoke/tile/entries/...`, folds each `RevokeLeaf(ev)` via `FrontierAppend`, and requires `FrontierRoot(revoke_frontier, RevokeEmpty, RevokeNode) = new_cp.revoke_root`.

### 5.3 Periodic witnessed state snapshots

To prevent newly bootstrapping clients (or clients adding a new contact without retaining strangers' keys) from replaying years of superseded `Publish` rotations, logs periodically commit a **compacted state snapshot** at a chosen checkpoint size `S = snapshot_tree_size` (`0 ≤ S ≤ tree_size`):

```
SnapshotEmpty       = SHA-512(Label("hash:snap:empty"))
SnapActiveLeaf(ev)  = SHA-512(Label("hash:snap:active")  ‖ ev)
SnapRevokedLeaf(ev) = SHA-512(Label("hash:snap:revoked") ‖ ev)
SnapNode(l, r)      = SHA-512(Label("hash:snap:node")    ‖ l ‖ r)
```

At `S = 0`, `snapshot_root = SnapshotEmpty` and no snapshot artifacts exist. For `S > 0`, let `ID_S` be the reduced state after folding `ev_0, …, ev_{S−1}` (§4.2), `R = snapshot_revoke_size` be the count of `Revoke` events in `[0, S)`, `log_frontier` be the `popcount(S)`-hash main tlog frontier at `S`, and `revoke_frontier` be the `popcount(R)`-hash revocation sub-log frontier at `R`.

Partition `ID_S` into two strictly sorted lists, each ordered strictly ascending by 64-byte `event_id(ev)` (unsigned lexicographic byte order, forbidding duplicates and disjoint across the two lists):
1. **`active` (`active_count` entries):** Every winning `Publish` event (`8,860` bytes each) for `id ∈ ID_S` with `ID_S[id] = Active(...)`. Let `active_root` be the RFC 9162 compact Merkle tree root over `SnapActiveLeaf(ev_j)` using `SnapNode` (or `SnapshotEmpty` if `active_count = 0`).
2. **`revoked` (`revoked_count` entries, with `revoked_count = R`):** Every `Revoke` event (`7,220` bytes each) for `id ∈ ID_S` with `ID_S[id] = Revoked(...)`. Let `revoked_root` be the RFC 9162 compact Merkle tree root over `SnapRevokedLeaf(ev_j)` using `SnapNode` (or `SnapshotEmpty` if `revoked_count = 0`).

The immutable **snapshot header** (`SnapshotHeader`, served at `GET /snapshot/{S}/header`) and its checkpoint commitment `snapshot_root` are:

```
SnapshotHeader =
    u64(snapshot_tree_size)                  ( 8 B)
  ‖ u64(snapshot_revoke_size)                ( 8 B)
  ‖ u64(active_count)                        ( 8 B)
  ‖ u64(revoked_count)                       ( 8 B)
  ‖ active_root                              (64 B)
  ‖ revoked_root                             (64 B)
  ‖ log_frontier                             (64·popcount(snapshot_tree_size) B)
  ‖ revoke_frontier                          (64·popcount(snapshot_revoke_size) B)

snapshot_root = SHA-512(Label("hash:snap:header") ‖ SnapshotHeader)
```

**Snapshot chunks.** Each section is split into immutable chunks of `SNAPSHOT_CHUNK_ENTRIES = 256` concatenated raw events (`chunk_idx = 0, 1, …, ⌈count / 256⌉ − 1`; final chunk holds `1..=256` events, with no chunks when `count = 0`):
- Active chunks: `GET /snapshot/{S}/active/{chunk_idx}` (`8,860 · w` bytes, each event tag `1`).
- Revoked chunks: `GET /snapshot/{S}/revoked/{chunk_idx}` (`7,220 · w` bytes, each event tag `2`).

**Client snapshot verification:**
1. Require `S = cp.snapshot_tree_size > 0`. Fetch `/snapshot/{S}/header`, require length `≥ 160` bytes, parse `S_hdr = header.snapshot_tree_size`, `R = header.snapshot_revoke_size`, `active_count`, `revoked_count`, `active_root`, and `revoked_root`, and then verify exact byte length `160 + 64·(popcount(S_hdr) + popcount(R))`. Require `S_hdr = S`, `R ≤ S`, `R ≤ cp.revoke_size`, `(cp.revoke_size − R) ≤ (cp.tree_size − S)`, `revoked_count = R`, `active_count + revoked_count ≤ S`, `(active_count = 0 ⇒ active_root = SnapshotEmpty)`, `(revoked_count = 0 ⇒ revoked_root = SnapshotEmpty)`, and `SHA-512(Label("hash:snap:header") ‖ SnapshotHeader) = cp.snapshot_root`.
2. **Revocation-only bootstrap:** Stream all `⌈revoked_count / 256⌉` chunks from `/snapshot/{S}/revoked/{chunk_idx}` in order, requiring exact chunk byte lengths, tag `2`, strictly ascending `event_id(ev)`, and `revoked_root` match (via an `O(1)`-memory RFC 9162 frontier). Standalone-verify (§4.1) every matched tracked `id`'s `Revoke` event. Initialize local `revoke_frontier ← header.revoke_frontier` at `R`, tail `/revoke/tile/entries/...` across `[R, cp.revoke_size)`, and require `FrontierRoot(revoke_frontier, RevokeEmpty, RevokeNode) = cp.revoke_root`.
3. **Full bootstrap:** Perform step 2's `/snapshot/{S}/revoked/*` verification **and** stream all `⌈active_count / 256⌉` chunks from `/snapshot/{S}/active/{chunk_idx}` in order, requiring exact chunk byte lengths, tag `1`, strictly ascending `event_id(ev)`, and `active_root` match. Standalone-verify (§4.1) every matched tracked `id`'s `Publish` event (and require no tracked `id` appears in both `active` and `revoked`). Initialize staged `log_frontier ← header.log_frontier` at `S` and `revoke_frontier ← header.revoke_frontier` at `R`, then tail `/tile/entries/...` across `[S, cp.tree_size)` (appending `TLogLeaf(ev_i)` to `log_frontier` for every event, and appending `RevokeLeaf(ev_i)` to `revoke_frontier` while counting revocations for every `Revoke` event) and require `FrontierRoot(log_frontier, TLogEmpty, TLogNode) = cp.log_root`, total revocation count `= cp.revoke_size`, and `FrontierRoot(revoke_frontier, RevokeEmpty, RevokeNode) = cp.revoke_root`.
4. *(Returning client with prior `old_cp`)*: If jumping forward to a newer snapshot `S > old_cp.tree_size` with `old_cp.tree_size > 0`, verify an RFC 9162 consistency proof from `(old_cp.tree_size, old_cp.log_root)` to `(S, FrontierRoot(header.log_frontier, TLogEmpty, TLogNode))` (or directly to `(cp.tree_size, cp.log_root)`) before accepting the jump. Conversely, if re-bootstrapping from an older snapshot `S ≤ old_cp.tree_size` (for example, to resolve a newly added contact without retaining strangers' keys), require `FrontierRoot(log_frontier, TLogEmpty, TLogNode) = old_cp.log_root` when tailing reaches `old_cp.tree_size` (and `FrontierRoot(revoke_frontier, RevokeEmpty, RevokeNode) = old_cp.revoke_root` when revocation-only tailing passes `old_cp.revoke_size`). In all cases, enforce local monotonicity (§8.2) on all tracked `id`s.

## 6. Checkpoints and verifying witnesses

### 6.1 Checkpoint wire format and verification

A log is identified cryptographically by its pinned 2,592-byte `ML-DSA-87` verification key `log_vk` (hashed as `pkh_mldsa(log_vk)`). Both clients and verifying witnesses configure each log locally as `(log_url, log_vk)` out of band (alongside local witness keys, §8.1); there is no in-band key discovery endpoint.

```
checkpoint_body (280 B) =
    pkh_mldsa(log_vk)       (64)
  ‖ u64(tree_size)          ( 8)
  ‖ log_root                (64)
  ‖ u64(revoke_size)        ( 8)
  ‖ revoke_root             (64)
  ‖ u64(snapshot_tree_size) ( 8)
  ‖ snapshot_root           (64)

WitnessedCheckpoint =
    checkpoint_body                                              (280 B)
  ‖ log_sig                                                      (4627 B)
  ‖ u16(n_witnesses)                                             (2 B)
  ‖ n_witnesses × (pkh_mldsa(witness_vk)(64) ‖ witness_sig(4627))
```

- `log_sig` is `ML-DSA-87.Sign(log_sk, checkpoint_body, ctx=Label("sig:log:checkpoint"))`. Logs MUST use `Label("sig:log:checkpoint")` exclusively for cosignable checkpoints (provisional submission receipts use the separate `Label("sig:log:provisional")` context, §7.3).
- Each `witness_sig` is `ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))`. Witness entries MAY appear in any order provided their `pkh_mldsa(witness_vk)` values are pairwise distinct.
- Before including any witness cosignature in a `WitnessedCheckpoint` (e.g., returned from `POST /cosign`, §7.4), the log server MUST verify `ML-DSA-87.Verify(witness_vk, checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))` against that witness's configured `witness_vk` and discard invalid responses (preventing a single faulty or compromised witness from poisoning checkpoints for clients enforcing step 5 below).
- Binding `pkh_mldsa(log_vk)` inside `checkpoint_body` prevents cross-log replay of witness cosignatures while allowing a log operator to change its HTTPS host or CDN URL without invalidating checkpoints.
- At `tree_size = 0`, the unique valid genesis `checkpoint_body` has `revoke_size = 0`, `snapshot_tree_size = 0`, `log_root = TLogEmpty`, `revoke_root = RevokeEmpty`, and `snapshot_root = SnapshotEmpty`.
- A log MUST advance `snapshot_tree_size` only when `tree_size` advances (never publishing two distinct `checkpoint_body` values at the same `tree_size`), preserving unambiguous equal-`tree_size` equivocation detection.

**Client checkpoint verification.** Given a local witness policy (a set of trusted `(witness_vk, pkh_mldsa(witness_vk))` and a required quorum `Q ≥ 1`, or boolean quorum policy), the client's locally configured `log_vk`, and an optional previously verified checkpoint `old_cp`:

*(Quorum sizing for split-view resistance: per-client upfront safety requires `k > f` for a `k`-of-`n` policy against `f` compromised witnesses, whereas cross-client split-view resistance requires quorum intersection strictly larger than `f`—that is, `k_A + k_B − n > f`, or **`2k − n > f`** for a symmetric `k`-of-`n` policy. Deployments tolerating `f = 1` compromised witness against split views MUST use at least `3`-of-`4` or `2`-of-`2` [in general `2f + 1`-of-`3f + 1`]; a simple majority such as `2`-of-`3` tolerates **`f = 0`** compromised witnesses against split views because one compromised witness can cosign conflicting forks with two disjoint honest witnesses.)*
1. Parse `WitnessedCheckpoint` with no trailing bytes and require `n_witnesses ≤ MAX_WITNESSES`.
2. Require `checkpoint_body[0..64] = pkh_mldsa(log_vk)`.
3. Enforce structural bounds:
   - Require `new.revoke_size ≤ new.tree_size` and `new.snapshot_tree_size ≤ new.tree_size`.
   - If `new.tree_size = 0`, require `new.log_root = TLogEmpty`.
   - If `new.revoke_size = 0`, require `new.revoke_root = RevokeEmpty`.
   - If `new.snapshot_tree_size = 0`, require `new.snapshot_root = SnapshotEmpty`.
4. Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))`.
5. Require all `pkh_mldsa(witness_vk)` entries in the checkpoint to be pairwise distinct. Ignore entries not in the client's trusted witness set; for every entry matching a trusted witness, require `ML-DSA-87.Verify(witness_vk, checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))` (an invalid signature on *any* trusted witness MUST fail checkpoint verification, even if other trusted witnesses satisfy quorum). Require the set of verified trusted witnesses to satisfy the client's quorum policy.
6. If `old_cp` exists:
   - Require `new.tree_size ≥ old_cp.tree_size`, `new.revoke_size ≥ old_cp.revoke_size`, `(new.revoke_size − old_cp.revoke_size) ≤ (new.tree_size − old_cp.tree_size)`, and `new.snapshot_tree_size ≥ old_cp.snapshot_tree_size`.
   - If `new.snapshot_tree_size = old_cp.snapshot_tree_size`, require `new.snapshot_root = old_cp.snapshot_root`.
   - If `new.tree_size = old_cp.tree_size`, require `new.checkpoint_body = old_cp.checkpoint_body` (a mismatch is cryptographic evidence of split-view / equivocation).
   - If `new.tree_size > old_cp.tree_size`, verify append-only consistency from `old_cp`:
     - In incremental streaming mode (§8.2), folding streamed events onto the client's local `log_frontier` (or `revoke_frontier` in revocation-only mode) and matching `new.log_root` (resp. `new.revoke_root`) directly proves consistency without hash tiles.
     - When jumping across unstreamed ranges (e.g., jumping to a newer periodic snapshot or verifying a witnessed `InclusionReceipt` / lagging witness), verify an RFC 9162 consistency proof via §5.1 hash tiles whenever `old_cp.tree_size > 0` (and for revocation-only mode whenever `0 < old_cp.revoke_size < new.revoke_size`).

### 6.2 Verifying witness procedure

Each verifying witness maintains persistent state per configured log (`log_url`, `log_vk`, `last_checkpoint_body`, optional cached `last_log_sig` and `last_witness_sig`, a durable ring buffer `last_checkpoints` of up to `MAX_WITNESS_WINDOW = 8` most recent cosigned `(checkpoint_body, log_sig, witness_sig)` entries ordered strictly descending by `tree_size`, `log_frontier`, `revoke_frontier`, and reduced state `ID`), indexed by `pkh_mldsa(log_vk)`. Witnesses MUST NOT configure two distinct logs with the same `log_vk`. Retaining the `old_size mod 256` leaf hashes of the current partial event tile (or checking against `log_frontier` subtrees of width `< 256`) verifies skipped tile prefix bytes during catch-up below.

**Per-log serialization and atomic commit:** Witnesses MUST serialize catch-up and state commits per configured log (including across concurrent synchronous `POST /cosign` requests and any `202 Accepted` asynchronous background catch-up workers) so that at most one state-advancing catch-up operates on a given log at a time, AND MUST enforce an atomic compare-and-swap (CAS) precondition inside the durable commit transaction verifying that the persisted `last_checkpoint_body` still equals `old_cp` (aborting without signing if it changed). Without both per-log serialization and a durable CAS check, concurrent `POST /cosign` requests could trick an honest witness into cosigning two conflicting forks.

Upon receiving `checkpoint_body ‖ log_sig` (`4,907` bytes) at `POST /cosign` (§7.4):
1. Require exact length `4,907` bytes (otherwise reject with HTTP `400`). Look up the configured log matching `checkpoint_body[0..64] = pkh_mldsa(log_vk)` (if not configured, reject with HTTP `404`). Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))` (otherwise reject with HTTP `400`). Because `POST /cosign` verifies `Label("sig:log:checkpoint")` exclusively, provisional submission receipts signed under `Label("sig:log:provisional")` (§7.3) are rejected with `400` and cannot advance a witness ahead of a log's cosignable checkpoints.
2. Under the per-log lock (or durable snapshot), read `old_cp = last_checkpoint_body` and `old_size = old_cp.tree_size` (initially `0` with genesis roots).
   - If `new.tree_size < old_size`: reject with HTTP `409` (rollback).
   - If `new.tree_size = old_size`: require `new.checkpoint_body = old_cp` (reject mismatch with HTTP `409` and alert on equivocation). If `last_witness_sig` is already persisted for `old_cp`, return that cached `last_witness_sig` verbatim **without** re-invoking `ML-DSA-87.Sign` (preventing repeated public replays of `GET /checkpoint` from turning `POST /cosign` into an unbounded signing-timing oracle). Otherwise (e.g., first cosign of the genesis checkpoint at `tree_size = 0`, or recovery after a crash between commit and signing), compute `witness_sig = ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))`, atomically persist `last_log_sig ← log_sig`, `last_witness_sig ← witness_sig`, and prepend `(checkpoint_body, log_sig, witness_sig)` to `last_checkpoints` (truncating to `MAX_WITNESS_WINDOW`) under the CAS check `last_checkpoint_body = old_cp`, and return `witness_sig`.
3. If `new.tree_size > old_size`:
   - Enforce structural and snapshot progression preconditions before fetching tiles: require `old_cp.revoke_size ≤ new.revoke_size ≤ new.tree_size`, `(new.revoke_size − old_cp.revoke_size) ≤ (new.tree_size − old_size)`, and either `(new.snapshot_tree_size = old_cp.snapshot_tree_size ∧ new.snapshot_root = old_cp.snapshot_root)` or `old_size < new.snapshot_tree_size ≤ new.tree_size` (otherwise reject with HTTP `409`).
   - If a catch-up for this log is already in progress, or if the catch-up delta `new.tree_size − old_size` exceeds the witness's synchronous request budget, the witness MAY return HTTP `202 Accepted` (optionally with `Retry-After`) and fold `[old_size, new.tree_size)` asynchronously in the background under the per-log catch-up serialization so a subsequent `POST /cosign` completes promptly.
   - Fetch event data tiles (`GET /tile/entries/{index}[.p/{w}]`, §7.2) from `log_url` covering indices `[old_size, new.tree_size)` across tile indices `I = ⌊old_size / 256⌋ ..= ⌊(new.tree_size − 1) / 256⌋`. For each tile `I`, fetch the full tile `/tile/entries/{I}` if `256·I + 256 ≤ new.tree_size`, else the partial tile `/tile/entries/{I}.p/{new.tree_size − 256·I}`. Require each fetched tile to parse cleanly into the exact expected count of self-delimiting events (`Publish` or `Revoke`) with no trailing bytes (otherwise discard staged state and reject with HTTP `502`). If `old_size mod 256 ≠ 0`, verify that the `TLogLeaf` hashes of the first `old_size mod 256` events in starting tile `I_start = ⌊old_size / 256⌋` match the witness's previously folded partial tile / `log_frontier` (reject mismatch with HTTP `409`) before folding from `ev_{old_size}` onward.
   - Working on a staged copy of state, sequentially validate **every** event `ev_i` (`old_size ≤ i < new.tree_size`) against §4.1 and §4.2, appending `TLogLeaf(ev_i)` to `log_frontier`, appending `RevokeLeaf(ev_i)` to `revoke_frontier` (and incrementing `revoke_size`) whenever `ev_i` is `Revoke`, and updating `ID`. If *any* event is invalid, discard staged state and reject with HTTP `409`.
   - If `new.snapshot_tree_size > old_cp.snapshot_tree_size`, when `i + 1 = new.snapshot_tree_size`, compute `SnapshotHeader` and `snapshot_root` deterministically from the staged `ID`, `log_frontier`, and `revoke_frontier` (§5.3) and require `snapshot_root` to match `checkpoint_body.snapshot_root` byte-for-byte (otherwise discard staged state and reject with HTTP `409`).
   - After folding through `new.tree_size − 1`, require staged `(FrontierRoot(log_frontier), revoke_size, FrontierRoot(revoke_frontier))` to match `checkpoint_body` byte-for-byte; otherwise discard staged state and reject with HTTP `409`.
   - Atomically commit the staged state, `last_checkpoint_body ← checkpoint_body`, `last_log_sig ← log_sig`, and clear any stale `last_witness_sig` to durable storage **before** signing, conditioned on the CAS precondition that durable `last_checkpoint_body` still equals `old_cp` (preventing split-view signing across both concurrent requests and crashes/restarts).
   - Compute `witness_sig = ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))` (`4,627` bytes), persist `last_witness_sig ← witness_sig` and prepend `(checkpoint_body, log_sig, witness_sig)` to `last_checkpoints` (truncating to `MAX_WITNESS_WINDOW`), and return `witness_sig`.

## 7. Network protocol

### 7.1 Transport and encoding conventions

- All endpoints use **HTTPS** (TLS 1.3 [RFC8446] SHOULD be required; servers MUST present valid certificates for `<host>`).
- Configured log base URLs (`log_url`) and witness base URLs MUST use the `https://` scheme with no trailing `/`, query string, or fragment; endpoint paths in §§7.2–7.4 are appended directly to the base URL.
- All binary request and response bodies use `Content-Type: application/octet-stream`.
- All path integers (`tree_size`, `level`, `index`, `chunk_idx` as `u64`; `width` as `1..=255`) MUST match `"0"` or `[1-9][0-9]*` with no leading `+`, whitespace, leading zeros, or overflow; all hex path values MUST be lowercase ASCII hex (`0–9`, `a–f`). Invalid path syntax MUST be rejected with HTTP `400`. For hash tiles, `level > MAX_TILE_LEVEL` (`7`) MUST be rejected with HTTP `404` without shift overflow.
- Servers MUST reject unexpected trailing bytes in request bodies with HTTP `400`.
- HTTP `4xx` and `5xx` error response bodies are non-normative diagnostics (MAY be empty or plain text), except that HTTP `429` from `POST /submit/event` with `Content-Type: application/octet-stream` and exact length `76` bytes MAY carry a normative `SubmitParams` body (§7.3); otherwise clients MUST base protocol decisions solely on HTTP status codes (and standard `Retry-After` headers).
- Additional operator-configured abuse controls (such as authentication or Privacy Pass tokens alongside or in place of PoW) SHOULD use standard HTTP status codes (`401`, `403`, `429`).

### 7.2 Log read endpoints (`GET`)

| Method & Path | Response (`200 OK`) | Caching |
|---|---|---|
| `GET /checkpoint` | `WitnessedCheckpoint` (§6.1) | Short positive shared TTL |
| `GET /submit/params` | `SubmitParams` (`76` B, §7.3) | Short positive shared TTL |
| `GET /tile/{level}/{index}` | Full main hash tile (`16,384` B, 256 hashes, §5.1) | `immutable` |
| `GET /tile/{level}/{index}.p/{width}` | Partial main hash tile (`64·width` B, `1 ≤ width ≤ 255`) | `immutable` |
| `GET /tile/entries/{index}` | Full main event tile (256 concatenated events, §5.1) | `immutable` |
| `GET /tile/entries/{index}.p/{width}` | Partial main event tile (`1 ≤ width ≤ 255` events) | `immutable` |
| `GET /revoke/tile/{level}/{index}` | Full revocation hash tile (`16,384` B, §5.2) | `immutable` |
| `GET /revoke/tile/{level}/{index}.p/{width}` | Partial revocation hash tile (`64·width` B) | `immutable` |
| `GET /revoke/tile/entries/{index}` | Full revocation event tile (`1,848,320` B, 256 `Revoke`s) | `immutable` |
| `GET /revoke/tile/entries/{index}.p/{width}` | Partial revocation event tile (`7,220·width` B) | `immutable` |
| `GET /snapshot/{tree_size}/header` | `SnapshotHeader` (§5.3) | `immutable` |
| `GET /snapshot/{tree_size}/active/{chunk_idx}` | Up to `256` sorted `Publish` events (`8,860·w` B) | `immutable` |
| `GET /snapshot/{tree_size}/revoked/{chunk_idx}` | Up to `256` sorted `Revoke` events (`7,220·w` B) | `immutable` |

**Checkpoint endpoint details (`GET /checkpoint`):**
- Logs SHOULD publish `GET /checkpoint` on a discrete cadence with a short positive shared-cache TTL so clients align on shared `tree_size` epochs and witnesses cosign the same `checkpoint_body` snapshots.

**Tile endpoint details (`GET /tile/...` and `GET /revoke/tile/...`):**
- Let `cur_size` be the log's current `tree_size` (for `/tile/...`) or `revoke_size` (for `/revoke/tile/...`). For hash tiles at `level = L` (`0 ≤ L ≤ MAX_TILE_LEVEL`), let `n_L = ⌊cur_size / 2^(8·L)⌋` and `avail = min(256, max(0, n_L − 256·index))`. For event tiles, let `avail = min(256, max(0, cur_size − 256·index))`.
- Full tile paths (`/tile/{level}/{index}`, `/tile/entries/{index}`, and `/revoke/tile/...` equivalents) MUST return `200 OK` iff `avail = 256`, and `404` whenever `avail < 256` (servers MUST NOT return a short body for a full tile path).
- Partial tile paths (`.p/{width}`, with `1 ≤ width ≤ 255`) MUST return `200 OK` containing the first `width` hashes or events whenever `avail ≥ width`—including after the tile has grown wider than `width` or become full—and `404` whenever `avail < width`. Serving the prefix slice of any grown tile keeps every partial tile path genuinely immutable for CDN caching, consistency proofs (§5.1), and witness catch-up (§6.2).

**Snapshot endpoint details (`GET /snapshot/{tree_size}/...`):**
- Logs MUST retain at least the snapshot committed by the latest published `WitnessedCheckpoint` (and SHOULD retain the previous snapshot during a grace window after advancing `snapshot_tree_size` so in-flight bootstraps complete without `404` retries). Unknown or evicted snapshot sizes or out-of-range `chunk_idx` MUST return `404`.

### 7.3 Log submission endpoint and anchored PoW (`POST /submit/event`)

Because every admitted event is downloaded by full-sync clients (§2.5), submissions to `POST /submit/event` carry a lightweight `16`-byte anchored SHA-512 proof-of-work envelope verified before signature checks and discarded before entering the tlog.

**Submission parameters (`GET /submit/params`):**
Returns `76` bytes:

```
SubmitParams =
    u64(anchor_tree_size)     ( 8 B)
  ‖ anchor_log_root           (64 B)
  ‖ u8(bits_register)         ( 1 B)  ; required PoW bits for Publish at seq = 0 (0..=64)
  ‖ u8(bits_rotate)           ( 1 B)  ; baseline PoW bits for Publish at seq ≥ 1 (0..=64)
  ‖ u8(bits_revoke_active)    ( 1 B)  ; PoW bits for Revoke on Active id (0..=64)
  ‖ u8(bits_revoke_absent)    ( 1 B)  ; PoW bits for Revoke on Absent id (0..=64)
```

- Logs MUST keep all advertised difficulty values in `0..=MAX_POW_BITS` (`0..=64`). Private or authenticated deployments MAY advertise `0` across all lanes.
- Clients SHOULD verify that `(anchor_tree_size, anchor_log_root)` matches a recent witnessed checkpoint (or use their own recently verified checkpoint if accepted by the log's recency window) and MUST reject difficulty values `> MAX_POW_BITS`.

**Anchored PoW digest:**
```
pow_digest = SHA-512(
    Label("pow:submit")       ; 26 B
  ‖ pkh_mldsa(log_vk)         ; 64 B
  ‖ u64(anchor_tree_size)     ;  8 B
  ‖ anchor_log_root           ; 64 B
  ‖ TLogLeaf(ev)              ; 64 B
  ‖ u64(nonce)                ;  8 B
)
```

The first `226` bytes are constant across nonce trials, so provers can precompute the first `128`-byte SHA-512 compression block once and hash a single `128`-byte padded block per trial. A proof satisfies difficulty `d` iff `leading_zero_bits(pow_digest) ≥ d`.

**Submission request (`POST /submit/event`):**
- **Request body:** `SubmitRequest = u64(anchor_tree_size) ‖ u64(nonce) ‖ ev` (`8,876` bytes for `Publish`, `7,236` bytes for `Revoke`).
- **Server verification order (DoS-resistant):**
  1. Require exact length matching `16 + |ev|` for tag `1` (`8,876` B) or tag `2` (`7,236` B) with no trailing bytes (otherwise `400`).
  2. Compute `id = event_id(ev)` and inspect current `ID[id]` to determine the required PoW difficulty `d`:
     - If `ev` is `Publish` with `seq = 0`: if `id ∈ ID`, reject `409`; else `d = bits_register`.
     - If `ev` is `Publish` with `seq ≥ 1`: if `ID[id]` is not `Active(prev_seq, …)` or `seq ≠ prev_seq + 1`, reject `409`; else `d = bits_rotate` (plus any per-identity rapid-rotation escalation below).
     - If `ev` is `Revoke`: if `ID[id] = Revoked(_)`, reject `409`; if `ID[id] = Active(_)`, `d = bits_revoke_active`; else (`id ∉ ID`), `d = bits_revoke_absent`.
  3. If `d > 0`:
     - Look up `anchor_tree_size` in the server's sliding recency window of published checkpoints (logs SHOULD retain a window of recent checkpoints—e.g., 10–30 minutes—so slow clients are not invalidated mid-hash) to obtain `anchor_log_root`. If `anchor_tree_size` is unknown or expired, reject with HTTP `429`.
     - Compute `TLogLeaf(ev)` and `pow_digest` above **before** verifying `ML-DSA-87` signatures or FIPS 203 `ek` encoding; require `leading_zero_bits(pow_digest) ≥ d` (otherwise reject with HTTP `429`).
     *(When `d = 0`, servers MAY skip the anchor recency check and accept any `anchor_tree_size`, such as `0`. On HTTP `429` caused by an expired anchor or insufficient PoW—including per-identity rotation escalation—servers SHOULD return `Content-Type: application/octet-stream` with a fresh `76`-byte `SubmitParams` body whose lane difficulty reflects the effective required bits `d` for that submission so the client can retry immediately without looping on global baseline parameters; on cooldown or IP rate limiting, servers MAY include `Retry-After`.)*
  4. Run full standalone cryptographic verification (§4.1; otherwise `400`).
  5. Atomically re-verify §4.2 under the log's append lock (reject stale `seq`, unchanged `ek`, invalid transitions, or duplicate revocations with `409`), append `ev` to the main tlog (and to the revocation sub-log if `ev` is `Revoke`), update `ID`, and return `200 OK` with an **`InclusionReceipt`**:

```
InclusionReceipt =
    u8(receipt_type)                                ( 1 B)  ; 0 = provisional, 1 = witnessed
  ‖ u64(event_index)                                ( 8 B)
  ‖ u8(proof_len)                                   ( 1 B)
  ‖ proof_len × sibling_hash(64)                    (64·proof_len B)  ; RFC 9162 inclusion proof in log_root
  ‖ receipt_checkpoint
```

- When `receipt_type = 0` (**provisional**): `receipt_checkpoint = checkpoint_body(280) ‖ provisional_sig(4627)` (`4,907` bytes), where `provisional_sig = ML-DSA-87.Sign(log_sk, checkpoint_body, ctx=Label("sig:log:provisional"))`. Using a distinct signature context prevents unprivileged submitters from forwarding provisional receipts to `POST /cosign` (§6.2).
- When `receipt_type = 1` (**witnessed**): `receipt_checkpoint = WitnessedCheckpoint` (`4,909 + 4,691·w` bytes, §6.1), where `log_sig` uses `Label("sig:log:checkpoint")`.

**Operational admission-policy guidance (public logs):**
- **Hard per-epoch admission cap + priority queue:** Public logs SHOULD enforce a hard cap on admitted `Publish` events per epoch (bounding worst-case tailing client bandwidth even under a GPU flood), admitting queued submissions in highest-`leading_zero_bits` priority order and raising `bits_register` / `bits_rotate` automatically under load.
- **Decoupled `Revoke` lane:** Public logs SHOULD keep `bits_revoke_active` low and decoupled from `Publish` load (e.g., `14–16` bits: instant for an emergency revocation while still blocking unauthenticated signature-verification CPU spam), with a dedicated admission allowance so `Publish` floods cannot starve active-identity revocations.
- **Per-identity `Publish` rotation escalation:** Logs SHOULD allow an identity's routine rotation (or an immediate emergency rotation after a suspected `dk` leak) at baseline `bits_rotate`, while escalating required bits or rate-limiting repeated rotations of the same `id` within a short window.

**Client receipt verification:**
1. Parse `InclusionReceipt` with no trailing bytes, require `receipt_type ∈ {0, 1}`, and require `proof_len ≤ MAX_INCLUSION_PROOF`.
2. Verify `checkpoint_body` per §6.1 steps 2–3, and verify its signature(s):
   - If `receipt_type = 0`: require `ML-DSA-87.Verify(log_vk, checkpoint_body, provisional_sig, ctx=Label("sig:log:provisional"))`.
   - If `receipt_type = 1`: verify `WitnessedCheckpoint` per §6.1 steps 1, 4 (`Label("sig:log:checkpoint")`), and 5's pairwise-distinctness and trusted-witness verification (any invalid signature on a trusted witness MUST fail verification, even if quorum is not met).
3. If the client holds a previously verified `old_cp`, require `checkpoint` to satisfy §6.1 step 6's size/snapshot monotonicity and equal-`tree_size` checks.
4. Verify `VerifyInclusion(event_index, checkpoint.tree_size, TLogLeaf(ev), proof, checkpoint.log_root, TLogNode)` (§5.1).
5. If `receipt_type = 1` and the verified trusted witnesses satisfy the client's quorum policy:
   - If `old_cp` exists and `0 < old_cp.tree_size < checkpoint.tree_size`, fetch the required hash tiles (§7.2) and verify an RFC 9162 consistency proof from `(old_cp.tree_size, old_cp.log_root)` to `(checkpoint.tree_size, checkpoint.log_root)`. If consistency verification fails, the client MUST **hard-fail** receipt verification and alert the local user to log fork / equivocation (never downgrade a failed consistency proof to a provisional receipt).
   - Otherwise, the submission is **witness-confirmed**.
6. Otherwise (`receipt_type = 0`, or `receipt_type = 1` below quorum): the receipt is a **provisional log-signed receipt** (if the client also checks consistency against `old_cp` and it fails, it MUST hard-fail and alert on equivocation). The client MUST NOT persist `checkpoint` as its verified `WitnessedCheckpoint`, and SHOULD confirm witness inclusion on its next freshening (§8.2).

### 7.4 Witness endpoints (`GET` and `POST`)

- **`POST /cosign`** (hosted by each verifying witness):
  - **Request:** `checkpoint_body (280) ‖ log_sig (4627)` (`4,907` bytes).
  - **Behavior:** Execute §6.2.
  - **Response:** `200 OK` with raw `4,627`-byte `witness_sig`, `202 Accepted` (optionally with `Retry-After`) while catching up asynchronously on a large tile delta, `400` on malformed request or invalid `log_sig`, `404` if the log is not configured on this witness, `409` on rollback, equivocation, invalid tlog event, or root/snapshot mismatch, `502`/`503` if log tiles cannot be fetched or fail parsing.
  - **Log verification:** Before attaching any returned `witness_sig` to a `WitnessedCheckpoint`, the log server MUST verify it against that witness's configured `witness_vk` (§6.1).

- **`GET /checkpoint/{log_id}`** (hosted by each verifying witness):
  - **Path parameter:** `log_id` is the 128-character lowercase ASCII hex encoding of `pkh_mldsa(log_vk)` (§§4.3, 7.1). Invalid syntax MUST be rejected with HTTP `400`.
  - **Behavior:** Read-only lookup of the witness's most recently cosigned entry `last_checkpoints[0]` (`checkpoint_body ‖ log_sig ‖ witness_sig`) for `log_id`. MUST NOT invoke `ML-DSA-87.Sign` or trigger catch-up.
  - **Response:** `200 OK` with `checkpoint_body (280) ‖ log_sig (4627) ‖ witness_sig (4627)` (`9,534` bytes, short positive shared-cache TTL), or `404` if `log_id` is not configured on this witness or `last_checkpoints` is empty.

- **`GET /checkpoints/{log_id}`** (hosted by each verifying witness):
  - **Path parameter:** Same 128-character lowercase hex `log_id` (`400` on invalid syntax).
  - **Behavior:** Read-only lookup of the witness's durable sliding window `last_checkpoints` of up to `MAX_WITNESS_WINDOW = 8` most recent cosigned checkpoints, ordered strictly descending by `tree_size` (index `0` equals `GET /checkpoint/{log_id}`). MUST NOT invoke `ML-DSA-87.Sign` or trigger catch-up.
  - **Response:** `200 OK` with `u8(count) ‖ count × (checkpoint_body(280) ‖ log_sig(4627) ‖ witness_sig(4627))` (`1 + 9,534·count` bytes, `1 ≤ count ≤ MAX_WITNESS_WINDOW`, short positive shared-cache TTL), or `404` if `log_id` is not configured or empty.

**Client verification of witness checkpoint responses:** For every `9,534`-byte entry from `GET /checkpoint/{log_id}` or `GET /checkpoints/{log_id}` (requiring `1 ≤ count ≤ MAX_WITNESS_WINDOW`, exact byte length, and strictly descending `tree_size` for `/checkpoints`): require `checkpoint_body[0..64] = pkh_mldsa(log_vk)`, §6.1 step 3 bounds, `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))`, and `ML-DSA-87.Verify(witness_vk, checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))`. Exposing `GET /checkpoints/{log_id}` lets clients assemble a `WitnessedCheckpoint` directly from witnesses even under benign asynchronous cosigning skew or deliberate per-witness `tree_size` staggering (§8.2).

## 8. Local state and Messages integration

This section specifies the abstract client state model and normative procedures connecting key distribution to [MESSAGES.md](MESSAGES.md). Concrete on-disk encodings, key wrapping, and database schemas are left to implementations.

### 8.1 Abstract local state

A client operates against a single locally configured log and maintains five logical components:

1. **Own key material:**
   - One or more local identities `(id_self, vk_self, sk_self)` (e.g., hardware-backed `ML-DSA-87`, where `id_self = pkh_mldsa(vk_self)`), each optionally paired with:
     - A pre-generated `Revoke` certificate (`7,220` bytes, stored safely offline in case the signing device is lost or compromised).
     - The last known published `seq` and `TLogLeaf(prev_ev)` (recoverable by syncing `id_self` from the log).
     - A local set of `ML-KEM-1024` decapsulation key seeds `(d, z)` (yielding `(ek, dk)` pairs; storing seeds per [FIPS203] §3.3 is recommended): the currently active key plus retained stale keys kept for decrypting messages from senders with stale log prefixes. **Rotation and retention guidance:** participants SHOULD publish roughly **one fresh `ML-KEM-1024` key per quarter (`4×/yr`)** (plus immediate rotation on suspected `dk` compromise), rather than rotating frequently, and retain only a small bounded number of stale `dk`s matching their expected offline delivery window (e.g., 1–2 prior quarters). Keeping rotation coarse and retained `dk` count `K` small bounds both full-stream sync bandwidth and the `MAX_RECIPIENTS · K` (`4,096 · K`) worst-case recipient-search cost when rejecting non-matching encrypted messages ([MESSAGES.md](MESSAGES.md) §§2.5, 6.2). Implementations SHOULD allow users to configure a retention/deletion policy (for bounded forward secrecy) and MUST zeroize/securely delete pruned or compromised keys.
2. **Log and trusted witness configuration:**
   - The deployment's single configured log `(log_url, log_vk)` (where `log_vk` is the pinned 2,592-byte `ML-DSA-87` verification key, configured locally and never silently replaced).
   - A local set of trusted verifying witnesses `(witness_vk, optional witness_url)` and a quorum rule (e.g., `k`-of-`n`, sized with `2k − n > f` to resist split views against `f` compromised witnesses per §6.1). This policy MUST be configured locally and MUST NOT be taken dynamically from a log server. Configuring `witness_url`s enables witness cross-checking and checkpoint assembly to defeat selective freezing and lagging-witness forks (§§7.4, 8.2).
   - A configurable **daily background sync byte budget** (prioritizing the tiny revocation-only sub-log when constrained) to prevent a flooded or malicious log from exhausting metered connections.
3. **Log sync state:**
   - Highest verified `WitnessedCheckpoint` (`cp`).
   - Separate optional sync cursors and log-verified state maps so dual-mode clients can run lightweight revocation-only sync between full syncs without colliding with unstreamed `Publish` events:
     - **Full-sync cursor & state** (optional): `(full_cp, log_frontier, ID_full)` tracking full-stream sync up to `full_cp.tree_size` (`≤ 4 KB` frontier), where `ID_full[id] ∈ {Active(seq, ek, ev), Revoked(ev), Absent}` holds tracked `id` states as of `full_cp` (plus optionally a locally verified compact cache of `(id, seq, ek)` for non-tracked identities verified during full streaming, enabling instant offline contact addition with zero network traffic).
     - **Revocation-sync cursor & state** (optional): `(revoke_cp, revoke_frontier, ID_revoke)` tracking revocation-stream sync up to `revoke_cp.revoke_size` (`≤ 4 KB` frontier), where `ID_revoke[id] ∈ {Revoked(ev), RevocationChecked}` holds tracked `id` revocation status as of `revoke_cp`.
   - `ID_full` and `ID_revoke` are stored distinctly from locally imported out-of-band `Revoke` events below, and merge monotonically (`Revoked` overrides `Active`/`Absent`/`RevocationChecked`) into the single effective state `ID[id]`.
4. **Locally imported out-of-band `Revoke` events (optional):**
   - Standalone-valid `Revoke` events (§§4.1, 4.3) received out of band (e.g., to defeat log censorship, §2.5). Locally imported revocations are kept distinct from `ID_full` and `ID_revoke` and combine monotonically with log-fetched state to form the single global effective state `ID[id]`: a censoring log MUST NOT overwrite a locally imported `Revoke`.
5. **Secret nickname / contact map:**
   - Maps each local human-readable nickname (never published) to the contact's 64-byte identity `id = pkh_mldsa(vk)`, pinned out of band by the user. Adding a nickname registers `id` in the client's **tracked set**.

### 8.2 Asynchronous freshening and sync modes

**Freshening** is an independent asynchronous procedure supporting two contact-independent modes: **Full sync** (tracks both `Publish` and `Revoke`) and **Revocation-only sync** (tracks only `Revoke` via `/revoke/tile/entries` and `/snapshot/{S}/revoked/*` for verify-only or metered clients).

1. **Obtain and cross-check checkpoint (`cp`):**
   - Obtain a candidate `WitnessedCheckpoint` (`cp`) either from `GET /checkpoint` on `log_url` or by assembling a quorum-agreed `checkpoint_body` across configured trusted witnesses' `GET /checkpoints/{log_id}` (or `GET /checkpoint/{log_id}`) endpoints (§7.4, selecting the highest `tree_size` for which a trusted quorum shares an identical `checkpoint_body`), and verify it per §6.1 steps 1–5 and step 6's size/monotonicity checks against `old_cp`.
   - **Mandatory selective-freeze and fork cross-check:** Whenever trusted witness `witness_url`s are configured, the client **MUST** query a witness hitting set guaranteed to intersect every valid quorum's honest core—specifically at least **`n − k + f + 1`** trusted witnesses for a symmetric `k`-of-`n` policy tolerating `f` compromised witnesses (ideally all `n` configured witnesses)—via `GET /checkpoint/{log_id}` (or `GET /checkpoints/{log_id}`), verifying every returned entry per §7.4. If fewer than `n − k + f + 1` trusted witnesses respond, warn the local user that selective-freeze protection is degraded. For each verified witness checkpoint `w_cp`:
     - If `w_cp.tree_size = cp.tree_size` and `w_cp.checkpoint_body ≠ cp.checkpoint_body`: **reject immediately** and alert on equivocation.
     - If `w_cp.tree_size < cp.tree_size` and `w_cp.tree_size > 0`: verify an RFC 9162 consistency proof from `(w_cp.tree_size, w_cp.log_root)` to `(cp.tree_size, cp.log_root)` using `/tile/{level}/{index}` hash tiles (§5.1); **reject immediately** and alert on fork if consistency fails. (Likewise check consistency between any two differing witness checkpoints.)
     - If `w_cp.tree_size > cp.tree_size`: retry after a short bounded cache-propagation window (or assemble the highest quorum-agreed `WitnessedCheckpoint` from witnesses' `GET /checkpoints/{log_id}` responses) and **abort with a selective-freeze alert** if the log continues to lag behind the witness.
2. **Synchronize state (respecting local sync byte budget):**
   - **Mode A — Full sync (normal incremental tailing):** If the client holds a full-sync cursor `(full_cp, log_frontier, ID_full)` at `full_cp.tree_size` (and no newly added untracked contact requires a snapshot bootstrap), initialize staged `ID_full′ ← ID_full` and fetch event data tiles `/tile/entries/{I}[.p/{w}]` covering `[full_cp.tree_size, cp.tree_size)`. For each event `ev_i`:
     - Parse by fixed tag size (`1` = `8,860 B`, `2` = `7,220 B`), compute `TLogLeaf(ev_i)`, and advance staged `log_frontier` via `FrontierAppend`.
     - Track the revocation index `r_idx` starting from `full_cp.revoke_size`: whenever `ev_i` is `Revoke`, if `revoke_cp` is absent or `r_idx ≥ revoke_cp.revoke_size`, advance staged `revoke_frontier` via `RevokeLeaf(ev_i)`; increment `r_idx`.
     - Compute `id = event_id(ev_i)`. For every `id` in the client's tracked set (all contacts and own `id_self`), perform full standalone cryptographic verification (§4.1) and apply §4.2 to staged `ID_full′[id]`. (For non-tracked `id`s, clients MAY skip `ML-DSA-87.Verify` and discard `ev_i` immediately to save CPU and disk, or MAY run §4.1 and cache compact verified `(id, seq, ek)` locally for offline contact addition.)
     - After processing through `cp.tree_size − 1`, require `FrontierRoot(log_frontier, TLogEmpty, TLogNode) = cp.log_root`, `r_idx = cp.revoke_size`, and `FrontierRoot(revoke_frontier, RevokeEmpty, RevokeNode) = cp.revoke_root`. Derive staged `ID_revoke′` from `ID_full′` (mapping `Revoked(ev) ↦ Revoked(ev)` and all other tracked `id`s to `RevocationChecked`), advancing both `full_cp ← cp` and `revoke_cp ← cp`.
   - **Mode B — Full sync (initial bootstrap, large gap, or newly added contact):** If `cp.snapshot_tree_size > 0` and streaming from `0` (or `full_cp.tree_size`) would exceed streaming the snapshot + delta (or a newly added contact may predate `full_cp.tree_size`), verify the snapshot at `S = cp.snapshot_tree_size` per §5.3 steps 3–4 (against `full_cp` if present) and tail `[S, cp.tree_size)` onto `header.log_frontier` to populate staged `ID_full′`. If `cp.snapshot_tree_size = 0`, stream from `0` to `cp.tree_size` as in Mode A (requiring `FrontierRoot(log_frontier) = full_cp.log_root` when passing `full_cp.tree_size` if `full_cp` exists). Every tracked `id` not observed in the verified full snapshot + tail (or full stream from `0`) is set to `Absent` in `ID_full′`, staged `ID_revoke′` is derived from `ID_full′` as in Mode A, and both `full_cp ← cp` and `revoke_cp ← cp` advance.
   - **Mode C — Revocation-only sync:** Initialize staged `ID_revoke′ ← ID_revoke`. If holding `(revoke_cp, revoke_frontier)` at `revoke_cp.revoke_size` (and no newly added untracked contact needs prior revocation lookup), stream `/revoke/tile/entries/{I}[.p/{w}]` covering `[revoke_cp.revoke_size, cp.revoke_size)`, fold `RevokeLeaf(ev)` onto staged `revoke_frontier`, require `FrontierRoot(revoke_frontier, RevokeEmpty, RevokeNode) = cp.revoke_root`, and standalone-verify (§4.1) every matched tracked `id`'s `Revoke` event into `ID_revoke′`. For initial bootstrap, a newly added untracked contact, or jumping to a snapshot when `cp.snapshot_tree_size > 0`, execute §5.3 step 2 (and step 4 consistency check against `revoke_cp` if present). For every tracked `id` not observed as `Revoked`, set `ID_revoke′[id] = RevocationChecked`. Leave `full_cp`, `log_frontier`, and `ID_full` unchanged while advancing `revoke_cp ← cp`.
3. **Local monotonicity verification and own-key audit:**
   - **Full-state monotonicity (Mode A/B, when `full_cp` exists):** Let `Δ_tree = cp.tree_size − full_cp.tree_size` and `Δ_revoke_full = cp.revoke_size − full_cp.revoke_size`. For every tracked `id` with prior `prev = ID_full[id]` and staged `next = ID_full′[id]`:
     - If `prev = Absent`: if `next = Active(new_seq, _, _)`, require `new_seq + 1 ≤ Δ_tree`; if `next = Revoked(_)`, require `Δ_tree ≥ 1 ∧ Δ_revoke_full ≥ 1`.
     - If `prev = Active(prev_seq, prev_ek, prev_ev)`: require `next` to be `Active(new_seq, new_ek, new_ev)` with `(new_seq > prev_seq ∧ (new_seq − prev_seq) ≤ Δ_tree ∧ (new_seq = prev_seq + 1 ⇒ new_ev.prev_hash = TLogLeaf(prev_ev) ∧ new_ek ≠ prev_ek))` or `(new_seq = prev_seq ∧ new_ev = prev_ev)`, or `Revoked(_)` (requiring `Δ_tree ≥ 1 ∧ Δ_revoke_full ≥ 1`).
     - If `prev = Revoked(prev_ev)`: require `next = Revoked(prev_ev)`.
     Enforce aggregate bounds across tracked `id`s: `#{id : prev ≠ Revoked ∧ next = Revoked} ≤ Δ_revoke_full` and `Σ min_events(prev → next) ≤ Δ_tree` (where `Absent → Active(s)` costs `s + 1`, `Active(s_0) → Active(s_1)` costs `s_1 − s_0`, and any transition into `Revoked` costs at least `1`).
   - **Revocation-state monotonicity (all modes, when `revoke_cp` exists):** Let `Δ_revoke = cp.revoke_size − revoke_cp.revoke_size`. For every tracked `id` with prior `prev_r = ID_revoke[id]` and staged `next_r = ID_revoke′[id]`: if `prev_r = Revoked(prev_ev)`, require `next_r = Revoked(prev_ev)` (and in Mode A/B, `ID_full′[id] = Revoked(prev_ev)`). Enforce `#{id : prev_r ≠ Revoked ∧ next_r = Revoked} ≤ Δ_revoke`.
   - If *any* check fails, discard all staged state, abort freshening without advancing `cp`, cursors, or frontiers, and alert the local user to log/witness fraud.
   - Alert the local user if any own `id_self` shows an unexpected `Publish` (unknown `ek` or unexpected `seq`) or `Revoke`.
4. **Atomic commit:** Merge verified `ID_full′`, `ID_revoke′`, and any locally imported out-of-band `Revoke` events (§8.1) monotonically (`Revoked` overrides `Active`/`Absent`/`RevocationChecked`) to form effective `ID`, and atomically commit `cp`, updated cursor(s)/frontier(s), `ID_full`, `ID_revoke`, and `ID` to local state.

**Offline contact status resolution** (evaluated purely from cached local state):
Given a contact with pinned `id`:
1. If `ID[id]` is `Revoked`: status is **`Revoked`**.
2. If `ID[id] = Active(_, ek, _)`: status is **`Ready(id, ek)`**.
3. If `ID_full[id]` is `Absent` (proven absent in a full sync under `full_cp`): status is **`NoEncryptionKey`** (signing-only identity: valid for authenticating encrypted messages and verifying detached signatures from this identity—since [MESSAGES.md](MESSAGES.md) embeds `vk_S` in both encrypted message manifests and detached signatures—MUST NOT encrypt to it).
4. If `ID_revoke[id]` is `RevocationChecked` (proven not revoked via revocation-only sync under `revoke_cp`, without full sync): status is **`RevocationChecked`** (valid for authenticating encrypted messages and verifying detached signatures; MUST NOT encrypt to it until a full sync resolves `ek`).
5. Otherwise (`id` has never been checked against the log—for example, a newly added contact prior to freshening or an untracked `id` supplied for direct `id`-only verification): status is **`Unchecked`** (MUST NOT encrypt to it; see §8.3).

### 8.3 Integration with [MESSAGES.md](MESSAGES.md)

[MESSAGES.md](MESSAGES.md) operations execute offline against the client's cached local state for already-freshened contacts. Encrypted-message decryption MUST remain strictly offline even for `Unchecked` senders so decryption cannot act as a network oracle (§2.5); for detached signatures (where `vk_S` is already public), clients with a configured log SHOULD check an `Unchecked` signer's revocation status by running **revocation-only sync** (§8.2 Mode C—which leaks zero social-graph metadata even for untracked signers) and SHOULD provide an explicit offline flag to skip network access while reporting the unchecked status clearly below.

**Sender verification rule (`resolve_sender(id_S)`):** Because the client maintains a single effective state map `ID` (combining `ID_full`, `ID_revoke`, and any locally imported out-of-band `Revoke` events monotonically), every reference to `id_S = pkh_mldsa(vk_S)`—whether across one or more nicknames in the contact map, as an own identity `id_self`, or in direct `id`-only signature verification—shares one unambiguous status:
- If `ID[id_S]` is `Revoked`: **`Revoked`**.
- Else if `id_S` is present in `ID_full` (`Active` or `Absent`) or in `ID_revoke` (`RevocationChecked`): **`Valid`** (provided `id_S` matches at least one known contact, own `id_self`, or the caller-supplied `id` for direct verification).
- Otherwise (`id_S` has never been checked against the log and has no locally imported `Revoke`): **`Unchecked`** (provided `id_S` matches a known contact, own `id_self`, or the caller-supplied `id`).

1. **Encrypting ([MESSAGES.md](MESSAGES.md) §6.1):**
   - Require the sender's own `id_self` not to be `Revoked` in `ID`.
   - For each recipient contact, require status **`Ready(id_R, ek_R)`**. Refuse to encrypt if any recipient is `Unchecked`, `RevocationChecked`, `NoEncryptionKey`, or `Revoked`. If the sender explicitly includes itself as a recipient, require both `ID[id_self] = Active(_, ek_self, _)` **and** local possession of the `ML-KEM-1024` decapsulation key `dk_self` corresponding to `ek_self` in the client's local `dk` set (refusing to encrypt to an unrecognized `ek_self` fetched from the log).
   - Deduplicate resolved `(id_R, ek_R)` recipient targets across contacts (as required by [MESSAGES.md](MESSAGES.md) §6.1, which forbids duplicate recipient targets in a message).
   - Call [MESSAGES.md](MESSAGES.md) §6.1 `Encrypt(sk_self, recipient_targets, plaintext)`.

2. **Decrypting, authenticating, and range-reading encrypted messages ([MESSAGES.md](MESSAGES.md) §§6.2, 6.2.1, 6.2.2):**
   - Supply all locally retained receiver pairs `(id_self, dk)` (including retained stale `dk`s) and the set of all known contact `id`s and own `id_self` identities (including active and revoked keys so the local user can be informed of revocation).
   - Run [MESSAGES.md](MESSAGES.md) §6.2 header and sender verification (`H_R` and `σ_hdr`) to obtain `(vk_S, (id_R, ek_R))` with `id_S = pkh_mldsa(vk_S)` **before decrypting or releasing any plaintext bytes, `L`, or manifest metadata** (including for §6.2.1 authentication without plaintext output and §6.2.2 authenticated range reads).
   - Evaluate `resolve_sender(id_S)`:
     - If `Revoked`: **REJECT** (release no plaintext or metadata) and report to the local user that `id_S` is **revoked**.
     - If `Unchecked`: clients MUST NOT automatically initiate network log requests conditioned on header verification succeeding (§2.5). Instead, keep decryption strictly offline: either proceed against cached local state while clearly reporting to the local user that sender status is **unchecked** (e.g., `Valid (status unchecked)`), or withhold plaintext and prompt the local interactive user to run asynchronous freshening (§8.2) before retrying.
     - If `Valid`: proceed with [MESSAGES.md](MESSAGES.md) §6.2 / §6.2.1 / §6.2.2 normally.
   - **Historical message recovery:** Because revocation invalidates all prior messages without timestamps (§2.5), local interactive clients SHOULD allow intentionally disabling sender identity status checks (via an explicit opt-in flag or confirmation—never enabled by default and MUST NOT be exposed to remote, unauthenticated, or automated callers) to recover historical encrypted messages without authenticity or integrity guarantees, while clearly warning the local user that `id_S` is `Revoked`.
   - **Remote and automated decryption callers:** Per [MESSAGES.md](MESSAGES.md) §2.5, distinct rejection causes MUST be shown only to the local human user or trusted local UI, and remote callers MUST receive at most a single opaque rejection. However, **opaque rejection errors do not make synchronous unauthenticated remote decryption safe**, because recipient search early-exits on match vs. scanning up to `4,096 · K` entries on non-match (~500×–4,000× latency gap + CPU DoS). Automated or remote receivers MUST decouple decryption asynchronously (accept-and-queue with no synchronous rejection feedback) or authenticate callers before decrypting.

3. **Detached signing ([MESSAGES.md](MESSAGES.md) §7.2):**
   - Require the signer's own `id_self` not to be `Revoked` in `ID` (signing-only identities whose `ID_full[id_self]` is `Absent` / `NoEncryptionKey` or that have not published an `ek` remain valid for detached signing).
   - Call [MESSAGES.md](MESSAGES.md) §7.2 `Sign(sk_self, file, encoding)`.

4. **Verifying detached signatures and range reads ([MESSAGES.md](MESSAGES.md) §§7.3, 7.3.1):**
   - Supply the set of all known contact `id`s and own `id_self` identities—or the caller-supplied `id` for direct `id`-only verification—including active and revoked keys so revocation can be reported. Extract `vk_S` from bytes `[1..2593]`, compute `id_S = pkh_mldsa(vk_S)`, and run [MESSAGES.md](MESSAGES.md) §7.3 (or §7.3.1 for authenticated range reads). If format or cryptographic verification fails, **REJECT** regardless of `id_S`'s status.
   - For indexed detached signatures (§7.3 / §7.3.1), evaluate `resolve_sender(id_S)` immediately after `σ` verifies and **before** releasing `L` or any streamed/ranged file bytes.
   - If `resolve_sender(id_S)` is `Unchecked` (for example, direct `id`-only verification of an untracked signer or an unfreshened contact) and a log is configured, clients SHOULD synchronize the contact-independent **revocation-only sub-log** (§8.2 Mode C—or full sync for an unfreshened tracked contact) before reporting `Valid`, and SHOULD provide an explicit offline flag to verify without network access. Because revocation-only sync downloads the same public revocation stream for every client, checking an untracked signer leaks zero social-graph information.
   - Report **Valid**, **Valid (status unchecked — offline / not checked against log)**, or **Invalid (identity revoked)**.

## 9. Randomness and constant-time execution

All unpredictable values—`ML-DSA-87` key generation seeds (`ξ`) and hedged signing randomness (`rnd`), and `ML-KEM-1024` key generation seeds `(d, z)`—MUST be drawn freshly from `RBG` ([MESSAGES.md](MESSAGES.md) §8). An `RBG` failure MUST fail the operation.

To resist remote timing attacks (§§2.2, 2.3), online log servers, verifying witnesses, and any online service exposing signing operations under a participant's `sk` MUST use constant-time implementations with respect to secret inputs for all secret-bearing cryptographic operations—including `ML-DSA-87` signing. For `ML-DSA-87` [FIPS204], whose signing algorithm uses a variable-iteration rejection-sampling loop, each iteration MUST execute without secret-dependent branches or memory indexing—including avoiding secret-dependent early-abort timing differences across the rejection checks (evaluating all rejection checks per iteration before branching on acceptance)—and fresh `RBG` hedged randomness (`rnd ← RBG(32)`) MUST be used on every call so an adaptive adversary cannot induce repeatable deterministic signing traces. Verifying witnesses MUST additionally cache and return `last_witness_sig` on duplicate `POST /cosign` requests at `new.tree_size = old_size` (§6.2) rather than re-signing.

Tlog hashing, revocation sub-log hashing, snapshot hashing, submission PoW verification, and consistency/inclusion proof verification operate solely on public inputs, are strictly deterministic, and use no randomness.

## 10. Versioning

This specification defines version 1 (v1) of the Actual Trash key distribution layer, matching v1 of [MESSAGES.md](MESSAGES.md). Protocol suite selection is out of band; all domain-separation labels use the `"actual-trash-v1 "` prefix (§3.1) except the unversioned public-key hashes `pkh_kem` and `pkh_mldsa`. Incompatible future versions MUST use distinct version prefixes and MUST NOT share `Label` namespaces with v1.

## 11. References

### Standards

- **[FIPS180-4]** NIST. *Secure Hash Standard (SHS)*. FIPS 180-4, August 2015. https://doi.org/10.6028/NIST.FIPS.180-4
- **[FIPS203]** NIST. *Module-Lattice-Based Key-Encapsulation Mechanism Standard*. FIPS 203, August 2024. https://doi.org/10.6028/NIST.FIPS.203
- **[FIPS204]** NIST. *Module-Lattice-Based Digital Signature Standard*. FIPS 204, August 2024. https://doi.org/10.6028/NIST.FIPS.204
- **[RFC2119]** S. Bradner. *Key words for use in RFCs to Indicate Requirement Levels*. BCP 14, RFC 2119, March 1997. https://doi.org/10.17487/RFC2119
- **[RFC4648]** S. Josefsson. *The Base16, Base32, and Base64 Data Encodings*. RFC 4648, October 2006. https://doi.org/10.17487/RFC4648
- **[RFC8174]** B. Leiba. *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*. BCP 14, RFC 8174, May 2017. https://doi.org/10.17487/RFC8174
- **[RFC8446]** E. Rescorla. *The Transport Layer Security (TLS) Protocol Version 1.3*. RFC 8446, August 2018. https://doi.org/10.17487/RFC8446
- **[RFC9162]** B. Laurie, E. Messeri, and R. Stradling. *Certificate Transparency Version 2.0*. RFC 9162, December 2021. https://doi.org/10.17487/RFC9162
- **[RFC9883]** R. Housley. *An Attribute for Statement of Possession of a Private Key*. RFC 9883, October 2025. https://doi.org/10.17487/RFC9883

### Related specifications

- **[MESSAGES.md](MESSAGES.md)** *Actual Trash — Message Protocol Design*.
- **[TLogTiles]** F. Valsorda. *C2SP tlog-tiles Specification*. https://c2sp.org/tlog-tiles

## Appendix A. Test vectors

Test vector suites for this specification SHOULD cover:

1. **Key events (§4.1):**
   - Valid `Publish` (at `seq = 0` with `prev_hash = 0^64`, and `seq = 1` with `prev_hash = TLogLeaf(ev_0)`) and `Revoke` encodings with deterministic `ML-DSA-87` seeds `ξ` and hedged signing randomness `rnd`, plus sidewalk `Revoke` construction from `ξ`, expanded `sk`, `(ρ, s_1, s_2)`, and `(vk, s_1)` and out-of-band `9,627`-character URL-safe Base64 encoding/decoding.
   - Rejections: malformed `ek` (coefficient `≥ 3329`), non-zero `prev_hash` at `seq = 0`, cross-context signature replay (`Revoke` sig under `sig:key:publish`), invalid event tag (`0`, `3`), wrong length, and trailing bytes.
2. **State machine (§4.2):**
   - Full lifecycle ladder: `Absent → Active(0) → Active(1) → Revoked` and direct `Absent → Revoked`.
   - Rejections: skipped `seq` (`0 → 2`), replayed `seq` (`1 → 0`), mismatched `prev_hash` at `seq = prev_seq + 1`, unchanged `ek`, `Publish` after `Revoked`, and duplicate `Revoke`.
3. **Dual tlogs, frontiers, and snapshots (§5):**
   - Genesis checkpoint (`tree_size = 0`, `revoke_size = 0`, `snapshot_tree_size = 0`, `TLogEmpty`, `RevokeEmpty`, `SnapshotEmpty`) and `old_size = 0 → new_size > 0` transitions.
   - `FrontierAppend` and `FrontierRoot` across `tree_size = 0, 1, 2, 3, 255, 256, 257, 513` matching RFC 9162 roots, partial tile prefix slicing after tile growth (`.p/{w}` served after `avail > w`), and boundary proof lengths up to `MAX_INCLUSION_PROOF = 64` / `MAX_CONSISTENCY_PROOF = 65`.
   - 1-to-1 correspondence between `Revoke` events in the main tlog and the revocation-only sub-log (`revoke_root`).
   - `SnapshotHeader` and chunk verification (`active/*`, `revoked/*`), empty `active` or `revoked` sections, strictly ascending `event_id` enforcement, duplicate/unsorted/wrong-tag rejection, full bootstrap + tailing onto `header.log_frontier`, and revocation-only bootstrap + tailing onto `header.revoke_frontier`.
4. **Checkpoints, witness cross-checking, PoW, and local resolution (§§6–8):**
   - `WitnessedCheckpoint` verification with `ML-DSA-87` (quorum met, quorum unmet, duplicate witness IDs, invalid trusted-witness signature rejected even when remaining witnesses meet quorum, `n_witnesses > MAX_WITNESSES`, wrong `pkh_mldsa(log_vk)`, malformed genesis, `revoke_size > tree_size`, `snapshot_tree_size > tree_size`, `Δ_revoke > Δ_tree`, `snapshot_tree_size` regression, `snapshot_root` mismatch at unchanged `snapshot_tree_size`), plus witness `GET /checkpoint/{log_id}` and `GET /checkpoints/{log_id}` (`1..=8` entries, strictly descending `tree_size`, witness-assembled `WitnessedCheckpoint` under staggered `tree_size`s, selective-freeze detection across `n − k + f + 1` witnesses, equivocation on equal `tree_size`, and fork detection via consistency proof on lagging witness `w_cp.tree_size < cp.tree_size`).
   - Provisional (`receipt_type = 0`, `sig:log:provisional`) vs. witnessed (`receipt_type = 1`, `sig:log:checkpoint`) `InclusionReceipt` verification, hard failure (not downgrade to provisional) on failed consistency proof, and cross-context rejection (`sig:log:provisional` rejected by `POST /cosign` and `WitnessedCheckpoint`).
   - Anchored SHA-512 PoW (`SubmitParams`, `SubmitRequest`, `Label("pow:submit")`): valid proofs at boundary bit counts (`0`, `16`, `22`), `d = 0` anchor-check skip, insufficient leading zero bits (`429` with normative `76`-byte `SubmitParams`), expired anchor (`429`), wrong `pkh_mldsa(log_vk)` or `anchor_log_root`, decoupled `bits_revoke_active` vs. `bits_revoke_absent`, and PoW rejection occurring prior to `ML-DSA-87.Verify`.
   - Local resolution: dual-cursor sync transitions (Mode C revocation-only sync producing `RevocationChecked` without writing `Absent`, followed by Mode A full sync replaying an intervening `Publish` + `Revoke` cleanly onto `ID_full`; Mode B re-bootstrap from `S ≤ full_cp.tree_size` verifying `FrontierRoot = full_cp.log_root`), local monotonicity rejections (per-`id` `seq` rollback, `Δ_seq > Δ_tree`, mismatched `prev_hash` or unchanged `ek` at `prev_seq + 1`, `Active → Absent`, `Revoked → Active/Absent`, differing `Revoke`, and aggregate `Σ min_events > Δ_tree` / `#{new revocations} > Δ_revoke`), out-of-band `Revoke` overriding a censoring log without failing freshening, recipient deduplication, refusing `--to self` encryption when `ID[id_self]`'s `ek` lacks a matching local `dk`, refusing detached signing when `id_self` is `Revoked`, keeping encrypted-message decryption strictly offline on `Unchecked` senders, revocation-only sync for `Unchecked` detached signers, and intentional local disabling of sender status checks for historical encrypted message recovery.

## Appendix B. Security model and supporting arguments

This appendix summarizes the cryptographic assumptions and informal arguments supporting §2.3. A formal proof is outside the scope of this document.

### B.1 Cryptographic assumptions

- **EUF-CMA / SUF-CMA of `ML-DSA-87` [FIPS204]** in pure hedged mode against the adaptive quantum adversary of §2.2 (with adaptive chosen-message queries), with distinct pure-mode context strings separating every signing role across [MESSAGES.md](MESSAGES.md) and this document.
- **Collision resistance of `SHA-512` [FIPS180-4]** (full 64-byte output) against the quantum adversary, with pairwise prefix-free domain-separation labels separating all `hash:tlog:*`, `hash:revoke:*`, `hash:snap:*`, `pow:submit`, `hash:kem-key`, and `hash:mldsa-key` inputs.
- **One-wayness / uniform output of `SHA-512` [FIPS180-4]** for anchored PoW work bounds (`2^d` expected evaluations classically, `2^{d/2}` via Grover's algorithm).
- **Constant-time secret execution:** Online endpoints implement secret-bearing cryptographic operations in constant time with respect to secret inputs and draw fresh `RBG` randomness (§9).

### B.2 Argument sketches

- **Event authenticity without trusting logs or witnesses.** Every event tile and snapshot chunk delivers raw self-contained events (`Publish` or `Revoke` with embedded `vk`), and clients run standalone verification (§4.1) directly on every matched tracked `id` event. Under `ML-DSA-87` adaptive unforgeability, no adaptive adversary—even in collusion with the log operator and every witness—can fabricate `Publish` or `Revoke` for an honest `id`.
- **Information-theoretic contact-list lookup privacy.** Every read artifact fetched by a client (`GET /checkpoint`, `/snapshot/{S}/header`, `/snapshot/{S}/active/*`, `/snapshot/{S}/revoked/*`, `/tile/entries/...`, `/revoke/tile/entries/...`, and witness checkpoints) is a public, contact-independent function solely of log state and sync mode (full vs. revocation-only). Because no query parameter, URL path, response size, or cache access depends on the client's tracked `id` set or contact count, the client's network view is statistically independent of its contact list—even against an adaptive malicious log operator, CDN, or active write-side adversary across unlimited epochs and log growth.
- **Upfront non-omission, split-view resistance, and selective-freeze resistance.** Returning full-sync clients folding `/tile/entries/...` onto their local `≤ 4 KB` `log_frontier` directly recompute `cp.log_root`, proving append-only consistency and complete non-omission across `[old_size, cp.tree_size)` under `SHA-512` collision resistance without relying on witnesses. Every verifying witness (§6.2) checks `log_sig`, serializes catch-up per log, verifies append-only growth from its durably committed `last_checkpoint_body`, validates every event in `[old_size, new.tree_size)`, enforces 1-to-1 revocation sub-log correspondence (`revoke_root`), verifies deterministic snapshot folding (`snapshot_root`) at `new.snapshot_tree_size`, and atomically commits (under a durable CAS precondition on `last_checkpoint_body`) before signing. Under `ML-DSA-87` adaptive unforgeability and an honest witness quorum at cosigning time, a malicious log cannot obtain quorum cosignatures on a `revoke_root` or `snapshot_root` that omits an admitted event. Whenever every quorum accepted by Client A and every quorum accepted by Client B share at least one witness that remains honest (and retains its durable state) across **both** checkpoints' cosigning times (`2k − n > f` for symmetric `k`-of-`n` policies against `f` compromised witnesses, §6.1), that shared honest witness refuses to cosign conflicting forks. Cross-checking at least `n − k + f + 1` trusted witnesses via `GET /checkpoint/{log_id}` / `GET /checkpoints/{log_id}` guarantees intersecting at least one honest witness from any newer valid quorum (`k − f` honest witnesses), defeating selective freezing while RFC 9162 consistency proofs on lagging witnesses (`w_cp.tree_size < cp.tree_size`) catch single-witness forks.
- **Hardware-key hijack termination and bounded forward secrecy.** Because `Revoke` accepts transitions from `Absent` or `Active` (§4.2) and omits `seq` and `prev_hash`, a pre-generated `Revoke` certificate remains valid even after an adversary with signing-only access to a hardware `sk` publishes unauthorized `Publish` rotations at arbitrary higher sequence numbers. Each `Publish` increments `seq` by `+1`, chains to `prev_hash = TLogLeaf(prev_ev)` (re-checked atomically under the log's append lock, §7.3), and returning clients enforce strict per-`id` and aggregate monotonicity (§8.2). Once senders freshen and the owner deletes old `(d, z)` seeds, messages encrypted to retired `ek`s cannot be decapsulated even if the owner's remaining `dk`s or `sk` are compromised later ([MESSAGES.md](MESSAGES.md) Appendix C).
- **Spam/DoS containment and adaptive remote-timing resilience.** Binding submission PoW to `(pkh_mldsa(log_vk), anchor_tree_size, anchor_log_root, TLogLeaf(ev))` prevents cross-log reuse, cross-event reuse, and offline hoarding prior to the anchor window; verifying PoW before `ML-DSA-87.Verify` protects server CPU; hard per-epoch admission caps with priority queuing bound worst-case tailing client bandwidth; and decoupling `bits_revoke_active` prevents `Publish` floods from starving active-identity revocations. Hedged pure-mode signing with fresh `RBG` randomness (§9), witness cosignature caching (§6.2), and constant-time secret-bearing operations (§9) mitigate remote signing-timing attacks, while per-log witness serialization with durable CAS pre-signing commits (§6.2), domain separation between `sig:log:provisional` and `sig:log:checkpoint`, and atomic log append locks prevent concurrent online requests from inducing split-view signatures or invalid transitions.
