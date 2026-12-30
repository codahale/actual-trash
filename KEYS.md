# Actual Trash — Key Distribution Protocol Design

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## Contents

- [1. Goals and design overview](#1-goals-and-design-overview)
- [2. Threat model and security targets](#2-threat-model-and-security-targets)
- [3. Primitives and conventions](#3-primitives-and-conventions)
- [4. Key events and state machine](#4-key-events-and-state-machine)
- [5. Transparency log](#5-transparency-log)
- [6. Checkpoints and blind witnesses](#6-checkpoints-and-blind-witnesses)
- [7. Network protocol](#7-network-protocol)
- [8. Local state and Messages integration](#8-local-state-and-messages-integration)
- [9. Randomness and constant-time execution](#9-randomness-and-constant-time-execution)
- [10. Operational guidance (non-normative)](#10-operational-guidance-non-normative)
- [11. Versioning](#11-versioning)
- [12. References](#12-references)
- [Appendices A–B](#appendix-a-test-vectors): [Test vectors](#appendix-a-test-vectors) · [Security model and supporting arguments](#appendix-b-security-model-and-supporting-arguments)

## 1. Goals and design overview

Actual Trash's message protocol ([MESSAGES.md](MESSAGES.md)) assumes senders and receivers already hold trusted `ML-DSA-87` identity keys (`vk`, identified compactly by 64-byte `id = pkh_mldsa(vk)`) and `ML-KEM-1024` confidentiality keys (`ek`, `dk`). This document specifies the key distribution layer on top of [MESSAGES.md](MESSAGES.md): how participants publish and rotate short-term `ML-KEM-1024` encapsulation keys for bounded forward secrecy, revoke long-term `ML-DSA-87` identities, and synchronize key state asynchronously with information-theoretic lookup privacy over a minimal post-quantum transparency log.

- **Offline-first asynchronous operation.** Encrypting, decrypting, signing, and verifying messages and detached signatures operate completely offline against the client's locally cached, verified log state. Synchronizing with a key log ("freshening") is an independent, asynchronous operation; real-time interactive key agreement belongs on protocols such as TLS or MLS.
- **Post-quantum only.** All signatures—user identities, log checkpoints, and witness cosignatures—use `ML-DSA-87` [FIPS204], and user confidentiality keys use `ML-KEM-1024` [FIPS203] as in [MESSAGES.md](MESSAGES.md).
- **Minimal metadata.** A participant's identity at this layer is purely its 64-byte hash `id = pkh_mldsa(vk)` (matching [MESSAGES.md](MESSAGES.md) §4.2). Public events carry no human-readable names, timestamps, validity windows, device identifiers, or revocation reasons. Human-readable names live solely in each user's secret local trust map.
- **Bounded forward secrecy without trusted clocks.** Each identity exposes at most one active `ek` at a time, rotates on a coarse schedule (recommended roughly quarterly, §10.3), and retains a small bounded set of old `dk`s locally to decrypt messages from senders with stale prefixes. Rotating to a new `ek` (including immediately after a suspected `dk` compromise) and later deleting old `dk`s bounds exposure without protocol timestamps or validity windows.
- **Hardware-friendly long-term identities.** `ML-DSA-87` keys are expected to be hardware-backed (accessible for signing messages and key updates, though potentially non-exportable). Signed event transcripts are compact (64 or 201 bytes), and pre-generated `Revoke` certificates omit `seq` and `prev_hash` so they remain valid indefinitely even after unauthorized `Publish` rotations.
- **Zero-trust authenticity with tiny blind witnesses.** Every event in the log is self-verifying (`ML-DSA-87` signature with embedded `vk`), so even a colluding log and witness quorum cannot forge keys or revocations. Clients stream immutable event tiles directly onto a `≤ 4 KB` Merkle frontier and validate every event into a compact local state map. Because clients validate events themselves, witnesses remain completely **blind**: each witness stores only a single signed checkpoint per log and verifies only RFC 9162 append-only consistency proofs. Fresh, direct witness responses support selective-freeze detection (§§7.4, 8.2).
- **Information-theoretic lookup privacy via CDN-friendly full-stream sync.** Clients never query the log by contact identifier or hash prefix, and never trigger conditional network lookups during decryption, verification, or contact addition. Every client reads the same public event stream through immutable CDN tiles or byte ranges within them, revealing zero bits about its contact list—even against an adaptive malicious log operator, CDN, or passive network observer.
- **Deployment-defined abuse controls.** Submission abuse and anti-spam controls (rate limiting, per-epoch admission caps, authentication, Privacy Pass, or optional HTTP-layer challenges) are left to deployment policy at the HTTP layer rather than fixed in the wire format (§10.1).

### 1.1 Design overview

The specification spans three coupled parts of one layer:

1. **Key events and state machine (§4).** Two self-contained binary identity events govern all public state:
   - `Publish` (tag `1`, `7,293` B without `ek` or `8,861` B with `ek`): embeds `vk` and sets `id = pkh_mldsa(vk)`'s active `ek` (either `Some(ek)` or `None`—the latter allowing signing-only registration or retiring encryption without revoking `id`) with a strictly incrementing per-identity sequence number `seq` (`0, 1, 2, …`) hash-chained via `prev_hash` (`0^64` at `seq = 0`, else `TLogLeaf(prev_ev)`). When `has_ek = 1`, the signature also serves as a statement of possession (§2.4).
   - `Revoke` (tag `2`, `7,220` bytes): embeds `vk` and permanently revokes `id = pkh_mldsa(vk)` with no reason field. Omitting `seq` and `prev_hash` keeps pre-generated revocation certificates valid indefinitely. Anyone with the identity's signing capability can issue a certificate without disclosing the secret key (§2.4).

   The first `Publish` makes an `Absent` identity `Active`. A `Revoke` permanently revokes either an `Absent` or an `Active` identity.

2. **Append-only transparency log, blind witnesses, and HTTPS protocol (§§5–7).** A log server maintains one append-only RFC 9162 compact Merkle tree (`tlog`, root `log_root`) of all admitted `Publish` and `Revoke` events, served as immutable 256-entry hash tiles (`/tile/{level}/{index}`) and `u32`-length-framed raw event tiles (`/tile/entries/{index}`). One compact 136-byte `ML-DSA-87`-signed checkpoint commits to `(pkh_mldsa(log_vk), tree_size, log_root)`. Blind witnesses receive pushed RFC 9162 consistency proofs via `POST /cosign`, verify append-only growth without parsing user events or making outbound requests, cosign matching checkpoints, and expose their latest cosigned checkpoint (`GET /checkpoint/{log_id}`) over uncached HTTPS at the configured witness origin so clients can detect split views and selective freezing without trusted clocks.

3. **Abstract local state and [MESSAGES.md](MESSAGES.md) integration (§8).** Local storage formats and encryption at rest are left to implementations. Logically, a client holds its own identity key, optional pre-generated `Revoke` cert, local `dk` set (distinguishing the single current `active_ek` from retained stale `dk`s), an append-only set of exact hashes of locally authorized own `Publish` events and persistent alerts for unrecognized ones, locally configured log `(log_url, log_vk)` and trusted witness set with threshold `k`, verified checkpoint `cp`, `≤ 4 KB` Merkle frontier `log_frontier`, local `last_verified_sync_time` and `freshness_status` (`Verified` or `NotFresh`), the complete reduced global state map `ID` (active `(seq, ek_opt, leaf_hash)` entries and all revoked `id`s), optional locally imported out-of-band `Revoke` events, and a secret nickname map pinning each contact's 64-byte `id`.

### 1.2 Operations

1. **Key lifecycle publication (§§4, 7.3).** Use `POST /submit/event` to publish or rotate an active `ek` (`Publish`) or revoke an identity (`Revoke`). Live, pre-generated, and sidewalk revocations (§2.4) all use the same certificate format.
2. **Asynchronous freshening (§§5–6, 7.2, 8.2):** Fetch `GET /checkpoint`, cross-check at least `n − k + f + 1` trusted witnesses via fresh, direct `GET /checkpoint/{log_id}` responses when witnesses are enabled, and stream immutable `/tile/entries/...` directly onto the client's local `≤ 4 KB` `log_frontier`, validating and folding every event into `ID` while auditing each own-identity `Publish`.
3. **Blind witness cosigning (§§6.2, 7.4):** Verify `log_sig` and the pushed RFC 9162 consistency proof from `old_size` to `new.tree_size`, durably commit the new checkpoint under CAS, and cosign it.
4. **Offline [MESSAGES.md](MESSAGES.md) operations (§8.3):** Resolve recipient `(id_R, active_ek)` targets for encryption, enforce active signing-identity checks for encryption and detached signing, and enforce sender `id_S = pkh_mldsa(vk_S)` status checks during decryption and detached signature verification—completely offline for both known contacts and direct `id`-only detached-signature signers.

### 1.3 Non-goals

- Online or interactive key exchange, per-message forward secrecy, or group key management (use TLS or MLS).
- Human-readable global directories, usernames, profile metadata, key discovery / out-of-band identity verification, in-band identity succession or transfers, revocation reasons, or web-of-trust endorsements.
- Multi-device key management or device identifiers.
- Trusted timestamps, signed key expiration / validity windows, pre-published future key bundles, or long-term archival verification across future key revocations (without local pre-revocation receipt pinning or external timestamping, §§2.5, 10.4).
- On-disk serialization, secret-key storage formats, or encryption at rest for local client state.
- Large-scale read optimizations—such as periodic compacted snapshots, revocation-only sub-logs, or PIR read layers—for logs serving tens of thousands to millions of active users over multi-year lifetimes. Pure full-stream tailing from `tree_size = 0` targets community and organizational deployments (e.g., up to `~1K–10K` active users at quarterly rotation, §2.5); larger-scale extensions are deferred to future versions while keeping the underlying event and tlog tile formats compatible.
- Protocol-level anti-spam, write-side DoS defense, or admission-control wire formats (rate limiting, authentication, and abuse controls belong in deployment-specific HTTP middleware, §10.1).
- Post-compromise availability recovery for a log whose `log_sk` was compromised under blind witnesses (safety holds unconditionally, while availability recovery requires out-of-band migration to a new `log_vk`, §§2.2, 2.5).
- Multi-log contact routing, federation, or consensus across distinct logs (each client/deployment configures a single log `(log_url, log_vk)` without locking the ecosystem to a single global provider; cross-log federation is out of scope).
- Hiding public write-side log activity (event insertion order and rotation cadence), client sync positions, timestamps or IP addresses (transport-layer anonymizers like Tor/proxies remain optional operational layers, §10.5), non-secret operational or CDN cache timing, offline client timing, or local and physical side channels (§§2.2, 2.5).
- Resilience to a broken `RBG` (§9).

## 2. Threat model and security targets

This section states the adversarial model, security targets, and known limitations of the key distribution layer. Appendix B collects the supporting cryptographic arguments.

### 2.1 Actors and keys

- **Participant (`id`, `vk`, `sk`, `ek`, `dk`):** An individual with an `ML-DSA-87` identity key pair `(vk, sk)` (generated from a 32-byte FIPS 204 seed `ξ`), identified compactly by its 64-byte identity `id = pkh_mldsa(vk)` (§3.1), and holding zero or more `ML-KEM-1024` decapsulation key seeds `(d, z)` (with encapsulation keys `ek`). As in [MESSAGES.md](MESSAGES.md) §2.1, honest `ML-DSA-87` and `ML-KEM-1024` keys are generated independently from `RBG`.
- **Log operator (`log_vk`, `log_sk`):** Operates an HTTPS server that enforces operator-configured admission and abuse policies, validates events, appends admitted events to the tlog, signs checkpoints with `ML-DSA-87`, obtains witness cosignatures, and serves static immutable tiles. Each client/deployment configures its single log's `(log_url, log_vk)` locally.
- **Blind witness (`witness_vk`, `witness_sk`):** Verifies `log_sig` and pushed RFC 9162 append-only consistency proofs for one or more configured logs (each pinned by `log_vk`), durably tracks the latest cosigned checkpoint per log, cosigns checkpoints with `ML-DSA-87`, and serves its latest cosigned checkpoint to clients. Each client configures its own trusted witness set and threshold locally (§6.1).
- **Auditor / monitor:** Any third party or key owner that streams raw event tiles from the tlog to independently audit state transitions or monitor for unexpected events affecting its own keys.
- **Outside observer:** Sees all public log tiles, checkpoints, and network traffic metadata (timing, IP addresses, sizes, and shared CDN/proxy cache timing).

### 2.2 Adversary behavior and observations

As in [MESSAGES.md](MESSAGES.md) §2.2, the adversary knows the protocol and all public keys, may perform quantum computation, and interacts classically and **adaptively** with honest participants, logs, witnesses, and network intermediaries—adapting each key choice, event submission, query, cosign request, corruption, and network action to all earlier observations. The adversary may:

- **Interact adaptively with online log and witness endpoints:** Submit arbitrary valid, malformed, forged, replayed, concurrent/racing, or out-of-order requests to any log endpoint (`GET` read paths and `POST /submit/event`) and witness endpoints (`POST /cosign`, `GET /checkpoint/{log_id}`). This includes racing competing state transitions, probing validation and state-transition responses, and (when controlling a log) submitting forged or inconsistent consistency proofs to witnesses or inserting invalid events into the tlog.
- **Interact adaptively with honest participants and keys:** Generate arbitrary adversarial `ML-DSA-87` and `ML-KEM-1024` keys, induce or observe honest participants' key lifecycle events and freshening requests, and adapt subsequent actions to observed states.
- **Perform remote timing and cache-timing measurements:** Measure response latencies, HTTP status codes, and shared CDN/proxy cache timing across adaptive requests to online log servers and blind witnesses.
- **Adaptively compromise the log operator:** Compromise `log_sk` and all server state at any point—including after clients have verified earlier checkpoints—attempting to forge user events, insert malformed or state-violating entries into the tlog, censor submissions, present conflicting checkpoints (split views) to different clients or witnesses, or **selectively freeze** targeted clients on an older genuine witnessed checkpoint even after admitting newer `Publish`/`Revoke` events and advancing the log for witnesses and other clients.
- **Adaptively compromise witnesses:** Compromise a subset of witnesses over time based on prior observations (including returning malformed or invalid responses on `GET /checkpoint/{log_id}`). Cross-client split-view resistance between two clients assumes **quorum intersection**: every witness quorum accepted by one client and every witness quorum accepted by the other share at least one witness that remains **honest (uncompromised and retaining its durable `last_checkpoint_body`) across both checkpoints' cosigning times** (for symmetric `k`-of-`n` policies tolerating `f` compromised witnesses, this requires `2k − n > f`, §6.1). Returning clients that tail event tiles directly onto their local `≤ 4 KB` `log_frontier` verify append-only consistency and complete non-omission over `[old_size, new_size)` directly from `log_root` without relying on witnesses, and preserve monotonicity of all previously observed `ID` state even if the witness quorum is adaptively compromised later. Authenticity targets hold unconditionally even if the log operator and *all* witnesses collude from the start.
- **Adaptively compromise user keys.** Compromise individual `ML-KEM` decapsulation keys `dk` (without compromising `sk`), or gain the ability to produce `ML-DSA-87` signatures under an identity's `vk` at any point, including after observing earlier honest rotations or messages. Even temporary signing access to a hardware token holding `sk` counts as compromise.
- **Actively control the network across all links:** Intercept, delay, drop, replay, or reorder network traffic between clients and logs, between logs and witnesses, between clients and witnesses, and through CDNs or proxies (causing clients to operate on stale prefixes, delaying witness cosigning, or correlating traffic metadata).

**Threat-model boundaries and preconditions:**
- **Safety vs. availability under log compromise:** Under blind witnesses, *any* compromise of `log_sk` breaks log **availability** permanently (a malicious log can withhold a single leaf's bytes or commit an unparseable/oversized entry to witnesses that refuse rollback, requiring out-of-band migration to a new `log_vk`, §2.5). All **safety** targets (event authenticity, rollback protection, non-omission, and split-view detection under quorum intersection) hold unconditionally against a compromised log.
- **Freshness precondition:** Selective-freeze detection (§2.3 Target 3) and bounded-forward-secrecy freshness (§2.3 Target 5) hold only while a client has completed at least one witness-verified sync (`n_valid_witnesses ≥ n − k + f + 1` over the full trusted witness set `n`, with all tiles up to the highest verified witness checkpoint ingested) within its local staleness window (§8.2). A client that has never completed a witness-verified sync (or whose most recent sync was unverified, witness-degraded, witness-lagged, or deferred) has no freshness guarantee against an active network adversary replaying any historical checkpoint (`tree_size ≥ 0`).
- **Prospective trust without trusted time:** Revocation models prospective/ongoing trust; long-term archival verification across future key revocations is out of scope unless paired with local pre-revocation receipt pinning or external timestamping (§§2.5, 10.4).
- **Timing, side-channel, and operational DoS boundaries:** Remote execution-timing attacks against secret-bearing cryptographic operations on the protocol's online server endpoints (`log_sk` on log servers and `witness_sk` on blind witnesses) are **in scope** (§§2.3, 2.5, 9). By contrast, **local and physical side channels** (power, electromagnetic, fault injection, or co-resident microarchitectural/cache attacks), **non-secret operational and structural timing** (tile sizes, public validation stages, CDN cache timing), **client operation timing and probe-based decryption latency** ([MESSAGES.md](MESSAGES.md) §§2.2, 2.5), **write-side spam, Sybil floods, and unauthenticated `POST /submit/event` CPU exhaustion** (§10.1), and **server availability/DoS** remain outside the protocol threat model.

### 2.3 Security targets

1. **Event authenticity (unconditional against adaptive adversaries and log + witness collusion).** Even against an adaptive adversary that interacts with honest participants and compromises the log operator and *every* witness (and injects arbitrary forged or invalid entries into the tlog), a client should accept a `Publish` or `Revoke` event for an honest identity `id = pkh_mldsa(vk)` only if `vk`'s signing key produced it.
2. **Rollback protection for `ek` updates and revocations.** For an honest identity `id`, an adaptive adversary should not be able to replay or race an older valid `Publish` event to revert `id` to an earlier `ek`, nor un-revoke a previously observed `id`: `seq` advances by exactly `+1` from `0` and each `Publish` hash-chains to `TLogLeaf(prev_ev)` via `prev_hash` (§4.1), honest logs re-check §4.2 atomically under the append lock (§7.3), and every client validates every transition monotonically into `ID` while verifying append-only `log_root` growth directly on its local `log_frontier` (§8.2)—catching rollback and un-revocation even under log + witness collusion.
3. **Non-omission, split-view resistance, and selective-freeze detection.** Every client streams `/tile/entries/...` directly onto its local `≤ 4 KB` `log_frontier` and verifies `FrontierRoot(log_frontier) = cp.log_root`, directly proving append-only consistency and complete non-omission over `[old_size, cp.tree_size)` without relying on witnesses. Between any two clients whose accepted witness quorums share at least one witness that remains honest (and retains durable state) across **both** checkpoints' cosigning times (`2k − n > f` for symmetric `k`-of-`n` policies against `f` compromised witnesses, §6.1), a malicious log cannot present conflicting checkpoints (split views). When a client completes a witness-verified sync—cross-checking at least `n − k + f + 1` reachable trusted witnesses (over total `n`) through fresh, uncached HTTPS responses from their configured witness origins and ingesting all events up to the highest verified witness checkpoint (§§7.4, 8.2)—a malicious log cannot **selectively freeze** that client on an older witnessed checkpoint while advancing any valid quorum of witnesses, without requiring trusted clocks or timestamps.
4. **Hardware-key hijack termination (`Active → Revoked`).** If an adversary adaptively gains signing-only access to a non-exportable hardware `sk` and publishes unauthorized `Publish` rotations, the owner's pre-generated `Revoke` certificate (which omits `seq` and `prev_hash`) remains admissible at any `seq` and immediately terminates `id` as `Revoked`. Because `Publish` hash-chains via `prev_hash = TLogLeaf(prev_ev)` (§§4.1–4.2), an honest rotation prevents dormant pre-signed `Publish` chains from succeeding later, **but** any suspected transient signing-only compromise of `sk` MUST still be remediated by immediately revoking `id` (because the adversary could also have pre-signed `Revoke` or signed complete [MESSAGES.md](MESSAGES.md) encrypted messages and detached signatures whose plaintext was chosen while signing access was held). Timely detection of unauthorized events on `id` relies on the owner (or a monitor) periodically freshening and auditing every observed own-identity `Publish`, including intermediate rotations that return to the original `ek` (§§2.5, 8.2).
5. **Bounded forward secrecy.** Adaptively compromising a `dk` exposes only messages encapsulated to its `ek`. Once the owner publishes a new `ek` via `Publish` (recommended roughly quarterly, §10.3), senders complete a witness-verified freshening, and the owner deletes old `dk`s, past messages encrypted under deleted `dk`s remain confidential against future adaptive compromise of the owner's remaining `dk`s or `sk`. If a `dk` is suspected compromised, the owner rotates to a fresh `ek` via `Publish` immediately and deletes the compromised `dk`.
6. **Information-theoretic contact-list lookup privacy.** Because clients download only contact-independent static artifacts (witnessed checkpoints and sequential event tiles), retain the complete reduced global state map `ID` locally, and never initiate network requests conditioned on decryption, detached-signature verification, or contact addition (§8.3), neither a malicious log operator, a CDN, a compromised witness, nor an active network/write-side adversary learns *which* identities a client tracks—or even how many contacts a client tracks—across arbitrary epochs and log growth.
7. **Remote timing resistance for online protocol servers (implementation-dependent).** Adaptive remote timing measurements against honest log servers or blind witnesses should not reveal their signing keys (`log_sk`, `witness_sk`). Because wire formats alone cannot enforce execution timing, this target combines protocol-level hedged signing randomness and witness cosignature caching (§6.2) with normative constant-time implementation requirements for secret-bearing operations on online log and witness endpoints (§§2.5, 9; Appendix B.1).

### 2.4 Statement of possession and sidewalk revocation

- **Signed statement of possession for `Publish`.** When `has_ek = 1`, the identity owner's `ML-DSA-87` signature attests to possession of the `dk` corresponding to `ek` [RFC9883]. Clients MUST derive `ek` locally from a freshly generated `(d, z)` seed pair. [MESSAGES.md](MESSAGES.md) §2.4 binds each recipient entry to `(id_R, pkh_kem(ek_R))`, so copying another user's `ek` into a `Publish` under a different identity does not let the publisher redirect or decrypt messages intended for that user.
- **Sidewalk revocation without secret-key disclosure.** Anyone who gains an identity's signing capability, for example through a leaked 32-byte FIPS 204 seed `ξ`, can sign and submit a `Revoke` event (§§4.1, 7.3) to permanently revoke `id` without publishing secret key material to the log. Signing-only identities wishing to qualify for unauthenticated sidewalk revocation under deployment spam controls (§10.1) SHOULD register once via `Publish(seq = 0, has_ek = 0)`.

### 2.5 Known limitations

**Availability, scaling, and monitoring:**
- **Full-stream bandwidth and cold-bootstrap scaling.** Because every client streams all admitted events from `tree_size = 0`, spam admitted to an honest log amplifies client download bandwidth by `N × event_size`, and newly bootstrapping clients download the full log history. At quarterly rotation (`4×/yr`), encryption-enabled `Publish` events (`8,861 B` + `4 B` tile length prefix) add `~97 KB/day` (`~35 MB/yr`, `~106 MB` over 3 years) at `1K` active users, and `~970 KB/day` (`~354 MB/yr`, `~1.06 GB` over 3 years) at `10K` active users. The local reduced `ID` cache requires roughly `~1.6 KB` per active encryption-enabled identity plus `~136 B` per active signing-only identity and `64 B` per revoked identity (`~16 MB` at `10K` active users). Write-side spam controls and client sync byte budgets are deployment concerns covered in §§10.1 and 10.3. Deployments scaling to `50K–100K+` active users over multi-year lifetimes or requiring kilobyte-scale metered verify-only clients will need future extensions (such as witnessed periodic snapshots, revocation sub-logs, or PIR read layers over the same tlog).
- **Repeated partial tiles.** Fetching the entire starting tile on each sync repeats up to 255 previously verified frames. Model an initially empty log with `⌊day · 4N / 365⌋` cumulative encryption-enabled publishes on each day from 1 through 365 for `N` users. With daily syncs, full responses transfer 441.80 MB at `N = 1,000` and 773.99 MB at `N = 10,000` over the year. Reusing each verified partial tile with byte ranges (§§7.2, 8.2) reduces those totals to 35.46 MB and 354.60 MB (92% and 54% savings). These modeled totals count event bodies only and assume successful transfers, an intact cache and honored ranges. Cold bootstrap still requires every frame.
- **Blind witnesses and permanent availability loss on `log_sk` compromise.** Because witnesses verify only RFC 9162 append-only consistency and never inspect user events or check data availability, a compromised `log_sk` can permanently halt availability (for example, by withholding a single leaf's bytes or committing an unparseable or `> MAX_TILE_ENTRY_SIZE` leaf to witnesses that refuse rollback), requiring out-of-band migration to a new `log_vk`. Safety holds unconditionally: `u32` entry framing (§5) lets clients hash and ignore malformed or state-violating entries `≤ MAX_TILE_ENTRY_SIZE` without mutating `ID` (§8.2), so a compromised log can never forge keys or alter honest identities.
- **Log censorship.** Neither tlog proofs nor witnesses can force a malicious log operator to admit a submitted event (such as `Revoke`). Because `Revoke` is self-contained and carries no log identifier, users can distribute a censored `Revoke` safely out of band for direct local import (§§4.3, 8.1) without disclosing any secret key material.
- **Owner monitoring for unauthorized events.** Neither logs nor witnesses can distinguish a legitimate signature from one produced via hijacked signing access to a user's `sk` (e.g., unauthorized hardware-token access). Discovering an unauthorized `Publish` on `id_self` in time to revoke relies on the key owner—or an auditor/monitor—periodically freshening and comparing every observed own-identity `Publish` with the append-only local set of authorized event hashes (§8.2). An attacker can sign two chained rotations, first to an attacker-controlled `ek` and then back to the owner's `ek`, before the owner next syncs; comparing only the final `ek` misses the intervening exposure. Because `Publish` carries no timestamps or device metadata, recovering an identity without a backed-up audit record cannot distinguish legitimate historical rotations from attacker insertions (§10.4).
- **Client staleness, witness reachability, and eclipse.** Because this is an offline asynchronous protocol with no trusted timestamps, an active network adversary blocking a client's access to the log or witnesses keeps the client outside the freshness guarantee (§2.2)—potentially causing it to encrypt to a rotated/compromised `ek` or accept messages from a recently revoked `id` until it completes a witness-verified freshening. Clients with `k ≥ 1` remain `Unchecked` until `last_verified_sync_time` exists (preventing replay of any historical checkpoint `tree_size ≥ 0` plus witness blocking from clearing `Unchecked`), and any witness shortfall, witness lag, or deferred download sets `freshness_status = NotFresh` without advancing `last_verified_sync_time` (§§8.2–8.3). Freshness also depends on every TLS terminator at the witness origin (§§7.1, 7.4).

**Privacy, timing, and side channels:**
- **Public write-side activity and sync timing metadata.** Although events carry no human-readable names or timestamps and full-stream sync hides a client's contact list completely, the append-only tlog is globally public: any observer can observe relative event insertion order, per-identity `ek` rotation cadence (`seq`), and revocation activity across the log. Fetching `/tile/entries/{I}` over direct HTTPS reveals to the log/CDN *when* a client IP syncs and its approximate `old_size`, and witness cross-checking via `GET /checkpoint/{log_id}` exposes client IP addresses and sync cadence to all queried witness operators (including up to `f` compromised witnesses)—plus linking `POST /submit/event` submissions to an IP if sent over the same origin (§10.5).
- **Timing and side channels.** Online log and witness endpoints mitigate remote timing attacks on `log_sk` and `witness_sk` via constant-time implementations, witness cosignature caching (§6.2), and fresh `RBG` hedged signing randomness (§9); because `ML-DSA-87` signing [FIPS204] uses a variable-iteration rejection-sampling loop, timing resistance relies on constant-time per-iteration execution (evaluating all rejection checks per iteration without secret-dependent branches) combined with fresh hedged randomness per call. Public and structural server timing (HTTP status stages `400`/`404`/`409`/`422`, CDN cache timing), local and physical side channels, and client operation timing remain outside the protocol threat model (see [MESSAGES.md](MESSAGES.md) §2.5; operational rotation and signing-service guidance in §§10.3, 10.5).
- **Local vs. remote rejection exposure and probe-based decryption timing.** Distinguishing *"sender revoked"* on encrypted messages MUST be surfaced only to the local user (and only after full header, trailer `σ_end`, `body_root`, and message-length verification succeed, §8.3.2); exposing distinct rejection causes to remote callers violates [MESSAGES.md](MESSAGES.md) §2.5. Furthermore, as established in [MESSAGES.md](MESSAGES.md) §§2.2 and 2.5, collapsing rejections into an opaque error—or isolating queues per caller—does **not** protect recipient privacy against peers or co-recipients who can submit padded `≥ 8.25 MiB` probe ciphertexts and observe any downstream latency or resource contention (e.g., by pipelining probes ahead of a benign message in their own queue, triggering a `4,096 · K` scan disparity). Decryption targets offline, user-initiated, or batch workflows; automated receivers accepting ciphertexts from untrusted or peer callers forfeit recipient privacy unless every message is paced to worst-case `4,096 · K` rejection work.

**Event and key semantics:**
- **No retroactive validity after revocation (prospective trust only).** Because neither [MESSAGES.md](MESSAGES.md) nor this protocol carries trusted timestamps, revoking `id` invalidates *all* messages and detached signatures from `id`, including ones created before the revocation; long-term archival verification across future revocations is out of scope without local pre-revocation receipt pinning or external timestamping (§10.4). Revocation carries no reason field (since a compromised key could falsely submit a benign reason and pre-generated certs cannot anticipate future causes); users transitioning to a successor identity communicate out of band to pin the new `id`.
- **Transient signing-only compromise requires revocation.** While `prev_hash` chaining on `Publish` prevents dormant pre-signed `Publish` events from succeeding after an honest rotation and [MESSAGES.md](MESSAGES.md) §5.3's EOF `σ_end` prevents pre-signing blank-check headers for unknown future plaintexts, brief signing-only access to `sk` still allows an adversary to pre-sign `Revoke` and sign complete [MESSAGES.md](MESSAGES.md) encrypted messages or detached signatures chosen while signing access is held. Any suspected transient signing-only compromise of `sk` MUST therefore be treated as a full identity compromise requiring immediate `Revoke`.
- **No third-party `ek` revocation.** Compromised `ML-KEM-1024` decapsulation keys are recovered by publishing a fresh `ek` (`Publish` with `has_ek = 1`)—or retiring encryption without revoking `id` (`Publish` with `has_ek = 0`)—and deleting the compromised `dk` locally; a third party who discovers a leaked `ML-KEM` seed without the owner's `sk` cannot independently update or remove that `ek` on the log.
- **Unregistered signing-only identities and spam controls.** Signing-only identities that never submit `Publish(seq = 0, has_ek = 0)` remain `Absent` in `ID` and are indistinguishable from Sybil keys to an honest log; under HTTP-layer spam controls (§10.1), unregistered `Absent → Revoked` submissions do not qualify for unauthenticated sidewalk revocation.
- **Cross-deployment event replay.** Because key events carry no log identifier, reusing one identity across separate independent deployments/logs allows any party to replay `Publish` or `Revoke` events from one deployment's log into another. Users participating in multiple deployments SHOULD use distinct identities per deployment (or treat separate logs as mirrors of one coherent `seq` history).

## 3. Primitives and conventions

| Role | Algorithm | Standard |
|---|---|---|
| User identity, log, and witness signatures | ML-DSA-87, pure, default hedged mode | [FIPS204] |
| User confidentiality KEM | ML-KEM-1024 | [FIPS203] |
| Hash | SHA-512 (full 64-byte output) | [FIPS180-4] |
| Randomness | `RBG` (cryptographically secure random bit generator) | §9 |

All `ML-DSA-87` signatures use pure mode with domain-separated context strings ([FIPS204] §5.2) and fresh hedged randomness `rnd ← RBG(32)` (§9).

### 3.1 Constants, labels, and conventions

```
; Protocol limits and parameters
NAME                  = "actual-trash"
TILE_WIDTH            = 256      ; 2^8 hashes or events per full tile
MAX_TILE_ENTRY_SIZE   = 16384    ; maximum raw event byte length framed in a v1 event data tile
MAX_WITNESSES         = 256      ; maximum witness entries in WitnessedCheckpoint
MAX_CONSISTENCY_PROOF = 65       ; maximum RFC 9162 consistency proof hashes for u64 tree_size
MAX_TILE_LEVEL        = 7        ; maximum hash tile level L for u64 tree_size (2^(8·7) = 2^56)

; Domain-separation helpers (reusing MESSAGES.md §3.1)
Label(purpose)        = NAME ‖ "-v1 " ‖ purpose
pkh_mldsa(vk)         = SHA-512(NAME ‖ " hash:mldsa-key" ‖ vk)   ; unversioned, identical to MESSAGES.md §4.2
pkh_kem(ek)           = SHA-512(NAME ‖ " hash:kem-key"   ‖ ek)   ; unversioned, identical to MESSAGES.md §4.2
```

All `purpose` strings extend the pairwise prefix-free `<role>:<name>` hierarchy of [MESSAGES.md](MESSAGES.md) §3.1 and are pairwise prefix-free with every label in [MESSAGES.md](MESSAGES.md). All four `ML-DSA-87` signing roles below sign compact fixed-size transcripts (`64`, `136`, and `201` bytes), yielding pure-mode SHAKE256 `μ` input lengths of `160`, `233`, `236`, and `298` bytes—all pairwise disjoint from each other, from [MESSAGES.md](MESSAGES.md)'s `μ` lengths (`198` and `423` bytes), and from `ML-KEM-1024`'s `33`- and `1,600`-byte SHAKE256 inputs ([MESSAGES.md](MESSAGES.md) §B.4).

| Primitive | Label expression | Purpose |
|---|---|---|
| SHA-512 | `NAME ‖ " hash:mldsa-key"` | Verification-key hash `pkh_mldsa(vk)` for user identities (`id`), `log_vk`, and `witness_vk` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `NAME ‖ " hash:kem-key"` | Encapsulation-key hash `pkh_kem(ek)` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `Label("hash:tlog:empty")` | Empty tlog root `TLogEmpty` (§5) |
| SHA-512 | `Label("hash:tlog:leaf")` | Tlog event leaf hash `TLogLeaf` (§5) |
| SHA-512 | `Label("hash:tlog:node")` | Tlog internal node hash `TLogNode` (§5) |
| ML-DSA | `Label("sig:key:publish")` | `Publish` signature context (§4.1) |
| ML-DSA | `Label("sig:key:revoke")` | `Revoke` signature context (§4.1) |
| ML-DSA | `Label("sig:log:checkpoint")` | Log operator checkpoint signature context (§6.1) |
| ML-DSA | `Label("sig:log:witness")` | Witness checkpoint cosignature context (§6.1) |

Notation follows [MESSAGES.md](MESSAGES.md) §§3.1, 4.1 (including `ML-DSA-87` and `ML-KEM-1024` operations):
- `|x|` is the length of `x` in bytes; indexes and offsets start at zero. `x[a..b]` is a half-open slice (excludes index `b`); `x[a..]` slices from `a` to the end; `a..=b` is inclusive; `[a, b)` denotes a half-open integer interval.
- `u8`, `u16`, `u32`, `u64` are big-endian unsigned integers; `‖` denotes concatenation.
- `popcount(x)` is the number of `1` bits in the unsigned integer `x` (`0 ≤ popcount(x) ≤ 64` for `u64`).
- `0^n` denotes `n` zero bytes.
- Length calculations use exact integers. Implementations MUST check bounds and prevent overflow and underflow before using lengths for allocation, indexing, or I/O.
- Imperative statements of the form "Require `X`" mean implementations MUST verify `X` and reject/fail if `X` does not hold.
- **ML-DSA-87:** `ML-DSA-87.Sign(sk, M, ctx)` MUST use the hedged pure variant of FIPS 204 Algorithm 2 (`ML-DSA.Sign`) with 32 bytes of fresh randomness `rnd ← RBG(32)` on every call (§9). `ML-DSA-87.Verify(vk, M, σ, ctx)` is FIPS 204 Algorithm 3 (`ML-DSA.Verify`).

### 3.2 Sizes

| Item | Bytes |
|---|---|
| **Keys and primitives** | |
| ML-DSA-87 `vk` / `σ` / seed `ξ` | 2,592 / 4,627 / 32 |
| ML-KEM-1024 `ek` | 1,568 |
| SHA-512 digests (`id`, `pkh_mldsa`, `pkh_kem`, tree hashes) | 64 each |
| **Key events (§4.1)** | |
| `Publish` (tag `1`, `has_ek = 0` / `has_ek = 1`) | 7,293 / 8,861 (`1 + 2,592 + 8 + 64 + 1 + [1,568] + 4,627`) |
| `Revoke` (tag `2`) | 7,220 (`1 + 2,592 + 4,627`) |
| **Tlog, checkpoints, and witnesses (§§5–7)** | |
| `checkpoint_body` | 136 (`64 + 8 + 64`) |
| Witness cosignature entry (`pkh_mldsa(witness_vk) ‖ witness_sig`) | 4,691 (`64 + 4,627`) |
| `WitnessedCheckpoint` with `w` witnesses (`0 ≤ w ≤ 256`) | `4,765 + 4,691·w` (e.g., 23,529 for `w = 4`) |
| Witness checkpoint response (`checkpoint_body ‖ log_sig ‖ witness_sig`, §7.4) | 9,390 (`136 + 4,627 + 4,627`) |
| `CosignRequest` with `m` proof hashes (`0 ≤ m ≤ 65`, §7.4) | `4,772 + 64·m` (at most 8,932) |
| Full hash tile (256 hashes) | 16,384 (`256 × 64`) |
| Full event tile (256 `u32`-framed valid events) | 1,849,344–2,269,440 (`(4 + 7,220)·256` to `(4 + 8,861)·256`; at most `4,195,328` at `MAX_TILE_ENTRY_SIZE`) |

## 4. Key events and state machine

All key-distribution state is derived deterministically by folding an ordered sequence of self-contained binary **key events**. Every event begins with a 1-byte type tag (`1` or `2`), embeds the 2,592-byte `ML-DSA-87` verification key `vk` at `ev[1..2593]`, and has an exact byte length determined by its tag (and `has_ek` flag for `Publish`). No event carries a log identifier, timestamp, revocation reason, or freeform metadata.

Every event `ev` identifies a unique 64-byte participant identity:
```
event_id(ev) = pkh_mldsa(ev[1..2593])
```

### 4.1 Event wire formats and standalone verification

A **standalone-valid** event passes the exact-length and cryptographic checks below (independent of log state). Trailing bytes MUST be rejected.

#### Tag `1`: `Publish` (`7,293` or `8,861` bytes)

Publishes or updates the active confidentiality state for identity `id = pkh_mldsa(vk)` at sequence number `seq`, hash-chained via `prev_hash` (`0^64` for `seq = 0`, else `TLogLeaf(prev_ev)` per §5). When `has_ek = 1` (`8,861` bytes), sets `id`'s active `ML-KEM-1024` encapsulation key to `Some(ek)`. When `has_ek = 0` (`7,293` bytes), sets `id`'s active confidentiality key to `None`—allowing signing-only identities to register in `ID` (qualifying for unauthenticated sidewalk revocation under deployment spam controls, §10.1) and allowing encryption-enabled identities to retire encryption without revoking `id`.

```
Publish (has_ek = 0, 7293 B) = u8(1) ‖ vk(2592) ‖ u64(seq) ‖ prev_hash(64) ‖ u8(0) ‖ σ(4627)
Publish (has_ek = 1, 8861 B) = u8(1) ‖ vk(2592) ‖ u64(seq) ‖ prev_hash(64) ‖ u8(1) ‖ ek(1568) ‖ σ(4627)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `1` |
| 1 | 2592 | Identity verification key `vk` |
| 2593 | 8 | Monotonic sequence number `u64(seq)` |
| 2601 | 64 | Previous event leaf hash `prev_hash` (`0^64` if `seq = 0`, else `TLogLeaf(prev_ev)`) |
| 2665 | 1 | Encapsulation-key presence flag `u8(has_ek)` (`0` = `None`, `1` = `Some(ek)`) |
| 2666 | 0 or 1568 | Encapsulation key `ek` (present iff `has_ek = 1`) |
| 2666 or 4234 | 4627 | Signature `σ` |

**Standalone verification:**
1. Require tag `1` and `|ev| ≥ 2,666`. Parse `has_ek = ev[2665]`, require `has_ek ∈ {0, 1}`, and require exact total length `7,293` bytes (if `has_ek = 0`) or `8,861` bytes (if `has_ek = 1`) with no trailing bytes.
2. If `seq = 0`, require `prev_hash = 0^64`.
3. If `has_ek = 1`, require `ek` (`ev[2666..4234]`) to pass the FIPS 203 §7.2 encapsulation-key check ([MESSAGES.md](MESSAGES.md) §4.1) and set `ek_hash = pkh_kem(ek)`; otherwise (`has_ek = 0`) set `ek_hash = 0^64`.
4. Compute `id = pkh_mldsa(vk)` and require `ML-DSA-87.Verify(vk, id ‖ u64(seq) ‖ prev_hash ‖ u8(has_ek) ‖ ek_hash, σ, ctx=Label("sig:key:publish"))`.

Signing `id ‖ u64(seq) ‖ prev_hash ‖ u8(has_ek) ‖ ek_hash` keeps the signed transcript to a fixed 201 bytes, friendly to hardware signing tokens, while chaining each rotation to `TLogLeaf(prev_ev)`.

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

### 4.2 Deterministic state machine

The log's reduced state `ID` is a partial map from 64-byte identities to their current states. At `tree_size = 0`, `ID = ∅`. An identity `id` is `Absent` if `id ∉ ID`. Each entry records one of two states.

- `Active(seq, ek_opt, leaf_hash)` records the latest valid `Publish` for `id`, with `ek_opt ∈ {None, Some(ek)}` and `leaf_hash = TLogLeaf(ev)`.
- `Revoked` records a valid `Revoke` and permits no further transitions.

For each event `ev` in log order, let `id = event_id(ev)` and `leaf_hash = TLogLeaf(ev)`. Apply the rule for its tag.

1. **`Publish(vk, seq, prev_hash, ek_opt, σ)`:**
   - If `id ∉ ID`: require `seq = 0` and `prev_hash = 0^64`.
   - Else require `ID[id] = Active(prev_seq, prev_ek_opt, prev_leaf_hash)`, `prev_seq < 2^64 − 1`, `seq = prev_seq + 1`, `prev_hash = prev_leaf_hash`, and `ek_opt ≠ prev_ek_opt`. *(Only consecutive repetition of `prev_ek_opt`—including `None → None` and `Some(ek) → Some(ek)`—is forbidden; republishing an earlier `ek` is not rejected by log state so implementations need not retain historical `ek` sets, though honest clients MUST generate fresh `(d, z)` seeds per §2.4.)*
   - Require `ev` to pass standalone verification (§4.1).
   - Update: `ID[id] ← Active(seq, ek_opt, leaf_hash)`.
2. **`Revoke(vk, σ)`:**
   - Require `id ∉ ID` or `ID[id] = Active(...)`. (Reject if already `Revoked`.)
   - Require `ev` to pass standalone verification (§4.1).
   - Update: `ID[id] ← Revoked`.

Honest logs MUST reject any submitted event failing §4.1 or §4.2 and MUST NOT admit it to the tlog (§7.3). Because witnesses are blind (§6.2) and event data tiles frame every entry with a `u32` byte-length prefix (§5), if a compromised log nevertheless admits an event failing §4.1 or §4.2 (including an unknown tag or malformed payload up to `MAX_TILE_ENTRY_SIZE`) into the tlog, clients MUST still hash `TLogLeaf(ev)` over the raw unprefixed entry bytes into `log_frontier` (preserving `log_root` verification), MUST ignore that invalid event without mutating `ID`, and SHOULD alert the local user that the log admitted an invalid entry (§8.2).

### 4.3 Out-of-band text encodings

On the wire, all events and keys are raw binary. When exchanged as text (e.g., on the command line, in backups, or for out-of-band delivery):
- An identity `id = pkh_mldsa(vk)` (`64` bytes) is encoded as `128` lowercase ASCII hexadecimal characters (`0–9`, `a–f`). Decoders MUST reject wrong lengths, uppercase letters, whitespace, or non-hex characters.
- A pre-generated or out-of-band `Revoke` certificate (`7,220` bytes, tag `2`) is encoded as unpadded URL-safe Base64 ([RFC4648, §5], alphabet `A–Z`, `a–z`, `0–9`, `-`, `_`, no `=` padding; exact length `9,627` characters). Decoders MUST reject non-canonical trailing bits, padding, or unexpected characters.

## 5. Transparency log

Every log maintains a single deterministic `SHA-512` append-only Merkle tree (`tlog`) over the ordered sequence of admitted events `ev_0, …, ev_{N−1}` (where `N = tree_size`), using the compact Merkle tree shape of [RFC9162, §2.1.1] (identical to the detached-signature file tree in [MESSAGES.md](MESSAGES.md) §7.1):

```
TLogEmpty       = SHA-512(Label("hash:tlog:empty"))
TLogLeaf(ev)    = SHA-512(Label("hash:tlog:leaf") ‖ ev)
TLogNode(l, r)  = SHA-512(Label("hash:tlog:node") ‖ l ‖ r)
```

- For `N = 0`, `log_root = TLogEmpty`.
- For a subtree of `m = 1` event `ev_i`, the subtree hash is `TLogLeaf(ev_i)`.
- For a subtree of `m > 1` events, let `k` be the largest power of two strictly less than `m`; split into the first `k` events and the remaining `m − k` events, and combine their subtree hashes with `TLogNode(left, right)`.

**Compact RFC 9162 Merkle frontier (`≤ 4 KB`).** Any compact Merkle tree of size `size` is represented incrementally by its **frontier**: the ordered list `F = [h_0, h_1, …, h_{c−1}]` of `c = popcount(size)` subtree roots of the maximal power-of-two subtrees covering `[0, size)`, ordered from largest subtree (`h_0`, left) to smallest (`h_{c−1}`, right):

```
FrontierAppend(F, size, leaf_hash):
  ; Advances frontier F from `size` to `size + 1`
  push leaf_hash onto right end of F
  s = size
  while (s & 1) = 1:
    right = pop right end of F
    left  = pop right end of F
    push TLogNode(left, right) onto right end of F
    s >>= 1
  return (F, size + 1)

FrontierRoot(F):
  if F is empty:
    return TLogEmpty
  acc = F[|F| − 1]
  for j = |F| − 2 down to 0:
    acc = TLogNode(F[j], acc)
  return acc
```

A returning client holding `(F, old_size)` streams raw events `ev_{old_size}, …, ev_{new_size − 1}`, calls `FrontierAppend` on each `TLogLeaf(ev_i)`, and requires `FrontierRoot(F) = new_cp.log_root`. This simultaneously proves append-only consistency from `old_size` and complete non-omission of every event in `[old_size, new_size)` using at most `4,096` bytes of frontier state and zero hash-tile fetches. Moreover, because `256 = 2^8`, whenever `m = old_size mod 256 ≠ 0`, the trailing `popcount(m)` entries of `F` are the exact subtree roots covering the first `m` events of starting tile `I_start = ⌊old_size / 256⌋`, allowing clients to verify skipped tile prefix bytes directly against `F` (§8.2).

**Consistency proofs.** Consistency proofs from `old_size` to `new_size` (`0 < old_size < new_size`) follow [RFC9162, §2.1.4], ordered bottom-up (deepest sibling first):

```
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

**Static tiles (`TILE_WIDTH = 256`).** Following the tile structure of [TLogTiles] (using plain base-10 integer indices in URL paths per §7.1):
- **Hash tiles:** At level `L` (`0 ≤ L ≤ MAX_TILE_LEVEL`, tree height `8·L`; for `L > MAX_TILE_LEVEL`, no tiles exist for `u64` `tree_size`), tile index `I ≥ 0` stores **only complete power-of-two subtrees** of `2^(8·L)` entries, starting at node offset `256·I`. Let `n_L = ⌊size / 2^(8·L)⌋`. A tile `(L, I)` exists iff `256·I < n_L`; it is **complete** (`width = 256`, `16,384` bytes) whenever `256·I + 256 ≤ n_L`, and otherwise is served as a partial tile of width `w = n_L − 256·I` (`1 ≤ w ≤ 255`, `64·w` bytes) at `.p/{w}` (§7.2).
- **Event data tiles:** Tile index `I ≥ 0` holds the concatenation of `w` length-prefixed raw events `u32(|ev_{256·I}|) ‖ ev_{256·I} ‖ … ‖ u32(|ev_{256·I + w − 1}|) ‖ ev_{256·I + w − 1}`, where `w = min(256, size − 256·I)` (`1 ≤ w ≤ 256`). Each 4-byte big-endian `u32` prefix gives the exact byte length of the raw leaf `ev_i` (capped at `MAX_TILE_ENTRY_SIZE = 16,384` in v1); `TLogLeaf(ev_i)` hashes the raw `ev_i` bytes **excluding** the `u32` length prefix. Framing each entry explicitly provides forward-compatible boundaries and lets clients hash and ignore malformed or unknown-tag leaves `≤ MAX_TILE_ENTRY_SIZE` without mutating `ID` (§§2.5, 4.2, 8.2).

**Reconstructing consistency proofs from hash tiles** (used by logs pushing proofs to blind witnesses in §7.4 and by clients cross-checking witness checkpoints in §8.2):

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

TileSubtreeHash(size, start, len, fetch_tile):
  if len is a power of two 2^h:
    L = ⌊h / 8⌋; r = h mod 8
    node_idx = start / 2^(8·L)
    I = ⌊node_idx / 256⌋; off = node_idx mod 256
    tile = fetch_tile(L, I, size)
    fold tile[off .. off + 2^r] pairwise bottom-up with TLogNode and return root
  else:
    k = largest power of two strictly less than len
    return TLogNode(
      TileSubtreeHash(size, start, k, fetch_tile),
      TileSubtreeHash(size, start + k, len − k, fetch_tile)
    )
```

Passing `[TileSubtreeHash(new_size, s, l, fetch_tile) for (s, l) in ConsistencyProofCoords(old_size, new_size)]` to `VerifyConsistency` proves append-only consistency from `(old_size, old_root)` to `(new_size, new_root)`.

## 6. Checkpoints and blind witnesses

### 6.1 Checkpoint wire format and verification

A log is identified cryptographically by its pinned 2,592-byte `ML-DSA-87` verification key `log_vk` (hashed as `pkh_mldsa(log_vk)`). Clients configure their single log locally as `(log_url, log_vk)` out of band alongside local witness keys (§8.1), and blind witnesses configure each witnessed log solely by its pinned `log_vk` (requiring no `log_url`); there is no in-band key discovery endpoint.

```
checkpoint_body (136 B) =
    pkh_mldsa(log_vk)       (64)
  ‖ u64(tree_size)          ( 8)
  ‖ log_root                (64)

WitnessedCheckpoint =
    checkpoint_body                                              (136 B)
  ‖ log_sig                                                      (4627 B)
  ‖ u16(n_witnesses)                                             (2 B)
  ‖ n_witnesses × (pkh_mldsa(witness_vk)(64) ‖ witness_sig(4627))
```

- `log_sig` is `ML-DSA-87.Sign(log_sk, checkpoint_body, ctx=Label("sig:log:checkpoint"))`.
- Each `witness_sig` is `ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))`. Witness entries MAY appear in any order provided their `pkh_mldsa(witness_vk)` values are pairwise distinct.
- Before including any witness cosignature in a `WitnessedCheckpoint` (returned from `POST /cosign`, §7.4), the log server MUST verify `ML-DSA-87.Verify(witness_vk, checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))` against that witness's configured `witness_vk` and discard invalid responses (preventing a single faulty or compromised witness from poisoning checkpoints for clients enforcing step 5 below).
- Binding `pkh_mldsa(log_vk)` inside `checkpoint_body` prevents cross-log replay of witness cosignatures while allowing a log operator to change its HTTPS host or CDN URL without invalidating checkpoints.
- At `tree_size = 0`, the unique valid genesis `checkpoint_body` has `log_root = TLogEmpty`.

**Witness threshold.** Each client configures a `k`-of-`n` threshold over distinct trusted witness keys (§8.1). With witnesses enabled, `1 ≤ k ≤ min(n, MAX_WITNESSES)`. The client assumes at most `f` of the `n` witnesses are compromised (`0 ≤ f < k`) and uses this bound during freshening (§8.2). Setting `k = 0` explicitly opts out of witness protection against split views and selective freezing.

For split-view resistance, any two accepted quorums MUST share more than `f` witnesses. For clients using the same witness set with thresholds `k_A` and `k_B`, this requires `k_A + k_B − n > f`. With a common threshold `k`, the condition is `2k − n > f`. For example, `3`-of-`4` and `2`-of-`2` tolerate one compromised witness against split views. `2`-of-`3` tolerates none.

For different sets of trusted witness keys `S_A` and `S_B`, including during a policy transition, the corresponding condition is `k_A + k_B − |S_A ∪ S_B| > f_AB`. Here `f_AB` bounds the number of shared witnesses that could be compromised or lose their durable state at any point from the first cosigning through the second (§2.2). A replacement key counts as a distinct witness even if the operator stays the same (§10.2).

**Client checkpoint verification.** Verify `WitnessedCheckpoint` using the locally configured `log_vk`, trusted witness keys, threshold `k`, and optional previously verified checkpoint `old_cp`.

1. Parse `WitnessedCheckpoint` with no trailing bytes and require `n_witnesses ≤ MAX_WITNESSES`.
2. Require `checkpoint_body[0..64] = pkh_mldsa(log_vk)`.
3. If `new.tree_size = 0`, require `new.log_root = TLogEmpty`.
4. Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))`.
5. Require all `pkh_mldsa(witness_vk)` entries in the checkpoint to be pairwise distinct. Ignore entries outside the client's trusted witness set. For each trusted entry, require `ML-DSA-87.Verify(witness_vk, checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))`. An invalid signature from any trusted entry MUST fail verification even if other entries meet the threshold. Require valid cosignatures from at least `k` distinct trusted witnesses.
6. If `old_cp` exists:
   - Require `new.tree_size ≥ old_cp.tree_size`.
   - If `new.tree_size = old_cp.tree_size`, require `new.checkpoint_body = old_cp.checkpoint_body` (a mismatch is cryptographic evidence of split-view / equivocation).
   - If `new.tree_size > old_cp.tree_size`, append-only consistency from `old_cp` is verified directly by folding streamed events `[old_cp.tree_size, new.tree_size)` onto `log_frontier` and matching `new.log_root` (§8.2).

### 6.2 Blind witness procedure

Each blind witness maintains minimal persistent state per configured log (`log_vk`, `last_checkpoint_body`, and optional `last_signed = (checkpoint_body, log_sig, witness_sig)` served by `GET /checkpoint/{log_id}`), indexed by `pkh_mldsa(log_vk)`. Witnesses MUST NOT configure two distinct logs with the same `log_vk`. Blind witnesses do not parse user events, maintain `ID`, or issue outbound HTTP requests to logs; they verify only `log_sig` and pushed RFC 9162 consistency proofs.

**State loss and recovery.** Initialize `last_checkpoint_body` at genesis only on first use of a `(log_vk, witness_vk)` pair. After a crash, resume from the latest durable `last_checkpoint_body` even if `last_signed` still refers to an earlier checkpoint. If the witness cannot recover `last_checkpoint_body` or cannot rule out rollback after restoring a backup, it MUST NOT resume cosigning that log under the same key. The log can serve an older, validly signed checkpoint, so `GET /checkpoint` alone cannot establish that a backup is current (§10.2).

**Per-log serialization and atomic commit:** Witnesses MUST serialize state updates per configured log across concurrent `POST /cosign` requests so at most one update operates on a given log at a time, AND MUST enforce an atomic compare-and-swap (CAS) precondition inside the durable commit transaction verifying that the persisted `last_checkpoint_body` still equals `old_cp` (aborting without signing if it changed). Without both per-log serialization and a durable CAS check, concurrent `POST /cosign` requests could trick an honest witness into cosigning two conflicting forks.

Upon receiving a `CosignRequest` (`u64(req_old_size) ‖ u8(proof_len) ‖ proof (64·proof_len B) ‖ checkpoint_body (136 B) ‖ log_sig (4,627 B)`) at `POST /cosign` (§7.4):
1. Require total length `≥ 4,772` bytes, parse `proof_len` at byte 8, require `proof_len ≤ MAX_CONSISTENCY_PROOF` (`65`), and require exact total length `4,772 + 64·proof_len` bytes with no trailing bytes (otherwise reject with HTTP `400`). Parse `req_old_size` and `checkpoint_body`, and require `req_old_size ≤ new.tree_size`, `(req_old_size = 0 ⇒ proof_len = 0)`, `(req_old_size = new.tree_size ⇒ proof_len = 0)`, and `(new.tree_size = 0 ⇒ new.log_root = TLogEmpty)` (otherwise reject with HTTP `400`).
2. Look up the configured log matching `checkpoint_body[0..64] = pkh_mldsa(log_vk)` (if not configured, reject with HTTP `404`).
3. Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))` (otherwise reject with HTTP `400`).
4. Under the per-log lock, read durable `old_cp = last_checkpoint_body` and `old_size = old_cp.tree_size` (initially genesis `(pkh_mldsa(log_vk), 0, TLogEmpty)`).
   - If `new.tree_size < old_size`: reject with HTTP `422` (rollback).
   - If `new.tree_size = old_size`:
     - If `new.checkpoint_body ≠ old_cp`: reject with HTTP `422` and alert on equivocation.
     - If `req_old_size ≠ old_size`: reject with HTTP `409` and 8-byte `u64(old_size)` body (`Content-Type: application/octet-stream`).
     - If `last_signed` exists with `last_signed.checkpoint_body = old_cp`, return `200 OK` with the cached `last_signed.witness_sig` verbatim **without** re-invoking `ML-DSA-87.Sign` (preventing repeated public replays of `GET /checkpoint` from turning `POST /cosign` into an unbounded signing-timing oracle).
     - Otherwise (first cosign of the genesis checkpoint at `tree_size = 0`, or recovery after a crash between commit and signing), compute `witness_sig = ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))`, atomically persist `last_signed ← (checkpoint_body, log_sig, witness_sig)` under the CAS check `last_checkpoint_body = old_cp`, and return `200 OK` with `witness_sig`.
   - If `new.tree_size > old_size`:
     - If `req_old_size ≠ old_size`: reject with HTTP `409` and 8-byte `u64(old_size)` body (`Content-Type: application/octet-stream`) so the log can construct the consistency proof from `old_size` and retry.
     - If `old_size > 0`, require `VerifyConsistency(old_size, new.tree_size, old_cp.log_root, new.log_root, proof)` (§5; otherwise reject with HTTP `422`—note that because `proof` and `req_old_size` are not signed by `log_sk`, an invalid proof on an unauthenticated `POST /cosign` request does not by itself prove log equivocation, unlike conflicting `log_sig`-verified checkpoints at equal `tree_size` above, §10.2).
     - Atomically commit `last_checkpoint_body ← checkpoint_body` to durable storage **before** signing, conditioned on the CAS precondition that durable `last_checkpoint_body` still equals `old_cp` (preventing split-view signing across both concurrent requests and crashes/restarts; `last_signed` remains untouched until signing succeeds so `GET /checkpoint/{log_id}` never serves an unsigned checkpoint).
     - Compute `witness_sig = ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))` (`4,627` bytes), persist `last_signed ← (checkpoint_body, log_sig, witness_sig)`, and return `200 OK` with `witness_sig`.

## 7. Network protocol

### 7.1 Transport and encoding conventions

The requirements below apply to production. For local development and testing only, explicit `http://` endpoints may substitute plaintext HTTP over a trusted network. In that mode checkpoint signatures still authenticate the signed bytes, but witness freshness relies on the network preventing stale replays and bearer tokens are visible on the wire. Clients MUST NOT downgrade an HTTPS URL to HTTP.

- All endpoints use **HTTPS** (TLS 1.3 [RFC8446] SHOULD be required; servers MUST present valid certificates for `<host>`).
- Configured log base URLs (`log_url`) and witness base URLs (`witness_url`) MUST use the `https://` scheme with no trailing `/`, query string, or fragment; endpoint paths in §§7.2–7.4 are appended directly to the base URL.
- Clients MUST authenticate the configured HTTPS origin for each `witness_url`. A witness operator MAY terminate TLS at a trusted reverse proxy or CDN as part of that origin. Each such intermediary MUST forward every `GET /checkpoint/{log_id}` to the witness over a protected, authenticated connection and MUST NOT cache or reuse responses (§7.4). An opaque tunnel that does not terminate TLS MAY carry the connection.
- **Correlated compromise.** A compromised TLS terminator can replay an older, correctly signed checkpoint to selected clients even with `Cache-Control: no-store`. It needs no witness signing key. For selective-freeze detection, count every witness whose responses it can replace against the compromise bound `f`. A single shared terminator can therefore exceed that bound even when the witnesses operate independent signers (§§2.2–2.3, 8.2).
- All binary request and response bodies use `Content-Type: application/octet-stream`. Event tiles MUST use the identity representation (no `Content-Encoding`) so byte offsets refer to the framed bytes in §5.
- All path integers (`level`, `index` as `u64`; `width` as `1..=255`) MUST match `"0"` or `[1-9][0-9]*` with no leading `+`, whitespace, leading zeros, or overflow; all hex path values MUST be lowercase ASCII hex (`0–9`, `a–f`). Invalid path syntax MUST be rejected with HTTP `400`. For hash tiles, `level > MAX_TILE_LEVEL` (`7`) MUST be rejected with HTTP `404` without shift overflow.
- Servers MUST reject unexpected trailing bytes in request bodies with HTTP `400`.
- HTTP `4xx` and `5xx` error response bodies are non-normative diagnostics (MAY be empty or plain text), except that HTTP `409` from `POST /cosign` with `Content-Type: application/octet-stream` and exact length `8` bytes carries the witness's normative `u64(old_size)` (§§6.2, 7.4); otherwise clients MUST base protocol decisions solely on HTTP status codes (and standard `Retry-After` headers).
- Operator-configured submission abuse controls (such as rate limiting, authentication, Privacy Pass tokens, or HTTP-layer challenges; §10.1) SHOULD use standard HTTP status codes (`401`, `403`, `429`).
- Servers MUST send `Cache-Control: no-store` on errors, submission responses and all witness responses. In particular, a `404` for a tile or checkpoint can become a `200` at the same URL as soon as the log advances.

### 7.2 Log read endpoints (`GET`)

| Method & Path | Response (`200 OK`) | Caching |
|---|---|---|
| `GET /checkpoint` | `WitnessedCheckpoint` (§6.1) | Short positive shared TTL |
| `GET /tile/{level}/{index}` | Full hash tile (`16,384` B, 256 hashes, §5) | `immutable` |
| `GET /tile/{level}/{index}.p/{width}` | Partial hash tile (`64·width` B, `1 ≤ width ≤ 255`) | `immutable` |
| `GET /tile/entries/{index}` | Full event tile (256 `u32`-framed events, §5) | `immutable` |
| `GET /tile/entries/{index}.p/{width}` | Partial event tile (`1 ≤ width ≤ 255` `u32`-framed events) | `immutable` |

**Caching and validation** ([RFC 9110 §13](https://www.rfc-editor.org/rfc/rfc9110.html#section-13), [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html)):
- Logs SHOULD mark successful reads `public` and `no-transform`. Use a long `max-age` with `immutable` for both full tiles and fixed-width prefixes, and a short `max-age` with `must-revalidate` for the published checkpoint. The reference server uses one year and five seconds respectively.
- Logs SHOULD support `HEAD` with the same metadata as `GET` and no body, and provide a strong `ETag` for each representation. The validator covers all bytes at the requested width or the entire published checkpoint including signatures. It MUST remain the same for ranges of that representation and change when the representation changes.
- Check availability before evaluating preconditions. For an available representation, evaluate `If-Match` and `If-None-Match` before processing any range. A failed `If-Match` returns `412 Precondition Failed`. A matching `If-None-Match` returns `304 Not Modified` with the same validator and cache policy as `200` and no body.

**Checkpoint endpoint details (`GET /checkpoint`):**
- Logs SHOULD publish `GET /checkpoint` on a discrete cadence with a short positive shared-cache TTL so clients align on shared `tree_size` epochs and witnesses cosign the same `checkpoint_body` values (§10.2).
- Honest logs MUST durably track any in-progress `checkpoint_body` that has been submitted to one or more witnesses via `POST /cosign` (§7.4) and retry incomplete cosigning rounds until their witness quorum is satisfied and `GET /checkpoint` is updated, rather than abandoning a partially cosigned `checkpoint_body` while continuing to serve an older checkpoint (which would otherwise leave cosigning witnesses ahead of `GET /checkpoint` and trigger persistent `NotFresh(WitnessLag)` states on clients, §8.2).

**Tile endpoint details (`GET /tile/...`):**
- Let `cur_size` be the log's current `tree_size`. For hash tiles at `level = L` (`0 ≤ L ≤ MAX_TILE_LEVEL`), let `n_L = ⌊cur_size / 2^(8·L)⌋` and `avail = min(256, max(0, n_L − 256·index))`. For event tiles, let `avail = min(256, max(0, cur_size − 256·index))`.
- The following status and body rules apply to unconditional `GET` requests without a range.
- Full tile paths (`/tile/{level}/{index}` and `/tile/entries/{index}`) MUST return `200 OK` iff `avail = 256`, and `404` whenever `avail < 256` (servers MUST NOT return a short body for a full tile path).
- Partial tile paths (`.p/{width}`, with `1 ≤ width ≤ 255`) MUST return `200 OK` containing the first `width` hashes or events whenever `avail ≥ width`—including after the tile has grown wider than `width` or become full—and `404` whenever `avail < width`. Serving the prefix slice of any grown tile keeps every partial tile path genuinely immutable for CDN caching and consistency proofs (§5).

**Optional byte ranges for event tiles** ([RFC 9110 §14](https://www.rfc-editor.org/rfc/rfc9110.html#section-14)):
- Logs MAY serve a single bounded, open-ended or suffix byte range on `GET`. If `If-Range` is present, honor the range only when its validator strongly matches the selected representation. A `206` carries the same strong `ETag` and cache policy as the corresponding `200`.
- A client with a verified starting prefix of `B` bytes (§8.2) MAY send `Range: bytes=B-` and `Accept-Encoding: identity` on the required full or partial event tile URL. The offset includes every four-byte length prefix. The client MUST use the URL for the **target** width and MUST NOT use validators from a different URL.
- The server MAY ignore the range and return the ordinary `200` response. A server honoring the range SHOULD advertise `Accept-Ranges: bytes`. For `bytes=B-` on a selected representation of length `L`, return `206 Partial Content` with one `Content-Range: bytes B-(L−1)/L` and exactly bytes `[B, L)` if `B < L`. Otherwise return `416 Range Not Satisfiable` with `Content-Range: bytes */L`.
- Let `w` be the requested width (256 for a full tile). Accept `206` only for a requested range. Require a single binary body, a single matching `Content-Range` with known total `B < L ≤ w · (4 + MAX_TILE_ENTRY_SIZE)`, and exactly `L − B` bytes, including when streamed. Any `Content-Length` MUST agree. On `200`, process the entire response without prepending local bytes. The client MUST abort on `416` or an unsolicited, malformed, truncated or inconsistent range response. A growing tile with a valid prefix always has additional bytes.

### 7.3 Log submission endpoint (`POST /submit/event`)

- **Request body:** Raw `Publish` (`7,293` bytes when `has_ek = 0`, or `8,861` bytes when `has_ek = 1`) or `Revoke` (`7,220` bytes) event `ev` (§4.1), with `Content-Type: application/octet-stream`.
- **Protocol verification order:**
  1. Require exact length matching tag `1` (`has_ek = 0` → `7,293` B, `has_ek = 1` → `8,861` B) or tag `2` (`7,220` B) with no trailing bytes (otherwise `400`).
  2. Inspect current `ID[event_id(ev)]` to reject obvious state conflicts before running `ML-DSA-87.Verify`:
     - If `ev` is `Publish` with `seq = 0` and `id ∈ ID`, reject `409`.
     - If `ev` is `Publish` with `seq ≥ 1` and (`ID[id]` is not `Active(prev_seq, prev_ek_opt, prev_leaf_hash)`, `prev_seq = 2^64 − 1`, `seq ≠ prev_seq + 1`, `prev_hash ≠ prev_leaf_hash`, or `ek_opt = prev_ek_opt`), reject `409`.
     - If `ev` is `Revoke` and `ID[id] = Revoked`, reject `409`.
  3. Run full standalone cryptographic verification (§4.1; otherwise `400`).
  4. Atomically re-verify §4.2 under the log's append lock (reject stale `seq`, overflow at `prev_seq = 2^64 − 1`, unchanged `ek_opt`, invalid transitions, or duplicate revocations with `409`), append `ev` to the tlog, update `ID`, and return `200 OK` with an empty body or `202 Accepted` (if queued for batch admission).

**Client confirmation:** A `200 OK` or `202 Accepted` response from `POST /submit/event` is not witness-confirmed; clients confirm inclusion by observing the event during their next witnessed freshening (§8.2).

Deployment-specific HTTP admission and abuse controls (rate limiting, authentication, per-epoch caps, and decoupled priority revocation lanes) sit outside the wire protocol and are covered in §10.1.

### 7.4 Witness endpoints (`POST` and `GET`)

- **`POST /cosign`** (hosted by each blind witness):
  - **Request:** `CosignRequest = u64(req_old_size) ‖ u8(proof_len) ‖ proof (64·proof_len B) ‖ checkpoint_body (136 B) ‖ log_sig (4,627 B)` (`4,772 + 64·proof_len` bytes, `0 ≤ proof_len ≤ 65`).
  - **Behavior:** Execute §6.2.
  - **Response:** `200 OK` with raw `4,627`-byte `witness_sig`; `400` on malformed request or invalid `log_sig`; `404` if the log is not configured on this witness; `409` with exact 8-byte `u64(old_size)` body (`Content-Type: application/octet-stream`) when `req_old_size ≠ old_size` (so the log can compute the consistency proof from `old_size` and retry); `422` on rollback, equivocation, or invalid consistency proof.
  - **Log verification and retry:** Before attaching any returned `witness_sig` to a `WitnessedCheckpoint`, the log server MUST verify it against that witness's configured `witness_vk` (§6.1). Honest logs MUST persist and retry incomplete cosigning rounds for an in-progress `checkpoint_body` until quorum is met (§7.2).

- **`GET /checkpoint/{log_id}`** (hosted by each blind witness):
  - **Path parameter:** `log_id` is the 128-character lowercase ASCII hex encoding of `pkh_mldsa(log_vk)` (§§4.3, 7.1). Invalid syntax MUST be rejected with HTTP `400`.
  - **Behavior:** Read-only lookup of the witness's most recently signed entry `last_signed = checkpoint_body ‖ log_sig ‖ witness_sig` for `log_id`. MUST NOT invoke `ML-DSA-87.Sign`.
  - **Response:** `200 OK` with `checkpoint_body (136) ‖ log_sig (4,627) ‖ witness_sig (4,627)` (`9,390` bytes), or `404` if `log_id` is not configured on this witness or no checkpoint has been signed yet. All responses MUST carry `Cache-Control: no-store`. The witness MUST serve them from its current `last_signed` state on each request, without a shared cache.

**Client verification of witness checkpoint responses:** For each cross-check, open a fresh HTTPS connection to the configured witness origin (§7.1), send `GET /checkpoint/{log_id}` with `Cache-Control: no-store`, and bypass the client's HTTP cache. A response retrieved from a local or shared cache, or from a connection whose TLS endpoint is not the configured witness origin, MUST NOT count toward the responding-witness threshold. For a fresh response from trusted witness `witness_vk`, verify exact length `9,390` bytes, `checkpoint_body[0..64] = pkh_mldsa(log_vk)`, genesis bound (`tree_size = 0 ⇒ log_root = TLogEmpty`), `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))`, and `ML-DSA-87.Verify(witness_vk, checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))`. If a witness connection fails or returns an HTTP error, malformed body, or invalid signature, treat that witness as **faulty/unresponsive** (alert the local user on that witness and exclude it from the responding witness count; clients MUST NOT abort freshening if at least `n − k + f + 1` other trusted witnesses respond validly, §8.2). A valid signature on a stored response alone does not establish freshness.

## 8. Local state and Messages integration

This section specifies the abstract client state model and normative procedures connecting key distribution to [MESSAGES.md](MESSAGES.md). Concrete on-disk encodings, key wrapping, and database schemas are left to implementations.

### 8.1 Abstract local state

A client operates against a single locally configured log and maintains five logical components:

1. **Own key material:**
   - One or more local identities `(id_self, vk_self, sk_self)` (e.g., hardware-backed `ML-DSA-87`, where `id_self = pkh_mldsa(vk_self)`), each optionally paired with:
     - A pre-generated `Revoke` certificate (`7,220` bytes, stored safely offline in case the signing device is lost or compromised).
     - An **append-only** durable set `authorized_own_publishes` of exact `TLogLeaf(ev)` hashes for all locally authorized own `Publish` events (recorded **before** releasing signed event bytes and **never removed** upon observation, preventing a compromised log from replaying a legitimate past `Publish` to trigger a false own-key compromise alert; §8.2), an optional `pending_publish_leaf_hash` for an in-flight `Publish` awaiting confirmation, and persistent `unreviewed_own_publishes` alerts (§8.2; hardware-key recovery and audit-record backup guidance in §10.4).
     - Local `ML-KEM-1024` confidentiality state (storing `(d, z)` seeds per [FIPS203] §3.3 is recommended), explicitly distinguishing:
       - `active_ek`: the single currently active `ek` generated by this device (`Option<ek>`; `None` for signing-only identities, after retiring encryption via `Publish(..., has_ek = 0)`, or on a freshly recovered device before publishing a new `ek`), plus an optional `pending_ek` (`Option<ek>`) while a newly submitted `Publish` awaits witnessed confirmation on the log (keeping its `dk` available immediately for decryption).
       - `retained_stale_dks`: a small bounded set of retired prior `(ek, dk)` pairs kept for decrypting messages from senders with stale log prefixes (§10.3). Implementations MUST zeroize/securely delete pruned or compromised keys.
       - On suspected compromise of a `dk`, remove it from local use immediately regardless of its role or retention limit, without waiting for a replacement to be confirmed. Retain the public active binding for state comparison. Cancel retries of a matching pending publication and clear its pending state, preserving its authorization hash because the log may already have admitted it. If it appears later, apply the normal own-key consistency check (§8.2). Local removal alone does not change the log. Rotate or retire the affected `ek` promptly (§2.3).
2. **Log and trusted witness configuration:**
   - The deployment's single configured log `(log_url, log_vk)` (where `log_vk` is the pinned 2,592-byte `ML-DSA-87` verification key, configured locally and never silently replaced).
   - The witness threshold `k` (§6.1) and, when `k ≥ 1`, the compromise bound `f` and `n` trusted witnesses. Each witness has a distinct `witness_vk` and a direct HTTPS origin `witness_url` (§7.1). The client MUST configure these values locally and MUST NOT obtain them dynamically from the log server.
   - A configurable **staleness warning/refusal threshold** evaluated against local `last_verified_sync_time` (and optional daily background sync byte budget, §10.3).
3. **Log sync state:**
   - Highest verified `WitnessedCheckpoint` (`cp`), if the client has completed at least one freshening.
   - Local `≤ 4 KB` `log_frontier` covering `[0, cp.tree_size)` (initially empty at `size = 0`).
   - Optional disposable cache of the last partial event tile, containing exactly the first `m = cp.tree_size mod 256` framed entries, including invalid entries. This is at most `255 · (4 + MAX_TILE_ENTRY_SIZE) = 4,178,940` bytes. On restore, require exact framing and verify the prefix against the committed frontier as in §8.2 step 3 before using its length. Treat an absent, stale or invalid cache as a miss and fetch the entire required tile.
   - Strictly local operational metadata (never transmitted or signed): `last_verified_sync_time` (when the client last completed a freshening with `freshness_status = Verified`) and `freshness_status ∈ {Verified, NotFresh(reason)}` (where diagnostic reasons distinguish `WitnessShortfall`, `WitnessLag`, `BudgetDeferred`, `WitnessLagDeferred` (both lag and deferral), and `NoWitnesses`, §8.2).
   - Complete reduced log-verified state map `ID_log`: stores `Active(seq, ek_opt, leaf_hash)` for every active identity and `Revoked` for every revoked identity observed in `[0, cp.tree_size)`. For an active local identity, `ID_log[id_self]` supplies the previous `seq` and `leaf_hash` for the next `Publish` (§4.2). Retaining the complete reduced global map makes contact addition and direct `id`-only detached-signature verification 100% offline with zero conditional network traffic (§2.3 Target 6).
4. **Locally imported out-of-band `Revoke` events (optional):**
   - Out-of-band `Revoke` events (§§4.1, 4.3; e.g., to defeat log censorship, §2.5), which MUST pass standalone verification (§4.1) before import. Stored as a set of revoked `id`s distinct from `ID_log` and combined monotonically (`Revoked` overrides `Active`/`Absent`) with `ID_log` to form the single effective state map `ID`: a censoring log MUST NOT overwrite a locally imported `Revoke`.
5. **Secret nickname / contact map:**
   - Maps each local human-readable nickname (never published) to the contact's 64-byte identity `id = pkh_mldsa(vk)`, pinned out of band by the user.

### 8.2 Asynchronous freshening

**Freshening** is a single independent asynchronous procedure:

1. **Fetch and verify checkpoint (`cp`):**
   - Fetch `GET /checkpoint` from `log_url` and verify `cp` per §6.1 steps 1–6 against `old_cp` (if present). Retain this checkpoint as `cp_log`.
2. **Selective-freeze and fork cross-check:**
   - If `k = 0`, set `freshness_status = NotFresh(NoWitnesses)` and proceed to step 3.
   - For `k ≥ 1`, the client MUST query at least `n − k + f + 1` distinct trusted witnesses (ideally all `n`) using fresh HTTPS connections to their configured origins and uncached `GET /checkpoint/{log_id}` requests (§§7.1, 7.4).
   - Verify each fresh origin response per §7.4, discarding any faulty, malformed, cached, or unauthenticated-origin response with a per-witness warning rather than aborting freshening. Let `n_valid_witnesses` be the number of trusted witnesses that returned fresh, valid origin responses. A replayed signed checkpoint is not a valid cross-check response.
   - If any verified witness checkpoint `w_cp` has `w_cp.tree_size > cp.tree_size`, retry `GET /checkpoint` with `Cache-Control: no-cache` (re-verifying step 1 and updating `cp` if a valid newer checkpoint is returned; see §10.2 for cache/backoff guidance).
   - **Witness-assembled checkpoint healing:** If, after retrying `GET /checkpoint`, the verified responses from at least `k` distinct trusted witnesses agree on a `checkpoint_body` with valid `log_sig` and `tree_size > cp.tree_size`, the client SHOULD assemble a valid `WitnessedCheckpoint` `cp_assembled` from `k` of those responses and promote `cp ← cp_assembled` (retaining `cp_log` as a fallback if step 3 cannot fetch tiles up to `cp_assembled.tree_size`, in which case the client falls back to `cp_log` with `freshness_status = NotFresh(WitnessLag)`).
   - **Pairwise equivocation and consistency checks:** Let `C = {cp_log, cp} ∪ {all verified w_cp}`. For every distinct pair `(a, b)` in `C` ordered so `a.tree_size ≤ b.tree_size`:
     - If `a.tree_size = b.tree_size` and `a.checkpoint_body ≠ b.checkpoint_body`: **reject immediately** and alert on equivocation.
     - If `0 < a.tree_size < b.tree_size` and `b.tree_size ≤ cp.tree_size`: verify an RFC 9162 consistency proof from `(a.tree_size, a.log_root)` to `(b.tree_size, b.log_root)` using `/tile/{level}/{index}` hash tiles (§5); **reject immediately** and alert on fork if consistency fails.
     - If `0 < a.tree_size < b.tree_size` and `b.tree_size > cp.tree_size`: attempt to verify an RFC 9162 consistency proof from `(a.tree_size, a.log_root)` to `(b.tree_size, b.log_root)` using `/tile/{level}/{index}` hash tiles (if the log serves tiles up to `b.tree_size` and consistency fails, **reject immediately** and alert on fork).
   - **Determine `freshness_status`:**
     - If any verified `w_cp` has `w_cp.tree_size > cp.tree_size`: set `freshness_status = NotFresh(WitnessLag)` (do **not** abort ingestion of a valid `cp > old_cp`, so already-witnessed revocations in `(old_cp, cp]` are still applied).
     - Else if `n_valid_witnesses < n − k + f + 1` (computed over the full trusted witness set `n`): set `freshness_status = NotFresh(WitnessShortfall)` and warn the local user that selective-freeze protection is degraded.
     - Else: set `freshness_status = Verified`.
3. **Stream event tiles and fold state:**
   - Let `old_size = old_cp.tree_size` (or `0` if initial sync). If a local policy (such as an automatic background sync byte budget, §10.3) defers downloading `[old_size, cp.tree_size)` when `cp.tree_size > old_size`, the client MUST NOT commit partial unverified state, MUST leave `last_verified_sync_time` unchanged, and MUST surface that unapplied log updates are pending. Persist `NotFresh(WitnessLagDeferred)` if step 2 determined `WitnessLag`, if the client fell back to `cp_log` because tiles were unavailable, or if the previously persisted status was `NotFresh(WitnessLag)` or `NotFresh(WitnessLagDeferred)`. Otherwise persist `NotFresh(BudgetDeferred)`. Only a completed, non-deferred freshening can clear a previously recorded lag.
   - Initialize staged `log_frontier′ ← log_frontier`, `ID_log′ ← ID_log`, and `unreviewed_own_publishes′ ← unreviewed_own_publishes`.
   - If `cp.tree_size > old_size`, fetch event data tiles `/tile/entries/{I}[.p/{w}]` covering `[old_size, cp.tree_size)` across tile indices `I = ⌊old_size / 256⌋ ..= ⌊(cp.tree_size − 1) / 256⌋` (fetching `/tile/entries/{I}` when `256·I + 256 ≤ cp.tree_size`, else `/tile/entries/{I}.p/{cp.tree_size − 256·I}`).
   - When `m = old_size mod 256 ≠ 0` and the verified cache is available, the client MAY request only the remaining bytes of the starting tile (§7.2). For a valid `206`, stream the cached prefix followed by the response body as one tile. Apply the following checks to that reconstructed tile exactly as for a full response. Never reapply cached entries to the identity map or own-key audit. Fetch all subsequent tiles in full.
   - Require every fetched tile to parse cleanly into the exact expected count `w` of `u32`-length-prefixed entries `u32(|ev_i|) ‖ ev_i` (§5) with `|ev_i| ≤ MAX_TILE_ENTRY_SIZE` and no trailing bytes (otherwise abort without committing).
   - If `m = old_size mod 256 ≠ 0`, fold the `TLogLeaf(ev)` hashes of the first `m` raw unprefixed entries of starting tile `I_start = ⌊old_size / 256⌋` into a temporary empty frontier and require the resulting `popcount(m)` hashes to equal the trailing `popcount(m)` entries of `log_frontier′` (otherwise abort without committing and alert on tile tampering).
   - For each raw unprefixed entry `ev_i` from `i = old_size` through `cp.tree_size − 1`:
     - Compute `leaf_hash = TLogLeaf(ev_i)` (over raw `ev_i`, excluding the `u32` tile length prefix) and advance `log_frontier′` via `FrontierAppend(log_frontier′, i, leaf_hash)`.
     - Validate `ev_i` against §4.2 and §4.1 (checking the cheap framing and state-transition preconditions before `ML-DSA-87.Verify`, except that a syntactically valid `Publish` for `id_self` MUST undergo standalone signature verification even if its state-transition preconditions fail, for the own-key audit below). If valid, apply the update to `ID_log′`; if invalid (including any unknown tag or malformed payload `≤ MAX_TILE_ENTRY_SIZE`), leave `ID_log′` unchanged and record a log-misbehavior alert (§4.2).
     - For every standalone-valid `Publish` whose embedded `vk` identifies any local `id_self`, check whether `leaf_hash ∈ authorized_own_publishes` (never deleting entries from `authorized_own_publishes`): if `leaf_hash ∉ authorized_own_publishes`, add `(id_self, i, leaf_hash)` to `unreviewed_own_publishes′` and stage a prominent own-key alert (including when the §4.2 transition failed; by contrast, a replayed previously authorized `leaf_hash ∈ authorized_own_publishes` that fails §4.2 records only the log-misbehavior alert above). Audit each event in log order, even when a later `Publish` restores the previous `ek`; the final `ID_log′[id_self]` alone does not establish authorization. A standalone-valid own `Revoke` remains terminal and triggers the revocation alert below.
   - Require `FrontierRoot(log_frontier′) = cp.log_root` (otherwise discard staged state and abort without committing).
4. **Own-key audit and atomic commit:**
   - For each own `id_self`:
     - If a `Publish` is pending and `ID_log′[id_self] = Active(_, pending_ek, pending_publish_leaf_hash)`, promote `active_ek` to the confirmed state (moving any prior `active_ek`'s `dk` into `retained_stale_dks` and clearing `pending_ek` and `pending_publish_leaf_hash`, while retaining `pending_publish_leaf_hash` inside `authorized_own_publishes`). Matching `pending_ek` without the exact leaf hash MUST NOT confirm the pending event.
     - Alert the local user if `ID_log′[id_self]` is `Revoked`, does not match local `active_ek` or the exact pending event, or `unreviewed_own_publishes′` contains an event for `id_self`. Unreviewed alerts MUST persist across later freshenings, including after an authorized or unauthorized rotation returns to the earlier `ek`, and MUST NOT clear merely because the final `ek` matches. Suspend encryption and detached signing under that identity until the local user explicitly reviews the event or revokes the identity if compromise is suspected.
   - Merge `ID_log′` and locally imported out-of-band `Revoke` events (§8.1) monotonically (`Revoked` overrides `Active`/`Absent`) to form effective `ID`.
   - Atomically commit `cp`, `log_frontier ← log_frontier′`, `ID_log ← ID_log′`, `ID`, `unreviewed_own_publishes ← unreviewed_own_publishes′`, `freshness_status`, and—**only when `freshness_status = Verified`**—`last_verified_sync_time ← now()`. Commit own-key alerts only after `FrontierRoot(log_frontier′) = cp.log_root`; do not discard earlier alerts when no new own event appears.
   - If caching, stage the exact framed bytes of the final partial tile and replace the cache in the same atomic commit, clearing it at a full tile boundary. Preserve the committed cache on no growth, failure or deferral. If falling back from an assembled checkpoint, discard all staged bytes and restart from the committed state.

**Offline contact status resolution** (evaluated purely from cached local state):
Given a contact with pinned `id`:
1. If `ID[id]` is `Revoked`: status is **`Revoked`**.
2. If `cp` is absent, or (`k ≥ 1` and `last_verified_sync_time` is absent): status is **`Unchecked`** (client has not completed an initial witness-verified freshening; MUST NOT encrypt to it, §8.3).
3. If `ID[id] = Active(_, Some(ek), _)`: status is **`Ready(id, ek)`**.
4. Otherwise (`ID[id] = Active(_, None, _)` or `id ∉ ID`, proven without an active `ek` as of `cp`): status is **`NoEncryptionKey`** (signing-only identity or encryption retired: valid for authenticating encrypted messages and verifying detached signatures from this identity—since [MESSAGES.md](MESSAGES.md) embeds `vk_S` in both encrypted message manifests and detached signatures—MUST NOT encrypt to it).

### 8.3 Integration with [MESSAGES.md](MESSAGES.md)

All [MESSAGES.md](MESSAGES.md) operations execute **100% offline** against the client's cached local state. Decryption and detached-signature verification MUST NOT automatically initiate network log or witness requests (§2.3 Target 6, §2.5).

**Sender verification rule (`resolve_sender(id_S)`):** Because the client retains the complete reduced global map `ID` as of `cp`, every identity `id_S = pkh_mldsa(vk_S)`—whether a known contact, an own `id_self`, or a direct `id`-only detached signer—shares one unambiguous offline status:
- If `ID[id_S]` is `Revoked`: **`Revoked`**.
- Else if `cp` exists **and** (`last_verified_sync_time` exists **or** `k = 0`): **`Valid`**.
- Else (`cp` absent, or `k ≥ 1` with no completed witness-verified sync yet—preventing replay of any historical checkpoint `tree_size ≥ 0` plus witness blocking from clearing `Unchecked`—and no locally imported `Revoke` for `id_S`): **`Unchecked`**.

**Own-identity log-consistency helper (`own_state_matches(id_self)`):** Returns false if `ID[id_self]` is `Revoked` or any `unreviewed_own_publishes` alert remains for `id_self`. Otherwise it returns true iff `ID_log[id_self]` matches local `active_ek` or the exact pending `Publish` leaf hash and `ek_opt`—specifically: when `active_ek = Some(ek)`, `ID_log[id_self]` is `Active(_, Some(ek), _)` (or equals the authorized pending event); when `active_ek = None`, `ID_log[id_self]` is `Absent` or `Active(_, None, _)` (or equals the authorized pending event). A matching final `ek` never overrides an unreviewed intermediate event.

1. **Encrypting ([MESSAGES.md](MESSAGES.md) §6.1):**
   - Require `cp` to exist (and `last_verified_sync_time` to exist when `k ≥ 1`), `id_self` not to be `Revoked` in `ID`, and `own_state_matches(id_self)` (unconditionally, whether or not the sender includes itself as a recipient). If `own_state_matches(id_self)` fails—for example, an unreviewed own `Publish` appeared anywhere in the verified log prefix, `ID_log[id_self]` holds an unrecognized `ek`, or it was rolled back to a retained stale `ek`—**refuse** to encrypt and direct the local user to review the event, publish a fresh `ek` for device recovery, or submit `Revoke` if compromise is suspected.
   - Refuse by default on `NotFresh(WitnessLag)` or `NotFresh(WitnessLagDeferred)`. A witness has cosigned a checkpoint covering more entries than the client has ingested. Blind witnesses do not check whether those entries are available or valid (§6.2). Warn (and optionally refuse per local policy) if `freshness_status = NotFresh(...)` for any other reason or if `last_verified_sync_time` exceeds the configured staleness threshold (§8.2).
   - For each recipient contact, require status **`Ready(id_R, ek_R)`**. Refuse to encrypt if any recipient is `Unchecked`, `NoEncryptionKey`, or `Revoked`. If the sender explicitly includes itself as a recipient, require `ID[id_self] = Active(_, Some(ek_self), _)` matching local `active_ek` (and local possession of its `dk_self`).
   - Deduplicate resolved `(id_R, ek_R)` recipient targets across contacts (as required by [MESSAGES.md](MESSAGES.md) §6.1, which forbids duplicate recipient targets in a message).
   - Call [MESSAGES.md](MESSAGES.md) §6.1 `Encrypt(sk_self, recipient_targets, plaintext)`.

2. **Decrypting, authenticating, and range-reading encrypted messages ([MESSAGES.md](MESSAGES.md) §§6.2, 6.2.1, 6.2.2):**
   - Supply all locally retained receiver pairs `(id_self, dk)` (active `dk`, any `pending_ek`'s `dk`, and `retained_stale_dks`) and the set of acceptable sender identities: for local interactive callers, include all known contact `id`s and own `id_self` identities (both active and revoked so the local user can be informed of revocation after signature verification); for remote or automated callers, omit `Revoked` identities from `acceptable_sender_identities` altogether.
   - Because `vk_S` in `manifest` is **unauthenticated until `σ_end` verifies at EOF** ([MESSAGES.md](MESSAGES.md) §§5.4, 6.2), implementations MUST defer `resolve_sender(id_S)` until full header and trailer authentication succeed:
     - For sequential decryption (§6.2) and authentication without plaintext output (§6.2.1): run through complete EOF `σ_end` verification (writing decrypted bytes only to private staging) and evaluate `resolve_sender(id_S)` **before** publishing staged plaintext, `L`, or manifest metadata (discarding staged output if `Revoked`).
     - For seekable authenticated range reads (§6.2.2): complete header check, EOF trailer `σ_end`, `body_root = BodyEmpty` (when `L = 0`), and `msg_len = P` verification ([MESSAGES.md](MESSAGES.md) §6.2.2), then evaluate `resolve_sender(id_S)` **before** validating range bounds or processing any chunks. Incidental read-ahead during recipient discovery ([MESSAGES.md](MESSAGES.md) §6.2.2) does not authorize chunk processing.
   - Evaluate `resolve_sender(id_S)`:
     - If `Revoked`: **REJECT** (discard any staged output; release no plaintext, range error, or metadata) and report to the local user that `id_S` is **revoked** (see §10.4 for optional local historical recovery UX and its forgery-confusion caveat).
     - If `Unchecked`: keep decryption strictly offline—either proceed while clearly reporting `Valid (status unchecked — no verified log sync)`, or withhold plaintext and prompt the local user to run asynchronous freshening (§8.2).
     - If `Valid`: publish/proceed with [MESSAGES.md](MESSAGES.md) §6.2 / §6.2.1 / §6.2.2 normally, prominently surfacing a warning (and optionally refusing per local policy) if `freshness_status = NotFresh(...)` or if `last_verified_sync_time` exceeds the configured staleness threshold. If the matched `(id_self, ek_R)` came from `retained_stale_dks` rather than `active_ek` (or `pending_ek`), surface a local warning that the sender encrypted to a retired confidentiality key.
   - **Remote rejection exposure:** Per [MESSAGES.md](MESSAGES.md) §2.5, distinct rejection causes MUST be shown only to the local human user or trusted local UI, and remote callers MUST receive at most a single opaque rejection; note that opaque errors do not prevent probe-based recipient-search timing attacks against automated/remote receivers (§2.5; [MESSAGES.md](MESSAGES.md) §2.5).

3. **Detached signing ([MESSAGES.md](MESSAGES.md) §7.2):**
   - Require `id_self` not to be `Revoked` in `ID` and require `own_state_matches(id_self)` (unregistered `Absent` and registered `Active(_, None, _)` signing-only identities both match `active_ek = None`; an unreviewed own `Publish` or unexpected `Some(ek)` requires refusal and local review, a fresh `ek` for device recovery, or `Revoke` if compromise is suspected).
   - Call [MESSAGES.md](MESSAGES.md) §7.2 `Sign(sk_self, file, encoding)`.

4. **Verifying detached signatures and range reads ([MESSAGES.md](MESSAGES.md) §§7.3, 7.3.1):**
   - Supply the set of all known contact `id`s and own `id_self` identities—or the caller-supplied `id` for direct `id`-only verification—including active and revoked keys so revocation can be reported. Extract `vk_S` from bytes `[1..2593]`, compute `id_S = pkh_mldsa(vk_S)`, and run [MESSAGES.md](MESSAGES.md) §7.3 (or §7.3.1 for authenticated range reads). If format or cryptographic verification fails, **REJECT** regardless of `id_S`'s status.
   - For indexed detached signatures (§7.3 / §7.3.1), evaluate `resolve_sender(id_S)` immediately after `σ` verifies and **before** releasing `L` or any streamed/ranged file bytes.
   - Keep verification strictly offline—clients MUST NOT automatically initiate log or witness requests conditioned on `id_S` (§2.3 Target 6). Report **Valid** (prominently surfacing any `freshness_status = NotFresh(...)` warning or stale `last_verified_sync_time` notice, and optionally refusing per local policy), **Valid (status unchecked — no verified log sync)** if `Unchecked`, or **Invalid (identity revoked)**.

## 9. Randomness and constant-time execution

All unpredictable values—`ML-DSA-87` key generation seeds (`ξ`) and hedged signing randomness (`rnd`), and `ML-KEM-1024` key generation seeds `(d, z)`—MUST be drawn freshly from `RBG` ([MESSAGES.md](MESSAGES.md) §8). An `RBG` failure MUST fail the operation.

To resist remote timing attacks on online protocol servers (§§2.2, 2.3), log servers and blind witnesses MUST use constant-time implementations with respect to secret inputs for all secret-bearing cryptographic operations—including `ML-DSA-87` signing under `log_sk` and `witness_sk`. For `ML-DSA-87` [FIPS204], whose signing algorithm uses a variable-iteration rejection-sampling loop, each iteration MUST execute without secret-dependent branches or memory indexing—including avoiding secret-dependent early-abort timing differences across the rejection checks (evaluating all rejection checks per iteration before branching on acceptance)—and fresh `RBG` hedged randomness (`rnd ← RBG(32)`) MUST be used on every call so an adaptive adversary cannot induce repeatable deterministic signing traces. Blind witnesses MUST additionally cache and return `last_signed.witness_sig` on duplicate `POST /cosign` requests at `new.tree_size = old_size` (§6.2) rather than re-signing. (See §10.5 for deployments that expose user `sk` signing online.)

Tlog hashing and consistency proof verification operate solely on public inputs, are strictly deterministic, and use no randomness.

## 10. Operational guidance (non-normative)

The subsections below collect deployment, server-operations, and client-UX guidance that sits outside the normative wire formats and cryptographic invariants of §§3–9.

### 10.1 Log admission, abuse controls, and priority revocation lane

Because every admitted event is downloaded by every tailing client (§2.5), operators of public or semi-open logs should deploy HTTP-layer abuse controls alongside §7.3's protocol validation:

- **Per-epoch admission caps and rate limiting:** Enforce a hard cap on admitted `Publish` events per epoch (bounding worst-case tailing client bandwidth) and per-IP/per-identity rate limits or escalation for rapid repeated `Publish` rotations of the same `id` (while allowing routine rotations and immediate emergency rotation after a suspected `dk` leak).
- **Authentication or anonymous rate-limiting tokens:** Organizational logs should gate `Publish` via existing identity/SSO authentication; public logs may use account tokens, invite codes, Privacy Pass tokens, or HTTP-layer challenges (binding challenges to a short-lived server-rotated nonce rather than `tree_size`, which does not rotate during quiet periods).
- **Decoupled priority lane for `Revoke` on `Active` identities:** Give `Revoke` submissions targeting currently `Active` identities (including signing-only identities registered via `Publish(seq = 0, has_ek = 0)`) a separate, lower-friction, unauthenticated-compatible admission lane decoupled from `Publish` floods so emergency and sidewalk revocations (§2.4) are not starved. Unregistered `Absent → Revoked` submissions remain subject to `Publish`-tier admission controls.
- **Safe middleware ordering and quota charging:** Because every `Active` identity's 2,592-byte `vk` is public in `/tile/entries/...`, HTTP middleware implementing an unauthenticated priority revocation lane must inspect framing/tag length and `ID[event_id(ev)]` status *before* routing around `Publish`-tier authentication, apply *only* per-IP/connection throttling before `ML-DSA-87.Verify`, and charge per-identity or global revocation admission quotas strictly *after* signature verification succeeds. Charging per-identity or global revocation quotas before signature verification allows an unauthenticated attacker to starve a victim's legitimate emergency `Revoke` with forged `Revoke` requests carrying the victim's public `vk`.

### 10.2 Checkpoint cadence, CDN caching, and witness cross-check retries

- **Checkpoint publishing and CDN behavior:** Publish `GET /checkpoint` on a discrete cadence with a short positive shared-cache TTL so clients align on shared `tree_size` epochs and witnesses cosign identical `checkpoint_body` values. Configure CDNs serving `GET /checkpoint` to honor `Cache-Control: no-cache` (or keep TTLs very short) so clients retrying after observing a newer witness checkpoint converge promptly.
- **In-flight cosigning backoff:** Because a fast witness begins serving `tree_size = N + 1` on `GET /checkpoint/{log_id}` as soon as it finishes signing—before `k` witnesses have completed cosigning and before `GET /checkpoint` updates—clients observing `< k` witnesses ahead of `cp` should apply a short bounded retry backoff before latching `NotFresh(WitnessLag)` (or promote `cp_assembled` once `k` witnesses agree on the newer checkpoint, §8.2). This prevents routine honest cosigning rounds from causing alert fatigue.
- **Witness operational alerting:** Operators monitoring blind witnesses should distinguish cryptographic equivocation (`§6.2`: two distinct `log_sig`-verified `checkpoint_body` values at equal `tree_size`, which is undeniable proof of log misbehavior) from unauthenticated `POST /cosign` requests carrying an invalid consistency proof or rollback (which any outsider observing `GET /checkpoint` can trigger).
- **Witness backups.** To detect rollback on restore, compare the restored state with an independent durable record kept current across every advance (§6.2). If the operator cannot identify which logs lost state, retire the witness key for all logs.
- **Witness policy transitions.** Before changing witness keys or thresholds, check quorum intersection (§6.1) across every pair of policies clients may rely on, including those retained by offline clients. For example, replacing one key in a `3`-of-`4` policy leaves five distinct keys across the two policies. An old and a new quorum may share only `3 + 3 − 5 = 1` witness, so the transition cannot tolerate one compromised witness even though each policy can. The §8.2 response threshold covers the client's own policy. Selective-freeze detection across policies also requires every sufficient set of fresh responses under one policy to share a continuously honest witness with every quorum under the other.

### 10.3 Key rotation cadence, stale `dk` retention, and local sync byte budgets

- **Coarse rotation and bounded stale `dk` retention:** Participants should publish roughly **one fresh `ML-KEM-1024` key per quarter (`4×/yr`)** (plus immediate rotation—or retirement via `has_ek = 0`—on suspected `dk` compromise) and retain only a small bounded number of stale `dk`s matching their expected offline delivery window (e.g., 1–2 prior quarters). Keeping rotation coarse and retained `dk` count `K` small bounds both full-stream sync bandwidth and the `MAX_RECIPIENTS · K` (`4,096 · K`) worst-case recipient-search work when rejecting non-matching encrypted messages ([MESSAGES.md](MESSAGES.md) §§2.5, 6.2). Clients should expose configurable retention/deletion policies for bounded forward secrecy and zeroize deleted keys (§8.1).
- **Daily background sync byte budgets:** Clients on metered connections may enforce a configurable daily background sync byte budget that defers automatic background downloads when the event tile downloads exceed the budget, prompting the user for manual or unmetered catch-up so cold bootstrap and post-outage catch-up never livelock silently. Count event body bytes downloaded, including repeated bytes on full responses and fallback attempts. Exclude locally replayed bytes. Per §8.2, any deferral when `cp.tree_size > old_size` must persist `NotFresh(BudgetDeferred)` or `NotFresh(WitnessLagDeferred)` without advancing `last_verified_sync_time` so offline §8.3 operations surface pending updates immediately.

### 10.4 Hardware-key recovery and archival verification

- **Audit-record backup for hardware-key recovery:** Because `Publish` events carry no timestamps, device identifiers, or human-readable metadata (§§1, 4.1), a user recovering a hardware `ML-DSA-87` key after losing local software state cannot meaningfully inspect opaque 1,568-byte `ek` blobs from `tree_size = 0` to rule out an attacker's historical `ek_attacker → ek_old` sandwich rotation. Deployments supporting hardware-key recovery should treat backing up the append-only `authorized_own_publishes` hash set (~256 bytes/year) alongside the offline pre-generated `Revoke` certificate as required for safe recovery without revoking the identity.
- **Historical message recovery and archival pinning:** Because revocation invalidates all prior messages and detached signatures without timestamps (§2.5), local interactive clients may offer an explicit opt-in override (never enabled by default and never exposed to remote, unauthenticated, or automated callers) to decrypt historical encrypted messages from a `Revoked` sender without authenticity or integrity guarantees while clearly warning that `id_S` is `Revoked`. Deployments should note the **post-revocation forgery confusion hazard**: once a compromised `sk_S` is revoked, an override cannot distinguish legitimate pre-revocation archives from brand-new forgeries created with the stolen `sk_S`. Applications requiring long-term archival authenticity across future revocations should pair this protocol with local pre-revocation receipt pinning (recording verified message/signature digests against a witness-verified `cp.tree_size` prior to revocation) or external timestamping.

### 10.5 Deployment timing and network privacy hygiene

- **Transport-layer IP unlinkability:** Contact-list lookup privacy (§2.3 Target 6) does not depend on Tor or proxies, but direct HTTPS syncs and submissions expose client IP addresses and sync cadence to the log, CDN, and queried witnesses (§2.5). Users desiring IP unlinkability may route log and witness connections over Tor, VPNs, or opaque tunnels that do not terminate witness TLS (§7.1).
- **Online user-signing services:** While user `sk` operation timing is outside this protocol's offline-first threat model (§2.2), any deployment that nevertheless exposes signing operations under a participant's `sk` over a network should apply the same constant-time per-iteration `ML-DSA-87` implementation and fresh hedged randomness required for log servers and witnesses in §9.

## 11. Versioning

This specification defines version 1 (v1) of the Actual Trash key distribution layer, matching v1 of [MESSAGES.md](MESSAGES.md). Protocol suite selection is out of band; all domain-separation labels use the `"actual-trash-v1 "` prefix (§3.1) except the unversioned public-key hashes `pkh_kem` and `pkh_mldsa`. Incompatible future versions MUST use distinct version prefixes and MUST NOT share `Label` namespaces with v1.

## 12. References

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
   - Valid `Publish` (both `has_ek = 0` at `7,293` B and `has_ek = 1` at `8,861` B, at `seq = 0` with `prev_hash = 0^64` and `seq = 1` with `prev_hash = TLogLeaf(ev_0)`) and `Revoke` encodings with deterministic `ML-DSA-87` seeds `ξ` and hedged signing randomness `rnd`. For sidewalk revocation, construct `Revoke` from `ξ`, encode the certificate as `9,627` characters of unpadded URL-safe Base64, and decode it back to the original bytes (§4.3).
   - Rejections: invalid `has_ek` (`2`), `has_ek = 0` with `8,861` B length, `has_ek = 1` with `7,293` B length, malformed `ek` (coefficient `≥ 3329`), non-zero `prev_hash` at `seq = 0`, cross-context signature replay (`Revoke` sig under `sig:key:publish`), invalid event tag (`0`, `3`), wrong length, and trailing bytes.
2. **State machine (§4.2):**
   - Full lifecycles: `Absent → Active(0, Some(ek_0)) → Active(1, Some(ek_1)) → Active(2, None) → Revoked`, `Absent → Active(0, None) → Active(1, Some(ek_1)) → Revoked`, and direct `Absent → Revoked`.
   - Rejections: skipped `seq` (`0 → 2`), replayed `seq` (`1 → 0`), mismatched `prev_hash` at `seq = prev_seq + 1`, `prev_seq = 2^64 − 1` overflow, unchanged `ek_opt` (both `Some(ek) → Some(ek)` and `None → None`), `Publish` after `Revoked`, and duplicate `Revoke`.
   - Client resilience to invalid entries in a compromised tlog: parsing `u32`-framed entries `≤ MAX_TILE_ENTRY_SIZE` (including unknown tags and malformed payloads), hashing raw `TLogLeaf(ev)` into `log_frontier`, ignoring invalid entries for `ID`, and preserving subsequent valid `Revoke` and `Publish` transitions; rejecting tiles with entry length `> MAX_TILE_ENTRY_SIZE` or trailing bytes.
3. **Tlog, frontiers, tiles, and consistency proofs (§5):**
   - Genesis checkpoint (`tree_size = 0`, `TLogEmpty`) and `old_size = 0 → new_size > 0` transitions.
   - `u32`-framed event tiles, `FrontierAppend`, `FrontierRoot`, and partial-tile prefix verification (`old_size mod 256 ≠ 0` matching trailing `popcount(old_size mod 256)` entries of `log_frontier`) across `tree_size = 0, 1, 2, 3, 255, 256, 257, 513`.
   - Partial tile prefix slicing after tile growth (`.p/{w}` served after `avail > w`), `TileSubtreeHash` consistency proof reconstruction, and `VerifyConsistency` boundary proof lengths up to `MAX_CONSISTENCY_PROOF = 65`.
4. **Checkpoints, blind witnesses, and local resolution (§§6–8):**
   - `WitnessedCheckpoint` verification with `ML-DSA-87` (`k` valid trusted cosignatures accepted, `k − 1` rejected for `k ≥ 1`, duplicate witness IDs, invalid trusted-witness signature rejected even when remaining witnesses meet the threshold, `n_witnesses > MAX_WITNESSES`, wrong `pkh_mldsa(log_vk)`, malformed genesis, `tree_size` regression, equivocation at equal `tree_size`).
   - Blind witness `POST /cosign` (`CosignRequest` with `old_size = 0`, `old_size > 0` valid/invalid consistency proof, `req_old_size ≠ old_size` returning `409` with 8-byte `u64(old_size)`, duplicate `new.tree_size = old_size` returning cached `last_signed.witness_sig` without re-signing, rollback/equivocation returning `422`) and direct, uncached `GET /checkpoint/{log_id}` (`9,390` bytes, `404` when unsigned/unknown, `Cache-Control: no-store`).
   - Incremental event tiles (§§7.2, 8.2) covering mixed frame lengths, partial-to-full growth, historical widths, missing or invalid caches, exact range and budget checks, `200` fallback, interrupted transfers, and identical state and alerts after full and incremental replay.
   - Client witness cross-checking: `k = 0` skips witness requests and sets `NotFresh(NoWitnesses)`. For `k ≥ 1`, only fresh, uncached HTTPS responses from configured witness origins count; cached or replayed signed responses do not count and produce `NotFresh(WitnessShortfall)` when fewer than `n − k + f + 1` witnesses (over total `n`) respond validly, per-witness malformed responses are discarded without aborting when `≥ n − k + f + 1` honest witnesses respond validly, pairwise equivocation abort at equal `tree_size`, fork abort via consistency proof on both `b.tree_size ≤ cp.tree_size` and `b.tree_size > cp.tree_size` (retaining `cp_log` in `C` when promoting `cp_assembled`), witness-assembled checkpoint healing a stale log `GET /checkpoint` cache (with fallback to `NotFresh(WitnessLag)` if tiles are withheld), persisting `freshness_status ∈ {Verified, NotFresh(...)}` without advancing `last_verified_sync_time` on any `NotFresh(...)` outcome (including `BudgetDeferred` and `WitnessLagDeferred`), retaining the encryption refusal across repeated deferrals and restarts after observing lag, and keeping cold-bootstrapped clients with `k ≥ 1` in `Unchecked` (for both `resolve_sender` and offline contact status) across any replayed `tree_size ≥ 0` until `last_verified_sync_time` exists.
   - Local resolution and own-key audit: global `ID` state resolving known contacts (`Active(_, None, _)` → `NoEncryptionKey`) and direct `id`-only detached-signature signers completely offline without conditional network requests, out-of-band `Revoke` overriding a censoring log without failing freshening, recipient deduplication, deferring `resolve_sender` until after full header, EOF trailer `σ_end`, `body_root` (when `L = 0`), and `msg_len = P` verification succeed on encrypted messages (rejecting spoofed unauthenticated `vk_S` in `manifest`), warning locally when a decrypted message matched `retained_stale_dks`, retaining `authorized_own_publishes` append-only so a compromised log replaying an owner's own legitimate past `Publish` triggers only a log-misbehavior alert rather than an `unreviewed_own_publishes` compromise alert, detecting two valid chained own-identity `Publish` events that rotate to an attacker `ek_M` and back to the original `ek` within one freshening, persisting an unreviewed alert and refusing §8.3.1 `Encrypt` (whether or not the sender is a recipient) and §8.3.3 `Sign` until explicit review even when the final `ek` matches, confirming a pending `Publish` only by its exact leaf hash, refusing §8.3.1 `Encrypt` by default on `NotFresh(WitnessLag)` and surfacing `NotFresh(...)` and `last_verified_sync_time` staleness across §8.3.1, §8.3.2, and §8.3.4.

## Appendix B. Security model and supporting arguments

This appendix summarizes the cryptographic assumptions and informal arguments supporting §2.3. A formal proof is outside the scope of this document.

### B.1 Cryptographic assumptions

- **EUF-CMA / SUF-CMA of `ML-DSA-87` [FIPS204]** in pure hedged mode against the adaptive quantum adversary of §2.2 (with adaptive chosen-message queries), with distinct pure-mode context strings separating every signing role across [MESSAGES.md](MESSAGES.md) and this document.
- **Collision resistance of `SHA-512` [FIPS180-4]** (full 64-byte output) against the quantum adversary, with pairwise prefix-free domain-separation labels separating all `hash:tlog:*`, `hash:kem-key`, and `hash:mldsa-key` inputs.
- **Constant-time secret execution on online protocol servers:** Online log servers and blind witnesses implement secret-bearing cryptographic operations (`log_sk`, `witness_sk`) in constant time with respect to secret inputs and draw fresh `RBG` randomness (§9).

### B.2 Argument sketches

- **Event authenticity without trusting logs or witnesses.** Every event tile delivers `u32`-framed raw self-contained events (`Publish` or `Revoke` with embedded `vk`), and clients run standalone verification (§4.1) and state-machine validation (§4.2) directly on every entry before updating `ID` (hashing raw `TLogLeaf(ev)` and ignoring any invalid or malformed entries `≤ MAX_TILE_ENTRY_SIZE` injected by a compromised log). Under `ML-DSA-87` adaptive unforgeability, no adaptive adversary—even in collusion with the log operator and every witness—can fabricate `Publish` or `Revoke` for an honest `id`.
- **Information-theoretic contact-list lookup privacy.** Every read artifact fetched by a client (`GET /checkpoint`, `/tile/entries/...`, `/tile/{level}/{index}`, and witness `GET /checkpoint/{log_id}`) is selected independently of contacts. Range requests reveal the cached prefix length to the serving endpoint, which can infer the previous sync position within the starting tile. The offset depends only on public framed entries and local sync progress. Cache use and retries MUST be independent of contacts. Because clients retain the complete reduced global state map `ID` locally and never trigger network lookups conditioned on decryption, detached-signature verification, or contact addition, the client's network view is statistically independent of its contact list—even against an adaptive malicious log operator, CDN, compromised witness, or active write-side adversary across unlimited epochs and log growth.
- **Non-omission, split-view resistance, and selective-freeze detection.** A range response authenticates no bytes on its own. The client checks the cached prefix against the committed frontier (§8.2) and makes no assumption about the server’s copy of that prefix. Every client streams new entries onto its local `≤ 4 KB` `log_frontier` and requires `FrontierRoot(log_frontier) = cp.log_root`, proving append-only consistency and complete non-omission across `[old_size, cp.tree_size)` under `SHA-512` collision resistance without relying on witnesses. Every blind witness (§6.2) checks `log_sig`, serializes updates per log, verifies RFC 9162 consistency from its durably committed `last_checkpoint_body`, and atomically commits (under a durable CAS precondition on `last_checkpoint_body`) before signing. Under `ML-DSA-87` adaptive unforgeability and `SHA-512` collision resistance, whenever every quorum accepted by Client A and every quorum accepted by Client B share at least one witness that remains honest (and retains its durable state) across **both** checkpoints' cosigning times (`2k − n > f` for symmetric `k`-of-`n` policies against `f` compromised witnesses, §6.1), that shared honest witness refuses to cosign conflicting forks. Requiring clients with `k ≥ 1` to stay `Unchecked` until `last_verified_sync_time` exists and cross-checking at least `n − k + f + 1` reachable trusted witnesses (over total `n`) through fresh HTTPS connections and uncached requests to their origins guarantees intersecting at least one honest witness from any newer valid quorum (`k − f` honest witnesses), detecting selective freezing and historical checkpoint replay (`tree_size ≥ 0`) while RFC 9162 consistency proofs on differing checkpoints catch forks. A replayable signed witness response would not supply this freshness guarantee.
- **Hardware-key hijack termination and bounded forward secrecy.** Because `Revoke` accepts transitions from `Absent` or `Active` (§4.2) and omits `seq` and `prev_hash`, a pre-generated `Revoke` certificate remains valid even after an adversary with signing-only access to a hardware `sk` publishes unauthorized `Publish` rotations at arbitrary higher sequence numbers. Each `Publish` increments `seq` by `+1` and chains to `prev_hash = TLogLeaf(prev_ev)` (re-checked atomically under honest logs' append locks, §7.3, and enforced monotonically by every client folding the tlog, §8.2). An owner comparing every standalone-valid own `Publish` in the verified event stream against its append-only `authorized_own_publishes` set detects an unauthorized intermediate rotation even when a later rotation restores the earlier `ek` (while ignoring replayed previously authorized events as log misbehavior rather than own-key compromise); a persistent alert blocks further encryption or signing under the identity until review. Once senders complete a witness-verified freshening and the owner deletes old `(d, z)` seeds, messages encrypted to retired `ek`s cannot be decapsulated even if the owner's remaining `dk`s or `sk` are compromised later ([MESSAGES.md](MESSAGES.md) Appendix C).
- **Adaptive remote-timing and concurrency resilience on online protocol servers.** Hedged pure-mode signing with fresh `RBG` randomness (§9), witness cosignature caching (§6.2), and constant-time secret-bearing operations on log servers and blind witnesses (§9) mitigate remote signing-timing attacks on `log_sk` and `witness_sk`, while per-log witness serialization with durable CAS pre-signing commits (§6.2) and atomic log append locks (§7.3) prevent concurrent online requests from inducing split-view signatures or invalid transitions.
