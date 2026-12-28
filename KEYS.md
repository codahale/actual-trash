# Actual Trash — Key Distribution Protocol Design

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## Contents

- [1. Goals and design overview](#1-goals-and-design-overview)
- [2. Threat model and security targets](#2-threat-model-and-security-targets)
- [3. Primitives and conventions](#3-primitives-and-conventions)
- [4. Key events and state machine](#4-key-events-and-state-machine)
- [5. Transparency log and verifiable prefix map](#5-transparency-log-and-verifiable-prefix-map)
- [6. Checkpoints and verifying witnesses](#6-checkpoints-and-verifying-witnesses)
- [7. Network protocol](#7-network-protocol)
- [8. Local state and Messages integration](#8-local-state-and-messages-integration)
- [9. Randomness and constant-time execution](#9-randomness-and-constant-time-execution)
- [10. Versioning](#10-versioning)
- [11. References](#11-references)
- [Appendices A–B](#appendix-a-test-vectors): [Test vectors](#appendix-a-test-vectors) · [Security model and supporting arguments](#appendix-b-security-model-and-supporting-arguments)

## 1. Goals and design overview

Actual Trash's message protocol ([MESSAGES.md](MESSAGES.md)) assumes senders and receivers already hold trusted `ML-DSA-87` identity keys (`vk`, identified compactly by 64-byte `id = pkh_mldsa(vk)`) and `ML-KEM-1024` confidentiality keys (`ek`, `dk`). This document specifies the key distribution layer on top of [MESSAGES.md](MESSAGES.md): how participants publish and rotate short-term `ML-KEM-1024` encapsulation keys for bounded forward secrecy, revoke or burn long-term `ML-DSA-87` identities, and synchronize key state asynchronously over a verifiable post-quantum transparency log.

- **Offline-first asynchronous operation.** Encrypting, decrypting, and verifying messages and detached signatures for tracked contacts operate offline against the client's locally cached, verified prefix of key state. Synchronizing with a key log ("freshening") is an independent, asynchronous operation (with optional online status checks for `Unchecked` detached-signature signers and strictly offline handling for encrypted-message decryption, §8.3); real-time interactive key agreement belongs on protocols such as TLS or MLS.
- **Post-quantum only.** All signatures—user identities, log checkpoints, and witness cosignatures—use `ML-DSA-87` [FIPS204], and user confidentiality keys use `ML-KEM-1024` [FIPS203] as in [MESSAGES.md](MESSAGES.md).
- **Minimal metadata.** A participant's identity at this layer is purely its 64-byte hash `id = pkh_mldsa(vk)` (matching [MESSAGES.md](MESSAGES.md) §4.2). Public events carry no human-readable names, timestamps, validity windows, device identifiers, or revocation reasons. Human-readable names live solely in each user's secret local trust map.
- **Bounded forward secrecy without trusted clocks.** Each identity exposes at most one active `ek` at a time, rotates on a coarse schedule (recommended roughly monthly, §8.1), and retains a small bounded set of old `dk`s locally to decrypt messages from senders with stale prefixes. Rotating to a new `ek` (including after a suspected `dk` compromise) and later deleting old `dk`s bounds exposure without timestamps or validity windows.
- **Hardware-friendly long-term identities.** `ML-DSA-87` keys are expected to be hardware-backed (accessible for signing messages and key updates, though potentially non-exportable). All signed event transcripts are compact (64 or 200 bytes), pre-generated revocation certificates omit `seq` so they remain valid indefinitely, and `Revoke` immediately terminates an `Active` identity even after unauthorized `Publish` rotations when key material cannot be exported to burn it.
- **Zero-trust authenticity and upfront non-omission.** Every bucket lookup returns self-verifying events (`ML-DSA-87` signatures with embedded `vk`, or canonical `(ρ, s_1, s_2)` burn proofs), so even a colluding log and witness quorum cannot forge keys, revocations, or burns. Verifying witnesses independently replay the append-only log and cosign both the log root and the deterministic prefix-map root, blocking split views and omissions up front.
- **Private, CDN-friendly lookups at global scale.** Clients query hash-prefixed buckets over HTTPS with binary wire formats, deterministic anti-de-anonymization bucket depths, immutable static tiles, and a cryptographically verified unchanged-bucket fast path.

### 1.1 Design overview

The specification spans three coupled parts of one layer:

1. **Key events and state machine (§4).** Three self-contained, fixed-size binary identity events govern all public state:
   - `Publish`: embeds `vk` and sets `id = pkh_mldsa(vk)`'s active `ek` with a strictly incrementing per-identity sequence number `seq` (`0, 1, 2, …`) hash-chained via `prev_hash` (`0^64` at `seq = 0`, else `MapVal(prev_ev)`).
   - `Revoke`: embeds `vk` and immediately revokes `id = pkh_mldsa(vk)` (omitting `seq` so pre-generated revocation certificates stay valid indefinitely).
   - `Burn`: publishes the canonical secret lattice material `(ρ, s_1, s_2)` (with minimal-magnitude canonical `s_2`) alongside `id`, publicly proving total compromise of `id` with no signature required—derivable identically from a leaked 32-byte FIPS 204 seed `ξ`, an expanded FIPS 204 secret key `sk`, raw `(ρ, s_1, s_2)`, or `(vk, s_1)` (§4.1).

   Identity states advance along a strictly monotonic three-tier ladder: `Absent / Active → Revoked → Burned`. `Burn` overrides every prior state (including `Revoked`), and `Revoke` overrides `Absent` and `Active`.

2. **Transparency log, verifiable prefix map, and HTTPS protocol (§§5–7).** A log server maintains an append-only RFC 9162 compact Merkle tree (`tlog`) of raw events alongside a single compressed binary Merkle Prefix Tree deterministically folded from the tlog (mapping each 64-byte `id` to its winning event). One `ML-DSA-87`-signed checkpoint commits to `(pkh_mldsa(log_vk), tree_size, log_root, id_count, map_root)`. Verifying witnesses stream raw event tiles, validate every event, reproduce both roots independently, cosign the checkpoint, and expose their latest cosigned checkpoint (`GET /checkpoint/{log_id}`) so clients can detect selective freezing and align on a shared `tree_size` without trusted clocks. Each client is configured locally with a single log `(log_url, log_vk)` and its own trusted witness set, verifies witnessed checkpoints (cross-checked against or assembled from witnesses) and tlog consistency proofs, and fetches immutable hash-prefixed bucket proofs (`GET /bucket-proof/...`, ~1.5 KiB) before fetching full buckets (`GET /bucket/...`) only when a bucket is uncached, gains a newly tracked `id`, or its `subtree_hash` changed, at a deterministic depth `bucket_depth(id_count)` (targeting 32–64 entries per bucket). All three event types use a single 1-step submission endpoint (`POST /submit/event`), with clients performing a two-phase `Revoke` (wait for witness confirmation) → `Burn` submission when burning unrevoked keys; `Publish` uses the identity owner's `ML-DSA-87` signature as a non-interactive statement of possession (following [RFC9883]) alongside [MESSAGES.md](MESSAGES.md) §2.4 key binding, avoiding any online `ML-KEM` decapsulation oracle.

3. **Abstract local state and [MESSAGES.md](MESSAGES.md) integration (§8).** Local storage formats and encryption at rest are left to implementations. Logically, a client holds its own identity key, optional pre-generated `Revoke` cert, local `dk` set, locally configured log `(log_url, log_vk)` and trusted witness policy, verified checkpoint and bucket hashes, optional locally imported out-of-band `Revoke`/`Burn` events, and a secret nickname map pinning each contact's 64-byte `id`. Decrypting and verifying surface the distinction between *"revoked"* and *"burned"* to the local user.

### 1.2 Operations

1. **Key lifecycle publication (§§4, 7.3):** Publish/rotate an active `ek` (`Publish`), revoke an identity (`Revoke`, live or pre-generated), or burn a compromised identity (`Burn` from `ξ`, expanded `sk`, `(ρ, s_1, s_2)`, or `(vk, s_1)`).
2. **Asynchronous freshening (§§6, 7.2, 8.2):** Fetch the latest witnessed checkpoint from the configured log, verify witness quorum and tlog consistency from the prior checkpoint, and refresh hash-prefixed buckets for tracked contacts and local identities.
3. **Witness cosigning (§§6.2, 7.4):** Replay new event tiles, strictly validate every event and state transition, recompute `(log_root, id_count, map_root)`, and cosign matching checkpoints.
4. **Offline [MESSAGES.md](MESSAGES.md) operations (§8.3):** Resolve recipient `(id_R, active_ek)` targets for encryption, enforce active signing-identity checks for encryption and detached signing, and enforce sender `id_S = pkh_mldsa(vk_S)` status checks during decryption and detached signature verification.

### 1.3 Non-goals

- Online or interactive key exchange, per-message forward secrecy, or group key management (use TLS or MLS).
- Human-readable global directories, usernames, profile metadata, key discovery / out-of-band identity verification, in-band identity succession or transfers, or web-of-trust endorsements.
- Multi-device key management or device identifiers.
- Trusted timestamps, signed key expiration / validity windows, or pre-published future key bundles.
- On-disk serialization, secret-key storage formats, or encryption at rest for local client state.
- Spam/DoS controls (rate limiting, authentication, proof-of-work / hashcash) and transport-layer anonymity (OHTTP, Tor, proxies)—both are out of scope of the core wire protocol and strongly recommended for deployments (§2.5).
- Hiding public write-side log activity (event insertion order and rotation cadence), non-secret operational or CDN cache timing, offline client timing, or local and physical side channels (§§2.2, 2.5).
- Multi-log contact routing, federation, or consensus across distinct logs (each client/deployment configures a single log `(log_url, log_vk)` without locking the ecosystem to a single global provider; cross-log federation is out of scope).
- Resilience to a broken `RBG` (§9).

## 2. Threat model and security targets

This section states the adversarial model, security targets, and known limitations of the key distribution layer. Appendix B collects the supporting cryptographic arguments.

### 2.1 Actors and keys

- **Participant (`id`, `vk`, `sk`, `ek`, `dk`):** An individual with an `ML-DSA-87` identity key pair `(vk, sk)` (generated from a 32-byte FIPS 204 seed `ξ`), identified compactly by its 64-byte identity `id = pkh_mldsa(vk)` (§3.1), and holding zero or more `ML-KEM-1024` decapsulation key seeds `(d, z)` (with encapsulation keys `ek`). As in [MESSAGES.md](MESSAGES.md) §2.1, honest `ML-DSA-87` and `ML-KEM-1024` keys are generated independently from `RBG`.
- **Log operator (`log_vk`, `log_sk`):** Operates an HTTPS server that validates submissions, appends events to the tlog, computes the prefix map, signs checkpoints with `ML-DSA-87`, and serves tiles and buckets. Each client/deployment configures its single log's `(log_url, log_vk)` locally.
- **Verifying witness (`witness_vk`, `witness_sk`):** Independently streams raw event tiles from one or more configured logs (each pinned as `(log_url, log_vk)`), verifies every event and state transition, reproduces `(log_root, id_count, map_root)`, and cosigns checkpoints with `ML-DSA-87`. Each client configures its own trusted witness set and quorum policy locally; a log operator does not choose a client's witnesses.
- **Auditor / monitor:** Any third party or key owner that streams raw event tiles from the tlog to independently verify state folding or monitor for unexpected events affecting its own keys.
- **Outside observer:** Sees all public log tiles, checkpoints, bucket responses, and network traffic metadata (timing, IP addresses, sizes, and shared CDN/proxy cache timing).

### 2.2 Adversary behavior and observations

As in [MESSAGES.md](MESSAGES.md) §2.2, the adversary knows the protocol and all public keys, may perform quantum computation, and interacts classically and **adaptively** with honest participants, logs, witnesses, and network intermediaries—adapting each key choice, event submission, query, cosign request, corruption, and network action to all earlier observations. The adversary may:

- **Interact adaptively with online log and witness endpoints:** Submit arbitrary valid, malformed, forged, replayed, concurrent/racing, or out-of-order requests to any log endpoint (`GET` read paths and `POST /submit/event`) and the witness endpoint (`POST /cosign`). This includes racing competing state transitions, probing validation and state-transition responses, and (when controlling a log or network path) serving malformed, inconsistent, or delayed event tiles to witnesses during catch-up.
- **Interact adaptively with honest participants and keys:** Generate arbitrary adversarial `ML-DSA-87` and `ML-KEM-1024` keys (including prefix-colliding keys), induce or observe honest participants' key lifecycle events and freshening requests, and adapt subsequent actions to observed states.
- **Perform remote timing and cache-timing measurements:** Measure response latencies, HTTP status codes, and shared CDN/proxy cache timing across adaptive requests to online log servers, verifying witnesses, and any online service that exposes signing operations under a participant's `sk`.
- **Adaptively compromise the log operator:** Compromise `log_sk` and all server state at any point—including after clients have verified earlier checkpoints—attempting to forge user events, omit admitted events from buckets, censor submissions (including harvesting a submitted `Burn` to forge `Publish`), alter `bucket_depth`, present conflicting checkpoints (split views) to different clients or witnesses, **selectively freeze** targeted clients on an older genuine witnessed checkpoint even after admitting newer `Publish`/`Revoke`/`Burn` events and advancing the log for witnesses and other clients, or **tag `GET /checkpoint` responses** with unique per-client witnessed `tree_size` values to correlate subsequent bucket queries across OHTTP/Tor/proxies.
- **Adaptively compromise witnesses:** Compromise a subset of witnesses over time based on prior observations. Per-client upfront safety (non-omission of newly admitted events and valid map folding for a checkpoint) assumes fewer than that client's configured witness quorum are compromised at the time that checkpoint is cosigned. Cross-client split-view resistance between two clients additionally assumes **quorum intersection**: every witness quorum accepted by one client and every witness quorum accepted by the other share at least one witness that remains **honest (uncompromised and retaining its durable `last_checkpoint_body`) across both checkpoints' cosigning times** (otherwise a malicious log can present conflicting forks to witness sets whose only overlap is compromised at the second cosigning; for symmetric `k`-of-`n` policies tolerating `f` compromised witnesses, this requires `2k − n > f`, §6.1). Returning clients that have already verified an earlier checkpoint still detect post-hoc tlog forks (via RFC 9162 consistency proofs), `id_count` shrinkage/inflation, and rollback or un-revocation/un-burning of any previously observed `id` state (via local state monotonicity, §§6.1, 8.2) even if the witness quorum is adaptively compromised later; however, detecting omission of brand-new, never-before-seen events in `map_root` relies on witness quorum honesty at cosigning time (or auditors replaying the tlog), and a fresh client bootstrapping after quorum compromise has no prior `old_cp` and cannot detect a split view relative to earlier clients. Authenticity targets hold unconditionally even if the log operator and *all* witnesses collude from the start.
- **Adaptively compromise user keys:** Compromise individual `ML-KEM` decapsulation keys `dk` (without compromising `sk`), or compromise an identity's `ML-DSA-87` signing capability at any point—including after observing earlier honest rotations or messages—via any of three realistic modes:
  1. **Signing-only access** to a non-exportable hardware token holding `sk`,
  2. **Seedless secret-key extraction** of the expanded 4,896-byte FIPS 204 `sk` (or its secret lattice vectors `(ρ, s_1, s_2)`) without the 32-byte seed `ξ` (e.g., from a process memory dump, expanded-key export, or an adversary intentionally expanding `ξ → sk` and leaking `sk` without `ξ`), or
  3. **Full seed extraction** of the 32-byte FIPS 204 seed `ξ`.
- **Actively control the network across all links:** Intercept, delay, drop, replay, or reorder network traffic between clients and logs, between logs and witnesses, and through CDNs or proxies (causing clients to operate on stale prefixes, delaying witness catch-up, or correlating traffic metadata).

**Timing and side-channel boundary:** Remote execution-timing attacks against secret-bearing cryptographic operations on online server endpoints (log servers and verifying witnesses, plus any online service exposing signing operations for `sk`) are **in scope** (§§2.3, 2.5, 9). By contrast, **local and physical side channels** (such as power, electromagnetic, fault injection, or co-resident microarchitectural/cache attacks), **non-secret operational and structural timing** (such as bucket sizes, public validation stages, or witness catch-up latency), **offline client operation timing** ([MESSAGES.md](MESSAGES.md) §2.5), and **server availability/DoS** remain outside the cryptographic threat model (§2.5).

### 2.3 Security targets

1. **Event authenticity (unconditional against adaptive adversaries and log + witness collusion).** Even against an adaptive adversary that interacts with honest participants and compromises the log operator and *every* witness, a client should accept a `Publish` or `Revoke` event for an honest identity `id = pkh_mldsa(vk)` only if `vk`'s signing key produced it, and `Burn` for `id` only given canonical secret lattice vectors `(ρ, s_1, s_2)` with `‖s_1‖_∞, ‖s_2‖_∞ ≤ 2` and minimal-magnitude `s_2` (§4.1) generating `vk` with `pkh_mldsa(vk) = id`.
2. **Rollback protection for `ek` updates and identity states.** For an honest identity `id`, an adaptive adversary should not be able to replay or race an older valid `Publish` event to revert `id` to an earlier `ek`, nor un-revoke or un-burn a previously observed `id`: `seq` advances by exactly `+1` from `0` and each `Publish` hash-chains to `MapVal(prev_ev)` via `prev_hash` (§4.1), logs re-check §4.2 atomically under the append lock (§7.3), witnesses verify every transition (§6.2), and returning clients enforce strict local monotonicity against previously log-verified state for every tracked `id` (§8.2)—catching rollback and un-revocation/un-burning of previously observed keys even under log + witness collusion.
3. **Upfront non-omission, split-view resistance, and selective-freeze resistance.** Under an honest witness quorum for a client (fewer than its configured quorum compromised when a checkpoint is cosigned), a malicious log operator cannot adaptively omit any admitted event from a bucket response or serve a `map_root` that disagrees with the tlog fold. Between any two clients whose accepted witness quorums share at least one witness that remains honest (and retains durable state) across **both** checkpoints' cosigning times (requiring `2k − n > f` for symmetric `k`-of-`n` policies against `f` compromised witnesses, §6.1), a malicious log cannot present conflicting checkpoints (split views). When clients cross-check or assemble checkpoints via trusted witnesses' `GET /checkpoint/{log_id}` endpoints (§§7.4, 8.2), a malicious log also cannot **selectively freeze** a client on an older witnessed checkpoint while advancing the log for at least one reachable honest witness—without requiring trusted clocks or timestamps. Furthermore, once a returning client accepts a checkpoint at `old_tree_size`, it rejects any later checkpoint that violates `id_count` bounds (§6.1), fails an RFC 9162 consistency proof from `old_log_root`, or regresses any previously log-verified `id` state (§8.2)—catching tlog forks, `id_count` manipulation, and rollback of previously observed keys even if the witness quorum is adaptively compromised later (whereas upfront non-omission of brand-new, never-before-seen events in `map_root` and fresh-client bootstrapping rely on quorum honesty at cosigning time).
4. **Hardware-key hijack recovery (`Active → Revoke → Burn`).** If an adversary adaptively gains signing-only access to a non-exportable hardware `sk` and publishes unauthorized `Publish` rotations, the owner's pre-generated `Revoke` certificate (which omits `seq` and `prev_hash`) remains admissible at any `seq` and immediately terminates `id` as `Revoked`. Because `Publish` hash-chains via `prev_hash = MapVal(prev_ev)` (§§4.1–4.2), a single honest rotation with a fresh random `ek` cryptographically invalidates any dormant future `Publish` events pre-signed during a transient signing-only compromise. Publishing `Burn(id, ρ, s_1, s_2)` always remains admissible and overrides `Absent`, `Active`, and `Revoked`—whether derived from `ξ`, expanded `sk`, raw `(ρ, s_1, s_2)`, or `(vk, s_1)`—and clients follow a two-phase `Revoke` (wait for witness confirmation) → `Burn` submission procedure (§7.3) so a censoring malicious log cannot harvest a submitted `Burn` to append unauthorized `Publish` events. Timely detection of unauthorized events on `id` relies on the owner (or a monitor) periodically auditing `id` on the log (§§2.5, 8.2).
5. **Bounded forward secrecy.** Adaptively compromising a `dk` exposes only messages encapsulated to its `ek`. Once the owner publishes a new `ek` via `Publish` (recommended roughly monthly, §8.1), senders freshen, and the owner deletes old `dk`s, past messages encrypted under deleted `dk`s remain confidential against future adaptive compromise of the owner's remaining `dk`s or `sk`. If a `dk` is suspected compromised, the owner rotates to a fresh `ek` via `Publish` immediately and deletes the compromised `dk`.
6. **Lookup k-anonymity (preventing zero-cost depth manipulation).** Because `bucket_depth(id_count)` is a deterministic function of the witnessed `id_count`, a malicious log operator cannot arbitrarily shrink bucket depths below the deterministic target (~32–64 entries) without appending corresponding Sybil identities to the public tlog. However, under `ML-DSA-87`, fabricating Sybil identities (including ordinary `Publish` `seq = 0` events as well as `Absent → Burned` events) is computationally cheap, so a malicious log operator willing to bloat the public tlog can still dilute real-user k-anonymity toward `~1` without producing abnormal event-type ratios—detectable only via aggregate registration volume or growth anomalies (§2.5).
7. **Remote timing resistance for secret operations (implementation-dependent).** Adaptive remote timing measurements against honest log servers, verifying witnesses, or online signing services should not reveal secret signing keys (`log_sk`, `witness_sk`, `sk`). Because wire formats alone cannot enforce execution timing, this target combines protocol-level hedged signing randomness and witness cosignature caching (§6.2) with normative constant-time implementation requirements for secret-bearing operations on online endpoints (§§2.5, 9; Appendix B.1).

### 2.4 Non-repudiation of burns and statement of possession

- **Anonymous sidewalk burns (seed or seedless) and two-phase submission.** Any party holding a leaked 32-byte FIPS 204 seed `ξ`, a leaked expanded 4,896-byte FIPS 204 `sk`, leaked secret lattice vectors `(ρ, s_1, s_2)`, or `(vk, s_1)` can deterministically derive `vk`, compute `id = pkh_mldsa(vk)`, normalize `s_2` to its unique minimal-magnitude vector (§4.1), and construct the unique canonical `Burn` event (as well as a valid `Revoke` event) for `id` without possessing any other key. An adversary cannot suppress third-party sidewalk burns by expanding `ξ → sk` and leaking only `sk`. When submitting `Burn` to a log for an identity not yet witness-confirmed `Revoked`, clients MUST first submit `Revoke` and wait for witness confirmation before transmitting `Burn` (§7.3) so a malicious log cannot censor `Burn` and harvest `(ρ, s_1, s_2)` to append unauthorized `Publish` events. Because `Burn` publicly exposes a working `ML-DSA-87` signing key, it MUST NOT be used for routine key retirement or unconfirmed compromise (§2.5).
- **Signed statement of possession for `Publish` (no online KEM PoP).** Because `ML-KEM-1024` cannot sign and an interactive decapsulation challenge-response would expose clients to a cross-protocol decapsulation oracle, require server-side PoP secrets, and prevent replaying `Publish` across mirror logs after deleting old `dk`s, `Publish` uses the identity owner's `ML-DSA-87` signature as a non-interactive statement of possession (following the dual-key attestation model of [RFC9883]). Explicit key binding in [MESSAGES.md](MESSAGES.md) §2.4 binds every recipient entry to `(id_R, pkh_kem(ek_R))`, so an adversary copying another user's `ek` into its own `Publish` cannot misbind, redirect, or decrypt messages—it only makes messages encrypted to its own `(id_M, ek)` undecryptable. Clients generating `Publish` MUST derive `ek` locally from a freshly generated `(d, z)` seed pair rather than signing arbitrary external `ek` bytes.

### 2.5 Known limitations

**Availability, monitoring, and abuse:**
- **Log censorship.** Neither tlog proofs nor verifying witnesses can force a malicious log operator to admit a submitted event (such as a `Revoke` or `Burn`). Because all three event types are self-contained and carry no log identifier, users can distribute a censored `Revoke` or `Burn` out of band for direct local import (§8.1). To prevent a censoring malicious log from harvesting a submitted `Burn`'s `(ρ, s_1, s_2)` to forge `Publish` events on the witnessed log, clients MUST submit `Revoke` first and wait for witness confirmation before submitting `Burn` (§7.3); if the log censors `Revoke`, clients MUST NOT send `Burn` to that log.
- **Owner monitoring for unauthorized events.** Neither logs nor verifying witnesses can distinguish a legitimate signature from one produced via hijacked signing access to a user's `sk` (e.g., unauthorized hardware-token access). Discovering an unauthorized `Publish` on `id_self` in time to revoke or burn relies on the key owner—or an auditor/monitor—periodically freshening and auditing `id_self` (§8.2).
- **Client staleness, selective freezing, and eclipse.** Because this is an offline asynchronous protocol with no trusted timestamps, an adversary blocking a client's access to both the log and its witnesses keeps the client on a stale prefix—potentially causing it to encrypt to a rotated `ek` or accept messages from a recently revoked/burned `id` until it freshens. Without witness-independent checkpoint discovery, a malicious log operator could also **selectively freeze** an unblocked client by serving an older genuine witnessed checkpoint (e.g., `tree_size = N − 1` right before a contact's `Revoke` or `Burn`) while advancing the log to `N` for witnesses and other clients. Querying trusted witnesses' `GET /checkpoint/{log_id}` endpoints (§§7.4, 8.2) detects selective freezing whenever at least one honest witness is reachable. Similarly, delaying or disrupting tile traffic between a log and its witnesses can stall witness cosigning until connectivity is restored.
- **Sybil dilution and bucket-stuffing DoS.** Because `ML-DSA-87` key derivation is fast, an adversary can register many dummy identities to inflate `id_count` (diluting real-user k-anonymity per bucket) or grind targeted identities whose `map_key(id)` (§5.2) collides with a victim's bucket prefix and submit dummy events (`8,860`-byte `Publish`, `7,220`-byte `Revoke`, or `1,537`-byte `Burn` events) to bloat that bucket. In particular, grinding does not even require running `ML-DSA-87.KeyGen_internal(ξ)` per trial: an adversary can fix `ρ` once (precomputing `A = ExpandA(ρ)`), set `s_2 = 0`, and incrementally walk `s_1` (`‖s_1‖_∞ ≤ 2`) by changing one coefficient per step—updating `t` with a single vector addition before hashing `vk` to `map_key(id)`—to produce valid `Publish`, `Revoke`, or `Burn` events at hundreds of thousands of trials per second per CPU core. Log operators SHOULD deploy abuse and DoS mitigations (such as rate limiting, proof-of-work / hashcash, or admission policies) at the HTTP/submission layer to defend honest logs against external spammers; note that HTTP submission controls do not prevent a **malicious log operator** from injecting Sybil entries directly into its own tlog to dilute real-user k-anonymity toward `~1`. In particular, a malicious log operator need not inject `Absent → Burned` entries: using the same fixed-`ρ` walk over `s_1` together with arbitrary valid 1,568-byte `ek` values (without running `ML-KEM.KeyGen`), it can inject ordinary `Publish` (`seq = 0`) Sybil entries that keep `Publish`/`Revoke`/`Burn` event-type ratios completely normal, leaving only aggregate registration volume or growth anomalies as a signal to auditors.

**Privacy, timing, and side channels:**
- **Public write-side activity metadata.** Although events carry no human-readable names or timestamps, the append-only tlog is globally public: any observer streaming event tiles can observe relative event insertion order, per-identity `ek` rotation cadence (`seq`), and revocation or burn activity across the log.
- **Cross-bucket query correlation, `tree_size` tagging, traffic metadata, and CDN cache timing.** Repeatedly refreshing the same set of bucket prefixes from one network origin allows the log operator or CDN to correlate those buckets as one user's contact set and link `Publish` submissions to lookup activity. Furthermore, because `/bucket-proof/{tree_size}/...` and `/bucket/{tree_size}/...` embed `{tree_size}` in the path, a malicious log operator serving origin-personalized `GET /checkpoint` responses can hand each caller a unique valid witnessed `tree_size` and correlate all of that caller's subsequent bucket queries even across unlinkable OHTTP, Tor, or proxy circuits (and link sessions via consistency-proof tile indices). In addition, because `/bucket-proof`, `/bucket`, and `/tile` responses are immutable and CDN-cacheable, an adversary probing the same CDN edge can use cache-hit vs. cache-miss timing to infer whether specific bucket prefixes were recently queried. Clients SHOULD pair transport-layer privacy mechanisms (such as Oblivious HTTP [RFC9458], Tor, or shared proxies) with shared checkpoint alignment (obtaining checkpoints from a shared-cache `GET /checkpoint` or directly from witnesses' `GET /checkpoint/{log_id}`, §§7.2, 7.4, 8.2).
- **Timing and side channels.** Online log and witness endpoints mitigate remote timing attacks on secret-bearing operations via constant-time implementations, witness cosignature caching (§6.2), and fresh `RBG` hedged signing randomness (§9); note that `ML-DSA-87` signing [FIPS204] executes a variable-iteration rejection-sampling loop, so timing resistance relies on constant-time per-iteration execution (avoiding secret-dependent branches across the rejection checks) combined with fresh hedged randomness per call. Deployments that also expose a participant's `sk` to online timing measurements MUST apply the same constant-time `ML-DSA-87` implementation across both this layer and [MESSAGES.md](MESSAGES.md) (which treats offline client operation timing as out of scope, [MESSAGES.md](MESSAGES.md) §2.5). Outside secret-bearing operations, public and structural timing remains observable over the network—including HTTP validation vs. state-conflict stages (`400`, `404`, `409`), event tag/size processing, bucket sizes, CDN cache timing (above), and witness catch-up latency (`200 OK` vs. `202 Accepted` and tile-fetch/folding time). Local and physical side channels (power, electromagnetic, fault injection, or co-resident microarchitectural/cache attacks) and offline client operation timing remain outside this protocol's threat model (see [MESSAGES.md](MESSAGES.md) §2.5); nonetheless, because rejecting a non-matching encrypted message of size `≥ ~8.4 MiB` scans up to `MAX_RECIPIENTS = 4,096` candidate entries against every locally retained `dk` ([MESSAGES.md](MESSAGES.md) §§2.5, 6.2), participants SHOULD rotate `ek` coarsely (recommended roughly monthly) and keep retained stale `dk` counts small (§8.1) to avoid excessive rejection CPU cost and large rejection-vs-acceptance latency gaps.
- **Local vs. remote rejection exposure and decryption-triggered lookups.** Distinguishing *"sender revoked"* and *"sender burned"* on encrypted messages MUST be surfaced only to the local user. Exposing distinct rejection causes to remote or unauthenticated callers—or automatically initiating network log lookups (especially isolated single-bucket lookups for `id_S`) conditioned on encrypted-message header verification succeeding for an `Unchecked` sender (§8.3)—violates the opaque-rejection guidance of [MESSAGES.md](MESSAGES.md) §2.5 and leaks sender anonymity ([MESSAGES.md](MESSAGES.md) §2.3).

**Event and key semantics:**
- **No retroactive validity after revocation or burn.** Because neither [MESSAGES.md](MESSAGES.md) nor this protocol carries trusted timestamps, revoking or burning `id` invalidates *all* messages and detached signatures from `id`, including ones created before the event. Applications MUST clearly distinguish *"revoked"* from *"burned"* to the local user (§8.3). For encrypted messages (where signcryption couples decryption and sender verification), local interactive clients SHOULD allow intentionally disabling sender identity status checks to recover historical messages without authenticity or integrity guarantees (§8.3).
- **Public key disclosure in `Burn` and non-exportable hardware keys.** Because `Burn` publishes `(ρ, s_1, s_2)` with minimal-magnitude `s_2` (§4.1), any leaked seed `ξ`, expanded `sk`, `(ρ, s_1, s_2)`, or `(vk, s_1)` suffices to burn `id` without requiring seed retention—and **simultaneously publishes a working `ML-DSA-87` signing key for `id` to the entire public tlog**. Any third party scraping the tlog can forge arbitrary [MESSAGES.md](MESSAGES.md) messages and detached signatures under `id`, which stale, offline, or eclipsed verifiers that have not yet freshened past the `Burn` will accept as `Valid`. Owners MUST NOT use `Burn` for routine key retirement or unconfirmed compromise (use `Revoke` instead), and clients MUST complete witness-confirmed `Revoke` before submitting `Burn` to a log (§7.3). Only an identity whose key material is strictly non-exportable in hardware (with no offline backup of `ξ` or `sk`) cannot be burned by its owner—in which case pre-generated `Revoke` certificates still terminate it, and if `ξ`, `sk`, `(ρ, s_1, s_2)`, or `(vk, s_1)` is ever extracted, any holder can submit `Burn`.
- **No separate `ek` burn event.** Compromised `ML-KEM-1024` decapsulation keys are recovered by publishing a fresh `ek` via `Publish` and deleting the compromised `dk` locally; a third party who discovers a leaked `ML-KEM` seed without the owner's `sk` cannot independently revoke that `ek` on the log.
- **Cross-deployment event replay.** Because key events carry no log identifier, reusing one identity across separate independent deployments/logs allows any party to replay `Publish`, `Revoke`, or `Burn` events from one deployment's log into another. Users participating in multiple deployments SHOULD use distinct identities per deployment (or treat separate logs as mirrors of one coherent `seq` history).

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
NAME                = "actual-trash"
TILE_WIDTH          = 256      ; 2^8 hashes or events per full tile
TARGET_BUCKET       = 32       ; target minimum average entries per bucket (32..64)
MAX_BUCKET_DEPTH    = 32       ; maximum prefix depth p (bits)
MAX_WITNESSES         = 256      ; maximum witness entries in WitnessedCheckpoint
MAX_INCLUSION_PROOF   = 64       ; maximum RFC 9162 inclusion proof hashes for u64 tree_size
MAX_CONSISTENCY_PROOF = 65       ; maximum RFC 9162 consistency proof hashes for u64 tree_size
MAX_TILE_LEVEL        = 7        ; maximum hash tile level L for u64 tree_size (2^(8·7) = 2^56)

; Domain-separation helpers (reusing MESSAGES.md §3.1)
Label(purpose)      = NAME ‖ "-v1 " ‖ purpose
pkh_mldsa(vk)       = SHA-512(NAME ‖ " hash:mldsa-key" ‖ vk)   ; unversioned, identical to MESSAGES.md §4.2
pkh_kem(ek)         = SHA-512(NAME ‖ " hash:kem-key"   ‖ ek)   ; unversioned, identical to MESSAGES.md §4.2
```

All `purpose` strings extend the pairwise prefix-free `<role>:<name>` hierarchy of [MESSAGES.md](MESSAGES.md) §3.1 and are pairwise prefix-free with every label in [MESSAGES.md](MESSAGES.md). All five `ML-DSA-87` signing roles below sign compact fixed-size transcripts (`64`, `200`, and `208` bytes), yielding pure-mode SHAKE256 `μ` input lengths of `160`, `297`, `305`, `308`, and `309` bytes—all disjoint from `ML-KEM-1024`'s `33`- and `1,600`-byte SHAKE256 inputs ([MESSAGES.md](MESSAGES.md) §B.4).

| Primitive | Label expression | Purpose |
|---|---|---|
| SHA-512 | `NAME ‖ " hash:mldsa-key"` | Verification-key hash `pkh_mldsa(vk)` for user identities (`id`), `log_vk`, and `witness_vk` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `NAME ‖ " hash:kem-key"` | Encapsulation-key hash `pkh_kem(ek)` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `Label("hash:tlog:empty")` | Empty tlog root `TLogEmpty` (§5.1) |
| SHA-512 | `Label("hash:tlog:leaf")` | Tlog event leaf hash `TLogLeaf` (§5.1) |
| SHA-512 | `Label("hash:tlog:node")` | Tlog internal node hash `TLogNode` (§5.1) |
| SHA-512 | `Label("hash:map:key")` | 512-bit prefix-tree key hash `map_key(id)` (§5.2) |
| SHA-512 | `Label("hash:map:empty")` | Empty prefix-tree node `MapEmpty` (§5.2) |
| SHA-512 | `Label("hash:map:val")` | Prefix-tree event value hash `MapVal` (§5.2) |
| SHA-512 | `Label("hash:map:leaf")` | Prefix-tree leaf hash `MapLeaf` (§5.2) |
| SHA-512 | `Label("hash:map:node")` | Prefix-tree internal node `MapNode` (§5.2) |
| ML-DSA | `Label("sig:key:publish")` | `Publish` signature context (§4.1) |
| ML-DSA | `Label("sig:key:revoke")` | `Revoke` signature context (§4.1) |
| ML-DSA | `Label("sig:log:checkpoint")` | Log operator cosignable checkpoint signature context (§6.1) |
| ML-DSA | `Label("sig:log:provisional")` | Log operator provisional inclusion-receipt signature context (§7.3) |
| ML-DSA | `Label("sig:log:witness")` | Witness checkpoint cosignature context (§6.1) |

Notation follows [MESSAGES.md](MESSAGES.md) §§3.1, 4.1 (including `ML-DSA-87` and `ML-KEM-1024` operations):
- `|x|` is the length of `x` in bytes; indexes and offsets start at zero. `x[a..b]` is a half-open slice (excludes index `b`); `x[a..]` slices from `a` to the end; `a..=b` is inclusive; `[a, b)` denotes a half-open integer interval.
- `u8`, `u16`, `u32`, `u64` are big-endian unsigned integers; `‖` denotes concatenation.
- `bit(x, d)` for a byte string `x` and `0 ≤ d < 8·|x|` is bit `(7 − (d mod 8))` of byte `x[⌊d / 8⌋]` (MSB-first ordering).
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
| `Burn` (tag `3`) | 1,537 (`1 + 64 + 32 + 672 + 768`) |
| **Log, checkpoints, and tiles (§§5–7)** | |
| `checkpoint_body` | 208 (`64 + 8 + 64 + 8 + 64`) |
| Cosign request (`checkpoint_body ‖ log_sig`) / provisional receipt checkpoint (`checkpoint_body ‖ provisional_sig`) | 4,835 (`208 + 4,627`) |
| Witness latest checkpoint (`checkpoint_body ‖ log_sig ‖ witness_sig`, §7.4) | 9,462 (`208 + 4,627 + 4,627`) |
| Witness cosignature entry (`pkh_mldsa(witness_vk) ‖ witness_sig`) | 4,691 (`64 + 4,627`) |
| `WitnessedCheckpoint` with `w` witnesses (`0 ≤ w ≤ 256`) | `4,837 + 4,691·w` (e.g., 23,601 for `w = 4`) |
| Full hash tile (256 hashes) | 16,384 (`256 × 64`) |

## 4. Key events and state machine

All key-distribution state is derived deterministically by folding an ordered sequence of self-contained binary **key events**. Every event begins with a 1-byte type tag (`1..=3`) and has an exact fixed byte length determined by its tag. No event carries a log identifier, timestamp, or freeform metadata.

Each event `ev` identifies a unique 64-byte participant identity `event_id(ev)`:
- For tag `1` (`Publish`) and tag `2` (`Revoke`), the 2,592-byte `ML-DSA-87` verification key `vk` lies at `ev[1..2593]`, and `event_id(ev) = pkh_mldsa(ev[1..2593])`.
- For tag `3` (`Burn`), the 64-byte identity lies directly at `ev[1..65]`, and `event_id(ev) = ev[1..65]`.

### 4.1 Event wire formats and standalone verification

A **standalone-valid** event passes the exact-length and cryptographic checks below (independent of log state). Trailing bytes MUST be rejected.

#### Tag `1`: `Publish` (`8,860` bytes)

Publishes a new active `ML-KEM-1024` encapsulation key `ek` for identity `id = pkh_mldsa(vk)` at sequence number `seq`, hash-chained via `prev_hash` (`0^64` for `seq = 0`, else `MapVal(prev_ev)` per §5.2).

```
Publish = u8(1) ‖ vk(2592) ‖ u64(seq) ‖ prev_hash(64) ‖ ek(1568) ‖ σ(4627)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `1` |
| 1 | 2592 | Identity verification key `vk` |
| 2593 | 8 | Monotonic sequence number `u64(seq)` |
| 2601 | 64 | Previous event value hash `prev_hash` (`0^64` if `seq = 0`, else `MapVal(prev_ev)`) |
| 2665 | 1568 | Encapsulation key `ek` |
| 4233 | 4627 | Signature `σ` |

**Standalone verification:**
1. Require exact length `8,860` bytes and tag `1`.
2. If `seq = 0`, require `prev_hash = 0^64`.
3. Require `ek` to pass the FIPS 203 §7.2 encapsulation-key check ([MESSAGES.md](MESSAGES.md) §4.1).
4. Compute `id = pkh_mldsa(vk)` and require `ML-DSA-87.Verify(vk, id ‖ u64(seq) ‖ prev_hash ‖ pkh_kem(ek), σ, ctx=Label("sig:key:publish"))`.

Signing `id ‖ u64(seq) ‖ prev_hash ‖ pkh_kem(ek)` keeps the signed transcript to 200 bytes, friendly to hardware signing tokens, while chaining each rotation to `MapVal(prev_ev)` so a single honest rotation with a fresh random `ek` invalidates any dormant future `Publish` events pre-signed during a transient signing-only compromise.

#### Tag `2`: `Revoke` (`7,220` bytes)

Immediately revokes `id = pkh_mldsa(vk)`. Omits `seq` and `prev_hash` so a pre-generated revocation certificate created at identity generation time remains valid at any future log position.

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

#### Tag `3`: `Burn` (`1,537` bytes)

Permanently burns `id` by revealing its public matrix seed `ρ` and canonical secret polynomial vectors `(s_1, s_2)` in FIPS 204 `BitPack` form, where `s_2` is normalized to the unique minimal-magnitude vector matching `vk`'s rounded high bits `t_1`. Anyone holding the 32-byte FIPS 204 key-generation seed `ξ`, an expanded 4,896-byte FIPS 204 `sk`, raw `(ρ, s_1, s_2)`, or `(vk, s_1)` can construct and submit the exact same unique `Burn` event.

```
Burn = u8(3) ‖ id(64) ‖ ρ(32) ‖ s1_packed(672) ‖ s2_packed(768)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `3` |
| 1 | 64 | Identity `id = pkh_mldsa(vk)` |
| 65 | 32 | Public matrix seed `ρ` |
| 97 | 672 | Packed secret vector `s_1` (`l = 7` polynomials via FIPS 204 `BitPack(·, 2, 2)`) |
| 769 | 768 | Packed canonical minimal-magnitude secret vector `s_2` (`k = 8` polynomials via FIPS 204 `BitPack(·, 2, 2)`) |

**Construction:**
1. Obtain `(ρ, s_1, t_1)` from any of:
   - A 32-byte FIPS 204 seed `ξ`: run FIPS 204 Algorithm 6 steps 1, 4–6 (`(ρ, ρ′, _) = SHAKE256(ξ ‖ 0x08 ‖ 0x07, 128)`, `(s_1, s_2_raw) = ExpandS(ρ′)`, `Â = ExpandA(ρ)`, `a = NTT⁻¹(Â ○ NTT(s_1)) (mod q)`, `(t_1, _) = Power2Round((a + s_2_raw) mod q)`).
   - An expanded 4,896-byte FIPS 204 `sk` (without `ξ`): extract `ρ = sk[0..32]` and unpack `s_1, s_2_raw` from `sk[128..1568]` via `BitUnpack(·, 2, 2)`, then compute `a = NTT⁻¹(ExpandA(ρ) ○ NTT(s_1)) (mod q)` and `(t_1, _) = Power2Round((a + s_2_raw) mod q)` (the same applies given raw `(ρ, s_1, s_2_raw)`).
   - A public verification key `vk` and secret vector `s_1` (without `s_2`): decode `(ρ, t_1) = pkDecode(vk)` (Algorithm 23) and compute `a = NTT⁻¹(ExpandA(ρ) ○ NTT(s_1)) (mod q)`.
2. Normalize `s_2` to its unique minimal-magnitude vector `s_2_canon`: for each polynomial `i ∈ [0, 8)` and coefficient `j ∈ [0, 256)`, set `s_2_canon[i, j]` to the unique integer `c ∈ {0, 1, −1, 2, −2}` of smallest `|c|` such that `Power2Round((a[i, j] + c) mod q)_1 = t_1[i, j]`. (On >99.95% of coordinates, `Power2Round(a[i, j])_1 = t_1[i, j]` already holds and `s_2_canon[i, j] = 0`.)
3. Compute `vk' = pkEncode(ρ, t_1)` (Algorithm 22) and `id = pkh_mldsa(vk')`, encode `s_1` and `s_2_canon` with Algorithm 17 `BitPack(·, 2, 2)`, and emit `u8(3) ‖ id ‖ ρ ‖ s1_packed ‖ s2_canon_packed`.

**Standalone verification:**
1. Require exact length `1,537` bytes and tag `3`.
2. Unpack `s_1` (`l = 7` polynomials) from bytes `[97..769]` and `s_2` (`k = 8` polynomials) from bytes `[769..1537]` via FIPS 204 Algorithm 19 `BitUnpack(·, 2, 2)`. Decoders MUST reject any 3-bit code `> 4` (i.e., `5`, `6`, or `7`), enforcing `‖s_1‖_∞ ≤ 2`, `‖s_2‖_∞ ≤ 2`, and canonical byte encoding.
3. Run steps 5–7 of FIPS 204 Algorithm 6: `Â = ExpandA(ρ)` (Algorithm 32), `a = NTT⁻¹(Â ○ NTT(s_1)) (mod q)`, `t = (a + s_2) mod q`, `(t_1, _) = Power2Round(t)`, and `vk' = pkEncode(ρ, t_1)` (Algorithm 22).
4. **Canonical minimal-magnitude `s_2` check:** For every polynomial `i ∈ [0, 8)` and coefficient `j ∈ [0, 256)`:
   - If `s_2[i, j] > 0`, require `Power2Round((a[i, j] + s_2[i, j] − 1) mod q)_1 ≠ t_1[i, j]`.
   - If `s_2[i, j] < 0`, require `Power2Round((a[i, j] + s_2[i, j] + 1) mod q)_1 ≠ t_1[i, j]`.
5. Require `pkh_mldsa(vk') = id`.

Omitting `K`, `tr`, and `t_0` and enforcing minimal-magnitude `s_2` makes `Burn` strictly canonical and non-malleable: for a given `id`, `(ρ, t_1)` is fixed by `SHA-512` collision resistance, `s_1` is unique under `ML-DSA-87` lattice parameters, and minimal-magnitude `s_2` is strictly unique per `(ρ, s_1, t_1)` because `Power2Round` intervals are at least `2^12 = 4,096` wide while `|s_2[i, j]| ≤ 2` (without step 4, ~2,047 coordinates of `s_2` would be unconstrained modulo `Power2Round`, allowing ~`5^2047` malleated `Burn` encodings per identity). Simultaneously, `(ρ, s_1, s_2)` still suffices to reconstruct `t_0`, `vk'`, `tr = SHAKE256(vk', 64)`, and (with any 32-byte `K'`) a fully functional `ML-DSA-87` signing key capable of forging arbitrary signatures under `vk'` (including constructing a `Revoke` event for the two-phase submission procedure in §7.3). Because publishing `Burn` exposes that signing key to the entire public log, `Burn` MUST NOT be used for routine key retirement or unconfirmed compromise (§2.5). Verification is strictly deterministic and bounded-time (no rejection-sampling loop).

### 4.2 Deterministic state machine and precedence ladder

A log's reduced state `ID` is a finite partial map from a 64-byte identity `id` to one of three states, together with its single **winning event** `ev`:
- `Active(seq, ek, ev)` — `ev` is `Publish`
- `Revoked(ev)` — `ev` is `Revoke`
- `Burned(ev)` — `ev` is `Burn`

At `tree_size = 0`, `ID = ∅`. Identity states advance along a strictly monotonic precedence ladder (transitions MAY skip intermediate tiers directly to `Revoked` or `Burned`):

```
Absent / Active (seq = 0 → 1 → 2 → …)
        ↓  Revoke (from Absent or Active)
     Revoked
        ↓  Burn (from Absent, Active, or Revoked; terminal)
      Burned
```

Applying event `ev` at tlog index `i` to state `ID` MUST first verify that `ev` is standalone-valid (§4.1), let `id = event_id(ev)`, and then require the state-transition rule for its tag:

1. **`Publish(vk, seq, prev_hash, ek, σ)`:**
   - If `id ∉ ID`: require `seq = 0` and `prev_hash = 0^64`.
   - Else require `ID[id] = Active(prev_seq, prev_ek, prev_ev)`, `prev_seq < 2^64 − 1`, `seq = prev_seq + 1`, `prev_hash = MapVal(prev_ev)`, and `ek ≠ prev_ek`. *(Only consecutive repetition of `prev_ek` is forbidden; republishing an earlier `ek` is not rejected by log state so witnesses need not retain historical `ek` sets, though honest clients MUST generate fresh `(d, z)` seeds per §2.4.)*
   - Update: `ID[id] ← Active(seq, ek, ev)`.
2. **`Revoke(vk, σ)`:**
   - Require `id ∉ ID` or `ID[id] = Active(...)`. (Reject if already `Revoked` or `Burned`.)
   - Update: `ID[id] ← Revoked(ev)`.
3. **`Burn(id, ρ, s_1, s_2)`:**
   - Require `id ∉ ID` or `ID[id] ≠ Burned(...)`. (Always valid unless already burned.)
   - Update: `ID[id] ← Burned(ev)`.

Any event failing standalone verification or its state-transition rule is **invalid** and MUST NOT be admitted to the tlog; verifying witnesses MUST refuse to cosign any tlog containing an invalid event (§6.2).

### 4.3 Out-of-band text encodings

On the wire, all events and keys are raw binary. When exchanged as text (e.g., on the command line, in backups, or for out-of-band delivery):
- An identity `id = pkh_mldsa(vk)` (`64` bytes) is encoded as `128` lowercase ASCII hexadecimal characters (`0–9`, `a–f`). Decoders MUST reject wrong lengths, uppercase letters, whitespace, or non-hex characters.
- A pre-generated `Revoke` certificate (`7,220` bytes, tag `2`) is encoded as unpadded URL-safe Base64 ([RFC4648, §5], alphabet `A–Z`, `a–z`, `0–9`, `-`, `_`, no `=` padding; exact length `9,627` characters). Decoders MUST reject non-canonical trailing bits, padding, or unexpected characters.
- A `Burn` proof (`1,537` bytes, tag `3`) exchanged out of band is likewise encoded as unpadded URL-safe Base64 (exact length `2,050` characters), with the same canonical-decoding rules.

## 5. Transparency log and verifiable prefix map

Every log maintains two deterministic `SHA-512` Merkle trees derived solely from the ordered sequence of valid events `ev_0, …, ev_{N−1}` (where `N = tree_size`):
1. The **event tlog** (`log_root`), committing to the append-only event sequence.
2. The **identity prefix map** (`map_root`, count `id_count = |ID|`), committing to the winning event of every `id ∈ ID`.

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
- **Event data tiles:** Tile index `I ≥ 0` holds the concatenation of raw events `ev_{256·I} ‖ … ‖ ev_{256·I + w − 1}`, where `w = min(256, tree_size − 256·I)` (`1 ≤ w ≤ 256`). Because each event begins with its 1-byte tag (`1..=3`) and has a fixed byte length per tag (§4.1), events in a data tile require no additional length prefixes.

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

### 5.2 Compressed binary Merkle prefix map

The identity prefix map is an insertion-order-independent compressed binary Merkle Prefix Tree over 512-bit keys (walked MSB-first via `bit(key, d)` for `0 ≤ d < 512`):

```
map_key(id)     = SHA-512(Label("hash:map:key")   ‖ id)

MapEmpty        = SHA-512(Label("hash:map:empty"))
MapVal(ev)      = SHA-512(Label("hash:map:val")   ‖ ev)
MapLeaf(k, vh)  = SHA-512(Label("hash:map:leaf")  ‖ k ‖ vh)
MapNode(l, r)   = SHA-512(Label("hash:map:node")  ‖ l ‖ r)
```

For any finite set `S` of distinct `(key, ev)` entries sharing a `d`-bit prefix (`0 ≤ d ≤ 512`), define `SubtreeHash(S, d)` recursively:

- If `|S| = 0`: return `MapEmpty`.
- If `|S| = 1` with `S = {(k, ev)}`: return `MapLeaf(k, MapVal(ev))`.
- If `|S| ≥ 2`: partition `S` into `S_0 = {(k, ev) ∈ S : bit(k, d) = 0}` and `S_1 = {(k, ev) ∈ S : bit(k, d) = 1}`, and return `MapNode(SubtreeHash(S_0, d + 1), SubtreeHash(S_1, d + 1))`.

*(A 512-bit collision `k_1 = k_2` for distinct inputs is impossible under `SHA-512` collision resistance; if encountered, folding fails.)*

The map root is:
- `map_root = SubtreeHash({(map_key(id), ev) : ID[id] = _(…, ev)}, 0)`

Because `SubtreeHash` depends only on the current set `S` and never on `bucket_depth`, incrementing `bucket_depth` as the log grows requires no tree rebuild.

### 5.3 Deterministic bucket depth and prefix encoding

To prevent a malicious log operator from shrinking bucket sizes to de-anonymize queries while keeping bucket downloads bounded at global scale, the required prefix depth `p` for a map of `id_count` entries is defined deterministically using exact integer arithmetic (`TARGET_BUCKET = 32`):

```
bucket_depth(count) = 0                                                                 if count < 2·TARGET_BUCKET
                      min(MAX_BUCKET_DEPTH, floor_log2(⌊count / TARGET_BUCKET⌋))        if count ≥ 2·TARGET_BUCKET
```

where `floor_log2(x)` for positive integer `x` is the unique integer `e ≥ 0` with `2^e ≤ x < 2^(e+1)` (equivalently `bit_length(count >> 5) − 1`). This keeps expected bucket sizes smoothly in `[32, 64)` entries from `64` entries past `10^11` entries (for example: `p = 0` for `count < 64`, `p = 14` at `10^6`, `p = 21` at `10^8`, `p = 24` at `10^9`).

**URL prefix encoding (`prefix_hex`).** Given `depth = p` (`0 ≤ p ≤ 32`) and a 512-bit key `k`:
- If `p = 0`: `prefix_hex` is `"0"` (only `"0"` is valid).
- If `p > 0`: let `c = ⌈p / 4⌉` (`1 ≤ c ≤ 8`). Take the first `p` MSB-first bits of `k`, append `(4·c − p)` zero pad bits on the right to form `c` 4-bit nibbles, and encode them as `c` lowercase ASCII hex characters (`0–9`, `a–f`). For example, for `p = 5` and top bits `10110`, padding with three zero bits yields `10110000`, encoded as `"b0"`. Servers MUST reject any `prefix_hex` with wrong length, uppercase/non-hex characters, or non-zero pad bits with HTTP `400`.

### 5.4 Bucket completeness proofs

A bucket query targets a `depth`-bit prefix `P` at a witnessed checkpoint `(tree_size, map_root, id_count)` with `depth = bucket_depth(id_count)`. Let `d_proof` (`0 ≤ d_proof ≤ depth`) be the shallowest depth along `P` where the prefix tree stops (either `d_proof = depth`, or `d_proof < depth` if the subtree under `P[0..d_proof]` has `0` or `1` total entries and compressed early). Let `siblings[0..d_proof]` be the `d_proof` sibling hashes from depth `d_proof − 1` up to depth `0` (bottom-up).

A bucket lookup is split into two immutable, CDN-cacheable responses (§7.2):

1. **Bucket proof (`GET /bucket-proof/...`):**
   ```
   u8(d_proof) ‖ subtree_hash(64) ‖ siblings[0..d_proof] (64·d_proof)
   ```
   Require `d_proof ≤ depth`, exact byte length `65 + 64·d_proof`, and `MerkleWalk(P, d_proof, subtree_hash, siblings) = map_root`. If `subtree_hash` equals the client's cached `subtree_hash` for `(depth, P)` **and** every currently tracked `id` mapping to `(depth, P)` was already resolved when that cached bucket was fetched (§8.2), the bucket is cryptographically proven unchanged for those identities under the new `map_root` and no full bucket fetch is needed. If any newly tracked `id` maps to `(depth, P)`, the client MUST fetch the full bucket.
2. **Full bucket (`GET /bucket/...`):**
   ```
   u8(d_proof) ‖ siblings[0..d_proof] (64·d_proof) ‖ body
   ```
   Require `d_proof ≤ depth`, exact consumption of all bytes, and compute `subtree_hash` according to `body`'s 1-byte tag:
   - **`body` tag `0` (normal bucket at `d_proof = depth`):**
     `u8(0) ‖ u32(n) ‖ ev_0 ‖ … ‖ ev_{n−1}`
     Require `d_proof = depth` (when `d_proof = depth`, tag `0` is always used, including for `n = 0` [`MapEmpty`] and `n = 1` [`MapLeaf`]). Parsers MUST bound `n` against remaining response bytes before allocating (each event is at least `1,537` bytes). Parse exactly `n` self-delimiting events (`ev_j` tag MUST be in `1..=3`). Compute each `k_j = map_key(event_id(ev_j))`, require every `k_j` to share the `depth`-bit prefix `P`, and require strictly ascending order `k_0 < k_1 < … < k_{n−1}` (lexicographic unsigned byte order, forbidding duplicates). Compute `subtree_hash = SubtreeHash({(k_j, ev_j)}, depth)`.
   - **`body` tag `1` (early-compressed empty subtree):**
     `u8(1)` (no further bytes)
     Require `d_proof < depth`. Set `subtree_hash = MapEmpty`. The bucket for `P` is proven empty.
   - **`body` tag `2` (early-compressed single leaf outside `P`):**
     `u8(2) ‖ key_L(64) ‖ val_h_L(64)`
     Require `d_proof < depth`, `key_L` matches `P` on bits `0..d_proof`, and `key_L` differs from `P` on at least one bit in `d_proof..depth`. Set `subtree_hash = MapLeaf(key_L, val_h_L)`. The bucket for `P` is proven empty without transferring an unrelated event.
   - **`body` tag `3` (early-compressed single leaf inside `P`):**
     `u8(3) ‖ ev_L`
     Require `d_proof < depth`, parse single event `ev_L` (tag in `1..=3`), compute `key_L = map_key(event_id(ev_L))`, and require `key_L` to match `P` on all `depth` bits. Set `subtree_hash = MapLeaf(key_L, MapVal(ev_L))`. The bucket for `P` contains the sole event `ev_L`.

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

**Targeted event verification.** After `MerkleWalk` succeeds, the client MUST perform full standalone cryptographic verification (§4.1) on every event in the bucket whose `event_id(ev)` matches an identity `id` the client is looking up, before accepting or acting on that event. Clients are not required to verify signatures or burn proofs on unrelated bystander events in the same bucket (though they MUST compute `event_id(ev)` and hash every bystander event into `SubtreeHash` as above). Because discarded bystander events are not retained, any newly tracked `id` subsequently mapping to `(depth, P)` MUST trigger a full `/bucket` fetch rather than relying on a cached `subtree_hash` (§8.2).

## 6. Checkpoints and verifying witnesses

### 6.1 Checkpoint wire format and verification

A log is identified cryptographically by its pinned 2,592-byte `ML-DSA-87` verification key `log_vk` (hashed as `pkh_mldsa(log_vk)`). Both clients and verifying witnesses configure each log locally as `(log_url, log_vk)` out of band (alongside local witness keys, §8.1); there is no in-band key discovery endpoint.

```
checkpoint_body (208 B) =
    pkh_mldsa(log_vk) (64)
  ‖ u64(tree_size)    ( 8)
  ‖ log_root          (64)
  ‖ u64(id_count)     ( 8)
  ‖ map_root          (64)

WitnessedCheckpoint =
    checkpoint_body                                              (208 B)
  ‖ log_sig                                                      (4627 B)
  ‖ u16(n_witnesses)                                             (2 B)
  ‖ n_witnesses × (pkh_mldsa(witness_vk)(64) ‖ witness_sig(4627))
```

- `log_sig` is `ML-DSA-87.Sign(log_sk, checkpoint_body, ctx=Label("sig:log:checkpoint"))`. Logs MUST use `Label("sig:log:checkpoint")` exclusively for cosignable snapshot checkpoints (provisional submission receipts use the separate `Label("sig:log:provisional")` context, §7.3).
- Each `witness_sig` is `ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))`. Witness entries MAY appear in any order provided their `pkh_mldsa(witness_vk)` values are pairwise distinct.
- Before including any witness cosignature in a `WitnessedCheckpoint` (e.g., returned from `POST /cosign`, §7.4), the log server MUST verify `ML-DSA-87.Verify(witness_vk, checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))` against that witness's configured `witness_vk` and discard invalid responses (preventing a single faulty or compromised witness from poisoning checkpoints for clients enforcing step 5 below).
- Binding `pkh_mldsa(log_vk)` inside `checkpoint_body` prevents cross-log replay of witness cosignatures while allowing a log operator to change its HTTPS host or CDN URL without invalidating checkpoints.
- At `tree_size = 0`, the unique valid genesis `checkpoint_body` has `id_count = 0`, `log_root = TLogEmpty`, and `map_root = MapEmpty`.

**Client checkpoint verification.** Given a local witness policy (a set of trusted `(witness_vk, pkh_mldsa(witness_vk))` and a required quorum `Q ≥ 1`, or boolean quorum policy), the client's locally configured `log_vk`, and an optional previously verified checkpoint `old_cp`:

*(Quorum sizing for split-view resistance: per-client non-omission requires `k > f` for a `k`-of-`n` policy against `f` compromised witnesses, whereas cross-client split-view resistance requires quorum intersection strictly larger than `f`—that is, `k_A + k_B − n > f`, or **`2k − n > f`** for a symmetric `k`-of-`n` policy. Deployments tolerating `f = 1` compromised witness against split views MUST use at least `3`-of-`4` or `2`-of-`2` [in general `2f + 1`-of-`3f + 1`]; a simple majority such as `2`-of-`3` tolerates **`f = 0`** compromised witnesses against split views because one compromised witness can cosign conflicting forks with two disjoint honest witnesses.)*
1. Parse `WitnessedCheckpoint` with no trailing bytes and require `n_witnesses ≤ MAX_WITNESSES`.
2. Require `checkpoint_body[0..64] = pkh_mldsa(log_vk)`.
3. If `new.tree_size = 0`, require `new.id_count = 0`, `new.log_root = TLogEmpty`, and `new.map_root = MapEmpty`. Else (`new.tree_size > 0`), require `1 ≤ new.id_count ≤ new.tree_size`.
4. Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))`.
5. Require all `pkh_mldsa(witness_vk)` entries in the checkpoint to be pairwise distinct. Ignore entries not in the client's trusted witness set; for every entry matching a trusted witness, require `ML-DSA-87.Verify(witness_vk, checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))` (an invalid signature on *any* trusted witness MUST fail checkpoint verification, even if other trusted witnesses satisfy quorum). Require the set of verified trusted witnesses to satisfy the client's quorum policy.
6. If `old_cp` exists:
   - Require `new.tree_size ≥ old_cp.tree_size`, `new.id_count ≥ old_cp.id_count`, and `(new.id_count − old_cp.id_count) ≤ (new.tree_size − old_cp.tree_size)`.
   - If `new.tree_size = old_cp.tree_size`, require `new.checkpoint_body = old_cp.checkpoint_body` (a mismatch is cryptographic evidence of split-view / equivocation).
   - If `new.tree_size > old_cp.tree_size` and `old_cp.tree_size > 0`, fetch the required hash tiles (§7.2) and verify an RFC 9162 consistency proof from `(old_cp.tree_size, old_cp.log_root)` to `(new.tree_size, new.log_root)`. (When `old_cp.tree_size = 0`, the empty tree is trivially a prefix of any tree and no consistency proof is needed.)

### 6.2 Verifying witness procedure

Each verifying witness maintains persistent state per configured log (`log_url`, `log_vk`, `last_checkpoint_body`, optional cached `last_log_sig` and `last_witness_sig`, tlog frontier, and reduced state `ID` with prefix-tree hashes), indexed by `pkh_mldsa(log_vk)`. Witnesses MUST NOT configure two distinct logs with the same `log_vk`. Witnesses do not need to retain historical raw events after folding them into `MapVal(ev)`, though retaining the leaf hashes of the current partial event tile (`old_size mod 256` hashes) allows verifying skipped prefix bytes below.

**Per-log serialization and atomic commit:** Witnesses MUST serialize catch-up and state commits per configured log (including across concurrent synchronous `POST /cosign` requests and any `202 Accepted` asynchronous background catch-up workers) so that at most one state-advancing catch-up operates on a given log at a time, AND MUST enforce an atomic compare-and-swap (CAS) precondition inside the durable commit transaction verifying that the persisted `last_checkpoint_body` still equals `old_cp` (aborting without signing if it changed). Without both per-log serialization and a durable CAS check, concurrent `POST /cosign` requests could trick an honest witness into cosigning two conflicting forks.

Upon receiving `checkpoint_body ‖ log_sig` (`4,835` bytes) at `POST /cosign` (§7.4):
1. Require exact length `4,835` bytes (otherwise reject with HTTP `400`). Look up the configured log matching `checkpoint_body[0..64] = pkh_mldsa(log_vk)` (if not configured, reject with HTTP `404`). Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))` (otherwise reject with HTTP `400`). Because `POST /cosign` verifies `Label("sig:log:checkpoint")` exclusively, provisional submission receipts signed under `Label("sig:log:provisional")` (§7.3) are rejected with `400` and cannot advance a witness ahead of a log's snapshot checkpoints.
2. Under the per-log lock (or durable snapshot), read `old_cp = last_checkpoint_body` and `old_size = old_cp.tree_size` (initially `0` with genesis roots).
   - If `new.tree_size < old_size`: reject with HTTP `409` (rollback).
   - If `new.tree_size = old_size`: require `new.checkpoint_body = old_cp` (reject mismatch with HTTP `409` and alert on equivocation). If `last_witness_sig` is already persisted for `old_cp`, return that cached `last_witness_sig` verbatim **without** re-invoking `ML-DSA-87.Sign` (preventing repeated public replays of `GET /checkpoint` from turning `POST /cosign` into an unbounded signing-timing oracle). Otherwise (e.g., first cosign of the genesis checkpoint at `tree_size = 0`), compute `witness_sig = ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))`, atomically persist `last_log_sig ← log_sig` and `last_witness_sig ← witness_sig` under the CAS check `last_checkpoint_body = old_cp`, and return `witness_sig`.
3. If `new.tree_size > old_size`:
   - If a catch-up for this log is already in progress, or if the catch-up delta `new.tree_size − old_size` exceeds the witness's synchronous request budget, the witness MAY return HTTP `202 Accepted` (optionally with `Retry-After`) and fold `[old_size, new.tree_size)` asynchronously in the background under the per-log catch-up serialization so a subsequent `POST /cosign` completes promptly.
   - Fetch event data tiles (`GET /tile/entries/{index}[.p/{w}]`, §7.2) from `log_url` covering indices `[old_size, new.tree_size)` across tile indices `I = ⌊old_size / 256⌋ ..= ⌊(new.tree_size − 1) / 256⌋`. For each tile `I`, fetch the full tile `/tile/entries/{I}` if `256·I + 256 ≤ new.tree_size`, else the partial tile `/tile/entries/{I}.p/{new.tree_size − 256·I}`. Require each fetched tile to parse cleanly into the exact expected count of self-delimiting events with no trailing bytes (otherwise discard staged state and reject with HTTP `502`). If `old_size mod 256 ≠ 0`, verify that the `TLogLeaf` hashes of the first `old_size mod 256` events in starting tile `I_start = ⌊old_size / 256⌋` match the witness's previously folded partial tile / tlog frontier (reject mismatch with HTTP `409`) before folding from `ev_{old_size}` onward.
   - Working on a staged copy of state, sequentially validate **every** event `ev_i` (`old_size ≤ i < new.tree_size`) against §4.1 and §4.2, appending `TLogLeaf(ev_i)` to the tlog frontier and updating `ID` and its prefix-tree hashes. If *any* event is invalid, discard staged state and reject with HTTP `409`.
   - Require the staged `(log_root, id_count, map_root)` to match `checkpoint_body` byte-for-byte; otherwise discard staged state and reject with HTTP `409`.
   - Atomically commit the staged state, `last_checkpoint_body ← checkpoint_body`, `last_log_sig ← log_sig`, and clear any stale `last_witness_sig` to durable storage **before** signing, conditioned on the CAS precondition that durable `last_checkpoint_body` still equals `old_cp` (preventing split-view signing across both concurrent requests and crashes/restarts).
   - Compute `witness_sig = ML-DSA-87.Sign(witness_sk, checkpoint_body, ctx=Label("sig:log:witness"))` (`4,627` bytes), persist `last_witness_sig ← witness_sig` alongside `last_checkpoint_body` and `last_log_sig`, and return `witness_sig`.

## 7. Network protocol

### 7.1 Transport and encoding conventions

- All endpoints use **HTTPS** (TLS 1.3 [RFC8446] SHOULD be required; servers MUST present valid certificates for `<host>`).
- Configured log base URLs (`log_url`) and witness base URLs MUST use the `https://` scheme with no trailing `/`, query string, or fragment; endpoint paths in §§7.2–7.4 are appended directly to the base URL.
- All binary request and response bodies use `Content-Type: application/octet-stream`.
- All path integers (`tree_size`, `level`, `index` as `u64`; `depth` as `0..=32`; `width` as `1..=255`) MUST match `"0"` or `[1-9][0-9]*` with no leading `+`, whitespace, leading zeros, or overflow; all hex path values MUST be lowercase ASCII hex (`0–9`, `a–f`). Invalid path syntax MUST be rejected with HTTP `400`. For hash tiles, `level > MAX_TILE_LEVEL` (`7`) MUST be rejected with HTTP `404` without shift overflow.
- Servers MUST reject unexpected trailing bytes in request bodies with HTTP `400`.
- HTTP `4xx` and `5xx` error response bodies are non-normative diagnostics (MAY be empty or plain text); clients MUST base protocol decisions solely on HTTP status codes.
- Abuse/DoS controls (rate limiting, proof-of-work, authentication) are operator-configured outside this core wire format (§2.5); if added, servers SHOULD use standard HTTP status codes (`401`, `403`, `429`).

### 7.2 Log read endpoints (`GET`)

| Method & Path | Response (`200 OK`) | Caching |
|---|---|---|
| `GET /checkpoint` | `WitnessedCheckpoint` (§6.1) | Short positive shared TTL |
| `GET /bucket-proof/{tree_size}/{depth}/{prefix_hex}` | Bucket proof `d_proof ‖ subtree_hash ‖ siblings` (§5.4) | `immutable` |
| `GET /bucket/{tree_size}/{depth}/{prefix_hex}` | Full bucket `d_proof ‖ siblings ‖ body` (§5.4) | `immutable` |
| `GET /tile/{level}/{index}` | Full hash tile (`16,384` B, 256 hashes, §5.1) | `immutable` |
| `GET /tile/{level}/{index}.p/{width}` | Partial hash tile (`64·width` B, `1 ≤ width ≤ 255`) | `immutable` |
| `GET /tile/entries/{index}` | Full event tile (256 concatenated events, §5.1) | `immutable` |
| `GET /tile/entries/{index}.p/{width}` | Partial event tile (`1 ≤ width ≤ 255` events) | `immutable` |

**Checkpoint endpoint details (`GET /checkpoint`):**
- Logs SHOULD publish `GET /checkpoint` with a short positive shared-cache TTL aligned to their discrete checkpoint cadence (rather than origin-personalized `no-cache`) so clients in an epoch align on one global `tree_size` instead of being tagged with per-client `tree_size` values (§2.5).

**Bucket endpoint details (`GET /bucket-proof/...` and `GET /bucket/...`):**
- `tree_size` MUST be a checkpoint size retained by the server (logs SHOULD publish checkpoints on a discrete cadence—e.g., every few seconds to minutes—and retain recent checkpoint bucket snapshots long enough for multi-step client freshening; unknown or evicted `tree_size` returns `404`).
- `depth` MUST equal `bucket_depth(id_count)` at `tree_size`; otherwise the server MUST return `400`.
- `prefix_hex` MUST be canonically encoded per §5.3; otherwise `400`.
- Separating `/bucket-proof` from `/bucket` keeps both responses 100% immutable and CDN-cacheable with no `Vary` headers or [RFC9110] `304` conflicts. Clients holding a cached `subtree_hash` for `(depth, prefix)` with no newly tracked `id`s mapping to that bucket (§8.2) fetch `/bucket-proof` first (~1.5 KiB), verify `MerkleWalk`, and fetch `/bucket` only if `subtree_hash` changed.

**Tile endpoint details (`GET /tile/...`):**
- Let `cur_size` be the log's current tlog size. For hash tiles at `level = L` (`0 ≤ L ≤ MAX_TILE_LEVEL`), let `n_L = ⌊cur_size / 2^(8·L)⌋` and let the available entry count in tile `(L, index)` be `avail = min(256, max(0, n_L − 256·index))`. For event tiles, let `avail = min(256, max(0, cur_size − 256·index))`.
- Full tile paths (`/tile/{level}/{index}` and `/tile/entries/{index}`) MUST return `200 OK` iff `avail = 256`, and `404` whenever `avail < 256` (servers MUST NOT return a short body for a full tile path).
- Partial tile paths (`/tile/{level}/{index}.p/{width}` and `/tile/entries/{index}.p/{width}`, with `1 ≤ width ≤ 255`) MUST return `200 OK` containing the first `width` hashes or events whenever `avail ≥ width`—including after the tile has grown wider than `width` or become full—and `404` whenever `avail < width`. Serving the prefix slice of any grown tile keeps every partial tile path genuinely immutable for CDN caching, client consistency proofs (§5.1), and witness catch-up (§6.2).

### 7.3 Log submission endpoint (`POST /submit/event`)

All three event types—`Publish` (tag `1`), `Revoke` (tag `2`), and `Burn` (tag `3`)—are submitted to `POST /submit/event`:

- **Request:** Raw event bytes (§4.1).
- **Server checks:** Validate §4.1 (otherwise `400`); atomically validate §4.2 under the log's append lock (reject stale `seq`, unchanged `ek`, invalid transitions, or duplicate burns with `409`); append the event to the tlog; update `ID` and `map_root`; return `200 OK` with an **`InclusionReceipt`**:

```
InclusionReceipt =
    u8(receipt_type)                                ( 1 B)  ; 0 = provisional, 1 = witnessed
  ‖ u64(event_index)                                ( 8 B)
  ‖ u8(proof_len)                                   ( 1 B)
  ‖ proof_len × sibling_hash(64)                    (64·proof_len B)  ; RFC 9162 inclusion proof
  ‖ receipt_checkpoint
```

- When `receipt_type = 0` (**provisional**): `receipt_checkpoint = checkpoint_body(208) ‖ provisional_sig(4627)` (`4,835` bytes), where `provisional_sig = ML-DSA-87.Sign(log_sk, checkpoint_body, ctx=Label("sig:log:provisional"))`. Using a distinct signature context prevents unprivileged submitters from forwarding provisional intermediate receipts to `POST /cosign` (§6.2) to race or starve witness quorums on the log's retained snapshot checkpoints, while still giving the submitter a log-signed commitment for provisional confirmation and equivocation detection.
- When `receipt_type = 1` (**witnessed**): `receipt_checkpoint = WitnessedCheckpoint` (`4,837 + 4,691·w` bytes, §6.1), where `log_sig` uses `Label("sig:log:checkpoint")`.

**Client receipt verification:**
1. Parse `InclusionReceipt` with no trailing bytes, require `receipt_type ∈ {0, 1}`, and require `proof_len ≤ MAX_INCLUSION_PROOF`.
2. Verify `checkpoint_body` per §6.1 steps 2–3 (`pkh_mldsa(log_vk)` and genesis / `id_count` bounds), and verify its signature(s):
   - If `receipt_type = 0`: require `ML-DSA-87.Verify(log_vk, checkpoint_body, provisional_sig, ctx=Label("sig:log:provisional"))`.
   - If `receipt_type = 1`: verify `WitnessedCheckpoint` per §6.1 steps 1, 4 (`Label("sig:log:checkpoint")`), and 5's pairwise-distinctness and signature verification for every present trusted witness (any invalid signature on a trusted witness MUST fail verification, even if quorum is not met).
3. If the client holds a previously verified `old_cp`, require `checkpoint.tree_size ≥ old_cp.tree_size`, `checkpoint.id_count ≥ old_cp.id_count`, `(checkpoint.id_count − old_cp.id_count) ≤ (checkpoint.tree_size − old_cp.tree_size)`, and—if `tree_size` is equal—`checkpoint.checkpoint_body = old_cp.checkpoint_body`.
4. Verify `VerifyInclusion(event_index, checkpoint.tree_size, TLogLeaf(ev), proof, checkpoint.log_root)` (§5.1) (which enforces `event_index < checkpoint.tree_size` and exact RFC 9162 proof length).
5. If `receipt_type = 1` and the verified trusted witnesses satisfy the client's quorum policy:
   - If `old_cp` exists and `0 < old_cp.tree_size < checkpoint.tree_size`, fetch the required hash tiles (§7.2) and verify an RFC 9162 consistency proof from `(old_cp.tree_size, old_cp.log_root)` to `(checkpoint.tree_size, checkpoint.log_root)`. If consistency verification fails, the client MUST **hard-fail** receipt verification and alert the local user to log fork / equivocation (never downgrade a failed consistency proof to a provisional receipt).
   - Otherwise, the submission is **witness-confirmed**.
6. Otherwise (`receipt_type = 0`, or `receipt_type = 1` below quorum): the receipt is a **provisional log-signed receipt** (if the client also checks consistency against `old_cp` and it fails, it MUST hard-fail and alert on equivocation). The client MUST NOT persist `checkpoint` as its verified `WitnessedCheckpoint`, and SHOULD confirm witness inclusion by freshening `event_id(ev)`'s bucket against a subsequent witnessed checkpoint (or verifying an RFC 9162 inclusion proof for `ev` against a witnessed checkpoint's `log_root`).

**Two-phase `Burn` submission (client requirement):** Before submitting a `Burn` event (tag `3`) to `POST /submit/event`, a client MUST check whether `id = event_id(ev)` is already witness-confirmed `Revoked` on the configured log. If not, the client MUST first construct a standalone-valid `Revoke(vk, σ)` event (derivable from the same `ξ`, expanded `sk`, or `(ρ, s_1, s_2)` material—reconstructing `t_0`, `vk'`, `tr`, and a temporary signing key with fresh `K' ← RBG(32)` per §4.1), submit `Revoke` to `POST /submit/event`, and wait until `Revoke` is **witness-confirmed** (via a witness-confirmed `InclusionReceipt` or freshening `id`'s bucket against a subsequent witnessed checkpoint) before transmitting `Burn`. If the log censors `Revoke` or fails to achieve witness confirmation, the client MUST NOT submit `Burn` to that log (preventing a malicious log from harvesting `(ρ, s_1, s_2)` to append unauthorized `Publish` events, §2.5) and SHOULD distribute `Revoke` out of band instead (§8.1). *(Honest log servers and verifying witnesses still accept `Burn` directly from `Absent`, `Active`, or `Revoked` per §4.2.)*

*(Interaction with checkpoint cadence: a log publishing bucket-snapshot checkpoints on a discrete cadence per §7.2 MAY either return a provisional `receipt_type = 0` receipt signed under `Label("sig:log:provisional")`—without retaining a bucket snapshot for that intermediate `tree_size`—or wait for the next batched witnessed checkpoint and return `receipt_type = 1`.)*

### 7.4 Witness endpoints (`GET` and `POST`)

- **`POST /cosign`** (hosted by each verifying witness):
  - **Request:** `checkpoint_body (208) ‖ log_sig (4627)` (`4,835` bytes).
  - **Behavior:** Execute §6.2.
  - **Response:** `200 OK` with raw `4,627`-byte `witness_sig`, `202 Accepted` (optionally with `Retry-After`) while catching up asynchronously on a large tile delta, `400` on malformed request or invalid `log_sig`, `404` if the log is not configured on this witness, `409` on rollback, equivocation, invalid tlog event, or root mismatch, `502`/`503` if log tiles cannot be fetched or fail parsing.
  - **Log verification:** Before attaching any returned `witness_sig` to a `WitnessedCheckpoint`, the log server MUST verify it against that witness's configured `witness_vk` (§6.1).

- **`GET /checkpoint/{log_id}`** (hosted by each verifying witness):
  - **Path parameter:** `log_id` is the 128-character lowercase ASCII hex encoding of `pkh_mldsa(log_vk)` (§§4.3, 7.1). Invalid syntax MUST be rejected with HTTP `400`.
  - **Behavior:** Read-only lookup of the witness's durably persisted `(last_checkpoint_body, last_log_sig, last_witness_sig)` for `log_id`. This endpoint MUST NOT invoke `ML-DSA-87.Sign` or trigger catch-up.
  - **Response:** `200 OK` with `last_checkpoint_body (208) ‖ last_log_sig (4627) ‖ last_witness_sig (4627)` (`9,462` bytes, short positive shared-cache TTL), or `404` if `log_id` is not configured on this witness or no cosignature is currently persisted for `last_checkpoint_body`.
  - **Client verification:** Require exact length `9,462` bytes, `checkpoint_body[0..64] = pkh_mldsa(log_vk)`, genesis / `id_count` bounds (§6.1 step 3), `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))`, and `ML-DSA-87.Verify(witness_vk, checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))`. Clients can use responses from one or more trusted witnesses both to detect selective freezing by a malicious log and to assemble a `WitnessedCheckpoint` directly when a quorum of witnesses agrees on `checkpoint_body` (§8.2).

## 8. Local state and Messages integration

This section specifies the abstract client state model and normative procedures connecting key distribution to [MESSAGES.md](MESSAGES.md). Concrete on-disk encodings, key wrapping, and database schemas are left to implementations.

### 8.1 Abstract local state

A client operates against a single locally configured log and maintains five logical components:

1. **Own key material:**
   - One or more local identities `(id_self, vk_self, sk_self)` (e.g., hardware-backed `ML-DSA-87`, where `id_self = pkh_mldsa(vk_self)`; identities requiring owner-initiated `Burn` capability need exportable access to or an offline backup of `ξ`, expanded `sk`, `(ρ, s_1, s_2)`, or `(vk_self, s_1)`), each optionally paired with:
     - A pre-generated `Revoke` certificate (`7,220` bytes, stored safely offline in case the signing device is lost or compromised).
     - The last known published `seq` (recoverable by querying `id_self` in the log).
     - A local set of `ML-KEM-1024` decapsulation key seeds `(d, z)` (yielding `(ek, dk)` pairs; storing seeds per [FIPS203] §3.3 is recommended): the currently active key plus retained stale keys kept for decrypting messages from senders with stale log prefixes. **Rotation and retention guidance:** participants SHOULD publish roughly **one fresh `ML-KEM-1024` key per month** (plus immediate rotation on suspected `dk` compromise), rather than publishing keys daily or in large batches, and retain only a small bounded number of stale `dk`s matching their expected offline delivery window (e.g., a few months). Keeping the retained `dk` count `K` small bounds both tlog growth and the `MAX_RECIPIENTS · K` (`4,096 · K`) worst-case recipient-search cost when rejecting non-matching encrypted messages ([MESSAGES.md](MESSAGES.md) §§2.5, 6.2). Implementations SHOULD allow users to configure a retention/deletion policy (for bounded forward secrecy) and MUST zeroize/securely delete pruned or compromised keys.
2. **Log and trusted witness configuration:**
   - The deployment's single configured log `(log_url, log_vk)` (where `log_vk` is the pinned 2,592-byte `ML-DSA-87` verification key, configured locally and never silently replaced).
   - A local set of trusted verifying witnesses `(witness_vk, optional witness_url)` and a quorum rule (e.g., `k`-of-`n`, sized with `2k − n > f` to resist split views against `f` compromised witnesses per §6.1). This policy MUST be configured locally and MUST NOT be taken dynamically from a log server. Configuring `witness_url`s enables witness `GET /checkpoint/{log_id}` cross-checking and checkpoint assembly to defeat selective freezing and `tree_size` tagging (§§7.4, 8.2).
3. **Log sync state:**
   - Highest verified `WitnessedCheckpoint` (`cp`).
   - Cached bucket hashes `(depth, prefix) ↦ (subtree_hash, resolved_ids)` (recording which tracked `id`s were resolved under `subtree_hash`, or invalidating the cached entry whenever a newly tracked `id` maps to that bucket, for safe `/bucket-proof` skip checks) and the **log-verified** states `ID_log[id]` for tracked `id`s as of `cp.tree_size`—recording both winning events (`Active`, `Revoked`, `Burned`) and proven-absent status (`Absent`) so log-checked identities remain distinct from never-freshened identities, and stored distinctly from locally imported out-of-band events below so log monotonicity can be enforced strictly.
4. **Locally imported out-of-band events (optional):**
   - Standalone-valid `Revoke` or `Burn` events (§4.1, §4.3) received out of band (e.g., to defeat log censorship, §2.5). Locally imported events are kept distinct from `ID_log` and combine monotonically with log-fetched state along the §4.2 precedence ladder to form the single global effective state `ID[id]`: a censoring log bucket returning an absent or lower-precedence state does not fail freshening and MUST NOT overwrite a locally imported `Revoke` or `Burn`.
5. **Secret nickname / contact map:**
   - Maps each local human-readable nickname (never published) to the contact's 64-byte identity `id = pkh_mldsa(vk)` (`ML-DSA-87` verification key hash), pinned out of band by the user.
   - Adding a nickname for `id` registers `id` in the client's **tracked set** for asynchronous freshening.

### 8.2 Asynchronous freshening and contact resolution

**Freshening** is an independent asynchronous procedure (not required synchronously for already-freshened contacts; see §8.3 for strictly offline encrypted-message decryption vs. optional online checks for `Unchecked` detached-signature signers). To freshen from the configured log:
1. Obtain a `WitnessedCheckpoint` (`cp`)—either by fetching `GET /checkpoint` from `log_url` or by assembling `cp` directly from a quorum of configured trusted witnesses' `GET /checkpoint/{log_id}` endpoints (§7.4)—and verify it per §6.1 against the locally configured `log_vk` and trusted witness policy (including genesis check if `tree_size = 0`, witness quorum, and RFC 9162 consistency proof from the previous cached checkpoint, if any). When `cp` was fetched from `log_url` and trusted witness `witness_url`s are configured, the client SHOULD cross-check `cp` against one or more trusted witnesses' `GET /checkpoint/{log_id}` responses (verified per §7.4): reject immediately on equivocation (`w_cp.tree_size = cp.tree_size ∧ w_cp.checkpoint_body ≠ cp.checkpoint_body`), and if any trusted witness reports `w_cp.tree_size > cp.tree_size`, retry after a short bounded cache-propagation window (or switch to a witness-assembled checkpoint) and abort with a selective-freeze alert if the log continues to lag behind the witness.
2. Compute `p = bucket_depth(cp.id_count)`.
3. Collect the unique `p`-bit prefixes for all tracked `id`s:
   - Every contact's pinned `id`, and
   - Every local own identity `id_self`.
   For each prefix `P`, if a cached `subtree_hash` at the same `p` exists **and** every tracked `id` mapping to `P` was already resolved under that cached entry, fetch `GET /bucket-proof/{tree_size}/{p}/{prefix_hex}` and verify `MerkleWalk` (§5.4); if `subtree_hash` changed, no cache entry exists, or any newly tracked `id` maps to `P`, fetch `GET /bucket/{tree_size}/{p}/{prefix_hex}`, verify `MerkleWalk`, and standalone-verify (§4.1) every matched tracked `id` event.
4. If any bucket or bucket-proof request in step 3 returns HTTP `404` (snapshot evicted during freshening), discard staged progress and restart from step 1 with a fresh `GET /checkpoint`. Implementations SHOULD bound the number of `404` retries per freshening attempt to avoid infinite loops against a misconfigured or malicious server.
5. **Local monotonicity verification:** Let `Δ_tree = new.tree_size − old_cp.tree_size` when a prior checkpoint `old_cp` exists. For every tracked `id` whose bucket was fetched in step 3 and for which the client already holds a prior log-verified state `prev = ID_log[id]`, require the newly fetched bucket state `next` to be a valid monotonic progression along §4.2:
   - If `prev = Absent`: if `next = Active(new_seq, _, _)`, require `new_seq + 1 ≤ Δ_tree` (at least `new_seq + 1` `Publish` events are needed to reach `new_seq` from `Absent`).
   - If `prev = Active(prev_seq, prev_ek, prev_ev)`: require `next` to be `Active(new_seq, new_ek, new_ev)` with `(new_seq > prev_seq ∧ (new_seq − prev_seq) ≤ Δ_tree ∧ (new_seq = prev_seq + 1 ⇒ new_ev.prev_hash = MapVal(prev_ev) ∧ new_ek ≠ prev_ek))` or `(new_seq = prev_seq ∧ new_ev = prev_ev)`, `Revoked(_)`, or `Burned(_)` (reject `Absent`, `new_seq < prev_seq`, `new_seq − prev_seq > Δ_tree`, mismatched `prev_hash` or unchanged `ek` at `prev_seq + 1`, or a differing event at `prev_seq`).
   - If `prev = Revoked(prev_ev)`: require `next` to be `Revoked(prev_ev)` or `Burned(_)` (reject `Absent`, `Active`, or a differing `Revoke`).
   - If `prev = Burned(prev_ev)`: require `next` to be `Burned(prev_ev)`.
   If *any* tracked `id` violates monotonicity, discard all staged state, abort freshening without advancing `cp` or overwriting `ID_log`, and alert the local user to log/witness map-folding fraud. Otherwise, alert the local user if any own `id_self` shows an unexpected `Publish` (unknown `ek` or unexpected `seq`), `Revoke`, or `Burn`.
6. Update `ID_log` with the monotonically verified log-fetched states (including `Absent` for tracked `id`s proven absent in their fetched buckets), merge monotonically with any locally imported out-of-band `Revoke` and `Burn` events (§8.1) to form effective `ID`, and atomically commit the new verified checkpoint, bucket cache metadata, and resolved states to local state.

**Offline contact status resolution** (evaluated purely from cached local state):
Given a contact with pinned `id`:
1. If `ID[id]` is `Burned`: status is **`Burned`**.
2. If `ID[id]` is `Revoked`: status is **`Revoked`**.
3. If `ID[id] = Active(_, ek, _)`: status is **`Ready(id, ek)`**.
4. If `ID_log[id]` is `Absent` (proven absent in a verified bucket under `cp`): status is **`NoEncryptionKey`** (signing-only identity: valid for authenticating encrypted messages and verifying detached signatures from this identity—since [MESSAGES.md](MESSAGES.md) embeds `vk_S` in both encrypted message manifests and detached signatures—MUST NOT encrypt to it).
5. Otherwise (`id` has never been checked against the log—for example, a newly added contact prior to freshening or an untracked `id` supplied for direct `id`-only verification): status is **`Unchecked`** (MUST NOT encrypt to it; see §8.3 for strictly offline encrypted-message handling vs. optional online detached-signature checks).

### 8.3 Integration with [MESSAGES.md](MESSAGES.md)

[MESSAGES.md](MESSAGES.md) operations execute offline against the client's cached local state for already-freshened contacts. Encrypted-message decryption MUST remain strictly offline even for `Unchecked` senders so decryption cannot act as a network oracle or leak sender bucket prefixes (§2.5); for detached signatures (where `vk_S` is already public), clients with a configured log SHOULD check an `Unchecked` signer's status against the log and SHOULD provide an explicit offline flag to skip network access while reporting the unchecked status clearly below.

**Sender verification rule (`resolve_sender(id_S)`).** Because the client maintains a single effective state map `ID` (combining `ID_log` monotonically with any locally imported out-of-band `Revoke`/`Burn` events), every reference to `id_S = pkh_mldsa(vk_S)`—whether across one or more nicknames in the contact map, as an own identity `id_self`, or in direct `id`-only signature verification—shares one unambiguous status:
- If `ID[id_S]` is `Burned`: **`Burned`**.
- If `ID[id_S]` is `Revoked`: **`Revoked`**.
- Else if `ID_log[id_S]` is `Active` or `Absent` (checked against the client's verified checkpoint `cp`): **`Valid`** (provided `id_S` matches at least one known contact, own `id_self`, or the caller-supplied `id` for direct verification).
- Otherwise (`id_S` has never been checked against the log and has no locally imported `Revoke`/`Burn`): **`Unchecked`** (provided `id_S` matches a known contact, own `id_self`, or the caller-supplied `id`).

1. **Encrypting ([MESSAGES.md](MESSAGES.md) §6.1):**
   - Require the sender's own `id_self` not to be `Revoked` or `Burned` in `ID`.
   - For each recipient contact, require status **`Ready(id_R, ek_R)`**. Refuse to encrypt if any recipient is `Unchecked`, `NoEncryptionKey`, `Revoked`, or `Burned`. If the sender explicitly includes itself as a recipient, require both `ID[id_self] = Active(_, ek_self, _)` **and** local possession of the `ML-KEM-1024` decapsulation key `dk_self` corresponding to `ek_self` in the client's local `dk` set (refusing to encrypt to an unrecognized `ek_self` fetched from the log).
   - Deduplicate resolved `(id_R, ek_R)` recipient targets across contacts (as required by [MESSAGES.md](MESSAGES.md) §6.1, which forbids duplicate recipient targets in a message).
   - Call [MESSAGES.md](MESSAGES.md) §6.1 `Encrypt(sk_self, recipient_targets, plaintext)`.

2. **Decrypting, authenticating, and range-reading encrypted messages ([MESSAGES.md](MESSAGES.md) §§6.2, 6.2.1, 6.2.2):**
   - Supply all locally retained receiver pairs `(id_self, dk)` (including retained stale `dk`s) and the set of all known contact `id`s and own `id_self` identities (including active, revoked, and burned keys so the local user can be informed of the specific failure reason).
   - Run [MESSAGES.md](MESSAGES.md) §6.2 header and sender verification (`H_R` and `σ_hdr`) to obtain `(vk_S, (id_R, ek_R))` with `id_S = pkh_mldsa(vk_S)` **before decrypting or releasing any plaintext bytes, `L`, or manifest metadata** (including for §6.2.1 authentication without plaintext output and §6.2.2 authenticated range reads).
   - Evaluate `resolve_sender(id_S)`:
     - If `Burned` or `Revoked`: **REJECT** (release no plaintext or metadata) and report to the local user whether `id_S` was **burned** (*anyone could have forged this message*) or **revoked**.
     - If `Unchecked`: clients MUST NOT automatically initiate network log requests—and MUST NOT perform an isolated single-bucket lookup for `id_S`—conditioned on header verification succeeding (§2.5). Instead, keep decryption strictly offline: either proceed against cached local state while clearly reporting to the local user that sender status is **unchecked** (e.g., `Valid (status unchecked)`), or withhold plaintext and prompt the local interactive user to run a full asynchronous freshening of all tracked buckets (§8.2) before retrying. Remote or automated decryption callers MUST NOT trigger network lookups on `Unchecked` senders.
     - If `Valid`: proceed with [MESSAGES.md](MESSAGES.md) §6.2 / §6.2.1 / §6.2.2 normally.
   - **Historical message recovery:** Because revocation and burn invalidate all prior messages without timestamps (§2.5), local interactive clients SHOULD allow intentionally disabling sender identity status checks (via an explicit opt-in flag or confirmation—never enabled by default and MUST NOT be exposed to remote, unauthenticated, or automated callers) to recover historical encrypted messages without authenticity or integrity guarantees, while clearly warning the local user that `id_S` is `Revoked` or `Burned`.
   - **Opaque remote errors:** Per [MESSAGES.md](MESSAGES.md) §2.5, the distinct rejection causes above MUST be shown only to the local human user or trusted local UI; any response exposed to a remote or unauthenticated caller MUST remain a single opaque rejection.

3. **Detached signing ([MESSAGES.md](MESSAGES.md) §7.2):**
   - Require the signer's own `id_self` to be an active signing key—specifically, not `Revoked` or `Burned` in `ID` (signing-only identities whose `ID_log[id_self]` is `Absent` / `NoEncryptionKey` or that have not published an `ek` remain valid for detached signing).
   - Call [MESSAGES.md](MESSAGES.md) §7.2 `Sign(sk_self, file, encoding)`.

4. **Verifying detached signatures and range reads ([MESSAGES.md](MESSAGES.md) §§7.3, 7.3.1):**
   - Supply the set of all known contact `id`s and own `id_self` identities—or the caller-supplied `id` for direct `id`-only verification—including active, revoked, and burned keys so the specific failure reason can be reported. Extract `vk_S` from bytes `[1..2593]`, compute `id_S = pkh_mldsa(vk_S)`, and run [MESSAGES.md](MESSAGES.md) §7.3 (or §7.3.1 for authenticated range reads). If format or cryptographic verification fails, **REJECT** regardless of `id_S`'s status.
   - For indexed detached signatures (§7.3 / §7.3.1), evaluate `resolve_sender(id_S)` immediately after `σ` verifies and **before** releasing `L` or any streamed/ranged file bytes.
   - If `resolve_sender(id_S)` is `Unchecked` (for example, direct `id`-only verification or an unfreshened contact) and a log is configured, clients SHOULD check `id_S`'s status against the log (preferring full freshening over an isolated single-bucket lookup for `id_S`'s prefix to reduce social-graph leakage) before reporting `Valid`, and SHOULD provide an explicit offline flag to verify without network access.
   - Report **Valid**, **Valid (status unchecked — offline / not checked against log)**, **Invalid (identity revoked)**, or **Invalid (identity burned — anyone could have forged this signature)**.

## 9. Randomness and constant-time execution

All unpredictable values—`ML-DSA-87` key generation seeds (`ξ`) and hedged signing randomness (`rnd`), and `ML-KEM-1024` key generation seeds `(d, z)`—MUST be drawn freshly from `RBG` ([MESSAGES.md](MESSAGES.md) §8). An `RBG` failure MUST fail the operation.

To resist remote timing attacks (§§2.2, 2.3), online log servers, verifying witnesses, and any online service exposing signing operations under a participant's `sk` MUST use constant-time implementations with respect to secret inputs for all secret-bearing cryptographic operations—including `ML-DSA-87` signing. For `ML-DSA-87` [FIPS204], whose signing algorithm uses a variable-iteration rejection-sampling loop, each iteration MUST execute without secret-dependent branches or memory indexing—including avoiding secret-dependent early-abort timing differences across the rejection checks (evaluating all rejection checks per iteration before branching on acceptance)—and fresh `RBG` hedged randomness (`rnd ← RBG(32)`) MUST be used on every call so an adaptive adversary cannot induce repeatable deterministic signing traces. Verifying witnesses MUST additionally cache and return `last_witness_sig` on duplicate `POST /cosign` requests at `new.tree_size = old_size` (§6.2) rather than re-signing.

`Burn` verification, tlog hashing, prefix-map folding, and bucket proof verification operate solely on public inputs, are strictly deterministic, and use no randomness.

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
- **[RFC9110]** R. Fielding, M. Nottingham, and J. Reschke, Eds. *HTTP Semantics*. STD 97, RFC 9110, June 2022. https://doi.org/10.17487/RFC9110
- **[RFC9162]** B. Laurie, E. Messeri, and R. Stradling. *Certificate Transparency Version 2.0*. RFC 9162, December 2021. https://doi.org/10.17487/RFC9162
- **[RFC9458]** M. Thomson and C. A. Wood. *Oblivious HTTP*. RFC 9458, January 2024. https://doi.org/10.17487/RFC9458
- **[RFC9883]** R. Housley. *An Attribute for Statement of Possession of a Private Key*. RFC 9883, October 2025. https://doi.org/10.17487/RFC9883

### Related specifications

- **[MESSAGES.md](MESSAGES.md)** *Actual Trash — Message Protocol Design*.
- **[TLogTiles]** F. Valsorda. *C2SP tlog-tiles Specification*. https://c2sp.org/tlog-tiles

## Appendix A. Test vectors

Test vector suites for this specification SHOULD cover:

1. **Key events (§4.1):**
   - Valid `Publish` (at `seq = 0` with `prev_hash = 0^64`, and `seq = 1` with `prev_hash = MapVal(ev_0)`), `Revoke`, and canonical `Burn` encodings with deterministic `ML-DSA-87` seeds `ξ` and hedged signing randomness `rnd`, including equivalence of canonical `Burn` constructed from `ξ`, expanded `sk`, raw `(ρ, s_1, s_2)`, and `(vk, s_1)` (covering both a key with `s_2_canon = 0` and a key with at least one non-zero `s_2_canon` boundary coordinate), and deriving a valid `Revoke` from `(ρ, s_1, s_2)` for two-phase `Revoke` → `Burn` submission.
   - Rejections: malformed `ek` (coefficient `≥ 3329`), non-zero `prev_hash` at `seq = 0`, cross-context signature replay (e.g., `Revoke` sig under `sig:key:publish`), `Burn` with non-canonical 3-bit `BitUnpack` codes (`5`, `6`, or `7`), `Burn` with non-minimal `s_2` (e.g., unnormalized raw `sk[800..1568]` or a non-boundary `s_2` coordinate perturbed by `±1` that leaves `t_1` unchanged), `Burn` whose reconstructed `vk'` fails `pkh_mldsa(vk') = id`, and trailing bytes.
2. **State machine (§4.2):**
   - Full lifecycle ladder: `Absent → Active(0) → Active(1) → Revoked → Burned` (plus direct `Absent → Burned` and `Active → Burned` on log/witness replay).
   - Rejections: skipped `seq` (`0 → 2`), replayed `seq` (`1 → 0`), mismatched `prev_hash` at `seq = prev_seq + 1`, unchanged `ek`, `Publish` after `Revoked`/`Burned`, duplicate `Revoke`, duplicate `Burn`.
3. **Merkle trees and bucket proofs (§5):**
   - Genesis checkpoint (`tree_size = 0`, `TLogEmpty`, `MapEmpty`) and `old_size = 0 → new_size > 0` transitions.
   - Tlog inclusion and consistency proofs across partial and full 256-entry tile boundaries (`tree_size = 1, 2, 3, 255, 256, 257, 513`), partial tile prefix slicing after tile growth (`.p/{w}` served after `avail > w`), and boundary proof lengths up to `MAX_INCLUSION_PROOF = 64` / `MAX_CONSISTENCY_PROOF = 65`.
   - Prefix-tree `map_root` invariance under insertion order.
   - Bucket completeness proofs covering all four `body` tags (`0`: normal with `n = 0, 1, 2, 64`; `1`: early-compressed empty; `2`: early-compressed stray leaf outside prefix; `3`: early-compressed single leaf inside prefix), plus `/bucket-proof` unchanged verification, plus rejections for unsorted/duplicate leaves, wrong prefix bits, wrong `depth`, and bad sibling hashes.
4. **Checkpoints, receipts, and local resolution (§§6–8):**
   - `WitnessedCheckpoint` verification with `ML-DSA-87` (quorum met, quorum unmet, duplicate witness IDs, invalid trusted-witness signature rejected even when remaining witnesses meet quorum, `n_witnesses > MAX_WITNESSES`, wrong `pkh_mldsa(log_vk)`, malformed genesis at `tree_size = 0`, `id_count = 0` at `tree_size > 0`, `id_count > tree_size`, `new.id_count < old_cp.id_count`, and `(new.id_count − old_cp.id_count) > (new.tree_size − old_cp.tree_size)`), witness `GET /checkpoint/{log_id}` verification (valid `9,462`-byte response, witness-assembled `WitnessedCheckpoint`, selective-freeze detection when a witness reports higher `tree_size`, and equivocation detection on equal `tree_size`), plus provisional (`receipt_type = 0`, `sig:log:provisional`) vs. witnessed (`receipt_type = 1`, `sig:log:checkpoint`) `InclusionReceipt` verification, hard failure (not downgrade to provisional) on a witnessed `InclusionReceipt` whose consistency proof fails, two-phase `Revoke` → witness confirmation → `Burn` submission (aborting before transmitting `Burn` if `Revoke` is not witness-confirmed), and cross-context rejection (`sig:log:provisional` rejected by `POST /cosign` and by `WitnessedCheckpoint` verification).
   - Local contact resolution: newly tracked `id` in an unchanged bucket forcing full `/bucket` fetch, local state monotonicity rejections against previously log-verified state (`Publish` `seq` rollback, `Δseq > Δtree_size` from `Absent` or `Active`, mismatched `prev_hash` or unchanged `ek` at `prev_seq + 1`, differing event at same `seq`, `Active → Absent`, `Revoked → Active/Absent`, differing `Revoke`, `Burned → Revoked/Active/Absent`), out-of-band `Revoke`/`Burn` overriding a censoring log without failing freshening, overlapping nicknames pinning the same `id_S`, recipient deduplication, refusing `--to self` encryption when `ID[id_self]`'s `ek` lacks a matching local `dk`, refusing detached signing when `id_self` is `Revoked` or `Burned` (while allowing signing-only `NoEncryptionKey` identities), keeping encrypted-message decryption strictly offline on `Unchecked` senders without triggering network lookups, log-verified `NoEncryptionKey` vs. `Unchecked` detached verification (online check vs. explicit offline flag reporting unchecked status), and intentional local disabling of sender status checks for historical encrypted message recovery.

## Appendix B. Security model and supporting arguments

This appendix summarizes the cryptographic assumptions and informal arguments supporting §2.3. A formal proof is outside the scope of this document.

### B.1 Cryptographic assumptions

- **EUF-CMA / SUF-CMA of `ML-DSA-87` [FIPS204]** in pure hedged mode against the adaptive quantum adversary of §2.2 (with adaptive chosen-message queries), with distinct pure-mode context strings separating every signing role across [MESSAGES.md](MESSAGES.md) and this document.
- **Collision resistance of `SHA-512` [FIPS180-4]** (full 64-byte output) against the quantum adversary, with pairwise prefix-free domain-separation labels separating all `hash:tlog:*`, `hash:map:*`, `hash:kem-key`, and `hash:mldsa-key` inputs.
- **Key-recovery / Module-LWE / Module-SIS hardness of `ML-DSA-87` [FIPS204] and preimage resistance of `SHA-512` [FIPS180-4]:** finding `(ρ, s_1, s_2)` with `‖s_1‖_∞, ‖s_2‖_∞ ≤ 2` whose reconstructed `vk' = pkEncode(ρ, Power2Round(ExpandA(ρ)·s_1 + s_2)_1)` satisfies `pkh_mldsa(vk') = id` without compromising `ξ`, `sk`, `(s_1, s_2)`, or `s_1` requires breaking `ML-DSA-87` secret-key recovery (Module-LWE) or `SHA-512` preimage resistance; uniqueness of `s_1` for a fixed `vk'` follows from `ML-DSA-87` lattice parameters, and uniqueness of `s_2` follows deterministically from the §4.1 minimal-magnitude `Power2Round` canonicality rule.
- **Constant-time secret execution:** Online endpoints implement secret-bearing cryptographic operations in constant time with respect to secret inputs and draw fresh `RBG` randomness (§9).

### B.2 Argument sketches

- **Event authenticity without trusting logs or witnesses.** Every bucket response delivers the winning raw event bytes (§5.4), and clients run standalone verification (§4.1) directly on every matched event. Under `ML-DSA-87` adaptive unforgeability, no adaptive adversary—even in collusion with the log operator and every witness—can fabricate `Publish` or `Revoke` for an honest `id`. Under `ML-DSA-87` secret-key recovery hardness and `SHA-512` preimage resistance, no coalition can fabricate `Burn` for an uncompromised identity.
- **Prefix-map completeness and binding.** In `SubtreeHash` (§5.2), `MapEmpty`, `MapLeaf`, and `MapNode` use pairwise prefix-free domain labels, and `MapLeaf` commits to both the full 512-bit key `k` and `MapVal(ev)`. Under `SHA-512` collision resistance, a given `map_root` binds a unique finite set of `(k, ev)` pairs and a unique subtree hash at every `d`-bit prefix `P`. Consequently, any valid `MerkleWalk` proof (§5.4) commits to the exact complete subset of entries under `P`; omitting, adding, or altering any entry in bucket `P` requires a `SHA-512` collision. Likewise, an unchanged `subtree_hash` verified via `/bucket-proof` at the same `(depth, P)` guarantees that the subset of entries under `P` is identical to the prior verified `/bucket` response, proving no state change for every `id` that was resolved from that prior response.
- **Upfront non-omission, split-view resistance, and selective-freeze resistance.** Every verifying witness (§6.2) checks `log_sig`, serializes catch-up per log, verifies append-only growth from its durably committed `last_checkpoint_body`, streams and validates every event in `[old_size, new_size)`, and atomically commits (under a durable CAS precondition on `last_checkpoint_body`) and signs `checkpoint_body` only when its independently folded `(log_root, id_count, map_root)` matches byte-for-byte. Under `ML-DSA-87` adaptive unforgeability and an honest witness quorum for a client (fewer than its quorum compromised when a checkpoint is cosigned), a malicious log cannot adaptively obtain quorum cosignatures on a `map_root` that omits an admitted tlog event. Whenever every quorum accepted by Client A and every quorum accepted by Client B share at least one witness that remains honest (and retains its durable `last_checkpoint_body`) across **both** checkpoints' cosigning times (requiring `2k − n > f` for symmetric `k`-of-`n` policies against `f` compromised witnesses, §6.1), the log cannot obtain valid cosignatures on two conflicting checkpoints for A and B because that shared honest witness refuses to cosign forks. Furthermore, exposing each witness's persisted `(last_checkpoint_body, last_log_sig, last_witness_sig)` via `GET /checkpoint/{log_id}` (§7.4) prevents a malicious log from selectively freezing a client on an older witnessed checkpoint while advancing the log for at least one reachable honest witness, and lets clients align on a shared `tree_size` instead of origin-personalized `tree_size` tags (§2.5). For returning clients, RFC 9162 consistency proofs and `id_count` bounds (§6.1) together with strict per-`id` local state monotonicity (§8.2) detect tlog forks, `id_count` manipulation, and rollback or un-revocation/un-burning of any previously log-verified `id` state even if the witness quorum is adaptively compromised later (whereas upfront non-omission of brand-new, never-before-seen events in `map_root` and fresh-client bootstrapping rely on quorum honesty at cosigning time).
- **Hardware-key hijack recovery.** Because `Revoke` accepts transitions from `Absent` or `Active` (§4.2) and omits `seq` and `prev_hash`, a pre-generated `Revoke` certificate remains valid even after an adversary with adaptive signing-only access to a hardware `sk` publishes unauthorized `Publish` rotations at arbitrary higher sequence numbers. Conversely, because each `Publish(seq > 0)` chains to `prev_hash = MapVal(prev_ev)` (§§4.1–4.2), a single honest rotation with a fresh random `ek` cryptographically invalidates any dormant future `Publish` events pre-signed during a transient signing-only compromise. Once `Revoke(vk, σ)` enters the log, `ID[id]` transitions to `Revoked` and contacts reject `id` on their next freshening (§8.2); if `ξ`, expanded `sk`, or `(ρ, s_1, s_2)` is later extracted or available, clients submit `Revoke` first and wait for witness confirmation before submitting `Burn(id, ρ, s_1, s_2)` (§7.3), preventing a censoring malicious log from harvesting `(ρ, s_1, s_2)` to append unauthorized `Publish` events.
- **Bounded forward secrecy.** Each `Publish` increments `seq` by `+1`, chains to `prev_hash = MapVal(prev_ev)`, and replaces `id`'s active `ek` in `ID` (re-checked atomically under the log's append lock against concurrent/racing submissions, §7.3), and returning clients reject any `seq` regression, `prev_hash` mismatch at `prev_seq + 1`, or `Δseq > Δtree_size` jump against previously log-verified state (§8.2). Replaying an earlier `Publish` fails the `seq = prev_seq + 1` check on logs/witnesses and fails local monotonicity on returning clients. Once senders freshen and the owner deletes old `(d, z)` seeds, messages encrypted to retired `ek`s cannot be decapsulated even if the owner's current `dk`s or `sk` are adaptively compromised later (as shown in [MESSAGES.md](MESSAGES.md) Appendix C).
- **Adaptive and remote-timing resilience.** Hedged pure-mode signing with fresh `RBG` randomness (§9) prevents an adaptive adversary from triggering repeatable deterministic signing traces across repeated queries to `ML-DSA-87` signers, witness cosignature caching (§6.2) prevents public checkpoint replays from acting as an unbounded signing-timing oracle on `witness_sk`, and constant-time execution of secret-bearing cryptographic operations (§9) prevents remote latency measurements from leaking secret signing keys. Per-log witness serialization with durable CAS pre-signing commits (§6.2), domain separation between provisional submission receipts (`sig:log:provisional`, §7.3) and cosignable snapshot checkpoints (`sig:log:checkpoint`, §6.1), and atomic log append locks (§7.3) prevent concurrent or racing online requests from inducing split-view signatures, invalid state transitions, or witness quorum starvation. Non-secret structural timing, CDN cache timing, and local/physical side channels remain outside these cryptographic guarantees (§2.5).
