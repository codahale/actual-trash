# Actual Trash — Key Distribution Protocol Design

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## Contents

- [1. Goals and design overview](#1-goals-and-design-overview)
- [2. Threat model and security targets](#2-threat-model-and-security-targets)
- [3. Primitives and conventions](#3-primitives-and-conventions)
- [4. Key events and state machine](#4-key-events-and-state-machine)
- [5. Transparency log](#5-transparency-log)
- [6. Checkpoints and validating witnesses](#6-checkpoints-and-validating-witnesses)
- [7. Network protocol](#7-network-protocol)
- [8. Local state and Messages integration](#8-local-state-and-messages-integration)
- [9. Randomness and constant-time execution](#9-randomness-and-constant-time-execution)
- [10. Operational guidance (non-normative)](#10-operational-guidance-non-normative)
- [11. Versioning](#11-versioning)
- [12. References](#12-references)
- [Appendices A–B](#appendix-a-test-vectors): [Test vectors](#appendix-a-test-vectors) · [Security model and supporting arguments](#appendix-b-security-model-and-supporting-arguments)

## 1. Goals and design overview

[MESSAGES.md](MESSAGES.md) assumes that callers already have trusted keys. Once a user verifies a contact's identity out of band, the key distribution layer lets them determine which encryption key to use and whether the identity has been revoked.

**Design requirements**

- **Identity and key lifecycle.** Users can rotate or retire an encryption key without changing their identity, use a signing-only identity, and keep their signing key in non-exportable hardware. They can permanently revoke an identity after loss or compromise of that hardware and distribute the revocation even if the log censors it.
- **Offline operation.** While disconnected, users can sign files and encrypt to known contacts. They can also decrypt and authenticate messages and verify detached signatures from known contacts. Users control how much staleness they tolerate in cached key information. Adding a contact or checking the revocation status of a previously unknown signer may require an explicit refresh.
- **Contact privacy.** Thin clients retrieve groups of identities by fingerprint prefix. Users can keep all lookups, including the first one, private from public services by running a full replica locally or sharing one private directory server across their devices (§2.3, Target 6).
- **Independent verification.** Users at heightened risk can run their own checks for incorrect directory state and conflicting histories without disclosing their contacts. Eventual detection of such misbehavior is acceptable if those checks are practical for individuals to run. A design relying on detection needs a way to compare independent observations of the log (§2.3, Target 3).
- **Owner auditing.** An owner can detect every unauthorized publication in the audited history, even if a later change restored the original key before the owner next synchronized.
- **Freshness.** There is a finite bound on how long the service can conceal a published update or revocation from a client while continuing to convince that client its view is fresh. This bound is independent of the user's offline staleness policy.
- **Deployment cost.** Routine synchronization is affordable on metered connections. An individual can operate a community log or an independent auditor on a modest virtual private server.

These requirements apply under the threat model in §2.2, including adaptive quantum adversaries. Section 2.3 specifies the security targets, including authenticity, rollback protection and bounded forward secrecy.

**Desirable properties**

- Hide how many contacts users have and when they add or remove them.
- Prevent clients from accepting conflicting histories in the first place.
- Support 10 million or more active identities using shared, cacheable directory reads (§2.5).

### 1.1 Design overview

The protocol uses `ML-DSA-87` [FIPS204] for identity, log and witness signatures and `ML-KEM-1024` [FIPS203] for confidentiality. An identity is a 64-byte fingerprint `id = pkh_mldsa(vk)` of the verification key. Human-readable names stay in the user's private contact map. Public events carry no names, timestamps, validity windows, device identifiers or revocation reasons.

1. **Key events (§4).** Each event carries its verification key and signature. An effective `Publish` sets the identity's one active encapsulation key `ek` or indicates signing only. Its 201-byte signed transcript includes a sequence number and, after the first publication, the hash of the preceding effective publication. `Revoke` signs only the 64-byte identity, so a certificate prepared in advance remains usable after any number of rotations. Revocation is terminal.

2. **One authoritative log (§§4–5).** The log server orders standalone-valid events. Anyone can replay that order to derive the current directory, the effective revision of every prefix and each owner's audit history. An event can be recorded without taking effect.

3. **Publication (§§6–7).** The log server maintains its own directory and audit indexes, constructs the update proofs and signs the checkpoint. Witness servers independently verify the advance against durable state before cosigning. Directory servers replay the published log to serve lookups. Publication can proceed with every directory server offline.

4. **Two ways to synchronize (§8).** A full replica reads every event and checks all three roots. A thin client authenticates selected buckets, verifies signed events and relies on validating witnesses for the reduction across skipped transitions. Both can audit their own publications and work offline. A private directory server keeps one full replica for all its thin clients and answers every read locally (§6.4).

### 1.2 Operations

1. **Key lifecycle publication (§§4, 7.3).** Use `POST /submit/event` to publish or rotate an active `ek` (`Publish`) or revoke an identity (`Revoke`). Live, pre-generated, and sidewalk revocations (§2.4) all use the same certificate format.
2. **Asynchronous freshening (§8.2).** Select a checkpoint, verify its extension of the local log pin and refresh the full replica or selected buckets. Check witness times at commit. Thin clients can refresh on a schedule or by explicit request.
3. **Owner audit (§8.2).** Compare every recorded standalone-valid publication for each local identity with the exact events authorized locally, even if a later event superseded it.
4. **Offline [MESSAGES.md](MESSAGES.md) operations (§8.3).** Resolve keys and check status from local state. Signing, encrypting, decrypting and verifying never initiate network requests.

### 1.3 Non-goals

- Online or interactive key exchange, per-message forward secrecy, or group key management (use TLS or MLS).
- Human-readable global directories, usernames, profile metadata, key discovery / out-of-band identity verification, in-band identity succession or transfers, revocation reasons, or web-of-trust endorsements.
- Multi-device key management or device identifiers.
- Timestamping messages or individual key events, signed key expiration / validity windows, pre-published future key bundles, or long-term archival verification across future key revocations (without local pre-revocation receipt pinning or external timestamping, §§2.5, 10.4).
- On-disk serialization, secret-key storage formats, or encryption at rest for local client state.
- Protocol-level anti-spam, write-side DoS defense, or admission-control wire formats (rate limiting, authentication, and abuse controls belong in deployment-specific HTTP middleware, §10.1).
- Forcing publication or continued availability of data after log compromise. Recovery of lost trust in the log key requires independent provisioning.
- Multi-log contact routing, federation, or consensus across distinct logs (each client/deployment configures a single log `(log_url, log_vk)` without locking the ecosystem to a single global provider; cross-log federation is out of scope).
- Hiding public write-side log activity (event insertion order and rotation cadence), client sync positions, timestamps or IP addresses (transport-layer anonymizers like Tor/proxies remain optional operational layers, §10.5), non-secret operational or CDN cache timing, offline client timing, or local and physical side channels (§§2.2, 2.5).
- Resilience to a broken `RBG` (§9).

## 2. Threat model and security targets

This section states the adversarial model, security targets, and known limitations of the key distribution layer. Appendix B collects the supporting cryptographic arguments.

### 2.1 Actors and keys

- **Participant (`id`, `vk`, `sk`, `ek`, `dk`):** An individual with an `ML-DSA-87` identity key pair `(vk, sk)` (generated from a 32-byte FIPS 204 seed `ξ`), identified compactly by its 64-byte identity `id = pkh_mldsa(vk)` (§3.1), and holding zero or more `ML-KEM-1024` decapsulation key seeds `(d, z)` (with encapsulation keys `ek`). As in [MESSAGES.md](MESSAGES.md) §2.1, honest `ML-DSA-87` and `ML-KEM-1024` keys are generated independently from `RBG`.
- **Log server (`log_vk`, `log_sk`).** Admits events and maintains the append-only transparency log (tlog). Builds the authenticated directory and audit indexes, generates validation proofs, signs checkpoints, collects cosignatures and publishes checkpoints, tiles and the validation archive (§§6.3, 7.2–7.3).
- **Directory server.** Verifies public checkpoints and replays event tiles to build its own indexes (§6.4). Serves versioned subtrees, bucket pages, revocation certificates and owner histories (§7.5). It needs no registration with the log and holds no signing authority.
- **Witness server (`witness_vk`, `witness_sk`).** For each pinned log, verifies proposed advances, retains bounded durable state and returns timestamped cosignatures (§7.4). Catches up from the public validation archive (§6.3). The client provisions witness keys and a threshold independently (§6.1).
- **Full replica / auditor.** Replays public log tiles from genesis. A replica may check a directory server's output, monitor its own or others' identities or operate a private directory server.
- **Thin client.** Stores a log pin and selected identity states. A successful lookup at a checkpoint must give the same state for the selected identity as full replay through that checkpoint, subject to §2.2.
- **Outside observer:** Sees all public log tiles, checkpoints, and network traffic metadata (timing, IP addresses, sizes, and shared CDN/proxy cache timing).

Each server role MUST be independently deployable. The roles require no shared storage or private coordination protocol. A log server need not expose any directory endpoints. Operators MAY host multiple roles together.

### 2.2 Adversary behavior and observations

As in [MESSAGES.md](MESSAGES.md) §2.2, the adversary knows the protocol and all public keys, may perform quantum computation, and interacts classically and **adaptively** with honest participants, log servers, directory servers, witness servers, and network intermediaries—adapting each key choice, event submission, query, cosign request, corruption, and network action to all earlier observations. Its capabilities include the following.

- **Control directory servers and interact with every endpoint.** Serve arbitrary bytes, inconsistent pages or proofs, withhold data or mix checkpoints. Observe requested prefixes, owner identities, timing and cache state. Coordinate observations across all services. Submit arbitrary events and cosign requests, including concurrent requests, replays and malformed inputs.
- **Interact adaptively with honest participants and keys:** Generate arbitrary adversarial `ML-DSA-87` and `ML-KEM-1024` keys, induce or observe honest participants' key lifecycle events and freshening requests, and adapt subsequent actions to observed states.
- **Perform remote timing and cache-timing measurements:** Measure response latencies, HTTP status codes, and shared CDN/proxy cache timing across adaptive requests to all three server roles.
- **Adaptively compromise the log operator:** Compromise `log_sk` and all log server state at any point—including after clients have verified earlier checkpoints—attempting to forge user events, insert malformed or state-violating entries into the tlog, censor submissions, present conflicting checkpoints (split views) to different clients or witnesses, or **selectively freeze** targeted clients on an older genuine witnessed checkpoint even after admitting newer `Publish`/`Revoke` events and advancing the log for witnesses and other clients.
- **Adaptively compromise witnesses.** A compromised witness can sign arbitrary bodies and times or withhold signatures. Split-view resistance requires each pair of accepted quorums to share a witness that stays honest and retains durable state (§6.1). Bounded freshness also requires a trustworthy clock at such a witness. Count distinct affected keys over the relevant history, including keys compromised after signing that can still produce apparently valid signatures. A bound on simultaneous compromises alone is insufficient. Returning clients check log extension independently. Thin clients also require at least one honest validating witness in every accepted quorum, including the trust chain used to initialize new witnesses.
- **Adaptively compromise user keys.** Compromise individual `ML-KEM` decapsulation keys `dk` (without compromising `sk`), or gain the ability to produce `ML-DSA-87` signatures under an identity's `vk` at any point, including after observing earlier honest rotations or messages. Even temporary signing access to a hardware token holding `sk` counts as compromise.
- **Actively control the network across all links:** Intercept, delay, drop, replay, or reorder network traffic among clients and all server roles, including through CDNs or proxies (causing clients to operate on stale prefixes, delaying witness cosigning, or correlating traffic metadata).

**Threat-model boundaries and preconditions:**
- **Safety and availability.** Signed events and a client's retained log pin remain independently checkable under log compromise. The directory and audit roots bind answers to a checkpoint. Thin clients rely on the validating quorum to link those roots to the complete event history. The parties may collude in observing traffic even when the integrity assumptions hold. No quorum guarantees data delivery. The private deployment in Target 6 requires trust in the directory operator for confidentiality of requests. Clients verify the same proofs and signatures in both deployments.
- **Clock and quorum assumptions.** Freshness depends on trustworthy time at both ends ([RFC 9334 §10.1](https://www.rfc-editor.org/rfc/rfc9334.html#section-10.1)). At the time a client commits a verified sync, assume its clock differs from real time by at most `ε_C` seconds. For every pair of relevant quorums, at least one continuously honest shared witness must have sampled its signing times within `ε_W` seconds of real time (§6.1). These bounds include rounding to whole seconds and any delay between the client's final clock sample and commit. For freshness, count witnesses with unbounded clock error against the fault budget, including correlated failures of a shared time source. Neither the log's clock nor HTTP metadata is trusted. Undetected client clock rollback or loss of these bounds can invalidate freshness without invalidating signatures.
- **Scope of freshness.** The five-minute test applies separately at each commit, including individual bucket commits. Offline use has a separate local staleness policy (§8). A failed or deferred sync cannot refresh an observation time. Authenticated evidence of a changed audit history or a revocation can still restrict use (§8.2). Witnesses cannot force admission, publication or delivery of an event.
- **Prospective trust.** Cosignatures date a witness's observation of a checkpoint. They establish no creation time for a message, detached signature or individual key event. Archival verification across revocation remains out of scope (§§2.5, 10.4).
- **Timing, side-channel, and operational DoS boundaries:** Remote execution-timing attacks against secret-bearing cryptographic operations on the protocol's online server endpoints (`log_sk` on log servers and `witness_sk` on witness servers) are **in scope** (§§2.3, 2.5, 9). By contrast, **local and physical side channels** (power, electromagnetic, fault injection, or co-resident microarchitectural/cache attacks), **non-secret operational and structural timing** (tile sizes, public validation stages, CDN cache timing), **client operation timing and probe-based decryption latency** ([MESSAGES.md](MESSAGES.md) §§2.2, 2.5), **write-side spam, Sybil floods, and unauthenticated `POST /submit/event` CPU exhaustion** (§10.1), and **server availability/DoS** remain outside the protocol threat model.

### 2.3 Security targets

Appendix B explains how the protocol meets these targets under the threat model in §2.2.

1. **Authenticity.** Infrastructure operators cannot forge key changes or revocations for an uncompromised identity.

   Even if the log and every witness collude, a client accepts a `Publish` or `Revoke` for an honest identity only if its signing key produced the event. A valid signature alone cannot tell the owner whether someone used the signing key without permission (Target 4).

2. **Rollback protection.** Replaying or racing an older valid update cannot restore a superseded encryption key or reverse an observed revocation.

   A full replica checks every transition. A thin client independently enforces sequence and predecessor checks against retained states (§8.2). Across a gap it needs the validating quorum to establish that the intervening transitions were legal. Neither client permits reversal of a retained revocation, including a locally imported one. A thin client may forget both active and revoked identities seen only incidentally when it evicts a bucket (§8.2.2).

3. **History integrity and bounded selective freezing.** An independent auditor can check that the directory reflects the published history. Conflicting histories must be preventable or detectable. Even where detection can be delayed, a client must stop accepting a selectively frozen view as fresh within a bounded time.

   - **Completeness.** Full replicas replay all entries and compare the three roots. Thin clients reconstruct entire requested subtrees and verify their paths to a witnessed directory root. For contact lookups, only a complete authenticated bucket establishes absence. Owners verify their own slot and a separate history commitment. Replay alone cannot reveal a separate history shown only to other clients.
   - **Consistency.** Under quorum intersection (§6.1), a malicious log cannot obtain accepted quorums for conflicting histories. Two log-signed checkpoints with different roots at the same size provide evidence of equivocation.
   - **Freshness.** Let `T` be the real time when a checkpoint first obtains a valid quorum that satisfies the intersection requirements of §6.1 with the client's policy. Under §2.2, every full sync or individual bucket refresh committed as `Verified` more than `300 + ε_W + ε_C` seconds after `T` covers at least that log prefix for the refreshed state (Appendix B.2). Within this window a client can accept an older prefix even after a rotation or revocation has reached quorum. Submission alone starts no such deadline. With `k = 0`, full replicas opt out of both quorum protections (§6.1). Offline use follows a separate user-configurable staleness policy (§8.3).

4. **Owner auditing and recovery from signing-key compromise.** Owners can detect every unauthorized transition, including a temporary substitution followed by restoration of their original key. They can permanently revoke the identity even after an attacker has used the signing key to change its encryption key.

   The owner's client checks every standalone-valid `Publish` for its own identities in the verified history, even when it failed the transition rules. The check distinguishes exact replays from different signed events. An authenticated change to the audit history blocks new publications, encryption and detached signing under that identity until the missing history is checked. Alerts persist across subsequent rotations. Detection depends on periodic synchronization and retention of the local authorization record (§§2.5, 8.2).

   A pre-generated `Revoke` remains admissible at any sequence number and permanently revokes the identity for a client as soon as that client activates it, imports it or applies it from the log (§8.1). An honest rotation prevents dormant pre-signed `Publish` chains from succeeding later. Any suspected transient signing-only compromise of `sk` MUST still be remediated by immediately revoking `id`. The attacker could also have pre-signed a revocation, messages or detached signatures while holding signing access (§2.5).

5. **Bounded forward secrecy.** Once an owner securely deletes an old decryption key, later compromise of current keys should leave messages protected by the deleted key confidential.

   Compromising a decapsulation key `dk` exposes only messages encapsulated to its corresponding `ek`. After rotation, senders switch to the new `ek`. Once the owner deletes the old `dk`, messages encrypted to the old `ek` remain confidential against later compromise of the remaining decapsulation keys or the identity signing key. On suspected compromise of a `dk`, the owner deletes it immediately and rotates to a fresh `ek` or retires encryption (§§8.1, 10.3).

6. **Contact membership and usage privacy.** A full replica and thin clients using a private directory server (§6.4) have information-theoretic lookup privacy with respect to the public services’ view of protocol reads. For fixed public history, replica configuration, initial state and upstream network conditions, the distribution of public read requests is identical for any sequence of lookups, including none. Adding or removing contacts, checking revocations, auditing an owner and retrying a failed lookup reveal no information through those requests about contact membership, count or use.

   Synchronization must be independent of lookups. When using a private directory, the server sees its clients’ requests. Both the server and the path to it must be within the user’s trust boundary. The guarantee excludes observers of that path, network timing side channels and public writes. Public services can still observe the replica’s synchronization traffic (§2.5).

   A thin client has only best-effort prefix privacy against the directory server it queries, even a private one. Given the same cache and checkpoint, a bucket read uses the same request and verification procedure for any target in that bucket. Which historical groups are needed depends on local revocation evidence. A certificate request reveals at least the bucket prefix even when the bucket itself was cached. A group can contain a single revoked identity (§7.5). There is no minimum anonymity set. Timing, prefixes, request counts, splits, history, auxiliary knowledge and additional certificate groups can identify contacts. No decoy requests are required. Direct owner audits disclose the audited identity. Both modes keep message operations offline.

7. **Remote timing resistance.** Adaptive remote timing measurements against honest online servers should not reveal their signing keys.

   Logs and witnesses rely on constant-time secret processing and fresh hedged signing randomness. Witnesses also reuse recent cosignatures for duplicate requests. This protection depends on the implementation (§§2.5, 6.2, 9 and Appendix B.1).

### 2.4 Statement of possession and sidewalk revocation

- **Signed statement of possession for `Publish`.** When `has_ek = 1`, the identity owner's `ML-DSA-87` signature attests to possession of the `dk` corresponding to `ek` [RFC9883]. Clients MUST derive `ek` locally from a freshly generated `(d, z)` seed pair. [MESSAGES.md](MESSAGES.md) §2.4 binds each recipient entry to `(id_R, pkh_kem(ek_R))`, so copying another user's `ek` into a `Publish` under a different identity does not let the publisher redirect or decrypt messages intended for that user.
- **Sidewalk revocation without secret-key disclosure.** Anyone who gains an identity's signing capability, for example through a leaked 32-byte FIPS 204 seed `ξ`, can sign and submit a `Revoke` event (§§4.1, 7.3) to permanently revoke `id` without publishing secret key material to the log. A first valid revocation is terminal even without any prior publication.

### 2.5 Known limitations

**Availability, scaling, and monitoring:**
- **Full replication.** Each full replica downloads all history and processes every new entry. A private directory server incurs this cost once for all its thin clients. At four rotations per year each encryption-enabled identity adds `4 × (8,861 + 4) = 35,460` bytes per year including framing. The estimates below count rotations alone, excluding initial publications and repeated downloads.

  | Active identities | Average per replica per day | Per replica per year | Bootstrap after three years |
  |---:|---:|---:|---:|
  | 1,000 | 97 KB | 35.46 MB | 106.38 MB |
  | 10,000 | 972 KB | 354.60 MB | 1.06 GB |
  | 10,000,000 | 972 MB | 354.60 GB | 1.06 TB |

- **Bucket costs.** With uniformly distributed fingerprints, 10 million active encryption-enabled identities and 100 million revoked identities at 15 bits, a mean snapshot contains about 305 active records and 3,052 compact revocations. At 8,873 and 148 bytes respectively including record framing this is about 3.16 MB, or roughly 316 MB for 100 distinct buckets. This excludes proofs, page headers and extra certificate groups. Quarterly rotations alone change about 3.3 records per bucket per day. Rounding requests up, high turnover, concentrated prefixes and new registrations increase traffic. The two split thresholds (§4.2) keep the mean compact snapshot below 6,800 records and 4.29 MiB before page headers. Individual buckets and counted responses with inline certificates can exceed either page limit (§7.5).

- **Repeated partial tiles.** Fetching the entire starting tile on each sync repeats up to 255 previously verified frames. Model an initially empty log with `⌊day · 4N / 365⌋` cumulative encryption-enabled publishes on each day from 1 through 365 for `N` users. With daily syncs, full responses transfer 441.80 MB at `N = 1,000` and 773.99 MB at `N = 10,000` over the year. Reusing each verified partial tile with byte ranges (§§7.2, 8.2) reduces those totals to 35.46 MB and 354.60 MB (92% and 54% savings). These modeled totals count event bodies only and assume successful transfers, an intact cache and honored ranges. Cold bootstrap still requires every frame.
- **Availability.** Witness servers validate the actual events without needing a complete replica. Withholding an event, original batch proof, owner history or required certificate can stall some operations indefinitely. A root proves no continuing availability. An unavailable directory can be replaced by another configured replica of the same log, subject to §8.1.
- **Log censorship.** Neither tlog proofs nor witnesses can force a malicious log operator to admit a submitted event (such as `Revoke`). Because `Revoke` is self-contained and carries no log identifier, users can distribute a censored `Revoke` safely out of band for direct local import (§§4.3, 8.1) without disclosing any secret key material.
- **Owner monitoring for unauthorized events.** Neither logs nor witnesses can distinguish a legitimate signature from one produced via hijacked signing access to a user's `sk` (e.g., unauthorized hardware-token access). Discovering an unauthorized `Publish` on `id_self` in time to revoke relies on the key owner—or an auditor/monitor—periodically freshening and comparing every observed own-identity `Publish` with the append-only local set of authorized event hashes (§8.2). An attacker can sign two chained rotations, first to an attacker-controlled `ek` and then back to the owner's `ek`, before the owner next syncs; comparing only the final `ek` misses the intervening exposure. Because `Publish` carries no timestamps or device metadata, recovering an identity without a backed-up audit record cannot distinguish legitimate historical rotations from attacker insertions (§10.4).
- **Client staleness and eclipse.** A log or CDN can replay a still-recent quorum to selected clients. A client sees only the published checkpoint. It loses both early warning from a witness ahead of the log and the ability to assemble a newer checkpoint independently. After the bound in §2.3, withholding a quorum-backed advance prevents another `Verified` sync on the older prefix. Expiry cannot distinguish withholding from an outage or clock error. A censoring log can keep renewing its current checkpoint indefinitely if it never submits an advance to a quorum.
- **Revocation delay.** A stale, valid checkpoint can still deliver revocations. A client that misses a rotation or revocation during the replay window can continue using old keys until it syncs again, potentially much longer than five minutes. With witnesses enabled each identity remains `Unchecked` until covered by a verified sync or independently revoked (§8.2).

**Privacy, timing, and side channels:**
- **Public write-side activity and sync timing metadata.** Events carry no human-readable names or timestamps. The public tlog reveals relative event insertion order, per-identity `ek` rotation cadence (`seq`), and revocation activity across the log. Cosignatures expose each signer's observation time, including during idle periods. Fetching `/tile/entries/{I}` over direct HTTPS reveals the replica’s IP address, synchronization time and approximate `old_size` to the log or CDN. Submissions from the same IP can be linked to those syncs (§10.5). Archive reads reveal a returning witness’s progress. Clients never call the witness signing endpoint.
- **Timing and side channels.** Online log and witness endpoints mitigate remote timing attacks on `log_sk` and `witness_sk` via constant-time implementations, witness cosignature caching (§6.2), and fresh `RBG` hedged signing randomness (§9); because `ML-DSA-87` signing [FIPS204] uses a variable-iteration rejection-sampling loop, timing resistance relies on constant-time per-iteration execution (evaluating all rejection checks per iteration without secret-dependent branches) combined with fresh hedged randomness per call. Public and structural server timing (HTTP status stages `400`/`404`/`409`/`422`, CDN cache timing), local and physical side channels, and client operation timing remain outside the protocol threat model (see [MESSAGES.md](MESSAGES.md) §2.5; operational rotation and signing-service guidance in §§10.3, 10.5).
- **Local vs. remote rejection exposure and probe-based decryption timing.** Distinguishing *"sender revoked"* on encrypted messages MUST be surfaced only to the local user (and only after full header, trailer `σ_end`, `body_root`, and message-length verification succeed, §8.3.2); exposing distinct rejection causes to remote callers violates [MESSAGES.md](MESSAGES.md) §2.5. Furthermore, as established in [MESSAGES.md](MESSAGES.md) §§2.2 and 2.5, collapsing rejections into an opaque error—or isolating queues per caller—does **not** protect recipient privacy against peers or co-recipients who can submit padded `≥ 8.25 MiB` probe ciphertexts and observe any downstream latency or resource contention (e.g., by pipelining probes ahead of a benign message in their own queue, triggering a `4,096 · K` scan disparity). Decryption targets offline, user-initiated, or batch workflows; automated receivers accepting ciphertexts from untrusted or peer callers forfeit recipient privacy unless every message is paced to worst-case `4,096 · K` rejection work.

**Event and key semantics:**
- **No retroactive validity after revocation (prospective trust only).** Because witness timestamps do not date messages or detached signatures, revoking `id` invalidates *all* messages and detached signatures from `id`, including ones created before the revocation; long-term archival verification across future revocations is out of scope without local pre-revocation receipt pinning or external timestamping (§10.4). Revocation carries no reason field (since a compromised key could falsely submit a benign reason and pre-generated certs cannot anticipate future causes); users transitioning to a successor identity communicate out of band to pin the new `id`.
- **Transient signing-only compromise requires revocation.** While `prev_hash` chaining on `Publish` prevents dormant pre-signed `Publish` events from succeeding after an honest rotation and [MESSAGES.md](MESSAGES.md) §5.3's EOF `σ_end` prevents pre-signing blank-check headers for unknown future plaintexts, brief signing-only access to `sk` still allows an adversary to pre-sign `Revoke` and sign complete [MESSAGES.md](MESSAGES.md) encrypted messages or detached signatures chosen while signing access is held. Any suspected transient signing-only compromise of `sk` MUST therefore be treated as a full identity compromise requiring immediate `Revoke`.
- **No third-party `ek` revocation.** Compromised `ML-KEM-1024` decapsulation keys are recovered by publishing a fresh `ek` (`Publish` with `has_ek = 1`)—or retiring encryption without revoking `id` (`Publish` with `has_ek = 0`)—and deleting the compromised `dk` locally; a third party who discovers a leaked `ML-KEM` seed without the owner's `sk` cannot independently update or remove that `ek` on the log.
- **Unregistered identities.** A signing-only identity can remain absent. Revocations of such identities consume log, witness and directory capacity just like other revocations. Apply the operational limits in §10.1.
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
WITNESS_MAX_AGE       = 300      ; maximum cosignature age in seconds at client commit
WITNESS_RENEWAL       = 60       ; renewal interval in seconds for an unchanged checkpoint
MAX_CONSISTENCY_PROOF = 65       ; maximum RFC 9162 consistency proof hashes for u64 tree_size
MAX_TILE_LEVEL        = 7        ; maximum hash tile level L for u64 tree_size (2^(8·7) = 2^56)
MAX_BATCH_EVENTS      = 4096     ; new events per advancing checkpoint
MAX_BATCH_BYTES       = 67108864 ; complete validation request, including proofs
MAX_PAGE_BYTES        = 8388608  ; complete directory page, including framing
MAX_PAGE_RECORDS      = 8192
DEFAULT_BUCKET_BUDGET = 33554432 ; configurable per refresh, including retries
MAX_PREFIX_BITS       = 56       ; floor(log2((2^64 − 1) / 200))
SUBTREE_BITS          = 5        ; at most 32 child summaries per response

; Domain-separation helpers (reusing MESSAGES.md §3.1)
Label(purpose)        = NAME ‖ "-v1 " ‖ purpose
pkh_mldsa(vk)         = SHA-512(NAME ‖ " hash:mldsa-key" ‖ vk)   ; unversioned, identical to MESSAGES.md §4.2
pkh_kem(ek)           = SHA-512(NAME ‖ " hash:kem-key"   ‖ ek)   ; unversioned, identical to MESSAGES.md §4.2
```

All `purpose` strings extend the pairwise prefix-free `<role>:<name>` hierarchy of [MESSAGES.md](MESSAGES.md) §3.1 and are pairwise prefix-free with every label in [MESSAGES.md](MESSAGES.md). All four `ML-DSA-87` signing roles below sign compact fixed-size transcripts (`64`, `273`, `281`, and `201` bytes), yielding pure-mode SHAKE256 `μ` input lengths of `160`, `373`, `378`, and `298` bytes—all pairwise disjoint from each other, from [MESSAGES.md](MESSAGES.md)'s `μ` lengths (`198` and `423` bytes), and from `ML-KEM-1024`'s `33`- and `1,600`-byte SHAKE256 inputs ([MESSAGES.md](MESSAGES.md) §B.4).

| Primitive | Label expression | Purpose |
|---|---|---|
| SHA-512 | `NAME ‖ " hash:mldsa-key"` | Verification-key hash `pkh_mldsa(vk)` for user identities (`id`), `log_vk`, and `witness_vk` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `NAME ‖ " hash:kem-key"` | Encapsulation-key hash `pkh_kem(ek)` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `Label("hash:tlog:empty")` | Empty tlog root `TLogEmpty` (§5) |
| SHA-512 | `Label("hash:tlog:leaf")` | Tlog event leaf hash `TLogLeaf` (§5) |
| SHA-512 | `Label("hash:tlog:node")` | Tlog internal node hash `TLogNode` (§5) |
| SHA-512 | `Label("hash:dir:empty")`, `Label("hash:dir:leaf")`, `Label("hash:dir:node")`, `Label("hash:dir:root")` | Empty slot, populated leaf, internal node and directory commitment (§5.1) |
| SHA-512 | `Label("hash:audit:empty")`, `Label("hash:audit:leaf")`, `Label("hash:audit:node")` | Owner audit tree (§5.2) |
| SHA-512 | `Label("hash:audit:start")`, `Label("hash:audit:step")` | Per-identity history (§5.2) |
| SHA-512 | `Label("hash:http:body")` | Server-side representation validator (§§7.2, 7.5) |
| ML-DSA | `Label("sig:key:publish")` | `Publish` signature context (§4.1) |
| ML-DSA | `Label("sig:key:revoke")` | `Revoke` signature context (§4.1) |
| ML-DSA | `Label("sig:log:checkpoint")` | Log operator checkpoint signature context (§6.1) |
| ML-DSA | `Label("sig:log:witness")` | Timestamped witness cosignature context (§6.1) |

Notation follows [MESSAGES.md](MESSAGES.md) §§3.1, 4.1 (including `ML-DSA-87` and `ML-KEM-1024` operations):
- `|x|` is the length of `x` in bytes; indexes and offsets start at zero. `x[a..b]` is a half-open slice (excludes index `b`); `x[a..]` slices from `a` to the end; `a..=b` is inclusive; `[a, b)` denotes a half-open integer interval.
- `u8`, `u16`, `u32`, `u64` are big-endian unsigned integers; `‖` denotes concatenation.
- `popcount(x)` is the number of `1` bits in the unsigned integer `x` (`0 ≤ popcount(x) ≤ 64` for `u64`).
- `0^n` denotes `n` zero bytes.
- Length calculations use exact integers. Implementations MUST check bounds and prevent overflow and underflow before using lengths for allocation, indexing, or I/O.
- Imperative statements of the form "Require `X`" mean implementations MUST verify `X` and reject/fail if `X` does not hold.
- **ML-DSA-87:** `ML-DSA-87.Sign(sk, M, ctx)` MUST use the hedged pure variant of FIPS 204 Algorithm 2 (`ML-DSA.Sign`) with 32 bytes of fresh randomness `rnd ← RBG(32)` on every call (§9). `ML-DSA-87.Verify(vk, M, σ, ctx)` is FIPS 204 Algorithm 3 (`ML-DSA.Verify`).
- **Time.** Encode each `timestamp` as a `u64` count of whole Unix seconds since 1970-01-01 00:00:00 UTC, excluding leap seconds. Compare timestamps before subtracting and use checked arithmetic. An unavailable or unrepresentable clock reading MUST NOT be replaced with a default time.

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
| `checkpoint_body` | 273 (`64 + 8 + 64 + 64 + 64 + 8 + 1`) |
| Witness signing transcript (`u64(timestamp) ‖ checkpoint_body`) | 281 (`8 + 273`) |
| `CosignResponse` (§7.4) | 4,635 (`8 + 4,627`) |
| Witness entry (`pkh_mldsa(witness_vk) ‖ CosignResponse`) | 4,699 (`64 + 4,635`) |
| `WitnessedCheckpoint` with `w` witnesses (`0 ≤ w ≤ 256`) | `4,902 + 4,699·w` (23,698 for `w = 4`) |
| `CosignRequest` (§7.4) | 4,908 for renewal (`8 + 273 + 4,627`), at most `MAX_BATCH_BYTES` for advancement |
| Directory summary / complete 32-way group | 72 / 2,304 |
| Directory leaf value (absent / signing only / encryption enabled / revoked) | 1 / 81 / 145 / 81 |
| Active record including index and length / compact revocation excluding length | 7,305 or 8,873 / 144 |
| Revocation with inline certificate including length | 7,368 (`4 + 144 + 7,220`) |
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

Proposes a new confidentiality state for identity `id = pkh_mldsa(vk)` at sequence number `seq`, hash-chained via `prev_hash` (`0^64` for `seq = 0`, else `TLogLeaf(prev_ev)` per §5). An effective publication with `has_ek = 1` (`8,861` bytes) sets `id`'s active `ML-KEM-1024` encapsulation key to `Some(ek)`. An effective publication with `has_ek = 0` (`7,293` bytes) sets `id`'s active confidentiality key to `None`—allowing signing-only identities to register in the directory and allowing encryption-enabled identities to retire encryption without revoking `id`.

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

**Admission.** The log server MUST verify §4.1 before appending. It MUST NOT require a particular prior identity state. In particular, anyone may submit a valid `Revoke` for an unpublished identity. Admission controls (§10.1) can limit service. Retries of an admitted event with identical bytes are idempotent (§7.3). Independently generated signatures can give two events with the same fields different leaf hashes.

**Reduction.** The log server during checkpoint construction, validating witnesses, directory servers and other full replicas apply the following procedure in increasing global log index `i`, starting with an empty map `ID_log`, zero active and revoked counts `A` and `Z`, and prefix length `b = 0`. An entry failing §4.1 MUST fail validation of the entire proposed checkpoint. For a standalone-valid `ev`, set `id = event_id(ev)` and `h = TLogLeaf(ev)`. A missing entry denotes `Absent`.

| Prior state | Event and condition | New state | Population change |
|---|---|---|---|
| `Absent` | `Publish` with `seq = 0` | `Active(0, ek_opt, h)` | `A += 1` |
| `Active(s, e, p)` | `Publish` with `seq = s + 1`, `prev_hash = p` and `ek_opt ≠ e` | `Active(seq, ek_opt, h)` | none |
| `Absent` | `Revoke` | `Revoked` | `Z += 1` |
| `Active(...)` | `Revoke` | `Revoked` | `A -= 1`, `Z += 1` |

Every other case leaves the state unchanged. This includes a missing predecessor, a competing publication at an occupied sequence, consecutive equal keys (including `None`), a repeated event at the same state, and every event following `Revoked`. Compare optional keys by presence and, when present, `pkh_kem`. Only consecutive reuse is tested here. Honest publishers still generate fresh keys (§2.4). Evaluate each occurrence once in log order. Later events never cause a previously ineffective occurrence to be reconsidered. Deduplication is an admission rule. If a faulty log records identical bytes at two indices, reducers evaluate each occurrence against the state at its own index.

On an effective transition, record `i`, `h` and the new lifetime number `c` of effective events for this identity. The count starts at zero, increases by one on each transition and never resets. For an active identity `c = seq + 1`. A direct revocation has `c = 1`, and revoking sequence `s` gives `c = s + 2`. After **each** transition, increment `b` while either `A ≥ 400 · 2^b` or `Z ≥ 6,400 · 2^b`. Never decrease it. Use exact comparisons even when a threshold exceeds `u64`. All stored counts must fit `u64`.

Every occurrence contributes a leaf to the tlog. Only effective events change the directory. Every standalone-valid `Publish` and the first effective `Revoke` for each identity contribute to the audit history (§5.2), including publications after revocation. Local out-of-band certificates take precedence for use (§8) and never alter this reduction.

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
- **Event data tiles:** Tile index `I ≥ 0` holds the concatenation of `w` length-prefixed raw events `u32(|ev_{256·I}|) ‖ ev_{256·I} ‖ … ‖ u32(|ev_{256·I + w − 1}|) ‖ ev_{256·I + w − 1}`, where `w = min(256, size − 256·I)` (`1 ≤ w ≤ 256`). Each 4-byte big-endian `u32` prefix gives the exact byte length of the raw leaf `ev_i` (capped at `MAX_TILE_ENTRY_SIZE = 16,384` in v1); `TLogLeaf(ev_i)` hashes the raw `ev_i` bytes **excluding** the `u32` length prefix. A frame within the size cap must still pass §4.1.

**Reconstructing consistency proofs from hash tiles** (§8.2, thin clients)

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

For `0 < old_size < new_size`, `fetch_tile(L, I, size)` obtains the full tile if available at `size`, otherwise the exact partial width at that size (§7.2). Require the resulting proof to fit `MAX_CONSISTENCY_PROOF`. Passing `[TileSubtreeHash(new_size, s, l, fetch_tile) for (s, l) in ConsistencyProofCoords(old_size, new_size)]` to `VerifyConsistency` proves append-only consistency from `(old_size, old_root)` to `(new_size, new_root)`.

### 5.1 Authenticated directory

The directory and audit trees are deterministic indexes of the same log prefix. Each is a sparse binary tree of depth 512. The path is the 512 bits of `id`, most significant bit first, left for zero. Depth `d` counts bits consumed. Missing subtrees use the depth-specific empty values below. Servers can compress unary paths internally. Let `H = SHA-512`.

A directory slot contains the compact value `V` below. `i`, `c` and `h` come from §4.2. All fields have fixed lengths for their tag. A revoked slot keeps the hash and index of its first effective revocation permanently.

```
Absent                    u8(0)
Active(seq, None, h)      u8(1) ‖ u64(i) ‖ u64(seq) ‖ h
Active(seq, Some(ek), h)  u8(2) ‖ u64(i) ‖ u64(seq) ‖ h ‖ pkh_kem(ek)
Revoked                   u8(3) ‖ u64(i) ‖ u64(c) ‖ h
```

A summary `D = u64(revision) ‖ digest` is 72 bytes. The revision is the sum of the lifetime counts in the subtree. Compute the following bottom up, with children `L`, `R` at depth `d + 1`. Reject an overflowing sum.

```
D_empty[512]   = u64(0) ‖ H(Label("hash:dir:empty"))
D_leaf(id, V)  = u64(c) ‖ H(Label("hash:dir:leaf") ‖ id ‖ V)     ; V ≠ u8(0)
D_node(d,L,R)  = u64(L.revision + R.revision)
               ‖ H(Label("hash:dir:node") ‖ u16(d) ‖ L ‖ R)
D_empty[d]     = D_node(d, D_empty[d+1], D_empty[d+1])
directory_root = H(Label("hash:dir:root") ‖ u64(Z) ‖ D_root)
```

Here `D_root` summarizes the entire directory. The signed checkpoint also binds `A` and `b` (§6.1). Whenever opening `directory_root`, authenticate `Z` and `D_root` together. Require `Z < 6,400 · 2^b` and `A + Z ≤ D_root.revision ≤ tree_size`, with zero revision exactly for the empty directory. For any populated slot, require `1 ≤ c ≤ i + 1 ≤ tree_size`. An empty slot contributes `D_empty[512]`.

**Buckets.** A bucket contains the complete subtree at a prefix of exactly `b` bits. Its `bucket_root` is the digest of that summary. Every fingerprint has exactly one bucket, even if absent. Both thresholds in §4.2 split all buckets together. There are no local splits, merges or padding records. With growth driven by active identities, 100 identities give one bucket, 400 give two, 800 give four and 10 million give 32,768 (`b = 15`). At that depth, 209,715,200 revocations also trigger a split. The 200–400 active identity target is a mean during active growth. Revocation growth or a decline in active population can reduce that mean. Individual buckets may be empty.

For any prefix `p`, `revision(p) = revision(p0) + revision(p1)` at the same log position. A split changes only which subtrees clients fetch. For example, an old bucket at revision 950 may partition into children at 470 and 480. If their authenticated revisions are now 473 and 480, at most three records need updating in the first and none in the second. This holds across any number of missed splits.

**Records.** A complete snapshot has exactly one record per populated slot. Order records by strictly descending last effective global index `i`. All page records use `u32(payload_length) ‖ payload` (§7.5). The payload determines its type by length.

| Record | Payload | Payload bytes |
|---|---|---:|
| Active | `u64(i) ‖ Publish` | 7,301 or 8,869 |
| Revoked, compact | `id ‖ h ‖ u64(i) ‖ u64(c)` | 144 |
| Revoked, with certificate | compact payload followed by `Revoke` | 7,364 |

Derive active `id`, `h` and `V` from the signed event and index. For a revocation derive `V` from the compact fields. For each inline certificate or historical certificate matched to this slot (§7.5), require §4.1, a matching `id` and `TLogLeaf(Revoke) = h`. Both revocation encodings give the same summary. A compact commitment alone cannot establish a signed revocation for local use (§8.2). A client reconstructs a bucket by placing the records at their full paths, filling all other slots with empty values and reducing to depth `b`. Require the authenticated revision **and** digest. Record order alone never proves completeness.

### 5.2 Owner audit histories

For each identity, take the subsequence specified in §4.2 in increasing log index order. Starting at `start(id)`, append one step for each member. A nonempty history stores its final `head`. An empty history has no leaf, even though `start(id)` is defined.

```
start(id)       = H(Label("hash:audit:start") ‖ id)
step(head,i,ev) = H(Label("hash:audit:step") ‖ head ‖ u64(i) ‖ TLogLeaf(ev))
B_empty[512]    = H(Label("hash:audit:empty"))
B_leaf(id,head) = H(Label("hash:audit:leaf") ‖ id ‖ head)
B_node(d,L,R)   = H(Label("hash:audit:node") ‖ u16(d) ‖ L ‖ R)
B_empty[d]      = B_node(d, B_empty[d+1], B_empty[d+1])
audit_root      = B_root
```

Audit nodes are 64 bytes. Encode an old audit slot as `u8(0)` for absence or `u8(1) ‖ head` for presence. An absent directory entry can have a nonempty audit history, for example when the only publication has sequence 7. Only the first effective `Revoke` is needed to reproduce the terminal state. Later publications still extend the history.

### 5.3 Authentication paths and multiproofs

For either tree, the verifier determines the sorted, distinct target identities before parsing the proof. For a nonempty set of `q` targets, traverse from the root in depth-first order, left before right. At a targeted slot use its supplied value, including absence. At each maximal subtree with no target, stop and allocate one proof position for its summary. All other nodes are computed from their children.

Let `m` be the number of proof positions implied by those paths (`m ≤ 512·q`). The proof is a bitmap of `ceil(m / 8)` bytes followed by the nonempty summaries in traversal order. Bits run most significant first. A zero selects the empty summary at that depth. A one consumes a 72-byte directory summary or 64-byte audit node. Reject nonzero padding, explicit empty summaries, nonempty directory summaries with zero revision, missing bytes and extra data. The bitmap determines the exact proof boundary, including when another proof follows. Implementations can generate the traversal from sorted paths without allocating the expanded tree.

To verify an update, reduce twice with the same untargeted summaries. First authenticate the old values against the old roots (including `Z` for the directory). Then substitute the values obtained by replay and compute the new roots. A one-identity proof uses these same rules.

**Cached directory paths.** Starting from authenticated `D_root`, let `d = 0`. While `d < b`, fetch the ordered summaries for all `2^w` descendants exactly `w = min(SUBTREE_BITS, b − d)` levels below the current node. Include empty descendants and use increasing binary suffix order. Reduce adjacent pairs with `D_node` at their actual depths and require the current summary. Select the descendant indicated by the next `w` bits and advance `d` by `w`. The final summary authenticates the entire bucket. Depth zero needs no groups, 13 bits need widths 5, 5, 3 and 15 bits need three groups of 32. Clients can reuse a group whenever its parent digest, depth and width match (§7.5).

## 6. Checkpoints and validating witnesses

### 6.1 Checkpoint wire format and verification

The pinned 2,592-byte `ML-DSA-87` verification key `log_vk` identifies the log. Clients configure the log server, directory servers and witness policy out of band (§8.1). Witness servers pin `log_vk` per log. No endpoint supplies trust anchors.

```
checkpoint_body (273 B) =
    pkh_mldsa(log_vk)       (64)
  ‖ u64(tree_size)          ( 8)
  ‖ log_root                (64)
  ‖ directory_root          (64)
  ‖ audit_root              (64)
  ‖ u64(active_count)       ( 8)   ; A
  ‖ u8(prefix_bits)         ( 1)   ; b

CosignResponse = u64(timestamp) ‖ witness_sig                    (4635 B)

WitnessedCheckpoint =
    checkpoint_body                                              (273 B)
  ‖ log_sig                                                     (4627 B)
  ‖ u16(n_witnesses)                                               (2 B)
  ‖ n_witnesses × (pkh_mldsa(witness_vk)(64) ‖ CosignResponse(4635))
```

- `log_sig` is `ML-DSA-87.Sign(log_sk, checkpoint_body, ctx=Label("sig:log:checkpoint"))`.
- The witness chooses `timestamp` from its own clock (§6.2). It computes `witness_sig = ML-DSA-87.Sign(witness_sk, u64(timestamp) ‖ checkpoint_body, ctx=Label("sig:log:witness"))`. The witness attests that the body was its latest durable checkpoint for this log at the sampled time (see also [C2SP checkpoint cosignatures](https://c2sp.org/tlog-cosignature@v1.1.0#checkpoint-cosignatures)). It attests to standalone validity and correct reduction of the committed prefix, starting at genesis or at its certified bootstrap (§6.2). It makes no promise of continued data availability.
- Witness entries MAY appear in any order. Times may differ. For each response, the log MUST verify `ML-DSA-87.Verify(witness_vk, u64(timestamp) ‖ checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))` for the intended body and configured witness key before including it. Discard invalid responses. Include at most one entry per witness key.
- Binding `pkh_mldsa(log_vk)` inside `checkpoint_body` prevents cross-log replay of witness cosignatures while allowing a log operator to change its HTTPS host or CDN URL without invalidating checkpoints.
- Require `A ≤ tree_size`, `b ≤ MAX_PREFIX_BITS`, `A < 400 · 2^b` and, for `b > 0`, `tree_size ≥ 200 · 2^b`. Check the revocation threshold when `Z` is available from the authenticated directory (§5.1). At genesis require `tree_size = A = b = 0`, `log_root = TLogEmpty`, `D_root = D_empty[0]`, `Z = 0` in the §5.1 commitment and `audit_root = B_empty[0]`.

**Witness threshold.** Each client configures a `k`-of-`n` threshold over distinct trusted witness keys (§8.1). With witnesses enabled, `1 ≤ k ≤ min(n, MAX_WITNESSES)`. The policy tolerates at most `f` faulty witnesses (`0 ≤ f < k`, §2.2). Thin clients MUST require `k ≥ 1`. Only full replicas may set `k = 0`, opting out of witness protection against split views and selective freezing.

**Witness outages.** Clients and log servers MUST NOT automatically lower their configured thresholds, drop required witnesses or switch policies when witnesses are unreachable. A full replica can opt out only by explicit local configuration. If the log server cannot collect its publication threshold for a new body, it keeps the pending round and continues serving the published checkpoint. Admission may continue (§6.3).

Clients MUST reject a checkpoint lacking their required number of valid trusted signatures. An already published checkpoint remains eligible for verified synchronization while enough signatures still qualify at commit. An outage starts no new freshness interval. Once too few qualify, a valid checkpoint can still convey updates, including revocations, with `NotFresh` status (§8.2). Previously verified state remains available under local offline policy (§8.3).

For split-view resistance and bounded freshness, any two accepted quorums MUST share more than `f` witnesses. For clients using the same witness set with thresholds `k_A` and `k_B`, this requires `k_A + k_B − n > f`. With a common threshold `k`, the condition is `2k − n > f`. For example, `3`-of-`4` and `2`-of-`2` tolerate one compromised witness against split views. `2`-of-`3` tolerates none.

For different sets of trusted witness keys `S_A` and `S_B`, including during a policy transition, the corresponding condition is `k_A + k_B − |S_A ∪ S_B| > f_AB`. Count as faulty in `f_AB` any shared witness that could have been compromised or lost durable state from the earliest relevant signing through verification. For freshness also count shared witnesses whose clocks may have exceeded the assumed error bound when signing (§2.2). A replacement key counts as a distinct witness even if the operator stays the same (§10.2).

**Client checkpoint verification.** Verify `WitnessedCheckpoint` using the locally configured `log_vk`, trusted witness keys, threshold `k`, and optional previously verified checkpoint `old_cp`.

1. Parse `WitnessedCheckpoint` with no trailing bytes and require `n_witnesses ≤ MAX_WITNESSES`.
2. Require `checkpoint_body[0..64] = pkh_mldsa(log_vk)`.
3. Require the bounds and genesis rules above.
4. Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))`.
5. Require all `pkh_mldsa(witness_vk)` values to be pairwise distinct. Ignore entries outside the trusted set. For each trusted entry, require `ML-DSA-87.Verify(witness_vk, u64(timestamp) ‖ checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))`. An invalid trusted signature fails verification even if other entries meet the threshold. Require at least `k` valid trusted cosignatures regardless of age.
6. If `old_cp` exists:
   - Require `new.tree_size ≥ old_cp.tree_size`.
   - If `new.tree_size = old_cp.tree_size`, require `new.checkpoint_body = old_cp.checkpoint_body` (a mismatch is cryptographic evidence of split-view / equivocation).
   - If `new.tree_size > old_cp.tree_size`, require `new.prefix_bits ≥ old_cp.prefix_bits`. A full replica proves extension by appending the intervening events to its retained frontier. A thin client MUST verify `VerifyConsistency` (§5) against its retained log root using hash tiles, except that every tree extends the empty log. No size hint or directory proof replaces this check.

**Freshness of a valid checkpoint.** At client time `now`, a verified trusted cosignature qualifies exactly when `timestamp ≤ now` and `now − timestamp ≤ WITNESS_MAX_AGE`. Future and expired signatures contribute only to the validity check above. For `k ≥ 1`, freshness requires at least `k` qualifying signatures on this one body. Let `observed_at` be the `k`th largest qualifying timestamp, counting distinct witnesses even if their times coincide. Equivalently, take the oldest time among the `k` newest qualifying signatures.

Clients MUST evaluate this predicate at commit (§8.2). Historical verification, including journal replay and restoring a committed client checkpoint, MUST NOT depend on the current time. A restored signature alone cannot establish a new verified sync.

### 6.2 Validating witness procedure

Each witness server pins one `log_vk` per log. Witnesses receiving live cosigning requests also configure an `archive_url` per log for catch-up (§7.2). Keep `last_checkpoint_body`, the corresponding tlog frontier `F`, and an optional `last_signed = (checkpoint_body, log_sig, timestamp, witness_sig)` per log. The frontier uses at most 4,096 bytes. The other persistent fields are fixed size. Witnesses need no persistent identity database, bucket cache or history.

**Initialization and recovery.** For a new `(log_vk, witness_vk)` pair, bootstrap from a recent `WitnessedCheckpoint` when an existing validating quorum is available. Independently provision that quorum's keys, threshold and fault assumption. Verify §6.1 with `k ≥ 1` and require freshness at installation. Obtain the `popcount(tree_size)` frontier roots for the maximal subtrees in §5, for example by calling `TileSubtreeHash` in descending set-bit order at successive offsets from zero. Require the correct number and order and `FrontierRoot(F) = log_root`. Atomically install the body, `F` and `last_signed = None`. The new witness trusts the existing quorum for that prefix. If starting from genesis, install the unique genesis body, empty frontier and no signature, then validate every advance.

Bootstrap does not change the quorum intersection requirements (§6.1). After a crash recover the latest durable body and frontier, even if `last_signed` still covers an earlier body. If lost state or rollback cannot be ruled out, the witness MUST NOT resume signing for this log under that key. A recent quorum cannot establish how far that particular key may already have advanced (§10.2).

**Validation data.** An advancing request contains exactly the following fields after its signed header (§7.4). The number of events `n = new.tree_size − req_old_size` must be in `1..=MAX_BATCH_EVENTS`. The entire request must fit `MAX_BATCH_BYTES`.

```
u64(old_Z)
n × (u32(|ev|) ‖ ev)                   ; consecutive log order
q × (old_V ‖ old_audit_slot)           ; sorted distinct event identities
directory_multiproof
audit_multiproof
```

Derive the `q` identities solely from the events. Each appears once in increasing byte order regardless of the number of operations on it. Slot lengths follow from §§5.1–5.2. Both proofs use that same set (§5.3). Same-size requests have no validation data.

**Advance validation.** Given the durable old body and frontier, work on private copies.

1. Check the target's log identity, size and §6.1 bounds. Read exactly `n` frames, enforcing `MAX_TILE_ENTRY_SIZE` and the total byte bound before allocating from untrusted lengths. Append each raw event's `TLogLeaf` in order to a copy `F′` of the old frontier. Require `FrontierRoot(F′) = target.log_root` before any per-event signature or encapsulation key checks.
2. Verify every event under §4.1, then verify both multiproofs against the old body and `old_Z`. Check the slot and root count bounds at the old size. Reject any unconsumed bytes. Take the initial `A` and `b` from the old body.
3. Replay the frames in order at their actual indices. Apply §4.2 to the staged slots, including earlier updates in this batch. Update `A`, `Z`, `b`, revisions and audit heads as specified. If an audit slot is absent use `start(id)` on its first step.
4. Recompute both roots with the original untargeted summaries. Require all target fields, including `active_count` and `prefix_bits`, to match the result. Fail the whole advance on any error.

**Durable procedure.** For live and archived requests, read the fixed 4,908-byte header first (§7.4). Look up the pinned log key, check `req_old_size ≤ new.tree_size` and both batch bounds as far as the header and declared length permit, and verify `log_sig` before buffering `validation_data`. Bound all subsequent reads independently of the declared length. Serialize live and archived advances and renewals for each log from durable read through commit, including signature persistence when signing. Every write MUST atomically compare the expected prior state, including the cached signature or an equivalent generation counter. Abort on a race. Never release a signature before its write is durable.

1. Read the durable state for the verified log. For an archived request require the requested base size and a strict advance within the catch-up range (§6.3).
2. Compare the target with the durable body. Reject a smaller tree. At equal size require byte-identical bodies, otherwise alert on equivocation. For live requests return `422` in either error case. If the requested base differs from the durable size, leave state unchanged. In that case return `409` with the durable size for a live request and initiate catch-up if behind (§6.3). For an archive read with a mismatched base, discard the response and resume from the durable size.
3. At a larger size run advance validation. Atomically persist the new body and frontier **before** signing, preserving the last signing time. For an archived advance stop here without signing or replacing `last_signed`. At equal size require an empty tail and keep the durable body and frontier.
4. For `POST /cosign`, require the exact durable target. Sample the witness's own clock. If unavailable, unreliable or earlier than the last stored signing time, return `503` without signing. If `last_signed` covers this body and fewer than `WITNESS_RENEWAL` seconds have elapsed since signing, return the exact cached response. Retries cannot extend its lifetime.
5. Otherwise sign immediately per §6.1, atomically persist `last_signed` for this body and return `CosignResponse`. Release nothing on failure. After an uncertain write recover durable state before retrying.

A conflicting pair of log signatures at one size is evidence of equivocation. Bad proof bytes alone are insufficient evidence because the request's base size and validation data are outside the log signature.

### 6.3 Checkpoint production and catch-up

The log server owns a single ordered sequence of publication rounds. Configure at most `MAX_WITNESSES` distinct cosigners for any one checkpoint body, including across policy transitions and renewals. Reject a configuration that would exceed the limit. Durably initialize the log server’s signed genesis body, empty frontier and both empty indexes. Obtain the configured publication threshold for genesis before advancing. Run a round every `WITNESS_RENEWAL` seconds with witnesses enabled, including when idle. Additional rounds MAY drain a backlog. New submissions can continue while a fixed prefix is under consideration.

1. When events are available, the log server selects a nonempty consecutive prefix of outstanding events within both batch bounds. Use its own indexes at the last published checkpoint to obtain `old_Z`, the old slots and both multiproofs for §6.2. Apply §§4–5 to staged copies of the frontier and indexes to derive the target body. Shorten the prefix and recompute if necessary **before signing**. Never skip an event. Admission remains independent of prior identity state (§4.2).
2. The log server MUST check the frames against its exact selected bytes and independently run §6.2 advance validation before signing. Count the fixed-size signature when checking the batch cap. Durably reserve the target body, frontier and validation data, sign the body and persist the signature before distribution. Keep the published state available throughout the round. On failure or restart recover or reconstruct the staged indexes from the published state and reserved frames. Finish the same pending body, retaining verified responses. Never sign a competing body at that size.
3. Send the request to the configured witness servers (§7.4). Verify responses for that exact body. Once the configured threshold of valid signatures is reached, atomically publish the checkpoint and corresponding tiles, commit the validated frontier and both staged indexes, and archive the original signed advancing request under its base size. Publication MUST NOT wait for a directory server. Keep collecting responses for the published body until it is superseded (§7.2), without delaying the next round. Retain the exact validation data for the life of the log, independently of directory snapshot expiry. A reference to immutable event bytes suffices if it reproduces the identical request. No further signatures are required to publish in a full-replica deployment with `k = 0`.
4. If there is no growth, renew the published body with the existing log signature and an empty tail. Initial genesis uses this same request shape. Renewal changes no frontier or index and adds no archive entry. Continue a pending advance first. Incomplete renewals MUST NOT delay new growth. Skip periodic renewals at `k = 0`.

**Witness catch-up.** When a live request passes header, size and log signature checks but names a base `req_old_size` ahead of the durable size, return `409` promptly. Coalesce outstanding requests per log. Set `goal` to the greatest hinted base and `ceiling` to the greatest target size authenticated by `log_sig` among these live requests. Neither can decrease during a catch-up. The unsigned base only schedules work. It need not coincide with an archive boundary. Fetch from the locally configured archive outside the signing lock.

1. Start with `s = last_checkpoint_body.tree_size`. While `s < goal`, fetch `GET /validation/{s}` (§7.2). Require the returned `CosignRequest` to name this log and base `s`, with `s < target.tree_size ≤ ceiling`. A batch may end beyond `goal`. Stop pulling once `s ≥ goal`. A pending live target may have no archive entry yet.
2. Run §6.2 with the archived request, including signature, event, proof and batch limit checks. Recheck the durable base under serialization. Set `s` to the committed size after each batch or race. After a restart, use the durable size and the next live request to resume. Replay needs no historical witness timestamp and produces no cosignature.
3. On a missing or invalid batch retain the last successful advance and retry with backoff. Recheck the durable size and coalesced goal before each retry. Never skip a gap or bootstrap an existing witness again. The operator can restore the exact archived bytes from the log, original signed boundaries and reproducible validation data.
4. The log server retries the live `POST /cosign` with backoff (§7.4). Once caught up the witness processes the live request normally. A failed archive read MUST NOT prevent a valid live advance from the current durable base.

### 6.4 Directory replication

**Standalone deployment.** Given the log URL and locally provisioned trust anchors and policy, a directory server MUST be able to start with empty storage, replay from genesis and stay current using only the public log’s `GET /checkpoint` and `GET /tile/entries/...` endpoints (§7.2). It needs no access to another directory server, a witness server, the validation archive, unpublished log state or any log or witness signing key. This applies equally to public and private directory servers.

**Replication.** Verify each `WitnessedCheckpoint` under the configured log and witness keys (§6.1). Replay the intervening events (§8.2.1) and check all three roots, the active count and the prefix length before exposing the new state. Retain or derive from local data everything needed for §7.5, including historical revocation certificates and complete owner histories. Continue serving the previous state while replay is in progress. A directory server can lag the log. An unavailable version is a failed read (§7.5), never proof of absence.

**Private directory servers.** A private directory server MUST also serve `GET /checkpoint` and the full and partial hash tiles needed for consistency proofs (§7.2). Derive the tiles from the replicated event hashes. Serve the latest fully replayed checkpoint unchanged, including the original log signature and public cosignatures.

For an unchanged body, relay verified upstream renewals without replaying events. Never add a signature or substitute a local observation time. If upstream synchronization stalls, the replica may keep serving the last verified representation. Clients apply their own public witness policy and check freshness at commit (§8.2). Once too few signatures qualify, the checkpoint can still convey revocations but cannot advance `last_verified_sync_time`.

To provide Target 6, the private server MUST synchronize on a schedule independent of downstream activity, including when no clients are connected. Only replica state, synchronization policy and upstream conditions may determine upstream requests, ranges, polling times and retries. Answer every client read from local data. A downstream request, local cache miss or client error MUST NOT trigger an upstream fetch, revalidation or change of schedule. If local data is unavailable, fail the read. Clients likewise keep all reads within the configured private service (§8.1).

## 7. Network protocol

### 7.1 Transport and encoding conventions

The requirements below apply to production. For local development and testing only, explicit `http://` endpoints may substitute plaintext HTTP over a trusted network. The signature and freshness checks still apply. Bearer tokens are visible on the wire. Clients MUST NOT downgrade an HTTPS URL to HTTP.

- All endpoints use **HTTPS** (TLS 1.3 [RFC8446] SHOULD be required; servers MUST present valid certificates for `<host>`).
- Each configured `log_url`, `directory_url`, `archive_url` and `witness_url` MUST use `https://` with no trailing `/`, query or fragment. Append paths directly. Each directory or archive base serves one configured log. Clients and replicating directory servers authenticate the configured origins. The log server authenticates witness origins. Witnesses authenticate their configured archive origin. Clients MUST NOT call witness signing endpoints. TLS, HTTP dates, validators and cache policy cannot establish checkpoint freshness.
- Binary bodies use `Content-Type: application/octet-stream`. Use the identity representation (no `Content-Encoding`) for checkpoints, tiles and all directory and validation data. Reject trailing bytes, wrong widths and malformed or truncated responses.
- Encode path integers as unsigned decimal `u64` without signs, whitespace or redundant leading zeros. Tile widths are in `1..=255`. Encode digests and identities as 128 lowercase hex digits and prefixes as literal binary digits, using `-` for zero bits. Return `400` for invalid syntax or out-of-range parameters. Return `404` for a hash tile level above `MAX_TILE_LEVEL` without performing an overflowing shift.
- Servers MUST reject unexpected trailing bytes in request bodies with HTTP `400`.
- HTTP `4xx` and `5xx` error response bodies are non-normative diagnostics (MAY be empty or plain text), except that HTTP `409` from `POST /cosign` with `Content-Type: application/octet-stream` and exact length `8` bytes carries the witness's normative `u64(old_size)` (§§6.2, 7.4); otherwise clients MUST base protocol decisions solely on HTTP status codes (and standard `Retry-After` headers).
- Operator-configured submission abuse controls (such as rate limiting, authentication, Privacy Pass tokens, or HTTP-layer challenges; §10.1) SHOULD use standard HTTP status codes (`401`, `403`, `429`).
- Servers MUST send `Cache-Control: no-store` on errors, submission responses and all witness responses. In particular, a `404` for a tile or checkpoint can become a `200` at the same URL as soon as the log advances.

### 7.2 Log read endpoints (`GET`)

| Method & Path | Response (`200 OK`) | Caching |
|---|---|---|
| `GET /checkpoint` | `WitnessedCheckpoint` (§6.1) | Short positive shared TTL |
| `GET /validation/{old_size}` | Exact archived advancing `CosignRequest` starting at `old_size` (§6.3) | `immutable` |
| `GET /tile/{level}/{index}` | Full hash tile (`16,384` B, 256 hashes, §5) | `immutable` |
| `GET /tile/{level}/{index}.p/{width}` | Partial hash tile (`64·width` B, `1 ≤ width ≤ 255`) | `immutable` |
| `GET /tile/entries/{index}` | Full event tile (256 `u32`-framed events, §5) | `immutable` |
| `GET /tile/entries/{index}.p/{width}` | Partial event tile (`1 ≤ width ≤ 255` `u32`-framed events) | `immutable` |

**Caching and shared cache revalidation** ([RFC 9110 §13](https://www.rfc-editor.org/rfc/rfc9110.html#section-13), [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html)):
- Logs SHOULD mark successful reads `public` and `no-transform`. Use a long `max-age` with `immutable` for full tiles, fixed-width prefixes and published validation batches, and a short `max-age` with `must-revalidate` for the published checkpoint. The reference server uses one year and five seconds respectively.
- Servers SHOULD support `HEAD` with the same metadata as `GET` and no body. For the reads in §§7.2 and 7.5, any `ETag` MUST be strong and equal to the quoted lowercase hex of `H(Label("hash:http:body") ‖ body)`, where `body` is the complete `200` representation at the exact URL, including all framing. Send this validator for immutable reads and checkpoints. A checkpoint includes the log signature and all cosignatures. A tile includes all bytes at the requested width, even for `206`.
- Shared caches may revalidate with the origin. Servers check availability before evaluating preconditions. For an available representation, evaluate `If-Match` and `If-None-Match` before processing any range. A failed `If-Match` returns `412 Precondition Failed`. A matching `If-None-Match` returns `304 Not Modified` with the same validator and cache policy as `200` and no body.
- Protocol clients, including witnesses fetching archived batches, MUST ignore `ETag` and other HTTP validators, send no conditional requests and reject `304` responses. Reuse verified immutable data locally when it matches the requested representation, applying the usual protocol checks. Otherwise fetch it without preconditions. Event tile byte ranges remain available (§7.2).

**Checkpoint endpoint details (`GET /checkpoint`):**
- Clients MUST fetch `/checkpoint` unconditionally and require `200`, including through a private replica. Sending a cached validator can identify a returning client ([RFC 9110 §17.14](https://www.rfc-editor.org/rfc/rfc9110.html#section-17.14)).
- The log server serves its latest atomically published representation (§6.3). A private directory server serves its latest fully replayed representation (§6.4). Return `404` until the first such checkpoint is available. A pending advance is never served as the published checkpoint. Retry failed requests with backoff.
- A quorum of valid signatures permits publication even when some timestamps are outside the client's freshness window. During renewal the log server solicits fresh responses even from witnesses already represented. Each client checks freshness independently at commit (§8.2).
- The log server MUST verify every advance and renewal response against the requested body and witness key (§6.1). For each witness retain the valid response with the greatest timestamp for that body. While the body is current, the log server MUST merge additional or newer responses into the published checkpoint as they arrive, including between rounds and while an advance is pending. Preserve the configured threshold and `MAX_WITNESSES`. Once the threshold is met, do not delay publication for further replies or the next renewal.
- At the log server, atomically check that the body is still current and replace the complete representation, merging against the latest published set so concurrent replies cannot overwrite one another. Discard replies for superseded bodies. Changing cosignatures changes the `ETag`. It leaves the body, log signature, frontier and validation archive unchanged. After a restart, recover the durable body and resume renewal without waiting for growth.

**Validation archive (`GET /validation/{old_size}`).** Witnesses append this path to the configured `archive_url`, which can be the log base or a CDN mirror. Use only the configured archive origin. Never take an archive URL from a request. For each published advance serve the exact bytes archived in §6.3, including the original log signature and validation data. The key is the size **before** that advance. Publish at most one immutable representation per base. Genesis, renewals and pending rounds create no archive objects. Return `404` with `Cache-Control: no-store` if no published advance starts there.

For a successful archive read send `Cache-Control: public, max-age=31536000, immutable, no-transform` and the §7.2 strong `ETag`. Enforce `MAX_BATCH_BYTES` while receiving, even without `Content-Length`. Require the exact framing of §7.4 and the same §6.2 validation for every batch, including locally reused bytes.

**Tile endpoint details (`GET /tile/...`):**
- Let `cur_size` be the published `tree_size` at the log server or the latest fully replayed `tree_size` at a private directory server (§6.4). For hash tiles at `level = L` (`0 ≤ L ≤ MAX_TILE_LEVEL`), let `n_L = ⌊cur_size / 2^(8·L)⌋` and `avail = min(256, max(0, n_L − 256·index))`. For event tiles, let `avail = min(256, max(0, cur_size − 256·index))`.
- The following status and body rules apply to unconditional `GET` requests without a range.
- Full tile paths (`/tile/{level}/{index}` and `/tile/entries/{index}`) MUST return `200 OK` iff `avail = 256`, and `404` whenever `avail < 256` (servers MUST NOT return a short body for a full tile path).
- Partial tile paths (`.p/{width}`, with `1 ≤ width ≤ 255`) MUST return `200 OK` containing the first `width` hashes or events whenever `avail ≥ width`—including after the tile has grown wider than `width` or become full—and `404` whenever `avail < width`. Serving the prefix slice of any grown tile keeps every partial tile path genuinely immutable for CDN caching and consistency proofs (§5).

**Optional byte ranges for event tiles** ([RFC 9110 §14](https://www.rfc-editor.org/rfc/rfc9110.html#section-14)):
- Logs MAY serve a single bounded, open-ended or suffix byte range on `GET`. If a shared cache sends `If-Range`, honor the range only when its validator strongly matches the selected representation. A `206` carries the same strong `ETag` and cache policy as the corresponding `200`.
- A client with a verified starting prefix of `B` bytes (§8.2) MAY send `Range: bytes=B-` and `Accept-Encoding: identity` on the required full or partial event tile URL. The offset includes every four-byte length prefix. Use the URL for the **target** width without `If-Range`.
- The server MAY ignore the range and return the ordinary `200` response. A server honoring the range SHOULD advertise `Accept-Ranges: bytes`. For `bytes=B-` on a selected representation of length `L`, return `206 Partial Content` with one `Content-Range: bytes B-(L−1)/L` and exactly bytes `[B, L)` if `B < L`. Otherwise return `416 Range Not Satisfiable` with `Content-Range: bytes */L`.
- Let `w` be the requested width (256 for a full tile). Accept `206` only for a requested range. Require a single binary body, a single matching `Content-Range` with known total `B < L ≤ w · (4 + MAX_TILE_ENTRY_SIZE)`, and exactly `L − B` bytes, including when streamed. Any `Content-Length` MUST agree. Verify the reconstructed tile under §8.2.1. On `200`, process the entire response without prepending local bytes. The client MUST abort on `416` or an unsolicited, malformed, truncated or inconsistent range response. A growing tile with a valid prefix always has additional bytes.

### 7.3 Log submission endpoint (`POST /submit/event`)

- **Request body:** Raw `Publish` (`7,293` bytes when `has_ek = 0`, or `8,861` bytes when `has_ek = 1`) or `Revoke` (`7,220` bytes) event `ev` (§4.1), with `Content-Type: application/octet-stream`.
- Verify §4.1 and return `400` on failure. Apply deployment abuse controls (§10.1). Under the append lock deduplicate exact submissions by `TLogLeaf(ev)`, checking byte equality. Atomically reserve a new event's index and append it durably, or acknowledge the identical existing event without appending it again. Reject exhaustion of `tree_size` without wrapping.
- Return `200 OK` with an empty body for an admitted event or `202 Accepted` for a queued submission. Deduplicate again at durable append if queued. Do not reject a standalone-valid event for a timeline conflict. Neither response proves inclusion, effectiveness or continued activity (§8.2).

### 7.4 Witness endpoint (`POST /cosign`)

```
CosignRequest = u64(req_old_size) ‖ checkpoint_body ‖ log_sig ‖ validation_data
```

- `POST /cosign` executes §6.2, including verification of the fixed header before buffering the tail. For renewal, use `req_old_size = tree_size` and omit validation data. A `200 OK` body is exactly one `CosignResponse` (4,635 bytes). Verify against the requested body and pinned witness key.
- Reject a request over either batch cap with `413`. Bound streaming reads even without `Content-Length`. Return `400` for malformed data or a failed log signature, `404` for an unknown log, `409` with exactly `u64(old_size)` for a mismatched base, `422` for rollback, equivocation or failed advance validation and `503` for clock or storage failures.
- On `409`, compare the size hint with the requested base and target. If the witness is behind, let it pull the missing advances (§6.3) and retry the live request with backoff. If it has already reached the target size, retry that same signed body with `req_old_size = tree_size` and no tail. A size hint cannot authorize a signature or a change to the signed body. Never invent intermediate checkpoints or ask the witness to roll back.

### 7.5 Directory read endpoints

All reads below are `GET` requests to a directory server. Public and private directory servers use the same wire format. Successful unconditional reads return `200`. Require the exact lengths or framing below. A server MAY construct representations on demand. A public directory can use a CDN to cache them by URL. Each digest in a path names a commitment, and the client MUST begin verification with a locally verified checkpoint.

| Path | Body |
|---|---|
| `/directory/{directory_root}` | `u64(Z) ‖ D_root` (80 bytes). Recompute §5.1 and check counts. |
| `/subtree/{depth}/{width}/{digest}` | Exactly `2^width` summaries below the parent with this digest, as in §5.3. Require `1 ≤ width ≤ 5` and `depth + width ≤ MAX_PREFIX_BITS`. |
| `/bucket/{prefix}/{bucket_root}/{count}/{page}` | One page of §5.1 records. The prefix length is `b` for the selected checkpoint. |
| `/revocations/{directory_root}/{prefix}/{page}` | One page of historical certificates for an `r`-bit prefix within a single bucket. |
| `/owner/{directory_root}/{audit_root}/{id}` | `u64(Z) ‖ V ‖ directory_proof ‖ audit_slot ‖ audit_proof`. Both proofs target exactly `id` (§5.3). At most 69,978 bytes. |
| `/audit/{audit_root}/{id}/{from}/{page}` | One page of the §5.2 history for `id` at global indices `i ≥ from`, in strictly increasing order. Each payload is `u64(i) ‖ ev`. |

**Bucket selection.** For `count = all`, return the complete snapshot with all revocations compact. Otherwise `count` is a power of two from 1 through `2^63`. Select the first `min(count, number of records)` records in §5.1 order. In this form every revoked record with `c > 1` MUST include the full certificate, regardless of the requester's contacts. Keep records with `c = 1` compact. These rules make the bytes for each URL deterministic. An unchanged bucket can be reused across many checkpoint changes.

**Historical certificates.** Start `r` at the checkpoint’s bucket depth `b` and increment it while `Z ≥ 400 · 2^r`, using authenticated `Z` and exact arithmetic. The split rule in §4.2 gives `b ≤ r ≤ b + 4`. Every group fits within one bucket. At `b = 15` and 100 million revoked identities, `r = 18`, about 381 certificates or 2.76 MB per group on average including record framing.

1. Let `q` be the first `r` bits of the requested identity. From the authenticated bucket collect every revoked slot `(id, h)` matching `q`, including incidental identities. The group contains the first effective signed `Revoke` for each of these identities in strictly increasing `id` order.
2. Fetch through the final page. Check pagination, exact 7,220-byte payloads, `Revoke` tags, prefix `q` and strict ordering across pages. Derive each `id` from the embedded verification key. Require the complete set of `(id, TLogLeaf(ev))` pairs to equal the expected set. Reject any missing, extra or mismatched certificate.
3. Complete both checks before verifying any signatures or saving any certificates from this group. Verify **every** certificate under §4.1 regardless of the contacts selected, persisting each verified revocation for a tracked contact or own identity immediately (§8.2). A group alone establishes neither absence nor directory coverage.

**Pagination.** Each page is `u8(more) ‖ u16(n) ‖ n × (u32(payload_length) ‖ payload)`. Start at page zero. Take the longest consecutive run of complete records fitting both `MAX_PAGE_BYTES` (including all framing) and `MAX_PAGE_RECORDS`. Set `more = 1` exactly when records remain, otherwise zero. Only a completely empty result has an empty page, numbered zero with `more = 0`. Return `404` beyond the last page. No arbitrary cursors, partial records or byte ranges are needed.

Clients MUST enforce both limits while reading, reject invalid flags, empty continuations, duplicate identities in a bucket or certificate group, invalid ordering across page boundaries and any nonfinal page that could also have held the following record. Fetch through the final page even if the desired identity appeared earlier. Treat early termination, inconsistent framing or a missing required page as failure. Authenticate the assembled result before committing the refresh. The independent protections in §8.2 survive failure of a later page or group.

**HTTP caching.** Apply §7.2 to each URL, including the server rules for `HEAD`, strong validators and shared cache revalidation. For directory metadata, subtrees, buckets and certificate pages, public directory servers SHOULD send `Cache-Control: public, max-age=31536000, immutable, no-transform`. The `bucket_root` identifies the subtree in the URL. Each page, including a one-page `count = all` snapshot, uses the hash of its complete framed representation as validator. Owner and audit URLs reveal full identities and SHOULD use `Cache-Control: private, no-store`. On private deployments, keep all caching and revalidation within the private service, including for checkpoint and hash tile reads (§6.4).

**Retention.** Directory servers SHOULD retain superseded directory representations for at least ten minutes after a newer checkpoint replaces them. Keep content still referenced by a live state. Use `404` for unavailable data and `410` for known expired representations. Expiry affects the server’s ability to serve a version. A client with a complete cached base can update directly to the latest version regardless of age. Within budget, a client MAY wait for replay, retry at the same commitments with any directory server permitted by §8.1 or restart against a newer verified checkpoint. Never roll back the pin to accommodate a lagging server. Discard partial results when changing commitments. A cache TTL imposes no origin retention requirement. Full replicas must be able to rebuild the current indexes and complete owner histories from the log. Event tiles, hash tiles and the validation archive are independent of this retention window.

## 8. Local state and Messages integration

This section specifies the abstract client state model and normative procedures connecting key distribution to [MESSAGES.md](MESSAGES.md). Concrete on-disk encodings, key wrapping, and database schemas are left to implementations.

### 8.1 Abstract local state

A client follows a single configured log. Separate durable security state from evictable response data.

1. **Own key material:**
   - One or more local identities `(id_self, vk_self, sk_self)` (e.g., hardware-backed `ML-DSA-87`, where `id_self = pkh_mldsa(vk_self)`), each with the following local state.
     - An optional pre-generated `Revoke` certificate (`7,220` bytes), stored safely offline in case the signing device is lost or compromised. Generating, checking or backing up this private copy does not activate it.
     - An **append-only** durable set `authorized_own_publishes` of exact `TLogLeaf(ev)` hashes for every locally authorized `Publish`. Record each hash before releasing the signed bytes and keep it permanently, including after a failed submission or key deletion. Keep `unreviewed_own_publishes` alerts until review (§8.2.3). See §10.4 for backup guidance.
     - A local keyring of retained `ML-KEM-1024` pairs `(ek, dk)` for this identity. Storing `(d, z)` seeds per [FIPS203] §3.3 is recommended.
       - Make each new `dk` available for decryption before releasing its publication. Senders may use the key before the owner next synchronizes. Only the last completed owner audit determines the published binding.
       - Retain older keys according to local policy (§10.3). Neither submission order nor absence from a checkpoint establishes that a key can safely be discarded. Securely delete pruned keys.
       - On suspected compromise of a `dk`, immediately remove and securely delete it. Stop retrying the corresponding publication. Keep the authorization hash and audited public state. Released bytes can still take effect. If the affected `ek` is current or later becomes current, promptly rotate or retire it against the audited predecessor (§8.2.3).
     - The last **completed** owner audit (checkpoint, audit slot and reduced own state) and any durable `AuditIncomplete` marker (§8.2.3). Start with an empty audit at size zero. A recovered identity needs a complete audit from that point or a trusted backup.
2. **Configuration.** Pin `(log_url, log_vk)`, the trusted witness keys, threshold `k` and fault bound `f` locally (§6.1). Never replace them based on a response or outage. No client needs a witness signing URL. Configure offline staleness policy independently of `WITNESS_MAX_AGE` and set local transfer budgets (§10.3).
   - **Read sources.** By default fetch checkpoints and consistency proof tiles from `log_url`. A thin client also configures one or more `directory_url` values for §7.5.
   - **Private directory.** When configured for private reads (§6.4), a thin client MUST use only explicitly configured private `directory_url` values for **all** reads, including checkpoints, consistency proofs, certificate groups, owner audits and publication confirmation. This applies to redirects, retries and recovery. If no private source can satisfy a read, report an incomplete refresh. Never fall back to the public log or a public directory. Keep the same log key, witness policy and verification rules. Submit events to `log_url` as usual (§7.3).
3. **Durable synchronization state.**
   - Keep the highest accepted `WitnessedCheckpoint` (`cp`) and protect it against rollback. A full replica retains its tlog frontier, complete `ID_log`, audit heads and enough state to recompute §§4–5. A thin client retains the last verified state of each contact, including authenticated absence, index, count, leaf hash and sequence where applicable, independently of the cached bucket. Keep the public key material needed for offline use.
   - Record the checkpoint covered, `freshness_status ∈ {Verified, NotFresh(reason)}` and `last_verified_sync_time` (initially absent) for the full replica or separately for each thin-client contact and owner audit. Preserve that information after cache eviction. A higher global pin supplies no observation for unrelated identities. Permanently retain verified revocations for own identities and tracked contacts, and all explicitly imported revocations.
   - **Disposable cache.** Thin clients may evict entire buckets, proofs and records for identities encountered only incidentally, including their revocation certificates. A reusable bucket includes the entire verified record set, its prefix, summary, source checkpoint, status and observation time. Cached prefixes MUST be disjoint. The same complete bucket supports offline lookup and incremental refresh (§8.2.2). A full replica may cache the last partial event tile of `m = cp.tree_size mod 256` entries, at most `255 · (4 + MAX_TILE_ENTRY_SIZE) = 4,178,940` bytes. Before reuse check exact framing and match its hashes to the committed frontier (§8.2). Treat a missing or invalid cache as a miss.
4. **Local revocations.**
   - Store independently verified revocations separately from the log reduction. This includes explicitly imported out-of-band certificates (§4.3), which MUST pass §4.1 before import. In the effective local view `ID`, a verified revocation overrides all other states, including `Absent` and unchecked status. No log response can undo it.
   - To activate a live or pre-generated `Revoke` for an own identity, verify §4.1 and the intended identity, then atomically persist the certificate and local `Revoked` status before submitting or distributing it. Serialize activation with publication and owner operations. Release nothing if the write fails. A timeout, rejection or restart cannot restore use of the identity. The certificate remains available for retries and out-of-band distribution.
5. **Secret nickname / contact map:**
   - Maps each local human-readable nickname (never published) to the contact's 64-byte identity `id = pkh_mldsa(vk)`, pinned out of band by the user.

### 8.2 Asynchronous freshening

**Choose a checkpoint.** Make an unconditional `GET /checkpoint` from the configured source (§§7.2, 8.1) and verify §6.1 against the highest durable pin. For a thin client, derive the §5 consistency proof from the target's hash tiles and require its verification before advancing the pin. A full replica verifies extension during replay. At identical size require identical bodies even if cosignatures change. Sample the clock for `k ≥ 1`. A valid but stale checkpoint can still deliver revocations.

**Evidence that survives a failed refresh.** Apply the following rules as soon as the evidence verifies. Serialize these durable writes with contact, owner and checkpoint changes. They do not commit a partial bucket, change `ID_log`, confirm a publication or advance an observation time.

- A client MUST immediately persist each standalone-valid `Revoke` (§4.1) received during synchronization for one of its own identities or tracked contacts and block use of that identity. Replace `UnresolvedRevocation` with `Revoked` in the same write if necessary. The signature establishes revocation independently of proof of its log position. For historical groups, §7.5 checks completeness before signature verification. Once a signature verifies, never wait for another certificate, page or the enclosing sync to succeed.
- When an authenticated directory slot indicates revocation of an own identity or tracked contact and the client has **no** verified revocation for that identity, immediately persist `UnresolvedRevocation` with the identity, compact record and checkpoint. Block use and warn locally. Do this for **all** affected identities before requesting any missing certificates. An unauthenticated compact record cannot block use. Any standalone-valid `Revoke` for the same identity, including an independent import with a different signature, suffices for local `Revoked` status. Preserve the exact logged index, count and hash separately. A different certificate cannot replace the logged one in a proof or audit.
- On authenticated evidence of unaudited own publications, apply `AuditIncomplete` (§8.2.3) before proceeding with further requests. Preserve these protections across retries, deferral, failure, eviction and restart.

**Commit rules.** For every full sync, bucket or owner audit, recheck the following immediately before the atomic commit.

1. Require all proofs and verification for this unit to have succeeded against one body. Compare the prior durable generation, including the log pin, relevant contact states, cache coverage, revocation evidence, owner audit markers, authorization history and keyring. Serialize or revalidate on a race. Never install data from below the durable pin, even for a contact last checked at an older checkpoint.
2. With `k = 0` record `NotFresh(NoWitnesses)`. With `k ≥ 1` record `NotFresh(ClockError)` if either clock sample is unavailable or unreliable, or if time regressed during this operation or since the last verified observation. Otherwise recompute §6.1 with the current time. Record `NotFresh(StaleCheckpoint)` if fewer than `k` signatures qualify. On success set `Verified` and advance `last_verified_sync_time` to the greater of its previous value and `observed_at`. A cache hit, including no growth, requires this same check.
3. Persist the covered checkpoint, verified data, alerts and status together. Preserve the previous observation time for any `NotFresh` result and surface the reason locally. On failure or deferral discard the staged refresh, mark that attempt incomplete and warn. No commit or rollback of staged data may undo the independent protections above, a newer global pin or another successful unit. A thin client may persist the verified pin before completing any bucket.

#### 8.2.1 Full replay

Start at `old_size = 0` with empty state, or the committed size and state. Stage the frontier, both maps, counts, owner audits and alerts together. Stream only the intervening events, independently of contact selection. If a transfer budget defers the sync, discard the staged advance and report `NotFresh(BudgetDeferred)`.

- If `cp.tree_size > old_size`, fetch event data tiles `/tile/entries/{I}[.p/{w}]` covering `[old_size, cp.tree_size)` across tile indices `I = ⌊old_size / 256⌋ ..= ⌊(cp.tree_size − 1) / 256⌋` (fetching `/tile/entries/{I}` when `256·I + 256 ≤ cp.tree_size`, else `/tile/entries/{I}.p/{cp.tree_size − 256·I}`).
- When `m = old_size mod 256 ≠ 0` and the verified cache is available, the client MAY request only the remaining bytes of the starting tile (§7.2). For a valid `206`, stream the cached prefix followed by the response body as one tile. Apply the following checks to that reconstructed tile exactly as for a full response. Never reapply cached entries to the identity map or own-key audit. Fetch all subsequent tiles in full.
- Require every fetched tile to parse cleanly into the exact expected count `w` of `u32`-length-prefixed entries `u32(|ev_i|) ‖ ev_i` (§5) with `|ev_i| ≤ MAX_TILE_ENTRY_SIZE` and no trailing bytes (otherwise abort without committing).
- If `m = old_size mod 256 ≠ 0`, fold the `TLogLeaf(ev)` hashes of the first `m` raw unprefixed entries of starting tile `I_start = ⌊old_size / 256⌋` into a temporary empty frontier and require the resulting `popcount(m)` hashes to equal the trailing `popcount(m)` entries of `log_frontier′` (otherwise abort without committing and alert on tile tampering).
- For each raw unprefixed entry `ev_i` from `i = old_size` through `cp.tree_size − 1`:
  - Compute `leaf_hash = TLogLeaf(ev_i)` (over raw `ev_i`, excluding the `u32` tile length prefix) and advance `log_frontier′` via `FrontierAppend(log_frontier′, i, leaf_hash)`.
  - Require §4.1. Persist applicable revocations immediately (§8.2). Apply §4.2 and update the directory and audit trees, including own-key checks (§8.2.3) even for ineffective publications.
- Require `FrontierRoot(log_frontier′) = cp.log_root` and both recomputed index roots, population and prefix length to equal the checkpoint. Discard all staged changes on mismatch. Commit the complete replica and owner results together. If caching, replace the partial tile with the exact final framed prefix, clearing it at a full tile boundary. Preserve the cache on no growth.

#### 8.2.2 Thin-client refresh

Require `k ≥ 1`. Group selected identities by the target checkpoint's `b`-bit prefix. Include every tracked contact and own identity in each selected bucket when checking revocations. Verify directory metadata and the shared subtree paths (§§5.3, 7.5). Clients SHOULD default to `DEFAULT_BUCKET_BUDGET` bytes per bucket, including proofs, certificate groups, retries and restarts (§10.3). Enforce the configured limit even when paginating or restarting against a new checkpoint. If the original bucket splits during a refresh, all selected descendants share the original remaining budget until that attempt completes or is abandoned. A further split or retry cannot reset it.

For each selected bucket independently, follow these steps.

1. **Find a base.** Use the complete verified cache for this prefix or partition a cached ancestor locally by the new prefix, preserving order. Recompute each selected child's summary from its own records, including the lifetime counts of revoked identities. This works across multiple splits. Without a complete base, fetch `count = all`. A contact pin alone is insufficient for incremental refresh.
2. **Choose the request.** For a base at log size `s` let `Δ = target.revision − base.revision`. Require `0 ≤ Δ ≤ cp.tree_size − s`. If zero, require identical digests and reuse the bucket. Otherwise use the smallest power of two covering `Δ`, or `all` if it would exceed `2^63`. Clients MAY choose `all` instead when a snapshot is estimated to cost less or fit the remaining budget better (§10.3). Base that estimate on bucket-wide data, including record sizes, overfetch and inline certificates. The choice MUST be independent of which identities are of interest. Fetch every page of the chosen representation. Switching representations never resets the budget.
3. **Verify and merge.** Enforce §7.5. Require the correct prefix, record form, index below `cp.tree_size`, count bounds, and distinct identities and indices. Independently verify **every** supplied signed event (§4.1), derive its §5.1 record and immediately persist applicable signed revocations (§8.2). In a counted response, any returned record with `i < s` must exactly match the base slot, ignoring the optional certificate. Replace each newer slot once, retaining the others. A complete snapshot replaces the whole bucket. Reconstruct the complete target subtree and require both parts of its authenticated summary. Immediately apply §8.2 to all authenticated revocation records, evict any conflicting cached bucket as described below and check for unaudited own publications (§8.2.3), even if a subsequent check fails. Check that counted results have exactly the requested leading records of that reconstructed set, truncated to its population. Never commit a page by itself.
4. **Check continuity.** Compare with the base and all durable contact pins, even after eviction. A populated slot cannot disappear. A terminal slot cannot change, including its index, count and certificate hash. A previously active sequence cannot decrease or change its leaf at equal sequence. Unchanged states retain the same index and count. Changed states require an index at or after the prior covered size and a strictly increased count consistent with the available number of intervening events. Specifically, if the retained state at size `s₀` contributed `c₀` events, a changed slot must satisfy `1 ≤ c − c₀ ≤ i + 1 − s₀`. For consecutive publications require the §4.2 predecessor hash and key change. For a first sequence-zero publication require the zero predecessor. Across gaps, the validating quorum establishes all skipped transitions. Reject conflicting indices or states.
5. **Retrieve missing certificates.** A counted update includes the certificate for every previously active identity it reports as revoked, including incidental ones. For every own identity and tracked contact in this bucket, including those not selected for refresh, retrieve the entire historical group if the authenticated slot is revoked and the identity lacks a verified revocation. This includes direct revocations and compact snapshot records. Combine requests for the same group and verify the entire group under §7.5. Never request a group solely to match a different signature for an already verified revocation. Never fetch a single event by index as a fallback. Before committing the bucket, require every requested group to pass. No tracked contact or own identity with a revoked slot in this bucket may remain unresolved.
6. **Commit the bucket.** Apply the common commit rules to covered contacts and any retained complete bucket. A bucket commit never advances an owner audit or the freshness of another bucket. While retaining a bucket, keep every compact revocation record needed for its digest, revision and future splits. Honor any verified inline certificate for as long as its record is retained.

**Newly observed revocations.** If the authenticated subtree shows a revocation where a cached bucket showed an active or absent identity, immediately evict the older bucket, even for an incidental identity. Advance the global pin as needed in the same durable transaction. Serialize with contact addition and cache updates (§8.2). The current attempt may finish its checks against the original base. If it fails, the eviction stands and the next refresh of that prefix requires `count = all`.

**Overlapping prefixes.** At successful commit, evict any remaining older bucket covering the refreshed prefix, even if the new bucket will not be cached. For either eviction above, a client MAY first partition a cached ancestor and retain disjoint siblings at their original checkpoint, status and observation time. For example, evicting `1010` from cached `101` leaves at most `1011` from the old cache. Never use the evicted records for offline lookup, contact addition or a subsequent incremental refresh, including after restart. Cached HTTP bytes cannot restore evicted coverage.

**Eviction.** Preserve the global pin, contact pins, owner state, unresolved evidence for those identities and the permanent revocations in §8.1. A thin client MAY discard incidental records and certificates with their bucket. If an identity becomes a tracked contact before eviction, first persist its verified state and any verified revocation or unresolved revocation evidence independently of the bucket. An identity known only through evicted data becomes `Unchecked`, even if its cached certificate had established revocation. Adding it as a contact after eviction requires a new authenticated lookup against the current pin or a verified extension. A certificate explicitly imported by the user survives independently of bucket membership.

Every changed slot received at least one effective event since the base. Its last index is at least `s`, ahead of every unchanged slot. Thus the first `Δ` records cover every changed slot, even after repeated rotations of one identity. The final subtree comparison detects any omitted change. For example, if 97 out of 100 buckets succeed, only their covered contacts receive new observations. No periodic polling schedule is required.

#### 8.2.3 Owner auditing and publication confirmation

**Publication.** Construct each `Publish` from the last completed owner audit. For `Absent` use sequence zero and `0^64`. For `Active` use the next sequence and the exact preceding effective leaf hash, and change the optional key. Refuse overflow. A revoked identity, `UnresolvedRevocation` or `AuditIncomplete` prohibits both new publications and retries. Always allow `Revoke`.

Before releasing signed bytes, atomically recheck the audited predecessor and eligibility, add `TLogLeaf(ev)` to `authorized_own_publishes` and store any new `(ek, dk)` in the keyring. Serialize this transaction with owner audits, revocations and keyring changes. If it fails, release nothing. A signing-only publication or retirement records just the authorization hash. The owner may authorize another publication before an earlier submission is acknowledged or confirmed.

**Retries.** The caller MAY retain the exact event bytes for an idempotent retry (§7.3). Before resubmission, require the exact hash in `authorized_own_publishes` for this identity and recheck the publication rules above. If the event carries an `ek`, require its matching `dk` in the keyring. A new signature can change the event hash. Never silently change the predecessor or generate a replacement on timeout.

**Owner lookup.** A full replica audits while replaying. A thin owner fetches `GET /owner/{directory_root}/{audit_root}/{id}` using `id_self` at the chosen checkpoint and authenticates both slots (§§5.1–5.3). Compare the audit head and presence bit with the **last completed audit**. If unchanged and no audit is outstanding, the suffix is empty. Still require the directory slot to match the audited state.

**Detecting an incomplete audit.** A thin client MUST durably set `AuditIncomplete` for an own identity as soon as either of the following is established at a checkpoint accepted under §6.1.

- The authenticated audit slot differs from the last completed audit.
- An authenticated directory slot, including one discovered in an ordinary bucket refresh, contains an effective own `Publish` with `i ≥ from`, where `from` is the last completed audit's tree size (initially zero). Every such publication contributes to §5.2. The rule applies even to an authorized event and even when the current key matches the old one. An unverified bucket or a signature alone cannot establish inclusion.

Record the first triggering checkpoint with the expected audit slot or, for directory evidence, the publication index and leaf hash. Advance the global pin as needed in the same transaction. Serialize the update with owner operations and pin changes. Preserve the original marker, last completed audit, observation time and authorization history through recovery. Delete compromised secrets immediately (§8.1). A timeout before authenticating a change leaves the existing offline policy in force.

While `AuditIncomplete` is set, warn locally. The client MUST NOT encrypt, sign detached files, create a `Publish` or retry a publication under that identity. The client MUST still allow `Revoke`. Decryption and verification continue under §8.3, including the usual revocation checks. The marker survives failure, restart, cache eviction and later checkpoint observations. Neither manual dismissal nor an offline staleness override clears it.

**Verification and recovery.** When history is required, fetch all `audit` pages starting at `from` equal to the last completed audit's tree size, initially zero. Verify identity, standalone validity, strictly increasing indices in `[from, cp.tree_size)` and membership under §5.2. Replay §4.2 for this identity and extend the audit chain. Require the resulting audit slot and reduced directory slot to equal both authenticated values, including absence where applicable. Never use a newer global pin as the starting point for an incomplete audit.

If history is missing or invalid, retry a directory server permitted by §8.1 or reconstruct the history by verified full log replay (§8.2.1). In private mode use only local data or configured private sources for recovery. If neither suffices, retain `AuditIncomplete`. Recovery must cover the entire gap through a checkpoint at or above the global pin. For a marker from an audit slot, reproduce that slot at the original tree size. For a marker from the directory, replay through the original checkpoint and require the resulting active slot to match the recorded index and leaf hash. Later rotations or revocation may have superseded it. An unchanged head relative to a failed attempt cannot justify skipping the suffix.

**Audit result.** For every own `Publish`, compare its exact leaf hash against the durable authorization set, including ineffective and superseded events. If all publications were authorized, clear `AuditIncomplete` automatically at successful audit commit. Otherwise, in the same transaction that clears the marker, add each unknown `(id_self, i, leaf_hash)` to `unreviewed_own_publishes`. In that case alert prominently and keep encryption and detached signing suspended under that identity until explicit review and reconciliation. An authorized replay or a return to a familiar key never clears an alert. Record audit progress and alerts atomically. If the final authorized binding names an `ek` with no `dk` in the keyring, warn that the owner cannot decrypt new messages to that key. The owner can publish a replacement or retire the key using the audited state. A verified own revocation is terminal. Apply the revocation protections in §8.2 as soon as the own slot or a signed revocation verifies, including when the audit suffix is incomplete. Review cannot undo revocation.

| Milestone | Evidence |
|---|---|
| Submitted | The log server acknowledged the request. |
| Included | The exact publication occurred in the authenticated history. |
| Effective | Replay applied it at its log index. |
| Current | The final active slot still names that exact publication and key. |

**Confirmation.** Given a publication hash, report it as current at a specific checkpoint only if the last completed owner audit there has an active slot with that exact leaf hash, including for retirement. Confirmation requires a `Verified` owner commit with no unresolved revocation, local revocation, incomplete audit or outstanding owner alert. For an explicitly unwitnessed full replica use successful complete replay and report the lack of witness protection. Key equality alone never confirms a publication.

Two publications made from the same audited predecessor can compete for the same sequence. At most one takes effect (§4.2). For example, if a submission times out and the owner authorizes another rotation, the first one can still become current. Audit both against their authorization hashes. If the owner still wants a change, construct a new publication from the resulting audited state.

Submission responses never change the audited binding or keyring. A timeout or an audit that omits an event gives no assurance that the event will stay absent. Keep the authorization history even when the caller discards the event bytes.

**Offline contact status.** Resolve entirely from local state. A verified revocation always gives `Revoked`. Otherwise return `UnresolvedRevocation` if a retained compact record indicates revocation or a durable unresolved marker exists. This status always blocks use, even with no prior coverage. Otherwise, without coverage for this identity or before its first verified observation when `k ≥ 1`, return `Unchecked`. Otherwise `Active(_, Some(ek), _)` is `Ready(id, ek)`. Both authenticated absence and `Active(_, None, _)` give `NoEncryptionKey`. They permit checking signatures with an embedded verification key but cannot supply an encryption key. A complete replica covers every identity. For a new thin-client contact, a complete verified cached bucket (§8.2.2) may supply offline coverage at its original checkpoint and observation time after the same contact and certificate checks. Without that evidence the identity remains `Unchecked` until refreshed. A cache miss proves nothing.

### 8.3 Integration with [MESSAGES.md](MESSAGES.md)

All [MESSAGES.md](MESSAGES.md) operations execute **100% offline** against cached local state. Decryption and detached-signature verification MUST NOT automatically initiate network requests (§2.3 Target 6, §2.5).

Evaluate offline staleness at use time for **each** identity involved, using the owner's audit for the local identity. If `last_verified_sync_time` exists, compare `now − last_verified_sync_time` with local policy. An unavailable, unreliable or regressed clock is stale. Never restart the interval on download, commit, cache reuse or restart. Users may choose to operate offline indefinitely with an explicit warning that a key may have rotated or an identity may have been revoked.

**Sender verification (`resolve_sender(id_S)`).** After cryptographic verification, use the local coverage rules of §8.2. A verified revocation gives `Revoked`. If the revocation is unresolved, return `UnresolvedRevocation`, withhold results and report the incomplete check locally. An uncovered signer gives `Unchecked`, including a direct fingerprint lookup by a thin client without retained evidence. Otherwise return `Valid`, including for proven absence. The signature and pinned fingerprint establish the sender binding even without a published encryption key.

**Own-identity log consistency (`own_state_matches(id_self)`).** Return false on `AuditIncomplete`, revocation, `UnresolvedRevocation` or any unreviewed own publication. For a completed audit, accept `Absent` or an `Active` slot whose exact publication hash is in `authorized_own_publishes`. Keyring membership alone establishes no authorization. A missing `dk` prevents decryption and self-addressing with that key. A local signing-only identity that has never synchronized may sign offline with an explicit unchecked-status warning. This exception gives no evidence of absence and cannot authorize encryption.

1. **Encrypting ([MESSAGES.md](MESSAGES.md) §6.1):**
   - Require coverage of `id_self` by a completed owner audit (including a verified observation when `k ≥ 1`), no revocation and `own_state_matches(id_self)`, whether or not the sender is a recipient. For `AuditIncomplete`, require completion of §8.2.3. On other mismatches refuse and direct the local user to review, recover with a fresh key or revoke.
   - Warn, and optionally refuse per policy, for any involved identity with `NotFresh` status, an incomplete refresh or a stale observation.
   - For each recipient contact, require status **`Ready(id_R, ek_R)`**. Refuse to encrypt if any recipient is `Unchecked`, `NoEncryptionKey`, `UnresolvedRevocation` or `Revoked`. For any recipient matching the sender, require that the completed owner audit gives `Active(_, Some(ek_self), _)` and that the keyring contains the matching `dk_self`. Use that audited `ek_self`.
   - Deduplicate resolved `(id_R, ek_R)` recipient targets across contacts (as required by [MESSAGES.md](MESSAGES.md) §6.1, which forbids duplicate recipient targets in a message).
   - Call [MESSAGES.md](MESSAGES.md) §6.1 `Encrypt(sk_self, recipient_targets, plaintext)`.

2. **Decrypting, authenticating, and range-reading encrypted messages ([MESSAGES.md](MESSAGES.md) §§6.2, 6.2.1, 6.2.2):**
   - Supply all receiver pairs `(id_self, dk)` from the local keyrings, including keys whose publication has yet to be observed, and the set of acceptable sender identities. For local interactive callers, include all known contact `id`s and own `id_self` identities so the user can be informed of revocation status after authentication. For remote or automated callers, omit both `Revoked` and `UnresolvedRevocation` identities. If there are no receiver pairs or no acceptable senders, return the same opaque rejection without calling the receiver.
   - Because `vk_S` in `manifest` is **unauthenticated until `σ_end` verifies at EOF** ([MESSAGES.md](MESSAGES.md) §§5.4, 6.2), implementations MUST defer `resolve_sender(id_S)` until full header and trailer authentication succeed:
     - For sequential decryption (§6.2) and authentication without plaintext output (§6.2.1): run through complete EOF `σ_end` verification (writing decrypted bytes only to private staging) and evaluate `resolve_sender(id_S)` **before** publishing staged plaintext, `L`, or manifest metadata (discarding staged output for `Revoked` or `UnresolvedRevocation`).
     - For seekable authenticated range reads (§6.2.2): complete header check, EOF trailer `σ_end`, `body_root = BodyEmpty` (when `L = 0`), and `msg_len = P` verification ([MESSAGES.md](MESSAGES.md) §6.2.2), then evaluate `resolve_sender(id_S)` **before** validating range bounds or processing any chunks. Incidental read-ahead during recipient discovery ([MESSAGES.md](MESSAGES.md) §6.2.2) does not authorize chunk processing.
   - Evaluate `resolve_sender(id_S)`:
     - If `UnresolvedRevocation`, **REJECT**. Discard staged output, release no plaintext, range error or metadata, and report the incomplete check only to the local user.
     - If `Revoked`: **REJECT** (discard any staged output; release no plaintext, range error, or metadata) and report to the local user that `id_S` is **revoked** (see §10.4 for optional local historical recovery UX and its forgery-confusion caveat).
     - If `Unchecked`: keep decryption strictly offline—either proceed while clearly reporting `Valid (status unchecked — no verified coverage for this identity)`, or withhold plaintext and prompt the local user to run asynchronous freshening (§8.2).
     - If `Valid`: publish/proceed with [MESSAGES.md](MESSAGES.md) §6.2 / §6.2.1 / §6.2.2 normally, prominently surfacing a warning (and optionally refusing per local policy) if `freshness_status = NotFresh(...)` or the last verified observation is stale. If the matched `ek_R` differs from the last audited binding for `id_self`, warn locally. It may be an older key or one the owner has yet to observe in the log.
   - **Remote rejection exposure:** Per [MESSAGES.md](MESSAGES.md) §2.5, distinct rejection causes MUST be shown only to the local human user or trusted local UI, and remote callers MUST receive at most a single opaque rejection; note that opaque errors do not prevent probe-based recipient-search timing attacks against automated/remote receivers (§2.5; [MESSAGES.md](MESSAGES.md) §2.5).

3. **Detached signing ([MESSAGES.md](MESSAGES.md) §7.2):**
   - Require `own_state_matches(id_self)`. Refuse while `AuditIncomplete` is set. For an unchecked or stale identity or a failed refresh without an authenticated change, warn and enforce the user's staleness policy.
   - Call [MESSAGES.md](MESSAGES.md) §7.2 `Sign(sk_self, file, encoding)`.

4. **Verifying detached signatures and range reads ([MESSAGES.md](MESSAGES.md) §§7.3, 7.3.1):**
   - Supply the set of all known contact `id`s and own `id_self` identities—or the caller-supplied `id` for direct `id`-only verification—including active and revoked keys so revocation can be reported. Extract `vk_S` from bytes `[1..2593]`, compute `id_S = pkh_mldsa(vk_S)`, and run [MESSAGES.md](MESSAGES.md) §7.3 (or §7.3.1 for authenticated range reads). If format or cryptographic verification fails, **REJECT** regardless of `id_S`'s status.
   - For indexed detached signatures (§7.3 / §7.3.1), evaluate `resolve_sender(id_S)` immediately after `σ` verifies and **before** releasing `L` or any streamed/ranged file bytes.
   - Keep verification strictly offline—clients MUST NOT automatically initiate network requests conditioned on `id_S` (§2.3 Target 6). If `resolve_sender(id_S)` gives `UnresolvedRevocation`, withhold all results, including range data and length, and report the incomplete check locally. Otherwise report **Valid** (prominently surfacing any `freshness_status = NotFresh(...)` warning or offline staleness notice, and optionally refusing per local policy), **Valid (status unchecked — no verified coverage for this identity)** if `Unchecked`, or **Invalid (identity revoked)**.

## 9. Randomness and constant-time execution

All unpredictable values—`ML-DSA-87` key generation seeds (`ξ`) and hedged signing randomness (`rnd`), and `ML-KEM-1024` key generation seeds `(d, z)`—MUST be drawn freshly from `RBG` ([MESSAGES.md](MESSAGES.md) §8). An `RBG` failure MUST fail the operation.

To resist remote timing attacks on online protocol servers (§§2.2, 2.3), log servers and witness servers MUST use constant-time implementations with respect to secret inputs for all secret-bearing cryptographic operations—including `ML-DSA-87` signing under `log_sk` and `witness_sk`. For `ML-DSA-87` [FIPS204], whose signing algorithm uses a variable-iteration rejection-sampling loop, each iteration MUST execute without secret-dependent branches or memory indexing—including avoiding secret-dependent early-abort timing differences across the rejection checks (evaluating all rejection checks per iteration before branching on acceptance)—and fresh `RBG` hedged randomness (`rnd ← RBG(32)`) MUST be used on every call so an adaptive adversary cannot induce repeatable deterministic signing traces. Witnesses MUST reuse the cached response for successful duplicate requests before `WITNESS_RENEWAL` seconds have elapsed (§6.2). This limits signing on public replays while permitting periodic renewal. See §10.5 for deployments that expose user signing online.

Tlog, directory and audit hashing and proof verification operate solely on public inputs, are deterministic and use no randomness.

## 10. Operational guidance (non-normative)

The subsections below collect deployment, server-operations, and client-UX guidance that sits outside the normative wire formats and cryptographic invariants of §§3–9.

### 10.1 Log admission, abuse controls, and priority revocation lane

Each admitted event consumes bandwidth and validation work at every witness and full replica, even when it makes no directory change. A single hot prefix can also exhaust client budgets. Distinguish the deployment's admission rate from the protocol's per-round and per-response limits.

- Bound incoming bytes, concurrent signature checks, queued work and accepted events per interval. Rate-limit repeated submissions, including ineffective ones. Monitor time to inclusion and directory growth by prefix.
- Reserve independent capacity for `Revoke` so a publication flood cannot starve revocation. Allow submission without demonstrating prior publication or control of the original publishing account. Charge an identity-specific allowance only after verification, since anyone can copy a public `vk`. Direct revocations also consume the aggregate revocation budget.
- Use authentication, anonymous admission tokens or short-lived HTTP challenges as appropriate. Do not bind challenge lifetime solely to log size, which may stay constant. A policy that links submissions to accounts can expose identity ownership.

### 10.2 Checkpoint publication, clocks and witness operations

- **Witness availability.** For public deployments, prefer `3`-of-`4` independently operated witnesses. Any two quorums overlap in at least two keys, preserving an honest intersection with at most one faulty witness. Three responsive honest witnesses can continue publication with one unavailable. Monitor publication backlog separately from the number of recent cosignatures available to clients.
- **Publication.** Keep the shared checkpoint TTL short compared with the 60-second renewal cadence. Monitor the age of the quorum, including on idle logs. Allow room for clock differences, transfer time, retries and outages within the 300-second window. An initial download longer than the window can still commit the authenticated prefix as `NotFresh`. A subsequent sync can obtain new cosignatures without repeating that download.
- **Clocks.** Protect and monitor client and witness time sources independently. Check for drift and steps after suspend, restart or restore. A slow client may temporarily see future signatures, and a fast client may reject recent observations as expired. Multiple witnesses depending on one faulty time source can exceed the assumed fault budget.
- **Incident response.** A successful sync can miss a very recent revocation. Distribute the signed `Revoke` certificate for immediate local import when needed (§8.1).
- **Witness alerts.** Distinguish two conflicting log-signed bodies at one size from unauthenticated invalid proofs, replays and stale requests (§6.2). Monitor the log server’s proof generation time, witness base sizes, validation failures, archive integrity and the time needed to replay outstanding rounds.
- **Witness backups.** To detect rollback on restore, compare the restored state with an independent durable record kept current across advances and renewals (§6.2). If the operator cannot identify which logs lost state, retire the witness key for all logs.
- **Witness policy transitions.** Before changing witness keys or thresholds, check quorum intersection (§6.1) across every pair of policies clients may rely on, including those retained by offline clients. For example, replacing one key in a `3`-of-`4` policy leaves five distinct keys across the two policies. An old and a new quorum may share only `3 + 3 − 5 = 1` witness, so the transition cannot tolerate one compromised witness even though each policy can. Apply the same intersection check to timestamped quorums. Clients using an older policy lose freshness when fewer than `k` qualifying cosignatures remain under that policy.

**Witness capacity model.** At 10 million active identities with four encryption-key rotations per year, a minute averages `q = 40,000,000 / 525,600 ≈ 76` distinct updates. As an illustration, assume 16.5 nonempty untargeted siblings per identity in each proof, shared paths already accounted for. Allow 128 bitmap bytes per identity across the two trees. The resulting estimate is `4,916 + q · (8,865 + 145 + 65 + 128 + 16.5 · (72 + 64))` bytes per advance. This is about 876 KB per minute, 117 kbps inbound and 460 GB per year, excluding transport. Each successful cosignature costs 4,635 bytes outbound, about 200 MB per 30 days. More populated paths, registrations and ineffective events change the estimate.

| Outage | Original minute batches | Approximate replay input |
|---|---:|---:|
| 1 day | 1,440 | 1.26 GB |
| 7 days | 10,080 | 8.83 GB |
| 30 days | 43,200 | 37.85 GB |

Use a persistent HTTP connection for successive `GET /validation/{old_size}` requests. Each validated target size determines the next URL. A CDN can serve the same batches to multiple witnesses. Replay requires capacity above the live rate to catch up. Temporary state scales with a single batch, regardless of outage length. The 64 MiB wire cap excludes parser, signature verification and tree working memory. Bound concurrency and avoid expanding all 512-level paths in memory. Durable per-log data is under 17 KiB for the pinned log key, frontier, body and cached signed response, excluding storage overhead.

### 10.3 Key rotation cadence, stale `dk` retention, and local sync byte budgets

- **Coarse rotation and bounded stale `dk` retention:** Participants should publish roughly **one fresh `ML-KEM-1024` key per quarter (`4×/yr`)** (plus immediate rotation—or retirement via `has_ek = 0`—on suspected `dk` compromise) and retain only a small bounded number of stale `dk`s matching their expected offline delivery window (e.g., 1–2 prior quarters). Keeping rotation coarse and total keyring size `K` small bounds both full-stream sync bandwidth and the `MAX_RECIPIENTS · K` (`4,096 · K`) worst-case recipient-search work when rejecting non-matching encrypted messages ([MESSAGES.md](MESSAGES.md) §§2.5, 6.2). Clients should expose configurable retention/deletion policies for bounded forward secrecy and zeroize deleted keys (§8.1).
- **Transfer budgets.** Default to `DEFAULT_BUCKET_BUDGET` (32 MiB) per original bucket refresh, shared across any splits during that attempt (§8.2.2). Count response body bytes actually transferred, including paths, pages, certificate groups, failed attempts, retries and restarts. Charge shared downloads once, and exclude locally replayed bytes. Stop before exceeding the configured limit even for a streaming body. Leave verified data intact, surface the incomplete refresh and let the user authorize a larger transfer. A local budget never changes wire validity or permits committing a partial bucket. Apply independent finite budgets for full replay, owner history and background work on metered links. Include repeated bytes on range fallback.
- **Snapshot selection.** Estimate the cost of the rounded count using the cached population and mix of records. Counted reads include certificates even for previously known revocations with `c > 1`. For example, take a bucket with 300 encryption-enabled identities and 5,000 such revocations. After 4,097 rotations with no population change, the rounded count of 8,192 covers every record. The counted response costs about 37.67 MiB. A compact snapshot costs about 3.24 MiB before any required historical certificate groups. Choose before transferring when possible. Charge all pages, certificate groups and abandoned attempts to the same budget.
- **Directory operation.** Monitor directory replay lag independently of checkpoint publication. Size the historical window to allow pagination and retries through checkpoint turnover. Retaining superseded representations for ten minutes gives two witness freshness windows. Share identical subtrees and unchanged buckets across rounds. Monitor unusually large groups and sustained budget failures. The log operator should keep the full log and original validation archive independently recoverable.

### 10.4 Hardware-key recovery and archival verification

- **Audit-record backup for hardware-key recovery:** Because `Publish` events carry no timestamps, device identifiers, or human-readable metadata (§§1, 4.1), a user recovering a hardware `ML-DSA-87` key after losing local software state cannot meaningfully inspect opaque 1,568-byte `ek` blobs from `tree_size = 0` to rule out an attacker's historical `ek_attacker → ek_old` sandwich rotation. Deployments supporting hardware-key recovery should treat backing up the append-only `authorized_own_publishes` hash set (64 bytes per authorization, including competing publications) alongside the offline pre-generated `Revoke` certificate as required for safe recovery without revoking the identity.
- **Historical message recovery and archival pinning:** Because revocation invalidates all prior messages and detached signatures without timestamps (§2.5), local interactive clients may offer an explicit opt-in override (never enabled by default and never exposed to remote, unauthenticated, or automated callers) to decrypt historical encrypted messages from a `Revoked` sender without authenticity or integrity guarantees while clearly warning that `id_S` is `Revoked`. Deployments should note the **post-revocation forgery confusion hazard**: once a compromised `sk_S` is revoked, an override cannot distinguish legitimate pre-revocation archives from brand-new forgeries created with the stolen `sk_S`. Applications requiring long-term archival authenticity across future revocations should pair this protocol with local pre-revocation receipt pinning (recording verified message/signature digests against a witness-verified `cp.tree_size` prior to revocation) or external timestamping.

### 10.5 Deployment timing and network privacy hygiene

- **Private lookups.** Run a full replica locally or run one standalone private directory server for multiple thin clients (§6.4). Keep the client path, caches, access logs and telemetry under trusted control. Isolate replication from request processing so a burst of lookups cannot change upstream polling or evict data used for incremental sync. Public services still see replication timing, volume and progress.
- **Transport privacy.** Assume public services and their intermediaries can correlate observations. Directory requests expose prefixes, timing, cache history and possibly relationships to the directory operator. Owner reads identify the public key directly. Submissions also identify the key to the log server, even with a private directory. An anonymizing transport such as Tor or an independent oblivious HTTP relay can reduce IP linkage. Integrity still depends on independently operated witnesses.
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
   - Ineffective events with no directory change, including skipped or repeated sequences, wrong predecessor, unchanged optional keys, events after revocation and duplicate revocations. Cover exact idempotent submissions, competing signatures, a missing predecessor arriving later and checked count arithmetic.
   - Reject a malformed frame, unknown tag or invalid signature at admission and fail any advance containing one, even when the expected tlog root includes those bytes.
3. **Tlog, frontiers, tiles, and consistency proofs (§5):**
   - Genesis checkpoint (`tree_size = 0`, `TLogEmpty`) and `old_size = 0 → new_size > 0` transitions.
   - `u32`-framed event tiles, `FrontierAppend`, `FrontierRoot`, and partial-tile prefix verification (`old_size mod 256 ≠ 0` matching trailing `popcount(old_size mod 256)` entries of `log_frontier`) across `tree_size = 0, 1, 2, 3, 255, 256, 257, 513`.
   - Partial tile prefix slicing after tile growth (`.p/{w}` served after `avail > w`), `TileSubtreeHash` consistency proof reconstruction, and `VerifyConsistency` boundary proof lengths up to `MAX_CONSISTENCY_PROOF = 65`.
4. **Checkpoints, validating witnesses and local resolution (§§6–8)**
   - `WitnessedCheckpoint` verification with `ML-DSA-87` (`k` valid trusted cosignatures accepted, `k − 1` rejected for `k ≥ 1`, duplicate witness IDs, invalid trusted-witness signature rejected even when remaining witnesses meet the threshold, `n_witnesses > MAX_WITNESSES`, wrong `pkh_mldsa(log_vk)`, malformed genesis, `tree_size` regression, equivocation at equal `tree_size`). Accept a configured set of 256 cosigners and reject a 257th distinct cosigner for the same body, including during renewal.
   - Timestamped signing with fixed keys, times and hedged randomness. Check byte order, lengths, changes to the signed time or body, and rejection of untimestamped signatures and trailing bytes.
   - Witness `POST /cosign` at genesis, on advances and on renewal. Exercise `400`, `404`, `409` with exact size hint, `413`, `422` and `503`. Exercise exact cached replies at 0 and 59 seconds, renewal at 60, growth during the interval, clock rollback, concurrent advance and renewal, crash between durable commit and signing, and restart after renewal. Never renew a superseded body.
   - Publication across restarts and incomplete rounds, late responses for earlier bodies, idle renewals with an unchanged root and changed validator, and audit of expired signatures.
   - Publish and renew with all directory servers offline. Start an independent directory server with empty storage, the log URL and trusted public configuration. Permit upstream access only to `GET /checkpoint` and event tiles. Replay across multiple publication rounds, restart and catch up. Check every §7.5 response and private consistency proof against full replay, including historical certificates and owner histories. A lagging directory must cause neither a false absence nor a rollback.
   - Publish a `3`-of-`4` body with two qualifying times and one expired time. A fourth qualifying reply arriving before renewal makes the same body fresh. Verify the changed `ETag`, unchanged archive and immediate inclusion during a pending advance. Race overlapping replies, an older duplicate and publication of the next body. Reject late updates to the superseded body.
   - Incremental event tiles (§§7.2, 8.2) covering mixed frame lengths, partial-to-full growth, historical widths, missing or invalid caches, exact range and budget checks, `200` fallback, interrupted transfers, and identical state and alerts after full and incremental replay. Send `Range` without `If-Range`. Verify prefix and suffix together even if the response carries an incorrect `ETag`.
   - Client freshness with fixed clocks: ages 0, 300 and 301 seconds, future times, mixed ages, tied timestamps, `u64` boundaries, missing or regressed clocks, a compromised signer supplying the newest time, and exactly `k` versus `k − 1` qualifying signatures. Check the `k`th newest time and the offline age after replay and restart. For `k = 3` at `now = 1,000`, signed times `1,001`, `1,000`, `900`, `700` give `observed_at = 700`. At `now = 1,001` the first signature qualifies and the last expires, giving `observed_at = 900`.
   - No client calls to the witness signing endpoint. Exercise full replay with `k = 0`, thin-client rejection of `k = 0`, genesis, stale bootstrap retaining `Unchecked`, expiry during ingestion, unconditional checkpoint reads, rejection of `304` on `/checkpoint`, same-body renewal, a stale advance carrying a revocation, budget deferral and failure. Confirm that only a completed `Verified` sync can advance the observation time.
   - With `3`-of-`4`, continue with one witness unavailable. With only two signatures available for a new body, retain the pending round and admit further events without reducing either threshold. Test expiry of prior signatures during the outage, offline use and recovery at the original threshold.
   - Serve a private replica’s last fully replayed public checkpoint and consistency proof tiles. Verify identical log and witness signatures, unchanged client policy and relay of a same-body renewal. Withhold upstream traffic for 301 seconds with synchronized clocks. Repeated reads must give `NotFresh(StaleCheckpoint)` at expiry and preserve the prior observation time. Reject an insufficient quorum and withhold a new body until replay succeeds.
   - With identical replica state, clocks, randomness and upstream responses, compare upstream reads with no clients and with clients adding contacts, refreshing buckets, fetching revocations, auditing owners and retrying after cache misses. Require identical paths, ranges, polling times and retries. Exercise redirects, missing audit pages and a private outage. Require zero public reads from private clients and preservation of any `AuditIncomplete` marker.
   - Selective freezing across two intersecting quorums: an earlier prefix can still qualify within the window but loses freshness beyond the bound in §2.3. Cover overlapping policies, differing signing times and loss of a quorum.
   - Offline contact and direct signer resolution. Distinguish unchecked, authenticated absence, signing only, revoked and unresolved certificate cases. Exercise out-of-band overrides, recipient deduplication, malicious unauthenticated `vk_S`, release ordering for full and ranged reads, stale key warnings and zero conditional network traffic. For `UnresolvedRevocation`, withhold encrypted and detached results, including lengths and range errors. Check opaque remote rejection even when filtering removes the last acceptable sender.
5. **Directory and audit commitments (§5)**
   - Fixed bytes for all tags, empty roots, every label, shared and disjoint paths, repeated identities within a batch, proof ordering, absent old slots, noncanonical bitmaps and overflow. Compare single-step, batched and independent full replay roots including a split and population decline in the same batch.
   - Exercise depths 0, 5, 13, 15 and 56, partial final groups, multiple missed splits, revision additivity, empty children, terminal counts, ineffective updates and authenticated `Z`. Reject mismatched parent summaries and altered population, depth or root fields.
   - Test `A = 399 → 400` and `Z = 6,399 → 6,400` separately at `b = 0`. Verify a revocation split with no active identities and another with falling `A`. For `A = 10,000,000` at `b = 15`, verify `Z = 209,715,199 → 209,715,200` raises `b` to 16. Check nondecreasing depth and exact comparisons near the `u64` limit.
6. **Validation and catch-up (§§6–7)**
   - Compare exact 273-byte bodies, 281-byte witness transcripts and signed request framing. Test both batch caps at and beyond their limits, target or base substitutions, tampered old values and siblings, omitted events, wrong replay order and stale signatures. Reject a bad log signature before buffering the tail and a wrong log root before per-event verification.
   - Exercise quorum bootstrap with valid and invalid frontiers, untrusted or stale quorums, genesis replay and refusal to reuse a key after state loss.
   - Start a witness at size 10,000 and deliver a live request based at 10,230. Expect `409`, then archive reads at 10,000, 10,076 and 10,153 for batches ending at 10,076, 10,153 and 10,230 respectively. Only a subsequent live request produces a signature. Check restart after each commit, concurrent pulls and live retries, exact archived bytes, local reuse of verified batches and rejection of `304` by the witness. Cover missing, oversized, malformed, wrong-log, wrong-base, nonadvancing batches and targets above the signed ceiling. Verify no archive entry for a renewal, no cached negative response and no progress past a gap.
   - With the same archive, give a signed target at 10,230 and an unsigned base of 10,001. Accept the complete validated advance to 10,076. Coalesce higher and lower hints in both orders. Check that a pending target without an archive entry cannot delay a valid live request from the durable base.
7. **Thin-client synchronization (§§7–8)**
   - Snapshots, rounded counts, repeated changes to one identity, overfetch, split during pagination, unchanged buckets, empty results and both page limits. Reject missing, duplicate, reordered, truncated or nonmaximal pages, mixed roots and counts, invalid signatures and false absence. Test origin validators and shared cache revalidation for snapshots, counted responses, tiles and archives. Clients must ignore missing or arbitrary `ETag` values, reject `304` even with cached data and never send preconditions. Exercise local reuse without a request and a cache miss with an unconditional fetch.
   - Exercise the §10.3 example with a 32 MiB budget. Require the same representation choice for different contacts given identical bucket data and budget. Verify that changing representations preserves charges for bytes already received. Spend 25 MiB of a 32 MiB budget, restart at a split and verify that both children together have 7 MiB left, including after a further split.
   - Exercise inline and historical certificates, wrong prefixes, missing certificates, expired historical versions, attempts to reverse a terminal state, lower or conflicting sequences, consecutive predecessor checks and skipped transitions. Cover per-contact staleness, partial success, concurrent commits, budget exhaustion including retries, cache eviction and a cold reload against durable contact pins.
   - With `b = 15`, require `r = 15` for `Z = 1,000,000` and `Z = 13,107,199`, `r = 16` at `Z = 13,107,200` and `r = 18` at `Z = 100,000,000`. Cover a bucket split with unchanged `Z` and a group containing a single identity. For both `r = b` and `r > b`, compare clients selecting different contacts in the same group. Omit a certificate, substitute a different signature, add an unexpected identity or truncate the final page. Require identical failure before any group signature checks or certificate writes.
   - In one bucket, verify one group's certificates and withhold a second group needed for a tracked contact outside the selection. Crash before the first request, between verified matches and after the second group fails. All affected identities remain blocked, verified revocations survive independently and no partial refresh advances freshness.
   - Import a valid revocation whose signature differs from the logged certificate. Require no group request solely for that identity. Preserve the logged hash across refresh and eviction of the bucket for a tracked contact. When another contact requires the group, insist on the exact logged certificate for both.
   - Evict a bucket containing an incidental signed revocation and check that offline verification returns `Unchecked` for that identity. Preserve revocations for owners, tracked contacts and explicit imports. Cover conversion to a contact before eviction, adding the same identity after eviction, retained compact records through a split and missing certificates.
   - Refresh `1010` from cached `101` with a newly revoked incidental identity in `1010`. Retain `1011` at its old observation time, evict `1010` and require `Unchecked` for the incidental identity. Exercise multiple missed splits, restart, stale HTTP cache entries and concurrent sibling commits.
   - Authenticate an incidental revocation, then fail another contact’s certificate lookup. After restart, verify eviction of the conflicting bucket, preservation of durable pins and revocation evidence, and refusal to use the evicted records for offline lookup, contact addition or incremental refresh. Reject a restart below the new pin. Require `count = all` on retry. Cover a retained disjoint sibling and a race with contact addition.
   - Owner history with a publication while absent that fails reduction, competing publications, missing or reordered steps, a temporary unauthorized rotation followed by restoration, an authorized replay and publication after revocation. Require persistent alerts and refusal to encrypt or sign until review. Test submission, inclusion, effective but superseded, exact current confirmation, an equal key under another signature, decryption before confirmation, stale checkpoints and recovery.
   - Time out submitting one rotation and authorize another from the same audit. Check both log orders, exact retries, late responses and the case where neither event is yet visible. Require durable authorization and any new `dk` before each release, including across crashes. Verify that only the first effective event becomes current and both hashes remain authorized. Cover signing-only publication and retirement.
   - Delete a compromised `dk` before the publication appears. Require immediate removal, no retry and no restoration on audit. If that event becomes current, warn and allow a replacement against its exact hash. Check self-addressing, older retained keys and a lost keyring.
   - Generate, verify and back up a revocation certificate without activating it. Exercise live and pre-generated activation, failed durable writes, failed submission, restart and subsequent out-of-band distribution. Require local revocation before release, including during an incomplete audit.
   - Authenticate a changed owner head while the final key is unchanged, then withhold or corrupt the suffix. Check durable `AuditIncomplete` through restart, eviction and unrelated successful refreshes. Refuse encryption, detached signing, new publications and publication retries, while preserving revocation, decryption and verification. Also test a timeout before authenticating a change. Exercise recovery through a second directory and through full replay at a later checkpoint, including automatic clearing on clean history and atomic replacement by persistent alerts on unauthorized events.
   - Discover an effective own publication in an ordinary verified bucket at the first unaudited index. Require `AuditIncomplete` before any history request, even with the original key restored or a matching local authorization. Fail a different lookup in the same refresh. Recover only by reproducing the triggering publication at its recorded checkpoint. Test an already audited index and an unauthenticated record as negative cases.

## Appendix B. Security model and supporting arguments

This appendix summarizes the cryptographic assumptions and informal arguments supporting §2.3. A formal proof is outside the scope of this document.

### B.1 Cryptographic assumptions

- **EUF-CMA / SUF-CMA of `ML-DSA-87` [FIPS204]** in pure hedged mode against the adaptive quantum adversary of §2.2 (with adaptive chosen-message queries), with distinct pure-mode context strings separating every signing role across [MESSAGES.md](MESSAGES.md) and this document.
- **Collision resistance of `SHA-512` [FIPS180-4]** with full 64-byte outputs, distinct labels (§3.1) and unambiguous encodings for log leaves, internal nodes, directory summaries, owner histories and key hashes.
- **Constant-time secret execution on online protocol servers:** Online log servers and witness servers implement secret-bearing cryptographic operations (`log_sk`, `witness_sk`) in constant time with respect to secret inputs and draw fresh `RBG` randomness (§9).

### B.2 Argument sketches

- **Event authenticity.** Full replicas verify every admitted event. Thin clients verify every publication and certificate they accept under its embedded key and match the fingerprint. The authenticated bucket fixes the exact identities and certificate hashes of each historical group (§7.5). A compact record cannot substitute for a signature. Even colluding servers cannot supply a new signed event for an uncompromised identity under §B.1. They can withhold evidence or, without honest validation, present an authentic event out of context.
- **Correct reduction.** Genesis fixes all three empty roots. For an advance the durable frontier binds the old prefix, and appending the exact verified frames binds their order and contents. The paths from those frames determine every slot that can change. The old multiproofs bind the prior values and untouched branches. Applying §4.2 in order and recomputing both roots commits exactly the new state, counts, depth and owner heads. This induction applies to full replicas from genesis and to validating witnesses from genesis or an independently certified prefix. A bootstrap inherits that quorum's trust assumptions.
- **Thin-client completeness.** A verified directory path fixes the complete summary at the requested prefix. Substituting, adding or omitting a slot in a snapshot or merged update would change the reconstructed summary under §B.1. This proves absence relative to that root. The connection to correct log reduction, including skipped transitions, requires an honest validating witness in every accepted quorum. Without one, valid signatures and tlog consistency alone cannot prevent a false directory. Durable contact pins survive eviction. A newly authenticated revocation evicts the conflicting cached bucket even if the refresh fails. Replacing overlapping coverage atomically prevents a superseded ancestor from restoring stale state. Losing the last cached evidence for an incidental identity returns it to `Unchecked`. Verifying that identity again requires coverage consistent with the retained log pin (§8.2).
- **Consistency and split views.** Thin clients independently verify log extension from hash tiles. Full replicas verify the same property with their frontier. Any two acceptable quorums satisfying §6.1 share a continuously honest witness, which persists its new body and frontier before signing and never signs a conflicting or earlier body. Thus both bodies lie on one chain. Without quorum intersection, a first-time client or two isolated replicas may see different histories. Equal-size conflicting signed bodies are independently checkable evidence. A private replica relays the same public signatures, so using it leaves the client’s quorum and intersection requirements unchanged.
- **Lookup privacy.** For a full replica or a standalone private directory server (§6.4), each upstream read depends only on replication state, the independent schedule and upstream responses. Client requests cannot affect the next upstream read, even on a cache miss. With the same replication inputs, every contact list therefore produces the same distribution of public reads, including the empty list. The argument covers only the public side of the replica (§2.3, Target 6). Thin-client fetches identify prefixes to the serving directory. Bucket-wide cost estimates and complete pagination keep the request form and stopping point independent of the selected contact. Counted responses include certificates for previously active identities. Compact snapshots and direct revocations can require follow-up certificate groups. The client checks the complete group against its bucket before accepting any certificate. An omission fails the same way for any contact in that group. History, groups, splits, timing and external information can still identify it. Owner requests disclose the full identity.
- **Bounded selective freezing.** Suppose a larger checkpoint has a quorum by real time `T`. Consider any `k` qualifying signatures that would let a client commit an older prefix as `Verified` at real time `U`. By §§2.2 and 6.1 the two quorums share a continuously honest witness with a bounded clock. It could sign the older body only before advancing to the larger one, so its timestamp `s ≤ T + ε_W`. At commit, `U − ε_C ≤ now ≤ s + 300`. Hence `U ≤ T + 300 + ε_W + ε_C`. This holds even when signatures are collected at different times or selectively withheld. A revoked identity in the larger prefix must therefore be revoked in any verified refresh covering that identity beyond that bound (§4.2). If the required entries are unavailable, the client cannot complete that sync.
- **Offline use.** The `k` newest qualifying signatures form a quorum with times at least `observed_at`. Keeping the greatest such observation across verified observations of the same identity is conservative because every subsequent committed prefix includes all earlier ones. A previously future signature can qualify as the clock advances, but replay cannot create a newer signed time. No bound on offline delivery follows.
- **Owner detection and revocation.** The authenticated history binds indices, signed events and order, including ineffective publications. Starting from the retained head, omitting or substituting a step would change the verified head. Comparing all steps against the pre-release authorization record detects a temporary unauthorized key even if the final key matches. A changed audit head or an authenticated effective own publication beyond the completed audit establishes a gap. Withholding history leaves the identity blocked by `AuditIncomplete`. Determining authorization requires the missing events and retained local authorization records. An outage before observing a change carries only the usual offline risk. An authorized replay alone supplies no evidence of key compromise. A pre-generated `Revoke` remains effective against any nonterminal state regardless of intervening rotations. Local activation precedes distribution. A verified revocation remains effective locally even if submission or another lookup fails. No witness can force inclusion.
- **Bounded forward secrecy.** Once senders switch keys and the receiver securely deletes the old decapsulation seeds and all copies of the old secret key, later compromise of the remaining independent keys does not recover those retired keys ([MESSAGES.md](MESSAGES.md) Appendix C). Offline senders and retained stale keys extend the exposure window.
- **Online operations.** Hedged signing with fresh randomness, constant-time secret processing and duplicate-response caching mitigate remote timing risks (§9). Per-log serialization and durable conditional writes cover competing advances, renewal and crash recovery. The log append lock orders and deduplicates events. Timeline correctness is established during reduction.
