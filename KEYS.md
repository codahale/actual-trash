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
- **Offline operation.** While disconnected, users can sign files and encrypt to known contacts. They can also decrypt and authenticate messages and verify detached signatures from known contacts. Users control how much staleness they tolerate in local key information. Adding a contact works offline. Encrypting to a newly tracked fingerprint requires a verified refresh of its bucket.
- **Contact privacy.** Thin clients retrieve groups of identities by fingerprint prefix. Users can keep lookups, including the first one, within their trust boundary by choosing a directory server and network path they trust (§2.3, Target 6).
- **Independent verification.** Users can run a directory server locally to verify every event and independently reconstruct the directory and owner histories without disclosing their contacts to the log. The server and client both verify the witness quorum (§§6.1, 6.4).
- **Owner auditing.** An owner can detect every unauthorized publication in the audited history, even if a later change restored the original key before the owner next synchronized.
- **Freshness.** There is a finite bound on how long the service can conceal a published update or revocation from a client while continuing to convince that client its view is fresh. This bound is independent of the user's offline staleness policy.
- **Deployment cost.** Routine synchronization is affordable on metered connections. An individual can operate a community log or a directory server on a modest virtual private server.

These requirements apply under the threat model in §2.2, including adaptive quantum adversaries. Section 2.3 specifies the security targets, including authenticity, rollback protection and bounded forward secrecy.

**Desirable properties**

- Hide how many contacts users have and when they add or remove them.
- Prevent clients from accepting conflicting histories in the first place.
- Support 10 million or more active identities using shared, cacheable directory reads (§2.5).

### 1.1 Design overview

The protocol uses `ML-DSA-87` [FIPS204] for identity, log and witness signatures and `ML-KEM-1024` [FIPS203] for confidentiality. An identity is a 64-byte fingerprint `id = pkh_mldsa(vk)` of the verification key. Human-readable names stay in the user's private contact map. Public events carry no names, timestamps, validity windows, device identifiers or revocation reasons.

1. **Key events (§4).** Each event carries its verification key and signature. An effective `Publish` sets the identity's one active encapsulation key `ek` or indicates signing only. Its 201-byte signed transcript includes a sequence number and, after the first publication, the hash of the preceding effective publication. `Revoke` signs only the 64-byte identity, so a certificate prepared in advance remains usable after any number of rotations. Revocation is terminal.

2. **One authoritative log (§§4–5).** The log server orders standalone-valid events. Anyone can replay that order to derive the current directory, the effective revision of every prefix and each owner's audit history. An event can be recorded without taking effect.

3. **Publication (§§6–7).** The log maintains its own directory and audit indexes, constructs the update proofs and signs the checkpoint. Every published checkpoint, including genesis, requires a witness quorum. Witnesses start at genesis and directly validate new events and both index updates. They can skip only an already certified prefix. The log can use a witness’s last reported size to send the published checkpoint and the subtree roots needed to reach it on the first attempt. If the witness needs a different starting point, it reports its durable size for a retry. The witness can then catch up and validate the new batch in one request. Directory servers replay the published log to serve lookups. Publication can proceed with every directory server offline.

4. **Client synchronization (§8).** Every client is a thin client. It verifies its directory server’s latest fully replayed checkpoint, extends its Merkle frontier and pins the checkpoint and frontier together before authenticating selected buckets or auditing its own publications. It verifies signed events and relies on validating witnesses for transitions it skips. The same procedure applies when the directory server runs locally. Message operations use durable local state offline.

### 1.2 Operations

1. **Key lifecycle publication (§§4, 7.3).** Submit `Publish` or `Revoke` via `POST /submit/event`. Use `Publish` to register a signing-only identity or to add, rotate or retire its encryption key `ek`. Use `Revoke` to revoke the identity permanently. Live, pre-generated and sidewalk revocations (§2.4) all use the same certificate format.
2. **Asynchronous freshening (§8.2).** Fetch a witnessed checkpoint from a configured directory server, verify it against the local log pin and immediately persist the checkpoint and frontier together. Refresh every tracked contact in each selected bucket. Check witness times at each bucket or owner audit commit. Clients can refresh on a schedule or by explicit request.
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
- Multi-log contact routing, federation, or consensus across distinct logs (each client configures a single log `(log_url, log_vk)` without locking the ecosystem to a single global provider; cross-log federation is out of scope).
- Hiding public write-side log activity (event insertion order and rotation cadence), client sync positions, timestamps or IP addresses (transport-layer anonymizers like Tor/proxies remain optional operational layers, §10.5), non-secret operational or CDN cache timing, offline client timing, or local and physical side channels (§§2.2, 2.5).
- Resilience to a broken `RBG` (§9).

## 2. Threat model and security targets

This section states the adversarial model, security targets, and known limitations of the key distribution layer. Appendix B collects the supporting cryptographic arguments.

### 2.1 Actors and keys

- **Participant (`id`, `vk`, `sk`, `ek`, `dk`):** An individual with an `ML-DSA-87` identity key pair `(vk, sk)` (generated from a 32-byte FIPS 204 seed `ξ`), identified compactly by its 64-byte identity `id = pkh_mldsa(vk)` (§3.1), and holding zero or more `ML-KEM-1024` decapsulation key seeds `(d, z)` (with encapsulation keys `ek`). As in [MESSAGES.md](MESSAGES.md) §2.1, honest `ML-DSA-87` and `ML-KEM-1024` keys are generated independently from `RBG`.
- **Log server (`log_vk`, `log_sk`).** Admits events and maintains the append-only transparency log (tlog). Builds the authenticated directory and audit indexes, generates validation proofs, signs checkpoints, collects cosignatures and publishes checkpoints and tiles (§§6.3, 7.2–7.3).
- **Directory server.** Verifies checkpoints and replays event tiles from the log to build its own indexes (§6.4). Serves its latest fully replayed checkpoint, hash tiles, bucket group proofs, bucket records and owner histories (§§7.2, 7.5). It needs no registration with the log and holds no signing authority.
- **Witness server (`witness_vk`, `witness_sk`).** Accepts `POST /cosign` (§7.4), verifies proposals under each log’s pinned key and common witness policy, retains bounded durable state and returns timestamped cosignatures. The log supplies all catch-up data in the request. A witness needs no log URL, outbound HTTP client or background scheduler.
- **Thin client.** Reads from a configured directory server and independently verifies the log and witness signatures. Stores a log pin, one record per tracked fingerprint and separate owner audits. A successful bucket refresh must give the same directory state for every tracked contact in that bucket as full replay through the target checkpoint, subject to §2.2.
- **Outside observer:** Sees all public log tiles, checkpoints, and network traffic metadata (timing, IP addresses, sizes, and shared CDN/proxy cache timing).

Each server role MUST be independently deployable. The roles require no shared storage or private coordination protocol. A log server need not expose any directory endpoints. Operators MAY host multiple roles together.

### 2.2 Adversary behavior and observations

As in [MESSAGES.md](MESSAGES.md) §2.2, the adversary knows the protocol and all public keys, may perform quantum computation, and interacts classically and **adaptively** with honest participants, log servers, directory servers, witness servers, and network intermediaries—adapting each key choice, event submission, query, cosign request, corruption, and network action to all earlier observations. Its capabilities include the following.

- **Control directory servers and interact with every endpoint.** Serve arbitrary bytes, inconsistent records or proofs, withhold data or mix checkpoints. Observe requested prefixes, owner identities, timing and cache state. With a valid log-signed target, learn a witness’s exact durable size from a base mismatch (§7.4). Coordinate observations across all services. Submit arbitrary events and cosign requests, including concurrent requests, replays and malformed inputs.
- **Interact adaptively with honest participants and keys:** Generate arbitrary adversarial `ML-DSA-87` and `ML-KEM-1024` keys, induce or observe honest participants' key lifecycle events and freshening requests, and adapt subsequent actions to observed states.
- **Perform remote timing and cache-timing measurements:** Measure response latencies, HTTP status codes, and shared CDN/proxy cache timing across adaptive requests to all three server roles.
- **Adaptively compromise the log operator:** Compromise `log_sk` and all log server state at any point—including after clients have verified earlier checkpoints—attempting to forge user events, insert malformed or state-violating entries into the tlog, censor submissions, present conflicting checkpoints (split views) to different clients or witnesses, or **selectively freeze** targeted clients on an older genuine witnessed checkpoint even after admitting newer `Publish`/`Revoke` events and advancing the log for witnesses and other clients.
- **Adaptively compromise witnesses.** A compromised witness can sign arbitrary bodies and times or withhold signatures. The common policy (§6.1) bounds the number of distinct faulty witness keys over the relevant history, including every catch-up and verification. Count keys compromised after signing if they can still produce apparently valid signatures. A bound on simultaneous compromises alone is insufficient. Correct reduction requires an honest validator in every quorum. Split-view resistance requires each pair of quorums to share a continuously honest witness that retains durable state. Bounded freshness also requires a trustworthy clock at such a witness. Returning clients check log extension independently.
- **Adaptively compromise user keys.** Compromise individual `ML-KEM` decapsulation keys `dk` (without compromising `sk`), or gain the ability to produce `ML-DSA-87` signatures under an identity's `vk` at any point, including after observing earlier honest rotations or messages. Even temporary signing access to a hardware token holding `sk` counts as compromise.
- **Actively control the network across all links:** Intercept, delay, drop, replay, or reorder network traffic among clients and all server roles, including through CDNs or proxies (causing clients to operate on stale prefixes, delaying witness cosigning, or correlating traffic metadata).

**Threat-model boundaries and preconditions:**
- **Safety and availability.** Signed events and a client's retained log pin remain independently checkable under log compromise. The directory summary and audit root bind answers to a checkpoint. Thin clients rely on the validating quorum to link those commitments to the complete event history. The parties may collude in observing traffic even when the integrity assumptions hold. No quorum guarantees data delivery. For thin clients, lookup confidentiality requires trust in the directory operator and the path to it (Target 6). Every thin client verifies the same proofs and signatures regardless of that trust.
- **Clock and quorum assumptions.** Freshness depends on trustworthy time at both ends ([RFC 9334 §10.1](https://www.rfc-editor.org/rfc/rfc9334.html#section-10.1)). At the time a client commits a verified sync, assume its clock differs from real time by at most `ε_C` seconds. For every pair of relevant quorums, at least one continuously honest shared witness must have sampled its signing times within `ε_W` seconds of real time (§6.1). These bounds include rounding to whole seconds and any delay between the client's final clock sample and commit. For freshness, count witnesses with unbounded clock error against the fault budget, including correlated failures of a shared time source. Neither the log's clock nor HTTP metadata is trusted. Undetected client clock rollback or loss of these bounds can invalidate freshness without invalidating signatures.
- **Scope of freshness.** The five-minute test applies separately at each bucket or owner audit commit. Checkpoint pinning is independent of freshness. Offline use has a separate local staleness policy (§8). A failed or deferred sync cannot refresh an observation time. Authenticated evidence of a changed audit history or a revocation can still restrict use (§8.2). Witnesses cannot force admission, publication or delivery of an event.
- **Prospective trust.** Cosignatures date a witness's observation of a checkpoint. They establish no creation time for a message, detached signature or individual key event. Archival verification across revocation remains out of scope (§§2.5, 10.4).
- **Timing, side-channel, and operational DoS boundaries:** Remote execution-timing attacks against secret-bearing cryptographic operations on the protocol's online server endpoints (`log_sk` on log servers and `witness_sk` on witness servers) are **in scope** (§§2.3, 2.5, 9). By contrast, **local and physical side channels** (power, electromagnetic, fault injection, or co-resident microarchitectural/cache attacks), **non-secret operational and structural timing** (tile sizes, public validation stages, CDN cache timing), **client operation timing and probe-based decryption latency** ([MESSAGES.md](MESSAGES.md) §§2.2, 2.5), **write-side spam, Sybil floods, and unauthenticated `POST /submit/event` CPU exhaustion** (§10.1), and **server availability/DoS** remain outside the protocol threat model.

### 2.3 Security targets

Appendix B explains how the protocol meets these targets under the threat model in §2.2.

1. **Authenticity.** Infrastructure operators cannot forge key changes or revocations for an uncompromised identity.

   Even if the log and every witness collude, a client accepts a `Publish` or `Revoke` for an honest identity only if its signing key produced the event. A valid signature alone cannot tell the owner whether someone used the signing key without permission (Target 4).

2. **Rollback protection.** Replaying or racing an older valid update cannot restore a superseded encryption key or reverse a retained revocation.

   A client pins each verified checkpoint before any bucket or audit lookup and rejects any subsequent checkpoint below that pin, even after a failed refresh (§8.2). It independently enforces sequence and predecessor checks against durable identity state. Across a gap it needs the validating quorum to establish that the intervening transitions were legal. Clients retain revocations for tracked contacts and own identities, plus all explicit imports. Records encountered only incidentally during a bucket refresh confer no offline status.

3. **History integrity and bounded selective freezing.** Users can check that the directory reflects the published history by running a directory server locally. Conflicting histories must be preventable or detectable. Even where detection can be delayed, a client must stop accepting a selectively frozen view as fresh within a bounded time.

   - **Completeness.** Directory servers replay all entries and compare the resulting checkpoint fields. Thin clients authenticate groups of bucket summaries against the signed directory summary, then reconstruct each selected bucket in full. Only a complete authenticated bucket establishes absence for contact lookups. Owners verify their own directory entry and audit entry. Replay alone cannot reveal a separate history shown only to other clients.
   - **Consistency.** Under quorum intersection (§6.1), a malicious log cannot obtain accepted quorums for conflicting histories. Two log-signed checkpoints with different roots at the same size provide evidence of equivocation.
   - **Freshness.** Let `T` be the real time when a checkpoint first obtains a valid quorum under the common policy (§6.1). Under §2.2, every bucket refresh or owner audit committed as `Verified` more than `300 + ε_W + ε_C` seconds after `T` covers at least that log prefix for the refreshed state (Appendix B.2). Within this window a client can still accept an older prefix if it matches or extends its pin. Submission alone starts no such deadline. Offline use follows a separate user-configurable staleness policy (§8.3).

4. **Owner auditing and recovery from signing-key compromise.** Owners can detect every unauthorized transition, including a temporary substitution followed by restoration of their original key. They can permanently revoke the identity even after an attacker has used the signing key to change its encryption key.

   The owner's client checks every standalone-valid `Publish` for its own identities in the verified history, even when it failed the transition rules. The check distinguishes exact replays from different signed events. An authenticated change to the audit history blocks new publications, encryption and detached signing under that identity until the missing history is checked. Alerts persist across subsequent rotations. Detection depends on periodic synchronization and retention of the local authorization record (§§2.5, 8.2).

   A pre-generated `Revoke` remains admissible at any sequence number and permanently revokes the identity for a client as soon as that client activates it, imports it or applies it from the log (§8.1). An honest rotation prevents dormant pre-signed `Publish` chains from succeeding later. Any suspected transient signing-only compromise of `sk` MUST still be remediated by immediately revoking `id`. The attacker could also have pre-signed a revocation, messages or detached signatures while holding signing access (§2.5).

5. **Bounded forward secrecy.** Once an owner securely deletes an old decryption key, later compromise of current keys should leave messages protected by the deleted key confidential.

   Compromising a decapsulation key `dk` exposes only messages encapsulated to its corresponding `ek`. After rotation, senders switch to the new `ek`. Once the owner deletes the old `dk`, messages encrypted to the old `ek` remain confidential against later compromise of the remaining decapsulation keys or the identity signing key. On suspected compromise of a `dk`, the owner deletes it immediately and rotates to a fresh `ek` or retires encryption (§§8.1, 10.3).

6. **Contact membership and usage privacy.** Directory servers synchronize independently of lookups (§6.4). This gives information-theoretic lookup privacy with respect to the upstream replication requests observed by the log and its caches. For fixed log history, directory server configuration, initial state and upstream network conditions, the distribution of these requests is identical for any sequence of lookups, including none. Adding or removing contacts, checking revocations, auditing an owner and retrying a failed lookup reveal no information through those requests about contact membership, count or use.

   The directory server sees its clients’ requests. If it shares them with the log, the log can also learn about lookups. To keep these requests confidential, a thin client must trust every directory it uses and the path to it, including any caches, redirects and alternative servers used during retries or recovery. The guarantee excludes observers of the client path, network timing side channels and public writes. The log can still observe the directory server’s synchronization traffic (§2.5).

   A thin client has only best-effort prefix privacy against the directory server it queries. A proof request reveals the common prefix of up to 32 buckets (§5.3). A bucket read reveals all `b` prefix bits. For a fixed checkpoint, local state and transfer budget, selecting any contact in the same bucket produces identical requests and record checks (§8.2.1). There is no minimum anonymity set. Growth in the revoked population can increase `b` even when the active population falls. Timing, prefixes, request counts, splits, history and auxiliary knowledge can identify contacts. No decoy requests are required. Direct owner audits disclose the audited identity. All clients keep message operations offline.

7. **Remote timing resistance.** Adaptive remote timing measurements against honest online servers should not reveal their signing keys.

   Logs and witnesses rely on constant-time secret processing and fresh hedged signing randomness. Witnesses also reuse recent cosignatures for duplicate requests. This protection depends on the implementation (§§2.5, 6.2, 9 and Appendix B.1).

### 2.4 Statement of possession and sidewalk revocation

- **Signed statement of possession for `Publish`.** When `has_ek = 1`, the identity owner's `ML-DSA-87` signature attests to possession of the `dk` corresponding to `ek` [RFC9883]. Clients MUST derive `ek` locally from a freshly generated `(d, z)` seed pair. [MESSAGES.md](MESSAGES.md) §2.4 binds each recipient entry to `(id_R, pkh_kem(ek_R))`, so copying another user's `ek` into a `Publish` under a different identity does not let the publisher redirect or decrypt messages intended for that user.
- **Sidewalk revocation without secret-key disclosure.** Anyone who gains an identity's signing capability, for example through a leaked 32-byte FIPS 204 seed `ξ`, can sign and submit a `Revoke` event (§§4.1, 7.3) to permanently revoke `id` without publishing secret key material to the log. A first valid revocation is terminal even without any prior publication.

### 2.5 Known limitations

**Availability, scaling, and monitoring:**
- **Directory replication.** Each directory server downloads all history and processes every new entry once for all its clients. Running one locally incurs the same cost. At four rotations per year each encryption-enabled identity adds `4 × (8,861 + 4) = 35,460` bytes per year including framing. The estimates below count rotations alone, excluding initial publications and repeated downloads.

  | Active identities | Average per directory server per day | Per directory server per year | Bootstrap after three years |
  |---:|---:|---:|---:|
  | 1,000 | 97 KB | 35.46 MB | 106.38 MB |
  | 10,000 | 972 KB | 354.60 MB | 1.06 GB |
  | 10,000,000 | 972 MB | 354.60 GB | 1.06 TB |

- **Bucket costs.** With uniformly distributed fingerprints, 10 million active encryption-enabled identities and 100 million revoked identities at `b = 18`, the average snapshot contains about 38 active and 381 revoked records. At 8,873 and 7,240 bytes respectively including record framing, this is about 3.10 MB, or 310 MB for 100 distinct buckets, excluding proofs. At this depth one proof response authenticates 32 bucket summaries in at most 3,242 bytes (§5.3). Quarterly rotations alone average about 0.42 updates per bucket per day. Rounding requests up, high turnover, concentrated prefixes and new registrations increase traffic. The split rule (§4.2) keeps the mean snapshot below 800 records and 6.15 MiB. An individual bucket can exceed the client’s transfer budget (§8.2.1).

- **Repeated partial tiles.** Fetching the entire starting event tile on each directory sync repeats up to 255 previously verified frames. Model an initially empty log with `⌊day · 4N / 365⌋` cumulative encryption-enabled publishes on each day from 1 through 365 for `N` users. With daily syncs, full responses transfer 441.80 MB at `N = 1,000` and 773.99 MB at `N = 10,000` over the year. Requesting only new frames from the saved byte offset (§§6.4, 7.1) reduces those totals to 35.46 MB and 354.60 MB (92% and 54% savings). These modeled totals count event bodies only and assume successful transfers and honored ranges. Cold bootstrap still requires every frame.
- **Availability.** Witnesses directly validate new batches without storing the full history. A lagging witness depends on the log supplying a certificate for the requested base and the roots needed to extend its frontier. Thin clients depend on the directory server supplying the checkpoint and the necessary hash tiles, even on first use. Certification gives no guarantee of continuing access to events, bucket records or owner histories. An unavailable directory can be replaced by another configured directory server for the same log, subject to §8.1.
- **Log censorship.** Neither frontier extension nor witness validation can force a malicious log operator to admit a submitted event (such as `Revoke`). Because `Revoke` is self-contained and carries no log identifier, users can distribute a censored `Revoke` safely out of band for direct local import (§§4.3, 8.1) without disclosing any secret key material.
- **Owner monitoring for unauthorized events.** Neither logs nor witnesses can distinguish a legitimate signature from one produced via hijacked signing access to a user's `sk` (e.g., unauthorized hardware-token access). Discovering an unauthorized `Publish` on `id_self` in time to revoke relies on the key owner—or an auditor/monitor—periodically freshening and comparing every observed own-identity `Publish` with the append-only local set of authorized event hashes (§8.2). An attacker can sign two chained rotations, first to an attacker-controlled `ek` and then back to the owner's `ek`, before the owner next syncs; comparing only the final `ek` misses the intervening exposure. Because `Publish` carries no timestamps or device metadata, recovering an identity without a backed-up audit record cannot distinguish legitimate historical rotations from attacker insertions (§10.4).
- **Client staleness and eclipse.** A log, directory server or cache can replay a still-recent quorum to selected clients. A thin client sees the checkpoint served by its directory server, which can lag the log (§6.4). Even if that directory fails before serving any bucket or audit data, a replacement must have reached the client’s pin. Clients rely on the directory to relay the checkpoint and its cosignatures. They never query witnesses for progress or signatures. After the bound in §2.3, withholding a quorum-backed advance prevents another `Verified` sync on the older prefix. Expiry cannot distinguish withholding from an outage or clock error. A censoring log can keep renewing its current checkpoint indefinitely if it never submits an advance to a quorum.
- **Revocation delay.** A stale, valid checkpoint can still deliver revocations. A client that misses a rotation or revocation during the replay window can continue using old keys until it syncs again, potentially much longer than five minutes. An identity is `Unchecked` before its first verified observation unless revocation evidence takes precedence (§8.2). Bucket records and owner lookups for revoked identities carry the signed `Revoke`. For tracked contacts and own identities, a verified certificate immediately establishes `Revoked` and survives a failed refresh. Explicitly imported revocations apply even to untracked identities.

**Privacy, timing, and side channels:**
- **Public write-side activity and sync timing metadata.** Events carry no human-readable names or timestamps. The public tlog reveals relative event insertion order, per-identity `ek` rotation cadence (`seq`), and revocation activity across the log. Cosignatures expose each signer's observation time, including during idle periods. Fetching `/tile/entries/{index}/{width}` over direct HTTPS reveals the directory server’s IP address, synchronization time and approximate `old_size` to the log or CDN. A byte range reveals the exact position to a server that knows the frame lengths. Submissions from the same IP can be linked to those syncs (§10.5). A witness’s `409` response discloses its exact durable size to the caller, including progress it has yet to sign. The exchange carries no contact queries. Clients never call the witness signing endpoint.
- **Timing and side channels.** Online log and witness endpoints mitigate remote timing attacks on `log_sk` and `witness_sk` via constant-time implementations, witness cosignature caching (§6.2), and fresh `RBG` hedged signing randomness (§9); because `ML-DSA-87` signing [FIPS204] uses a variable-iteration rejection-sampling loop, timing resistance relies on constant-time per-iteration execution (evaluating all rejection checks per iteration without secret-dependent branches) combined with fresh hedged randomness per call. Public and structural server timing (HTTP status stages `400`/`404`/`409`/`422`, CDN cache timing), local and physical side channels, and client operation timing remain outside the protocol threat model (see [MESSAGES.md](MESSAGES.md) §2.5; operational rotation and signing-service guidance in §§10.3, 10.5).
- **Local vs. remote rejection exposure and probe-based decryption timing.** Implementations MUST report a revoked sender only to the local user and only after the authentication checks in §8.3, item 2. Sequential readers complete verification through EOF. Seekable range readers authenticate the header, trailer signature `σ_end` and message length, check `body_root = BodyEmpty` when `L = 0`, then resolve the sender before checking range bounds or processing chunks. Remote callers MUST receive at most a single opaque rejection ([MESSAGES.md](MESSAGES.md) §2.5). Furthermore, as established in [MESSAGES.md](MESSAGES.md) §§2.2 and 2.5, collapsing rejections into an opaque error—or isolating queues per caller—does **not** protect recipient privacy against peers or co-recipients who can submit padded `≥ 8.25 MiB` probe ciphertexts and observe any downstream latency or resource contention (e.g., by pipelining probes ahead of a benign message in their own queue, triggering a `4,096 · K` scan disparity). Decryption targets offline, user-initiated, or batch workflows. Automated receivers accepting ciphertexts from untrusted or peer callers forfeit recipient privacy unless every message is paced to worst-case `4,096 · K` rejection work.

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
MAX_WITNESSES         = 256      ; maximum number of keys in the pinned witness policy
WITNESS_MAX_AGE       = 300      ; maximum cosignature age in seconds at client commit
WITNESS_RENEWAL       = 60       ; renewal and witness response cache interval in seconds for an unchanged body
MAX_TILE_LEVEL        = 7        ; maximum hash tile level L for u64 tree_size (2^(8·7) = 2^56)
MAX_BATCH_BYTES       = 67108864 ; entire CosignRequest, including any catch-up proof
DEFAULT_BUCKET_BUDGET = 33554432 ; configurable per refresh, including retries
MAX_PREFIX_BITS       = 56       ; floor(log2((2^64 − 1) / 200))

; Domain-separation helpers (reusing MESSAGES.md §3.1)
Label(purpose)        = NAME ‖ "-v1 " ‖ purpose
pkh_mldsa(vk)         = SHA-512(NAME ‖ " hash:mldsa-key" ‖ vk)   ; unversioned, identical to MESSAGES.md §4.2
pkh_kem(ek)           = SHA-512(NAME ‖ " hash:kem-key"   ‖ ek)   ; unversioned, identical to MESSAGES.md §4.2
```

All `purpose` strings extend the pairwise prefix-free `<role>:<name>` hierarchy of [MESSAGES.md](MESSAGES.md) §3.1 and are pairwise prefix-free with every label in [MESSAGES.md](MESSAGES.md). All four `ML-DSA-87` signing roles below sign compact fixed-size transcripts (`64`, `289`, `297`, and `201` bytes), yielding pure-mode SHAKE256 `μ` input lengths of `160`, `389`, `394`, and `298` bytes—all pairwise disjoint from each other, from [MESSAGES.md](MESSAGES.md)'s `μ` lengths (`198` and `423` bytes), and from `ML-KEM-1024`'s `33`- and `1,600`-byte SHAKE256 inputs ([MESSAGES.md](MESSAGES.md) §B.4).

| Primitive | Label expression | Purpose |
|---|---|---|
| SHA-512 | `NAME ‖ " hash:mldsa-key"` | Verification-key hash `pkh_mldsa(vk)` for user identities (`id`), `log_vk`, and `witness_vk` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `NAME ‖ " hash:kem-key"` | Encapsulation-key hash `pkh_kem(ek)` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `Label("hash:tlog:empty")` | Empty tlog root `TLogEmpty` (§5) |
| SHA-512 | `Label("hash:tlog:leaf")` | Tlog event leaf hash `TLogLeaf` (§5) |
| SHA-512 | `Label("hash:tlog:node")` | Tlog internal node hash `TLogNode` (§5) |
| SHA-512 | `Label("hash:dir:empty")`, `Label("hash:dir:leaf")`, `Label("hash:dir:node")` | Empty directory leaf, populated directory leaf and internal node (§5.1) |
| SHA-512 | `Label("hash:audit:empty")`, `Label("hash:audit:leaf")`, `Label("hash:audit:node")` | Owner audit tree (§5.2) |
| SHA-512 | `Label("hash:audit:start")`, `Label("hash:audit:step")` | Per-identity history (§5.2) |
| ML-DSA | `Label("sig:key:publish")` | `Publish` signature context (§4.1) |
| ML-DSA | `Label("sig:key:revoke")` | `Revoke` signature context (§4.1) |
| ML-DSA | `Label("sig:log:checkpoint")` | Log operator checkpoint signature context (§6.1) |
| ML-DSA | `Label("sig:log:witness")` | Timestamped witness cosignature context (§6.1) |

Notation follows [MESSAGES.md](MESSAGES.md) §§3.1, 4.1 (including `ML-DSA-87` and `ML-KEM-1024` operations):
- `|x|` is the length of a byte string in bytes or the number of elements in a set. Indexes and offsets start at zero. `x[a..b]` is a half-open slice (excludes index `b`); `x[a..]` slices from `a` to the end; `a..=b` is inclusive; `[a, b)` denotes a half-open integer interval.
- `u8`, `u16`, `u32`, `u64` are big-endian unsigned integers; `‖` denotes concatenation.
- `popcount(x)` is the number of `1` bits in the unsigned integer or byte string `x` (`0 ≤ popcount(x) ≤ 64` for `u64`).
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
| `checkpoint_body` | 289 (`64 + 8 + 64 + 72 + 64 + 8 + 8 + 1`) |
| Witness signing transcript (`u64(timestamp) ‖ checkpoint_body`) | 297 (`8 + 289`) |
| `CosignResponse` (§7.4) | 4,635 (`8 + 4,627`) |
| `WitnessedCheckpoint` (§6.1), `B` bitmap bytes and `s` signatures | `4,916 + B + 4,635·s` (23,457 for four of four, at most 1,191,508) |
| Catch-up proof (§7.4), `r` subtree roots | `8 + 4,916 + B + 4,635·s + 64·r` (at most `P_max` under the pinned policy, §6.3) |
| `CosignRequest` (§7.4) | 4,925-byte header (`8 + 289 + 4,627 + 1`), at most `MAX_BATCH_BYTES` in total |
| Directory summary / 32 bucket summaries | 72 / 2,304 |
| Bucket group response including proof (§5.3) | At most 5,983 (`32 × 72 + 7 + 51 × 72`) |
| Directory leaf value (absent / signing only / encryption enabled / revoked) | 1 / 81 / 145 / 81 |
| Revoked owner record (§7.5) | 7,237 (`1 + 8 + 8 + 7,220`) |
| Owner response including both proofs (§7.5) | At most 77,062 (`7,237 + 64 + 512 × 72 + 65 + 64 + 512 × 64`) |
| Owner history record including length and index (§7.5) | 7,305 or 8,873 for `Publish`, 7,232 for `Revoke` |
| Active bucket record including index and length | 7,305 or 8,873 |
| Revoked bucket record including index, count and length | 7,240 (`4 + 8 + 8 + 7,220`) |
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

**Reduction.** During checkpoint construction, direct witness validation and directory replay, process events in increasing global log index `i`. At genesis the directory is empty and the active count `A`, revoked count `Z` and prefix length `b` are zero. When extending a checkpoint, use the directory entries it authenticates for the affected identities (§5.1) and take `A`, `Z` and `b` from its `active_count`, `revoked_count` and `prefix_bits` (§6.1).

If any event fails §4.1, reject the entire proposed checkpoint. For each valid `ev`, look up the current directory entry for `id = event_id(ev)`, including the effects of earlier events in the same batch. A missing entry means `Absent`. Compare optional keys by presence and, when present, compare `pkh_kem(ek)` with the hash in the active entry.

| Prior directory entry | Event and condition | New directory entry | Population change |
|---|---|---|---|
| `Absent` | `Publish` with `seq = 0` | `Active` | `A += 1` |
| `Active` with sequence `s` and leaf hash `p` | `Publish` with `seq = s + 1`, `prev_hash = p` and a changed optional key | `Active` | none |
| `Absent` | `Revoke` | `Revoked` | `Z += 1` |
| `Active` | `Revoke` | `Revoked` | `A -= 1`, `Z += 1` |

Every other case leaves the directory entry and populations unchanged. This includes a missing predecessor, a competing publication at an occupied sequence, consecutive equal keys (including `None`), a repeated event at the same state, and every event following `Revoked`. Only consecutive reuse is tested here. Honest publishers still generate fresh keys (§2.4). Evaluate each occurrence once in log order. Later events never cause a previously ineffective occurrence to be reconsidered. Deduplication is an admission rule. If a faulty log records identical bytes at two indices, evaluate each occurrence against the directory entry immediately before that occurrence.

Each effective event sets the directory entry’s index to `i` and leaf hash to `h = TLogLeaf(ev)`. The identity’s lifetime count `c` starts at zero for `Absent` and increases by one on each effective event. An active entry takes its sequence and optional key hash from the `Publish` and has `c = seq + 1`. A revoked entry stores `c = 1` for a direct revocation or `c = s + 2` when revoking sequence `s`.

After **each** effective event, increment `b` while `max(A, Z) ≥ 400 · 2^b`. Never decrease it. Use exact comparisons even when a threshold exceeds `u64`. All stored counts must fit `u64`.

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

**Merkle frontier.** For a log with `size` leaves, the frontier `F` holds the roots of the maximal aligned power-of-two subtrees covering `[0, size)`, in left-to-right order. Each set bit `j` of `size`, from highest to lowest, contributes one root covering `2^j` leaves. The frontier contains `popcount(size)` hashes, at most 4,096 bytes for a `u64` size. Genesis has an empty frontier. In the pseudocode, `len` counts array elements.

`FrontierAppend` appends the root of a complete subtree of height `h` covering the next `2^h` leaves. A single event uses `h = 0` and `root = TLogLeaf(ev)`. Merge equal-sized siblings, always placing the existing subtree on the left.

```
FrontierAppend(F, size, h, root):
  Require 0 ≤ h ≤ 63 and size mod 2^h = 0
  Require 2^h ≤ (2^64 − 1) − size
  s = size >> h
  while (s & 1) = 1:
    left = pop right end of F
    root = TLogNode(left, root)
    s >>= 1
  push root onto right end of F
  return (F, size + 2^h)

FrontierRoot(F):
  if F is empty:
    return TLogEmpty
  acc = rightmost root in F
  for each remaining root x from right to left:
    acc = TLogNode(x, acc)
  return acc
```

A directory server extends its committed frontier one new event at a time during replay (§6.4).

**Static tiles (`TILE_WIDTH = 256`).** Tiles follow the layout of [TLogTiles]. Each URL specifies the number of hashes or events to return, including for a full tile (§7.2).

- **Hash tiles.** At level `L` (`0 ≤ L ≤ MAX_TILE_LEVEL`), each hash covers a complete subtree of `2^(8·L)` events. There are `n_L = ⌊size / 2^(8·L)⌋` such hashes. Tile `I` starts at hash `256·I` and exists when `256·I < n_L`. Its width at this size is `w = min(256, n_L − 256·I)` and its length is `64·w` bytes.
- **Event data tiles.** Tile index `I ≥ 0` holds the concatenation of `w` length-prefixed raw events `u32(|ev_{256·I}|) ‖ ev_{256·I} ‖ … ‖ u32(|ev_{256·I + w − 1}|) ‖ ev_{256·I + w − 1}`, where `w = min(256, size − 256·I)` (`1 ≤ w ≤ 256`). Each 4-byte big-endian `u32` prefix gives the exact byte length of the raw leaf `ev_i` (capped at `MAX_TILE_ENTRY_SIZE = 16,384` in v1). `TLogLeaf(ev_i)` hashes the raw `ev_i` bytes **excluding** the `u32` length prefix. A frame within the size cap must still pass §4.1.

**Frontier extension.** Thin clients (§8.2) and witnesses catching up (§6.2) use the same partition of the interval from the retained size to the target size. At each position take the largest aligned power-of-two subtree that fits entirely in the remaining interval. At size zero every subtree size is aligned. The two sizes determine all heights, positions and the number `r` of roots. No heights or counts travel with the roots.

A `u64` interval needs at most 126 roots. For a cover with multiple roots, split at the interior position divisible by the largest power of two, `2^h`. The left part is a suffix of an aligned block of that size and the right part is a prefix of the next block. Each full block needs one root. Each proper part needs at most one root at each height below `h`, hence at most 63. The interval `[1, 2^64 − 1)` attains the bound.

```
ExtendFrontier(old, F, target, next_root):
  size = old.tree_size
  n = target.tree_size
  Require size ≤ n
  Require len(F) = popcount(size) and FrontierRoot(F) = old.log_root
  F′ = copy of F
  while size < n:
    h = largest integer in 0..=63 with 2^h ≤ n − size and size mod 2^h = 0
    root = next_root(size, h)
    (F′, size) = FrontierAppend(F′, size, h, root)
  Require size = n and len(F′) = popcount(n)
  Require FrontierRoot(F′) = target.log_root
  return F′
```

**Witness roots.** The log computes each subtree root locally from the published log and sends the 64-byte roots in interval order (§7.4). For each `next_root(size, h)` the witness consumes exactly one root. Require exactly `r` roots and discard the staged frontier on failure. For example, `[10,000, 10,230)` takes eight roots covering `16, 32, 64, 64, 32, 16, 4, 2` events.

**Client roots from hash tiles.** For a client, `next_root(size, h)` obtains a subtree root from the directory server’s hash tiles at the target size `n`.

```
L = ⌊h / 8⌋
count = 2^(h mod 8)
node = size / 2^(8·L)
I = ⌊node / 256⌋
off = node mod 256
tile = fetch_tile(L, I, n)
Require off + count ≤ len(tile)
return tile[off..off + count] folded pairwise bottom-up with TLogNode
```

`fetch_tile(L, I, n)` returns an array of hashes. Use the width at the **target** size, `w = min(256, ⌊n / 2^(8·L)⌋ − 256·I)`. Require `1 ≤ w ≤ 256` and exactly `64·w` bytes from `/tile/{L}/{I}/{w}` (§7.2). Reuse a tile when several slices come from it. Alignment keeps each selected slice inside one tile. A single hash needs no folding. The root check authenticates only the selected hashes in each tile. If any required tile is unavailable or a check fails, discard the staged frontier.

For example, at size 13 the frontier covers subtrees of sizes 8, 4 and 1. To reach 24, append the roots for `[13, 14)`, `[14, 16)` and `[16, 24)`. The resulting frontier covers `[0, 16)` and `[16, 24)`.

### 5.1 Authenticated directory

The directory and audit trees are deterministic indexes of the same log prefix. Each is a sparse binary tree of depth 512. The path is the 512 bits of `id`, most significant bit first, left for zero. Depth `d` counts bits consumed. Missing subtrees use the depth-specific empty values below. Servers can compress unary paths internally. Let `H = SHA-512`.

For each fingerprint, `V` encodes the **directory entry** or its absence. `i`, `c` and `h` come from §4.2. All fields have fixed lengths for their tag. A revoked directory entry keeps the hash and index of its first effective revocation permanently.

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
```

`D_root` is the 72-byte summary at depth zero. The log and witnesses sign it together with the active and revoked populations `A` and `Z` and the bucket depth `b` (§6.1). For each present directory entry, require `1 ≤ c ≤ i + 1 ≤ tree_size`. An absent directory entry contributes `D_empty[512]`.

**Buckets.** A bucket contains the complete subtree at a prefix of exactly `b` bits. Its `bucket_root` is the digest of that summary. Every fingerprint has exactly one bucket, even if absent. All buckets split together when either the active or the revoked population reaches `400 · 2^b` (§4.2). There are no local splits, merges or padding records. Starting at `b = 0`, 400 active identities trigger the first split, as do 400 direct revocations with no active identities. At `b = 15` either population reaching 13,107,200 triggers a split to `b = 16`. Individual buckets may be empty.

For any prefix `p`, `revision(p) = revision(p0) + revision(p1)` at the same log position. A split changes only which subtrees clients fetch. For example, an old bucket at revision 950 may partition into children at 470 and 480. If their authenticated revisions are now 473 and 480, at most three records need updating in the first and none in the second. This holds across any number of missed splits.

**Records.** A complete snapshot has exactly one record for each active or revoked directory entry in the bucket. Order records by strictly descending last effective global index `i`. Encode each record as `u32(payload_length) ‖ payload`. The length determines the record type.

| Record | Payload | Payload bytes |
|---|---|---:|
| Active | `u64(i) ‖ Publish` | 7,301 or 8,869 |
| Revoked | `u64(i) ‖ u64(c) ‖ Revoke` | 7,236 |

Every record carries the exact signed event that produced the directory entry. For a revoked identity this is the first effective `Revoke`, including for a direct revocation (`c = 1`). Verify the event under §4.1 and derive `id = pkh_mldsa(vk)` from its embedded key and `h = TLogLeaf(ev)` from its exact bytes. For an active directory entry, derive `c = seq + 1`. For a revoked directory entry, use the supplied lifetime count `c`. Construct `V` with the supplied index `i` and check the bounds on `c` and `i` above.

A client reconstructs a bucket by placing the directory entries at their full paths, using `D_empty[d]` for missing subtrees and reducing to depth `b`. Require the authenticated revision **and** digest. Record order alone never proves completeness.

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

Audit nodes are 64 bytes. Encode an **audit entry** as `u8(0)` for absence or `u8(1) ‖ head` for presence. An absent directory entry can have a nonempty audit history, for example when the only publication has sequence 7. Only the first effective `Revoke` is needed to reproduce the terminal state. Later publications still extend the history.

### 5.3 Authentication paths and multiproofs

**Targets.** The verifier determines a nonempty set of `q` distinct paths of the same length `t` (`0 ≤ t ≤ 512`) before parsing the proof. Sort the paths in increasing binary order. For an owner lookup or witness update, the targets are full identities (`t = 512`). Derive the leaf summaries from the directory entry `V` and the audit entry, including absence (§§5.1–5.2). For owner lookups, reconstruct `V` from the owner record (§7.5). For a group of buckets, the targets are prefixes (`t = b`) and their values are directory summaries.

Traverse from the root in depth-first order, left before right. At a target use its summary and stop. At each maximal subtree containing no target, allocate one proof position and stop. Compute every other node from its children at the actual tree depth. Sorted paths allow this traversal without allocating the expanded tree.

**Encoding.** The paths determine the number `m` of proof positions (`m ≤ t · q`). The proof is a bitmap of `ceil(m / 8)` bytes followed by nonempty sibling summaries in traversal order. Bits run most significant first. A zero selects the empty summary at that depth. A one consumes a 72-byte directory summary or a 64-byte audit node. Reject nonzero padding, explicitly encoded empty siblings, missing bytes and extra data. The bitmap determines the exact proof boundary, including when another proof follows. If `m = 0` the proof occupies zero bytes.

**Verification.** At depth `d`, a directory summary with revision zero must equal `D_empty[d]`. Use checked revision sums (§5.1). Require the reconstructed root to match the checkpoint’s entire `D_root` (revision and digest) or `audit_root`, as applicable. For a witness update, first authenticate the prior directory and audit entries against the body at `base` (§6.2). Replay the events and recompute both roots from the resulting entries and the same untargeted summaries.

**Bucket groups.** Let `g = max(0, b − 5)`. The first `g` bits of a bucket prefix identify its group. The targets are all `2^(b − g)` bucket prefixes extending that group prefix, in increasing suffix order. Each group contains 32 buckets, or the whole directory if there are fewer. The response contains one 72-byte summary per target, including `D_empty[b]` for each empty bucket, followed by the directory multiproof. Only untargeted siblings use the bitmap.

The group covers a complete subtree, so `m = g`. With `s` nonempty siblings the response occupies `72 · 2^(b − g) + ceil(g / 8) + 72 · s` bytes. At `b = 15` this gives 32 summaries, a two-byte bitmap and up to ten sibling summaries. At `b ≤ 5` the group contains all bucket summaries and the proof is empty. At `b = 0` the client already has the sole summary in `D_root` and skips the request.

## 6. Checkpoints and validating witnesses

### 6.1 Checkpoint wire format and verification

The pinned 2,592-byte `ML-DSA-87` verification key `log_vk` identifies the log. Provision the log key and witness policy out of band (§8.1). No endpoint supplies trust anchors.

```
checkpoint_body (289 B) =
    pkh_mldsa(log_vk)       (64)
  ‖ u64(tree_size)          ( 8)
  ‖ log_root                (64)
  ‖ D_root                  (72)   ; u64(revision) ‖ digest
  ‖ audit_root              (64)
  ‖ u64(active_count)       ( 8)   ; A
  ‖ u64(revoked_count)      ( 8)   ; Z
  ‖ u8(prefix_bits)         ( 1)   ; b

CosignResponse = u64(timestamp) ‖ witness_sig                    (4635 B)

WitnessedCheckpoint =
    checkpoint_body                                              (289 B)
  ‖ log_sig                                                     (4627 B)
  ‖ bitmap                                                       (B bytes)
  ‖ s × CosignResponse
```

- `log_sig` is `ML-DSA-87.Sign(log_sk, checkpoint_body, ctx=Label("sig:log:checkpoint"))`.
- The witness chooses `timestamp` from its own clock (§6.2). It computes `witness_sig = ML-DSA-87.Sign(witness_sk, u64(timestamp) ‖ checkpoint_body, ctx=Label("sig:log:witness"))`. The witness attests that the body was its latest durable checkpoint for this log at the sampled time (see also [C2SP checkpoint cosignatures](https://c2sp.org/tlog-cosignature@v1.1.0#checkpoint-cosignatures)). It attests to standalone validity and correct reduction of the committed prefix. The witness may have accepted an earlier quorum’s validation of some or all of that prefix (§§6.2–6.3). The signature makes no promise of continued data availability.
- Binding `pkh_mldsa(log_vk)` inside `checkpoint_body` prevents cross-log replay of witness cosignatures while allowing a log operator to change its HTTPS host or CDN URL without invalidating checkpoints.
- Use exact arithmetic for all bounds. Require `b ≤ MAX_PREFIX_BITS`, `max(A, Z) < 400 · 2^b` and, for `b > 0`, `tree_size ≥ 200 · 2^b`. Require `A + Z ≤ D_root.revision ≤ tree_size`. The revision must be zero exactly when `A = Z = 0`, in which case require `D_root = D_empty[0]`. At genesis require `tree_size = A = Z = b = 0`, `log_root = TLogEmpty` and `audit_root = B_empty[0]`.

**Common witness policy.** Every log uses one fixed policy `(S, k, f)` from genesis. The log server, every witness, every directory server and every client MUST independently pin the same set `S` of distinct witness verification keys, threshold `k` and fault bound `f`. Require each witness’s own key to belong to `S`. Bind durable state to this configuration. Use this policy for publication, catch-up, checkpoint verification and freshness. Every verifier needs the exact pinned policy, including when verifying an archived certificate. The wire format carries no policy.

Require `1 ≤ k ≤ |S| ≤ MAX_WITNESSES`, `0 ≤ f < k` and `2k − |S| > f`. Any two quorums then share more than `f` keys. Count as faulty any key compromised or subject to loss or rollback of durable state over the relevant history (§2.2). For freshness also count witnesses whose clocks may have exceeded the assumed error bound when signing. For example, `3`-of-`4` and `2`-of-`2` tolerate one faulty witness against split views. `2`-of-`3` tolerates none.

**Signer bitmap.** Sort the pinned keys by strictly increasing `pkh_mldsa(witness_vk)` bytes. The bitmap occupies `B = ceil(|S| / 8)` bytes. Assign one bit per key in that order, most significant bit first in each byte (§5.3). Unused low bits of the last byte MUST be zero. The bitmap is followed by `s = popcount(bitmap)` responses, one `CosignResponse` for each set bit in that order. Their timestamps may differ. For four keys A, B, C and D in sorted order, signatures from A, B and C give `0xe0` followed by their responses in that order, for a total checkpoint length of 18,822 bytes.

A **quorum certificate** is a `WitnessedCheckpoint` passing steps 1–5 below under this policy. It binds at least `k` distinct trusted cosignatures to one exact body, regardless of their age. Different quorums may certify the same body. A certificate establishes neither freshness nor extension of a particular local checkpoint. Check those properties separately where required.

The log MUST obtain a quorum certificate before publishing any checkpoint, including genesis. Directory servers and clients MUST independently verify the certificate, even when running on the same machine. Every witness initializes at genesis (§6.2). It can then validate proposals directly (§6.2) or catch up to the already certified base supplied with a request (§§6.2–6.3).

**Witness outages.** Participants MUST NOT lower the threshold, drop witnesses or substitute another policy in response to an outage. While a new body lacks a quorum, the log continues serving the published checkpoint (§6.3). Until genesis reaches quorum, there is no checkpoint to serve (§7.2). Admission may continue (§6.3). An outage starts no new freshness interval. A valid checkpoint with too few qualifying cosignatures can still convey updates, including revocations. Clients record `NotFresh` when committing the affected bucket or owner audit (§8.2). Previously verified state remains available under local offline policy (§8.3).

**Checkpoint verification.** Verify `WitnessedCheckpoint` using the pinned `log_vk` and witness policy. For step 6, let `new` be the proposed checkpoint body and `old` the retained body with frontier `F`. On first use start with the unique genesis body and empty frontier.

1. Read the body, log signature and `B` bitmap bytes. Reject nonzero padding. Require `s ≥ k` and exactly `s` responses. The checkpoint occupies `4,916 + B + 4,635·s` bytes. Reject trailing bytes in a standalone checkpoint. In a catch-up proof, the subtree roots follow immediately (§7.4).
2. Require `checkpoint_body[0..64] = pkh_mldsa(log_vk)`.
3. Require the bounds and genesis rules above.
4. Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))`.
5. For every set bit, use the corresponding pinned `witness_vk` and require `ML-DSA-87.Verify(witness_vk, u64(timestamp) ‖ checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))` for its response. Reject any invalid signature, even after reaching quorum. Ignore age for this check.
6. Compare the new body with `old` and verify the frontier.
   - Reject `new.tree_size < old.tree_size`. At equal size require byte-identical bodies and retain `F` without fetching tiles. Cosignatures may change. Different log-signed bodies at the same size are evidence of equivocation.
   - For a larger tree require `new.prefix_bits ≥ old.prefix_bits`. Thin clients and witnesses catching up MUST run `ExtendFrontier` (§5), including for the first nonempty checkpoint. Clients use hash tiles from their directory server. Witnesses use the subtree roots in the request. Directory servers extend `F` by replaying all intervening events (§6.4). In each case require the resulting root to equal `new.log_root`.

**Freshness of a valid checkpoint.** At local time `now`, a verified trusted cosignature qualifies exactly when `timestamp ≤ now` and `now − timestamp ≤ WITNESS_MAX_AGE`. Future and expired signatures contribute only to the validity check above. Freshness requires at least `k` qualifying signatures on this one body. Let `observed_at` be the `k`th largest qualifying timestamp, counting distinct witnesses even if their times coincide. Equivalently, take the oldest time among the `k` newest qualifying signatures.

Clients MUST evaluate freshness at each bucket or owner audit commit (§8.2). Pinning a checkpoint requires only the verification steps above. Historical verification, including witness catch-up, publication recovery (§6.3) and restoration of a pinned checkpoint (§8.1), MUST NOT depend on the current time. Restoring a checkpoint alone establishes no new observation.

### 6.2 Validating witness procedure

Pin `log_vk` and the common witness policy for each log. Keep one durable record per log. The only witness endpoint is `POST /cosign` (§7.4).

| Field | Meaning |
|---|---|
| `checkpoint_body` | Latest accepted body. |
| `log_sig` | Verified log signature for this body. Absent at locally initialized genesis until the first successful signing or advance. |
| `F` | Transparency log frontier for this body, at most 4,096 bytes. |
| `last_signed_at` | Timestamp of the most recent durable cosignature for this log, absent until the first signing. |
| `witness_sig` | Cached witness signature for this body at `last_signed_at`, absent until the witness signs this body. |

Witnesses need no persistent identity database, bucket cache or history.

**Initialization and recovery.** Only a previously unused `(log_vk, witness_vk)` pair may initialize. Before processing requests, the witness MUST atomically persist the unique genesis body (§6.1) and empty frontier with `log_sig`, `last_signed_at` and `witness_sig` all absent. The witness constructs this state locally, even when the log has already published later checkpoints.

After a crash, recover the entire durable record, including `last_signed_at` even when `witness_sig` is absent. If lost state or rollback cannot be ruled out, the witness MUST NOT resume signing for this log under that key. Catch-up cannot establish how far that particular key previously advanced (§10.2).

**Request processing.** Verify the header first and apply the streaming limits in §7.4 throughout, including when skipping data. A request proposes a `target` body of size `end`. For an advance, `base` is the size of the log’s published checkpoint. Genesis and renewals, including those used to recover a missing reply, use `base = end`. The request can cover two consecutive ranges.

- The optional catch-up proof covers `[old, base)`, from the witness size assumed by the log to the certified base. The proof can accompany the first request or a retry.
- `[base, end)` contains the `n = end − base` events for direct validation. This range is empty whenever `base = end`.

**Durable writes.** Serialize commits and signing per log. Stage verification on private copies and never hold the signing lock while waiting for request bytes. Each commit MUST atomically compare the entire expected record or an equivalent generation counter, including changes due to renewal. On a race discard the stale work and reassess the request against durable state. Recover uncertain writes before proceeding.

Both catch-up and direct validation atomically install the verified `checkpoint_body`, `log_sig` and frontier `F`, clear `witness_sig` and preserve `last_signed_at`. Each installation is durable before the next step. Only the final signing step can issue a cosignature.

**Select the starting state.** Let `d` be the durable size for the verified log. Compare the target first.

1. If `end < d`, return `422`. If `end = d` but the bodies differ, return `422` and alert on conflicting signed bodies.
2. For the exact durable target, retain the body and frontier. Skip any bounded catch-up proof. For a duplicate advance discard the bounded validation data without replay. For a renewal or genesis require no validation data. Proceed to signing.
3. For `end > d`, use the first matching row below.

| Condition | Action |
|---|---|
| `d = base` | Skip any redundant proof and directly validate the advance. |
| `d < base`, proof present and `old = d` | Install the certified base. Then directly validate the advance or, for a renewal, require no validation data and proceed to signing. |
| Otherwise | Return `409` with exactly `u64(d)`. Leave the record unchanged. |

Return `409` as soon as the mismatch is known. If `base < d < end`, or if `d < base` and the flag is zero, the header suffices. If `d < base` and the flag is one, read `old` and return `409` for a stale starting size. In each case the witness need not read the rest of the request.

**Install the certified base.** This step uses no clock and issues no signature.

1. Verify the embedded `WitnessedCheckpoint` under §6.1 steps 1–5. Require a certificate at exactly `base`. For renewal require its body to equal `target` byte for byte. Expired and future signatures count. The certificate MUST already have a quorum without any signature the witness is about to issue.
2. If the certificate contains this witness’s own valid signature, recheck the durable state under the lock immediately. If the certified size is still ahead, stop signing for this log under that key, even if the roots never arrive. Otherwise reassess from the current state. A concurrent signing can explain the signature only if the corresponding advance is already durable.
3. Require nondecreasing `prefix_bits` and run `ExtendFrontier` (§5) from the saved body and frontier using the supplied roots. Require the certified log root. On failure leave the record unchanged. On success commit the certified body, its log signature and the extended frontier together.

**Direct validation.** For `n > 0`, start at the durable base. The log encodes the validation data in this order.

```
n × ev                                 ; raw events in consecutive log order
q × (base_V ‖ base_audit_entry)        ; one pair per distinct identity
directory_multiproof
audit_multiproof
```

1. Read exactly `n` events without length prefixes. A `Revoke` (tag `2`) occupies 7,220 bytes. For a `Publish` (tag `1`), read `has_ek` at byte offset 2,665 (§4.1). Values `0` and `1` select 7,293 and 8,861 bytes respectively. Reject any other tag or flag. Append each `TLogLeaf(ev_i)` at height zero to a copy of the frontier with `FrontierAppend`. Require the target log root before checking any event signature or encapsulation key.
2. Verify every event under §4.1. Derive the `q` distinct identities from those events alone. Read one pair of prior entries per identity in increasing byte order (§§5.1–5.2). Check the entry bounds at `base`. Authenticate both sets with the two depth-512 multiproofs against the base body (§5.3). Reject unconsumed bytes.
3. Take `A`, `Z` and `b` from the base. Replay the events at their actual indices under §4.2, including changes made by earlier events in this batch. Update the populations, prefix depth, revisions and audit heads. For an absent audit entry use `start(id)` on its first step.
4. Recompute `D_root` and `audit_root` with the original untargeted summaries. Require every target field to match, including both parts of `D_root`, `active_count`, `revoked_count` and `prefix_bits`. Commit the target body, its log signature and the new frontier before signing.

A failed batch leaves the certified base in place, even when this request just installed it. Two different log-signed bodies at the same size provide evidence of equivocation. The target signature does not cover the base size, catch-up flag, proof or validation data. Invalid proof bytes alone cannot establish equivocation.

**Signing.** Under the per-log lock, recheck that the exact target is still durable and sample the witness’s own clock. Return `503` without signing if the clock is unavailable or unreliable, or if `last_signed_at` is present and the sample precedes it.

1. If `witness_sig` is present and fewer than `WITNESS_RENEWAL` seconds have elapsed since `last_signed_at`, return `u64(last_signed_at) ‖ witness_sig` unchanged. Retries cannot extend its lifetime.
2. Otherwise sign the durable body using the sampled time (§§6.1, 9). Atomically persist `last_signed_at` and `witness_sig`. On first signing at genesis also persist the verified `log_sig`. Return `CosignResponse` only after commit. A clock or storage failure returns `503` and releases no signature. A failed signing cannot undo an installed body.

### 6.3 Checkpoint production and catch-up

The log server keeps at most one pending checkpoint. Start with the unique genesis body, empty frontier and both empty indexes. Durably reserve genesis, sign it and persist the signature before requesting cosignatures. Obtain a quorum and publish genesis before advancing (§6.1). The log can continue admitting events while a checkpoint is pending.

**Batch budget.** Before reserving an advance, allow for the largest catch-up proof under the fixed policy (§6.1). Let `B = ceil(|S| / 8)`. Count every pinned key even if only `k` have replied. Late responses can enlarge the published certificate while the next body is pending. Allow all 126 subtree roots (§5) regardless of current witness progress.

```
P_max = 8 + 289 + 4,627 + B + 4,635·|S| + 64·126
Require 4,925 + P_max + |validation_data| ≤ MAX_BATCH_BYTES
```

**Pending publication.** The durable pending record contains only the reserved `checkpoint_body`, its `log_sig` once signed and the collected responses by witness. The log MAY keep validation data, the staged frontier, both staged indexes and unpublished tiles in memory.

1. When the log is ready to advance and no checkpoint is pending, select a nonempty consecutive prefix of outstanding events. Use the published indexes to obtain the prior entries and both multiproofs. Apply §§4–5 to staged copies of the frontier and indexes to derive the target body. Check the raw events against the exact selected bytes and independently run the direct validation checks in §6.2.
2. Check the batch budget above using the actual bytes for the events, prior entries and both multiproofs. Shorten the prefix and recompute if needed. Never skip an event. Admission remains independent of prior identity state (§4.2).
3. Durably reserve the exact body before signing it. Persist `log_sig` before distribution. Send the proposal to all configured witnesses with `base` equal to the published size. Select the catch-up proof separately for each witness as described below. Keep serving the published checkpoint. Finish the reserved body before selecting another batch. Never sign a competing body at that size.

**Idle renewal.** While the published body remains unchanged and no advance is pending, request fresh cosignatures every `WITNESS_RENEWAL` seconds, including while accumulating a batch. Ask all configured witnesses, even those already represented. Use the existing log signature, `base = end` and no validation data. The first request for genesis has the same form at size zero. An incomplete renewal MUST NOT delay an advance.

**Witness progress.** The log SHOULD remember one size per `(log_vk, witness_vk)` across publication rounds. Use the greatest size reported in a well-formed `409` or confirmed by a verified `CosignResponse` for that witness. A late reply can inform the next round even when its request has been superseded. The hint may be discarded on restart. Use it only to select a proof. It cannot establish a quorum, replace validation or change a reserved batch.

**Proof selection and retry.** For an advance or idle renewal, use the remembered size as `old` on the first attempt. On `409`, use the returned size for that retry even if it differs from the remembered size.

- If `old` is known and `old < base`, set `has_catchup = 1`. Include `u64(old)`, the current published quorum certificate at `base` and the locally computed roots for `[old, base)` (§5). For an idle renewal the certificate covers the target itself.
- Otherwise set `has_catchup = 0` and omit the proof. Genesis always uses this form.

Keep the base, target, log signature and live validation bytes identical when resending an advance. Only the catch-up flag and proof may vary. Retry an advance or genesis only while that body is pending. Retry an idle renewal only while the same body is published and no advance is pending. Back off on repeated conflicts. Never abandon a reserved body, invent intermediate checkpoints or ask a witness to roll back.

**Recovering a missing reply.** If the outcome of an advance request is uncertain and the body is still pending, the log SHOULD try a renewal before retransmitting the batch. Send only the 4,925-byte header with the same target and saved log signature, `base = end` and `has_catchup = 0`, regardless of any progress hint.

- A witness already at that exact body returns the cached response or signs under §6.2. Process the `200` normally.
- A witness behind the target returns `409` without advancing. Resume the original advance with its published base and unchanged validation data. Include a proof only if the reported size is below that published base. Never construct a proof to the pending target.

Stop recovery when the body is no longer pending. A late successful response still follows the collection rules below.

**Cosignature collection.** The log server MUST apply the same procedure to every successful `POST /cosign` response, including replies to genesis, advances, renewals and retries.

1. Verify the `CosignResponse` against the exact `checkpoint_body` sent and the configured key of the requested witness using the signature check in §6.1 step 5. Discard malformed or invalid responses. A verified reply confirms the target size for the progress hint.
2. In one atomic operation, match that body byte for byte against the latest durable pending and published bodies and update the matching record. Discard the response if neither matches. Add a missing response or replace the witness’s existing response only for a strictly greater timestamp. For a published checkpoint, update the bitmap and the responses in set-bit order in the same operation, preserving the body and log signature.

A reply to an advance can therefore update the published checkpoint after it reaches quorum, even while the next advance is pending.

As soon as the pending body has `k` distinct valid cosignatures under the common policy, regardless of age, atomically publish the checkpoint with its latest cosignatures and corresponding tiles, commit the validated frontier and both staged indexes and clear the pending record. Publication MUST NOT wait for more replies, renewal or a directory server. Keep the quorum certificate durable until the next publication commits, even if all cosignatures age out. The log MAY start the next batch immediately.

**Publication recovery.** After a restart or uncertain write, recover the published checkpoint and its quorum certificate, if any. With no pending record, resume renewal of the published checkpoint or start genesis if none exists. With a pending record, resume publication of the reserved body.

1. For an advance, use the published size as `base` and the reserved size as `end`. Read exactly the durable events in `[base, end)`. Rebuild the same validation data, frontier, both indexes and corresponding tiles from the published state and those events. Repeat the direct validation and byte budget checks for that fixed range. For pending genesis reconstruct the unique empty state with `base = 0` and no validation data.
2. Require a byte-for-byte match between the reconstructed and reserved bodies. Verify any saved log signature and every saved response against that body (§6.1). On any reconstruction or verification failure, retain the pending record and stop publication until repaired.
3. If only the body was reserved, sign it and persist `log_sig`. Otherwise reuse the saved signature. If the saved responses form a quorum, publish immediately regardless of age. Otherwise resume collection. For witnesses that may already have installed the advance, recover missing replies as above.

**Example.** The log has published size 10,230 with signatures from A, B and C under a `3`-of-`4` policy. It has no hint for D and proposes size 10,260. D’s durable size is 10,000. D returns `409` with `u64(10000)`. The log retries with the same 30 events and adds `8 + 18,822 + 8 × 64 = 19,342` bytes for the starting size, certificate and eight roots (§5). D commits 10,230 without signing, validates and commits 10,260, then signs. If validation fails, D remains at 10,230. If the final reply is lost while the advance is pending, the log sends just the header with `base = end = 10,260`. D can return its cached response within the renewal interval. If D had committed only 10,230, its `409` would let the log resend the 30 events without the proof.

### 6.4 Directory replication

**Standalone deployment.** Given the log URL and locally provisioned trust anchors and policy, a directory server MUST be able to start with empty storage, replay from genesis and stay current using only the log server’s `GET /checkpoint` and `GET /tile/entries/{index}/{width}` endpoints (§7.2). It needs no access to another directory server, a witness server, unpublished log state or any log or witness signing key.

**Durable state.** Keep the latest fully replayed `WitnessedCheckpoint`, its tlog frontier `F` and event tile byte offset `B`, the authenticated directory and audit indexes, and enough local data to serve §§7.2 and 7.5. `B` is the total framed length of the events already replayed in the current partial tile, including every four-byte length prefix. It is zero at genesis and at every full tile boundary.

The implementation chooses the storage layout. It must retain or derive hash tiles and complete signed owner histories locally. To construct a bucket record, the server can use the directory entry and the signed event with the same global index `i` in that owner’s history (§§5.1–5.2).

**Synchronization.** A directory server may skip intermediate checkpoints. Stage all changes until verification succeeds.

1. Start from the last committed state. On first use, start from the genesis body with an empty frontier, empty indexes and `B = 0`. Take `old_size`, `A`, `Z` and `b` from the starting body (§§4.2, 6.1).
2. Fetch `cp` with an unconditional `GET /checkpoint` from `log_url` and require `200` (§7.2). Verify `cp` against the starting body under §6.1, deferring only the frontier extension check to replay.
3. Replay exactly the events in `[old_size, cp.tree_size)` in log order. For an empty interval, fetch no tiles and leave the frontier, offset, indexes and serving data unchanged.
   - For each event tile `I` intersecting the interval, use the target width `w = min(256, cp.tree_size − 256·I)`. Read the suffix of `/tile/entries/{I}/{w}` starting at byte offset `B` (§§7.1–7.2).
   - Require exactly `w − m` complete frames (§5) with `|ev_i| ≤ MAX_TILE_ENTRY_SIZE` and no trailing bytes. Here `m = old_size mod 256` for the first tile and zero thereafter.
   - For each new event at index `i`, extend the staged frontier with `FrontierAppend(F, i, 0, TLogLeaf(ev_i))` over the raw event without its length prefix. Require §4.1 and apply §4.2. Update both indexes and serving data, including every ineffective `Publish` in its owner’s history (§5.2).
   - After each full tile set `B = 0`. For a partial tile add the byte length of the new suffix to `B`, including framing.
4. Require `FrontierRoot(F) = cp.log_root`. Compare the resulting directory summary (revision and digest), audit root, `A`, `Z` and `b` with `cp.D_root`, `cp.audit_root`, `cp.active_count`, `cp.revoked_count` and `cp.prefix_bits`, respectively. Reject any mismatch.
5. Atomically commit the exact upstream `WitnessedCheckpoint` and the resulting state, even when the replay interval is empty. On any failure or deferral discard the staged changes and retain the last committed state.

**Serving reads.** Every directory server MUST serve `GET /checkpoint`, full and partial hash tiles (§7.2) and all directory reads (§7.5). Derive the hash tiles from the replicated event hashes. Return `404` for `GET /checkpoint` until the first verified commit, even at genesis. Serve the latest committed checkpoint unchanged, including the original log signature and witness cosignatures. Never add a signature or substitute a local observation time. Expose a checkpoint only with its committed hash tiles and both indexes. Continue serving the previous state while synchronization is in progress. If synchronization stalls, the server may keep serving the last committed state. An unavailable version is a failed read (§7.5), never proof of absence.

Clients verify the common witness policy locally and check freshness at each bucket or owner audit commit (§8.2). Once too few signatures qualify, the checkpoint can still convey revocations but cannot advance `last_verified_sync_time`.

**Independent synchronization.** Each directory server MUST synchronize on a schedule independent of downstream activity, including when no clients are connected. Only directory server state, synchronization policy and upstream conditions may determine upstream requests, ranges, polling times and retries. Answer every client read from local data. A downstream request, local cache miss or client error MUST NOT trigger an upstream fetch, revalidation or change of schedule. If local data is unavailable, fail the read.

## 7. Network protocol

### 7.1 Transport and encoding conventions

The requirements below apply to production. For local development and testing only, explicit `http://` endpoints may substitute plaintext HTTP over a trusted network. The signature and freshness checks still apply. Bearer tokens are visible on the wire. Clients MUST NOT downgrade an HTTPS URL to HTTP.

- All endpoints use **HTTPS**. Servers MUST present valid certificates for `<host>` and SHOULD require TLS 1.3 [RFC8446].
- Each configured `log_url`, `directory_url` and `witness_url` MUST use `https://` with no trailing `/`, query or fragment. Append paths directly. Each directory base serves one configured log. Clients and replicating directory servers authenticate their configured read origins. The log server authenticates witness origins. Clients MUST NOT call witness signing endpoints. TLS, HTTP dates, validators and cache policy cannot establish checkpoint freshness.
- Binary bodies use `Content-Type: application/octet-stream`. Use the identity representation (no `Content-Encoding`) for checkpoints, tiles and all directory and validation data. Reject trailing bytes, wrong widths and malformed or truncated responses. For event tiles and owner histories, apply frame checks only to the suffix defined below.
- Encode path integers as unsigned decimal `u64` without signs, whitespace or redundant leading zeros. Tile widths are in `1..=256`. Encode digests and identities as 128 lowercase hex digits and prefixes as literal binary digits, using `-` for zero bits. Return `400` for invalid syntax or out-of-range parameters. Return `404` for a hash tile level above `MAX_TILE_LEVEL` without performing an overflowing shift.
- Servers MUST reject unexpected trailing bytes in request bodies with HTTP `400`. On a duplicate advance, the remaining bytes after the header and any catch-up proof are discarded as bounded validation data (§§6.2, 7.4).
- For HTTP `4xx` and `5xx` responses, clients MUST base protocol decisions solely on status codes and standard `Retry-After` headers, with one exception. A `409` from `POST /cosign` carries exactly eight binary bytes giving the witness’s durable size (§7.4). Reject a malformed hint. Other error bodies MAY be empty or contain plain-text diagnostics.
- Operator-configured submission abuse controls (such as rate limiting, authentication, Privacy Pass tokens, or HTTP-layer challenges; §10.1) SHOULD use standard HTTP status codes (`401`, `403`, `429`).

**HTTP reads and caching.** Use [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html) and [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html) for HTTP semantics, including optional validators and shared cache revalidation. Servers SHOULD support `HEAD` on read endpoints.

- Thin clients and directory servers MUST ignore HTTP validators, send no conditional requests and reject `304`. Sending a cached validator can identify a returning client ([RFC 9110 §17.14](https://www.rfc-editor.org/rfc/rfc9110.html#section-17.14)). Verified immutable data may be reused locally under the usual protocol checks.
- Servers MUST send `Cache-Control: no-store` on errors, submission responses and witness responses. Owner and audit URLs reveal full identities. Directory servers SHOULD send `Cache-Control: private, no-store` on those responses.
- Use a short `max-age` with `must-revalidate` for checkpoints (e.g. five seconds) and a long `max-age` with `immutable` for tiles, bucket proofs and bucket responses (e.g. one year). Logs SHOULD mark successful reads `public, no-transform`. Directory servers SHOULD mark tiles, bucket proofs and bucket responses `public, no-transform` where shared caching is permitted. Keep directory caching and revalidation within the lookup privacy boundary (§2.3, Target 6).

**Incremental reads.** Event tiles (§6.4) and owner histories (§8.2.2) use a verified byte offset `B` that includes all framing. Logs MAY honor byte ranges on event tiles. Directory servers MUST support a single open-ended byte range on owner histories ([RFC 9110 §14](https://www.rfc-editor.org/rfc/rfc9110.html#section-14)).

1. Use the URL for the target tile width or audit root. For `B = 0`, fetch the full representation. For `B > 0`, send `Range: bytes=B-` and `Accept-Encoding: identity` without `If-Range`.
2. On `206`, require a single `Content-Range` of the form `bytes B-(L−1)/L` with known total length `L > B` and exactly `L − B` body bytes. Use the entire body as the new suffix. On `200`, discard exactly `B` bytes without parsing or hashing them and use the remainder. Reject a body too short to skip `B` bytes.
3. Abort on `416`, an unsolicited `206`, an inconsistent range, a truncated response or a mismatched `Content-Length`. Count all transferred bytes against applicable budgets (§10.3). Stream and verify the suffix under §6.4 or §8.2.2 before committing.

### 7.2 Checkpoint and tile endpoints (`GET`)

Directory servers read checkpoints and event tiles from the log. Thin clients read checkpoints and hash tiles from their directory server (§8.1). Witnesses never call these endpoints. The log computes catch-up roots locally without a separate public endpoint (§6.3).

| Method & Path | Served by | Response (`200 OK`) |
|---|---|---|
| `GET /checkpoint` | Log and directory | `WitnessedCheckpoint` (§6.1) |
| `GET /tile/{level}/{index}/{width}` | Log and directory | `width` hashes (`64·width` bytes, §5) |
| `GET /tile/entries/{index}/{width}` | Log | `width` events with `u32` length prefixes (§5) |

**Checkpoints.** Fetch `/checkpoint` unconditionally and require `200`. The log server serves its latest atomically published checkpoint (§6.3). Each directory server serves its latest fully replayed checkpoint (§6.4). Return `404` until the first such checkpoint is available. Retry failed requests with backoff. Clients check freshness independently at each bucket or owner audit commit (§8.2).

**Tiles.** Let `size` be the tree size of the checkpoint the server currently serves. For event tiles let `n = size`. For hash tiles at level `L` let `n = ⌊size / 2^(8·L)⌋`. The requested tile is available exactly when `256·index + width ≤ n`, using exact arithmetic. Return `404` if unavailable. An unconditional read without a range returns `200` with the first `width` items, even after the tile grows. Width 256 selects the full tile. Each URL remains immutable.

For an event tile, apply any honored byte range to the selected representation (§7.1). Its full length, including skipped bytes, MUST NOT exceed `width · (4 + MAX_TILE_ENTRY_SIZE)`.

### 7.3 Log submission endpoint (`POST /submit/event`)

- Submit one raw `Publish` or `Revoke` event (§4.1). Verify §4.1 and return `400` on failure. Apply deployment abuse controls (§10.1). Do not reject a standalone-valid event for a timeline conflict.
- Under the append lock, deduplicate by `TLogLeaf(ev)` and check byte equality. For a new event, atomically reserve its index and append it durably. Reject exhaustion of `tree_size` without wrapping.
- The only success response is `200 OK` with an empty body. Return it only after durable append or confirmation that the identical event is already in the durable log. If the log queues work internally, wait for durable admission before replying with success. This acknowledgement does not prove inclusion in a checkpoint, effectiveness or continued activity (§8.2.2).

### 7.4 Witness endpoint (`POST /cosign`)

```
CosignRequest = header ‖ [catchup] ‖ validation_data
header        = u64(base) ‖ target ‖ log_sig ‖ u8(has_catchup)
catchup       = u64(old) ‖ WitnessedCheckpoint(base) ‖ roots
roots         = r × 64-byte subtree root
```

`target` is the 289-byte `checkpoint_body` (§6.1). Let `end = target.tree_size`. Require `base ≤ end` before computing `n = end − base`. The flag `has_catchup` is `0` for no proof or `1` for exactly one proof. Reject any other value. For a proof require `old < base`. The certificate covers exactly `base` and the roots cover `[old, base)` in §5 order. For `n > 0` the validation data contains the raw events, prior entries and multiproofs in §6.2. For `n = 0` it is empty. A renewal used to recover a missing advance reply always omits the proof (§6.3).

**Streaming limits.** Use checked arithmetic. Count every request byte once against `MAX_BATCH_BYTES`, including skipped or discarded bytes, with or without `Content-Length`. Reject a declared or observed excess. Bound concurrent requests and working memory separately.

1. Read the fixed 4,925-byte header. Look up the pinned log, check the flag, sizes and target bounds (§6.1) and verify the log signature on `target` before buffering the tail. Before allocating for events or reading any proof bytes, require `n ≤ floor((MAX_BATCH_BYTES − 4,925) / 7,220) = 9,294`. This check uses the shortest raw event. The actual events, prior entries and multiproofs must still fit.
2. Apply the target and base decisions in §6.2. If the request has no proof, continue at step 4. Otherwise require `old < base` and read through the certificate bitmap. Check its padding and derive `B` and `s` as in §6.1. Derive `r` from the transmitted `old` and `base` (§5), even if the witness has advanced. Before reading or skipping the replies and roots, apply both bounds below.
   ```
   P = 8 + 289 + 4,627 + B + 4,635·s + 64·r
   Require P ≤ P_max    ; pinned policy, §6.3
   Require n ≤ floor((MAX_BATCH_BYTES − 4,925 − P) / 7,220)
   ```
3. The `P` bytes include everything from `u64(old)` through the last root. For a redundant proof skip exactly the remaining `4,635·s + 64·r` bytes without verifying their contents. For a needed proof verify the certificate and check for the witness’s own signature before waiting for the roots (§6.2).
4. Enforce the actual byte limit through the end of the request. Reject truncation and unexpected trailing bytes. Only a duplicate advance may discard the remaining bounded validation data without parsing it.

**Responses.** The log handles successful replies and retries under §6.3.

| Status | Meaning |
|---|---|
| `200` | Exactly one `CosignResponse` (4,635 bytes) for the requested body. |
| `400` | Malformed request or invalid log signature on the target. |
| `404` | Unknown log. |
| `409` | Base mismatch (§6.2). Return exactly `u64(d)` for the durable size, including any committed catch-up. |
| `413` | Request exceeds the byte limit or cannot fit by the checks above. |
| `422` | Rollback, conflicting body or failed catch-up or direct validation. |
| `503` | Clock or storage failure. |

### 7.5 Directory read endpoints

Every directory server MUST support the following `GET` requests in addition to the checkpoint and hash tile reads in §7.2. Successful unconditional reads without a range return `200`. Require the exact lengths or framing below. A server MAY construct representations on demand from local data. The client MUST verify and durably pin the target checkpoint before making any of these requests (§8.2). In these paths `directory_digest` is `D_root.digest`, the final 64 bytes of the signed directory summary, encoded as in §7.1. Proof verification checks the full summary.

| Path | Body |
|---|---|
| `/proof/{directory_digest}/{prefix}` | Bucket summaries followed by one directory multiproof (§5.3). Use the group’s `g`-bit prefix, encoded as `-` when `g = 0`. |
| `/bucket/{prefix}/{bucket_root}/{count}` | A single stream of length-prefixed records (§5.1). The prefix length is `b` for the selected checkpoint. |
| `/owner/{directory_digest}/{audit_root}/{id}` | `owner_record ‖ directory_proof ‖ audit_entry ‖ audit_proof`. Both proofs target exactly `id` at depth 512 (§5.3). At most 77,062 bytes. |
| `/audit/{audit_root}/{id}` | Complete §5.2 history for `id` in strictly increasing global index order. Supports byte ranges (§7.1). |

**Bucket proofs.** For the requested directory version, require the exact group prefix length from §5.3. The client derives the ordered targets from the requested prefix and its pinned `b`. Verify the whole response against `D_root` before using any summary. Each summary’s digest supplies the corresponding `bucket_root` for bucket requests.

**Bucket responses.** For `count = all`, return the complete snapshot in §5.1 order. Otherwise `count` is a power of two from 1 through `2^63`. Return the first `min(count, number of records)` records of that snapshot. Stream the selected records in a single `200` response. The body is the concatenation of their `u32(payload_length) ‖ payload` encodings, byte for byte as in the full snapshot. An empty bucket has a zero-byte body.

Clients MUST check each length against §5.1 before reading the payload. Require strictly decreasing indices and distinct identities. For numeric `count`, reject more than `count` records. Within the transfer budget (§8.2.1), read to the end of the response even if the requested contact appears earlier. Reject incomplete records, trailing bytes and interrupted transfers. Verify the complete bucket and the selection of records under §8.2.1 before committing. The independent protections in §8.2 survive a failed transfer.

**Owner records.** For `Absent` and `Active`, `owner_record` is exactly `V` (§5.1). For `Revoked`, the server MUST return `u8(3) ‖ u64(i) ‖ u64(c) ‖ Revoke`, with the exact 7,220-byte certificate from the first effective revocation. The certificate replaces the hash field only in this response.

For tag `3`, verify the certificate under §4.1 and require `pkh_mldsa(vk) = id` for the requested fingerprint. Reject the lookup if the certificate is missing, truncated, invalid or for another identity. Immediately persist a verified revocation (§8.2) before checking either proof. Compute `h = TLogLeaf(Revoke)` from the certificate alone and reconstruct `V = u8(3) ‖ u64(i) ‖ u64(c) ‖ h`. A different valid certificate for the same fingerprint establishes local revocation but cannot replace the logged event in the proof.

For every tag, check the §5.1 bounds and verify both proofs against the pinned checkpoint.

**Owner history.** Concatenate `u32(8 + |ev|) ‖ u64(i) ‖ ev` for each event in §5.2, with no header or trailer. An empty history is zero bytes. The length covers the index and signed event. Require `7,228`, `7,301` or `8,869` before reading the payload, then check the event format (§4.1). A later checkpoint can only append complete records to this byte sequence.

**Local reuse.** Reuse a bucket proof only for the same directory digest, bucket depth and group prefix, checking it against the pinned `D_root`. Bucket responses can be reused across directory changes when their URLs remain the same.

**Retention.** Directory servers SHOULD retain superseded directory representations for at least ten minutes after a newer checkpoint replaces them. Keep content still referenced by a live state. Return `404` for any unavailable representation, including an expired version. A client with a complete cached base can update directly to the latest version regardless of age. Within budget, a thin client MAY wait for replay, retry at the same commitments on the selected directory server or restart checkpoint selection (§8.2) on any configured directory server. Never roll back the pin to accommodate a lagging server. Discard partial results when changing commitments. A cache TTL imposes no origin retention requirement. Directory servers must be able to rebuild the current indexes and complete owner histories from the log. Event and hash tiles are independent of this retention window.

## 8. Local state and Messages integration

This section specifies the abstract client state model and normative procedures connecting key distribution to [MESSAGES.md](MESSAGES.md). Concrete on-disk encodings, key wrapping, and database schemas are left to implementations.

### 8.1 Abstract local state

A client follows a single configured log. Offline decisions depend only on durable local state. Clients MAY cache complete verified buckets solely as bases for incremental downloads (§8.2.1). Discarding the entire bucket cache MUST leave offline results unchanged.

1. **Own key material:**
   - One or more local identities `(id_self, vk_self, sk_self)` (e.g., hardware-backed `ML-DSA-87`, where `id_self = pkh_mldsa(vk_self)`), each with the following local state.
     - An optional pre-generated `Revoke` certificate (`7,220` bytes), stored safely offline in case the signing device is lost or compromised. Generating, checking or backing up this private copy does not activate it.
     - An **append-only** durable set `authorized_own_publishes` of exact `TLogLeaf(ev)` hashes for every locally authorized `Publish`. Record each hash before releasing the signed bytes and keep it permanently, including after a failed submission or key deletion. Keep `unreviewed_own_publishes` alerts until review (§8.2.2). See §10.4 for backup guidance.
     - A local keyring of retained `ML-KEM-1024` pairs `(ek, dk)` for this identity. Storing `(d, z)` seeds per [FIPS203] §3.3 is recommended.
       - Make each new `dk` available for decryption before releasing its publication. Senders may use the key before the owner next synchronizes. Only the last completed owner audit determines the published binding.
       - Retain older keys according to local policy (§10.3). Neither submission order nor absence from a checkpoint establishes that a key can safely be discarded. Securely delete pruned keys.
       - On suspected compromise of a `dk`, immediately remove and securely delete it. Stop retrying the corresponding publication. Keep the authorization hash and audited public state. Released bytes can still take effect. If the affected `ek` is current or later becomes current, promptly rotate or retire it against the audited predecessor (§8.2.2).
     - The last **completed** owner audit (checkpoint, audit entry, reduced own state and verified byte length `B` of the complete §7.5 history), its freshness information (§8.2) and a durable boolean `AuditIncomplete` (§8.2.2). Count every record’s length prefix, index and signed event. Start with an empty audit at size zero, `B = 0`, no verified observation and `AuditIncomplete = false`. A recovered identity needs a complete audit from that point or a trusted backup.
2. **Configuration.** Pin `(log_url, log_vk)` and the common witness policy locally (§6.1). Never replace them based on a response or outage. All clients submit events to `log_url` (§7.3). No client needs a witness signing URL. Configure offline staleness policy independently of `WITNESS_MAX_AGE` and set local transfer budgets (§10.3).
   - **Directory servers.** Configure one or more `directory_url` values for the pinned log. The client MUST use only those directories for all network reads, including checkpoints, hash tiles, bucket proofs, bucket records, owner audits and publication confirmation. This applies to redirects, retries and recovery. Never fall back to log reads or to an unconfigured directory. If no configured directory can satisfy a read, report an incomplete refresh.
3. **Global log pin.** Keep the highest `WitnessedCheckpoint` (`cp`) verified under §6.1 together with its frontier `F` (§5). Protect both against rollback. On recovery check `len(F) = popcount(cp.tree_size)` and `FrontierRoot(F) = cp.log_root`. If only the frontier is missing or inconsistent, keep the checkpoint pinned and use `ExtendFrontier` from genesis to that checkpoint to restore `F` before the next sync. Pinning a checkpoint supplies no observation for any identity.
4. **Contacts.** Clients MUST keep one durable contact record per tracked fingerprint `id = pkh_mldsa(vk)`, pinned out of band by the user. Private nicknames map to `id`. All nicknames for the same fingerprint share its record. Adding a contact or changing its nicknames MUST NOT reset existing state or copy data from the bucket cache.
   - **Directory state.** Store the last committed directory entry (§5.1) and its checkpoint’s `tree_size`. Keep the public key material needed for offline use, including the actual `ek` when present. The directory entry supplies the index, leaf hash, sequence and lifetime count where applicable (§4.2). Before the first bucket commit, both the directory entry and tree size are unset. This differs from a committed `Absent` even at tree size zero.
   - **Freshness.** Store `freshness_status ∈ {Verified, NotFresh(reason)}` from the last commit and `last_verified_sync_time` from §8.2. Both start unset.
   - **Revocation evidence.** Keep the verified certificate independently of the committed directory entry. It can precede the first bucket commit or survive a failed refresh (§8.2).
5. **Local revocations.**
   - Revocation evidence applies to the fingerprint across all nicknames and any owner audit. Permanently retain verified revocations for tracked contacts and own identities, plus all explicit imports. An out-of-band certificate (§4.3) MUST pass §4.1 before import. Importing it for an untracked fingerprint does not start tracking that identity. Preserve it if the user later adds the contact. Verifying an incidental certificate during refresh does not import it. A stored revocation overrides all directory states for local use, including `Absent`. It leaves the authenticated directory entry intact. No log response can undo the revocation.
   - To activate a live or pre-generated `Revoke` for an own identity, verify §4.1 and the intended identity, then atomically persist the certificate and local `Revoked` status before submitting or distributing it. Serialize activation with publication and owner operations. Release nothing if the write fails. A timeout, rejection or restart cannot restore use of the identity. The certificate remains available for retries and out-of-band distribution.

### 8.2 Asynchronous freshening

**Verify and pin the checkpoint.** A client MUST select a configured directory server and use its latest fully replayed checkpoint as the target (§6.4). Make an unconditional `GET /checkpoint` there (§§7.2, 8.1) and require `200`. Verify the checkpoint under §6.1 against the durable pin. On first use extend the empty frontier from genesis. Obtain the required hash tiles from the same directory. If verification fails, leave the prior pin unchanged.

The client MUST immediately compare and update the pin atomically, persisting the verified checkpoint and its frontier together even on first use or when the checkpoint is stale. If the prior pin changed during verification, discard the staged result and repeat §6.1 against the current pin. On a failed or uncertain write, stop the refresh and recover the durable pair before retrying. A later failure or deferral never rolls back the pin.

After persisting the pin, sample the clock for the commit checks below. Only then begin bucket refreshes and owner audits, including reuse of cached data. Keep the target fixed and use the selected directory for all §7.5 requests. To switch directories, restart checkpoint selection against the current pin and the same witness policy. Preserve the remaining transfer budget and durable evidence. Discard partial results when commitments change (§7.5).

**Evidence that survives a failed refresh.** Apply the following rules as soon as the evidence verifies. Serialize these durable writes with contact, owner and checkpoint changes. They do not commit a partial bucket, confirm a publication or advance an observation time.

- As soon as a client verifies a standalone-valid `Revoke` (§4.1) for an own identity or tracked contact during synchronization, it MUST atomically persist the certificate and block use of that identity. This applies to bucket records, owner records and audit history. The signature establishes revocation independently of proof of its log position. Never wait for a proof, another record or the enclosing refresh to succeed. Preserve the exact logged index, count and hash when recording the authenticated directory state.
- Set `AuditIncomplete` as soon as either condition in §8.2.2 holds, before making further requests. Preserve the flag across retries, deferral, failure and restart.

**Commit rules.** For each bucket refresh or owner audit, recheck the following immediately before the atomic commit.

1. Require all proofs and verification for this unit to have succeeded against one body. Compare the current durable state with the state used for verification, including the log pin, revocation evidence, the last completed owner audit and its `AuditIncomplete` flag, authorization history and keyring. For a bucket, include the set of tracked fingerprints in that bucket and their records. Serialize or revalidate on a race. Commit only if the target body still matches the durable pin.
2. Evaluate freshness separately for each contact or owner audit. Record `NotFresh(ClockError)` if either clock sample is unavailable or unreliable, or if time regressed during this operation or since the last verified observation. Otherwise evaluate §6.1 freshness using the target’s cosignatures and the current time. Record `NotFresh(StaleCheckpoint)` if fewer than `k` signatures qualify. On success set `Verified`. Set `last_verified_sync_time` to the later of `observed_at` and the previous value, using `observed_at` for the first verified observation. Apply the same check when the bucket or checkpoint is unchanged.
3. Commit the contact records or owner audit together with any alerts and freshness information. Preserve the previous observation time for any `NotFresh` result and surface the reason locally.

On failure or deferral, discard the staged changes and immediately report the incomplete refresh to the local user. Keep the last committed freshness status and observation time for each affected identity. Neither committing nor discarding staged changes may undo the independent protections above, the global pin or another successful commit.

#### 8.2.1 Bucket refresh

Group requested fingerprints by their first `b` bits, using `b` from the target checkpoint. Select each distinct bucket once. The client MUST refresh **every tracked contact** in each selected bucket, including fingerprints absent from the directory. Check all own identities in the bucket for revocations and unaudited publications (§8.2.2).

At `b = 0`, use the signed `D_root` directly. Otherwise obtain and verify one `/proof` response per distinct group containing a selected bucket (§§5.3, 7.5). Use each selected bucket’s authenticated summary as its target below. A failed proof prevents all dependent bucket commits. Sharing a proof does not select the other buckets in the group or establish coverage for any contact.

Clients SHOULD default to `DEFAULT_BUCKET_BUDGET` bytes per bucket, including proofs, framed records, retries and restarts (§10.3). Enforce the configured limit while streaming and across checkpoint changes. If the original bucket splits during a refresh, all selected descendants share the original remaining budget until that attempt completes or is abandoned. A further split or retry cannot reset it.

For each selected bucket independently, follow these steps.

1. **Find a base.** A client MAY reuse a complete bucket for the target prefix or an ancestor. A complete base includes the summary and every signed record verified for this log at size `s`. For a cached ancestor, select the records matching the target prefix in order and recompute their summary at that prefix. This works across multiple splits. Without a complete base, fetch `count = all`. A contact record alone is insufficient for incremental refresh.
2. **Choose the request.** Given a base, let `Δ = target.revision − base.revision`. Require `0 ≤ Δ ≤ cp.tree_size − s`. For `Δ = 0`, require identical digests and skip the bucket download. Otherwise request the smallest power of two covering `Δ`, or `all` if it would exceed `2^63`. Choose the base independently of which identities are of interest.
3. **Verify and merge.** Enforce §7.5 as records arrive. Require the correct prefix, record form, index below `cp.tree_size` and lifetime count bounds (§5.1). Verify **every** supplied signed event, including incidental revocations, and derive its directory entry (§§4.1, 5.1). Apply §8.2 immediately to verified revocations for all currently tracked contacts and own identities, including those in reused records even when the download is skipped. In a counted response, any record with `i < s` must exactly match the base record. For each record with `i ≥ s`, update the corresponding directory entry once. Retain the other directory entries. A complete snapshot replaces the whole bucket. For a snapshot, merged update or unchanged base, reconstruct the complete target subtree and require both parts of its authenticated summary. Check for unaudited own publications (§8.2.2), even if a subsequent check fails. For numeric `count`, require the response to contain exactly the first `min(count, bucket population)` records of the reconstructed snapshot in §5.1 order.
4. **Check continuity.** For every tracked contact in the bucket, compare the new directory entry with the previously committed directory entry and tree size, if present. For incremental updates also compare with the base, which may predate a contact’s last refresh. An active or revoked directory entry cannot disappear. A revoked directory entry cannot change, including its index, count and certificate hash. A previously active sequence cannot decrease or change its leaf at equal sequence. Unchanged states retain the same index and count. Changed states require an index at or after the prior covered size and a strictly increased count consistent with the available number of intervening events. Specifically, if the retained state at size `s₀` contributed `c₀` events, a changed directory entry must satisfy `1 ≤ c − c₀ ≤ i + 1 − s₀`. For consecutive publications require the §4.2 predecessor hash and key change. For a first sequence-zero publication require the zero predecessor. Across gaps, the validating quorum establishes all skipped transitions. Reject conflicting indices or states.
5. **Commit the bucket.** Atomically update every tracked contact record in the bucket (§8.2). Record the directory entry, checkpoint size and per-contact freshness even when the directory entry is unchanged or proven absent. Preserve independent revocation evidence. A bucket commit never advances an owner audit or refreshes another bucket.

Each directory entry that changed since the base has at least one effective event with index `i ≥ s`. Records for unchanged directory entries have `i < s`. Thus the first `Δ` records cover every changed directory entry, even after repeated rotations of one identity. The final subtree comparison detects any omitted change. If 97 out of 100 buckets succeed, contacts in the other three keep their prior directory entries and freshness information. The immediate protections in §8.2 still apply. No periodic polling schedule is required.

#### 8.2.2 Owner auditing and publication confirmation

**Publication.** Construct each `Publish` from the last completed owner audit. For `Absent` use sequence zero and `0^64`. For `Active` use the next sequence and the exact preceding effective leaf hash, and change the optional key. Refuse overflow. Prohibit new publications and retries on revocation or `AuditIncomplete`. Always allow `Revoke`.

Before releasing signed bytes, atomically recheck the audited predecessor and eligibility, add `TLogLeaf(ev)` to `authorized_own_publishes` and store any new `(ek, dk)` in the keyring. Serialize this transaction with owner audits, revocations and keyring changes. If it fails, release nothing. A signing-only publication or retirement records just the authorization hash. The owner may authorize another publication before an earlier submission is acknowledged or confirmed.

**Retries.** The caller MAY retain the exact event bytes for an idempotent retry (§7.3). Before resubmission, require the exact hash in `authorized_own_publishes` for this identity and recheck the publication rules above. If the event carries an `ek`, require its matching `dk` in the keyring. A new signature can change the event hash. Never silently change the predecessor or generate a replacement on timeout.

**Owner lookup.** Fetch `GET /owner/{directory_digest}/{audit_root}/{id}` for `id_self` at the chosen checkpoint. Verify the owner record and both proofs under §7.5. A verified `Revoke` remains terminal even if either proof fails or history is unavailable.

**Detecting an incomplete audit.** Let `s` be the tree size of this identity’s last completed owner audit, initially zero. A thin client MUST durably set `AuditIncomplete = true` for that identity as soon as it authenticates either of the following at a pinned checkpoint.

- The audit entry differs from the one in the last completed audit.
- The directory entry shows an effective own `Publish` with `i ≥ s`. This includes entries authenticated during a bucket refresh, even if the publication was authorized or the current key matches the old one. An unverified bucket or a signature alone cannot establish inclusion.

A timeout before authenticating a change leaves the flag and the existing offline policy unchanged.

While `AuditIncomplete` is true, warn locally. The client MUST NOT encrypt, sign detached files, create a `Publish` or retry a publication under that identity. The client MUST still allow `Revoke`. Decryption and verification continue under §8.3, including the usual revocation checks. Neither manual dismissal nor an offline staleness override clears the flag.

**Verification.** After both proofs verify, check `AuditIncomplete`. If false, require the authenticated directory entry to match the last completed audit and skip the history download. The suffix is empty and `B` stays unchanged.

If true, fetch `GET /audit/{audit_root}/{id}` at the pinned checkpoint using the last completed audit’s byte offset `B` (§7.1). Require a nonempty suffix of complete records with strictly increasing indices in `[s, cp.tree_size)`. Verify each new event’s identity, standalone validity (§4.1) and membership under §5.2. Starting from the last completed audit, replay §4.2 for this identity and extend the audit chain. Require the resulting audit entry and directory entry to match their authenticated values at the pinned checkpoint. On failure or deferral leave `AuditIncomplete` set and the last completed audit unchanged, including `B`. Preserve verified revocations (§8.2).

**Audit result.** For every own `Publish` in the new suffix, compare its exact leaf hash against the durable authorization set, including ineffective and superseded events. Only a successful owner audit commit may clear `AuditIncomplete`. In one transaction, record the completed audit, add the verified suffix length to `B`, set `AuditIncomplete = false` and add each unknown `(id_self, i, leaf_hash)` to `unreviewed_own_publishes`. If any publication was unknown, alert prominently and keep encryption and detached signing suspended under that identity until explicit review and reconciliation. An authorized replay or a return to a familiar key never clears an alert. If the final authorized binding names an `ek` with no `dk` in the keyring, warn that the owner cannot decrypt new messages to that key. The owner can publish a replacement or retire the key using the audited state. Neither completing an audit nor reviewing an alert can undo revocation.

| Milestone | Evidence |
|---|---|
| Submitted | The log server acknowledged durable admission with an empty `200 OK` response (§7.3). |
| Included | The exact publication occurred in the authenticated history. |
| Effective | Replay applied it at its log index. |
| Current | The final active directory entry still names that exact publication and key. |

**Confirmation.** Given a publication hash, report it as current at a specific checkpoint only if the last completed owner audit there has an active directory entry with that exact leaf hash, including for retirement. Confirmation requires a `Verified` owner commit with no revocation, incomplete audit or outstanding owner alert. Key equality alone never confirms a publication.

Two publications made from the same audited predecessor can compete for the same sequence. At most one takes effect (§4.2). For example, if a submission times out and the owner authorizes another rotation, the first one can still become current. Audit both against their authorization hashes. If the owner still wants a change, construct a new publication from the resulting audited state.

Submission responses never change the audited binding or keyring. A timeout or an audit that omits an event gives no assurance that the event will stay absent. Keep the authorization history even when the caller discards the event bytes.

### 8.3 Integration with [MESSAGES.md](MESSAGES.md)

All [MESSAGES.md](MESSAGES.md) operations run **offline** using durable local state. Decryption and detached-signature verification MUST NOT automatically initiate network requests (§2.3 Target 6, §2.5).

For each identity involved, use the freshness status from its last committed bucket refresh or, for a local identity, its last completed owner audit. A failed or deferred refresh has no separate offline status (§8.2). Evaluate staleness at use time. If `last_verified_sync_time` exists, compare `now − last_verified_sync_time` with local policy. An unavailable, unreliable or regressed clock is stale. Always measure age from the signed observation time, even after a download, commit, cache hit or restart. Users may choose to operate offline indefinitely with an explicit warning that a key may have rotated or an identity may have been revoked.

**Offline contact status.** Resolve nicknames to fingerprints and derive status at use time from the corresponding record. A stored revocation gives `Revoked`, including an explicit import for an untracked identity. It blocks use even without prior coverage. Otherwise return `Unchecked` if the record or its `last_verified_sync_time` is missing. With a verified observation, `Active(_, Some(ek), _)` gives `Ready(id, ek)`. Authenticated absence and `Active(_, None, _)` both give `NoEncryptionKey`. They permit checking signatures with an embedded verification key but cannot supply an encryption key.

**Sender verification (`resolve_sender(id_S)`).** After cryptographic verification, look up the fingerprint directly using the same durable evidence (§8.1). A stored revocation gives `Revoked`. Without a verified observation for the signer, return `Unchecked`. This includes direct fingerprint lookups for signers encountered only incidentally. Otherwise return `Valid`, including for proven absence. The signature and pinned fingerprint establish the sender binding even without a published encryption key.

**Own-identity log consistency (`own_state_matches(id_self)`).** Return false on `AuditIncomplete`, revocation or any unreviewed own publication. For a completed audit, accept `Absent` or an `Active` directory entry whose exact publication hash is in `authorized_own_publishes`. Keyring membership alone establishes no authorization. A missing `dk` prevents decryption and self-addressing with that key. A local signing-only identity that has never synchronized may sign offline with an explicit unchecked-status warning. This exception gives no evidence of absence and cannot authorize encryption.

1. **Encrypting ([MESSAGES.md](MESSAGES.md) §6.1):**
   - Require coverage of `id_self` by a completed owner audit with at least one verified observation, no revocation and `own_state_matches(id_self)`, whether or not the sender is a recipient. For `AuditIncomplete`, require completion of §8.2.2. On other mismatches refuse and direct the local user to review, recover with a fresh key or revoke.
   - Warn if any involved identity has `NotFresh` status or a stale observation. Local policy may also require refusal.
   - For each recipient contact, require status **`Ready(id_R, ek_R)`**. Refuse to encrypt if any recipient is `Unchecked`, `NoEncryptionKey` or `Revoked`. For any recipient matching the sender, require that the completed owner audit gives `Active(_, Some(ek_self), _)` and that the keyring contains the matching `dk_self`. Use that audited `ek_self`.
   - Deduplicate resolved `(id_R, ek_R)` recipient targets across contacts (as required by [MESSAGES.md](MESSAGES.md) §6.1, which forbids duplicate recipient targets in a message).
   - Call [MESSAGES.md](MESSAGES.md) §6.1 `Encrypt(sk_self, recipient_targets, plaintext)`.

2. **Decrypting, authenticating, and range-reading encrypted messages ([MESSAGES.md](MESSAGES.md) §§6.2, 6.2.1, 6.2.2):**
   - Supply all receiver pairs `(id_self, dk)` from the local keyrings, including keys whose publication has yet to be observed, and the set of acceptable sender identities. For local interactive callers, include all known contact `id`s and own `id_self` identities so the user can be informed of revocation status after authentication. For remote or automated callers, omit `Revoked` identities. If there are no receiver pairs or no acceptable senders, return the same opaque rejection without calling the receiver.
   - Because `vk_S` in `manifest` is **unauthenticated until `σ_end` verifies at EOF** ([MESSAGES.md](MESSAGES.md) §§5.4, 6.2), implementations MUST defer `resolve_sender(id_S)` until full header and trailer authentication succeed:
     - For sequential decryption (§6.2) and authentication without plaintext output (§6.2.1): run through complete EOF `σ_end` verification (writing decrypted bytes only to private staging) and evaluate `resolve_sender(id_S)` **before** publishing staged plaintext, `L`, or manifest metadata (discarding staged output for `Revoked`).
     - For seekable authenticated range reads (§6.2.2): complete header check, EOF trailer `σ_end`, `body_root = BodyEmpty` (when `L = 0`), and `msg_len = P` verification ([MESSAGES.md](MESSAGES.md) §6.2.2), then evaluate `resolve_sender(id_S)` **before** validating range bounds or processing any chunks. Incidental read-ahead during recipient discovery ([MESSAGES.md](MESSAGES.md) §6.2.2) does not authorize chunk processing.
   - Evaluate `resolve_sender(id_S)`:
     - If `Revoked`: **REJECT** (discard any staged output; release no plaintext, range error, or metadata) and report to the local user that `id_S` is **revoked** (see §10.4 for optional local historical recovery UX and its forgery-confusion caveat).
     - If `Unchecked`: keep decryption strictly offline—either proceed while clearly reporting `Valid (status unchecked — no verified coverage for this identity)`, or withhold plaintext and prompt the local user to run asynchronous freshening (§8.2).
     - If `Valid`: publish/proceed with [MESSAGES.md](MESSAGES.md) §6.2 / §6.2.1 / §6.2.2 normally, prominently surfacing a warning (and optionally refusing per local policy) if `freshness_status = NotFresh(...)` or the last verified observation is stale. If the matched `ek_R` differs from the last audited binding for `id_self`, warn locally. It may be an older key or one the owner has yet to observe in the log.
   - **Remote rejection exposure:** Per [MESSAGES.md](MESSAGES.md) §2.5, distinct rejection causes MUST be shown only to the local human user or trusted local UI, and remote callers MUST receive at most a single opaque rejection; note that opaque errors do not prevent probe-based recipient-search timing attacks against automated/remote receivers (§2.5; [MESSAGES.md](MESSAGES.md) §2.5).

3. **Detached signing ([MESSAGES.md](MESSAGES.md) §7.2):**
   - Require `own_state_matches(id_self)`. Refuse while `AuditIncomplete` is set. Warn and enforce the user’s staleness policy if the owner has no verified observation, the last audit has `NotFresh` status or the last verified observation is stale.
   - Call [MESSAGES.md](MESSAGES.md) §7.2 `Sign(sk_self, file, encoding)`.

4. **Verifying detached signatures and range reads ([MESSAGES.md](MESSAGES.md) §§7.3, 7.3.1):**
   - Supply the set of all known contact `id`s and own `id_self` identities—or the caller-supplied `id` for direct `id`-only verification—including active and revoked keys so revocation can be reported. Extract `vk_S` from bytes `[1..2593]`, compute `id_S = pkh_mldsa(vk_S)`, and run [MESSAGES.md](MESSAGES.md) §7.3 (or §7.3.1 for authenticated range reads). If format or cryptographic verification fails, **REJECT** regardless of `id_S`'s status.
   - For indexed detached signatures (§7.3 / §7.3.1), evaluate `resolve_sender(id_S)` immediately after `σ` verifies and **before** releasing `L` or any streamed/ranged file bytes.
   - Keep verification strictly offline. Clients MUST NOT automatically initiate network requests conditioned on `id_S` (§2.3 Target 6). For `Revoked`, withhold file bytes, range data and length and report **Invalid (identity revoked)**. For `Unchecked`, report **Valid (status unchecked — no verified coverage for this identity)**. For `Valid`, report **Valid**, prominently surfacing any `NotFresh` warning or offline staleness notice and optionally refusing per local policy.

## 9. Randomness and constant-time execution

All unpredictable values—`ML-DSA-87` key generation seeds (`ξ`) and hedged signing randomness (`rnd`), and `ML-KEM-1024` key generation seeds `(d, z)`—MUST be drawn freshly from `RBG` ([MESSAGES.md](MESSAGES.md) §8). An `RBG` failure MUST fail the operation.

To resist remote timing attacks on online protocol servers (§§2.2, 2.3), log servers and witness servers MUST use constant-time implementations with respect to secret inputs for all secret-bearing cryptographic operations—including `ML-DSA-87` signing under `log_sk` and `witness_sk`. For `ML-DSA-87` [FIPS204], whose signing algorithm uses a variable-iteration rejection-sampling loop, each iteration MUST execute without secret-dependent branches or memory indexing—including avoiding secret-dependent early-abort timing differences across the rejection checks (evaluating all rejection checks per iteration before branching on acceptance)—and fresh `RBG` hedged randomness (`rnd ← RBG(32)`) MUST be used on every call so an adaptive adversary cannot induce repeatable deterministic signing traces. When a cached response exists for the exact durable target, witnesses MUST reuse it on successful requests until its age reaches `WITNESS_RENEWAL` (§6.2). This limits signing on public replays while permitting periodic renewal. See §10.5 for deployments that expose user signing online.

Log hashing, frontier extension and verification of directory and audit proofs operate solely on public inputs, are deterministic and use no randomness.

## 10. Operational guidance (non-normative)

The subsections below collect deployment, server-operations, and client-UX guidance that sits outside the normative wire formats and cryptographic invariants of §§3–9.

### 10.1 Log admission, abuse controls, and priority revocation lane

The log server validates every admitted event, even one that makes no directory change. Budget bandwidth and verification work for every event at directory servers and for each batch a witness validates directly. At least `k − f` honest witnesses directly validate each certified event (Appendix B.2). A lagging witness can skip replay of a certified prefix (§6.2). A single hot prefix can also exhaust client budgets. Distinguish the deployment's admission rate from the protocol's per-batch and per-response limits.

- Bound incoming bytes, concurrent signature checks, queued work and accepted events per interval. Rate-limit repeated submissions, including ineffective ones. Monitor time to inclusion and directory growth by prefix.
- Reserve independent capacity for `Revoke` so a publication flood cannot starve revocation. Allow submission without demonstrating prior publication or control of the original publishing account. Charge an identity-specific allowance only after verification, since anyone can copy a public `vk`. Direct revocations also consume the aggregate revocation budget.
- Use authentication, anonymous admission tokens or short-lived HTTP challenges as appropriate. Do not bind challenge lifetime solely to log size, which may stay constant. A policy that links submissions to accounts can expose identity ownership.

### 10.2 Checkpoint publication, clocks and witness operations

- **Witness availability.** For public deployments, prefer `3`-of-`4` independently operated witnesses. Any two quorums overlap in at least two keys, preserving an honest intersection with at most one faulty witness. Three responsive honest witnesses can continue publication with one unavailable. Monitor publication backlog separately from the number of recent cosignatures available to clients.
- **Publication.** Balance the signing and proof costs of small batches against publication latency, especially for revocations. Avoid waiting indefinitely for a full batch. Keep the shared checkpoint TTL short compared with the 60-second renewal cadence. Monitor the age of the quorum, including on idle logs. Allow room for clock differences, transfer time, retries and outages within the 300-second window. A bucket refresh or owner audit that outlasts the window can still commit verified data as `NotFresh`. A later refresh can check renewed cosignatures and reuse unchanged cached data.
- **Clocks.** Protect and monitor client and witness time sources independently. Check for drift and steps after suspend, restart or restore. A slow client may temporarily see future signatures, and a fast client may reject recent observations as expired. Multiple witnesses depending on one faulty time source can exceed the assumed fault budget.
- **Incident response.** A successful sync can miss a very recent revocation. Distribute the signed `Revoke` certificate for immediate local import when needed (§8.1).
- **Witness alerts.** Distinguish conflicting signed bodies from invalid proofs, replays and stale requests (§6.2). Monitor proof generation time, repeated `409` responses, catch-up delays and validation failures. Check that the log retains its published certificate and can compute the required subtree roots.
- **Witness backups.** To detect rollback on restore, compare the restored state with an independent durable record kept current across advances and renewals (§6.2). If the operator cannot identify which logs lost state, retire the witness key for all logs.
- **Witness policy.** Verify that every client and server has the same pins, threshold and fault bound, including witnesses joining an existing log. Replacing a key changes the policy even if the operator stays the same. This protocol does not specify policy transitions. Checking overlap between two sets alone cannot establish which policies validators relied on for earlier catch-ups.

**Witness capacity model.** At 10 million active identities with four encryption-key rotations per year, one advance per minute gives `q = 40,000,000 / 525,600 ≈ 76` distinct updates per batch on average. Assume 16.5 nonempty untargeted siblings per identity in each proof, shared paths already accounted for. Allow 128 bitmap bytes per identity across the two trees. A direct request then takes about `4,925 + q · (8,861 + 145 + 65 + 128 + 16.5 · (72 + 64))` bytes. That is about 876 KB per minute, 117 kbps inbound and 460 GB per year per witness, excluding retries and transport. One 4,635-byte response per minute costs about 200 MB per 30 days outbound.

**Batch sizing.** With a distinct identity per event, §5.3 bounds each event’s contribution by `8,861 + 210 + 128 + 512 · (72 + 64) = 78,831` bytes for the event, prior entries, bitmaps and siblings. The number of events guaranteed to fit is `floor((MAX_BATCH_BYTES − 4,925 − P_max) / 78,831)` (§6.3).

| Pinned keys | Maximum proof (bytes) | Available validation data (bytes) | Events guaranteed to fit | Spare bytes at that count |
|---:|---:|---:|---:|---:|
| 4 | 31,529 | 67,072,410 | 850 | 66,060 |
| 256 | 1,199,580 | 65,904,359 | 836 | 1,643 |

The `3`-of-`4` policy allows 850 events even if the fourth signature arrives after reservation. A conservative default of 835 works across all policies. Larger batches are valid whenever the actual validation data fits with the reserve. Publish smaller batches promptly, especially for revocations. Bursts can require several sequential quorum rounds. Monitor queue depth and time to publication.

**Witness catch-up.** A known starting size can save a round trip and a second transmission of the batch. Without a hint a lagging witness can respond after the header, though the log may already have sent the entire request. In the §6.3 example the proof adds 19,342 bytes to an advance. An idle renewal with the same proof takes 24,267 bytes. Recovering a lost reply takes just 4,925 request bytes if the witness already installed the target. Otherwise the extra round trip precedes the full advance.

**Client frontier extension.** A thin client fetches a `WitnessedCheckpoint` (23,457 bytes with four signatures under a four-key policy) and extends its frontier from hash tiles. At each level only the two boundary tiles of the interval can contribute hashes. A full group of 256 aligned nodes inside the interval is covered at a higher level. Level 7 has only one possible tile for a `u64` size. Thus an extension needs at most 15 distinct tiles of at most 16,384 bytes each, regardless of how many checkpoints were skipped. For example, extending from 10,000 to 10,230 needs only `/tile/0/39/246` (15,744 bytes).

**Witness memory and storage.** The 64 MiB request cap excludes parser, signature verification and tree working memory. Bound concurrency and avoid expanding all 512-level paths in memory. The pinned log key and durable record together occupy at most 16,239 bytes per log (`2,592 + 289 + 4,627 + 4,096 + 8 + 4,627`). Budget separately for the common witness keys (2,592 bytes each), configuration and storage overhead.

### 10.3 Key rotation cadence, stale `dk` retention, and local sync byte budgets

- **Coarse rotation and bounded stale `dk` retention:** Participants should publish roughly **one fresh `ML-KEM-1024` key per quarter (`4×/yr`)** (plus immediate rotation—or retirement via `has_ek = 0`—on suspected `dk` compromise) and retain only a small bounded number of stale `dk`s matching their expected offline delivery window (e.g., 1–2 prior quarters). Keeping rotation coarse and total keyring size `K` small bounds both directory replication bandwidth and the `MAX_RECIPIENTS · K` (`4,096 · K`) worst-case recipient-search work when rejecting non-matching encrypted messages ([MESSAGES.md](MESSAGES.md) §§2.5, 6.2). Clients should expose configurable retention/deletion policies for bounded forward secrecy and zeroize deleted keys (§8.1).
- **Transfer budgets.** Default to `DEFAULT_BUCKET_BUDGET` (32 MiB) per original bucket refresh, shared across any splits during that attempt (§8.2.1). Count response body bytes actually transferred, including bucket proofs, framed records, failed attempts, retries and restarts. Charge shared downloads once, and exclude locally replayed bytes. Stop before exceeding the configured limit even for a streaming body. Leave verified data intact, surface the incomplete refresh and let the user authorize a larger transfer. A local budget never changes wire validity or permits committing a partial bucket. On metered links, apply independent finite budgets for owner history and background work. Charge all transferred history bytes, including the previously audited prefix on a `200` fallback. Budget directory server replication separately, including repeated bytes when a log ignores a byte range.
- **Directory operation.** Monitor directory replay lag independently of checkpoint publication. Size the historical window to allow downloads and retries through checkpoint turnover. Retaining superseded representations for ten minutes gives two witness freshness windows. Share group proofs across lookups for the same directory version and unchanged bucket responses across checkpoints. Monitor unusually large buckets and sustained budget failures. The log operator should back up the event log, current published checkpoint with its cosignatures and any pending record (§6.3) together.

### 10.4 Hardware-key recovery and archival verification

- **Audit-record backup for hardware-key recovery:** Because `Publish` events carry no timestamps, device identifiers, or human-readable metadata (§§1, 4.1), a user recovering a hardware `ML-DSA-87` key after losing local software state cannot meaningfully inspect opaque 1,568-byte `ek` blobs from `tree_size = 0` to rule out an attacker's historical `ek_attacker → ek_old` sandwich rotation. Deployments supporting hardware-key recovery should treat backing up the append-only `authorized_own_publishes` hash set (64 bytes per authorization, including competing publications) alongside the offline pre-generated `Revoke` certificate as required for safe recovery without revoking the identity.
- **Historical message recovery and archival pinning:** Because revocation invalidates all prior messages and detached signatures without timestamps (§2.5), local interactive clients may offer an explicit opt-in override (never enabled by default and never exposed to remote, unauthenticated, or automated callers) to decrypt historical encrypted messages from a `Revoked` sender without authenticity or integrity guarantees while clearly warning that `id_S` is `Revoked`. Deployments should note the **post-revocation forgery confusion hazard**: once a compromised `sk_S` is revoked, an override cannot distinguish legitimate pre-revocation archives from brand-new forgeries created with the stolen `sk_S`. Applications requiring long-term archival authenticity across future revocations should pair this protocol with local pre-revocation receipt pinning (recording verified message/signature digests against a witness-verified `cp.tree_size` prior to revocation) or external timestamping.

### 10.5 Deployment timing and network privacy hygiene

- **Independent verification and lookup privacy.** To verify the entire log, run a directory server locally (§6.4) and configure the thin client to use it (§8.1). The server replays every event and retains the histories needed to serve owner audits. The client still verifies the witness quorum, frontier extension and directory answers and compares its own publications with its local authorization records. To keep all lookups local, configure only local directory servers. Keep caches, access logs and telemetry within the same trust boundary. Isolate replication from request processing so a burst of lookups cannot change upstream polling, ranges or retries. The log and its caches still see replication timing, volume and progress.
- **Transport privacy.** Assume public services and their intermediaries can correlate observations. Directory requests expose prefixes, timing, cache history and possibly relationships to the directory operator. Owner reads disclose the full identity to the directory server. Submissions disclose the key directly to the log server. An anonymizing transport such as Tor or an independent oblivious HTTP relay can reduce IP linkage. Integrity still depends on independently operated witnesses.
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
   - Exercise `Absent → Active(0, Some(ek_0), h_0) → Active(1, Some(ek_1), h_1) → Active(2, None, h_2) → Revoked`, `Absent → Active(0, None, h_0) → Active(1, Some(ek_1), h_1) → Revoked` and direct `Absent → Revoked`. In each lifecycle, `h_s` is the `TLogLeaf` hash of the effective `Publish` at sequence `s` (§5.1).
   - Ineffective events with no directory change, including skipped or repeated sequences, wrong predecessor, unchanged optional keys, events after revocation and duplicate revocations. Cover exact idempotent submissions, competing signatures, a missing predecessor arriving later and checked count arithmetic.
   - Reject an unknown tag, wrong event length or invalid signature at admission. Reject a malformed frame during directory replay and an invalid raw event during direct validation, even when the expected log root includes the supplied event bytes.
   - Pause a valid submission before durable append and require no success response. Lose the response after append, retry the identical bytes and require an empty `200 OK` with exactly one durable occurrence. Check that the acknowledgement alone cannot confirm inclusion.
3. **Tlog, frontiers and tiles (§5)**
   - Genesis checkpoint (`tree_size = 0`, `TLogEmpty`) and `old_size = 0 → new_size > 0` transitions.
   - Check `u32`-framed event tiles, `FrontierAppend`, `FrontierRoot` and the committed byte offset across `tree_size = 0, 1, 2, 3, 255, 256, 257, 513`. Use mixed frame lengths. Include every length prefix, reset the offset at 256 and count only the last tile at 257 and 513.
   - Compare `ExtendFrontier` using supplied roots and using hash tiles with appending every event at height zero and with independently constructed roots. Check all frontier entries and the final root. Cover 13 to 24, 255 to 257, 256 to 512, and 65,535 to 65,537. For both tile types, require explicit widths. At 255 available items, serve width 255 and return `404` for 256. After growth, serve 256 and the unchanged 255-item prefix. Reject widths 0 and 257 with `400`. Exercise a missing tile, wrong widths and a corrupted hash in a selected slice. A change to a hash outside all selected slices must have no effect on this extension.
   - Use synthetic subtree roots to test height 63, level 7 and `tree_size = 2^64 − 1`. For the extension from size 1 to `2^64 − 1`, check that exactly 15 distinct tiles suffice. Reject misaligned appends, size overflow and a retained frontier with the wrong length or root. An unchanged body must require no tile reads.
4. **Checkpoints, validating witnesses and local resolution (§§6–8)**
   - Verify `WitnessedCheckpoint` with fixed pins in several configuration orders. Check increasing fingerprint order, most significant bit first, `0xe0` for the first three of four (18,822 bytes), all four (23,457 bytes), a partial final byte, and all 256 signers (1,191,508 bytes). Verify an archived certificate using the original pins. Reject 257 configured keys, nonzero padding, reordered, missing or extra replies, `k − 1` signatures and a bad extra signature after `k` valid ones. Check the log fingerprint, genesis bounds, regression and equal-size equivocation.
   - Timestamped signing with fixed keys, times and hedged randomness. Check byte order, lengths, changes to the signed time or body, and rejection of untimestamped signatures and trailing bytes.
   - Witness `POST /cosign` at genesis, on advances and on renewal. Exercise `400`, `404`, `409` with exactly eight big-endian bytes, `413`, `422` and `503`. Check that the first genesis signature persists `log_sig`, `last_signed_at` and `witness_sig` together. Exercise exact cached replies at 0 and 59 seconds, renewal at 60, concurrent advance and renewal, and restart after renewal.
   - Advance from size 100 to 120, lose the response while the body is pending and send a 4,925-byte renewal with `base = end = 120`, the saved target and signature, no proof and no validation data. Require `200` with the same cosignature within the renewal interval. At 60 seconds require a renewal. In both cases leave the body and frontier unchanged. Repeat with the original full advance to check duplicate handling. In a separate run, install the certified body at 120 during renewal, crash before signing and send the same advance. Require a live signature for the installed body without replay. For a conflicting signed body at 120 or a target below 120, require `422` even when the base differs.
   - Sign one body, then advance within the renewal interval and crash before signing the new body. Recover the new body, log signature and frontier, the previous `last_signed_at` and no `witness_sig`. Reject clock rollback with `503`. When the clock reaches the prior signing time, send a renewal with only the header and require immediate signing of the installed body. Never renew the old body. Crash after persisting the signature but before replying and require the exact cached response on retry within the renewal interval.
   - Publish two consecutive batches within one renewal interval. Delay replies to an idle renewal and start an advance before they arrive. Require publication as soon as the advance reaches quorum. Check idle renewals with an unchanged body and updated cosignatures, late replies for superseded bodies and audit of expired signatures.
   - Restart during genesis and during an advance after reserving the body, after saving the log signature and after reaching quorum but before publication. Discard all derived pending data. Require the same body, reuse any saved log signature and publish a recovered quorum without contacting witnesses. After publication require the matching tiles, frontier and indexes and no pending record. Missing events or a reconstructed body mismatch must prevent signing, distribution and publication.
   - Publish and renew with all directory servers offline. Start an independent directory server with empty storage, the log URL and trusted public configuration. Permit upstream access only to `GET /checkpoint` and event tiles. Replay across multiple checkpoints, restart and catch up. Check full and partial hash tiles, frontier extensions and every §7.5 response against full replay, including signed revocations and owner histories. A lagging directory must cause neither a false absence nor a rollback.
   - Reach 400 active identities, revoke one and restart the directory server at `A = 399`, `Z = 1`, `b = 1`. For an active identity, replay two publications with the next sequence and correct predecessor. The first repeats its current key and the second changes it. Require only the second to change the directory entry, both publications to extend the owner history and `b` to remain 1. Compare both indexes and signed bucket records with full replay.
   - With `3`-of-`4`, publish with two qualifying times and one expired time. Deliver a fourth qualifying reply to that advance while the next advance is pending. Require the published checkpoint to become fresh immediately. Check the added cosignature and unchanged body and log signature. For both pending and published bodies, race replies from distinct witnesses and deliver older and duplicate responses. Retain only the greatest timestamp per witness without losing other entries. Discard replies for superseded bodies.
   - Replay incremental event tiles (§§6.4, 7.1–7.2) across restarts, renewals, historical widths and partial-to-full growth. Request `Range: bytes=B-` without `If-Range` on the starting tile only when `B > 0`. Compare `206`, a `200` fallback with arbitrary bytes in the skipped prefix (including invalid framing) and full replay. Require identical offsets, roots, histories and served data. Ignore HTTP validators. Check range and size bounds. Interrupted transfers, malformed or altered suffixes and failed checkpoint checks must leave the committed state and offset unchanged.
   - Client freshness with fixed clocks: ages 0, 300 and 301 seconds, future times, mixed ages, tied timestamps, `u64` boundaries, missing or regressed clocks, a compromised signer supplying the newest time, and exactly `k` versus `k − 1` qualifying signatures. Check the `k`th newest time and the offline age after replay and restart. For `k = 3` at `now = 1,000`, signed times `1,001`, `1,000`, `900`, `700` give `observed_at = 700`. At `now = 1,001` the first signature qualifies and the last expires, giving `observed_at = 900`.
   - Reject `k = 0` at configuration for every role. Require a quorum before publishing genesis or any advance. Reject a log signature alone at both the directory server and the client, even for a locally operated directory with a matching replay. Check that `GET /checkpoint` returns `404` at the log until first publication and at the directory until the first verified replay commits.
   - No client calls to the witness signing endpoint. Exercise genesis, stale client bootstrap retaining `Unchecked`, expiry during refresh, unconditional checkpoint reads, rejection of `304` on `/checkpoint`, same-body renewal, a stale advance carrying a revocation, budget deferral and failure. Require a durable pin even on stale bootstrap. Only a completed `Verified` bucket refresh or owner audit can advance the observation time.
   - With `3`-of-`4`, continue with one witness unavailable. For an advance from 100 to 120 with only two cosignatures, admit events through size 140. Take both signers offline, let their signatures expire and restart the log. Require the same base, target, log signature and validation bytes for `[100, 120)` on every full advance. Send a renewal for 120 to a third witness below 100. Require `409` and catch up only to the certified 100. Require it to validate the next 20 events directly before signing. Its reply must permit publication at 120, leaving `[120, 140)` for later batches. Check offline use and recovery at the original freshness threshold.
   - Synchronize an empty directory with certified genesis. Advance to a partial event tile and renew at the same size. For both empty replay intervals, require no tile requests and commit the exact upstream checkpoint. Check that renewal preserves the nonzero byte offset, frontier, both indexes and serving data across restart. Reject a different body at equal size and an insufficient quorum without changing the committed state.
   - Serve a directory’s latest fully replayed checkpoint and hash tiles without exposing event tiles. Verify identical log and witness signatures and unchanged client policy. With synchronized clocks, withhold upstream traffic for 301 seconds after the newest cosignature. Repeated checkpoint reads must leave all freshness information unchanged. Commit a bucket refresh and an owner audit against that checkpoint. Require `NotFresh(StaleCheckpoint)` at each commit and preserve each prior observation time. Withhold a new body until replay succeeds.
   - With identical directory server state, clocks, randomness and upstream responses, compare upstream reads with no clients and with clients adding contacts, refreshing buckets containing revocations, auditing owners and retrying after cache misses. Require identical paths, ranges, polling times and retries.
   - Exercise selective freezing with different quorums under the common policy. An earlier prefix can still qualify within the window but loses freshness beyond the bound in §2.3. Vary signing times, catch-up order and witness availability.
   - Offline contact and direct signer resolution. Distinguish unchecked identities, authenticated absence, signing-only keys and verified revocations. Exercise out-of-band overrides, recipient deduplication, malicious unauthenticated `vk_S`, release ordering for full and ranged reads, stale key warnings and zero conditional network traffic. For `Revoked`, withhold plaintext, detached file data, lengths and range errors. Check opaque remote rejection even when filtering removes the last acceptable sender.
5. **Directory and audit commitments (§5)**
   - Fixed bytes for all tags, empty roots, every label, shared and disjoint paths, repeated identities within a batch, proof ordering, absent directory and audit entries at the old checkpoint, noncanonical bitmaps and overflow. Compare single-step, batched and independent full replay roots including a split and population decline in the same batch.
   - Exercise bucket proofs at depths 0, 1, 5, 6, 13, 15 and 56, including empty buckets and empty siblings. At depth zero use the signed summary without a request. At depth 5 require exactly 32 summaries with no bitmap. At depth 15 require a ten-bit group prefix, 32 summaries and ten proof positions. At depth 56 require at most 5,983 bytes.
   - Reject an incorrect group prefix length, omitted or reordered distinct summaries, explicit empty siblings, nonzero padding, extra bytes and mismatched revisions or digests. Check multiple missed splits, revision additivity, terminal counts and ineffective updates. Compare owner and bucket proofs against the same signed directory summary.
   - At `b = 0`, keep `b` unchanged with `A = Z = 399`. Test `A = 399 → 400` and `Z = 399 → 400` separately. Verify a split on direct revocation with no active identities and another on revocation with falling `A`. At `b = 15` with `A = 10,000,000`, require `Z = 13,107,199 → 13,107,200` to raise `b` to 16. Check nondecreasing depth and exact comparisons near the `u64` limit.
6. **Direct validation and quorum-certified catch-up (§§6–7)**
   - Check exact bytes for the 289-byte body, 297-byte witness transcript, 4,925-byte request header and both flag values. Reject invalid flags, `base > end`, `old ≥ base`, malformed event tags and `has_ek`, length-prefixed events, truncation and extra bytes. Mix all three raw event lengths. Reject a live tail on genesis or renewal.
   - Check the 64 MiB limit exactly and one byte over, including with no declared length, a skipped proof and discarded duplicate data. Require `413` for excess. Test the first event bound at 9,294 and 9,295. With the 19,342-byte proof in §6.3, require 9,291 events to pass the second size check and 9,292 to fail before reading replies or roots. Passing either preliminary check alone cannot establish that a batch fits.
   - Accept a valid batch above 4,096 events when it fits. With four pinned keys, reserve 31,529 bytes even when only three witnesses have signed. Add the fourth reply after reservation and require the retry to fit. Check the validation data budgets of 67,072,410 bytes for four keys and 65,904,359 for 256 keys. At each boundary accept an exact fit and shorten the prefix before reservation for one byte over. Check the bitmap width change from eight to nine pinned keys.
   - For a direct advance, exercise target and base substitutions, signatures for a different body, tampered prior entries, altered siblings in either multiproof and omitted or reordered events. Reject a bad target log signature before buffering the tail and a wrong log root before checking any event signature or encapsulation key. Use successive publications for one identity to detect replay in the wrong order. Corrupt a multiproof on a duplicate advance and require the same signing and caching behavior without replay.
   - Check a common `3`-of-`4` policy with `f = 1`. Reject invalid bounds, insufficient intersection and substitution of a different policy at catch-up. Refuse initialization if the witness’s own key is outside the policy. For an unused key, require durable genesis with an empty frontier and no log signature, signing time or witness signature before the first request. Refuse to reinitialize after state loss.
   - Disable outbound witness traffic. Start with no hint at the log and a cached witness reply at 10,000. Propose an advance from 10,230 to 10,260. Require `409` with `u64(10000)` after the header. Check the 19,342 extra bytes in the retry (§6.3), including all eight roots. Compare the entire frontier after each installation with full replay. Repeat with a gap too large to send as one live batch. Test a renewal with synthetic roots spanning `[1, 2^64 − 1)` (126 roots).
   - Let the log publish 10,260 with replies from A, B and C before D’s `409` for size 10,000 arrives. Do not retry the superseded advance. Send D the next advance with a proof from 10,000 to 10,260 on the first attempt. Check that a verified reply updates the hint, a late smaller report cannot lower it and hints stay separate across logs and witnesses. Drop all hints on restart and repeat recovery.
   - For a pending advance from 10,230 to 10,260, lose contact before catch-up, after installing the base and after installing the target. Keep a hint of 10,000 and recover with just the header for 10,260 each time. Require a full advance with a proof, a full advance without a proof and a successful response without retransmission, respectively. Check that recovery never sends a certificate for a pending target, changes the reserved body or retries a superseded request.
   - Reject the wrong log, wrong certified size, insufficient quorum, invalid signatures, a different renewal body, decreasing prefix depth, malformed saved frontiers and missing, reordered or corrupted roots. Require no installation on failure. A certificate containing the witness’s own valid signature ahead of rechecked state must stop signing even if the roots never arrive.
   - Supply a stale `old` while still behind the base and require `409` with the new size. Repeat with the durable size between base and target. Reject malformed `409` bodies at the log. Test backoff and superseded requests. After a concurrent advance reaches the base or target, skip the redundant proof using the transmitted `old`. Stall a proof stream while another request advances or renews. Reject stale commits even when only the cached response changed. Recheck a concurrent local signing before reporting rollback.
   - Crash immediately before and after each of the two installations and the signature write. Recover the last durable body, its log signature and matching frontier. Each installation clears `witness_sig` and preserves `last_signed_at`. Test uncertain writes and clock regression. Fail live validation after valid catch-up and require the certified base to survive restart. Lose a successful reply, retry with and without the proof, require the exact cached bytes at 59 seconds and renew at 60.
   - Let A, B and C certify a nonempty prefix before D first comes online. Let all signatures expire, restart the log without hints or batch proofs and take C offline. With outbound witness traffic disabled, request renewal from D at genesis. Require `409` with `u64(0)` and one retry carrying the certificate and roots. D must install the base without replay, a clock reading or a signature, then use its own clock to sign the renewal in that request. Require A, B and D to restore freshness. Repeat with a remembered starting size and require the proof on the first renewal. Vary the unavailable witness. Separately check that future signatures count for catch-up but cannot qualify for freshness until their timestamps arrive. Check direct validation per event against Appendix B.2. Two signatures alone must never permit catch-up under this policy.
7. **Thin-client synchronization (§§7–8)**
   - Let the log publish checkpoints at sizes 100, 120 and 140. Keep the directory at 100 during replay, then advance it directly to 140. On first use, require the thin client to build its frontier at 100 from the directory’s hash tiles, then extend it directly to 140. Compare both frontiers with full replay. Verify that the client succeeds even if the directory skips the checkpoint at 120. At size 140, require both servers to serve `/tile/0/0/120` and the log to serve `/tile/entries/0/120` (§7.2). Verify submission to the log and confirmation through the directory.
   - Start pinned at size 100. Verify size 150 and require the pin write before any §7.5 request. Crash immediately after that write. Test both fresh and stale quorums. On restart require the checkpoint and matching frontier at 150, unchanged contact and owner state and no new observation time. Reject a second directory at 140 even with a fresh quorum. Resume at 150 with the same body and no tile reads or extend the recovered frontier to a larger checkpoint.
   - Reject an invalid quorum, missing hash tile or mismatched root without changing either part of the pin. On first use, a failed extension must leave the client unpinned. Simulate failed and uncertain pin writes. If the frontier alone is lost, rebuild it against the retained checkpoint and reject a mismatched root. Require recovery of a matching checkpoint and frontier before retry and no bucket or audit processing, including cache reuse, until the target is durably pinned. Race two advances and reject any attempt to overwrite the larger pin or commit a bucket or audit below it.
   - Switch directories mid-refresh and restart with the remaining budget. Exercise redirects to unconfigured origins, interrupted owner history downloads and an outage of every configured directory. Require zero thin-client reads from the log or unconfigured sources and preservation of each identity’s `AuditIncomplete` flag.
   - Request an unavailable directory version before replay and another after expiry. Require `404` with `Cache-Control: no-store` for both. Treat neither as proof of absence. Retry without rolling back the pin.
   - Configure only a local directory server. Require the same client requests and verification as with a remote directory, including frontier extension, bucket refreshes and owner audits. After a `Verified` commit, stop the local server and attempt another refresh. Require an immediate warning and no direct log reads. With the same clock and policy, check that offline results and warnings match those before the failed attempt, including after restart.
   - Exercise full snapshots, rounded counts, repeated changes to one identity, overfetch, unchanged buckets and zero-byte responses for empty buckets. Split a length prefix and a payload across reads. Reject malformed lengths, duplicate or reordered records, truncation within or between records, extra bytes, wrong roots or counts, invalid signatures and false absence. Truncate a counted response after the last changed record while omitting a requested unchanged record. Reject it even if the reconstructed bucket matches the authenticated summary. Check cache policies for checkpoints, tiles, proofs, buckets, owner lookups and histories. With missing or arbitrary HTTP validators, readers must send no preconditions and reject `304` even with cached data. Exercise local reuse without a request and a cache miss with an unconditional fetch.
   - Select two buckets in one group and one bucket in another. Require one proof per group and no contact updates for unselected buckets. Corrupt one proof and refuse both dependent commits while permitting independent progress. With valid proofs, interrupt one bucket response and allow the others to commit. Exercise proof reuse after renewal and unchanged bucket reuse under a new directory digest.
   - Spend 25 MiB of a 32 MiB budget, restart at a split and verify that both children together have 7 MiB left, including after a further split. Preserve charges across retries and changes of representation.
   - Exercise direct revocations and revocations after multiple publications in both snapshots and counted responses. Check the exact 7,236-byte payload and 7,240-byte framed record. Require the same bytes, order and derived directory entries for the common records in both responses. For a bucket of 1,200 revoked identities, require a single 8,688,000-byte body for both `count = all` and `count = 2048`. Require exactly its first 7,413,760 bytes for `count = 1024`. Reject missing or truncated certificates, invalid signatures even for incidental identities, wrong prefixes, altered indices or counts, and any attempt to change a revoked directory entry.
   - Exercise expired bucket versions, lower or conflicting sequences, consecutive predecessor checks and skipped transitions. Cover per-contact staleness, partial success, concurrent commits, budget exhaustion including retries and a cold reload against durable contact records.
   - After a verified refresh, add a second nickname for the same fingerprint and rename it. Require a single shared record, identical status and one recipient target across both names. Import a revocation before tracking another fingerprint and require every later alias to report `Revoked`.
   - Request a refresh for one contact. In the same bucket, include tracked contacts with a rotation, a retirement, an unchanged directory entry and authenticated absence. Require all records to commit together at the target size. Repeat from identical state with a different contact in the same bucket. Hold the budget, clocks and server responses fixed and require identical requests and results. Test an unchanged bucket and a `NotFresh` commit that preserves each contact’s prior observation time. Leave other buckets and completed owner audits unchanged.
   - Race contact addition with a bucket commit. Require a result consistent with serialization. A newly tracked fingerprint either receives the full checks and update or starts without a committed directory entry. Distinguish an unset directory entry from authenticated absence at size zero.
   - Stage a rotation and verify a tracked contact’s `Revoke` early in a bucket response. Continue reading even after finding the requested contact. Interrupt the stream, corrupt a later record or exhaust the transfer budget. Crash after verification or after the later failure. Require the verified revocation to survive restart. No contact in the bucket commits a new directory entry, checkpoint size or freshness result.
   - Import a valid revocation whose signature differs from the logged certificate. Require the exact logged event in the bucket and preserve its hash across restart. Substituting the imported certificate must fail the final subtree check without undoing local revocation.
   - Compare offline results with and without a bucket cache, including after restart. For incidental active, absent and revoked identities, require `Unchecked` on direct lookup and after contact addition, even with a cached signed revocation. An explicit import must still give `Revoked`. Preserve tracked contact and owner state, including revocations, `AuditIncomplete` flags, freshness and alerts.
   - Add a contact in a cached bucket. At an unchanged checkpoint, authenticate the bucket and check freshness again. Require `Unchecked` until the first `Verified` commit unless revocation evidence intervenes. For a revoked contact, apply the verified `Revoke` from the reused record without downloading the bucket again. Confirm there is no certificate fetch on either a fresh download or reuse.
   - Refresh `1010` from cached `101` and fail after verifying a new revocation. After restart, retry from the old ancestor with a counted update. Compare the result with a full snapshot, including when a contact’s last refresh is newer than the base. Exercise overlapping cached prefixes, multiple missed splits and concurrent sibling commits.
   - Check all four owner record tags. For a revoked identity require the 7,237-byte owner record, including direct revocations. Reconstruct exactly the same 81-byte `V` as the bucket record and witness validation. Verify both proofs. A missing, truncated, invalid or misaddressed certificate must fail the lookup without revoking the requested identity.
   - Verify a matching owner certificate, then truncate or corrupt either proof, withhold audit history or restart before the proofs arrive. Require durable `Revoked` in each case and no audit progress. Substitute a different valid signature for the same identity. Require local revocation and failure of the directory proof. If the authenticated audit head changed, retain `AuditIncomplete` until the audit completes.
   - Owner history with a publication while absent that fails reduction, competing publications, missing or reordered steps, a temporary unauthorized rotation followed by restoration, an authorized replay and publication after revocation. Require persistent alerts and refusal to encrypt or sign until review. Test submission, inclusion, effective but superseded, exact current confirmation, an equal key under another signature, decryption before confirmation, stale checkpoints and recovery.
   - Audit a signing-only `Publish` and an encryption-enabled `Publish` in one `200` response. Require `B = 16,178` after commit and restart. Append a `Revoke` and request `Range: bytes=16178-` at the new audit root without `If-Range`. Compare `206` with `Content-Range: bytes 16178-23409/23410` against a full `200` fallback. Repeat with arbitrary bytes, including invalid framing, in the first 16,178 bytes of the `200` response. Require identical audit results, `B = 23,410` and no duplicate alerts for the old prefix.
   - Reject unsolicited `206`, `416`, incorrect offsets or totals, a `200` body too short to discard `B` bytes, an empty or altered suffix, incomplete records, invalid lengths and a response truncated at a record boundary. Interrupt a transfer after a verified revocation and exhaust the budget during a full response. Preserve the revocation, `AuditIncomplete` and the last completed audit’s byte length. Retry at that offset even if the global pin has advanced.
   - Time out submitting one rotation and authorize another from the same audit. Check both log orders, exact retries, late responses and the case where neither event is yet visible. Require durable authorization and any new `dk` before each release, including across crashes. Verify that only the first effective event becomes current and both hashes remain authorized. Cover signing-only publication and retirement.
   - Delete a compromised `dk` before the publication appears. Require immediate removal, no retry and no restoration on audit. If that event becomes current, warn and allow a replacement against its exact hash. Check self-addressing, older retained keys and a lost keyring.
   - Generate, verify and back up a revocation certificate without activating it. Exercise live and pre-generated activation, failed durable writes, failed submission, restart and subsequent out-of-band distribution. Require local revocation before release, including during an incomplete audit.
   - Authenticate a changed audit entry while the final key is unchanged, then withhold or corrupt the suffix. Require `AuditIncomplete = true` through restart and unrelated successful refreshes. Refuse encryption, detached signing, new publications and publication retries, while preserving revocation, decryption and verification. A timeout before authenticating a change must leave the flag unchanged. With an unchanged audit entry and a clear flag, require no history request and the same `B` even when the audited tree size advances. Retry through a second directory, including a local server at a later checkpoint. Reject an empty suffix while the flag is set. Check that a successful audit clears the flag and atomically records persistent alerts for any unauthorized publications.
   - Complete an owner audit at size 100. At size 120, discover an effective own publication at index 100 in an authenticated bucket. Require `AuditIncomplete = true` before any history request, even for an authorized publication. Fail a different lookup, then advance the pin to size 140 after a rotation back to the original key. With only the latest checkpoint available, require a successful audit of `[100, 140)` that checks both publications. An already audited index or an unauthenticated record alone must leave the flag unchanged.

## Appendix B. Security model and supporting arguments

This appendix summarizes the cryptographic assumptions and informal arguments supporting §2.3. A formal proof is outside the scope of this document.

### B.1 Cryptographic assumptions

- **EUF-CMA / SUF-CMA of `ML-DSA-87` [FIPS204]** in pure hedged mode against the adaptive quantum adversary of §2.2 (with adaptive chosen-message queries), with distinct pure-mode context strings separating every signing role across [MESSAGES.md](MESSAGES.md) and this document.
- **Collision resistance of `SHA-512` [FIPS180-4]** with full 64-byte outputs, distinct labels (§3.1) and unambiguous encodings for log leaves, internal nodes, directory summaries, owner histories and key hashes.
- **Constant-time secret execution on online protocol servers:** Online log servers and witness servers implement secret-bearing cryptographic operations (`log_sk`, `witness_sk`) in constant time with respect to secret inputs and draw fresh `RBG` randomness (§9).

### B.2 Argument sketches

- **Event authenticity.** Thin clients verify each signed event they accept under its embedded key. A revoked bucket or owner record supplies the signed `Revoke` itself. The client derives the fingerprint and event hash from the certificate and reconstructs the directory value committed by the tree. A different valid signature for the same identity also establishes revocation, but its event hash would fail the check against the authenticated root. Even colluding servers cannot supply a new signed event for an uncompromised identity under §B.1. They can withhold evidence or, without honest validation, present an authentic event out of context.
- **Frontier extension.** The old size fixes the subtree sizes in the retained frontier. Each appended subtree starts at the next unused index and covers exactly the next `2^h` leaves. Alignment ensures that merging equal-sized siblings yields the same frontier as appending those leaves individually. The two sizes determine the same partition whether a client derives the roots from tiles or a witness reads them from a request. Under §B.1, matching the target root binds the old prefix and the appended subtree roots in that order. This checks extension without fetching the skipped events. Their validity and correct reduction rely on the validating quorum.
- **Direct validation.** Call a body correct if its log root commits to a sequence of standalone-valid events of the stated size and replay of that sequence yields exactly its directory summary, audit root, active and revoked counts and prefix depth. Genesis fixes the unique empty state. Appending the hashes of verified raw events to that frontier binds their contents and order. The identities in those events determine which directory and audit entries can change. The base body supplies both populations and the prefix depth. The multiproofs bind the prior values and untouched branches to that body. Applying §4.2 in order and recomputing both roots gives the unique correct successor for those events, including ineffective publications in owner histories. Full replay computes the same result from the events alone.
- **Correctness through repeated catch-up.** Order actions by causal precedence, breaking ties arbitrarily. A quorum exists as soon as the requisite signatures have been produced, even if the log withholds them. Signed timestamps need not reflect this order. Suppose some incorrect body obtains a quorum and consider the first such quorum. Since `k > f`, at least one continuously honest signer must already have installed that body. Every honest witness starts at the unique correct genesis body. Consider that signer’s first incorrect installation. Direct validation from correct state cannot produce an incorrect body. Installing an incorrect base from the request would require an earlier quorum for that exact body. The witness cannot contribute its subsequent response to that quorum. A progress hint only selects the starting point for a proof. Renewals and duplicate advances can sign only the exact installed body. A renewal without a proof cannot install a pending target. Skipping redundant proof or validation bytes cannot install a new body. Each possibility contradicts the choice of the first incorrect quorum. The argument holds for any number of catch-ups because each certificate relies on signatures that already exist under the same policy. It assumes the cumulative fault bound of §2.2 throughout that history.
- **Extension and split views.** Every honest witness retains one chain of durable bodies. Direct validation and catch-up both extend the latest durable frontier, including any advance committed before a signing failure. In a single retry the certified base can become durable even when direct validation of the target fails. A subsequent target must match or extend that base. At equal size only an identical body can be signed again. Each advance clears the cached signature in the same write that installs the new body. Preserving `last_signed_at` prevents a later signature from carrying an earlier timestamp, even after catch-up. Comparing the whole expected record at each commit, serializing signing and persisting the response before release preserve these properties across races and restarts. Any two quorums share at least `2k − |S|` witnesses. Since this exceeds `f`, a continuously honest witness signed both bodies. They must lie on one chain.
- **Independent validation per event.** For a certified event at index `i`, take the first quorum for any body of size greater than `i`. Every honest signer in that quorum directly validated the event. Skipping it by catch-up would have required an earlier quorum already covering `i`. Thus at least `k − f` distinct honest witnesses checked the event, at least two for `3`-of-`4` with `f = 1`. Every later quorum covering the event shares a continuously honest signer with that first quorum. The signer that directly checked an event may differ from one event to the next. A single witness need not have replayed the entire history.
- **Thin-client completeness.** The client derives every target path from the signed bucket depth and the requested group prefix. The multiproof binds all bucket revisions and digests in the group to the signed `D_root`. At depth zero the signed summary already covers the sole bucket. Substituting, adding or omitting a directory entry in a snapshot or merged update would change the reconstructed summary under §B.1. For a counted response, comparing the returned records with the requested prefix of the reconstructed snapshot also detects omitted unchanged records. The complete snapshot proves absence relative to that root. The connection to correct log reduction, including skipped transitions, requires an honest validating witness in every accepted quorum. Without one, valid signatures and tlog consistency alone cannot prevent a false directory. Even an unchanged bucket must match the target checkpoint’s authenticated summary and pass continuity checks for every tracked fingerprint in that bucket. An atomic commit updates all those records to the same log position. A rotation or retirement in that prefix thus applies to every nickname for the affected fingerprint, regardless of which contact in the bucket prompted the refresh. Offline operations use only durable identity state, so an older cached ancestor cannot restore a superseded key. Revocations for tracked contacts and owners block use even if the refresh fails.
- **Client consistency.** The directory relays the log’s signed checkpoint and witness cosignatures. Thin clients independently verify these signatures and extend the pinned frontier using the directory’s hash tiles, including when switching directories. The checkpoint and frontier become durable together before any bucket or audit lookup. Each later checkpoint must match or extend the pinned body, and the client rechecks the target body against the current pin at each bucket or audit commit. Thus a failed lookup, a restart or a concurrent refresh cannot restore an earlier prefix. Pinning alone establishes neither identity coverage nor freshness (§8.2). A directory server independently verifies extension by replay against its retained frontier and checks the log root, directory summary, audit root, both populations and bucket depth. The frontier already binds the old prefix. Discarded tile bytes cannot affect replay because the server starts at the saved byte offset and requires the exact number of new events and the signed roots. Running a directory server locally gives the user this additional check while preserving the quorum requirements at both server and client. The quorum argument requires the common policy even for certificates used only by witnesses. A separate policy for catch-up could introduce validators outside the client’s fault assumption. Without honest intersection, isolated clients may see different histories. Equal-size conflicting log-signed bodies are independently checkable evidence.
- **Lookup privacy.** For a directory server following the schedule (§2.3, Target 6 and §6.4), each upstream read depends only on replication state, the independent schedule and upstream responses. Client requests cannot affect the next upstream read, even on a cache miss. Thin clients send all reads to configured directories, including during recovery. With the same replication inputs, the distribution of upstream reads is therefore identical for every contact list, including the empty list. A proof request discloses the first `max(0, b − 5)` bits. All buckets in the group share that request. A bucket request discloses all `b` bits. Within a bucket, the choice of base and the rounded count are independent of which contact prompted the refresh. Finding the contact’s record never ends the read early. Every revoked record includes its certificate, so a client makes no follow-up request identifying a revoked contact. Bucket size, splits, timing and external information can still identify contacts. Owner requests disclose the full identity.
- **Bounded selective freezing.** Suppose a larger checkpoint has a quorum by real time `T`. Consider any `k` qualifying signatures that would let a client commit an older prefix as `Verified` at real time `U`. By §§2.2 and 6.1 the two quorums share a continuously honest witness with a bounded clock. Regardless of how it reached the larger body, it could sign the older one only before advancing, so its timestamp `s ≤ T + ε_W`. At commit, `U − ε_C ≤ now ≤ s + 300`. Hence `U ≤ T + 300 + ε_W + ε_C`. This holds even when signatures are collected at different times or selectively withheld. Installing the certified base creates no new timestamp. Signing in that same request still requires the exact durable target and the witness’s own clock. A revoked identity in the larger prefix must therefore be revoked in any verified refresh covering that identity beyond that bound (§4.2). If the required entries are unavailable, the client cannot complete that sync.
- **Recovery after an outage.** Requiring fresh signatures for catch-up could prevent renewal when a quorum needs a returning witness. With `3`-of-`4`, suppose A, B and C certified the current body while D was behind. If C goes offline and all cosignatures age out, A and B alone cannot restore freshness. The log can supply the certificate with expired signatures and the subtree roots on the first renewal if it knows D’s size, or on retry after a `409`. This works even if D is at genesis. D installs the certified body and answers the renewal. Fresh responses from A, B and D restore freshness without replay of old batches. Progress still requires the log to retain and supply the certificate and roots.
- **Offline use.** The `k` newest qualifying signatures form a quorum with times at least `observed_at`. Keeping the greatest such observation across verified observations of the same identity is conservative because every subsequent committed prefix includes all earlier ones. A previously future signature can qualify as the clock advances, but replay cannot create a newer signed time. No bound on offline delivery follows.
- **Owner detection and revocation.** The authenticated history binds indices, signed events and order, including ineffective publications. Each step has a unique encoding, so appending events preserves the first `B` bytes of a verified history. Both response forms extend the saved audit entry using only the new suffix. Bytes discarded from a full response cannot affect replay. Omitting or substituting a new step would change the resulting head and fail the comparison with the authenticated audit entry. Comparing each new publication against the pre-release authorization record detects a temporary unauthorized key even if the final key matches. A changed audit entry or an authenticated effective own publication since the last completed audit proves that the owner history has grown. Either observation sets `AuditIncomplete`. The client has already pinned the checkpoint, so the next audit can commit only at that checkpoint or an extension. Under the validating quorum assumption, every extension preserves the entire owner history. Verifying the suffix from the last completed audit therefore covers the observed change even after further rotations. Withholding any part of the suffix leaves the flag set. Determining authorization requires the missing events and retained local authorization records. An outage before observing a change carries only the usual offline risk. An authorized replay alone supplies no evidence of key compromise. A pre-generated `Revoke` remains effective against any nonterminal state regardless of intervening rotations. Local activation precedes distribution. An owner can learn of revocation from the signed certificate before either lookup proof or the audit history arrives. Withholding the certificate prevents a successful lookup for a revoked identity. Withholding the remaining data cannot undo a verified revocation or advance the completed audit. No witness can force inclusion.
- **Bounded forward secrecy.** Once senders switch keys and the receiver securely deletes the old decapsulation seeds and all copies of the old secret key, later compromise of the remaining independent keys does not recover those retired keys ([MESSAGES.md](MESSAGES.md) Appendix C). Offline senders and retained stale keys extend the exposure window.
- **Online operations.** Hedged signing with fresh randomness, constant-time secret processing and duplicate-response caching mitigate remote timing risks (§9). Per-log serialization and durable conditional writes cover direct advances, catch-up, renewal and crash recovery. The log append lock orders and deduplicates events. Timeline correctness is established during reduction.
