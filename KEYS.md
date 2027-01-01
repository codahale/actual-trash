# Actual Trash — Key Distribution Protocol Design

The key words "MUST", "MUST NOT", "SHOULD", and "MAY" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals.

## Contents

- [1. Goals and design overview](#1-goals-and-design-overview)
- [2. Threat model and security targets](#2-threat-model-and-security-targets)
- [3. Primitives and conventions](#3-primitives-and-conventions)
- [4. Key events and state machine](#4-key-events-and-state-machine)
- [5. Transparency log](#5-transparency-log)
  - [5.1 Authenticated directory](#51-authenticated-directory)
  - [5.2 Owner audit histories](#52-owner-audit-histories)
  - [5.3 Authentication paths and multiproofs](#53-authentication-paths-and-multiproofs)
- [6. Checkpoints and validating witnesses](#6-checkpoints-and-validating-witnesses)
  - [6.1 Checkpoint wire format and verification](#61-checkpoint-wire-format-and-verification)
  - [6.2 Validating witness procedure](#62-validating-witness-procedure)
  - [6.3 Checkpoint production and catch-up](#63-checkpoint-production-and-catch-up)
  - [6.4 Directory replication](#64-directory-replication)
- [7. Network protocol](#7-network-protocol)
  - [7.1 Transport and encoding conventions](#71-transport-and-encoding-conventions)
  - [7.2 Checkpoint and event endpoints](#72-checkpoint-and-event-endpoints-get)
  - [7.3 Log submission endpoint](#73-log-submission-endpoint-post-submitevent)
  - [7.4 Witness endpoint](#74-witness-endpoint-post-cosign)
  - [7.5 Directory read endpoints](#75-directory-read-endpoints)
- [8. Local state and Messages integration](#8-local-state-and-messages-integration)
  - [8.1 Abstract local state](#81-abstract-local-state)
  - [8.2 Asynchronous refresh](#82-asynchronous-refresh)
    - [8.2.1 Bucket refresh](#821-bucket-refresh)
    - [8.2.2 Owner auditing and publication confirmation](#822-owner-auditing-and-publication-confirmation)
  - [8.3 Messages integration](#83-integration-with-messagesmd)
- [9. Randomness and constant-time execution](#9-randomness-and-constant-time-execution)
- [10. Operational guidance (non-normative)](#10-operational-guidance-non-normative)
- [11. Versioning](#11-versioning)
- [12. References](#12-references)
- [Appendix A. Test vectors](#appendix-a-test-vectors)
- [Appendix B. Security model and supporting arguments](#appendix-b-security-model-and-supporting-arguments)

## 1. Goals and design overview

[MESSAGES.md](MESSAGES.md) assumes that callers already have trusted keys. Users verify a contact’s identity fingerprint out of band. Given that fingerprint, this protocol lets them determine which encryption key to use, whether the identity has been revoked and how recently witnesses confirmed the underlying log state.

**Design requirements**

- **Identity and key lifecycle.** Users can rotate or retire an encryption key without changing their identity, use a signing-only identity, and keep their signing key in non-exportable hardware. They can permanently revoke an identity after loss or compromise of that hardware and distribute the revocation even if the log censors it.
- **Offline operation.** While disconnected, users can sign files and encrypt to known contacts. They can also decrypt and authenticate messages and verify detached signatures from known contacts. Users control how much staleness they tolerate in local key information. Adding a contact works offline. Encrypting to a newly tracked fingerprint requires a verified refresh of its bucket.
- **Contact privacy.** Thin clients retrieve buckets of identities that share a fingerprint prefix. Users can keep lookups, including the first one, within their trust boundary by choosing a directory server and network path they trust (§2.3, Target 6).
- **Independent verification.** Users can run a directory server locally to verify every event and independently reconstruct the directory and owner histories without disclosing their contacts to the log. Both the server and the client check the witness quorum to prevent acceptance of conflicting histories (§§2.3, 6.1, 6.4).
- **Owner auditing.** An owner can detect every unauthorized publication in the audited history, even if a later change restored the original key before the owner next synchronized.
- **Freshness.** There is a finite bound on how long the service can conceal a published update or revocation from a client while continuing to convince that client its view is fresh. This bound is independent of the user's offline staleness policy.
- **Deployment cost.** Routine synchronization is affordable on metered connections. An individual can operate a community log or a directory server on a modest virtual private server.

These requirements apply under the threat model in §2.2, including adaptive quantum adversaries. Section 2.3 specifies the security targets, including authenticity, rollback protection and bounded forward secrecy.

**Desirable properties**

- Hide how many contacts users have and when they add or remove them.
- Support 10 million or more active identities using shared, cacheable directory reads (§2.5).

### 1.1 Design overview

The protocol uses `ML-DSA-87` [FIPS204] for identity, log and witness signatures and `ML-KEM-1024` [FIPS203] for confidentiality. An identity is a 64-byte fingerprint `id = pkh_mldsa(vk)` of the verification key. Human-readable names stay in the user's private contact map. Public events carry no names, timestamps, validity windows, device identifiers or revocation reasons.

1. **Key events (§4).** A signed `Publish` proposes an encryption key `ek` or a signing-only state. Its sequence number and predecessor hash determine where it can take effect. A `Revoke` signs only the fingerprint and permanently revokes the identity. A certificate prepared in advance remains usable after any number of rotations.

2. **Log and directory (§5).** The log orders events. Replaying it produces one authenticated directory with a leaf for each identity that has a history. The leaf commits to the current key state, the head of that identity’s audit history and the log position of its last history change. A singleton binds the full fingerprint and leaf at the first depth that distinguishes that history and preserves the required ranks. Every valid `Publish` extends the history, even when it leaves the key state unchanged.

3. **Checkpoints (§6).** The log signs a checkpoint binding the log and directory at a specific log size. A quorum of witnesses must certify it before publication. Witnesses validate new events and the resulting directory. They can skip replay only for an already certified prefix. Directory servers independently replay every published event. They authenticate and save one batch at a time, serving a checkpoint only after replay matches it in full. Publication can proceed with every directory server offline.

4. **Incremental refresh (§§7–8).** A thin client verifies and pins the checkpoint and its log frontier. For each selected bucket it authenticates the latest history change under that prefix. If prior coverage suffices, the client needs no bucket records. Otherwise it verifies batches newest first. The client checks that no unopened subtree contains a change since the last covered checkpoint. Witness times determine freshness separately at each commit. This procedure works after cache eviction and with either a local or a remote directory server.

### 1.2 Operations

1. **Publication (§§4, 7.3, 8.2.2).** Submit `Publish` or `Revoke` to the log via `POST /submit/event`. Acknowledgement establishes admission. Confirm the effect of a `Publish` through the owner audit and a logged revocation through the authenticated directory entry. Live, pre-generated and sidewalk revocations (§2.4) use the same certificate format.
2. **Asynchronous refresh (§8.2).** On a schedule or by explicit request, fetch a witnessed checkpoint from a configured directory server. Refresh all tracked contacts in each selected bucket.
3. **Owner audit (§8.2.2).** Use the same bucket lookup to check each local identity. If its history advanced, verify the intervening events and compare every publication, including ineffective and superseded ones, with the exact events authorized locally.
4. **Offline [MESSAGES.md](MESSAGES.md) operations (§8.3).** Resolve keys and check status from local state. Signing, encrypting, decrypting and verifying never initiate network requests.

### 1.3 Non-goals

- Online or interactive key exchange, per-message forward secrecy, or group key management (use TLS or MLS).
- Human-readable global directories, usernames, profile metadata, key discovery / out-of-band identity verification, in-band identity succession or transfers, revocation reasons, or web-of-trust endorsements.
- Multi-device key management or device identifiers.
- Timestamping messages or individual key events, signed key expiration / validity windows, pre-published future key bundles, or long-term archival verification across future key revocations (without local pre-revocation receipt pinning or external timestamping, §§2.5, 10.4).
- On-disk serialization, secret-key storage formats, or encryption at rest for local client state.
- Protocol-level anti-spam, write-side DoS defense, or admission-control wire formats (rate limiting, authentication, and abuse controls belong in deployment-specific HTTP middleware, §10.1).
- Forcing publication or continued availability of data after log compromise. Recovery of lost trust in the log key requires independent provisioning.
- Multi-log contact routing, federation or consensus across logs. Each client configures one log, identified by its pinned verification key.
- Hiding public write-side log activity (event insertion order and rotation cadence), client sync positions, timestamps or IP addresses (transport-layer anonymizers like Tor/proxies remain optional operational layers, §10.5), non-secret operational or CDN cache timing, offline client timing, or local and physical side channels (§§2.2, 2.5).
- Resilience to a broken `RBG` (§9).

## 2. Threat model and security targets

This section states the adversarial model, security targets, and known limitations of the key distribution layer. Appendix B collects the supporting cryptographic arguments.

### 2.1 Actors and keys

- **Participant.** Holds an `ML-DSA-87` identity key pair `(vk, sk)` generated from a 32-byte FIPS 204 seed `ξ`. The participant’s fingerprint is `id = pkh_mldsa(vk)` (§3.1). A participant can retain zero or more `ML-KEM-1024` decapsulation key seeds `(d, z)` and their corresponding encapsulation keys `ek`. Honest participants generate all keys independently using `RBG` ([MESSAGES.md](MESSAGES.md) §2.1).
- **Log server (`log_vk`, `log_sk`).** Admits events and maintains the append-only transparency log (tlog). Builds the authenticated map and per-identity histories, generates validation proofs, signs checkpoints, collects cosignatures and publishes checkpoints and the corresponding events (§§6.3, 7.2–7.3).
- **Directory server.** Verifies checkpoints and replays authenticated batches of events from the log to build the map and histories (§6.4). Serves its latest fully replayed checkpoint, compact frontier extensions, bucket group proofs, numbered batches and owner history intervals (§7.5). It needs no registration with the log and holds no signing authority.
- **Witness server (`witness_vk`, `witness_sk`).** Accepts `POST /cosign` (§7.4), verifies proposals under each log’s pinned key and common witness policy, retains bounded durable state and returns timestamped cosignatures. The log supplies all catch-up data in the request. A witness needs no log URL, outbound HTTP client or background scheduler.
- **Thin client.** Reads from a configured directory server and independently verifies the log and witness signatures. Stores a log pin, one record per tracked fingerprint and separate owner audits. A successful bucket refresh must give the same directory state for every tracked contact in that bucket as full replay through the target checkpoint, subject to §2.2.
- **Outside observer.** Sees all published events, checkpoints, and network traffic metadata (timing, IP addresses, sizes, and shared CDN/proxy cache timing).

Each server role MUST be independently deployable. The roles require no shared storage or private coordination protocol. A log server need not expose any directory endpoints. Operators MAY host multiple roles together.

### 2.2 Adversary behavior and observations

As in [MESSAGES.md](MESSAGES.md) §2.2, the adversary knows the protocol and all public keys. It may perform quantum computation and interacts with honest parties through classical inputs and outputs. It can adapt each key choice, event, request, corruption and network action to all prior observations.

- **Control directory servers and interact with every endpoint.** Serve arbitrary bytes, inconsistent records or proofs, withhold data or mix checkpoints. Observe checkpoint sizes, requested prefixes, batch endpoints, owner history requests, timing and cache state. With a valid log-signed target, learn a witness’s exact durable size from a base mismatch (§7.4). Coordinate observations across all services. Submit arbitrary events and cosign requests, including concurrent requests, replays and malformed inputs.
- **Interact with participants.** Generate arbitrary `ML-DSA-87` and `ML-KEM-1024` keys and induce or observe honest participants’ key events and refresh requests.
- **Measure timing.** Observe response latencies, HTTP status codes and shared cache timing across requests to all three server roles.
- **Compromise the log operator.** Obtain `log_sk` and all log server state at any time, including after clients have verified earlier checkpoints. Attempt to forge user events, insert malformed or ineffective events, censor submissions or present conflicting checkpoints to clients or witnesses. Selectively freeze a client on a genuine older checkpoint while advancing the log for others.
- **Compromise witnesses.** A compromised witness can sign arbitrary bodies and times or withhold signatures. The common policy (§6.1) bounds the number of distinct faulty witness keys over the relevant history, including every catch-up and verification. Count keys compromised after signing if they can still produce apparently valid signatures. A bound on simultaneous compromises alone is insufficient. Correct reduction requires an honest validator in every quorum. Split-view resistance requires each pair of quorums to share a continuously honest witness that retains durable state. Bounded freshness also requires a trustworthy clock at such a witness. Returning clients check log extension independently.
- **Compromise user keys.** Compromise individual `ML-KEM` decapsulation keys `dk` (without compromising `sk`), or gain the ability to produce `ML-DSA-87` signatures under an identity's `vk` at any point, including after observing earlier honest rotations or messages. Even temporary signing access to a hardware token holding `sk` counts as compromise.
- **Control the network.** Intercept, delay, drop, replay or reorder traffic on any link, including through CDNs or proxies. Delay witness signatures, keep clients on stale prefixes or correlate traffic metadata.

**Assumptions and limits**

- **Safety and availability.** Signed events and a client's retained log pin remain independently checkable under log compromise. The signed map summary binds directory entries and owner audit heads to a checkpoint. Thin clients rely on the validating quorum to link that map to the complete event history. The parties may collude in observing traffic even when the integrity assumptions hold. No quorum guarantees data delivery. For thin clients, lookup confidentiality requires trust in the directory operator and the path to it (Target 6). Every thin client verifies the same proofs and signatures regardless of that trust.
- **Clock and quorum assumptions.** Freshness depends on trustworthy time at both ends ([RFC 9334 §10.1](https://www.rfc-editor.org/rfc/rfc9334.html#section-10.1)). At the time a client commits a verified sync, assume its clock differs from real time by at most `ε_C` seconds. For every pair of relevant quorums, at least one continuously honest shared witness must have sampled its signing times within `ε_W` seconds of real time (§6.1). These bounds include rounding to whole seconds and any delay between the client's final clock sample and commit. For freshness, count witnesses with unbounded clock error against the fault budget, including correlated failures of a shared time source. Neither the log's clock nor HTTP metadata is trusted. Undetected client clock rollback or loss of these bounds can invalidate freshness without invalidating signatures.
- **Scope of freshness.** The five-minute test applies separately at each bucket or owner audit commit. Checkpoint pinning is independent of freshness. Offline use has a separate local staleness policy (§8). A failed or deferred sync cannot refresh an observation time. Authenticated evidence of a changed audit history or a revocation can still restrict use (§8.2). Witnesses cannot force admission, publication or delivery of an event.
- **Prospective trust.** Cosignatures date a witness's observation of a checkpoint. They establish no creation time for a message, detached signature or individual key event. Archival verification across revocation remains out of scope (§§2.5, 10.4).
- **Timing and availability.** Remote timing attacks on operations using `log_sk` or `witness_sk` are in scope (§§2.3, 2.5, 9). The model excludes local and physical side channels, fault injection, public validation and cache timing, client operation timing and probe-based decryption latency ([MESSAGES.md](MESSAGES.md) §§2.2, 2.5). Availability, spam, Sybil floods and resource exhaustion at `POST /submit/event` are deployment concerns (§10.1).

### 2.3 Security targets

Appendix B explains how the protocol meets these targets under the threat model in §2.2.

1. **Authenticity.** Infrastructure operators cannot forge key changes or revocations for an uncompromised identity.

   Even if the log and every witness collude, a client accepts a `Publish` or `Revoke` for an honest identity only if its signing key produced the event. A valid signature alone cannot tell the owner whether someone used the signing key without permission (Target 4).

2. **Rollback protection.** Replaying or racing an older valid update cannot restore a superseded encryption key or reverse a retained revocation.

   A client pins each verified checkpoint before any bucket or audit lookup and rejects any subsequent checkpoint below that pin, even after a failed refresh (§8.2). If the pin is lost, an explicit reset (§8.1) preserves the rollback checks supported by surviving records. It cannot establish continuity with the lost checkpoint. The client independently enforces sequence and predecessor checks against durable identity state. Across a gap it needs the validating quorum to establish that the intervening transitions were legal. Clients retain revocations for tracked contacts and own identities, plus all explicit imports. Records encountered only incidentally during a bucket refresh confer no offline status.

3. **History integrity and bounded selective freezing.** Clients should agree on one history and stop accepting a selectively frozen view as fresh within a bounded time. Users can independently reconstruct the directory by running a directory server locally.

   - **Completeness.** Directory servers replay every entry and check all checkpoint fields. Thin clients authenticate bucket summaries and open records until no remaining subtree contains a change since the selected identities’ prior coverage. A first lookup exhausts its bucket, proving absence for missing identities. An owner also verifies any new history against the authenticated head and current entry. Replay alone cannot reveal a separate history shown only to other parties.
   - **Consistency.** Under quorum intersection (§6.1), a malicious log cannot obtain accepted quorums for conflicting histories. Two different checkpoint bodies signed by the same log at the same size provide evidence of equivocation.
   - **Freshness.** Let `T` be the real time when a checkpoint first obtains a valid quorum under the common policy (§6.1). Under §2.2, every bucket refresh or owner audit committed as `Verified` more than `300 + ε_W + ε_C` seconds after `T` covers at least that log prefix for the refreshed state (Appendix B.2). Within this window a client can still accept an older prefix if it matches or extends its pin. Submission alone starts no such deadline. Offline use follows a separate user-configurable staleness policy (§8.3).

4. **Owner auditing and recovery from signing-key compromise.** Owners can detect every unauthorized publication, including a temporary substitution followed by restoration of their original key. They can permanently revoke the identity even after an attacker has used the signing key to change its encryption key.

   Owners check every standalone-valid `Publish` in their histories, including publications that failed the transition rules. The check distinguishes exact replays from different signed events. As soon as a client authenticates an owner history position beyond the last completed audit, `AuditIncomplete` blocks new publications, retries, encryption and detached signing under that identity until the audit completes. Any unresolved publication keeps those operations blocked across subsequent audits and rotations. Detection requires periodic refresh and retention of the local authorization record (§§2.5, 8.2.2).

   A pre-generated `Revoke` remains admissible at any sequence number and permanently revokes the identity for a client as soon as that client activates it, imports it or verifies it during refresh of a tracked contact or local identity (§§8.1–8.2). An honest rotation prevents dormant pre-signed `Publish` chains from succeeding later. Any suspected transient signing-only compromise of `sk` MUST still be remediated by immediately revoking `id`. The attacker could also have pre-signed a revocation, messages or detached signatures while holding signing access (§2.5).

5. **Bounded forward secrecy.** A message addressed exclusively to protected recipient targets ([MESSAGES.md](MESSAGES.md) §§2.1, 2.3) remains confidential after compromise of any identity signing keys and any decapsulation keys outside those targets.

   For every recipient target, the corresponding `dk` and its derivation material must remain secret or be securely erased before compromise. Deleting one recipient’s old `dk` leaves every other recipient able to decrypt with its own matching key. Senders learn the new `ek` on refresh. Offline senders may continue using the old key (§10.3). On suspected compromise of a `dk`, the owner deletes it immediately and rotates to a fresh `ek` or retires encryption (§§8.1, 10.3).

6. **Contact membership and usage privacy.** Directory servers synchronize independently of lookups (§6.4). This gives information-theoretic lookup privacy with respect to the upstream replication requests observed by the log and its caches. For fixed log history, directory server configuration, initial state and upstream network conditions, the distribution of these requests is identical for any sequence of lookups, including none. Adding or removing contacts, checking revocations, auditing an owner and retrying a failed lookup reveal no information through those requests about contact membership, count or use.

   The directory server sees its clients’ requests. If it shares them with the log, the log can also learn about lookups. To keep these requests confidential, a thin client must trust every directory it uses and the path to it, including any caches, redirects and alternative servers used during retries or recovery. The guarantee excludes observers of the client path, network timing side channels and public writes. The log can still observe the directory server’s synchronization traffic (§2.5).

   A thin client has best-effort prefix privacy against its directory server. A frontier extension reveals the exact old and new log sizes. A group proof request reveals `max(0, b − 5)` prefix bits. Batch requests reveal all `b` bits and the bucket version. With the recommended schedule (§10.3), a successful uninterrupted lookup from the same local state at the same checkpoint produces the same bucket requests and record checks for any tracked contact in that bucket. Observing the full schedule reveals a rounded bound on the number of changed histories. Other request patterns can reveal more (Appendix B.2).

   A witness proof of absence or a group proof that reaches a singleton above bucket depth can disclose another owner’s full fingerprint and last modification position directly (§5.3). In a group proof that owner can even lie outside the requested group. Both facts are derivable by replaying the public log. Progressive proofs keep sibling contents opaque. Response lengths can reveal tree shape.

   Routine owner checks use the same bucket lookup. Fetching a history interval reveals the owner’s full fingerprint and both heads. The protocol guarantees no minimum anonymity set. Even identities with no active key can cause splits. Timing, prior requests and auxiliary knowledge can identify contacts. Message operations stay offline.

7. **Remote timing resistance.** Adaptive remote timing measurements against honest online servers should not reveal their signing keys.

   Logs and witnesses rely on constant-time secret processing and fresh hedged signing randomness. Witnesses also reuse recent cosignatures for duplicate requests. This protection depends on the implementation (§§2.5, 6.2, 9 and Appendix B.1).

### 2.4 Statement of possession and sidewalk revocation

- **Signed statement of possession for `Publish`.** When `has_ek = 1`, the identity owner's `ML-DSA-87` signature attests to possession of the `dk` corresponding to `ek` [RFC9883]. Clients MUST derive `ek` locally from a freshly generated `(d, z)` seed pair. [MESSAGES.md](MESSAGES.md) §2.4 binds each recipient entry to `(id_R, pkh_kem(ek_R))`, so copying another user's `ek` into a `Publish` under a different identity does not let the publisher redirect or decrypt messages intended for that user.
- **Sidewalk revocation without secret-key disclosure.** Anyone who gains an identity's signing capability, for example through a leaked 32-byte FIPS 204 seed `ξ`, can sign and submit a `Revoke` event (§§4.1, 7.3) to permanently revoke `id` without publishing secret key material to the log. A first valid revocation is terminal even without any prior publication.

### 2.5 Known limitations

**Replication and lookup costs**

- **Directory replication.** Each directory server downloads the whole history and replays it once for all its clients. Running one locally incurs the same cost. At four rotations per year each encryption-enabled identity adds `4 × 8,861 = 35,444` event bytes per year. The estimates below count rotations alone, excluding initial publications, checkpoints, proofs and retries.

  | Active identities | Average per directory server per day | Per directory server per year | Bootstrap after three years |
  |---:|---:|---:|---:|
  | 1,000 | 97 KB | 35.44 MB | 106.33 MB |
  | 10,000 | 971 KB | 354.44 MB | 1.06 GB |
  | 10,000,000 | 971 MB | 354.44 GB | 1.06 TB |

- **Incremental replay.** A directory fetches only new events. An advance of up to 256 events takes one event request with no proof. For larger advances, compact extensions authenticate each batch against the same target (§6.4). Retrying an interrupted batch requires at most 256 events. For a bootstrap of 120 million events without retries, proofs add about 30 MB if the directory retains the outstanding roots between batches and about 511 MB if it discards them after every batch (§10.3).
- **Bucket costs.** With uniformly distributed fingerprints, 10 million active encryption keys, 100 million revoked identities and no other histories give `b = 18` and about 420 records per bucket. Under the recommended schedule (§10.3), a cold read of 38 keys and 382 revocations without retries takes at most 3,185,102 bytes including progressive proofs, about 319 MB for 100 such buckets. A separate group proof can expose a lone history’s fingerprint and position (§2.3). It covers 32 buckets in at most 3,809 bytes at this depth. Quarterly rotations alone average 0.42 changes per bucket per day. The split rule bounds the mean population below 800 leaves (§4.2). Individual buckets can be much larger, increasing the cost of both contact and owner refreshes.

**Availability and monitoring**

- **Availability.** Witnesses directly validate new batches without storing the full history. A lagging witness depends on the log supplying a certificate for the requested base and the roots needed to extend its frontier. Thin clients depend on the directory server supplying the checkpoint and, for any advance from the pin or genesis, the frontier extension. Certification gives no guarantee of continuing access to events, bucket records or owner histories. An unavailable directory can be replaced by another configured directory server for the same log, subject to §8.1.
- **Log censorship.** Neither frontier extension nor witness validation can force a malicious log operator to admit a submitted event (such as `Revoke`). Because `Revoke` is self-contained and carries no log identifier, users can distribute a censored `Revoke` safely out of band for direct local import (§§4.3, 8.1) without disclosing any secret key material.
- **Owner monitoring.** A valid signature cannot reveal whether someone hijacked the owner’s signing device. An attacker could rotate to a key they control and then restore the owner’s key before the next audit. Detecting the intervening exposure requires the owner or a monitor to check every publication against the local authorization history (§8.2.2). Without a backup of this history, a recovering owner cannot distinguish authorized rotations from attacker insertions (§10.4).
- **Client staleness and eclipse.** A log, directory server or cache can replay a still-recent quorum to selected clients. A thin client sees the checkpoint served by its directory server, which can lag the log (§6.4). Even if that directory fails before serving any bucket or audit data, a replacement must have reached the client’s pin. Clients rely on the directory to relay the checkpoint and its cosignatures. They never query witnesses for progress or signatures. After the bound in §2.3, withholding a quorum-backed advance prevents another `Verified` sync on the older prefix. Expiry cannot distinguish withholding from an outage or clock error. A censoring log can keep renewing its current checkpoint indefinitely if it never submits an advance to a quorum.
- **Revocation delay.** A stale, valid checkpoint can still deliver revocations. A client that misses a rotation or revocation during the replay window can continue using old keys until it syncs again, potentially much longer than five minutes. An identity is `Unchecked` before its first verified observation unless revocation evidence takes precedence (§8.2). Revoked records in both contact and owner refreshes carry the signed `Revoke`. For tracked contacts and own identities, a verified certificate immediately establishes `Revoked` and survives a failed refresh. Explicitly imported revocations apply even to untracked identities.

**Privacy, timing and side channels**

- **Public activity.** Events carry no human-readable names or timestamps. The log reveals event order, each identity’s sequence of key changes and revocations. Cosignatures expose each signer's observation time, including during idle periods. Fetching `/events/{start}/{end}` over direct HTTPS reveals the directory server’s IP address, synchronization time, exact requested intervals and retries to the log or CDN. The first interval exposes the starting position and target size. Submissions from the same IP can be linked to those syncs (§10.5). A witness’s `409` response discloses its exact durable size to the caller, including progress it has yet to sign. The exchange carries no contact queries. Clients never call the witness signing endpoint.
- **Server timing.** Remote timing resistance depends on constant-time execution within each signing iteration, fresh hedged randomness and witness response caching (§§6.2, 9). Observers can still distinguish public validation stages and cache hits. The threat model excludes local and physical side channels and client timing (§2.2).
- **Receiver exposure.** Implementations MUST report a revoked sender only to the local user and only after the authentication checks in §8.3, item 2. Remote callers MUST receive at most a single opaque rejection. Even with opaque errors and separate queues, a peer can submit padded probes of at least 8.25 MiB and observe the extra work of a failed search, up to `4,096 · K` decapsulations for `K` local receiver pairs. Decryption targets offline, user-initiated or batch workflows. Automated receivers accepting untrusted inputs forfeit recipient privacy unless every message is paced to worst-case rejection work ([MESSAGES.md](MESSAGES.md) §§2.2, 2.5).

**Event and key semantics**

- **Revocation and archives.** Witness timestamps do not date messages or detached signatures. Once an identity is revoked, clients reject even its earlier messages and detached signatures as evidence of authorship. A local user can still recover plaintext under §8.3, item 2. Archival verification requires independent evidence such as a receipt pinned before revocation or an external timestamp (§10.4). A compromised signer could misstate a revocation reason and a pre-generated certificate cannot anticipate one. The certificate therefore carries no reason. Users pin any successor identity out of band.
- **Temporary signing access.** An honest rotation invalidates dormant `Publish` chains tied to an earlier predecessor. The trailer signature `σ_end` binds encrypted messages to their contents ([MESSAGES.md](MESSAGES.md) §5.3). An attacker with temporary signing access can still sign complete messages, detached signatures or a revocation. Any suspected signing compromise MUST trigger immediate revocation of the identity.
- **Decapsulation key compromise.** The owner deletes the compromised `dk` and publishes a fresh `ek` or retires encryption (§8.1). A third party who discovers a leaked `ML-KEM` seed without the owner’s signing key cannot update or remove the corresponding `ek` on the log.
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
REPLAY_WIDTH          = 256      ; event limit per log read and alignment for long replays
MAX_WITNESSES         = 256      ; maximum number of keys in the pinned witness policy
WITNESS_MAX_AGE       = 300      ; maximum cosignature age in seconds at client commit
WITNESS_RENEWAL       = 60       ; renewal and witness response cache interval in seconds for an unchanged body
SPLIT_THRESHOLD       = 800      ; split when N reaches this value times 2^b
MAX_BATCH_BYTES       = 67108864 ; entire CosignRequest, including any catch-up proof
MAX_PREFIX_BITS       = 55       ; smallest b with 2^64 − 1 < SPLIT_THRESHOLD · 2^b

; Domain-separation helpers (reusing MESSAGES.md §3.1)
Label(purpose)        = NAME ‖ "-v1 " ‖ purpose
pkh_mldsa(vk)         = SHA-512(NAME ‖ " hash:mldsa-key" ‖ vk)   ; unversioned, identical to MESSAGES.md §4.2
pkh_kem(ek)           = SHA-512(NAME ‖ " hash:kem-key"   ‖ ek)   ; unversioned, identical to MESSAGES.md §4.2
```

All `purpose` strings extend the pairwise prefix-free `<role>:<name>` hierarchy of [MESSAGES.md](MESSAGES.md) §3.1 and are pairwise prefix-free with every label in [MESSAGES.md](MESSAGES.md). Let `C = 216 + 8·b` be the checkpoint body length (§6.1). The four `ML-DSA-87` signing roles (revocation, log, witness and publication) sign transcripts of `64`, `C`, `8 + C` and `201` bytes. Their pure-mode SHAKE256 `μ` input lengths are `160`, `316 + 8·b`, `321 + 8·b` and `298` bytes. For `0 ≤ b ≤ 55` these sets are pairwise disjoint and exclude the `μ` lengths `198` and `423` of [MESSAGES.md](MESSAGES.md) and the `33`- and `1,600`-byte SHAKE256 inputs of `ML-KEM-1024` ([MESSAGES.md](MESSAGES.md) §B.4).

| Primitive | Label expression | Purpose |
|---|---|---|
| SHA-512 | `NAME ‖ " hash:mldsa-key"` | Verification-key hash `pkh_mldsa(vk)` for user identities (`id`), `log_vk`, and `witness_vk` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `NAME ‖ " hash:kem-key"` | Encapsulation-key hash `pkh_kem(ek)` (unversioned, [MESSAGES.md](MESSAGES.md) §4.2) |
| SHA-512 | `Label("hash:tlog:empty")` | Empty tlog root `TLogEmpty` (§5) |
| SHA-512 | `Label("hash:tlog:leaf")` | Tlog event leaf hash `TLogLeaf` (§5) |
| SHA-512 | `Label("hash:tlog:node")` | Tlog internal node hash `TLogNode` (§5) |
| SHA-512 | `Label("hash:dir:empty")`, `Label("hash:dir:leaf")`, `Label("hash:dir:node")` | Empty directory leaf, raw populated directory leaf and internal node (§5.1) |
| SHA-512 | `Label("hash:dir:singleton")` | Bind a singleton to its full fingerprint (§5.1) |
| SHA-512 | `Label("hash:dir:ranked")` | Bind the second and third positions of a ranked node (§5.1) |
| SHA-512 | `Label("hash:audit:start")`, `Label("hash:audit:step")` | Per-identity history (§5.2) |
| ML-DSA | `Label("sig:key:publish")` | `Publish` signature context (§4.1) |
| ML-DSA | `Label("sig:key:revoke")` | `Revoke` signature context (§4.1) |
| ML-DSA | `Label("sig:log:checkpoint")` | Log operator checkpoint signature context (§6.1) |
| ML-DSA | `Label("sig:log:witness")` | Timestamped witness cosignature context (§6.1) |

Notation follows [MESSAGES.md](MESSAGES.md) §§3.1, 4.1.

- `|x|` counts bytes in a byte string or elements in a set. Indices and offsets start at zero. `x[a..b]` and `[a, b)` exclude `b`. `x[a..]` runs to the end. `a..=b` includes `b`.
- A log index `j` identifies the event at **position** `j + 1`, the first log size that includes it. A position of zero denotes no event. A change at position `M` is covered by a checkpoint of size `s` exactly when `M ≤ s` on the same history.
- `u8`, `u16`, `u32` and `u64` are big-endian unsigned integers. `‖` denotes concatenation.
- `popcount(x)` is the number of `1` bits in the unsigned integer or byte string `x` (`0 ≤ popcount(x) ≤ 64` for `u64`).
- `0^n` denotes `n` zero bytes.
- Length calculations use exact integers. Implementations MUST check bounds and prevent overflow and underflow before using lengths for allocation, indexing, or I/O.
- Imperative statements of the form "Require `X`" mean implementations MUST verify `X` and reject/fail if `X` does not hold.
- **ML-DSA-87.** `ML-DSA-87.Sign(sk, M, ctx)` MUST use the hedged pure variant of FIPS 204 Algorithm 2 (`ML-DSA.Sign`) with 32 bytes of fresh randomness `rnd ← RBG(32)` on every call (§9). `ML-DSA-87.Verify(vk, M, σ, ctx)` is FIPS 204 Algorithm 3 (`ML-DSA.Verify`).
- **Time.** Encode each `timestamp` as a `u64` count of whole Unix seconds since 1970-01-01 00:00:00 UTC, excluding leap seconds. Compare timestamps before subtracting and use checked arithmetic. An unavailable or unrepresentable clock reading MUST NOT be replaced with a default time.

### 3.2 Sizes

In the checkpoint and witness sizes below, `C_base` and `C_target` use the depths of their respective bodies. `B` is the signer bitmap length, `s` counts signatures (§6.1) and `r` counts subtree roots in a frontier extension (§5).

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
| `checkpoint_body` | `C = 216 + 8·b` (216–656) |
| Witness signing transcript (`u64(timestamp) ‖ checkpoint_body`) | `8 + C` |
| `CosignResponse` (§7.4) | 4,635 (`8 + 4,627`) |
| `WitnessedCheckpoint` (§6.1) | `C + 4,627 + B + 4,635·s` (at most 1,191,875) |
| Catch-up proof (§7.4) | `8 + C_base + 4,627 + B + 4,635·s + 64·r` |
| `CosignRequest` (§7.4) | `4,636 + C_target` header (4,852–5,292), at most `MAX_BATCH_BYTES` in total |
| Compact extension | `64·r` (at most 8,064) |
| Map summary / additional pair for a ranked node | 72 / 16 |
| Bucket group proof (§5.3) | At most 6,547 (`50 × 74 + 31 + 32 × 88`) |
| Directory value `V` (absent / signing only / encryption enabled / revoked) | 1 / 81 / 145 / 81 |
| Prior leaf for a witness (empty / history only / signing only / encryption enabled / revoked) | 8 / 73 / 153 / 217 / 153 |
| Witness multiproof including prior leaves (§5.3) | At most 38,122 per distinct target |
| Owner history record including length and index (§7.5) | 7,305 or 8,873 for `Publish`, 7,232 for `Revoke` |
| Bucket record before proof (history only / signing only / encryption enabled / revoked) | 129 / 7,365 / 8,933 / 7,300 |
| Progressive proof from depth `h` to `e` (§5.3) | `2 + ceil((e − h) / 8)` plus 72 per nonempty sibling, at most 36,930 |
| Event response (§7.2) | `m` raw events and `64·r` proof bytes, at most 2,275,968 (`256·8,861 + 118·64`) |

## 4. Key events and state machine

Replaying the ordered **key events** determines the public directory and owner histories. Each event `ev` begins with a one-byte type tag and embeds the 2,592-byte `ML-DSA-87` verification key `vk` at `ev[1..2593]`. Events carry no log identifier, timestamp, revocation reason or freeform metadata. Derive the fingerprint from the embedded key.

```
event_id(ev) = pkh_mldsa(ev[1..2593])
```

### 4.1 Event wire formats and standalone verification

A **standalone-valid** event passes the format and cryptographic checks below, independently of log state. Whether it changes the directory entry depends on §4.2.

**Event boundaries.** A tag of `2` selects a 7,220-byte `Revoke`. For tag `1`, read `has_ek` at offset 2,665. Values `0` and `1` select a 7,293-byte or 8,861-byte `Publish`, respectively. Reject any other tag or flag. In a stream of raw events, consume exactly that many bytes per event. For a single event or a length-delimited frame, implementations MUST reject truncation and trailing bytes.

#### Tag `1`: `Publish` (`7,293` or `8,861` bytes)

A `Publish` proposes a change at sequence number `seq`. An effective publication with `has_ek = 1` sets the identity’s active encapsulation key to `ek`. An effective publication with `has_ek = 0` registers a signing-only identity or retires encryption without revoking the identity.

```
Publish (has_ek = 0, 7293 B) = u8(1) ‖ vk(2592) ‖ u64(seq) ‖ prev_hash(64) ‖ u8(0) ‖ σ(4627)
Publish (has_ek = 1, 8861 B) = u8(1) ‖ vk(2592) ‖ u64(seq) ‖ prev_hash(64) ‖ u8(1) ‖ ek(1568) ‖ σ(4627)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `1` |
| 1 | 2592 | Identity verification key `vk` |
| 2593 | 8 | Proposed sequence number `u64(seq)` |
| 2601 | 64 | `prev_hash`, zero at sequence zero, otherwise the claimed hash of the preceding effective `Publish` for this identity |
| 2665 | 1 | Encapsulation-key presence flag `u8(has_ek)` (`0` = `None`, `1` = `Some(ek)`) |
| 2666 | 0 or 1568 | Encapsulation key `ek` (present iff `has_ek = 1`) |
| 2666 or 4234 | 4627 | Signature `σ` |

**Standalone verification**

1. Require tag `1`, a valid `has_ek` and the exact event length for that flag.
2. If `seq = 0`, require `prev_hash = 0^64`.
3. If `has_ek = 1`, require `ek` (`ev[2666..4234]`) to pass the FIPS 203 §7.2 encapsulation-key check ([MESSAGES.md](MESSAGES.md) §4.1) and set `ek_hash = pkh_kem(ek)`. Otherwise set `ek_hash = 0^64`.
4. Compute `id = pkh_mldsa(vk)` and require `ML-DSA-87.Verify(vk, id ‖ u64(seq) ‖ prev_hash ‖ u8(has_ek) ‖ ek_hash, σ, ctx=Label("sig:key:publish"))`.

The fixed 201-byte signing transcript includes the encapsulation key hash so hardware tokens can sign it without processing the full event. Replay checks the predecessor against the preceding effective publication (§4.2).

#### Tag `2`: `Revoke` (`7,220` bytes)

A `Revoke` permanently revokes `id = pkh_mldsa(vk)`. Omitting `seq` and `prev_hash` lets the owner prepare a certificate at identity creation that remains valid after any number of rotations.

```
Revoke = u8(2) ‖ vk(2592) ‖ σ(4627)
```

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | Tag `2` |
| 1 | 2592 | Identity verification key `vk` |
| 2593 | 4627 | Signature `σ` |

**Standalone verification**

1. Require exact length `7,220` bytes and tag `2`.
2. Compute `id = pkh_mldsa(vk)` and require `ML-DSA-87.Verify(vk, id, σ, ctx=Label("sig:key:revoke"))`.

### 4.2 Deterministic state machine

**Admission.** The log server MUST verify §4.1 before appending. It MUST NOT require a particular prior identity state. In particular, anyone may submit a valid `Revoke` for an unpublished identity. Admission controls (§10.1) can limit service. Retries of an admitted event with identical bytes are idempotent (§7.3). Independently generated signatures can give two events with the same fields different leaf hashes.

**Reduction.** During checkpoint construction, direct witness validation and directory replay, process events in increasing global log index `j`. Start at genesis with an empty authenticated map, `N = b = 0` and no split positions. To extend a checkpoint, use its authenticated leaves, its count `N` of identities with nonempty histories and its split list (§§5.1, 6.1). Derive the bucket depth `b` from `N`.

If any event fails §4.1, reject the entire proposed checkpoint. For each valid `ev`, look up the current directory entry for `id = event_id(ev)`, including the effects of earlier events in the same batch. An event is **effective** exactly when it matches a row below. A missing entry means `Absent`. Compare optional keys by presence and, when present, compare `pkh_kem(ek)` with the hash in the active entry.

| Prior directory entry | Event and condition | New directory entry |
|---|---|---|
| `Absent` | `Publish` with `seq = 0` | `Active` |
| `Active` with sequence `s` and leaf hash `p` | `Publish` with `seq = s + 1`, `prev_hash = p` and a changed optional key | `Active` |
| `Absent` | `Revoke` | `Revoked` |
| `Active` | `Revoke` | `Revoked` |

Every other case leaves the directory value `V` unchanged. This includes a missing predecessor, a competing publication at an occupied sequence, consecutive equal keys (including `None`), a repeated event at the same state, and every event following `Revoked`. Only consecutive reuse is tested here. Honest publishers still generate fresh keys (§2.4). Evaluate each occurrence once in log order. Later events never cause a previously ineffective occurrence to be reconsidered. Deduplication is an admission rule. If a faulty log records identical bytes at two indices, evaluate each occurrence against the directory entry immediately before that occurrence.

Each effective event sets the directory entry’s index to `i = j` and leaf hash to `h = TLogLeaf(ev)`. The identity’s lifetime count `c` starts at zero for `Absent` and increases by one on each effective event. An active entry takes its sequence and optional key hash from the `Publish` and has `c = seq + 1`. A revoked entry stores `c = 1` for a direct revocation or `c = s + 2` when revoking sequence `s`.

**Audit history.** Every occurrence contributes a log leaf. Every standalone-valid `Publish` and the first effective `Revoke` for each identity also append to that identity’s history (§5.2). Each append updates the history head and sets `M = j + 1`, including for an **ineffective publication** that leaves `V` unchanged. A repeated revocation leaves the entire map unchanged. Local out-of-band certificates take precedence for use (§8) and never alter replay.

**Population and splits.** Count each identity once, on its first history append, even if `V` stays `Absent`. Later activation, rotation and revocation of that identity leave `N` unchanged. Never delete a leaf. Choose the smallest nonnegative `b` with `N < SPLIT_THRESHOLD · 2^b`. Apply each append to the bucket at the depth in force **before** the event (§5.1). For a first append increment `N`. If it reaches `800 · 2^b`, increment `b` and append `split[b] = j + 1`. All buckets split together at 800, 1,600, 3,200 and so on. A split changes no node. Use exact comparisons even when the threshold exceeds `u64`.

**Batched reconstruction.** Implementations may defer map hashing until the end of a batch. Apply every transition, history append, rank update and split in log order, including repeated changes to one identity. A repeated revocation still consumes a log index. Hash each changed leaf in its final state and reconstruct the affected paths once from the bottom up, preserving untouched summaries. Every checkpoint must be independent of batch boundaries.

### 4.3 Out-of-band text encodings

The wire protocol uses raw binary events and keys. The following encodings apply to text exchanged on the command line, in backups or out of band.

- An identity `id = pkh_mldsa(vk)` (`64` bytes) is encoded as `128` lowercase ASCII hexadecimal characters (`0–9`, `a–f`). Decoders MUST reject wrong lengths, uppercase letters, whitespace, or non-hex characters.
- A pre-generated or out-of-band `Revoke` certificate (`7,220` bytes, tag `2`) is encoded as unpadded URL-safe Base64 ([RFC4648, §5], alphabet `A–Z`, `a–z`, `0–9`, `-`, `_`, no `=` padding, exact length `9,627` characters). Decoders MUST reject non-canonical trailing bits, padding, or unexpected characters.

## 5. Transparency log

The transparency log (`tlog`) is an append-only Merkle tree over the ordered events `ev_0, …, ev_{tree_size−1}`. It uses the compact tree shape of [RFC9162, §2.1.1] and [MESSAGES.md §3.3](MESSAGES.md#33-salted-compact-merkle-tree). Its hash inputs are defined below.

```
TLogEmpty       = SHA-512(Label("hash:tlog:empty"))
TLogLeaf(ev)    = SHA-512(Label("hash:tlog:leaf") ‖ ev)
TLogNode(l, r)  = SHA-512(Label("hash:tlog:node") ‖ l ‖ r)
```

- For `tree_size = 0`, `log_root = TLogEmpty`.
- For a subtree of `m = 1` event `ev_i`, the subtree hash is `TLogLeaf(ev_i)`.
- For a subtree of `m > 1` events, let `k` be the largest power of two strictly less than `m`. Split into the first `k` events and the remaining `m − k` events, and combine their subtree hashes with `TLogNode(left, right)`.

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

**Frontier extension.** Thin clients (§8.2), witnesses catching up (§6.2) and replicating directories (§6.4) use the same compact cover of an interval. At each position take the largest aligned power-of-two subtree that fits entirely in the remaining interval. At size zero every subtree size is aligned. The two sizes determine all heights, positions and the number `r` of roots. No heights or counts travel with the roots.

A `u64` interval needs at most 126 roots. For a cover with multiple roots, split at the interior position divisible by the largest power of two, `2^h`. The left part is a suffix of an aligned block of that size and the right part is a prefix of the next block. Each full block needs one root. Each proper part needs at most one root at each height below `h`, hence at most 63. The interval `[1, 2^64 − 1)` attains the bound.

When extending a retained checkpoint `old`, the verifier MUST check `FrontierRoot(F) = old.log_root` before calling `ExtendFrontier` at `old.tree_size`. During directory replay the starting frontier for this calculation includes the candidate events (§6.4). In both cases check the result against the signed target.

```
ExtendFrontier(size, F, target, next_root):
  n = target.tree_size
  Require size ≤ n
  Require len(F) = popcount(size)
  F′ = copy of F
  while size < n:
    h = largest integer in 0..=63 with 2^h ≤ n − size and size mod 2^h = 0
    root = next_root(size, h)
    (F′, size) = FrontierAppend(F′, size, h, root)
  Require size = n and len(F′) = popcount(n)
  Require FrontierRoot(F′) = target.log_root
  return F′
```

**Supplying roots.** For a thin client the configured directory returns exactly these `r` ordered roots in `GET /extension/{old}/{new}` (§7.5). For a witness the log computes the same roots locally and includes them in the catch-up proof (§7.4). For directory replay the log supplies roots after the events in each response (§7.2). The directory combines them with any retained roots for the rest of the interval (§6.4). Consume one 64-byte root per `next_root` call and reject missing or extra bytes. For `[10,000, 10,230)` the subtree sizes are 16, 32, 64, 64, 32, 16, 4 and 2.

For example, at size 13 the frontier covers subtrees of sizes 8, 4 and 1. To reach 24, append the roots for `[13, 14)`, `[14, 16)` and `[16, 24)`. The resulting frontier covers `[0, 16)` and `[16, 24)`.

**Authentication during replay.** At tree size `p`, the directory’s frontier covers the events in `[0, p)`. The compact cover of `[p, t)` supplies the roots still needed to reach target size `t`. Use `ExtendFrontier` to check the target, keeping the original frontier at `p`. Advance the replay position only by appending actual events, one at a time at height zero.

### 5.1 Authenticated directory

One sparse binary tree of maximum depth 512 commits to the current directory entries and audit histories for a log prefix. The path is the 512 bits of `id`, most significant bit first, left for zero. Depth `d` counts bits consumed. A bucket covers all histories extending a prefix of exactly `b` bits (§4.2). Let `H = SHA-512`.

For each fingerprint, `V` encodes the **directory entry** or its absence. For a present entry, `i` and `h` are the index and leaf hash of the effective event. The lifetime count `c` is implicit for an active entry (§4.2). All fields have fixed lengths for their tag. A revoked directory entry keeps the hash and index of its first effective revocation permanently.

```
Absent                    u8(0)
Active(seq, None, h)      u8(1) ‖ u64(i) ‖ u64(seq) ‖ h
Active(seq, Some(ek), h)  u8(2) ‖ u64(i) ‖ u64(seq) ‖ h ‖ pkh_kem(ek)
Revoked                   u8(3) ‖ u64(i) ‖ u64(c) ‖ h
```

**Combined leaf.** The map has one leaf per nonempty history. It commits to `V`, the 64-byte history `head` (§5.2) and the position `M` of the last history append. The effective event can predate that append.

| History | Directory value | Position and head |
|---|---|---|
| Empty (missing leaf) | `Absent` | `M = 0`, `start(id)` |
| Only ineffective publications | `Absent` | `1 ≤ M ≤ tree_size`, history head |
| At least one effective event | `Active` or `Revoked` | `1 ≤ c ≤ i + 1 ≤ M ≤ tree_size`, history head |

Require these bounds for every decoded leaf. For example, an identity whose only publication has sequence 7 has a history but no effective key. It contributes to `N` and appears in the bucket.

Every subtree has a 72-byte summary `D = u64(last_modified) ‖ digest`. For a singleton `last_modified = M`. At an internal node it is the greatest position in the subtree. For `d < 512`, derive `D_empty[d]` by applying the ordinary rule to two copies of `D_empty[d + 1]`. For `M > 0`, `D_leaf` is the raw leaf summary and `D_singleton` is its subtree commitment, even at depth 512. `L` and `R` below are complete child summaries. `D_root` is the complete depth-zero summary.

```
D_empty[512] = u64(0) ‖ H(Label("hash:dir:empty"))
D_leaf       = u64(M) ‖ H(Label("hash:dir:leaf") ‖ id ‖ V ‖ head)
D_singleton  = u64(M) ‖ H(Label("hash:dir:singleton") ‖ id ‖ D_leaf.digest)
M_node       = max(L.last_modified, R.last_modified)
content      = H(Label("hash:dir:node") ‖ u16(d) ‖ L ‖ R)
ordinary     = u64(M_node) ‖ content
ranked       = u64(M_node) ‖ H(Label("hash:dir:ranked") ‖ content ‖ u64(p₂) ‖ u64(p₃))
```

**Adaptive singletons.** Count every nonempty history, including revoked and history-only identities. For each such `id`, let `unique` be one plus the longest common prefix length in bits with any other such identity, or zero if alone. Define

```
min_depth(M) = 1 + count(k in 1..=b with split[k] < M)
terminal = max(unique, min_depth(M))
```

Starting at the root, use `D_empty[d]` for an empty prefix. If the prefix covers one history and `d ≥ min_depth(M)`, stop and use `D_singleton`. Otherwise form an internal node from both children, even when only one child is populated. This retains every required rank and every unary step above multiple histories. A new identity sharing a singleton’s prefix expands that path through the first differing bit, preserving the old singleton commitment. A later append to a lone history can extend its path to retain a new rank.

The split comparison is strict. A split at `M` leaves that history’s minimum depth unchanged, as it does for every earlier history. If a singleton ends above bucket depth, the bucket containing its fingerprint inherits its summary. Every other bucket below that terminal has summary `D_empty[b]`.

**Ranked nodes.** Derive `split[0] = 0` and `split[b + 1] = tree_size` locally. The checkpoint carries `split[1..=b]` (§6.1). An internal node at depth `d` is ranked exactly when

```
d ≤ b and split[d] < M_node ≤ split[d + 1]
```

All other internal nodes are ordinary. For a ranked node take the three largest current leaf positions in its subtree strictly above `split[d]`, in descending order, padding on the right with zeros. Each identity contributes at most once. The first position `p₁` equals `M_node`. A zero in a later slot means that no further position qualifies. A leaf last modified at or before the split may still occupy that rank in the bucket. The maximum always covers **all** leaves.

For incremental maintenance at depth `b`, start with the current bucket’s populated positions or an empty list if ordinary. On each history append remove the identity’s previous position if present, prepend the new position, retain the first three and pad with zeros. Use the leaf immediately before this event, including earlier changes in the same batch. Recompute the path to the root, allowing deferred hashing as in §4.2. Repeated revocations do nothing to the map.

Apply the split rule **after** updating the path. If position `s` triggers a split, a ranked parent retains its digest. Each new bucket starts ordinary with maximum at most `s`. Its first later append while at that depth makes it ranked and makes all ancestors on its path ordinary. A node still ranked above the current buckets authenticates its historical positions for proofs only. At most one node per path is ranked because the maximum of a descendant cannot exceed that of its ancestor and deeper intervals start later.

**Bucket order.** Order the leaves of a bucket by strictly decreasing `M`, including histories with no effective entry. Positions are unique because a log event concerns one identity. The bucket maximum and any additional positions authenticated for that bucket can guide reads (§10.3). A ranked ancestor’s positions do not describe the child’s ranks. The bucket version is the digest of its summary.

### 5.2 Owner audit histories

The history for `id` is the subsequence specified by §4.2 in increasing global index order. Start at `start(id)`. At each included index `j`, replace the head by `step(head, j, ev_j)` and set `M = j + 1`. Only the first effective revocation is needed to reproduce the terminal state. Every later publication still extends the history.

```
start(id)       = H(Label("hash:audit:start") ‖ id)
step(head,j,ev) = H(Label("hash:audit:step") ‖ head ‖ u64(j) ‖ TLogLeaf(ev))
```

An owner verifies a history suffix from its previously completed head through the target head (§8.2.2). The per-identity chain and the effective entry share the leaf in §5.1. The map has no separate leaf for an empty history.

### 5.3 Authentication paths and multiproofs

**Witness and group targets.** Derive `q` distinct paths in increasing binary order before reading the traversal.

- For a witness update, take the full 512-bit fingerprints of the affected identities from the verified events. A history-only prior counts as present. Read all prior leaves in target order (§6.2). Use the durable base checkpoint’s size and split history.
- For a bucket group, take `g = max(0, b − 5)`. The first `g` bits of the selected bucket identify the group. Target all `q = 2^(b − g)` prefixes of length `b` extending that group prefix. Initialize their summaries to `D_empty[b]`.

**Traversal.** Visit the root first. Each prefix covers the targets extending it. At a prefix covering no target read a tagged sibling, either EMPTY or OPAQUE. At a group target of depth `b` read an **untagged** 72-byte summary and any applicable rank pair as specified below. This is the entire proof at `b = 0`. At every other targeted prefix read a tag. Stop at the first empty subtree, eligible singleton or group target. The tag occupies one byte.

| Tag | Meaning | Payload and checks |
|---|---|---|
| 0 | EMPTY | No payload. Use `D_empty[d]`. Every covered witness prior must be empty. |
| 1 | OPAQUE | Untargeted nonempty sibling only. Read its 72-byte complete summary, except at depth 512 where the path gives the full fingerprint. There read its 72-byte raw leaf summary and derive `D_singleton` once. Never read a pair here. |
| 2 | BRANCH | Targeted prefix at `d < 512`. Visit left then right, then read any applicable rank pair. Require a nonzero reconstructed maximum. |
| 3 | MATCH | Witness only, with exactly one covered prior having a history. Use its fingerprint and raw leaf summary. All other covered targets are absent. No payload. |
| 4 | DISPLACED | Read a 64-byte fingerprint and its 72-byte raw leaf summary. Require the fingerprint to extend this prefix. For witnesses require all covered priors empty and the fingerprint distinct from every target. |

For MATCH and DISPLACED require `1 ≤ M ≤ tree_size` and `d ≥ min_depth(M)`. Derive `D_singleton` once (§5.1). In a group proof a DISPLACED singleton encountered before depth `b` supplies that summary to the one covered bucket containing its fingerprint. Leave all others empty. If the fingerprint does not extend the group prefix, all requested buckets are empty. Pass the singleton itself upward from its actual terminal depth.

Reject a BRANCH at depth `d` with one empty child and one explicit singleton if `d ≥ min_depth(M)` for that singleton. MATCH and DISPLACED always identify singletons. OPAQUE does so only at depth 512. An untagged bucket summary alone cannot establish that a subtree contains exactly one history.

**Rank pairs.** At each BRANCH derive the maximum and `content` from the completed children. At an untagged group target read `u64(last_modified) ‖ content`, where for an unranked target the second field is its final digest, including for an empty subtree or singleton. Determine rank from the maximum, depth and signed split history (§5.1). Immediately after the children or target fields, read `u64(p₂) ‖ u64(p₃)` only if ranked. This gives left-to-right postorder. Require strictly decreasing positive positions above `split[d]` starting with the maximum, followed only by zeros. Reject nested ranked nodes on an opened path. Compute the §5.1 digest and pass the complete summary upward.

For every summary require `last_modified ≤ tree_size` and the canonical empty summary exactly when the maximum is zero. Reject unknown or misplaced tags, explicit empty siblings, inconsistent priors, missing or extra data and any failure to match the entire checkpoint root summary. Use bounded traversal state even for 512-bit paths.

**Witness size.** With `B` branches, `S` opaque siblings, `D` displaced terminals and `R` rank pairs, there are `2B + 1` tagged visits because each branch has two children. The proof including priors takes exactly

```
sum(prior lengths) + 2B + 1 + 72S + 136D + 16R
```

A present target costs at most `512 × 74 + 1 + 16 + 217 = 38,122` bytes, allowing one branch tag and one tagged nonempty sibling per step, MATCH, one pair and the largest prior. A displaced fingerprint can share at most 511 bits with an absent target, costing at most `511 × 74 + 137 + 16 + 8 = 37,975`. EMPTY costs less. Sharing branches and terminals only reduces the sum of individual allowances, so `38,122q` bounds the total.

**Group size.** Allow 74 bytes per step above the group, `q − 1` branch tags inside it, `72q` target bytes and at most `16q` rank bytes since each path crosses at most one ranked node. An early DISPLACED costs 137 bytes and replaces at least two targets and a branch worth 145 bytes before ranks. The bound is `74g + (q − 1) + 88q` bytes.

**Progressive openings.** Start from an authenticated bucket summary and the scheduling positions verified above. Maintain the nonempty unopened subtrees of the bucket, initially the bucket itself if nonempty. Keep each subtree’s prefix, depth and complete summary. Process each record in the order specified by §7.5.

1. Select the subtree with the greatest `last_modified`. Let its depth be `h` and its maximum be `M`. Require `1 ≤ M ≤ tree_size`. The last history index is `M − 1`. Decode the record, derive its fingerprint and require it to lie in that subtree.
2. Read a big-endian `u16(e)` terminal depth. Require `h ≤ e ≤ 512` and `e > h` for a ranked starting node. Read `ceil((e − h) / 8)` bitmap bytes, most significant bit first, then one complete 72-byte sibling summary per set bit, in order. Visit siblings along the fingerprint path from `h` to `e` in left-first depth-first order. A left sibling precedes descent into the right child. A right sibling follows return from the left child. A zero bit means `D_empty` at the sibling depth. Require zero padding, nonzero transmitted maxima and complete final digests even at depth 512. Derive `D_singleton` from the record, `M` and the supplied head. Reconstruct from depth `e` to `h`, using the already verified pair for a ranked bucket root. All deeper nodes are ordinary. No pair occurs in this stream. Require `e` to equal the greatest of `h`, the deepest nonempty sibling depth (if any) and `h + 1` if the starting node is ranked.
3. Recompute and match the entire selected summary. Immediately apply the owner position test (§8.2.2) to an authenticated local identity. Require strictly decreasing leaf positions and agreement with each known scheduling position. Require every nonempty sibling maximum to be strictly below `M`. Reject duplicate leaf positions, duplicate fingerprints and inconsistent paths.
4. Replace the selected subtree with its nonempty path siblings. Require the next maximum to match any known next rank. Exhaustion with a populated rank still outstanding is invalid. Carry this state across batch boundaries.

This traversal also determines each proof at the server, independently of client coverage. Only subtrees inside the bucket participate in ordering and exhaustion. With `s` nonempty siblings the proof takes `2 + ceil((e − h) / 8) + 72s` bytes. Since `s ≤ e − h ≤ 512`, the maximum is `2 + 64 + 512 × 72 = 36,930`. At `h = e`, including depth 512, read exactly two bytes.

## 6. Checkpoints and validating witnesses

### 6.1 Checkpoint wire format and verification

The pinned 2,592-byte `ML-DSA-87` verification key `log_vk` identifies the log. Provision the log key and witness policy out of band (§8.1). No endpoint supplies trust anchors.

```
checkpoint_body (C = 216 + 8·b bytes) =
    pkh_mldsa(log_vk)       (64)
  ‖ u64(tree_size)          ( 8)
  ‖ log_root                (64)
  ‖ D_root                  (72)   ; u64(last_modified) ‖ digest
  ‖ u64(N)                  ( 8)   ; identities with nonempty histories
  ‖ b × u64(split[d])               ; d = 1 through b in order

CosignResponse = u64(timestamp) ‖ witness_sig                    (4635 B)

WitnessedCheckpoint =
    checkpoint_body                                              (C bytes)
  ‖ log_sig                                                     (4627 B)
  ‖ bitmap                                                       (B bytes)
  ‖ s × CosignResponse
```

**Body bounds.** Read the fixed 216-byte prefix first. Require `N ≤ D_root.last_modified ≤ tree_size`. Derive `b` by §4.2 with exact arithmetic, require `b ≤ MAX_PREFIX_BITS` and read exactly `b` split positions. For every `1 ≤ d ≤ b`, `split[d]` is the log size at which `N` first reached `800 · 2^(d−1)`. Require strictly increasing positions with `800 · 2^(d−1) ≤ split[d] ≤ D_root.last_modified`. Replay checks the exact positions (§§6.2, 6.4). Require `N = 0` exactly at `tree_size = 0`. At genesis require `log_root = TLogEmpty`, `D_root = D_empty[0]`, `b = 0` and no split positions.

**Signatures.** The log computes `log_sig = ML-DSA-87.Sign(log_sk, checkpoint_body, ctx=Label("sig:log:checkpoint"))`. Binding `pkh_mldsa(log_vk)` inside `checkpoint_body` prevents cross-log replay of witness cosignatures while allowing a log operator to change its HTTPS host or CDN URL without invalidating checkpoints.

The witness chooses `timestamp` from its own clock (§6.2). It computes `witness_sig = ML-DSA-87.Sign(witness_sk, u64(timestamp) ‖ checkpoint_body, ctx=Label("sig:log:witness"))`. The witness attests that the body was its latest durable checkpoint for this log at the sampled time (see also [C2SP checkpoint cosignatures](https://c2sp.org/tlog-cosignature@v1.1.0#checkpoint-cosignatures)). It attests to standalone validity and correct reduction of the committed prefix. The witness may have accepted an earlier quorum’s validation of some or all of that prefix (§§6.2–6.3). The signature makes no promise of continued data availability.

**Common witness policy.** Every log uses one fixed policy `(S, k, f)` from genesis. The log server, every witness, every directory server and every client MUST independently pin the same set `S` of distinct witness verification keys, threshold `k` and fault bound `f`. Require each witness’s own key to belong to `S`. Bind durable state to this configuration. Use this policy for publication, catch-up, checkpoint verification and freshness. Every verifier needs the exact pinned policy, including when verifying an archived certificate. The wire format carries no policy.

Require `1 ≤ k ≤ |S| ≤ MAX_WITNESSES`, `0 ≤ f < k` and `2k − |S| > f`. Any two quorums then share more than `f` keys. Count as faulty any key compromised or subject to loss or rollback of durable state over the relevant history (§2.2). For freshness also count witnesses whose clocks may have exceeded the assumed error bound when signing. For example, `3`-of-`4` and `2`-of-`2` tolerate one faulty witness against split views. `2`-of-`3` tolerates none.

**Signer bitmap.** Sort the pinned keys by strictly increasing `pkh_mldsa(witness_vk)` bytes. The bitmap occupies `B = ceil(|S| / 8)` bytes. Assign one bit per key in that order, most significant bit first in each byte. Unused low bits of the last byte MUST be zero. The bitmap is followed by `s = popcount(bitmap)` responses, one `CosignResponse` for each set bit in that order. Their timestamps may differ. For four keys A, B, C and D in sorted order, signatures from A, B and C give `0xe0` followed by their responses in that order, for a total checkpoint length of `C + 18,533` bytes (18,749 at genesis).

A **quorum certificate** is a `WitnessedCheckpoint` passing steps 1–5 below under this policy. It binds at least `k` distinct trusted cosignatures to one exact body, regardless of their age. Different quorums may certify the same body. A certificate establishes neither freshness nor extension of a particular local checkpoint. Check those properties separately where required.

The log MUST obtain a quorum certificate before publishing any checkpoint, including genesis. Directory servers and clients MUST independently verify the certificate, even when running on the same machine. Every witness initializes at genesis (§6.2). It can then validate proposals directly (§6.2) or catch up to the already certified base supplied with a request (§§6.2–6.3).

**Witness outages.** Participants MUST NOT lower the threshold, drop witnesses or substitute another policy in response to an outage. While a new body lacks a quorum, the log continues serving the published checkpoint (§6.3). Until genesis reaches quorum, there is no checkpoint to serve (§7.2). Admission may continue (§6.3). An outage starts no new freshness interval. A valid checkpoint with too few qualifying cosignatures can still convey updates, including revocations. Clients record `NotFresh` when committing the affected bucket or owner audit (§8.2). Previously verified state remains available under local offline policy (§8.3).

**Checkpoint verification.** Verify `WitnessedCheckpoint` using the pinned `log_vk` and witness policy. For step 6, let `new` be the proposed checkpoint body and `old` the retained body with frontier `F`. On first use start with the unique genesis body and empty frontier.

1. Read the body, log signature and `B` bitmap bytes. Reject nonzero padding. Require `s ≥ k` and exactly `s` responses. The checkpoint occupies `C + 4,627 + B + 4,635·s` bytes. Reject trailing bytes in a standalone checkpoint. In a catch-up proof, the subtree roots follow immediately (§7.4).
2. Require `checkpoint_body[0..64] = pkh_mldsa(log_vk)`.
3. Require the bounds and genesis rules above.
4. Require `ML-DSA-87.Verify(log_vk, checkpoint_body, log_sig, ctx=Label("sig:log:checkpoint"))`.
5. For every set bit, use the corresponding pinned `witness_vk` and require `ML-DSA-87.Verify(witness_vk, u64(timestamp) ‖ checkpoint_body, witness_sig, ctx=Label("sig:log:witness"))` for its response. Reject any invalid signature, even after reaching quorum. Ignore age for this check.
6. Compare the new body with `old` and verify the frontier.
   - Reject `new.tree_size < old.tree_size`. At equal size require byte-identical bodies and retain `F` without requesting an extension. Cosignatures may change. Different log-signed bodies at the same size are evidence of equivocation.
   - On growth require `0 ≤ new.N − old.N ≤ new.tree_size − old.tree_size`. Require the old split list to be an exact prefix of the new one and every appended position to exceed `old.tree_size`. Require either an unchanged `D_root` and `N` or `new.D_root.last_modified > old.tree_size`.
   - For a larger tree, thin clients and witnesses catching up MUST run `ExtendFrontier` (§5), including on first use from genesis. Clients fetch the compact extension from their directory server (§7.5). Witnesses use the subtree roots in the request. Directory servers authenticate each batch against the target and replay every intervening event (§6.4). Require the resulting root to equal `new.log_root`.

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
| `halted` | Durable signing halt for this `(log_vk, witness_vk)` pair, initially false. |

Witnesses need no persistent identity database, bucket cache or history.

**Initialization and recovery.** Before initializing a `(log_vk, witness_vk)` pair, the operator MUST establish first use of that pair from provisioning evidence independent of the witness’s local state. If the pair was used or its history is uncertain, the operator MUST NOT initialize it, even at new paths. The witness MUST refuse initialization if any configured state record already exists.

Before processing requests, the witness MUST atomically persist the unique genesis body (§6.1) and empty frontier with `log_sig`, `last_signed_at` and `witness_sig` all absent. The witness constructs this state locally, even when the log has already published later checkpoints.

After a crash, recover the entire durable record, including `halted` and `last_signed_at` even when `witness_sig` is absent. If lost state or rollback cannot be ruled out, the witness MUST NOT resume signing for this log under that key. Catch-up cannot establish how far that particular key previously advanced (§10.2).

**Signing halt.** A halt survives restart, including after a failed or uncertain halt write. While halted, the witness MUST NOT install checkpoints, sign or return cached cosignatures for this pair. To resume, the operator MUST independently establish the latest durable state for the pair, then restore the entire record and clear the halt in one transaction. If that state cannot be established and restored, retire the witness key for this log.

**Request processing.** Verify the header first and apply the streaming limits in §7.4 throughout, including when skipping data. A request proposes a `target` body of size `end`. For an advance, `base` is the size of the log’s published checkpoint. Genesis and renewals, including those used to recover a missing reply, use `base = end`. The request can cover two consecutive ranges.

- The optional catch-up proof covers `[old, base)`, from the witness size assumed by the log to the certified base. The proof can accompany the first request or a retry.
- `[base, end)` contains the `n = end − base` events for direct validation. This range is empty whenever `base = end`.

**Durable writes.** Serialize commits and signing per log. Stage verification on private copies and never hold the signing lock while waiting for request bytes. Each commit MUST atomically compare the entire expected record or an equivalent generation counter, including changes due to renewal. On a race discard the stale work and reassess the request against durable state. Recover uncertain writes before proceeding.

Both catch-up and direct validation atomically install the verified `checkpoint_body`, `log_sig` and frontier `F`, clear `witness_sig` and preserve `last_signed_at`. Each installation is durable before the next step. Only the final signing step can issue a cosignature.

**Select the starting state.** Complete the header checks and preliminary size check in §7.4 before consulting durable state. If `halted` is set, return `503` immediately. Otherwise let `d` be the durable size for the verified log and compare the target first.

1. If `end < d`, return `422`. If `end = d` but the bodies differ, return `422` and alert on conflicting signed bodies.
2. For the exact durable target, retain the body and frontier. Any catch-up proof is redundant. Consume the request under §7.4 using the duplicate advance rule for `base < end` and the renewal or genesis rule for `base = end`. Only then proceed to signing.
3. For `end > d`, use the first matching row below.

| Condition | Action |
|---|---|
| `d = base` | Skip any redundant proof under §7.4 and directly validate the advance. |
| `base < d < end`, or `d < base` without a proof | Return `409` immediately after the header. |
| `d < base` with a proof | Read `u64(old)`. Return `400` for a truncated field or `old ≥ base`. Otherwise return `409` immediately if `old ≠ d`. For `old = d`, install the certified base. Then directly validate the advance or, for a renewal, require no validation data and proceed to signing. |

On an early response leave the record unchanged and stop parsing. Unread bytes cannot change the response. Every `409` carries exactly `u64(d)`.

**Install the certified base.** This step uses no clock and issues no signature.

1. Verify the embedded `WitnessedCheckpoint` under §6.1 steps 1–5. Require a certificate at exactly `base`. For renewal require its body to equal `target` byte for byte. Expired and future signatures count. The certificate MUST already have a quorum without any signature the witness is about to issue.
2. If the certificate contains this witness’s own valid signature, recheck the durable state under the lock immediately. If the certified size is still ahead, atomically set `halted` under the same lock and return `503` without waiting for the roots. Otherwise reassess from the current state. A concurrent signing can explain the signature only if the corresponding advance is already durable.
3. Apply §6.1 step 6 from the saved body and frontier to the certified base using the supplied roots. Require the certified log root. On failure leave the record unchanged. On success commit the certified body, its log signature and the extended frontier together.

**Direct validation.** For an advance from the durable base to a larger target, the log encodes the validation data in this order.

```
n × ev                                 ; raw events in consecutive log order
q × prior_leaf                        ; one per distinct identity
map_multiproof                        ; tagged traversal with rank pairs (§5.3)
```

1. Read exactly `n` raw events without length prefixes, using the tag and flag rules in §4.1 to find their boundaries. Append each `TLogLeaf(ev_j)` at height zero to a copy of the frontier with `FrontierAppend`. Require the target log root before checking any event signature or encapsulation key.
2. Verify every event under §4.1. Derive the `q` distinct fingerprints from those events alone. In increasing fingerprint order, read `u64(M)` per prior leaf. For zero use the empty leaf with no further fields. Otherwise read `V ‖ head` (§§5.1–5.2), checking `M ≤ base` and all value bounds. Authenticate the leaves together with one §5.3 multiproof against the durable base. Reject unconsumed bytes.
3. Replay the events at their actual indices in order. For each identity start from the authenticated state or its latest update in this batch. Apply §4.2 and §§5.1–5.2, including history appends with unchanged `V`, ranked positions at the pre-event depth and any split before the next event. Only authenticated targets may change. Preserve unopened sibling summaries and retain displaced singletons for expansion without changing their raw summaries. A bucket becoming ranked for the first time starts with no populated slots.
4. Require the resulting body to match `target` exactly, including the log root, complete map summary, `N` and every split position. Commit the target body, its log signature and the new frontier before signing.

A failed batch leaves the certified base in place, even when this request just installed it. Two different log-signed bodies at the same size provide evidence of equivocation. The target signature does not cover the base size, catch-up flag, proof or validation data. Invalid proof bytes alone cannot establish equivocation.

**Signing.** Under the per-log lock, return `503` if `halted` is set, including on a cache hit. Recheck that the exact target is still durable and sample the witness’s own clock. Return `503` without signing if the clock is unavailable or unreliable, or if `last_signed_at` is present and the sample precedes it.

1. If `witness_sig` is present and fewer than `WITNESS_RENEWAL` seconds have elapsed since `last_signed_at`, return `u64(last_signed_at) ‖ witness_sig` unchanged. Retries cannot extend its lifetime.
2. Otherwise sign the durable body using the sampled time (§§6.1, 9). Atomically persist `last_signed_at` and `witness_sig`. On first signing at genesis also persist the verified `log_sig`. Return `CosignResponse` only after commit. A clock or storage failure returns `503` and releases no signature. A failed signing cannot undo an installed body.

### 6.3 Checkpoint production and catch-up

**Initialization.** Before initializing a log, the operator MUST establish first use of the log key from provisioning evidence independent of the log’s local state. If the key was used or its history is uncertain, the operator MUST NOT initialize it, even at new paths. The log MUST refuse initialization if any configured state record already exists.

Start with the unique genesis body, empty frontier and empty map and histories. Durably reserve genesis before admitting events or signing. Sign the reserved body and persist the signature before requesting cosignatures. Obtain a quorum and publish genesis before advancing (§6.1). The log server keeps at most one pending checkpoint and can continue admitting events while it is pending.

**Batch budget.** Before reserving an advance, allow for the largest catch-up proof under the fixed policy (§6.1). Let `B = ceil(|S| / 8)`. Count every pinned key even if only `k` have replied. Late responses can enlarge the published certificate while the next body is pending. Allow all 126 subtree roots (§5) regardless of current witness progress. Use the maximum body length of 656 bytes for the reserved certificate and the actual target length for the header.

```
P_max = 8 + 656 + 4,627 + B + 4,635·|S| + 64·126
H_target = 4,636 + C_target
Require H_target + P_max + |validation_data| ≤ MAX_BATCH_BYTES
```

**Pending publication.** The durable pending record contains only the reserved `checkpoint_body`, its `log_sig` once signed and the collected responses by witness. The log MAY keep validation data, the staged frontier and the staged map and histories in memory.

1. When the log is ready to advance and no checkpoint is pending, select a nonempty consecutive prefix of outstanding events. Use the published map to obtain the prior leaves and multiproof. Apply §§4–5 to staged copies of the frontier, map and histories to derive the target body. Check the raw events against the exact selected bytes and independently run the direct validation checks in §6.2.
2. Check the batch budget above using the actual bytes for the events, prior leaves and multiproof. Shorten the prefix and recompute if needed. Never skip an event. Admission remains independent of prior identity state (§4.2).
3. Durably reserve the exact body before signing it. Persist `log_sig` before distribution. Send the proposal to all configured witnesses with `base` equal to the published size. Select the catch-up proof separately for each witness as described below. Keep serving the published checkpoint. Finish the reserved body before selecting another batch. Never sign a competing body at that size.

The log MUST publish at quorum without waiting for or canceling queued first attempts. Send each remaining witness its first request with the original base, target, log signature and validation data. Stop retrying that advance at publication.

**Idle renewal.** While the published body remains unchanged and no advance is pending, request fresh cosignatures every `WITNESS_RENEWAL` seconds, including while accumulating a batch. Ask all configured witnesses, even those already represented. Use the existing log signature, `base = end` and no validation data. The first request for genesis has the same form at size zero. An incomplete renewal MUST NOT delay an advance.

**Witness progress.** The log SHOULD remember one size per `(log_vk, witness_vk)` across publication rounds. Use the greatest size reported in a well-formed `409` or confirmed by a verified `CosignResponse` for that witness. A late reply can inform the next round even when its request has been superseded. The hint may be discarded on restart. Use it only to select a proof. It cannot establish a quorum, replace validation or change a reserved batch.

**Proof selection and retry.** For an advance or idle renewal, use the remembered size as `old` on the first attempt. On `409`, use the returned size for that retry even if it differs from the remembered size.

- If `old` is known and `old < base`, set `has_catchup = 1`. Include `u64(old)`, a quorum certificate for the original base body and the locally computed roots for `[old, base)` (§5). While that body is published, use its latest certificate when constructing the request. For a queued first attempt after publication has advanced, use a retained quorum certificate for that base. For an idle renewal the certificate covers the target itself.
- Otherwise set `has_catchup = 0` and omit the proof. Genesis always uses this form.

Keep the base, target, log signature and direct validation data identical when resending an advance. Only the catch-up flag and proof may vary. Retry an advance or genesis only while that body is pending. Retry an idle renewal only while the same body is published and no advance is pending. Back off on repeated conflicts. Never abandon a reserved body, invent intermediate checkpoints or ask a witness to roll back.

**Recovering a missing reply.** If the outcome of an advance request is uncertain and the body is still pending, the log SHOULD try a renewal before retransmitting the batch. Send only the `H_target`-byte header with the same target and saved log signature, `base = end` and `has_catchup = 0`, regardless of any progress hint.

- A witness already at that exact body returns the cached response or signs under §6.2. Process the `200` normally.
- A witness behind the target returns `409` without advancing. Resume the original advance with its published base and unchanged validation data. Include a proof only if the reported size is below that published base. Never construct a proof to the pending target.

Stop recovery when the body is no longer pending. A late successful response still follows the collection rules below.

**Cosignature collection.** The log server MUST apply the same procedure to every successful `POST /cosign` response, including replies to genesis, advances, renewals and retries.

1. Verify the `CosignResponse` against the exact `checkpoint_body` sent and the configured key of the requested witness using the signature check in §6.1 step 5. Discard malformed or invalid responses. A verified reply confirms the target size for the progress hint.
2. In one atomic operation, match that body byte for byte against the latest durable pending and published bodies and update the matching record. Discard the response if neither matches. Add a missing response or replace the witness’s existing response only for a strictly greater timestamp. For a published checkpoint, update the bitmap and the responses in set-bit order in the same operation, preserving the body and log signature.

A reply to an advance can therefore update the published checkpoint after it reaches quorum, even while the next advance is pending.

As soon as the pending body has `k` distinct valid cosignatures under the common policy, regardless of age, atomically publish the checkpoint with its latest cosignatures, make the corresponding event prefix available under §7.2, commit the validated frontier, map and histories and clear the pending record. Publication MUST NOT wait for more replies, renewal or a directory server. Keep the quorum certificate durable until the next publication commits, even if all cosignatures age out. The log MAY start the next batch immediately.

**Log recovery.** After a restart, backup restoration or uncertain write, the log MUST establish that it has recovered the following state for the pinned log key and witness policy before resuming admission, signing or publication.

- The exact bytes of every durably admitted event in index order, including events beyond the published prefix or any pending batch (§7.3).
- The latest published checkpoint and its quorum certificate, if genesis has been published. Verify the certificate under §6.1 steps 1–5 regardless of age.
- Any outstanding reservation, including pending genesis, with its exact body, any persisted log signature and saved witness responses.

If loss or rollback of this state cannot be ruled out, the log MUST keep admission, signing and publication (including renewal) halted under that key until repaired. A valid certificate alone cannot establish that no later publication, reservation or admission occurred. Missing records do not establish that a key is unused.

The log MAY rebuild derived state by replay (§§4–5). Deduplicate against all admitted events. For the published frontier, map and histories, require exact agreement with the published prefix and checkpoint body. With no pending record, require a published checkpoint and resume normal operation from it. Otherwise recover the reserved body as follows.

1. For an advance, use the published size as `base` and the reserved size as `end`. Read exactly the durable events in `[base, end)`. Rebuild the same validation data, frontier, map and histories from the published state and those events. Repeat the direct validation and byte budget checks for that fixed range. For pending genesis reconstruct the unique empty state with `base = 0` and no validation data.
2. Require a byte-for-byte match between the reconstructed and reserved bodies. Verify any saved log signature and every saved response against that body (§6.1). On any reconstruction or verification failure, retain the pending record and keep admission, signing and publication halted until repaired.
3. If only the body was reserved, sign it and persist `log_sig`. Otherwise reuse the saved signature. If the saved responses form a quorum, publish immediately regardless of age. Otherwise resume collection. For witnesses that may already have installed the advance, recover missing replies as above.

**Example.** The log has published size 10,230 with signatures from A, B and C under a `3`-of-`4` policy. Let `N = 6,000` at the base, so `b = 3` throughout the advance. The log has no hint for D and proposes size 10,260. D’s durable size is 10,000. D returns `409` with `u64(10000)`. The log retries with the same 30 events and adds `8 + 18,773 + 8 × 64 = 19,293` bytes for the starting size, certificate and eight roots (§5). D commits 10,230 without signing, validates and commits 10,260, then signs. If validation fails, D remains at 10,230. If the final reply is lost while the advance is pending, the log sends just the header with `base = end = 10,260`. D can return its cached response within the renewal interval. If D had committed only 10,230, its `409` would let the log resend the 30 events without the proof.

### 6.4 Directory replication

**Standalone deployment.** Given the log URL, trust anchors and common witness policy, a directory server MUST be able to start with empty storage, replay from genesis and stay current using only the log server’s `GET /checkpoint` and `GET /events/{start}/{end}` endpoints (§7.2). It needs no registration, access to another directory or witness, unpublished log state or signing key.

**Serving state.** Keep the latest fully replayed `WitnessedCheckpoint`, its log frontier, the authenticated map and owner histories, and enough local data to serve the five reads in §7.5. Retain or derive compact extension roots, current records, proof paths and complete signed histories locally. Locate a history interval by its two heads. An active or revoked leaf references the exact signed event at its effective index `i`, even when a later publication changed the head and position without changing the entry.

**Replay state.** The starting state is the serving state or, on first use, the unique genesis body with an empty frontier, map and histories. Let `starting_size` be its tree size. Let `T` be the target `WitnessedCheckpoint` and `t = T.tree_size`. During replay, `p` is the next event index and `F` is the frontier for `[0, p)`. Keep the corresponding map, histories, identity count, split list and serving data private until completion.

Between batches the directory SHOULD cache the ordered roots `R` of the §5 cover of `[p, t)` to reduce proof traffic. Replay MUST work even if the cache is discarded after every batch. When `R` is present, `ExtendFrontier(p, F, T, R)` must reproduce the signed log root. Passing a list as `next_root` reads its roots in order without modifying the list.

**Recover before polling.** After a restart or uncertain write, recover the last complete transaction. Check for a durable replay halt before polling or resuming private progress. If halted, follow **Replay failures** below. Otherwise, if private progress exists, resume the saved target without fetching a new checkpoint.

1. Require a matching configuration and starting state, `starting_size < p < t`, `p mod 256 = 0`, `len(F) = popcount(p)` and the corresponding private data. Reverify the saved `T` against the starting state under §6.1 without testing signature age. Defer only the extension check to the cached roots or the next batch. If durable state is inconsistent, recover a known good transaction or discard the inconsistent private progress and start again from the last fully replayed state.
2. Before reusing a saved `R`, check its exact length and run `ExtendFrontier(p, F, T, R)` (§5). If the cache is missing or fails that check, discard only the cache. Resume at **Verify one batch**. Without the cache, `/events/{p}/{t}` supplies the next batch and the remaining cover without repeating earlier events. Never advance on the strength of recovered roots alone.

**Select a target.** Fetch a new target only when no private replay is pending. Use an unconditional `GET /checkpoint` from `log_url` and require `200`. Require the starting frontier to have `popcount(starting_size)` entries and reproduce the starting log root. Verify `T` against the starting body under §6.1, deferring only the extension check to the first batch.

- At equal size require byte-identical bodies. Atomically install the exact upstream `WitnessedCheckpoint` without fetching events or changing any replay data. This includes certified genesis and renewals.
- On growth keep this target for the entire replay, even if the log advances. The directory may skip intermediate checkpoints. Start with `p = starting_size`, a private copy of the starting state and no cached roots.

**Verify one batch.** While `p < t`, perform the following steps in order.

1. If `R` is absent or `t − p ≤ REPLAY_WIDTH`, set `e = t`. Otherwise derive `e` from `p` and `t` as the end of the first subtree in the §5 cover of `[p, t)`. In the latter case `p` is aligned to 256 and the first subtree covers at least 256 events. Fetch `/events/{p}/{e}` under §7.2. Derive `q` from `p` and `e` as specified there.
2. Parse the events in `[p, q)` and the supplied roots for `[q, e)`. Start with `F′` equal to a copy of `F`. In increasing index order append each `TLogLeaf(ev_j)` to `F′` at height zero with `FrontierAppend` (§5).
3. Form `R′` by concatenating the supplied roots with the cached roots for `[e, t)`. When `e = t` use only the supplied roots. Require the exact §5 cover of `[q, t)`. Run `ExtendFrontier(q, F′, T, R′)` and require success and exact consumption before checking event signatures or encapsulation keys. Discard the returned frontier at `t`. Keep `F′` at `q`.
4. Verify every event under §4.1. Apply §§4.2 and 5.1–5.2 in global index order, updating all replay data. Include every ineffective `Publish` in its owner’s history. Apply any split after its triggering event and before the next event.
5. If `q = t`, complete the replay below. Otherwise atomically persist `q`, `F′` and the matching private replay data together with the complete target certificate `T`. Bind this transaction to the starting state and pinned configuration. Retain the preceding durable state until the write commits. Continue with `p = q`, `F = F′` and, if cached, `R = R′`. No durable write of `R′` is required.

**Completion.** Require an empty `R′`, `FrontierRoot(F′) = T.log_root` and exact agreement of the recomputed map summary, identity count and split list with `T.D_root`, `T.N` and the signed list. Atomically install the exact upstream `WitnessedCheckpoint` and the matching state and clear private progress. Serialize commits or compare the expected serving and replay generations on every write. Stale work MUST NOT replace a newer commit. Resume polling from the installed checkpoint.

**Replay failures.**

- On interruption, deferral, malformed response or proof mismatch, discard the current attempt and keep the last durable prefix. Retry from that position with backoff (§7.2). A failed proof alone cannot establish equivocation.
- If authenticated event bytes fail §4.1 or the final reduction disagrees with the target, atomically persist a replay halt, the exact target certificate `T` and the evidence of failure. Keep the last fully replayed state and prior durable progress, even if the failure occurs in the first batch. Stop polling and automatic replay. Serialize the halt with replay commits so outstanding work cannot install a checkpoint or overwrite the halt.

The halt survives restart, including after a failed or uncertain halt write. Only the operator may initiate recovery. Reverify the saved `T` and replay through that exact target from a known good state preceding the failure, applying all the checks above. Never skip an event or substitute a later checkpoint. Clear the halt only in the transaction that successfully installs `T` and its matching state. A failed or interrupted recovery leaves the halt in force.

**Serving reads.** Continue serving only the last fully replayed state during replay, a stall or a halt. Return `404` for `GET /checkpoint` until the first verified installation, even at genesis. Relay the upstream checkpoint unchanged, including its log signature and witness cosignatures. Never substitute a local observation time. An unavailable version is a failed read, never proof of absence.

Clients verify the common witness policy locally and check freshness at each bucket or owner audit commit (§8.2). Once too few signatures qualify, the checkpoint can still convey revocations but cannot advance `last_verified_sync_time`.

**Independent synchronization.** Each directory server MUST synchronize on a schedule independent of downstream activity, including when no clients are connected. Only directory server state, synchronization policy and upstream conditions may determine upstream intervals, headers, polling times and retries. Answer every client read from local data. A downstream request, a cache miss while serving a client or a client error MUST NOT trigger an upstream fetch, revalidation or change of schedule. If local data is unavailable, fail the read.

## 7. Network protocol

### 7.1 Transport and encoding conventions

The requirements below apply to production. For local development and testing only, explicit `http://` endpoints may substitute plaintext HTTP over a trusted network. The signature and freshness checks still apply. Bearer tokens are visible on the wire. Clients MUST NOT downgrade an HTTPS URL to HTTP.

- All endpoints use **HTTPS**. Servers MUST present valid certificates for `<host>` and SHOULD require TLS 1.3 [RFC8446].
- Each configured `log_url`, `directory_url` and `witness_url` MUST use `https://` with no trailing `/`, query or fragment. Append paths directly. Each directory base serves one configured log. Clients and replicating directory servers authenticate their configured read origins. The log server authenticates witness origins. Clients MUST NOT call witness signing endpoints. TLS, HTTP dates, validators and cache policy cannot establish checkpoint freshness.
- Binary bodies use `Content-Type: application/octet-stream`. Use the identity representation (no `Content-Encoding`) for checkpoints, event intervals and all directory and validation data. Reject trailing bytes, wrong widths and malformed or truncated responses.
- Encode path integers as unsigned decimal `u64` without signs, whitespace or redundant leading zeros. The sole larger value allowed is `2^64` for a final batch endpoint (§7.5). Encode digests, audit heads and identities as 128 lowercase hex digits and prefixes as literal binary digits, using `-` for zero bits. Return `400` for invalid syntax or out-of-range parameters.
- Servers MUST reject unexpected trailing bytes in request bodies with HTTP `400`. For `POST /cosign`, §§6.2 and 7.4 define early responses and the opaque tail of a duplicate advance.
- For `POST /submit/event` and `POST /cosign`, the caller MUST NOT follow redirects. Treat any `3xx` as a failed attempt with an unknown outcome. Retry only at the original configured endpoint under the applicable recovery rules (§§6.3, 7.3, 8.2.2).
- For HTTP `4xx` and `5xx` responses, clients MUST base protocol decisions solely on status codes and standard `Retry-After` headers, with one exception. A `409` from `POST /cosign` carries exactly eight binary bytes giving the witness’s durable size (§7.4). Reject a malformed hint. Other error bodies MAY be empty or contain plain-text diagnostics.
- Submission abuse controls (§10.1) such as rate limiting, authentication, Privacy Pass tokens or HTTP challenges SHOULD use standard HTTP status codes (`401`, `403`, `429`).

**HTTP reads and caching.** Use [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html) and [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html) for HTTP semantics, including optional validators and shared cache revalidation. Servers SHOULD support `HEAD` on read endpoints.

- Thin clients and directory servers MUST fetch whole representations without `Range` or `If-Range`, ignore HTTP validators and send no conditional requests. Reject `206`, `304` and mismatched `Content-Length`. Sending a cached validator can identify a returning client ([RFC 9110 §17.14](https://www.rfc-editor.org/rfc/rfc9110.html#section-17.14)). Verified immutable data may be reused locally under the usual protocol checks.
- Servers MUST send `Cache-Control: no-store` on errors, submission responses and witness responses. History intervals expose full identities and both heads. Serve these responses with `Cache-Control: private, no-store`.
- Use a short `max-age` with `must-revalidate` for checkpoints (e.g. five seconds) and a long `max-age` with `immutable` for event intervals, compact extensions, group proofs and numbered batches (e.g. one year). Logs SHOULD mark successful reads `public, no-transform`. Directory servers SHOULD mark compact extensions, group proofs and numbered batches `public, no-transform` where shared caching is permitted. Keep directory caching and revalidation within the lookup privacy boundary (§2.3, Target 6).

### 7.2 Checkpoint and event endpoints (`GET`)

The log serves two read endpoints for directory replication (§6.4). Witnesses never call these endpoints. Thin clients make all reads through a configured directory server (§7.5).

| Method and path on the log | Response (`200 OK`) |
|---|---|
| `GET /checkpoint` | Latest published `WitnessedCheckpoint` (§6.1) |
| `GET /events/{start}/{end}` | Raw events from the start of the interval followed by compact extension roots covering the rest (§5) |

**Checkpoints.** On both the log and directory servers, fetch `/checkpoint` unconditionally and require `200`. The log serves the latest atomically published checkpoint (§6.3). A directory serves the latest checkpoint it has fully replayed (§6.4). Each returns `404` until its first checkpoint is available. Retry failed requests with backoff.

**Event intervals.** Let `p = start` and `e = end`. Return `400` for invalid syntax or `p ≥ e`. Return `404` if `e` exceeds the log’s published tree size. Serve every other interval, even when neither endpoint was a checkpoint size. The representation at each URL remains immutable after publication.

Return the whole interval as events if it fits in `REPLAY_WIDTH = 256`. Otherwise return events up to the next multiple of 256. The `m` events occupy indices `[p, q)`.

```
n = e − p
m = n if n ≤ REPLAY_WIDTH else REPLAY_WIDTH − (p mod REPLAY_WIDTH)
q = p + m

response = ev_p ‖ … ‖ ev_{q−1} ‖ roots[q,e)
```

Read exactly `m` raw events using the tag and flag rules of §4.1, without length prefixes. Then read one 64-byte root for each subtree of the §5 cover of `[q, e)` in order. The path determines the number `r` of roots. When `q = e` the response ends immediately after the last event. Reject invalid tags or flags, missing data and trailing bytes.

Require `200` and enforce the upper bound `m · 8,861 + 64 · r` on both declared and received bytes while streaming. A nonempty proof starts at a multiple of 256. In the §5 bound the left suffix then uses at most 55 roots (heights 8 through 62) and the right prefix at most 63. The cover of `[256, 2^64 − 1)` attains 118 roots. This bounds both the proof and the directory’s cached roots at 7,552 bytes.

**Retries.** After a malformed event response or failed log root check, the directory MUST send `Cache-Control: no-cache` on retry to request revalidation of a possibly corrupt immutable response ([RFC 8246 §3](https://www.rfc-editor.org/rfc/rfc8246.html#section-3), [RFC 9111 §5.2.1](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.1)). This directive is advisory. Send no validators, require a complete `200` and repeat all checks. Back off on repeated failures.

**Examples.** `/events/255/257` returns two events without roots. `/events/255/513` returns event 255 and the roots of `[256, 512)` and `[512, 513)`. A directory starting at genesis with target size 1,024 and retaining the outstanding roots makes the following requests.

| Request | Event indices | Subtrees whose roots follow the events |
|---|---|---|
| `/events/0/1024` | `[0, 256)` | `[256, 512)`, `[512, 1024)` |
| `/events/256/512` | `[256, 512)` | None |
| `/events/512/1024` | `[512, 768)` | `[768, 1024)` |
| `/events/768/1024` | `[768, 1024)` | None |

If the directory loses the cached roots at size 256, the second request becomes `/events/256/1024`. It returns the same 256 events plus the 64-byte root for `[512, 1024)`. The next two requests are unchanged.

### 7.3 Log submission endpoint (`POST /submit/event`)

- Submit one raw `Publish` or `Revoke` event (§4.1). Return `400` for malformed framing. Once the frame is parsed, the log MAY enforce peer rate limits and publication authentication before checking the event signature. If either control rejects the request, return its HTTP error (§§7.1, 10.1) without admitting the event.
- Complete all §4.1 checks before admission and return `400` on verification failure. Rejected attempts may count toward peer limits but MUST NOT consume an identity allowance or a quota for admitted events. Do not reject a standalone-valid event for a timeline conflict.
- Under the append lock, deduplicate by `TLogLeaf(ev)` and check byte equality. For a new event, atomically reserve its index and append it durably. Reject exhaustion of `tree_size` without wrapping.
- The only success response is `200 OK` with an empty body. Return it only after durable append or confirmation that the identical event is already in the durable log. If the log queues work internally, wait for durable admission before replying with success. This acknowledgement does not prove inclusion in a checkpoint, effectiveness or continued activity (§8.2.2).

### 7.4 Witness endpoint (`POST /cosign`)

```
CosignRequest = header ‖ [catchup] ‖ validation_data
header        = u64(base) ‖ target ‖ log_sig ‖ u8(has_catchup)
catchup       = u64(old) ‖ WitnessedCheckpoint(base) ‖ roots
roots         = r × 64-byte subtree root
```

`target` is a `C_target`-byte `checkpoint_body` (§6.1). Let `end = target.tree_size`. Require `base ≤ end` before computing `n = end − base`. The flag `has_catchup` is `0` for no proof or `1` for exactly one proof. Reject any other value. For a proof require `old < base`. The log sends a certificate covering exactly `base` and the roots for `[old, base)` in §5 order. For `n > 0` the log sends the full validation data specified in §6.2, including on retries. For `n = 0` it sends no validation data. A renewal used to recover a missing advance reply always omits the proof (§6.3).

**Parsing order and streaming limits.** Apply the checks below in order. Use checked arithmetic. Count every request byte once against `MAX_BATCH_BYTES`, including skipped or discarded bytes, with or without `Content-Length`. Return `413` on a declared or observed excess or if the request cannot fit by the bounds in steps 1–2. Return `400` for truncated fields, including a short skipped proof, or unexpected trailing bytes. Bound concurrent requests and working memory separately.

1. Read `base` and the fixed prefix of `target`. Derive `C_target` under §6.1 and read the rest of the `H_target = 4,636 + C_target` byte header. Look up the pinned log, check the flag, sizes and target bounds and verify its log signature before buffering the tail. Before allocating for events or reading any proof bytes require `n ≤ floor((MAX_BATCH_BYTES − H_target) / 7,220)`. This permits at most 9,294 events. The actual events, prior leaves and multiproof must still fit.
2. Apply the target and base decisions in §6.2. On an early response, stop parsing. Without a proof, continue at step 4. Otherwise read `old` if not already consumed and return `400` if `old ≥ base`. Even for a redundant proof, derive `C_base` from the embedded body’s own count and `B` from the pinned policy (§6.1). Read through the certificate bitmap, reject nonzero padding with `400` and derive `s`. Derive `r` from the transmitted `old` and `base` (§5), even if the witness has advanced. Before reading or skipping the replies and roots, apply both bounds below.
   ```
   P = 8 + C_base + 4,627 + B + 4,635·s + 64·r
   Require P ≤ P_max    ; pinned policy, §6.3
   Require n ≤ floor((MAX_BATCH_BYTES − H_target − P) / 7,220)
   ```
3. The `P` bytes include everything from `u64(old)` through the last root. For a redundant proof, check only the framing, padding and bounds above. Skip exactly the remaining `4,635·s + 64·r` bytes without checking the embedded body, quorum, signatures or roots. For a needed proof follow §6.2 to install the certified base, including the check for the witness’s own signature before waiting for the roots.
4. Enforce the byte limit through the end of the request. Require complete HTTP framing before signing or returning a cached signature.
   - **Genesis or renewal (`base = end`).** Require an empty validation tail.
   - **Duplicate advance (`base < end` and the exact target is already durable).** Discard all remaining bytes as an opaque tail. It may be empty. Both preliminary event count bounds still apply when a proof is present.
   - **Direct advance.** Parse and verify the complete validation data under §6.2.

**Responses.** The witness MUST return the status of the first failed check in the processing order above and in §6.2. Apply only the checks required on the selected path. Bytes left unread by an early response, skipped proof contents and opaque duplicate-advance data cannot cause validation errors. The log handles successful replies and retries under §6.3.

| Status | Meaning |
|---|---|
| `200` | Exactly one `CosignResponse` (4,635 bytes) for the requested body. |
| `400` | Malformed framing or encoding, including truncation, unexpected trailing bytes, unknown or out-of-context tags (including BRANCH at depth 512), invalid flags, nonzero bitmap padding or OPAQUE with zero maximum. Also `base > end`, `old ≥ base` or an invalid log signature on `target`. |
| `404` | Unknown log. |
| `409` | Base mismatch (§6.2). Return exactly `u64(d)` for the durable size, including any committed catch-up. |
| `413` | Request exceeds the byte limit or cannot fit by the checks above. |
| `422` | Rollback, conflicting body or failed validation of decoded values. Examples include invalid checkpoint bounds, an invalid catch-up certificate, a failed event signature or encapsulation-key check, inconsistent priors, an invalid displaced fingerprint, a premature singleton, an empty or redundant BRANCH, an invalid rank or maximum, a root mismatch or a replay result that differs from `target`. |
| `503` | Signing halt for this log and witness key, clock failure or storage failure. |

### 7.5 Directory read endpoints

Every directory server MUST implement the following five `GET` endpoints. Clients use the configured directory for all reads. Require `200` and the complete identity representation with exactly the specified framing. Reject unsolicited `206`, `304`, truncation, mismatched lengths and trailing bytes. Verify and durably pin the checkpoint before requesting a group, bucket or owner history (§8.2).

| Method and path | Response |
|---|---|
| `GET /checkpoint` | Latest fully replayed `WitnessedCheckpoint` (§7.2). |
| `GET /extension/{old}/{new}` | Ordered subtree roots covering `[old, new)` (§5). |
| `GET /proof/{directory_digest}/{prefix}` | Group traversal with bucket targets and rank pairs (§5.3). |
| `GET /bucket/{prefix}/{root}/{end}` | One numbered batch of combined records and progressive openings. |
| `GET /audit/{id}/{old_head}/{new_head}` | History records strictly after `old_head` through `new_head`. |

**Extensions.** Require `0 ≤ old < new`. Return `404` if the directory has no fully replayed checkpoint or `new` exceeds the tree size of its latest fully replayed checkpoint. Private replay progress never raises this limit. Derive the exact ordered cover and its length from `old` and `new` (§5). Send only the `64·r` bytes of roots. The client verifies the extension against its retained frontier and the signed target. No extension is needed at equal size.

**Group proofs.** Use `D_root.digest` for `directory_digest` and exactly `g` bits for `prefix` (§5.3). Derive the ordered target paths from the group and pinned depth. Reject responses longer than `74g + (q − 1) + 88q` bytes and require exact consumption. Require verification of the entire group under the pinned map summary before using any target. Use `-` for a zero-length prefix. For example, at `b = 4` use `-` for the group and four bits for a bucket. At `b = 0` use `-` for both (§7.1).

**Numbered batches.** Use exactly `b` bits for `prefix` and the authenticated bucket digest for `root`. The decimal `end` is a power of two from 1 through `2^64` inclusive. The last possible endpoint is `18446744073709551616` so a bucket with more than `2^63` records can be exhausted. Use exact arithmetic for this endpoint even though all actual ranks fit in `u64`. Rank 1 is newest. For `end = 1` return rank 1. Otherwise return ranks in `(end / 2, end]`. Stop early only at exhaustion. If the interval starts beyond the last record, the representation is empty. Clients never need a probe for exhaustion.

For a fixed prefix and digest the order, record bytes and proof paths are immutable. Start the §5.3 traversal at the bucket root and encode just the openings for the requested ranks, continuing the traversal across all earlier ranks. There is no header, count, coverage size, repeated prefix proof or record length. Concatenate records of the following forms.

```
history only = u8(0) ‖ id ‖ head ‖ proof
active       = Publish ‖ u64(i) ‖ head ‖ proof
revoked      = Revoke ‖ u64(i) ‖ u64(c) ‖ head ‖ proof
```

- For tag 0, read the 64-byte fingerprint and set `V = Absent`. This leaf has a history. A fingerprint with no history has no record.
- For tags 1 and 2, the tag begins the raw effective event. Parse and verify the event under §4.1, derive `id` from the event and hash only the raw event with `TLogLeaf`. Apply the immediate revocation rule (§8.2) even if no further bytes arrive. Read the effective index `i`. For `Publish` derive `c = seq + 1`. For `Revoke` read `c` and require the exact first effective certificate committed by the leaf. Reconstruct `V` and check §5.1 with the selected maximum `M`. Do not infer `i` from `M`.
- In all cases read the 64-byte `head` and the §5.3 progressive proof for that rank. Check `e` before subtracting `h` or reading the bitmap. Count only meaningful bits to derive the summary length. Reject other tags and invalid flags. Require exactly the requested records unless the verified set of unopened subtrees becomes empty. A premature end, an extra record or a proof from the wrong traversal fails the batch.

**History intervals.** Both 64-byte heads refer to the chain for `id` (§5.2). Use `start(id)` for the initial head. Require distinct heads. Locate the first head and return the nonempty interval ending at the second, in increasing global index order. If no such interval is available, return `404`. Concatenate `u32(8 + |ev|) ‖ u64(j) ‖ ev` for each included event at index `j` without a header or trailer. Require a length of 7,228, 7,301 or 8,869, then verify the event format and exact length. Only a completed audit under §8.2.2 advances the saved head.

**Retention.** Directory servers SHOULD retain superseded representations for at least ten minutes after a newer checkpoint replaces them. Keep data still referenced by a live state. Serve extensions and histories from local replay. Return `404` for an unavailable version, including an expired one. A cache TTL imposes no origin retention requirement.

**Retry and reuse.** Never interpret an error as absence. A client MAY wait, retry against the same commitments or restart checkpoint selection on any configured directory. Never roll back the pin. Recheck a cached group proof against the pinned summary, group prefix, depth and split list. Reuse immutable batches for the same prefix, digest and endpoint only with the matching authenticated summary and traversal state (§8.2.1).

## 8. Local state and Messages integration

This section specifies the abstract client state model and normative procedures connecting key distribution to [MESSAGES.md](MESSAGES.md). Concrete on-disk encodings, key wrapping, and database schemas are left to implementations.

### 8.1 Abstract local state

A client follows a single configured log. Offline decisions depend only on durable local state. Cached proofs, batches and incidental records are disposable. Any information needed to recover an immediate protection (§8.2) belongs to durable state. Evicting every cached response MUST leave offline results and the ability to refresh incrementally unchanged.

**Freshness.** Keep separate durable freshness information for each contact record and each owner audit (§8.2). Store the latest commit’s `freshness_status ∈ {Verified, NotFresh(reason)}`, the greatest signed observation time accepted so far (`last_verified_sync_time`) and the client clock sample at the most recent `Verified` commit (`last_verified_local_time`). All three start unset. The two times are always set together.

1. **Own key material.**
   - One or more local identities `(id_self, vk_self, sk_self)` (e.g., hardware-backed `ML-DSA-87`, where `id_self = pkh_mldsa(vk_self)`), each with the following local state.
     - An optional pre-generated `Revoke` certificate (`7,220` bytes), stored safely offline in case the signing device is lost or compromised. Generating, checking or backing up this private copy does not activate it.
     - An **append-only** durable set `authorized_own_publishes` of exact `TLogLeaf(ev)` hashes for every locally authorized `Publish`. Record each hash before releasing the signed bytes and keep it permanently, including after a failed submission or key deletion. See §10.4 for backup guidance.
     - A durable flag `authorized_encryption` records whether this owner has ever authorized a `Publish` with `has_ek = 1`. It starts clear for a newly generated identity. Once set it stays set, including after submission failure, retirement or key deletion.
     - A durable set `unresolved_own_publishes` of audited occurrences `(id_self, j, leaf_hash)` lacking evidence of prior authorization, initially empty. A durable flag `RecoveryPending` distinguishes an identity undergoing recovery (§8.2.2) from a newly generated identity, for which it starts clear.
     - Two durable flags, `Included` and `Effective`, per distinct publication hash in either set (§8.2.2). Both start clear. They form part of the completed owner audit and confer no authorization.
     - A local keyring of retained `ML-KEM-1024` pairs `(ek, dk)` for this identity. Storing `(d, z)` seeds per [FIPS203] §3.3 is recommended.
       - Make each new `dk` available for decryption before releasing its publication. Senders may use the key before the owner next synchronizes. Only the last completed owner audit determines the published binding.
       - Retain older keys according to local policy (§10.3). Neither submission order nor absence from a checkpoint establishes that a key can safely be discarded. Securely delete pruned keys.
       - On suspected compromise of a `dk`, immediately remove and securely delete it. Stop retrying the corresponding publication. Keep the authorization hash and audited public state. Released bytes can still take effect. If the affected `ek` is current or later becomes current, promptly rotate or retire it against the audited predecessor (§8.2.2).
     - The last **completed** owner audit (checkpoint, head, last history position and reduced own state) and its freshness information (§8.2). Start at size zero with `start(id_self)`, position zero, `Absent` and no verified observation.
     - A durable `pending_audit_position` for this identity, initially zero. It holds the greatest authenticated history position still awaiting audit (§8.2.2). The flag `AuditIncomplete` is set exactly when `pending_audit_position > 0`.
2. **Configuration.** Pin `(log_url, log_vk)` and the common witness policy locally (§6.1). Never replace them based on a response or outage. All clients submit events to `log_url` (§7.3). No client needs a witness signing URL. Configure offline staleness policy independently of `WITNESS_MAX_AGE`.
   - **Directory servers.** Configure one or more `directory_url` values for the pinned log. The client MUST use only those directories for all network reads, including checkpoints, compact extensions, bucket proofs, bucket records, owner audits and publication confirmation. This applies to redirects, retries and recovery. Never fall back to log reads or to an unconfigured directory. If no configured directory can satisfy a read, report an incomplete refresh.
3. **Global log pin.** Keep the highest `WitnessedCheckpoint` (`cp`) verified under §6.1 together with its frontier `F` (§5). Protect both against rollback. Pinning or restoring a checkpoint supplies no observation for any identity.
   - **Restore the pin.** If the checkpoint is missing or corrupt, restore the latest pinned checkpoint from trusted storage when available. Verify it under §6.1 steps 1–5 regardless of signature age. On recovery check `len(F) = popcount(cp.tree_size)` and `FrontierRoot(F) = cp.log_root`. If the frontier is missing or inconsistent, retain the checkpoint and use `ExtendFrontier` from genesis to that checkpoint to rebuild `F` before the next sync.
   - **Reset after loss.** If the latest pin cannot be restored, the client MUST warn the user that continuity with the lost checkpoint cannot be verified and require explicit authorization to reset before bootstrapping again. Never infer first use from a missing pin. Keep the configured log key and witness policy. Preserve all surviving contact records, owner audits, pending audit positions, revocations, publication authorizations, unresolved occurrences and flags.
   - **Replacement checkpoint.** After an authorized reset, verify the replacement from genesis (§§6.1, 8.2). If earlier verified checkpoints survive, rebuild the frontier through the highest one and require the replacement to match or extend it (§6.1 step 6). Reject a replacement below any surviving contact’s committed size, any completed owner audit’s tree size, any local identity’s `pending_audit_position` or the last pinned size if still known. Recheck these constraints when atomically installing the replacement and its frontier. On failure leave recovery incomplete.
4. **Contacts.** Clients MUST keep one durable contact record per tracked fingerprint `id = pkh_mldsa(vk)`, pinned out of band by the user. Private nicknames map to `id`. Clients MUST track every identity associated with one or more local nicknames. All nicknames for the same fingerprint share its record. Adding a contact or changing its nicknames MUST NOT reset existing state or copy data from incidental lookups.
   - **Directory state.** Store the last committed directory entry (§5.1) and its checkpoint’s `tree_size`. Keep the public key material needed for offline use, including the actual `ek` when present. The directory entry supplies the index, leaf hash, sequence and lifetime count where applicable (§4.2). Before the first bucket commit, both the directory entry and tree size are unset. This differs from a committed `Absent` even at tree size zero.
   - **Revocation evidence.** Keep the verified certificate independently of the committed directory entry. It can precede the first bucket commit or survive a failed refresh (§8.2).
5. **Local revocations.**
   - Revocation evidence applies to the fingerprint across all nicknames and any owner audit. Permanently retain verified revocations for tracked contacts and own identities, plus all explicit imports. An out-of-band certificate (§4.3) MUST pass §4.1 before import. Importing it for an untracked fingerprint does not start tracking that identity. Preserve it if the user later adds the contact. Verifying an incidental certificate during refresh does not import it. A stored revocation overrides all directory states for local use, including `Absent`. It leaves the authenticated directory entry intact. No log response can undo the revocation.
   - Retain each distinct certificate explicitly imported or activated for the same fingerprint. Repeating the same certificate is idempotent. Allow selection by exact `TLogLeaf(ev)` hash for export or retry. A different certificate for the same fingerprint cannot substitute for the selected bytes.
   - To activate a live or pre-generated `Revoke` for a local identity, verify §4.1 and the intended identity, then atomically persist the certificate and local `Revoked` status before submitting or distributing it. Serialize activation with publication, owner state changes and acquisition of offline snapshots (§8.3). Release nothing if the write fails. A timeout, rejection or restart cannot reverse the revocation. The certificate remains available for retries and out-of-band distribution.

### 8.2 Asynchronous refresh

A refresh can advance three different kinds of local state. Keep their commit points separate.

| State | When it advances |
|---|---|
| Global log pin | As soon as the checkpoint and frontier verify, before any bucket or audit lookup |
| Identity coverage | When the client commits all tracked contacts in one bucket (§8.2.1) or completes one owner audit (§8.2.2) |
| `last_verified_sync_time` and `last_verified_local_time` | Only at a `Verified` contact or owner commit |

Revocations and evidence of an incomplete owner audit can restrict use even when the refresh fails.

**Verify and pin the checkpoint.** A client MUST select a configured directory server and use its latest fully replayed checkpoint as the target (§6.4). Make an unconditional `GET /checkpoint` there (§§7.5, 8.1) and require `200`. Verify the checkpoint under §6.1 against the durable pin. On first use extend the empty frontier from genesis. After an authorized reset follow the replacement procedure in §8.1. Obtain any required compact extension from the same directory. If verification fails, leave the prior pin unchanged.

The client MUST immediately compare and update the pin atomically, persisting the verified checkpoint and its frontier together even on first use or when the checkpoint is stale. If the prior pin changed during verification, discard the staged result and repeat §6.1 against the current pin. On a failed or uncertain write, stop the refresh and recover the durable pair before retrying. A later failure or deferral never rolls back the pin.

After persisting the pin, sample the clock for the commit checks below. Associate this sample with the durable freshness information (§8.1) of each affected contact or owner audit at the time of sampling. Only then begin bucket refreshes and owner audits, including reuse of cached data. Use the selected directory for all reads. To switch directories, restart checkpoint selection against the current pin and the same witness policy. Preserve all durable evidence. If the pin advances during a refresh, revalidate as in §8.2.1.

**Evidence that survives a failed refresh.** Apply the following rules as soon as the evidence verifies. Serialize these durable writes with contact, owner and checkpoint changes. They cannot advance coverage, confirm a publication or update either freshness timestamp.

- As soon as a client verifies a standalone-valid `Revoke` (§4.1) for a local identity or tracked contact during synchronization, it MUST atomically persist the certificate and enforce `Revoked` status under §§8.2.2 and 8.3. This applies to bucket records and audit history. The signature establishes revocation independently of proof of its log position. Never wait for a proof, another record or the enclosing refresh to succeed. Preserve the exact logged index, count and hash when recording the authenticated directory state.
- Whenever a progressive opening or a group proof authenticates a local identity’s history position, apply the position test in §8.2.2 immediately, before any further request. A group proof authenticates all DISPLACED fingerprints and their positions once the entire proof verifies (§§5.3, 7.5). Check all such local identities, including those in unselected buckets or outside the requested group. Preserve `pending_audit_position` across retries, deferral, failure, restart and loss of the checkpoint.

**Crash recovery for immediate protections.** The client MUST treat each verification above and installation of all resulting protections as one recoverable operation. Even if the client crashes immediately after verifying the `Revoke` under §4.1 or authenticating one or more owner positions under §5.3, durable local state MUST suffice to finish that operation without network access, cached responses or completion of the refresh.

If this operation is interrupted or its durable write fails or has an uncertain outcome, block every action the pending protection could prohibit until recovery determines the outcome and durably applies it. A verified revocation remains terminal. For each authenticated owner position, compare `M` with that owner’s current durable completed audit size under §8.2.2, even if the pin has advanced. Invalid evidence installs no protection. If the outcome cannot be determined, keep the affected actions blocked. Recovery of these protections alone never advances coverage or freshness.

**Commit rules.** For each bucket refresh or owner audit, recheck the following immediately before the atomic commit.

1. Require all proofs and verification for this unit to have succeeded against one body. Compare the current durable state with the state used for verification, including the log pin, revocation evidence, the last completed owner audit, `pending_audit_position`, `RecoveryPending`, both publication sets and their flags, and the keyring. For a bucket, include the set of tracked fingerprints in that bucket and their records. Serialize or revalidate on a race. Commit only if the target body still matches the durable pin.

   If a concurrent commit changed a record’s freshness information since its post-pin sample, the client MUST restart freshness evaluation for that record, even if the checkpoint body is unchanged. Take a new post-pin sample against the current pin and record, then repeat the commit checks using the current pin’s cosignatures. Reuse verified data only as permitted by §8.2.1.

2. Evaluate freshness separately for each contact or owner audit. Use the sample taken after pinning and a new sample at commit, both in whole Unix seconds (§3.1). Apply the first matching rule.
   - Record `NotFresh(ClockError)` if either sample is unavailable or unreliable, if the commit sample precedes the post-pin sample, or if either sample precedes this record’s `last_verified_local_time` when set.
   - Otherwise test the target’s cosignatures using the commit sample as `now` (§6.1). If fewer than `k` qualify, record `NotFresh(StaleCheckpoint)`.
   - Otherwise record `Verified`. Set `last_verified_sync_time` to the later of `observed_at` and its previous value, using `observed_at` for the first verified observation. Set `last_verified_local_time` to the commit sample even if the signed observation time did not advance.
3. Commit the contact records or owner audit together with any alerts and freshness information. Apply the same rules even when the bucket or checkpoint is unchanged. For either `NotFresh` result, preserve both previous timestamps and surface the reason locally.

On failure or deferral, discard the staged changes and immediately report the incomplete refresh to the local user. Keep the last committed freshness status and both timestamps for each affected identity. Neither committing nor discarding staged changes may undo the independent protections above, the global pin or another successful commit.

#### 8.2.1 Bucket refresh

**Select buckets.** Clients choose which buckets containing tracked contacts or local identities to refresh at the target checkpoint. Downloading data for a bucket does not select it for refresh. Each bucket covers a prefix of `b` bits. Include every tracked contact and every local identity in that prefix, even if its last directory entry was `Absent`. Authenticate each selected bucket with a verified group proof (§7.5), including at `b = 0`. A proof can serve multiple buckets in the same group. A failed proof prevents all dependent commits. Sharing a proof neither selects the other buckets nor establishes coverage there. A projected singleton authenticates its fingerprint and position without opening its directory value or head. Apply §8.2’s immediate protections locally without changing the request schedule. Apply the same cutoff and record checks to that bucket as to any other, regardless of whose fingerprint appeared.

For each selected bucket, let `covered_size` be the minimum of all its tracked contacts’ committed sizes and all its local identities’ last completed audit sizes. An uncovered identity contributes zero, so even a single new contact requires a cold read. The global checkpoint can be ahead of any of these sizes. The cutoff MUST be independent of which fingerprint prompted the lookup. Never transmit it.

**Verify coverage.** Clients choose which numbered batches to download, in what order and with what concurrency. They may fetch more than they need or defer a refresh at any point. Section 10.3 gives a recommended schedule.

1. Start the §5.3 traversal from the authenticated bucket. Process openings in increasing rank order starting at rank 1, regardless of arrival order. Carry the unopened subtrees across batches. Verify each batch used for coverage in full (§7.5), including incidental and older records. Apply §8.2 protections as evidence verifies.
2. Let `newest_remaining` be the largest maximum among the unopened subtrees, or zero if none. Before committing contact coverage or completing an owner audit, the client MUST establish `newest_remaining ≤ covered_size`. The authenticated bucket maximum alone can satisfy this test. Finding a particular fingerprint does not establish completeness.
3. **Resolve the selected identities.** On a cold lookup the cutoff is zero, so exhaust the bucket. An authenticated empty bucket needs no batch request. At exhaustion, a missing fingerprint has `Absent` and an empty history. When the traversal stops with unopened subtrees, an omitted fingerprint retains its previously covered state. For each opened fingerprint use the verified leaf, including a possible `Absent` with nonempty history. Stage the target head, position and entry for each requested owner audit (§8.2.2).
4. **Check continuity.** Compare each tracked contact with its own prior entry at size `s₀`, if any. Reject conflicting indices or states.
   - A prior entry with effective index at or above `covered_size` must appear or have a valid successor. A returned entry with `i < s₀` must match the prior entry exactly, even if its history advanced.
   - An active or revoked entry cannot disappear. A revoked entry cannot change, including its index, count and certificate hash. An active sequence cannot decrease. At equal sequence require the same effective event hash. An unchanged entry retains the same index and count.
   - A changed entry requires `i ≥ s₀` and `1 ≤ c − c₀ ≤ i + 1 − s₀`, where `c₀` counts effective events at `s₀` (zero for `Absent`).
   - For consecutive publications require the §4.2 predecessor hash and key change. For a first sequence-zero publication require the zero predecessor. Across gaps the validating quorum establishes the skipped transitions.
5. **Commit the contacts.** Atomically update every tracked contact in the bucket under §8.2. Record the entry, checkpoint size, public key material and per-contact freshness even for an unchanged entry or authenticated absence. Preserve independent revocation evidence. This commit never advances an owner audit. Commit each requested owner audit separately. Failure of a history request cannot invalidate a successful contact refresh.

**Concurrent changes.** When the pin advances, repeat §8.2 through the post-pin clock sample and derive the prefixes at the new depth. Verify the group proof under the new root and split list, obtaining a new proof if needed. Reuse verified batches and traversal state only when the prefix, including its length, and complete bucket summary match. Otherwise discard the traversal. After a split the client chooses which descendants to refresh. Apply the coverage and commit rules independently to each selected descendant.

Recheck the tracked set, coverage, keyring, owner state and revocation evidence. Recompute the cutoff and repeat affected checks, including the immediate protections for newly tracked identities in reused records. If the verified traversal no longer establishes coverage, verify additional batches or defer. If the pin changes again, repeat or defer. Revalidate any owner target before audit commit. Never advance coverage or observation time on an incomplete read.

Every history append after the cutoff leaves a current position above it, including after intervening rotations, splits or revocation. Each unopened subtree containing such a leaf has a maximum above the cutoff. Under the validating quorum assumptions, satisfying the coverage test therefore accounts for every changed identity without a prior bucket snapshot.

#### 8.2.2 Owner auditing and publication confirmation

**Publication.** Construct each `Publish` from the last completed owner audit. For `Absent` use sequence zero and `0^64`. For `Active` use the next sequence and the exact preceding effective leaf hash, and change the optional key. Refuse overflow. Prohibit new publications and retries on revocation, `AuditIncomplete`, `RecoveryPending` or any unresolved publication. Always allow `Revoke`.

Before releasing signed bytes, atomically recheck the audited predecessor and eligibility and add `TLogLeaf(ev)` to `authorized_own_publishes`. For `has_ek = 1`, set `authorized_encryption` and store the new `(ek, dk)` in the keyring in the same transaction. Serialize this transaction with owner audits, revocations and keyring changes. If it fails, release nothing. A signing-only publication or retirement adds no keyring entry. The owner may authorize another publication before an earlier submission is acknowledged or confirmed.

**Retries.** The caller MAY retain the exact event bytes for an idempotent retry (§7.3). Before resubmission, require the exact hash in `authorized_own_publishes` for this identity and recheck the publication rules above. If the event carries an `ek`, require its matching `dk` in the keyring. A new signature can change the event hash. Never silently change the predecessor or generate a replacement on timeout.

**Owner lookup.** Use the same bucket lookup and coverage test as for contacts (§8.2.1). An opened leaf authenticates the latest history position `M`, head and `V` together. If omitted after a complete read, the last completed audit supplies all three, including the initial empty state. Check every local identity encountered during a contact refresh, but only request history for an owner audit. A contact refresh alone sends no full fingerprint.

**Detecting an incomplete audit.** As soon as a local identity’s position `M` authenticates under a pinned checkpoint, whether through a DISPLACED group terminal or an opened leaf, read `s`, the tree size of that identity’s most recent completed audit in durable storage. In the same transaction, compare `M` with `s`. Serialize this transaction with owner audit commits (§8.2). Never wait for a bucket record to confirm a position already authenticated by a group proof.

- If `M > s`, the client MUST immediately persist `pending_audit_position = max(pending_audit_position, M)`. This applies even to an authorized event, an unchanged key or an ineffective publication, and even if a later check fails.
- If `M ≤ s`, leave `pending_audit_position` unchanged. A delayed response covered by a concurrent audit cannot reassert `AuditIncomplete`.

Never substitute the bucket cutoff, global pin size or a stale copy of `s`. Neither a timeout nor an unauthenticated record changes the pending position. The independent revocation rule always applies.

**Restrictions.** While `AuditIncomplete` or `RecoveryPending` is set or `unresolved_own_publishes` is nonempty, warn locally. The client MUST NOT encrypt, sign detached files, create a `Publish` or retry a publication under that identity. The client MUST still allow owner audits and `Revoke`. Decryption and verification continue under §8.3, including the usual revocation checks. Neither acknowledging an alert nor overriding the offline staleness policy lifts these restrictions.

**Verification.** Require a complete bucket lookup at the target body. Compare the result with the current completed audit at size `s`.

- **No append (`M ≤ s`).** Require an identical position, head and reduced state and a clear flag. The owner may then commit through the target size without requesting history. A mismatch is an error. An unchanged target cannot clear an outstanding flag.
- **New history (`M > s`).** Require the durable flag and a changed head. Fetch `GET /audit/{id}/{old_head}/{new_head}` (§7.5) from the last completed head through the authenticated target head. Verify the suffix as follows.
  1. Require a nonempty sequence of complete records with strictly increasing indices `j` in `[s, cp.tree_size)`. Verify every event under §4.1 for this identity. Apply revocation evidence immediately.
  2. Starting from the completed state and head, replay §4.2 for this identity and extend the chain (§5.2) at each supplied index. Require each record to belong in the history, including only the first effective `Revoke`.
  3. Require the final head, last index plus one and reduced `V` to equal the authenticated target head, `M` and `V`, respectively.

In either case recheck the pin, completed audit and pending position under §8.2. At the atomic commit require the verified owner history position `M ≥ pending_audit_position`. On failure or deferral preserve the last completed audit and the pending position.

**Audit result.** Compare each `Publish` in the new suffix with the durable authorization set by exact leaf hash, including ineffective and superseded events. Only a successful owner audit commit may clear `AuditIncomplete`. In one transaction, record the completed audit with its target checkpoint, position, head, state and freshness, set `pending_audit_position = 0` and add each unknown `(id_self, j, leaf_hash)` to `unresolved_own_publishes`. Preserve earlier unresolved occurrences and alert prominently on any new ones.

In that same transaction, set `Included` for each `Publish` hash in the suffix and set `Effective` if replay applied any occurrence of that hash (§4.2). Both `Verified` and `NotFresh` audits establish these historical facts. Never clear a set flag, including on an ineffective replay, supersession, retirement or revocation. A failed or deferred audit changes neither flag.

If the final authorized binding names an `ek` with no `dk` in the keyring, warn that the owner cannot decrypt new messages to that key. Loss of a `dk` alone leaves the publication authorized. Subject to the restrictions above, the owner can publish a replacement or retire the key using the audited state.

**Owner recovery.** If only the completed audit was lost, the owner can replay the history and check every `Publish` against the retained authorization hashes. Replay reconstructs the signed events and their effects. It cannot reconstruct the owner's authorization records.

1. On loss of the completed audit or either publication set, durably set `RecoveryPending` before using the identity. In the same transaction, initialize the owner audit for replay from `start(id_self)` at size zero (§8.1). If `AuditIncomplete` is set when recovery begins, the client MUST replay from `start(id_self)` even if a trusted backup contains a later completed audit. Otherwise a trusted backup may supply a later audit base only if it includes both publication sets and their flags as of that audit. Replay reconstructs missing flags. Preserve the global pin, revocations, `pending_audit_position` and all surviving publication records, including any flags already set.
   - In the same transaction, preserve the latest surviving owner checkpoint for continuity checks (§8.1) and any surviving pair of `last_verified_sync_time` and `last_verified_local_time` for the commit checks in §8.2. When restarting from size zero, clear the completed audit and its `freshness_status`. The retained checkpoint and timestamps alone supply no coverage.
2. Merge authorization hashes for this identity only from trusted backups of the original pre-release records. Serialize restoration with audits and publication. Never infer authorization from a logged event, possession of the corresponding `dk`, a later rotation or retrospective approval.
3. Complete the owner audit under §8.2. In each `Verified` owner commit, including one with an unchanged head, remove every unresolved occurrence whose exact hash has been restored. If no unresolved occurrences remain, clear `RecoveryPending` in the same transaction. A `NotFresh` audit can advance replay but cannot resolve occurrences or finish recovery. Without any retained or restored authorization hashes, recovery requires a history containing no `Publish` at all. Even an ineffective publication needs its own authorization hash. Revocation remains permanent.
4. If the authorization records were intact and a publication is unknown, or if its original authorization record cannot be recovered, the owner MUST treat this as suspected signing-key compromise and immediately revoke the identity (§2.3). If the owner cannot issue or activate a `Revoke`, the restrictions above remain in force.

**Publication confirmation.** Distinguish four milestones for a particular signed `Publish`.

| Milestone | Evidence and reporting |
|---|---|
| Submitted | Report admission immediately upon receiving an empty `200 OK` (§7.3). No durable acknowledgement record is required. |
| Included | The stored `Included` flag establishes that the exact publication occurred in the audited history. |
| Effective | The stored `Effective` flag establishes that at least one occurrence took effect. |
| Current | Derive from the active entry in the last completed owner audit, including for a retirement. |

Answer historical queries by exact publication hash from durable state, including after restart. A clear flag means only that the corresponding milestone has yet to be established. Confirm `Current` at a specific checkpoint only if the last completed owner audit there was `Verified`, its active entry names that exact leaf hash and there is no revocation, incomplete audit, pending recovery or unresolved publication. Key equality alone never confirms a publication.

Two publications made from the same audited predecessor can compete for the same sequence. At most one takes effect (§4.2). For example, if a submission times out and the owner authorizes another rotation, the first one can still become current. Audit both against their authorization hashes. If the owner still wants a change, construct a new publication from the resulting audited state.

Submission responses never change the audited binding or keyring. A timeout or an audit that omits an event gives no assurance that the event will stay absent. Keep the authorization history even when the caller discards the event bytes.

**Revocation confirmation.** Confirm that an identity is revoked in the log when a committed contact record or completed owner audit has an authenticated `Revoked` directory entry. Revocation is terminal, so a `NotFresh` commit suffices. The entry identifies the first effective certificate. If its hash differs from the submitted certificate’s hash, the entry establishes nothing about inclusion of that submission (§4.2). Local revocation takes effect immediately under §§8.1–8.2 and alone supplies no evidence of publication.

### 8.3 Integration with [MESSAGES.md](MESSAGES.md)

All [MESSAGES.md](MESSAGES.md) operations run **offline** using durable local state. Decryption and detached-signature verification MUST NOT automatically initiate network requests (§2.3 Target 6, §2.5).

**Operation snapshot.** At the start of each operation, take one consistent snapshot of the durable local state (§8.1) and applicable policy, and sample `now` once. Use that snapshot for all key selection, authorization and status decisions. Apply the restrictions in §8.2, including any pending recovery, as of that snapshot. Later refreshes, revocations and policy changes affect subsequent operations. A stateful reader takes its snapshot at open and uses it for all reads and seeks until close. Do not recheck key status mid-operation or hold locks on client state across file I/O.

For each identity involved, use the freshness information from its last committed bucket refresh or, for a local identity, its last completed owner audit. A failed or deferred refresh has no separate offline status (§8.2). If `last_verified_local_time` is set and `now` is unavailable, unreliable or earlier than that sample, treat the observation as stale. Otherwise, when `last_verified_sync_time` is set, compare `now − last_verified_sync_time` with local policy. Only the signed observation time determines age, including after a restart. Users may choose to operate offline indefinitely with an explicit warning that a key may have rotated or an identity may have been revoked.

**Warning delivery.** For decryption, authentication and detached verification, including range reads, the client MUST deliver required warnings to the local user or trusted caller before releasing any plaintext, file bytes or metadata. For privately staged output, deliver the warning before copying the first byte to the caller. A warning returned only on success can be lost if a later write, flush or verification fails. Signer status alone does not establish successful verification of the entire file.

**Contact and sender status.** Resolve a nickname to its fingerprint. Resolve sender or signer status only after the applicable authentication checks in items 2 and 4 below. Call `resolve_sender(id_S)` on the authenticated fingerprint, including for a signer supplied by the caller. Use the completed owner audit for a local identity and the committed contact record otherwise. Apply the first matching row using the operation's original snapshot.

| Evidence at operation start | Contact status | Sender status |
|---|---|---|
| Stored revocation, including an explicit import | `Revoked` | `Revoked` |
| No applicable record or no `last_verified_sync_time` | `Unchecked` | `Unchecked` |
| `Active(_, Some(ek), _)` | `Ready(id, ek)` | `Valid` |
| `Absent` or `Active(_, None, _)` | `NoEncryptionKey` | `Valid` |

A revocation overrides missing coverage. An incidental record supplies no coverage. With a verified observation, even a proven absence permits sender verification because the signature and pinned fingerprint establish the binding to the embedded verification key. Staleness warnings still apply.

**Own-identity log consistency (`own_state_matches(id_self)`).** Return false on `AuditIncomplete`, `RecoveryPending`, revocation or any unresolved own publication. For a completed audit, accept `Absent` or an `Active` directory entry whose exact publication hash is in `authorized_own_publishes`. Keyring membership alone establishes no authorization. A missing `dk` prevents decryption with that key and selection of the corresponding `ek` for a local recipient. Before the first completed owner audit, only a newly generated identity with `authorized_encryption` still clear may sign offline, with an explicit unchecked-status warning. This exception gives no evidence of absence and cannot authorize encryption.

1. **Encryption** ([MESSAGES.md](MESSAGES.md) §6.1)
   - Require coverage of `id_self` by a completed owner audit with at least one verified observation, no revocation and `own_state_matches(id_self)`, whether or not the sender is a recipient. On failure refuse and apply the audit, recovery and revocation rules in §8.2.2.
   - Warn if any involved identity has `NotFresh` status or a stale observation. Local policy may also require refusal.
   - Resolve each requested recipient to its fingerprint `id_R`. If it belongs to any local identity, including the sender, use only that identity's completed owner audit for the binding and freshness, even when addressed through a contact nickname. Require at least one verified owner observation, `own_state_matches(id_R)` and an audited `Active(_, Some(ek_R), _)` entry. Require the matching `(ek_R, dk_R)` in that identity's keyring and use that `ek_R`. Never fall back to the contact record.
   - For every other recipient, require contact status **`Ready(id_R, ek_R)`**.
   - Refuse the entire operation if any recipient fails its checks. Otherwise deduplicate the resolved `(id_R, ek_R)` recipient targets.
   - Call [MESSAGES.md](MESSAGES.md) §6.1 `Encrypt(sk_self, recipient_targets, plaintext)`.

2. **Decryption, authentication and range reads** ([MESSAGES.md](MESSAGES.md) §§6.2–6.2.2)
   - **Receiver pairs.** Supply all retained `(id_self, dk)` pairs from the local keyrings, including keys whose publication has yet to be observed. Revocation of a local recipient leaves its retained keys usable for decryption.
   - **Acceptable senders.** Start with the caller’s exact set of sender fingerprints, including untracked fingerprints. An omitted set defaults to all known contact and local fingerprints. An explicitly empty set stays empty. For remote or automated callers, remove all fingerprints with stored revocations. For local interactive callers, retain them so the user can learn of revocation after authentication. If there are no receiver pairs or the resulting sender set is empty, return the same opaque rejection without calling the receiver.
   - Implementations MUST defer `resolve_sender(id_S)` until the applicable authentication checks succeed. The manifest alone cannot authenticate `vk_S` ([MESSAGES.md](MESSAGES.md) §5.4). A caller-supplied fingerprint with no contact or owner record resolves to `Unchecked` unless a stored revocation applies.
     - **Sequential decryption or authentication without plaintext output.** Complete all checks through `σ_end` and EOF, staging any plaintext privately. Resolve the sender before releasing plaintext, `L` or manifest metadata.
     - **Seekable range reads.** Authenticate the header and trailer, including `σ_end`, require `body_root = BodyEmpty` when `L = 0` and check `msg_len = P`. Resolve the sender before checking range bounds or processing any chunks, including bytes read ahead during recipient search.
   - Apply the sender status before continuing.
     - `Revoked` — **REJECT** unless the historical recovery exception below applies. On rejection, discard staged output and release no plaintext, range error or metadata. Report revocation only to the local user.
     - `Unchecked` — Either proceed with an explicit **Valid (status unchecked — no verified coverage for this identity)** warning or withhold plaintext and prompt the local user to refresh (§8.2).
     - `Valid` — Continue the applicable message procedure. Warn prominently on `NotFresh` or a stale observation and enforce any local refusal policy. If the matched `ek_R` differs from the last audited binding for `id_self`, warn locally. It may be an older key or one the owner has yet to observe in the log.
   - **Historical message recovery.** A client MAY offer an authenticated local user the option to recover plaintext from a revoked sender. Disable recovery by default and exclude remote and automated callers. After the sender checks above, warn that the sender is revoked and obtain explicit, interactive consent for this operation before releasing any output. This also applies to messages sent to oneself under the revoked identity. Enforce all [MESSAGES.md](MESSAGES.md) checks applicable to sequential decryption or the requested range. Label recovered plaintext **Unauthenticated (sender revoked)**. The exception never applies to authentication without plaintext output or to detached verification.
   - Implementations MUST disclose distinct rejection causes only to the local user or trusted local UI. Remote callers MUST receive at most a single opaque rejection. Timing can still expose recipient membership (§2.5).

3. **Detached signing** ([MESSAGES.md](MESSAGES.md) §7.2)
   - Require `own_state_matches(id_self)`. Refuse while `AuditIncomplete` is set. Warn and enforce the user’s staleness policy if the owner has no verified observation, the last audit has `NotFresh` status or the last verified observation is stale.
   - Call [MESSAGES.md](MESSAGES.md) §7.2 `Sign(sk_self, file, encoding)`.

4. **Detached verification and range reads** ([MESSAGES.md](MESSAGES.md) §§7.3–7.3.1)
   - Supply all known contact and local fingerprints, including revoked ones, or the caller’s fingerprint for direct verification. Read `vk_S` from `[1..2593]` and compute `id_S = pkh_mldsa(vk_S)`. On any format or cryptographic failure, **REJECT** regardless of local status.
   - **Signer status.** For a flat signature, resolve the signer after complete verification. For an indexed signature, resolve the signer once the signed length and root authenticate, including the `EmptyFile` check for `L = 0`. For range reads, first complete [MESSAGES.md](MESSAGES.md) §7.3.1 step 1. Apply signer status before releasing any metadata or file bytes.
   - For `Revoked`, withhold length, file bytes and range data and report **Invalid (identity revoked)**. For `Unchecked`, warn that the signer has no verified coverage. For `Valid`, give any `NotFresh` or staleness warning and enforce local refusal policy. Clients MUST NOT automatically initiate network requests based on `id_S` (§2.3, Target 6).
   - **Indexed reads.** Release bytes only from verified leaves under the signed root. A later failure leaves earlier authenticated releases valid. Report range success only after checking the bounds and verifying all paths and leaves required for that range ([MESSAGES.md](MESSAGES.md) §7.3.1). Range success covers only that range, even when the reader reaches EOF.
   - **Complete verification.** Report **Valid** for the entire file only after all checks in [MESSAGES.md](MESSAGES.md) §7.3 succeed, including exact file and signature lengths and, for indexed signatures, verification of every node and leaf. For an `Unchecked` signer, report **Valid (status unchecked — no verified coverage for this identity)** on complete success.

## 9. Randomness and constant-time execution

All unpredictable values—`ML-DSA-87` key generation seeds (`ξ`) and hedged signing randomness (`rnd`), and `ML-KEM-1024` key generation seeds `(d, z)`—MUST be drawn freshly from `RBG` ([MESSAGES.md](MESSAGES.md) §8). An `RBG` failure MUST fail the operation.

Log and witness servers MUST use constant-time implementations for operations on secret inputs, including signing under `log_sk` and `witness_sk` (§§2.2–2.3). `ML-DSA-87` [FIPS204] signing uses a variable number of rejection-sampling iterations. Within each iteration, implementations MUST avoid secret-dependent branches and memory indexing and evaluate all rejection checks before branching on acceptance. Every signing call MUST use fresh hedged randomness `rnd ← RBG(32)` so an adaptive caller cannot induce repeatable deterministic signing traces.

For the exact durable target, a witness MUST reuse its cached response on successful requests until the response reaches `WITNESS_RENEWAL` (§6.2). This limits signing on public replays while permitting periodic renewal. See §10.5 for deployments that expose user signing online.

Log hashing, frontier extension and verification of map proofs and history chains operate solely on public inputs, are deterministic and use no randomness.

## 10. Operational guidance (non-normative)

This section gives operational guidance for deploying the protocol in §§3–9.

### 10.1 Log admission, abuse controls, and priority revocation lane

The log server validates every admitted event, even one that makes no directory change. Budget bandwidth and verification work for every event at directory servers and for each batch a witness validates directly. At least `k − f` honest witnesses directly validate each certified event (Appendix B.2). A lagging witness can skip replay of a certified prefix (§6.2). A high update rate in a single prefix can also make refreshes there expensive. Distinguish the deployment's admission rate from the protocol's per-batch and per-response limits.

- Bound incoming bytes, concurrent signature checks, queued work and accepted events per interval. Rate-limit repeated submissions, including ineffective ones. Monitor time to inclusion and directory growth by prefix.
- Reserve independent capacity for `Revoke` so a publication flood cannot starve revocation. Allow submission without demonstrating prior publication or control of the original publishing account. Charge an identity-specific allowance only after verification, since anyone can copy a public `vk`. Direct revocations also consume the aggregate revocation budget.
- Use authentication, anonymous admission tokens or short-lived HTTP challenges as appropriate. Do not bind challenge lifetime solely to log size, which may stay constant. A policy that links submissions to accounts can expose identity ownership.

### 10.2 Checkpoint publication, clocks and witness operations

- **Witness availability.** For public deployments, prefer `3`-of-`4` independently operated witnesses. Any two quorums overlap in at least two keys, preserving an honest intersection with at most one faulty witness. Three responsive honest witnesses can continue publication with one unavailable. Monitor publication backlog separately from the number of recent cosignatures available to clients.
- **Publication.** Balance the signing and proof costs of small batches against publication latency, especially for revocations. Avoid waiting indefinitely for a full batch. Keep the shared checkpoint TTL short compared with the 60-second renewal cadence. Monitor the age of the quorum, including on idle logs. Allow room for clock differences, transfer time, retries and outages within the 300-second window. A bucket refresh or owner audit that outlasts the window can still commit authenticated data as `NotFresh`. A later refresh can check renewed cosignatures and reuse unchanged cached data. Back up the event log, published checkpoint with its cosignatures and any pending record (§6.3).
- **Clocks.** Protect and monitor client and witness time sources independently. Check for drift and steps after suspend, restart or restore. A slow client may temporarily see future signatures, and a fast client may reject recent observations as expired. Multiple witnesses depending on one faulty time source can exceed the assumed fault budget.
- **Incident response.** A successful sync can miss a very recent revocation. Distribute the signed `Revoke` certificate for immediate local import when needed (§8.1).
- **Witness alerts.** Distinguish conflicting signed bodies from invalid proofs, replays and stale requests (§6.2). Monitor proof generation time, repeated `409` responses, catch-up delays and validation failures. Check that the log retains its published certificate and can compute the required subtree roots.
- **Witness backups.** To detect rollback on restore, compare the restored state with an independent durable record kept current across advances and renewals (§6.2). If the operator cannot identify which logs lost state, retire the witness key for all logs.
- **Witness policy.** Verify that every client and server has the same pins, threshold and fault bound, including witnesses joining an existing log. Replacing a key changes the policy even if the operator stays the same. This protocol does not specify policy transitions. Checking overlap between two sets alone cannot establish which policies validators relied on for earlier catch-ups.

**Witness capacity model.** At 10 million active identities with four encryption-key rotations per year, one advance per minute gives `q = 40,000,000 / 525,600 ≈ 76` distinct updates per batch on average. With 100 million additional revoked identities the depth is 18 (§2.5). For illustration, assume existing owners, 22 branches and 16.5 opaque siblings per identity after path sharing, and one rank pair per identity. A direct request takes about `4,996 + 2 × 22 × 76 + 1 + 76 × (8,861 + 217 + 16.5 × 72 + 16) = 789,773` bytes (§5.3). That is about 105 kbps inbound and 415 GB per year per witness, excluding retries and transport. One 4,635-byte response per minute costs about 200 MB per 30 days outbound.

**Batch sizing.** Allow `8,861 + 38,122 = 46,983` bytes per event including its prior leaf and share of the multiproof (§5.3). A maximum-length header gives `floor((MAX_BATCH_BYTES − 5,292 − P_max) / 46,983)` guaranteed events (§6.3).

| Pinned keys | Maximum proof (bytes) | Minimum available validation data (bytes) | Events guaranteed to fit | Spare bytes at that count |
|---:|---:|---:|---:|---:|
| 4 | 31,896 | 67,071,676 | 1,427 | 26,935 |
| 256 | 1,199,947 | 65,903,625 | 1,402 | 33,459 |

The `3`-of-`4` policy allows 1,427 events even if the fourth signature arrives after reservation. A batch of 1,402 fits across all policies. Larger batches are valid whenever the actual validation data fits with the reserve. Publish smaller batches promptly, especially for revocations. Bursts can require several sequential quorum rounds. Monitor queue depth and time to publication.

**Witness catch-up.** A known starting size can save a round trip and a second transmission of the batch. Without a hint a lagging witness can respond after the header, though the log may already have sent the entire request. In the §6.3 example the proof adds 19,293 bytes to an advance. An idle renewal with the same proof takes 24,169 bytes. Recovering a lost reply takes just 4,876 request bytes if the witness already installed the target. Otherwise the extra round trip precedes the full advance.

**Witness memory and storage.** The 64 MiB request cap excludes parser, signature verification and tree working memory. Bound concurrency and avoid expanding all 512-level paths in memory. With one byte for `halted`, the pinned log key and durable record together occupy at most 16,607 bytes per log (`2,592 + 656 + 4,627 + 4,096 + 8 + 4,627 + 1`). Budget separately for the common witness keys (2,592 bytes each), configuration and storage overhead.

### 10.3 Key rotation cadence, stale `dk` retention, and directory sync costs

- **Rotation and retention.** Publish a fresh `ML-KEM-1024` key roughly once a quarter. On suspected `dk` compromise, rotate or retire encryption immediately (§8.1). Keep enough prior keys for the expected offline delivery window, for example one or two quarters. Offer configurable retention and securely erase deleted keys. Coarse rotation limits directory traffic. A small number `K` of receiver pairs bounds the cost of rejecting a nonmatching message at `MAX_RECIPIENTS · K` (`4,096 · K`) decapsulations ([MESSAGES.md](MESSAGES.md) §§2.5, 6.2).
- **Directory planning.** A directory operator could use 32 MiB as a planning target for a cold read of one bucket. Monitor the combined size of its numbered batches, including progressive proofs, and investigate unusually large buckets. The target is internal to the directory. It requires no signaling, client accounting or change to the split rule. Budget separately for directory replication, including proofs, prefetches, failures and retries.
- **Directory operation.** Monitor directory replay lag independently of checkpoint publication. Retaining superseded representations for ten minutes gives two witness freshness windows. Share group proofs across lookups for the same map digest and numbered responses across checkpoints for unchanged buckets. Every history append changes the map digest and the affected bucket, even with no key change.

**Directory replication.** In the three-year model in §2.5, a bootstrap from zero transfers 120,000,000 events in 468,750 event requests. If the directory retains the outstanding roots, each request after the first consumes one previously supplied root in this aligned example. None remain at completion. The 468,749 roots add 29,999,936 bytes to 1,063,320,000,000 raw event bytes (0.00282%). Losing the cached cover adds at most 7,552 proof bytes to the next batch without an extra request.

Budget storage for private replay and its durable writes alongside the serving state. Separate the replication cache from downstream caches. A directory retaining the cover can derive the request sequence from the starting and target sizes alone. Bound any prefetching and verify and commit in order. The initial URL depends on the target size. Later requests for aligned subtrees can be shared across targets.

**Client frontier extension.** At depth 18 a checkpoint with all four witness signatures takes 23,528 bytes. A compact extension takes at most 8,064 bytes regardless of the number of skipped checkpoints. `GET /extension/10000/10230` returns eight roots in 512 bytes. The URL reveals the starting size to the directory and caches on the client path.

**Group proofs.** At depth 18 a proof for 32 buckets takes at most 3,809 bytes (§5.3). Even on a day with no changes to a selected bucket, a client may need the checkpoint, a frontier extension and a new group proof.

**Recommended batch schedule.** To keep requests independent of which tracked contact prompted a lookup, group contacts and local identities by their first `b` bits at the target checkpoint. Select each requested bucket once and share one verified proof per group. Use the bucket’s `covered_size` from §8.2.1. Let `p₁` be the authenticated bucket maximum and `p₂` and `p₃` the additional positions authenticated for that bucket, if available. Treat unknown positions as zero for scheduling only. Use the first matching row.

| Initial condition | Batch endpoints to request together |
|---|---|
| `p₁ ≤ covered_size` | None |
| `p₃ > covered_size` | `/1`, `/2`, `/4` |
| `p₂ > covered_size` | `/1`, `/2` |
| Otherwise | `/1` |

After each verified round, stop if `newest_remaining ≤ covered_size`. Otherwise double the greatest endpoint requested and fetch that batch alone. This schedule uses the same requests for every tracked contact in the bucket given the same checkpoint and local state.

**Scheduling example.** At cutoff 10,000, positions `(10,220, 10,140, 10,001)` justify requesting `/1`, `/2` and `/4` together. If ranks three and four have positions 10,001 and 9,980 and the remaining maximum is 9,820, verify both records and stop. With `split[b] = 10,080`, the bucket would expose only the first two positions. Request `/4` in a second round because the remaining maximum after `/2` is 10,001.

**Refresh costs.** The following estimates assume the recommended schedule at a fixed bucket version with no retries or cached responses. For `m > 0` distinct histories above the cutoff, a successful read takes `1 + ceil(log₂ m)` batch requests and returns fewer than `2m` records. For `m = 0` the group proof suffices. For a bucket with `n > 0` leaves, a cold read transfers exactly `n` records and `n − 1` nonempty sibling summaries. Each opening consumes one subtree and adds its nonempty siblings, starting with one subtree and ending with none. The terminal depth and bitmap together cost at most `2 + ceil((512 − b) / 8)` bytes per record. One encryption key change with nine nonempty siblings at depth 18 costs at most `8,933 + 9 × 72 + 2 + 62 = 9,645` bytes. A corresponding owner audit adds an 8,873-byte history record.

Assume uniform fingerprints, 10 million active encryption keys, four rotations per identity per year and daily checks. Model distinct changes per day as Poisson with mean `40,000,000 / (365 · 2^b)`. Ignore registrations and other history appends. The estimates include rounded batches and progressive proofs. They exclude checkpoints, extensions, group proofs, transport, owner histories and retries.

- **Daily bytes** average over all days. For a simple approximation, charge each returned record 8,933 bytes plus two bytes for the terminal depth and the maximum bitmap length. Allow nine nonempty siblings for the first opening and seven more per subsequent opening to account for shared paths. Actual costs depend on the path lengths and types of records returned by rounding.
- **Data rounds** count sequential rounds of batch requests on days when the bucket changes. Assume all three positions are known or coverage includes the latest split. The first round then fetches up to four records. Each subsequent round doubles the endpoint.
- **Cold reads** use the stated population, one record per identity and the proof bounds above.

| Additional revoked identities | Depth | Mean active per bucket | Daily changes | Daily bucket bytes | Mean daily data rounds when changed | Example cold read |
|---:|---:|---:|---:|---:|---:|---|
| 100 million | 18 | 38 | 0.42 | 4.1 KB | 1.0002 | 420 leaves, 3.19 MB |
| 0 | 14 | 610 | 6.69 | 85 KB | 2.03 | 610 leaves, 5.53 MB |

With three known positions, a cold read of 420 leaves takes 10 requests through `/512` in eight data rounds, about 400 ms at a 50 ms round-trip time before payload transfer. For 610 leaves it takes 11 requests through `/1024` in nine rounds. Two known positions add one round and a maximum alone adds two for these examples. For a fixed bucket and cutoff, these variations in the first round transfer the same records. Concentrated fingerprints, frequent ineffective publications and old owner audits sharing the cutoff can raise costs.

### 10.4 Hardware-key recovery and archival verification

- **Owner recovery.** If a hardware signing key survives the loss of local software state, replay can recover the publications but cannot establish which ones the owner authorized. Events carry no timestamps or device identifiers. A familiar final key may follow a temporary unauthorized rotation. For safe recovery without revoking the identity, back up `authorized_own_publishes` alongside the offline `Revoke` certificate. Retain all authorization hashes, including competing publications, at 64 bytes each.
- **Historical message recovery.** A stolen signing key can produce new forgeries indistinguishable from legitimate archives. When offering recovery under §8.3, item 2, explain that even a message passing every cryptographic check may have been forged. Keep the warning visible with the recovered plaintext.
- **Archival verification.** For authenticity across future revocations, use external timestamps or pin receipts locally before revocation. A receipt can bind a verified message or signature digest to a witnessed checkpoint size (§2.5).

### 10.5 Deployment timing and network privacy hygiene

- **Independent verification and lookup privacy.** To verify the entire log, run a directory server locally (§6.4) and configure the thin client to use it (§8.1). The server replays every event and retains the histories needed to serve owner audits. The client still verifies the witness quorum, frontier extension and directory answers and compares its own publications with its local authorization records. To keep all lookups local, configure only local directory servers. Keep caches, access logs and telemetry within the same trust boundary. Isolate replication from request processing so a burst of lookups cannot change upstream polling, intervals, headers or retries. The log and its caches still see replication timing, volume and progress.
- **Transport privacy.** Assume public services and their intermediaries can correlate observations. Directory requests expose prefixes, timing, cache history and possibly relationships to the directory operator. An owner history request discloses the exact fingerprint and both heads. Checking an unchanged owner history requires no full fingerprint in any request. Submissions disclose the key directly to the log server. An anonymizing transport such as Tor or an independent oblivious HTTP relay can reduce IP linkage. Integrity still depends on independently operated witnesses.
- **Online signing services.** Deployments that expose participant signing operations over a network should apply the same per-iteration constant-time execution and fresh hedged randomness required of logs and witnesses (§9). Such user signing services are outside the threat model in §2.2.

## 11. Versioning

This specification defines version 1 (v1) of the Actual Trash key distribution layer, matching v1 of [MESSAGES.md](MESSAGES.md). Protocol suite selection is out of band. All domain-separation labels use the `"actual-trash-v1 "` prefix (§3.1) except the unversioned public-key hashes `pkh_kem` and `pkh_mldsa`. Incompatible future versions MUST use distinct version prefixes and MUST NOT share `Label` namespaces with v1.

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

## Appendix A. Test vectors

Test vector suites for this specification SHOULD cover the following cases. For stateful cases, check the durable state and externally visible result at each step, including after restart. Cases for the recommended request schedule in §10.3 apply only when testing that schedule.

### A.1 Events and admission (§§4, 7.1, 7.3)

- Valid `Publish` (both `has_ek = 0` at `7,293` B and `has_ek = 1` at `8,861` B, at `seq = 0` with `prev_hash = 0^64` and `seq = 1` with `prev_hash = TLogLeaf(ev_0)`) and `Revoke` encodings with deterministic `ML-DSA-87` seeds `ξ` and hedged signing randomness `rnd`. For sidewalk revocation, construct `Revoke` from `ξ`, encode the certificate as `9,627` characters of unpadded URL-safe Base64, and decode it back to the original bytes (§4.3).
- Reject padding, noncanonical trailing bits and characters outside the URL-safe alphabet in a revocation certificate. Round-trip an identity as 128 lowercase hex digits. Reject uppercase, whitespace, wrong lengths and non-hex digits.
- Reject invalid `has_ek` (`2`), `has_ek = 0` with `8,861` B length, `has_ek = 1` with `7,293` B length, malformed `ek` (coefficient `≥ 3329`), non-zero `prev_hash` at `seq = 0`, cross-context signature replay (a `Revoke` signature under `sig:key:publish`), invalid event tag (`0`, `3`), wrong length, and trailing bytes.
- Exercise `Absent → Active(0, Some(ek_0), h_0) → Active(1, Some(ek_1), h_1) → Active(2, None, h_2) → Revoked`, `Absent → Active(0, None, h_0) → Active(1, Some(ek_1), h_1) → Revoked` and direct `Absent → Revoked`. In each lifecycle, `h_s` is the `TLogLeaf` hash of the effective `Publish` at sequence `s` (§5.1).
- Append a rotation at sequence 1 before the initial publication it names. Append that initial publication and check that only it has taken effect. In a faulty log, repeat the exact rotation bytes at a later index and require that occurrence to take effect. Check all three history steps and a lifetime count of two.
- Exercise competing signatures, skipped and repeated sequences, a wrong predecessor, unchanged optional keys, nonconsecutive key reuse, publications after revocation and duplicate revocations. Check `V`, `i`, `c`, `M` and the history head after every occurrence. Only the first revocation enters the history. Reject arithmetic overflow.
- Reject an unknown tag, wrong event length or invalid signature at admission. Reject an invalid raw event during both directory replay and direct validation, even when the expected log root includes the supplied event bytes.
- With peer throttling and publication authentication enabled before signature verification, submit a well-framed publication with an invalid signature. Check the authentication error without credentials, `429` from a throttled peer and `400` when verification runs. Require no append and the full admission allowance for a valid publication by the same identity.
- Pause a valid submission before durable append and require no success response. Lose the response after append, retry the identical bytes and require an empty `200 OK` with exactly one durable occurrence. Repeat with concurrent submissions. Admit two distinct valid signatures on the same publication fields separately. Reject a nonempty success body. An acknowledgement alone cannot confirm inclusion, effectiveness or a current binding.
- Return `3xx` from `POST /submit/event`, including same-origin `307` and cross-origin `308`, before and after durable admission. Require an unknown outcome. Follow no redirect and generate no replacement event. Retry only at the configured log after rechecking eligibility. Check `Cache-Control: no-store` on submission responses.

### A.2 Log frontiers and event intervals (§§5, 7.2)

- Check the empty genesis frontier and `TLogEmpty`. Extend from zero and from size 13 to 24. For the latter, consume roots of widths 1, 2 and 8 in order and require final frontier widths 16 and 8. Leave the input frontier unchanged, including on failure.
- Check `FrontierAppend` and `FrontierRoot` across `tree_size = 0, 1, 2, 3, 255, 256, 257, 513` with all three raw event lengths. Compare compact extensions from directory reads, witness proofs and log event responses with appending every event at height zero and with independently constructed roots. Check every frontier entry and the final root. Cover 255 to 257, 256 to 512 and 65,535 to 65,537. Reject missing, reordered, extra and corrupt roots.
- At published size 255 serve `/events/0/255` and return `404` for `/events/0/256` even if event 255 has been admitted. After publication through 513 serve both and check the first response is unchanged. Include intervals whose endpoints were never certified. Reject malformed, empty and reversed intervals with `400`.
- Check `/events/255/257`, `/events/255/511` and `/events/255/513` for two events, 256 events and one event plus two roots respectively. Reject length prefixes, invalid tags or flags, truncation in an event or a root and extra bytes. Check declared and streamed bounds, including with no `Content-Length`.
- For `/events/0/18446744073709551615` use 256 encryption-enabled publications and 118 synthetic roots. Require 2,275,968 bytes. Check the last one-event interval ending at that size and reject overflow.
- Use synthetic subtree roots to test height 63 and `tree_size = 2^64 − 1`. For the extension from size 1 to `2^64 − 1`, check that the directory serves exactly 126 roots in 8,064 bytes. Reject misaligned appends, size overflow and a retained frontier with the wrong length or root. An unchanged body must require no extension request.

### A.3 Directory commitments and proofs (§§5.1–5.3)

- Check fixed bytes for every tag, empty summary, hash label and prior leaf, including a missing leaf and an `Absent` leaf with history. Compare single-step, batched and independent replay on shared and disjoint paths. Cover repeated events, competing publications, direct revocations, publications after revocation and unchanged positions on repeat revocation.
- Check raw and bound digests independently. Expand singletons after 0, 55, 56, 128, 256 and 511 shared bits. Compare every affected summary before and after a split, at the next append and after reload. Include a second split at position 1,603 after repeated revocations.
- Decode prior leaves for a missing identity and an ineffective first publication. Require eight zero bytes for the former and `u64(M) ‖ u8(0) ‖ head` for the latter. Append an effective publication and then an ineffective one to the second history. Check `i + 1 < M` and reject `c = 0` for a present entry, `c > i + 1`, `i + 1 > M` and `M` beyond the checkpoint.
- At 799 identities add a first ineffective publication for a new identity. Require `N = 800`, `b = 1` and the trigger position in the signed list. Activate and revoke that identity without increasing `N`. Test the 1,600 boundary and arithmetic near `2^64 − 1`. Reject count regressions, impossible growth, altered or retroactive splits and missing or extra positions.
- Compare incremental ranks after each event to the latest qualifying positions of distinct leaves. In one bucket append A at 101, B at 108, A again at 115 and C at 120. Require `(120, 115, 108)`. Exercise splits in the middle of a batch and several splits before a descendant changes. Check equality at a split and the next position, preservation of digests across splits and at most one ranked node per path.
- Check all five tags and both forms of OPAQUE. With two fingerprints differing only in the last bit, compare the raw depth-512 OPAQUE payload and the bound progressive sibling against independent vectors. Check sibling ordering with populated siblings on both sides of a path.
- Exercise one terminal covering several absent targets, MATCH amid absent targets and a displaced singleton expanded by insertion. Compare replay with an independent rebuild. Reject invalid tag contexts, an empty BRANCH, premature terminals, inconsistent priors and displaced fingerprints outside the prefix or among witness targets. Commit to a redundant unary BRANCH above an explicit singleton and reject the proof even with a matching root. Accept the unary step required by a rank.
- For exact size fixtures use synthetic fingerprints, count fields independently, compare with the literal lengths below and verify the bytes against independently computed roots through the consuming interfaces. Check the §5.3 formulas and upper bounds across small exhaustive and larger generated trees, varying shared prefixes, priors and repeated targets.
- Give the all-zero fingerprint the newest history and add 512 older fingerprints, each differing from it in one distinct bit. At bucket depth zero require a 36,930-byte progressive proof, then traverse to exhaustion. With a 217-byte prior for that target require 38,122 bytes including its witness proof. In a separate tree omit the target to leave a displaced singleton at depth 511 and require 37,975 bytes including the empty prior.
- For group proofs at depths 0, 1, 5, 6, 14, 18 and 55, populate every sibling above the group and rank every bucket using synthetic split histories. Require 88, 177, 2,847, 2,921, 3,513, 3,809 and 6,547 bytes respectively. Also check an empty group, early singletons inside and outside the requested group and historical ranked ancestors beside current ranked buckets. At depth zero require `GET /proof/{directory_digest}/-` even for an empty map.
- Reject invalid group paths, reordered targets, noncanonical empty siblings, wrong maxima, digests or rank order, nested ranked nodes, missing or extra pairs, unequal pairs swapped in postorder and trailing bytes. Check the complete target set including buckets projected from an earlier terminal.
- Check progressive paths of 0, 1, 7, 8, 9, 511 and 512 bits from ordinary and, where applicable, ranked starts. At `h = e = 512` require exactly `0x0200`. Reject out-of-range depths, redundant empty steps, nonzero padding, explicit empty siblings and truncation at every field boundary.
- Open a bucket across several numbered batches. Choose the next rank from that bucket’s unopened subtrees, excluding siblings from the group proof. Reject a sibling maximum at or above the opened position, a repeated fingerprint or position, a next maximum inconsistent with a known rank and exhaustion before a known rank. Check that no rank pair appears in a progressive opening.

### A.4 Checkpoint verification and witness policy (§6.1)

- Verify `WitnessedCheckpoint` with fixed pins in several configuration orders. Check increasing fingerprint order, most significant bit first, `0xe0` for the first three of four (18,749 bytes at genesis), all four (23,384 bytes at genesis), a partial final byte, and all 256 signers (1,191,875 bytes at depth 55). Verify an archived certificate using the original pins. Reject 257 configured keys, nonzero padding, reordered, missing or extra replies, `k − 1` signatures and a bad extra signature after `k` valid ones. Check the log fingerprint, genesis bounds, regression and equal-size equivocation.
- Timestamped signing with fixed keys, times and hedged randomness. Check byte order, lengths, changes to the signed time or body, and rejection of untimestamped signatures and trailing bytes.
- Reject `k = 0` at configuration for every role. Require a quorum before publishing genesis or any advance. Reject a log signature alone at both the directory server and the client, even for a locally operated directory with a matching replay. Check that `GET /checkpoint` returns `404` at the log until first publication and at the directory until the first verified replay commits.
- Check a common `3`-of-`4` policy with `f = 1`. Reject invalid bounds, insufficient intersection and substitution of a different policy at catch-up. Refuse initialization if the witness’s own key is outside the policy. For a pair with independent evidence of first use, require durable genesis with an empty frontier, `halted = false` and no log signature, signing time or witness signature before the first request.
- Check that the provisioning procedure stops before witness initialization for a previously used pair or a pair with unknown history, including after total state loss. With each configured record in turn as the sole survivor, require the witness to reject initialization without modifying or recreating any records.
- On growth, accept an unchanged `D_root` and `N` after a repeated revocation. Reject a changed map whose maximum does not exceed the old size, even with valid signatures. At equal size permit new cosignatures only on the identical body. During an outage retain the pinned keys, threshold and fault bound at every role.

### A.5 Witness validation and catch-up (§§6.2, 7.1, 7.4)

- Witness `POST /cosign` at genesis, on advances and on renewal. Require exactly 4,635 bytes on success, `404` for an unknown log and `Cache-Control: no-store` on all replies. Check that the first genesis signature persists `log_sig`, `last_signed_at` and `witness_sig` together. Exercise exact cached replies at 0 and 59 seconds, renewal at 60, concurrent advance and renewal, and restart after renewal.
- Check exact lengths for the body (216–656 bytes), witness transcript (224–664 bytes) and header (4,852–5,292 bytes). Exercise different base and target depths and both flag values. For a known log require `400` for an invalid flag, `base > end` or a bad target signature and `422` for invalid target bounds. Check that a header error takes precedence over a durable halt or conflict.
- With `base = 100` and `end = 120`, test durable sizes `d = 90` and `d = 110`. Without a proof both return `409` immediately after the header with exactly `u64(d)`. At 110 return the same response even if a declared proof is missing. At 90 with a proof, return `400` for truncated `old` or `old ≥ 100`, `409` for `old = 89` without reading the certificate and proceed to certificate verification for `old = 90`. Unread bytes cannot change an early response or the durable state.
- At the durable base or exact target, send a redundant proof. Require `400` for invalid `old`, nonzero bitmap padding or a short proof. Derive the skip length from the embedded count, pinned bitmap width, set bits and transmitted `old`. Accept correctly framed redundant proofs with invalid signatures, insufficient quorum or corrupt roots. When needed, the same decoded proofs must fail with `422`.
- Mix all three event lengths on a direct advance. Require `400` for unknown or misplaced tags, invalid flags, unexpected length prefixes that break framing, explicit empty siblings, truncation or trailing bytes. Require `422` for inconsistent priors, invalid singleton data, an empty BRANCH, bad ranks or a decoded event with a bad signature or encapsulation key under a matching log root. On genesis or renewal reject any validation tail. On a duplicate advance accept an empty or arbitrary opaque tail within the limit. Require complete HTTP framing before returning even a cached signature.
- Check the 64 MiB limit exactly and one byte over, including with no declared length, a skipped proof and discarded duplicate data. Require `413` for excess. Before consulting durable state, accept 9,294 events at the first size check and reject 9,295. With the 4,876-byte header and 19,293-byte proof sizes from §6.3, require 9,291 events to pass the second size check and 9,292 to fail before reading replies or roots. Repeat both preliminary checks on a duplicate advance with an empty tail. Passing either check alone cannot establish that a batch fits.
- Accept a valid batch above 4,096 events when it fits. With four pinned keys, reserve 31,896 bytes even when only three witnesses have signed. Add the fourth reply after reservation and require the retry to fit. With a maximum header of 5,292 bytes, check the remaining validation budgets of 67,071,676 bytes for four keys and 65,903,625 bytes for 256 keys (§10.2). Check that 1,427 and 1,402 allowances of 46,983 bytes fit respectively, with less than one allowance left. At each boundary accept an exact fit and shorten the prefix before reservation for one byte over. Recompute the multiproof for the shorter prefix. Check the bitmap width change from eight to nine pinned keys.
- For a direct advance, exercise target and base substitutions, signatures for a different body, tampered prior entries, altered siblings or ranks in the map multiproof and omitted or reordered events. Reject a bad target log signature before buffering the tail and a wrong log root before checking any event signature or encapsulation key. Use successive publications for one identity to detect replay in the wrong order. Corrupt a multiproof on a duplicate advance and require the same signing and caching behavior without replay.
- Advance from size 100 to 120, lose the response while the body is pending and send a 4,852-byte renewal with `base = end = 120`, the saved target and signature, no proof and no validation data. Require `200` with the same cosignature within the renewal interval. At 60 seconds require a renewal. In both cases leave the body and frontier unchanged. Repeat with the original full advance to check duplicate handling. In a separate run, install the certified body at 120 during renewal, crash before signing and send the same advance. Require a new signature for the installed body without replay. For a conflicting signed body at 120 or a target below 120, require `422` even when the base differs.
- Sign one body, then advance within the renewal interval and crash before signing the new body. Recover the new body, log signature and frontier, the previous `last_signed_at` and no `witness_sig`. Reject clock rollback with `503`. When the clock reaches the prior signing time, send a renewal with only the header and require immediate signing of the installed body. Never renew the old body. Crash after persisting the signature but before replying and require the exact cached response on retry within the renewal interval.
- Disable outbound witness traffic. Use the §6.3 example with `N = 6,000` at the base. Start with no hint at the log and a cached witness reply at 10,000. Propose an advance from 10,230 to 10,260. Require `409` with `u64(10000)` after the header. Check the 19,293 extra bytes in the retry (§6.3), including all eight roots. Compare the entire frontier after each installation with full replay. Repeat with a gap too large to send as one direct validation batch. Test a renewal with synthetic roots spanning `[1, 2^64 − 1)` (126 roots).
- For a needed proof reject the wrong log, wrong certified size, insufficient quorum, invalid signatures, a different renewal body, inconsistent population or split history, malformed saved frontiers and missing, reordered or corrupted roots. Require no installation on failure.
- Present a valid certificate containing the witness’s own signature ahead of its rechecked state. Withhold all roots. Require a durable halt for that log and key and `503` without waiting. Crash or lose the halt write’s outcome. After restart refuse installations, new signatures and cached replies. Resume only after the operator independently establishes and atomically restores the latest complete record and clears the halt. If that is impossible, retire the key for this log.
- Reject malformed `409` bodies at the log. Test backoff and superseded requests. After a concurrent advance reaches the base or target, skip the redundant proof using the transmitted `old`. Stall a proof stream while another request advances or renews. Reject stale commits even when only the cached response changed. Race a local advance with the self-signature check. Reassess against the new durable state before halting.
- Start a renewal with `old = 0` and `base = end = 2`. Advance the witness to 1 while it reads the catch-up certificate. With an invalid peer signature or an invalid signature attributed to this witness, require `409` with `u64(1)` for the stale offset. With a valid certificate containing this witness’s own signature at 2, require a durable halt and `503`. Withhold the roots in each case.
- Crash immediately before and after each of the two installations and the signature write. Recover the last durable body, its log signature and matching frontier. Each installation clears `witness_sig` and preserves `last_signed_at`. Test uncertain writes and clock regression. Fail direct validation after valid catch-up and require the certified base to survive restart. Lose a successful reply, retry with and without the proof, require the exact cached bytes at 59 seconds and renew at 60.
- Let A, B and C certify a nonempty prefix before D first comes online. Let all signatures expire, restart the log without hints or batch proofs and take C offline. With outbound witness traffic disabled, request renewal from D at genesis. Require `409` with `u64(0)` and one retry carrying the certificate and roots. D must install the base without replay, a clock reading or a signature, then use its own clock to sign the renewal in that request. Require A, B and D to restore freshness. Repeat with a remembered starting size and require the proof on the first renewal. Vary the unavailable witness. Separately check that future signatures count for catch-up but cannot qualify for freshness until their timestamps arrive. Check direct validation per event against Appendix B.2. Two signatures alone must never permit catch-up under this policy.

### A.6 Checkpoint publication and recovery (§§6.3, 7.1)

- Under a log key with independent evidence of first use, require durable reservation of genesis before admission or signing, a saved log signature before distribution and published genesis before any advance. Admit events while genesis is pending.
- Check that the provisioning procedure stops before log initialization for a previously used key or a key with unknown history, including after total state loss. With each configured record in turn as the sole survivor, require the log to reject initialization without modifying or recreating any records.
- Publish two consecutive batches within one renewal interval. Delay replies to an idle renewal and start an advance before they arrive. Require publication as soon as the advance reaches quorum. Check idle renewals with an unchanged body and updated cosignatures, late replies for superseded bodies and audit of expired signatures.
- Limit concurrent uploads so quorum arrives with first attempts still queued. Publish immediately, then send the remaining first attempts with the original advance. Require no retries after publication. For a witness behind the base, construct its proof in two separate runs. Before publication include a late cosignature added to the base certificate. After publication require a retained quorum certificate for the original base.
- Hold an idle renewal in the queue across two renewal intervals with the body unchanged. Require the request to retain its place across both intervals and proceed when capacity becomes available. Check that the witness can renew again at the next interval.
- Restart during genesis and during an advance after reserving the body, after saving the log signature and after reaching quorum but before publication. Discard all derived pending data. Require the same body, reuse any saved log signature and publish a recovered quorum of expired responses without contacting witnesses. After publication require the matching published events, extension roots, frontier, map and histories and no pending record. Rebuild the identical validation bytes after shortening a batch with shared terminals.
- Recover an uncertain write with and without a pending advance. Rebuild derived state and deduplicate against all admissions, including those beyond the reservation. In separate runs lose a later admission, the published certificate or the reservation. Also test rollback to a valid snapshot, a reconstructed body mismatch and a corrupt saved signature or reply. On verification failure or possible state loss, preserve surviving records and halt admission, signing, renewal and publication until repaired.
- With `3`-of-`4`, publish with two qualifying times and one expired time. Deliver a fourth qualifying reply to that advance while the next advance is pending. Require the published checkpoint to become fresh immediately. Check the added cosignature and unchanged body and log signature. For both pending and published bodies, race replies from distinct witnesses and deliver older and duplicate responses. Retain only the greatest timestamp per witness without losing other entries. Discard replies for superseded bodies.
- With `3`-of-`4`, continue with one witness unavailable. For an advance from 100 to 120 with only two cosignatures, admit events through size 140. Take both signers offline, let their signatures expire and restart the log. Require the same base, target, log signature and validation bytes for `[100, 120)` on every full advance. Send a renewal for 120 to a third witness below 100. Require `409` and catch up only to the certified 100. Require it to validate the next 20 events directly before signing. Its reply must permit publication at 120, leaving `[120, 140)` for later batches. Check offline use and recovery at the original freshness threshold.
- Let the log publish 10,260 with replies from A, B and C before D’s `409` for size 10,000 arrives. Do not retry the superseded advance. Send D the next advance with a proof from 10,000 to 10,260 on the first attempt. Check that a verified reply updates the hint, a late smaller report cannot lower it and hints stay separate across logs and witnesses. Drop all hints on restart and repeat recovery.
- For a pending advance from 10,230 to 10,260, lose contact before catch-up, after installing the base and after installing the target. Keep a hint of 10,000 and recover with just the header for 10,260 each time. Require a full advance with a proof, a full advance without a proof and a successful response without retransmission, respectively. Check that recovery never sends a certificate for a pending target, changes the reserved body or retries a superseded request.
- Return `3xx` from `POST /cosign` before and after witness installation. Follow no redirect, including to another configured witness. Treat the outcome as unknown and exercise missing-reply recovery at the original endpoint. Discard a `200` for a different target or witness.

### A.7 Directory replication and serving (§§6.4, 7.1–7.2, 7.5)

- Publish and renew with all directory servers offline. Start an independent directory server with empty storage, the log URL and trusted public configuration. Permit upstream access only to `GET /checkpoint` and `GET /events/{start}/{end}`. Replay across multiple checkpoints, restart and catch up. Check frontier extensions and every §7.5 response against full replay, including signed revocations and owner histories. A lagging directory must cause neither a false absence nor a rollback.
- Reach 800 active identities, revoke one and restart the directory server at `N = 800`, `b = 1`. For an active identity, replay two publications with the next sequence and correct predecessor. The first repeats its current key and the second changes it. Require only the second to change the directory entry, both publications to extend the owner history and `b` to remain 1. Compare the map, histories and ordered bucket records with full replay.
- Replay the four requests in §7.2. Compare every saved frontier with independent replay and extend a copy with the outstanding roots to check the target at each step. Repeat from each saved position without the cache. At 256 require `/events/256/1024` with one extra root. Repeat with a corrupt cached root and require the same recovery. At 512 and 768 check that the URLs are unchanged. Require identical final states.
- Replay from 10,000 to 10,260. Check that the first response ends its events at 10,240 with roots for `[10,240, 10,256)` and `[10,256, 10,260)`. Fetch the final 20 events together with no roots. Exercise splits, ineffective publications and repeated revocations across batch boundaries.
- At 512 in the §7.2 example interrupt the transfer, corrupt an event or supply an incorrect proof. Preserve the serving state and the private prefix through 512. Check backoff and `Cache-Control: no-cache` on retries after malformed data or failed authentication. Simulate a cache ignoring the directive and serving the same invalid bytes. Send no validators or ranges. Reject `206`, `304` and mismatched lengths. Resume with valid data without fetching the first 512 events again.
- Restart during backoff after a malformed response at 0 and after a failed log root check at 512. Require `Cache-Control: no-cache` on the retried event request in both cases. At 512 resume the saved target without fetching a checkpoint. After a valid response the next interval may use the cache normally.
- Supply an authenticated, parseable event with an invalid signature in the first batch and in a later batch. Separately supply a matching log root and incorrect final map summary, count or split position. Require a durable replay halt with the exact target certificate and failure evidence. Preserve the serving state and prior private progress. Race a stale replay commit against the halt.
- Crash during the halt write or lose its result. On restart serve only the last fully replayed state, with no polling or automatic replay. Offer a later valid checkpoint. Require operator recovery from a known good state through the exact halted target, with no skipped events. Failed or interrupted recovery keeps the halt. Clear it only on atomic installation of that target after successful replay.
- Crash before and after each private commit and the final installation. Recover uncertain writes, reject stale concurrent commits and test inconsistent durable state separately from a lost proof cache. Advance the log and expire the saved target’s signatures during recovery. If private progress exists, recover the complete target certificate and finish replay before the next `GET /checkpoint`. Never expose a partially replayed prefix. While serving size 100 with private progress at 256, require `404` for `/extension/100/256`. After pruning and restart compare bucket summaries, tagged group proofs, history heads and progressive order with a full replay across a split.
- Synchronize an empty directory with certified genesis. Advance to a nonzero size and renew at that size. For both empty replay intervals, require no event requests and commit the exact upstream checkpoint. Check that renewal preserves the frontier, map, histories and serving data across restart. Reject a different body at equal size and an insufficient quorum without changing the committed state.
- Serve a directory’s latest fully replayed checkpoint and extensions without exposing the log’s event endpoint. Verify identical log and witness signatures and unchanged client policy. With synchronized clocks, withhold upstream traffic for 301 seconds after the newest cosignature. Repeated checkpoint reads must leave all freshness information unchanged. Commit a bucket refresh and an owner audit against that checkpoint. Require `NotFresh(StaleCheckpoint)` at each commit and preserve both prior freshness timestamps for each record. Withhold a new body until replay succeeds.
- With identical directory server state, clocks, randomness and upstream responses, compare upstream reads with no clients and with clients adding contacts, refreshing buckets containing revocations, auditing owners and retrying after cache misses. Require identical paths, headers, polling times and retries.

### A.8 Client pinning and freshness (§§6.1, 8.1–8.2)

- Check client freshness with fixed clocks. Cover ages 0, 300 and 301 seconds, future times, mixed ages, tied timestamps, `u64` boundaries, missing or regressed clocks, a compromised signer supplying the newest time, and exactly `k` versus `k − 1` qualifying signatures. Check the `k`th newest time and the offline age after replay and restart. For `k = 3` at `now = 1,000`, signed times `1,001`, `1,000`, `900`, `700` give `observed_at = 700`. At `now = 1,001` the first signature qualifies and the last expires, giving `observed_at = 900`.
- No client calls to the witness signing endpoint. Exercise genesis, stale client bootstrap retaining `Unchecked`, expiry during refresh, unconditional checkpoint reads, rejection of `304` on `/checkpoint`, same-body renewal, a stale advance carrying a revocation, deferral and failure. Require a durable pin even on stale bootstrap. Only a `Verified` commit for that contact or owner audit can update either freshness timestamp.
- Start with `last_verified_sync_time = 900` and `last_verified_local_time = 1,000`. At post-pin and commit samples 1,010 and 1,020, accept a qualifying quorum with `observed_at = 880`. Require `Verified` with times 900 and 1,020. Repeat after restart with either sample below 1,020, commit before the post-pin sample or an unavailable or unreliable clock. Require `NotFresh(ClockError)` even with expired signatures. With good clocks and too few qualifying times require `NotFresh(StaleCheckpoint)`. Preserve both times in either case.
- In one bucket, use two contacts whose prior local times fall on opposite sides of the post-pin sample. Check distinct freshness results at one atomic commit. Let the quorum expire before an owner audit commits. Separately race a refresh with a commit that changes freshness for the same record at the same body. Require a new post-pin sample and reevaluation with the current pin’s cosignatures. On failure or deferral report the incomplete refresh immediately and retain each prior status and both times.
- Exercise selective freezing with different quorums under the common policy. An earlier prefix can still qualify within the window but loses freshness beyond the bound in §2.3. Vary signing times, catch-up order and witness availability.
- Let the log publish checkpoints at sizes 100, 120 and 140. Keep the directory at 100 during replay, then advance it directly to 140. On first use, require the thin client to build its frontier at 100 via `/extension/0/100`, then extend it directly to 140. Compare both frontiers with full replay. Verify that the client succeeds even if the directory skips the checkpoint at 120. At size 140, require the directory to serve `/extension/100/120` and the log to serve `/events/0/120` (§7.2). Verify submission to the log and confirmation through the directory.
- Start pinned at size 100. Verify size 150 and require the pin write before any group, bucket or history request. Crash immediately after that write. Test both fresh and stale quorums. On restart require the checkpoint and matching frontier at 150, unchanged contact and owner state and no new observation time. Reject a second directory at 140 even with a fresh quorum. Resume at 150 with the same body and no extension request or extend the recovered frontier to a larger checkpoint.
- Reject an invalid quorum, missing extension or mismatched root without changing either part of the pin. On first use, a failed extension must leave the client unpinned. Simulate failed and uncertain pin writes. If the frontier alone is lost, rebuild it against the retained checkpoint and reject a mismatched root. Require recovery of a matching checkpoint and frontier before retry and no bucket or audit processing, including cache reuse, until the target is durably pinned. Race two advances and reject any attempt to overwrite the larger pin or commit a bucket or audit below it.
- Lose the checkpoint and restore the latest trusted copy with expired signatures. Reverify its policy and rebuild a missing or inconsistent frontier through that checkpoint. Supply no new observation. When the latest pin cannot be restored, require a continuity warning and explicit reset authorization. Preserve the trust anchors and all surviving identity state, including revocations, publication records and pending audit positions.
- After an authorized reset, rebuild from genesis through the highest surviving checkpoint. Reject a conflicting extension. In turn make the largest surviving size come from a contact commit, a completed audit, a pending audit position and the last known pin. Reject a replacement one below that size. Accept a matching or extending checkpoint at the bound and recheck all bounds at installation. Race an increase in the pending position against the replacement write.
- Switch directories mid-refresh. Restart checkpoint selection against the current pin and policy, obtaining any required extension from the newly selected directory. Exercise redirects to unconfigured origins, interrupted owner history downloads and an outage of every configured directory. Require zero thin-client reads from the log or unconfigured sources and preservation of each identity’s `pending_audit_position`.
- Crash immediately after verifying a tracked or local `Revoke`. Repeat after authenticating a changed owner leaf and after verifying a group proof with several displaced local owners. Exercise failed and uncertain protection writes. Remove network access and all cached responses. Require recovery from durable state alone, with affected operations blocked until the outcome is known and all protections applied. Invalid evidence installs nothing. Recovery alone advances neither coverage, publication flags nor freshness. Preserve the exact progressive proof bytes for recovery when authentication succeeds but an ordering check fails.
- Request an unavailable directory version before replay and another after expiry. Require `404` with `Cache-Control: no-store` for both. Treat neither as proof of absence. Retry without rolling back the pin.
- Configure only a local directory server. Apply the same verification rules as with a remote directory, including frontier extension, bucket refreshes and owner audits. After a `Verified` commit, stop the local server and attempt another refresh. Require an immediate warning and no direct log reads. With the same clock and policy, check that offline results and warnings match those before the failed attempt, including after restart.

### A.9 Bucket refresh and contact state (§§7.5, 8.2.1)

- Mix tracked contacts and local identities with different committed sizes in one bucket. Use the minimum across contact commits and completed owner audits, including authenticated absences. A single uncovered identity makes `covered_size = 0`. Never transmit the cutoff. Check that the choice of contact within that bucket cannot change the cutoff.
- Exercise zero through five changed histories, multiple updates of one identity and increasing effective indices in decreasing history order. After a complete batch, permit completion at `newest_remaining = covered_size`. At `covered_size + 1` block both contact and owner commits, even after finding the requested fingerprint. Test coverage by the authenticated maximum alone, retention of omitted entries on an incremental read and proof of absence at exhaustion.
- Verify each batch used for coverage in full, including older and incidental records. Reject missing rounded records, duplicate or misplaced records, wrong roots, invalid signatures, truncation at every field and batch boundary and trailing bytes. Exercise concatenated openings including one starting at depth 512. Reject a missing two-byte terminal depth even at the end of a batch. Send no validators or ranges. Reject `206` and `304` and check cache policies for each endpoint.
- Compare cold reads with full replay for 0, 1, 256, 257, 420, 512, 513 and 610 leaves. Vary overfetch, order and concurrency. Deliver `/4` before `/2` and require verification in increasing rank order from rank 1. Check identical committed entries for the same complete coverage. An empty bucket requires a group proof but no records. For two contacts in the same bucket require identical scheduled requests from identical state, including when the group proof projects an early singleton.
- Reject a non-power-of-two endpoint, zero or an endpoint above `2^64`. Check the last two rank intervals with synthetic counts at `2^63` and `2^64 − 1`. Require an empty response for a rank interval wholly beyond exhaustion. Reject a short batch while any requested rank remains unopened.
- Advance the pin between batches and just before commit. Repeat checkpoint and group verification. Reuse traversal state only for the same prefix, length and complete summary. Change each independently. Race a tracked-set change with reuse and apply immediate protections for newly tracked identities. If coverage no longer suffices, verify more batches or defer. Reject stale commits and preserve durable evidence.
- Select two buckets in one group and one bucket in another. Share a proof for the first two. Corrupt it and refuse both dependent commits while permitting independent progress. With valid proofs, interrupt one bucket response and allow the others to commit. Exercise proof reuse after renewal and unchanged bucket reuse under a new directory digest.
- Fetch extra batches for an unselected bucket. Require no coverage or freshness update there. Verify a standalone revocation for a tracked contact and authenticate a local owner leaf in those data. Apply both immediate protections. Defer a selected bucket after a partial read and resume with a different request order. Check the same coverage rules regardless of bytes downloaded or retries.
- Exercise direct revocations and revocations after multiple publications. Check the 7,300-byte revoked record before proof. Compare cold and incremental responses byte for byte at each shared URL. For a bucket containing exactly 1,200 revoked identities and no other records, require exactly ranks 1,025 through 1,200 at `/2048` and 8,760,000 record bytes before proofs over the whole read. Reject missing or truncated certificates, invalid signatures even for incidental identities, wrong prefixes, altered indices or counts and any attempt to change a revoked directory entry.
- Exercise expired versions, disappearing entries, lower or conflicting sequences, consecutive predecessor and key checks and skipped transitions. For a prior commit at size 100 and a changed entry at index 102, accept otherwise valid count increases of one through three and reject zero or four. An entry at index 99 must match exactly even if the history advanced. Repeat after evicting all cached responses.
- Request a refresh for one contact. In the same bucket include tracked contacts with a rotation, a retirement, an unchanged entry and authenticated absence. Require atomic commitment of all four at the target size, even on an unchanged repeat refresh. Check per-contact staleness and preservation of both timestamps on `NotFresh`. Fail an owner history request after the contact commit. Preserve the commit, other buckets and the last completed owner audit.
- Race contact addition with a bucket commit. Require a result consistent with serialization. A newly tracked fingerprint either receives the full checks and update or starts without a committed directory entry. Distinguish an unset directory entry from authenticated absence at size zero.
- Stage a rotation and verify a tracked contact’s `Revoke` early in a bucket response. Before coverage is complete, interrupt the stream, corrupt a later record or defer. Crash after verification or after the later failure. Require the verified revocation to survive restart. No contact in the bucket commits a new directory entry, checkpoint size or freshness result.
- Import a valid revocation whose signature differs from the logged certificate. Require the exact logged event in the bucket and preserve its hash across restart. Substituting the imported certificate must fail the final subtree check without undoing local revocation.
- Add a contact in a previously refreshed bucket. Require zero cutoff and complete verification even at an unchanged checkpoint. Apply any verified revocation, including on local reuse. Otherwise require `Unchecked` until a `Verified` commit. Repeat after evicting all responses and confirm no separate certificate fetch.
- Refresh `1010` after previously covering `101`. Fail after verifying a new revocation. Retry with only durable contact and owner state. Select one child, both or neither. Repeat after multiple missed splits and compare each refreshed bucket with full replay. Require independent coverage checks and commits for each selected descendant, including concurrent sibling commits.
- **Recommended schedule (§10.3 only).** At cutoff 10,000 with positions `(10,220, 10,140, 10,001)`, request `/1`, `/2` and `/4` together. Repeat with only two known positions after a split at 10,080 and fetch `/4` in a second round. With only the maximum known, start with `/1`. Verify both ranks at `/4` even if the fourth is older than the cutoff. With no changes request no batches.
- **Recommended schedule (§10.3 only).** With no cached data or retries, share one proof per group and make ten batch requests for a cold read of 420 leaves and eleven for 610. Check no extra probe at exhaustion, including exact powers of two. At a fixed checkpoint and identical starting state, repeat an uninterrupted refresh for a different tracked contact in the same bucket and compare requests and record checks.

### A.10 Owner audits, publication and revocation (§§7.5, 8.1, 8.2.2)

- Cover all three combined record forms and a missing owner. Require the same `V`, position and head as in witness replay. Check that an owner without a changed history sends no full fingerprint and that contact lookups never initiate history requests. A history-only record can require a history request without a usable key.
- Verify an owner certificate, then truncate the index, count, head or proof, withhold history or restart. Require durable `Revoked` in each case and no audit progress. Substitute a different valid signature for the same identity. Require local revocation and failure of the map proof. Only an authenticated position for that owner can raise the pending audit position.
- During a contact refresh authenticate a DISPLACED local owner in an unselected bucket. Repeat with the owner outside the requested group. Require the position check before any further request, even if no bucket record arrives. Keep the same requests and leave the completed audit unchanged. Corrupt the proof after the singleton and require no new protection from it.
- Audit a first ineffective publication, competing publications, a temporary unauthorized rotation followed by restoration, an exact authorized replay and a publication after revocation. Compare every publication by exact hash. Record each unknown `(id_self, j, leaf_hash)` separately, including repeated occurrences of identical bytes at different indices. Preserve unresolved occurrences across later audits and restart.
- At a successful audit commit set `Included` for each audited publication hash and `Effective` for each hash with at least one effective occurrence. Test both `Verified` and `NotFresh` commits. Check that an ineffective replay, supersession, retirement, revocation and restart never clear a set flag. A failed or deferred audit changes neither flag.
- Distinguish admission, inclusion, effectiveness and confirmation as `Current`. Require a `Verified` audit at the requested checkpoint with that exact active hash and no blocking condition. Cover a retirement, an equal key under a different signature and an effective but superseded publication. A clear historical flag cannot establish nonoccurrence.
- Audit a signing-only and an encryption-enabled `Publish` from `start(id)` in one 16,178-byte `200` response. Restart, append a `Revoke` and request the interval between the saved and new heads. Require only the 7,232-byte revocation record. Check the same URL after unrelated advances. Require `Cache-Control: private, no-store` and no range or conditional requests.
- Reject an empty, missing, repeated, reordered or altered suffix, an index outside `[s, cp.tree_size)`, a second revocation, a wrong identity, head, last position or reduced state, invalid lengths and truncation even at a record boundary. Interrupt a history transfer after a verified revocation. Preserve the revocation, pending position and completed audit. Retry from the completed head even if the global pin has advanced.
- Time out submitting one rotation and authorize another from the same audit. Require durable authorization and any new `dk` before each release, including across crashes. Check both log orders. When both events appear, only the first takes effect and both hashes remain authorized. Also test exact retries, late responses and an audit that sees neither event. Cover signing-only publication and retirement.
- Fail the pre-release write and race it with a changed predecessor, revocation or key deletion. Release no bytes on failure. After a successful release decrypt with the new `dk` before confirmation. On retry require the exact authorized event and current eligibility. Refuse an unauthorized new signature, a stale predecessor or an encryption key without its matching `dk`. A late acknowledgement changes neither binding nor keyring.
- Delete a compromised `dk` before the publication appears. Require immediate removal, no retry and no restoration on audit. If that event becomes current, warn and allow a replacement against its exact hash. Check self-addressing, older retained keys and a lost keyring.
- Generate, verify and back up a revocation certificate without activating it. Exercise live and pre-generated activation, a certificate for the wrong identity, failed durable writes, failed submission, restart and subsequent out-of-band distribution. Require local revocation before release, including during an incomplete audit.
- Import certificate A, activate a distinct certificate B for the same identity and import A again. Reopen and require exactly two retained certificates. Export and retry each by hash, checking exact bytes. Reject a hash belonging to a different identity.
- Import or activate certificate A, submit it, then commit a `Revoked` entry naming certificate B for the same identity. Require immediate local revocation before any confirmation. A `NotFresh` contact commit or completed owner audit confirms logged revocation by B without establishing inclusion of A. Check that proof failure after standalone verification gives only local revocation.
- With an unchanged head, position and state and no pending position, advance the audited tree size without a history request. Reject inconsistent values or an attempt to clear `AuditIncomplete` with an unchanged head. When the final key is unchanged but the history advanced, withhold or corrupt the suffix. Keep the pending position through restart and unrelated successful refreshes. Retry through another configured directory at a later checkpoint.
- Test `AuditIncomplete`, `RecoveryPending` and a nonempty `unresolved_own_publishes` independently. Require a warning and refusal of encryption, detached signing, new publications and publication retries under that identity. Neither acknowledging an alert nor overriding staleness lifts the restrictions. Allow owner audits, revocation, decryption and verification subject to §8.3. Keep unrelated identities usable.
- Complete an owner audit at size 100. At size 120, discover an effective own publication at index 100 in an authenticated bucket. Require `AuditIncomplete = true` before any history request, even for an authorized publication. Fail a different lookup, then advance the pin to size 140 after a rotation back to the original key. With only the latest checkpoint available, require a successful audit of the owner’s history in `[100, 140)` that checks both publications. A timeout or unauthenticated record alone must leave the pending position unchanged.
- After completing an audit at size 100, test `M = 100` and `M = 101`, including a first ineffective publication with `V = Absent`. Only 101 sets `AuditIncomplete`. Observe positions 115 and 105 in either order. Require `pending_audit_position = 115` across restart and pin loss. Refuse an audit commit with `M < 115` even if its tree size exceeds 115. A covering commit clears the position atomically with the audit, flags and any new alerts.
- Race a delayed proof at size 110 against an audit through 120. Compare against the durable completed size at installation. A position of 105 cannot reassert the flag after that commit. In the opposite order require the protection immediately. A late verified revocation remains terminal in either order.
- Lose the completed audit, authorization set or unresolved set separately. Require durable `RecoveryPending` and replay from `start(id_self)` unless using an eligible trusted backup with both sets and flags. With a pending position always start from genesis, even with a later backup. Preserve the pin, pending position, revocations, surviving records and set flags. Reconstruct missing flags by replay.
- Begin owner recovery with a surviving checkpoint and verified times of 100 (signed) and 101 (local). Restart and require `Unchecked` for the unrevoked sender until an audit completes. Replay at local time 100 with a qualifying quorum. Require `NotFresh(ClockError)`, both prior timestamps unchanged and `RecoveryPending` still set.
- Restore only some pre-release authorization hashes from trusted backup. A `NotFresh` replay may advance the audit but cannot resolve occurrences. At a `Verified` commit with unchanged head remove every occurrence matching a restored hash and preserve the rest. Restore the remaining hashes and repeat. Clear `RecoveryPending` only in the verified commit with no unresolved occurrences. Test intact authorizations with a lost audit and an empty history with no authorizations.
- With no authorization history, even one ineffective `Publish` prevents recovery by replay alone. Neither possession of `dk`, a later rotation nor retrospective approval authorizes it. If records were intact and a publication is unknown, or its original authorization cannot be recovered, require immediate revocation. If revocation is impossible keep the restrictions in force.

### A.11 Offline resolution and Messages integration (§8.3)

- Assign a first nickname and require tracking. After a verified refresh, add a second nickname for the same fingerprint and rename it. Require a single shared record, identical status and one recipient target across both names. Import a revocation for an untracked fingerprint and check that the import leaves it untracked. Require every later alias to report `Revoked`.
- Compare offline results with and without cached proofs and batches, including after restart. For untracked, nonlocal identities encountered only incidentally, including active, absent and revoked ones, require `Unchecked` on direct lookup and after contact addition, even with a cached signed revocation. An explicit import must still give `Revoked`. Preserve tracked contact and owner state, including revocations, `AuditIncomplete` flags, freshness and alerts.
- Take one state and policy snapshot and one clock sample at operation start. Refresh, revoke, change policy and advance the clock during file I/O and between seeks on an open reader. Require no client state lock across I/O, no status recheck and no network requests by the operation. Apply changes on the next operation, including reopening the reader.
- With signed time 900 and local commit time 1,020, check age 150 at `now = 1,050` after restart. Treat 1,019 and an unavailable or unreliable clock as stale. Exercise warnings and local refusal policy for staleness and `NotFresh`. A failed refresh supplies no separate offline status.
- Before any verified observation require `Unchecked` unless a stored revocation applies. After a verified observation, both authenticated absence and signing-only state give `NoEncryptionKey` for a contact and `Valid` for an authenticated sender. Check `Ready` for an active encryption key. Permit an unsynchronized new signing-only identity to sign with an unchecked warning, but refuse encryption.
- Before the first owner audit, authorize a signing-only publication and check that offline signing still works. Then authorize an encryption publication, delete the only receiver key and restart. Refuse detached signing until the owner completes an audit, even if the publication never reached the log.
- Require the sender’s verified owner coverage for encryption even when the sender is excluded from the recipients. Address the sender and a second local identity directly and by nickname. Give each a usable contact record but a missing, blocked or different owner binding. Use only the audited binding with a verified owner observation and matching `dk`. Refuse the entire operation on any invalid recipient. Deduplicate successful targets by `(id_R, ek_R)`.
- Supply all retained receiver keys, including older and unpublished keys and those of a revoked recipient. Check the local warning for a valid sender when the matched key differs from the audited binding. Default to all contact and local fingerprints only when the sender set is omitted. Keep an explicit empty set empty. Supply just one untracked sender and require `Unchecked` after authentication unless revoked. Never widen an explicit set. For remote or automated use remove revoked senders. With no senders or no receiver pairs, reject opaquely without invoking the receiver.
- Substitute an unauthenticated `vk_S` and require no status lookup or disclosure. For sequential decryption and authentication resolve the sender only after all checks through EOF. For a range, authenticate the header and trailer, empty root when applicable and exact frame length before resolution. Resolve before bounds or chunk processing. On rejection withhold plaintext, metadata, length and range errors. For `Unchecked` test the implementation’s chosen behavior, either an explicit warning or withholding plaintext and prompting for refresh. Require one opaque remote failure.
- Reject a revoked sender by default, including for self-addressed messages. If historical recovery is offered, require an authenticated local user, a warning and fresh interactive consent per operation. Check complete and ranged decryption, refusal of consent and corrupted inputs. Enforce all applicable message checks and label recovered plaintext **Unauthenticated (sender revoked)**. Exclude remote or automated use, authentication without plaintext output and detached verification.
- Verify detached signatures by known and caller-supplied fingerprints. Resolve the signer after complete flat verification or authentication of the indexed length and root, including the empty-file check and the range prerequisites. For `Revoked` withhold length and data. Test unchecked and stale warnings. Reject format or cryptographic failure regardless of status.
- For indexed verification, release only verified leaves. Corrupt a later path or leaf and require failure without invalidating earlier authenticated bytes. Require all requested paths and bounds for range success. A range ending at EOF gives no whole-file result. Require every node, leaf and exact file and signature lengths for complete success, with the unchecked label where applicable.
- Use a sender or signer requiring a warning. In separate runs, fail a write after a partial copy of staged output, fail the final flush or corrupt a later indexed leaf after releasing an earlier one. In each case require the warning before the first byte reaches the caller and report the operation’s failure.

## Appendix B. Security model and supporting arguments

This appendix summarizes the cryptographic assumptions and informal arguments supporting §2.3. A formal proof is outside the scope of this document.

### B.1 Cryptographic assumptions

- **EUF-CMA / SUF-CMA of `ML-DSA-87` [FIPS204]** in pure hedged mode against the adaptive quantum adversary of §2.2 (with adaptive chosen-message queries), with distinct pure-mode context strings separating every signing role across [MESSAGES.md](MESSAGES.md) and this document.
- **Collision resistance of `SHA-512` [FIPS180-4]** with full 64-byte outputs, distinct labels (§3.1) and unambiguous encodings for log leaves, internal nodes, directory summaries, owner histories and key hashes.
- **Online secret operations.** Log and witness servers use constant-time secret processing and fresh hedged randomness (§9).

### B.2 Argument sketches

- **Event authenticity.** Thin clients verify each signed event they accept under its embedded key. A revoked bucket record supplies the signed `Revoke` itself. The client derives the fingerprint and event hash from the certificate and reconstructs the directory value committed by the tree. A different valid signature for the same identity also establishes revocation, but its event hash would fail the check against the authenticated root. Even colluding servers cannot supply a new signed event for an uncompromised identity under §B.1. They can withhold evidence or, without honest validation, present an authentic event out of context.
- **Frontier extension.** The old size fixes the subtree sizes in the retained frontier. Each appended subtree starts at the next unused index and covers exactly the next `2^h` leaves. Alignment ensures that merging equal-sized siblings yields the same frontier as appending those leaves individually. The two sizes determine the same partition for client extensions, witness catch-up proofs and directory replay. Under §B.1, matching the target root binds the old prefix and the appended subtree roots in that order. This checks extension without fetching the skipped events. Their validity and correct reduction rely on the validating quorum.
- **Direct validation.** A correct body commits to the ordered standalone-valid events of its stated size and the exact map summary, identity count and split history produced by replay. Genesis fixes the empty state. The events determine every affected path. The multiproof binds the prior leaves, rank pairs and untouched sibling summaries to the base. Under §B.1 the distinct empty, singleton and internal commitments authenticate each stop. An empty prefix proves all covered targets absent. A singleton binds its full fingerprint and raw leaf digest, with the position bound by the complete summary. Exactly the matching target can have a history. A displaced fingerprint proves every covered target absent without opening its value. Insertion can expand this path from the fingerprint and raw summary alone. Since histories persist, no untouched sibling has to be opened or collapsed. Updating an identity removes at most its old position from the top three and always inserts the newest position, so no hidden fourth position is needed. Splitting after the triggering event preserves every untouched commitment. Ordered replay fixes the final leaves and ranks, including history-only changes. Hashing their paths once in dependency order yields the same target.
- **Correctness through repeated catch-up.** Order actions by causal precedence, breaking ties arbitrarily. A quorum exists as soon as the requisite signatures have been produced, even if the log withholds them. Signed timestamps need not reflect this order. Suppose some incorrect body obtains a quorum and consider the first such quorum. Since `k > f`, at least one continuously honest signer must already have installed that body. Every honest witness starts at the unique correct genesis body. Consider that signer’s first incorrect installation. Direct validation from correct state cannot produce an incorrect body. Installing an incorrect base from the request would require an earlier quorum for that exact body. The witness cannot contribute its subsequent response to that quorum. A progress hint only selects the starting point for a proof. Renewals and duplicate advances can sign only the exact installed body. A renewal without a proof cannot install a pending target. Skipping redundant proof or validation bytes cannot install a new body. Each possibility contradicts the choice of the first incorrect quorum. The argument holds for any number of catch-ups because each certificate relies on signatures that already exist under the same policy. It assumes the cumulative fault bound of §2.2 throughout that history.
- **Extension and split views.** Every honest witness retains one chain of durable bodies. Direct validation and catch-up both extend the latest durable frontier, including any advance committed before a signing failure. In a single retry the certified base can become durable even when direct validation of the target fails. A subsequent target must match or extend that base. At equal size only an identical body can be signed again. Each advance clears the cached signature in the same write that installs the new body. Preserving `last_signed_at` prevents a later signature from carrying an earlier timestamp, even after catch-up. Comparing the whole expected record at each commit, serializing signing and persisting the response before release preserve these properties across races and restarts. Any two quorums share at least `2k − |S|` witnesses. Since this exceeds `f`, a continuously honest witness signed both bodies. They must lie on one chain.
- **Independent validation per event.** For a certified event at index `i`, take the first quorum for any body of size greater than `i`. Every honest signer in that quorum directly validated the event. Skipping it by catch-up would have required an earlier quorum already covering `i`. Thus at least `k − f` distinct honest witnesses checked the event, at least two for `3`-of-`4` with `f = 1`. Every later quorum covering the event shares a continuously honest signer with that first quorum. The signer that directly checked an event may differ from one event to the next. A single witness need not have replayed the entire history.
- **Thin-client completeness.** The signed count `N` of identities with nonempty histories fixes the bucket depth. That depth and the group prefix determine the target paths. The multiproof authenticates the target maxima and digests, including the ranked positions. An early singleton authenticates at most one populated bucket below it because its full fingerprint fixes the only possible suffix. All other covered buckets are empty. Each opening replaces one authenticated subtree by its newest leaf and disjoint siblings covering every other leaf in that subtree. The singleton commitment binds the fingerprint and excludes additional descendants. Matching the entire summary binds the record and remaining maxima under §B.1. With a cold cutoff, exhaustion establishes presence or absence. Every identity whose history advanced since coverage has a position above the cutoff, even if its effective state stayed the same. While any such leaf remains unopened, `newest_remaining > covered_size` and §8.2.1 prevents a commit. Regardless of download order or concurrency, the client verifies complete batches in rank order to establish coverage. The connection to correct log reduction, including skipped transitions, relies on the validating quorum. Atomic contact commits, continuity checks and immediate revocation handling protect all tracked fingerprints in a selected bucket, independently of cache contents.
- **Client consistency.** The directory relays the log’s signed checkpoint and witness cosignatures. Thin clients independently verify these signatures and extend the pinned frontier using the directory’s compact extension, including when switching directories. The checkpoint and frontier become durable together before any bucket or audit lookup. Each later checkpoint must match or extend the pinned body, and the client rechecks the target body against the current pin at each bucket or audit commit. Thus a failed lookup, a restart or a concurrent refresh cannot restore an earlier prefix. After an explicit reset (§8.1), the client checks continuity from the highest surviving checkpoint, if any. Retained sizes alone provide a lower bound on the replacement’s tree size. Pinning alone establishes neither identity coverage nor freshness (§8.2).
- **Directory consistency.** Starting from its fully replayed frontier, the directory appends each batch of raw events and uses ordered roots to cover the remaining interval. Checking the signed log root binds the previous prefix, the new events and each outstanding subtree in order (§5). The next batch replaces a covered subtree or the entire remaining cover. With no cache, checking the same target with a newly supplied cover authenticates the same prefix. Only verified events advance the durable replay frontier. Atomic writes keep the corresponding reduction and serving data together. The proof authenticates the log prefix at each step. The directory derives the intermediate map by replay. Before serving the target the directory replays every intervening event and checks the log root, combined summary, identity count and split list. Both the directory and its clients still verify the quorum.
- **Common policy.** The quorum argument requires the common policy even for certificates used only by witnesses. A separate policy for catch-up could introduce validators outside the client’s fault assumption. Without honest intersection, isolated clients may see different histories. Equal-size conflicting log-signed bodies are independently checkable evidence.
- **Lookup privacy.** For a directory server following the schedule (§2.3, Target 6 and §6.4), each upstream read depends only on replication state, the independent schedule and upstream responses. Client requests cannot affect the next upstream read, even on a cache miss. Thin clients send all reads to configured directories, including during recovery. With the same replication inputs, the distribution of upstream reads is therefore identical for every contact list, including the empty list.
- **Directory observations.** A group proof request discloses the first `max(0, b − 5)` bits. All buckets in the group share that request. Displaced singletons in witness or group proofs reveal another fingerprint and its position directly, both already determined by the public log. This can spare the reader a replay. The proof depends only on the targets and authenticated state. Progressive siblings carry only maxima and digests. Response lengths and timing can still identify small buckets. A bucket request discloses all `b` bits. Within a bucket, the cutoff is independent of which tracked contact triggered the read. Under the recommended schedule (§10.3), the requests and record checks also depend only on the bucket, local state and checkpoint for a successful uninterrupted read. No certificate fetch identifies a revoked contact. The extension exposes the previous pin size. An owner history request exposes the exact identity and both heads, which also bound the previous audit size.
- **Batch scheduling.** Assume the directory observes the entire recommended batch schedule (§10.3) for a successful uninterrupted read at a fixed bucket version. It knows the populated ranks. Set `C₀` to 4 with three known positions, 2 with two and 1 otherwise. If the final endpoint is `E` (zero for no batches), the first round ends at `min(E, C₀)` and later requests double one at a time. For `E > 0`, the number of changed histories is greater than `E / 2` and at most `E`. For `E = 0` there are none. Grouping reveals nothing more about the cutoff than the final endpoint and bucket version. Known positions can still bound the cutoff. These bounds need not hold for other schedules or partially observed reads. Timing, interruptions, retries, splits, correlations and auxiliary information can identify contacts.
- **Bounded selective freezing.** Suppose a larger checkpoint has a quorum by real time `T`. Consider any `k` qualifying signatures that would let a client commit an older prefix as `Verified` at real time `U`. By §§2.2 and 6.1 the two quorums share a continuously honest witness with a bounded clock. Regardless of how it reached the larger body, it could sign the older one only before advancing, so its timestamp `s ≤ T + ε_W`. At commit, `U − ε_C ≤ now ≤ s + 300`. Hence `U ≤ T + 300 + ε_W + ε_C`. This holds even when signatures are collected at different times or selectively withheld. Installing the certified base creates no new timestamp. Signing in that same request still requires the exact durable target and the witness’s own clock. A revoked identity in the larger prefix must therefore be revoked in any verified refresh covering that identity beyond that bound (§4.2). If the required entries are unavailable, the client cannot complete that sync.
- **Recovery after an outage.** Requiring fresh signatures for catch-up could prevent renewal when a quorum needs a returning witness. With `3`-of-`4`, suppose A, B and C certified the current body while D was behind. If C goes offline and all cosignatures age out, A and B alone cannot restore freshness. The log can supply the certificate with expired signatures and the subtree roots on the first renewal if it knows D’s size, or on retry after a `409`. This works even if D is at genesis. D installs the certified body and answers the renewal. Fresh responses from A, B and D restore freshness without replay of old batches. Progress still requires the log to retain and supply the certificate and roots.
- **Offline use.** The `k` newest qualifying signatures form a quorum with times at least `observed_at`. Keeping the greatest such observation across verified observations of the same identity is conservative because every subsequent committed prefix includes all earlier ones. A previously future signature can qualify as the clock advances, but replay cannot create a newer signed time. The stored local clock sample detects readings earlier than that record’s last `Verified` commit. A rollback that leaves the clock at or above that sample can go undetected (§2.2). No bound on offline delivery follows.
- **Owner audit completeness.** The history binds indices, signed events and order, including ineffective publications. Omitting or substituting a step changes the resulting head. A DISPLACED group terminal binds the owner’s fingerprint to `M` even if the directory withholds the bucket record. A verified owner position `M` exceeds the durable completed size `s` exactly when the history includes an append after that audit. This comparison includes superseded events and prevents late evidence already covered by a concurrent audit from reasserting the flag. Under the validating quorum assumption, every extension preserves that history. Even after loss of the pin, a replacement checkpoint must cover the highest pending position. The owner audit must verify history through at least that position before clearing `AuditIncomplete`. Matching the final position, head and state and comparing each publication with the pre-release authorization set detects a temporary unauthorized key even if the final key matches. Withholding a required suffix leaves the flag set. An outage before observing a change carries the usual offline risk. An authorized replay alone supplies no evidence of compromise.
- **Revocation.** A pre-generated `Revoke` remains effective against any nonterminal state. Local activation precedes distribution. Verification of the certificate suffices even before its proof arrives. Withholding the remaining data cannot undo revocation or advance the audit. No witness can force inclusion.
- **Bounded forward secrecy.** The insider confidentiality guarantee in [MESSAGES.md](MESSAGES.md) Appendix C covers disclosure of all identity signing keys and all decapsulation keys outside a message’s recipient targets. Securely erasing every copy of a retired `dk` and its generation seeds before compromise keeps that target protected. The guarantee requires every target to remain protected, including the sender if also a recipient. Offline senders and retained stale keys extend the exposure window.
- **Online operations.** Hedged signing with fresh randomness, constant-time secret processing and duplicate-response caching mitigate remote timing risks (§9). Per-log serialization and durable conditional writes cover direct advances, catch-up, renewal and crash recovery. The log append lock orders and deduplicates events. Timeline correctness is established during reduction.
