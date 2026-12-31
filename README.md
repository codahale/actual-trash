# Actual Trash

> [!CAUTION]
> **Do not use this software.** Neither the protocols nor their implementations
> have been reviewed or audited. Assume that the designs, security arguments,
> and code may contain fundamental errors. The client can store private keys
> in plaintext. Do not entrust this software with real keys, sensitive data,
> or decisions about whom or what to trust.

> [!IMPORTANT]
> **AI disclosure.** Large language models (Astra-6.3, Daybreak Blue, and
> Gemini Neon) generated all original content in this repository, including
> the protocol designs, security arguments, source code, tests, and documentation.
> The repository also contains [vendored third-party code](vendor/cryptokit-rs/LOCAL.md).

## The experiment

Actual Trash is an experiment in post-quantum encryption, signatures, and
key distribution for files and messages exchanged without a live session.
The motivating cases are email attachments, encrypted archives, and large
files distributed with detached signatures.

Consider a sender writing a large archive to a pipe. The sender knows the
recipients but doesn't yet know the archive's length. Everyone gets the
same ciphertext. Later, one recipient wants to read a single record near
the end and check that the sender put those exact bytes at that offset,
even if another recipient tampered with the archive. The format should
also keep the recipient list private from the recipients themselves.

The sender also needs a recent encryption key for each recipient. Looking up
keys while creating the archive could reveal who is writing to whom and
when. Instead, the sender refreshes groups of contacts in advance. Creating
the archive works offline, with the risk that a key has since changed.

The design splits this work between two protocols.

- [Messages](MESSAGES.md) specifies multi-recipient signcryption and detached
  signatures. It takes the recipient keys and acceptable sender identities as
  inputs. All message operations are offline.
- [Keys](KEYS.md) specifies how clients follow rotations and revocations
  through an authenticated directory built from a public transparency log.
  Clients also audit the publication history of their own identities.

An identity is a 64-byte, domain-separated SHA-512 hash of a long-lived
ML-DSA-87 verification key. People authenticate that identifier out of band
and associate it with a name locally. Messages carry the full verification
key, so a recipient who knows the identifier can check the sender's key
offline. An identity can rotate its ML-KEM-1024 encryption key without
changing the identifier.

## One ciphertext for many recipients

The sender encrypts the archive once under keys derived from a fresh master
secret and wraps that secret separately for each recipient. The
[wire format](MESSAGES.md#5-encrypted-message-format) puts recipient
discovery at the beginning and the sender's signature at the end.

```text
commitment | encrypted manifest | recipient entries | body | padding | encrypted trailer
```

### Hiding the recipient list

Suppose an honest sender encrypts to recipients whose decryption keys
remain secret. An outsider who knows all the public keys should be unable
to distinguish the whole message from uniform random bytes of the same
length.

Recipients learn the sender, the plaintext, its exact length, and a padded
recipient count. Even recipients who pool their keys and the shared message
secrets should learn nothing more about the other recipients than those
facts and their own membership imply.

The initial commitment binds the master secret to the sender's identity.
Each real entry contains an ML-KEM-1024 ciphertext encoded with Kemeleon
to look random, a recipient commitment, and the master secret wrapped with
AES-256-GCM. The sender derives the wrapping key from the KEM shared secret
using HKDF-SHA-512, binding it to the message commitment, the recipient's
identity, and the recipient's encryption key. Binding both identity and key
matters because anyone can copy someone else's public encryption key and
publish it under another identity.

The sender scatters real entries among random dummy entries, using Padmé
from the PURBs design to round up both the entry count and the final message
length. Messages for one to eight recipients have eight slots. Even an
empty message to one recipient occupies **24 KiB**. The transmitted length
still constrains both the plaintext length and the recipient count.

The receiver buffers the fixed-size encrypted manifest, then tries entries
until one opens. It can then decrypt the manifest to learn the sender's
verification key, the padded entry count, and a digest of the entries.
That ordering keeps buffering small on a pipe. With no visible key
identifiers to guide the search, a failed lookup can cost up to 4,096
decapsulations per local decryption key.

### Authenticating a range with one signature

All recipients share the keys used to encrypt the body. A MAC under a
shared key would let any recipient authenticate an altered archive. The
reader needs evidence that binds the requested bytes to the **sender**.

The sender encrypts up to 1 MiB at a time with AES-256-CTR under a fresh
derived key per chunk. It hashes the ciphertext chunks into a salted Merkle
tree, writing each encrypted pair of child hashes immediately after the
chunks that complete that subtree. This postorder layout lets the writer
emit the body in one pass while keeping only a logarithmic stack of hashes.

At end of file, the sender makes one ML-DSA-87 signature over a 330-byte
transcript binding the header, plaintext length, body root, and padding
digest. The signature goes in a fixed-size encrypted trailer. A hardware
signer sees a small request regardless of file size or recipient count.

The placement of that signature determines when a reader can trust output.

- **On a pipe**, the receiver can decrypt as bytes arrive but must keep the
  plaintext private until the signature and the complete message verify at
  end of input. A single pass still requires somewhere to stage the output.
- **On seekable storage**, the receiver can authenticate the header and
  trailer first, then follow the signed root to the requested chunk. For a
  1 GiB archive, a one-byte read after that initial check involves ten
  128-byte tree nodes and one 1 MiB chunk with its header. The result says
  nothing about the integrity of unread chunks or padding.

### Detached signatures with a rebuildable index

[Detached signatures](MESSAGES.md#7-detached-signatures) use the same tree
shape over plaintext, with a separate hash domain. Both the flat and indexed
encodings carry the same signature over the salt, file length, and root.
Anyone with the file and a flat signature can rebuild the index without
the signing key. Stripping the index doesn't even require the file.

Here the index carries child hashes in preorder, following Bao. The verifier
gets the root and the hashes it needs *before* the corresponding file bytes,
so it can authenticate a stream incrementally even on a pipe. The index
also enables range verification. Publishing it reveals the file length and
lets observers test guesses for individual chunks.

## Key distribution

Suppose you put your identity fingerprint in a public profile. Anyone can
add it to their contacts offline. You might still want to keep the log
operator from learning who follows your key changes.

A **directory server** downloads and verifies the entire public log on its
own schedule. It serves client requests from the state it has reconstructed.
Its requests to the log are the same whether it serves thousands of lookups
or none. You can run a directory locally or share one with other users.
A **thin client** reads only from its configured directories and submits
signed events directly to the log. The [CLI guide](cli/README.md) shows
how to set up a client, publish a key and exchange files offline.

### What the log records

The identity owner signs two kinds of
[key events](KEYS.md#4-key-events-and-state-machine).

- **`Publish`** proposes an encryption key or a signing-only state. The
  first effective publication starts at sequence zero. Each update must
  name the preceding effective publication by hash, increment the sequence
  number and change the key or its presence.
- **`Revoke`** permanently revokes the identity. It deliberately omits the
  sequence number and predecessor. A revocation certificate prepared before
  the loss of a signing device still applies after someone else uses that
  device to publish a new encryption key.

If two valid rotations name the same current publication as their predecessor,
the first in log order takes effect. The directory commits to both the
current state and the history of each identity, including publications
that had no effect. The log's acknowledgement confirms only admission.
After a timeout, the client can retry the exact signed bytes. Signing
again can create a different event, and either event could still win.

This distinction matters if someone briefly gains access to your signing
device. They could rotate to a key they control and restore your original
key before your next refresh. Your client checks every intervening
publication against the exact event hashes it saved before releasing the
signed bytes. Once the client detects an unaudited change, it blocks
encryption, detached signing and further publications and retries under
that identity. An [owner audit](KEYS.md#822-owner-auditing-and-publication-confirmation)
checks every occurrence. An unknown publication keeps those restrictions
in place even if it never took effect. Back up the authorization records.
Replaying the history can recover what was signed, but only your records
show what you authorized. If a publication remains unexplained, treat the
signing key as compromised and revoke the identity immediately.

### What a witness attests to

The log signs a [checkpoint](KEYS.md#6-checkpoints-and-validating-witnesses)
binding a prefix of the event log to the directory it produces. Before the
log can publish the checkpoint, a quorum of witnesses must cosign it.
Witnesses check that the log extends their saved history, verify new events
and recompute the directory changes. A lagging witness can use a quorum
certificate and an extension proof to catch up to an already certified
prefix. A certificate cannot guarantee that the underlying data will stay
available.

Everyone pins the same log key and witness policy out of band. To rule out
conflicting histories, any two quorums must share an honest witness that
retained its state. With a `k`-of-`n` policy and at most `f` faulty witnesses,
this requires `2k − n > f`. A 3-of-4 policy tolerates one faulty witness
for this purpose. A 2-of-3 policy tolerates none.

### Refreshing a contact

The client verifies the checkpoint served by its directory. When the log
grows, a compact proof connects the new checkpoint to the one the client
saved. The client saves that progress before looking up contacts. The
directory groups identities into **buckets** by fingerprint prefix. A
first lookup verifies the entire bucket, proving absence for any missing
fingerprint.

On later refreshes the client checks records in order of most recent
history change. Each proof bounds the newest change among the remaining
records. The client can stop once it has accounted for every change since
the earliest coverage of any tracked contact or local identity in the
bucket. It updates all tracked contacts there together. Owner audits commit
separately, fetching the intervening history only when it changed.

The bandwidth tradeoff depends on the population and activity. In the
[worked example](KEYS.md#103-key-rotation-cadence-stale-dk-retention-and-directory-sync-costs)
with 10 million active keys and 100 million revoked identities, a first
read of a typical 420-record bucket costs about 3.18 MB. With quarterly
rotations and the recommended request schedule, daily updates average
about 4.1 KB per bucket, plus the checkpoint, log extension and group
proofs. A directory server downloads about 354 GB of rotations per year.

In that example a proof covers 32 buckets. Requesting it reveals 13 bits
of the fingerprint to the directory. Fetching records reveals all 18
prefix bits and the bucket version. Even a prefix can identify a single
contact. An owner history request reveals the full fingerprint and both
history endpoints. Keeping lookups private from the log depends on trusting
the directory and the path to it, including caches. Public submissions
and the timing of replication remain observable.

### How recent is a key?

Witnesses sign their observation times. The log requests renewals every
minute, even when idle. At each contact or owner audit commit, a client
checks for a quorum of observations within the preceding five minutes.
A directory can replay a recent checkpoint within that window. Clock error
can extend the delay. The bound starts when a quorum certifies an update,
so it offers no deadline for a censored submission.

Each contact and each owner audit has its own freshness record. Saving
a new checkpoint alone refreshes none of them. Even a stale checkpoint
can deliver a revocation. A verified revocation for a tracked contact or
local identity takes effect immediately, even if the refresh later fails.
Offline, users decide how old an observation they will accept. Replaying
the same signatures cannot reset that clock. Each message or file operation
uses one snapshot of local state taken at the start, including across reads
and seeks.

## Threat model and limits

The specifications describe security **targets** and give informal arguments
under explicit assumptions. They consider an adaptive adversary with quantum
computation and classical access to protocol operations. The models assume
sound randomness, independent generation of honest keys, and durable local
state protected against rollback.

- **Malicious participants.** The message model includes colluding
  recipients, adversarially chosen keys, and malicious senders. Even a
  malicious sender should be unable to make two recipients accept the same
  complete ciphertext as different plaintexts. Some recipients may reject it.
- **Active networks and storage.** An adversary can replace, truncate,
  delay, or replay messages. Exact replays remain valid. Signatures carry
  no trusted time, so after revocation the protocol cannot distinguish an
  old, genuine signature from a forgery made after compromise.
- **Key compromise.** Even disclosure of the sender's signing key should
  leave past ciphertexts confidential if all recipient decryption keys
  remain secret. Disclosure of a decryption key exposes every message
  addressed to that key. Limiting exposure depends on rotation, senders
  learning the new key, and deletion of old secrets. There is no per-message
  forward secrecy. Even temporary signing access counts as identity compromise.
- **Malicious infrastructure.** Even if the log and every witness collude,
  they should be unable to forge updates for an uncompromised identity.
  The log can censor revocations or permanently halt synchronization by
  withholding committed data. An isolated client may keep using a retired key.
- **Observable behavior.** Message privacy concerns the encoded bytes.
  It excludes traffic analysis, client timing, and local side channels.
  An automated receiver can expose membership through response latency
  even if every failure returns the same error.

## Further reading

- [Messages §2](MESSAGES.md#2-threat-model-and-security-targets) defines the
  privacy and authenticity targets. [Appendices B–H](MESSAGES.md#appendix-b-security-model-and-supporting-arguments)
  give the experiments, assumptions, and argument sketches.
- [Keys §2](KEYS.md#2-threat-model-and-security-targets) separates event
  authenticity, log consistency, and freshness. [§8](KEYS.md#8-local-state-and-messages-integration)
  describes how local key state affects message acceptance.
  [Appendix A](KEYS.md#appendix-a-test-vectors) lists the cases for
  conformance testing.
  [Appendix B](KEYS.md#appendix-b-security-model-and-supporting-arguments)
  gives the supporting arguments.
- The Rust [Messages](messages/src/lib.rs) and [Keys](keys/src/lib.rs)
  crates share an [identity layer](identity/src/lib.rs). The
  [client](client/src/lib.rs) combines offline message operations with
  directory lookups and owner audits. The [server guide](server/README.md)
  covers the log, validating witnesses and independent directory servers.
  [Python and OpenSSL reference vectors](vectors/README.md) exercise
  the wire formats and state transitions.

## License

Actual Trash is licensed under either the [MIT License](LICENSE-MIT) or
the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
