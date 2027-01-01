# Actual Trash

> [!CAUTION]
> **Do not use this software.** The protocol and its implementation have
> not been reviewed or audited. Assume that the design, security arguments,
> and code may contain fundamental errors. Do not entrust this software
> with real keys, sensitive data, or decisions about whom to trust.

> [!IMPORTANT]
> **AI disclosure.** Large language models (Astra-6.3, Daybreak Blue, and
> Gemini Neon) generated all original content in this repository, including
> the protocol design, security arguments, source code, tests, and documentation.
> The repository also contains [vendored third-party code](vendor/cryptokit-rs/LOCAL.md).

## The experiment

Actual Trash is an experiment in post-quantum encryption and signatures
for files and messages exchanged without a live session.
The motivating cases are email attachments, encrypted archives, and large
files distributed with detached signatures.

Consider a sender writing a large archive to a pipe. The sender knows the
recipients but doesn't yet know the archive's length. Everyone gets the
same ciphertext. Later, one recipient wants to read a single record near
the end and check that the sender put those exact bytes at that offset,
even if another recipient tampered with the archive. The format should
also keep the recipient list private from the recipients themselves.

[Messages](MESSAGES.md) specifies multi-recipient signcryption and detached
signatures. All operations run offline. Callers supply trusted recipient
keys and acceptable sender identities.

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

## Hardware signing

The [hardware crate](hardware/src/lib.rs) implements the same
[`Signer` interface](identity/src/signer.rs) used by the message library.
Both providers are optional. Enrollment signs a fresh challenge and checks
the result against the device's verification key.

- **YubiKey** (`yubikey`) uses USB PIV, firmware 6 or later and PC/SC.
  `YubiKey::generate` requires an empty slot. `YubiKey::attach` checks an
  existing key. Both require a device-generated ML-DSA-87 key with PIN
  and touch policies set to always. Keep the serial, slot and verification
  key together for `YubiKey::from_trusted`.
- **Secure Enclave** (`secure-enclave`, macOS 26 or later) uses the
  [local CryptoKit binding](vendor/cryptokit-rs/LOCAL.md).
  `SecureEnclaveKey::generate` requires user presence. Pass trusted prompt
  text to `signer`. Protect the opaque device reference and verification
  key together. Only restore references generated by this crate, since
  CryptoKit cannot report the original access policy when reopening a key.

Run `cargo test -p actual-trash-hardware --features yubikey` for simulated
card tests. On an unlocked Mac, `cargo run -p actual-trash-hardware
--features secure-enclave --example secure-enclave-qa` creates a disposable
key and checks that it refuses signing with interaction disabled.

## Threat model and limits

The specification describes security **targets** and gives informal arguments
under explicit assumptions. It considers an adaptive adversary with quantum
computation and classical access to protocol operations. The model assumes
sound randomness and independent generation of honest keys.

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
- **Observable behavior.** Message privacy concerns the encoded bytes.
  It excludes traffic analysis, client timing, and local side channels.
  An automated receiver can expose membership through response latency
  even if every failure returns the same error.

## Further reading

- [Messages §2](MESSAGES.md#2-threat-model-and-security-targets) defines the
  privacy and authenticity targets. [Appendices B–H](MESSAGES.md#appendix-b-security-model-and-supporting-arguments)
  give the experiments, assumptions, and argument sketches.
- The Rust [Messages library](messages/src/lib.rs) uses the shared
  [identity crate](identity/src/lib.rs) for key hashes and signing.
- [Python and OpenSSL reference vectors](vectors/README.md) exercise
  the wire formats.

## License

Actual Trash is licensed under either the [MIT License](LICENSE-MIT) or
the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
