# Actual Trash

Actual Trash is an experiment in post-quantum file encryption and signing.
This repository contains a [draft protocol](DESIGN.md), a Rust library, and
the `actual-trash` command line tool.

> [!CAUTION]
> **Neither the protocol nor the implementation has been independently
> reviewed or audited.**
> Use disposable keys and test data. Do not rely on Actual Trash to protect
> sensitive files, recover a backup, authenticate a software release, or keep
> anyone's identity private. The protocol combines standard primitives in a
> custom construction. The test vectors check that implementations agree on
> specific inputs. They cannot establish that the construction is secure.

> [!IMPORTANT]
> **AI disclosure**
>
> I developed the protocol design using ChatGPT Astra-6.3 for analysis and
> review. All contents of this repository were generated using ChatGPT
> Astra-6.3.

## What the experiment explores

Actual Trash combines signing and encryption in one operation called
*signcryption*. Alice encrypts a file once for up to 1,024 recipients.
Every message carries her signature. The design aims to let Bob identify
Alice while keeping her identity private from outside observers and the
other recipients' identities private from Bob.

The message carries no public keys or key IDs. Bob supplies his own secret
key and a list of public keys for senders he's willing to accept. He tries
the recipient blocks until he finds his, then uses the recovered secret
to match the sender against his list and verify the signature.

The Rust implementation uses a three-part v1 message format.

- **Header.** The sender uses ML-KEM-1024 and AES-256-GCM to wrap the same
  random secret separately for each recipient. The resulting 1,680-byte
  blocks appear in random order.
- **Payload.** The sender reads the plaintext once, without needing its
  length in advance. Each 1 MiB segment uses AES-256-CTR with a fresh key
  derived using HKDF-SHA-512. The payload limit is 256 TiB.
- **Trailer.** The sender signs a digest of the header and ciphertext with
  ML-DSA-87 and encrypts the signature with AES-256-GCM. A recipient can
  check the entire message without decrypting the payload.

The same identity can also sign a file without encrypting it. These
detached signatures use a separate ML-DSA context. The verifier can check
several signatures in one pass over the file and require a minimum number
of distinct signing keys.

## Limits of the design

The [design draft](DESIGN.md) describes the next encrypted message format.
The following limits apply to the current implementation.

- **Key ownership.** Authenticate the complete public key, including both the
  encryption and verification components. The protocol has no key distribution,
  expiry, or revocation mechanism.
- **Key compromise.** One 32-byte seed determines both private keys. Anyone
  who obtains it can sign as that identity and decrypt past messages sent
  to it. There is no forward secrecy.
- **Privacy.** The format exposes the version, recipient block count, and
  exact plaintext length. Timing and responses to replayed messages can
  reveal which keys a receiver holds or which senders it accepts.
- **Replay.** Old messages remain valid. Detached signatures cover only
  the file bytes. They say nothing about the filename, release version,
  or signing time, so an older signed file can still pass verification.

## Try it locally

Build from the repository root with Rust 1.95 or later. The default workspace
members are the `actual-trash` library and the `actual-trash-cli` package.

```sh
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
```

To install the command locally, run `cargo install --locked --path cli`.

### Create two test identities

Run the examples in an empty directory. The CLI prompts on the terminal
for a passphrase when creating or unlocking each secret key.

```sh
printf 'Hello, Bob.\n' > note.txt
actual-trash keygen -o alice.key
actual-trash public-key -i alice.key -o alice.pub
actual-trash keygen -o bob.key
actual-trash public-key -i bob.key -o bob.pub
```

Public key files now encode the raw encryption and verification keys.
If you have an older self-signed file, regenerate it from the same stored
secret key with `actual-trash public-key` and authenticate the new file.

### Encrypt as Alice and decrypt as Bob

```sh
actual-trash encrypt -i alice.key -r bob.pub -o note.at note.txt
actual-trash decrypt --check -i bob.key -s alice.pub note.at
actual-trash decrypt -i bob.key -s alice.pub -o received.txt note.at
cmp note.txt received.txt
```

Alice signs the message but only Bob can open it with these keys. Repeat
`-r` for additional recipients or add `--to-self` to include Alice. Each
recipient must appear exactly once. On decryption, repeat `-i` to try
several identities and `-s` to accept several senders.

Encryption accepts a pipe. Decryption needs a seekable file that stays
unchanged while the command authenticates it and rereads the ciphertext.
`--check` stops after authentication and reports the matching key paths and
payload size on stderr without writing plaintext.

For a byte range, use `--offset` (zero-based), `--length`, or both. The CLI
authenticates the whole message, then decrypts only the segments containing
the requested bytes. The range must fit within the payload.

```sh
actual-trash decrypt -i bob.key -s alice.pub --offset 7 --length 3 note.at
```

This prints `Bob`.

### Sign and verify the same file

```sh
actual-trash sign -i alice.key -o note.sig note.txt
actual-trash verify -s alice.pub -S note.sig note.txt
actual-trash verify -s alice.pub -S note.sig -o verified.txt < note.txt
```

Repeat `-s` for acceptable signers and `-S` for detached signatures. By
default, every signature must verify under a distinct key. With
`--threshold N`, at least N distinct keys must match. Repeated keys and
multiple signatures from one key count once. Every signature file must
be readable and exactly 4,627 bytes.

`verify -o FILE` stages a copy in the destination directory as it reads
the input. It publishes the exact bytes verified only on success. Omit
`-o` to verify without saving a copy.

### Files and streams

Use `-` for stdin or stdout. Only one input can use stdin. Named outputs
must be new files. The CLI publishes them on success and never overwrites
existing files. Discard partial stdout on a nonzero exit.

`decrypt` and `verify` report matching key paths on stderr. Use `--quiet`
to suppress success messages, including the `--check` size report.
Run `actual-trash <command> --help` for the full options.

### Secret key storage

The `.key` file contains the seed encrypted with AES-256-GCM under a key
derived from the passphrase with Argon2id. The CLI normalizes passphrases
to Unicode 18.0.0 NFC and preserves case and spaces. `--passphrase-file PATH`
uses the first line for every secret key in the invocation.

`keygen` stores the following costs in each key file. Unlocking reads them
back automatically.

| Option | Default | Accepted range |
|---|---:|---:|
| `--memory-kib` | 65536 | 8192–2097152 |
| `--iterations` | 3 | 1–16 |
| `--lanes` | 4 | 1–16 |

Memory is the total across all lanes, which run serially. An untrusted key
file can request up to 2 GiB and 16 passes before authentication.

## Rust library

Use the repository root as a Cargo path dependency. The library uses
`verified-garbage` for the cryptographic primitives and Rayon to process
segments in parallel. The [library examples](src/lib.rs) cover key storage,
encryption, decryption, and detached signatures.
`authenticate` returns the matched identities and payload length.
`decrypt_reader` provides a seekable plaintext view after authentication.
`verify_many` checks a threshold of distinct signing keys.

Run `cargo doc --locked -p actual-trash --no-deps --open` for the API docs.

## Tests and benchmarks

`cargo test --locked` runs the library and CLI tests. The
[reference vectors](vectors/README.md) compare the Rust implementation
with values generated separately using Python and OpenSSL. They check
byte encodings, cryptographic operations, and rejection cases. The suite
also exercises corrupted messages, segment boundaries, short reads,
interrupted I/O, and random access.

`cargo bench --locked --bench protocol` measures latency, throughput, and
peak resident memory with one and four Rayon workers. It covers payloads
from 1 KiB to 64 MiB, encryption for up to 1,024 recipients, and key
unlocking. It requires `/usr/bin/time` on macOS or GNU time on Linux and
about 64 MiB of temporary space.

## License and contributions

You may use the code, documentation, protocol specification, and test
vectors under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.

Unless you explicitly state otherwise, any contribution you intentionally
submit for inclusion in Actual Trash is licensed under both licenses,
without additional terms or conditions.

## Recipes

### Encrypt a directory without writing a plaintext archive

In Bash or Zsh, enable `pipefail` so a failure in either command fails
the pipeline. If `tar` fails, discard `dist.at` even if encryption succeeds.
It may contain only part of the directory.

```sh
set -o pipefail
tar -cf - -C dist . | actual-trash encrypt -i alice.key -r bob.pub -o dist.at
```

Bob can extract the authenticated archive into a new directory.

```sh
set -o pipefail
mkdir received &&
    actual-trash decrypt -i bob.key -s alice.pub dist.at | tar -xf - -C received
```

### Sign a directory manifest

macOS includes `bsdtar` and `mtree`. On Linux, install both tools using
your distribution's package manager. On Debian, run
`sudo apt install libarchive-tools mtree-netbsd`.

On either platform, use `bsdtar` to record paths, types, file sizes and
SHA-256 digests for a tree of regular files and directories. Keep the
manifest outside `dist/`.

```sh
bsdtar -cf dist.mtree --format=mtree-classic --options='!all,type,size,sha256' -C dist . &&
    actual-trash sign -i alice.key -o dist.mtree.sig dist.mtree
```

Verify the manifest first, then compare the local tree against the
verified copy. `mtree` reports missing, extra and changed files.

```sh
actual-trash verify -s alice.pub -S dist.mtree.sig -o verified.mtree dist.mtree &&
    mtree -p dist -f verified.mtree
```

### Require two signatures on a release

Alice and Bob each sign the same archive bytes on their own machines.
Repacking the directory can change those bytes.

```sh
actual-trash sign -i alice.key -o alice.sig release.tar
actual-trash sign -i bob.key -o bob.sig release.tar
```

Publish a local copy only after both signatures verify under distinct keys.

```sh
actual-trash verify -s alice.pub -s bob.pub -S alice.sig -S bob.sig \
    --threshold 2 -o verified.tar release.tar
```
