# Actual Trash

Actual Trash is an experiment in post-quantum file encryption and signing.
This repository contains a [draft message protocol](MESSAGES.md), a
[key management design](KEYS.md), a Rust library, and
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
> I developed the protocol design using Gemini (Neon) and ChatGPT
> (Sol-6 Daybreak, Astra-6.3) for analysis and review. All contents of
> this repository were generated using those models.

## Contents

- [What the experiment explores](#what-the-experiment-explores) · [Security targets and limits](#security-targets-and-limits)
- [Using the CLI](#using-the-cli) · [Using the Rust library](#using-the-rust-library) · [Recipes](#recipes)
- [Tests and benchmarks](#tests-and-benchmarks) · [License and contributions](#license-and-contributions)
- **Specification & vectors:** [Message protocol (MESSAGES.md)](MESSAGES.md) · [Key management (KEYS.md)](KEYS.md) · [Security arguments (Appendices B–H)](MESSAGES.md#appendix-b-supporting-security-arguments) · [Reference test vectors](vectors/README.md) · [Contributor checks (AGENTS.md)](AGENTS.md)

## What the experiment explores

Alice wants to send the same file to Bob and up to 65,534 other recipients.
Bob should be able to verify that Alice sent it without learning who else
received it. To an outside observer, the entire encrypted file should be
indistinguishable from random bytes of the same length.

Actual Trash combines signing and encryption in one operation called
*signcryption* using a fixed post-quantum suite—**hedged SLH-DSA-SHAKE-256s**
identities, rotating timed **ML-KEM-1024** confidentiality keys with
**Kemeleon** (`t = 140`), ephemeral **4-layer WOTS+ hypertrees** for multi-chunk
bodies, **AES-256-GCM**, **AES-256-CTR**, **SHA-512**, **HKDF-SHA-512**, and
**Argon2id**—with no unencrypted headers, version bytes, or key IDs on the wire:

```text
Single-chunk (0 ≤ L ≤ 16 MiB):
  cm (64 B) ‖ manifest (30,079 B) ‖ R (s × 2,104 B) ‖ ct_0 ‖ padding

Multi-chunk (L > 16 MiB):
  cm (64 B) ‖ manifest (30,079 B) ‖ R (s × 2,104 B) ‖ ct_0 ‖ [certs] ‖ chunk_1 … chunk_{n−1} ‖ padding ‖ trailer (2,176 B)
```

The [v1 format](MESSAGES.md#5-encrypted-message-format) runs single-pass from
pipe to pipe without knowing the input length in advance, lets Bob verify
chunks as they arrive, and supports `O(1)` authenticated random-access reads
on seekable inputs.

### Hiding the sender and recipients

The frame starts with a fixed 30,143-byte prefix—a 64-byte message commitment
`cm` and an AES-256-GCM sealed manifest—followed by `s` shuffled 2,104-byte
recipient entries `R` (up to 65,535 total). Placing the manifest at byte 64
lets Bob read it once before searching `R`, even though the frame carries no
unencrypted recipient count.

Alice generates a fresh 64-byte master secret `Z` and derives `cm`, a stream
key `k`, and a manifest key `a` with HKDF-SHA-512. Because `cm` is a full
64-byte HKDF output bound to `(Z, vk_S)`, it commits to both the master secret
and the sender's 64-byte `SLH-DSA-SHAKE-256s` identity without relying on
AES-GCM key commitment. For each real recipient target `(vk_R, ek_R)`, Alice
runs ML-KEM-1024 encapsulation, derives a 64-byte recipient commitment `rcm_i`
and wrap key `w_i` bound to `(ss_i, cm, vk_R, pkh_kem(ek_R))`, and wraps `Z`
with AES-256-GCM.

Raw ML-KEM ciphertexts have compression structure that distinguishes them
from uniform bytes. [Kemeleon](MESSAGES.md#52-message-keys-and-recipient-entries)
(`t = 140`, 392 bytes per polynomial) uses fresh secret randomness to encode
each 1,568-byte ciphertext into 1,960 bytes with statistical distance
`< 2^-141.2` per entry (`≤ 2^-128` up to 9,736 real recipients per frame,
and `< 2^-125.2` at the 65,535 ceiling). Alice can
also disguise the recipient count by mixing in dummy entries of 2,104 uniform
random bytes; real and dummy entries are randomly permuted and share no
distinguishing marker.

Without key IDs, Bob decodes and decapsulates entries in wire order (batched
in parallel) until one matches `rcm_i`, unwraps `Z`, opens the manifest under
`a`, recomputes `cm` against the sender's `vk_S` in the manifest, and matches
a trusted sender identity. Opening the manifest alone cannot authenticate
Alice because every co-recipient knows `a`; Bob verifies Alice's
`SLH-DSA-SHAKE-256s` signature `σ_0` over `cm ‖ metadata_0` (which commits to
the sender identity `vk_S`, padded count `s`, chunk 0 metadata and hash `H_0`,
recipient digest `H_R`, and ephemeral hypertree/trailer public keys) before
reading the rest of `R`, then confirms `H_R` against all wire bytes of `R`.

### Streaming chunks, deterministic padding, and random access

To support single-pass streaming without knowing the plaintext length in
advance—while still letting Bob verify chunks as they arrive or seek to a
range in `O(1)`—the [signed chunks](MESSAGES.md#53-ephemeral-wots-hypertree-signed-chunks-padding-and-trailer)
format splits payloads larger than 16 MiB into independent 16 MiB chunks:

- **Chunk 0** (0–16 MiB) is encrypted with AES-256-CTR under its own
  HKDF-derived key and authenticated by its SHA-512 ciphertext hash `H_0`
  inside the signed manifest. Files up to 16 MiB need no hypertree
  certificates, no chunk headers, and no trailer.
- **Chunks `i ≥ 1`** are authenticated by an ephemeral 4-layer, height-6
  WOTS+ hypertree (`n = 32`, `w = 16`, `len = 67`, `SHA-512_256t`) anchored
  at `ht_root` in the signed manifest. Each chunk `i ≥ 1` is preceded by any
  2,384-byte sealed subtree boundary certificates needed for leaf `j = i − 1`
  (three certificates before chunk 1, then one every 64 chunks, plus upper-layer
  rollovers every 4,096 and 262,144 chunks) and a 2,397-byte sealed chunk
  header carrying the chunk's length, finality flag, padding length (on the
  final chunk), a fresh 32-byte per-chunk salt, a WOTS+ signature, and a
  6-node authentication path. Encrypt-then-sign under per-chunk HKDF subkeys
  lets Bob verify each 16 MiB chunk before decrypting it and jump directly to
  any chunk in `O(1)` seeks, while sealing each certificate and chunk header
  hides the structure and metadata from outside observers.
- **Deterministic padding** of `p` bytes (chosen after reading the plaintext)
  is generated as AES-256-CTR keystream over zeroes, rekeyed every 16 MiB
  from `k`. Full decryption and authentication regenerate and check every
  padding byte in constant time, preventing padding malleability.
- **A 2,176-byte sealed trailer** ends multi-chunk frames, carrying the total
  frame length `P`, plaintext length `L`, and a one-time WOTS+ signature under
  the manifest's dedicated `trailer_pk`. A seekable range reader checks only
  the header, trailer, required subtree certificates, and requested chunks,
  skipping unrelated chunks and padding.

Every AES-GCM seal and AES-CTR segment uses a fresh HKDF subkey and a fixed
zero nonce/counter, so no keystream or GCM nonce is ever reused.

### Signing without encryption

Alice can use the same `SLH-DSA-SHAKE-256s` identity key (even with zero
`ML-KEM-1024` confidentiality keys) to produce separate *detached signatures*
under a distinct signing context (`actual-trash-v1 sig:detached`).

Alice hashes the file into a salted SHA-512 compact Merkle tree (RFC 9162
shape, 1 MiB leaves, with domain-separated leaf, internal-node, and
empty-file prefixes) and signs `salt ‖ L ‖ root`. A 29,889-byte **flat**
signature carries `u8(0) ‖ vk ‖ salt ‖ σ`. Changing the leading tag to `1`
and appending `L`, `root`, and a Bao-style preorder outboard of 128-byte
child-hash pairs produces an **indexed** signature
(`29,961 + 128·max(n − 1, 0)` bytes) that supports streaming leaf verification
and authenticated range reads. Anyone with the file and flat signature can
rebuild or strip the index without Alice's secret key; verifiers reject
malformed or truncated indexes rather than falling back to flat verification.

## Security targets and limits

[MESSAGES.md §2](MESSAGES.md#2-threat-model-and-security-targets) and
[Appendices B–H](MESSAGES.md#appendix-b-supporting-security-arguments) state
the threat model, formal target games, and informal reduction sketches (in the
QROM for ML-KEM/HKDF, assuming ML-KEM-1024 SPR-CCA, hedged
SLH-DSA-SHAKE-256s SUF-CMA, SHA-512 collision resistance and WOTS+/hypertree
target-collision/one-wayness properties, and AES-256 PRP):

- **Privacy:** Full-frame ciphertext pseudorandomness, outsider and insider
  confidentiality (even with the sender's signing key disclosed), recipient
  anonymity, co-recipient privacy (even when colluding recipients know `Z`,
  `k`, and `a`), and sender anonymity (with both candidate signing keys
  disclosed). Kemeleon's statistical loss stays `≤ 2^-128` up to 2,434–9,736
  real recipients depending on the game (`< 2^-125.2` per frame, `< 2^-123.2`
  two-sided with `Bad` at the full 65,535 ceiling); full-frame pseudorandomness
  at the maximum `2^49`-byte frame size is bounded by AES-256's 128-bit block
  size (`< 2^-64` switching loss).
- **Authenticity and binding:** Outsider and insider strong unforgeability
  (with the sender's decapsulation keys disclosed), incremental authenticity
  for every released chunk or range, commitment-based key binding, and
  multi-recipient consistency even against malicious senders.

### Known limits

- **Key ownership.** Each participant has a stable 64-byte `SLH-DSA-SHAKE-256s`
  identity (`vk`) and `0..=255` rotating, timed `ML-KEM-1024` confidentiality
  keys published in a self-signed `.pub` public key set. Before using Bob's
  `.pub` file, confirm his 64-byte identity out of band. Actual Trash has no
  key distribution or revocation protocol.
- **No per-message forward secrecy or deniability.** Confidentiality keys
  carry `[not_before, not_after)` validity windows and can be rotated and
  pruned without changing identities, limiting exposure once an old ML-KEM
  seed is retired and erased. While a confidentiality key is still retained,
  compromising it exposes messages encrypted to that key, and compromising the
  `SLH-DSA` identity key lets an attacker sign as its owner. Because messages
  carry standard `SLH-DSA-SHAKE-256s` signatures, recipients can prove to third
  parties that Alice signed a message.
- **Length and recipient-count leakage.** Observers see the total frame size
  `P`, which bounds `L` and `s`. Recipients learn exact `L` and `s`. Omitting
  padding (`P = M`) exposes the 11,725-byte single-to-multi-chunk jump at
  `16 MiB + 1` (three subtree certificates, chunk 1 header, and trailer) and
  2,397-byte jumps at each subsequent 16 MiB boundary (plus 2,384 bytes per
  subtree rollover every 64 chunks). Both the CLI (`--pad` and
  `--pad-recipients`) and the Rust library (`Padding::default()` /
  `Padding::padme()`) default to Padmé for both policies. Because Padmé leaves
  counts below 8 unchanged, messages with 1–7 recipients carry no dummy
  recipients unless you specify them explicitly (for example,
  `--pad-recipients COUNT` or `PaddingPolicy::Extra(count)`), so recipients
  learn the exact count and short frames reflect it in their header size.
- **Offline file threat model and observable I/O.** Actual Trash targets
  offline file encryption and signing rather than interactive online
  protocols. All message rejections return a single opaque error, and
  commitments/tags are compared in constant time, but recipient search stops
  at the first match and rejections return immediately without draining unread
  streams. Online timing, replay responses, streaming write sizes, or remote
  range-read access patterns can reveal key ownership, header position,
  trusted senders, or chunk boundaries.
- **Replay, reflection, and missing context.** Both encrypted messages and
  detached signatures remain valid indefinitely and carry no associated data,
  filename, intended channel/audience, version, or timestamp binding. A
  co-recipient can forward a group message into a one-to-one context, or
  reflect a self-addressed message back to the sender. Applications needing
  context or rollback protection should bind it inside the signed plaintext.
- **Detached signature and index disclosure.** Both flat and indexed
  signatures start with `tag ‖ vk`, making signatures from the same key
  linkable and allowing offline signer-key guesses without the file. An
  indexed signature also publishes `L` and the Merkle tree hashes, allowing
  offline guesses against individual 1 MiB leaves (salted and indexed per
  leaf to prevent cross-file or cross-position matching).

## Using the CLI

Build from the repository root with Rust 1.95 or later. The default workspace
members are the `actual-trash` library and the `actual-trash-cli` package.

```sh
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
```

To install the command locally, run `cargo install --locked --path cli`.

### Create keys and manage the local keyring

The CLI stores secret keys, imported peer public keys, the default secret
identity, and nicknames in a single encrypted keyring file (`--keyring FILE` or
`ACTUAL_TRASH_KEYRING`, defaulting to `<platform-data-dir>/actual-trash/keyring`).
Identities are referenced by unique raw UTF-8 nickname or 128-character hex
`SLH-DSA-SHAKE-256s` public key.

```sh
printf 'Hello, Bob.\n' > note.txt

# Alice generates her default identity and exports her signed public key set
actual-trash --keyring ./alice.keyring keygen alice
actual-trash --keyring ./alice.keyring export -o alice.pub

# Bob generates his default identity and exports his signed public key set
actual-trash --keyring ./bob.keyring keygen bob
actual-trash --keyring ./bob.keyring export -o bob.pub

# Each imports the other's .pub file (confirming the 64-byte hex identity out of band)
actual-trash --keyring ./alice.keyring import --nickname bob bob.pub
actual-trash --keyring ./bob.keyring import --nickname alice alice.pub
```

Re-importing an updated `.pub` for an existing identity adds any additional
`ML-KEM-1024` keys and updates validity windows. Manage nicknames with
`nickname add <ID> <NAME>`, `nickname remove <NAME>`, and `nickname list [ID]`,
and inspect or change the default secret identity with `default [ID]`.

### Send a file to Bob

Alice signs with her default secret identity (or `-i <ID>`) and encrypts for
Bob using his nickname or hex identity.

```sh
actual-trash --keyring ./alice.keyring encrypt -r bob -o note.at note.txt
```

Bob is the only recipient. Repeat `-r` for each additional recipient.
If Alice wants to decrypt the file later, she can include herself with
`--to-self`. Each recipient encryption key can appear only once, including Alice's.

```sh
actual-trash --keyring ./alice.keyring encrypt -r bob --to-self -o shared.at note.txt
```

By default, `encrypt` uses Padmé for both trailing message padding
(`--pad padme`) and recipient-count padding (`--pad-recipients padme`).
For either option, pass `none` to omit padding or a non-negative integer
to append that many extra padding bytes or dummy recipients.

### Check or decrypt a file from Alice

When `-i` is omitted, `decrypt` tries every secret identity in the keyring
starting with the default. When `-s` is omitted, it accepts any identity in
the keyring and reports the matched sender and recipient on stderr. Use
`--check` to verify the entire message and report the original file size
without extracting the contents.

```sh
actual-trash --keyring ./bob.keyring decrypt --check note.at
actual-trash --keyring ./bob.keyring decrypt -o received.txt note.at
cmp note.txt received.txt
```

Pass `-i <ID>` (repeatable) to restrict which secret identities are tried, or
`-s <ID>` (repeatable) to restrict acceptable senders. Use `--max-recipients COUNT`
(1–65,535; default 65,535) to bound recipient discovery work and reject
messages with more than `COUNT` padded recipients.

### Read part of an encrypted file

Use `--offset` to skip bytes from the start of the original file and
`--length` to limit how many bytes to extract. This prints `Bob`.

```sh
actual-trash --keyring ./bob.keyring decrypt --offset 7 --length 3 -o - note.at
```

The encrypted input must support seeking, so a pipe won't work here.
The requested bytes must fit within the original file. The CLI checks
the header, required subtree certificates, trailer signature, encrypted file
size, and the chunks containing those bytes. It skips unrelated chunks and
padding. Use `--check` to verify the whole file.

### Sign a file that anyone can read

Alice sends `note.txt` and `note.sig` together. Bob can verify against his
keyring (reporting Alice's nickname), or verify directly with `-k alice.pub` or
a literal 128-character hex `-s <HEX>` without opening a keyring or entering a
passphrase:

```sh
actual-trash --keyring ./alice.keyring sign -o note.sig note.txt

# Verify using Bob's keyring (prints Alice's nickname)
actual-trash --keyring ./bob.keyring verify -S note.sig note.txt

# Verify directly with a .pub file (no keyring or passphrase required)
actual-trash verify -k alice.pub -S note.sig note.txt
actual-trash verify -k alice.pub -S note.sig -o verified.txt < note.txt
```

`sign` writes a 29,889-byte flat signature by default. Use `--indexed`
to append the file length, root, and pairs of child hashes. The indexed
signature takes 29,961 bytes plus 128 bytes for each 1 MiB leaf after the
first. For either encoding, `sign` can read from stdin and write to stdout
(`-o -`).

Repeat `-k` to verify directly against one or more `.pub` files without opening
a keyring, or repeat `-s` to accept only specific signers (all-hex `-s` also
verifies directly without opening a keyring; nicknames or omitted `-s` unlock
the keyring). `-S` accepts a flat or indexed signature file.

`verify -o FILE` saves a copy of the exact bytes it checked, even when
reading from a pipe. It requires a new filename and makes the copy
available only after verification succeeds. Omit `-o` to check the
signature without saving a copy.

### Read part of a signed file

```sh
actual-trash --keyring ./alice.keyring sign --indexed -o indexed.sig note.txt
actual-trash verify -k alice.pub -S indexed.sig --offset 7 --length 3 -o name.txt note.txt
```

Either range option requires a seekable file, a seekable signature, and an
indexed signature. The offset defaults to zero and the length defaults to
the rest of the file. The command checks the file and index sizes, then
verifies the complete 1 MiB leaves containing the requested bytes and
their paths to the signed root. It saves only the requested bytes. Omit
both options to check the entire file and index.

### Use pipes and save output

Use `-` for stdin. Only one input can use it. With `-o FILE`, the CLI stages
output in an owner-only (`0600` on Unix) temporary file, publishes the named
file only on success, and never overwrites an existing file. On Unix, newly
created keyring parent directories (`0700`) and keyring files (`0600`) are
owner-only; published `-o FILE` outputs follow `umask`.

- `encrypt` accepts piped input and requires `-o FILE` or `-o -` so binary
  ciphertext is not accidentally dumped to a terminal. Pipe-to-pipe
  encryption streams in a single pass without seeking.
- `decrypt` requires `-o FILE` or `-o -`, including for range reads.
  With `--check`, omit `-o`.
- `sign` requires `-o FILE` or `-o -` so binary signatures are not accidentally
  dumped to a terminal.
- `verify` requires a filename to save a copy. Omit `-o` to check without
  saving.
- `export` writes to stdout by default (`-o -`).

When decrypting to stdout, the CLI writes each 16 MiB chunk after verifying it.
A later check can still fail, even after the last byte of the original
file reaches stdout. Discard the output if the command fails.

`decrypt` and `verify` report matched identities on stderr. Use `--quiet`
to suppress success messages, including the `--check` size report.
Run `actual-trash <command> --help` for the full options.

### Protect the keyring with a passphrase

By default the CLI prompts for the keyring passphrase when creating or
unlocking the keyring file. For unattended use, `--passphrase-file FILE` (or
`--passphrase-file -` for stdin, subject to the single-stdin rule) reads the
whole input as raw UTF-8. The input may contain up to 4 KiB of UTF-8, excluding
one optional trailing LF or CRLF. Embedded newlines and a lone trailing CR are
preserved; leading UTF-8 BOMs and empty passphrases are rejected, and no Unicode
normalization is performed.

`keygen` generates an `SLH-DSA-SHAKE-256s` identity key together with an
initial 1-year `ML-KEM-1024` confidentiality key and stores it in the encrypted
keyring file, which is protected at rest with Argon2id, HKDF-SHA-512 (64-byte
key commitment + 32-byte wrap key), and AES-256-GCM (fresh 16-byte salt on
every write). The settings below control the Argon2id cost when creating a new
keyring file and are preserved automatically across updates.

| Option | Default | Accepted range |
|---|---:|---:|
| `--memory-kib` | 65,536 (64 MiB) | 32,768–524,288 (32–512 MiB) |
| `--iterations` | 3 | 2–8 |
| `--lanes` | 4 | 1–16 |

`--memory-kib` sets the total memory across all lanes. The implementation
processes one lane at a time. The keyring validates the magic, version byte,
and cost bounds before running Argon2id, then checks the key commitment in
constant time before opening GCM. Even so, a bogus keyring file with valid
header bounds can make it allocate up to 512 MiB and run 8 passes (library
callers can inspect and cap costs beforehand with
`keyring::Keyring::encrypted_params` or
`keyring::Keyring::unlock_read_only_with`).

## Using the Rust library

Use the repository root as a Cargo path dependency. The crate is pure Rust
(`#![forbid(unsafe_code)]`) and includes the local encrypted
`Keyring` / `UnlockedKeyring` API in `actual_trash::keyring`.
The [crate examples](src/lib.rs) cover key exchange, encryption, decryption,
and detached signatures. Run
`cargo doc --locked -p actual-trash --no-deps --open` for the API docs.

### Disguise the recipient count and file size

`encrypt` takes a `Padding` struct with two independent `PaddingPolicy`
fields (`recipients` and `message`). Each policy maps an actual count or
unpadded message size to the number of extra dummy recipients or padding
bytes to add:

- `PaddingPolicy::Padme` (both fields in `Padding::default()` and `Padding::padme()`):
  adds `Padmé(n) - n` extra dummy recipients or padding bytes (clamping
  recipient counts to `MAX_RECIPIENTS` for 63,489–65,535 real recipients).
- `PaddingPolicy::None` (both fields in `Padding::none()`): adds none.
- `PaddingPolicy::Extra(n)`: adds an exact number of dummy recipients or
  padding bytes.
- `PaddingPolicy::custom(f)`: computes the extra count or bytes with an
  arbitrary function `Fn(u64) -> u64 + Send + Sync + 'static`.

Here Alice sends a file to Bob with three dummy recipients and rounds the
encrypted size up to a power of two. Bob can tell there are at most four
real recipients.

```rust
use actual_trash::{Padding, PaddingPolicy, SecretKey, encrypt};

fn main() -> Result<(), actual_trash::Error> {
    let now = 1_750_000_000;
    let alice = SecretKey::generate(now, now + 86_400)?;
    let bob = SecretKey::generate(now, now + 86_400)?;
    let bob_pub = bob.public_key_set()?;
    let recipients = bob_pub.active_recipients(now);
    let mut message = Vec::new();
    encrypt(
        &alice,
        &recipients,
        Padding {
            recipients: PaddingPolicy::Extra(3),
            message: PaddingPolicy::custom(|bytes| bytes.next_power_of_two() - bytes),
        },
        b"Hello, Bob.".as_slice(),
        &mut message,
    )?;
    assert!(message.len().is_power_of_two());
    Ok(())
}
```

`encrypt` reads the input and writes the output in a single pass without
seeking. Discard any partial output on error.

### Check or decrypt an encrypted message

Supply your secret keys and the public keys of senders you trust.

- **Save the whole file** with `decrypt`. It verifies each 16 MiB chunk
  before writing it. Check the result even if you received all the file
  data. Corrupt padding, a corrupt trailer, or extra bytes can still cause
  an error.
- **Check the whole message** with `authenticate`. It returns the matching
  sender and recipient public keys and the original file size without
  decrypting the file contents.
- **Read part of a file** with `decrypt_reader`. Seek to offsets in the
  original file in `O(1)` seeks. The reader verifies the chunks you read
  and skips the padding, even if you read to the end.

Use `authenticate_with_options`, `decrypt_with_options`, or
`decrypt_reader_with_options` with `DecryptOptions::new().with_max_recipients(n)?`
to tighten the maximum padded recipient count accepted during discovery
(defaulting to `MAX_RECIPIENTS`).

### Check signatures on an unencrypted file

Use `SecretKey::sign` for a flat signature or `SecretKey::sign_indexed`
to include the index. Use `strip_index` to convert a flat or indexed signature
to its flat encoding and `index_signature` to rebuild an indexed signature from
a flat signature and the file. Neither conversion verifies the signature.
Building an index needs dedicated seekable scratch storage, such as a temporary
file opened for reading and writing.

- `verify` returns the first acceptable key that verifies a flat or
  indexed signature.
- `verify_reader` reads the signature from a reader and copies the checked
  file bytes to a staging writer in one pass. Keep this copy private until
  success or pass `std::io::sink()`.
- `verify_stream` writes each authenticated 1 MiB leaf as it arrives.
  `verify_range` reads seekable inputs and writes only the requested range.
  Both require an indexed signature. A later error can follow authenticated
  output, so check the result even after the last byte.

## Recipes

### Encrypt a directory without writing a plaintext archive

In Bash or Zsh, enable `pipefail` so a failure in either command fails
the pipeline. If `tar` fails, discard `dist.at` even if encryption succeeds.
It may contain only part of the directory.

```sh
set -o pipefail
tar -cf - -C dist . | actual-trash encrypt -r bob -o dist.at
```

Bob can extract into a new directory. Discard the directory if either
command in the pipeline fails, since extraction starts before verification finishes.

```sh
set -o pipefail
mkdir received &&
    actual-trash decrypt -s alice -o - dist.at | tar -xf - -C received
```

### Sign a directory manifest

macOS includes `bsdtar` and `mtree`. On Linux, install both tools using
your distribution's package manager. On Debian, run
`sudo apt install libarchive-tools mtree-netbsd`.

On either platform, use `bsdtar` to record paths, types, file sizes, and
SHA-256 digests for a tree of regular files and directories. Keep the
manifest outside `dist/`.

```sh
bsdtar -cf dist.mtree --format=mtree-classic --options='!all,type,size,sha256' -C dist . &&
    actual-trash sign -o dist.mtree.sig dist.mtree
```

Verify the manifest first, then compare the local tree against the
verified copy. `mtree` reports missing, extra, and changed files.

```sh
actual-trash verify -S dist.mtree.sig -o verified.mtree dist.mtree &&
    mtree -p dist -f verified.mtree
```

## Tests and benchmarks

The workspace uses `#![forbid(unsafe_code)]`, cross-checks all wire formats
against independent Python + OpenSSL 4.1.0 reference vectors, and exercises
parsers, chunk/tree boundaries, and I/O fault schedules with 35 `proptest`
property tests and 5 standalone `cargo-fuzz` targets in [`fuzz/`](fuzz/Cargo.toml).
Run `cargo xtask --help` for the local development commands:

| Command | Purpose |
|---|---|
| `cargo xtask test [--release]` | Run workspace tests |
| `cargo xtask properties [--release] [--iterations N]` | Run only the `proptest` property tests |
| `cargo xtask fmt` | Check formatting with `rustfmt` (including `fuzz/`) |
| `cargo xtask clippy` | Lint all workspace targets (and `fuzz/` on Unix) with `-D warnings` |
| `cargo xtask doc` | Build library API docs with `RUSTDOCFLAGS="-D warnings"` |
| `cargo xtask ci` | Run `fmt`, `clippy`, `doc`, `.github/test_weekly_fuzz.py`, then debug (1 worker) and release (4 workers) tests |
| `cargo xtask cov [--html \| --lcov PATH]` | Measure workspace coverage with `cargo-llvm-cov` |
| `cargo xtask bench` | Run the protocol benchmarks |
| `cargo xtask msrv` | Test all workspace targets with Rust 1.95.0 via rustup |
| `cargo xtask vectors [--output DIR]` | Reproduce the [reference vectors](vectors/README.md) with Python and OpenSSL |

`proptest` generates 64 cases per property by default (16 for properties that
run `SLH-DSA` signing on every iteration; override with `--iterations N`, which
sets `PROPTEST_CASES`) and saves failing seeds to `proptest-regressions/`
alongside the source file for automatic replay.

Use `cargo +stable xtask ci` to select the same toolchain as CI. `cov`, `msrv`,
and `vectors` have separate prerequisites (`cargo-llvm-cov`, Rust 1.95.0 via
rustup, and Python with OpenSSL 4.1.0, respectively).

### Longer fuzz runs

Run a short trial on Linux or macOS with the same CLI and engine as the
Weekly Fuzz workflow. Fuzzing requires a Rust `nightly` toolchain. The local
install leaves your global CLI unchanged.

```sh
rustup toolchain install nightly --profile minimal
cargo +stable install cargo-fuzz --version '=0.13.2' --locked --root target/fuzz-cli
python3 -m venv target/fuzz-venv
target/fuzz-venv/bin/pip install PyYAML==6.0.3
export PATH="$PWD/target/fuzz-cli/bin:$PWD/target/fuzz-venv/bin:$PATH"
trial=$(mktemp -d "$PWD/target/fuzz.XXXXXX")
python3 .github/weekly-fuzz.py "$trial" --check
python3 .github/weekly-fuzz.py "$trial" --seconds 3
```

The [weekly matrix](.github/workflows/weekly-fuzz.yml) lists each target's
name and generation budget in seconds. Update it whenever a target changes.
Regular CI runs `--check` and `cargo +nightly fuzz build` on pushes and pull
requests to keep the matrix and fuzz targets in sync.

GitHub Actions schedules one job per target with a 30-minute timeout.
A local trial runs every entry in sequence. Use `--seconds` to override
the budgets and add `--target arbitrary_frames_and_signatures` to the trial
command to run a single target.

The generation timer starts when libFuzzer finishes replaying the saved
inputs (`INITED`). Each worker has its own corpus, so periodic reloads are
disabled. When the budget expires, libFuzzer finishes the current mutation
batch and reports final statistics. The 10-minute process timeout covers
build, replay, and generation. Each input has a 10-second timeout.

The runner checks that every saved input was replayed, generation lasted
at least half the budget, and the target ran at least one new input per
budgeted second, with a minimum of two.

Each target job writes JSON metrics, logs, and failure artifacts to `report/`.
The runner also seeds each target from any committed
`fuzz/corpus/<target>/` directory and minimizes passing corpora with
libFuzzer `-merge=1` before saving inputs up to 4,096 bytes per file.
The final job matches each result to its matrix entry, checks the number
of saved inputs, and writes the target list and Markdown summary. Only a
complete, successful run publishes `fuzz-corpus-v1` for automatic replay.
GitHub Actions merges the two most recent successful default branch
snapshots by target and content hash.

If a run fails, GitHub keeps inputs from passing targets in
`fuzz-recovery-<attempt>` for 21 days. To replay them locally, extract
the artifact into `$trial/corpus/` before starting a fresh trial.
Weekly runs only restore snapshots from successful runs.

To reproduce a crash locally or keep a regression after review, run:

```sh
cargo +nightly fuzz run arbitrary_frames_and_signatures path/to/crash-file
```

Copy verified regression inputs into `fuzz/corpus/<target>/` so weekly runs
always seed from them.

### Measuring performance

`cargo xtask bench` reports how long the first call
takes, the average time for subsequent calls, throughput, and peak resident
memory. It requires `/usr/bin/time` on macOS or GNU time on Linux and
about 128 MiB of temporary space.

- **File size.** The suite measures key unlocking, signing and verification
  in both encodings, encryption, decryption, and authentication. Files range
  from 1 KiB to 64 MiB. Detached signatures are measured at 1 KiB, 1 MiB,
  and 64 MiB. To show the cost of starting another chunk, encryption,
  decryption, and authentication are also measured one byte below, at, and
  one byte above 16 MiB and 32 MiB.
- **Recipient count.** Encrypting the same 1 KiB file for up to 1,024
  recipients isolates the cost of adding recipients. To measure the cost
  of finding a match, the suite checks empty messages with one real
  recipient and 1,023 dummies in memory. It tries a key that matches the
  first, 512th, or last entry, or none of them.
- **Random access.** Each test reads 4 KiB at a time from a 64 MiB file.
  One moves to a different 16 MiB chunk on every read. The other stays in
  the chunk the reader has already verified and cached. Both use a warm OS
  file cache.
- **Cryptographic operations.** The suite times ML-KEM and Kemeleon
  separately. The `encap+encode` and `decode+decap` rows measure the two
  together in batches of 8, 32, and 1,024, excluding file I/O and the
  rest of the protocol.

### Parallelism and memory use

The benchmarks compare one and four Rayon workers. The library uses
Rayon to hash files for detached signatures, prepare and search recipient
entries, and process 16 MiB chunks in parallel on multi-chunk messages.

When encrypting for many recipients, Rayon generates the real recipient entries
in parallel while dummy entries are regenerated from an ephemeral CSPRNG seed in
`O(r)` memory when hashing `H_R` and writing the header. When looking for a
matching key, the reader tries one entry first. If it misses, it reads
ahead by up to 8, then 32, then 128 entries. It can hash the entries while
Rayon checks them. A pipe only needs to supply one complete entry at a time.

Encryption, decryption, and authentication use a bounded ordered pipeline
with up to four Rayon workers and up to `workers + 1` chunk buffers (at
most five 16 MiB chunks, or 80 MiB) so I/O overlaps with chunk
processing, plus a 64 KiB padding buffer.
Single-chunk messages (up to 16 MiB) and single-worker runs allocate only
one chunk buffer; each chunk buffer grows incrementally from 64 KiB
for smaller inputs. Additional buffers are allocated only as more chunks
arrive. `DecryptReader` caches one verified chunk of up to 16 MiB and up to
three verified hypertree subtree roots.

Detached signing and whole-file verification buffer up to 8 MiB of file
data across 1 MiB leaves. When building an index, the CLI stages 128 bytes
per leaf after the first. It keeps up to 128 KiB of these records in
memory and moves them to a temporary file if the index needs more.
Incremental and range verification buffer one 1 MiB leaf at a time.

## License and contributions

You may use the code, documentation, protocol specification, and test
vectors under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.

Unless you explicitly state otherwise, any contribution you intentionally
submit for inclusion in Actual Trash is licensed under both licenses,
without additional terms or conditions.
