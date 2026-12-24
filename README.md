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
> I developed the protocol design using Gemini (Neon) and ChatGPT
> (Sol-6 Daybreak, Astra-6.3) for analysis and review. All contents of
> this repository were generated using those models.

## What the experiment explores

Alice wants to send the same file to Bob and a few hundred other people.
Bob should be able to verify that Alice sent it without learning who else
received it. To an outside observer, the entire encrypted file should
look like random bytes of the same length.

Actual Trash combines signing and encryption in one operation called
*signcryption*. Alice encrypts the file once for up to 1,024 recipients.
The [v1 format](DESIGN.md#5-encrypted-message-format) lets Bob start
verifying the file as it arrives, or jump straight to the part he needs.

### Hiding the sender and recipients

The header contains no public keys, key IDs or visible signature. Alice
generates a fresh 64-byte master secret for the file and uses ML-KEM-1024 to
establish a separate encryption key for each recipient. Each recipient
adds 2,104 bytes to the header, enough for an encoded ML-KEM ciphertext,
a commitment and a copy of the master secret encrypted with AES-256-GCM.

Even without key IDs, ML-KEM's compression leaves a statistical pattern
in the ciphertext. [Kemeleon](DESIGN.md#52-message-keys-and-recipient-entries)
uses fresh randomness to encode the 1,568-byte ciphertext in 1,960 bytes.
The goal is for those bytes to be indistinguishable from random noise.
Alice can also disguise the recipient count by mixing in dummy recipients,
each represented by 2,104 random bytes.

Without a key ID to look up, Bob's software may have to try his secret key
against all 1,024 entries. It can try several in parallel. Once it recovers
the master secret, it decrypts the manifest to read Alice's public key hash,
looks up Alice among the senders Bob trusts, checks the header commitment,
and verifies her signature.

### Verifying a file as it arrives

Alice's initial ML-DSA-87 signature appears near the beginning of the file,
inside an encrypted manifest. The signature covers the message commitment,
all recipient entries, the padded recipient count, the first chunk's
metadata, and the hash of the first chunk (up to 16 MiB).

For files larger than 16 MiB, the [signed chunks](DESIGN.md#53-signed-chunks-padding-and-trailer)
format splits the rest of the file into chunks of up to 16 MiB, each
preceded by a 4,656-byte encrypted header carrying its own ML-DSA-87
signature, and ends with a 4,659-byte encrypted signed trailer that
authenticates the total encrypted and plaintext lengths. Each chunk is
encrypted with its own AES-256-CTR key derived from the master secret.

Both Alice and Bob can stream from one pipe to another in a single pass
without seeking. Bob verifies each 16 MiB chunk before decrypting and
writing it. To read a few bytes in the middle of a seekable encrypted file,
he checks the header and trailer once and jumps directly to the chunks
containing those bytes in `O(1)` seeks. He can also verify the entire
encrypted file without decrypting its contents.

### Signing without encryption

Alice can also use the same key to produce a separate signature file.
These *detached signatures* use a distinct ML-DSA signing context. Anyone
with the file and a set of trusted signers' public keys can verify a
detached signature in one pass.

Alice signs the file length and Merkle root together with a fresh 32-byte
public salt. A 4,723-byte flat signature contains Alice's 64-byte public key
hash, the salt and the ML-DSA-87 signature. Adding an index lets Bob check
the file as it arrives or read a range. Anyone with the file and flat
signature can rebuild the index without Alice's secret key.

## Limits of the design

- **Key ownership.** Before using Bob's public key, confirm with Bob over
  a channel you trust that the entire file is his. It contains both his
  encryption key and his signature verification key. Actual Trash has no
  mechanism for distributing, expiring or revoking keys.
- **Key compromise.** A single 64-byte seed determines both private keys.
  Anyone who gets Alice's seed can sign as Alice and decrypt past messages
  sent to her. There is no forward secrecy.
- **File size and recipient count.** Observers see the encrypted file size,
  which limits the possible original sizes and recipient counts. Recipients
  learn the exact original size and the total number of real and dummy
  recipients combined. Knowing how the sender chooses that total can
  narrow down the real count. The CLI defaults to Padmé for both `--pad`
  and `--pad-recipients`. Because Padmé leaves counts below 8 unchanged,
  messages with 1–7 recipients carry no dummy recipients unless you pass
  `--pad-recipients COUNT`, so recipients can determine the exact count
  and short messages still reflect it in their header size.
- **Traffic analysis.** The format can't hide who connects to whom.
  Recipient discovery stops at the first matching entry, so timing and
  responses to replayed messages can reveal which keys a recipient holds,
  their position in the header, or which senders they accept.
- **Detached signature & index disclosure.** Both flat and indexed
  signatures start with the signer's public-key hash, so anyone can test
  a candidate signing key without the file. An indexed signature also
  reveals the exact file size and tree hashes, letting anyone test guesses
  for individual 1 MiB leaves without the rest of the file. The salt and
  leaf position prevent direct hash comparisons across signing operations
  and positions. Both encodings share the same flat signature.
- **Replay.** Old messages remain valid. Detached signatures cover only
  the file bytes. They say nothing about the filename, release version,
  or signing time, so an older signed file can still pass verification.

## Using the CLI

Build from the repository root with Rust 1.95 or later. The default workspace
members are the `actual-trash` library and the `actual-trash-cli` package.

```sh
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
```

To install the command locally, run `cargo install --locked --path cli`.

### Create keys for Alice and Bob

Run the examples in an empty directory. The CLI prompts on the terminal
for a passphrase when creating or unlocking each secret key.

```sh
printf 'Hello, Bob.\n' > note.txt
actual-trash keygen -o alice.key
actual-trash public-key -i alice.key -o alice.pub
actual-trash keygen -o bob.key
actual-trash public-key -i bob.key -o bob.pub
```

Share the `.pub` files. Keep the `.key` files and their passphrases private.

### Send a file to Bob

Alice signs with her secret key and encrypts for Bob using his public key.

```sh
actual-trash encrypt -i alice.key -r bob.pub -o note.at note.txt
```

Bob is the only recipient. Repeat `-r` for each additional recipient.
If Alice wants to decrypt the file later, she can include herself with
`--to-self`. Each public key can appear only once, including Alice's.

```sh
actual-trash encrypt -i alice.key -r bob.pub --to-self -o shared.at note.txt
```

By default, `encrypt` uses Padmé for both trailing message padding
(`--pad padme`) and recipient-count padding (`--pad-recipients padme`).
For either option, pass `none` to omit padding or a non-negative integer
to append that many extra padding bytes or dummy recipients.

### Check or decrypt a file from Alice

Bob needs his own secret key and a trusted copy of Alice's public key for
both commands. Use `--check` to verify the entire message and report the
matching key files and original file size without extracting the contents.
To decrypt, use `-o FILE` to save the file or `-o -` to stream it to stdout.
Decryption also verifies the message, so there's no need to run `--check`
first.

```sh
actual-trash decrypt --check -i bob.key -s alice.pub note.at
actual-trash decrypt -i bob.key -s alice.pub -o received.txt note.at
cmp note.txt received.txt
```

Repeat `-i` to try several of your secret keys. Repeat `-s` to accept a
message from any of several trusted senders.

### Read part of an encrypted file

Use `--offset` to skip bytes from the start of the original file and
`--length` to limit how many bytes to extract. This prints `Bob`.

```sh
actual-trash decrypt -i bob.key -s alice.pub --offset 7 --length 3 -o - note.at
```

The encrypted input must support seeking, so a pipe won't work here.
The requested bytes must fit within the original file. The CLI checks
Alice's signature, the encrypted file size and the chunks containing those
bytes. It skips unrelated chunks and padding. Use `--check` to verify
the whole file.

### Sign a file that anyone can read

Alice sends `note.txt` and `note.sig` together. Bob needs only Alice's
public key to check the signature against the file.

```sh
actual-trash sign -i alice.key -o note.sig note.txt
actual-trash verify -s alice.pub -S note.sig note.txt
actual-trash verify -s alice.pub -S note.sig -o verified.txt < note.txt
```

`sign` writes a 4,723-byte flat signature by default. Use `--indexed`
to append the file length, root and pairs of child hashes. The indexed
signature takes 4,795 bytes plus 128 bytes for each 1 MiB leaf after the
first. For either encoding, `sign` can read from stdin and write to stdout.

Repeat `-s` to accept a signature from any of several trusted signers.
`-S` accepts a flat or indexed signature file.

`verify -o FILE` saves a copy of the exact bytes it checked, even when
reading from a pipe. It requires a new filename and makes the copy
available only after verification succeeds. Omit `-o` to check the
signature without saving a copy.

### Read part of a signed file

```sh
actual-trash sign --indexed -i alice.key -o indexed.sig note.txt
actual-trash verify -s alice.pub -S indexed.sig --offset 7 --length 3 -o name.txt note.txt
```

Either range option requires a seekable file, a seekable signature and an
indexed signature. The offset defaults to zero and the length defaults to
the rest of the file. The command checks the file and index sizes, then
verifies the complete 1 MiB leaves containing the requested bytes and
their paths to the signed root. It saves only the requested bytes. Omit
both options to check the entire file and index.

### Use pipes and save output

Use `-` for stdin. Only one input can use it. With `-o FILE`, the CLI creates
the named file only on success and never overwrites an existing file. On Unix,
`keygen -o FILE` creates owner-only (`0600`) files; other `-o FILE` outputs
follow `umask`.

- `encrypt` accepts piped input and requires `-o FILE` or `-o -` so binary
  ciphertext is not accidentally dumped to a terminal. Pipe-to-pipe
  encryption streams in a single pass without seeking.
- `decrypt` requires `-o FILE` or `-o -`, including for range reads.
  With `--check`, omit `-o`.
- `verify` requires a filename to save a copy. Omit `-o` to check without
  saving.
- `keygen`, `public-key` and `sign` write to stdout by default (`-o -`).

When decrypting to stdout, the CLI writes each 16 MiB chunk after verifying it.
A later check can still fail, even after the last byte of the original
file reaches stdout. Discard the output if the command fails.

`decrypt` and `verify` report matching key paths on stderr. Use `--quiet`
to suppress success messages, including the `--check` size report.
Run `actual-trash <command> --help` for the full options.

### Protect a secret key with a passphrase

By default the CLI prompts for each key's passphrase. For unattended use,
`--passphrase-file PATH` reads the whole file as raw UTF-8 and uses it for
every secret key in that command. The file may contain up to 4 KiB of
UTF-8, excluding one optional trailing LF or CRLF. Embedded newlines and a
lone trailing CR are preserved; leading UTF-8 BOMs are rejected, and no
Unicode normalization is performed.

`keygen` uses Argon2id to derive an encryption key from the passphrase,
then encrypts the seed with AES-256-GCM. The settings below control how
much work it takes to try a passphrase. The CLI saves them in the `.key`
file and reads them automatically when you unlock it.

| Option | Default | Accepted range |
|---|---:|---:|
| `--memory-kib` | 65536 | 32768–524288 |
| `--iterations` | 3 | 2–8 |
| `--lanes` | 4 | 1–16 |

`--memory-kib` sets the total memory across all lanes. The implementation
processes one lane at a time. The CLI has to run Argon2id before it can
check the key file's authenticity, so even a bogus key file can make it
allocate up to 512 MiB and run 8 passes.

## Using the Rust library

Use the repository root as a Cargo path dependency. The [crate examples](src/lib.rs)
cover key storage, encryption, decryption and detached signatures. Run
`cargo doc --locked -p actual-trash --no-deps --open` for the API docs.

### Disguise the recipient count and file size

`encrypt` signs and encrypts a file without padding.
With `encrypt_with_padding` you can make two independent choices.

1. **Pad the recipient count.** Supply only the real recipients' public
   keys. Choose a total between the number of keys and 1,024 (for example,
   `padme(recipients.len() as u64) as usize`). The library adds dummy
   recipients to reach that total. Pass the number of real recipients to
   skip this step.
2. **Pad the encrypted file.** After reading the input, the library calls
   your function with the encrypted size in bytes, including any dummy
   recipients. Pass `padme` to round up with Padmé, or return that size
   unchanged or a larger size up to `MAX_MESSAGE_LEN`. The library appends
   enough padding to reach the size you choose.

Here Alice sends a file to Bob and pads the recipient count to four.
The library adds three dummy recipients, then rounds the encrypted size
up to a power of two. Bob can tell there are at most four real recipients.

```rust
use actual_trash::{SecretKey, encrypt_with_padding};

fn main() -> Result<(), actual_trash::Error> {
    let alice = SecretKey::generate()?;
    let bob = SecretKey::generate()?;
    let mut message = Vec::new();
    encrypt_with_padding(
        &alice,
        &[bob.public_key()],
        4,
        |bytes| bytes.next_power_of_two(),
        b"Hello, Bob.".as_slice(),
        &mut message,
    )?;
    assert!(message.len().is_power_of_two());
    Ok(())
}
```

Both functions read the input and write the output in a single pass
without seeking. Discard any partial output on error.

### Check or decrypt an encrypted message

Supply your secret keys and the public keys of senders you trust.

- **Save the whole file** with `decrypt`. It verifies each 16 MiB chunk
  before writing it. Check the result even if you received all the file
  data. Corrupt padding, a corrupt trailer or extra bytes can still cause
  an error.
- **Check the whole message** with `authenticate`. It returns the matching
  sender and recipient public keys and the original file size without
  decrypting the file contents.
- **Read part of a file** with `decrypt_reader`. Seek to offsets in the
  original file in `O(1)` seeks. The reader verifies the chunks you read
  and skips the padding, even if you read to the end.

### Check signatures on an unencrypted file

Use `SecretKey::sign` for a flat signature or `SecretKey::sign_indexed`
to include the index. Use `strip_index` to extract the flat prefix and
`index_signature` to rebuild the index from the prefix and file. Neither
conversion verifies the signature. Building an index needs dedicated
seekable scratch storage, such as a temporary file opened for reading and
writing.

- `verify` returns the first acceptable key that verifies a flat or
  indexed signature.
- `verify_reader` reads the signature from a reader and copies the checked
  file bytes to a staging writer in one pass. Keep this copy private until
  success or pass `std::io::sink()`.
- `verify_stream` writes each authenticated 1 MiB leaf as it arrives.
  `verify_range` reads seekable inputs and writes only the requested range.
  Both require an indexed signature. A later error can follow authenticated
  output, so check the result even after the last byte.

## Tests and benchmarks

Run `cargo xtask --help` for the local development commands.

```sh
cargo xtask test
cargo xtask test --release
cargo xtask properties
```

`test` runs the workspace tests. Use `properties` to run just the property
suite (accepts `--release`, `--iterations <N>`, `--seed <S>`, and
`--short-inputs`). Bolero generates 64 cases per property by default. Run
`cargo xtask properties --short-inputs` (or `cargo test short_inputs`) to
check that structured generators reach their modes and boundaries with a few
bytes.

To replay a failure without generating additional cases, substitute the
reported seed and test name below.

```sh
BOLERO_RANDOM_SEED=123 BOLERO_RANDOM_ITERATIONS=0 \
  cargo test --locked -p actual-trash --lib --test properties public_key_encoding_is_canonical
```

`cargo xtask ci` checks formatting, runs Clippy, then runs the workspace
tests with one Rayon worker in debug mode and four in release mode.
Use `cargo +stable xtask ci` to select the same toolchain as CI. Two checks
have separate prerequisites.

- `cargo xtask msrv` tests all workspace targets with Rust 1.95.0
  installed via rustup.
- `cargo xtask vectors` independently reproduces the [reference vectors](vectors/README.md)
  with Python and OpenSSL.

### Longer Bolero runs

Run a short trial on Linux or macOS with the same CLI and engine as the
Weekly Bolero workflow. The local install leaves your global CLI unchanged.

```sh
cargo +stable install cargo-bolero --version '=0.13.5' --locked \
  --no-default-features --features libfuzzer --root target/weekly-cli
python3 -m venv target/bolero-venv
target/bolero-venv/bin/pip install PyYAML==6.0.3
export PATH="$PWD/target/weekly-cli/bin:$PWD/target/bolero-venv/bin:$PATH"
trial=$(mktemp -d "$PWD/target/bolero.XXXXXX")
python3 .github/weekly-bolero.py "$trial" --check
python3 .github/weekly-bolero.py "$trial" --seconds 3
```

The [weekly matrix](.github/workflows/weekly-bolero.yml) lists each target's
package, test name and generation budget in seconds. Update it whenever
a target changes. Regular CI runs `--check` on pushes and pull
requests to compare the matrix with `cargo bolero list` across the workspace.

GitHub Actions schedules one job per target with a 30-minute timeout.
A local trial runs every entry in sequence. Use `--seconds` to override
the budgets and add `--target actual-trash public_key_encoding_is_canonical`
to the trial command to run a single target.

The generation timer starts when libFuzzer finishes replaying the saved
inputs (`INITED`). Each worker has its own corpus, so periodic reloads are
disabled. When the budget expires, libFuzzer finishes the current mutation
batch and reports final statistics. The 10-minute process timeout covers
build, replay and generation. Each input has a 10-second timeout.

The runner checks that every saved input was replayed, generation lasted
at least half the budget and the target ran at least one new input per
budgeted second, with a minimum of two.

Each target job writes JSON metrics, logs and failure inputs to `report/`.
The runner also seeds each target from any committed
`__fuzz__/<target>/corpus/` directory and minimizes passing corpora with
libFuzzer `-merge=1` before saving inputs up to 4,096 bytes per file.
The final job matches each result to its matrix entry, checks the number
of saved inputs and writes the target list and Markdown summary. Only a
complete, successful run publishes `bolero-corpus-v1` for automatic replay.
GitHub Actions merges the two most recent successful default branch
snapshots by target and content hash. A compact input can select a message
many chunks long.

If a run fails, GitHub keeps inputs from passing targets in
`bolero-recovery-<attempt>` for 21 days. To replay them locally, extract
the artifact into `$trial/corpus/` before starting a fresh trial.
Weekly runs only restore snapshots from successful runs.

To keep a regression after review, copy its
input into `__fuzz__/<target>/corpus/` next to the Rust source containing the
property, replacing `::` with `__`. Verify replay with `cargo xtask properties`.

### Measuring performance

`cargo xtask bench` reports how long the first call
takes, the average time for subsequent calls, throughput and peak resident
memory. It requires `/usr/bin/time` on macOS or GNU time on Linux and
about 128 MiB of temporary space.

- **File size.** The suite measures key unlocking, signing and verification
  in both encodings, encryption, decryption and authentication. Files range
  from 1 KiB to 64 MiB. To show the cost of starting another chunk, it
  tests encryption, decryption and authentication one byte below, at and
  one byte above 16 and 32 MiB, plus 1 MiB for detached signatures.
- **Recipient count.** Encrypting the same 1 KiB file for up to 1,024
  recipients isolates the cost of adding recipients. To measure the cost
  of finding a match, the suite checks empty messages with one real
  recipient and 1,023 dummies in memory. It tries a key that matches the
  first, 512th or last entry, or none of them.
- **Random access.** Each test reads 4 KiB at a time from a 64 MiB file.
  One moves to a different 16 MiB chunk on every read. The other stays in
  the chunk the reader has already verified and cached. Both use a warm OS
  file cache.
- **Cryptographic operations.** The suite times ML-KEM and Kemeleon
  separately. The `encap+encode` and `decode+decap` rows measure the two
  together in batches of 8, 32 and 1,024, excluding file I/O and the
  rest of the protocol.

### Parallelism and memory use

The benchmarks compare one and four Rayon workers. The library uses
Rayon to hash files for detached signatures, prepare and search recipient
entries, and process 16 MiB chunks in parallel on multi-chunk messages.

When encrypting for many recipients, Rayon generates the recipient entries
in parallel before hashing them and writing the header. When looking for a
matching key, the reader tries one entry first. If it misses, it reads
ahead by up to 8, then 32, then 128 entries. It can hash the entries while
Rayon checks them. A pipe only needs to supply one complete entry at a time.

Encryption, decryption and authentication use a bounded ordered pipeline
with up to four Rayon workers and up to `workers + 1` chunk buffers (at
most five 16 MiB chunks, or 80 MiB) so I/O overlaps with chunk
processing, plus a 64 KiB padding buffer.
Single-chunk messages (up to 16 MiB) and single-worker runs allocate only
one chunk buffer; each chunk buffer grows incrementally from 64 KiB
for smaller inputs. Additional buffers are allocated only as more chunks
arrive. `DecryptReader` caches one verified chunk of up to 16 MiB.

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

## Recipes

### Encrypt a directory without writing a plaintext archive

In Bash or Zsh, enable `pipefail` so a failure in either command fails
the pipeline. If `tar` fails, discard `dist.at` even if encryption succeeds.
It may contain only part of the directory.

```sh
set -o pipefail
tar -cf - -C dist . | actual-trash encrypt -i alice.key -r bob.pub -o dist.at
```

Bob can extract into a new directory. Discard the directory if either
command in the pipeline fails, since extraction starts before verification finishes.

```sh
set -o pipefail
mkdir received &&
    actual-trash decrypt -i bob.key -s alice.pub -o - dist.at | tar -xf - -C received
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
