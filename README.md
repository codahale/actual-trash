# Actual Trash

Experimental Rust implementation of the [Actual Trash v1 draft](DESIGN.md).
It encrypts files for one or more recipients and signs files with detached
signatures. Every encrypted message is signed.

Build with Rust 1.95 or later.

```sh
cargo build --release --locked
cargo test --locked
export PATH="$PWD/target/release:$PATH"
```

The workspace builds and tests both the library and the CLI by default.
To install the `actual-trash` command from the `actual-trash-cli` package, run
`cargo install --locked --path cli`.

For the library alone, run `cargo build --locked -p actual-trash` or point a
Cargo path dependency at the repository root. Library users do not pull in
`clap`, `rpassword`, or `tempfile`.

## Keys

```sh
actual-trash keygen -o alice.key
actual-trash public-key -i alice.key -o alice.pub
actual-trash keygen -o bob.key
actual-trash public-key -i bob.key -o bob.pub
```

Keep the encrypted `.key` files private. Check the provenance of a public
key before accepting it as a sender or using it as a recipient.

**Key format change.** Encrypted secret keys now contain 102 base64url
characters. This build cannot read older 86-character keys. Keep the
earlier build if you need to unlock those keys. Public key, signature and
message formats are unchanged by this update.

Each `.key` file stores its Argon2id costs. Set any of these options at
generation time. Commands that unlock the key read the settings automatically.

```sh
actual-trash keygen --memory-kib 262144 --iterations 4 --lanes 4 -o carol.key
```

| Option | Default | Accepted range |
|---|---:|---:|
| `--memory-kib` | 65536 | 8192–2097152 |
| `--iterations` | 3 | 1–16 |
| `--lanes` | 4 | 1–16 |

Memory is the total across all lanes. This implementation processes lanes
serially. Unlocking a key can require up to 2 GiB of Argon2id memory and
16 passes before the key can be authenticated.

Actual Trash normalizes passphrases to Unicode 18.0.0 NFC. For example,
`é` and `e` followed by a combining acute accent are equivalent. Case and
leading and trailing spaces matter. The CLI prompts on the terminal.
For automation, `--passphrase-file PATH`
reads the first line and uses it for all secret keys in that invocation.

## Sign and encrypt

```sh
actual-trash encrypt -i alice.key -r bob.pub -o note.at note.txt
actual-trash decrypt --check -i bob.key -s alice.pub note.at
actual-trash decrypt -i bob.key -s alice.pub -o received.txt note.at
```

Repeat `-r` for more recipients. Add `--to-self` if Alice should also be able
to decrypt, or use it alone to encrypt only to Alice. Each recipient must
appear once, so omit `-r alice.pub` when using `--to-self`. Decryption
accepts repeated `-i` identities and `-s` acceptable senders.

`decrypt --check` authenticates the entire message in one pass and reports
the matching key paths and payload size on stderr. It skips payload
decryption, writes nothing to stdout and cannot be combined with `-o`.

To extract a byte range, specify a zero-based plaintext offset, a length,
or both. The defaults are offset zero and all remaining bytes. The range
must fit entirely within the payload. The command authenticates the whole
message first, then decrypts only the 1 MiB segments overlapping the range.

```sh
actual-trash decrypt -i bob.key -s alice.pub --offset 1048576 --length 4096 archive.at
```

**Decryption requires a stable, seekable input.** Pass a file path or redirect
a file to stdin on Unix or Windows. Save piped ciphertext to a file first.
Keep the file unchanged until decryption finishes. The first pass authenticates
the whole message, and the second decrypts the ciphertext without checking
it again. Concurrent changes can produce unauthenticated plaintext even if
the command succeeds.

Encryption still accepts pipes and reads the plaintext once. Both commands
can write to stdout.

## Detached signatures

```sh
actual-trash sign -i alice.key -o note.sig note.txt
actual-trash verify -s alice.pub -S note.sig note.txt
```

Repeat `-s` to accept more signers. Verification and decryption report
matching key paths on stderr. Use `-q` or `--quiet` with `verify` or
`decrypt` to suppress success messages, including the `--check` size report.
Errors and passphrase prompts still appear.

Repeat `-S` to verify multiple independent signatures in one pass. By
default, each signature must verify under a distinct acceptable key.
Use `--threshold N` to require at least N distinct matches instead.
Repeated keys and multiple signatures from the same key count once.
Every signature file must be readable and exactly 4627 bytes.

```sh
actual-trash verify -s alice.pub -s bob.pub -s carol.pub \
    -S alice.sig -S bob.sig -S carol.sig --threshold 2 release.tar
```

Use `verify -o FILE` to save the exact bytes verified, including from a pipe.
The CLI stages the input in a temporary file in the output directory and
publishes it only after verification succeeds. The destination must be a
new named file. Omit `-o` to verify without saving a copy.

```sh
actual-trash verify -s alice.pub -S note.sig -o verified.txt < note.txt
```

## Input and output

File data defaults to stdin and stdout. Use `-` for a standard stream.
Only one input can use stdin. Named outputs are published on success and
never overwrite existing files. Discard partial stdout on a nonzero exit.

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

## Conformance and benchmarks

`cargo test --locked` checks the [independent reference vectors](vectors/README.md),
including rejection cases. The test suite also exercises generated inputs,
short and interrupted I/O, and decryption from nonzero file offsets.

Run `cargo bench --locked --bench protocol` on macOS or Linux with
`/usr/bin/time` (GNU time on Linux). It compares one and four Rayon workers
at 1 KiB, 1 MiB and 64 MiB. Each row reports the latency and peak resident
memory of a single operation in a fresh process. This first timing starts
with empty public key hash caches and includes any Rayon startup cost.
It can vary considerably. A separate process runs one warmup and then
measures mean latency and payload throughput, reusing the same keys and
cached hashes. Key unlocking has its own row using the default Argon2id costs.

Signing, verification and encryption read synthetic bytes. For 1 KiB
messages the benchmark also measures encryption for up to 1024 recipients.
The timing excludes key generation and decoding. Peak memory includes the
recipient keys. Decryption reads a temporary file twice. Output goes to a
sink. Allow about 64 MiB of temporary space for the largest case.
