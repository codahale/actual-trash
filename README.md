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

## Keys

```sh
actual-trash keygen -o alice.key
actual-trash public-key -i alice.key -o alice.pub
actual-trash keygen -o bob.key
actual-trash public-key -i bob.key -o bob.pub
```

Keep the encrypted `.key` files private. Check the provenance of a public
key before accepting it as a sender or using it as a recipient.

Actual Trash normalizes passphrases to Unicode 18.0.0 NFC. For example,
`é` and `e` followed by a combining acute accent are equivalent. Case and
leading and trailing spaces matter. The CLI prompts on the terminal.
For automation, `--passphrase-file PATH`
reads the first line and uses it for all secret keys in that invocation.

Earlier builds used the original UTF-8 bytes. Keys created with a passphrase
whose bytes change under NFC require the earlier build to unlock.

## Sign and encrypt

```sh
actual-trash encrypt -i alice.key -r bob.pub -o note.at note.txt
actual-trash decrypt -i bob.key -s alice.pub -o received.txt note.at
```

Repeat `-r` for more recipients. Include `-r alice.pub` if Alice should also
be able to decrypt. Decryption accepts repeated `-i` identities and `-s`
acceptable senders. It authenticates the entire message before decrypting
the payload. It rereads seekable regular files, including files redirected
to stdin on Unix and Windows, and checks each segment against its authenticated
hash. For pipes, allow temporary space for the ciphertext.

## Detached signatures

```sh
actual-trash sign -i alice.key -o note.sig note.txt
actual-trash verify -s alice.pub -S note.sig note.txt
```

Repeat `-s` to accept more signers. Verification and decryption report
matching key paths on stderr.

## Input and output

File data defaults to stdin and stdout. Use `-` for a standard stream.
Only one input can use stdin. Named outputs are published on success and
never overwrite existing files. Discard partial stdout on a nonzero exit.

## Conformance and benchmarks

`cargo test --locked` checks the [independent reference vectors](vectors/README.md),
including rejection cases. The test suite also exercises generated inputs,
short and interrupted I/O, and both decryption paths.

Run `cargo bench --locked --bench protocol` on macOS or Linux with
`/usr/bin/time` (GNU time on Linux). It compares one and four Rayon workers
at 1 KiB, 1 MiB and 64 MiB. Each row reports mean latency after one warmup,
payload throughput, and peak resident memory for a single operation in a
separate process. Key unlocking, including Argon2id, has its own row.

Signing, verification and single-recipient encryption read synthetic bytes.
Both decryption paths read the same temporary file. The stream path also
spools the ciphertext. Output goes to a sink. Allow about 128 MiB of
temporary space for the largest case.
