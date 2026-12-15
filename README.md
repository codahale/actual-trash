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

**Passphrase preparation is pending.** The CLI takes already prepared UTF-8
and applies no Unicode normalization. Use the same bytes each time. Passphrases
are prompted for on the terminal. For automation, `--passphrase-file PATH`
reads the first line and uses it for all secret keys in that invocation.

## Sign and encrypt

```sh
actual-trash encrypt -i alice.key -r bob.pub -o note.at note.txt
actual-trash decrypt -i bob.key -s alice.pub -o received.txt note.at
```

Repeat `-r` for more recipients. Include `-r alice.pub` if Alice should also
be able to decrypt. Decryption accepts repeated `-i` identities and `-s`
acceptable senders. It authenticates the entire message before decrypting
the payload. It rereads regular files and checks each segment against its
authenticated hash. For pipes, allow temporary space for the ciphertext.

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
