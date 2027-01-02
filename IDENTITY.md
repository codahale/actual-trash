# Actual Trash — Identity

An **identity** is a 64-byte identifier for a single ML-DSA-87 verification key. Both the [message protocol](MESSAGES.md) and [key histories](HISTORY.md) use the same identifier. Rotating an ML-KEM encapsulation key leaves the identity unchanged. Replacing the ML-DSA verification key creates a new identity.

## Key identifier

Let `vk` be the 2,592-byte [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) encoding of the ML-DSA-87 verification key. Compute the identifier `id` using the full [SHA-512](https://doi.org/10.6028/NIST.FIPS.180-4) output.

```text
key_id(vk) = SHA-512("actual-trash hash:mldsa-key" ‖ vk)
id         = key_id(vk)
```

`‖` denotes byte concatenation. The label is exactly 27 ASCII bytes, including one space and no terminating NUL. The hash input is 2,619 bytes. The label is independent of protocol versions.

Given an authenticated `id`, a relying party matches a supplied verification key by computing `key_id(vk)` and comparing all 64 bytes with `id`. The caller establishes whose identifier it is. The identifier alone says nothing about the key's current status.
