"""Reproduce the Actual Trash test vectors using only Python and OpenSSL."""

import argparse
import ctypes as c
import os
import subprocess
from base64 import urlsafe_b64encode
from ctypes.util import find_library
from hashlib import sha512
from hmac import digest
from pathlib import Path
from tempfile import TemporaryDirectory

SEGMENT = 1 << 20
SPKI_PREFIX_LEN = 22
SEED = bytes(range(32))
LENGTHS = (0, SEGMENT - 1, SEGMENT, SEGMENT + 1, 2 * SEGMENT)
OPENSSL = os.environ.get("OPENSSL", "openssl")


def ssl(*args, data=b""):
    return subprocess.check_output([OPENSSL, *args], input=data)


def b64(data):
    return urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def contents(n):
    return (bytes(range(251)) * (n // 251 + 1))[:n]


def h(data):
    return sha512(data).digest()


def hkdf(secret, info, length):
    prk = digest(bytes(64), secret, "sha512")
    first = digest(prk, info + b"\x01", "sha512")
    if length <= 64:
        return first[:length]
    return first + digest(prk, first + info + b"\x02", "sha512")[:length - 64]


def derive_keypair(seed, name, seed_size, public_size):
    expanded = hkdf(seed, b"actual-trash " + name.lower().encode(), seed_size)
    private = ssl("genpkey", "-algorithm", name, "-pkeyopt", "hexseed:" + expanded.hex())
    der = ssl("pkey", "-pubout", "-outform", "DER", data=private)
    if len(der) != SPKI_PREFIX_LEN + public_size:
        raise ValueError("unexpected SubjectPublicKeyInfo length")
    return der, private


def keypair(seed):
    kem, _ = derive_keypair(seed, "ML-KEM-1024", 64, 1568)
    dsa, signing_key = derive_keypair(seed, "ML-DSA-87", 32, 2592)
    public = kem[SPKI_PREFIX_LEN:] + dsa[SPKI_PREFIX_LEN:]
    return public, kem, signing_key


def sign(private, ctx, data, rnd):
    with TemporaryDirectory() as tmp:
        key = Path(tmp) / "key"
        key.write_bytes(private)
        message = Path(tmp) / "message"
        message.write_bytes(data)
        return ssl(
            "pkeyutl", "-sign", "-rawin", "-in", message, "-inkey", key,
            "-pkeyopt", "hexcontext-string:" + ctx.hex(),
            "-pkeyopt", "hextest-entropy:" + rnd.hex(),
        )


def encapsulate(kem, m):
    with TemporaryDirectory() as tmp:
        key = Path(tmp) / "key"
        key.write_bytes(kem)
        secret = Path(tmp) / "secret"
        ct = ssl(
            "pkeyutl", "-encap", "-pubin", "-inkey", key, "-secret", secret,
            "-pkeyopt", "hexikme:" + m.hex(),
        )
        return ct, secret.read_bytes()


# The openssl enc command does not expose GCM. Use the EVP API for this step.
def seal(key, aad, plain):
    lib = c.CDLL(os.environ.get("LIBCRYPTO") or find_library("crypto"))
    lib.EVP_aes_256_gcm.restype = lib.EVP_CIPHER_CTX_new.restype = c.c_void_p
    ctx = c.c_void_p(lib.EVP_CIPHER_CTX_new())
    if not ctx:
        raise MemoryError("EVP_CIPHER_CTX_new")

    def check(result):
        if result != 1:
            raise ValueError("OpenSSL GCM operation failed")

    try:
        cipher = c.c_void_p(lib.EVP_aes_256_gcm())
        out = c.create_string_buffer(len(plain) + 16)
        tag = c.create_string_buffer(16)
        n = c.c_int()
        check(lib.EVP_EncryptInit_ex(ctx, cipher, None, key, bytes(12)))
        check(lib.EVP_EncryptUpdate(ctx, None, c.byref(n), aad, len(aad)))
        check(lib.EVP_EncryptUpdate(ctx, out, c.byref(n), plain, len(plain)))
        size = n.value
        check(lib.EVP_EncryptFinal_ex(ctx, c.byref(out, size), c.byref(n)))
        check(lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag))  # EVP_CTRL_GCM_GET_TAG
        return out.raw[:size + n.value] + tag.raw
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def stored_key(password, salt, memory_kib, iterations, lanes):
    header = b"".join(n.to_bytes(4, "big") for n in (memory_kib, iterations, lanes)) + salt
    key = ssl(
        "kdf", "-binary", "-keylen", "32", "-kdfopt", "pass:" + password,
        "-kdfopt", "hexsalt:" + salt.hex(), "-kdfopt", f"lanes:{lanes}",
        "-kdfopt", f"iter:{iterations}", "-kdfopt", f"memcost:{memory_kib}", "ARGON2ID",
    )
    return b64(header + seal(key, header, SEED))


def keys(public, private):
    salt = bytes(range(16))
    password = "sample"
    ctx = b"actual-trash self-sig"
    signature = sign(private, ctx, public, bytes(32))
    return dict(seed=SEED, salt=salt, passphrase=password, pk=public,
                self_signature=signature, public=b64(public + signature),
                alternate_signature=sign(private, ctx, public, bytes(range(32))),
                stored=stored_key(password, salt, 65536, 3, 4),
                stored_custom=stored_key(password, salt, 81921, 2, 3))


def segment_key(k, i):
    return hkdf(k, b"actual-trash-v1 segment" + i.to_bytes(8, "big"), 32)


def transcript(data, fields, header=b"", k=None):
    outer = b"\x01" + header
    payload = b""
    for i, start in enumerate(range(0, len(data), SEGMENT)):
        part = data[start:start + SEGMENT]
        if k is not None:
            key = fields[f"k_{i}"] = segment_key(k, i)
            part = ssl("enc", "-aes-256-ctr", "-K", key.hex(), "-iv", "00" * 16,
                       "-nosalt", data=part)
        leaf = fields[f"h_{i}"] = h(b"\x00" + part)
        outer += leaf
        payload += part
    return payload, h(outer)


def encrypt(index, body, public, private, recipients):
    z = h(b"z" + bytes([index]))[:32]
    rnd = h(b"rnd" + bytes([index]))[:32]
    keys = hkdf(z, b"actual-trash-v1 message" + h(public), 128)
    cm, k, a = keys[:64], keys[64:96], keys[96:]
    fields = dict(length=f"{len(body):016x}", sender=SEED, z=z, rnd=rnd, cm=cm, k=k, a=a)
    header = b"\x01" + len(recipients).to_bytes(2, "big") + cm
    for i, (seed, pk, kem) in enumerate(recipients):
        m = h(b"m" + bytes([i, index]))[:32]
        ct, ss = encapsulate(kem, m)
        keys = hkdf(ss, b"actual-trash-v1 recipient" + h(pk), 96)
        rcm, w = keys[:64], keys[64:]
        wrapped = seal(w, cm + rcm, z)
        block = dict(recipient=seed, m=m, ss=ss, w=w, rcm=rcm, wrapped=wrapped)
        fields.update({f"{name}_{i}": value for name, value in block.items()})
        header += ct + rcm + wrapped
    fields["header"] = header
    ciphertext, d = transcript(body, fields, header, k)
    signature = sign(private, b"actual-trash-v1 signcryption", d, rnd)
    trailer = seal(a, d, signature)
    message = header + ciphertext + trailer
    fields.update(ciphertext_sha512=h(ciphertext), d=d, signature=signature,
                  trailer=trailer, message_sha512=h(message))
    return fields, ciphertext, message


def generate(output):
    def save(name, fields):
        data = "".join(
            f"{k} = {v.hex() if isinstance(v, bytes) else v}\n"
            for k, v in fields.items()
        ).encode("ascii")
        if output:
            (output / name).write_bytes(data)
        elif (Path(__file__).parent / name).read_bytes() != data:
            raise SystemExit(f"{name} differs from the reference")

    public, _, private = keypair(SEED)
    recipients = []
    for seed in (bytes([1]) * 32, bytes([2]) * 32):
        pk, kem, _ = keypair(seed)
        recipients.append((seed, pk, kem))
    save("keys.txt", keys(public, private))
    ct, _ = transcript(contents(SEGMENT + 33), {}, k=SEED)
    save("dem.txt", dict(k=SEED, k_0=segment_key(SEED, 0), k_1=segment_key(SEED, 1),
                         k_last=segment_key(SEED, 2**28 - 1), first=ct[:33],
                         second=ct[SEGMENT:], ciphertext_sha512=h(ct)))

    ctx = b"actual-trash-v1 detached-sig" + h(public)
    rnd = bytes(range(32, 64))
    for index, n in enumerate(LENGTHS):
        body = contents(n)
        detached = dict(length=f"{n:016x}", rnd=rnd)
        _, d = transcript(body, detached)
        detached.update(d=d, signature=sign(private, ctx, d, rnd))
        save(f"sign-{n}.txt", detached)
        fields, ciphertext, message = encrypt(index, body, public, private, recipients)
        save(f"encrypt-{n}.txt", fields)
        if n == 0:
            # Same key and correct digests, but exchange the two signature contexts.
            wrong = sign(private, ctx, fields["d"], fields["rnd"])
            save("reject.txt", dict(
                signature=sign(private, b"actual-trash-v1 signcryption", d, rnd),
                trailer=seal(fields["a"], fields["d"], wrong),
            ))
        if output:
            (output / f"ciphertext-{n}.bin").write_bytes(ciphertext)
            (output / f"message-{n}.bin").write_bytes(message)

    # Keep the small accepted raw-wire fuzz seed tied to an independent vector.
    _, _, message = encrypt(5, contents(17), public, private, recipients[:1])
    reference = Path(__file__).parent.parent / "fuzz/corpus/message_bytes/valid_nonempty"
    if output:
        (output / "message-17.bin").write_bytes(message)
    elif reference.read_bytes() != message:
        raise SystemExit("fuzz/corpus/message_bytes/valid_nonempty differs from the reference")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write all vectors to a new directory instead of checking")
    args = parser.parse_args()
    if args.output:
        args.output.mkdir()
    generate(args.output)
