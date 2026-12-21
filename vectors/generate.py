"""Reproduce the Actual Trash test vectors using only Python and OpenSSL."""

import argparse
import ctypes as c
import os
import subprocess
from base64 import urlsafe_b64encode
from ctypes.util import find_library
from hashlib import sha512, shake_256
from hmac import digest
from pathlib import Path
from tempfile import TemporaryDirectory

SEGMENT = 1 << 20
SPKI_PREFIX_LEN = 22
SEED = bytes(range(32))
LENGTHS = (0, SEGMENT - 1, SEGMENT, SEGMENT + 1, 2 * SEGMENT, 2 * SEGMENT + 1, 4 * SEGMENT + 1)
OPENSSL = os.environ.get("OPENSSL", "openssl")
LABEL = b"actual-trash-v1 "
Q = 3329
MODULUS = Q**256
WIDTHS = (11, 11, 11, 11, 5)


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


def keys(public):
    salt = bytes(range(16))
    password = "sample"
    return dict(seed=SEED, salt=salt, passphrase=password, pk=public,
                public=b64(public),
                stored=stored_key(password, salt, 65536, 3, 4),
                stored_custom=stored_key(password, salt, 81921, 2, 3))


def file_tree(data, fields):
    salt = fields["salt"]
    leaves = []
    for i, start in enumerate(range(0, len(data), SEGMENT)):
        leaf = h(b"\x00" + salt + u64(i) + data[start:start + SEGMENT])
        fields[f"leaf_{i}"] = leaf
        leaves.append(leaf)

    def subtree(nodes):
        if len(nodes) == 1:
            return nodes[0], b""
        split = 1 << ((len(nodes) - 1).bit_length() - 1)
        left, a = subtree(nodes[:split])
        right, b = subtree(nodes[split:])
        return h(b"\x01" + salt + left + right), left + right + a + b

    return subtree(leaves) if leaves else (h(b"\x02" + salt), b"")


def detached_digest(data, fields):
    outer = sha512(b"\x01")
    for i, start in enumerate(range(0, len(data), SEGMENT)):
        leaf = fields[f"h_{i}"] = h(b"\x00" + data[start:start + SEGMENT])
        outer.update(leaf)
    return outer.digest()


def u64(n):
    return n.to_bytes(8, "big")


def compress(a, width):
    return (((a << width) + Q // 2) // Q) % (1 << width)


# Enumerate the exact preimages independently of the draft's interval formulas.
def preimages(width):
    table = [[] for _ in range(1 << width)]
    for a in range(Q):
        table[compress(a, width)].append(a)
    return table


PREIMAGES = {width: preimages(width) for width in set(WIDTHS)}


def encode_ct(ct, seed):
    # Deterministic public test coins, including the VectorEncode choices.
    counter = 0
    draws = bytearray()

    def below(n):
        nonlocal counter
        while True:
            x = int.from_bytes(h(seed + u64(counter)), "big")
            counter += 1
            if x < (1 << 512) // n * n:
                return x % n

    encoded = b""
    for width in WIDTHS:
        size = 32 * width
        packed = int.from_bytes(ct[:size], "little")
        ct = ct[size:]
        x = 0
        for j in range(256):
            packed, c_j = divmod(packed, 1 << width)
            choices = PREIMAGES[width][c_j]
            index = below(len(choices))
            draws.append(index)
            x += choices[index] * Q**j
        m = below(1 + ((1 << 3072) - 1 - x) // MODULUS)
        draws.extend(m.to_bytes(10, "little"))
        encoded += (x + m * MODULUS).to_bytes(384, "little")
    return encoded, bytes(draws)


def decode_ct(encoded):
    ct = b""
    for width in WIDTHS:
        x = int.from_bytes(encoded[:384], "little") % MODULUS
        encoded = encoded[384:]
        packed = 0
        for j in range(256):
            x, a = divmod(x, Q)
            packed |= compress(a, width) << (j * width)
        ct += packed.to_bytes(32 * width, "little")
    return ct


def segment_key(k, stream, index):
    return hkdf(k, LABEL + stream + b"-segment" + u64(index), 32)


def ctr(key, data, counter=0):
    return ssl("enc", "-aes-256-ctr", "-K", key.hex(),
               "-iv", counter.to_bytes(16, "big").hex(), "-nosalt", data=data)


def stream_vectors():
    fields = dict(k=SEED)
    for stream, indices in [(b"leaf", (0, 1, 2**28 - 1)),
                            (b"node", (0, 1)), (b"padding", (0, 1))]:
        for i in indices:
            name = f"{stream.decode()}_{i}"
            key = fields[name + "_key"] = segment_key(SEED, stream, i)
            fields[name + "_first"] = ctr(key, bytes(33))
            fields[name + "_last"] = ctr(key, bytes(128), (SEGMENT - 128) // 16)
    return fields


def tree(body, k, offset, fields):
    # Reserve each parent in preorder. Recursion determines the shape and
    # offsets without using the closed-form node counts from the specification.
    ciphertext = bytearray()
    nodes = 0

    def visit(i, height):
        nonlocal nodes
        pos = len(ciphertext)
        if height == 0:
            plain = body[i * SEGMENT:(i + 1) * SEGMENT]
            key = fields[f"leaf_key_{i}"] = segment_key(k, b"leaf", i)
            data = ctr(key, plain)
            ciphertext.extend(data)
            fields[f"leaf_offset_{i}"] = u64(offset + pos)
            value = h(LABEL + b"leaf" + u64(i) + u64(len(data)) + data)
            fields[f"leaf_hash_{i}"] = value
            return value

        j = nodes
        nodes += 1
        fields[f"node_offset_{j}"] = u64(offset + pos)
        ciphertext.extend(bytes(128))
        left = visit(i, height - 1)
        sibling = i + (1 << (height - 1))
        right = visit(sibling, height - 1) if sibling * SEGMENT < len(body) else bytes(64)
        segment, within = divmod(j * 128, SEGMENT)
        key = fields[f"node_key_{segment}"] = segment_key(k, b"node", segment)
        data = ctr(key, left + right, within // 16)
        ciphertext[pos:pos + 128] = data
        value = fields[f"node_hash_{j}"] = h(LABEL + b"node" + data)
        return value

    root = visit(0, 28) if body else h(LABEL + b"empty")
    fields.update(nodes=u64(nodes), root=root)
    return bytes(ciphertext)


def encrypt(name, body, public, private, slots, pad):
    case = name.encode("ascii")
    z = h(b"z" + case)[:32]
    rnd = h(b"rnd" + case)[:32]
    keys = hkdf(z, LABEL + b"message" + h(public), 128)
    cm, k, a = keys[:64], keys[64:96], keys[96:]
    fields = dict(length=u64(len(body)), sender=SEED, z=z, rnd=rnd, cm=cm, k=k, a=a)
    region = b""
    for i, recipient in enumerate(slots):
        slot = u64(i) + case
        if recipient is None:
            region += shake_256(b"filler" + slot).digest(2032)
            continue
        seed, pk, kem = recipient
        m = h(b"m" + slot)[:32]
        ct, ss = encapsulate(kem, m)
        coins = h(b"kemeleon" + slot)[:32]
        ec, draws = encode_ct(ct, coins)
        if decode_ct(ec) != ct:
            raise ValueError("Kemeleon round trip failed")
        keys = hkdf(ss, LABEL + b"recipient" + h(pk), 96)
        rcm, w = keys[:64], keys[64:]
        wrapped = seal(w, cm + rcm, z)
        block = dict(recipient=seed, m=m, ct=ct, ss=ss, coins=coins, draws=draws,
                     rcm=rcm, w=w, wrapped=wrapped)
        fields.update({f"{key}_{i}": value for key, value in block.items()})
        region += ec + rcm + wrapped

    offset = 4725 + len(region)
    ciphertext = tree(body, k, offset, fields)
    padding = b""
    for i, start in enumerate(range(0, pad, SEGMENT)):
        key = fields[f"padding_key_{i}"] = segment_key(k, b"padding", i)
        padding += ctr(key, bytes(min(SEGMENT, pad - start)))
    total = offset + len(ciphertext) + pad
    metadata = u64(total) + u64(len(body)) + len(slots).to_bytes(2, "big")
    d = h(LABEL + b"manifest" + cm + h(region) + metadata + fields["root"])
    signature = sign(private, LABEL + b"signcryption", d, rnd)
    manifest = seal(a, cm, metadata + signature)
    header = cm + manifest + region
    message = header + ciphertext + padding
    if len(message) != total or len(region) != 2032 * len(slots):
        raise ValueError("incorrect frame size")
    fields.update(body_offset=u64(offset), padding_length=u64(pad), metadata=metadata,
                  recipient_digest=h(region), d=d, signature=signature, header=header,
                  ciphertext_sha512=h(ciphertext), padding_sha512=h(padding),
                  message_sha512=h(message))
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
    save("keys.txt", keys(public))
    save("dem.txt", stream_vectors())
    ctx = b"actual-trash-v1 detached-sig" + h(public)
    rnd = bytes(range(32, 64))
    for n in LENGTHS:
        salt = h(b"signature salt" + u64(n))[:32]
        detached = dict(length=u64(n), salt=salt, rnd=rnd)
        root, outboard = file_tree(contents(n), detached)
        message = salt + u64(n) + root
        flat = salt + sign(private, ctx, message, rnd)
        detached.update(root=root, flat=flat, indexed=flat + u64(n) + root + outboard)
        if n == 0:
            wrong_flat = salt + sign(private, LABEL + b"signcryption", message, rnd)
        # Keep the digest fixtures until the Rust signer switches formats.
        d = detached_digest(contents(n), detached)
        detached.update(d=d, signature=sign(private, ctx, d, rnd))
        save(f"sign-{n}.txt", detached)

    def recipient(i):
        seed = bytes([i]) * 32
        pk, kem, _ = keypair(seed)
        return seed, pk, kem

    a, b = recipient(1), recipient(2)
    # Keep only the prefix and real slot. The benchmark regenerates the filler.
    discovery = bytearray()
    for i in (0, 511, 1023):
        slots = [None] * 1024
        slots[i] = a
        _, _, frame = encrypt(f"slot-{i}", b"", public, private, slots, 0)
        start = 4725 + i * 2032
        discovery.extend(frame[:4725] + frame[start:start + 2032])
    if output:
        (output / "discovery.bin").write_bytes(discovery)
    elif (Path(__file__).parent / "discovery.bin").read_bytes() != discovery:
        raise SystemExit("discovery.bin differs from the reference")

    # Fixed assignments exercise filler before, between and after real slots.
    for n, slots, pad in [
        (0, [a], 0),
        (0, [a], 155),
        (1, [a], 0),
        (17, [a], 0),
        (SEGMENT - 1, [b, None, a], SEGMENT + 15),
        (SEGMENT, [a], 0),
        (SEGMENT + 1, [a], 0),
        (2 * SEGMENT, [a, b], 0),
        (4 * SEGMENT, [None, a, b, None], 1),
        (4 * SEGMENT + 1, [b, None, None, a], 0),
    ]:
        name = "0-padded" if n == 0 and pad else str(n)
        fields, ciphertext, message = encrypt(name, contents(n), public, private, slots, pad)
        save(f"encrypt-{name}.txt", fields)
        if name == "0":
            # Correct digests, exchanged signature contexts, valid manifest tag.
            wrong = sign(private, ctx, fields["d"], fields["rnd"])
            save("reject.txt", dict(
                flat=wrong_flat,
                signature=sign(private, LABEL + b"signcryption", h(b"\x01"), rnd),
                manifest=seal(fields["a"], fields["cm"], fields["metadata"] + wrong),
            ))
        if output:
            (output / f"ciphertext-{name}.bin").write_bytes(ciphertext)
            (output / f"message-{name}.bin").write_bytes(message)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write all vectors to a new directory instead of checking")
    args = parser.parse_args()
    if args.output:
        args.output.mkdir()
    generate(args.output)
