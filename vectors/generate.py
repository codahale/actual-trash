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
C_SIZE = 1 << 24
PREFIX = 4850
ENTRY_SIZE = 2104
CHUNK_HEADER_SIZE = 4656
TRAILER_SIZE = 4659
SPKI_PREFIX_LEN = 22
SEED = bytes(range(64))
LENGTHS = (0, SEGMENT - 1, SEGMENT, SEGMENT + 1, 2 * SEGMENT, 2 * SEGMENT + 1, 4 * SEGMENT + 1)
OPENSSL = os.environ.get("OPENSSL", "openssl")
LABEL = b"actual-trash-v1 "
KEY_PREFIX = b"actual-trash "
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


def pkh(pk):
    return h(KEY_PREFIX + b"hash:public-key" + pk)


def u16(n):
    return n.to_bytes(2, "big")


def u32(n):
    return n.to_bytes(4, "big")


def u64(n):
    return n.to_bytes(8, "big")


def hkdf(secret, info, length):
    prk = digest(bytes(64), secret, "sha512")
    first = digest(prk, info + b"\x01", "sha512")
    if length <= 64:
        return first[:length]
    return first + digest(prk, first + info + b"\x02", "sha512")[:length - 64]


def derive_keypair(seed, name, seed_size, public_size):
    expanded = hkdf(seed, KEY_PREFIX + b"kdf:" + name.lower().encode(), seed_size)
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
    header = b"\x01" + b"".join(u32(n) for n in (memory_kib, iterations, lanes)) + salt
    ikm = ssl(
        "kdf", "-binary", "-keylen", "32", "-kdfopt", "pass:" + password,
        "-kdfopt", "hexsalt:" + salt.hex(), "-kdfopt", f"lanes:{lanes}",
        "-kdfopt", f"iter:{iterations}", "-kdfopt", f"memcost:{memory_kib}", "ARGON2ID",
    )
    derived = hkdf(ikm, KEY_PREFIX + b"kdf:stored-key" + header, 96)
    kcm, kw = derived[:64], derived[64:]
    raw = header + kcm + seal(kw, header + kcm, SEED)
    if len(raw) != 173:
        raise ValueError("unexpected stored key length")
    return b64(raw)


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
        chunk = data[start:start + SEGMENT]
        leaf = h(LABEL + b"hash:detached:leaf" + salt + u64(i) + u64(len(chunk)) + chunk)
        fields[f"leaf_{i}"] = leaf
        leaves.append(leaf)

    def subtree(nodes):
        if len(nodes) == 1:
            return nodes[0], b""
        split = 1 << ((len(nodes) - 1).bit_length() - 1)
        left, a = subtree(nodes[:split])
        right, b = subtree(nodes[split:])
        return h(LABEL + b"hash:detached:node" + salt + left + right), left + right + a + b

    return subtree(leaves) if leaves else (h(LABEL + b"hash:detached:empty" + salt), b"")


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
        m = below(1 + ((1 << 3136) - 1 - x) // MODULUS)
        draws.extend(m.to_bytes(18, "little"))
        encoded += (x + m * MODULUS).to_bytes(392, "little")
    return encoded, bytes(draws)


def decode_ct(encoded):
    if len(encoded) != 1960:
        raise ValueError("unexpected Kemeleon encoding length")
    ct = b""
    for width in WIDTHS:
        x = int.from_bytes(encoded[:392], "little") % MODULUS
        encoded = encoded[392:]
        packed = 0
        for j in range(256):
            x, a = divmod(x, Q)
            packed |= compress(a, width) << (j * width)
        ct += packed.to_bytes(32 * width, "little")
    return ct


def chunk_keys(k, index):
    derived = hkdf(k, LABEL + b"kdf:chunk" + u64(index), 64)
    return derived[:32], derived[32:]


def padding_key(k, index):
    return hkdf(k, LABEL + b"kdf:padding" + u64(index), 32)


def trailer_key(k):
    return hkdf(k, LABEL + b"kdf:trailer", 32)


def ctr(key, data, counter=0):
    if not data:
        return b""
    return ssl("enc", "-aes-256-ctr", "-K", key.hex(),
               "-iv", counter.to_bytes(16, "big").hex(), "-nosalt", data=data)


def stream_vectors():
    k = SEED[:32]
    fields = dict(k=k)
    last_counter = (C_SIZE - 128) // 16
    for i in (0, 1, 2**24 - 1):
        hdr_key, body_key = chunk_keys(k, i)
        fields[f"chunk_{i}_hdr_key"] = hdr_key
        fields[f"chunk_{i}_body_key"] = body_key
        fields[f"chunk_{i}_first"] = ctr(body_key, bytes(33))
        fields[f"chunk_{i}_last"] = ctr(body_key, bytes(128), last_counter)
    for b in (0, 1, 2**25 - 1):
        key = padding_key(k, b)
        fields[f"padding_{b}_key"] = key
        fields[f"padding_{b}_first"] = ctr(key, bytes(33))
        fields[f"padding_{b}_last"] = ctr(key, bytes(128), last_counter)
    fields["trailer_key"] = trailer_key(k)
    return fields


def encrypt(name, body, public, private, slots, pad):
    case = name.encode("ascii")
    pkh_s = pkh(public)
    z = h(b"z" + case)
    rnd = h(b"rnd" + case)[:32]
    cm = hkdf(z, LABEL + b"kdf:commitment" + pkh_s, 64)
    ka = hkdf(z, LABEL + b"kdf:message", 64)
    k, a = ka[:32], ka[32:]
    fields = dict(length=u64(len(body)), sender=SEED, z=z, rnd=rnd, cm=cm, k=k, a=a)

    region = b""
    for i, recipient in enumerate(slots):
        slot = u64(i) + case
        if recipient is None:
            region += shake_256(b"filler" + slot).digest(ENTRY_SIZE)
            continue
        seed, pk, kem = recipient
        m = h(b"m" + slot)[:32]
        ct, ss = encapsulate(kem, m)
        coins = h(b"kemeleon" + slot)[:32]
        ec, draws = encode_ct(ct, coins)
        if decode_ct(ec) != ct:
            raise ValueError("Kemeleon round trip failed")
        rk = hkdf(ss, LABEL + b"kdf:recipient" + cm + pkh(pk), 96)
        rcm, w = rk[:64], rk[64:]
        wrapped = seal(w, cm + rcm, z)
        block = dict(recipient=seed, m=m, ct=ct, ss=ss, coins=coins, draws=draws,
                     rcm=rcm, w=w, wrapped=wrapped)
        fields.update({f"{key}_{i}": value for key, value in block.items()})
        region += ec + rcm + wrapped

    if len(region) != ENTRY_SIZE * len(slots):
        raise ValueError("incorrect recipient region size")

    body_offset = PREFIX + len(region)
    multi = len(body) > C_SIZE
    chunks = (len(body) + C_SIZE - 1) // C_SIZE

    _, body_key_0 = chunk_keys(k, 0)
    ct_0 = ctr(body_key_0, body[:C_SIZE])
    h_0 = h(LABEL + b"hash:chunks:first" + ct_0)
    fields.update(chunk_body_key_0=body_key_0, chunk_offset_0=u64(body_offset), h_0=h_0)

    is_final_0 = 0 if multi else 1
    p_if_final_0 = 0 if multi else pad
    metadata_0 = pkh_s + u16(len(slots)) + u32(len(ct_0)) + bytes([is_final_0]) + u64(p_if_final_0) + h_0
    if len(metadata_0) != 143:
        raise ValueError("incorrect manifest metadata length")
    recipient_digest = h(LABEL + b"hash:recipients" + region)
    d_0 = h(LABEL + b"hash:header" + cm + recipient_digest + metadata_0)
    signature_0 = sign(private, LABEL + b"sig:header", d_0, rnd)
    manifest = seal(a, cm, metadata_0 + signature_0)
    if len(manifest) != PREFIX - 64:
        raise ValueError("incorrect manifest length")
    header = cm + manifest + region

    body_bytes = bytearray(ct_0)
    if multi:
        for i in range(1, chunks):
            expected_offset = body_offset + C_SIZE + (i - 1) * (CHUNK_HEADER_SIZE + C_SIZE)
            if body_offset + len(body_bytes) != expected_offset:
                raise ValueError("incorrect chunk offset")
            hdr_key_i, body_key_i = chunk_keys(k, i)
            ct_i = ctr(body_key_i, body[i * C_SIZE:(i + 1) * C_SIZE])
            is_final_i = 1 if i == chunks - 1 else 0
            p_if_final_i = pad if is_final_i else 0
            chunk_meta_i = u32(len(ct_i)) + bytes([is_final_i]) + u64(p_if_final_i)
            chunk_d_i = h(LABEL + b"hash:chunks:next" + cm + u64(i) + chunk_meta_i + ct_i)
            chunk_rnd_i = h(b"chunk rnd" + u64(i) + case)[:32]
            chunk_sig_i = sign(private, LABEL + b"sig:chunk", chunk_d_i, chunk_rnd_i)
            chunk_hdr_i = seal(hdr_key_i, cm + u64(i), chunk_meta_i + chunk_sig_i)
            if len(chunk_hdr_i) != CHUNK_HEADER_SIZE:
                raise ValueError("incorrect chunk header length")
            fields.update({
                f"chunk_hdr_key_{i}": hdr_key_i,
                f"chunk_body_key_{i}": body_key_i,
                f"chunk_offset_{i}": u64(expected_offset),
                f"chunk_meta_{i}": chunk_meta_i,
                f"chunk_d_{i}": chunk_d_i,
                f"chunk_rnd_{i}": chunk_rnd_i,
                f"chunk_sig_{i}": chunk_sig_i,
                f"chunk_hdr_{i}": chunk_hdr_i,
            })
            body_bytes.extend(chunk_hdr_i)
            body_bytes.extend(ct_i)

    padding = b""
    for b, start in enumerate(range(0, pad, C_SIZE)):
        key = fields[f"padding_key_{b}"] = padding_key(k, b)
        padding += ctr(key, bytes(min(C_SIZE, pad - start)))

    trailer = b""
    total = len(header) + len(body_bytes) + pad + (TRAILER_SIZE if multi else 0)
    if multi:
        tkey = trailer_key(k)
        trailer_d = h(LABEL + b"hash:trailer" + cm + u64(total) + u64(len(body)))
        trailer_rnd = h(b"trailer rnd" + case)[:32]
        trailer_sig = sign(private, LABEL + b"sig:trailer", trailer_d, trailer_rnd)
        trailer = seal(tkey, cm, u64(total) + u64(len(body)) + trailer_sig)
        if len(trailer) != TRAILER_SIZE:
            raise ValueError("incorrect trailer length")
        fields.update(
            trailer_key=tkey,
            trailer_d=trailer_d,
            trailer_rnd=trailer_rnd,
            trailer_sig=trailer_sig,
            trailer=trailer,
        )

    message = header + bytes(body_bytes) + padding + trailer
    expected_body = len(body) + (chunks - 1) * CHUNK_HEADER_SIZE if multi else len(body)
    if len(body_bytes) != expected_body or len(message) != total:
        raise ValueError("incorrect frame size")
    fields.update(
        body_offset=u64(body_offset),
        body_length=u64(len(body_bytes)),
        padding_length=u64(pad),
        total_length=u64(total),
        chunks=u64(chunks),
        metadata_0=metadata_0,
        recipient_digest=recipient_digest,
        d_0=d_0,
        signature_0=signature_0,
        header=header,
        body_sha512=h(body_bytes),
        padding_sha512=h(padding),
        message_sha512=h(message),
    )
    return fields, bytes(body_bytes), message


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
    pkh_s = pkh(public)
    ctx = LABEL + b"sig:detached" + pkh_s
    rnd = bytes(range(32, 64))
    for n in LENGTHS:
        salt = h(b"signature salt" + u64(n))[:32]
        detached = dict(length=u64(n), salt=salt, rnd=rnd)
        root, outboard = file_tree(contents(n), detached)
        message = salt + u64(n) + root
        flat = pkh_s + salt + sign(private, ctx, message, rnd)
        if len(flat) != 4723:
            raise ValueError("unexpected flat signature length")
        detached.update(root=root, flat=flat, indexed=flat + u64(n) + root + outboard)
        if n == 0:
            wrong_flat = pkh_s + salt + sign(private, LABEL + b"sig:header", message, rnd)
        save(f"sign-{n}.txt", detached)

    def recipient(i):
        seed = bytes([i]) * 64
        pk, kem, _ = keypair(seed)
        return seed, pk, kem

    a, b = recipient(1), recipient(2)
    # Keep only the prefix and real entry. The benchmark regenerates the dummy entries.
    discovery = bytearray()
    for i in (0, 511, 1023):
        entries = [None] * 1024
        entries[i] = a
        _, _, frame = encrypt(f"slot-{i}", b"", public, private, entries, 0)
        start = PREFIX + i * ENTRY_SIZE
        discovery.extend(frame[:PREFIX] + frame[start:start + ENTRY_SIZE])
    if output:
        (output / "discovery.bin").write_bytes(discovery)
    elif (Path(__file__).parent / "discovery.bin").read_bytes() != discovery:
        raise SystemExit("discovery.bin differs from the reference")

    reject = dict(flat=wrong_flat)
    # Fixed assignments exercise dummy entries before, between, and after real entries,
    # Padmé padding, multi-segment padding, and single-chunk vs. multi-chunk boundaries.
    for n, entries, pad in [
        (0, [a], 0),
        (0, [a], 214),
        (1, [a], 0),
        (17, [a], 0),
        (C_SIZE - 1, [b, None, a], C_SIZE + 15),
        (C_SIZE, [a], 0),
        (C_SIZE + 1, [a], 0),
        (2 * C_SIZE, [None, a, b, None], 1),
        (2 * C_SIZE + 1, [b, None, None, a], 0),
    ]:
        name = "0-padded" if n == 0 and pad else str(n)
        fields, body_bytes, message = encrypt(name, contents(n), public, private, entries, pad)
        save(f"encrypt-{name}.txt", fields)
        if name == "0":
            # Correct messages, exchanged signature contexts, valid GCM tags.
            wrong_detached = sign(private, ctx, fields["d_0"], fields["rnd"])
            wrong_chunk = sign(private, LABEL + b"sig:chunk", fields["d_0"], fields["rnd"])
            reject["manifest"] = seal(fields["a"], fields["cm"], fields["metadata_0"] + wrong_detached)
            reject["manifest_chunk"] = seal(fields["a"], fields["cm"], fields["metadata_0"] + wrong_chunk)
        if name == str(C_SIZE + 1):
            wrong_hdr = sign(private, LABEL + b"sig:header", fields["chunk_d_1"], fields["chunk_rnd_1"])
            reject["chunk_hdr"] = seal(
                fields["chunk_hdr_key_1"],
                fields["cm"] + u64(1),
                fields["chunk_meta_1"] + wrong_hdr,
            )
            wrong_trl = sign(private, LABEL + b"sig:chunk", fields["trailer_d"], fields["trailer_rnd"])
            reject["trailer"] = seal(
                fields["trailer_key"],
                fields["cm"],
                fields["total_length"] + fields["length"] + wrong_trl,
            )
        if output:
            (output / f"body-{name}.bin").write_bytes(body_bytes)
            (output / f"message-{name}.bin").write_bytes(message)

    save("reject.txt", reject)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write all vectors to a new directory instead of checking")
    args = parser.parse_args()
    if args.output:
        args.output.mkdir()
    generate(args.output)
