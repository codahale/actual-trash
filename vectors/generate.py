"""Reproduce the Actual Trash test vectors using only Python and OpenSSL."""

import argparse
import ctypes as c
import os
import subprocess
from ctypes.util import find_library
from hashlib import sha512, shake_256
from hmac import digest
from pathlib import Path
from tempfile import TemporaryDirectory

SEGMENT = 1 << 20
C_SIZE = 1 << 24
MIN_PADDED_RECIPIENTS = 8
MAX_RECIPIENTS = 1 << 12
MLDSA_PK_SIZE = 2592
MLDSA_SIG_SIZE = 4627
METADATA_SIZE = MLDSA_PK_SIZE + 2 + 64 + MLDSA_PK_SIZE
MANIFEST_SIZE = METADATA_SIZE + MLDSA_SIG_SIZE + 16
PREFIX = 64 + MANIFEST_SIZE
ENTRY_SIZE = 2104
CHUNK_HEADER_SIZE = 5 + MLDSA_SIG_SIZE + 16
TRAILER_SIZE = 8 + 64 + MLDSA_SIG_SIZE + 16
FLAT_SIG_SIZE = 1 + MLDSA_PK_SIZE + 32 + MLDSA_SIG_SIZE
INDEX_HEADER_SIZE = FLAT_SIG_SIZE + 8 + 64

MLDSA_SPKI_PREFIX_LEN = 22
KEM_SPKI_PREFIX_LEN = 22

SENDER_MLDSA_SEED = bytes(range(32))
SENDER_KEM_SEED_0 = bytes(range(64))
SENDER_KEM_SEED_1 = bytes(range(64, 128))

LENGTHS = (0, SEGMENT - 1, SEGMENT, SEGMENT + 1, 2 * SEGMENT, 2 * SEGMENT + 1, 4 * SEGMENT + 1)
OPENSSL = os.environ.get("OPENSSL", "openssl")
LABEL = b"actual-trash-v1 "
KEY_PREFIX = b"actual-trash "
Q = 3329
MODULUS = Q**256
WIDTHS = (11, 11, 11, 11, 5)

assert METADATA_SIZE == 5250
assert MANIFEST_SIZE == 9893
assert PREFIX == 9957
assert CHUNK_HEADER_SIZE == 4648
assert TRAILER_SIZE == 4715
assert FLAT_SIG_SIZE == 7252
assert INDEX_HEADER_SIZE == 7324


def padme(x):
    if x < 8:
        return x
    e = x.bit_length() - 1
    b = e.bit_length()
    q = 1 << (e - b)
    return ((x + q - 1) // q) * q


def ssl(*args, data=b""):
    return subprocess.check_output([OPENSSL, *args], input=data)


def contents(n):
    return (bytes(range(251)) * (n // 251 + 1))[:n]


def h(data):
    return sha512(data).digest()


def pkh_mldsa(vk):
    return h(KEY_PREFIX + b"hash:mldsa-key" + vk)


def pkh_kem(ek):
    return h(KEY_PREFIX + b"hash:kem-key" + ek)


def u8(n):
    return bytes([n])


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


def mldsa_keypair(seed):
    if len(seed) != 32:
        raise ValueError("ML-DSA-87 seed must be 32 bytes")
    private_pem = ssl(
        "genpkey", "-algorithm", "ML-DSA-87", "-pkeyopt", "hexseed:" + seed.hex()
    )
    pub_der = ssl("pkey", "-pubout", "-outform", "DER", data=private_pem)
    if len(pub_der) != MLDSA_SPKI_PREFIX_LEN + MLDSA_PK_SIZE:
        raise ValueError("unexpected ML-DSA-87 SubjectPublicKeyInfo length")
    vk = pub_der[MLDSA_SPKI_PREFIX_LEN:]
    return vk, private_pem


def kem_keypair(seed):
    if len(seed) != 64:
        raise ValueError("ML-KEM-1024 seed must be 64 bytes")
    private_pem = ssl("genpkey", "-algorithm", "ML-KEM-1024", "-pkeyopt", "hexseed:" + seed.hex())
    pub_der = ssl("pkey", "-pubout", "-outform", "DER", data=private_pem)
    if len(pub_der) != KEM_SPKI_PREFIX_LEN + 1568:
        raise ValueError("unexpected ML-KEM SubjectPublicKeyInfo length")
    return pub_der[KEM_SPKI_PREFIX_LEN:], pub_der


def sign(private_pem, ctx, data, rnd):
    with TemporaryDirectory() as tmp:
        key = Path(tmp) / "key"
        key.write_bytes(private_pem)
        message = Path(tmp) / "message"
        message.write_bytes(data)
        sig = ssl(
            "pkeyutl", "-sign", "-rawin", "-in", message, "-inkey", key,
            "-pkeyopt", "hexcontext-string:" + ctx.hex(),
            "-pkeyopt", "hextest-entropy:" + rnd.hex(),
        )
        if len(sig) != MLDSA_SIG_SIZE:
            raise ValueError("unexpected ML-DSA-87 signature length")
        return sig


def encapsulate(kem_der, m):
    with TemporaryDirectory() as tmp:
        key = Path(tmp) / "key"
        key.write_bytes(kem_der)
        secret = Path(tmp) / "secret"
        ct = ssl(
            "pkeyutl", "-encap", "-pubin", "-inkey", key, "-secret", secret,
            "-pkeyopt", "hexikme:" + m.hex(),
        )
        return ct, secret.read_bytes()


# The openssl enc command does not expose GCM. Use the EVP API for this step.
_LIBCRYPTO = None


def _libcrypto():
    global _LIBCRYPTO
    if _LIBCRYPTO is None:
        lib = c.CDLL(os.environ.get("LIBCRYPTO") or find_library("crypto"))
        lib.EVP_aes_256_gcm.restype = lib.EVP_CIPHER_CTX_new.restype = c.c_void_p
        _LIBCRYPTO = lib
    return _LIBCRYPTO


def seal(key, aad, plain):
    lib = _libcrypto()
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


def keys(vk):
    ek_0, _ = kem_keypair(SENDER_KEM_SEED_0)
    ek_1, _ = kem_keypair(SENDER_KEM_SEED_1)
    return dict(
        mldsa_seed=SENDER_MLDSA_SEED,
        vk=vk,
        id=pkh_mldsa(vk),
        kem_seed_0=SENDER_KEM_SEED_0,
        ek_0=ek_0,
        pkh_kem_0=pkh_kem(ek_0),
        kem_seed_1=SENDER_KEM_SEED_1,
        ek_1=ek_1,
        pkh_kem_1=pkh_kem(ek_1),
    )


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


def trailer_key(k):
    return hkdf(k, LABEL + b"kdf:trailer", 32)


def ctr(key, data, counter=0):
    if not data:
        return b""
    return ssl("enc", "-aes-256-ctr", "-K", key.hex(),
               "-iv", counter.to_bytes(16, "big").hex(), "-nosalt", data=data)


def chunk_offset(header, i):
    return header + i * (CHUNK_HEADER_SIZE + C_SIZE)


def stream_vectors():
    k = bytes(range(32))
    fields = dict(k=k)
    last_counter = (C_SIZE - 128) // 16
    for i in (0, 1, 2**24 - 1):
        hdr_key, body_key = chunk_keys(k, i)
        fields[f"chunk_{i}_hdr_key"] = hdr_key
        fields[f"chunk_{i}_body_key"] = body_key
        fields[f"chunk_{i}_first"] = ctr(body_key, bytes(33))
        fields[f"chunk_{i}_last"] = ctr(body_key, bytes(128), last_counter)
    fields["trailer_key"] = trailer_key(k)
    return fields


def encrypt(name, body, vk_s, private_pem, slots):
    s = len(slots)
    if not (MIN_PADDED_RECIPIENTS <= s <= MAX_RECIPIENTS) or s != padme(s):
        raise ValueError(f"invalid padded recipient count {s}")
    case = name.encode("ascii")
    id_s = pkh_mldsa(vk_s)
    z = h(b"z" + case)
    rnd = h(b"rnd" + case)[:32]
    cm = hkdf(z, LABEL + b"kdf:commitment" + id_s, 64)
    ka = hkdf(z, LABEL + b"kdf:message", 64)
    k, a = ka[:32], ka[32:]
    fields = dict(
        length=u64(len(body)),
        sender_mldsa_seed=SENDER_MLDSA_SEED,
        vk_s=vk_s,
        id_s=id_s,
        z=z,
        rnd=rnd,
        cm=cm,
        k=k,
        a=a,
    )

    region = bytearray()
    for i, recipient in enumerate(slots):
        slot = u64(i) + case
        if recipient is None:
            region.extend(shake_256(b"filler" + slot).digest(ENTRY_SIZE))
            continue
        id_r, kem_seed, ek_r, kem_der = recipient
        m = h(b"m" + slot)[:32]
        ct, ss = encapsulate(kem_der, m)
        coins = h(b"kemeleon" + slot)[:32]
        ec, draws = encode_ct(ct, coins)
        if decode_ct(ec) != ct:
            raise ValueError("Kemeleon round trip failed")
        rk = hkdf(ss, LABEL + b"kdf:recipient" + cm + id_r + pkh_kem(ek_r), 96)
        rcm, w = rk[:64], rk[64:]
        wrapped = seal(w, cm + rcm, z)
        block = dict(
            recipient_id=id_r,
            recipient_kem_seed=kem_seed,
            pkh_kem=pkh_kem(ek_r),
            m=m,
            ct=ct,
            ss=ss,
            coins=coins,
            draws=draws,
            rcm=rcm,
            w=w,
            wrapped=wrapped,
        )
        fields.update({f"{key}_{i}": value for key, value in block.items()})
        region.extend(ec + rcm + wrapped)

    region = bytes(region)
    if len(region) != ENTRY_SIZE * len(slots):
        raise ValueError("incorrect recipient region size")

    body_offset = PREFIX + len(region)
    chunks = max(1, (len(body) + C_SIZE - 1) // C_SIZE)

    ephem_seed = h(b"ephem seed" + case)[:32]
    ephem_vk, ephem_pem = mldsa_keypair(ephem_seed)
    fields.update(ephem_seed=ephem_seed, ephem_vk=ephem_vk)

    recipient_digest = h(LABEL + b"hash:recipients" + region)
    manifest_meta = vk_s + u16(len(slots)) + recipient_digest + ephem_vk
    if len(manifest_meta) != METADATA_SIZE:
        raise ValueError("incorrect manifest metadata length")
    header_msg = cm + id_s + u16(len(slots)) + recipient_digest + pkh_mldsa(ephem_vk)
    if len(header_msg) != 258:
        raise ValueError("incorrect header_msg length")
    header_sig = sign(private_pem, LABEL + b"sig:header", header_msg, rnd)
    manifest = seal(a, cm, manifest_meta + header_sig)
    if len(manifest) != MANIFEST_SIZE:
        raise ValueError("incorrect manifest length")
    header = cm + manifest + region

    body_bytes = bytearray()
    for i in range(chunks):
        off = chunk_offset(body_offset, i)
        if body_offset + len(body_bytes) != off:
            raise ValueError("incorrect chunk offset")
        hdr_key_i, body_key_i = chunk_keys(k, i)
        ct_i = ctr(body_key_i, body[i * C_SIZE:(i + 1) * C_SIZE])
        is_final_i = 1 if i == chunks - 1 else 0
        chunk_meta_i = u32(len(ct_i)) + u8(is_final_i)
        chunk_d_i = h(LABEL + b"hash:chunk" + cm + u64(i) + chunk_meta_i + ct_i)
        chunk_rnd_i = h(b"chunk rnd" + u64(i) + case)[:32]
        chunk_sig_i = sign(
            ephem_pem,
            LABEL + b"sig:chunk",
            cm + u64(i) + chunk_meta_i + chunk_d_i,
            chunk_rnd_i,
        )
        chunk_hdr_i = seal(
            hdr_key_i,
            cm + u64(i),
            chunk_meta_i + chunk_sig_i,
        )
        if len(chunk_hdr_i) != CHUNK_HEADER_SIZE:
            raise ValueError("incorrect chunk header length")
        fields.update({
            f"chunk_hdr_key_{i}": hdr_key_i,
            f"chunk_body_key_{i}": body_key_i,
            f"chunk_offset_{i}": u64(off),
            f"chunk_meta_{i}": chunk_meta_i,
            f"chunk_d_{i}": chunk_d_i,
            f"chunk_rnd_{i}": chunk_rnd_i,
            f"chunk_sig_{i}": chunk_sig_i,
            f"chunk_hdr_{i}": chunk_hdr_i,
        })
        body_bytes.extend(chunk_hdr_i)
        body_bytes.extend(ct_i)

    unpadded = len(header) + len(body_bytes) + TRAILER_SIZE
    total = padme(unpadded)
    pad = total - unpadded

    padding = shake_256(b"padding" + case).digest(pad)
    padding_digest = h(LABEL + b"hash:padding" + cm + padding)

    tkey = trailer_key(k)
    trailer_rnd = h(b"trailer rnd" + case)[:32]
    trailer_sig = sign(
        ephem_pem,
        LABEL + b"sig:trailer",
        cm + u64(len(body)) + padding_digest,
        trailer_rnd,
    )
    trailer = seal(tkey, cm, u64(len(body)) + padding_digest + trailer_sig)
    if len(trailer) != TRAILER_SIZE:
        raise ValueError("incorrect trailer length")
    fields.update(
        padding_digest=padding_digest,
        trailer_key=tkey,
        trailer_rnd=trailer_rnd,
        trailer_sig=trailer_sig,
        trailer=trailer,
    )

    message = header + bytes(body_bytes) + padding + trailer
    expected_body = len(body) + chunks * CHUNK_HEADER_SIZE
    if len(body_bytes) != expected_body or len(message) != total:
        raise ValueError("incorrect frame size")
    fields.update(
        body_offset=u64(body_offset),
        body_length=u64(len(body_bytes)),
        padding_length=u64(pad),
        total_length=u64(total),
        chunks=u64(chunks),
        manifest_meta=manifest_meta,
        header_msg=header_msg,
        recipient_digest=recipient_digest,
        header_sig=header_sig,
        header=header,
        body_sha512=h(body_bytes),
        padding_sha512=h(padding),
        message_sha512=h(message),
    )
    return fields, bytes(body_bytes), message, ephem_pem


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

    vk_s, private_s = mldsa_keypair(SENDER_MLDSA_SEED)
    save("keys.txt", keys(vk_s))
    save("dem.txt", stream_vectors())

    ctx_detached = LABEL + b"sig:detached"
    rnd = bytes(range(32, 64))
    reject = {}
    for n in LENGTHS:
        salt = h(b"signature salt" + u64(n))[:32]
        detached = dict(length=u64(n), salt=salt, rnd=rnd)
        root, outboard = file_tree(contents(n), detached)
        message = salt + u64(n) + root
        sig = sign(private_s, ctx_detached, message, rnd)
        flat = u8(0) + vk_s + salt + sig
        indexed = u8(1) + vk_s + salt + sig + u64(n) + root + outboard
        if len(flat) != FLAT_SIG_SIZE:
            raise ValueError("unexpected flat signature length")
        detached.update(root=root, flat=flat, indexed=indexed)
        if n == 0:
            reject["flat_header_ctx"] = (
                u8(0) + vk_s + salt + sign(private_s, LABEL + b"sig:header", message, rnd)
            )
        save(f"sign-{n}.txt", detached)

    def make_recipient(mldsa_byte, kem_byte):
        vk_r, _ = mldsa_keypair(bytes([mldsa_byte]) * 32)
        kem_seed = bytes([kem_byte]) * 64
        ek_r, kem_der = kem_keypair(kem_seed)
        return pkh_mldsa(vk_r), kem_seed, ek_r, kem_der

    a = make_recipient(1, 1)
    a2 = (a[0], bytes([0x11]) * 64, *kem_keypair(bytes([0x11]) * 64))
    b = make_recipient(2, 2)

    # Keep the prefix, real entry, and post-header suffix (body, Padmé padding, and trailer).
    # The benchmark regenerates dummy entries.
    discovery = bytearray()
    for i in (0, 511, 1023):
        entries = [None] * 1024
        entries[i] = a
        fields, _, frame, _ = encrypt(f"slot-{i}", b"", vk_s, private_s, entries)
        header_len = PREFIX + 1024 * ENTRY_SIZE
        start = PREFIX + i * ENTRY_SIZE
        discovery.extend(frame[:PREFIX] + frame[start:start + ENTRY_SIZE] + frame[header_len:])
    if output:
        (output / "discovery.bin").write_bytes(discovery)
    elif (Path(__file__).parent / "discovery.bin").read_bytes() != discovery:
        raise SystemExit("discovery.bin differs from the reference")

    # Fixed assignments exercise dummy entries before, between, and after real entries,
    # mandatory Padmé recipient and message padding (including an exact fixed point with
    # zero padding bytes at L = 712), multiple KEM keys for one identity, and chunk
    # boundaries sharing the same Padmé bucket.
    for n, entries in [
        (0, [a, None, None, None, None, None, None, None]),
        (1, [None, None, None, a, None, None, None, None]),
        (17, [None, None, None, None, None, None, None, a]),
        (712, [a, None, None, None, None, None, None, None]),
        (C_SIZE - 1, [b, None, a, None, None, None, None, None]),
        (C_SIZE, [a, None, None, None, None, None, None, None]),
        (C_SIZE + 1, [a, None, None, None, None, None, None, None]),
        (2 * C_SIZE, [None, a, b, None, None, None, None, None]),
        (2 * C_SIZE + 1, [b, None, a2, a, None, None, None, None]),
    ]:
        name = str(n)
        fields, body_bytes, message, ephem_pem = encrypt(
            name, contents(n), vk_s, private_s, entries
        )
        save(f"encrypt-{name}.txt", fields)
        if name == "0":
            # Exchanged ML-DSA contexts with valid GCM tags.
            wrong_detached = sign(
                private_s, LABEL + b"sig:detached", fields["header_msg"], fields["rnd"]
            )
            reject["manifest_detached_ctx"] = seal(
                fields["a"], fields["cm"], fields["manifest_meta"] + wrong_detached
            )
            # Identity misbinding: valid frame addressed to (id_B, ek_A) must fail for (id_A, dk_A).
            misbound_target = (b[0], a[1], a[2], a[3])
            _, _, misbound_frame, _ = encrypt(
                "misbound", b"", vk_s, private_s, [misbound_target] + [None] * 7
            )
            reject["misbound_frame"] = misbound_frame
        if name == str(C_SIZE + 1):
            cm = fields["cm"]
            # Valid-GCM chunk_hdr_1 whose signature signs chunk index 0 instead of 1.
            bad_idx_sig = sign(
                ephem_pem,
                LABEL + b"sig:chunk",
                cm + u64(0) + fields["chunk_meta_1"] + fields["chunk_d_1"],
                fields["chunk_rnd_1"],
            )
            reject["chunk_hdr_wrong_idx"] = seal(
                fields["chunk_hdr_key_1"],
                cm + u64(1),
                fields["chunk_meta_1"] + bad_idx_sig,
            )
            # Valid-GCM chunk_hdr_1 signed under sig:trailer instead of sig:chunk.
            bad_ctx_sig = sign(
                ephem_pem,
                LABEL + b"sig:trailer",
                cm + u64(1) + fields["chunk_meta_1"] + fields["chunk_d_1"],
                fields["chunk_rnd_1"],
            )
            reject["chunk_hdr_trailer_ctx"] = seal(
                fields["chunk_hdr_key_1"],
                cm + u64(1),
                fields["chunk_meta_1"] + bad_ctx_sig,
            )
            # Valid-GCM trailer signed under sig:chunk instead of sig:trailer.
            bad_trailer_ctx = sign(
                ephem_pem,
                LABEL + b"sig:chunk",
                cm + fields["length"] + fields["padding_digest"],
                fields["trailer_rnd"],
            )
            reject["trailer_chunk_ctx"] = seal(
                fields["trailer_key"],
                cm,
                fields["length"] + fields["padding_digest"] + bad_trailer_ctx,
            )
            # Valid-GCM trailer signed with long-term sender key instead of ephemeral key.
            bad_trailer_key = sign(
                private_s,
                LABEL + b"sig:trailer",
                cm + fields["length"] + fields["padding_digest"],
                fields["trailer_rnd"],
            )
            reject["trailer_sender_key"] = seal(
                fields["trailer_key"],
                cm,
                fields["length"] + fields["padding_digest"] + bad_trailer_key,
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
