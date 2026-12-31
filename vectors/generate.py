"""Reproduce the Actual Trash test vectors using only Python and OpenSSL."""

import argparse
import base64
import ctypes as c
import os
import subprocess
from ctypes.util import find_library
from functools import cache
from hashlib import sha512, shake_256
from hmac import digest
from pathlib import Path
from tempfile import TemporaryDirectory

S = 1 << 20
D = 128
TREE_SEGMENT_NODES = 1 << 13
MIN_PADDED_RECIPIENTS = 8
MAX_RECIPIENTS = 1 << 12
MLDSA_PK_SIZE = 2592
MLDSA_SIG_SIZE = 4627
METADATA_SIZE = MLDSA_PK_SIZE + 2 + 64
MANIFEST_SIZE = METADATA_SIZE + 16
PREFIX = 64 + MANIFEST_SIZE
ENTRY_SIZE = 2104
CHUNK_HEADER_SIZE = 5 + 16
TRAILER_SIZE = 8 + 64 + 64 + MLDSA_SIG_SIZE + 16
MSG_TRANSCRIPT_SIZE = 64 + 64 + 2 + 64 + 8 + 64 + 64
FLAT_SIG_SIZE = 1 + MLDSA_PK_SIZE + 32 + MLDSA_SIG_SIZE
INDEX_HEADER_SIZE = FLAT_SIG_SIZE + 8 + 64

MLDSA_SPKI_PREFIX_LEN = 22
KEM_SPKI_PREFIX_LEN = 22

SENDER_MLDSA_SEED = bytes(range(32))
SENDER_KEM_SEED_0 = bytes(range(64))
SENDER_KEM_SEED_1 = bytes(range(64, 128))

LENGTHS = (0, S - 1, S, S + 1, 2 * S, 2 * S + 1, 4 * S + 1)
OPENSSL = os.environ.get("OPENSSL", "openssl")
LABEL = b"actual-trash-v1 "
KEY_PREFIX = b"actual-trash "
Q = 3329
MODULUS = Q**256
WIDTHS = (11, 11, 11, 11, 5)

assert METADATA_SIZE == 2658
assert MANIFEST_SIZE == 2674
assert PREFIX == 2738
assert CHUNK_HEADER_SIZE == 21
assert TRAILER_SIZE == 4779
assert MSG_TRANSCRIPT_SIZE == 330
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


def key_events(material, private):
    vk, identity = material["vk"], material["id"]
    ek0, ek1 = material["ek_0"], material["ek_1"]
    publish_ctx = LABEL + b"sig:key:publish"
    revoke_ctx = LABEL + b"sig:key:revoke"
    fields = {}

    def signed(name, prefix, message, ctx):
        rnd = h(b"key event " + name.encode("ascii"))[:32]
        event = prefix + sign(private, ctx, message, rnd)
        leaf = h(LABEL + b"hash:tlog:leaf" + event)
        fields[name + "_rnd"] = rnd
        fields[name + "_message"] = message
        fields[name] = event
        fields[name + "_leaf"] = leaf
        return leaf

    def publish(name, seq, previous, ek):
        metadata = u64(seq) + previous + u8(int(ek is not None))
        prefix = u8(1) + vk + metadata + (ek or b"")
        message = identity + metadata + (pkh_kem(ek) if ek is not None else bytes(64))
        assert len(message) == 201
        return signed(name, prefix, message, publish_ctx)

    register = publish("register", 0, bytes(64), None)
    initial = publish("initial", 0, bytes(64), ek0)
    publish("enable", 1, register, ek0)
    publish("retire", 1, initial, None)
    rotate = publish("rotate", 1, initial, ek1)
    publish("retire_after_rotate", 2, rotate, None)
    publish("reuse", 2, rotate, ek0)
    # Standalone-valid, but invalid successors of their named predecessors.
    publish("unchanged_key", 1, initial, ek0)
    publish("unchanged_none", 1, register, None)
    publish("skipped", 2, initial, ek1)
    publish("wrong_previous", 1, bytes(64), ek1)
    signed("revoke", u8(2) + vk, identity, revoke_ctx)
    fields["revoke_text"] = base64.urlsafe_b64encode(fields["revoke"]).rstrip(b"=").decode("ascii")

    # These have correct signatures over intentionally invalid fields.
    publish("nonzero_previous", 0, initial, None)
    bad_ek = Q.to_bytes(2, "little") + ek0[2:]
    publish("invalid_key", 0, bytes(64), bad_ek)
    signed("wrong_context", u8(2) + vk, identity, publish_ctx)
    return fields


def reduction_vectors(material, events):
    # Specify the effective event at each step directly, independently of
    # the implementation's sequence, predecessor and key-change checks.
    identity = material["id"]
    start = h(LABEL + b"hash:audit:start" + identity)
    fields = {"start": start}
    histories = {
        "competing": [
            "rotate", "initial", "unchanged_key", "wrong_previous", "skipped",
            "rotate", "retire", "reuse", "revoke", "revoke", "retire_after_rotate",
        ],
        "signing": ["register", "unchanged_none", "enable", "revoke"],
        "direct": ["revoke", "initial", "revoke"],
    }
    for case, names in histories.items():
        head, position, value = start, 0, u8(0)
        fields[case] = " ".join(names)
        for j, name in enumerate(names):
            leaf = events[name + "_leaf"]
            if name != "revoke" or value[0] != 3:
                head = h(LABEL + b"hash:audit:step" + head + u64(j) + leaf)
                position = j + 1
            if case == "competing" and j in (1, 5, 7):
                seq, key = {1: (0, 0), 5: (1, 1), 7: (2, 0)}[j]
                value = u8(2) + u64(j) + u64(seq) + leaf + pkh_kem(material[f"ek_{key}"])
            elif case == "signing" and j == 0:
                value = u8(1) + u64(j) + u64(0) + leaf
            elif case == "signing" and j == 2:
                value = u8(2) + u64(j) + u64(1) + leaf + pkh_kem(material["ek_0"])
            elif name == "revoke" and value[0] != 3:
                count = {"competing": 4, "signing": 3, "direct": 1}[case]
                value = u8(3) + u64(j) + u64(count) + leaf
            fields[f"{case}_{j}"] = u64(position) + value + head
    return fields


def directory_vectors(material, client, reduction):
    # Rebuild every level bottom-up, using integers as path prefixes.
    # This history stays at depth zero, so only the root is ranked.
    def parent(depth, left, right):
        content = h(LABEL + b"hash:dir:node" + u16(depth) + left + right)
        return max(left[:8], right[:8]) + content

    empty = {512: u64(0) + h(LABEL + b"hash:dir:empty")}
    for d in reversed(range(512)):
        empty[d] = parent(d, empty[d+1], empty[d+1])

    def build(leaves):
        nodes = {}
        for identity, prior in leaves.items():
            key = int.from_bytes(identity, "big")
            digest = h(LABEL + b"hash:dir:leaf" + identity + prior[8:])
            nodes[512, key] = prior[:8] + digest
        keys = [key for depth, key in nodes]
        for d in reversed(range(512)):
            keys = {key >> 1 for key in keys}
            for key in keys:
                left, right = (nodes.get((d+1, key*2+i), empty[d+1]) for i in range(2))
                nodes[d, key] = parent(d, left, right)
        content = nodes[0, 0]
        positions = sorted((p[:8] for p in leaves.values()), reverse=True)
        ranks = b"".join(positions[1:3]).ljust(16, b"\0")
        root = content[:8] + h(LABEL + b"hash:dir:ranked" + content[8:] + ranks)
        return nodes, root, content, ranks

    def path(nodes, identity, start):
        # Left siblings precede the target in ascending depth, right
        # siblings follow it in descending depth.
        key = int.from_bytes(identity, "big")
        left, right = [], []
        for d in range(start+1, 513):
            prefix = key >> (512-d)
            (left if prefix & 1 else right).append(nodes.get((d, prefix ^ 1)))
        order = left + right[::-1]
        bits = "".join("1" if node else "0" for node in order)
        bitmap = int(bits.ljust((len(bits)+7)//8*8, "0") or "0", 2)
        return bitmap.to_bytes((len(bits)+7)//8, "big") + b"".join(filter(None, order))

    fields = {"genesis": empty[0], "empty_leaf": empty[512]}
    owner, peer = material["id"], client["peer_id"]
    leaves = {}
    for j, _ in enumerate(reduction["competing"].split()):
        leaves[owner] = reduction[f"competing_{j}"]
        _, fields[f"root_{j}"], _, _ = build(leaves)
    raw = client["peer_publish"]
    leaf = h(LABEL + b"hash:tlog:leaf" + raw)
    head = h(LABEL + b"hash:audit:start" + peer)
    head = h(LABEL + b"hash:audit:step" + head + u64(j+1) + leaf)
    leaves[peer] = u64(j+2) + u8(2) + u64(j+1) + u64(0) + leaf + pkh_kem(raw[2666:4234]) + head
    nodes, fields["root_peer"], content, ranks = build(leaves)
    fields["group"] = content + ranks
    fields["witness"] = leaves[owner] + path(nodes, owner, 0) + ranks
    fields["first"] = path(nodes, peer, 0)
    divergence = (int.from_bytes(owner, "big") ^ int.from_bytes(peer, "big")).bit_length()
    fields["second"] = path(nodes, owner, 513 - divergence)
    return fields


def tree_leaf(domain, salt, i, chunk):
    return h(LABEL + domain + b":leaf" + salt + u64(i) + u64(len(chunk)) + chunk)


def tree_node(domain, salt, left, right):
    return h(LABEL + domain + b":node" + salt + left + right)


def tree_empty(domain, salt):
    return h(LABEL + domain + b":empty" + salt)


def file_tree(data, fields):
    salt = fields["salt"]
    leaves = []
    for i, start in enumerate(range(0, len(data), S)):
        chunk = data[start:start + S]
        leaf = tree_leaf(b"hash:detached", salt, i, chunk)
        fields[f"leaf_{i}"] = leaf
        leaves.append(leaf)

    def subtree(nodes):
        if len(nodes) == 1:
            return nodes[0], b""
        split = 1 << ((len(nodes) - 1).bit_length() - 1)
        left, a = subtree(nodes[:split])
        right, b = subtree(nodes[split:])
        return tree_node(b"hash:detached", salt, left, right), left + right + a + b

    return subtree(leaves) if leaves else (tree_empty(b"hash:detached", salt), b"")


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


def tree_key(k, seg):
    return hkdf(k, LABEL + b"kdf:tree" + u64(seg), 32)


def trailer_key(k):
    return hkdf(k, LABEL + b"kdf:trailer", 32)


def ctr(key, data, counter=0):
    if not data:
        return b""
    return ssl("enc", "-aes-256-ctr", "-K", key.hex(),
               "-iv", counter.to_bytes(16, "big").hex(), "-nosalt", data=data)


def encrypt_tree_node(k, node_idx, pair):
    seg = node_idx // TREE_SEGMENT_NODES
    block_ctr = (node_idx % TREE_SEGMENT_NODES) * 8
    return ctr(tree_key(k, seg), pair, block_ctr)


def chunk_offset(header, i):
    return header + i * (CHUNK_HEADER_SIZE + S) + (i - i.bit_count()) * D


def stream_vectors():
    k = bytes(range(32))
    fields = dict(k=k)
    last_counter = (S - 128) // 16
    for i in (0, 1, 2**28 - 1):
        hdr_key, body_key = chunk_keys(k, i)
        fields[f"chunk_{i}_hdr_key"] = hdr_key
        fields[f"chunk_{i}_body_key"] = body_key
        fields[f"chunk_{i}_first"] = ctr(body_key, bytes(33))
        fields[f"chunk_{i}_last"] = ctr(body_key, bytes(128), last_counter)
    last_node_ctr = (TREE_SEGMENT_NODES - 1) * 8
    for seg in (0, 1, 2**15 - 1):
        tkey = tree_key(k, seg)
        fields[f"tree_{seg}_key"] = tkey
        fields[f"tree_{seg}_first_node"] = ctr(tkey, bytes(D), 0)
        fields[f"tree_{seg}_last_node"] = ctr(tkey, bytes(D), last_node_ctr)
    fields["trailer_key"] = trailer_key(k)
    return fields


def layout_vectors():
    fields = {}
    for recipients, length in [
        (8, 0), (8, 206), (8, S), (8, S + 1),
        (10, 1 << 30), (10, (1 << 30) + 1),
        (448, S), (448, S + 1), (MAX_RECIPIENTS, 1 << 48),
    ]:
        s = max(MIN_PADDED_RECIPIENTS, padme(recipients))
        chunks = max(1, (length + S - 1) // S)
        body = length + chunks * CHUNK_HEADER_SIZE + (chunks - 1) * D
        size = PREFIX + s * ENTRY_SIZE + body + TRAILER_SIZE
        fields[f"s{s}_l{length}"] = u64(size) + u64(padme(size))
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
    n_leaves = (len(body) + S - 1) // S
    n_chunks = max(1, n_leaves)
    n_nodes = max(n_leaves - 1, 0)

    recipient_digest = h(LABEL + b"hash:recipients" + region)
    manifest_meta = vk_s + u16(len(slots)) + recipient_digest
    if len(manifest_meta) != METADATA_SIZE:
        raise ValueError("incorrect manifest metadata length")
    manifest = seal(a, cm, manifest_meta)
    if len(manifest) != MANIFEST_SIZE:
        raise ValueError("incorrect manifest length")
    header = cm + manifest + region

    body_bytes = bytearray()
    stack = []
    node_idx = 0

    def emit_merge():
        nonlocal node_idx
        right = stack.pop()
        left = stack.pop()
        pair = left + right
        node_off = body_offset + len(body_bytes)
        node_ct = encrypt_tree_node(k, node_idx, pair)
        fields[f"node_offset_{node_idx}"] = u64(node_off)
        fields[f"node_ct_{node_idx}"] = node_ct
        body_bytes.extend(node_ct)
        node_idx += 1
        stack.append(tree_node(b"hash:body", cm, left, right))

    for i in range(n_chunks):
        off = chunk_offset(body_offset, i)
        if body_offset + len(body_bytes) != off:
            raise ValueError("incorrect chunk offset")
        hdr_key_i, body_key_i = chunk_keys(k, i)
        ct_i = ctr(body_key_i, body[i * S:(i + 1) * S])
        is_final_i = 1 if i == n_chunks - 1 else 0
        chunk_meta_i = u32(len(ct_i)) + u8(is_final_i)
        chunk_hdr_i = seal(hdr_key_i, cm + u64(i), chunk_meta_i)
        if len(chunk_hdr_i) != CHUNK_HEADER_SIZE:
            raise ValueError("incorrect chunk header length")
        fields.update({
            f"chunk_hdr_key_{i}": hdr_key_i,
            f"chunk_body_key_{i}": body_key_i,
            f"chunk_offset_{i}": u64(off),
            f"chunk_meta_{i}": chunk_meta_i,
            f"chunk_hdr_{i}": chunk_hdr_i,
        })
        body_bytes.extend(chunk_hdr_i)
        body_bytes.extend(ct_i)
        if len(ct_i) > 0:
            d_i = tree_leaf(b"hash:body", cm, i, ct_i)
            fields[f"chunk_d_{i}"] = d_i
            stack.append(d_i)
            tz = ((i + 1) & -(i + 1)).bit_length() - 1
            for _ in range(tz):
                emit_merge()

    if len(body) == 0:
        body_root = tree_empty(b"hash:body", cm)
    else:
        while len(stack) > 1:
            emit_merge()
        body_root = stack.pop()

    if node_idx != n_nodes:
        raise ValueError("incorrect tree node count")

    unpadded = len(header) + len(body_bytes) + TRAILER_SIZE
    total = padme(unpadded)
    pad = total - unpadded

    padding = shake_256(b"padding" + case).digest(pad)
    padding_digest = h(LABEL + b"hash:padding" + cm + padding)

    msg_transcript = (
        cm + id_s + u16(len(slots)) + recipient_digest + u64(len(body)) + body_root + padding_digest
    )
    if len(msg_transcript) != MSG_TRANSCRIPT_SIZE:
        raise ValueError("incorrect msg_transcript length")

    tkey = trailer_key(k)
    trailer_sig = sign(private_pem, LABEL + b"sig:message", msg_transcript, rnd)
    trailer = seal(tkey, cm, u64(len(body)) + body_root + padding_digest + trailer_sig)
    if len(trailer) != TRAILER_SIZE:
        raise ValueError("incorrect trailer length")
    fields.update(
        body_root=body_root,
        padding_digest=padding_digest,
        msg_transcript=msg_transcript,
        trailer_key=tkey,
        trailer_sig=trailer_sig,
        trailer=trailer,
    )

    message = header + bytes(body_bytes) + padding + trailer
    expected_body = len(body) + n_chunks * CHUNK_HEADER_SIZE + n_nodes * D
    if len(body_bytes) != expected_body or len(message) != total:
        raise ValueError("incorrect frame size")
    fields.update(
        body_offset=u64(body_offset),
        body_length=u64(len(body_bytes)),
        padding_length=u64(pad),
        total_length=u64(total),
        chunks=u64(n_chunks),
        nodes=u64(n_nodes),
        manifest_meta=manifest_meta,
        recipient_digest=recipient_digest,
        header=header,
        body_sha512=h(body_bytes),
        padding_sha512=h(padding),
        message_sha512=h(message),
    )
    return fields, bytes(body_bytes), message


def tlog_vectors():
    # Compute roots directly from leaf ranges, without a frontier or tiles.
    @cache
    def root(start, size):
        if size == 0:
            return h(LABEL + b"hash:tlog:empty")
        if size == 1:
            raw = b"" if start is None else u64(start)
            return h(LABEL + b"hash:tlog:leaf" + raw)
        left = 1 << ((size - 1).bit_length() - 1)
        mid = None if start is None else start + left
        return h(LABEL + b"hash:tlog:node" + root(start, left) + root(mid, size - left))

    def proof(old, new, start=0):
        siblings = []
        include_old = False
        while old != new:
            left = 1 << ((new - 1).bit_length() - 1)
            mid = None if start is None else start + left
            if old <= left:
                siblings.append(root(mid, new - left))
                new = left
            else:
                siblings.append(root(start, left))
                old, new, start = old - left, new - left, mid
                include_old = True
        if include_old:
            siblings.append(root(start, old))
        return b"".join(reversed(siblings))

    sizes = (1, 2, 3, 255, 256, 257, 513, 65535, 65536, 65537, 65538)
    fields = {"root_0": root(0, 0)}
    for n in sizes:
        fields[f"root_{n}"] = root(0, n)
        frontier = []
        start = 0
        while start < n:
            length = 1 << ((n - start).bit_length() - 1)
            frontier.append(root(start, length))
            start += length
        fields[f"frontier_{n}"] = b"".join(frontier)
    for index, width in [(0, 256), (1, 1)]:
        fields[f"events_{index}_{width}"] = b"".join(
            u32(8) + u64(index * 256 + i) for i in range(width)
        )
    for level, index, width in [(0, 0, 256), (0, 1, 1), (1, 0, 2), (2, 0, 1)]:
        length = 256**level
        fields[f"hashes_{level}_{index}_{width}"] = b"".join(
            root((index * 256 + i) * length, length) for i in range(width)
        )
    for old, new in zip(sizes, sizes[1:]):
        fields[f"proof_{old}_{new}"] = proof(old, new)
    # Identical empty leaves allow memoization by size alone.
    maximum = 2**64 - 1
    fields["uniform_root_3"] = root(None, 3)
    fields["uniform_root_max"] = root(None, maximum)
    fields["uniform_proof"] = proof(3, maximum, None)

    # Independently cover an interval by pruning a complete binary tree.
    def cover(lo, hi, start, width):
        if lo <= start and start + width <= hi:
            yield root(None if hi == maximum else start, width)
        elif start < hi and lo < start + width:
            yield from cover(lo, hi, start, width // 2)
            yield from cover(lo, hi, start + width // 2, width // 2)

    for lo, hi in [(0, 13), (13, 24), (255, 257), (256, 512),
                   (10000, 10230), (65535, 65537), (1, maximum)]:
        fields[f"extension_{lo}_{hi}"] = b"".join(cover(lo, hi, 0, 2**64))
    return fields


def checkpoint_vectors(tlog):
    fields = {}

    def key(name):
        seed = h(b"checkpoint key " + name.encode("ascii"))[:32]
        vk, private = mldsa_keypair(seed)
        fields[name + "_seed"] = seed
        fields[name + "_vk"] = vk
        return pkh_mldsa(vk), private

    def signature(name, private, role, body):
        rnd = h(b"checkpoint signature " + name.encode("ascii"))[:32]
        fields[name + "_rnd"] = rnd
        return sign(private, LABEL + b"sig:log:" + role, body, rnd)

    log_id, log = key("log")
    witnesses = [key(f"w{i}") for i in range(3)]

    def cosign(name, i, timestamp, body):
        time = u64(timestamp)
        fields[name] = time + signature(name, witnesses[i][1], b"witness", time + body)

    for name in ("0", "1", "2", "3", "fork"):
        # A second log-signed size-three body for equivocation tests.
        size = 3 if name == "fork" else int(name)
        root = h(b"conflicting root") if name == "fork" else tlog[f"root_{size}"]
        body = log_id + u64(size) + root
        fields[f"body_{name}"] = body
        fields[f"log_{name}"] = signature(f"log_{name}", log, b"checkpoint", body)
        signed = body + fields[f"log_{name}"]
        if name != "fork":
            cosign(f"w0_{name}", 0, 100, body)
        if name == "3":
            for i in (1, 2):
                cosign(f"w{i}_3", i, 100 + i, body)
            cosign("renewal", 0, 160, body)
            fields["checkpoint"] = signed + u16(3) + b"".join(
                witnesses[i][0] + fields[f"w{i}_3"] for i in (2, 0, 1)
            )
            fields["cosign_0_3"] = u64(0) + u8(0) + signed
            proof = tlog["proof_2_3"]
            fields["cosign_2_3"] = u64(2) + u8(len(proof) // 64) + proof + signed
            fields["last_signed"] = signed + fields["w0_3"]
    return fields


def log_root(nodes):
    if not nodes:
        return h(LABEL + b"hash:tlog:empty")
    if len(nodes) == 1:
        return nodes[0]
    mid = 1 << ((len(nodes) - 1).bit_length() - 1)
    return h(LABEL + b"hash:tlog:node" + log_root(nodes[:mid]) + log_root(nodes[mid:]))


def certificate_vectors(events, client, reduction, directory):
    def key(name):
        seed = h(b"checkpoint key " + name.encode("ascii"))[:32]
        vk, private = mldsa_keypair(seed)
        return pkh_mldsa(vk), private, vk

    log_id, log, log_vk = key("log")
    fields = {"log_vk": log_vk}
    witnesses = sorted(key(f"w{i}") for i in range(4))
    for i, (_, _, vk) in enumerate(witnesses):
        fields[f"w{i}_vk"] = vk
    raw = [events[name] for name in reduction["competing"].split()]
    leaves = [h(LABEL + b"hash:tlog:leaf" + ev) for ev in raw + [client["peer_publish"]]]
    roots = [directory["genesis"]] + [directory[f"root_{i}"] for i in range(len(raw))]
    roots.append(directory["root_peer"])
    for n, summary in enumerate(roots):
        count = int(n > 0) + int(n == len(leaves))
        body = log_id + u64(n) + log_root(leaves[:n]) + summary + u64(count)
        fields[f"body_{n}"] = body
        if n not in (0, len(leaves)):
            continue
        rnd = h(b"certificate" + body)
        signed = body + sign(log, LABEL + b"sig:log:checkpoint", body, rnd[:32])
        replies = []
        for (wid, sk, _), time in zip(witnesses, (100, 100, 200, 460)):
            sig = sign(sk, LABEL + b"sig:log:witness", u64(time) + body, h(rnd + wid)[:32])
            replies.append(u64(time) + sig)
        fields[f"quorum_{n}"] = signed + u8(0xe0) + b"".join(replies[:3])
        fields[f"all_{n}"] = signed + u8(0xf0) + b"".join(replies)
    return fields


def client_vectors(events, checkpoints):
    # A second identity with an independent encryption key.
    vk, private = mldsa_keypair(h(b"client peer")[:32])
    identity = pkh_mldsa(vk)
    ek, _ = kem_keypair(h(b"client peer kem"))
    metadata = u64(0) + bytes(64) + u8(1)
    publish = u8(1) + vk + metadata + ek + sign(
        private, LABEL + b"sig:key:publish", identity + metadata + pkh_kem(ek),
        h(b"peer publish")[:32],
    )
    revoke = u8(2) + vk + sign(
        private, LABEL + b"sig:key:revoke", identity, h(b"peer revoke")[:32],
    )
    fields = dict(peer_id=identity, peer_publish=publish, peer_revoke=revoke)
    entries = [
        events["initial"], publish, events["initial"], events["wrong_previous"],
        b"\xff", events["rotate"], events["reuse"], revoke, events["revoke"],
    ]
    leaves = [h(LABEL + b"hash:tlog:leaf" + raw) for raw in entries]

    def key(name):
        vk, private = mldsa_keypair(checkpoints[name + "_seed"])
        return pkh_mldsa(vk), private

    log_id, log = key("log")
    witnesses = [key(f"w{i}") for i in range(3)]

    def checkpoint(name, nodes):
        body = log_id + u64(len(nodes)) + log_root(nodes)
        rnd = h(b"client checkpoint " + name.encode("ascii"))
        signed = body + sign(log, LABEL + b"sig:log:checkpoint", body, rnd[:32])
        fields["checkpoint_" + name] = signed + u16(3) + b"".join(
            wid + u64(1) + sign(sk, LABEL + b"sig:log:witness", u64(1) + body, h(rnd + wid)[:32])
            for wid, sk in witnesses
        )

    for size in range(len(entries) + 1):
        checkpoint(str(size), leaves[:size])
    checkpoint("fork", [leaves[1], leaves[0]] + leaves[2:5])
    # Expected reduction for this history. Only the initial Publish is authorized.
    fields["active_own_leaves"] = leaves[0] + leaves[5] + leaves[6]
    fields["active_peer_leaf"] = leaves[1]
    fields["invalid_indices"] = u64(2) + u64(3) + u64(4)
    fields["unreviewed"] = b"".join(u64(i) + leaves[i] for i in (3, 5, 6))
    return fields


def log_vectors(events, client, checkpoints):
    # Submission order and expected results are documented in README.md.
    # Only accepted events contribute a leaf. Compute each prefix directly.
    raw = [events["initial"], client["peer_publish"], events["rotate"],
           events["revoke"], client["peer_revoke"]]
    leaves = [h(LABEL + b"hash:tlog:leaf" + event) for event in raw]

    fields = dict(
        statuses=b"".join(map(u16, [400, 200, 409, 409, 400, 200, 200, 200, 200, 409])),
        roots=b"".join(log_root(leaves[:n]) for n in range(1, 6)),
        hashes=b"".join(leaves),
    )
    vk, log = mldsa_keypair(checkpoints["log_seed"])
    for n in (2, 5):
        body = pkh_mldsa(vk) + u64(n) + log_root(leaves[:n])
        rnd = h(b"log publication" + u64(n))[:32]
        signed = body + sign(log, LABEL + b"sig:log:checkpoint", body, rnd)
        fields[f"log_{n}_rnd"] = rnd
        replies = []
        for i in (2, 0):
            key, sk = mldsa_keypair(checkpoints[f"w{i}_seed"])
            sig = u64(100) + sign(sk, LABEL + b"sig:log:witness", u64(100) + body, h(rnd + u8(i))[:32])
            replies.append(pkh_mldsa(key) + sig)
        fields[f"checkpoint_{n}"] = signed + u16(2) + b"".join(replies)
        if n == 5:
            fields["stale_2"] = u64(2)
            fields["cosign_2_5"] = u64(2) + u8(2) + log_root(leaves[2:4]) + leaves[4] + signed
    return fields


def audit_vectors(log):
    # The admitted history in log-server.txt. Freeze the second round after
    # one reply, then complete it and check the previously retained prefix.
    leaves = [log["hashes"][i:i+64] for i in range(0, 320, 64)]
    roots = [h(LABEL + b"hash:tlog:empty")]
    roots.extend(log["roots"][i:i+64] for i in range(0, 320, 64))
    counts = [(0, 0), (1, 0), (2, 0), (2, 0), (1, 1), (0, 2)]
    fields = {}

    def report(n, published="none", pending="none", retained="none"):
        active, revoked = counts[n]
        return (f"size={n} root={roots[n].hex()} active={active} revoked={revoked} "
                f"published={published} pending={pending} retained={retained}\n").encode()

    for n in range(6):
        # Each set bit selects one perfect subtree in the compact frontier.
        offset, frontier = 0, b""
        for width in (4, 2, 1):
            if n & width:
                nodes = leaves[offset:offset + width]
                while len(nodes) > 1:
                    nodes = [h(LABEL + b"hash:tlog:node" + a + b)
                             for a, b in zip(nodes[::2], nodes[1::2])]
                frontier += nodes[0]
                offset += width
        if n:
            fields[f"frontier_{n}"] = frontier
        fields[f"report_{n}"] = report(n, 2 if n >= 2 else "none", 5 if n == 5 else "none")
    fields["complete"] = report(5, published=5, retained=2)
    return fields


def admission_vectors():
    # Test identities A and B. These predecessor sets describe the signed
    # fixture events independently of the Rust transition implementation.
    events = {
        0: ("A", [None], "initial"), 1: ("B", [None], "peer"),
        5: ("A", ["initial"], "rotate"), 6: ("A", ["rotate"], "reuse"),
        7: ("B", [None, "peer"], "revoked"),
        8: ("A", [None, "initial", "rotate", "reuse", "signing"], "revoked"),
        9: ("A", [None], "signing"),
    }

    def history(cap, per_id, steps):
        output = u8(cap) + u8(per_id)
        identities = {}
        admitted = []
        epoch = size = 0
        for op, now in steps:
            who, allowed, new = events[op & 15]
            current = identities.get(who)
            priority = new == "revoked" and current is not None
            delay = 0
            if current not in allowed:
                status = 409
            elif op & 16:
                status = 400
            else:
                window = max(now // 10, epoch)
                used = admitted if window == epoch else []
                if not priority and (len(used) >= cap or used.count(who) >= per_id):
                    status = 429
                    delay = (window + 1) * 10 - now
                else:
                    status = 200
                    size += 1
                    identities[who] = new
                    if not priority:
                        epoch = window
                        admitted = used + [who]
            output += u8(op) + u8(now) + u16(status) + u8(delay) + u8(size)
        return output

    return dict(
        global_cap=history(1, 2, [(16, 1), (0, 1), (129, 2), (7, 3), (0, 4),
                                  (8, 5), (8, 5), (129, 10), (7, 11)]),
        signing_only=history(1, 1, [(9, 2), (24, 2), (136, 2), (7, 4), (7, 10)]),
        rotation=history(2, 1, [(0, 9), (5, 9), (1, 9), (5, 10), (134, 1),
                                (6, 19), (6, 20), (8, 20)]),
    )


def recovery_vectors(log):
    # Use the authenticated bytes directly. A crash after the body commit
    # retains the previous signing record until the signer succeeds.
    fields = {}
    for n in (2, 5):
        checkpoint = log[f"checkpoint_{n}"]
        signed = checkpoint[:4763]
        first = checkpoint[4765:4765 + 4699]
        fields[f"pending_{n}"] = h(signed + u16(0))
        fields[f"partial_{n}"] = h(signed + u16(1) + first)
        fields[f"body_{n}"] = signed[:136]
        fields[f"retry_{n}"] = h(u64(n) + u8(0) + signed)
        fields[f"signed_w2_{n}"] = h(signed + first[64:])
        fields[f"signed_w0_{n}"] = h(signed + checkpoint[-4635:])
    return fields


def https_vectors(log, checkpoints):
    # Public, deterministic Ed25519 test credentials for loopback HTTPS.
    def key(label):
        der = bytes.fromhex("302e020100300506032b657004220420") + h(label)[:32]
        return ssl("pkey", "-inform", "DER", data=der)

    def cert(serial, *args, data=b""):
        return ssl("req", "-x509", "-config", os.devnull, "-set_serial", serial,
                   "-not_before", "20200101000000Z", "-not_after", "20490101000000Z",
                   *args, data=data)

    with TemporaryDirectory() as tmp:
        signer = Path(tmp) / "ca.key"
        signer.write_bytes(key(b"test CA"))
        ca = cert("1", "-new", "-key", str(signer), "-subj", "/CN=Actual Trash test CA",
                  "-addext", "basicConstraints=critical,CA:TRUE",
                  "-addext", "keyUsage=critical,keyCertSign")
        root = Path(tmp) / "ca.pem"
        root.write_bytes(ca)
        secret = Path(tmp) / "tls.key"
        secret.write_bytes(key(b"test TLS"))
        csr = ssl("req", "-new", "-config", os.devnull, "-key", str(secret),
                  "-subj", "/CN=localhost")
        chain = cert("2", "-in", "-", "-copy_extensions", "none",
                     "-CA", str(root), "-CAkey", str(signer),
                     "-addext", "basicConstraints=critical,CA:FALSE",
                     "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                     "-addext", "extendedKeyUsage=serverAuth", data=csr)
        pem = secret.read_bytes()
    log_id = pkh_mldsa(checkpoints["log_vk"]).hex()
    return dict(ca=ca, chain=chain, key=pem,
                witness_path=("/checkpoint/" + log_id).encode(),
                cosign_request=u64(0) + u8(0) + log["checkpoint_2"][:4763],
                stale_reply=log["stale_2"],
                retry_request=log["cosign_2_5"],
                cosign_reply=log["checkpoint_5"][-4635:])


def sync_vectors(events, client, checkpoints):
    # Log checkpoint at size 6. See client.txt.
    entries = [events["initial"], client["peer_publish"], events["initial"],
               events["wrong_previous"], b"\xff", events["rotate"]]
    frames = b"".join(u32(len(ev)) + ev for ev in entries)
    publish_leaf = h(LABEL + b"hash:tlog:leaf" + entries[0])
    log_id = pkh_mldsa(checkpoints["log_vk"])
    get = b"GET /checkpoint"
    requests = [get, b"GET /tile/entries/0.p/6"]
    offset = sum(4 + len(ev) for ev in entries[:2])
    fields = dict(requests=b"\n".join(requests),
                  event_bytes=u64(len(frames)), event_digest=h(frames),
                  range_2_6=f"bytes={offset}-".encode(),
                  content_range_2_6=f"bytes {offset}-{len(frames)-1}/{len(frames)}".encode(),
                  suffix_digest=h(frames[offset:]),
                  publish_leaf=publish_leaf, revoke_leaf=h(LABEL + b"hash:tlog:leaf" + events["revoke"]))

    # A complete tile of unknown tags, followed by a valid registration.
    leaves = [h(LABEL + b"hash:tlog:leaf\xff")] * 256 + [publish_leaf]
    _, log = mldsa_keypair(checkpoints["log_seed"])
    for size in (255, 256, 257):
        nodes = leaves[:size]
        while len(nodes) > 1:
            nodes = [h(LABEL + b"hash:tlog:node" + a + b)
                     for a, b in zip(nodes[::2], nodes[1::2])] + (nodes[-1:] if len(nodes) % 2 else [])
        body = log_id + u64(size) + nodes[0]
        signed = body + sign(log, LABEL + b"sig:log:checkpoint", body, h(f"sync {size}".encode())[:32])
        fields[f"checkpoint_{size}"] = signed + u16(0)
    fields["full_then_partial"] = b"\n".join([get, b"GET /tile/entries/0",
                                            b"GET /tile/entries/1.p/1"])
    return fields


def authorization_vectors(material, events, checkpoints):
    # Trusted local files, independent of the witness policy. Even malformed
    # ordering and duplicate cases have correct checksums.
    prefix = b"ATKA\x01" + pkh_mldsa(checkpoints["log_vk"]) + material["id"]
    hashes = [h(LABEL + b"hash:tlog:leaf" + events[name]) for name in ("initial", "rotate")]

    def encode(entries):
        data = prefix + b"".join(entries)
        return data + h(data)

    return dict(empty=encode([]), initial=encode(hashes[:1]), both=encode(sorted(hashes)),
                duplicate=encode(hashes[:1] * 2), unordered=encode(sorted(hashes, reverse=True)))


def client_recovery_vectors(events, client):
    # Restart with an authorized initial key at 2, authorize the rotation,
    # then import the peer revocation before the log reports it at 8.
    entries = [events["initial"], client["peer_publish"], events["initial"],
               events["wrong_previous"], b"\xff", events["rotate"],
               events["reuse"], client["peer_revoke"], events["revoke"]]
    leaves = [h(LABEL + b"hash:tlog:leaf" + raw) for raw in entries]
    fields = dict(authorized=leaves[0] + leaves[5], pending=h(entries[5]),
                  imported=client["peer_id"])
    for n in (2, 5, 6, 7, 9):
        # Partition the prefix into perfect subtrees, largest first.
        remaining = leaves[:n]
        roots = []
        while remaining:
            width = 1 << (len(remaining).bit_length() - 1)
            level, remaining = remaining[:width], remaining[width:]
            while len(level) > 1:
                level = [h(LABEL + b"hash:tlog:node" + left + right)
                         for left, right in zip(level[::2], level[1::2])]
            roots.append(level[0])
        fields[f"frontier_{n}"] = b"".join(roots)
        fields[f"checkpoint_{n}"] = h(client[f"checkpoint_{n}"])
        fields[f"alerts_{n}"] = b"".join(u64(i) + leaves[i] for i in (3, 6) if i < n)
        fields[f"active_{n}"] = h(entries[0 if n < 6 else 5][-4627-1568:-4627])
    return fields


def local_vectors(material, events, client, checkpoints):
    # Independent log with witnessing disabled. Both keys are retained
    # until the caller explicitly reduces the limit after retirement.
    entries = [events[name] for name in ("initial", "rotate", "retire_after_rotate")]
    leaves = [h(LABEL + b"hash:tlog:leaf" + ev) for ev in entries]
    fields = dict(owner=material["id"], nickname="Joël".encode(), contact=client["peer_id"],
                  authorized=b"".join(leaves), pruned=bytes([0, 3]))
    log_vk, log = mldsa_keypair(checkpoints["log_seed"])
    root = leaves[0]
    for n, (before, after) in enumerate([((1, 0), (2, 0)), ((2, 1), (3, 2)),
                                        ((3, 2), (3, 3))], 1):
        if n > 1:
            root = h(LABEL + b"hash:tlog:node" + root + leaves[n - 1])
        body = pkh_mldsa(log_vk) + u64(n) + root
        signature = sign(log, LABEL + b"sig:log:checkpoint", body, h(b"local" + u64(n))[:32])
        fields[f"checkpoint_{n}"] = body + signature + u16(0)
        fields[f"before_{n}"] = bytes(before)
        fields[f"after_{n}"] = bytes(after)
    return fields


def provisioning_vectors():
    seed = h(b"operator provisioning test")[:32]
    vk, _ = mldsa_keypair(seed)
    changed = vk[:-1] + bytes([vk[-1] ^ 1])
    return dict(seed=seed, vk=vk, fingerprint=pkh_mldsa(vk),
                changed_fingerprint=pkh_mldsa(changed))


def cli_vectors(material, client):
    # Independent process transcript. All invocations share one cold profile.
    owner = material["id"].hex()
    peer = client["peer_id"].hex()
    fields = {}

    def step(name, args, out="", err="", code=0):
        fields[name] = "\0".join((args, str(code), out, err)).encode()

    step("init", "init", err="warning: store and backups can contain plaintext private keys\n")
    step("exists", "init", err="actual-trash: client store already exists\n", code=1)
    step("import", "identity import seed", owner + "\n")
    step("status", "status", "size=0 freshness=unsynced last-verified=never stale=false\n"
         f"{owner} state=unregistered pending=false retention=2 alerts=0\n")
    for label, command in (("enclave", "generate secure-enclave"),
                           ("yubikey", "generate yubikey --serial 1234"),
                           ("attach", "attach yubikey --serial 1234")):
        step(label, f"--automated identity {command}",
             err="actual-trash: operation rejected\n", code=3)
    step("identities", "identity list",
         f"{owner} state=unregistered pending=false retention=2 alerts=0 signer=software\n")
    step("pin", f"contact add bob {peer}")
    step("list", "contact list", f"bob\t{peer}\tunchecked\n")
    step("conflict", f"contact add bob {owner}",
         err="actual-trash: contact binding differs from the requested identity\n", code=3)
    step("retention", f"retention {owner} 1", "retention=1 pruned=0\n")
    step("signature", "verify --signature flat empty", "0\n", f"signer={owner} status=Unchecked\n"
         "warning: unchecked sender status, no verified log sync\nwarning: freshness=unsynced\n")
    step("automated", "--automated verify --signature flat empty",
         err="actual-trash: operation rejected\n", code=3)
    step("import_revoke", "revoke import cert", f"revoked locally {owner}\n")
    step("revoked", "verify --signature flat empty",
         err=f"actual-trash: authenticated signer {owner} is revoked\n", code=3)
    step("alerts", "alerts", f"alert: {owner} revoked\n")
    return fields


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
    material = keys(vk_s)
    save("keys.txt", material)
    save("layout.txt", layout_vectors())
    events = key_events(material, private_s)
    save("key-events.txt", events)
    reduction = reduction_vectors(material, events)
    save("reduction.txt", reduction)
    tlog = tlog_vectors()
    save("tlog.txt", tlog)
    checkpoints = checkpoint_vectors(tlog)
    save("checkpoints.txt", checkpoints)
    save("provisioning.txt", provisioning_vectors())
    client = client_vectors(events, checkpoints)
    save("client.txt", client)
    directory = directory_vectors(material, client, reduction)
    save("directory.txt", directory)
    save("certificates.txt", certificate_vectors(events, client, reduction, directory))
    log = log_vectors(events, client, checkpoints)
    save("log-server.txt", log)
    save("audit.txt", audit_vectors(log))
    save("admission.txt", admission_vectors())
    save("storage-recovery.txt", recovery_vectors(log))
    save("https.txt", https_vectors(log, checkpoints))
    save("client-sync.txt", sync_vectors(events, client, checkpoints))
    save("client-recovery.txt", client_recovery_vectors(events, client))
    save("authorizations.txt", authorization_vectors(material, events, checkpoints))
    save("client-local.txt", local_vectors(material, events, client, checkpoints))
    save("cli.txt", cli_vectors(material, client))
    seed = h(b"client peer kem")
    peer = (client["peer_id"], seed, *kem_keypair(seed))
    _, _, frame = encrypt("offline", contents(17), vk_s, private_s, [None, peer] + [None] * 6)
    # Cold start, then each witnessed prefix 0..9. The owner authorizes only
    # the initial Publish. Entry 3 needs review even though it conflicts.
    save("client-messages.txt", dict(
        peer_kem_seed=seed, sender=material["id"], receiver=client["peer_id"],
        plaintext=contents(17), message=frame,
        sender_status=bytes([0] + [1] * 9 + [2]),
        can_sign=bytes([1] * 5 + [0] * 6),
        can_encrypt_peer=bytes([0] * 3 + [1] * 2 + [0] * 6),
    ))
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
            reject["flat_message_ctx"] = (
                u8(0) + vk_s + salt + sign(private_s, LABEL + b"sig:message", message, rnd)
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
        fields, _, frame = encrypt(f"slot-{i}", b"", vk_s, private_s, entries)
        header_len = PREFIX + 1024 * ENTRY_SIZE
        start = PREFIX + i * ENTRY_SIZE
        discovery.extend(frame[:PREFIX] + frame[start:start + ENTRY_SIZE] + frame[header_len:])
    if output:
        (output / "discovery.bin").write_bytes(discovery)
    elif (Path(__file__).parent / "discovery.bin").read_bytes() != discovery:
        raise SystemExit("discovery.bin differs from the reference")

    # Fixed assignments exercise dummy entries before, between, and after real entries,
    # mandatory Padmé recipient and message padding (including an exact fixed point with
    # zero padding bytes at L = 206), multiple KEM keys for one identity, chunk boundaries
    # sharing the same Padmé bucket, and both power-of-two and right-spine inline tree merges.
    for n, entries in [
        (0, [a, None, None, None, None, None, None, None]),
        (1, [None, None, None, a, None, None, None, None]),
        (17, [None, None, None, None, None, None, None, a]),
        (206, [a, None, None, None, None, None, None, None]),
        (S - 1, [b, None, a, None, None, None, None, None]),
        (S, [a, None, None, None, None, None, None, None]),
        (S + 1, [a, None, None, None, None, None, None, None]),
        (2 * S, [None, a, b, None, None, None, None, None]),
        (2 * S + 1, [b, None, a2, a, None, None, None, None]),
        (4 * S + 1, [a, None, None, None, None, None, None, None]),
    ]:
        name = str(n)
        fields, body_bytes, message = encrypt(name, contents(n), vk_s, private_s, entries)
        save(f"encrypt-{name}.txt", fields)
        if name == "0":
            # Valid-GCM trailer signed under sig:detached instead of sig:message.
            wrong_ctx_sig = sign(
                private_s, LABEL + b"sig:detached", fields["msg_transcript"], fields["rnd"]
            )
            reject["trailer_detached_ctx"] = seal(
                fields["trailer_key"],
                fields["cm"],
                fields["length"] + fields["body_root"] + fields["padding_digest"] + wrong_ctx_sig,
            )
            # Valid sig:message for L = 0 with a non-BodyEmpty root.
            bad_root = bytes([fields["body_root"][0] ^ 1]) + fields["body_root"][1:]
            bad_root_transcript = (
                fields["cm"] + fields["id_s"] + u16(8) + fields["recipient_digest"]
                + fields["length"] + bad_root + fields["padding_digest"]
            )
            bad_root_sig = sign(
                private_s, LABEL + b"sig:message", bad_root_transcript, fields["rnd"]
            )
            reject["trailer_wrong_empty_root"] = seal(
                fields["trailer_key"],
                fields["cm"],
                fields["length"] + bad_root + fields["padding_digest"] + bad_root_sig,
            )
            # Identity misbinding: valid frame addressed to (id_B, ek_A) must fail for (id_A, dk_A).
            misbound_target = (b[0], a[1], a[2], a[3])
            _, _, misbound_frame = encrypt(
                "misbound", b"", vk_s, private_s, [misbound_target] + [None] * 7
            )
            reject["misbound_frame"] = misbound_frame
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
