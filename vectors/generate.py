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
    # These standalone-valid publications leave the preceding value unchanged.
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


def directory_parent(depth, left, right):
    content = h(LABEL + b"hash:dir:node" + u16(depth) + left + right)
    return max(left[:8], right[:8]) + content


DIRECTORY_EMPTY = {512: u64(0) + h(LABEL + b"hash:dir:empty")}
for d in reversed(range(512)):
    DIRECTORY_EMPTY[d] = directory_parent(d, DIRECTORY_EMPTY[d + 1], DIRECTORY_EMPTY[d + 1])


def children(ids, depth):
    left, right = [], []
    for key in ids:
        (right if key[depth // 8] & (128 >> (depth % 8)) else left).append(key)
    return left, right


class Directory:
    # Repartition the complete set of histories for every snapshot. Determine
    # ranks by sorting actual positions, independently of incremental replay.
    def __init__(self, leaves, splits=()):
        self.leaves = leaves.copy()
        self.depth = len(splits)
        self.nodes = {}
        self.singletons = {}
        self.ranks = {}

        def build(d, prefix, ids):
            if not ids:
                return DIRECTORY_EMPTY[d]
            path = d, prefix
            positions = sorted((leaves[key][:8] for key in ids), reverse=True)
            rank_depth = sum(u64(s) < positions[0] for s in splits)
            if len(ids) == 1 and d > rank_depth:
                key = self.singletons[path] = ids[0]
                node = positions[0] + h(LABEL + b"hash:dir:singleton" + key + self.raw(key)[8:])
            else:
                left, right = children(ids, d)
                node = directory_parent(d, build(d + 1, 2 * prefix, left),
                                        build(d + 1, 2 * prefix + 1, right))
                if d == rank_depth:
                    lower = u64(splits[d - 1] if d else 0)
                    pair = b"".join(p for p in positions[1:3] if p > lower).ljust(16, b"\0")
                    self.ranks[path] = node, pair
                    node = node[:8] + h(LABEL + b"hash:dir:ranked" + node[8:] + pair)
            self.nodes[path] = node
            return node

        self.root = build(0, 0, list(leaves))

    def raw(self, key):
        prior = self.leaves[key]
        return prior[:8] + h(LABEL + b"hash:dir:leaf" + key + prior[8:])

    def proof(self, targets, depth):
        def visit(d, prefix, ids):
            path = d, prefix
            node = self.nodes.get(path)
            if not ids:
                if not node:
                    return u8(0)
                return u8(1) + (self.raw(self.singletons[path]) if d == 512 else node)
            content, pair = self.ranks.get(path, (node, b""))
            if d == depth and depth != 512:
                return (content or DIRECTORY_EMPTY[d]) + pair
            if not node:
                return u8(0)
            if path in self.singletons:
                key = self.singletons[path]
                if depth == 512 and key in ids:
                    return u8(3)
                return u8(4) + key + self.raw(key)
            left, right = children(ids, d)
            return (u8(2) + visit(d + 1, 2 * prefix, left)
                    + visit(d + 1, 2 * prefix + 1, right) + pair)

        return visit(0, 0, targets)

    def witness(self, *targets):
        ids = sorted(targets)
        priors = b"".join(self.leaves.get(key, u64(0)) for key in ids)
        return priors + self.proof(ids, 512)

    def group(self, prefix=0):
        width = 1 << min(self.depth, 5)
        targets = [(i << (512 - self.depth)).to_bytes(64, "big")
                   for i in range(prefix * width, (prefix + 1) * width)]
        return self.proof(targets, self.depth)

    def opening(self, identity, start):
        # A group cut can place the authenticated start below the singleton.
        end = max(start, next(d for (d, _), key in self.singletons.items() if key == identity))
        key = int.from_bytes(identity, "big")
        left, right = [], []
        for d in range(start + 1, end + 1):
            prefix = key >> (512 - d)
            (left if prefix & 1 else right).append(self.nodes.get((d, prefix ^ 1)))
        order = left + right[::-1]
        bits = "".join("1" if node else "0" for node in order)
        size = (len(bits) + 7) // 8
        bitmap = int(bits.ljust(size * 8, "0") or "0", 2)
        return u16(end) + bitmap.to_bytes(size, "big") + b"".join(filter(None, order))


def directory_vectors(material, client, reduction):
    fields = {"genesis": DIRECTORY_EMPTY[0], "empty_leaf": DIRECTORY_EMPTY[512]}
    owner, peer = material["id"], client["peer_id"]
    leaves = {}
    for j, _ in enumerate(reduction["competing"].split()):
        leaves[owner] = reduction[f"competing_{j}"]
        fields[f"root_{j}"] = Directory(leaves).root

    def peer_prior(index):
        raw = client["peer_publish"]
        leaf = h(LABEL + b"hash:tlog:leaf" + raw)
        start = h(LABEL + b"hash:audit:start" + peer)
        head = h(LABEL + b"hash:audit:step" + start + u64(index) + leaf)
        return u64(index + 1) + u8(2) + u64(index) + u64(0) + leaf + pkh_kem(raw[2666:4234]) + head

    leaves[peer] = peer_prior(j + 1)
    tree = Directory(leaves)
    fields["root_peer"] = tree.root
    fields["group"] = tree.group()
    fields["witness"] = tree.witness(owner)
    missing = owner[:-1] + u8(owner[-1] ^ 1)
    fields["displaced"] = tree.witness(missing)
    fields["multi"] = tree.witness(owner, peer, missing)
    fields["first"] = tree.opening(peer, 0)
    divergence = (int.from_bytes(owner, "big") ^ int.from_bytes(peer, "big")).bit_length()
    fields["second"] = tree.opening(owner, 513 - divergence)

    # The newest ID has left siblings at depths 1 and 3, and right
    # siblings at 512 and 2. Only the witness sends the last-bit leaf raw.
    target = u8(0xa0) + bytes(63)
    ids = [u8(x) + bytes(63) for x in (0x20, 0xe0, 0x80)]
    ids.extend((target[:-1] + u8(1), target))
    tree = Directory({key: u64(i) + u8(0) + h(u64(i)) for i, key in enumerate(ids, 1)})
    fields["deep_root"] = tree.root
    fields["deep_witness"] = tree.witness(target)
    fields["deep_opening"] = tree.opening(target, 0)

    # Two splits leave a lone old history in the left half. The right half
    # retains its depth-one rank until the next update on that side.
    leaves = {bytes(64): u64(1) + u8(0) + h(u64(1))}
    for i in range(2, 1601):
        head = h(u64(i))
        key = u8(head[0] | 128) + head[1:]
        leaves[key] = u64(i) + u8(0) + head
    tree = Directory(leaves, (800, 1600))
    fields["split_root"] = tree.root
    fields["split_group"] = tree.group()
    fields["split_witness"] = tree.witness(peer, key)
    fields["split_first"] = tree.opening(bytes(64), 2)
    leaves[peer] = peer_prior(1600)
    fields["split_after_peer"] = Directory(leaves, (800, 1600)).root

    # At depth seven, group 01 discloses a lone history in 00, while
    # group 10 contains two displaced owners. All other histories are in 11.
    owners = [bytes(64), bytes([0x80]) * 64, bytes([0xa0]) * 64]
    leaves = {}
    for i in range(1, 51201):
        head = h(u64(i))
        key = owners[i - 1] if i <= 3 else u8(head[0] | 192) + head[1:]
        leaves[key] = u64(i) + u8(0) + head
    tree = Directory(leaves, [800 << d for d in range(7)])
    fields["owners_root"] = tree.root
    fields["owners_outside"] = tree.group(1)
    fields["owners_group"] = tree.group(2)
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


def cover(lo, hi, start=0, width=2**64):
    # Independently cover an interval by pruning a complete binary tree.
    if lo <= start and start + width <= hi:
        yield start, width
    elif start < hi and lo < start + width:
        yield from cover(lo, hi, start, width // 2)
        yield from cover(lo, hi, start + width // 2, width // 2)


def tlog_vectors():
    # Compute roots directly from leaf ranges, without a frontier.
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
    # Identical empty leaves allow memoization by size alone.
    maximum = 2**64 - 1
    fields["uniform_root_3"] = root(None, 3)
    fields["uniform_root_max"] = root(None, maximum)

    for lo, hi in [(0, 13), (13, 24), (255, 257), (256, 512),
                   (10000, 10230), (65535, 65537), (1, maximum)]:
        fields[f"extension_{lo}_{hi}"] = b"".join(
            root(None if hi == maximum else start, width) for start, width in cover(lo, hi)
        )
    return fields


def log_root(nodes):
    if not nodes:
        return h(LABEL + b"hash:tlog:empty")
    if len(nodes) == 1:
        return nodes[0]
    mid = 1 << ((len(nodes) - 1).bit_length() - 1)
    return h(LABEL + b"hash:tlog:node" + log_root(nodes[:mid]) + log_root(nodes[mid:]))


def operator_keys():
    def key(name):
        seed = h(b"checkpoint key " + name.encode("ascii"))[:32]
        vk, private = mldsa_keypair(seed)
        return pkh_mldsa(vk), private, vk, seed

    return key("log"), sorted(key(f"w{i}") for i in range(4))


def certify(operators, body, times):
    log, witnesses = operators
    rnd = h(b"certificate" + body)
    signed = body + sign(log[1], LABEL + b"sig:log:checkpoint", body, rnd[:32])
    replies = []
    for (wid, sk, _, _), time in zip(witnesses, times):
        sig = sign(sk, LABEL + b"sig:log:witness", u64(time) + body, h(rnd + wid)[:32])
        replies.append(u64(time) + sig)
    return signed, replies


def certificate_vectors(events, client, reduction, directory, operators):
    (log_id, _, log_vk, log_seed), witnesses = operators
    fields = {"log_vk": log_vk, "log_seed": log_seed}
    for i, (_, _, vk, seed) in enumerate(witnesses):
        fields[f"w{i}_vk"] = vk
        fields[f"w{i}_seed"] = seed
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
        signed, replies = certify(operators, body, (100, 100, 200, 460))
        fields[f"quorum_{n}"] = signed + u8(0xe0) + b"".join(replies[:3])
        fields[f"all_{n}"] = signed + u8(0xf0) + b"".join(replies)

    # Synthetic histories all occupy bucket 000000. The left group has
    # one ranked bucket, while the right group can terminate at EMPTY.
    positions = [*range(1, 25598), 29000, 30000, 32768]
    histories = {}
    for i in positions:
        head = h(u64(i))
        key = u8(head[0] & 3) + head[1:]
        histories[key] = u64(i) + u8(0) + head
    splits = [800 << i for i in range(6)]
    tree = Directory(histories, splits)
    fields["group_bucket"] = tree.nodes[6, 0][8:]
    fields["group_left"] = tree.group(0)
    fields["group_right"] = tree.group(1)
    body = log_id + u64(32768) + h(b"opaque log subtree") + tree.root + u64(len(histories))
    body += b"".join(u64(s) for s in splits)
    signed, replies = certify(operators, body, (100, 100, 200, 460))
    fields["group_checkpoint"] = signed + u8(0xe0) + b"".join(replies[:3])
    return fields


def client_vectors():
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
    return dict(peer_id=identity, peer_publish=publish, peer_revoke=revoke)


def admission_vectors():
    # Each operation identifies one distinct signed event. A successful
    # replay of the same bytes neither advances size nor consumes quota.
    def history(cap, per_id, steps):
        output = u8(cap) + u8(per_id)
        accepted = set()
        windows = {}
        for op, now in steps:
            event = op & 15
            owner = "B" if event in (1, 7) else "A"
            revoke = event in (7, 8)
            delay = 0
            if op & 16:
                status = 400
            elif event in accepted:
                status = 200
            else:
                end, used = windows.get(revoke, (0, []))
                if now >= end:
                    end, used = (now // 10 + 1) * 10, []
                if len(used) >= cap or used.count(owner) >= per_id:
                    status = 429
                    delay = end - now
                else:
                    status = 200
                    accepted.add(event)
                    windows[revoke] = end, used + [owner]
            output += u8(op) + u8(now) + u16(status) + u8(delay) + u8(len(accepted))
        return output

    return dict(
        global_cap=history(1, 2, [(16, 1), (0, 1), (129, 2), (7, 3), (0, 4),
                                  (8, 5), (8, 5), (129, 10), (7, 11), (136, 12)]),
        signing_only=history(1, 1, [(9, 2), (24, 2), (136, 2), (7, 4), (7, 10),
                                    (10, 11), (138, 11)]),
        rotation=history(2, 1, [(0, 9), (5, 9), (1, 9), (5, 10), (134, 1),
                                (6, 19), (6, 20), (8, 20), (11, 30)]),
    )


def https_vectors():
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
    return dict(ca=ca, chain=chain, key=pem)


def authorization_vectors(material, events, log_id):
    # Trusted local files, independent of the witness policy. Even malformed
    # ordering and duplicate cases have correct checksums.
    prefix = b"ATKA\x01" + log_id + material["id"]
    hashes = [h(LABEL + b"hash:tlog:leaf" + events[name]) for name in ("initial", "rotate")]

    def encode(entries):
        data = prefix + b"".join(entries)
        return data + h(data)

    return dict(empty=encode([]), initial=encode(hashes[:1]), both=encode(sorted(hashes)),
                duplicate=encode(hashes[:1] * 2), unordered=encode(sorted(hashes, reverse=True)))


def local_vectors(material, events, client, operators):
    # One owner, one effective event per step. Build every read response
    # directly from the history and adaptive tree for that prefix.
    owner = material["id"]
    log_id = operators[0][0]
    fields = dict(owner=owner, nickname="Joël".encode(), contact=client["peer_id"])
    head = h(LABEL + b"hash:audit:start" + owner)
    leaves = []
    audit = b""
    for j, name in enumerate(("initial", "rotate", "retire_after_rotate", "revoke")):
        n = j + 1
        raw, leaf = events[name], events[name + "_leaf"]
        leaves.append(leaf)
        head = h(LABEL + b"hash:audit:step" + head + u64(j) + leaf)
        if name == "revoke":
            value = u8(3) + u64(j) + u64(n) + leaf
            record = raw + u64(j) + u64(n)
        else:
            tag = 2 if j < 2 else 1
            value = u8(tag) + u64(j) + u64(j) + leaf
            if tag == 2:
                value += material[f"pkh_kem_{j}"]
            record = raw + u64(j)
        tree = Directory({owner: u64(n) + value + head})
        body = log_id + u64(n) + log_root(leaves) + tree.root + u64(1)
        signed, replies = certify(operators, body, (100,) * 4)
        fields[f"checkpoint_{n}"] = signed + u8(0xf0) + b"".join(replies)
        fields[f"group_{n}"] = tree.group()
        fields[f"bucket_{n}"] = record + head + tree.opening(owner, 0)
        fields[f"extension_{n}"] = leaf
        fields[f"audit_{n}"] = u32(8 + len(raw)) + u64(j) + raw
        audit += fields[f"audit_{n}"]
        if n > 1:
            fields[f"extension_0_{n}"] = b"".join(
                log_root(leaves[start:start+width]) for start, width in cover(0, n)
            )
            fields[f"audit_0_{n}"] = audit
    fields["authorized"] = b"".join(leaves[:3])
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
    recovery = f"alert: {owner} recovery pending\n"
    state = (f"{owner} state=unregistered pending=false retention=2 alerts=0 "
             "audit-incomplete=false recovery=true size=none freshness=unsynced "
             "last-verified=never stale=false")
    step("import", "identity import seed", owner + "\n", recovery)
    step("status", "status", f"size=none\n{state}\n", recovery)
    for label, command in (("enclave", "generate secure-enclave"),
                           ("yubikey", "generate yubikey --serial 1234"),
                           ("attach", "attach yubikey --serial 1234")):
        step(label, f"--automated identity {command}",
             err="actual-trash: operation rejected\n", code=3)
    step("identities", "identity list", state + " signer=software\n")
    step("pin", f"contact add bob {peer}")
    step("list", "contact list", f"bob\t{peer}\tunchecked\n")
    step("conflict", f"contact add bob {owner}",
         err="actual-trash: unknown contact or conflicting contact binding\n", code=3)
    step("retention", f"retention {owner} 1", "retention=1 pruned=0\n")
    step("signature", "verify --signature flat empty", "0\n", f"signer={owner} status=Unchecked\n"
         "warning: unchecked sender status, no verified log sync\nwarning: freshness=unsynced\n"
         f"warning: owner recovery pending for {owner}\n")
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
    save("tlog.txt", tlog_vectors())
    save("provisioning.txt", provisioning_vectors())
    client = client_vectors()
    save("client.txt", client)
    directory = directory_vectors(material, client, reduction)
    save("directory.txt", directory)
    operators = operator_keys()
    save("certificates.txt", certificate_vectors(events, client, reduction, directory, operators))
    save("admission.txt", admission_vectors())
    save("https.txt", https_vectors())
    save("authorizations.txt", authorization_vectors(material, events, operators[0][0]))
    save("client-local.txt", local_vectors(material, events, client, operators))
    save("cli.txt", cli_vectors(material, client))
    seed = h(b"client peer kem")
    peer = (client["peer_id"], seed, *kem_keypair(seed))
    _, _, frame = encrypt("offline", contents(17), vk_s, private_s, [None, peer] + [None] * 6)
    # Cold start, then each witnessed prefix 0..9. The owner authorizes only
    # the initial Publish. The ineffective occurrence at index 3 is unresolved.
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
