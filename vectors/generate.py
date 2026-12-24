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
PREFIX = 30143
ENTRY_SIZE = 2104
HT_D = 4
HT_H = 6
HT_BRANCH = 1 << HT_H
WOTS_N = 32
WOTS_W = 16
WOTS_LEN = 67
WOTS_SIG_SIZE = WOTS_LEN * WOTS_N
HT_AUTH_SIZE = HT_H * WOTS_N
SUBTREE_CERT_SIZE = 32 + WOTS_SIG_SIZE + HT_AUTH_SIZE + 16
CHUNK_HEADER_SIZE = 13 + 32 + WOTS_SIG_SIZE + HT_AUTH_SIZE + 16
TRAILER_SIZE = 16 + WOTS_SIG_SIZE + 16
SLH_SIG_SIZE = 29792
FLAT_SIG_SIZE = 1 + 64 + 32 + SLH_SIG_SIZE
INDEX_HEADER_SIZE = FLAT_SIG_SIZE + 8 + 64

SLH_SPKI_PREFIX_LEN = 18
SLH_PKCS8_PREFIX_LEN = 22
KEM_SPKI_PREFIX_LEN = 22

SENDER_SLH_SEED = bytes(range(96))
SENDER_KEM_SEED_0 = bytes(range(64))
SENDER_KEM_SEED_1 = bytes(range(64, 128))
NOT_BEFORE_0 = 1700000000
NOT_AFTER_0 = 1800000000
NOT_BEFORE_1 = 1750000000
NOT_AFTER_1 = 1850000000

LENGTHS = (0, SEGMENT - 1, SEGMENT, SEGMENT + 1, 2 * SEGMENT, 2 * SEGMENT + 1, 4 * SEGMENT + 1)
OPENSSL = os.environ.get("OPENSSL", "openssl")
LABEL = b"actual-trash-v1 "
KEY_PREFIX = b"actual-trash "
Q = 3329
MODULUS = Q**256
WIDTHS = (11, 11, 11, 11, 5)

assert SUBTREE_CERT_SIZE == 2384
assert CHUNK_HEADER_SIZE == 2397
assert TRAILER_SIZE == 2176
assert FLAT_SIG_SIZE == 29889
assert INDEX_HEADER_SIZE == 29961


def ssl(*args, data=b""):
    return subprocess.check_output([OPENSSL, *args], input=data)


def b64(data):
    return urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def contents(n):
    return (bytes(range(251)) * (n // 251 + 1))[:n]


def h(data):
    return sha512(data).digest()


def h256(data):
    return sha512(data).digest()[:32]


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


def slh_keypair(seed):
    if len(seed) != 96:
        raise ValueError("SLH-DSA-SHAKE-256s seed must be 96 bytes")
    private_pem = ssl(
        "genpkey", "-algorithm", "SLH-DSA-SHAKE-256s", "-pkeyopt", "hexseed:" + seed.hex()
    )
    pub_der = ssl("pkey", "-pubout", "-outform", "DER", data=private_pem)
    priv_der = ssl("pkey", "-outform", "DER", data=private_pem)
    if len(pub_der) != SLH_SPKI_PREFIX_LEN + 64:
        raise ValueError("unexpected SLH-DSA SubjectPublicKeyInfo length")
    if len(priv_der) != SLH_PKCS8_PREFIX_LEN + 128:
        raise ValueError("unexpected SLH-DSA PKCS8 length")
    vk = pub_der[SLH_SPKI_PREFIX_LEN:]
    sk = priv_der[SLH_PKCS8_PREFIX_LEN:]
    if sk[:96] != seed or sk[64:] != vk:
        raise ValueError("inconsistent SLH-DSA key derivation")
    return vk, sk, private_pem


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
        if len(sig) != SLH_SIG_SIZE:
            raise ValueError("unexpected SLH-DSA signature length")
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


def build_public_key_set(private_pem, vk, kem_entries, rnd, ctx=KEY_PREFIX + b"sig:public-key"):
    sorted_entries = sorted(kem_entries, key=lambda item: item[0])
    for prev, cur in zip(sorted_entries, sorted_entries[1:]):
        if prev[0] >= cur[0]:
            raise ValueError("duplicate encapsulation key in public key set")
    body = bytearray(u8(1) + vk + u8(len(sorted_entries)))
    for ek, not_before, not_after in sorted_entries:
        if not (not_before < not_after):
            raise ValueError("invalid KEM validity window")
        body.extend(ek)
        body.extend(u64(not_before))
        body.extend(u64(not_after))
    pub_sig = sign(private_pem, ctx, bytes(body), rnd)
    raw = bytes(body) + pub_sig
    if len(raw) != 29858 + 1584 * len(sorted_entries):
        raise ValueError("unexpected public key set length")
    return raw, pub_sig


def stored_key_set(sk, kem_records, password, salt, memory_kib, iterations, lanes):
    plaintext = bytearray(sk + u8(len(kem_records)))
    seen_d = set()
    for kem_seed, not_before, not_after in kem_records:
        if len(kem_seed) != 64 or not (not_before < not_after):
            raise ValueError("invalid KEM record")
        if kem_seed[:32] in seen_d:
            raise ValueError("duplicate KEM d seed")
        seen_d.add(kem_seed[:32])
        plaintext.extend(kem_seed)
        plaintext.extend(u64(not_before))
        plaintext.extend(u64(not_after))
    header = u8(1) + b"".join(u32(n) for n in (memory_kib, iterations, lanes)) + salt
    ikm = ssl(
        "kdf", "-binary", "-keylen", "32", "-kdfopt", "pass:" + password,
        "-kdfopt", "hexsalt:" + salt.hex(), "-kdfopt", f"lanes:{lanes}",
        "-kdfopt", f"iter:{iterations}", "-kdfopt", f"memcost:{memory_kib}", "ARGON2ID",
    )
    derived = hkdf(ikm, KEY_PREFIX + b"kdf:stored-key" + header, 96)
    kcm, kw = derived[:64], derived[64:]
    raw = header + kcm + seal(kw, header + kcm, bytes(plaintext))
    if len(raw) != 238 + 80 * len(kem_records):
        raise ValueError("unexpected stored key length")
    return b64(raw)


def keys(vk, sk, private_pem):
    ek_0, _ = kem_keypair(SENDER_KEM_SEED_0)
    ek_1, _ = kem_keypair(SENDER_KEM_SEED_1)
    # Intentionally store KEM records in reverse ek order inside .key to test
    # that .key preserves arbitrary order while .pub enforces ascending ek order.
    if ek_0 < ek_1:
        kem_records = [
            (SENDER_KEM_SEED_1, NOT_BEFORE_1, NOT_AFTER_1),
            (SENDER_KEM_SEED_0, NOT_BEFORE_0, NOT_AFTER_0),
        ]
    else:
        kem_records = [
            (SENDER_KEM_SEED_0, NOT_BEFORE_0, NOT_AFTER_0),
            (SENDER_KEM_SEED_1, NOT_BEFORE_1, NOT_AFTER_1),
        ]
    pub_rnd = h(b"pub rnd")[:32]
    pub_raw, pub_sig = build_public_key_set(
        private_pem,
        vk,
        [(ek_0, NOT_BEFORE_0, NOT_AFTER_0), (ek_1, NOT_BEFORE_1, NOT_AFTER_1)],
        pub_rnd,
    )
    pub_so_rnd = h(b"pub signing only rnd")[:32]
    pub_so_raw, pub_so_sig = build_public_key_set(private_pem, vk, [], pub_so_rnd)

    salt = bytes(range(16))
    password = "sample"
    return dict(
        slh_seed=SENDER_SLH_SEED,
        sk=sk,
        vk=vk,
        kem_seed_0=SENDER_KEM_SEED_0,
        ek_0=ek_0,
        pkh_kem_0=pkh_kem(ek_0),
        not_before_0=u64(NOT_BEFORE_0),
        not_after_0=u64(NOT_AFTER_0),
        kem_seed_1=SENDER_KEM_SEED_1,
        ek_1=ek_1,
        pkh_kem_1=pkh_kem(ek_1),
        not_before_1=u64(NOT_BEFORE_1),
        not_after_1=u64(NOT_AFTER_1),
        pub_rnd=pub_rnd,
        pub_sig=pub_sig,
        public=b64(pub_raw),
        pub_signing_only_rnd=pub_so_rnd,
        pub_signing_only_sig=pub_so_sig,
        public_signing_only=b64(pub_so_raw),
        salt=salt,
        passphrase=password,
        stored=stored_key_set(sk, kem_records, password, salt, 65536, 3, 4),
        stored_custom=stored_key_set(sk, kem_records, password, salt, 81921, 2, 3),
        stored_signing_only=stored_key_set(sk, [], password, salt, 65536, 3, 4),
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


def subtree_cert_key(k, layer, tree):
    return hkdf(k, LABEL + b"kdf:subtree" + u8(layer) + u32(tree), 32)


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


# --- Ephemeral WOTS+ and 4-layer lazy hypertree (§5.3) ---

WOTS_SK_PREFIX = LABEL + b"hash:wots:sk"
WOTS_F_PREFIX = LABEL + b"hash:wots:f"
WOTS_PK_PREFIX = LABEL + b"hash:wots:pk"
HT_NODE_PREFIX = LABEL + b"hash:ht:node"


def prf_sk(tree_seed, pub_seed, layer, tree, leaf, chain):
    return h256(WOTS_SK_PREFIX + pub_seed + tree_seed + u8(layer) + u32(tree) + u8(leaf) + u8(chain))


def wots_f(pub_seed, layer, tree, leaf, chain, step, x):
    return h256(WOTS_F_PREFIX + pub_seed + u8(layer) + u32(tree) + u8(leaf) + u8(chain) + u8(step) + x)


def wots_chain(x, start, steps, pub_seed, layer, tree, leaf, chain):
    y = x
    prefix = WOTS_F_PREFIX + pub_seed + u8(layer) + u32(tree) + u8(leaf) + u8(chain)
    for r in range(steps):
        y = h256(prefix + u8(start + r) + y)
    return y


def wots_nibbles(msg32):
    if len(msg32) != 32:
        raise ValueError("WOTS+ digest must be 32 bytes")
    nibbles = []
    for byte in msg32:
        nibbles.append(byte >> 4)
        nibbles.append(byte & 0x0F)
    csum = sum(15 - n for n in nibbles)
    nibbles.append((csum >> 8) & 0x0F)
    nibbles.append((csum >> 4) & 0x0F)
    nibbles.append(csum & 0x0F)
    return nibbles


def wots_pk(tree_seed, pub_seed, layer, tree, leaf):
    tips = bytearray()
    for chain in range(WOTS_LEN):
        sk_c = prf_sk(tree_seed, pub_seed, layer, tree, leaf, chain)
        tips.extend(wots_chain(sk_c, 0, 15, pub_seed, layer, tree, leaf, chain))
    return h256(WOTS_PK_PREFIX + pub_seed + u8(layer) + u32(tree) + u8(leaf) + bytes(tips))


def wots_sign(tree_seed, pub_seed, layer, tree, leaf, msg32):
    nibbles = wots_nibbles(msg32)
    sig = bytearray()
    for chain, steps in enumerate(nibbles):
        sk_c = prf_sk(tree_seed, pub_seed, layer, tree, leaf, chain)
        sig.extend(wots_chain(sk_c, 0, steps, pub_seed, layer, tree, leaf, chain))
    return bytes(sig)


def wots_recover_pk(pub_seed, layer, tree, leaf, msg32, sig):
    if len(sig) != WOTS_SIG_SIZE:
        raise ValueError("unexpected WOTS+ signature length")
    nibbles = wots_nibbles(msg32)
    tips = bytearray()
    for chain, start in enumerate(nibbles):
        sig_c = sig[chain * WOTS_N:(chain + 1) * WOTS_N]
        tips.extend(wots_chain(sig_c, start, 15 - start, pub_seed, layer, tree, leaf, chain))
    return h256(WOTS_PK_PREFIX + pub_seed + u8(layer) + u32(tree) + u8(leaf) + bytes(tips))


def ht_node(pub_seed, layer, tree, height, pos, left, right):
    return h256(HT_NODE_PREFIX + pub_seed + u8(layer) + u32(tree) + u8(height) + u8(pos) + left + right)


def build_subtree(tree_seed, pub_seed, layer, tree):
    levels = [[wots_pk(tree_seed, pub_seed, layer, tree, leaf) for leaf in range(HT_BRANCH)]]
    for height in range(1, HT_H + 1):
        prev = levels[-1]
        cur = [
            ht_node(pub_seed, layer, tree, height, pos, prev[2 * pos], prev[2 * pos + 1])
            for pos in range(len(prev) // 2)
        ]
        levels.append(cur)
    root = levels[HT_H][0]
    return root, levels


def auth_path(levels, leaf):
    path = bytearray()
    for r in range(HT_H):
        path.extend(levels[r][(leaf >> r) ^ 1])
    return bytes(path)


def verify_subtree_proof(pub_seed, layer, tree, leaf, msg32, sig, path, expected_root):
    if len(path) != HT_AUTH_SIZE:
        raise ValueError("unexpected auth path length")
    acc = wots_recover_pk(pub_seed, layer, tree, leaf, msg32, sig)
    for r in range(HT_H):
        sib = path[r * WOTS_N:(r + 1) * WOTS_N]
        pos = leaf >> (r + 1)
        if (leaf >> r) & 1 == 0:
            acc = ht_node(pub_seed, layer, tree, r + 1, pos, acc, sib)
        else:
            acc = ht_node(pub_seed, layer, tree, r + 1, pos, sib, acc)
    return acc == expected_root


def certs_at(j):
    return (1 if j % 262144 == 0 else 0) + (1 if j % 4096 == 0 else 0) + (1 if j % 64 == 0 else 0)


def certs_before(j):
    if j == 0:
        return 0
    return ((j - 1) // 262144 + 1) + ((j - 1) // 4096 + 1) + ((j - 1) // 64 + 1)


def total_certs(n):
    if n <= 1:
        return 0
    m = n - 1
    return ((m + 262143) // 262144) + ((m + 4095) // 4096) + ((m + 63) // 64)


def chunk_record_offset(header, i):
    if i == 0:
        return header
    return (
        header
        + C_SIZE
        + (i - 1) * (CHUNK_HEADER_SIZE + C_SIZE)
        + certs_before(i - 1) * SUBTREE_CERT_SIZE
    )


def chunk_hdr_offset(header, i):
    return chunk_record_offset(header, i) + certs_at(i - 1) * SUBTREE_CERT_SIZE


def seal_subtree_cert(k, cm, tree_seed, parent_levels, layer, tree, child_root):
    p_tree = tree // HT_BRANCH
    p_leaf = tree % HT_BRANCH
    pub_seed = cm[:32]
    sig = wots_sign(tree_seed, pub_seed, layer - 1, p_tree, p_leaf, child_root)
    path = auth_path(parent_levels, p_leaf)
    if not verify_subtree_proof(pub_seed, layer - 1, p_tree, p_leaf, child_root, sig, path, parent_levels[HT_H][0]):
        raise ValueError("subtree cert self-check failed")
    key = subtree_cert_key(k, layer, tree)
    cert = seal(key, cm + u8(layer) + u32(tree), child_root + sig + path)
    if len(cert) != SUBTREE_CERT_SIZE:
        raise ValueError("unexpected subtree cert length")
    return cert, sig, path


def stream_vectors():
    k = bytes(range(32))
    fields = dict(k=k)
    for layer, tree in ((1, 0), (1, 63), (2, 0), (2, 4095), (3, 0), (3, 1), (3, 262143)):
        fields[f"subtree_{layer}_{tree}_key"] = subtree_cert_key(k, layer, tree)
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


def hypertree_vectors():
    tree_seed = bytes(range(32, 64))
    cm = bytes(range(64))
    pub_seed = cm[:32]
    k = bytes(range(32))
    digest_zero = bytes(32)
    digest_ff = b"\xff" * 32
    digest_seq = bytes(range(32))

    root_0_0, levels_0_0 = build_subtree(tree_seed, pub_seed, 0, 0)
    root_1_0, levels_1_0 = build_subtree(tree_seed, pub_seed, 1, 0)
    root_2_0, levels_2_0 = build_subtree(tree_seed, pub_seed, 2, 0)
    root_3_0, levels_3_0 = build_subtree(tree_seed, pub_seed, 3, 0)
    root_3_1, levels_3_1 = build_subtree(tree_seed, pub_seed, 3, 1)

    cert_1_0, _, _ = seal_subtree_cert(k, cm, tree_seed, levels_0_0, 1, 0, root_1_0)
    cert_2_0, _, _ = seal_subtree_cert(k, cm, tree_seed, levels_1_0, 2, 0, root_2_0)
    cert_3_0, _, _ = seal_subtree_cert(k, cm, tree_seed, levels_2_0, 3, 0, root_3_0)
    cert_3_1, _, _ = seal_subtree_cert(k, cm, tree_seed, levels_2_0, 3, 1, root_3_1)

    trailer_pk = wots_pk(tree_seed, pub_seed, 0xFF, 0, 0)
    trailer_sig = wots_sign(tree_seed, pub_seed, 0xFF, 0, 0, digest_seq)
    if wots_recover_pk(pub_seed, 0xFF, 0, 0, digest_seq, trailer_sig) != trailer_pk:
        raise ValueError("trailer WOTS+ self-check failed")

    wots_sig_zero = wots_sign(tree_seed, pub_seed, 3, 0, 0, digest_zero)
    wots_sig_ff = wots_sign(tree_seed, pub_seed, 3, 0, 63, digest_ff)
    wots_sig_seq = wots_sign(tree_seed, pub_seed, 3, 1, 0, digest_seq)
    path_3_0_0 = auth_path(levels_3_0, 0)
    path_3_0_63 = auth_path(levels_3_0, 63)
    path_3_1_0 = auth_path(levels_3_1, 0)
    assert verify_subtree_proof(pub_seed, 3, 0, 0, digest_zero, wots_sig_zero, path_3_0_0, root_3_0)
    assert verify_subtree_proof(pub_seed, 3, 0, 63, digest_ff, wots_sig_ff, path_3_0_63, root_3_0)
    assert verify_subtree_proof(pub_seed, 3, 1, 0, digest_seq, wots_sig_seq, path_3_1_0, root_3_1)

    return dict(
        tree_seed=tree_seed,
        cm=cm,
        k=k,
        digest_zero=digest_zero,
        digest_ff=digest_ff,
        digest_seq=digest_seq,
        nibbles_zero=bytes(wots_nibbles(digest_zero)),
        nibbles_ff=bytes(wots_nibbles(digest_ff)),
        nibbles_seq=bytes(wots_nibbles(digest_seq)),
        prf_sk_0_0_0_0=prf_sk(tree_seed, pub_seed, 0, 0, 0, 0),
        f_0_0_0_0_0=wots_f(pub_seed, 0, 0, 0, 0, 0, prf_sk(tree_seed, pub_seed, 0, 0, 0, 0)),
        wots_pk_0_0_0=levels_0_0[0][0],
        ht_root=root_0_0,
        root_1_0=root_1_0,
        root_2_0=root_2_0,
        root_3_0=root_3_0,
        root_3_1=root_3_1,
        cert_1_0=cert_1_0,
        cert_2_0=cert_2_0,
        cert_3_0=cert_3_0,
        cert_3_1=cert_3_1,
        trailer_pk=trailer_pk,
        trailer_sig=trailer_sig,
        wots_sig_zero=wots_sig_zero,
        auth_path_3_0_0=path_3_0_0,
        wots_sig_ff=wots_sig_ff,
        auth_path_3_0_63=path_3_0_63,
        wots_sig_seq=wots_sig_seq,
        auth_path_3_1_0=path_3_1_0,
    )


def encrypt(name, body, vk_s, private_pem, slots, pad):
    case = name.encode("ascii")
    z = h(b"z" + case)
    rnd = h(b"rnd" + case)[:32]
    cm = hkdf(z, LABEL + b"kdf:commitment" + vk_s, 64)
    ka = hkdf(z, LABEL + b"kdf:message", 64)
    k, a = ka[:32], ka[32:]
    fields = dict(
        length=u64(len(body)),
        sender_slh_seed=SENDER_SLH_SEED,
        vk_s=vk_s,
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
        vk_r, kem_seed, ek_r, kem_der = recipient
        m = h(b"m" + slot)[:32]
        ct, ss = encapsulate(kem_der, m)
        coins = h(b"kemeleon" + slot)[:32]
        ec, draws = encode_ct(ct, coins)
        if decode_ct(ec) != ct:
            raise ValueError("Kemeleon round trip failed")
        rk = hkdf(ss, LABEL + b"kdf:recipient" + cm + vk_r + pkh_kem(ek_r), 96)
        rcm, w = rk[:64], rk[64:]
        wrapped = seal(w, cm + rcm, z)
        block = dict(
            recipient_vk=vk_r,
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
    multi = len(body) > C_SIZE
    chunks = (len(body) + C_SIZE - 1) // C_SIZE

    _, body_key_0 = chunk_keys(k, 0)
    ct_0 = ctr(body_key_0, body[:C_SIZE])
    h_0 = h(LABEL + b"hash:chunks:first" + ct_0)
    fields.update(chunk_body_key_0=body_key_0, chunk_offset_0=u64(body_offset), h_0=h_0)

    pub_seed = cm[:32]
    if multi:
        tree_seed = h(b"tree seed" + case)[:32]
        ht_root, levels_0 = build_subtree(tree_seed, pub_seed, 0, 0)
        t_pk = wots_pk(tree_seed, pub_seed, 0xFF, 0, 0)
        fields.update(tree_seed=tree_seed, ht_root=ht_root, trailer_pk=t_pk)
        active = {0: (0, levels_0)}
    else:
        tree_seed = None
        ht_root = bytes(32)
        t_pk = bytes(32)
        active = {}

    is_final_0 = 0 if multi else 1
    p_if_final_0 = 0 if multi else pad
    recipient_digest = h(LABEL + b"hash:recipients" + region)
    metadata_0 = (
        vk_s
        + u16(len(slots))
        + u32(len(ct_0))
        + u8(is_final_0)
        + u64(p_if_final_0)
        + recipient_digest
        + h_0
        + ht_root
        + t_pk
    )
    if len(metadata_0) != 271:
        raise ValueError("incorrect manifest metadata length")
    signature_0 = sign(private_pem, LABEL + b"sig:header", cm + metadata_0, rnd)
    manifest = seal(a, cm, metadata_0 + signature_0)
    if len(manifest) != PREFIX - 64:
        raise ValueError("incorrect manifest length")
    header = cm + manifest + region

    body_bytes = bytearray(ct_0)
    if multi:
        for i in range(1, chunks):
            j = i - 1
            rec_off = chunk_record_offset(body_offset, i)
            if body_offset + len(body_bytes) != rec_off:
                raise ValueError("incorrect chunk record offset")
            for layer, stride in ((1, 262144), (2, 4096), (3, 64)):
                if j % stride == 0:
                    t_l = j // stride
                    child_root, child_levels = build_subtree(tree_seed, pub_seed, layer, t_l)
                    p_tree = t_l // HT_BRANCH
                    parent_tree_idx, parent_levels = active[layer - 1]
                    assert parent_tree_idx == p_tree
                    cert, _, _ = seal_subtree_cert(
                        k, cm, tree_seed, parent_levels, layer, t_l, child_root
                    )
                    active[layer] = (t_l, child_levels)
                    fields[f"root_{layer}_{t_l}"] = child_root
                    fields[f"cert_{layer}_{t_l}"] = cert
                    body_bytes.extend(cert)

            hdr_off = chunk_hdr_offset(body_offset, i)
            if body_offset + len(body_bytes) != hdr_off:
                raise ValueError("incorrect chunk header offset")
            hdr_key_i, body_key_i = chunk_keys(k, i)
            ct_i = ctr(body_key_i, body[i * C_SIZE:(i + 1) * C_SIZE])
            is_final_i = 1 if i == chunks - 1 else 0
            p_if_final_i = pad if is_final_i else 0
            chunk_meta_i = u32(len(ct_i)) + u8(is_final_i) + u64(p_if_final_i)
            salt_i = h(b"chunk salt" + u64(i) + case)[:32]
            chunk_d_i = h256(
                LABEL + b"hash:chunks:next" + cm + u64(i) + salt_i + chunk_meta_i + ct_i
            )
            t_3 = j // HT_BRANCH
            leaf = j % HT_BRANCH
            cur_t3, levels_3 = active[3]
            assert cur_t3 == t_3
            wots_sig_i = wots_sign(tree_seed, pub_seed, 3, t_3, leaf, chunk_d_i)
            auth_path_i = auth_path(levels_3, leaf)
            if not verify_subtree_proof(
                pub_seed, 3, t_3, leaf, chunk_d_i, wots_sig_i, auth_path_i, levels_3[HT_H][0]
            ):
                raise ValueError("chunk WOTS+ self-check failed")
            chunk_hdr_i = seal(
                hdr_key_i,
                cm + u64(i),
                chunk_meta_i + salt_i + wots_sig_i + auth_path_i,
            )
            if len(chunk_hdr_i) != CHUNK_HEADER_SIZE:
                raise ValueError("incorrect chunk header length")
            fields.update({
                f"chunk_hdr_key_{i}": hdr_key_i,
                f"chunk_body_key_{i}": body_key_i,
                f"chunk_record_offset_{i}": u64(rec_off),
                f"chunk_hdr_offset_{i}": u64(hdr_off),
                f"chunk_meta_{i}": chunk_meta_i,
                f"chunk_salt_{i}": salt_i,
                f"chunk_d_{i}": chunk_d_i,
                f"chunk_wots_sig_{i}": wots_sig_i,
                f"chunk_auth_path_{i}": auth_path_i,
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
        trailer_d = h256(LABEL + b"hash:trailer" + cm + u64(total) + u64(len(body)))
        trailer_sig = wots_sign(tree_seed, pub_seed, 0xFF, 0, 0, trailer_d)
        if wots_recover_pk(pub_seed, 0xFF, 0, 0, trailer_d, trailer_sig) != t_pk:
            raise ValueError("trailer WOTS+ self-check failed")
        trailer = seal(tkey, cm, u64(total) + u64(len(body)) + trailer_sig)
        if len(trailer) != TRAILER_SIZE:
            raise ValueError("incorrect trailer length")
        fields.update(
            trailer_key=tkey,
            trailer_d=trailer_d,
            trailer_wots_sig=trailer_sig,
            trailer=trailer,
        )

    message = header + bytes(body_bytes) + padding + trailer
    expected_body = (
        len(body) + (chunks - 1) * CHUNK_HEADER_SIZE + total_certs(chunks) * SUBTREE_CERT_SIZE
        if multi
        else len(body)
    )
    if len(body_bytes) != expected_body or len(message) != total:
        raise ValueError("incorrect frame size")
    fields.update(
        body_offset=u64(body_offset),
        body_length=u64(len(body_bytes)),
        padding_length=u64(pad),
        total_length=u64(total),
        chunks=u64(chunks),
        subtree_certs=u64(total_certs(chunks)),
        metadata_0=metadata_0,
        recipient_digest=recipient_digest,
        signature_0=signature_0,
        header=header,
        body_sha512=h(body_bytes),
        padding_sha512=h(padding),
        message_sha512=h(message),
    )
    return fields, bytes(body_bytes), message, active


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

    vk_s, sk_s, private_s = slh_keypair(SENDER_SLH_SEED)
    save("keys.txt", keys(vk_s, sk_s, private_s))
    save("dem.txt", stream_vectors())
    save("hypertree.txt", hypertree_vectors())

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
            reject["flat_pubkey_ctx"] = (
                u8(0) + vk_s + salt + sign(private_s, KEY_PREFIX + b"sig:public-key", message, rnd)
            )
        save(f"sign-{n}.txt", detached)

    pub_rej_rnd = h(b"reject pub rnd")[:32]
    pub_detached_raw, _ = build_public_key_set(
        private_s, vk_s, [], pub_rej_rnd, ctx=LABEL + b"sig:detached"
    )
    pub_header_raw, _ = build_public_key_set(
        private_s, vk_s, [], pub_rej_rnd, ctx=LABEL + b"sig:header"
    )
    reject["pub_detached_ctx"] = b64(pub_detached_raw)
    reject["pub_header_ctx"] = b64(pub_header_raw)

    def make_recipient(slh_byte, kem_byte):
        vk_r, _, _ = slh_keypair(bytes([slh_byte]) * 96)
        kem_seed = bytes([kem_byte]) * 64
        ek_r, kem_der = kem_keypair(kem_seed)
        return vk_r, kem_seed, ek_r, kem_der

    a = make_recipient(1, 1)
    a2 = (a[0], bytes([0x11]) * 64, *kem_keypair(bytes([0x11]) * 64))
    b = make_recipient(2, 2)

    # Keep only the prefix and real entry. The benchmark regenerates the dummy entries.
    discovery = bytearray()
    for i in (0, 511, 1023):
        entries = [None] * 1024
        entries[i] = a
        _, _, frame, _ = encrypt(f"slot-{i}", b"", vk_s, private_s, entries, 0)
        start = PREFIX + i * ENTRY_SIZE
        discovery.extend(frame[:PREFIX] + frame[start:start + ENTRY_SIZE])
    if output:
        (output / "discovery.bin").write_bytes(discovery)
    elif (Path(__file__).parent / "discovery.bin").read_bytes() != discovery:
        raise SystemExit("discovery.bin differs from the reference")

    # Fixed assignments exercise dummy entries before, between, and after real entries,
    # Padmé padding, multi-segment padding, multiple KEM keys for one identity,
    # and single-chunk vs. multi-chunk boundaries.
    for n, entries, pad in [
        (0, [a], 0),
        (0, [a], 521),
        (1, [a], 0),
        (17, [a], 0),
        (C_SIZE - 1, [b, None, a], C_SIZE + 15),
        (C_SIZE, [a], 0),
        (C_SIZE + 1, [a], 0),
        (2 * C_SIZE, [None, a, b, None], 1),
        (2 * C_SIZE + 1, [b, None, a2, a], 0),
    ]:
        name = "0-padded" if n == 0 and pad else str(n)
        fields, body_bytes, message, active = encrypt(
            name, contents(n), vk_s, private_s, entries, pad
        )
        save(f"encrypt-{name}.txt", fields)
        if name == "0":
            # Exchanged SLH-DSA contexts with valid GCM tags.
            header_msg = fields["cm"] + fields["metadata_0"]
            wrong_detached = sign(private_s, LABEL + b"sig:detached", header_msg, fields["rnd"])
            wrong_pubkey = sign(private_s, KEY_PREFIX + b"sig:public-key", header_msg, fields["rnd"])
            reject["manifest_detached_ctx"] = seal(
                fields["a"], fields["cm"], fields["metadata_0"] + wrong_detached
            )
            reject["manifest_pubkey_ctx"] = seal(
                fields["a"], fields["cm"], fields["metadata_0"] + wrong_pubkey
            )
            # Identity misbinding: valid frame addressed to (vk_B, ek_A) must fail for (vk_A, dk_A).
            misbound_target = (b[0], a[1], a[2], a[3])
            _, _, misbound_frame, _ = encrypt(
                "misbound", b"", vk_s, private_s, [misbound_target], 0
            )
            reject["misbound_frame"] = misbound_frame
        if name == str(C_SIZE + 1):
            cm = fields["cm"]
            pub_seed = cm[:32]
            tree_seed = fields["tree_seed"]
            k = fields["k"]
            # Valid-GCM cert(3, 0) signed with wrong WOTS+ leaf index (1 instead of 0).
            _, levels_2 = active[2]
            bad_cert_sig = wots_sign(tree_seed, pub_seed, 2, 0, 1, fields["root_3_0"])
            reject["cert_wrong_addr"] = seal(
                subtree_cert_key(k, 3, 0),
                cm + u8(3) + u32(0),
                fields["root_3_0"] + bad_cert_sig + auth_path(levels_2, 0),
            )
            # Valid-GCM chunk_hdr_1 signed with wrong WOTS+ leaf index (1 instead of 0).
            bad_chunk_sig = wots_sign(tree_seed, pub_seed, 3, 0, 1, fields["chunk_d_1"])
            reject["chunk_hdr_wrong_addr"] = seal(
                fields["chunk_hdr_key_1"],
                cm + u64(1),
                fields["chunk_meta_1"] + fields["chunk_salt_1"] + bad_chunk_sig + fields["chunk_auth_path_1"],
            )
            # Valid-GCM trailer signed with hypertree leaf (3, 0, 0) instead of (0xFF, 0, 0).
            bad_trailer_sig = wots_sign(tree_seed, pub_seed, 3, 0, 0, fields["trailer_d"])
            reject["trailer_wrong_addr"] = seal(
                fields["trailer_key"],
                cm,
                fields["total_length"] + fields["length"] + bad_trailer_sig,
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
