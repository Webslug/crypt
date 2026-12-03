#!/usr/bin/env python3
"""ML-KEM-768 key establishment + AES-256-GCM file encrypt/decrypt (FIPS 203)."""

from __future__ import annotations

import hashlib
import hmac
import os
import sys
import tempfile
import time

from Cryptodome.Cipher import AES

DEBUG_MODE = False

Q = 3329
N = 256
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4
ZETA = 17
NTT_INV = 3303  # 128^{-1} mod q

EK_LEN = 384 * K + 32  # 1184
DK_PKE_LEN = 384 * K  # 1152
DK_LEN = 768 * K + 96  # 2400
CT_LEN = 32 * (DU * K + DV)  # 1088
SS_LEN = 32

KEY_MAGIC = b"CRYPTKEY"
KEY_VER = 1
KEY_LEN = 4096
FILE_MAGIC = b"CRYPT01\n"
NONCE_LEN = 12
TAG_LEN = 16


def _bitrev7(x: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


ZETAS = [pow(ZETA, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(ZETA, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


def _log(msg: str) -> None:
    if not DEBUG_MODE:
        return
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "crypt.debug.log")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")


def _die(msg: str, code: int = 1) -> None:
    print(msg, file=sys.stderr)
    _log("error: " + msg)
    raise SystemExit(code)


def ntt(f: list[int]) -> list[int]:
    a = f[:]
    i = 1
    length = 128
    while length >= 2:
        start = 0
        while start < N:
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
            start += 2 * length
        length //= 2
    return a


def intt(fhat: list[int]) -> list[int]:
    a = fhat[:]
    i = 127
    length = 2
    while length <= 128:
        start = 0
        while start < N:
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (zeta * (a[j + length] - t)) % Q
            start += 2 * length
        length *= 2
    return [(x * NTT_INV) % Q for x in a]


def ntt_mul(a: list[int], b: list[int]) -> list[int]:
    c = [0] * N
    for i in range(128):
        a0, a1 = a[2 * i], a[2 * i + 1]
        b0, b1 = b[2 * i], b[2 * i + 1]
        gamma = GAMMAS[i]
        c[2 * i] = (a0 * b0 + a1 * b1 * gamma) % Q
        c[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return c


def poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def compress(x: int, d: int) -> int:
    return ((x << d) + (Q // 2)) // Q & ((1 << d) - 1)


def decompress(y: int, d: int) -> int:
    return (Q * y + (1 << (d - 1))) >> d


def compress_poly(f: list[int], d: int) -> list[int]:
    return [compress(x, d) for x in f]


def decompress_poly(f: list[int], d: int) -> list[int]:
    return [decompress(x, d) for x in f]


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray((len(bits) + 7) // 8)
    for i, bit in enumerate(bits):
        out[i // 8] |= (bit & 1) << (i % 8)
    return bytes(out)


def bytes_to_bits(data: bytes) -> list[int]:
    bits = []
    for byte in data:
        for i in range(8):
            bits.append((byte >> i) & 1)
    return bits


def byte_encode(f: list[int], d: int) -> bytes:
    bits = [0] * (N * d)
    for i in range(N):
        a = f[i]
        for j in range(d):
            bits[i * d + j] = a & 1
            a >>= 1
    return bits_to_bytes(bits)


def byte_decode(data: bytes, d: int) -> list[int]:
    bits = bytes_to_bits(data)
    f = [0] * N
    for i in range(N):
        acc = 0
        for j in range(d):
            acc |= bits[i * d + j] << j
        f[i] = acc
    return f


def sample_ntt(rho: bytes, j: int, i: int) -> list[int]:
    buf = hashlib.shake_128(rho + bytes([j, i])).digest(2048)
    a = [0] * N
    filled = 0
    pos = 0
    while filled < N:
        d1 = buf[pos] + 256 * (buf[pos + 1] % 16)
        d2 = (buf[pos + 1] // 16) + 16 * buf[pos + 2]
        pos += 3
        if d1 < Q:
            a[filled] = d1
            filled += 1
        if d2 < Q and filled < N:
            a[filled] = d2
            filled += 1
    return a


def sample_cbd(data: bytes, eta: int) -> list[int]:
    bits = bytes_to_bits(data)
    f = [0] * N
    for i in range(N):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        f[i] = (x - y) % Q
    return f


def prf(s: bytes, b: int, nbytes: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(nbytes)


def G(x: bytes) -> tuple[bytes, bytes]:
    h = hashlib.sha3_512(x).digest()
    return h[:32], h[32:]


def H(x: bytes) -> bytes:
    return hashlib.sha3_256(x).digest()


def J(x: bytes) -> bytes:
    return hashlib.shake_256(x).digest(32)


def sample_matrix(rho: bytes) -> list[list[list[int]]]:
    return [[sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]


def mat_vec(A: list[list[list[int]]], vec: list[list[int]]) -> list[list[int]]:
    out = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = poly_add(acc, ntt_mul(A[i][j], vec[j]))
        out.append(acc)
    return out


def matT_vec(A: list[list[list[int]]], vec: list[list[int]]) -> list[list[int]]:
    out = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = poly_add(acc, ntt_mul(A[j][i], vec[j]))
        out.append(acc)
    return out


def vec_dot(a: list[list[int]], b: list[list[int]]) -> list[int]:
    acc = [0] * N
    for i in range(K):
        acc = poly_add(acc, ntt_mul(a[i], b[i]))
    return acc


def encode_vec(vec: list[list[int]], d: int) -> bytes:
    return b"".join(byte_encode(p, d) for p in vec)


def decode_vec(data: bytes, d: int, count: int) -> list[list[int]]:
    size = 32 * d
    return [byte_decode(data[i * size : (i + 1) * size], d) for i in range(count)]


def kpke_keygen(d: bytes) -> tuple[bytes, bytes]:
    rho, sigma = G(d)
    A = sample_matrix(rho)
    nctr = 0
    s = []
    for _ in range(K):
        s.append(sample_cbd(prf(sigma, nctr, 64 * ETA1), ETA1))
        nctr += 1
    e = []
    for _ in range(K):
        e.append(sample_cbd(prf(sigma, nctr, 64 * ETA1), ETA1))
        nctr += 1
    shat = [ntt(p) for p in s]
    ehat = [ntt(p) for p in e]
    that = [poly_add(x, y) for x, y in zip(mat_vec(A, shat), ehat)]
    ek = encode_vec(that, 12) + rho
    dk = encode_vec(shat, 12)
    return ek, dk


def kpke_encrypt(ek: bytes, m: bytes, r: bytes) -> bytes:
    that = decode_vec(ek[: DK_PKE_LEN], 12, K)
    rho = ek[DK_PKE_LEN:]
    A = sample_matrix(rho)
    nctr = 0
    y = []
    for _ in range(K):
        y.append(sample_cbd(prf(r, nctr, 64 * ETA1), ETA1))
        nctr += 1
    e1 = []
    for _ in range(K):
        e1.append(sample_cbd(prf(r, nctr, 64 * ETA2), ETA2))
        nctr += 1
    e2 = sample_cbd(prf(r, nctr, 64 * ETA2), ETA2)
    yhat = [ntt(p) for p in y]
    u = [poly_add(intt(p), e) for p, e in zip(matT_vec(A, yhat), e1)]
    mu = decompress_poly(byte_decode(m, 1), 1)
    v = poly_add(poly_add(intt(vec_dot(that, yhat)), e2), mu)
    c1 = encode_vec([compress_poly(p, DU) for p in u], DU)
    c2 = byte_encode(compress_poly(v, DV), DV)
    return c1 + c2


def kpke_decrypt(dk: bytes, c: bytes) -> bytes:
    c1 = c[: 32 * DU * K]
    c2 = c[32 * DU * K :]
    u = [decompress_poly(p, DU) for p in decode_vec(c1, DU, K)]
    v = decompress_poly(byte_decode(c2, DV), DV)
    shat = decode_vec(dk, 12, K)
    w = poly_sub(v, intt(vec_dot(shat, [ntt(p) for p in u])))
    return byte_encode(compress_poly(w, 1), 1)


def mlkem_keygen() -> bytes:
    d = os.urandom(32)
    z = os.urandom(32)
    ek, dk_pke = kpke_keygen(d)
    return dk_pke + ek + H(ek) + z


def _split_dk(dk: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    dk_pke = dk[:DK_PKE_LEN]
    ek = dk[DK_PKE_LEN : DK_PKE_LEN + EK_LEN]
    h = dk[DK_PKE_LEN + EK_LEN : DK_PKE_LEN + EK_LEN + 32]
    z = dk[DK_PKE_LEN + EK_LEN + 32 :]
    return dk_pke, ek, h, z


def mlkem_encaps(ek: bytes) -> tuple[bytes, bytes]:
    if len(ek) != EK_LEN:
        _die("public key has the wrong length")
    t_bytes = ek[:DK_PKE_LEN]
    rebuilt = encode_vec(decode_vec(t_bytes, 12, K), 12)
    if rebuilt != t_bytes:
        _die("public key failed the modulus check")
    m = os.urandom(32)
    Kbar, r = G(m + H(ek))
    c = kpke_encrypt(ek, m, r)
    return Kbar, c


def mlkem_decaps(dk: bytes, c: bytes) -> bytes:
    if len(dk) != DK_LEN or len(c) != CT_LEN:
        _die("key or ciphertext has the wrong length")
    dk_pke, ek, h, z = _split_dk(dk)
    if H(ek) != h:
        _die("secret key failed the hash check")
    m_prime = kpke_decrypt(dk_pke, c)
    K_prime, r_prime = G(m_prime + h)
    c_prime = kpke_encrypt(ek, m_prime, r_prime)
    if hmac.compare_digest(c, c_prime):
        return K_prime
    return J(z + c)


def atomic_write(path: str, data: bytes, mode: int) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".crypt-", dir=directory)
    try:
        os.write(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def pack_key(dk: bytes) -> bytes:
    blob = KEY_MAGIC + bytes([KEY_VER]) + dk
    if len(blob) > KEY_LEN:
        _die("key does not fit in enc.key")
    return blob + b"\x00" * (KEY_LEN - len(blob))


def unpack_key(data: bytes) -> bytes:
    if len(data) != KEY_LEN or data[:8] != KEY_MAGIC:
        _die("not a crypt key file")
    if data[8] != KEY_VER:
        _die("unsupported key version")
    dk = data[9 : 9 + DK_LEN]
    if len(dk) != DK_LEN:
        _die("key file is truncated")
    return dk


def load_or_create_key(path: str, create: bool) -> bytes:
    if os.path.exists(path):
        if not os.path.isfile(path):
            _die("key path is not a file")
        with open(path, "rb") as fh:
            return unpack_key(fh.read())
    if not create:
        _die("key file not found: " + path)
    _log("generating key " + path)
    dk = mlkem_keygen()
    atomic_write(path, pack_key(dk), 0o600)
    print("created key file " + path)
    return dk


def encrypt_file(src: str, key_path: str) -> None:
    if not os.path.isfile(src):
        _die("file not found: " + src)
    if src.endswith(".enc"):
        _die("refusing to encrypt a .enc file")
    dest = src + ".enc"
    if os.path.exists(dest):
        _die("already exists: " + dest)
    dk = load_or_create_key(key_path, create=True)
    _, ek, _, _ = _split_dk(dk)
    shared, kem_ct = mlkem_encaps(ek)
    with open(src, "rb") as fh:
        plaintext = fh.read()
    nonce = os.urandom(NONCE_LEN)
    cipher = AES.new(shared, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    blob = FILE_MAGIC + kem_ct + nonce + tag + ciphertext
    atomic_write(dest, blob, 0o644)
    os.unlink(src)
    _log("encrypted " + src + " -> " + dest)
    print("encrypted " + dest)


def decrypt_file(src: str, key_path: str) -> None:
    if not os.path.isfile(src):
        _die("file not found: " + src)
    if not src.endswith(".enc"):
        _die("not a .enc file")
    dest = src[:-4]
    if dest == "" or dest.endswith("/"):
        _die("bad output name")
    if os.path.exists(dest):
        _die("already exists: " + dest)
    dk = load_or_create_key(key_path, create=False)
    with open(src, "rb") as fh:
        blob = fh.read()
    hdr = 8 + CT_LEN + NONCE_LEN + TAG_LEN
    if len(blob) < hdr or blob[:8] != FILE_MAGIC:
        _die("not a crypt file")
    kem_ct = blob[8 : 8 + CT_LEN]
    nonce = blob[8 + CT_LEN : 8 + CT_LEN + NONCE_LEN]
    tag = blob[8 + CT_LEN + NONCE_LEN : hdr]
    ciphertext = blob[hdr:]
    shared = mlkem_decaps(dk, kem_ct)
    cipher = AES.new(shared, AES.MODE_GCM, nonce=nonce)
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        _die("decryption failed (wrong key or damaged file)")
    atomic_write(dest, plaintext, 0o644)
    os.unlink(src)
    _log("decrypted " + src + " -> " + dest)
    print("decrypted " + dest)


def self_test() -> None:
    f = [i % Q for i in range(N)]
    if intt(ntt(f)) != f:
        _die("NTT round-trip failed")
    dk = mlkem_keygen()
    _, ek, _, _ = _split_dk(dk)
    shared, ct = mlkem_encaps(ek)
    if mlkem_decaps(dk, ct) != shared:
        _die("ML-KEM encaps/decaps mismatch")
    junk = bytes((b ^ 0xFF) for b in ct)
    mlkem_decaps(dk, junk)  # implicit rejection must not crash
    print("self-test ok")


def usage() -> None:
    _die("usage: crypt.py encrypt|decrypt|genkey|test FILE [KEYFILE]", 2)


def main() -> None:
    if len(sys.argv) < 2:
        usage()
    cmd = sys.argv[1]
    if cmd == "test":
        self_test()
        return
    if cmd == "genkey":
        if len(sys.argv) != 3:
            usage()
        path = sys.argv[2]
        if os.path.exists(path):
            _die("already exists: " + path)
        atomic_write(path, pack_key(mlkem_keygen()), 0o600)
        print("created key file " + path)
        return
    if cmd in ("encrypt", "decrypt"):
        if len(sys.argv) != 4:
            usage()
        src, key_path = sys.argv[2], sys.argv[3]
        if cmd == "encrypt":
            encrypt_file(src, key_path)
        else:
            decrypt_file(src, key_path)
        return
    usage()


if __name__ == "__main__":
    main()
