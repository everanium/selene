#!/usr/bin/env python3
"""End-to-end reference implementation and canonical KAT generator for SELENE
(SELENE-1, SELENE-3, SELENE-5).

Algebraic and cryptographic specification:
  - Ring: R_q = Z_3457[X] / (Phi_864(X)), Phi_864(X) = X^288 - X^144 + 1 (n = 288).
  - Prime: q = 3457 = 1 + 4 * 864 = 1 + 2^7 * 3^3 (ZETA_864 = 2401).
  - 288-point NTT:
      Layer 0 (Phi_6 split): X^288 - X^144 + 1 -> (X^144 - zeta^144)(X^144 - zeta^720)
      Layers 1..4 (4 radix-2): 144 -> 72 -> 36 -> 18 -> 9
      Layers 5..6 (2 radix-3): 9 -> 3 -> 1 (omega_3 = zeta^288 = 722)
  - Locked Parameter Sets (uniform CBD_2, 11 Lambda_24 blocks = 264 v-coeffs):
      SELENE-1 (id=1): k=2, eta1=2, eta2=2, du=10, dv=3 -> PK=896 B,  CT=819 B
      SELENE-3 (id=3): k=3, eta1=2, eta2=2, du=10, dv=5 -> PK=1328 B, CT=1245 B
      SELENE-5 (id=5): k=4, eta1=2, eta2=2, du=12, dv=6 -> PK=1760 B, CT=1926 B
    When du == 12 (SELENE-5), u is encoded losslessly as 12-bit unsigned integers
    in [0, 3456] (Encode12(u), zero compression noise c_u = 0) and reduced
    branchlessly on decryption via c - 3457 if c >= 3457 else c; any malformed
    ciphertext with a 12-bit u slot in [3457, 4095] cannot match canonical
    re-encryption output (< 3457) and deterministically triggers implicit rejection.
  - Unified SHAKE256 7-oracle symmetric schedule (zero SHAKE128):
      "SELENE-v1-{G,MAT,CBD,PK,H,KDF,REJ}" || byte(param_id) || ...
  - Zero-padding 33-byte (264-bit) FO message m encoded across 11 M_24 blocks via
    pure arithmetic ((v * 3457 + 2) >> 2) and reconciled via the normative 0-DIV
    pure-int32 Hexacode L_24 CVP decoder.
"""

import argparse
from dataclasses import dataclass
import hashlib
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from leech_cvp import selene_decode_block, selene_encode_block

Q = 3457
N = 288
H = 144
ZETA_864 = 2401  # 7^4 mod 3457, primitive 864-th root of unity
OMEGA_6 = pow(ZETA_864, 144, Q)  # 723: omega_6^2 - omega_6 + 1 == 0 mod 3457
OMEGA_3 = pow(ZETA_864, 288, Q)  # 722: omega_3^2 + omega_3 + 1 == 0 mod 3457
NUM_LEECH_BLOCKS = 11
V_COEFFS = NUM_LEECH_BLOCKS * 24  # 264 transmitted v coefficients
MSG_BYTES = NUM_LEECH_BLOCKS * 3  # 33 bytes = 264 bits (zero padding bits)
SK_SEED_BYTES = 64  # d[32] || z[32]
SS_BYTES = 32
SHAKE256_RATE = 136


@dataclass(frozen=True)
class SeleneParams:
    name: str
    param_id: int
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int

    @property
    def u_poly_bytes(self) -> int:
        return N * self.du // 8

    @property
    def u_total_bytes(self) -> int:
        return self.k * self.u_poly_bytes

    @property
    def v_bytes(self) -> int:
        return V_COEFFS * self.dv // 8

    @property
    def pk_bytes(self) -> int:
        return self.k * (N * 12 // 8) + 32

    @property
    def ct_bytes(self) -> int:
        return self.u_total_bytes + self.v_bytes


SELENE_1 = SeleneParams("SELENE-1", 1, k=2, eta1=2, eta2=2, du=10, dv=3)
SELENE_3 = SeleneParams("SELENE-3", 3, k=3, eta1=2, eta2=2, du=10, dv=5)
SELENE_5 = SeleneParams("SELENE-5", 5, k=4, eta1=2, eta2=2, du=12, dv=6)
ALL_PARAMS = (SELENE_1, SELENE_3, SELENE_5)


# ---------------------------------------------------------------------------
# 1. Exact 288-Point NTT / InvNTT over Z_3457[X] / (X^288 - X^144 + 1)
# ---------------------------------------------------------------------------
def _ntt_negacyclic_power(f: list[int], root: int) -> list[int]:
    """Evaluate degree-<144 polynomial modulo X^144 - ZETA_864^root via 4 radix-2
    layers followed by 2 radix-3 layers.
    """
    a = f[:]
    L = len(a)
    exps = [root]

    step = L
    for _ in range(4):
        half = step // 2
        new_exps = []
        for blk, e in enumerate(exps):
            assert e % 2 == 0
            e_half = e // 2
            w = pow(ZETA_864, e_half, Q)
            base = blk * step
            for j in range(half):
                u = a[base + j]
                v = (a[base + j + half] * w) % Q
                a[base + j] = (u + v) % Q
                a[base + j + half] = (u - v) % Q
            new_exps.append(e_half)
            new_exps.append((e_half + 432) % 864)
        exps = new_exps
        step = half

    w3 = OMEGA_3
    w3_2 = (w3 * w3) % Q
    for _ in range(2):
        third = step // 3
        new_exps = []
        for blk, e in enumerate(exps):
            assert e % 3 == 0
            e_third = e // 3
            r0 = pow(ZETA_864, e_third, Q)
            r1 = (r0 * w3) % Q
            r2 = (r0 * w3_2) % Q
            base = blk * step
            for j in range(third):
                c0 = a[base + j]
                c1 = a[base + j + third]
                c2 = a[base + j + 2 * third]
                t1_0 = (c1 * r0) % Q
                t2_0 = (c2 * ((r0 * r0) % Q)) % Q
                t1_1 = (c1 * r1) % Q
                t2_1 = (c2 * ((r1 * r1) % Q)) % Q
                t1_2 = (c1 * r2) % Q
                t2_2 = (c2 * ((r2 * r2) % Q)) % Q
                a[base + j] = (c0 + t1_0 + t2_0) % Q
                a[base + j + third] = (c0 + t1_1 + t2_1) % Q
                a[base + j + 2 * third] = (c0 + t1_2 + t2_2) % Q
            new_exps.append(e_third)
            new_exps.append((e_third + 288) % 864)
            new_exps.append((e_third + 576) % 864)
        exps = new_exps
        step = third

    return a


def _intt_negacyclic_power(a_in: list[int], root: int) -> list[int]:
    """Exact inverse of _ntt_negacyclic_power (2 radix-3 + 4 radix-2 layers)."""
    schedules = []
    exps = [root]
    for _ in range(4):
        schedules.append((2, exps))
        new_exps = []
        for e in exps:
            eh = e // 2
            new_exps.append(eh)
            new_exps.append((eh + 432) % 864)
        exps = new_exps
    for _ in range(2):
        schedules.append((3, exps))
        new_exps = []
        for e in exps:
            et = e // 3
            new_exps.append(et)
            new_exps.append((et + 288) % 864)
            new_exps.append((et + 576) % 864)
        exps = new_exps

    a = a_in[:]
    inv2 = (Q + 1) // 2
    inv3 = pow(3, Q - 2, Q)
    w3 = OMEGA_3
    w3_inv = (w3 * w3) % Q

    step = 1
    for radix, layer_exps in reversed(schedules):
        if radix == 3:
            third = step
            step *= 3
            for blk, e in enumerate(layer_exps):
                e_third = e // 3
                r0_inv = pow(ZETA_864, (864 - e_third) % 864, Q)
                r0_inv2 = (r0_inv * r0_inv) % Q
                base = blk * step
                for j in range(third):
                    y0 = a[base + j]
                    y1 = a[base + j + third]
                    y2 = a[base + j + 2 * third]
                    c0 = ((y0 + y1 + y2) * inv3) % Q
                    c1 = (((y0 + y1 * w3_inv + y2 * w3) % Q) * inv3 % Q) * r0_inv % Q
                    c2 = (((y0 + y1 * w3 + y2 * w3_inv) % Q) * inv3 % Q) * r0_inv2 % Q
                    a[base + j] = c0
                    a[base + j + third] = c1
                    a[base + j + 2 * third] = c2
        else:
            half = step
            step *= 2
            for blk, e in enumerate(layer_exps):
                e_half = e // 2
                w_inv = pow(ZETA_864, (864 - e_half) % 864, Q)
                base = blk * step
                for j in range(half):
                    y0 = a[base + j]
                    y1 = a[base + j + half]
                    a[base + j] = ((y0 + y1) * inv2) % Q
                    a[base + j + half] = (((y0 - y1) * inv2) % Q) * w_inv % Q
    return a


def ntt(f: list[int]) -> list[int]:
    """Full 288-point NTT over Z_3457[X] / (X^288 - X^144 + 1)."""
    w_a = OMEGA_6  # ZETA_864^144
    w_b = pow(ZETA_864, 720, Q)  # ZETA_864^720 = 1 - omega_6
    lo = [(f[j] + f[j + H] * w_a) % Q for j in range(H)]
    hi = [(f[j] + f[j + H] * w_b) % Q for j in range(H)]
    return _ntt_negacyclic_power(lo, 144) + _ntt_negacyclic_power(hi, 720)


def intt(f_hat: list[int]) -> list[int]:
    """Exact inverse of the 288-point NTT."""
    lo = _intt_negacyclic_power(f_hat[:H], 144)
    hi = _intt_negacyclic_power(f_hat[H:], 720)
    w_a = OMEGA_6
    w_b = pow(ZETA_864, 720, Q)
    inv_diff = pow((w_a - w_b) % Q, Q - 2, Q)
    out = [0] * N
    for j in range(H):
        f1 = ((lo[j] - hi[j]) * inv_diff) % Q
        f0 = (lo[j] - w_a * f1) % Q
        out[j] = f0
        out[j + H] = f1
    return out


def ntt_mul(a_hat: list[int], b_hat: list[int]) -> list[int]:
    """Pointwise multiplication in the 288-slot NTT domain."""
    return [(a_hat[i] * b_hat[i]) % Q for i in range(N)]


def poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(a[i] + b[i]) % Q for i in range(len(a))]


def poly_mul_schoolbook(a: list[int], b: list[int]) -> list[int]:
    """Reference schoolbook multiplication modulo X^288 - X^144 + 1."""
    prod = [0] * (2 * N - 1)
    for i in range(N):
        ai = a[i]
        for j in range(N):
            prod[i + j] = (prod[i + j] + ai * b[j]) % Q
    for deg in range(2 * N - 2, N - 1, -1):
        c = prod[deg]
        if c:
            prod[deg - H] = (prod[deg - H] + c) % Q
            prod[deg - N] = (prod[deg - N] - c) % Q
            prod[deg] = 0
    return prod[:N]


# ---------------------------------------------------------------------------
# 2. Division-Free SplitRank Compress_d / Decompress_d & Lossless Encode12
# ---------------------------------------------------------------------------
SPLITRANK_SHIFT = 36
SPLITRANK_MULT = ((1 << SPLITRANK_SHIFT) + Q - 1) // Q  # 19,878,357 = ceil(2^36 / 3457)


def compress_d_splitrank(x: int, d: int) -> int:
    """Division-free constant-time Compress_d(x) = round(x * 2^d / 3457) mod 2^d
    verified exact for all d in 1..12 and all x in 0..3456.
    """
    num = (x << d) + (Q >> 1)
    q_est = (num * SPLITRANK_MULT) >> SPLITRANK_SHIFT
    rem = num - q_est * Q
    if rem < 0:
        q_est -= 1
    return q_est & ((1 << d) - 1)


def decompress_d(c: int, d: int) -> int:
    """Division-free Decompress_d(c) = round(c * 3457 / 2^d)."""
    return (c * Q + (1 << (d - 1))) >> d


def reduce_u12_branchless(c: int) -> int:
    """Normative branchless mod-3457 reduction for du == 12 unpacked 12-bit slot c in [0, 4095]:
    diff = c - 3457; u_dec = c - (3457 & ~(diff >> 31)).
    """
    diff = c - Q
    mask = 0 if diff < 0 else Q
    return c - mask


# ---------------------------------------------------------------------------
# 3. Bit Packing / Unpacking & Strict < 3457 Public-Key Canonicality
# ---------------------------------------------------------------------------
def pack_bits(vals: list[int], bits: int) -> bytes:
    """Pack a list of `bits`-bit unsigned integers into little-endian bytes."""
    assert (len(vals) * bits) % 8 == 0
    out = bytearray((len(vals) * bits) // 8)
    bit_pos = 0
    for v in vals:
        for b in range(bits):
            if (v >> b) & 1:
                out[bit_pos >> 3] |= 1 << (bit_pos & 7)
            bit_pos += 1
    return bytes(out)


def unpack_bits(data: bytes, count: int, bits: int) -> list[int]:
    """Unpack `count` `bits`-bit unsigned integers from little-endian bytes."""
    assert len(data) * 8 == count * bits
    out = [0] * count
    bit_pos = 0
    for i in range(count):
        v = 0
        for b in range(bits):
            if (data[bit_pos >> 3] >> (bit_pos & 7)) & 1:
                v |= 1 << b
            bit_pos += 1
        out[i] = v
    return out


def encode_pk(t_hat: list[list[int]], rho: bytes) -> bytes:
    parts = [pack_bits(poly, 12) for poly in t_hat]
    parts.append(rho)
    return b"".join(parts)


def decode_pk_strict(pk: bytes, k: int) -> tuple[list[list[int]], bytes]:
    """Decode public key with mandatory constant-time strict < 3457 check across all 288*k slots."""
    poly_bytes = N * 12 // 8  # 432 bytes
    expected_len = k * poly_bytes + 32
    if len(pk) != expected_len:
        raise ValueError(f"invalid public key length: {len(pk)} != {expected_len}")
    t_hat = []
    bad = 0
    for i in range(k):
        coeffs = unpack_bits(pk[i * poly_bytes : (i + 1) * poly_bytes], N, 12)
        for c in coeffs:
            bad |= int(c >= Q)
        t_hat.append(coeffs)
    if bad:
        raise ValueError("non-canonical public key: coefficient >= 3457")
    rho = pk[k * poly_bytes :]
    return t_hat, rho


# ---------------------------------------------------------------------------
# 4. Unified SHAKE256 Sampling: SampleNTT ("SELENE-v1-MAT") & CBD_2 ("SELENE-v1-CBD")
# ---------------------------------------------------------------------------
def sample_ntt(rho: bytes, i: int, j: int, param_id: int) -> list[int]:
    """Rejection-sample a uniform NTT polynomial via continuous SHAKE256 XOF stream
    ("SELENE-v1-MAT" || byte(param_id) || byte(j) || byte(i) || rho[32]).
    """
    xof = hashlib.shake_256(b"SELENE-v1-MAT" + bytes([param_id, j, i]) + rho)
    total_squeezed = 5 * SHAKE256_RATE  # 680 B = 226 triples (452 candidates) + 2 carry bytes
    buf = bytearray(xof.digest(total_squeezed))
    coeffs = []
    idx = 0
    while len(coeffs) < N:
        if idx + 3 > len(buf):
            carry = buf[idx:]
            next_blk = xof.digest(total_squeezed + SHAKE256_RATE)[total_squeezed:]
            total_squeezed += SHAKE256_RATE
            buf = bytearray(carry) + bytearray(next_blk)
            idx = 0
        b0, b1, b2 = buf[idx], buf[idx + 1], buf[idx + 2]
        idx += 3
        d1 = b0 | ((b1 & 0x0F) << 8)
        d2 = (b1 >> 4) | (b2 << 4)
        if d1 < Q:
            coeffs.append(d1)
        if d2 < Q and len(coeffs) < N:
            coeffs.append(d2)
    return coeffs


def sample_cbd2(seed32: bytes, nonce: int, param_id: int) -> list[int]:
    """Constant-time CBD_2 sampler (144 B via SHAKE256 "SELENE-v1-CBD")."""
    assert len(seed32) == 32
    buf = hashlib.shake_256(b"SELENE-v1-CBD" + bytes([param_id, nonce]) + seed32).digest(N // 2)
    coeffs = [0] * N
    for idx in range(N // 2):
        byte = buf[idx]
        a0 = (byte & 1) + ((byte >> 1) & 1)
        b0 = ((byte >> 2) & 1) + ((byte >> 3) & 1)
        coeffs[2 * idx] = (a0 - b0) % Q
        a1 = ((byte >> 4) & 1) + ((byte >> 5) & 1)
        b1 = ((byte >> 6) & 1) + ((byte >> 7) & 1)
        coeffs[2 * idx + 1] = (a1 - b1) % Q
    return coeffs


def expand_matrix_A(
    rho: bytes, k: int, param_id: int, transpose: bool = False
) -> list[list[list[int]]]:
    A = [[None] * k for _ in range(k)]
    for i in range(k):
        for j in range(k):
            A[i][j] = sample_ntt(rho, j if transpose else i, i if transpose else j, param_id)
    return A


# ---------------------------------------------------------------------------
# 5. Zero-Padding 33-Byte (264-Bit) FO Message <-> 11 Leech Blocks
# ---------------------------------------------------------------------------
def encode_message_leech(msg33: bytes) -> list[int]:
    """Encode 33-byte (264-bit) message into 264 Z_3457 coefficients across 11 M_24 blocks."""
    assert len(msg33) == MSG_BYTES
    out = []
    for blk in range(NUM_LEECH_BLOCKS):
        b0, b1, b2 = msg33[3 * blk], msg33[3 * blk + 1], msg33[3 * blk + 2]
        m24 = b0 | (b1 << 8) | (b2 << 16)
        out.extend(selene_encode_block(m24, Q))
    return out


def decode_message_leech(w: list[int]) -> bytes:
    """Decode 264 Z_3457 coefficients via 11 normative 0-DIV int32 Leech CVP blocks -> 33 B."""
    assert len(w) >= V_COEFFS
    out = bytearray(MSG_BYTES)
    for blk in range(NUM_LEECH_BLOCKS):
        m24 = selene_decode_block(w[24 * blk : 24 * (blk + 1)], Q)
        out[3 * blk] = m24 & 0xFF
        out[3 * blk + 1] = (m24 >> 8) & 0xFF
        out[3 * blk + 2] = (m24 >> 16) & 0xFF
    return bytes(out)


# ---------------------------------------------------------------------------
# 6. SELENE CPA-PKE & FO^(not-perp) CCA-KEM (KeyGen, Encaps, Decaps)
# ---------------------------------------------------------------------------
def _pke_keygen(params: SeleneParams, d: bytes) -> tuple[bytes, list[list[int]]]:
    assert len(d) == 32
    g = hashlib.shake_256(b"SELENE-v1-G" + bytes([params.param_id]) + d).digest(64)
    rho, sigma = g[:32], g[32:]
    A = expand_matrix_A(rho, params.k, params.param_id, transpose=False)
    s = [sample_cbd2(sigma, i, params.param_id) for i in range(params.k)]
    e = [sample_cbd2(sigma, params.k + i, params.param_id) for i in range(params.k)]
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = []
    for i in range(params.k):
        acc = e_hat[i][:]
        for j in range(params.k):
            acc = poly_add(acc, ntt_mul(A[i][j], s_hat[j]))
        t_hat.append(acc)
    pk = encode_pk(t_hat, rho)
    return pk, s_hat


def _pke_encrypt(
    params: SeleneParams,
    t_hat: list[list[int]],
    rho: bytes,
    msg33: bytes,
    pke_coins32: bytes,
) -> bytes:
    assert len(msg33) == MSG_BYTES and len(pke_coins32) == 32
    AT = expand_matrix_A(rho, params.k, params.param_id, transpose=True)
    r = [sample_cbd2(pke_coins32, i, params.param_id) for i in range(params.k)]
    e1 = [sample_cbd2(pke_coins32, params.k + i, params.param_id) for i in range(params.k)]
    e2 = sample_cbd2(pke_coins32, 2 * params.k, params.param_id)
    r_hat = [ntt(p) for p in r]

    u_packed = []
    for i in range(params.k):
        acc = [0] * N
        for j in range(params.k):
            acc = poly_add(acc, ntt_mul(AT[i][j], r_hat[j]))
        u_i = poly_add(intt(acc), e1[i])
        if params.du == 12:
            # Lossless 12-bit encoding of u_i in [0, 3456] (Encode12(u_i), c_u == 0)
            u_comp = u_i
        else:
            u_comp = [compress_d_splitrank(c, params.du) for c in u_i]
        u_packed.append(pack_bits(u_comp, params.du))

    v_acc = [0] * N
    for j in range(params.k):
        v_acc = poly_add(v_acc, ntt_mul(t_hat[j], r_hat[j]))
    v_poly = poly_add(intt(v_acc), e2)
    m_enc = encode_message_leech(msg33)
    v_comp = [
        compress_d_splitrank((v_poly[i] + m_enc[i]) % Q, params.dv) for i in range(V_COEFFS)
    ]
    v_packed = pack_bits(v_comp, params.dv)
    return b"".join(u_packed) + v_packed


def _pke_decrypt(params: SeleneParams, s_hat: list[list[int]], ct: bytes) -> bytes:
    assert len(ct) == params.ct_bytes
    u_poly_bytes = params.u_poly_bytes

    u_hat = []
    for i in range(params.k):
        u_comp = unpack_bits(ct[i * u_poly_bytes : (i + 1) * u_poly_bytes], N, params.du)
        if params.du == 12:
            u_dec = [reduce_u12_branchless(c) for c in u_comp]
        else:
            u_dec = [decompress_d(c, params.du) for c in u_comp]
        u_hat.append(ntt(u_dec))

    v_comp = unpack_bits(ct[params.u_total_bytes :], V_COEFFS, params.dv)
    v_dec = [decompress_d(c, params.dv) for c in v_comp]

    su_acc = [0] * N
    for j in range(params.k):
        su_acc = poly_add(su_acc, ntt_mul(s_hat[j], u_hat[j]))
    su = intt(su_acc)

    w = [(v_dec[i] - su[i]) % Q for i in range(V_COEFFS)]
    return decode_message_leech(w)


def keygen(params: SeleneParams, sk_seed64: bytes) -> tuple[bytes, bytes]:
    """SELENE.KeyGen(sk_seed64 = d[32] || z[32]) -> (pk, sk_seed64)."""
    assert len(sk_seed64) == SK_SEED_BYTES
    d = sk_seed64[:32]
    pk, _ = _pke_keygen(params, d)
    return pk, sk_seed64


def encaps(params: SeleneParams, pk: bytes, coins33: bytes) -> tuple[bytes, bytes]:
    """SELENE.EncapsDerand(pk, coins33) -> (ct, ss32) with strict < 3457 PK check."""
    assert len(coins33) == MSG_BYTES
    t_hat, rho = decode_pk_strict(pk, params.k)
    h_pk = hashlib.shake_256(b"SELENE-v1-PK" + bytes([params.param_id]) + pk).digest(32)
    kr = hashlib.shake_256(
        b"SELENE-v1-H" + bytes([params.param_id]) + coins33 + h_pk
    ).digest(64)
    k_bar, pke_coins = kr[:32], kr[32:]
    ct = _pke_encrypt(params, t_hat, rho, coins33, pke_coins)
    ss = hashlib.shake_256(b"SELENE-v1-KDF" + bytes([params.param_id]) + k_bar + ct).digest(
        SS_BYTES
    )
    return ct, ss


def decaps(params: SeleneParams, sk_seed64: bytes, ct: bytes) -> bytes:
    """SELENE.Decaps(sk_seed64, ct) -> ss32 with unconditional FO re-encryption & implicit rejection."""
    assert len(sk_seed64) == SK_SEED_BYTES
    if len(ct) != params.ct_bytes:
        raise ValueError(f"invalid ciphertext length: {len(ct)} != {params.ct_bytes}")
    d, z = sk_seed64[:32], sk_seed64[32:]
    pk, s_hat = _pke_keygen(params, d)
    t_hat, rho = decode_pk_strict(pk, params.k)
    h_pk = hashlib.shake_256(b"SELENE-v1-PK" + bytes([params.param_id]) + pk).digest(32)

    msg_prime = _pke_decrypt(params, s_hat, ct)
    kr_prime = hashlib.shake_256(
        b"SELENE-v1-H" + bytes([params.param_id]) + msg_prime + h_pk
    ).digest(64)
    k_bar_prime, pke_coins_prime = kr_prime[:32], kr_prime[32:]

    ct_prime = _pke_encrypt(params, t_hat, rho, msg_prime, pke_coins_prime)
    ss_ok = hashlib.shake_256(
        b"SELENE-v1-KDF" + bytes([params.param_id]) + k_bar_prime + ct
    ).digest(SS_BYTES)
    ss_rej = hashlib.shake_256(
        b"SELENE-v1-REJ" + bytes([params.param_id]) + z + ct
    ).digest(SS_BYTES)

    diff = 0
    for a, b in zip(ct, ct_prime):
        diff |= a ^ b
    return ss_ok if diff == 0 else ss_rej


# ---------------------------------------------------------------------------
# 7. Six Canonical Deterministic KEM KAT Vectors (2 per category: index 0, 1)
# ---------------------------------------------------------------------------
CANONICAL_KAT_INPUTS = (
    # index 0
    (
        SELENE_1,
        0,
        bytes((0x05 + 0x0D * i) & 0xFF for i in range(64)),
        bytes((0x10 + 0x11 * i) & 0xFF for i in range(33)),
    ),
    (
        SELENE_1,
        1,
        bytes((0x2A + 0x0D * i) & 0xFF for i in range(64)),
        bytes((0x45 + 0x11 * i) & 0xFF for i in range(33)),
    ),
    (
        SELENE_3,
        0,
        bytes((0x05 + 0x0D * i) & 0xFF for i in range(64)),
        bytes((0x18 + 0x11 * i) & 0xFF for i in range(33)),
    ),
    (
        SELENE_3,
        1,
        bytes((0x2A + 0x0D * i) & 0xFF for i in range(64)),
        bytes((0x4D + 0x11 * i) & 0xFF for i in range(33)),
    ),
    (
        SELENE_5,
        0,
        bytes((0x05 + 0x0D * i) & 0xFF for i in range(64)),
        bytes((0x20 + 0x11 * i) & 0xFF for i in range(33)),
    ),
    (
        SELENE_5,
        1,
        bytes((0x2A + 0x0D * i) & 0xFF for i in range(64)),
        bytes((0x55 + 0x11 * i) & 0xFF for i in range(33)),
    ),
)


def make_rejection_probes(params: SeleneParams, ct: bytes) -> tuple[bytes, bytes, bytes]:
    """Construct the 3 canonical FO implicit-rejection probe ciphertexts:
      1. rejU0    : ct[0] ^= 0x01
      2. rejUTrail: ct[u_total_bytes - 1] ^= 0x80 for du < 12;
                    first 12-bit u slot overwritten with non-canonical 3457 (0xD81) for du == 12
      3. rejVTail : ct[len(ct) - 1] ^= 0x01
    """
    c_u0 = bytearray(ct)
    c_u0[0] ^= 0x01

    c_utrail = bytearray(ct)
    if params.du == 12:
        c_utrail[0] = 0x81
        c_utrail[1] = (c_utrail[1] & 0xF0) | 0x0D
    else:
        c_utrail[params.u_total_bytes - 1] ^= 0x80

    c_vtail = bytearray(ct)
    c_vtail[len(ct) - 1] ^= 0x01

    return bytes(c_u0), bytes(c_utrail), bytes(c_vtail)


# ---------------------------------------------------------------------------
# 8. Invariant & Prefix-Freeness Verification Suite
# ---------------------------------------------------------------------------
def exact_binomial_lower_tail_log2(n_trials: int, p_acc: float, target: int = N) -> float:
    lp = math.log(p_acc)
    lq = math.log(1.0 - p_acc)
    log_terms = [
        math.log(math.comb(n_trials, s)) + s * lp + (n_trials - s) * lq for s in range(target)
    ]
    mx = max(log_terms)
    return (mx + math.log(sum(math.exp(lt - mx) for lt in log_terms))) / math.log(2.0)


def verify_oracles_and_invariants() -> tuple[float, float]:
    # 1. Exact SHAKE256 SampleNTT block-overflow tail probabilities (5 blocks = 680 B, 6 blocks = 816 B)
    p_acc = Q / 4096.0
    p5_log2 = exact_binomial_lower_tail_log2(2 * ((5 * SHAKE256_RATE) // 3), p_acc, N)
    p6_log2 = exact_binomial_lower_tail_log2(2 * ((6 * SHAKE256_RATE) // 3), p_acc, N)

    # Verify carry-buffer SampleNTT against continuous single-squeeze SHAKE256 stream
    rho_test = bytes(range(1, 33))
    for params in ALL_PARAMS:
        for i in range(params.k):
            for j in range(params.k):
                got = sample_ntt(rho_test, i, j, params.param_id)
                full = hashlib.shake_256(
                    b"SELENE-v1-MAT" + bytes([params.param_id, j, i]) + rho_test
                ).digest(SHAKE256_RATE * 12)
                ref = []
                pos = 0
                while len(ref) < N:
                    b0, b1, b2 = full[pos], full[pos + 1], full[pos + 2]
                    pos += 3
                    d1 = b0 | ((b1 & 0x0F) << 8)
                    d2 = (b1 >> 4) | (b2 << 4)
                    if d1 < Q:
                        ref.append(d1)
                    if d2 < Q and len(ref) < N:
                        ref.append(d2)
                assert got == ref, "SampleNTT streaming carry mismatch"

    # 2. Pairwise prefix-freeness and non-affinity across all 21 (oracle, param_id) instances
    prefixes = []
    for params in ALL_PARAMS:
        pid = bytes([params.param_id])
        prefixes.extend(
            [
                b"SELENE-v1-G" + pid,
                b"SELENE-v1-MAT" + pid,
                b"SELENE-v1-CBD" + pid,
                b"SELENE-v1-PK" + pid,
                b"SELENE-v1-H" + pid,
                b"SELENE-v1-KDF" + pid,
                b"SELENE-v1-REJ" + pid,
            ]
        )
    assert len(prefixes) == 21
    for a in range(len(prefixes)):
        for b in range(len(prefixes)):
            if a != b:
                assert not prefixes[a].startswith(prefixes[b])
                assert not prefixes[b].startswith(prefixes[a])

    # Non-affinity check on SHAKE256 random oracles (F(a) ^ F(b) ^ F(c) ^ F(a^b^c) != 0)
    rng = random.Random(202607)
    for prefix in prefixes:
        a = rng.randbytes(32)
        b = rng.randbytes(32)
        c = rng.randbytes(32)
        abc = bytes(x ^ y ^ z for x, y, z in zip(a, b, c))
        fa = hashlib.shake_256(prefix + a).digest(32)
        fb = hashlib.shake_256(prefix + b).digest(32)
        fc = hashlib.shake_256(prefix + c).digest(32)
        fabc = hashlib.shake_256(prefix + abc).digest(32)
        xor_sum = bytes(w ^ x ^ y ^ z for w, x, y, z in zip(fa, fb, fc, fabc))
        assert any(xor_sum), f"Oracle {prefix!r} failed non-affinity check"

    # 3. Key/seed slot independence & non-constancy check (d, z, m[32])
    sk_base = bytes((0x11 + 7 * i) & 0xFF for i in range(64))
    m_base = bytes((0x22 + 5 * i) & 0xFF for i in range(33))
    pk0, _ = keygen(SELENE_1, sk_base)
    ct0, ss0 = encaps(SELENE_1, pk0, m_base)
    ct_bad0, _, _ = make_rejection_probes(SELENE_1, ct0)
    rej0 = decaps(SELENE_1, sk_base, ct_bad0)

    # Flipping bit in z[32] must leave pk and honest ss unchanged, while changing ss_rej
    sk_flip_z = bytearray(sk_base)
    sk_flip_z[63] ^= 0x01
    pk_z, _ = keygen(SELENE_1, bytes(sk_flip_z))
    assert pk_z == pk0
    assert decaps(SELENE_1, bytes(sk_flip_z), ct0) == ss0
    assert decaps(SELENE_1, bytes(sk_flip_z), ct_bad0) != rej0

    # Flipping bit 263 (MSB of 33rd byte m[32]) must change ct and ss and round-trip cleanly
    m_flip_33 = bytearray(m_base)
    m_flip_33[32] ^= 0x80
    ct_m33, ss_m33 = encaps(SELENE_1, pk0, bytes(m_flip_33))
    assert ct_m33 != ct0 and ss_m33 != ss0
    assert decaps(SELENE_1, sk_base, ct_m33) == ss_m33

    return p5_log2, p6_log2


def main() -> None:
    parser = argparse.ArgumentParser(description="SELENE reference implementation & canonical KATs")
    parser.add_argument("--quick", action="store_true", help="run fast deterministic subset (< 5s)")
    args = parser.parse_args()

    print("=" * 88)
    print("SELENE — Unified SHAKE256 Reference Implementation & Canonical KEM KAT Suite")
    print("=" * 88)

    rng = random.Random(20261229)

    # 1. 288-point NTT / InvNTT vs schoolbook multiplication mod (X^288 - X^144 + 1)
    n_ntt = 5 if args.quick else 10
    for t in range(n_ntt):
        a = [rng.randrange(Q) for _ in range(N)]
        b = [rng.randrange(Q) for _ in range(N)]
        assert intt(ntt(a)) == a, "NTT round-trip failed"
        c_ntt = intt(ntt_mul(ntt(a), ntt(b)))
        c_ref = poly_mul_schoolbook(a, b)
        assert c_ntt == c_ref, f"NTT mul != schoolbook on trial {t}"
    print(f"[1] 288-point NTT / InvNTT vs schoolbook mod (X^288 - X^144 + 1): {n_ntt}/{n_ntt} PASS")

    # 2. Exhaustive SplitRank Compress_d across ALL d in 1..12 and ALL x in 0..3456 (41,484 inputs)
    checked_comp = 0
    for d in range(1, 13):
        mask = (1 << d) - 1
        for x in range(Q):
            ref = ((x * (1 << d) + Q // 2) // Q) & mask
            got = compress_d_splitrank(x, d)
            assert got == ref, f"SplitRank Compress_{d} mismatch at x={x}: {got} != {ref}"
            checked_comp += 1
    assert checked_comp == 12 * Q
    for c in range(4096):
        assert reduce_u12_branchless(c) == (c - Q if c >= Q else c)
    print(
        f"[2] SplitRank division-free Compress_d (d in 1..12, all 3,457 inputs): {checked_comp:,d}/41,484 PASS"
    )

    # 3. SampleNTT block-tail, 7-oracle prefix-freeness, non-affinity & secret-slot checks
    p5_log2, p6_log2 = verify_oracles_and_invariants()
    print("[3] Unified SHAKE256 7-Oracle Schedule & Crypto Invariant Checks:")
    print(
        f"    SampleNTT overflow tail: Pr[>5 blks (680 B)] = 2^{p5_log2:.4f}, Pr[>6 blks (816 B)] = 2^{p6_log2:.4f}"
    )
    print(
        "    21/21 (oracle, param_id) prefix-freeness, non-affinity, 33-byte m[32] & z[32] sensitivity: PASS"
    )

    # 4. Random KEM round-trips, strict < 3457 PK canonicality & du == 12 non-canonical u rejection
    n_rt = 3 if args.quick else 10
    for params in ALL_PARAMS:
        for trial in range(n_rt):
            s_rand = rng.randbytes(SK_SEED_BYTES)
            m_rand = rng.randbytes(MSG_BYTES)
            pk_r, sk_r = keygen(params, s_rand)
            assert len(pk_r) == params.pk_bytes
            ct_r, ss_e = encaps(params, pk_r, m_rand)
            assert len(ct_r) == params.ct_bytes
            ss_d = decaps(params, sk_r, ct_r)
            assert ss_e == ss_d, f"{params.name} random round-trip {trial} failed"

            # Strict < 3457 PK canonicality rejection at first and last 12-bit coefficient
            if trial == 0:
                for bad_val in (Q, 4095):
                    pk_bad0 = bytearray(pk_r)
                    pk_bad0[0] = bad_val & 0xFF
                    pk_bad0[1] = (pk_bad0[1] & 0xF0) | ((bad_val >> 8) & 0x0F)
                    try:
                        encaps(params, bytes(pk_bad0), m_rand)
                        raise AssertionError("failed to reject non-canonical first PK coeff")
                    except ValueError:
                        pass

                    last_poly_end = params.k * (N * 12 // 8)
                    pk_bad_last = bytearray(pk_r)
                    pk_bad_last[last_poly_end - 2] = (pk_bad_last[last_poly_end - 2] & 0x0F) | (
                        (bad_val & 0x0F) << 4
                    )
                    pk_bad_last[last_poly_end - 1] = (bad_val >> 4) & 0xFF
                    try:
                        encaps(params, bytes(pk_bad_last), m_rand)
                        raise AssertionError("failed to reject non-canonical last PK coeff")
                    except ValueError:
                        pass

    print(
        f"[4] End-to-End KEM Round-Trips ({3 * n_rt}/{3 * n_rt}) & Strict < 3457 PK Canonicality (first/last slot): PASS"
    )

    # 5. Six Canonical Deterministic KEM KAT Vectors + 3 Implicit-Rejection Probes Each
    print("\n[5] Six Canonical Deterministic KEM KAT Vectors (SELENE-1, SELENE-3, SELENE-5 x index 0..1):")
    print("-" * 88)
    for params, idx, sk_seed, coins33 in CANONICAL_KAT_INPUTS:
        assert coins33[32] != 0, "33rd byte of canonical KAT coins must be non-zero"
        pk, sk = keygen(params, sk_seed)
        assert len(pk) == params.pk_bytes and sk == sk_seed
        ct, ss = encaps(params, pk, coins33)
        assert len(ct) == params.ct_bytes
        assert decaps(params, sk, ct) == ss

        pk_sha256 = hashlib.sha256(pk).hexdigest()
        ct_sha256 = hashlib.sha256(ct).hexdigest()

        c_u0, c_utrail, c_vtail = make_rejection_probes(params, ct)
        z = sk[32:]
        rejs = []
        for label, c_bad in (("rejU0", c_u0), ("rejUTrail", c_utrail), ("rejVTail", c_vtail)):
            assert c_bad != ct
            got_rej = decaps(params, sk, c_bad)
            exp_rej = hashlib.shake_256(
                b"SELENE-v1-REJ" + bytes([params.param_id]) + z + c_bad
            ).digest(SS_BYTES)
            assert got_rej == exp_rej, f"{params.name}[{idx}] {label} implicit rejection mismatch"
            assert got_rej != ss
            rejs.append(got_rej.hex())

        print(
            f"KAT {params.name} [index={idx}] (param_id={params.param_id}, PK={params.pk_bytes} B, CT={params.ct_bytes} B):"
        )
        print(f"  skSeed      = {sk_seed.hex()}")
        print(f"  coins       = {coins33.hex()}")
        print(f"  pkSHA256    = {pk_sha256}")
        print(f"  ctSHA256    = {ct_sha256}")
        print(f"  ssHex       = {ss.hex()}")
        print(f"  rejU0Hex    = {rejs[0]}")
        print(f"  rejUTrailHex= {rejs[1]}")
        print(f"  rejVTailHex = {rejs[2]}")
        print("-" * 88)

    print("ALL SELENE REFERENCE & CANONICAL KAT CHECKS PASSED.")


if __name__ == "__main__":
    main()
