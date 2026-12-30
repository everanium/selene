#!/usr/bin/env python3
"""Pure-integer constant-time Leech lattice (Lambda_24 / M_24) encoder and
normative zero-division 32-bit integer Hexacode CVP decoder verification suite.

Constructs and verifies:
  1. Extended binary Golay code G_24[24, 12, 8] via the 4x6 Miracle Octad
     Generator (MOG) and the 64-codeword hexacode H_6 over GF(4): cardinality
     (4,096), weight spectrum (1, 759, 2576, 759, 1), linearity, and Euclidean
     self-duality.
  2. Half-Hadamard Leech lattice M_24 = (1/2) diag(H_2, ..., H_2) L_24 subset Z^24
     with 4*Z^24 subset M_24, quotient index [M_24 : 4*Z^24] = 2^24, minimum
     squared norm 16 (d_min^2 = q^2 on Z_q^24, +6.0206 dB over 1D scalar
     reconciliation), upper-triangular HNF bijection {0,1}^24 <-> M_24 / 4*Z^24,
     coset invariance modulo 4*Z^24, arithmetic-only torus encoding
     ((v * 3457 + 2) >> 2), and non-affinity of noisy torus decoding.
  3. Exhaustive verification of the normative zero-division signed int32
     SplitRank reciprocal qi = ((num + 6914) * 38825 + 3564) >> 29 across all
     41,476 reachable (T_i, m, b) inputs and all 82,969 contiguous numerators in
     [-41484, +41484].
  4. Bit-exact parity across the normative scalar pure-int32 pull-schedule DP
     decoder, simulated 4-lane (NEON), 8-lane (AVX2), and 16-lane (AVX-512)
     SIMD butterfly tree reductions, and the canonical 4,096-codeword
     brute-force CVP decoder on all 5 Voronoi boundary tie KAT vectors, heavy
     synthetic 512-way ties, and random torus targets.
  5. Zero-error decoding inside the Euclidean packing sphere R_pack = q / 2 and
     deterministic fixed-seed Gaussian block-error-rate comparison across 1D
     scalar, E_8 (+3.01 dB), and Lambda_24 (+6.02 dB).
"""

import argparse
from collections import Counter
import math
import random
import numpy as np

Q = 3457
TWO_Q = 6914
FOUR_Q = 13828
# Saturated int32 sentinel: exceeds worst valid 24-coord cost 108 * q^2 = 1,290,691,692,
# while INF_I32 + max single-column addition (< 32 * q^2) = 1,858,822,176 < 2^31 - 1.
INF_I32 = 0x58000000


# ---------------------------------------------------------------------------
# 1. GF(4) & Hexacode H_6 (64 codewords over GF(4)^6, d_min = 4)
# ---------------------------------------------------------------------------
GF4_MUL = (
    (0, 0, 0, 0),
    (0, 1, 2, 3),
    (0, 2, 3, 1),
    (0, 3, 1, 2),
)

G_H6 = (
    (1, 0, 0, 1, 2, 3),
    (0, 1, 0, 1, 3, 2),
    (0, 0, 1, 1, 1, 1),
)

H6_CODEWORDS = tuple(
    tuple(
        GF4_MUL[a][G_H6[0][j]] ^ GF4_MUL[b][G_H6[1][j]] ^ GF4_MUL[c][G_H6[2][j]]
        for j in range(6)
    )
    for a in range(4)
    for b in range(4)
    for c in range(4)
)


def _build_mog_columns():
    """Build 4x2x2 MOG column pattern table ordered by top bit b0 in (0, 1)."""
    tbl = [[None, None] for _ in range(4)]
    for s in range(4):
        for p in range(2):
            pair = []
            for col in range(16):
                b0 = (col >> 0) & 1
                b1 = (col >> 1) & 1
                b2 = (col >> 2) & 1
                b3 = (col >> 3) & 1
                if (b0 ^ b1 ^ b2 ^ b3) == p and (b1 ^ (b2 * 2) ^ (b3 * 3)) == s:
                    pair.append(col)
            pair.sort(key=lambda c: c & 1)
            assert len(pair) == 2 and (pair[0] & 1) == 0 and (pair[1] & 1) == 1
            tbl[s][p] = (pair[0], pair[1])
    return tuple(tuple(row) for row in tbl)


MOG_COLS = _build_mog_columns()


def build_G24_codewords() -> tuple[int, ...]:
    """Construct all 4,096 extended binary Golay codewords via the MOG."""
    cws = []
    for p_col in (0, 1):
        for h in H6_CODEWORDS:
            opts = [MOG_COLS[h[j]][p_col] for j in range(6)]
            for mask in range(64):
                if (mask.bit_count() & 1) == p_col:
                    cw = 0
                    for j in range(6):
                        cw |= opts[j][(mask >> j) & 1] << (4 * j)
                    cws.append(cw)
    return tuple(cws)


G24_CODEWORDS = build_G24_codewords()
_G24_SET = frozenset(G24_CODEWORDS)


# ---------------------------------------------------------------------------
# 2. Half-Hadamard Leech Lattice M_24 = (1/2) diag(H_2) L_24 & HNF Bijection
# ---------------------------------------------------------------------------
def L24_to_M24(x: list[int] | tuple[int, ...]) -> list[int]:
    """Exact integer map L_24 -> M_24: y_(2k) = (x_(2k)+x_(2k+1))/2, y_(2k+1) = (x_(2k)-x_(2k+1))/2."""
    y = [0] * 24
    for k in range(12):
        a, b = x[2 * k], x[2 * k + 1]
        y[2 * k] = (a + b) >> 1
        y[2 * k + 1] = (a - b) >> 1
    return y


def M24_to_L24(y: list[int] | tuple[int, ...]) -> list[int]:
    """Exact integer inverse map M_24 -> L_24: x_(2k) = y_(2k)+y_(2k+1), x_(2k+1) = y_(2k)-y_(2k+1)."""
    x = [0] * 24
    for k in range(12):
        a, b = y[2 * k], y[2 * k + 1]
        x[2 * k] = a + b
        x[2 * k + 1] = a - b
    return x


def is_in_L24(x: list[int] | tuple[int, ...]) -> bool:
    """Verify membership of an integer 24-vector x in L_24 = sqrt(8) * Lambda_24."""
    m = x[0] & 1
    if any((v & 1) != m for v in x):
        return False
    c_bits = 0
    z_sum = 0
    for i, v in enumerate(x):
        t = (v - m) >> 1
        ci = t & 1
        zi = (t - ci) >> 1
        c_bits |= ci << i
        z_sum += zi
    if (z_sum & 1) != m:
        return False
    return c_bits in _G24_SET


def _build_M24_hnf_basis():
    basis = []
    pivots = []
    for cw in G24_CODEWORDS:
        if cw == 0:
            continue
        r = [(cw >> i) & 1 for i in range(24)]
        for b, p in zip(basis, pivots):
            if r[p]:
                r = [r[i] ^ b[i] for i in range(24)]
        nz = [i for i, v in enumerate(r) if v]
        if nz:
            basis.append(r)
            pivots.append(nz[0])
            if len(basis) == 12:
                break
    for i in range(12):
        for j in range(12):
            if i != j and basis[j][pivots[i]]:
                basis[j] = [basis[j][k] ^ basis[i][k] for k in range(24)]

    gens_L = [[2 * v for v in r] for r in basis]
    for i in range(1, 24):
        v = [0] * 24
        v[0] = 4
        v[i] = 4
        gens_L.append(v)
    v8 = [0] * 24
    v8[0] = 8
    gens_L.append(v8)
    v_odd = [1] * 24
    v_odd[0] += 4
    gens_L.append(v_odd)

    M = [L24_to_M24(x) for x in gens_L]
    m_rows, n_cols = len(M), 24
    r = 0
    for c in range(n_cols):
        while True:
            nz = [i for i in range(r, m_rows) if M[i][c] != 0]
            if not nz:
                break
            p = min(nz, key=lambda i: abs(M[i][c]))
            M[r], M[p] = M[p], M[r]
            if M[r][c] < 0:
                M[r] = [-x for x in M[r]]
            changed = False
            for i in range(r + 1, m_rows):
                if M[i][c] != 0:
                    q_div = M[i][c] // M[r][c]
                    M[i] = [M[i][j] - q_div * M[r][j] for j in range(n_cols)]
                    changed = True
            if not changed:
                break
        if M[r][c] != 0:
            for i in range(r):
                q_div = M[i][c] // M[r][c]
                M[i] = [M[i][j] - q_div * M[r][j] for j in range(n_cols)]
            r += 1
            if r == n_cols:
                break
    B = [row[:] for row in M[:24]]
    B_mod4 = tuple(tuple(v & 3 for v in row) for row in B)
    diag = tuple(B[i][i] for i in range(24))
    return B, B_mod4, diag


B_M24, B_M24_MOD4, B_M24_DIAG = _build_M24_hnf_basis()

M24_BIT_SPEC = tuple(
    (i, 2 if d == 1 else (1 if d == 2 else 0))
    for i, d in enumerate(B_M24_DIAG)
    if d < 4
)
assert sum(bits for _, bits in M24_BIT_SPEC) == 24


def encode_m24_bits(msg24: int) -> list[int]:
    """Constant-time bijection {0, 1}^24 -> M_24 / 4*Z^24 ({0, 1, 2, 3}^24)."""
    y = [0] * 24
    shift = 0
    for row_idx, nbits in M24_BIT_SPEC:
        mask = (1 << nbits) - 1
        coeff = (msg24 >> shift) & mask
        shift += nbits
        row = B_M24_MOD4[row_idx]
        for j in range(row_idx, 24):
            y[j] = (y[j] + coeff * row[j]) & 3
    return y


def decode_m24_bits(y: list[int]) -> int:
    """Constant-time inverse bijection M_24 / 4*Z^24 -> {0, 1}^24 via shifts only."""
    r = [v & 3 for v in y]
    msg24 = 0
    shift = 0
    for row_idx, nbits in M24_BIT_SPEC:
        coeff = (r[row_idx] >> (2 - nbits)) & ((1 << nbits) - 1)
        msg24 |= coeff << shift
        shift += nbits
        row = B_M24_MOD4[row_idx]
        for j in range(row_idx, 24):
            r[j] = (r[j] - coeff * row[j]) & 3
    return msg24


# ---------------------------------------------------------------------------
# 3. Normative Zero-DIV Pure-int32 Hexacode L_24 CVP Decoder
# ---------------------------------------------------------------------------
def zero_div_qi_int32(num: int) -> int:
    """Normative zero-division signed int32 SplitRank reciprocal for q = 3457:
      qi = floor((num + 6914) / 13828) = ((num + 6914) * 38825 + 3564) >> 29.
    Exact across all num in [-41484, +41484] (reachable range [-24195, +27648]),
    with intermediate signed product strictly within [-1.61e9, +1.88e9] (< 2^31 - 1).
    """
    val = (num + TWO_Q) * 38825 + 3564
    assert -(1 << 31) <= val < (1 << 31)
    return val >> 29


def w_to_T(w: list[int]) -> list[int]:
    """Map torus block w in Z_q^24 to integer L_24 target T in Z^24."""
    T = [0] * 24
    for k in range(12):
        a, b = w[2 * k], w[2 * k + 1]
        T[2 * k] = 4 * (a + b)
        T[2 * k + 1] = 4 * (a - b)
    return T


def _enumerate_512_dp_candidates(T: list[int]):
    """Run the normative pull-schedule 4-state DP for all 512 (m, p_col, h_idx, used_flip)
    lanes, returning (candidates_512, per_m_coord_tables) where each candidate is
    (cost_i32, cand_id, (m, cw, flip_idx)).
    """
    candidates = []
    coord_tables = {}

    for m in (0, 1):
        d0, d1 = [0] * 24, [0] * 24
        del0, del1 = [0] * 24, [0] * 24
        q0, q1 = [0] * 24, [0] * 24
        s0, s1 = [0] * 24, [0] * 24

        for i in range(24):
            ti = T[i] - m * Q
            for b in (0, 1):
                num = ti - 2 * b * Q
                qi = zero_div_qi_int32(num)
                diff = ti - (2 * b + 4 * qi) * Q
                di = diff * diff
                # Branchless sign: 1 | (diff >> 31) in two's complement
                si = 1 if diff >= 0 else -1
                diff2 = diff - si * FOUR_Q
                delta = diff2 * diff2 - di
                if b == 0:
                    d0[i], del0[i], q0[i], s0[i] = di, delta, qi, si
                else:
                    d1[i], del1[i], q1[i], s1[i] = di, delta, qi, si

        coord_tables[m] = (q0, q1, s0, s1)

        col_cost = [[0] * 16 for _ in range(6)]
        col_zpar = [[0] * 16 for _ in range(6)]
        col_mindel = [[0] * 16 for _ in range(6)]
        col_minidx = [[0] * 16 for _ in range(6)]

        for j in range(6):
            base = 4 * j
            for pat in range(16):
                c_sum = 0
                zp = 0
                md = INF_I32
                mi = 0
                for r in range(4):
                    idx = base + r
                    bit = (pat >> r) & 1
                    di = d1[idx] if bit else d0[idx]
                    deli = del1[idx] if bit else del0[idx]
                    qi = q1[idx] if bit else q0[idx]
                    c_sum += di
                    zp ^= qi & 1
                    if deli < md:  # strict <: lowest row r in 0..3 wins ties
                        md = deli
                        mi = r
                col_cost[j][pat] = c_sum
                col_zpar[j][pat] = zp
                col_mindel[j][pat] = md
                col_minidx[j][pat] = mi

        for p_col in (0, 1):
            for h_idx, h in enumerate(H6_CODEWORDS):
                dp0 = [0, INF_I32, INF_I32, INF_I32]
                dp1 = [INF_I32, INF_I32, INF_I32, INF_I32]
                cw0 = [0, 0, 0, 0]
                cw1 = [0, 0, 0, 0]
                fl1 = [-1, -1, -1, -1]

                for j in range(6):
                    pat0, pat1 = MOG_COLS[h[j]][p_col]
                    c_a = col_cost[j][pat0]
                    z_a = col_zpar[j][pat0]
                    md_a = col_mindel[j][pat0]
                    mi_a = 4 * j + col_minidx[j][pat0]
                    c_b = col_cost[j][pat1]
                    z_b = col_zpar[j][pat1]
                    md_b = col_mindel[j][pat1]
                    mi_b = 4 * j + col_minidx[j][pat1]
                    sh = 4 * j

                    ndp0 = [INF_I32] * 4
                    ndp1 = [INF_I32] * 4
                    ncw0 = [0] * 4
                    ncw1 = [0] * 4
                    nfl1 = [-1] * 4

                    for dst in range(4):
                        tp = dst >> 1
                        zp = dst & 1
                        s_a0 = (tp << 1) | (zp ^ z_a)
                        s_b0 = ((tp ^ 1) << 1) | (zp ^ z_b)

                        assert dp0[s_a0] + c_a < (1 << 31)
                        assert dp0[s_b0] + c_b < (1 << 31)
                        va = min(INF_I32, dp0[s_a0] + c_a)
                        vb = min(INF_I32, dp0[s_b0] + c_b)
                        if vb < va:
                            ndp0[dst] = vb
                            ncw0[dst] = cw0[s_b0] | (pat1 << sh)
                        else:
                            ndp0[dst] = va
                            ncw0[dst] = cw0[s_a0] | (pat0 << sh)

                        s_af = s_a0 ^ 1
                        s_bf = s_b0 ^ 1
                        assert dp1[s_a0] + c_a < (1 << 31)
                        assert dp0[s_af] + c_a + md_a < (1 << 31)
                        assert dp1[s_b0] + c_b < (1 << 31)
                        assert dp0[s_bf] + c_b + md_b < (1 << 31)
                        cands = (
                            (min(INF_I32, dp1[s_a0] + c_a), cw1[s_a0] | (pat0 << sh), fl1[s_a0]),
                            (min(INF_I32, dp0[s_af] + c_a + md_a), cw0[s_af] | (pat0 << sh), mi_a),
                            (min(INF_I32, dp1[s_b0] + c_b), cw1[s_b0] | (pat1 << sh), fl1[s_b0]),
                            (min(INF_I32, dp0[s_bf] + c_b + md_b), cw0[s_bf] | (pat1 << sh), mi_b),
                        )
                        best_u, best_w, best_f = cands[0]
                        for u_c, w_c, f_c in cands[1:]:
                            if u_c < best_u:
                                best_u, best_w, best_f = u_c, w_c, f_c
                        ndp1[dst], ncw1[dst], nfl1[dst] = best_u, best_w, best_f

                    dp0, dp1, cw0, cw1, fl1 = ndp0, ndp1, ncw0, ncw1, nfl1

                final_st = (p_col << 1) | m
                cid0 = (m << 8) | (p_col << 7) | (h_idx << 1) | 0
                cid1 = (m << 8) | (p_col << 7) | (h_idx << 1) | 1
                candidates.append((dp0[final_st], cid0, (m, cw0[final_st], -1)))
                candidates.append((dp1[final_st], cid1, (m, cw1[final_st], fl1[final_st])))

    return candidates, coord_tables


def _reconstruct_L24_point(payload: tuple[int, int, int], coord_tables: dict) -> list[int]:
    best_m, best_cw, best_flip = payload
    q0, q1, s0, s1 = coord_tables[best_m]
    best_x = [0] * 24
    for i in range(24):
        bit = (best_cw >> i) & 1
        qi = q1[i] if bit else q0[i]
        si = s1[i] if bit else s0[i]
        if i == best_flip:
            qi += si
        best_x[i] = best_m + 2 * bit + 4 * qi
    return best_x


def leech_l24_cvp_normative_scalar(T: list[int]) -> tuple[list[int], int, int]:
    """Normative branchless constant-time pure-int32 Hexacode L_24 CVP decoder.

    Selects the unique global minimum under the total lexicographic order on
    (dist2, cand_id), where cand_id = (m << 8) | (p_col << 7) | (h_idx << 1) | used_flip.
    """
    candidates, coord_tables = _enumerate_512_dp_candidates(T)
    best_dist = INF_I32
    best_id = 999
    best_payload = (0, 0, -1)
    for cost_f, cid, payload in candidates:
        if (cost_f < best_dist) or (cost_f == best_dist and cid < best_id):
            best_dist = cost_f
            best_id = cid
            best_payload = payload
    return _reconstruct_L24_point(best_payload, coord_tables), best_dist, best_id


def simulate_simd_butterfly_reduction(candidates: list, lanes: int):
    """Simulate a `lanes`-wide (4-lane NEON, 8-lane AVX2, 16-lane AVX-512) vector
    pass and horizontal butterfly fold using the associative comparator
    (cost_b < cost_a) | ((cost_b == cost_a) & (id_b < id_a)).
    """
    assert len(candidates) % lanes == 0
    acc = list(candidates[:lanes])

    def pick_better(a, b):
        take_b = (b[0] < a[0]) or (b[0] == a[0] and b[1] < a[1])
        return b if take_b else a

    for base in range(lanes, len(candidates), lanes):
        chunk = candidates[base : base + lanes]
        acc = [pick_better(acc[lane], chunk[lane]) for lane in range(lanes)]

    width = lanes
    while width > 1:
        half = width // 2
        acc = [pick_better(acc[lane], acc[lane + half]) for lane in range(half)]
        width = half
    return acc[0]


def leech_l24_cvp_normative_simd(T: list[int], lanes: int) -> tuple[list[int], int, int]:
    """Simulated `lanes`-wide SIMD tree-reduced Hexacode L_24 CVP decoder."""
    candidates, coord_tables = _enumerate_512_dp_candidates(T)
    best_dist, best_id, best_payload = simulate_simd_butterfly_reduction(candidates, lanes)
    return _reconstruct_L24_point(best_payload, coord_tables), best_dist, best_id


def leech_l24_cvp_bruteforce_canonical(T: list[int]) -> tuple[list[int], int, int]:
    """Canonical brute-force CVP decoder over all 4,096 Golay codewords x 2 parities,
    ordered lexicographically by (dist2, cand_id, mask, flip_coord).
    """
    best_key = (INF_I32, 999, 999, 999)
    best_x = [0] * 24

    for m in (0, 1):
        d_arr = [[0, 0] for _ in range(24)]
        del_arr = [[0, 0] for _ in range(24)]
        q_arr = [[0, 0] for _ in range(24)]
        s_arr = [[0, 0] for _ in range(24)]
        for i in range(24):
            ti = T[i] - m * Q
            for b in (0, 1):
                qi = zero_div_qi_int32(ti - 2 * b * Q)
                diff = ti - (2 * b + 4 * qi) * Q
                di = diff * diff
                si = 1 if diff >= 0 else -1
                diff2 = diff - si * FOUR_Q
                d_arr[i][b] = di
                del_arr[i][b] = diff2 * diff2 - di
                q_arr[i][b] = qi
                s_arr[i][b] = si

        for p_col in (0, 1):
            for h_idx, h in enumerate(H6_CODEWORDS):
                opts = [MOG_COLS[h[j]][p_col] for j in range(6)]
                for mask in range(64):
                    if (mask.bit_count() & 1) != p_col:
                        continue
                    cw = 0
                    for j in range(6):
                        cw |= opts[j][(mask >> j) & 1] << (4 * j)
                    c_sum = 0
                    zp = 0
                    for i in range(24):
                        bit = (cw >> i) & 1
                        c_sum += d_arr[i][bit]
                        zp ^= q_arr[i][bit] & 1
                    if zp == m:
                        cid = (m << 8) | (p_col << 7) | (h_idx << 1) | 0
                        key = (c_sum, cid, mask, -1)
                        if key < best_key:
                            best_key = key
                            best_x = [
                                m + 2 * ((cw >> r) & 1) + 4 * q_arr[r][(cw >> r) & 1]
                                for r in range(24)
                            ]
                    else:
                        cid = (m << 8) | (p_col << 7) | (h_idx << 1) | 1
                        for i in range(24):
                            bit = (cw >> i) & 1
                            cost = c_sum + del_arr[i][bit]
                            key = (cost, cid, mask, i)
                            if key < best_key:
                                best_key = key
                                xc = [
                                    m + 2 * ((cw >> r) & 1) + 4 * q_arr[r][(cw >> r) & 1]
                                    for r in range(24)
                                ]
                                xc[i] += 4 * s_arr[i][bit]
                                best_x = xc
    return best_x, best_key[0], best_key[1]


# ---------------------------------------------------------------------------
# 4. SELENE Arithmetic Torus Encoder & Normative Block Decoder on Z_3457^24
# ---------------------------------------------------------------------------
def selene_encode_block(msg24: int, q: int = Q) -> list[int]:
    """Encode a 24-bit integer into Z_q^24 via pure arithmetic ((v * q + 2) >> 2)
    mapping {0, 1, 2, 3} -> {0, 864, 1729, 2593} for q = 3457 (zero LUT).
    """
    y = encode_m24_bits(msg24)
    return [((v * q + 2) >> 2) for v in y]


def selene_decode_block(w: list[int], q: int = Q) -> int:
    """Normative zero-division pure-int32 Leech CVP reconciliation on Z_3457^24."""
    assert q == Q, f"Normative int32 SplitRank reciprocal is specialized to q={Q}"
    T = w_to_T(w)
    x_best, _, _ = leech_l24_cvp_normative_scalar(T)
    y_best = L24_to_M24(x_best)
    return decode_m24_bits(y_best)


# Canonical 5 Voronoi boundary tie KAT vectors:
VORONOI_TIE_KATS = (
    ("w_tie_24way", [864, 0] * 12, 0x8852DB, 257, 191185952),
    ("w_tie_3way", [864] * 24, 0x001000, 4, 191103008),
    ("w_tie_antipodal_facet", [864, 0, 864, 0, 864, 0, 865, 0] + [0] * 16, 0x000000, 0, 95606816),
    ("w_tie_cross_parity", [1296, 864, 2161, 1729] + [432, 0] * 10, 0x7E002A, 0, 95606816),
    (
        "w_tie_crosscol_zflip",
        [0] * 10 + [1929, 200, 0, 0, 1929, 200, 0, 0, 1729, 0, 0, 0, 3456, 1729],
        0x490000,
        3,
        152041536,
    ),
)


# ---------------------------------------------------------------------------
# 5. Comparison Baselines: 1D Scalar & E_8 Lattice Decoders
# ---------------------------------------------------------------------------
def decode_1d_block(e: np.ndarray, q: float) -> bool:
    """Return True if 1D scalar reconciliation fails on any of 24 coordinates."""
    return bool(np.any(np.abs(e) >= q / 4.0))


def decode_e8_block(e: np.ndarray, q: float) -> bool:
    """Exact E_8 CVP decoder across 3 independent 8-coordinate blocks (+3.01 dB)."""
    for blk in range(3):
        u = (2.0 / q) * e[8 * blk : 8 * (blk + 1)]
        f0 = np.rint(u)
        if int(np.sum(f0)) % 2 != 0:
            idx = int(np.argmax(np.abs(u - f0)))
            f0[idx] += 1.0 if u[idx] >= f0[idx] else -1.0
        d0 = float(np.sum((u - f0) ** 2))

        u1 = u - 0.5
        f1 = np.rint(u1)
        if int(np.sum(f1)) % 2 != 0:
            idx = int(np.argmax(np.abs(u1 - f1)))
            f1[idx] += 1.0 if u1[idx] >= f1[idx] else -1.0
        f1 = f1 + 0.5
        d1 = float(np.sum((u - f1) ** 2))

        v = f0 if d0 <= d1 else f1
        vh = v / 2.0
        is_int = np.all(np.abs(vh - np.rint(vh)) < 1e-9) and (int(np.sum(np.rint(vh))) % 2 == 0)
        is_half = np.all(np.abs(vh - 0.5 - np.rint(vh - 0.5)) < 1e-9) and (
            int(np.sum(np.rint(vh - 0.5))) % 2 == 0
        )
        if not (is_int or is_half):
            return True
    return False


# ---------------------------------------------------------------------------
# 6. Deterministic Verification Suite
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="SELENE Leech lattice CVP verification suite")
    parser.add_argument("--quick", action="store_true", help="run fast deterministic subset (< 5s)")
    args = parser.parse_args()

    print("=" * 82)
    print("SELENE — Leech Lattice (Lambda_24 / M_24) Normative 0-DIV int32 CVP Verification")
    print("=" * 82)

    # 1. Golay code G_24[24,12,8] weight spectrum, linearity, and Euclidean self-duality
    wt_dist = sorted(Counter(cw.bit_count() for cw in G24_CODEWORDS).items())
    print("[1] G_24[24,12,8] MOG/Hexacode construction:")
    print(f"    |H_6| = {len(H6_CODEWORDS)}, |G_24| = {len(G24_CODEWORDS)}")
    print(f"    Weight distribution: {wt_dist}")
    assert len(G24_CODEWORDS) == 4096
    assert wt_dist == [(0, 1), (8, 759), (12, 2576), (16, 759), (24, 1)]

    rng = random.Random(2026)
    n_lin = 1000 if args.quick else 5000
    for _ in range(n_lin):
        c1 = rng.choice(G24_CODEWORDS)
        c2 = rng.choice(G24_CODEWORDS)
        assert (c1 ^ c2) in _G24_SET, "G_24 linearity violation"
        assert ((c1 & c2).bit_count() & 1) == 0, "G_24 Euclidean self-duality violation"
    print(f"    Linearity & Euclidean self-duality ({n_lin} random pairs): PASS")

    # 2. Half-Hadamard Leech lattice M_24 bijection, 4*Z^24 coset invariance & non-affinity
    print("\n[2] Half-Hadamard Leech lattice M_24 = (1/2) diag(H_2) L_24:")
    print(f"    HNF diagonal: {list(B_M24_DIAG)}")
    det_m24 = math.prod(B_M24_DIAG)
    print(f"    det(M_24) = {det_m24} = 2^{int(round(math.log2(det_m24)))}, [M_24 : 4*Z^24] = 2^24")
    constellation = [((v * Q + 2) >> 2) for v in range(4)]
    assert constellation == [0, 864, 1729, 2593]
    print(f"    Arithmetic constellation ((v * 3457 + 2) >> 2): {constellation} (0 LUTs)")

    n_bij = 2000 if args.quick else 10000
    test_msgs = [0, 1, (1 << 24) - 1, 0xAAAAAA, 0x555555] + [
        rng.randrange(1 << 24) for _ in range(n_bij)
    ]
    for m24 in test_msgs:
        y = encode_m24_bits(m24)
        assert is_in_L24(M24_to_L24(y)), f"Encoded y not in M_24 for msg={m24}"
        assert decode_m24_bits(y) == m24, f"Bijection failed for msg={m24}"
        y_coset = [y[j] + 4 * rng.randint(-5, 5) for j in range(24)]
        assert decode_m24_bits(y_coset) == m24, "4*Z^24 coset invariance failed"

    # Non-affinity check on torus reconciliation selene_decode_block:
    non_affine_hits = 0
    for _ in range(64):
        wa = [rng.randrange(Q) for _ in range(24)]
        wb = [rng.randrange(Q) for _ in range(24)]
        wc = [rng.randrange(Q) for _ in range(24)]
        w_abc = [(wa[i] + wb[i] - wc[i]) % Q for i in range(24)]
        da = selene_decode_block(wa, Q)
        db = selene_decode_block(wb, Q)
        dc = selene_decode_block(wc, Q)
        d_abc = selene_decode_block(w_abc, Q)
        if (da ^ db ^ dc ^ d_abc) != 0:
            non_affine_hits += 1
    assert non_affine_hits > 0, "Torus CVP decoder unexpectedly affine"
    print(
        f"    Bijection & 4*Z^24 coset check ({len(test_msgs)} tests) + non-affinity ({non_affine_hits}/64): PASS"
    )

    # 3. Exhaustive 0-DIV int32 SplitRank reciprocal verification
    reachable_checked = 0
    for ti in range(-4 * (Q - 1), 8 * (Q - 1) + 1, 4):
        for mb in range(4):
            num = ti - mb * Q
            ref = (2 * num + FOUR_Q) // (2 * FOUR_Q)
            got = zero_div_qi_int32(num)
            assert got == ref, f"0-DIV qi mismatch at ti={ti}, mb={mb}: {got} != {ref}"
            reachable_checked += 1
    assert reachable_checked == 41476

    contiguous_checked = 0
    for num in range(-12 * Q, 12 * Q + 1):
        ref = (2 * num + FOUR_Q) // (2 * FOUR_Q)
        got = zero_div_qi_int32(num)
        assert got == ref, f"0-DIV qi contiguous mismatch at num={num}: {got} != {ref}"
        contiguous_checked += 1
    assert contiguous_checked == 82969
    print("\n[3] Exhaustive Normative 0-DIV int32 SplitRank Reciprocal Verification:")
    print(f"    qi = ((num + 6914) * 38825 + 3564) >> 29, INF_I32 = 0x{INF_I32:08X}")
    print(
        f"    {reachable_checked}/41,476 reachable (T_i, m, b) inputs & {contiguous_checked}/82,969 contiguous numerators: PASS"
    )

    # 4. Canonical Voronoi tie KATs & Scalar vs NEON-4 / AVX2-8 / AVX512-16 vs Brute-Force Parity
    print("\n[4] Normative Scalar vs SIMD (4/8/16-lane) vs Canonical 4,096-CW Brute-Force Parity:")
    for name, w_vec, exp_msg24, exp_cid, exp_dist2 in VORONOI_TIE_KATS:
        T = w_to_T(w_vec)
        x_sc, d_sc, id_sc = leech_l24_cvp_normative_scalar(T)
        x_bf, d_bf, id_bf = leech_l24_cvp_bruteforce_canonical(T)
        assert is_in_L24(x_sc)
        assert (x_sc, d_sc, id_sc) == (x_bf, d_bf, id_bf), f"Brute-force mismatch on {name}"
        for lanes in (4, 8, 16):
            x_sm, d_sm, id_sm = leech_l24_cvp_normative_simd(T, lanes)
            assert (x_sm, d_sm, id_sm) == (x_sc, d_sc, id_sc), f"SIMD-{lanes} mismatch on {name}"
        msg_got = decode_m24_bits(L24_to_M24(x_sc))
        assert msg_got == exp_msg24 and id_sc == exp_cid and d_sc == exp_dist2, (
            f"Tie KAT mismatch on {name}: got (0x{msg_got:06x}, {id_sc}, {d_sc}) "
            f"!= expected (0x{exp_msg24:06x}, {exp_cid}, {exp_dist2})"
        )
        assert selene_decode_block(w_vec, Q) == exp_msg24
        print(
            f"    [KAT PASS] {name:22s}: dist2={d_sc:9d} | cand_id={id_sc:3d} | msg24=0x{msg_got:06x}"
        )

    n_bf = 5 if args.quick else 100
    rng_cvp = random.Random(20261230)
    for trial in range(n_bf):
        w_rand = [rng_cvp.randrange(Q) for _ in range(24)]
        T = w_to_T(w_rand)
        cands_t, tables_t = _enumerate_512_dp_candidates(T)
        best_sc = min(cands_t, key=lambda c: (c[0], c[1]))
        x_sc = _reconstruct_L24_point(best_sc[2], tables_t)
        d_sc, id_sc = best_sc[0], best_sc[1]
        x_bf, d_bf, id_bf = leech_l24_cvp_bruteforce_canonical(T)
        assert is_in_L24(x_sc)
        assert d_sc == sum((T[i] - Q * x_sc[i]) ** 2 for i in range(24))
        assert (x_sc, d_sc, id_sc) == (x_bf, d_bf, id_bf), f"Random trial {trial} mismatch"
        for lanes in (4, 8, 16):
            d_l, id_l, pay_l = simulate_simd_butterfly_reduction(cands_t, lanes)
            assert (_reconstruct_L24_point(pay_l, tables_t), d_l, id_l) == (x_sc, d_sc, id_sc)

    for _ in range(100):
        cands = [
            (rng_cvp.choice([1000, 1000, 1000, 1050, 2000]), cid, cid) for cid in range(512)
        ]
        expected = min(cands, key=lambda c: (c[0], c[1]))
        for lanes in (4, 8, 16):
            assert simulate_simd_butterfly_reduction(cands, lanes) == expected
    print(
        f"    {n_bf}/{n_bf} random torus targets + 100/100 synthetic 512-way SIMD-4/8/16 reductions: PASS"
    )

    # 5. Zero-error Voronoi decoding inside packing sphere ||e||_2 < q/2 - 3
    r_pack = Q / 2.0
    n_sphere = 25 if args.quick else 500
    np_rng = np.random.default_rng(202604)
    for _ in range(n_sphere):
        m24 = int(np_rng.integers(0, 1 << 24))
        cw = selene_encode_block(m24, Q)
        v = np_rng.standard_normal(24)
        v = v / np.linalg.norm(v)
        radius = float(np_rng.uniform(0.90, 0.995)) * (r_pack - 3.0)
        e = np.rint(v * radius).astype(int)
        if int(np.sum(e * e)) >= int((r_pack - 3.0) ** 2):
            e = np.trunc(v * (r_pack - 4.0)).astype(int)
        w = [(cw[i] + int(e[i])) % Q for i in range(24)]
        m_dec = selene_decode_block(w, Q)
        assert m_dec == m24, "Packing-sphere decode error"
    print(f"\n[5] Zero-Error Packing-Sphere Verification (q = {Q}, R_pack = q/2 = {r_pack:.1f}):")
    print(
        f"    {n_sphere}/{n_sphere} boundary errors (0.90..0.995 * R_pack) decoded with 0 errors: PASS"
    )

    # 6. Deterministic fixed-seed Gaussian noise-margin comparison
    n_mc = 20 if args.quick else 400
    np_rng_mc = np.random.default_rng(20260864)
    print(
        f"\n[6] Empirical Gaussian Noise-Margin Comparison (24 bits/block, q = {Q}, N = {n_mc} trials/sigma):"
    )
    print(
        f"    {'sigma':>7s} | {'1D (ML-KEM)':>13s} | {'E_8 (+3.01 dB)':>15s} | {'Lambda_24 (+6.02 dB)':>21s}"
    )
    print("    " + "-" * 64)
    for sig in (220.0, 260.0, 300.0, 340.0, 380.0, 420.0, 460.0, 500.0):
        f_1d = 0
        f_e8 = 0
        f_l24 = 0
        for _ in range(n_mc):
            e_flt = np_rng_mc.normal(0.0, sig, size=24)
            if decode_1d_block(e_flt, float(Q)):
                f_1d += 1
            if decode_e8_block(e_flt, float(Q)):
                f_e8 += 1
            e_int = np.rint(e_flt).astype(int)
            w = [int(e_int[i]) % Q for i in range(24)]
            if selene_decode_block(w, Q) != 0:
                f_l24 += 1
        print(
            f"    {sig:7.1f} | {f_1d / n_mc:13.4f} | {f_e8 / n_mc:15.4f} | {f_l24 / n_mc:21.4f}"
        )

    print("\nALL LEECH LATTICE CVP VERIFICATION CHECKS PASSED.")


if __name__ == "__main__":
    main()
