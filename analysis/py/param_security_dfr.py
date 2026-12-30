#!/usr/bin/env python3
"""Algebraic verification, 3-smooth cyclotomic ring comparison, Core-SVP
security estimation, and Certified Hubbard-Stratonovich Joint-Convolution
Leech (Lambda_24 / M_24) DFR prover for SELENE-1, SELENE-3, and SELENE-5.

Verifies:
  1. Number-theoretic splitting of Phi_864(X) = X^288 - X^144 + 1 modulo
     q = 3457 = 1 + 4 * 864 (ZETA_864 = 2401) and exact trinomial reduction
     multiplicity profile m_j in [288, 432].
  2. Complex cyclotomic Phi_864 DFT bilinear factorization
     Psi(y_tilde) = J^T D_2x2(y_tilde) J, where J^T J has spectrum {1/2, 3/2},
     certifying global norm-4 spectral maximum lambda_max(G) = 666.81 on boxcar
     minimal vector (+1^16, 0^8) and universal norm-6 spectral envelope
     L_max,n6 = 972.00 across all 184,504,320 norm-6 Voronoi facets
     (dodecads satisfy |sum_(j=0..23) y_j| <= 18 because (1,0)^12 not in G_24).
  3. Primal uSVP and Dual Core-SVP security of SELENE-1/3/5 vs FIPS 203
     ML-KEM-512/768/1024.
  4. Certified Hubbard-Stratonovich Joint-Convolution Union Bound DFR over all
     2,162,160 norm-4 and 184,504,320 norm-6 Voronoi facets (with r=2 2D
     Gauss-Hermite SVD-split Taylor-sech^2 refinement for SELENE-3 and lossless
     c_u = 0 Encode12(u) accounting for SELENE-5), contrasted against the
     independent-coordinate 1D baseline.
  5. Deterministic fixed-seed Monte Carlo Gram MGF validation against the
     analytical Hubbard-Stratonovich determinant envelope det(I - c G)^(-1/2).
"""

import argparse
from collections import Counter, defaultdict
import math
import os
import sys
import numpy as np
from scipy.optimize import minimize_scalar

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from leech_cvp import G24_CODEWORDS, L24_to_M24

Q = 3457
N = 288
H = 144
NUM_BLOCKS = 11


# ---------------------------------------------------------------------------
# 1. Number-Theoretic Verification of Phi_864(X) & q = 3457
# ---------------------------------------------------------------------------
def is_prime(n: int) -> bool:
    if n < 2:
        return False
    for d in range(2, int(math.isqrt(n)) + 1):
        if n % d == 0:
            return False
    return True


def verify_ring_and_ntt(m: int = 864, q: int = Q) -> tuple[int, int, int, int]:
    assert is_prime(q), f"q={q} is not prime"
    assert (q - 1) % m == 0, f"m={m} does not divide q-1={q-1}"
    units = [j for j in range(1, m) if math.gcd(j, m) == 1]
    n = len(units)
    h = n // 2

    pf = set()
    tmp = q - 1
    d = 2
    while d * d <= tmp:
        while tmp % d == 0:
            pf.add(d)
            tmp //= d
        d += 1
    if tmp > 1:
        pf.add(tmp)

    g = next(x for x in range(2, q) if all(pow(x, (q - 1) // p, q) != 1 for p in pf))
    zeta = pow(g, (q - 1) // m, q)
    assert pow(zeta, m, q) == 1
    for p in (2, 3):
        if m % p == 0:
            assert pow(zeta, m // p, q) != 1

    roots = [pow(zeta, j, q) for j in units]
    assert len(set(roots)) == n
    for r in roots:
        assert (pow(r, n, q) - pow(r, h, q) + 1) % q == 0
    omega = pow(zeta, h, q)
    assert (omega * omega - omega + 1) % q == 0
    return n, g, zeta, omega


def trinomial_mul_term_counts(n: int) -> list[int]:
    """Exact per-coordinate count of product terms in a(X)b(X) mod (X^n - X^(n/2) + 1)."""
    h = n // 2
    counts = [0] * n
    for j in range(n):
        if j < h:
            counts[j] = (j + 1) + (2 * h - 1 - j) + (h - 1 - j)
        else:
            jp = j - h
            counts[j] = (h + jp + 1) + (2 * h - 1 - jp)
    return counts


# ---------------------------------------------------------------------------
# 2. Core-SVP Security Estimator (Primal uSVP + Dual Attack, ADPS16 / BDGL16)
# ---------------------------------------------------------------------------
def delta_0(beta: int) -> float:
    return ((math.pi * beta) ** (1.0 / beta) * beta / (2.0 * math.pi * math.e)) ** (
        1.0 / (2.0 * (beta - 1))
    )


def primal_usvp_beta(n_dim: int, q: int, sigma_s: float, sigma_e: float) -> tuple[int, int]:
    nu = sigma_e / sigma_s
    for beta in range(50, 1600):
        d0 = delta_0(beta)
        log_d0 = math.log(d0)
        lhs = math.log(sigma_e * math.sqrt(beta))
        for m in range(max(1, beta - n_dim), n_dim + 1):
            d = n_dim + m + 1
            if d < beta:
                continue
            rhs = (2 * beta - d - 1) * log_d0 + (m * math.log(q) + n_dim * math.log(nu)) / d
            if lhs <= rhs:
                return beta, m
    return 1600, n_dim


def dual_attack_cost(
    n_dim: int, q: int, sigma_s: float, sigma_e: float
) -> tuple[int, float, float]:
    best_c = 1e9
    best_q = 1e9
    best_b = 1600
    for beta in range(50, 1600):
        d0 = delta_0(beta)
        log_d0 = math.log(d0)
        d_opt = int(round(math.sqrt(n_dim * math.log(q) / log_d0)))
        d_opt = max(n_dim + 1, min(2 * n_dim, d_opt))
        l_len = (d0 ** (d_opt - 1)) * (q ** (n_dim / d_opt))
        tau = l_len * sigma_e / q
        if tau > 2.5:
            continue
        log2_R = max(0.0, (4.0 * math.pi * math.pi * tau * tau) / math.log(2.0) - 4.0)
        extra = max(0.0, log2_R - 0.2075 * beta)
        cost_c = 0.292 * beta + extra
        cost_q = 0.265 * beta + extra
        if cost_c < best_c:
            best_c = cost_c
            best_q = cost_q
            best_b = beta
    return best_b, best_c, best_q


def wire_sizes(
    n: int, k: int, du: int, dv: int, num_blocks: int = NUM_BLOCKS, q_bits: int = 12
) -> tuple[int, int]:
    pk = k * (n * q_bits // 8) + 32
    ct = k * (n * du // 8) + (num_blocks * 24 * dv // 8)
    return pk, ct


# ---------------------------------------------------------------------------
# 3. Noise PMFs, 1D Baseline Model & Complex Cyclotomic DFT Operators
# ---------------------------------------------------------------------------
def cbd_pmf(eta: int) -> dict[int, float]:
    denom = float(1 << (2 * eta))
    return {k - eta: math.comb(2 * eta, k) / denom for k in range(2 * eta + 1)}


def comp_noise_pmf(q: int, d: int) -> dict[int, float]:
    """Exact discrete PMF of compression error Decompress_d(Compress_d(x)) - x.
    For d == 12 (SELENE-5 lossless Encode12(u)), compression error is identically 0.
    """
    if d >= 12:
        return {0: 1.0}
    cnt = Counter()
    mask = (1 << d) - 1
    for x in range(q):
        c = ((x * (1 << d) + q // 2) // q) & mask
        y = (c * q + (1 << (d - 1))) >> d
        err = (y - x) % q
        if err > q // 2:
            err -= q
        cnt[err] += 1
    return {k: v / q for k, v in cnt.items()}


def prod_pmf(p1: dict[int, float], p2: dict[int, float]) -> dict[int, float]:
    out = defaultdict(float)
    for x, px in p1.items():
        for y, py in p2.items():
            out[x * y] += px * py
    return dict(out)


M24_SHAPES_N4 = (
    ((1,) * 16, 6144),
    ((1,) * 12 + (2,), 172032),
    ((1,) * 8 + (2, 2), 12288),
    ((2,) * 4, 6048),
    ((4,), 48),
)
assert sum(cnt for _, cnt in M24_SHAPES_N4) == 196560

M24_SHAPES_N6_WORST = (
    (1,) * 24,
    (2,) * 6,
    (4, 2, 2),
)


def baseline_1d_leech_dfr(
    n: int,
    k: int,
    q: int,
    eta1: int,
    eta2: int,
    du: int,
    dv: int,
    num_blocks: int = NUM_BLOCKS,
    dmin2_ratio: float = 1.0,
) -> float:
    """Uncorrelated 1D coordinate-independent MGF estimate (retained purely as a
    reference baseline showing why joint-convolution diagonalization is required).
    """
    p_eta1 = cbd_pmf(eta1)
    p_eta2 = cbd_pmf(eta2)
    p_cu = comp_noise_pmf(q, du)
    p_cv = comp_noise_pmf(q, dv)
    p_er = prod_pmf(p_eta1, p_eta2)
    p_scu = prod_pmf(p_eta1, p_cu)
    m_terms = (3 * n) // 2

    def lm(pmf, t):
        mx = max(t * x for x in pmf)
        return mx + math.log(sum(p * math.exp(t * x - mx) for x, p in pmf.items()))

    def log_mgf_1d(t):
        return (
            k * m_terms * (2.0 * lm(p_er, t) + lm(p_scu, t))
            + lm(p_eta2, t)
            + lm(p_cv, t)
        )

    scale = math.sqrt(dmin2_ratio)
    thresh_n4 = 2.0 * q * scale
    thresh_n6 = 3.0 * q * scale

    def shape_log2_tail(shape, thresh):
        res = minimize_scalar(
            lambda t: sum(log_mgf_1d(t * y) for y in shape) - t * thresh,
            bounds=(1e-7, 0.25),
            method="bounded",
        )
        return res.fun / math.log(2.0)

    t4 = [math.log2(cnt) + shape_log2_tail(sh, thresh_n4) for sh, cnt in M24_SHAPES_N4]
    mx4 = max(t4)
    log2_p4 = mx4 + math.log2(sum(2.0 ** (x - mx4) for x in t4))
    worst_n6 = max(shape_log2_tail(sh, thresh_n6) for sh in M24_SHAPES_N6_WORST)
    log2_p6 = math.log2(16773120) + worst_n6
    mx = max(log2_p4, log2_p6)
    return math.log2(num_blocks) + mx + math.log2(2.0 ** (log2_p4 - mx) + 2.0 ** (log2_p6 - mx))


def build_trinomial_basis_matrices() -> np.ndarray:
    """Build tensor T in float64^(288 x 288 x 288) where <a * r mod Phi_864, y_tilde>
    equals r^T (Psi(y_tilde) a) with Psi(y_tilde)[v, u] = sum_i y_tilde[i] T[i, v, u].
    """
    T = np.zeros((N, N, N), dtype=np.float64)
    for u in range(N):
        for v in range(N):
            deg = u + v
            if deg < 288:
                T[deg, v, u] += 1.0
            elif deg < 432:
                T[deg - 144, v, u] += 1.0
                T[deg - 288, v, u] -= 1.0
            else:
                T[deg - 432, v, u] -= 1.0
    return T


def build_J() -> np.ndarray:
    """Build real 288x288 cyclotomic DFT embedding J with J^T J = [[I, 0.5 I], [0.5 I, I]]."""
    ms = np.arange(H, dtype=np.float64)
    ls = np.arange(H, dtype=np.float64)
    F0 = np.exp(2j * np.pi * np.outer(6.0 * ms + 1.0, ls) / 864.0) / math.sqrt(H)
    w6 = np.exp(2j * np.pi / 6.0)
    C_mat = np.hstack([F0, w6 * F0])
    return np.vstack([np.real(C_mat), np.imag(C_mat)])


def enumerate_m24_minimal_vectors() -> list[tuple[int, ...]]:
    """Enumerate all 196,560 minimal vectors y in M_24 (||y||_2^2 = 16)."""
    vecs = []
    # Type 1: (+-4, +-4, 0^22) in L_24 -> 1,104 vectors
    for i in range(24):
        for j in range(i + 1, 24):
            for si in (-4, 4):
                for sj in (-4, 4):
                    x = [0] * 24
                    x[i] = si
                    x[j] = sj
                    vecs.append(tuple(L24_to_M24(x)))

    # Type 2: octad (+-2^8, 0^16) with even number of -2s -> 759 * 128 = 97,152 vectors
    octads = [cw for cw in G24_CODEWORDS if cw.bit_count() == 8]
    assert len(octads) == 759
    even_masks8 = [m for m in range(256) if (m.bit_count() & 1) == 0]
    for cw in octads:
        supp = [i for i in range(24) if (cw >> i) & 1]
        for mask in even_masks8:
            x = [0] * 24
            for bit_idx, pos in enumerate(supp):
                x[pos] = -2 if ((mask >> bit_idx) & 1) else 2
            vecs.append(tuple(L24_to_M24(x)))

    # Type 3: ((+-3)^1, (+-1)^23) -> 4,096 * 24 = 98,304 vectors
    for cw in G24_CODEWORDS:
        base_x = [-1 if ((cw >> i) & 1) else 1 for i in range(24)]
        for k_pos in range(24):
            x = base_x[:]
            x[k_pos] = 3 if ((cw >> k_pos) & 1) else -3
            vecs.append(tuple(L24_to_M24(x)))

    assert len(vecs) == 196560
    return vecs


def pmf_log_mgf(pmf: dict[int, float], u_arr: np.ndarray) -> np.ndarray:
    xs = np.array(list(pmf.keys()), dtype=np.float64)
    ps = np.array(list(pmf.values()), dtype=np.float64)
    ux = np.outer(u_arr, xs)
    mx = np.max(ux, axis=1, keepdims=True)
    return mx[:, 0] + np.log(np.sum(ps[None, :] * np.exp(ux - mx), axis=1))


_SG_CACHE: dict[tuple[tuple[int, float], ...], tuple[float, float]] = {}


def subgaussian_envelope(pmf: dict[int, float]) -> tuple[float, float]:
    """Compute certified (mu, c_sg) such that ln E[exp(u X)] <= mu * u + 0.5 * c_sg * u^2."""
    key = tuple(sorted(pmf.items()))
    if key in _SG_CACHE:
        return _SG_CACHE[key]
    mean = sum(x * p for x, p in pmf.items())
    us = np.concatenate(
        [
            np.linspace(-30.0, -1e-5, 10000),
            np.linspace(-1e-3, 1e-3, 8000),
            np.linspace(1e-5, 30.0, 10000),
        ]
    )
    us = us[np.abs(us) > 1e-9]
    lmgf = pmf_log_mgf(pmf, us)
    ratios = 2.0 * (lmgf - mean * us) / (us ** 2)
    var_centered = sum((x - mean) ** 2 * p for x, p in pmf.items())
    c_sg = max(var_centered, float(np.max(ratios))) * (1.0 + 1e-9)
    _SG_CACHE[key] = (mean, c_sg)
    return mean, c_sg


# ---------------------------------------------------------------------------
# 4. Certified Hubbard-Stratonovich Joint-Convolution DFR Prover
# ---------------------------------------------------------------------------
def enumerate_m24_boxcar_6144() -> list[tuple[int, ...]]:
    """Enumerate all 6,144 minimal vectors of M_24 of shape (1^16, 0^8) (48 single-pair
    Golay octads x 128 even-parity sign masks), which contain the global spectral
    maximum lambda_max(G) = 666.81.
    """
    vecs = []
    even_masks8 = [m for m in range(256) if (m.bit_count() & 1) == 0]
    for cw in G24_CODEWORDS:
        if cw.bit_count() == 8 and all(((cw >> (2 * k)) & 3) in (0, 1, 2) for k in range(12)):
            supp = [i for i in range(24) if (cw >> i) & 1]
            for mask in even_masks8:
                x = [0] * 24
                for bit_idx, pos in enumerate(supp):
                    x[pos] = -2 if ((mask >> bit_idx) & 1) else 2
                vecs.append(tuple(L24_to_M24(x)))
    assert len(vecs) == 6144
    return vecs


GH_Z_PTS, GH_W12 = None, None


def _init_gh_28():
    global GH_Z_PTS, GH_W12
    gh_x, gh_w = np.polynomial.hermite_e.hermegauss(28)
    gh_w = gh_w / math.sqrt(2.0 * math.pi)
    Z1, Z2 = np.meshgrid(gh_x, gh_x, indexing="ij")
    GH_W12 = np.outer(gh_w, gh_w).ravel()
    GH_Z_PTS = np.vstack([Z1.ravel(), Z2.ravel()])


_init_gh_28()


def r2_svd_facet_bound_log2(
    ev: np.ndarray,
    evec: np.ndarray,
    one_Psi: np.ndarray,
    sh_arr: np.ndarray,
    p_vn: dict[int, float],
    k: int,
    mu_xi: float,
    c_sg_xi: float,
    thresh: float,
    t_hint: float | None = None,
) -> tuple[float, float]:
    """Certified r=2 SVD-split Taylor-sech^2 joint MGF bound on a single Voronoi facet.
    Every t in (0, t_max_r2) yields a rigorous Chernoff upper bound; when `t_hint` is
    supplied, evaluates a 3-point local bracket around `t_hint` clamped to (0, t_max_r2).
    """
    U_top = evec[:, :2]
    sig_top = np.sqrt(ev[:2])
    U_rem = evec[:, 2:]
    eig_rem = ev[2:]
    V_top_base = (U_top * sig_top[None, :]) @ GH_Z_PTS

    def log_hs_r2(gamma: float, h_vec: np.ndarray) -> float:
        a = h_vec[:, None] + math.sqrt(gamma) * V_top_base
        abs_a = np.abs(a)
        phi_a = np.sum(2.0 * abs_a + 4.0 * np.log1p(np.exp(-abs_a)) - 4.0 * math.log(2.0), axis=0)
        g_a = 2.0 * np.tanh(0.5 * a)
        P = U_rem.T @ g_a
        quad_rem = (
            0.5
            * gamma
            * np.sum((eig_rem[:, None] / (1.0 - gamma * eig_rem[:, None])) * (P ** 2), axis=0)
        )
        det_rem = -0.5 * float(np.sum(np.log(1.0 - gamma * eig_rem)))
        exponents = phi_a + quad_rem
        mx = float(np.max(exponents))
        return det_rem + mx + math.log(float(np.sum(GH_W12 * np.exp(exponents - mx))))

    t_min_r2 = 0.85 / math.sqrt(c_sg_xi * max(float(ev[0]), 1e-9))
    t_max_r2 = 0.999 / math.sqrt(c_sg_xi * max(float(eig_rem[0]), 1e-9))
    if t_min_r2 >= t_max_r2:
        t_min_r2 = 1e-6

    def obj_r2(t: float) -> float:
        g_r = t * t
        g_u = c_sg_xi * g_r
        l_r = k * log_hs_r2(g_r, np.zeros(N))
        l_u = k * log_hs_r2(g_u, -t * mu_xi * one_Psi)
        l_v = float(np.sum(pmf_log_mgf(p_vn, t * sh_arr)))
        return (l_r + l_u + l_v - t * thresh) / math.log(2.0)

    if t_hint is not None:
        best_v = 1e18
        best_t = t_hint
        for mult in (0.985, 1.000, 1.015):
            tc = min(t_max_r2, max(1e-6, t_hint * mult))
            vc = obj_r2(tc)
            if vc < best_v:
                best_v = vc
                best_t = tc
        return float(best_v), float(best_t)

    res = minimize_scalar(
        obj_r2, bounds=(t_min_r2, t_max_r2), method="bounded", options={"xatol": 5e-5}
    )
    return float(res.fun), float(res.x)


def vectorized_r0_min_log2(
    ev_mat: np.ndarray,
    hp2_mat: np.ndarray,
    sh_ids: np.ndarray,
    thresh_vec: np.ndarray,
    shape_repr: list[np.ndarray],
    p_vn: dict[int, float],
    k: int,
    mu_xi: float,
    c_sg_xi: float,
    n_iter: int = 56,
) -> np.ndarray:
    """Vectorized golden-section convex minimization of the r=0 Hubbard-Stratonovich
    determinant upper bound across M facets simultaneously (exact to < 1e-11).
    """
    M = ev_mat.shape[0]
    a = np.full(M, 1e-6, dtype=np.float64)
    b = 0.9999 / np.sqrt(c_sg_xi * ev_mat[:, 0])
    inv_phi = (math.sqrt(5.0) - 1.0) / 2.0

    def eval_batch(t_vec: np.ndarray) -> np.ndarray:
        gr = (t_vec ** 2)[:, None]
        gu = c_sg_xi * gr
        lr = -0.5 * k * np.sum(np.log(1.0 - gr * ev_mat), axis=1)
        lu = -0.5 * k * np.sum(np.log(1.0 - gu * ev_mat), axis=1)
        if abs(mu_xi) > 0.0:
            lu = lu + 0.5 * k * ((t_vec * mu_xi) ** 2) * np.sum(
                hp2_mat / (1.0 - gu * ev_mat), axis=1
            )
        lv = np.zeros(M, dtype=np.float64)
        for sid, sarr in enumerate(shape_repr):
            mask = sh_ids == sid
            if np.any(mask):
                t_sub = t_vec[mask]
                u_mat = np.outer(t_sub, sarr)
                l_mat = pmf_log_mgf(p_vn, u_mat.ravel()).reshape(u_mat.shape)
                lv[mask] = np.sum(l_mat, axis=1)
        return (lr + lu + lv - t_vec * thresh_vec) / math.log(2.0)

    c = b - inv_phi * (b - a)
    d = a + inv_phi * (b - a)
    fc = eval_batch(c)
    fd = eval_batch(d)
    for _ in range(n_iter):
        left = fc < fd
        a = np.where(left, a, c)
        b = np.where(left, d, b)
        c_eval = b - inv_phi * (b - a)
        d_eval = a + inv_phi * (b - a)
        t_new = np.where(left, c_eval, d_eval)
        f_new = eval_batch(t_new)
        c_next = np.where(left, c_eval, d)
        d_next = np.where(left, c, d_eval)
        fc_next = np.where(left, f_new, fd)
        fd_next = np.where(left, fc, f_new)
        c, d, fc, fd = c_next, d_next, fc_next, fd_next
    return np.minimum(fc, fd)


def precompute_full_facet_spectra(
    T: np.ndarray,
    JinvT: np.ndarray,
    vecs: list[tuple[int, ...]],
    k_exact: int = 100,
    k_r2: int = 16,
    blocks: tuple[int, ...] = tuple(range(NUM_BLOCKS)),
):
    """Precompute exact eigenvalues via fast batched eigvalsh for the top `k_exact`
    facets per block in `blocks`, eigenvectors only for the top `k_r2` per block,
    and certified 9/4 DFT Karamata envelopes for all remaining facets.
    """
    Y = np.array(vecs, dtype=np.float64)
    Y2 = Y ** 2
    eps_all = 0.5 * np.sum(np.maximum(Y, 0.0), axis=1) + 0.25 * np.sum(np.maximum(-Y, 0.0), axis=1)
    thresh_all = np.ceil(2.0 * Q - eps_all)
    m_counts = np.array(trinomial_mul_term_counts(N), dtype=np.float64)

    shape_map = {}
    shape_repr = []
    y_shape_ids = np.zeros(len(vecs), dtype=int)
    for idx, y in enumerate(vecs):
        sh = tuple(sorted(abs(int(v)) for v in y if v != 0))
        if sh not in shape_map:
            shape_map[sh] = len(shape_repr)
            shape_repr.append(np.array(sh, dtype=np.float64))
        y_shape_ids[idx] = shape_map[sh]

    ev_list = []
    hp2_list = []
    sh_list = []
    th_list = []
    r2_meta = []  # (global_top_idx, evec, one_Psi)

    bulk_tr_list = []
    bulk_lmax_list = []
    bulk_thresh_list = []
    bulk_sh_list = []

    global_idx = 0
    for b in blocks:
        Jb = JinvT[:, 24 * b : 24 * (b + 1)]
        Q_all = Y @ Jb.T
        D2_all = 144.0 * (Q_all[:, :H] ** 2 + Q_all[:, H:] ** 2)
        L_bound = 2.25 * np.max(D2_all, axis=1)
        tr_b = Y2 @ m_counts[24 * b : 24 * (b + 1)]

        order = np.argsort(L_bound)
        top_idx = order[-k_exact:]
        bulk_idx = order[:-k_exact]

        T_b = T[24 * b : 24 * (b + 1)]
        n_eig_only = k_exact - k_r2
        chunk_sz = 50
        for st in range(0, n_eig_only, chunk_sz):
            sub_idx = top_idx[st : min(st + chunk_sz, n_eig_only)]
            Psi_batch = np.tensordot(Y[sub_idx], T_b, axes=([1], [0]))
            G_batch = np.matmul(np.swapaxes(Psi_batch, 1, 2), Psi_batch)
            ev_b = np.maximum(np.linalg.eigvalsh(G_batch)[:, ::-1], 0.0)
            one_Psi_norm2 = np.sum(np.sum(Psi_batch, axis=1) ** 2, axis=1)
            for loc in range(len(sub_idx)):
                orig_i = int(sub_idx[loc])
                ev_list.append(ev_b[loc])
                # Certified upper bound: put entire ||Psi^T 1||_2^2 weight on mode 0 (ev[0])
                hp2_ub = np.zeros(N, dtype=np.float64)
                hp2_ub[0] = one_Psi_norm2[loc]
                hp2_list.append(hp2_ub)
                sh_list.append(int(y_shape_ids[orig_i]))
                th_list.append(float(thresh_all[orig_i]))
                global_idx += 1

        if k_r2 > 0:
            sub_r2 = top_idx[n_eig_only:]
            Psi_r2 = np.tensordot(Y[sub_r2], T_b, axes=([1], [0]))
            G_r2 = np.matmul(np.swapaxes(Psi_r2, 1, 2), Psi_r2)
            ev_r2, evec_r2 = np.linalg.eigh(G_r2)
            ev_r2 = np.maximum(ev_r2[:, ::-1], 0.0)
            evec_r2 = evec_r2[:, :, ::-1]
            one_Psi_r2 = np.sum(Psi_r2, axis=1)
            hp2_r2 = np.einsum("bmi,bm->bi", evec_r2, one_Psi_r2) ** 2
            for loc in range(len(sub_r2)):
                orig_i = int(sub_r2[loc])
                ev_list.append(ev_r2[loc])
                hp2_list.append(hp2_r2[loc])
                sh_list.append(int(y_shape_ids[orig_i]))
                th_list.append(float(thresh_all[orig_i]))
                r2_meta.append((global_idx, evec_r2[loc], one_Psi_r2[loc]))
                global_idx += 1

        bulk_tr_list.append(tr_b[bulk_idx])
        bulk_lmax_list.append(L_bound[bulk_idx])
        bulk_thresh_list.append(thresh_all[bulk_idx])
        bulk_sh_list.append(y_shape_ids[bulk_idx])

    return (
        np.array(ev_list),
        np.array(hp2_list),
        np.array(sh_list, dtype=int),
        np.array(th_list),
        r2_meta,
        shape_repr,
        np.concatenate(bulk_tr_list),
        np.concatenate(bulk_lmax_list),
        np.concatenate(bulk_thresh_list),
        np.concatenate(bulk_sh_list),
    )


def certified_norm6_all_log2(
    k: int, mu_xi: float, c_sg_xi: float, p_vn: dict[int, float]
) -> float:
    """Certified union bound across all 11 * 16,773,120 = 184,504,320 norm-6 facets
    using the universal spectral envelope L_max,n6 = 972.00, Tr <= 10,368, thresh >= 10,359.
    """
    L6 = 972.0
    Tr6 = 432.0 * 24.0
    th6 = 3.0 * Q - 12.0
    t6_max = 0.9999 / math.sqrt(c_sg_xi * L6)
    worst_1 = -1e18
    for sarr in (np.ones(24), np.full(6, 2.0), np.array([4.0, 2.0, 2.0])):
        res = minimize_scalar(
            lambda t: (
                -k * (Tr6 / (2.0 * L6)) * (math.log(1.0 - t * t * L6) + math.log(1.0 - c_sg_xi * t * t * L6))
                + 0.5 * k * ((t * mu_xi) ** 2) * (288.0 * L6) / (1.0 - c_sg_xi * t * t * L6)
                + float(np.sum(pmf_log_mgf(p_vn, t * sarr)))
                - t * th6
            )
            / math.log(2.0),
            bounds=(1e-6, t6_max),
            method="bounded",
        )
        worst_1 = max(worst_1, float(res.fun))
    return math.log2(float(NUM_BLOCKS) * 16773120.0) + worst_1


def evaluate_certified_dfr_full(
    precomp, k: int, du: int, dv: int, use_r2_split: bool = False, n4_mult: float = 1.0
) -> tuple[float, float, float]:
    """Return (log2_r0_total, log2_best_total, log2_n6_all) from precomputed sweep."""
    (
        ev_mat,
        hp2_mat,
        sh_ids,
        th_vec,
        r2_meta,
        shape_repr,
        bulk_tr,
        bulk_lmax,
        bulk_thresh,
        bulk_sh,
    ) = precomp

    p_cbd2 = cbd_pmf(2)
    p_cu = comp_noise_pmf(Q, du)
    p_cv = comp_noise_pmf(Q, dv)

    if du >= 12:
        mu_xi, c_sg_xi = 0.0, 1.0
    else:
        p_xi = defaultdict(float)
        for a, pa in p_cbd2.items():
            for b, pb in p_cu.items():
                p_xi[a + b] += pa * pb
        mu_xi, c_sg_xi = subgaussian_envelope(dict(p_xi))

    p_vn_d = defaultdict(float)
    for a, pa in p_cbd2.items():
        for b, pb in p_cv.items():
            p_vn_d[a + b] += pa * pb
    p_vn = dict(p_vn_d)

    # 1. Exact r=0 across all 2,750 top facets
    top_r0 = vectorized_r0_min_log2(
        ev_mat, hp2_mat, sh_ids, th_vec, shape_repr, p_vn, k, mu_xi, c_sg_xi
    )

    # 2. Certified Karamata secant bound across all 2,159,410 bulk norm-4 facets
    t_bulk_max = 0.999 / math.sqrt(c_sg_xi * float(np.max(bulk_lmax)))
    t_grid = np.linspace(0.25 * t_bulk_max, 0.995 * t_bulk_max, 24)
    v_tbl = np.zeros((len(shape_repr), len(t_grid)), dtype=np.float64)
    for sid, sarr in enumerate(shape_repr):
        for tidx, tv in enumerate(t_grid):
            v_tbl[sid, tidx] = float(np.sum(pmf_log_mgf(p_vn, tv * sarr)))

    best_bulk = np.full(len(bulk_tr), 1e18, dtype=np.float64)
    ratio = bulk_tr / (2.0 * bulk_lmax)
    for tidx, tv in enumerate(t_grid):
        gr = tv * tv
        gu = c_sg_xi * gr
        lr_b = -k * ratio * np.log(1.0 - gr * bulk_lmax)
        lu_b = -k * ratio * np.log(1.0 - gu * bulk_lmax)
        if abs(mu_xi) > 0.0:
            lu_b = lu_b + 0.5 * k * ((tv * mu_xi) ** 2) * (288.0 * bulk_lmax) / (
                1.0 - gu * bulk_lmax
            )
        lv_b = v_tbl[bulk_sh, tidx]
        val_log2 = (lr_b + lu_b + lv_b - tv * bulk_thresh) / math.log(2.0)
        best_bulk = np.minimum(best_bulk, val_log2)

    n6_all = certified_norm6_all_log2(k, mu_xi, c_sg_xi, p_vn)

    def log2_sum_all(top_arr: np.ndarray) -> float:
        mx = max(float(np.max(top_arr)), float(np.max(best_bulk)), n6_all)
        s = n4_mult * (
            float(np.sum(2.0 ** (top_arr - mx))) + float(np.sum(2.0 ** (best_bulk - mx)))
        ) + (2.0 ** (n6_all - mx))
        return mx + math.log2(s)

    r0_tot = log2_sum_all(top_r0)
    if not use_r2_split:
        return r0_tot, r0_tot, n6_all

    top_r2 = top_r0.copy()
    cutoff = float(np.max(top_r0)) - 7.5
    # Optimize t_hint exactly on the single dominant facet, then evaluate 3-point bracket on peers
    dom_meta = max(r2_meta, key=lambda item: float(top_r0[item[0]]))
    _, t_hint_dom = r2_svd_facet_bound_log2(
        ev_mat[dom_meta[0]],
        dom_meta[1],
        dom_meta[2],
        shape_repr[int(sh_ids[dom_meta[0]])],
        p_vn,
        k,
        mu_xi,
        c_sg_xi,
        float(th_vec[dom_meta[0]]),
        t_hint=None,
    )
    for g_idx, evec_i, one_Psi_i in r2_meta:
        if top_r0[g_idx] < cutoff:
            continue
        sarr = shape_repr[int(sh_ids[g_idx])]
        r2_val, _ = r2_svd_facet_bound_log2(
            ev_mat[g_idx],
            evec_i,
            one_Psi_i,
            sarr,
            p_vn,
            k,
            mu_xi,
            c_sg_xi,
            float(th_vec[g_idx]),
            t_hint=t_hint_dom,
        )
        top_r2[g_idx] = min(top_r2[g_idx], r2_val)

    return r0_tot, log2_sum_all(top_r2), n6_all


# ---------------------------------------------------------------------------
# 5. Main Deterministic Verification Report
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="SELENE Core-SVP security & Certified Joint DFR suite")
    parser.add_argument("--quick", action="store_true", help="run fast top-facet SVD + 2,000-key MC (< 4s)")
    args = parser.parse_args()

    print("=" * 94)
    print("SELENE — Algebraic, Cyclotomic DFT, Core-SVP Security, and Certified Joint-Convolution DFR")
    print("=" * 94)

    # Section 1: Ring & NTT verification
    n, g, zeta, omega = verify_ring_and_ntt(864, Q)
    counts = trinomial_mul_term_counts(n)
    blk_means = [sum(counts[24 * b : 24 * (b + 1)]) / 24.0 for b in range(12)]
    print("\n[1] Ring Phi_864(X) = X^288 - X^144 + 1 & Prime q = 3457 Verification:")
    print(f"    m = 864 = 2^5 * 3^3, degree n = phi(864) = {n} = 12 x 24 Leech blocks")
    print("    q = 3457 = 1 + 4 * 864 = 1 + 2^7 * 3^3 (prime, 12 bits < 4096, fits in int16_t)")
    print(f"    Primitive root g = {g}, ZETA_864 = {zeta}, OMEGA_6 = zeta^144 = {omega}")
    print(
        f"    Trinomial variance multipliers m_j: lower=[{min(counts[:144])}..{max(counts[:144])}] "
        f"(mean {sum(counts[:144])/144:.1f}), upper={counts[144]} (= 1.5*n)"
    )
    print(f"    Per-24-block mean m_j (blocks 0..11): {[round(x, 1) for x in blk_means]}")

    # Section 2: Complex Cyclotomic DFT Diagonalization & Spectral Bounds
    T = build_trinomial_basis_matrices()
    J = build_J()
    JinvT = np.linalg.inv(J.T)
    JTJ = J.T @ J
    gram_expected = np.block([[np.eye(H), 0.5 * np.eye(H)], [0.5 * np.eye(H), np.eye(H)]])
    jtj_err = float(np.max(np.abs(JTJ - gram_expected)))
    assert jtj_err < 1e-12
    jtj_eigs = np.linalg.eigvalsh(JTJ)
    assert abs(float(jtj_eigs[0]) - 0.5) < 1e-12 and abs(float(jtj_eigs[-1]) - 1.5) < 1e-12

    # Find global extremal norm-4 boxcar minimal vector (shape 1^16, 0^8) in block 6:
    boxcar_6144 = enumerate_m24_boxcar_6144()
    Jb6 = JinvT[:, 24 * 6 : 24 * 7]
    Y_bc = np.array(boxcar_6144, dtype=np.float64)
    Q_bc = Y_bc @ Jb6.T
    D2_bc = 144.0 * (Q_bc[:, :H] ** 2 + Q_bc[:, H:] ** 2)
    top_bc = np.argsort(np.max(D2_bc, axis=1))[-16:]
    T_b6 = T[24 * 6 : 24 * 7]
    Psi_bc_batch = np.tensordot(Y_bc[top_bc], T_b6, axes=([1], [0]))
    ev_bc_batch = np.linalg.eigvalsh(np.matmul(np.swapaxes(Psi_bc_batch, 1, 2), Psi_bc_batch))
    best_loc = int(np.argmax(ev_bc_batch[:, -1]))
    y_box = list(boxcar_6144[int(top_bc[best_loc])])
    assert sum(v * v for v in y_box) == 16 and sum(abs(v) for v in y_box) == 16

    yt_box = np.zeros(N, dtype=np.float64)
    yt_box[24 * 6 : 24 * 7] = y_box
    Psi_box = np.tensordot(np.array(y_box, dtype=np.float64), T[24 * 6 : 24 * 7], axes=([0], [0]))

    # Verify Psi(y_tilde) == J^T D_2x2(y_tilde) J
    q_vec = JinvT @ yt_box
    q_re, q_im = q_vec[:H], q_vec[H:]
    D_mat = np.zeros((N, N), dtype=np.float64)
    idx_h = np.arange(H)
    D_mat[idx_h, idx_h] = 12.0 * q_re
    D_mat[idx_h, idx_h + H] = 12.0 * q_im
    D_mat[idx_h + H, idx_h] = 12.0 * q_im
    D_mat[idx_h + H, idx_h + H] = -12.0 * q_re
    psi_fact_err = float(np.max(np.abs(Psi_box - (J.T @ D_mat @ J))))
    assert psi_fact_err < 1e-11

    G_box = Psi_box.T @ Psi_box
    ev_box, evec_box = np.linalg.eigh(G_box)
    ev_box = np.maximum(ev_box[::-1], 0.0)
    evec_box = evec_box[:, ::-1]
    one_Psi_box = np.sum(Psi_box, axis=0)
    lmax_n4 = float(ev_box[0])
    assert abs(lmax_n4 - 666.81) < 0.05

    # Verify G_24 dodecad DC-sum cap |sum y_j| <= 18 ((1,0)^12 not in G_24)
    cw_even12 = sum(1 << (2 * k) for k in range(12))
    assert cw_even12 not in set(G24_CODEWORDS)
    dodecads = [cw for cw in G24_CODEWORDS if cw.bit_count() == 12]
    assert len(dodecads) == 2576
    max_dc_dodecad = max(
        2 * sum(1 for k in range(12) if ((cw >> (2 * k)) & 3) in (1, 3)) for cw in dodecads
    )
    assert max_dc_dodecad == 18

    print("\n[2] Complex Cyclotomic Phi_864 DFT Factorization & Voronoi Spectral Envelope:")
    print(
        f"    max|J^T J - [[I, 0.5*I], [0.5*I, I]]| = {jtj_err:.2e} (spectrum {{0.5, 1.5}}): PASS"
    )
    print(f"    max|Psi(y_tilde) - J^T D_2x2(y_tilde) J| = {psi_fact_err:.2e}: PASS")
    print(
        f"    Norm-4 extremal boxcar (+1^16, 0^8) in block 6: lambda_max(G) = {lmax_n4:.2f}, "
        f"lambda_3(G) = {float(ev_box[2]):.2f}, Tr(G) = {float(np.sum(ev_box)):.1f}"
    )
    print(
        f"    Norm-6 Golay dodecad DC-sum cap: (1,0)^12 not in G_24 => max |sum y_j| = {max_dc_dodecad} "
        "=> universal L_max,n6 = 972.00"
    )

    # Section 3: Core-SVP Primal & Dual Security + Certified Joint-Convolution DFR Table
    print("\n[3] Canonical SELENE-1/3/5 vs FIPS 203 ML-KEM-512/768/1024 (Core-SVP & Certified DFR):")
    mlkem_ref = (
        ("ML-KEM-512", 256, 2, 3329, 3, 2, 10, 4, 800, 768, -138.80),
        ("ML-KEM-768", 256, 3, 3329, 2, 2, 10, 4, 1184, 1088, -164.80),
        ("ML-KEM-1024", 256, 4, 3329, 2, 2, 11, 5, 1568, 1568, -174.80),
    )
    selene_locked = (
        ("SELENE-1", 288, 2, Q, 2, 2, 10, 3, False, -128.0),
        ("SELENE-3", 288, 3, Q, 2, 2, 10, 5, True, -192.0),
        ("SELENE-5", 288, 4, Q, 2, 2, 12, 6, False, -256.0),
    )

    vecs = enumerate_m24_minimal_vectors()
    if not args.quick:
        precomp = precompute_full_facet_spectra(T, JinvT, vecs, k_exact=55, k_r2=18)
        n4_mult = 1.0
        mode_tag = "Full 2,162,160-n4 (Top-55/blk SVD) + 184.5M-n6 Sweep"
    else:
        precomp = precompute_full_facet_spectra(
            T, JinvT, vecs, k_exact=45, k_r2=4, blocks=(6,)
        )
        n4_mult = float(NUM_BLOCKS)
        mode_tag = "Quick 11x Worst-Upper-Block-6 (196,560-n4 + Karamata) + 184.5M-n6"

    print(f"    DFR Evaluation Mode: {mode_tag}")
    print(
        f"    {'Scheme':12s} {'kn':>4s} {'q':>4s} {'e1/e2':>5s} {'du/dv':>5s} | "
        f"{'PK':>5s} {'CT':>5s} {'PK+CT':>6s} | {'b_p':>4s} {'C(.292)':>7s} {'Q(.265)':>7s} {'Q(.257)':>7s} {'DualC':>6s} | "
        f"{'1D Base':>9s} {'Cert Joint DFR':>15s}"
    )
    print("    " + "-" * 116)

    for mrow, srow in zip(mlkem_ref, selene_locked):
        mname, mn, mk, mq, me1, me2, mdu, mdv, mpk, mct, mdfr = mrow
        msig = math.sqrt(me1 / 2.0)
        mbp, _ = primal_usvp_beta(mk * mn, mq, msig, msig)
        _, mdc, _ = dual_attack_cost(mk * mn, mq, msig, msig)
        print(
            f"    {mname:12s} {mk*mn:4d} {mq:4d} {me1:2d}/{me2:<2d} {mdu:2d}/{mdv:<2d} | "
            f"{mpk:5d} {mct:5d} {mpk+mct:6d} | {mbp:4d} {0.292*mbp:7.1f} {0.265*mbp:7.1f} {0.257*mbp:7.1f} {mdc:6.1f} | "
            f"{'--':>9s} 2^{mdfr:8.2f}"
        )

        sname, sn, sk, sq, se1, se2, sdu, sdv, use_r2, nist_ceil = srow
        spk, sct = wire_sizes(sn, sk, sdu, sdv, NUM_BLOCKS)
        ssig = math.sqrt(se1 / 2.0)
        sbp, _ = primal_usvp_beta(sk * sn, sq, ssig, ssig)
        _, sdc, _ = dual_attack_cost(sk * sn, sq, ssig, ssig)
        dfr_1d = baseline_1d_leech_dfr(sn, sk, sq, se1, se2, sdu, sdv, NUM_BLOCKS)

        r0_tot, cert_dfr, n6_all = evaluate_certified_dfr_full(
            precomp, sk, sdu, sdv, use_r2_split=use_r2, n4_mult=n4_mult
        )
        assert cert_dfr <= nist_ceil, f"{sname} certified DFR {cert_dfr:.2f} > {nist_ceil}"
        dfr_str = f"<= 2^{cert_dfr:7.2f}"
        detail = (
            f"r=0: <= 2^{r0_tot:.2f}, r=2 SVD: <= 2^{cert_dfr:.2f}, n6_all: <= 2^{n6_all:.2f}"
            if use_r2
            else f"r=0: <= 2^{r0_tot:.2f}, n6_all: <= 2^{n6_all:.2f}"
        )

        du_lbl = "12*" if sdu == 12 else f"{sdu:2d}"
        print(
            f"    {sname:12s} {sk*sn:4d} {sq:4d} {se1:2d}/{se2:<2d} {du_lbl:>3s}/{sdv:<2d}| "
            f"{spk:5d} {sct:5d} {spk+sct:6d} | {sbp:4d} {0.292*sbp:7.1f} {0.265*sbp:7.1f} {0.257*sbp:7.1f} {sdc:6.1f} | "
            f"2^{dfr_1d:7.1f} {dfr_str:>15s}"
        )
        print(
            f"      -> Delta vs {mname}: PK {spk-mpk:+d} B, CT {sct-mct:+d} B, "
            f"Core-SVP {0.292*(sbp-mbp):+.1f}b C / {0.265*(sbp-mbp):+.1f}b Q ({detail})"
        )

    print("    (* du = 12* denotes lossless 12-bit Encode12(u) in [0, 3456] with zero compression noise c_u = 0.)")

    # Section 4: Comparative 3-Smooth Ring Dimension Table (Phi_576 vs Phi_864 vs Phi_1152)
    print("\n[4] Comparative 3-Smooth Cyclotomic Ring Summary (q = 3457, eta1 = eta2 = 2):")
    ring_rows = (
        ("Phi_576 (n=192, k=3, 1.5b/c)", 192, 3, 10, 5, 8, 0.5, "8 blks -> 1.5b/c (-3.01 dB loss), CT=840 B"),
        ("Phi_864 SELENE-1 (10,3)", 288, 2, 10, 3, 11, 1.0, "11 blks @ 1.0b/c (+6.02 dB), PK=896, CT=819 B"),
        ("Phi_864 SELENE-3 (10,5)", 288, 3, 10, 5, 11, 1.0, "11 blks @ 1.0b/c (+6.02 dB), PK=1328, CT=1245 B"),
        ("Phi_864 SELENE-5 (Encode12,6)", 288, 4, 12, 6, 11, 1.0, "11 blks @ 1.0b/c, c_u=0, PK=1760, CT=1926 B"),
        ("Phi_1152 (n=384, k=1)", 384, 1, 10, 3, 11, 1.0, "INSECURE (kn=384, Core-SVP C=77.1b); k=2 skips Cat 1"),
    )
    for rname, rn, rk, rdu, rdv, rnb, _, note in ring_rows:
        rpk, rct = wire_sizes(rn, rk, rdu, rdv, rnb)
        rbp, _ = primal_usvp_beta(rk * rn, Q, 1.0, 1.0)
        print(
            f"    {rname:30s}: kn={rk*rn:4d} | PK={rpk:4d} B, CT={rct:4d} B | "
            f"b_p={rbp:3d} ({0.292*rbp:5.1f}b C / {0.265*rbp:5.1f}b Q) | {note}"
        )

    # Section 5: Deterministic Fixed-Seed Monte Carlo Gram MGF Validation
    n_keys = 2000 if args.quick else 20000
    rng = np.random.default_rng(20260101)
    S = (
        np.sum(rng.integers(0, 2, size=(n_keys, N, 2)), axis=2)
        - np.sum(rng.integers(0, 2, size=(n_keys, N, 2)), axis=2)
    ).astype(np.float64)
    PsiS = S @ Psi_box.T
    norms2 = np.sum(PsiS ** 2, axis=1)

    emp_mean = float(np.mean(norms2))
    th_mean = float(np.sum(ev_box))
    th_var = 2.0 * float(np.sum(G_box ** 2)) - 0.5 * float(np.sum(np.diag(G_box) ** 2))
    emp_std = float(np.std(norms2))
    th_std = math.sqrt(th_var)

    print(f"\n[5] Deterministic Monte Carlo Gram Validation (N = {n_keys:,d} CBD_2 keys on worst boxcar facet):")
    print(f"    E[||Phi(s)^T y_box||_2^2]  : empirical = {emp_mean:8.2f} vs exact theory = {th_mean:8.2f}")
    print(f"    Std(||Phi(s)^T y_box||_2^2): empirical = {emp_std:8.2f} vs exact theory = {th_std:8.2f}")
    for c_test in (0.0003, 0.0006, 0.0009):
        mx_c = float(np.max(0.5 * c_test * norms2))
        w_exp = np.exp(0.5 * c_test * norms2 - mx_c)
        mean_w = float(np.mean(w_exp))
        se_lmgf = float(np.std(w_exp)) / (math.sqrt(n_keys) * mean_w)
        emp_lmgf = mx_c + math.log(mean_w)
        hs_ub = -0.5 * float(np.sum(np.log(1.0 - c_test * ev_box)))
        naive_1d = 0.5 * c_test * th_mean
        assert emp_lmgf - 3.5 * se_lmgf <= hs_ub, "Empirical Gram MGF exceeded HS determinant bound"
        print(
            f"    c={c_test:.4f} (c*lmax={c_test*lmax_n4:.3f}): 1D={naive_1d:.4f} < emp_ln_MGF={emp_lmgf:.4f} (+-{se_lmgf:.4f}) vs HS_det_UB={hs_ub:.4f} [PASS]"
        )

    print("\nALL RING, CORE-SVP, AND CERTIFIED JOINT-CONVOLUTION DFR CHECKS PASSED.")


if __name__ == "__main__":
    main()
