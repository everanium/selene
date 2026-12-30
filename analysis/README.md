# Cryptanalytic, Algebraic, and Lattice-CVP Analysis of `selene`

This directory contains the reproducible mathematical, algebraic, lattice-reconciliation, and Known-Answer Test (KAT) verification suite for the three security categories of `selene` (SELENE-1, SELENE-3, and SELENE-5 over the 3-smooth cyclotomic trinomial ring Z_3457[X] / (X^288 - X^144 + 1) with Half-Hadamard Leech lattice M_24 torus reconciliation):

1. **Half-Hadamard Leech Lattice (M_24 / Lambda_24) Torus Embedding and Normative Zero-Division 32-Bit Integer Hexacode CVP Decoder:** Extended binary Golay code G_24[24, 12, 8] construction via the 4x6 Miracle Octad Generator (MOG) and 64-codeword hexacode H_6 over GF(4), integer Hermite Normal Form (HNF) bijection {0, 1}^24 <-> M_24 / 4Z^24 with 4Z^24 subset M_24 and [M_24 : 4Z^24] = 2^24, zero-LUT arithmetic torus mapping ((v * 3457 + 2) >> 2) achieving minimum squared Euclidean distance q^2 (+6.0206 dB over 1D scalar reconciliation), exhaustive verification of the signed 32-bit SplitRank floor reciprocal ((num + 6914) * 38825 + 3564) >> 29, and bit-exact tie-breaking equivalence across scalar execution, 4/8/16-lane SIMD horizontal butterfly reductions, and canonical 4,096-codeword brute-force CVP decoding.
2. **Cyclotomic Phi_864 DFT Spectral Envelope, Core-SVP Security, and Certified Hubbard-Stratonovich Joint-Convolution DFR:** Number-theoretic splitting of Phi_864(X) = X^288 - X^144 + 1 modulo q = 3457 = 1 + 4 * 864 (zeta_864 = 2401, omega_6 = 723, omega_3 = 722), exact real cyclotomic DFT factorization Psi(y_tilde) = J^T * D_2x2(y_tilde) * J with J^T * J eigenvalues {1/2, 3/2}, global norm-4 spectral maximum lambda_max(G) = 666.81 and universal norm-6 Golay dodecad spectral cap L_max,n6 = 972.00, Primal uSVP and Dual Core-SVP security gains over FIPS 203 ML-KEM-512/768/1024, and certified Hubbard-Stratonovich joint-convolution decryption failure rate upper bounds across all 2,162,160 norm-4 and 184,504,320 norm-6 Voronoi facets.
3. **Full 288-Point Radix-2/3 NTT, SplitRank Compression, Unified 7-Oracle SHAKE256 Schedule, and Cross-Implementation KAT Parity:** Exact 7-layer 288-point NTT/InvNTT equivalence against schoolbook multiplication modulo X^288 - X^144 + 1, exhaustive verification of division-free SplitRank Compress_d across all 41,484 (d, x) pairs (d in 1..12, x in 0..3456), lossless Encode12(u) encoding for SELENE-5 with non-canonical >= 3457 Fujisaki-Okamoto implicit rejection, pairwise prefix-freeness and first-order non-affinity of all 21 (oracle, param_id) SHAKE256 instances, and bit-for-bit parity between the Python reference suite and the Go package across all five Voronoi boundary tie KATs and all six canonical KEM KAT vectors (including 18 implicit-rejection tamper vectors).

Every check in `analysis/run.py` prints its deterministic verification report to standard output, removes all temporary build and bytecode directories on exit, and verifies or records reference logs in `analysis/results/`.

## Results

| Claim, within the stated model | Result | Check |
|---|---|---|
| **A.** **Half-Hadamard Leech Lattice M_24 Bijection and Normative Zero-DIV 32-Bit Hexacode CVP Equivalence:** G_24[24, 12, 8] constructed from H_6 (64 codewords) and the 4x6 MOG has exact weight distribution (1, 759, 2576, 759, 1) and Euclidean self-duality; M_24 = (1/2) * diag(H_2, ..., H_2) * L_24 has det(M_24) = 2^24, minimum squared norm 16, and upper-triangular HNF diagonal with 5 rows of order 4 (2 bits each) and 14 rows of order 2 (1 bit each = 24 bits total, 0 padding bits across 11 blocks = 33 bytes); the zero-division int32 reciprocal ((num + 6914) * 38825 + 3564) >> 29 is 100% exact across all **41,476 / 41,476** reachable (T_i, m, b) tuples and **82,969 / 82,969** contiguous numerators in [-41484, +41484]; and the pull-schedule 4-state DP with saturated sentinel `0x58000000` and total lexicographic order (dist2, cand_id) matches 4-lane, 8-lane, and 16-lane SIMD tree reductions and 4,096-codeword brute-force CVP bit-for-bit across **5 / 5** Voronoi boundary tie KATs, **100 / 100** synthetic 512-way ties, **100 / 100** random torus targets, and **500 / 500** packing-sphere boundary errors (0 failures inside R_pack = 1728.5) | holds | `leech_cvp`, `kat_summary` |
| **B.** **Cyclotomic Phi_864 DFT Spectral Bounds, Core-SVP Security, and Certified Joint-Convolution DFR:** Over R_q = Z_3457[X] / (X^288 - X^144 + 1) with uniform CBD_2 noise (eta_1 = eta_2 = 2), the real cyclotomic DFT operator J satisfies J^T * J = [[I_144, 0.5 * I_144], [0.5 * I_144, I_144]] (eigenvalues {1/2, 3/2}) and diagonalizes trinomial bilinear convolution Psi(y_tilde) = J^T * D_2x2(y_tilde) * J to machine precision (< 1e-11), certifying global norm-4 Gram spectral maximum **lambda_max(G) = 666.81** (on boxcar minimal vectors of shape (1^16, 0^8) in blocks 6..10) and universal norm-6 spectral cap **L_max,n6 = 972.00** (since (1, 0)^12 is not in G_24, capping dodecad DC sums to \|sum y_j\| <= 18); Hubbard-Stratonovich sub-Gaussian determinant (r = 0), 2D Gauss-Hermite SVD-split Taylor-sech^2 (r = 2), and Karamata convex-majorization union bounds over all 2,162,160 norm-4 and 184,504,320 norm-6 facets certify Joint-Convolution DFR **<= 2^-148.34 (< 2^-128)** for SELENE-1, **<= 2^-200.22 (< 2^-192)** for SELENE-3, and **<= 2^-267.97 (< 2^-256)** for SELENE-5, while raising Primal Core-SVP blocksize to beta = **439 / 713 / 996** (**+9.6 / +26.0 / +35.6** classical bits and **+8.7 / +23.6 / +32.3** quantum bits over FIPS 203 ML-KEM-512/768/1024) | holds | `param_security_dfr` |
| **C.** **288-Point Radix-2/3 NTT, Exhaustive SplitRank Compression, and Unified 7-Oracle SHAKE256 Invariants:** The 7-layer 288-point NTT (Phi_6 split + 4 radix-2 + 2 radix-3 layers) and InvNTT match schoolbook multiplication modulo X^288 - X^144 + 1 bit-for-bit; SplitRank floor reciprocal ((num * 19878357) >> 36) with single sign-bit remainder correction reproduces round(x * 2^d / 3457) mod 2^d across **41,484 / 41,484** pairs (d in 1..12, x in 0..3456); streaming SampleNTT overflows 5 SHAKE256 rate blocks (680 B) with exact binomial tail probability **2^-88.6618** (2^-220.8023 beyond 6 blocks = 816 B); and all **21 / 21** (oracle, param_id) SHAKE256 prefixes are pairwise prefix-free and pass first-order non-affinity plus d[32], z[32], and 33-byte m[32] MSB sensitivity checks | holds | `selene_ref` |
| **D.** **Cross-Tier Go Reference Parity, Strict < 3457 PK Canonicality, and Lossless Encode12 Implicit Rejection:** Across every execution tier in `selene.AvailableTiers()`, `selene.SelfTest()`, `LeechEncodeBlock`, `LeechDecodeBlock` on all five Voronoi boundary tie KATs, and all six canonical SELENE-1, SELENE-3, and SELENE-5 KEM KAT vectors match `py/selene_ref.py` and `py/leech_cvp.py` bit-for-bit, strictly reject non-canonical public keys (>= 3457) in constant time, and match all 18 deterministic implicit-rejection digests (including non-canonical u[0] = 3457 on SELENE-5) | holds | `kat_summary` |

---

### A. Half-Hadamard Leech Lattice (M_24) and Normative Zero-Division 32-Bit Hexacode CVP

Check `leech_cvp` (`py/leech_cvp.py`, `results/leech_cvp.txt`) constructs and verifies the constant-time 24-dimensional Leech lattice reconciliation layer:

1. **Half-Hadamard Lattice M_24 and Zero-LUT Torus Embedding:** Applying twelve 2x2 half-Hadamard pair transforms y_(2k) = (x_(2k) + x_(2k+1)) / 2, y_(2k+1) = (x_(2k) - x_(2k+1)) / 2 to the integer Leech lattice L_24 = sqrt(8) * Lambda_24 yields an integer lattice M_24 subset Z^24 satisfying 4Z^24 subset M_24, [M_24 : 4Z^24] = 2^24, and minimum squared norm 16. Mapping each mod-4 coset coordinate v in {0, 1, 2, 3} to ((v * 3457 + 2) >> 2) in {0, 864, 1729, 2593} embeds 24 message bits per 24 ring coordinates (1.000 bit/coordinate, 0 padding bits across 11 blocks = 264 bits = 33 bytes) at minimum squared Euclidean torus distance q^2 (+6.0206 dB over 1D scalar q^2 / 4 and +3.0103 dB over E_8 q^2 / 2).
2. **Normative Pure-int32 Hexacode CVP and Voronoi Tie KATs:** Lifting w in Z_3457^24 to T_(2k) = 4 * (w_(2k) + w_(2k+1)) and T_(2k+1) = 4 * (w_(2k) - w_(2k+1)) reduces torus reconciliation to argmin_(x in L_24) ||T - 3457 * x||_2^2. Nearest coset quotients are computed via qi = ((num + 6914) * 38825 + 3564) >> 29 strictly in signed 32-bit integers, accumulated with saturated sentinel `0x58000000`, and reduced under the associative strict total order (dist2, cand_id), where cand_id = (m << 8) | (p_col << 7) | (h_idx << 1) | used_flip in {0..511}:

| Voronoi Tie KAT Vector | Tie Geometry | Normative dist2 | cand_id | Decoded msg24 |
| :--- | :--- | ---: | ---: | :---: |
| `w_tie_24way` | 24-way deep-hole tie (`[864, 0] * 12`) | 191185952 | 257 | `0x8852db` |
| `w_tie_3way` | 3-way Voronoi ridge tie (`[864] * 24`) | 191103008 | 4 | `0x001000` |
| `w_tie_antipodal_facet` | 2-way antipodal facet tie | 95606816 | 0 | `0x000000` |
| `w_tie_cross_parity` | 2-way m = 0 vs m = 1 parity tie | 95606816 | 0 | `0x7e002a` |
| `w_tie_crosscol_zflip` | 2-way cross-column z-flip tie | 152041536 | 3 | `0x490000` |

3. **Fixed-Seed Gaussian Block-Error-Rate Comparison (q = 3457, 24 bits/block, N = 400 trials/sigma):**

| Noise sigma | 1D Scalar (ML-KEM, 0 dB) | E_8 Lattice (+3.01 dB) | SELENE Lambda_24 (+6.02 dB) |
| ---: | ---: | ---: | ---: |
| 220.0 | 0.0025 | 0.0000 | **0.0000** |
| 260.0 | 0.0100 | 0.0000 | **0.0000** |
| 300.0 | 0.1050 | 0.0150 | **0.0000** |
| 340.0 | 0.2425 | 0.0750 | **0.0050** |
| 380.0 | 0.3900 | 0.1700 | **0.0825** |
| 420.0 | 0.5975 | 0.4025 | **0.2500** |
| 460.0 | 0.7650 | 0.5800 | **0.4850** |
| 500.0 | 0.8350 | 0.7650 | **0.7050** |

---

### B. Cyclotomic Phi_864 DFT Diagonalization, Core-SVP Security, and Certified Joint-Convolution DFR

Check `param_security_dfr` (`py/param_security_dfr.py`, `results/param_security_dfr.txt`) proves the Certified Joint-Convolution DFR bounds and evaluates Primal/Dual Core-SVP bit-security:

1. **Optimality of Phi_864(X) = X^288 - X^144 + 1 (n = 288 = 12 * 24):** Among 3-smooth cyclotomic trinomials splitting completely modulo q = 3457 = 1 + 4 * 864, Phi_576 (n = 192 = 8 * 24) has only 8 Leech blocks and must drop to 1.5 bits/coordinate (-3.01 dB distance loss) to carry >= 256 bits, whereas Phi_1152 (n = 384 = 16 * 24) is insecure at k = 1 (77.1-bit classical Core-SVP) and skips Category 1 at k = 2 while discarding 5 of 16 blocks of v. Phi_864 tiles 11 of 12 blocks cleanly into 264 bits (33 bytes) at full +6.02 dB gain across k in {2, 3, 4}.
2. **Exact Bilinear Convolution Gram Spectrum and Hubbard-Stratonovich Union Bound:** Because all 24 coordinates in a block share (s, e, r, e_1 + c_u) through trinomial multiplication modulo X^288 - X^144 + 1 (lower-half multiplicity m_j = 431 - j in [288..431], upper-half multiplicity m_j = 432 = 1.5 * n), naive 1D coordinate-independent MGF bounds underestimate variance. Factoring Psi(y_tilde) = J^T * D_2x2(y_tilde) * J over the real cyclotomic DFT operator J (eigenvalues of J^T * J equal to {1/2, 3/2}), bounding the sub-Gaussian MGF of e_1 + c_u (with exact c_u = 0 for SELENE-5 lossless Encode12), integrating (s, e) via the Hubbard-Stratonovich determinant identity (plus 2D Gauss-Hermite r = 2 SVD-split refinement on SELENE-3), and summing over all 2,162,160 norm-4 and 184,504,320 norm-6 Voronoi facets certifies:

| Scheme | Cat | kn | q | eta_1 / eta_2 | du / dv | PK (B) | CT (B) | beta_primal | Core-SVP C (0.292*b) | Core-SVP Q (0.265*b) | Q (0.257*b) | Dual C | Certified Joint DFR |
| :--- | :---: | :---: | :---: | :---: | :---: | ---: | ---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **ML-KEM-512** | 1 | 512 | 3329 | 3 / 2 | 10 / 4 | 800 | 768 | 406 | 118.6 | 107.6 | 104.3 | 117.0 | 2^-138.80 |
| **SELENE-1** | **1** | **576** | **3457** | **2 / 2** | **10 / 3** | **896** | **819** | **439** | **128.2** | **116.3** | **112.8** | **126.7** | **<= 2^-148.34** |
| **ML-KEM-768** | 3 | 768 | 3329 | 2 / 2 | 10 / 4 | 1,184 | 1,088 | 624 | 182.2 | 165.4 | 160.4 | 180.2 | 2^-164.80 |
| **SELENE-3** | **3** | **864** | **3457** | **2 / 2** | **10 / 5** | **1,328** | **1,245** | **713** | **208.2** | **188.9** | **183.2** | **206.2** | **<= 2^-200.22** |
| **ML-KEM-1024** | 5 | 1024 | 3329 | 2 / 2 | 11 / 5 | 1,568 | 1,568 | 874 | 255.2 | 231.6 | 224.6 | 252.6 | 2^-174.80 |
| **SELENE-5** | **5** | **1152** | **3457** | **2 / 2** | **12\* / 6** | **1,760** | **1,926** | **996** | **290.8** | **263.9** | **256.0** | **288.2** | **<= 2^-267.97** |

(In SELENE-5, 12* denotes lossless 12-bit Encode12(u) encoding of canonical coefficients in [0..3456] with zero compression noise c_u = 0.)

---

### C. Python Reference Suite, SplitRank Arithmetic, and Six Canonical KEM KAT Vectors

Check `selene_ref` (`py/selene_ref.py`, `results/selene_ref.txt`) verifies the 288-point radix-2/3 NTT/InvNTT against schoolbook trinomial multiplication, exhaustively tests SplitRank Compress_d across all 41,484 inputs and branchless du == 12 mod-3457 reduction across 0..4095, verifies streaming SampleNTT carry-buffer continuity and exact block-overflow tail probabilities, checks pairwise prefix-freeness and non-affinity across all 21 (oracle, param_id) SHAKE256 instances, and generates the six canonical deterministic KEM KAT vectors and 18 implicit-rejection digests.

---

### D. Cross-Tier Go KAT, Voronoi Tie, and Canonicality Verification

Check `kat_summary` (`go/main.go`, `results/kat_summary.txt`) executes `selene.SelfTest()` and verifies `LeechEncodeBlock`, `LeechDecodeBlock` on all five Voronoi boundary tie KATs, all six canonical SELENE-1/3/5 KEM KAT vectors, strict < 3457 public-key canonicality rejection, and all 18 implicit-rejection tamper vectors across every execution tier reported by `selene.AvailableTiers()`.

---

## Reproducing

### Dependencies

Go at the version in `go.mod` and Python 3.9 or later with `numpy` and `scipy`.

### Running

```
python3 analysis/run.py                             # run all 4 checks and verify/write results/*.txt
python3 analysis/run.py list                        # list all checks with expected run times
python3 analysis/run.py all --quick                 # run every check with reduced grids
python3 analysis/run.py all --record                # regenerate analysis/results/*.txt
python3 analysis/run.py <check> [--quick] [--record]
python3 analysis/run.py clean                       # remove temporary build directory if present
```

Run from the module root. Temporary binaries compiled during `kat_summary` are placed in `analysis/build/` and automatically deleted upon completion so the repository working tree remains clean.

| Directory | Contents |
|---|---|
| `py/` | Half-Hadamard Leech lattice M_24 and normative 0-DIV int32 Hexacode CVP verifier (`leech_cvp.py`), Phi_864 cyclotomic DFT spectral, Core-SVP, and Certified Joint-Convolution DFR prover (`param_security_dfr.py`), and end-to-end SHAKE256 reference implementation and canonical KAT generator (`selene_ref.py`) |
| `go/` | Cross-tier Go KAT, Voronoi boundary tie, implicit-rejection, and < 3457 canonicality runner (`main.go`) |
| `results/` | Deterministic reference logs (`leech_cvp.txt`, `param_security_dfr.txt`, `selene_ref.txt`, `kat_summary.txt`) |
