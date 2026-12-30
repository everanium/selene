## SELENE: One-Pass Post-Quantum Leech Lattice (Lambda_24) Module-LWE KEM (SELENE-1, SELENE-3, SELENE-5) Go + Assembly Library

Go and multi-architecture Plan 9 SIMD assembly implementation of the **SELENE** one-pass IND-CCA2 post-quantum key encapsulation mechanism across NIST Security Categories 1, 3, and 5 (**SELENE-1**, **SELENE-3**, **SELENE-5**) over the 3-smooth cyclotomic trinomial ring Z_3457[X] / (X^288 - X^144 + 1) and FIPS 202 SHAKE256:

1. **Half-Hadamard Leech Lattice (M_24 / Lambda_24) Zero-Padding Torus Reconciliation (+6.02 dB Coding Gain)**: Rotating the integer Leech lattice L_24 = sqrt(8) * Lambda_24 by twelve 2x2 Hadamard pair blocks forms M_24 = (1/2) * diag(H_2, ..., H_2) * L_24 subset Z^24 with 4Z^24 subset M_24 and exact quotient index [M_24 : 4Z^24] = 2^24. Arithmetic torus embedding ((v * 3457 + 2) >> 2) into {0, 864, 1729, 2593}^24 encodes 24 bits per 24 ring coordinates (1.000 bit/coordinate, zero padding bits across 11 blocks = 264 bits = 33 bytes) at minimum squared Euclidean torus distance q^2 — 4.0x (+6.0206 dB) larger than 1D scalar reconciliation (q^2 / 4) and 2.0x (+3.0103 dB) larger than E_8 reconciliation (q^2 / 2).
2. **+12.5% Module-LWE Dimensions, Uniform CBD_2 Noise, and Certified Joint-Convolution DFR**: SELENE invests the +6.02 dB Leech lattice margin into elevated Module-LWE dimensions kn in {576, 864, 1152} (k in {2, 3, 4} over n = 288 = 12 * 24) with uniform centered binomial noise eta_1 = eta_2 = 2 across all categories, raising Primal Core-SVP blocksize to beta = 439 / 713 / 996 (+9.6 / +26.0 / +35.6 classical bits and +8.7 / +23.6 / +32.3 quantum bits over FIPS 203 ML-KEM-512/768/1024) while certifying Hubbard-Stratonovich Joint-Convolution DFR upper bounds **<= 2^-148.34** (SELENE-1), **<= 2^-200.22** (SELENE-3), and **<= 2^-267.97** (SELENE-5, via lossless 12-bit Encode12(u) with zero u-compression noise).
3. **Zero-Division Pure-int32 Hexacode CVP, Multi-Tier SIMD Assembly, and Full Stack/Register Zeroization**: Executes 100% pure-integer constant-time arithmetic with zero floating-point operations, zero hardware integer division instructions (`DIV` / `IDIV` / `UDIV`), zero secret-indexed lookup tables, associative (dist2, cand_id) Voronoi tie-breaking, a single symmetric primitive (domain-separated FIPS 202 SHAKE256 across all seven random oracles, zero SHAKE128 calls), strict < 3457 public-key canonicality across all 288 * k slots, automatic runtime CPU dispatch across `avx512`, `avx2`, `arm64`, and portable `purego` (20 x86-64 and 10 ARM64 `NOSPLIT` 0-byte-frame assembly kernels), bit-exact Known-Answer Test parity with **[everanium/selene-c](https://github.com/everanium/selene-c)**, and verified stack, register, and arena zeroization (0 allocs/op on pre-parsed and seed-based paths).

[![Go Reference](https://pkg.go.dev/badge/github.com/everanium/selene.svg)](https://pkg.go.dev/github.com/everanium/selene)
[![golangci-lint](https://img.shields.io/badge/golangci--lint-passing-green)](https://golangci-lint.run)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](https://github.com/everanium/selene)
[![License: Apache-2.0 / MIT](https://img.shields.io/badge/License-Apache_2.0_OR_MIT-blue.svg)](#license)

---

## Architecture

- **3-Smooth Cyclotomic Ring Phi_864(X) and 7-Layer 288-Point NTT**: Power-of-two cyclotomic degrees 2^(a-1) are never divisible by 3 and cannot tile cleanly into 24-coordinate Leech blocks. Over Phi_864(X) = X^288 - X^144 + 1 (n = phi(864) = 288 = 12 * 24) and prime q = 3457 = 1 + 4 * 864 = 1 + 2^7 * 3^3 (primitive 864th root zeta_864 = 2401, omega_6 = 723, omega_3 = 722), the ring splits completely into 288 linear slots via one Phi_6 trinomial split, four radix-2 layers (144 -> 9), and two radix-3 layers (9 -> 1), reducing ring multiplication to 288 pointwise products modulo 3457.
- **Normative Zero-DIV Pure-int32 Hexacode Leech CVP Decoder**: Lifts noisy w in Z_3457^24 to integer target T_(2k) = 4 * (w_(2k) + w_(2k+1)) and T_(2k+1) = 4 * (w_(2k) - w_(2k+1)), computes nearest coset quotients via signed 32-bit SplitRank reciprocal qi = ((num + 6914) * 38825 + 3564) >> 29 (exhaustively exact across all 41,476 reachable inputs and all 82,969 contiguous integers in [-41484..+41484]), evaluates the 4-state Miracle Octad Generator / 64-codeword GF(4) Hexacode pull-schedule dynamic program with saturated sentinel `0x58000000`, and selects the unique global minimum under the associative total order (dist2, cand_id).
- **Division-Free SplitRank Compression and SELENE-5 Lossless Encode12(u)**: For d < 12, Compress_d(x) computes ((x * 2^d + 1728) * 19878357) >> 36 with a single branchless remainder sign correction (exact across all 41,484 (d, x) pairs for d in 1..12). For SELENE-5 (du = 12), canonical coefficients u_i in [0..3456] are packed losslessly into 12 little-endian bits (c_u = 0) and reduced branchlessly modulo 3457 on decryption; any malformed ciphertext containing a non-canonical 12-bit slot in [3457..4095] cannot match canonical FO re-encryption output (< 3457) and deterministically triggers implicit rejection.
- **Unified 7-Oracle SHAKE256 Schedule, Zero-Padding 33-Byte FO KEM, and Hardware SIMD Dispatch**: All seven random oracles absorb fixed-width pairwise prefix-free domain tags `"SELENE-v1-{G,MAT,CBD,PK,H,KDF,REJ}" || byte(param_id)` into an internal zero-allocation `shake256State` sponge (512-bit capacity across all categories). Encapsulation maps all 264 bits of the 33-byte FO message m directly onto 11 M_24 blocks with zero padding bits, and decapsulation unconditionally re-encrypts and selects `ss_ok` vs `ss_rej` via constant-time bitmasks. Dispatches automatically at runtime across `avx512` (AVX-512F/BW/DQ/VL + OS XSAVE ZMM), `avx2` (AVX + AVX2 + BMI1 + OS XSAVE YMM), `arm64` (baseline ARMv8-A ASIMD/NEON), and portable `purego`; all 20 x86-64 and 10 ARM64 Plan 9 assembly kernels execute with 0-byte stack frames (`NOSPLIT`) and scrub all live vector registers, opmasks, and scratch GPRs before returning.

---

## Public API

See **[`API.md`](API.md)** for complete Go type definitions, function signatures, error values, and zeroization guarantees.

| Category | Exported Symbols | Sizes | Summary |
| :--- | :--- | :---: | :--- |
| **[Constants & Sizes](API.md#1-types-and-constants)** | `Version`, `VersionMajor`, `VersionMinor`, `VersionPatch`, `Q`, `N`, `LeechBlocks`, `VCoeffs`, `SecretKeySeedSize`, `SharedSecretSize`, `CoinsSize`, `MessageSize`, `SELENE{1,3,5}PublicKeySize`, `SELENE{1,3,5}CiphertextSize`, `SELENE{1,3,5}CoinsSize`, `SELENE{1,3,5}MessageSize`, `SELENE{1,3,5}{K,DU,DV}` | 32–1,926 B | Version constants, ring constants, and wire sizes for SELENE-1, SELENE-3, and SELENE-5 |
| **[Tier Dispatch & Hygiene](API.md#2-runtime-dispatch-self-test-and-memory-zeroization)** | `TierID`, `TierAuto`, `TierPureGo`, `TierAVX2`, `TierAVX512`, `TierARM64`, `TierARMCrypto`, `Tier`, `TierCode`, `AvailableTiers`, `SetTier`, `SetTierCode`, `UseHardwareAcceleration`, `SelfTest`, `Zeroize` | — | Runtime tier selection (`SELENE_FORCE_TIER` / `SELENE_TIER`), CAST `SelfTest`, and DSE-safe `Zeroize` |
| **[Typed KEM (SELENE-1/3/5)](API.md#3-strongly-typed-kem-api-selene-1-selene-3-selene-5)** | `PublicKey{1,3,5}`, `ExpandedSecretKey{1,3,5}`, `KeyGen{1,3,5}`, `KeyGenDerand{1,3,5}`, `KeyGenDerandInto{1,3,5}`, `ParsePublicKey{1,3,5}`, `ExpandSecretKey{1,3,5}`, `DecapsFromSeed{1,3,5}` | 64–1,926 B | Compile-time sized KEM handles caching A^T and `h_pk`, 0-alloc `*Into` paths, and `Close()` |
| **[Polymorphic `ParamSet` API](API.md#4-polymorphic-paramset-kem-api)** | `ParamSet` (`SELENE1`, `SELENE3`, `SELENE5`), `PublicKey`, `ExpandedSecretKey`, `KeyGen`, `KeyGenDerand`, `ParsePublicKey`, `ExpandSecretKey`, `Encaps`, `EncapsDerand`, `DecapsFromSeed` | 64–1,926 B | Slice-oriented algorithm-agile KEM interface |
| **[Leech Primitives](API.md#5-low-level-leech-lattice-primitives)** | `LeechEncodeBlock`, `LeechDecodeBlock` | 24 b / 48 B | Constant-time 24-bit M_24 torus encoder and normative 0-DIV int32 Hexacode Leech CVP decoder |

---

## Parameter Sets and Comparison with FIPS 203 ML-KEM

Common wire sizes across SELENE-1, SELENE-3, and SELENE-5: `SecretKeySeedSize` = 64 B (d[32] || z[32]), `SharedSecretSize` = 32 B, `CoinsSize` / `MessageSize` = 33 B (264 bits across 11 M_24 blocks, 0 padding bits).

| Scheme | Cat | n | k | kn | q | eta_1 / eta_2 | du / dv | PK (B) | CT (B) | PK + CT (B) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: |
| **ML-KEM-512** | 1 | 256 | 2 | 512 | 3329 | 3 / 2 | 10 / 4 | 800 | 768 | 1,568 |
| **SELENE-1** | **1** | **288** | **2** | **576** | **3457** | **2 / 2** | **10 / 3** | **896** | **819** | **1,715** |
| **ML-KEM-768** | 3 | 256 | 3 | 768 | 3329 | 2 / 2 | 10 / 4 | 1,184 | 1,088 | 2,272 |
| **SELENE-3** | **3** | **288** | **3** | **864** | **3457** | **2 / 2** | **10 / 5** | **1,328** | **1,245** | **2,573** |
| **ML-KEM-1024** | 5 | 256 | 4 | 1024 | 3329 | 2 / 2 | 11 / 5 | 1,568 | 1,568 | 3,136 |
| **SELENE-5** | **5** | **288** | **4** | **1152** | **3457** | **2 / 2** | **12\* / 6** | **1,760** | **1,926** | **3,686** |

| Scheme | Cat | beta_primal | Core-SVP C (0.292*b) | Core-SVP Q (0.265*b) | Q (0.257*b) | Dual C | Certified Joint DFR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **ML-KEM-512** | 1 | 406 | 118.6 | 107.6 | 104.3 | 117.0 | 2^-138.80 |
| **SELENE-1** | **1** | **439** | **128.2** | **116.3** | **112.8** | **126.7** | **<= 2^-148.34** |
| **ML-KEM-768** | 3 | 624 | 182.2 | 165.4 | 160.4 | 180.2 | 2^-164.80 |
| **SELENE-3** | **3** | **713** | **208.2** | **188.9** | **183.2** | **206.2** | **<= 2^-200.22** |
| **ML-KEM-1024** | 5 | 874 | 255.2 | 231.6 | 224.6 | 252.6 | 2^-174.80 |
| **SELENE-5** | **5** | **996** | **290.8** | **263.9** | **256.0** | **288.2** | **<= 2^-267.97** |

(In SELENE-5, 12* denotes lossless 12-bit Encode12(u) encoding of canonical coefficients in [0..3456] with zero compression noise c_u = 0.)

### Unified 7-Oracle SHAKE256 Schedule

| Oracle | Absorbed Byte Input | Output Length | Role |
| :--- | :--- | :---: | :--- |
| **1. G** | `"SELENE-v1-G"` \|\| byte(id) \|\| d[32] | 64 B | Expands keygen seed d -> (rho[32], sigma[32]) |
| **2. MAT** | `"SELENE-v1-MAT"` \|\| byte(id) \|\| byte(j) \|\| byte(i) \|\| rho[32] | XOF stream | Rejection-samples uniform NTT matrix entry A_hat[i][j] |
| **3. CBD** | `"SELENE-v1-CBD"` \|\| byte(id) \|\| byte(nonce) \|\| seed[32] | 144 B | Constant-time CBD_2 noise polynomial (4 bits/coeff * 288) |
| **4. PK** | `"SELENE-v1-PK"` \|\| byte(id) \|\| pk[pk_bytes] | 32 B | Public-key transcript digest h_pk |
| **5. H** | `"SELENE-v1-H"` \|\| byte(id) \|\| m[33] \|\| h_pk[32] | 64 B | Derives (k_bar[32], pke_coins[32]) from 33-byte FO message m |
| **6. KDF** | `"SELENE-v1-KDF"` \|\| byte(id) \|\| k_bar[32] \|\| ct[ct_bytes] | 32 B | Derives shared secret ss on valid ciphertext |
| **7. REJ** | `"SELENE-v1-REJ"` \|\| byte(id) \|\| z[32] \|\| ct[ct_bytes] | 32 B | Derives implicit-rejection output ss_rej on malformed ciphertext |

---

## Benchmarks

Single-goroutine latency in microseconds (µs/op, measured via `go test -run=^none -bench=. -benchmem .`; 0 allocs/op across `KeyGenDerandInto*`, `PublicKey*.EncapsDerand*`, `ExpandedSecretKey*.Decaps*`, `DecapsFromSeed*`, `NTT288`, `InvNTT288`, and `LeechCVP24`; 2 allocs/op on slice-returning `EncapsDerand` over raw public-key bytes):

### 1. x86-64 — Intel Core i7-11700K (Rocket Lake, 3.60 GHz, linux/amd64)

| Operation | `purego` (µs) | `avx2` (µs) | `avx512` (µs) | Speedup (`avx512` vs `purego`) |
| :--- | ---: | ---: | ---: | :---: |
| **SELENE-1 KeyGen (`KeyGenDerandInto1`)** | 38.3 | 9.8 | **7.3** | 5.2x |
| **SELENE-1 Encaps (`PublicKey1`)** | 40.4 | 12.4 | **10.5** | 3.8x |
| **SELENE-1 Encaps (raw pk bytes)** | 54.4 | 19.2 | **15.5** | 3.5x |
| **SELENE-1 Decaps (`ExpandedSecretKey1`)** | 1,382.2 | 104.4 | **56.4** | 24.5x |
| **SELENE-1 DecapsFromSeed (`DecapsFromSeed1`)** | 1,414.3 | 122.8 | **63.0** | 22.4x |
| **SELENE-3 KeyGen (`KeyGenDerandInto3`)** | 66.1 | 18.6 | **13.6** | 4.9x |
| **SELENE-3 Encaps (`PublicKey3`)** | 56.9 | 15.2 | **12.5** | 4.6x |
| **SELENE-3 Encaps (raw pk bytes)** | 86.1 | 29.0 | **22.9** | 3.8x |
| **SELENE-3 Decaps (`ExpandedSecretKey3`)** | 1,406.0 | 110.2 | **59.9** | 23.5x |
| **SELENE-3 DecapsFromSeed (`DecapsFromSeed3`)** | 1,469.3 | 131.4 | **73.9** | 19.9x |
| **SELENE-5 KeyGen (`KeyGenDerandInto5`)** | 100.5 | 25.9 | **18.9** | 5.3x |
| **SELENE-5 Encaps (`PublicKey5`)** | 75.4 | 17.0 | **13.4** | 5.6x |
| **SELENE-5 Encaps (raw pk bytes)** | 121.4 | 37.9 | **28.9** | 4.2x |
| **SELENE-5 Decaps (`ExpandedSecretKey5`)** | 1,433.3 | 125.9 | **62.8** | 22.8x |
| **SELENE-5 DecapsFromSeed (`DecapsFromSeed5`)** | 1,529.5 | 142.0 | **81.8** | 18.7x |
| `NTT288` / `InvNTT288` (288-point radix-2/3 NTT) | 3.70 / 4.02 | 0.27 / 0.29 | **0.19 / 0.21** | 19.5x / 19.1x |
| `LeechCVP24` (single 24D Hexacode Leech CVP block) | 119.7 | 7.78 | **3.71** | 32.3x |

### 2. ARM64 — AWS Graviton4 (c8g.4xlarge, Neoverse-V2, linux/arm64)

| Operation | `purego` (µs) | `arm64` NEON (µs) | Speedup (`arm64` vs `purego`) |
| :--- | ---: | ---: | :---: |
| **SELENE-1 KeyGen (`KeyGenDerandInto1`)** | 39.5 | **23.3** | 1.7x |
| **SELENE-1 Encaps (`PublicKey1`)** | 43.3 | **22.7** | 1.9x |
| **SELENE-1 Encaps (raw pk bytes)** | 55.9 | **37.2** | 1.5x |
| **SELENE-1 Decaps (`ExpandedSecretKey1`)** | 1,328.1 | **173.0** | 7.7x |
| **SELENE-1 DecapsFromSeed (`DecapsFromSeed1`)** | 1,364.8 | **195.0** | 7.0x |
| **SELENE-3 KeyGen (`KeyGenDerandInto3`)** | 65.4 | **41.3** | 1.6x |
| **SELENE-3 Encaps (`PublicKey3`)** | 60.1 | **29.8** | 2.0x |
| **SELENE-3 Encaps (raw pk bytes)** | 86.0 | **58.2** | 1.5x |
| **SELENE-3 Decaps (`ExpandedSecretKey3`)** | 1,348.3 | **183.7** | 7.3x |
| **SELENE-3 DecapsFromSeed (`DecapsFromSeed3`)** | 1,419.7 | **223.8** | 6.3x |
| **SELENE-5 KeyGen (`KeyGenDerandInto5`)** | 98.1 | **60.5** | 1.6x |
| **SELENE-5 Encaps (`PublicKey5`)** | 76.5 | **34.9** | 2.2x |
| **SELENE-5 Encaps (raw pk bytes)** | 120.6 | **79.2** | 1.5x |
| **SELENE-5 Decaps (`ExpandedSecretKey5`)** | 1,371.8 | **193.9** | 7.1x |
| **SELENE-5 DecapsFromSeed (`DecapsFromSeed5`)** | 1,471.6 | **253.3** | 5.8x |
| `NTT288` / `InvNTT288` (288-point radix-2/3 NTT) | 3.98 / 4.47 | **0.84 / 0.91** | 4.7x / 4.9x |
| `LeechCVP24` (single 24D Hexacode Leech CVP block) | 115.6 | **12.8** | 9.0x |

### 3. Reference Comparison with FIPS 203 ML-KEM Implementations

Single-goroutine latency in microseconds (µs/op, Go 1.27, `-benchtime=500ms`) comparing `selene` against the Go standard library (`crypto/mlkem`) and Cloudflare CIRCL (`circl/kem/mlkem`) on the same hosts (`—` denotes an unimplemented parameter set or unimplemented SIMD tier):

**x86-64 — Intel Core i7-11700K (Rocket Lake, 3.60 GHz, linux/amd64)**

| Category & Operation | stdlib pure | stdlib SIMD | circl AVX2 | circl AVX-512 | selene purego | selene avx2 | selene avx512 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Cat 1 KeyGen** (64 B seed) | — | — | 12.5 | — | 38.3 | 9.8 | **7.3** |
| **Cat 1 Encaps** (parsed PK) | — | — | **6.2** | — | 40.4 | 12.4 | 10.5 |
| **Cat 1 Encaps** (raw PK) | — | — | **12.7** | — | 54.4 | 19.2 | 15.5 |
| **Cat 1 Decaps** (expanded SK) | — | — | **10.2** | — | 1,382.2 | 104.4 | 56.4 |
| **Cat 1 DecapsFromSeed** | — | — | **21.8** | — | 1,414.3 | 122.8 | 63.0 |
| **Cat 3 KeyGen** (64 B seed) | 47.1 | — | 19.3 | — | 66.1 | 18.6 | **13.6** |
| **Cat 3 Encaps** (parsed PK) | 36.0 | — | **7.2** | — | 56.9 | 15.2 | 12.5 |
| **Cat 3 Encaps** (raw PK) | 54.2 | — | **19.9** | — | 86.1 | 29.0 | 22.9 |
| **Cat 3 Decaps** (expanded SK) | 53.2 | — | **12.4** | — | 1,406.0 | 110.2 | 59.9 |
| **Cat 3 DecapsFromSeed** | 98.7 | — | **30.8** | — | 1,469.3 | 131.4 | 73.9 |
| **Cat 5 KeyGen** (64 B seed) | 70.8 | — | 27.2 | — | 100.5 | 25.9 | **18.9** |
| **Cat 5 Encaps** (parsed PK) | 54.1 | — | **9.0** | — | 75.4 | 17.0 | 13.4 |
| **Cat 5 Encaps** (raw PK) | 84.8 | — | **28.2** | — | 121.4 | 37.9 | 28.9 |
| **Cat 5 Decaps** (expanded SK) | 82.0 | — | **15.6** | — | 1,433.3 | 125.9 | 62.8 |
| **Cat 5 DecapsFromSeed** | 156.0 | — | **42.6** | — | 1,529.5 | 142.0 | 81.8 |

**ARM64 — AWS Graviton4 (c8g.4xlarge, Neoverse-V2, linux/arm64)**

| Category & Operation | stdlib pure | stdlib SIMD | circl ARM64 | selene purego | selene arm64 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Cat 1 KeyGen** (64 B seed) | — | — | 23.8 | 39.5 | **23.3** |
| **Cat 1 Encaps** (parsed PK) | — | — | **17.7** | 43.3 | 22.7 |
| **Cat 1 Encaps** (raw PK) | — | — | **28.6** | 55.9 | 37.2 |
| **Cat 1 Decaps** (expanded SK) | — | — | **27.2** | 1,328.1 | 173.0 |
| **Cat 1 DecapsFromSeed** | — | — | **50.8** | 1,364.8 | 195.0 |
| **Cat 3 KeyGen** (64 B seed) | 56.7 | — | **39.6** | 65.4 | 41.3 |
| **Cat 3 Encaps** (parsed PK) | 48.0 | — | **25.0** | 60.1 | 29.8 |
| **Cat 3 Encaps** (raw PK) | 66.8 | — | **46.2** | 86.0 | 58.2 |
| **Cat 3 Decaps** (expanded SK) | 70.2 | — | **37.5** | 1,348.3 | 183.7 |
| **Cat 3 DecapsFromSeed** | 126.1 | — | **76.9** | 1,419.7 | 223.8 |
| **Cat 5 KeyGen** (64 B seed) | 86.2 | — | 61.2 | 98.1 | **60.5** |
| **Cat 5 Encaps** (parsed PK) | 72.4 | — | **33.9** | 76.5 | 34.9 |
| **Cat 5 Encaps** (raw PK) | 103.2 | — | **70.2** | 120.6 | 79.2 |
| **Cat 5 Decaps** (expanded SK) | 108.1 | — | **50.3** | 1,371.8 | 193.9 |
| **Cat 5 DecapsFromSeed** | 193.2 | — | **111.2** | 1,471.6 | 253.3 |

Notes on architectural scope and standalone benchmark isolation:
- Go `crypto/mlkem` omits Category 1 (ML-KEM-512) and implements polynomial/NTT arithmetic strictly in portable Go without SIMD assembly tiers; `circl/kem/mlkem` accelerates 4-way AVX2 and 2-way ARM64 Keccak-f[1600] sponges while keeping polynomial/NTT arithmetic in Go without an `avx512` tier.
- On Decaps, ML-KEM decodes 1 bit per coordinate via 1D threshold rounding (< 0.1 µs), whereas `selene` executes 11 constant-time 24D Hexacode Leech lattice CVP decodings (11 x 3.71 µs = 40.8 µs on `avx512`, 11 x 12.8 µs = 140.8 µs on `arm64`) to realize the +6.02 dB coding gain (+9.6 to +35.6 Core-SVP bits and DFR <= 2^-148.34 to 2^-267.97) plus full stack, arena, and register zeroization (0 allocs/op on pre-parsed and seed paths).
- Third-party ML-KEM benchmark harnesses are intentionally not bundled in this repository so `go.mod` remains free of external cryptographic dependencies.

---

## Security Scope and Physical Side-Channel Note

- **Software Constant-Time vs. Physical Side Channels**: Division-free SplitRank arithmetic, zero secret-dependent branches or array lookups across the 288-point NTT, `CBD_2` sampler, and 32-bit Hexacode Leech CVP decoder, unconditional Fujisaki-Okamoto re-encryption, and stack/arena scrubbing defend against software timing and cache-access observers. Physical differential power or electromagnetic (DPA/EMA) resistance on embedded targets requires hardware countermeasures or Boolean/arithmetic masking.
- **3-Smooth Cyclotomic Ring Structure and QROM Reduction**: SELENE operates over Q(zeta_864) (X^288 - X^144 + 1) at module ranks k in {2, 3, 4} and small prime modulus q = 3457, outside the overstretched NTRU regime targeted by subfield attacks, while the Phi_864 trinomial embedding spectrum ({1/2, 3/2}) is absorbed directly into the certified joint-convolution DFR bounds. IND-CCA2 security follows the Hofheinz-Hovelmanns-Kiltz FO^(not-perp) reduction in the QROM over FIPS 202 SHAKE256.

---

## Cryptanalytic and Algebraic Verification Suite (`analysis/`)

[`analysis/README.md`](analysis/README.md) documents the deterministic verification suite covering:
- **`leech_cvp`**: G_24[24, 12, 8] weight enumerator and self-duality, M_24 HNF bijection, exhaustive 41,476-input 0-DIV int32 reciprocal verification, scalar vs 4/8/16-lane SIMD vs 4,096-codeword brute-force parity, five Voronoi boundary tie KATs, packing-sphere zero-error decoding, and Gaussian BLER comparison against 1D and E_8 baselines.
- **`param_security_dfr`**: Phi_864 splitting modulo 3457, real cyclotomic DFT factorization (lambda_max(G) = 666.81, norm-6 cap L_max,n6 = 972.00), Primal/Dual Core-SVP comparison against ML-KEM-512/768/1024, Certified Hubbard-Stratonovich Joint-Convolution DFR prover (<= 2^-148.34 / <= 2^-200.22 / <= 2^-267.97), and 20,000-key Monte Carlo Gram MGF validation.
- **`selene_ref`**: 288-point NTT vs schoolbook multiplication, exhaustive 41,484-input SplitRank Compress_d check, SampleNTT overflow tail bounds, 21-instance prefix-freeness and non-affinity, and six canonical KEM KAT vectors.
- **`kat_summary`**: Cross-tier Go verification of `SelfTest()`, all five Voronoi tie KATs, all six canonical KEM KATs, < 3457 PK canonicality, and all 18 implicit-rejection tamper vectors.

---

## Reproduce

### 1. Run Complete Test Suite
```bash
# Run static checks, unit tests, canonical KATs, Voronoi boundary ties, tamper checks, and zeroization tests:
go vet ./...
go test -v -count=1 ./...

# Run under the Go race detector, unoptimized (-N -l), and pointer-discipline checks:
go test -race -count=1 ./...
go test -gcflags="all=-N -l" -count=1 ./...
go test -gcflags="all=-d=checkptr=1" -count=1 ./...

# Verify portable purego build and cross-architecture compilation:
go test -tags purego -v -count=1 ./...
GOARCH=386 go test -tags purego -c -o /tmp/selene_386.test .
GOARCH=s390x go test -tags purego -c -o /tmp/selene_s390x.test .
GOARCH=arm64 go vet ./...
rm -f /tmp/selene_386.test /tmp/selene_s390x.test
```

### 2. Test Specific Execution Tiers
Set `SELENE_FORCE_TIER` (or `SELENE_TIER`) to force a specific execution tier at startup:
```bash
SELENE_FORCE_TIER=purego go test -v -count=1 ./...
SELENE_FORCE_TIER=avx2 go test -v -count=1 ./...
SELENE_FORCE_TIER=avx512 go test -v -count=1 ./...
SELENE_FORCE_TIER=arm64 go test -v -count=1 ./...
```

### 3. Run Benchmarks
```bash
# Auto-selected tier with allocation accounting:
go test -run=^none -bench=. -benchmem ./...

# Benchmark individual tiers:
SELENE_FORCE_TIER=purego go test -run=^none -bench=. -benchtime=500ms .
SELENE_FORCE_TIER=avx2 go test -run=^none -bench=. -benchtime=500ms .
SELENE_FORCE_TIER=avx512 go test -run=^none -bench=. -benchtime=500ms .
SELENE_FORCE_TIER=arm64 go test -run=^none -bench=. -benchtime=500ms .
```

### 4. Run Cryptanalytic & Algebraic Verification Suite
```bash
python3 analysis/run.py list
python3 analysis/run.py all --quick
python3 analysis/run.py all
```

---

## Usage Example

```go
package main

import (
	"fmt"

	"github.com/everanium/selene"
)

func main() {
	// 0. Optional power-on Known-Answer Self-Test (CAST)
	if err := selene.SelfTest(); err != nil {
		panic(err)
	}
	fmt.Printf("Active tier: %s\n", selene.Tier())

	// 1. Strongly-typed SELENE-1 KeyGen, ParsePublicKey, Encaps, and pre-expanded Decaps
	pkBytes, dkSeed, err := selene.KeyGen1()
	if err != nil {
		panic(err)
	}
	sk := selene.ExpandSecretKey1(&dkSeed)
	defer sk.Close()
	selene.Zeroize(dkSeed[:])

	pk, err := selene.ParsePublicKey1(pkBytes[:])
	if err != nil {
		panic(err)
	}
	ct, ssSender, err := pk.Encaps()
	if err != nil {
		panic(err)
	}
	ssReceiver, err := sk.Decaps(ct[:])
	if err != nil {
		panic(err)
	}
	fmt.Printf("SELENE-1 shared secret match: %v (pk=%d B, ct=%d B)\n",
		ssSender == ssReceiver, len(pkBytes), len(ct))

	// 2. Scrub ephemeral shared secrets when finished
	selene.Zeroize(ssSender[:])
	selene.Zeroize(ssReceiver[:])
}
```

---

## References

1. **Sphere Packings, Lattices and Groups & Maximum-Likelihood Soft Decision Decoding of Binary Block Codes and the Leech Lattice**
   John H. Conway, Neil J. A. Sloane, Grundlehren der mathematischen Wissenschaften, vol. 290, 3rd ed., Springer, 1999; and Alexander Vardy, Yair Be'ery, IEEE Transactions on Information Theory, vol. 39, no. 4, pp. 1435–1444, 1993.

2. **On Ideal Lattices and Learning with Errors over Rings**
   Vadim Lyubashevsky, Chris Peikert, Oded Regev.
   Advances in Cryptology — EUROCRYPT 2010, LNCS vol. 6110, pp. 1–23, and Journal of the ACM, vol. 60, no. 6, Article 43, 2013.

3. **Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)**
   National Institute of Standards and Technology (NIST).
   Federal Information Processing Standards Publication 203 (FIPS 203), August 2024, [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203).

4. **A Modular Analysis of the Fujisaki-Okamoto Transformation**
   Dennis Hofheinz, Kathrin Hovelmanns, Eike Kiltz.
   Theory of Cryptography Conference (TCC 2017), Part I, LNCS vol. 10677, pp. 341–371, [IACR ePrint 2017/604](https://eprint.iacr.org/2017/604).

5. **SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions**
   National Institute of Standards and Technology (NIST).
   Federal Information Processing Standards Publication 202 (FIPS 202), August 2015, [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202).

---

## Release Verification

Release tags, commits, and `SHA256SUMS` manifests (`SHA256SUMS.sig`) are signed with the project Ed25519 signing key:

- **Public key:** `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F andrew@encloud.blue`
- **Fingerprint:** `SHA256:Fo2/bsjgnGr4KtJZgr83Q4NE/ZGeY7dTOx7vzukqvAo`

```sh
printf 'andrew@encloud.blue ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F\n' > /tmp/selene-allowed-signers
git -c gpg.ssh.allowedSignersFile=/tmp/selene-allowed-signers verify-tag <tag>
ssh-keygen -Y verify -f /tmp/selene-allowed-signers -I andrew@encloud.blue -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum --check SHA256SUMS
```

---

## License

Dual-licensed under either:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

Copyright (c) 2026 Andrey Kuvshinov.
