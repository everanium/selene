// Package selene implements the SELENE one-pass post-quantum Leech lattice
// (Lambda_24) Module-LWE key encapsulation mechanism (SELENE-1, SELENE-3,
// SELENE-5) over the 3-smooth cyclotomic trinomial ring
// Z_3457[X] / (X^288 - X^144 + 1) and FIPS 202 SHAKE256.
//
// SELENE pairs a complete 288-point radix-2/3 Number Theoretic Transform over
// Z_3457 (q = 3457 = 1 + 4 * 864, zeta_864 = 2401, omega_6 = 723, omega_3 = 722)
// with exact 24-dimensional Half-Hadamard Leech lattice (M_24) torus
// reconciliation:
//
//   - Zero-LUT arithmetic torus embedding ((v * 3457 + 2) >> 2) mapping 11
//     blocks of 24 bits (33 bytes = 264 bits, zero padding bits) onto 264
//     ring coordinates with minimum squared Euclidean distance q^2 (+6.02 dB
//     over 1D scalar reconciliation).
//   - Normative zero-division pure-int32 Hexacode Closest Vector Problem (CVP)
//     decoding with SplitRank floor reciprocal ((num + 6914) * 38825 + 3564) >> 29,
//     saturated int32 sentinel 0x58000000, and associative lexicographic
//     (dist2, cand_id) tie-breaking.
//   - Unified domain-separated FIPS 202 SHAKE256 schedule across all seven
//     random oracles ("SELENE-v1-{G,MAT,CBD,PK,H,KDF,REJ}" || byte(param_id)),
//     strict < 3457 public-key canonicality validation across all 288 * k
//     coefficients, and lossless 12-bit Encode12(u) encoding for SELENE-5 with
//     non-canonical >= 3457 implicit rejection.
//
// All cryptographic operations execute in constant time with respect to secret
// inputs, emit zero hardware integer division or floating-point instructions,
// and scrub temporary stack frames, pooled scratch arenas, and general-purpose
// registers before returning.
//
// # Parameter Sets
//
// The package provides three immutable NIST security categories (uniform CBD_2
// noise eta_1 = eta_2 = 2 across all categories):
//
//   - SELENE-1 (Category 1, k = 2, kn = 576, du = 10, dv = 3,
//     Certified Joint-Convolution DFR <= 2^-148.34):
//     896 B public key, 819 B ciphertext, 64 B secret seed, 32 B shared secret.
//   - SELENE-3 (Category 3, k = 3, kn = 864, du = 10, dv = 5,
//     Certified Joint-Convolution DFR <= 2^-200.22):
//     1,328 B public key, 1,245 B ciphertext, 64 B secret seed, 32 B shared secret.
//   - SELENE-5 (Category 5, k = 4, kn = 1152, du = 12 lossless Encode12, dv = 6,
//     Certified Joint-Convolution DFR <= 2^-267.97):
//     1,760 B public key, 1,926 B ciphertext, 64 B secret seed, 32 B shared secret.
//
// # Execution Tiers and Runtime Dispatch
//
// Use [Tier], [TierCode], [AvailableTiers], [SetTier], [SetTierCode], or the
// SELENE_FORCE_TIER / SELENE_TIER environment variables to inspect or configure
// the active execution tier at runtime.
package selene
