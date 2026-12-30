## Public API Reference (`github.com/everanium/selene`)

Complete reference for all exported constants, types, errors, methods, and functions in package `selene` ([`constants.go`](constants.go), [`cpu.go`](cpu.go), [`selene.go`](selene.go), [`selene_purego.go`](selene_purego.go)).
For architectural details, cryptographic design, and benchmarks, see [`README.md`](README.md) and [`analysis/README.md`](analysis/README.md).
Companion C99 + Assembly + PQClean + SUPERCOP reference library: **[`everanium/selene-c`](https://github.com/everanium/selene-c)**.

---

## Table of Contents

1. [Types and Constants](#1-types-and-constants)
2. [Runtime Dispatch, Self-Test, and Memory Zeroization](#2-runtime-dispatch-self-test-and-memory-zeroization)
3. [Strongly-Typed KEM API (SELENE-1, SELENE-3, SELENE-5)](#3-strongly-typed-kem-api-selene-1-selene-3-selene-5)
4. [Polymorphic `ParamSet` KEM API](#4-polymorphic-paramset-kem-api)
5. [Low-Level Leech Lattice Primitives](#5-low-level-leech-lattice-primitives)
6. [Errors](#6-errors)
7. [Zeroization and Stack Hygiene Guarantees](#7-zeroization-and-stack-hygiene-guarantees)
8. [Usage Examples](#8-usage-examples)

---

### 1. Types and Constants

#### 1.1 Execution Tier Type and Constants (`cpu.go`)

`type TierID int` identifies a hardware or software execution tier returned by `TierCode()` and accepted by `SetTierCode(id TierID)`.

| Constant | Type | Value | Tier Name (`Tier()`) | Accepted Aliases (`SetTier`) | Description |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `TierAuto` | `TierID` | 0 | (auto-select) | `""`, `"auto"` | Selects the highest supported tier available in the current build and CPU |
| `TierPureGo` | `TierID` | 1 | `"purego"` | `"purego"`, `"purec"`, `"scalar"`, `"gpr"` | Portable constant-time zero-division software implementation (all architectures) |
| `TierAVX2` | `TierID` | 2 | `"avx2"` | `"avx2"`, `"vex"` | x86-64 AVX2 256-bit vector execution tier |
| `TierAVX512` | `TierID` | 3 | `"avx512"` | `"avx512"`, `"evex"` | x86-64 AVX-512 512-bit vector execution tier |
| `TierARM64` | `TierID` | 4 | `"arm64"` | `"arm64"`, `"neon"`, `"asimd"`, `"armcrypto"`, `"sve"`, `"sve2"` | ARM64 NEON 128-bit vector execution tier |
| `TierARMCrypto` | `TierID` | 4 | `"arm64"` | — | Alias for `TierARM64` |

#### 1.2 Version, Algebraic, and KEM Byte-Size Constants (`constants.go`)

| Constant | Value | Description |
| :--- | :---: | :--- |
| `Version` | `"0.1.0"` | Semantic version string of `selene` |
| `VersionMajor` | 0 | Major version number |
| `VersionMinor` | 1 | Minor version number |
| `VersionPatch` | 0 | Patch version number |
| `Q` | 3457 | Ring prime modulus q = 1 + 4 * 864 = 1 + 2^7 * 3^3 |
| `N` | 288 | Degree of Phi_864(X) = X^288 - X^144 + 1 (12 * 24 coordinates) |
| `LeechBlocks` | 11 | Number of 24-coordinate Half-Hadamard Leech reconciliation blocks per ciphertext |
| `VCoeffs` | 264 | Number of transmitted v polynomial coordinates (11 * 24) |
| `SecretKeySeedSize` | 64 | Secret key seed length in bytes (d[32] \|\| z[32]) across all parameter sets |
| `SharedSecretSize` | 32 | KEM shared secret length in bytes (256 bits) across all parameter sets |
| `CoinsSize` | 33 | Derandomized encapsulation coins length in bytes (264 bits, zero padding bits) |
| `MessageSize` | 33 | Internal Fujisaki-Okamoto message length in bytes (11 * 24 = 264 bits) |
| `SELENE1PublicKeySize` | 896 | Serialized public key size for SELENE-1 (Encode12(t_hat) [864] \|\| rho [32]) |
| `SELENE1CiphertextSize` | 819 | Serialized ciphertext size for SELENE-1 (u [720] \|\| v [99]) |
| `SELENE1CoinsSize` | 33 | Derandomized encapsulation coins size for SELENE-1 |
| `SELENE1MessageSize` | 33 | Internal FO message size for SELENE-1 |
| `SELENE1K` | 2 | Module-LWE rank k for SELENE-1 (kn = 576) |
| `SELENE1DU` | 10 | Ciphertext u compression bit-width for SELENE-1 |
| `SELENE1DV` | 3 | Ciphertext v compression bit-width for SELENE-1 |
| `SELENE3PublicKeySize` | 1328 | Serialized public key size for SELENE-3 (Encode12(t_hat) [1296] \|\| rho [32]) |
| `SELENE3CiphertextSize` | 1245 | Serialized ciphertext size for SELENE-3 (u [1080] \|\| v [165]) |
| `SELENE3CoinsSize` | 33 | Derandomized encapsulation coins size for SELENE-3 |
| `SELENE3MessageSize` | 33 | Internal FO message size for SELENE-3 |
| `SELENE3K` | 3 | Module-LWE rank k for SELENE-3 (kn = 864) |
| `SELENE3DU` | 10 | Ciphertext u compression bit-width for SELENE-3 |
| `SELENE3DV` | 5 | Ciphertext v compression bit-width for SELENE-3 |
| `SELENE5PublicKeySize` | 1760 | Serialized public key size for SELENE-5 (Encode12(t_hat) [1728] \|\| rho [32]) |
| `SELENE5CiphertextSize` | 1926 | Serialized ciphertext size for SELENE-5 (Encode12(u) [1728] \|\| v [198]) |
| `SELENE5CoinsSize` | 33 | Derandomized encapsulation coins size for SELENE-5 |
| `SELENE5MessageSize` | 33 | Internal FO message size for SELENE-5 |
| `SELENE5K` | 4 | Module-LWE rank k for SELENE-5 (kn = 1152) |
| `SELENE5DU` | 12 | Lossless 12-bit Encode12(u) bit-width for SELENE-5 (zero compression noise) |
| `SELENE5DV` | 6 | Ciphertext v compression bit-width for SELENE-5 |

#### 1.3 Parameter Set Identifier (`selene.go`)

`type ParamSet uint8` enumerates the three immutable SELENE security categories:
- `SELENE1 ParamSet = 1` (`"SELENE-1"`, NIST Category 1)
- `SELENE3 ParamSet = 3` (`"SELENE-3"`, NIST Category 3)
- `SELENE5 ParamSet = 5` (`"SELENE-5"`, NIST Category 5)

Methods on `ParamSet`:
- `(ps ParamSet) Valid() bool`
- `(ps ParamSet) String() string`
- `(ps ParamSet) PublicKeySize() int`
- `(ps ParamSet) CiphertextSize() int`
- `(ps ParamSet) CoinsSize() int`
- `(ps ParamSet) MessageSize() int`
- `(ps ParamSet) SecretKeySeedSize() int`
- `(ps ParamSet) SharedSecretSize() int`

---

### 2. Runtime Dispatch, Self-Test, and Memory Zeroization

Runtime execution-tier introspection/override, power-on Known-Answer Self-Test (CAST), and dead-store-elimination-safe buffer scrubbing ([`cpu.go`](cpu.go), [`selene.go`](selene.go)).

| Function Signature | Return Type | Description |
| :--- | :---: | :--- |
| `Tier() string` | `string` | Active execution tier name: `"avx512"`, `"avx2"`, `"arm64"`, or `"purego"` |
| `TierCode() TierID` | `TierID` | Active execution tier identifier (`TierPureGo`..`TierARM64`) |
| `AvailableTiers() []string` | `[]string` | Ordered slice of execution tier names supported by the current CPU and build (always begins with `"purego"`) |
| `SetTier(name string) error` | `error` | Overrides the active tier by canonical name or alias; also configurable at startup via `SELENE_FORCE_TIER` or `SELENE_TIER` |
| `SetTierCode(id TierID) error` | `error` | Overrides the active tier by `TierID` (`TierAuto`..`TierARM64`) |
| `UseHardwareAcceleration() bool` | `bool` | Reports whether hardware SIMD acceleration is available in the build and currently active |
| `SelfTest() error` | `error` | Executes a deterministic Known-Answer Self-Test across SHAKE256, 288-point NTT/InvNTT, `LeechEncodeBlock`/`LeechDecodeBlock` + Voronoi 24-way tie KAT, and SELENE-1 encapsulation, decapsulation, and FO implicit rejection |
| `Zeroize(b []byte)` | — | Overwrites `b` with zeros and prevents dead-store elimination via `clear(b); runtime.KeepAlive(b)` |

---

### 3. Strongly-Typed KEM API (SELENE-1, SELENE-3, SELENE-5)

Compile-time sized types and functions for high-throughput, goroutine-safe key generation, encapsulation, and decapsulation ([`selene.go`](selene.go)). `PublicKey1`, `PublicKey3`, and `PublicKey5` cache the canonicality-verified NTT vector t_hat, public seed rho, transcript digest h_pk = SHAKE256("SELENE-v1-PK" || byte(id) || pk), and pre-expanded transposed matrix A^T so repeated encapsulations and FO re-encryptions avoid k^2 SampleNTT expansions. `ExpandedSecretKey1`, `ExpandedSecretKey3`, and `ExpandedSecretKey5` cache (s_hat, z, pub) protected by a `sync.RWMutex` for concurrent `Decaps` and race-free `Close()`.

#### 3.1 SELENE-1 Functions and Methods

| Signature | Description |
| :--- | :--- |
| `KeyGen1() (pk [896]byte, dkSeed [64]byte, err error)` | Generates a fresh SELENE-1 keypair from `crypto/rand` |
| `KeyGenDerand1(seed *[64]byte) (pk [896]byte, dkSeed [64]byte)` | Deterministically generates a SELENE-1 keypair from `seed` (0 allocs/op) |
| `KeyGenDerandInto1(pkOut *[896]byte, dkSeedOut *[64]byte, seed *[64]byte)` | Zero-return-copy deterministic key generation directly into caller pointers (0 allocs/op) |
| `ParsePublicKey1(pkBytes []byte) (*PublicKey1, error)` | Parses `pkBytes` in constant time, rejecting wrong lengths or any 12-bit coefficient >= 3457, and pre-expands A^T |
| `(*PublicKey1) Bytes() []byte` | Returns a copy of the serialized 896-byte public key |
| `(*PublicKey1) Encaps() (ct [819]byte, ss [32]byte, err error)` | Samples 33 fresh coins from `crypto/rand` and encapsulates a 32-byte shared secret |
| `(*PublicKey1) EncapsDerand(coins *[33]byte) (ct [819]byte, ss [32]byte)` | Deterministically encapsulates under 33-byte `coins` (0 allocs/op) |
| `(*PublicKey1) EncapsDerandInto(ctOut *[819]byte, ssOut *[32]byte, coins *[33]byte)` | Zero-return-copy deterministic encapsulation directly into caller pointers (0 allocs/op) |
| `ExpandSecretKey1(dkSeed *[64]byte) *ExpandedSecretKey1` | Expands a 64-byte `dkSeed` (d[32] \|\| z[32]) into an in-memory `ExpandedSecretKey1` |
| `(*ExpandedSecretKey1) PublicKey() *PublicKey1` | Returns a copy of the associated `PublicKey1` |
| `(*ExpandedSecretKey1) PublicKeyBytes() []byte` | Returns a copy of the serialized 896-byte public key |
| `(*ExpandedSecretKey1) Decaps(ct []byte) (ss [32]byte, err error)` | Constant-time CCA2 decapsulation with unconditional FO re-encryption and implicit rejection (0 allocs/op) |
| `(*ExpandedSecretKey1) DecapsInto(ssOut *[32]byte, ct []byte) error` | Zero-return-copy constant-time decapsulation directly into `ssOut` (0 allocs/op) |
| `(*ExpandedSecretKey1) Close()` | Scrubs secret polynomial vector `sHat` and implicit-rejection seed `z` in place; subsequent `Decaps` return `ErrClosed` |
| `DecapsFromSeed1(dkSeed *[64]byte, ct []byte) (ss [32]byte, err error)` | One-shot seed expansion, decapsulation, and immediate workspace scrubbing (0 allocs/op) |

#### 3.2 SELENE-3 and SELENE-5 Functions and Methods

SELENE-3 and SELENE-5 expose symmetric types and functions with their respective compile-time array sizes:
- **SELENE-3** (`pk [1328]byte`, `ct [1245]byte`, `dkSeed [64]byte`, `coins [33]byte`):
  `PublicKey3`, `ExpandedSecretKey3`, `KeyGen3`, `KeyGenDerand3`, `KeyGenDerandInto3`, `ParsePublicKey3`, `ExpandSecretKey3`, `DecapsFromSeed3`, plus identical `.Bytes()`, `.Encaps()`, `.EncapsDerand()`, `.EncapsDerandInto()`, `.PublicKey()`, `.PublicKeyBytes()`, `.Decaps()`, `.DecapsInto()`, and `.Close()` methods.
- **SELENE-5** (`pk [1760]byte`, `ct [1926]byte`, `dkSeed [64]byte`, `coins [33]byte`):
  `PublicKey5`, `ExpandedSecretKey5`, `KeyGen5`, `KeyGenDerand5`, `KeyGenDerandInto5`, `ParsePublicKey5`, `ExpandSecretKey5`, `DecapsFromSeed5`, plus identical `.Bytes()`, `.Encaps()`, `.EncapsDerand()`, `.EncapsDerandInto()`, `.PublicKey()`, `.PublicKeyBytes()`, `.Decaps()`, `.DecapsInto()`, and `.Close()` methods.

---

### 4. Polymorphic `ParamSet` KEM API

Slice-oriented wrappers dispatching across `SELENE1`, `SELENE3`, and `SELENE5`:

| Signature | Description |
| :--- | :--- |
| `KeyGen(ps ParamSet) (pk, dkSeed []byte, err error)` | Generates a fresh keypair for `ps` |
| `KeyGenDerand(ps ParamSet, seed []byte) (pk, dkSeed []byte, err error)` | Deterministic key generation from a 64-byte `seed` |
| `ParsePublicKey(ps ParamSet, pkBytes []byte) (*PublicKey, error)` | Parses and validates `pkBytes` (constant-time strict < 3457 check across all 288 * k slots) |
| `(*PublicKey) ParamSet() ParamSet` | Returns `SELENE1`, `SELENE3`, or `SELENE5` |
| `(*PublicKey) Bytes() []byte` | Returns a copy of the serialized public key |
| `(*PublicKey) Encaps() (ct, ss []byte, err error)` | Randomized encapsulation on a parsed `*PublicKey` |
| `(*PublicKey) EncapsDerand(coins []byte) (ct, ss []byte, err error)` | Deterministic encapsulation on a parsed `*PublicKey` under 33-byte `coins` |
| `ExpandSecretKey(ps ParamSet, dkSeed []byte) (*ExpandedSecretKey, error)` | Expands a 64-byte `dkSeed` for `ps` |
| `(*ExpandedSecretKey) ParamSet() ParamSet` | Returns `SELENE1`, `SELENE3`, or `SELENE5` |
| `(*ExpandedSecretKey) PublicKey() *PublicKey` | Returns the associated `*PublicKey` |
| `(*ExpandedSecretKey) PublicKeyBytes() []byte` | Returns a copy of the serialized public key |
| `(*ExpandedSecretKey) Decaps(ct []byte) (ss []byte, err error)` | Constant-time CCA2 decapsulation with implicit rejection |
| `(*ExpandedSecretKey) Close()` | Scrubs all secret key material in place |
| `Encaps(ps ParamSet, pk []byte) (ct, ss []byte, err error)` | One-shot public-key validation + randomized encapsulation |
| `EncapsDerand(ps ParamSet, pk, coins []byte) (ct, ss []byte, err error)` | One-shot public-key validation + deterministic encapsulation |
| `DecapsFromSeed(ps ParamSet, dkSeed, ct []byte) (ss []byte, err error)` | One-shot secret-seed expansion, decapsulation, and zeroization |

---

### 5. Low-Level Leech Lattice Primitives

Exported 24-dimensional Half-Hadamard Leech lattice (M_24 / Lambda_24) block primitives over Z_3457^24 ([`selene_purego.go`](selene_purego.go)):

| Function Signature | Domain / Width | Description |
| :--- | :---: | :--- |
| `LeechEncodeBlock(msg24 uint32) [24]uint16` | 24 b -> `[24]uint16` | Constant-time upper-triangular M_24 HNF bijection and zero-LUT torus embedding ((v * 3457 + 2) >> 2) into {0, 864, 1729, 2593}^24 |
| `LeechDecodeBlock(w *[24]uint16) uint32` | `*[24]uint16` -> 24 b | Branchlessly canonicalizes all 24 `uint16` coordinates in [0, 65535] modulo 3457 without division and decodes via the normative pure-int32 Hexacode Leech CVP decoder with associative (dist2, cand_id) Voronoi tie-breaking |

---

### 6. Errors

| Error Variable | Trigger Condition |
| :--- | :--- |
| `ErrInvalidParamSet` | Unknown `ParamSet` value passed to polymorphic KEM functions |
| `ErrInvalidPublicKey` | Public key byte slice has wrong length or contains any 12-bit polynomial coefficient >= 3457 |
| `ErrInvalidSeedLength` | Secret seed (not 64 B) or encapsulation coins (not 33 B) has wrong length |
| `ErrInvalidCiphertext` | Ciphertext byte slice length does not match `SELENE1CiphertextSize`, `SELENE3CiphertextSize`, or `SELENE5CiphertextSize` (content tampers and non-canonical SELENE-5 12-bit u slots >= 3457 never return an error; they trigger constant-time FO implicit rejection) |
| `ErrClosed` | `Decaps` or `DecapsInto` invoked on an `ExpandedSecretKey` handle after `Close()` |

---

### 7. Zeroization and Stack Hygiene Guarantees

1. **Zero-Division and Zero-Float Compilation:** All modular reductions, SplitRank compressions, and Leech CVP quantizations execute with integer shifts and multiplications only, emitting zero hardware integer division (`DIV` / `IDIV` / `UDIV`) and zero floating-point instructions even when compiled with optimizations disabled (`-gcflags="all=-N -l"`).
2. **Zero-Allocation Value-Struct SHAKE256 Sponge:** All seven domain-separated random oracles execute on an internal `shake256State` value struct using `copyBytesScalar` and `clear` + `runtime.KeepAlive`, avoiding external `sha3` heap escapes.
3. **Pointer-Free Pooled Scratch Arenas (0 allocs/op Hot Paths):** `kemScratchPool` reuses a flat pointer-free `kemScratch` workspace for NTT polynomials, `SHAKE256` states, FO re-encryption buffers, and Leech CVP tables, scrubbing `*sc = kemScratch{}; runtime.KeepAlive(sc)` prior to `sync.Pool.Put`.
4. **Pre-Grown Sibling Stack-Frame, SIMD Epilogue, and GPR Scrubbing:** Every top-level KEM entry point and standalone Leech codec call pre-grows the goroutine stack upfront (`preGrowCoreStack`), executes its body inside a `//go:noinline` function, and overwrites the callee stack window, fixed-frame bridge (`wipeCoreStack`, `wipeCoreBridge`), and 12 integer argument/scratch registers (`scrubGPRs`, `clobberScratchGPRs`) without mid-wipe stack splits. Every x86-64 and ARM64 Plan 9 assembly kernel executes with a 0-byte stack frame (`NOSPLIT`) and scrubs all live vector registers, opmasks, and volatile GPRs before returning.
5. **Concurrency-Safe `Close()` and Canary-Verified Residue Tests:** `Close()` acquires an exclusive write lock, zeroes `sHat` and `z` in place, and marks the handle closed. `TestFreshGoroutineStackNoSplitDuringWipe` and `TestFusedKernelsLeaveNoSecretInFrame` (`selene_zeroize*_test.go`) verify zero stack splits and zero 64-bit or 32-bit secret residue across all entry points (including under `-gcflags="all=-N -l"`).

---

### 8. Usage Examples

```go
package main

import (
	"bytes"
	"fmt"

	"github.com/everanium/selene"
)

func main() {
	if err := selene.SelfTest(); err != nil {
		panic(err)
	}

	for _, ps := range []selene.ParamSet{selene.SELENE1, selene.SELENE3, selene.SELENE5} {
		pkBytes, dkSeed, err := selene.KeyGen(ps)
		if err != nil {
			panic(err)
		}
		sk, err := selene.ExpandSecretKey(ps, dkSeed)
		if err != nil {
			panic(err)
		}
		selene.Zeroize(dkSeed)

		ct, ssEnc, err := selene.Encaps(ps, pkBytes)
		if err != nil {
			panic(err)
		}
		ssDec, err := sk.Decaps(ct)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s: ok=%v pk=%dB ct=%dB\n", ps, bytes.Equal(ssEnc, ssDec), len(pkBytes), len(ct))

		selene.Zeroize(ssEnc)
		selene.Zeroize(ssDec)
		sk.Close()
	}
}
```
