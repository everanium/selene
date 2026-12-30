package selene

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// TierID identifies a hardware or software execution tier.
type TierID int

// Execution tier constants.
const (
	TierAuto      TierID = 0
	TierPureGo    TierID = 1
	TierAVX2      TierID = 2
	TierAVX512    TierID = 3
	TierARM64     TierID = 4
	TierARMCrypto TierID = TierARM64
)

// Hardware capability flags detected at initialization (read-only after init).
var (
	hasAVX2   bool
	hasAVX512 bool
	hasARM64  bool
)

var (
	tierMu         sync.Mutex
	activeTierCode int32
)

func init() {
	hasAVX2, hasAVX512, hasARM64 = probeCPU()
	_ = setTierLocked("auto")
	applyEnvTier()
}

func setTierLocked(tier string) error {
	normalized := strings.ToLower(strings.TrimSpace(tier))
	switch normalized {
	case "", "auto":
		switch {
		case hasAVX512:
			atomic.StoreInt32(&activeTierCode, int32(TierAVX512))
		case hasAVX2:
			atomic.StoreInt32(&activeTierCode, int32(TierAVX2))
		case hasARM64:
			atomic.StoreInt32(&activeTierCode, int32(TierARM64))
		default:
			atomic.StoreInt32(&activeTierCode, int32(TierPureGo))
		}
		return nil
	case "avx512", "evex":
		if !hasAVX512 {
			return fmt.Errorf("selene: host CPU or build lacks AVX-512 support")
		}
		atomic.StoreInt32(&activeTierCode, int32(TierAVX512))
	case "avx2", "vex":
		if !hasAVX2 {
			return fmt.Errorf("selene: host CPU or build lacks AVX2 support")
		}
		atomic.StoreInt32(&activeTierCode, int32(TierAVX2))
	case "arm64", "neon", "asimd", "armcrypto", "sve", "sve2":
		if !hasARM64 {
			return fmt.Errorf("selene: host CPU or build lacks ARM64 NEON support")
		}
		atomic.StoreInt32(&activeTierCode, int32(TierARM64))
	case "purego", "purec", "scalar", "gpr":
		atomic.StoreInt32(&activeTierCode, int32(TierPureGo))
	default:
		return fmt.Errorf("selene: unknown tier %q (want: avx512/evex, avx2/vex, arm64/neon/asimd/armcrypto/sve/sve2, purego/purec/scalar/gpr, auto)", tier)
	}
	return nil
}

func applyEnvTier() {
	for _, key := range []string{"SELENE_FORCE_TIER", "SELENE_TIER"} {
		if val := os.Getenv(key); val != "" {
			if err := SetTier(val); err != nil {
				fmt.Fprintf(os.Stderr, "selene: invalid %s=%q: %v\n", key, val, err)
			}
			return
		}
	}
}

// Tier returns the currently active execution tier name:
// "avx512", "avx2", "arm64", or "purego".
func Tier() string {
	switch TierCode() {
	case TierAVX512:
		return "avx512"
	case TierAVX2:
		return "avx2"
	case TierARM64:
		return "arm64"
	default:
		return "purego"
	}
}

// TierCode returns the TierID of the active execution tier.
func TierCode() TierID {
	return TierID(atomic.LoadInt32(&activeTierCode))
}

// AvailableTiers returns the ordered list of execution tier names supported by
// the current CPU and build (always starting with "purego").
func AvailableTiers() []string {
	tiers := []string{"purego"}
	if hasAVX2 {
		tiers = append(tiers, "avx2")
	}
	if hasAVX512 {
		tiers = append(tiers, "avx512")
	}
	if hasARM64 {
		tiers = append(tiers, "arm64")
	}
	return tiers
}

// SetTier overrides the active execution tier by name (case- and
// whitespace-insensitive). Accepted canonical names and aliases:
//   - auto:   "", "auto"
//   - purego: "purego", "purec", "scalar", "gpr"
//   - avx2:   "avx2", "vex"
//   - avx512: "avx512", "evex"
//   - arm64:  "arm64", "neon", "asimd", "armcrypto", "sve", "sve2"
func SetTier(name string) error {
	tierMu.Lock()
	defer tierMu.Unlock()
	return setTierLocked(name)
}

// SetTierCode overrides the active execution tier by TierID.
func SetTierCode(id TierID) error {
	switch id {
	case TierAuto:
		return SetTier("auto")
	case TierPureGo:
		return SetTier("purego")
	case TierAVX2:
		return SetTier("avx2")
	case TierAVX512:
		return SetTier("avx512")
	case TierARM64:
		return SetTier("arm64")
	default:
		return fmt.Errorf("selene: unknown TierID %d", id)
	}
}

// UseHardwareAcceleration reports whether hardware SIMD acceleration is
// available in this build and currently enabled.
func UseHardwareAcceleration() bool {
	return (hasAVX2 || hasAVX512 || hasARM64) && TierCode() != TierPureGo
}

// Zeroize overwrites all bytes in b with zeros and prevents dead-store
// elimination via runtime.KeepAlive.
func Zeroize(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
