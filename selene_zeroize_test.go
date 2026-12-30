package selene

import (
	"encoding/binary"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"testing"
)

var (
	seleneSink64 uint64
	seleneSink32 uint32
)

//go:noinline
func leakySELENEFrame(secret uint64, i int) {
	var frame [64]uint64
	for j := range frame {
		frame[j] = secret
	}
	seleneSink64 = frame[(i+1)%len(frame)]
}

//go:noinline
func leakySELENEFrame32(secret uint32, i int) {
	var frame [64]uint32
	for j := range frame {
		frame[j] = secret
	}
	seleneSink32 = frame[(i+1)%len(frame)]
}

func isNonTrivialWord32(u uint32) bool {
	return u != 0 && u != uint32(seleneResidueSentinel&0xFFFFFFFF) &&
		(u&0xff) != 0 && ((u>>8)&0xff) != 0 && ((u>>16)&0xff) != 0 && ((u>>24)&0xff) != 0
}

type secretWordDict struct {
	words64 []uint64
	words32 []uint32
}

func buildSecretDict(bufs [][]byte, u64Slices [][]uint64, i16Slices [][]int16, extra32 []uint32) secretWordDict {
	var dict secretWordDict
	for _, b := range bufs {
		for i := 0; i+8 <= len(b); i += 8 {
			wLE := binary.LittleEndian.Uint64(b[i : i+8])
			if wLE != 0 && wLE != seleneResidueSentinel {
				dict.words64 = append(dict.words64, wLE)
			}
			if wNat := binary.NativeEndian.Uint64(b[i : i+8]); wNat != 0 && wNat != wLE && wNat != seleneResidueSentinel {
				dict.words64 = append(dict.words64, wNat)
			}
		}
		for i := 0; i+4 <= len(b); i += 4 {
			uLE := binary.LittleEndian.Uint32(b[i : i+4])
			if isNonTrivialWord32(uLE) {
				dict.words32 = append(dict.words32, uLE)
			}
			if uNat := binary.NativeEndian.Uint32(b[i : i+4]); uNat != uLE && isNonTrivialWord32(uNat) {
				dict.words32 = append(dict.words32, uNat)
			}
		}
	}
	for _, s := range u64Slices {
		for _, w := range s {
			if w != 0 && w != seleneResidueSentinel {
				dict.words64 = append(dict.words64, w)
			}
			if lo := uint32(w); isNonTrivialWord32(lo) {
				dict.words32 = append(dict.words32, lo)
			}
			if hi := uint32(w >> 32); isNonTrivialWord32(hi) {
				dict.words32 = append(dict.words32, hi)
			}
		}
	}
	for _, s := range i16Slices {
		for i := 0; i+4 <= len(s); i += 4 {
			w := uint64(uint16(s[i])) |
				(uint64(uint16(s[i+1])) << 16) |
				(uint64(uint16(s[i+2])) << 32) |
				(uint64(uint16(s[i+3])) << 48)
			if w != 0 && w != seleneResidueSentinel {
				dict.words64 = append(dict.words64, w)
			}
			u0 := uint32(uint16(s[i])) | (uint32(uint16(s[i+1])) << 16)
			if isNonTrivialWord32(u0) {
				dict.words32 = append(dict.words32, u0)
			}
			u1 := uint32(uint16(s[i+2])) | (uint32(uint16(s[i+3])) << 16)
			if isNonTrivialWord32(u1) {
				dict.words32 = append(dict.words32, u1)
			}
		}
	}
	for _, u := range extra32 {
		if u != 0 && u != uint32(seleneResidueSentinel&0xFFFFFFFF) {
			dict.words32 = append(dict.words32, u)
		}
	}
	return dict
}

func scanForSELENESecretsInSlice(window []uint64, dict secretWordDict) (uint64, int, bool) {
	for i, w := range window {
		if w == 0 || w == seleneResidueSentinel {
			continue
		}
		for _, t64 := range dict.words64 {
			if w == t64 {
				return t64, i * 8, true
			}
		}
		wLo := uint32(w)
		wHi := uint32(w >> 32)
		for _, t32 := range dict.words32 {
			if wLo == t32 || wHi == t32 {
				return uint64(t32), i * 8, true
			}
		}
	}
	return 0, 0, false
}

func scanForSELENESecrets(window *[seleneTotalWords]uint64, dict secretWordDict) (uint64, int, bool) {
	return scanForSELENESecretsInSlice(window[:], dict)
}

func captureSELENEFrameResidue(call func(), dst *[seleneTotalWords]uint64) int {
	return captureSELENEFrameAndRegResidue(call, dst)
}

// TestFusedKernelsLeaveNoSecretInFrame verifies that every cryptographic kernel
// and KEM operation in selene scrubs temporary stack frames, SIMD vectors,
// scratch GPRs, and pooled workspaces before returning (including under -gcflags="all=-N -l").
func TestFusedKernelsLeaveNoSecretInFrame(t *testing.T) {
	if raceEnabled {
		t.Skip("skipping raw stack frame inspection under -race instrumentation")
	}
	res := new([seleneTotalWords]uint64)

	t.Run("NegativeControl_Stack", func(t *testing.T) {
		const canary64 = uint64(0xCAFEBABE13579BDF)
		idx := 3
		written := captureSELENEFrameAndRegResidue(func() {
			leakySELENEFrame(canary64, idx)
		}, res)
		runtime.KeepAlive(seleneSink64)
		if written == 0 {
			t.Fatal("negative control failed: no stack words were written inside the probe window")
		}
		dict64 := secretWordDict{words64: []uint64{canary64}}
		if _, _, found := scanForSELENESecretsInSlice(res[:seleneStackWords], dict64); !found {
			t.Fatal("negative control failed: 64-bit stack canary written to callee frame was not observed")
		}

		const canary32 = uint32(0x009D6B37)
		written32 := captureSELENEFrameAndRegResidue(func() {
			leakySELENEFrame32(canary32, idx)
		}, res)
		runtime.KeepAlive(seleneSink32)
		if written32 == 0 {
			t.Fatal("32-bit negative control failed: no stack words written")
		}
		dict32 := secretWordDict{words32: []uint32{canary32}}
		if _, _, found := scanForSELENESecretsInSlice(res[:seleneStackWords], dict32); !found {
			t.Fatal("32-bit negative control failed: 24-bit/32-bit stack canary was not observed")
		}
	})

	t.Run("NegativeControl_SIMDAndGPR", func(t *testing.T) {
		if !hasSIMDRegProbe {
			t.Skip("SIMD/GPR register probe unavailable on purego/generic build")
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0xFEDCBA9876543210)
		masked := secret ^ mask
		written := captureSELENEFrameAndRegResidue(func() {
			dirtySIMDRegForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("NegativeControl_SIMDAndGPR: no stack words written inside probe window")
		}
		dict := secretWordDict{words64: []uint64{secret}}
		if _, _, inStack := scanForSELENESecretsInSlice(res[:seleneStackWords], dict); inStack {
			t.Fatal("NegativeControl_SIMDAndGPR: sentinel unexpectedly appeared in stack window instead of SIMD/GPR bank")
		}
		if _, _, found := scanForSELENESecretsInSlice(res[seleneStackWords:], dict); !found {
			t.Fatal("NegativeControl_SIMDAndGPR: dirty SIMD/GPR sentinel was not captured by dumpSIMDRegs")
		}
	})

	testSELENEArchAsmNegativeControls(t, res)

	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			// Direct architecture-specific ASM kernel zeroization suite
			testSELENEArchAsmKernels(t, tier, res)

			// 1. Standalone Keccak-f[1600]
			origKeccak := new([25]uint64)
			workKeccak := new([25]uint64)
			for i := 0; i < 25; i++ {
				origKeccak[i] = uint64(0x21436587A9CBED0F) ^ (uint64(i+3) * 0xBF58476D1CE4E5B9)
			}
			*workKeccak = *origKeccak
			if written := captureSELENEFrameResidue(func() {
				keccakF1600PureGo(workKeccak)
			}, res); written == 0 {
				t.Fatalf("[%s] keccakF1600PureGo: probe missed stack window", tier)
			}
			kDict := buildSecretDict(nil, [][]uint64{origKeccak[:], workKeccak[:]}, nil, nil)
			if word, off, found := scanForSELENESecrets(res, kDict); found {
				t.Fatalf("[%s] keccakF1600PureGo leaked word %#x at offset %d", tier, word, off)
			}

			// 2. Standalone LeechEncodeBlock & LeechDecodeBlock (24-bit/32-bit + 64-bit scan)
			const secretMsg24 = uint32(0x9D6B37)
			encBlkOut := new([24]uint16)
			msgInHeap := new(uint32)
			*msgInHeap = secretMsg24
			if written := captureSELENEFrameResidue(func() {
				m := *msgInHeap
				*encBlkOut = LeechEncodeBlock(m)
				m = 0
				runtime.KeepAlive(&m)
			}, res); written == 0 {
				t.Fatalf("[%s] LeechEncodeBlock: probe missed stack window", tier)
			}
			lDict := secretWordDict{words32: []uint32{secretMsg24}}
			if word, off, found := scanForSELENESecrets(res, lDict); found {
				t.Fatalf("[%s] LeechEncodeBlock leaked 24-bit secret %#x at offset %d", tier, word, off)
			}

			// Perturb encBlkOut inside Voronoi radius so all 24 uint16 coordinates and T_i lifts are non-zero
			noisyBlk := new([24]uint16)
			noisyI16 := make([]int16, 24)
			var noisyT32 []uint32
			for i := 0; i < 24; i++ {
				v := (int32(encBlkOut[i]) + int32(17+i*3)) % Q
				noisyBlk[i] = uint16(v)
				noisyI16[i] = int16(v)
			}
			for k := 0; k < 12; k++ {
				a, b := int32(noisyBlk[2*k]), int32(noisyBlk[2*k+1])
				tEven := uint32((a + b) << 2)
				tOdd := uint32((a - b) << 2)
				if isNonTrivialWord32(tEven) {
					noisyT32 = append(noisyT32, tEven)
				}
				if isNonTrivialWord32(tOdd) {
					noisyT32 = append(noisyT32, tOdd)
				}
			}
			decMsgOut := new(uint32)
			if written := captureSELENEFrameResidue(func() {
				*decMsgOut = LeechDecodeBlock(noisyBlk)
			}, res); written == 0 {
				t.Fatalf("[%s] LeechDecodeBlock: probe missed stack window", tier)
			}
			if *decMsgOut != secretMsg24 {
				t.Fatalf("LeechDecodeBlock mismatch: got %#x, want %#x", *decMsgOut, secretMsg24)
			}
			noisyDict := buildSecretDict(nil, nil, [][]int16{noisyI16}, noisyT32)
			if word, off, found := scanForSELENESecrets(res, noisyDict); found {
				t.Fatalf("[%s] LeechDecodeBlock leaked noisy torus/CVP word %#x at offset %d", tier, word, off)
			}

			// 3. Full SELENE-1, SELENE-3, and SELENE-5 KeyGenDerand*, ExpandSecretKey* + Close(),
			// EncapsDerand*, Decaps*, and DecapsFromSeed* frame zeroization!
			dkSeed := new([SecretKeySeedSize]byte)
			coins := new([CoinsSize]byte)
			for i := 0; i < SecretKeySeedSize; i++ {
				dkSeed[i] = byte(0x6B + i*5)
				if dkSeed[i] == 0 || dkSeed[i] == 0x5A {
					dkSeed[i] = 0xA7
				}
			}
			for i := 0; i < CoinsSize; i++ {
				coins[i] = byte(0x9D + i*3)
				if coins[i] == 0 || coins[i] == 0x5A {
					coins[i] = 0xC3
				}
			}
			// Embed secretMsg24 (0x9D6B37) in block 0 of coins so every Encaps/Decaps call also verifies
			// zero 24-bit Leech message residue on the stack.
			coins[0] = byte(secretMsg24 & 0xFF)
			coins[1] = byte((secretMsg24 >> 8) & 0xFF)
			coins[2] = byte((secretMsg24 >> 16) & 0xFF)
			extraLeech32 := []uint32{secretMsg24}

			deriveSigma := func(ps ParamSet) []byte {
				var gOut [64]byte
				var xofTmp shake256State
				oracleG(&gOut, ps, dkSeed[:32], &xofTmp)
				sig := append([]byte(nil), gOut[32:64]...)
				clear(gOut[:])
				return sig
			}
			derivePKECoins := func(ps ParamSet, pkRaw []byte) ([]byte, []byte) {
				var hPKTmp [32]byte
				var krOut [64]byte
				var xofTmp shake256State
				oraclePK(&hPKTmp, ps, pkRaw, &xofTmp)
				oracleH(&krOut, ps, coins[:MessageSize], &hPKTmp, &xofTmp)
				kBar := append([]byte(nil), krOut[:32]...)
				pkeCoins := append([]byte(nil), krOut[32:64]...)
				clear(hPKTmp[:])
				clear(krOut[:])
				return kBar, pkeCoins
			}
			sigma1 := deriveSigma(SELENE1)
			sigma3 := deriveSigma(SELENE3)
			sigma5 := deriveSigma(SELENE5)

			// --- SELENE-1 ---
			pk1Out := new([SELENE1PublicKeySize]byte)
			dk1Out := new([SecretKeySeedSize]byte)
			if written := captureSELENEFrameResidue(func() {
				KeyGenDerandInto1(pk1Out, dk1Out, dkSeed)
			}, res); written == 0 {
				t.Fatalf("[%s] KeyGenDerandInto1: probe missed stack window", tier)
			}
			kBar1, pkeCoins1 := derivePKECoins(SELENE1, pk1Out[:])
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSeed[:], sigma1}, nil, nil, nil)); found {
				t.Fatalf("[%s] KeyGenDerandInto1 leaked secret word %#x at offset %d", tier, word, off)
			}

			var sk1 *ExpandedSecretKey1
			if written := captureSELENEFrameResidue(func() {
				sk1 = ExpandSecretKey1(dkSeed)
			}, res); written == 0 {
				t.Fatalf("[%s] ExpandSecretKey1: probe missed stack window", tier)
			}
			sHat1Snap := make([]int16, N)
			copy(sHat1Snap, sk1.sHat[0][:])
			z1Snap := make([]byte, 32)
			copy(z1Snap, sk1.z[:])
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSeed[:], sigma1, z1Snap}, nil, [][]int16{sHat1Snap}, nil)); found {
				t.Fatalf("[%s] ExpandSecretKey1 leaked secret word %#x at offset %d", tier, word, off)
			}

			pk1 := sk1.PublicKey()
			ct1Out := new([SELENE1CiphertextSize]byte)
			ss1Enc := new([SharedSecretSize]byte)
			if written := captureSELENEFrameResidue(func() {
				pk1.EncapsDerandInto(ct1Out, ss1Enc, coins)
			}, res); written == 0 {
				t.Fatalf("[%s] PublicKey1.EncapsDerandInto: probe missed stack window", tier)
			}
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{coins[:], kBar1, pkeCoins1, ss1Enc[:]}, nil, nil, extraLeech32)); found {
				t.Fatalf("[%s] PublicKey1.EncapsDerandInto leaked secret word %#x at offset %d", tier, word, off)
			}

			ss1Dec := new([SharedSecretSize]byte)
			if written := captureSELENEFrameResidue(func() {
				if err := sk1.DecapsInto(ss1Dec, ct1Out[:]); err != nil {
					t.Errorf("sk1.DecapsInto: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] ExpandedSecretKey1.DecapsInto: probe missed stack window", tier)
			}
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{coins[:], kBar1, pkeCoins1, z1Snap, ss1Dec[:]}, nil, [][]int16{sHat1Snap}, extraLeech32)); found {
				t.Fatalf("[%s] ExpandedSecretKey1.DecapsInto leaked secret word %#x at offset %d", tier, word, off)
			}

			ss1Val := new([SharedSecretSize]byte)
			if written := captureSELENEFrameResidue(func() {
				var err error
				*ss1Val, err = DecapsFromSeed1(dkSeed, ct1Out[:])
				if err != nil {
					t.Errorf("DecapsFromSeed1: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] DecapsFromSeed1: probe missed stack window", tier)
			}
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSeed[:], sigma1, coins[:], kBar1, pkeCoins1}, nil, [][]int16{sHat1Snap}, nil)); found {
				t.Fatalf("[%s] DecapsFromSeed1 leaked secret word %#x at offset %d", tier, word, off)
			}

			sk1.Close()
			for i := 0; i < SELENE1K; i++ {
				for j := 0; j < N; j++ {
					if sk1.sHat[i][j] != 0 {
						t.Fatalf("sk1.Close() left non-zero sHat[%d][%d]", i, j)
					}
				}
			}
			for i, b := range sk1.z {
				if b != 0 {
					t.Fatalf("sk1.Close() left non-zero z[%d]", i)
				}
			}

			// --- SELENE-3 ---
			pk3Out := new([SELENE3PublicKeySize]byte)
			dk3Out := new([SecretKeySeedSize]byte)
			if written := captureSELENEFrameResidue(func() {
				KeyGenDerandInto3(pk3Out, dk3Out, dkSeed)
			}, res); written == 0 {
				t.Fatalf("[%s] KeyGenDerandInto3: probe missed stack window", tier)
			}
			kBar3, pkeCoins3 := derivePKECoins(SELENE3, pk3Out[:])
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSeed[:], sigma3}, nil, nil, nil)); found {
				t.Fatalf("[%s] KeyGenDerandInto3 leaked secret word %#x at offset %d", tier, word, off)
			}

			var sk3 *ExpandedSecretKey3
			if written := captureSELENEFrameResidue(func() {
				sk3 = ExpandSecretKey3(dkSeed)
			}, res); written == 0 {
				t.Fatalf("[%s] ExpandSecretKey3: probe missed stack window", tier)
			}
			sHat3Snap := make([]int16, N)
			copy(sHat3Snap, sk3.sHat[0][:])
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSeed[:], sigma3}, nil, [][]int16{sHat3Snap}, nil)); found {
				t.Fatalf("[%s] ExpandSecretKey3 leaked secret word %#x at offset %d", tier, word, off)
			}

			pk3 := sk3.PublicKey()
			ct3Out := new([SELENE3CiphertextSize]byte)
			ss3Enc := new([SharedSecretSize]byte)
			if written := captureSELENEFrameResidue(func() {
				pk3.EncapsDerandInto(ct3Out, ss3Enc, coins)
			}, res); written == 0 {
				t.Fatalf("[%s] PublicKey3.EncapsDerandInto: probe missed stack window", tier)
			}
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{coins[:], kBar3, pkeCoins3, ss3Enc[:]}, nil, nil, nil)); found {
				t.Fatalf("[%s] PublicKey3.EncapsDerandInto leaked secret word %#x at offset %d", tier, word, off)
			}

			ss3Dec := new([SharedSecretSize]byte)
			if written := captureSELENEFrameResidue(func() {
				if err := sk3.DecapsInto(ss3Dec, ct3Out[:]); err != nil {
					t.Errorf("sk3.DecapsInto: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] ExpandedSecretKey3.DecapsInto: probe missed stack window", tier)
			}
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{coins[:], kBar3, pkeCoins3, ss3Dec[:]}, nil, [][]int16{sHat3Snap}, nil)); found {
				t.Fatalf("[%s] ExpandedSecretKey3.DecapsInto leaked secret word %#x at offset %d", tier, word, off)
			}

			ss3Val := new([SharedSecretSize]byte)
			if written := captureSELENEFrameResidue(func() {
				var err error
				*ss3Val, err = DecapsFromSeed3(dkSeed, ct3Out[:])
				if err != nil {
					t.Errorf("DecapsFromSeed3: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] DecapsFromSeed3: probe missed stack window", tier)
			}
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSeed[:], sigma3, coins[:], kBar3, pkeCoins3}, nil, [][]int16{sHat3Snap}, nil)); found {
				t.Fatalf("[%s] DecapsFromSeed3 leaked secret word %#x at offset %d", tier, word, off)
			}
			sk3.Close()

			// --- SELENE-5 ---
			pk5Out := new([SELENE5PublicKeySize]byte)
			dk5Out := new([SecretKeySeedSize]byte)
			if written := captureSELENEFrameResidue(func() {
				KeyGenDerandInto5(pk5Out, dk5Out, dkSeed)
			}, res); written == 0 {
				t.Fatalf("[%s] KeyGenDerandInto5: probe missed stack window", tier)
			}
			kBar5, pkeCoins5 := derivePKECoins(SELENE5, pk5Out[:])
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSeed[:], sigma5}, nil, nil, nil)); found {
				t.Fatalf("[%s] KeyGenDerandInto5 leaked secret word %#x at offset %d", tier, word, off)
			}

			var sk5 *ExpandedSecretKey5
			if written := captureSELENEFrameResidue(func() {
				sk5 = ExpandSecretKey5(dkSeed)
			}, res); written == 0 {
				t.Fatalf("[%s] ExpandSecretKey5: probe missed stack window", tier)
			}
			sHat5Snap := make([]int16, N)
			copy(sHat5Snap, sk5.sHat[0][:])
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSeed[:], sigma5}, nil, [][]int16{sHat5Snap}, nil)); found {
				t.Fatalf("[%s] ExpandSecretKey5 leaked secret word %#x at offset %d", tier, word, off)
			}

			pk5 := sk5.PublicKey()
			ct5Out := new([SELENE5CiphertextSize]byte)
			ss5Enc := new([SharedSecretSize]byte)
			if written := captureSELENEFrameResidue(func() {
				pk5.EncapsDerandInto(ct5Out, ss5Enc, coins)
			}, res); written == 0 {
				t.Fatalf("[%s] PublicKey5.EncapsDerandInto: probe missed stack window", tier)
			}
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{coins[:], kBar5, pkeCoins5, ss5Enc[:]}, nil, nil, nil)); found {
				t.Fatalf("[%s] PublicKey5.EncapsDerandInto leaked secret word %#x at offset %d", tier, word, off)
			}

			ss5Dec := new([SharedSecretSize]byte)
			if written := captureSELENEFrameResidue(func() {
				if err := sk5.DecapsInto(ss5Dec, ct5Out[:]); err != nil {
					t.Errorf("sk5.DecapsInto: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] ExpandedSecretKey5.DecapsInto: probe missed stack window", tier)
			}
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{coins[:], kBar5, pkeCoins5, ss5Dec[:]}, nil, [][]int16{sHat5Snap}, nil)); found {
				t.Fatalf("[%s] ExpandedSecretKey5.DecapsInto leaked secret word %#x at offset %d", tier, word, off)
			}

			ss5Val := new([SharedSecretSize]byte)
			if written := captureSELENEFrameResidue(func() {
				var err error
				*ss5Val, err = DecapsFromSeed5(dkSeed, ct5Out[:])
				if err != nil {
					t.Errorf("DecapsFromSeed5: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] DecapsFromSeed5: probe missed stack window", tier)
			}
			if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSeed[:], sigma5, coins[:], kBar5, pkeCoins5}, nil, [][]int16{sHat5Snap}, nil)); found {
				t.Fatalf("[%s] DecapsFromSeed5 leaked secret word %#x at offset %d", tier, word, off)
			}
			sk5.Close()

			// 4. Polymorphic slice-returning wrappers leave zero dkSeed / sigma / coins / pkeCoins / ss residue on stack
			for _, ps := range []ParamSet{SELENE1, SELENE3, SELENE5} {
				sigPS := deriveSigma(ps)
				var pkSlice, dkSlice []byte
				if written := captureSELENEFrameResidue(func() {
					var err error
					pkSlice, dkSlice, err = KeyGenDerand(ps, dkSeed[:])
					if err != nil {
						t.Errorf("KeyGenDerand(%v): %v", ps, err)
					}
				}, res); written == 0 {
					t.Fatalf("[%s] KeyGenDerand(%v): probe missed stack window", tier, ps)
				}
				kBarPS, pkeCoinsPS := derivePKECoins(ps, pkSlice)
				if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSlice, sigPS}, nil, nil, nil)); found {
					t.Fatalf("[%s] KeyGenDerand(%v) leaked dkSeed/sigma word %#x at offset %d", tier, ps, word, off)
				}

				var polyCT, polySSEnc []byte
				if written := captureSELENEFrameResidue(func() {
					var err error
					polyCT, polySSEnc, err = EncapsDerand(ps, pkSlice, coins[:])
					if err != nil {
						t.Errorf("EncapsDerand(%v): %v", ps, err)
					}
				}, res); written == 0 {
					t.Fatalf("[%s] EncapsDerand(%v): probe missed stack window", tier, ps)
				}
				if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{coins[:], kBarPS, pkeCoinsPS, polySSEnc}, nil, nil, nil)); found {
					t.Fatalf("[%s] EncapsDerand(%v) leaked coins/pkeCoins/ss word %#x at offset %d", tier, ps, word, off)
				}

				var polySSDec []byte
				if written := captureSELENEFrameResidue(func() {
					var err error
					polySSDec, err = DecapsFromSeed(ps, dkSlice, polyCT)
					if err != nil {
						t.Errorf("DecapsFromSeed(%v): %v", ps, err)
					}
				}, res); written == 0 {
					t.Fatalf("[%s] DecapsFromSeed(%v): probe missed stack window", tier, ps)
				}
				if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{dkSlice, sigPS, coins[:], kBarPS, pkeCoinsPS, polySSDec}, nil, nil, nil)); found {
					t.Fatalf("[%s] DecapsFromSeed(%v) leaked secret word %#x at offset %d", tier, ps, word, off)
				}
			}
		})
	}
}

//go:noinline
func syncPreemptSafePoint(depth int) int {
	if depth <= 0 {
		return 0
	}
	return syncPreemptSafePoint(depth-1) + 1
}

func TestFreshGoroutineStackNoSplitDuringWipe(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	}
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	origTier := Tier()
	defer func() {
		stackWipeSPHook.Store(nil)
		_ = SetTier(origTier)
	}()

	var seed [SecretKeySeedSize]byte
	seed[0] = 0x5A
	var coins [CoinsSize]byte
	coins[0] = 0xA5

	sk1 := ExpandSecretKey1(&seed)
	defer sk1.Close()
	pk1 := sk1.PublicKey()
	ct1, _ := pk1.EncapsDerand(&coins)

	sk3 := ExpandSecretKey3(&seed)
	defer sk3.Close()
	pk3 := sk3.PublicKey()
	ct3, _ := pk3.EncapsDerand(&coins)

	sk5 := ExpandSecretKey5(&seed)
	defer sk5.Close()
	pk5 := sk5.PublicKey()
	ct5, _ := pk5.EncapsDerand(&coins)

	checkFreshGoroutine := func(t *testing.T, tier, name string, fn func()) {
		t.Helper()
		var spBefore, spAfter uintptr
		var seenBefore, seenAfter bool
		hook := func(isWipe bool, sp uintptr) {
			if !isWipe {
				if !seenBefore {
					spBefore = sp
					seenBefore = true
				}
			} else {
				spAfter = sp
				seenAfter = true
			}
		}
		stackWipeSPHook.Store(&hook)
		var ready, release atomic.Bool
		var ms runtime.MemStats
		done := make(chan struct{})
		go func() {
			defer close(done)
			ready.Store(true)
			for !release.Load() {
				_ = syncPreemptSafePoint(1)
			}
			fn()
		}()
		for !ready.Load() {
			runtime.Gosched()
		}
		runtime.ReadMemStats(&ms)
		release.Store(true)
		<-done
		stackWipeSPHook.Store(nil)
		if !seenBefore || !seenAfter {
			t.Fatalf("[%s] %s: missing stackWipeSPHook observation (before=%v after=%v)", tier, name, seenBefore, seenAfter)
		}
		if spBefore != spAfter {
			t.Fatalf("[%s] %s: stack split occurred between preGrowSoftwareStack (%#x) and wipeSoftwareStack (%#x)", tier, name, spBefore, spAfter)
		}
	}

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		// SELENE-1
		checkFreshGoroutine(t, tier, "KeyGenDerand1", func() { _, _ = KeyGenDerand1(&seed) })
		checkFreshGoroutine(t, tier, "ExpandSecretKey1", func() { s := ExpandSecretKey1(&seed); s.Close() })
		checkFreshGoroutine(t, tier, "PublicKey1.EncapsDerand", func() { _, _ = pk1.EncapsDerand(&coins) })
		checkFreshGoroutine(t, tier, "ExpandedSecretKey1.Decaps", func() { _, _ = sk1.Decaps(ct1[:]) })
		checkFreshGoroutine(t, tier, "DecapsFromSeed1", func() { _, _ = DecapsFromSeed1(&seed, ct1[:]) })

		// SELENE-3
		checkFreshGoroutine(t, tier, "KeyGenDerand3", func() { _, _ = KeyGenDerand3(&seed) })
		checkFreshGoroutine(t, tier, "ExpandSecretKey3", func() { s := ExpandSecretKey3(&seed); s.Close() })
		checkFreshGoroutine(t, tier, "PublicKey3.EncapsDerand", func() { _, _ = pk3.EncapsDerand(&coins) })
		checkFreshGoroutine(t, tier, "ExpandedSecretKey3.Decaps", func() { _, _ = sk3.Decaps(ct3[:]) })
		checkFreshGoroutine(t, tier, "DecapsFromSeed3", func() { _, _ = DecapsFromSeed3(&seed, ct3[:]) })

		// SELENE-5
		checkFreshGoroutine(t, tier, "KeyGenDerand5", func() { _, _ = KeyGenDerand5(&seed) })
		checkFreshGoroutine(t, tier, "ExpandSecretKey5", func() { s := ExpandSecretKey5(&seed); s.Close() })
		checkFreshGoroutine(t, tier, "PublicKey5.EncapsDerand", func() { _, _ = pk5.EncapsDerand(&coins) })
		checkFreshGoroutine(t, tier, "ExpandedSecretKey5.Decaps", func() { _, _ = sk5.Decaps(ct5[:]) })
		checkFreshGoroutine(t, tier, "DecapsFromSeed5", func() { _, _ = DecapsFromSeed5(&seed, ct5[:]) })
	}
}
