//go:build amd64 && !purego

package selene

import (
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"
)

//go:noescape
func dumpSIMDRegs(dst *[288]uint64, simdMode uint8)

//go:noescape
func dirtySIMDRegForTest(masked uint64)

//go:noescape
func dirtyYMMUpperForTest(masked uint64)

//go:noescape
func dirtyZMM27ForTest(masked uint64)

const (
	hasSIMDRegProbe       = true
	seleneResidueGap      = 1 << 10
	seleneResiduePad      = 2 << 10
	seleneResidueWindow   = 48 << 10
	seleneResidueSentinel = uint64(0x5A5A5A5A5A5A5A5A)
	seleneSIMDWords       = 288
	seleneStackWords      = seleneResidueWindow / 8
	seleneTotalWords      = seleneStackWords + seleneSIMDWords
)

//go:noinline
func seleneResidueGrow(depth int) byte {
	var pad [64 << 10]byte
	pad[0] = byte(depth + 1)
	pad[len(pad)-1] = byte(depth + 2)
	var acc byte
	if depth > 0 {
		acc = seleneResidueGrow(depth - 1)
	}
	runtime.KeepAlive(&pad)
	return pad[0] ^ pad[len(pad)-1] ^ acc
}

//go:noinline
//go:nocheckptr
func seleneResidueProbe(fn func(), res []uint64, regs *[seleneSIMDWords]uint64, simdMode uint8) {
	var anchor uint64
	top := unsafe.Pointer(uintptr(unsafe.Add(unsafe.Pointer(&anchor), -seleneResidueGap)) &^ 7)
	for i := range res {
		*(*uint64)(unsafe.Add(top, -8*(i+1))) = seleneResidueSentinel
	}
	seleneResidueDeep(fn, 0, regs, simdMode)
	for i := range res {
		res[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
	}
}

//go:noinline
func seleneResidueDeep(fn func(), i int, regs *[seleneSIMDWords]uint64, simdMode uint8) byte {
	var pad [seleneResiduePad]byte
	pad[i] = 1
	dumpSIMDRegs(regs, simdMode)
	fn()
	dumpSIMDRegs(regs, simdMode)
	return pad[(i+7)%len(pad)]
}

//go:noinline
func captureSELENEFrameAndRegResidue(call func(), dst *[seleneTotalWords]uint64) int {
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	var simdMode uint8
	if hasAVX512 && TierCode() == TierAVX512 {
		simdMode = 2
	} else if hasAVX2 && TierCode() == TierAVX2 {
		simdMode = 1
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = seleneResidueGrow(4)
		var simd [seleneSIMDWords]uint64
		seleneResidueProbe(call, dst[:seleneStackWords], &simd, simdMode)
		copy(dst[seleneStackWords:], simd[:])
	}()
	<-done
	written := 0
	for i := 0; i < seleneStackWords; i++ {
		if dst[i] != seleneResidueSentinel {
			written++
		}
	}
	return written
}

func testSELENEArchAsmNegativeControls(t *testing.T, res *[seleneTotalWords]uint64) {
	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	t.Run("NegativeControl_YMMUpper", func(t *testing.T) {
		if !hasAVX2 {
			t.Skip("host CPU lacks AVX2")
		}
		if err := SetTier("avx2"); err != nil {
			t.Fatalf("SetTier(avx2): %v", err)
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0xA1B2C3D4E5F60718)
		masked := secret ^ mask
		written := captureSELENEFrameAndRegResidue(func() {
			dirtyYMMUpperForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("NegativeControl_YMMUpper: no stack words were written inside the probe window")
		}
		dict := secretWordDict{words64: []uint64{secret}}
		if _, _, inStack := scanForSELENESecretsInSlice(res[:seleneStackWords], dict); inStack {
			t.Fatal("NegativeControl_YMMUpper: sentinel unexpectedly appeared in stack window instead of Y11[255:128]")
		}
		if _, _, found := scanForSELENESecretsInSlice(res[seleneStackWords:], dict); !found {
			t.Fatal("NegativeControl_YMMUpper: sentinel planted ONLY in Y11[255:128] was not detected by dumpVEX")
		}
	})

	t.Run("NegativeControl_ZMM27", func(t *testing.T) {
		if !hasAVX512 {
			t.Skip("host CPU lacks AVX-512")
		}
		if err := SetTier("avx512"); err != nil {
			t.Fatalf("SetTier(avx512): %v", err)
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0x1928374655647382)
		masked := secret ^ mask
		written := captureSELENEFrameAndRegResidue(func() {
			dirtyZMM27ForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("NegativeControl_ZMM27: no stack words were written inside the probe window")
		}
		dict := secretWordDict{words64: []uint64{secret}}
		if _, _, inStack := scanForSELENESecretsInSlice(res[:seleneStackWords], dict); inStack {
			t.Fatal("NegativeControl_ZMM27: sentinel unexpectedly appeared in stack window instead of Z27[511:128]")
		}
		if _, _, found := scanForSELENESecretsInSlice(res[seleneStackWords:], dict); !found {
			t.Fatal("NegativeControl_ZMM27: sentinel planted ONLY in Z27[511:128] was not detected by dumpEVEX")
		}
	})
}

func testSELENEArchAsmKernels(t *testing.T, tier string, res *[seleneTotalWords]uint64) {
	if tier != "avx2" && tier != "avx512" {
		return
	}
	is512 := tier == "avx512"

	// 1. keccakF1600{AVX512,AVX2}
	{
		orig := new([25]uint64)
		st := new([25]uint64)
		for i := 0; i < 25; i++ {
			orig[i] = uint64(0x517CC1B727220A95) ^ (uint64(i+5) * 0xBF58476D1CE4E5B9)
		}
		*st = *orig
		if written := captureSELENEFrameAndRegResidue(func() {
			if is512 {
				keccakF1600AVX512(st)
			} else {
				keccakF1600AVX2(st)
			}
		}, res); written == 0 {
			t.Fatalf("[%s] keccakF1600 ASM: probe missed stack window", tier)
		}
		dict := buildSecretDict(nil, [][]uint64{orig[:], st[:]}, nil, nil)
		if word, off, found := scanForSELENESecrets(res, dict); found {
			t.Fatalf("[%s] keccakF1600 ASM leaked word %#x at offset %d", tier, word, off)
		}
	}

	// 2. keccakF1600x4{AVX512,AVX2}
	{
		orig4 := new([25][4]uint64)
		st4 := new([25][4]uint64)
		var flatOrig, flatOut []uint64
		for i := 0; i < 25; i++ {
			for l := 0; l < 4; l++ {
				v := uint64(0x9E3779B97F4A7C15) ^ (uint64(4*i+l+7) * 0x94D049BB133111EB)
				orig4[i][l] = v
				flatOrig = append(flatOrig, v)
			}
		}
		*st4 = *orig4
		if written := captureSELENEFrameAndRegResidue(func() {
			if is512 {
				keccakF1600x4AVX512(st4)
			} else {
				keccakF1600x4AVX2(st4)
			}
		}, res); written == 0 {
			t.Fatalf("[%s] keccakF1600x4 ASM: probe missed stack window", tier)
		}
		for i := 0; i < 25; i++ {
			flatOut = append(flatOut, st4[i][:]...)
		}
		dict := buildSecretDict(nil, [][]uint64{flatOrig, flatOut}, nil, nil)
		if word, off, found := scanForSELENESecrets(res, dict); found {
			t.Fatalf("[%s] keccakF1600x4 ASM leaked word %#x at offset %d", tier, word, off)
		}
	}

	// 3-6. ntt288, intt288, polyMulAcc, polyAdd
	{
		pA := new([N]int16)
		pB := new([N]int16)
		pDst := new([N]int16)
		for i := 0; i < N; i++ {
			pA[i] = int16((i*53 + 179) % (Q - 1)) + 1
			pB[i] = int16((i*97 + 431) % (Q - 1)) + 1
		}
		if written := captureSELENEFrameAndRegResidue(func() {
			if is512 {
				ntt288AVX512(pDst, pA)
			} else {
				ntt288AVX2(pDst, pA)
			}
		}, res); written == 0 {
			t.Fatalf("[%s] ntt288 ASM: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict(nil, nil, [][]int16{pA[:], pDst[:]}, nil)); found {
			t.Fatalf("[%s] ntt288 ASM leaked word %#x at offset %d", tier, word, off)
		}

		pInv := new([N]int16)
		if written := captureSELENEFrameAndRegResidue(func() {
			if is512 {
				intt288AVX512(pInv, pDst)
			} else {
				intt288AVX2(pInv, pDst)
			}
		}, res); written == 0 {
			t.Fatalf("[%s] intt288 ASM: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict(nil, nil, [][]int16{pDst[:], pInv[:]}, nil)); found {
			t.Fatalf("[%s] intt288 ASM leaked word %#x at offset %d", tier, word, off)
		}

		pAcc := new([N]int16)
		*pAcc = *pA
		if written := captureSELENEFrameAndRegResidue(func() {
			if is512 {
				polyMulAccAVX512(pAcc, pDst, pB)
			} else {
				polyMulAccAVX2(pAcc, pDst, pB)
			}
		}, res); written == 0 {
			t.Fatalf("[%s] polyMulAcc ASM: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict(nil, nil, [][]int16{pDst[:], pB[:], pAcc[:]}, nil)); found {
			t.Fatalf("[%s] polyMulAcc ASM leaked word %#x at offset %d", tier, word, off)
		}

		if written := captureSELENEFrameAndRegResidue(func() {
			if is512 {
				polyAddAVX512(pAcc, pB)
			} else {
				polyAddAVX2(pAcc, pB)
			}
		}, res); written == 0 {
			t.Fatalf("[%s] polyAdd ASM: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict(nil, nil, [][]int16{pB[:], pAcc[:]}, nil)); found {
			t.Fatalf("[%s] polyAdd ASM leaked word %#x at offset %d", tier, word, off)
		}

		// 7-9. cbd2, packPoly12, unpackPoly12Strict
		cbdIn := new([144]byte)
		for i := range cbdIn {
			cbdIn[i] = byte(0x37 + i*13)
			if cbdIn[i] == 0 || cbdIn[i] == 0x5A {
				cbdIn[i] = 0xD3
			}
		}
		cbdOut := new([N]int16)
		if written := captureSELENEFrameAndRegResidue(func() {
			if is512 {
				cbd2AVX512(cbdOut, cbdIn)
			} else {
				cbd2AVX2(cbdOut, cbdIn)
			}
		}, res); written == 0 {
			t.Fatalf("[%s] cbd2 ASM: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{cbdIn[:]}, nil, nil, nil)); found {
			t.Fatalf("[%s] cbd2 ASM leaked word %#x at offset %d", tier, word, off)
		}

		packed := new([432]byte)
		if written := captureSELENEFrameAndRegResidue(func() {
			if is512 {
				packPoly12AVX512(packed, pDst)
			} else {
				packPoly12AVX2(packed, pDst)
			}
		}, res); written == 0 {
			t.Fatalf("[%s] packPoly12 ASM: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{packed[:]}, nil, [][]int16{pDst[:]}, nil)); found {
			t.Fatalf("[%s] packPoly12 ASM leaked word %#x at offset %d", tier, word, off)
		}

		unpacked := new([N]int16)
		retBad := new(uint32)
		if written := captureSELENEFrameAndRegResidue(func() {
			if is512 {
				*retBad = unpackPoly12StrictAVX512(unpacked, packed)
			} else {
				*retBad = unpackPoly12StrictAVX2(unpacked, packed)
			}
		}, res); written == 0 {
			t.Fatalf("[%s] unpackPoly12Strict ASM: probe missed stack window", tier)
		}
		if *retBad != 0 {
			t.Fatalf("[%s] unpackPoly12Strict ASM unexpected non-zero return %d", tier, *retBad)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{packed[:]}, nil, [][]int16{unpacked[:]}, nil)); found {
			t.Fatalf("[%s] unpackPoly12Strict ASM leaked word %#x at offset %d", tier, word, off)
		}
	}

	// 10. leechCVP24Core{AVX512,AVX2} + internal cvpWork[196..511] zeroization
	{
		w := new([24]uint16)
		cvpWork := new([512]int32)
		wI16 := make([]int16, 24)
		for i := 0; i < 24; i++ {
			v := uint16((317 + i*131) % Q)
			w[i] = v
			wI16[i] = int16(v)
		}
		for i := 196; i < 512; i++ {
			cvpWork[i] = int32(0x13572468)
		}
		if written := captureSELENEFrameAndRegResidue(func() {
			if is512 {
				leechCVP24CoreAVX512(w, cvpWork)
			} else {
				leechCVP24CoreAVX2(w, cvpWork)
			}
		}, res); written == 0 {
			t.Fatalf("[%s] leechCVP24Core ASM: probe missed stack window", tier)
		}
		for i := 196; i < 512; i++ {
			if cvpWork[i] != 0 {
				t.Fatalf("[%s] leechCVP24Core ASM left non-zero cvpWork[%d] = %#x", tier, i, uint32(cvpWork[i]))
			}
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict(nil, nil, [][]int16{wI16}, nil)); found {
			t.Fatalf("[%s] leechCVP24Core ASM leaked word %#x at offset %d", tier, word, off)
		}
	}
}
