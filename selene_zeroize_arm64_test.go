//go:build arm64 && !purego

package selene

import (
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"
)

//go:noescape
func dumpSIMDRegs(dst *[96]uint64, simdMode uint8)

//go:noescape
func dirtySIMDRegForTest(masked uint64)

//go:noescape
func dirtyNEONV11HiForTest(masked uint64)

const (
	hasSIMDRegProbe       = true
	seleneResidueGap      = 1 << 10
	seleneResiduePad      = 2 << 10
	seleneResidueWindow   = 48 << 10
	seleneResidueSentinel = uint64(0x5A5A5A5A5A5A5A5A)
	seleneSIMDWords       = 96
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
	if hasARM64 {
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
	t.Run("NegativeControl_NEON_V11Hi", func(t *testing.T) {
		if !hasARM64 {
			t.Skip("host CPU lacks ARM64 ASIMD/NEON")
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0xA11CE5EED5AFEC0D)
		masked := secret ^ mask
		written := captureSELENEFrameAndRegResidue(func() {
			dirtyNEONV11HiForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("NegativeControl_NEON_V11Hi: no stack words were written inside the probe window")
		}
		dict := secretWordDict{words64: []uint64{secret}}
		if _, _, inStack := scanForSELENESecretsInSlice(res[:seleneStackWords], dict); inStack {
			t.Fatal("NegativeControl_NEON_V11Hi: sentinel unexpectedly appeared in stack window instead of V11.D[1]")
		}
		if _, _, inGPRs := scanForSELENESecretsInSlice(res[seleneStackWords+64:], dict); inGPRs {
			t.Fatal("NegativeControl_NEON_V11Hi: sentinel unexpectedly appeared in GPR bank instead of V11.D[1]")
		}
		if _, _, found := scanForSELENESecretsInSlice(res[seleneStackWords:seleneStackWords+64], dict); !found {
			t.Fatal("NegativeControl_NEON_V11Hi: sentinel planted exclusively in V11.D[1] was not captured by dumpSIMDRegs")
		}
	})
}

func testSELENEArchAsmKernels(t *testing.T, tier string, res *[seleneTotalWords]uint64) {
	if tier != "arm64" || !hasARM64 {
		return
	}

	// 1. keccakF1600ARM64
	{
		orig := new([25]uint64)
		st := new([25]uint64)
		for i := 0; i < 25; i++ {
			orig[i] = uint64(0x517CC1B727220A95) ^ (uint64(i+5) * 0xBF58476D1CE4E5B9)
		}
		*st = *orig
		if written := captureSELENEFrameAndRegResidue(func() {
			keccakF1600ARM64(st)
		}, res); written == 0 {
			t.Fatalf("[%s] keccakF1600ARM64: probe missed stack window", tier)
		}
		dict := buildSecretDict(nil, [][]uint64{orig[:], st[:]}, nil, nil)
		if word, off, found := scanForSELENESecrets(res, dict); found {
			t.Fatalf("[%s] keccakF1600ARM64 leaked word %#x at offset %d", tier, word, off)
		}
	}

	// 2. keccakF1600x2ARM64
	{
		orig2 := new([25][2]uint64)
		st2 := new([25][2]uint64)
		var flatOrig, flatOut []uint64
		for i := 0; i < 25; i++ {
			for l := 0; l < 2; l++ {
				v := uint64(0x9E3779B97F4A7C15) ^ (uint64(2*i+l+7) * 0x94D049BB133111EB)
				orig2[i][l] = v
				flatOrig = append(flatOrig, v)
			}
		}
		*st2 = *orig2
		if written := captureSELENEFrameAndRegResidue(func() {
			keccakF1600x2ARM64(st2)
		}, res); written == 0 {
			t.Fatalf("[%s] keccakF1600x2ARM64: probe missed stack window", tier)
		}
		for i := 0; i < 25; i++ {
			flatOut = append(flatOut, st2[i][:]...)
		}
		dict := buildSecretDict(nil, [][]uint64{flatOrig, flatOut}, nil, nil)
		if word, off, found := scanForSELENESecrets(res, dict); found {
			t.Fatalf("[%s] keccakF1600x2ARM64 leaked word %#x at offset %d", tier, word, off)
		}
	}

	// 3-9. ntt288ARM64, intt288ARM64, polyMulAccARM64, polyAddARM64, cbd2ARM64, packPoly12ARM64, unpackPoly12StrictARM64
	{
		pA := new([N]int16)
		pB := new([N]int16)
		pDst := new([N]int16)
		for i := 0; i < N; i++ {
			pA[i] = int16((i*53 + 179) % (Q - 1)) + 1
			pB[i] = int16((i*97 + 431) % (Q - 1)) + 1
		}
		if written := captureSELENEFrameAndRegResidue(func() {
			ntt288ARM64(pDst, pA)
		}, res); written == 0 {
			t.Fatalf("[%s] ntt288ARM64: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict(nil, nil, [][]int16{pA[:], pDst[:]}, nil)); found {
			t.Fatalf("[%s] ntt288ARM64 leaked word %#x at offset %d", tier, word, off)
		}

		pInv := new([N]int16)
		if written := captureSELENEFrameAndRegResidue(func() {
			intt288ARM64(pInv, pDst)
		}, res); written == 0 {
			t.Fatalf("[%s] intt288ARM64: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict(nil, nil, [][]int16{pDst[:], pInv[:]}, nil)); found {
			t.Fatalf("[%s] intt288ARM64 leaked word %#x at offset %d", tier, word, off)
		}

		pAcc := new([N]int16)
		*pAcc = *pA
		if written := captureSELENEFrameAndRegResidue(func() {
			polyMulAccARM64(pAcc, pDst, pB)
		}, res); written == 0 {
			t.Fatalf("[%s] polyMulAccARM64: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict(nil, nil, [][]int16{pDst[:], pB[:], pAcc[:]}, nil)); found {
			t.Fatalf("[%s] polyMulAccARM64 leaked word %#x at offset %d", tier, word, off)
		}

		if written := captureSELENEFrameAndRegResidue(func() {
			polyAddARM64(pAcc, pB)
		}, res); written == 0 {
			t.Fatalf("[%s] polyAddARM64: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict(nil, nil, [][]int16{pB[:], pAcc[:]}, nil)); found {
			t.Fatalf("[%s] polyAddARM64 leaked word %#x at offset %d", tier, word, off)
		}

		cbdIn := new([144]byte)
		for i := range cbdIn {
			cbdIn[i] = byte(0x37 + i*13)
			if cbdIn[i] == 0 || cbdIn[i] == 0x5A {
				cbdIn[i] = 0xD3
			}
		}
		cbdOut := new([N]int16)
		if written := captureSELENEFrameAndRegResidue(func() {
			cbd2ARM64(cbdOut, cbdIn)
		}, res); written == 0 {
			t.Fatalf("[%s] cbd2ARM64: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{cbdIn[:]}, nil, nil, nil)); found {
			t.Fatalf("[%s] cbd2ARM64 leaked word %#x at offset %d", tier, word, off)
		}

		packed := new([432]byte)
		if written := captureSELENEFrameAndRegResidue(func() {
			packPoly12ARM64(packed, pDst)
		}, res); written == 0 {
			t.Fatalf("[%s] packPoly12ARM64: probe missed stack window", tier)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{packed[:]}, nil, [][]int16{pDst[:]}, nil)); found {
			t.Fatalf("[%s] packPoly12ARM64 leaked word %#x at offset %d", tier, word, off)
		}

		unpacked := new([N]int16)
		retBad := new(uint32)
		if written := captureSELENEFrameAndRegResidue(func() {
			*retBad = unpackPoly12StrictARM64(unpacked, packed)
		}, res); written == 0 {
			t.Fatalf("[%s] unpackPoly12StrictARM64: probe missed stack window", tier)
		}
		if *retBad != 0 {
			t.Fatalf("[%s] unpackPoly12StrictARM64 unexpected non-zero return %d", tier, *retBad)
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict([][]byte{packed[:]}, nil, [][]int16{unpacked[:]}, nil)); found {
			t.Fatalf("[%s] unpackPoly12StrictARM64 leaked word %#x at offset %d", tier, word, off)
		}
	}

	// 10. leechCVP24CoreARM64 + internal cvpWork[196..511] zeroization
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
			leechCVP24CoreARM64(w, cvpWork)
		}, res); written == 0 {
			t.Fatalf("[%s] leechCVP24CoreARM64: probe missed stack window", tier)
		}
		for i := 196; i < 512; i++ {
			if cvpWork[i] != 0 {
				t.Fatalf("[%s] leechCVP24CoreARM64 left non-zero cvpWork[%d] = %#x", tier, i, uint32(cvpWork[i]))
			}
		}
		if word, off, found := scanForSELENESecrets(res, buildSecretDict(nil, nil, [][]int16{wI16}, nil)); found {
			t.Fatalf("[%s] leechCVP24CoreARM64 leaked word %#x at offset %d", tier, word, off)
		}
	}
}
