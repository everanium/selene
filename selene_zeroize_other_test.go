//go:build (!amd64 && !arm64) || purego

package selene

import (
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"
)

const (
	hasSIMDRegProbe       = false
	seleneResidueGap      = 1 << 10
	seleneResiduePad      = 2 << 10
	seleneResidueWindow   = 48 << 10
	seleneResidueSentinel = uint64(0x5A5A5A5A5A5A5A5A)
	seleneSIMDWords       = 96
	seleneStackWords      = seleneResidueWindow / 8
	seleneTotalWords      = seleneStackWords + seleneSIMDWords
)

func dirtySIMDRegForTest(masked uint64) {
	_ = masked
}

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
func seleneResidueProbe(fn func(), res []uint64) {
	var anchor uint64
	top := unsafe.Pointer(uintptr(unsafe.Add(unsafe.Pointer(&anchor), -seleneResidueGap)) &^ 7)
	for i := range res {
		*(*uint64)(unsafe.Add(top, -8*(i+1))) = seleneResidueSentinel
	}
	seleneResidueDeep(fn, 0)
	for i := range res {
		res[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
	}
}

//go:noinline
func seleneResidueDeep(fn func(), i int) byte {
	var pad [seleneResiduePad]byte
	pad[i] = 1
	fn()
	return pad[(i+7)%len(pad)]
}

//go:noinline
func captureSELENEFrameAndRegResidue(call func(), dst *[seleneTotalWords]uint64) int {
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = seleneResidueGrow(4)
		clear(dst[seleneStackWords:])
		seleneResidueProbe(call, dst[:seleneStackWords])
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
	_ = t
	_ = res
}

func testSELENEArchAsmKernels(t *testing.T, tier string, res *[seleneTotalWords]uint64) {
	_ = t
	_ = tier
	_ = res
}
