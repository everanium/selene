package selene

import (
	"math/bits"
	"runtime"
	"sync/atomic"
	"unsafe"
)

const (
	softwareStackPreGrowWords = 4608 // 36 KiB: forces fresh goroutine stack to grow to 64 KiB upfront (including -N -l and -race)
	softwareStackWipeWords    = 3072 // 24 KiB: scrubs full KEM + PureGo kernel call depth without triggering runtime.morestack
	hardwareStackPreGrowWords = 1024 // 8 KiB: forces fresh goroutine stack to grow to 16 KiB upfront on $0-frame ASM tiers
	hardwareStackWipeWords    = 512  // 4 KiB: scrubs thin Go wrapper depth on $0-frame ASM tiers (including -N -l)
	kernelStackWipeWords      = 1536 // 12 KiB: scrubs standalone PureGo kernel body depth (including -N -l)
)

// stackWipeSPHook is non-nil only during TestFreshGoroutineStackNoSplitDuringWipe
// to verify that preGrowSoftwareStack and wipeSoftwareStack execute at identical
// stack addresses without triggering runtime.morestack mid-wipe.
var stackWipeSPHook atomic.Pointer[func(isWipe bool, sp uintptr)]

func preGrowCoreStack() {
	if UseHardwareAcceleration() {
		preGrowHardwareStack([9][8]uint64{})
	} else {
		preGrowSoftwareStack([9][8]uint64{})
	}
}

func wipeCoreStack() {
	if UseHardwareAcceleration() {
		wipeHardwareStack([9][8]uint64{})
	} else {
		wipeSoftwareStack([9][8]uint64{})
	}
}

//go:noinline
func preGrowHardwareStack(argPad [9][8]uint64) {
	var frame [hardwareStackPreGrowWords]uint64
	frame[0] = 0
	frame[len(frame)-1] = 0
	argPad[0][0] = 0
	if h := stackWipeSPHook.Load(); h != nil {
		(*h)(false, uintptr(unsafe.Pointer(&argPad)))
	}
	runtime.KeepAlive(&frame)
	runtime.KeepAlive(&argPad)
}

//go:noinline
func wipeHardwareStack(argPad [9][8]uint64) {
	var frame [hardwareStackWipeWords]uint64
	clear(frame[:])
	clear(argPad[:])
	if h := stackWipeSPHook.Load(); h != nil {
		(*h)(true, uintptr(unsafe.Pointer(&argPad)))
	}
	runtime.KeepAlive(&frame)
	runtime.KeepAlive(&argPad)
	clobberScratchGPRs()
}

//go:noinline
func preGrowSoftwareStack(argPad [9][8]uint64) {
	var frame [softwareStackPreGrowWords]uint64
	frame[0] = 0
	frame[len(frame)-1] = 0
	argPad[0][0] = 0
	if h := stackWipeSPHook.Load(); h != nil {
		(*h)(false, uintptr(unsafe.Pointer(&argPad)))
	}
	runtime.KeepAlive(&frame)
	runtime.KeepAlive(&argPad)
}

//go:noinline
func wipeSoftwareStack(argPad [9][8]uint64) {
	var frame [softwareStackWipeWords]uint64
	clear(frame[:])
	clear(argPad[:])
	if h := stackWipeSPHook.Load(); h != nil {
		(*h)(true, uintptr(unsafe.Pointer(&argPad)))
	}
	runtime.KeepAlive(&frame)
	runtime.KeepAlive(&argPad)
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	clobberScratchGPRs()
}

//go:noinline
func wipeCoreBridge() {
	var bridge [128]uint64
	clear(bridge[:])
	runtime.KeepAlive(&bridge)
	clobberScratchGPRs()
}

//go:noinline
func preGrowKernelStack() {
	var frame [kernelStackWipeWords]uint64
	frame[0] = 0
	frame[kernelStackWipeWords-1] = 0
	runtime.KeepAlive(&frame)
}

//go:noinline
func wipeKernelStack() {
	var frame [kernelStackWipeWords]uint64
	clear(frame[:])
	runtime.KeepAlive(&frame)
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	clobberScratchGPRs()
}

//go:noinline
func scrubGPRs(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11 uint64) (uint64, uint64, uint64, uint64) {
	b0 := a0 ^ a1 ^ a2
	b1 := a3 ^ a4 ^ a5
	b2 := a6 ^ a7 ^ a8
	b3 := (a9 ^ a10 ^ a11) & b0 & b1 & b2
	runtime.KeepAlive(&b3)
	return b0, b1, b2, b3
}

func copyBytesScalar(dst, src []byte) int {
	n := len(dst)
	if len(src) < n {
		n = len(src)
	}
	for i := 0; i < n; i++ {
		dst[i] = src[i]
	}
	return n
}

func keccakF1600PureGo(state *[25]uint64) {
	preGrowKernelStack()
	keccakF1600Body(state)
	wipeKernelStack()
}

//go:noinline
func keccakF1600Body(state *[25]uint64) {
	a00, a01, a02, a03, a04 := state[0], state[1], state[2], state[3], state[4]
	a05, a06, a07, a08, a09 := state[5], state[6], state[7], state[8], state[9]
	a10, a11, a12, a13, a14 := state[10], state[11], state[12], state[13], state[14]
	a15, a16, a17, a18, a19 := state[15], state[16], state[17], state[18], state[19]
	a20, a21, a22, a23, a24 := state[20], state[21], state[22], state[23], state[24]

	for r := 0; r < 24; r++ {
		c0 := a00 ^ a05 ^ a10 ^ a15 ^ a20
		c1 := a01 ^ a06 ^ a11 ^ a16 ^ a21
		c2 := a02 ^ a07 ^ a12 ^ a17 ^ a22
		c3 := a03 ^ a08 ^ a13 ^ a18 ^ a23
		c4 := a04 ^ a09 ^ a14 ^ a19 ^ a24

		d0 := c4 ^ bits.RotateLeft64(c1, 1)
		d1 := c0 ^ bits.RotateLeft64(c2, 1)
		d2 := c1 ^ bits.RotateLeft64(c3, 1)
		d3 := c2 ^ bits.RotateLeft64(c4, 1)
		d4 := c3 ^ bits.RotateLeft64(c0, 1)

		a00 ^= d0
		a05 ^= d0
		a10 ^= d0
		a15 ^= d0
		a20 ^= d0
		a01 ^= d1
		a06 ^= d1
		a11 ^= d1
		a16 ^= d1
		a21 ^= d1
		a02 ^= d2
		a07 ^= d2
		a12 ^= d2
		a17 ^= d2
		a22 ^= d2
		a03 ^= d3
		a08 ^= d3
		a13 ^= d3
		a18 ^= d3
		a23 ^= d3
		a04 ^= d4
		a09 ^= d4
		a14 ^= d4
		a19 ^= d4
		a24 ^= d4

		b00 := a00
		b10 := bits.RotateLeft64(a01, 1)
		b20 := bits.RotateLeft64(a02, 62)
		b05 := bits.RotateLeft64(a03, 28)
		b15 := bits.RotateLeft64(a04, 27)

		b16 := bits.RotateLeft64(a05, 36)
		b01 := bits.RotateLeft64(a06, 44)
		b11 := bits.RotateLeft64(a07, 6)
		b21 := bits.RotateLeft64(a08, 55)
		b06 := bits.RotateLeft64(a09, 20)

		b07 := bits.RotateLeft64(a10, 3)
		b17 := bits.RotateLeft64(a11, 10)
		b02 := bits.RotateLeft64(a12, 43)
		b12 := bits.RotateLeft64(a13, 25)
		b22 := bits.RotateLeft64(a14, 39)

		b23 := bits.RotateLeft64(a15, 41)
		b08 := bits.RotateLeft64(a16, 45)
		b18 := bits.RotateLeft64(a17, 15)
		b03 := bits.RotateLeft64(a18, 21)
		b13 := bits.RotateLeft64(a19, 8)

		b14 := bits.RotateLeft64(a20, 18)
		b24 := bits.RotateLeft64(a21, 2)
		b09 := bits.RotateLeft64(a22, 61)
		b19 := bits.RotateLeft64(a23, 56)
		b04 := bits.RotateLeft64(a24, 14)

		a00 = b00 ^ (^b01 & b02) ^ keccakRC[r]
		a01 = b01 ^ (^b02 & b03)
		a02 = b02 ^ (^b03 & b04)
		a03 = b03 ^ (^b04 & b00)
		a04 = b04 ^ (^b00 & b01)

		a05 = b05 ^ (^b06 & b07)
		a06 = b06 ^ (^b07 & b08)
		a07 = b07 ^ (^b08 & b09)
		a08 = b08 ^ (^b09 & b05)
		a09 = b09 ^ (^b05 & b06)

		a10 = b10 ^ (^b11 & b12)
		a11 = b11 ^ (^b12 & b13)
		a12 = b12 ^ (^b13 & b14)
		a13 = b13 ^ (^b14 & b10)
		a14 = b14 ^ (^b10 & b11)

		a15 = b15 ^ (^b16 & b17)
		a16 = b16 ^ (^b17 & b18)
		a17 = b17 ^ (^b18 & b19)
		a18 = b18 ^ (^b19 & b15)
		a19 = b19 ^ (^b15 & b16)

		a20 = b20 ^ (^b21 & b22)
		a21 = b21 ^ (^b22 & b23)
		a22 = b22 ^ (^b23 & b24)
		a23 = b23 ^ (^b24 & b20)
		a24 = b24 ^ (^b20 & b21)
	}

	state[0], state[1], state[2], state[3], state[4] = a00, a01, a02, a03, a04
	state[5], state[6], state[7], state[8], state[9] = a05, a06, a07, a08, a09
	state[10], state[11], state[12], state[13], state[14] = a10, a11, a12, a13, a14
	state[15], state[16], state[17], state[18], state[19] = a15, a16, a17, a18, a19
	state[20], state[21], state[22], state[23], state[24] = a20, a21, a22, a23, a24
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
}

// ============================================================================
// Division-Free Modular Arithmetic, SplitRank Compression, and Bit Packing
// ============================================================================

// addModQ returns (a + b) mod 3457 in constant time for a, b in [0, 3456].
func addModQ(a, b int16) int16 {
	s := int32(a) + int32(b) - Q
	return int16(s + (Q & (s >> 31)))
}

// subModQ returns (a - b) mod 3457 in constant time for a, b in [0, 3456].
func subModQ(a, b int16) int16 {
	d := int32(a) - int32(b)
	return int16(d + (Q & (d >> 31)))
}

// halfModQ returns (a * 1729) mod 3457 in constant time for a in [0, 3456].
func halfModQ(a int16) int16 {
	v := int32(a)
	return int16((v + (Q & -(v & 1))) >> 1)
}

// barrettReduceQ reduces x in [0, 4 * Q * Q] modulo 3457 into [0, 3456]
// with zero hardware division instructions.
func barrettReduceQ(x int32) int16 {
	qEst := int32((uint64(uint32(x)) * barrettMult26) >> barrettShift26)
	r := x - qEst*Q - Q
	return int16(r + (Q & (r >> 31)))
}

// mulModQ returns (a * b) mod 3457 in constant time for a, b in [0, 3456].
func mulModQ(a, b int16) int16 {
	return barrettReduceQ(int32(a) * int32(b))
}

// compressDSplitRank computes round(x * 2^d / 3457) mod 2^d without division,
// certified exact for all d in 1..12 and all x in [0, 3456].
func compressDSplitRank(x int16, d uint) uint16 {
	num := (uint64(uint16(x)) << d) + (Q >> 1)
	qEst := (num * splitRankMult36) >> splitRankShift36
	rem := int64(num) - int64(qEst)*Q
	qEst -= uint64(rem>>63) & 1
	return uint16(qEst) & ((uint16(1) << d) - 1)
}

// decompressD computes round(c * 3457 / 2^d) without division.
func decompressD(c uint16, d uint) int16 {
	return int16((uint32(c)*Q + (uint32(1) << (d - 1))) >> d)
}

// decode12ModQ branchlessly reduces a 12-bit unpacked slot c in [0, 4095]
// modulo 3457 for SELENE-5 lossless du == 12 decryption.
func decode12ModQ(c uint16) int16 {
	diff := int32(c) - Q
	mask := diff >> 31
	return int16(int32(c) - (Q & ^mask))
}

// ============================================================================
// Complete 7-Layer 288-Point NTT and InvNTT over Z_3457[X] / (X^288 - X^144 + 1)
// ============================================================================

func nttHalfInPlace(a []int16, r2 *[15]int16, r3 *[64][2]int16) {
	_ = a[halfN-1]
	idx2 := 0
	step := halfN
	for layer := 0; layer < 4; layer++ {
		half := step >> 1
		for base := 0; base < halfN; base += step {
			w := r2[idx2]
			idx2++
			for j := 0; j < half; j++ {
				u := a[base+j]
				v := mulModQ(a[base+j+half], w)
				a[base+j] = addModQ(u, v)
				a[base+j+half] = subModQ(u, v)
			}
		}
		step = half
	}

	idx3 := 0
	for layer := 0; layer < 2; layer++ {
		third := 3
		step3 := 9
		if layer == 1 {
			third = 1
			step3 = 3
		}
		for base := 0; base < halfN; base += step3 {
			r0 := r3[idx3][0]
			r0Sq := r3[idx3][1]
			idx3++
			for j := 0; j < third; j++ {
				u0 := a[base+j]
				u1 := mulModQ(a[base+j+third], r0)
				u2 := mulModQ(a[base+j+2*third], r0Sq)
				d := mulModQ(subModQ(u1, u2), nttOmega3)
				a[base+j] = addModQ(addModQ(u0, u1), u2)
				a[base+j+third] = addModQ(subModQ(u0, u2), d)
				a[base+j+2*third] = subModQ(subModQ(u0, u1), d)
			}
		}
	}
}

func inttHalfInPlace(a []int16, r3 *[64][2]int16, r2 *[15]int16) {
	_ = a[halfN-1]
	idx3 := 0
	for layer := 0; layer < 2; layer++ {
		third := 1
		step3 := 3
		if layer == 1 {
			third = 3
			step3 = 9
		}
		for base := 0; base < halfN; base += step3 {
			ir1 := r3[idx3][0]
			ir2 := r3[idx3][1]
			idx3++
			for j := 0; j < third; j++ {
				y0 := a[base+j]
				y1 := a[base+j+third]
				y2 := a[base+j+2*third]
				d := mulModQ(subModQ(y2, y1), nttOmega3)
				a[base+j] = mulModQ(addModQ(addModQ(y0, y1), y2), nttInv3)
				a[base+j+third] = mulModQ(addModQ(subModQ(y0, y1), d), ir1)
				a[base+j+2*third] = mulModQ(subModQ(subModQ(y0, y2), d), ir2)
			}
		}
	}

	idx2 := 0
	step := 9
	for layer := 0; layer < 4; layer++ {
		half := step
		step <<= 1
		for base := 0; base < halfN; base += step {
			iw := r2[idx2]
			idx2++
			for j := 0; j < half; j++ {
				y0 := a[base+j]
				y1 := a[base+j+half]
				a[base+j] = halfModQ(addModQ(y0, y1))
				a[base+j+half] = mulModQ(subModQ(y0, y1), iw)
			}
		}
	}
}

//go:noinline
func ntt288Body(dst, src *[N]int16) {
	// Layer 0 (Phi_6 split): omega_6 = 723, zeta^720 = 1 - 723 == 2735 mod 3457.
	for j := 0; j < halfN; j++ {
		fj := src[j]
		fjh := src[j+halfN]
		t0 := mulModQ(fjh, nttOmega6)
		dst[j] = addModQ(fj, t0)
		dst[j+halfN] = subModQ(addModQ(fj, fjh), t0)
	}
	nttHalfInPlace(dst[:halfN], &nttLoR2, &nttLoR3)
	nttHalfInPlace(dst[halfN:N], &nttHiR2, &nttHiR3)
}

//go:noinline
func intt288Body(dst, src *[N]int16) {
	if dst != src {
		*dst = *src
	}
	inttHalfInPlace(dst[:halfN], &inttLoR3, &inttLoR2)
	inttHalfInPlace(dst[halfN:N], &inttHiR3, &inttHiR2)
	for j := 0; j < halfN; j++ {
		lo := dst[j]
		hi := dst[j+halfN]
		f1 := mulModQ(subModQ(lo, hi), nttInvDiffOmega6)
		f0 := subModQ(lo, mulModQ(f1, nttOmega6))
		dst[j] = f0
		dst[j+halfN] = f1
	}
}

func nttMulAcc(acc, aHat, bHat *[N]int16) {
	for i := 0; i < N; i++ {
		acc[i] = addModQ(acc[i], mulModQ(aHat[i], bHat[i]))
	}
}

func polyAddInPlace(dst, b *[N]int16) {
	for i := 0; i < N; i++ {
		dst[i] = addModQ(dst[i], b[i])
	}
}

// ============================================================================
// Little-Endian Bit Packing and Unpacking (3, 5, 6, 10, and 12 bits)
// ============================================================================

func packPoly12(dst []byte, poly *[N]int16) {
	_ = dst[431]
	off := 0
	for i := 0; i < N; i += 2 {
		c0 := uint16(poly[i])
		c1 := uint16(poly[i+1])
		dst[off] = byte(c0)
		dst[off+1] = byte(c0>>8) | byte(c1<<4)
		dst[off+2] = byte(c1 >> 4)
		off += 3
	}
}

func unpackPoly12Raw(dst *[N]uint16, src []byte) {
	_ = src[431]
	off := 0
	for i := 0; i < N; i += 2 {
		b0 := uint16(src[off])
		b1 := uint16(src[off+1])
		b2 := uint16(src[off+2])
		dst[i] = b0 | ((b1 & 0x0F) << 8)
		dst[i+1] = (b1 >> 4) | (b2 << 4)
		off += 3
	}
}

// unpackPoly12Strict unpacks 288 12-bit coefficients into dst and returns a
// non-zero bitmask iff any coefficient is >= 3457 (constant-time, zero early exit).
func unpackPoly12Strict(dst *[N]int16, src []byte) uint32 {
	_ = src[431]
	var bad uint32
	off := 0
	for i := 0; i < N; i += 2 {
		b0 := uint16(src[off])
		b1 := uint16(src[off+1])
		b2 := uint16(src[off+2])
		c0 := b0 | ((b1 & 0x0F) << 8)
		c1 := (b1 >> 4) | (b2 << 4)
		bad |= uint32((int32(Q-1) - int32(c0)) >> 31)
		bad |= uint32((int32(Q-1) - int32(c1)) >> 31)
		dst[i] = int16(c0)
		dst[i+1] = int16(c1)
		off += 3
	}
	return bad
}

func packPoly10(dst []byte, vals *[N]uint16) {
	_ = dst[359]
	off := 0
	for i := 0; i < N; i += 4 {
		c0 := vals[i] & 0x3FF
		c1 := vals[i+1] & 0x3FF
		c2 := vals[i+2] & 0x3FF
		c3 := vals[i+3] & 0x3FF
		dst[off] = byte(c0)
		dst[off+1] = byte(c0>>8) | byte(c1<<2)
		dst[off+2] = byte(c1>>6) | byte(c2<<4)
		dst[off+3] = byte(c2>>4) | byte(c3<<6)
		dst[off+4] = byte(c3 >> 2)
		off += 5
	}
}

func unpackPoly10(dst *[N]uint16, src []byte) {
	_ = src[359]
	off := 0
	for i := 0; i < N; i += 4 {
		b0 := uint16(src[off])
		b1 := uint16(src[off+1])
		b2 := uint16(src[off+2])
		b3 := uint16(src[off+3])
		b4 := uint16(src[off+4])
		dst[i] = (b0 | (b1 << 8)) & 0x3FF
		dst[i+1] = ((b1 >> 2) | (b2 << 6)) & 0x3FF
		dst[i+2] = ((b2 >> 4) | (b3 << 4)) & 0x3FF
		dst[i+3] = ((b3 >> 6) | (b4 << 2)) & 0x3FF
		off += 5
	}
}

func packV3(dst []byte, vals *[VCoeffs]uint16) {
	_ = dst[98]
	off := 0
	for i := 0; i < VCoeffs; i += 8 {
		acc := uint32(vals[i]&7) |
			(uint32(vals[i+1]&7) << 3) |
			(uint32(vals[i+2]&7) << 6) |
			(uint32(vals[i+3]&7) << 9) |
			(uint32(vals[i+4]&7) << 12) |
			(uint32(vals[i+5]&7) << 15) |
			(uint32(vals[i+6]&7) << 18) |
			(uint32(vals[i+7]&7) << 21)
		dst[off] = byte(acc)
		dst[off+1] = byte(acc >> 8)
		dst[off+2] = byte(acc >> 16)
		off += 3
	}
}

func unpackV3(dst *[VCoeffs]uint16, src []byte) {
	_ = src[98]
	off := 0
	for i := 0; i < VCoeffs; i += 8 {
		acc := uint32(src[off]) | (uint32(src[off+1]) << 8) | (uint32(src[off+2]) << 16)
		dst[i] = uint16(acc & 7)
		dst[i+1] = uint16((acc >> 3) & 7)
		dst[i+2] = uint16((acc >> 6) & 7)
		dst[i+3] = uint16((acc >> 9) & 7)
		dst[i+4] = uint16((acc >> 12) & 7)
		dst[i+5] = uint16((acc >> 15) & 7)
		dst[i+6] = uint16((acc >> 18) & 7)
		dst[i+7] = uint16((acc >> 21) & 7)
		off += 3
	}
}

func packV5(dst []byte, vals *[VCoeffs]uint16) {
	_ = dst[164]
	off := 0
	for i := 0; i < VCoeffs; i += 8 {
		acc := uint64(vals[i]&0x1F) |
			(uint64(vals[i+1]&0x1F) << 5) |
			(uint64(vals[i+2]&0x1F) << 10) |
			(uint64(vals[i+3]&0x1F) << 15) |
			(uint64(vals[i+4]&0x1F) << 20) |
			(uint64(vals[i+5]&0x1F) << 25) |
			(uint64(vals[i+6]&0x1F) << 30) |
			(uint64(vals[i+7]&0x1F) << 35)
		dst[off] = byte(acc)
		dst[off+1] = byte(acc >> 8)
		dst[off+2] = byte(acc >> 16)
		dst[off+3] = byte(acc >> 24)
		dst[off+4] = byte(acc >> 32)
		off += 5
	}
}

func unpackV5(dst *[VCoeffs]uint16, src []byte) {
	_ = src[164]
	off := 0
	for i := 0; i < VCoeffs; i += 8 {
		acc := uint64(src[off]) |
			(uint64(src[off+1]) << 8) |
			(uint64(src[off+2]) << 16) |
			(uint64(src[off+3]) << 24) |
			(uint64(src[off+4]) << 32)
		dst[i] = uint16(acc & 0x1F)
		dst[i+1] = uint16((acc >> 5) & 0x1F)
		dst[i+2] = uint16((acc >> 10) & 0x1F)
		dst[i+3] = uint16((acc >> 15) & 0x1F)
		dst[i+4] = uint16((acc >> 20) & 0x1F)
		dst[i+5] = uint16((acc >> 25) & 0x1F)
		dst[i+6] = uint16((acc >> 30) & 0x1F)
		dst[i+7] = uint16((acc >> 35) & 0x1F)
		off += 5
	}
}

func packV6(dst []byte, vals *[VCoeffs]uint16) {
	_ = dst[197]
	off := 0
	for i := 0; i < VCoeffs; i += 4 {
		c0 := vals[i] & 0x3F
		c1 := vals[i+1] & 0x3F
		c2 := vals[i+2] & 0x3F
		c3 := vals[i+3] & 0x3F
		dst[off] = byte(c0) | byte(c1<<6)
		dst[off+1] = byte(c1>>2) | byte(c2<<4)
		dst[off+2] = byte(c2>>4) | byte(c3<<2)
		off += 3
	}
}

func unpackV6(dst *[VCoeffs]uint16, src []byte) {
	_ = src[197]
	off := 0
	for i := 0; i < VCoeffs; i += 4 {
		b0 := uint16(src[off])
		b1 := uint16(src[off+1])
		b2 := uint16(src[off+2])
		dst[i] = b0 & 0x3F
		dst[i+1] = ((b0 >> 6) | (b1 << 2)) & 0x3F
		dst[i+2] = ((b1 >> 4) | (b2 << 4)) & 0x3F
		dst[i+3] = (b2 >> 2) & 0x3F
		off += 3
	}
}

// ============================================================================
// Pure-Integer Constant-Time Leech Lattice (M_24 / Lambda_24) Encoder & CVP Decoder
// ============================================================================

// ctSelectI32 returns v1 when sel == 1 and v0 when sel == 0 in constant time.
func ctSelectI32(v0, v1, sel int32) int32 {
	mask := -sel
	return (v0 &^ mask) | (v1 & mask)
}

// ctLtMaskI32 returns -1 if a < b and 0 if a >= b for non-negative int32 values
// a, b in [0, 0x58000000] (difference strictly within [-0x58000000, +0x58000000]).
func ctLtMaskI32(a, b int32) int32 {
	return (a - b) >> 31
}

// clampInfI32 returns min(infI32, x) branchlessly for x in [0, 0x7FFFFFFF].
func clampInfI32(x int32) int32 {
	mask := (infI32 - x) >> 31
	return (x &^ mask) | (infI32 & mask)
}

// ctEqMaskI32 returns -1 if a == b and 0 otherwise in constant time.
func ctEqMaskI32(a, b int32) int32 {
	diff := uint32(a ^ b)
	return -int32((uint64(diff) - 1) >> 63)
}

//go:noinline
func leechEncodeBlockBody(out *[24]uint16, msgPtr *uint32) {
	msg24 := *msgPtr
	var y [24]uint32
	var shift uint
	for r := 0; r < len(m24HNFMod4); r++ {
		row := &m24HNFMod4[r]
		nbits := uint(row.nbits)
		mask := (uint32(1) << nbits) - 1
		coeff := (msg24 >> shift) & mask
		shift += nbits
		for j := int(row.rowIdx); j < 24; j++ {
			y[j] = (y[j] + coeff*uint32(row.entries[j])) & 3
		}
	}
	for j := 0; j < 24; j++ {
		out[j] = uint16((y[j]*Q + 2) >> 2)
	}
	msg24 = 0
	clear(y[:])
	runtime.KeepAlive(&msg24)
	runtime.KeepAlive(&y)
}

// LeechEncodeBlock encodes the lower 24 bits of msg24 into 24 Z_3457 torus
// coordinates via the Half-Hadamard Leech lattice HNF bijection and zero-LUT
// arithmetic constellation ((v * 3457 + 2) >> 2).
func LeechEncodeBlock(msg24 uint32) (out [24]uint16) {
	preGrowKernelStack()
	leechEncodeBlockBody(&out, &msg24)
	msg24 = 0
	runtime.KeepAlive(&msg24)
	wipeKernelStack()
	return out
}

//go:noinline
func leechDecodeBlockWithScratch(w *[24]uint16, sc *kemScratch) uint32 {
	// 1. Half-Hadamard target lift T_(2k) = 4*(w_(2k)+w_(2k+1)), T_(2k+1) = 4*(w_(2k)-w_(2k+1)).
	for k := 0; k < 12; k++ {
		a := int32(w[2*k])
		b := int32(w[2*k+1])
		sc.cvpT[2*k] = (a + b) << 2
		sc.cvpT[2*k+1] = (a - b) << 2
	}

	sc.cvpBestKey = (uint64(uint32(infI32)) << 9) | 999
	sc.cvpBest[0], sc.cvpBest[1], sc.cvpBest[2] = 0, 0, -1

	for m := int32(0); m < 2; m++ {
		mQ := m * Q
		// Step 1: Normative 0-DIV int32 SplitRank reciprocal and branchless z-flip delta.
		for i := 0; i < 24; i++ {
			ti := sc.cvpT[i] - mQ

			// b == 0
			qi0 := ((ti+twoQ)*38825 + 3564) >> 29
			diff0 := ti - (qi0<<2)*Q
			di0 := diff0 * diff0
			si0 := int32(1) | (diff0 >> 31)
			diff0Flip := diff0 - si0*fourQ
			sc.cvpD0[i] = di0
			sc.cvpDel0[i] = diff0Flip*diff0Flip - di0
			sc.cvpQ0[m][i] = qi0
			sc.cvpS0[m][i] = si0

			// b == 1
			num1 := ti - twoQ
			qi1 := ((num1+twoQ)*38825 + 3564) >> 29
			diff1 := ti - (2+(qi1<<2))*Q
			di1 := diff1 * diff1
			si1 := int32(1) | (diff1 >> 31)
			diff1Flip := diff1 - si1*fourQ
			sc.cvpD1[i] = di1
			sc.cvpDel1[i] = diff1Flip*diff1Flip - di1
			sc.cvpQ1[m][i] = qi1
			sc.cvpS1[m][i] = si1
		}

		// Step 2: Intra-column scan across j = 0..5 and 4-bit pattern pat = 0..15.
		for j := 0; j < 6; j++ {
			base := 4 * j
			for pat := 0; pat < 16; pat++ {
				var cSum, zp int32
				md := infI32
				var mi int32
				for r := 0; r < 4; r++ {
					idx := base + r
					bit := int32((pat >> uint(r)) & 1)
					di := ctSelectI32(sc.cvpD0[idx], sc.cvpD1[idx], bit)
					deli := ctSelectI32(sc.cvpDel0[idx], sc.cvpDel1[idx], bit)
					qi := ctSelectI32(sc.cvpQ0[m][idx], sc.cvpQ1[m][idx], bit)
					cSum += di
					zp ^= qi & 1
					take := ctLtMaskI32(deli, md) // strict <: lowest row r wins ties
					md = (md &^ take) | (deli & take)
					mi = (mi &^ take) | (int32(r) & take)
				}
				sc.cvpColCost[j][pat] = cSum
				sc.cvpColZPar[j][pat] = zp
				sc.cvpColMinDel[j][pat] = md
				sc.cvpColMinIdx[j][pat] = mi
			}
		}

		// Step 3: Pull-schedule 4-state Hexacode DP across p_col in {0, 1} and 64 H_6 codewords.
		for pCol := int32(0); pCol < 2; pCol++ {
			for hIdx := 0; hIdx < 64; hIdx++ {
				h := &h6Codewords[hIdx]
				dp0 := [4]int32{0, infI32, infI32, infI32}
				dp1 := [4]int32{infI32, infI32, infI32, infI32}
				var cw0, cw1 [4]int32
				fl1 := [4]int32{-1, -1, -1, -1}

				for j := 0; j < 6; j++ {
					pat0 := int(mogCols[h[j]][pCol][0])
					pat1 := int(mogCols[h[j]][pCol][1])
					cA := sc.cvpColCost[j][pat0]
					zA := sc.cvpColZPar[j][pat0]
					mdA := sc.cvpColMinDel[j][pat0]
					miA := int32(4*j) + sc.cvpColMinIdx[j][pat0]

					cB := sc.cvpColCost[j][pat1]
					zB := sc.cvpColZPar[j][pat1]
					mdB := sc.cvpColMinDel[j][pat1]
					miB := int32(4*j) + sc.cvpColMinIdx[j][pat1]

					sh := uint(4 * j)
					pat0Sh := int32(pat0) << sh
					pat1Sh := int32(pat1) << sh

					var ndp0, ndp1, ncw0, ncw1, nfl1 [4]int32

					for dst := 0; dst < 4; dst++ {
						tp := dst >> 1
						zp := int32(dst & 1)
						baseA := tp << 1
						baseB := (tp ^ 1) << 1
						selA := zp ^ zA
						selB := zp ^ zB

						dp0A0 := ctSelectI32(dp0[baseA], dp0[baseA+1], selA)
						dp0Af := ctSelectI32(dp0[baseA+1], dp0[baseA], selA)
						cw0A0 := ctSelectI32(cw0[baseA], cw0[baseA+1], selA)
						cw0Af := ctSelectI32(cw0[baseA+1], cw0[baseA], selA)
						dp1A0 := ctSelectI32(dp1[baseA], dp1[baseA+1], selA)
						cw1A0 := ctSelectI32(cw1[baseA], cw1[baseA+1], selA)
						fl1A0 := ctSelectI32(fl1[baseA], fl1[baseA+1], selA)

						dp0B0 := ctSelectI32(dp0[baseB], dp0[baseB+1], selB)
						dp0Bf := ctSelectI32(dp0[baseB+1], dp0[baseB], selB)
						cw0B0 := ctSelectI32(cw0[baseB], cw0[baseB+1], selB)
						cw0Bf := ctSelectI32(cw0[baseB+1], cw0[baseB], selB)
						dp1B0 := ctSelectI32(dp1[baseB], dp1[baseB+1], selB)
						cw1B0 := ctSelectI32(cw1[baseB], cw1[baseB+1], selB)
						fl1B0 := ctSelectI32(fl1[baseB], fl1[baseB+1], selB)

						va := clampInfI32(dp0A0 + cA)
						vb := clampInfI32(dp0B0 + cB)
						takeB := ctLtMaskI32(vb, va)
						ndp0[dst] = (va &^ takeB) | (vb & takeB)
						ncw0[dst] = ((cw0A0 | pat0Sh) &^ takeB) | ((cw0B0 | pat1Sh) & takeB)

						bestU := clampInfI32(dp1A0 + cA)
						bestW := cw1A0 | pat0Sh
						bestF := fl1A0

						u1 := clampInfI32(dp0Af + cA + mdA)
						w1 := cw0Af | pat0Sh
						m1 := ctLtMaskI32(u1, bestU)
						bestU = (bestU &^ m1) | (u1 & m1)
						bestW = (bestW &^ m1) | (w1 & m1)
						bestF = (bestF &^ m1) | (miA & m1)

						u2 := clampInfI32(dp1B0 + cB)
						w2 := cw1B0 | pat1Sh
						m2 := ctLtMaskI32(u2, bestU)
						bestU = (bestU &^ m2) | (u2 & m2)
						bestW = (bestW &^ m2) | (w2 & m2)
						bestF = (bestF &^ m2) | (fl1B0 & m2)

						u3 := clampInfI32(dp0Bf + cB + mdB)
						w3 := cw0Bf | pat1Sh
						m3 := ctLtMaskI32(u3, bestU)
						bestU = (bestU &^ m3) | (u3 & m3)
						bestW = (bestW &^ m3) | (w3 & m3)
						bestF = (bestF &^ m3) | (miB & m3)

						ndp1[dst] = bestU
						ncw1[dst] = bestW
						nfl1[dst] = bestF
					}

					dp0, dp1, cw0, cw1, fl1 = ndp0, ndp1, ncw0, ncw1, nfl1
				}

				finalSt := (pCol << 1) | m
				cidBase := uint64((uint32(m) << 8) | (uint32(pCol) << 7) | (uint32(hIdx) << 1))

				key0 := (uint64(uint32(dp0[finalSt])) << 9) | cidBase
				_, b0 := bits.Sub64(key0, sc.cvpBestKey, 0)
				mask0 := -int32(b0)
				mask0U64 := -b0
				sc.cvpBestKey = (sc.cvpBestKey &^ mask0U64) | (key0 & mask0U64)
				sc.cvpBest[0] = (sc.cvpBest[0] &^ mask0) | (m & mask0)
				sc.cvpBest[1] = (sc.cvpBest[1] &^ mask0) | (cw0[finalSt] & mask0)
				sc.cvpBest[2] = (sc.cvpBest[2] &^ mask0) | (-1 & mask0)

				key1 := (uint64(uint32(dp1[finalSt])) << 9) | (cidBase | 1)
				_, b1 := bits.Sub64(key1, sc.cvpBestKey, 0)
				mask1 := -int32(b1)
				mask1U64 := -b1
				sc.cvpBestKey = (sc.cvpBestKey &^ mask1U64) | (key1 & mask1U64)
				sc.cvpBest[0] = (sc.cvpBest[0] &^ mask1) | (m & mask1)
				sc.cvpBest[1] = (sc.cvpBest[1] &^ mask1) | (cw1[finalSt] & mask1)
				sc.cvpBest[2] = (sc.cvpBest[2] &^ mask1) | (fl1[finalSt] & mask1)
			}
		}
	}

	// Step 4: Branchless, constant-time L_24 -> M_24 -> 24-bit HNF inverse reconstruction.
	for i := 0; i < 24; i++ {
		bit := (sc.cvpBest[1] >> uint(i)) & 1
		qm0 := ctSelectI32(sc.cvpQ0[0][i], sc.cvpQ0[1][i], sc.cvpBest[0])
		qm1 := ctSelectI32(sc.cvpQ1[0][i], sc.cvpQ1[1][i], sc.cvpBest[0])
		sm0 := ctSelectI32(sc.cvpS0[0][i], sc.cvpS0[1][i], sc.cvpBest[0])
		sm1 := ctSelectI32(sc.cvpS1[0][i], sc.cvpS1[1][i], sc.cvpBest[0])
		qi := ctSelectI32(qm0, qm1, bit)
		si := ctSelectI32(sm0, sm1, bit)
		qi += si & ctEqMaskI32(int32(i), sc.cvpBest[2])
		sc.cvpBestX[i] = sc.cvpBest[0] + (bit << 1) + (qi << 2)
	}

	for k := 0; k < 12; k++ {
		a := sc.cvpBestX[2*k]
		b := sc.cvpBestX[2*k+1]
		sc.cvpY[2*k] = ((a + b) >> 1) & 3
		sc.cvpY[2*k+1] = ((a - b) >> 1) & 3
	}

	var msg24 uint32
	var shift uint
	for r := 0; r < len(m24HNFMod4); r++ {
		row := &m24HNFMod4[r]
		nbits := uint(row.nbits)
		rIdx := int(row.rowIdx)
		coeff := (uint32(sc.cvpY[rIdx]) >> (2 - nbits)) & ((uint32(1) << nbits) - 1)
		msg24 |= coeff << shift
		shift += nbits
		for j := rIdx; j < 24; j++ {
			sc.cvpY[j] = (sc.cvpY[j] - int32(coeff)*int32(row.entries[j])) & 3
		}
	}

	sc.cvpBestKey = 0
	clear(sc.cvpBest[:])
	clear(sc.cvpBestX[:])
	clear(sc.cvpY[:])
	return msg24
}

// LeechDecodeBlock reconciles 24 noisy Z_3457 torus coordinates to a 24-bit
// message using the normative zero-division pure-int32 Hexacode Leech CVP
// decoder with associative (dist2, cand_id) tie-breaking. Unreduced uint16
// inputs in [0, 65535] are canonicalized modulo 3457 in constant time with
// zero division instructions prior to decoding.
func LeechDecodeBlock(w *[24]uint16) uint32 {
	if UseHardwareAcceleration() {
		sc := acquireKEMScratch()
		for i := 0; i < 24; i++ {
			sc.wBlock[i] = uint16(barrettReduceQ(int32(w[i])))
		}
		msg24 := dispatchLeechDecodeBlock(&sc.wBlock, sc)
		releaseKEMScratch(sc)
		clobberScratchGPRs()
		return msg24
	}
	preGrowKernelStack()
	sc := acquireKEMScratch()
	for i := 0; i < 24; i++ {
		sc.wBlock[i] = uint16(barrettReduceQ(int32(w[i])))
	}
	msg24 := leechDecodeBlockWithScratch(&sc.wBlock, sc)
	releaseKEMScratch(sc)
	wipeKernelStack()
	return msg24
}
