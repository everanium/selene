//go:build (!amd64 && !arm64) || purego

package selene

import "encoding/binary"

type archScratch struct {
	pad uint64
}

func (a *archScratch) wipeArchScratch() {
	a.pad = 0
}

func clobberScratchGPRs() {
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
}

func dispatchKeccakF1600(state *[25]uint64) {
	keccakF1600Body(state)
}

func dispatchNTT288(dst, src *[N]int16) {
	ntt288Body(dst, src)
}

func dispatchINTT288(dst, src *[N]int16) {
	intt288Body(dst, src)
}

func dispatchPolyMulAcc(acc, a, b *[N]int16) {
	nttMulAcc(acc, a, b)
}

func dispatchPolyAdd(dst, b *[N]int16) {
	polyAddInPlace(dst, b)
}

func dispatchCBD2(dst *[N]int16, buf *[144]byte, _ TierID) {
	cbd2ScalarFromBuf(dst, buf)
}

func dispatchPackPoly12(dst []byte, poly *[N]int16) {
	packPoly12(dst, poly)
}

func dispatchUnpackPoly12Strict(dst *[N]int16, src []byte) uint32 {
	return unpackPoly12Strict(dst, src)
}

func dispatchLeechDecodeBlock(w *[24]uint16, sc *kemScratch) uint32 {
	return leechDecodeBlockWithScratch(w, sc)
}

func dispatchExpandAT(aT [][SELENE5K][N]int16, rho []byte, k int, paramID ParamSet, sc *kemScratch) {
	expandATScalar(aT, rho, k, paramID, sc)
}

func dispatchSampleCBD2Batch(targets []*([N]int16), seed []byte, startNonce byte, paramID ParamSet, sc *kemScratch) {
	for i, dst := range targets {
		sampleCBD2(dst, seed, startNonce+byte(i), paramID, sc)
	}
}

func testMultiRefillExpandAT(
	aT [][SELENE5K][N]int16,
	rho []byte,
	k int,
	paramID ParamSet,
	sc *kemScratch,
	perm1 func(*[25]uint64),
) (refills, maxAvail int) {
	for r := 0; r < k; r++ {
		for c := 0; c < k; c++ {
			var st [25]uint64
			clear(sc.matBuf[:shake256Rate])
			copyBytesScalar(sc.matBuf[:13], domTagMAT[:])
			sc.matBuf[13] = byte(paramID)
			sc.matBuf[14] = byte(r)
			sc.matBuf[15] = byte(c)
			copyBytesScalar(sc.matBuf[16:48], rho[:32])
			sc.matBuf[48] = 0x1f
			sc.matBuf[shake256Rate-1] |= 0x80
			for w := 0; w < shake256RateWords; w++ {
				st[w] = binary.LittleEndian.Uint64(sc.matBuf[w<<3 : (w<<3)+8])
			}
			for b := 0; b < 5; b++ {
				perm1(&st)
				base := b * shake256Rate
				out := sc.matBuf[base : base+shake256Rate]
				for w := 0; w < shake256RateWords; w++ {
					binary.LittleEndian.PutUint64(out[w<<3:(w<<3)+8], st[w])
				}
			}
			cnt := parseMATChunk(&aT[r][c], 0, sc.matBuf[:678])
			sc.matBuf[0] = sc.matBuf[678]
			sc.matBuf[1] = sc.matBuf[679]
			av := 2
			for cnt < N {
				refills++
				perm1(&st)
				out := sc.matBuf[av : av+shake256Rate]
				for w := 0; w < shake256RateWords; w++ {
					binary.LittleEndian.PutUint64(out[w<<3:(w<<3)+8], st[w])
				}
				var avail int
				av, cnt, avail = consumeMATRefillBlock(&sc.matBuf, av, &aT[r][c], cnt)
				if avail > maxAvail {
					maxAvail = avail
				}
			}
			clear(st[:])
		}
	}
	clear(sc.matBuf[:])
	return refills, maxAvail
}
