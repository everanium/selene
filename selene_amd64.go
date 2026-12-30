//go:build amd64 && !purego

package selene

import "encoding/binary"

type archScratch struct {
	cvpWork [512]int32
	xof4    [25][4]uint64
	mat4    [4][688]byte
	cbd4    [4][144]byte
	cbdBlk  [shake256Rate]byte
}

func (a *archScratch) wipeArchScratch() {
	*a = archScratch{}
}

//go:noescape
func keccakF1600AVX512(state *[25]uint64)

//go:noescape
func keccakF1600AVX2(state *[25]uint64)

//go:noescape
func keccakF1600x4AVX512(states *[25][4]uint64)

//go:noescape
func keccakF1600x4AVX2(states *[25][4]uint64)

//go:noescape
func ntt288AVX512(dst, src *[288]int16)

//go:noescape
func ntt288AVX2(dst, src *[288]int16)

//go:noescape
func intt288AVX512(dst, src *[288]int16)

//go:noescape
func intt288AVX2(dst, src *[288]int16)

//go:noescape
func polyMulAccAVX512(acc, a, b *[288]int16)

//go:noescape
func polyMulAccAVX2(acc, a, b *[288]int16)

//go:noescape
func polyAddAVX512(dst, b *[288]int16)

//go:noescape
func polyAddAVX2(dst, b *[288]int16)

//go:noescape
func cbd2AVX512(dst *[288]int16, buf *[144]byte)

//go:noescape
func cbd2AVX2(dst *[288]int16, buf *[144]byte)

//go:noescape
func packPoly12AVX512(dst *[432]byte, poly *[288]int16)

//go:noescape
func packPoly12AVX2(dst *[432]byte, poly *[288]int16)

//go:noescape
func unpackPoly12StrictAVX512(dst *[288]int16, src *[432]byte) uint32

//go:noescape
func unpackPoly12StrictAVX2(dst *[288]int16, src *[432]byte) uint32

//go:noescape
func leechCVP24CoreAVX512(w *[24]uint16, cvpWork *[512]int32)

//go:noescape
func leechCVP24CoreAVX2(w *[24]uint16, cvpWork *[512]int32)

//go:noescape
func clobberScratchGPRs()

func dispatchKeccakF1600(state *[25]uint64) {
	switch TierCode() {
	case TierAVX512:
		keccakF1600AVX512(state)
	case TierAVX2:
		keccakF1600AVX2(state)
	default:
		keccakF1600Body(state)
	}
}

func dispatchKeccakF1600x4(states *[25][4]uint64, tier TierID) {
	if tier == TierAVX512 {
		keccakF1600x4AVX512(states)
	} else {
		keccakF1600x4AVX2(states)
	}
}

func dispatchNTT288(dst, src *[N]int16) {
	switch TierCode() {
	case TierAVX512:
		ntt288AVX512(dst, src)
	case TierAVX2:
		ntt288AVX2(dst, src)
	default:
		ntt288Body(dst, src)
	}
}

func dispatchINTT288(dst, src *[N]int16) {
	switch TierCode() {
	case TierAVX512:
		intt288AVX512(dst, src)
	case TierAVX2:
		intt288AVX2(dst, src)
	default:
		intt288Body(dst, src)
	}
}

func dispatchPolyMulAcc(acc, a, b *[N]int16) {
	switch TierCode() {
	case TierAVX512:
		polyMulAccAVX512(acc, a, b)
	case TierAVX2:
		polyMulAccAVX2(acc, a, b)
	default:
		nttMulAcc(acc, a, b)
	}
}

func dispatchPolyAdd(dst, b *[N]int16) {
	switch TierCode() {
	case TierAVX512:
		polyAddAVX512(dst, b)
	case TierAVX2:
		polyAddAVX2(dst, b)
	default:
		polyAddInPlace(dst, b)
	}
}

func dispatchCBD2(dst *[N]int16, buf *[144]byte, tier TierID) {
	switch tier {
	case TierAVX512:
		cbd2AVX512(dst, buf)
	case TierAVX2:
		cbd2AVX2(dst, buf)
	default:
		cbd2ScalarFromBuf(dst, buf)
	}
}

func dispatchPackPoly12(dst []byte, poly *[N]int16) {
	switch TierCode() {
	case TierAVX512:
		packPoly12AVX512((*[432]byte)(dst[:432]), poly)
	case TierAVX2:
		packPoly12AVX2((*[432]byte)(dst[:432]), poly)
	default:
		packPoly12(dst, poly)
	}
}

func dispatchUnpackPoly12Strict(dst *[N]int16, src []byte) uint32 {
	switch TierCode() {
	case TierAVX512:
		return unpackPoly12StrictAVX512(dst, (*[432]byte)(src[:432]))
	case TierAVX2:
		return unpackPoly12StrictAVX2(dst, (*[432]byte)(src[:432]))
	default:
		return unpackPoly12Strict(dst, src)
	}
}

func dispatchLeechDecodeBlock(w *[24]uint16, sc *kemScratch) uint32 {
	switch TierCode() {
	case TierAVX512:
		leechCVP24CoreAVX512(w, &sc.cvpWork)
		return leechReconstructFromCVPWork(sc)
	case TierAVX2:
		leechCVP24CoreAVX2(w, &sc.cvpWork)
		return leechReconstructFromCVPWork(sc)
	default:
		return leechDecodeBlockWithScratch(w, sc)
	}
}

func expandAT4Core(
	aT [][SELENE5K][N]int16,
	rho []byte,
	k int,
	paramID ParamSet,
	sc *kemScratch,
	perm4 func(*[25][4]uint64),
	perm1 func(*[25]uint64),
) (refills, maxAvail int) {
	total := k * k
	idx := 0
	row, col := 0, 0
	for idx+2 <= total {
		nLanes := 4
		if total-idx < 4 {
			nLanes = total - idx
		}
		clear(sc.xof4[:])
		var dsts [4]*[N]int16
		for l := 0; l < nLanes; l++ {
			dsts[l] = &aT[row][col]
			blk := sc.mat4[l][:shake256Rate]
			formatMATAbsorbBlock((*[shake256Rate]byte)(blk), paramID, byte(row), byte(col), rho)
			for w := 0; w < shake256RateWords; w++ {
				sc.xof4[w][l] = binary.LittleEndian.Uint64(blk[w<<3 : (w<<3)+8])
			}
			col++
			if col == k {
				col = 0
				row++
			}
		}

		for b := 0; b < 5; b++ {
			perm4(&sc.xof4)
			base := b * shake256Rate
			for l := 0; l < nLanes; l++ {
				out := sc.mat4[l][base : base+shake256Rate]
				for w := 0; w < shake256RateWords; w++ {
					binary.LittleEndian.PutUint64(out[w<<3:(w<<3)+8], sc.xof4[w][l])
				}
			}
		}

		var cnts [4]int
		var avails [4]int
		needMore := false
		for l := 0; l < nLanes; l++ {
			cnts[l] = parseMATChunk(dsts[l], 0, sc.mat4[l][:678])
			sc.mat4[l][0] = sc.mat4[l][678]
			sc.mat4[l][1] = sc.mat4[l][679]
			avails[l] = 2
			if cnts[l] < N {
				needMore = true
			}
		}

		for needMore {
			refills++
			perm4(&sc.xof4)
			needMore = false
			for l := 0; l < nLanes; l++ {
				if cnts[l] >= N {
					continue
				}
				av := avails[l]
				out := sc.mat4[l][av : av+shake256Rate]
				for w := 0; w < shake256RateWords; w++ {
					binary.LittleEndian.PutUint64(out[w<<3:(w<<3)+8], sc.xof4[w][l])
				}
				avail := av + shake256Rate
				if avail > maxAvail {
					maxAvail = avail
				}
				usable := 135
				if avail == 138 {
					usable = 138
				}
				cnts[l] = parseMATChunk(dsts[l], cnts[l], sc.mat4[l][:usable])
				rem := avail - usable
				copy(sc.mat4[l][:rem], sc.mat4[l][usable:avail])
				avails[l] = rem
				if cnts[l] < N {
					needMore = true
				}
			}
		}
		idx += nLanes
	}

	for ; idx < total; idx++ {
		if perm1 == nil {
			sampleNTT(&aT[row][col], rho, col, row, paramID, sc)
		} else {
			r1, m1 := sampleNTTWithPerm(&aT[row][col], rho, col, row, paramID, sc, perm1)
			refills += r1
			if m1 > maxAvail {
				maxAvail = m1
			}
		}
		col++
		if col == k {
			col = 0
			row++
		}
	}
	clear(sc.xof4[:])
	clear(sc.mat4[:])
	return refills, maxAvail
}

func dispatchExpandAT(aT [][SELENE5K][N]int16, rho []byte, k int, paramID ParamSet, sc *kemScratch) {
	switch TierCode() {
	case TierAVX512:
		_, _ = expandAT4Core(aT, rho, k, paramID, sc, keccakF1600x4AVX512, nil)
	case TierAVX2:
		_, _ = expandAT4Core(aT, rho, k, paramID, sc, keccakF1600x4AVX2, nil)
	default:
		expandATScalar(aT, rho, k, paramID, sc)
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
	perm4 := func(sts *[25][4]uint64) {
		for l := 0; l < 4; l++ {
			var s [25]uint64
			for w := 0; w < 25; w++ {
				s[w] = sts[w][l]
			}
			perm1(&s)
			for w := 0; w < 25; w++ {
				sts[w][l] = s[w]
			}
		}
	}
	return expandAT4Core(aT, rho, k, paramID, sc, perm4, perm1)
}

func dispatchSampleCBD2Batch(targets []*([N]int16), seed []byte, startNonce byte, paramID ParamSet, sc *kemScratch) {
	tier := TierCode()
	if tier != TierAVX512 && tier != TierAVX2 {
		for i, dst := range targets {
			sampleCBD2(dst, seed, startNonce+byte(i), paramID, sc)
		}
		return
	}

	total := len(targets)
	idx := 0
	for idx+2 <= total {
		nLanes := 4
		if total-idx < 4 {
			nLanes = total - idx
		}
		clear(sc.xof4[:])
		for l := 0; l < nLanes; l++ {
			formatCBDAbsorbBlock(&sc.cbdBlk, paramID, startNonce+byte(idx+l), seed)
			for w := 0; w < shake256RateWords; w++ {
				sc.xof4[w][l] = binary.LittleEndian.Uint64(sc.cbdBlk[w<<3 : (w<<3)+8])
			}
			clear(sc.cbdBlk[:])
		}

		dispatchKeccakF1600x4(&sc.xof4, tier)
		for l := 0; l < nLanes; l++ {
			for w := 0; w < shake256RateWords; w++ {
				binary.LittleEndian.PutUint64(sc.cbd4[l][w<<3:(w<<3)+8], sc.xof4[w][l])
			}
		}
		dispatchKeccakF1600x4(&sc.xof4, tier)
		for l := 0; l < nLanes; l++ {
			binary.LittleEndian.PutUint64(sc.cbd4[l][136:144], sc.xof4[0][l])
			dispatchCBD2(targets[idx+l], &sc.cbd4[l], tier)
		}
		idx += nLanes
	}

	for ; idx < total; idx++ {
		sampleCBD2(targets[idx], seed, startNonce+byte(idx), paramID, sc)
	}
	clear(sc.xof4[:])
	clear(sc.cbd4[:])
}
