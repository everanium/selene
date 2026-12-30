//go:build arm64 && !purego

package selene

import "encoding/binary"

type archScratch struct {
	cvpWork [512]int32
	xof2    [25][2]uint64
	mat2    [2][688]byte
	cbd2    [2][144]byte
	cbdBlk  [shake256Rate]byte
}

func (a *archScratch) wipeArchScratch() {
	*a = archScratch{}
}

//go:noescape
func keccakF1600ARM64(state *[25]uint64)

//go:noescape
func keccakF1600x2ARM64(states *[25][2]uint64)

//go:noescape
func ntt288ARM64(dst, src *[288]int16)

//go:noescape
func intt288ARM64(dst, src *[288]int16)

//go:noescape
func polyMulAccARM64(acc, a, b *[288]int16)

//go:noescape
func polyAddARM64(dst, b *[288]int16)

//go:noescape
func cbd2ARM64(dst *[288]int16, buf *[144]byte)

//go:noescape
func packPoly12ARM64(dst *[432]byte, poly *[288]int16)

//go:noescape
func unpackPoly12StrictARM64(dst *[288]int16, src *[432]byte) uint32

//go:noescape
func leechCVP24CoreARM64(w *[24]uint16, cvpWork *[512]int32)

//go:noescape
func clobberScratchGPRs()

func dispatchKeccakF1600(state *[25]uint64) {
	if TierCode() == TierARM64 {
		keccakF1600ARM64(state)
		return
	}
	keccakF1600Body(state)
}

func dispatchNTT288(dst, src *[N]int16) {
	if TierCode() == TierARM64 {
		ntt288ARM64(dst, src)
		return
	}
	ntt288Body(dst, src)
}

func dispatchINTT288(dst, src *[N]int16) {
	if TierCode() == TierARM64 {
		intt288ARM64(dst, src)
		return
	}
	intt288Body(dst, src)
}

func dispatchPolyMulAcc(acc, a, b *[N]int16) {
	if TierCode() == TierARM64 {
		polyMulAccARM64(acc, a, b)
		return
	}
	nttMulAcc(acc, a, b)
}

func dispatchPolyAdd(dst, b *[N]int16) {
	if TierCode() == TierARM64 {
		polyAddARM64(dst, b)
		return
	}
	polyAddInPlace(dst, b)
}

func dispatchCBD2(dst *[N]int16, buf *[144]byte, tier TierID) {
	if tier == TierARM64 {
		cbd2ARM64(dst, buf)
		return
	}
	cbd2ScalarFromBuf(dst, buf)
}

func dispatchPackPoly12(dst []byte, poly *[N]int16) {
	if TierCode() == TierARM64 {
		packPoly12ARM64((*[432]byte)(dst[:432]), poly)
		return
	}
	packPoly12(dst, poly)
}

func dispatchUnpackPoly12Strict(dst *[N]int16, src []byte) uint32 {
	if TierCode() == TierARM64 {
		return unpackPoly12StrictARM64(dst, (*[432]byte)(src[:432]))
	}
	return unpackPoly12Strict(dst, src)
}

func dispatchLeechDecodeBlock(w *[24]uint16, sc *kemScratch) uint32 {
	if TierCode() == TierARM64 {
		leechCVP24CoreARM64(w, &sc.cvpWork)
		return leechReconstructFromCVPWork(sc)
	}
	return leechDecodeBlockWithScratch(w, sc)
}

func expandAT2Core(
	aT [][SELENE5K][N]int16,
	rho []byte,
	k int,
	paramID ParamSet,
	sc *kemScratch,
	perm2 func(*[25][2]uint64),
	perm1 func(*[25]uint64),
) (refills, maxAvail int) {
	total := k * k
	idx := 0
	row, col := 0, 0
	for idx+2 <= total {
		clear(sc.xof2[:])
		var dsts [2]*[N]int16
		for l := 0; l < 2; l++ {
			dsts[l] = &aT[row][col]
			blk := sc.mat2[l][:shake256Rate]
			formatMATAbsorbBlock((*[shake256Rate]byte)(blk), paramID, byte(row), byte(col), rho)
			for w := 0; w < shake256RateWords; w++ {
				sc.xof2[w][l] = binary.LittleEndian.Uint64(blk[w<<3 : (w<<3)+8])
			}
			col++
			if col == k {
				col = 0
				row++
			}
		}

		for b := 0; b < 5; b++ {
			perm2(&sc.xof2)
			base := b * shake256Rate
			for l := 0; l < 2; l++ {
				out := sc.mat2[l][base : base+shake256Rate]
				for w := 0; w < shake256RateWords; w++ {
					binary.LittleEndian.PutUint64(out[w<<3:(w<<3)+8], sc.xof2[w][l])
				}
			}
		}

		var cnts [2]int
		var avails [2]int
		needMore := false
		for l := 0; l < 2; l++ {
			cnts[l] = parseMATChunk(dsts[l], 0, sc.mat2[l][:678])
			sc.mat2[l][0] = sc.mat2[l][678]
			sc.mat2[l][1] = sc.mat2[l][679]
			avails[l] = 2
			if cnts[l] < N {
				needMore = true
			}
		}

		for needMore {
			refills++
			perm2(&sc.xof2)
			needMore = false
			for l := 0; l < 2; l++ {
				if cnts[l] >= N {
					continue
				}
				av := avails[l]
				out := sc.mat2[l][av : av+shake256Rate]
				for w := 0; w < shake256RateWords; w++ {
					binary.LittleEndian.PutUint64(out[w<<3:(w<<3)+8], sc.xof2[w][l])
				}
				avail := av + shake256Rate
				if avail > maxAvail {
					maxAvail = avail
				}
				usable := 135
				if avail == 138 {
					usable = 138
				}
				cnts[l] = parseMATChunk(dsts[l], cnts[l], sc.mat2[l][:usable])
				rem := avail - usable
				copy(sc.mat2[l][:rem], sc.mat2[l][usable:avail])
				avails[l] = rem
				if cnts[l] < N {
					needMore = true
				}
			}
		}
		idx += 2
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
	clear(sc.xof2[:])
	clear(sc.mat2[:])
	return refills, maxAvail
}

func dispatchExpandAT(aT [][SELENE5K][N]int16, rho []byte, k int, paramID ParamSet, sc *kemScratch) {
	if TierCode() != TierARM64 {
		expandATScalar(aT, rho, k, paramID, sc)
		return
	}
	_, _ = expandAT2Core(aT, rho, k, paramID, sc, keccakF1600x2ARM64, nil)
}

func testMultiRefillExpandAT(
	aT [][SELENE5K][N]int16,
	rho []byte,
	k int,
	paramID ParamSet,
	sc *kemScratch,
	perm1 func(*[25]uint64),
) (refills, maxAvail int) {
	perm2 := func(sts *[25][2]uint64) {
		for l := 0; l < 2; l++ {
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
	return expandAT2Core(aT, rho, k, paramID, sc, perm2, perm1)
}

func dispatchSampleCBD2Batch(targets []*([N]int16), seed []byte, startNonce byte, paramID ParamSet, sc *kemScratch) {
	if TierCode() != TierARM64 {
		for i, dst := range targets {
			sampleCBD2(dst, seed, startNonce+byte(i), paramID, sc)
		}
		return
	}

	total := len(targets)
	idx := 0
	for idx+2 <= total {
		clear(sc.xof2[:])
		for l := 0; l < 2; l++ {
			formatCBDAbsorbBlock(&sc.cbdBlk, paramID, startNonce+byte(idx+l), seed)
			for w := 0; w < shake256RateWords; w++ {
				sc.xof2[w][l] = binary.LittleEndian.Uint64(sc.cbdBlk[w<<3 : (w<<3)+8])
			}
			clear(sc.cbdBlk[:])
		}

		keccakF1600x2ARM64(&sc.xof2)
		for l := 0; l < 2; l++ {
			for w := 0; w < shake256RateWords; w++ {
				binary.LittleEndian.PutUint64(sc.cbd2[l][w<<3:(w<<3)+8], sc.xof2[w][l])
			}
		}
		keccakF1600x2ARM64(&sc.xof2)
		for l := 0; l < 2; l++ {
			binary.LittleEndian.PutUint64(sc.cbd2[l][136:144], sc.xof2[0][l])
			cbd2ARM64(targets[idx+l], &sc.cbd2[l])
		}
		idx += 2
	}

	for ; idx < total; idx++ {
		sampleCBD2(targets[idx], seed, startNonce+byte(idx), paramID, sc)
	}
	clear(sc.xof2[:])
	clear(sc.cbd2[:])
}
