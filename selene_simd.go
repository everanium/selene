//go:build (amd64 || arm64) && !purego

package selene

import "encoding/binary"

func formatMATAbsorbBlock(blk *[shake256Rate]byte, paramID ParamSet, row, col byte, rho []byte) {
	clear(blk[:])
	copyBytesScalar(blk[:13], domTagMAT[:])
	blk[13] = byte(paramID)
	blk[14] = row
	blk[15] = col
	copyBytesScalar(blk[16:48], rho[:32])
	blk[48] = 0x1f
	blk[shake256Rate-1] |= 0x80
}

func formatCBDAbsorbBlock(blk *[shake256Rate]byte, paramID ParamSet, nonce byte, seed []byte) {
	clear(blk[:])
	copyBytesScalar(blk[:13], domTagCBD[:])
	blk[13] = byte(paramID)
	blk[14] = nonce
	copyBytesScalar(blk[15:47], seed[:32])
	blk[47] = 0x1f
	blk[shake256Rate-1] |= 0x80
}

func leechReconstructFromCVPWork(sc *kemScratch) uint32 {
	sc.cvpBest[0] = sc.cvpWork[192]
	sc.cvpBest[1] = sc.cvpWork[193]
	sc.cvpBest[2] = sc.cvpWork[194]

	for i := 0; i < 24; i++ {
		bit := (sc.cvpBest[1] >> uint(i)) & 1
		qm0 := ctSelectI32(sc.cvpWork[i], sc.cvpWork[24+i], sc.cvpBest[0])
		qm1 := ctSelectI32(sc.cvpWork[48+i], sc.cvpWork[72+i], sc.cvpBest[0])
		sm0 := ctSelectI32(sc.cvpWork[96+i], sc.cvpWork[120+i], sc.cvpBest[0])
		sm1 := ctSelectI32(sc.cvpWork[144+i], sc.cvpWork[168+i], sc.cvpBest[0])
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

	clear(sc.cvpBest[:])
	clear(sc.cvpWork[:196])
	clear(sc.cvpBestX[:])
	clear(sc.cvpY[:])
	return msg24
}

func sampleNTTWithPerm(
	dst *[N]int16,
	rho []byte,
	col, row int,
	paramID ParamSet,
	sc *kemScratch,
	perm1 func(*[25]uint64),
) (refills, maxAvail int) {
	var st [25]uint64
	blk := sc.matBuf[:shake256Rate]
	formatMATAbsorbBlock((*[shake256Rate]byte)(blk), paramID, byte(row), byte(col), rho)
	for w := 0; w < shake256RateWords; w++ {
		st[w] = binary.LittleEndian.Uint64(blk[w<<3 : (w<<3)+8])
	}
	for b := 0; b < 5; b++ {
		perm1(&st)
		base := b * shake256Rate
		out := sc.matBuf[base : base+shake256Rate]
		for w := 0; w < shake256RateWords; w++ {
			binary.LittleEndian.PutUint64(out[w<<3:(w<<3)+8], st[w])
		}
	}
	cnt := parseMATChunk(dst, 0, sc.matBuf[:678])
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
		av, cnt, avail = consumeMATRefillBlock(&sc.matBuf, av, dst, cnt)
		if avail > maxAvail {
			maxAvail = avail
		}
	}
	clear(st[:])
	clear(sc.matBuf[:])
	return refills, maxAvail
}
