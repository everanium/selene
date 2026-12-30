package selene

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
)

// Errors returned by SELENE key parsing, encapsulation, and decapsulation functions.
var (
	ErrInvalidParamSet   = errors.New("selene: invalid parameter set")
	ErrInvalidPublicKey  = errors.New("selene: invalid or non-canonical public key")
	ErrInvalidSeedLength = errors.New("selene: invalid seed or coins length")
	ErrInvalidCiphertext = errors.New("selene: invalid ciphertext length")
	ErrClosed            = errors.New("selene: expanded secret key has been closed")
)

// ParamSet identifies a SELENE security category parameter set.
type ParamSet uint8

const (
	SELENE1 ParamSet = 1
	SELENE3 ParamSet = 3
	SELENE5 ParamSet = 5
)

type paramSpec struct {
	id         ParamSet
	name       string
	k          int
	du         uint
	dv         uint
	uPolyBytes int
	uBytes     int
	vBytes     int
	pkBytes    int
	ctBytes    int
}

var (
	specSELENE1 = paramSpec{
		id:         SELENE1,
		name:       "SELENE-1",
		k:          SELENE1K,
		du:         SELENE1DU,
		dv:         SELENE1DV,
		uPolyBytes: 360,
		uBytes:     720,
		vBytes:     99,
		pkBytes:    SELENE1PublicKeySize,
		ctBytes:    SELENE1CiphertextSize,
	}
	specSELENE3 = paramSpec{
		id:         SELENE3,
		name:       "SELENE-3",
		k:          SELENE3K,
		du:         SELENE3DU,
		dv:         SELENE3DV,
		uPolyBytes: 360,
		uBytes:     1080,
		vBytes:     165,
		pkBytes:    SELENE3PublicKeySize,
		ctBytes:    SELENE3CiphertextSize,
	}
	specSELENE5 = paramSpec{
		id:         SELENE5,
		name:       "SELENE-5",
		k:          SELENE5K,
		du:         SELENE5DU,
		dv:         SELENE5DV,
		uPolyBytes: 432,
		uBytes:     1728,
		vBytes:     198,
		pkBytes:    SELENE5PublicKeySize,
		ctBytes:    SELENE5CiphertextSize,
	}
)

// Domain-separation ASCII tags for the unified 7-oracle SHAKE256 schedule.
var (
	domTagG   = [11]byte{'S', 'E', 'L', 'E', 'N', 'E', '-', 'v', '1', '-', 'G'}
	domTagMAT = [13]byte{'S', 'E', 'L', 'E', 'N', 'E', '-', 'v', '1', '-', 'M', 'A', 'T'}
	domTagCBD = [13]byte{'S', 'E', 'L', 'E', 'N', 'E', '-', 'v', '1', '-', 'C', 'B', 'D'}
	domTagPK  = [12]byte{'S', 'E', 'L', 'E', 'N', 'E', '-', 'v', '1', '-', 'P', 'K'}
	domTagH   = [11]byte{'S', 'E', 'L', 'E', 'N', 'E', '-', 'v', '1', '-', 'H'}
	domTagKDF = [13]byte{'S', 'E', 'L', 'E', 'N', 'E', '-', 'v', '1', '-', 'K', 'D', 'F'}
	domTagREJ = [13]byte{'S', 'E', 'L', 'E', 'N', 'E', '-', 'v', '1', '-', 'R', 'E', 'J'}
)

func getSpec(ps ParamSet) (*paramSpec, error) {
	switch ps {
	case SELENE1:
		return &specSELENE1, nil
	case SELENE3:
		return &specSELENE3, nil
	case SELENE5:
		return &specSELENE5, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// Valid reports whether ps is a recognized SELENE parameter set.
func (ps ParamSet) Valid() bool {
	_, err := getSpec(ps)
	return err == nil
}

// String returns the canonical ASCII parameter tag ("SELENE-1", "SELENE-3", or "SELENE-5").
func (ps ParamSet) String() string {
	s, err := getSpec(ps)
	if err != nil {
		return fmt.Sprintf("ParamSet(%d)", uint8(ps))
	}
	return s.name
}

// PublicKeySize returns the encoded public key size in bytes for ps.
func (ps ParamSet) PublicKeySize() int {
	s, err := getSpec(ps)
	if err != nil {
		return 0
	}
	return s.pkBytes
}

// CiphertextSize returns the encoded ciphertext size in bytes for ps.
func (ps ParamSet) CiphertextSize() int {
	s, err := getSpec(ps)
	if err != nil {
		return 0
	}
	return s.ctBytes
}

// CoinsSize returns the derandomized encapsulation coins length in bytes (33) for ps.
func (ps ParamSet) CoinsSize() int {
	if !ps.Valid() {
		return 0
	}
	return CoinsSize
}

// MessageSize returns the zero-padding Fujisaki-Okamoto message size in bytes (33) for ps.
func (ps ParamSet) MessageSize() int {
	if !ps.Valid() {
		return 0
	}
	return MessageSize
}

// SecretKeySeedSize returns the secret key seed size in bytes (64) for ps.
func (ps ParamSet) SecretKeySeedSize() int {
	if !ps.Valid() {
		return 0
	}
	return SecretKeySeedSize
}

// SharedSecretSize returns the shared secret size in bytes (32) for ps.
func (ps ParamSet) SharedSecretSize() int {
	if !ps.Valid() {
		return 0
	}
	return SharedSecretSize
}

// Test-only white-box hook verifying unconditional FO re-encryption in Decaps.
var (
	countReencrypts atomic.Bool
	reencryptCalls  atomic.Uint64
)

// Internal zero-allocation stateful SHAKE256 XOF sponge (FIPS 202, rate = 136).
type shake256State struct {
	st        [25]uint64
	buf       [shake256Rate]byte
	pos       int
	squeezing bool
}

func keccakAbsorbBlock(st *[25]uint64, block []byte) {
	for i := 0; i < shake256RateWords; i++ {
		st[i] ^= binary.LittleEndian.Uint64(block[i<<3 : (i<<3)+8])
	}
	dispatchKeccakF1600(st)
}

func keccakExtractBlock(dst []byte, st *[25]uint64) {
	for i := 0; i < shake256RateWords; i++ {
		binary.LittleEndian.PutUint64(dst[i<<3:(i<<3)+8], st[i])
	}
}

func (s *shake256State) reset() {
	clear(s.st[:])
	clear(s.buf[:])
	s.pos = 0
	s.squeezing = false
}

func (s *shake256State) write(p []byte) {
	if s.squeezing {
		panic("selene: write after squeeze on shake256State")
	}
	if s.pos > 0 {
		k := copyBytesScalar(s.buf[s.pos:], p)
		s.pos += k
		p = p[k:]
		if s.pos == shake256Rate {
			keccakAbsorbBlock(&s.st, s.buf[:])
			clear(s.buf[:])
			s.pos = 0
		}
	}
	for len(p) >= shake256Rate {
		keccakAbsorbBlock(&s.st, p[:shake256Rate])
		p = p[shake256Rate:]
	}
	if len(p) > 0 {
		s.pos += copyBytesScalar(s.buf[s.pos:], p)
	}
}

func (s *shake256State) writeBytes2(b0, b1 byte) {
	var tmp [2]byte
	tmp[0] = b0
	tmp[1] = b1
	s.write(tmp[:])
	tmp[0] = 0
	tmp[1] = 0
}

func (s *shake256State) writeBytes3(b0, b1, b2 byte) {
	var tmp [3]byte
	tmp[0] = b0
	tmp[1] = b1
	tmp[2] = b2
	s.write(tmp[:])
	tmp[0] = 0
	tmp[1] = 0
	tmp[2] = 0
}

func (s *shake256State) writeByte(b byte) {
	var one [1]byte
	one[0] = b
	s.write(one[:])
	one[0] = 0
}

func (s *shake256State) finalize() {
	clear(s.buf[s.pos:])
	s.buf[s.pos] = 0x1f
	s.buf[shake256Rate-1] |= 0x80
	keccakAbsorbBlock(&s.st, s.buf[:])
	keccakExtractBlock(s.buf[:], &s.st)
	s.pos = 0
	s.squeezing = true
}

func (s *shake256State) squeeze(dst []byte) {
	if !s.squeezing {
		s.finalize()
	}
	for len(dst) > 0 {
		if s.pos == shake256Rate {
			dispatchKeccakF1600(&s.st)
			keccakExtractBlock(s.buf[:], &s.st)
			s.pos = 0
		}
		avail := shake256Rate - s.pos
		if avail >= len(dst) {
			n := copyBytesScalar(dst, s.buf[s.pos:s.pos+len(dst)])
			clear(s.buf[s.pos : s.pos+n])
			s.pos += n
			return
		}
		if avail > 0 {
			copyBytesScalar(dst[:avail], s.buf[s.pos:shake256Rate])
			clear(s.buf[s.pos:shake256Rate])
			dst = dst[avail:]
			s.pos = shake256Rate
		}
		for len(dst) >= shake256Rate {
			dispatchKeccakF1600(&s.st)
			keccakExtractBlock(dst[:shake256Rate], &s.st)
			dst = dst[shake256Rate:]
			s.pos = shake256Rate
		}
	}
}

func (s *shake256State) wipe() {
	clear(s.st[:])
	clear(s.buf[:])
	s.pos = 0
	s.squeezing = false
	runtime.KeepAlive(s)
}

// Flat pointer-free pooled scratch arena (wiped before returning to sync.Pool).
type kemScratch struct {
	archScratch
	xof     shake256State
	matBuf  [688]byte // holds initial 5*136 = 680 B squeeze and 1-block (<= 138 B) refills
	cbdBuf  [144]byte
	gBuf    [64]byte
	krBuf   [64]byte
	ssOk    [SharedSecretSize]byte
	ssRej   [SharedSecretSize]byte
	msgBuf  [MessageSize]byte
	hPK     [32]byte
	rho     [32]byte
	pkRaw   [SELENE5PublicKeySize]byte
	ctPrime [SELENE5CiphertextSize]byte
	tmpM24  uint32

	aT       [SELENE5K][SELENE5K][N]int16
	tHat     [SELENE5K][N]int16
	sHat     [SELENE5K][N]int16
	polyVec1 [SELENE5K][N]int16
	polyVec2 [SELENE5K][N]int16
	poly1    [N]int16
	poly2    [N]int16
	poly3    [N]int16
	uComp    [N]uint16
	vComp    [VCoeffs]uint16
	wBlock   [24]uint16
	encBlock [24]uint16

	cvpT         [24]int32
	cvpQ0        [2][24]int32
	cvpQ1        [2][24]int32
	cvpS0        [2][24]int32
	cvpS1        [2][24]int32
	cvpD0        [24]int32
	cvpD1        [24]int32
	cvpDel0      [24]int32
	cvpDel1      [24]int32
	cvpColCost   [6][16]int32
	cvpColZPar   [6][16]int32
	cvpColMinDel [6][16]int32
	cvpColMinIdx [6][16]int32
	cvpBestKey   uint64
	cvpBest      [3]int32
	cvpBestX     [24]int32
	cvpY         [24]int32
	mEnc         [VCoeffs]int16
	wVec         [VCoeffs]uint16
}

var kemScratchPool = sync.Pool{
	New: func() any {
		return new(kemScratch)
	},
}

func acquireKEMScratch() *kemScratch {
	return kemScratchPool.Get().(*kemScratch)
}

func releaseKEMScratch(sc *kemScratch) {
	sc.wipeArchScratch()
	*sc = kemScratch{}
	runtime.KeepAlive(sc)
	kemScratchPool.Put(sc)
}

// ============================================================================
// Unified 7-Oracle SHAKE256 Schedule & Leech Message Reconciliation
// ============================================================================

func parseMATChunk(dst *[N]int16, cnt int, buf []byte) int {
	chunk := len(buf)
	for idx := 0; idx < chunk && cnt < N; idx += 3 {
		b0 := uint16(buf[idx])
		b1 := uint16(buf[idx+1])
		b2 := uint16(buf[idx+2])
		d1 := b0 | ((b1 & 0x0F) << 8)
		d2 := (b1 >> 4) | (b2 << 4)
		if d1 < Q {
			dst[cnt] = int16(d1)
			cnt++
		}
		if d2 < Q && cnt < N {
			dst[cnt] = int16(d2)
			cnt++
		}
	}
	return cnt
}

// consumeMATRefillBlock parses a 1-block (136-byte) SHAKE256 refill appended at
// mat[av : av+136] where av is strictly in {0, 1, 2}. Because avail = av + 136
// is strictly in {136, 137, 138}, usable is 138 iff avail == 138 and 135
// otherwise (100% division-free even under -gcflags="all=-N -l"), keeping rem
// strictly in {0, 1, 2} across arbitrarily many refills.
func consumeMATRefillBlock(mat *[688]byte, av int, dst *[N]int16, cnt int) (rem, nextCnt, avail int) {
	avail = av + shake256Rate
	usable := 135
	if avail == 138 {
		usable = 138
	}
	nextCnt = parseMATChunk(dst, cnt, mat[:usable])
	rem = avail - usable
	copy(mat[:rem], mat[usable:avail])
	return rem, nextCnt, avail
}

// sampleNTT rejection-samples a uniform polynomial in Z_3457^288 from the public
// XOF stream SHAKE256("SELENE-v1-MAT" || byte(paramID) || byte(j) || byte(i) || rho[32]).
func sampleNTT(dst *[N]int16, rho []byte, i, j int, paramID ParamSet, sc *kemScratch) {
	sc.xof.reset()
	sc.xof.write(domTagMAT[:])
	sc.xof.writeBytes3(byte(paramID), byte(j), byte(i))
	sc.xof.write(rho[:32])

	sc.xof.squeeze(sc.matBuf[:5*shake256Rate])
	cnt := parseMATChunk(dst, 0, sc.matBuf[:678])
	sc.matBuf[0] = sc.matBuf[678]
	sc.matBuf[1] = sc.matBuf[679]
	av := 2
	for cnt < N {
		sc.xof.squeeze(sc.matBuf[av : av+shake256Rate])
		av, cnt, _ = consumeMATRefillBlock(&sc.matBuf, av, dst, cnt)
	}
	sc.xof.wipe()
}

func expandATScalar(aT [][SELENE5K][N]int16, rho []byte, k int, paramID ParamSet, sc *kemScratch) {
	for i := 0; i < k; i++ {
		for j := 0; j < k; j++ {
			sampleNTT(&aT[i][j], rho, j, i, paramID, sc)
		}
	}
}

// expandAT populates aT[i][j] = A^T[i][j] = A[j][i] = SampleNTT(rho, j, i, paramID).
func expandAT(aT [][SELENE5K][N]int16, rho []byte, k int, paramID ParamSet, sc *kemScratch) {
	dispatchExpandAT(aT, rho, k, paramID, sc)
}

func cbd2ScalarFromBuf(dst *[N]int16, buf *[144]byte) {
	for idx := 0; idx < halfN; idx++ {
		b := int32(buf[idx])
		a0 := (b & 1) + ((b >> 1) & 1)
		b0 := ((b >> 2) & 1) + ((b >> 3) & 1)
		d0 := a0 - b0
		dst[2*idx] = int16(d0 + (Q & (d0 >> 31)))

		a1 := ((b >> 4) & 1) + ((b >> 5) & 1)
		b1 := ((b >> 6) & 1) + ((b >> 7) & 1)
		d1 := a1 - b1
		dst[2*idx+1] = int16(d1 + (Q & (d1 >> 31)))
	}
}

// sampleCBD2 samples a constant-time CBD_2 polynomial into dst in [0, 3456]^288
// from SHAKE256("SELENE-v1-CBD" || byte(paramID) || byte(nonce) || seed[32]).
func sampleCBD2(dst *[N]int16, seed []byte, nonce byte, paramID ParamSet, sc *kemScratch) {
	sc.xof.reset()
	sc.xof.write(domTagCBD[:])
	sc.xof.writeBytes2(byte(paramID), nonce)
	sc.xof.write(seed[:32])
	sc.xof.squeeze(sc.cbdBuf[:])
	sc.xof.wipe()

	dispatchCBD2(dst, &sc.cbdBuf, TierCode())
	clear(sc.cbdBuf[:])
}

func oracleG(dst *[64]byte, paramID ParamSet, d []byte, xof *shake256State) {
	xof.reset()
	xof.write(domTagG[:])
	xof.writeByte(byte(paramID))
	xof.write(d[:32])
	xof.squeeze(dst[:])
	xof.wipe()
}

func oraclePK(dst *[32]byte, paramID ParamSet, pk []byte, xof *shake256State) {
	xof.reset()
	xof.write(domTagPK[:])
	xof.writeByte(byte(paramID))
	xof.write(pk)
	xof.squeeze(dst[:])
	xof.wipe()
}

func oracleH(dst *[64]byte, paramID ParamSet, m []byte, hPK *[32]byte, xof *shake256State) {
	xof.reset()
	xof.write(domTagH[:])
	xof.writeByte(byte(paramID))
	xof.write(m[:MessageSize])
	xof.write(hPK[:])
	xof.squeeze(dst[:])
	xof.wipe()
}

func oracleKDF(dst *[32]byte, paramID ParamSet, kBar, ct []byte, xof *shake256State) {
	xof.reset()
	xof.write(domTagKDF[:])
	xof.writeByte(byte(paramID))
	xof.write(kBar[:32])
	xof.write(ct)
	xof.squeeze(dst[:])
	xof.wipe()
}

func oracleREJ(dst *[32]byte, paramID ParamSet, z, ct []byte, xof *shake256State) {
	xof.reset()
	xof.write(domTagREJ[:])
	xof.writeByte(byte(paramID))
	xof.write(z[:32])
	xof.write(ct)
	xof.squeeze(dst[:])
	xof.wipe()
}

func encodeMessageLeech(dst *[VCoeffs]int16, msg33 []byte, sc *kemScratch) {
	_ = msg33[MessageSize-1]
	for blk := 0; blk < LeechBlocks; blk++ {
		sc.tmpM24 = uint32(msg33[3*blk]) | (uint32(msg33[3*blk+1]) << 8) | (uint32(msg33[3*blk+2]) << 16)
		leechEncodeBlockBody(&sc.encBlock, &sc.tmpM24)
		sc.tmpM24 = 0
		base := 24 * blk
		for j := 0; j < 24; j++ {
			dst[base+j] = int16(sc.encBlock[j])
		}
	}
	clear(sc.encBlock[:])
}

func decodeMessageLeech(dst *[MessageSize]byte, w *[VCoeffs]uint16, sc *kemScratch) {
	for blk := 0; blk < LeechBlocks; blk++ {
		base := 24 * blk
		for j := 0; j < 24; j++ {
			sc.wBlock[j] = w[base+j]
		}
		sc.tmpM24 = dispatchLeechDecodeBlock(&sc.wBlock, sc)
		dst[3*blk] = byte(sc.tmpM24)
		dst[3*blk+1] = byte(sc.tmpM24 >> 8)
		dst[3*blk+2] = byte(sc.tmpM24 >> 16)
		sc.tmpM24 = 0
	}
	clear(sc.wBlock[:])
}

// ============================================================================
// Core CPA-PKE and FO^(not-perp) CCA-KEM Execution Bodies
// ============================================================================

// pkeEncryptWithAT encrypts 33-byte msg33 under (tHat, aT) and 32-byte pkeCoins into ctOut.
func pkeEncryptWithAT(
	ctOut []byte,
	tHat [][N]int16,
	aT [][SELENE5K][N]int16,
	msg33 []byte,
	pkeCoins []byte,
	spec *paramSpec,
	sc *kemScratch,
) {
	if countReencrypts.Load() {
		reencryptCalls.Add(1)
	}
	k := spec.k

	// Batch sample r[0..k-1] into polyVec1, e1[0..k-1] into polyVec2, e2 into poly2
	var cbdTargets [2*SELENE5K + 1]*[N]int16
	for i := 0; i < k; i++ {
		cbdTargets[i] = &sc.polyVec1[i]
		cbdTargets[k+i] = &sc.polyVec2[i]
	}
	cbdTargets[2*k] = &sc.poly2
	dispatchSampleCBD2Batch(cbdTargets[:2*k+1], pkeCoins, 0, spec.id, sc)
	clear(cbdTargets[:])
	for i := 0; i < k; i++ {
		dispatchNTT288(&sc.polyVec1[i], &sc.polyVec1[i])
	}

	// Compute and pack u[0..k-1]
	for i := 0; i < k; i++ {
		clear(sc.poly1[:])
		for j := 0; j < k; j++ {
			dispatchPolyMulAcc(&sc.poly1, &aT[i][j], &sc.polyVec1[j])
		}
		dispatchINTT288(&sc.poly3, &sc.poly1)
		dispatchPolyAdd(&sc.poly3, &sc.polyVec2[i])

		uDst := ctOut[i*spec.uPolyBytes : (i+1)*spec.uPolyBytes]
		if spec.du == 12 {
			dispatchPackPoly12(uDst, &sc.poly3)
		} else {
			for c := 0; c < N; c++ {
				sc.uComp[c] = compressDSplitRank(sc.poly3[c], spec.du)
			}
			packPoly10(uDst, &sc.uComp)
		}
	}

	// Compute v = intt(sum_j t_hat[j] * r_hat[j]) + e2 + LeechEncode(msg33)
	clear(sc.poly1[:])
	for j := 0; j < k; j++ {
		dispatchPolyMulAcc(&sc.poly1, &tHat[j], &sc.polyVec1[j])
	}
	dispatchINTT288(&sc.poly3, &sc.poly1)
	dispatchPolyAdd(&sc.poly3, &sc.poly2)

	encodeMessageLeech(&sc.mEnc, msg33, sc)
	for i := 0; i < VCoeffs; i++ {
		sc.vComp[i] = compressDSplitRank(addModQ(sc.poly3[i], sc.mEnc[i]), spec.dv)
	}
	clear(sc.mEnc[:])

	vDst := ctOut[spec.uBytes:spec.ctBytes]
	switch spec.dv {
	case 3:
		packV3(vDst, &sc.vComp)
	case 5:
		packV5(vDst, &sc.vComp)
	case 6:
		packV6(vDst, &sc.vComp)
	}
}

func pkeDecryptInto(msgOut *[MessageSize]byte, sHat [][N]int16, ct []byte, spec *paramSpec, sc *kemScratch) {
	k := spec.k
	for i := 0; i < k; i++ {
		uSrc := ct[i*spec.uPolyBytes : (i+1)*spec.uPolyBytes]
		if spec.du == 12 {
			unpackPoly12Raw(&sc.uComp, uSrc)
			for c := 0; c < N; c++ {
				sc.poly1[c] = decode12ModQ(sc.uComp[c])
			}
		} else {
			unpackPoly10(&sc.uComp, uSrc)
			for c := 0; c < N; c++ {
				sc.poly1[c] = decompressD(sc.uComp[c], spec.du)
			}
		}
		dispatchNTT288(&sc.polyVec1[i], &sc.poly1)
	}

	vSrc := ct[spec.uBytes:spec.ctBytes]
	switch spec.dv {
	case 3:
		unpackV3(&sc.vComp, vSrc)
	case 5:
		unpackV5(&sc.vComp, vSrc)
	case 6:
		unpackV6(&sc.vComp, vSrc)
	}

	clear(sc.poly1[:])
	for j := 0; j < k; j++ {
		dispatchPolyMulAcc(&sc.poly1, &sHat[j], &sc.polyVec1[j])
	}
	dispatchINTT288(&sc.poly2, &sc.poly1)

	for i := 0; i < VCoeffs; i++ {
		vDec := decompressD(sc.vComp[i], spec.dv)
		sc.wVec[i] = uint16(subModQ(vDec, sc.poly2[i]))
	}
	decodeMessageLeech(msgOut, &sc.wVec, sc)
	clear(sc.wVec[:])
}

func keygenExpandInto(
	pkOut []byte,
	rhoOut *[32]byte,
	hPKOut *[32]byte,
	tHatOut [][N]int16,
	aTOut [][SELENE5K][N]int16,
	sHatOut [][N]int16,
	dSeed []byte,
	spec *paramSpec,
	sc *kemScratch,
) {
	k := spec.k
	oracleG(&sc.gBuf, spec.id, dSeed[:32], &sc.xof)
	copyBytesScalar(rhoOut[:], sc.gBuf[:32])
	sigma := sc.gBuf[32:64]

	expandAT(aTOut[:k], rhoOut[:], k, spec.id, sc)

	var cbdTargets [2 * SELENE5K]*[N]int16
	for i := 0; i < k; i++ {
		cbdTargets[i] = &sHatOut[i]
		cbdTargets[k+i] = &tHatOut[i]
	}
	dispatchSampleCBD2Batch(cbdTargets[:2*k], sigma, 0, spec.id, sc)
	clear(cbdTargets[:])
	for i := 0; i < k; i++ {
		dispatchNTT288(&sHatOut[i], &sHatOut[i])
		dispatchNTT288(&tHatOut[i], &tHatOut[i])
	}

	// Note: A[i][j] == aT[j][i], so t_hat[i] = e_hat[i] + sum_j aT[j][i] * s_hat[j].
	for i := 0; i < k; i++ {
		for j := 0; j < k; j++ {
			dispatchPolyMulAcc(&tHatOut[i], &aTOut[j][i], &sHatOut[j])
		}
		dispatchPackPoly12(pkOut[i*432:(i+1)*432], &tHatOut[i])
	}
	copyBytesScalar(pkOut[k*432:spec.pkBytes], rhoOut[:])
	oraclePK(hPKOut, spec.id, pkOut[:spec.pkBytes], &sc.xof)
}

func keygenPublicOnlyCore(pkOut []byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte, spec *paramSpec) {
	preGrowCoreStack()
	keygenPublicOnlyBody(pkOut, dkSeedOut, seed, spec)
	wipeCoreStack()
	wipeCoreBridge()
}

//go:noinline
func keygenPublicOnlyBody(pkOut []byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte, spec *paramSpec) {
	if dkSeedOut != nil && dkSeedOut != seed {
		copyBytesScalar(dkSeedOut[:], seed[:])
	}
	sc := acquireKEMScratch()
	keygenExpandInto(pkOut, &sc.rho, &sc.hPK, sc.tHat[:spec.k], sc.aT[:spec.k], sc.sHat[:spec.k], seed[:32], spec, sc)
	releaseKEMScratch(sc)
}

func expandSecretKeyCore(
	pkOut []byte,
	rhoOut *[32]byte,
	hPKOut *[32]byte,
	tHatOut [][N]int16,
	aTOut [][SELENE5K][N]int16,
	sHatOut [][N]int16,
	zOut *[32]byte,
	dkSeed *[SecretKeySeedSize]byte,
	spec *paramSpec,
) {
	preGrowCoreStack()
	expandSecretKeyBody(pkOut, rhoOut, hPKOut, tHatOut, aTOut, sHatOut, zOut, dkSeed, spec)
	wipeCoreStack()
	wipeCoreBridge()
}

//go:noinline
func expandSecretKeyBody(
	pkOut []byte,
	rhoOut *[32]byte,
	hPKOut *[32]byte,
	tHatOut [][N]int16,
	aTOut [][SELENE5K][N]int16,
	sHatOut [][N]int16,
	zOut *[32]byte,
	dkSeed *[SecretKeySeedSize]byte,
	spec *paramSpec,
) {
	sc := acquireKEMScratch()
	keygenExpandInto(pkOut, rhoOut, hPKOut, tHatOut, aTOut, sHatOut, dkSeed[:32], spec, sc)
	copyBytesScalar(zOut[:], dkSeed[32:64])
	releaseKEMScratch(sc)
}

func parsePublicKeyCore(
	pkOut []byte,
	rhoOut *[32]byte,
	hPKOut *[32]byte,
	tHatOut [][N]int16,
	aTOut [][SELENE5K][N]int16,
	pkBytes []byte,
	spec *paramSpec,
) error {
	if len(pkBytes) != spec.pkBytes {
		return ErrInvalidPublicKey
	}
	var bad uint32
	for i := 0; i < spec.k; i++ {
		bad |= dispatchUnpackPoly12Strict(&tHatOut[i], pkBytes[i*432:(i+1)*432])
	}
	if bad != 0 {
		for i := 0; i < spec.k; i++ {
			clear(tHatOut[i][:])
		}
		clobberScratchGPRs()
		return ErrInvalidPublicKey
	}

	sc := acquireKEMScratch()
	copy(pkOut[:spec.pkBytes], pkBytes)
	copy(rhoOut[:], pkBytes[spec.k*432:spec.pkBytes])
	expandAT(aTOut[:spec.k], rhoOut[:], spec.k, spec.id, sc)
	oraclePK(hPKOut, spec.id, pkOut[:spec.pkBytes], &sc.xof)
	releaseKEMScratch(sc)
	clobberScratchGPRs()
	return nil
}

func encapsParsedCore(
	ctOut []byte,
	ssOut *[SharedSecretSize]byte,
	tHat [][N]int16,
	aT [][SELENE5K][N]int16,
	hPK *[32]byte,
	coins []byte,
	spec *paramSpec,
) {
	preGrowCoreStack()
	encapsParsedBody(ctOut, ssOut, tHat, aT, hPK, coins, spec)
	wipeCoreStack()
	wipeCoreBridge()
}

//go:noinline
func encapsParsedBody(
	ctOut []byte,
	ssOut *[SharedSecretSize]byte,
	tHat [][N]int16,
	aT [][SELENE5K][N]int16,
	hPK *[32]byte,
	coins []byte,
	spec *paramSpec,
) {
	sc := acquireKEMScratch()
	copyBytesScalar(sc.msgBuf[:], coins[:MessageSize])
	oracleH(&sc.krBuf, spec.id, sc.msgBuf[:], hPK, &sc.xof)
	pkeEncryptWithAT(ctOut[:spec.ctBytes], tHat, aT, sc.msgBuf[:], sc.krBuf[32:64], spec, sc)
	oracleKDF(ssOut, spec.id, sc.krBuf[:32], ctOut[:spec.ctBytes], &sc.xof)
	releaseKEMScratch(sc)
}

func decapsExpandedCore(
	ssOut *[SharedSecretSize]byte,
	tHat [][N]int16,
	aT [][SELENE5K][N]int16,
	hPK *[32]byte,
	sHat [][N]int16,
	z *[32]byte,
	ctBytes []byte,
	spec *paramSpec,
) error {
	if len(ctBytes) != spec.ctBytes {
		return ErrInvalidCiphertext
	}
	preGrowCoreStack()
	decapsExpandedBody(ssOut, tHat, aT, hPK, sHat, z, ctBytes, spec)
	wipeCoreStack()
	wipeCoreBridge()
	return nil
}

//go:noinline
func decapsExpandedBody(
	ssOut *[SharedSecretSize]byte,
	tHat [][N]int16,
	aT [][SELENE5K][N]int16,
	hPK *[32]byte,
	sHat [][N]int16,
	z *[32]byte,
	ctBytes []byte,
	spec *paramSpec,
) {
	sc := acquireKEMScratch()
	decapsWithScratch(ssOut, tHat, aT, hPK, sHat, z[:], ctBytes, spec, sc)
	releaseKEMScratch(sc)
}

func decapsWithScratch(
	ssOut *[SharedSecretSize]byte,
	tHat [][N]int16,
	aT [][SELENE5K][N]int16,
	hPK *[32]byte,
	sHat [][N]int16,
	z []byte,
	ctBytes []byte,
	spec *paramSpec,
	sc *kemScratch,
) {
	pkeDecryptInto(&sc.msgBuf, sHat, ctBytes, spec, sc)
	oracleH(&sc.krBuf, spec.id, sc.msgBuf[:], hPK, &sc.xof)

	ctPrime := sc.ctPrime[:spec.ctBytes]
	pkeEncryptWithAT(ctPrime, tHat, aT, sc.msgBuf[:], sc.krBuf[32:64], spec, sc)

	oracleKDF(&sc.ssOk, spec.id, sc.krBuf[:32], ctBytes, &sc.xof)
	oracleREJ(&sc.ssRej, spec.id, z[:32], ctBytes, &sc.xof)

	var diff uint32
	for i := 0; i < spec.ctBytes; i++ {
		diff |= uint32(ctBytes[i] ^ ctPrime[i])
	}
	eqMask := -byte((uint64(diff) - 1) >> 63)
	for i := 0; i < SharedSecretSize; i++ {
		ssOut[i] = (sc.ssRej[i] &^ eqMask) | (sc.ssOk[i] & eqMask)
	}
}

func decapsFromSeedCore(ssOut *[SharedSecretSize]byte, dkSeed *[SecretKeySeedSize]byte, ctBytes []byte, spec *paramSpec) error {
	if len(ctBytes) != spec.ctBytes {
		return ErrInvalidCiphertext
	}
	preGrowCoreStack()
	decapsFromSeedBody(ssOut, dkSeed, ctBytes, spec)
	wipeCoreStack()
	wipeCoreBridge()
	return nil
}

//go:noinline
func decapsFromSeedBody(ssOut *[SharedSecretSize]byte, dkSeed *[SecretKeySeedSize]byte, ctBytes []byte, spec *paramSpec) {
	sc := acquireKEMScratch()
	keygenExpandInto(sc.pkRaw[:spec.pkBytes], &sc.rho, &sc.hPK, sc.tHat[:spec.k], sc.aT[:spec.k], sc.sHat[:spec.k], dkSeed[:32], spec, sc)
	decapsWithScratch(ssOut, sc.tHat[:spec.k], sc.aT[:spec.k], &sc.hPK, sc.sHat[:spec.k], dkSeed[32:64], ctBytes, spec, sc)
	releaseKEMScratch(sc)
}

// ============================================================================
// Strongly-Typed SELENE-1 Key Types & Functions
// ============================================================================

// PublicKey1 holds a parsed, canonicality-verified SELENE-1 public key with
// pre-expanded transposed matrix A^T and cached H_pk(pk) transcript digest for
// fast repeated encapsulations.
type PublicKey1 struct {
	raw  [SELENE1PublicKeySize]byte
	rho  [32]byte
	hPK  [32]byte
	tHat [SELENE1K][N]int16
	aT   [SELENE1K][SELENE5K][N]int16
}

// Bytes returns a copy of the serialized 896-byte SELENE-1 public key.
func (pk *PublicKey1) Bytes() []byte {
	out := make([]byte, SELENE1PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into ctOut and ssOut with zero return-slot copies.
func (pk *PublicKey1) EncapsDerandInto(ctOut *[SELENE1CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[SELENE1CoinsSize]byte) {
	encapsParsedCore(ctOut[:], ssOut, pk.tHat[:], pk.aT[:], &pk.hPK, coins[:], &specSELENE1)
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under 33-byte coins.
func (pk *PublicKey1) EncapsDerand(coins *[SELENE1CoinsSize]byte) (ct [SELENE1CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps samples 33 fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey1) Encaps() (ct [SELENE1CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [SELENE1CoinsSize]byte
	if _, err = rand.Read(coins[:]); err != nil {
		Zeroize(coins[:])
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	Zeroize(coins[:])
	return ct, ss, nil
}

// ParsePublicKey1 parses and strictly validates an 896-byte SELENE-1 public key,
// rejecting any 12-bit polynomial coefficient >= 3457 in constant time.
func ParsePublicKey1(pkBytes []byte) (*PublicKey1, error) {
	pk := new(PublicKey1)
	if err := parsePublicKeyCore(pk.raw[:], &pk.rho, &pk.hPK, pk.tHat[:], pk.aT[:], pkBytes, &specSELENE1); err != nil {
		return nil, err
	}
	return pk, nil
}

// ExpandedSecretKey1 holds an expanded SELENE-1 secret key in memory for fast,
// goroutine-safe repeated decapsulations. Call Close when finished.
type ExpandedSecretKey1 struct {
	mu     sync.RWMutex
	closed bool
	pub    PublicKey1
	sHat   [SELENE1K][N]int16
	z      [32]byte
}

// PublicKey returns a copy of the associated SELENE-1 public key.
func (sk *ExpandedSecretKey1) PublicKey() *PublicKey1 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 896-byte SELENE-1 public key.
func (sk *ExpandedSecretKey1) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, SELENE1PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

// DecapsInto decapsulates a SELENE-1 ciphertext into ssOut in constant time with zero return-slot copies.
func (sk *ExpandedSecretKey1) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	return decapsExpandedCore(ssOut, sk.pub.tHat[:], sk.pub.aT[:], &sk.pub.hPK, sk.sHat[:], &sk.z, ct, &specSELENE1)
}

// Decaps decapsulates a SELENE-1 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey1) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and implicit-rejection key material in place.
func (sk *ExpandedSecretKey1) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	for i := 0; i < SELENE1K; i++ {
		clear(sk.sHat[i][:])
	}
	clear(sk.z[:])
	runtime.KeepAlive(sk)
}

// ExpandSecretKey1 expands a 64-byte SELENE-1 secret key seed (d[32] || z[32]) into an ExpandedSecretKey1.
func ExpandSecretKey1(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey1 {
	sk := new(ExpandedSecretKey1)
	expandSecretKeyCore(sk.pub.raw[:], &sk.pub.rho, &sk.pub.hPK, sk.pub.tHat[:], sk.pub.aT[:], sk.sHat[:], &sk.z, dkSeed, &specSELENE1)
	return sk
}

// KeyGenDerandInto1 deterministically generates a SELENE-1 keypair into pkOut and dkSeedOut with zero return-slot copies.
func KeyGenDerandInto1(pkOut *[SELENE1PublicKeySize]byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte) {
	keygenPublicOnlyCore(pkOut[:], dkSeedOut, seed, &specSELENE1)
}

// KeyGenDerand1 deterministically generates a SELENE-1 keypair from a 64-byte seed.
func KeyGenDerand1(seed *[SecretKeySeedSize]byte) (pk [SELENE1PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	KeyGenDerandInto1(&pk, &dkSeed, seed)
	return pk, dkSeed
}

// KeyGen1 generates a fresh SELENE-1 keypair using crypto/rand.
func KeyGen1() (pk [SELENE1PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = rand.Read(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	keygenPublicOnlyCore(pk[:], nil, &dkSeed, &specSELENE1)
	return pk, dkSeed, nil
}

// DecapsFromSeed1 expands dkSeed, decapsulates ct, and immediately scrubs the expanded key.
func DecapsFromSeed1(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = decapsFromSeedCore(&ss, dkSeed, ct, &specSELENE1)
	return ss, err
}

// ============================================================================
// Strongly-Typed SELENE-3 Key Types & Functions
// ============================================================================

// PublicKey3 holds a parsed, canonicality-verified SELENE-3 public key with
// pre-expanded transposed matrix A^T and cached H_pk(pk) transcript digest.
type PublicKey3 struct {
	raw  [SELENE3PublicKeySize]byte
	rho  [32]byte
	hPK  [32]byte
	tHat [SELENE3K][N]int16
	aT   [SELENE3K][SELENE5K][N]int16
}

// Bytes returns a copy of the serialized 1,328-byte SELENE-3 public key.
func (pk *PublicKey3) Bytes() []byte {
	out := make([]byte, SELENE3PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into ctOut and ssOut with zero return-slot copies.
func (pk *PublicKey3) EncapsDerandInto(ctOut *[SELENE3CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[SELENE3CoinsSize]byte) {
	encapsParsedCore(ctOut[:], ssOut, pk.tHat[:], pk.aT[:], &pk.hPK, coins[:], &specSELENE3)
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under 33-byte coins.
func (pk *PublicKey3) EncapsDerand(coins *[SELENE3CoinsSize]byte) (ct [SELENE3CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps samples 33 fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey3) Encaps() (ct [SELENE3CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [SELENE3CoinsSize]byte
	if _, err = rand.Read(coins[:]); err != nil {
		Zeroize(coins[:])
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	Zeroize(coins[:])
	return ct, ss, nil
}

// ParsePublicKey3 parses and strictly validates a 1,328-byte SELENE-3 public key,
// rejecting any 12-bit polynomial coefficient >= 3457 in constant time.
func ParsePublicKey3(pkBytes []byte) (*PublicKey3, error) {
	pk := new(PublicKey3)
	if err := parsePublicKeyCore(pk.raw[:], &pk.rho, &pk.hPK, pk.tHat[:], pk.aT[:], pkBytes, &specSELENE3); err != nil {
		return nil, err
	}
	return pk, nil
}

// ExpandedSecretKey3 holds an expanded SELENE-3 secret key in memory. Call Close when finished.
type ExpandedSecretKey3 struct {
	mu     sync.RWMutex
	closed bool
	pub    PublicKey3
	sHat   [SELENE3K][N]int16
	z      [32]byte
}

// PublicKey returns a copy of the associated SELENE-3 public key.
func (sk *ExpandedSecretKey3) PublicKey() *PublicKey3 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 1,328-byte SELENE-3 public key.
func (sk *ExpandedSecretKey3) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, SELENE3PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

// DecapsInto decapsulates a SELENE-3 ciphertext into ssOut in constant time with zero return-slot copies.
func (sk *ExpandedSecretKey3) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	return decapsExpandedCore(ssOut, sk.pub.tHat[:], sk.pub.aT[:], &sk.pub.hPK, sk.sHat[:], &sk.z, ct, &specSELENE3)
}

// Decaps decapsulates a SELENE-3 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey3) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and implicit-rejection key material in place.
func (sk *ExpandedSecretKey3) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	for i := 0; i < SELENE3K; i++ {
		clear(sk.sHat[i][:])
	}
	clear(sk.z[:])
	runtime.KeepAlive(sk)
}

// ExpandSecretKey3 expands a 64-byte SELENE-3 secret key seed into an ExpandedSecretKey3.
func ExpandSecretKey3(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey3 {
	sk := new(ExpandedSecretKey3)
	expandSecretKeyCore(sk.pub.raw[:], &sk.pub.rho, &sk.pub.hPK, sk.pub.tHat[:], sk.pub.aT[:], sk.sHat[:], &sk.z, dkSeed, &specSELENE3)
	return sk
}

// KeyGenDerandInto3 deterministically generates a SELENE-3 keypair into pkOut and dkSeedOut with zero return-slot copies.
func KeyGenDerandInto3(pkOut *[SELENE3PublicKeySize]byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte) {
	keygenPublicOnlyCore(pkOut[:], dkSeedOut, seed, &specSELENE3)
}

// KeyGenDerand3 deterministically generates a SELENE-3 keypair from a 64-byte seed.
func KeyGenDerand3(seed *[SecretKeySeedSize]byte) (pk [SELENE3PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	KeyGenDerandInto3(&pk, &dkSeed, seed)
	return pk, dkSeed
}

// KeyGen3 generates a fresh SELENE-3 keypair using crypto/rand.
func KeyGen3() (pk [SELENE3PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = rand.Read(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	keygenPublicOnlyCore(pk[:], nil, &dkSeed, &specSELENE3)
	return pk, dkSeed, nil
}

// DecapsFromSeed3 expands dkSeed, decapsulates ct, and immediately scrubs the expanded key.
func DecapsFromSeed3(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = decapsFromSeedCore(&ss, dkSeed, ct, &specSELENE3)
	return ss, err
}

// ============================================================================
// Strongly-Typed SELENE-5 Key Types & Functions
// ============================================================================

// PublicKey5 holds a parsed, canonicality-verified SELENE-5 public key with
// pre-expanded transposed matrix A^T and cached H_pk(pk) transcript digest.
type PublicKey5 struct {
	raw  [SELENE5PublicKeySize]byte
	rho  [32]byte
	hPK  [32]byte
	tHat [SELENE5K][N]int16
	aT   [SELENE5K][SELENE5K][N]int16
}

// Bytes returns a copy of the serialized 1,760-byte SELENE-5 public key.
func (pk *PublicKey5) Bytes() []byte {
	out := make([]byte, SELENE5PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into ctOut and ssOut with zero return-slot copies.
func (pk *PublicKey5) EncapsDerandInto(ctOut *[SELENE5CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[SELENE5CoinsSize]byte) {
	encapsParsedCore(ctOut[:], ssOut, pk.tHat[:], pk.aT[:], &pk.hPK, coins[:], &specSELENE5)
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under 33-byte coins.
func (pk *PublicKey5) EncapsDerand(coins *[SELENE5CoinsSize]byte) (ct [SELENE5CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps samples 33 fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey5) Encaps() (ct [SELENE5CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [SELENE5CoinsSize]byte
	if _, err = rand.Read(coins[:]); err != nil {
		Zeroize(coins[:])
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	Zeroize(coins[:])
	return ct, ss, nil
}

// ParsePublicKey5 parses and strictly validates a 1,760-byte SELENE-5 public key,
// rejecting any 12-bit polynomial coefficient >= 3457 in constant time.
func ParsePublicKey5(pkBytes []byte) (*PublicKey5, error) {
	pk := new(PublicKey5)
	if err := parsePublicKeyCore(pk.raw[:], &pk.rho, &pk.hPK, pk.tHat[:], pk.aT[:], pkBytes, &specSELENE5); err != nil {
		return nil, err
	}
	return pk, nil
}

// ExpandedSecretKey5 holds an expanded SELENE-5 secret key in memory. Call Close when finished.
type ExpandedSecretKey5 struct {
	mu     sync.RWMutex
	closed bool
	pub    PublicKey5
	sHat   [SELENE5K][N]int16
	z      [32]byte
}

// PublicKey returns a copy of the associated SELENE-5 public key.
func (sk *ExpandedSecretKey5) PublicKey() *PublicKey5 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 1,760-byte SELENE-5 public key.
func (sk *ExpandedSecretKey5) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, SELENE5PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

// DecapsInto decapsulates a SELENE-5 ciphertext into ssOut in constant time with zero return-slot copies.
func (sk *ExpandedSecretKey5) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	return decapsExpandedCore(ssOut, sk.pub.tHat[:], sk.pub.aT[:], &sk.pub.hPK, sk.sHat[:], &sk.z, ct, &specSELENE5)
}

// Decaps decapsulates a SELENE-5 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey5) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and implicit-rejection key material in place.
func (sk *ExpandedSecretKey5) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	for i := 0; i < SELENE5K; i++ {
		clear(sk.sHat[i][:])
	}
	clear(sk.z[:])
	runtime.KeepAlive(sk)
}

// ExpandSecretKey5 expands a 64-byte SELENE-5 secret key seed into an ExpandedSecretKey5.
func ExpandSecretKey5(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey5 {
	sk := new(ExpandedSecretKey5)
	expandSecretKeyCore(sk.pub.raw[:], &sk.pub.rho, &sk.pub.hPK, sk.pub.tHat[:], sk.pub.aT[:], sk.sHat[:], &sk.z, dkSeed, &specSELENE5)
	return sk
}

// KeyGenDerandInto5 deterministically generates a SELENE-5 keypair into pkOut and dkSeedOut with zero return-slot copies.
func KeyGenDerandInto5(pkOut *[SELENE5PublicKeySize]byte, dkSeedOut *[SecretKeySeedSize]byte, seed *[SecretKeySeedSize]byte) {
	keygenPublicOnlyCore(pkOut[:], dkSeedOut, seed, &specSELENE5)
}

// KeyGenDerand5 deterministically generates a SELENE-5 keypair from a 64-byte seed.
func KeyGenDerand5(seed *[SecretKeySeedSize]byte) (pk [SELENE5PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	KeyGenDerandInto5(&pk, &dkSeed, seed)
	return pk, dkSeed
}

// KeyGen5 generates a fresh SELENE-5 keypair using crypto/rand.
func KeyGen5() (pk [SELENE5PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = rand.Read(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	keygenPublicOnlyCore(pk[:], nil, &dkSeed, &specSELENE5)
	return pk, dkSeed, nil
}

// DecapsFromSeed5 expands dkSeed, decapsulates ct, and immediately scrubs the expanded key.
func DecapsFromSeed5(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = decapsFromSeedCore(&ss, dkSeed, ct, &specSELENE5)
	return ss, err
}

// ============================================================================
// Polymorphic ParamSet API
// ============================================================================

// PublicKey wraps a parsed SELENE-1, SELENE-3, or SELENE-5 public key.
type PublicKey struct {
	ps  ParamSet
	pk1 *PublicKey1
	pk3 *PublicKey3
	pk5 *PublicKey5
}

// ParamSet returns the parameter set of pk.
func (pk *PublicKey) ParamSet() ParamSet { return pk.ps }

// Bytes returns a copy of the serialized public key bytes.
func (pk *PublicKey) Bytes() []byte {
	switch pk.ps {
	case SELENE1:
		return pk.pk1.Bytes()
	case SELENE3:
		return pk.pk3.Bytes()
	case SELENE5:
		return pk.pk5.Bytes()
	default:
		return nil
	}
}

// Encaps generates 33 random coins and encapsulates a 32-byte shared secret.
func (pk *PublicKey) Encaps() (ct, ss []byte, err error) {
	coins := make([]byte, CoinsSize)
	defer Zeroize(coins)
	if _, err = rand.Read(coins); err != nil {
		return nil, nil, err
	}
	return pk.EncapsDerand(coins)
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under 33-byte coins.
func (pk *PublicKey) EncapsDerand(coins []byte) (ct, ss []byte, err error) {
	switch pk.ps {
	case SELENE1:
		if len(coins) != SELENE1CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		ct = make([]byte, SELENE1CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk1.EncapsDerandInto((*[SELENE1CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), (*[SELENE1CoinsSize]byte)(coins))
		return ct, ss, nil
	case SELENE3:
		if len(coins) != SELENE3CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		ct = make([]byte, SELENE3CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk3.EncapsDerandInto((*[SELENE3CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), (*[SELENE3CoinsSize]byte)(coins))
		return ct, ss, nil
	case SELENE5:
		if len(coins) != SELENE5CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		ct = make([]byte, SELENE5CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk5.EncapsDerandInto((*[SELENE5CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), (*[SELENE5CoinsSize]byte)(coins))
		return ct, ss, nil
	default:
		return nil, nil, ErrInvalidParamSet
	}
}

// ParsePublicKey parses and strictly validates a serialized public key for ps.
func ParsePublicKey(ps ParamSet, pkBytes []byte) (*PublicKey, error) {
	switch ps {
	case SELENE1:
		p, err := ParsePublicKey1(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: SELENE1, pk1: p}, nil
	case SELENE3:
		p, err := ParsePublicKey3(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: SELENE3, pk3: p}, nil
	case SELENE5:
		p, err := ParsePublicKey5(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: SELENE5, pk5: p}, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// ExpandedSecretKey wraps an expanded SELENE-1, SELENE-3, or SELENE-5 secret key.
type ExpandedSecretKey struct {
	ps  ParamSet
	sk1 *ExpandedSecretKey1
	sk3 *ExpandedSecretKey3
	sk5 *ExpandedSecretKey5
}

// ParamSet returns the parameter set of sk.
func (sk *ExpandedSecretKey) ParamSet() ParamSet { return sk.ps }

// PublicKey returns the associated polymorphic PublicKey.
func (sk *ExpandedSecretKey) PublicKey() *PublicKey {
	switch sk.ps {
	case SELENE1:
		return &PublicKey{ps: SELENE1, pk1: sk.sk1.PublicKey()}
	case SELENE3:
		return &PublicKey{ps: SELENE3, pk3: sk.sk3.PublicKey()}
	case SELENE5:
		return &PublicKey{ps: SELENE5, pk5: sk.sk5.PublicKey()}
	default:
		return nil
	}
}

// PublicKeyBytes returns a copy of the serialized public key bytes.
func (sk *ExpandedSecretKey) PublicKeyBytes() []byte {
	switch sk.ps {
	case SELENE1:
		return sk.sk1.PublicKeyBytes()
	case SELENE3:
		return sk.sk3.PublicKeyBytes()
	case SELENE5:
		return sk.sk5.PublicKeyBytes()
	default:
		return nil
	}
}

// Decaps decapsulates ct in constant time and returns a 32-byte shared secret.
func (sk *ExpandedSecretKey) Decaps(ct []byte) ([]byte, error) {
	switch sk.ps {
	case SELENE1:
		ss := make([]byte, SharedSecretSize)
		if err := sk.sk1.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	case SELENE3:
		ss := make([]byte, SharedSecretSize)
		if err := sk.sk3.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	case SELENE5:
		ss := make([]byte, SharedSecretSize)
		if err := sk.sk5.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// Close scrubs all secret key material in place.
func (sk *ExpandedSecretKey) Close() {
	switch sk.ps {
	case SELENE1:
		if sk.sk1 != nil {
			sk.sk1.Close()
		}
	case SELENE3:
		if sk.sk3 != nil {
			sk.sk3.Close()
		}
	case SELENE5:
		if sk.sk5 != nil {
			sk.sk5.Close()
		}
	}
}

// ExpandSecretKey expands a 64-byte secret key seed (d[32] || z[32]) for ps.
func ExpandSecretKey(ps ParamSet, dkSeed []byte) (*ExpandedSecretKey, error) {
	if !ps.Valid() {
		return nil, ErrInvalidParamSet
	}
	if len(dkSeed) != SecretKeySeedSize {
		return nil, ErrInvalidSeedLength
	}
	seedPtr := (*[SecretKeySeedSize]byte)(dkSeed)
	switch ps {
	case SELENE1:
		return &ExpandedSecretKey{ps: SELENE1, sk1: ExpandSecretKey1(seedPtr)}, nil
	case SELENE3:
		return &ExpandedSecretKey{ps: SELENE3, sk3: ExpandSecretKey3(seedPtr)}, nil
	default:
		return &ExpandedSecretKey{ps: SELENE5, sk5: ExpandSecretKey5(seedPtr)}, nil
	}
}

// KeyGen generates a fresh keypair for ps using crypto/rand.
func KeyGen(ps ParamSet) (pk, dkSeed []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	dkSeed = make([]byte, SecretKeySeedSize)
	if _, err = rand.Read(dkSeed); err != nil {
		Zeroize(dkSeed)
		return nil, nil, err
	}
	pk = make([]byte, spec.pkBytes)
	keygenPublicOnlyCore(pk, nil, (*[SecretKeySeedSize]byte)(dkSeed), spec)
	return pk, dkSeed, nil
}

// KeyGenDerand deterministically generates a keypair for ps from a 64-byte seed.
func KeyGenDerand(ps ParamSet, seed []byte) (pk, dkSeed []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(seed) != SecretKeySeedSize {
		return nil, nil, ErrInvalidSeedLength
	}
	dkSeed = make([]byte, SecretKeySeedSize)
	copyBytesScalar(dkSeed, seed)
	pk = make([]byte, spec.pkBytes)
	keygenPublicOnlyCore(pk, nil, (*[SecretKeySeedSize]byte)(dkSeed), spec)
	return pk, dkSeed, nil
}

func encapsRawDerandCore(ctOut []byte, ssOut *[SharedSecretSize]byte, pkBytes, coins []byte, spec *paramSpec) error {
	if len(pkBytes) != spec.pkBytes {
		return ErrInvalidPublicKey
	}
	preGrowCoreStack()
	ok := encapsRawDerandBody(ctOut, ssOut, pkBytes, coins, spec)
	wipeCoreStack()
	wipeCoreBridge()
	if !ok {
		return ErrInvalidPublicKey
	}
	return nil
}

//go:noinline
func encapsRawDerandBody(ctOut []byte, ssOut *[SharedSecretSize]byte, pkBytes, coins []byte, spec *paramSpec) bool {
	sc := acquireKEMScratch()
	var bad uint32
	for i := 0; i < spec.k; i++ {
		bad |= dispatchUnpackPoly12Strict(&sc.tHat[i], pkBytes[i*432:(i+1)*432])
	}
	if bad != 0 {
		releaseKEMScratch(sc)
		return false
	}
	copyBytesScalar(sc.rho[:], pkBytes[spec.k*432:spec.pkBytes])
	expandAT(sc.aT[:spec.k], sc.rho[:], spec.k, spec.id, sc)
	oraclePK(&sc.hPK, spec.id, pkBytes[:spec.pkBytes], &sc.xof)
	copyBytesScalar(sc.msgBuf[:], coins[:MessageSize])
	oracleH(&sc.krBuf, spec.id, sc.msgBuf[:], &sc.hPK, &sc.xof)
	pkeEncryptWithAT(ctOut[:spec.ctBytes], sc.tHat[:spec.k], sc.aT[:spec.k], sc.msgBuf[:], sc.krBuf[32:64], spec, sc)
	oracleKDF(ssOut, spec.id, sc.krBuf[:32], ctOut[:spec.ctBytes], &sc.xof)
	releaseKEMScratch(sc)
	return true
}

func encapsRawDerandSpec(spec *paramSpec, pkBytes, coins []byte) (ct, ss []byte, err error) {
	ct = make([]byte, spec.ctBytes)
	ss = make([]byte, SharedSecretSize)
	if err = encapsRawDerandCore(ct, (*[SharedSecretSize]byte)(ss), pkBytes, coins, spec); err != nil {
		Zeroize(ct)
		Zeroize(ss)
		return nil, nil, err
	}
	return ct, ss, nil
}

// Encaps validates pk, generates 33 fresh random coins, and encapsulates a 32-byte shared secret.
func Encaps(ps ParamSet, pk []byte) (ct, ss []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != spec.pkBytes {
		return nil, nil, ErrInvalidPublicKey
	}
	coins := make([]byte, CoinsSize)
	defer Zeroize(coins)
	if _, err := rand.Read(coins); err != nil {
		return nil, nil, err
	}
	return encapsRawDerandSpec(spec, pk, coins)
}

// EncapsDerand validates pk and deterministically encapsulates a 32-byte shared secret under 33-byte coins.
func EncapsDerand(ps ParamSet, pk, coins []byte) (ct, ss []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != spec.pkBytes {
		return nil, nil, ErrInvalidPublicKey
	}
	if len(coins) != CoinsSize {
		return nil, nil, ErrInvalidSeedLength
	}
	return encapsRawDerandSpec(spec, pk, coins)
}

// DecapsFromSeed expands dkSeed, decapsulates ct, and scrubs the expanded key.
func DecapsFromSeed(ps ParamSet, dkSeed, ct []byte) (ss []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, err
	}
	if len(dkSeed) != SecretKeySeedSize {
		return nil, ErrInvalidSeedLength
	}
	if len(ct) != spec.ctBytes {
		return nil, ErrInvalidCiphertext
	}
	ss = make([]byte, SharedSecretSize)
	if err = decapsFromSeedCore((*[SharedSecretSize]byte)(ss), (*[SecretKeySeedSize]byte)(dkSeed), ct, spec); err != nil {
		Zeroize(ss)
		return nil, err
	}
	return ss, nil
}

// SelfTest executes a deterministic Known-Answer Self-Test (CAST) on the active
// execution tier covering FIPS 202 SHAKE256, 288-point NTT/InvNTT round-trip,
// LeechEncodeBlock/LeechDecodeBlock + Voronoi deep-hole tie KAT, and SELENE-1
// deterministic encapsulation, decapsulation, and FO implicit rejection.
func SelfTest() error {
	// 1. FIPS 202 SHAKE256("abc", 32) KAT
	wantSHAKE := [32]byte{
		0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77,
		0x1c, 0x68, 0x63, 0x08, 0x0c, 0xc4, 0x11, 0x4d,
		0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1, 0xe1, 0xee,
		0x4f, 0x94, 0xea, 0x37, 0xe7, 0x8b, 0x57, 0x39,
	}
	var gotSHAKE [32]byte
	var xof shake256State
	xof.write([]byte{'a', 'b', 'c'})
	xof.squeeze(gotSHAKE[:])
	xof.wipe()
	if gotSHAKE != wantSHAKE {
		return errors.New("selene: SelfTest SHAKE256 KAT mismatch")
	}

	// 2. 288-point NTT / InvNTT round-trip
	var p, pHat, pRec [N]int16
	for i := 0; i < N; i++ {
		p[i] = barrettReduceQ(int32(i*37 + 19))
	}
	dispatchNTT288(&pHat, &p)
	dispatchINTT288(&pRec, &pHat)
	if pRec != p {
		return errors.New("selene: SelfTest 288-point NTT/InvNTT round-trip failed")
	}

	// 3. LeechEncodeBlock / LeechDecodeBlock round-trip + 24-way Voronoi tie KAT
	const testMsg24 = uint32(0x5A3C9F)
	encBlk := LeechEncodeBlock(testMsg24)
	if LeechDecodeBlock(&encBlk) != testMsg24 {
		return errors.New("selene: SelfTest LeechEncodeBlock/LeechDecodeBlock mismatch")
	}
	var tie24Way [24]uint16
	for k := 0; k < 12; k++ {
		tie24Way[2*k] = 864
		tie24Way[2*k+1] = 0
	}
	if LeechDecodeBlock(&tie24Way) != 0x8852DB {
		return errors.New("selene: SelfTest Voronoi 24-way tie KAT mismatch")
	}

	// 4. SELENE-1 canonical KAT #0 (honest round-trip + tampered u[0] implicit rejection)
	var dkSeed [SecretKeySeedSize]byte
	for i := 0; i < SecretKeySeedSize; i++ {
		dkSeed[i] = byte((0x05 + 0x0d*i) & 0xFF)
	}
	var coins [SELENE1CoinsSize]byte
	for i := 0; i < SELENE1CoinsSize; i++ {
		coins[i] = byte((0x10 + 0x11*i) & 0xFF)
	}
	wantSS := [SharedSecretSize]byte{
		0x24, 0x16, 0x85, 0xd2, 0x3e, 0xc6, 0x1b, 0xa0,
		0x22, 0xfc, 0x05, 0xd4, 0x8f, 0x9e, 0x0c, 0x3c,
		0x58, 0x31, 0x2f, 0xaa, 0x35, 0x25, 0x0c, 0x1c,
		0xcc, 0x85, 0xe2, 0x8d, 0x59, 0x11, 0xf1, 0x00,
	}
	wantRejU0 := [SharedSecretSize]byte{
		0x54, 0xf2, 0x59, 0x3c, 0xb3, 0x62, 0xf0, 0x8a,
		0x2c, 0xf9, 0x11, 0xbe, 0xea, 0x34, 0x6d, 0xc8,
		0x92, 0xc0, 0x63, 0xb1, 0x9f, 0x64, 0x4d, 0xf5,
		0xf4, 0xba, 0xa6, 0x99, 0xcc, 0x9d, 0x0c, 0x53,
	}
	defer func() {
		Zeroize(dkSeed[:])
		Zeroize(coins[:])
	}()

	sk := ExpandSecretKey1(&dkSeed)
	defer sk.Close()
	pk := sk.PublicKey()
	var ct [SELENE1CiphertextSize]byte
	var ssEnc, ssDec, ssRej [SharedSecretSize]byte
	defer func() {
		Zeroize(ssEnc[:])
		Zeroize(ssDec[:])
		Zeroize(ssRej[:])
	}()

	pk.EncapsDerandInto(&ct, &ssEnc, &coins)
	if ssEnc != wantSS {
		return errors.New("selene: SelfTest SELENE-1 EncapsDerand KAT mismatch")
	}
	if err := sk.DecapsInto(&ssDec, ct[:]); err != nil || ssDec != wantSS {
		return errors.New("selene: SelfTest SELENE-1 Decaps KAT mismatch")
	}
	ct[0] ^= 0x01
	if err := sk.DecapsInto(&ssRej, ct[:]); err != nil || ssRej != wantRejU0 {
		return errors.New("selene: SelfTest SELENE-1 implicit rejection KAT mismatch")
	}

	return nil
}
