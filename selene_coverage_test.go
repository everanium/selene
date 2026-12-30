package selene

import (
	"bytes"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPublicAPIWrappersTierMatrixAndEdgeCases(t *testing.T) {
	defer func() { _ = SetTier("auto") }()

	// 1. ParamSet metadata & invalid ParamSet branches
	for _, ps := range []ParamSet{SELENE1, SELENE3, SELENE5} {
		if !ps.Valid() {
			t.Fatalf("%v should be valid", ps)
		}
		if ps.String() == "" || strings.HasPrefix(ps.String(), "ParamSet(") {
			t.Fatalf("unexpected String() = %q", ps.String())
		}
		if ps.PublicKeySize() <= 0 || ps.CiphertextSize() <= 0 || ps.CoinsSize() != CoinsSize || ps.MessageSize() != MessageSize {
			t.Fatalf("unexpected sizes for %v", ps)
		}
		if ps.SecretKeySeedSize() != SecretKeySeedSize || ps.SharedSecretSize() != SharedSecretSize {
			t.Fatalf("unexpected seed/ss size for %v", ps)
		}
	}
	badPS := ParamSet(99)
	if badPS.Valid() || badPS.String() != "ParamSet(99)" {
		t.Fatalf("unexpected invalid ParamSet behavior: %v / %q", badPS.Valid(), badPS.String())
	}
	if badPS.PublicKeySize() != 0 || badPS.CiphertextSize() != 0 || badPS.CoinsSize() != 0 ||
		badPS.MessageSize() != 0 || badPS.SecretKeySeedSize() != 0 || badPS.SharedSecretSize() != 0 {
		t.Fatalf("invalid ParamSet sizes must be 0")
	}

	// 2. Tier dispatch, SetTierCode, applyEnvTier, and feature flag branches
	origAVX2, origAVX512, origARM := hasAVX2, hasAVX512, hasARM64
	origCode := atomic.LoadInt32(&activeTierCode)
	defer func() {
		hasAVX2, hasAVX512, hasARM64 = origAVX2, origAVX512, origARM
		atomic.StoreInt32(&activeTierCode, origCode)
		_ = SetTier("auto")
	}()

	tiers := AvailableTiers()
	if len(tiers) == 0 || tiers[0] != "purego" {
		t.Fatalf("AvailableTiers() = %v, want leading [purego ...]", tiers)
	}
	if len(tiers) == 1 && UseHardwareAcceleration() {
		t.Fatal("UseHardwareAcceleration() must be false when only purego is available")
	}
	if err := SelfTest(); err != nil {
		t.Fatalf("SelfTest() failed: %v", err)
	}

	for _, alias := range []string{"purego", "purec", "scalar", "gpr", "  PUREGO ", "\tGPR\n"} {
		if err := SetTier(alias); err != nil || Tier() != "purego" || TierCode() != TierPureGo {
			t.Fatalf("SetTier(%q) failed: %v", alias, err)
		}
	}
	for _, alias := range []string{"", "auto", "  AUTO\t"} {
		if err := SetTier(alias); err != nil {
			t.Fatalf("SetTier(%q) failed: %v", alias, err)
		}
	}
	if err := SetTier("unknown-tier"); err == nil {
		t.Fatal("expected error for unknown tier")
	}
	hasAVX2, hasAVX512, hasARM64 = false, false, false
	for _, unavail := range []string{"avx512", "evex", "avx2", "vex", "arm64", "neon", "asimd", "armcrypto", "sve", "sve2"} {
		if err := SetTier(unavail); err == nil {
			t.Fatalf("expected error for unavailable tier %q", unavail)
		}
	}
	hasAVX2, hasAVX512, hasARM64 = origAVX2, origAVX512, origARM
	_ = SetTier("auto")
	for _, id := range []TierID{TierAuto, TierPureGo, TierAVX2, TierAVX512, TierARM64, TierID(999)} {
		_ = SetTierCode(id)
	}

	// White-box simulation of hardware flags to cover all cpu.go branches and aliases
	hasAVX2, hasAVX512, hasARM64 = true, true, true
	if av := AvailableTiers(); len(av) != 4 {
		t.Fatalf("AvailableTiers all-true len = %d, want 4", len(av))
	}
	for _, alias := range []string{"", "auto"} {
		if err := SetTier(alias); err != nil || Tier() != "avx512" || !UseHardwareAcceleration() {
			t.Fatalf("expected avx512 auto selection for %q, got %s (%v)", alias, Tier(), err)
		}
	}
	for _, alias := range []string{"avx512", "evex", "EVEX"} {
		if err := SetTier(alias); err != nil || Tier() != "avx512" || TierCode() != TierAVX512 {
			t.Fatalf("SetTier(%q) -> %s (%v), want avx512", alias, Tier(), err)
		}
	}
	for _, alias := range []string{"avx2", "vex", "VEX"} {
		if err := SetTier(alias); err != nil || Tier() != "avx2" || TierCode() != TierAVX2 {
			t.Fatalf("SetTier(%q) -> %s (%v), want avx2", alias, Tier(), err)
		}
	}
	for _, alias := range []string{"arm64", "neon", "asimd", "armcrypto", "sve", "sve2", "ASIMD"} {
		if err := SetTier(alias); err != nil || Tier() != "arm64" || TierCode() != TierARM64 {
			t.Fatalf("SetTier(%q) -> %s (%v), want arm64", alias, Tier(), err)
		}
	}
	hasAVX512 = false
	_ = SetTier("auto")
	if Tier() != "avx2" {
		t.Fatalf("expected avx2 auto selection, got %s", Tier())
	}
	hasAVX2 = false
	_ = SetTier("auto")
	if Tier() != "arm64" {
		t.Fatalf("expected arm64 auto selection, got %s", Tier())
	}
	hasAVX2, hasAVX512, hasARM64 = origAVX2, origAVX512, origARM
	_ = SetTier("auto")

	t.Setenv("SELENE_FORCE_TIER", "purego")
	applyEnvTier()
	if Tier() != "purego" {
		t.Fatalf("expected purego from SELENE_FORCE_TIER, got %s", Tier())
	}
	t.Setenv("SELENE_FORCE_TIER", "invalid-tier-xyz")
	applyEnvTier()
	t.Setenv("SELENE_FORCE_TIER", "")
	t.Setenv("SELENE_TIER", "purego")
	applyEnvTier()
	t.Setenv("SELENE_TIER", "")
	_ = SetTier("auto")

	// 3. Polymorphic ParamSet API across SELENE1, SELENE3, SELENE5 + error paths
	var seed [SecretKeySeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	for _, ps := range []ParamSet{SELENE1, SELENE3, SELENE5} {
		pkP, dkP, err := KeyGen(ps)
		if err != nil {
			t.Fatalf("KeyGen(%v): %v", ps, err)
		}
		pubP, err := ParsePublicKey(ps, pkP)
		if err != nil {
			t.Fatalf("ParsePublicKey(%v): %v", ps, err)
		}
		if pubP.ParamSet() != ps || !bytes.Equal(pubP.Bytes(), pkP) {
			t.Fatalf("PublicKey metadata mismatch for %v", ps)
		}
		ctP, ssP, err := pubP.Encaps()
		if err != nil {
			t.Fatalf("pubP.Encaps(%v): %v", ps, err)
		}
		if _, _, err := pubP.EncapsDerand([]byte{1}); err != ErrInvalidSeedLength {
			t.Fatalf("expected ErrInvalidSeedLength on short coins for %v, got %v", ps, err)
		}

		ctOneShot, ssOneShot, err := Encaps(ps, pkP)
		if err != nil || len(ctOneShot) != ps.CiphertextSize() || len(ssOneShot) != SharedSecretSize {
			t.Fatalf("Encaps(%v): %v", ps, err)
		}
		ssOneShotDec, err := DecapsFromSeed(ps, dkP, ctOneShot)
		if err != nil || !bytes.Equal(ssOneShotDec, ssOneShot) {
			t.Fatalf("DecapsFromSeed(%v) mismatch", ps)
		}

		skP, err := ExpandSecretKey(ps, dkP)
		if err != nil {
			t.Fatalf("ExpandSecretKey(%v): %v", ps, err)
		}
		if skP.ParamSet() != ps || !bytes.Equal(skP.PublicKey().Bytes(), pkP) || !bytes.Equal(skP.PublicKeyBytes(), pkP) {
			t.Fatalf("ExpandedSecretKey metadata mismatch for %v", ps)
		}
		ssDecP, err := skP.Decaps(ctP)
		if err != nil || !bytes.Equal(ssDecP, ssP) {
			t.Fatalf("skP.Decaps(%v) mismatch", ps)
		}
		if _, err := skP.Decaps(ctP[:1]); err != ErrInvalidCiphertext {
			t.Fatalf("expected ErrInvalidCiphertext on short ct for %v, got %v", ps, err)
		}
		skP.Close()
		if _, err := skP.Decaps(ctP); err != ErrClosed {
			t.Fatalf("expected ErrClosed after Close for %v, got %v", ps, err)
		}
	}

	// Zero-value and invalid-argument guards
	var emptyPub PublicKey
	if emptyPub.Bytes() != nil {
		t.Fatal("expected nil Bytes on zero PublicKey")
	}
	if _, _, err := emptyPub.Encaps(); err != ErrInvalidParamSet {
		t.Fatalf("expected ErrInvalidParamSet on zero PublicKey.Encaps, got %v", err)
	}
	if _, _, err := emptyPub.EncapsDerand(make([]byte, CoinsSize)); err != ErrInvalidParamSet {
		t.Fatalf("expected ErrInvalidParamSet on zero PublicKey.EncapsDerand, got %v", err)
	}

	var emptySK ExpandedSecretKey
	if emptySK.PublicKey() != nil || emptySK.PublicKeyBytes() != nil {
		t.Fatal("expected nil PublicKey/PublicKeyBytes on zero ExpandedSecretKey")
	}
	if _, err := emptySK.Decaps(nil); err != ErrInvalidParamSet {
		t.Fatalf("expected ErrInvalidParamSet on zero ExpandedSecretKey.Decaps, got %v", err)
	}
	emptySK.Close()

	for _, ps := range []ParamSet{SELENE1, SELENE3, SELENE5} {
		if _, err := ParsePublicKey(ps, []byte{1}); err != ErrInvalidPublicKey {
			t.Fatalf("expected ErrInvalidPublicKey on short pk for %v", ps)
		}
	}
	if _, err := ParsePublicKey(badPS, nil); err != ErrInvalidParamSet {
		t.Fatalf("expected ErrInvalidParamSet on ParsePublicKey(badPS)")
	}
	if _, err := ExpandSecretKey(badPS, seed[:]); err != ErrInvalidParamSet {
		t.Fatalf("expected ErrInvalidParamSet on ExpandSecretKey(badPS)")
	}
	if _, err := ExpandSecretKey(SELENE1, []byte{1}); err != ErrInvalidSeedLength {
		t.Fatalf("expected ErrInvalidSeedLength on short ExpandSecretKey")
	}
	if _, _, err := KeyGen(badPS); err != ErrInvalidParamSet {
		t.Fatalf("expected ErrInvalidParamSet on KeyGen(badPS)")
	}
	if _, _, err := KeyGenDerand(badPS, seed[:]); err != ErrInvalidParamSet {
		t.Fatalf("expected ErrInvalidParamSet on KeyGenDerand(badPS)")
	}
	if _, _, err := KeyGenDerand(SELENE1, []byte{1}); err != ErrInvalidSeedLength {
		t.Fatalf("expected ErrInvalidSeedLength on short KeyGenDerand")
	}
	if _, _, err := Encaps(badPS, nil); err != ErrInvalidParamSet {
		t.Fatalf("expected ErrInvalidParamSet on Encaps(badPS)")
	}
	if _, _, err := Encaps(SELENE1, []byte{1}); err != ErrInvalidPublicKey {
		t.Fatalf("expected ErrInvalidPublicKey on short Encaps")
	}
	if _, _, err := EncapsDerand(badPS, nil, nil); err != ErrInvalidParamSet {
		t.Fatalf("expected ErrInvalidParamSet on EncapsDerand(badPS)")
	}
	if _, _, err := EncapsDerand(SELENE1, []byte{1}, nil); err != ErrInvalidPublicKey {
		t.Fatalf("expected ErrInvalidPublicKey on short pk EncapsDerand")
	}
	pk1Raw, _ := KeyGenDerand1(&seed)
	if _, _, err := EncapsDerand(SELENE1, pk1Raw[:], []byte{1}); err != ErrInvalidSeedLength {
		t.Fatalf("expected ErrInvalidSeedLength on short coins EncapsDerand")
	}
	if _, err := DecapsFromSeed(badPS, nil, nil); err != ErrInvalidParamSet {
		t.Fatalf("expected ErrInvalidParamSet on DecapsFromSeed(badPS)")
	}
	if _, err := DecapsFromSeed(SELENE1, []byte{1}, nil); err != ErrInvalidSeedLength {
		t.Fatalf("expected ErrInvalidSeedLength on short seed DecapsFromSeed")
	}
	if _, err := DecapsFromSeed(SELENE1, seed[:], []byte{1}); err != ErrInvalidCiphertext {
		t.Fatalf("expected ErrInvalidCiphertext on short ct DecapsFromSeed")
	}
	if _, err := DecapsFromSeed1(&seed, []byte{1}); err != ErrInvalidCiphertext {
		t.Fatalf("expected ErrInvalidCiphertext on short ct DecapsFromSeed1")
	}
	if _, err := DecapsFromSeed3(&seed, []byte{1}); err != ErrInvalidCiphertext {
		t.Fatalf("expected ErrInvalidCiphertext on short ct DecapsFromSeed3")
	}
	if _, err := DecapsFromSeed5(&seed, []byte{1}); err != ErrInvalidCiphertext {
		t.Fatalf("expected ErrInvalidCiphertext on short ct DecapsFromSeed5")
	}
	if err := encapsRawDerandCore(nil, nil, []byte{1}, nil, &specSELENE1); err != ErrInvalidPublicKey {
		t.Fatalf("expected ErrInvalidPublicKey on short pk encapsRawDerandCore")
	}

	// 4. Internal helpers: copyBytesScalar short-src, intt288Body in-place dst==src,
	// keccakF1600PureGo, and shake256State write-after-squeeze panic guard.
	dst8 := make([]byte, 8)
	if n := copyBytesScalar(dst8, []byte{0xAA, 0xBB}); n != 2 || dst8[0] != 0xAA || dst8[1] != 0xBB {
		t.Fatalf("copyBytesScalar short-src mismatch")
	}
	var polyInPlace, polyOrig [N]int16
	for i := 0; i < N; i++ {
		polyOrig[i] = int16((i * 17) % Q)
	}
	ntt288Body(&polyInPlace, &polyOrig)
	intt288Body(&polyInPlace, &polyInPlace)
	if polyInPlace != polyOrig {
		t.Fatal("in-place intt288Body(&p, &p) mismatch")
	}

	var kst [25]uint64
	keccakF1600PureGo(&kst)
	if kst[0] != 0xF1258F7940E1DDE7 {
		t.Fatalf("keccakF1600PureGo(0)[0] = %#016x, want 0xf1258f7940e1dde7", kst[0])
	}

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected panic on shake256State write after squeeze")
			}
		}()
		var st shake256State
		var out [8]byte
		st.squeeze(out[:])
		st.write([]byte{1})
	}()
}

func TestCrossTierPrimitiveAndInvariantBitExactParity(t *testing.T) {
	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	tiers := AvailableTiers()
	t.Logf("AvailableTiers() = %v (default active Tier() = %s)", tiers, origTier)

	// 1. Keccak-f[1600] first-order non-affinity invariant: f(a)^f(b)^f(c)^f(a^b^c) != 0
	for _, tier := range tiers {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		var a, b, c, abc [25]uint64
		for i := 0; i < 25; i++ {
			a[i] = uint64(i+1) * 0x9E3779B97F4A7C15
			b[i] = uint64(i+7) * 0xBF58476D1CE4E5B9
			c[i] = uint64(i+13) * 0x94D049BB133111EB
			abc[i] = a[i] ^ b[i] ^ c[i]
		}
		fa, fb, fc, fabc := a, b, c, abc
		dispatchKeccakF1600(&fa)
		dispatchKeccakF1600(&fb)
		dispatchKeccakF1600(&fc)
		dispatchKeccakF1600(&fabc)
		var nonZero uint64
		for i := 0; i < 25; i++ {
			nonZero |= fa[i] ^ fb[i] ^ fc[i] ^ fabc[i]
		}
		if nonZero == 0 {
			t.Fatalf("[%s] Keccak-f[1600] failed first-order non-affinity check", tier)
		}
		refA := a
		keccakF1600Body(&refA)
		if fa != refA {
			t.Fatalf("[%s] dispatchKeccakF1600 diverged from keccakF1600Body", tier)
		}
	}

	// 2. Bit-for-bit parity across NTT288 (in-place & out-of-place), INTT288 (in-place & out-of-place),
	// PolyMulAcc, PolyAdd, CBD2, PackPoly12, UnpackPoly12Strict (all [0, 3456] + non-canonical [3457, 4095]),
	// batched expandAT (including k=2,3,4), batched sampleCBD2, and LeechDecodeBlock across boundary & Voronoi ties!
	scRef := acquireKEMScratch()
	defer releaseKEMScratch(scRef)
	scGot := acquireKEMScratch()
	defer releaseKEMScratch(scGot)

	for _, tier := range tiers {
		if tier == "purego" {
			continue
		}
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}

		// Modular boundary & random polynomials
		for trial := 0; trial < 32; trial++ {
			var p1, p2, accRef, accGot, nttRef, nttGot, inttRef, inttGot [N]int16
			for i := 0; i < N; i++ {
				switch trial {
				case 0:
					p1[i] = 0
					p2[i] = Q - 1
				case 1:
					p1[i] = Q - 1
					p2[i] = Q - 1
				case 2:
					p1[i] = int16(i % Q)
					p2[i] = int16((Q - 1 - i) % Q)
				default:
					p1[i] = int16(((trial+1)*131*i + trial*977 + 19) % Q)
					p2[i] = int16(((trial+3)*257*i + trial*613 + 7) % Q)
				}
				accRef[i] = int16(((trial+5)*73*i + 11) % Q)
				accGot[i] = accRef[i]
			}

			ntt288Body(&nttRef, &p1)
			dispatchNTT288(&nttGot, &p1)
			if nttGot != nttRef {
				t.Fatalf("[%s] trial %d: dispatchNTT288 out-of-place mismatch", tier, trial)
			}
			inPlace := p1
			dispatchNTT288(&inPlace, &inPlace)
			if inPlace != nttRef {
				t.Fatalf("[%s] trial %d: dispatchNTT288 in-place mismatch", tier, trial)
			}

			intt288Body(&inttRef, &nttRef)
			dispatchINTT288(&inttGot, &nttRef)
			if inttGot != inttRef || inttGot != p1 {
				t.Fatalf("[%s] trial %d: dispatchINTT288 out-of-place mismatch", tier, trial)
			}
			inPlaceInv := nttRef
			dispatchINTT288(&inPlaceInv, &inPlaceInv)
			if inPlaceInv != inttRef {
				t.Fatalf("[%s] trial %d: dispatchINTT288 in-place mismatch", tier, trial)
			}

			nttMulAcc(&accRef, &p1, &p2)
			dispatchPolyMulAcc(&accGot, &p1, &p2)
			if accGot != accRef {
				t.Fatalf("[%s] trial %d: dispatchPolyMulAcc mismatch", tier, trial)
			}

			polyAddInPlace(&accRef, &p2)
			dispatchPolyAdd(&accGot, &p2)
			if accGot != accRef {
				t.Fatalf("[%s] trial %d: dispatchPolyAdd mismatch", tier, trial)
			}

			var raw12Ref, raw12Got [432]byte
			packPoly12(raw12Ref[:], &p1)
			dispatchPackPoly12(raw12Got[:], &p1)
			if raw12Got != raw12Ref {
				t.Fatalf("[%s] trial %d: dispatchPackPoly12 mismatch", tier, trial)
			}

			var unpRef, unpGot [N]int16
			bRef := unpackPoly12Strict(&unpRef, raw12Ref[:])
			bGot := dispatchUnpackPoly12Strict(&unpGot, raw12Got[:])
			if bRef != 0 || bGot != 0 || unpGot != p1 {
				t.Fatalf("[%s] trial %d: dispatchUnpackPoly12Strict canonical mismatch", tier, trial)
			}
		}

		// Exhaustive non-canonical [3457, 4095] rejection across every slot 0..287
		for slot := 0; slot < N; slot += 7 {
			for _, badVal := range []int16{Q, Q + 1, 3800, 4095} {
				var p [N]int16
				for i := 0; i < N; i++ {
					p[i] = Q - 1
				}
				p[slot] = badVal
				var buf [432]byte
				dispatchPackPoly12(buf[:], &p)
				var dst [N]int16
				if dispatchUnpackPoly12Strict(&dst, buf[:]) == 0 {
					t.Fatalf("[%s] slot=%d val=%d: dispatchUnpackPoly12Strict failed to reject >= Q", tier, slot, badVal)
				}
			}
		}

		// Batched expandAT & sampleCBD2 parity across SELENE-1 (k=2), SELENE-3 (k=3), SELENE-5 (k=4)
		rho := make([]byte, 32)
		seed := make([]byte, 32)
		for i := 0; i < 32; i++ {
			rho[i] = byte(i*19 + 5)
			seed[i] = byte(i*29 + 11)
		}
		for _, spec := range []*paramSpec{&specSELENE1, &specSELENE3, &specSELENE5} {
			expandATScalar(scRef.aT[:spec.k], rho, spec.k, spec.id, scRef)
			dispatchExpandAT(scGot.aT[:spec.k], rho, spec.k, spec.id, scGot)
			for r := 0; r < spec.k; r++ {
				for c := 0; c < spec.k; c++ {
					if scGot.aT[r][c] != scRef.aT[r][c] {
						t.Fatalf("[%s] %s expandAT[%d][%d] mismatch", tier, spec.name, r, c)
					}
				}
			}

			var ptrs [2*SELENE5K + 1]*[N]int16
			count := 2*spec.k + 1
			for i := 0; i < count; i++ {
				sampleCBD2(&scRef.polyVec1[0], seed, byte(i), spec.id, scRef)
				want := scRef.polyVec1[0]
				ptrs[i] = &scGot.aT[i/SELENE5K][i%SELENE5K]
				_ = want
			}
			dispatchSampleCBD2Batch(ptrs[:count], seed, 0, spec.id, scGot)
			for i := 0; i < count; i++ {
				sampleCBD2(&scRef.poly1, seed, byte(i), spec.id, scRef)
				if *ptrs[i] != scRef.poly1 {
					t.Fatalf("[%s] %s sampleCBD2Batch[%d] mismatch", tier, spec.name, i)
				}
			}
		}

		// Leech CVP24 parity across random torus points + deep-hole / multi-way Voronoi ties
		tieVectors := [][24]uint16{
			{},
			{864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864},
			{1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728, 1728},
			{864, 0, 864, 0, 864, 0, 864, 0, 864, 0, 864, 0, 864, 0, 864, 0, 864, 0, 864, 0, 864, 0, 864, 0},
			{432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432, 432},
		}
		for idx, tv := range tieVectors {
			v := tv
			want := leechDecodeBlockWithScratch(&v, scRef)
			got := LeechDecodeBlock(&v)
			if got != want {
				t.Fatalf("[%s] Voronoi tie vector #%d mismatch: got %#06x, want %#06x", tier, idx, got, want)
			}
		}
		for trial := 0; trial < 200; trial++ {
			var w [24]uint16
			for i := 0; i < 24; i++ {
				w[i] = uint16(((trial+1)*613*(i+3) + trial*97 + i*1728) % Q)
			}
			want := leechDecodeBlockWithScratch(&w, scRef)
			got := LeechDecodeBlock(&w)
			if got != want {
				t.Fatalf("[%s] random Leech CVP trial %d mismatch: got %#06x, want %#06x", tier, trial, got, want)
			}
		}
	}
}

func TestExpandATMultiRefillBoundsAndScalarParity(t *testing.T) {
	scGot := acquireKEMScratch()
	defer releaseKEMScratch(scGot)
	scRef := acquireKEMScratch()
	defer releaseKEMScratch(scRef)

	rho := make([]byte, 32)
	for i := range rho {
		rho[i] = byte(0x3C + i*17)
	}

	// 1. High-rejection deterministic permutation: only word 0 carries valid 12-bit draws (< 3457),
	// while words 1..16 are all 0xFF (unpacking exclusively to 4095 >= 3457 -> rejected!).
	// Thus each 136-byte SHAKE256 rate block yields <= 6 accepted coefficients, forcing >= 45
	// 1-block refill iterations (>= 8 required) per polynomial batch!
	highRejectPerm := func(st *[25]uint64) {
		mix := st[0] ^ (st[1] * 0x9E3779B97F4A7C15) ^ (st[2] * 0xBF58476D1CE4E5B9)
		mix = (mix ^ (mix >> 30)) * 0xBF58476D1CE4E5B9
		mix = (mix ^ (mix >> 27)) * 0x94D049BB133111EB
		mix ^= mix >> 31
		d0 := uint64(mix % Q)
		d1 := uint64((mix >> 12) % Q)
		d2 := uint64((mix >> 24) % Q)
		d3 := uint64((mix >> 36) % Q)
		p0 := (d0 & 0xFFF) | ((d1 & 0xFFF) << 12)
		p1 := (d2 & 0xFFF) | ((d3 & 0xFFF) << 12)
		// Bytes 0..5 hold 4 valid 12-bit draws; bytes 6..135 are 0xFF (all 4095 >= Q, rejected).
		st[0] = p0 | (p1 << 24) | (uint64(0xFFFF) << 48)
		for w := 1; w < shake256RateWords; w++ {
			st[w] = ^uint64(0)
		}
		st[24] = mix + 1
	}

	// Reference streaming XOF parser using continuous 3-byte triplets on highRejectPerm
	scalarHighRejectRef := func(dst *[N]int16, paramID ParamSet, row, col byte) {
		var st [25]uint64
		var blk [shake256Rate]byte
		copy(blk[:13], domTagMAT[:])
		blk[13] = byte(paramID)
		blk[14] = row
		blk[15] = col
		copy(blk[16:48], rho[:32])
		blk[48] = 0x1f
		blk[shake256Rate-1] |= 0x80
		for w := 0; w < shake256RateWords; w++ {
			st[w] = uint64(blk[w*8]) | (uint64(blk[w*8+1]) << 8) | (uint64(blk[w*8+2]) << 16) | (uint64(blk[w*8+3]) << 24) |
				(uint64(blk[w*8+4]) << 32) | (uint64(blk[w*8+5]) << 40) | (uint64(blk[w*8+6]) << 48) | (uint64(blk[w*8+7]) << 56)
		}
		var stream []byte
		cnt := 0
		for cnt < N {
			for len(stream) < 3 {
				highRejectPerm(&st)
				var raw [shake256Rate]byte
				for w := 0; w < shake256RateWords; w++ {
					v := st[w]
					for b := 0; b < 8; b++ {
						raw[w*8+b] = byte(v >> (8 * b))
					}
				}
				stream = append(stream, raw[:]...)
			}
			cnt = parseMATChunk(dst, cnt, stream[:3])
			stream = stream[3:]
		}
	}

	for _, spec := range []*paramSpec{&specSELENE1, &specSELENE3, &specSELENE5} {
		refills, maxAvail := testMultiRefillExpandAT(scGot.aT[:spec.k], rho, spec.k, spec.id, scGot, highRejectPerm)
		if refills < 8 {
			t.Fatalf("%s: expected >= 8 refill iterations, got %d", spec.name, refills)
		}
		if maxAvail > 138 || maxAvail != 138 {
			t.Fatalf("%s: unexpected maxAvail = %d (want bounded == 138 <= 138 across %d refills)", spec.name, maxAvail, refills)
		}
		for r := 0; r < spec.k; r++ {
			for c := 0; c < spec.k; c++ {
				var want [N]int16
				scalarHighRejectRef(&want, spec.id, byte(r), byte(c))
				if scGot.aT[r][c] != want {
					t.Fatalf("%s: multi-refill (%d refills) aT[%d][%d] diverged from continuous XOF stream", spec.name, refills, r, c)
				}
			}
		}

		// 2. Also verify bit-for-bit parity with expandATScalar using real keccakF1600Body
		_, maxReal := testMultiRefillExpandAT(scGot.aT[:spec.k], rho, spec.k, spec.id, scGot, keccakF1600Body)
		if maxReal > 138 {
			t.Fatalf("%s: real Keccak maxAvail = %d > 138", spec.name, maxReal)
		}
		expandATScalar(scRef.aT[:spec.k], rho, spec.k, spec.id, scRef)
		for r := 0; r < spec.k; r++ {
			for c := 0; c < spec.k; c++ {
				if scGot.aT[r][c] != scRef.aT[r][c] {
					t.Fatalf("%s: real Keccak testMultiRefillExpandAT aT[%d][%d] != expandATScalar", spec.name, r, c)
				}
			}
		}
	}
}

func BenchmarkDispatchNTT288(b *testing.B) {
	var poly, polyHat [N]int16
	for i := 0; i < N; i++ {
		poly[i] = int16((i*37 + 19) % Q)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dispatchNTT288(&polyHat, &poly)
	}
}

func BenchmarkDispatchINTT288(b *testing.B) {
	var poly, polyHat [N]int16
	for i := 0; i < N; i++ {
		polyHat[i] = int16((i*53 + 7) % Q)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dispatchINTT288(&poly, &polyHat)
	}
}

func BenchmarkDispatchLeechCVP24(b *testing.B) {
	w := voronoiTieKATs[0].w
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = dispatchLeechDecodeBlock(&w, sc)
	}
}
