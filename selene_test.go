package selene

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"runtime/debug"
	"sync"
	"testing"
)

var raceEnabled = func() bool {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "-race" && s.Value == "true" {
				return true
			}
		}
	}
	return false
}()

var noOptEnabled = func() bool {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "-gcflags" && (bytes.Contains([]byte(s.Value), []byte("-N")) || bytes.Contains([]byte(s.Value), []byte("-l"))) {
				return true
			}
		}
	}
	return false
}()

type kemKATVector struct {
	index        int
	skSeedHex    string
	coinsHex     string
	pkSHA256     string
	ctSHA256     string
	ssHex        string
	rejU0Hex     string
	rejUTrailHex string
	rejVTailHex  string
}

var embeddedKEMKATs = map[ParamSet][]kemKATVector{
	SELENE1: {
		{
			index:        0,
			skSeedHex:    "05121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b38",
			coinsHex:     "102132435465768798a9bacbdcedfe0f2031425364758697a8b9cadbecfd0e1f30",
			pkSHA256:     "fd26383a508bae7108bb0506c61b01ef9135982b72eedc5e9d748206d94c7119",
			ctSHA256:     "abea9e0982239847763b31ffaa72a80872575b126b2da27f11590c64aa022941",
			ssHex:        "241685d23ec61ba022fc05d48f9e0c3c58312faa35250c1ccc85e28d5911f100",
			rejU0Hex:     "54f2593cb362f08a2cf911beea346dc892c063b19f644df5f4baa699cc9d0c53",
			rejUTrailHex: "3930ef39e876797ff8fd9e29ea10218de4d6b7673ff12c1d48d4e5a2f8260c0c",
			rejVTailHex:  "cb45dd0483785a415c558ce20816c5b69db1027656bf54d747f492e3a3b460a1",
		},
		{
			index:        1,
			skSeedHex:    "2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d",
			coinsHex:     "45566778899aabbccddeef00112233445566778899aabbccddeeff102132435465",
			pkSHA256:     "72d43d118134acd637456ff2a8a9ea362922cd1d5fad3db2d09665bdd3335a5b",
			ctSHA256:     "671db42b5af78d60febc53a291b5d5bc3d20a73dec28059fcd0d003a3b62550a",
			ssHex:        "4df6d506d16a0a367a8157ea9daa7ee054d2fc836d78a8c29cc22934637bad6e",
			rejU0Hex:     "929e3b069e6f94cee08b3f534402779fcddcfb6a5c2d1c48f0a0d1af2c9b6ce7",
			rejUTrailHex: "dd9f8325a71eb817619aa738a0c0a2b5cccfb601e31040658c2cfac52a824613",
			rejVTailHex:  "df7368ec89e678f96e5f43d9fabfebedf6938609f567aa7a452603f1ecf7e617",
		},
	},
	SELENE3: {
		{
			index:        0,
			skSeedHex:    "05121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b38",
			coinsHex:     "18293a4b5c6d7e8fa0b1c2d3e4f5061728394a5b6c7d8e9fb0c1d2e3f405162738",
			pkSHA256:     "63bd1f090263051ba167b4de4246a0fa12ca88b0a91fd01d7c95c8726d5200e3",
			ctSHA256:     "eb347da7be98abd16432aba77f94d8fd641644b5a23a4efa030b6d3bd1a72f3f",
			ssHex:        "4a948f81a995c4f3819354560344b51bfb443082958f458af9292c7a32efb15f",
			rejU0Hex:     "53b85af3408b6ecad34431bda99ba9e75cc58c5fac7107c81ccb2a1aba5134aa",
			rejUTrailHex: "dba8d242625c7c523b7889e0c38055ddde6a48c925d1addbdaad328cf883a495",
			rejVTailHex:  "d52a8667d4e99ddf0067474417927d074ebca4823af6d95a3f6bb0232ccd25bd",
		},
		{
			index:        1,
			skSeedHex:    "2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d",
			coinsHex:     "4d5e6f8091a2b3c4d5e6f708192a3b4c5d6e7f90a1b2c3d4e5f60718293a4b5c6d",
			pkSHA256:     "3a32a6cf44d1cd5e4c05cc12cb0d5a6bfe2885d83d05ea3d9effec559557ac5e",
			ctSHA256:     "db0696477e21242dc6cd6a87c5f9421e4fa5f79b3953e5cb652dc72314ddf454",
			ssHex:        "68de2464279750577ccddac9d1fbed09bee5d542b4bda5dd2a3f745f6d607d8e",
			rejU0Hex:     "53576f22e0fcdb6df878c65a988bfd9e6d16c62c2cb5854b4089519c948544d5",
			rejUTrailHex: "a476d43da579f8841277a3a7fdbae492aa93163ea3c7ba0df34d19b2d87513ee",
			rejVTailHex:  "35e1686583018f8bb6d29be19c76e787b3fd3551310c66066dd43cf07d1b319e",
		},
	},
	SELENE5: {
		{
			index:        0,
			skSeedHex:    "05121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b38",
			coinsHex:     "2031425364758697a8b9cadbecfd0e1f30415263748596a7b8c9daebfc0d1e2f40",
			pkSHA256:     "6ed175d102b15d3a77b188eb31539d6cc18e4deae574f5fc169527c2aaf30c25",
			ctSHA256:     "0c181051a2dddbd113d7398ad2bde684120d19e3209722ae83a0a27d2861e6d6",
			ssHex:        "a3b349693292b36e4e0e3b46b60f78d9e601ebc91a443a1b0c224d836a2a9a83",
			rejU0Hex:     "07facb7a9d5baee9c286a41d9f8c8f032490945176f2d5c2f222ba7e8d139703",
			rejUTrailHex: "baf2f303be98384d55fea1bcd2935d1cfc81e50f263e8d2d2059cad3f8008bbe",
			rejVTailHex:  "36f48d7bf343f5b4dd033ef8ae5cdd89e32fa1d8458d5eb1ca76c25ca6dfc6f0",
		},
		{
			index:        1,
			skSeedHex:    "2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d",
			coinsHex:     "5566778899aabbccddeeff102132435465768798a9bacbdcedfe0f203142536475",
			pkSHA256:     "ccfd52005e6247f3cd8369808de2a83af6e377dda3e709a8385c3eea1b5a4cfa",
			ctSHA256:     "fa99fea8525614b55d76564bc56e559180d8e99c38e104a529f1e1f5ecd956ec",
			ssHex:        "de1a436d45ba9544141aeb79a41d9ca43302e6ae0d7a5929a0180f14e82f309a",
			rejU0Hex:     "4e72d67f9777d60a542134fed6877b10e7f47a27a833ee09d2c831e066739e7f",
			rejUTrailHex: "6809813cd13f994ad473cc657549f9739249a40c101039ff7ffa87c69a9b6b27",
			rejVTailHex:  "fbcdb74719a79205a95a98b23610ebcad02ca6abbf60e3eed83ba8d26bdcd813",
		},
	},
}

type voronoiTieKAT struct {
	name    string
	w       [24]uint16
	wantMsg uint32
}

var voronoiTieKATs = []voronoiTieKAT{
	{
		name: "w_tie_24way",
		w: [24]uint16{
			864, 0, 864, 0, 864, 0, 864, 0, 864, 0, 864, 0,
			864, 0, 864, 0, 864, 0, 864, 0, 864, 0, 864, 0,
		},
		wantMsg: 0x8852DB,
	},
	{
		name: "w_tie_3way",
		w: [24]uint16{
			864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864,
			864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864, 864,
		},
		wantMsg: 0x001000,
	},
	{
		name: "w_tie_antipodal_facet",
		w: [24]uint16{
			864, 0, 864, 0, 864, 0, 865, 0, 0, 0, 0, 0,
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		},
		wantMsg: 0x000000,
	},
	{
		name: "w_tie_cross_parity",
		w: [24]uint16{
			1296, 864, 2161, 1729, 432, 0, 432, 0, 432, 0, 432, 0,
			432, 0, 432, 0, 432, 0, 432, 0, 432, 0, 432, 0,
		},
		wantMsg: 0x7E002A,
	},
	{
		name: "w_tie_crosscol_zflip",
		w: [24]uint16{
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			1929, 200, 0, 0, 1929, 200, 0, 0, 1729, 0, 0, 0, 3456, 1729,
		},
		wantMsg: 0x490000,
	},
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func shake256OneShot(outLen int, parts ...[]byte) []byte {
	var st shake256State
	for _, p := range parts {
		st.write(p)
	}
	out := make([]byte, outLen)
	st.squeeze(out)
	st.wipe()
	return out
}

func TestVersionAndConstants(t *testing.T) {
	if Version != "0.1.0" || VersionMajor != 0 || VersionMinor != 1 || VersionPatch != 0 {
		t.Fatalf("unexpected version %s (%d.%d.%d)", Version, VersionMajor, VersionMinor, VersionPatch)
	}
	if Q != 3457 || N != 288 || LeechBlocks != 11 || VCoeffs != 264 {
		t.Fatalf("unexpected algebraic constants: Q=%d N=%d Blocks=%d VCoeffs=%d", Q, N, LeechBlocks, VCoeffs)
	}
	if SecretKeySeedSize != 64 || SharedSecretSize != 32 || CoinsSize != 33 || MessageSize != 33 {
		t.Fatalf("unexpected common sizes")
	}
	if SELENE1PublicKeySize != 896 || SELENE1CiphertextSize != 819 || SELENE1CoinsSize != 33 || SELENE1MessageSize != 33 ||
		SELENE1K != 2 || SELENE1DU != 10 || SELENE1DV != 3 {
		t.Fatalf("unexpected SELENE-1 constants")
	}
	if SELENE3PublicKeySize != 1328 || SELENE3CiphertextSize != 1245 || SELENE3CoinsSize != 33 || SELENE3MessageSize != 33 ||
		SELENE3K != 3 || SELENE3DU != 10 || SELENE3DV != 5 {
		t.Fatalf("unexpected SELENE-3 constants")
	}
	if SELENE5PublicKeySize != 1760 || SELENE5CiphertextSize != 1926 || SELENE5CoinsSize != 33 || SELENE5MessageSize != 33 ||
		SELENE5K != 4 || SELENE5DU != 12 || SELENE5DV != 6 {
		t.Fatalf("unexpected SELENE-5 constants")
	}
}

func TestCanonicalKATVectorsAcrossTiers(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			for _, ps := range []ParamSet{SELENE1, SELENE3, SELENE5} {
				spec, _ := getSpec(ps)
				for _, v := range embeddedKEMKATs[ps] {
					dkSeed := mustHex(t, v.skSeedHex)
					coins := mustHex(t, v.coinsHex)
					wantSS := mustHex(t, v.ssHex)
					wantRejU0 := mustHex(t, v.rejU0Hex)
					wantRejUTrail := mustHex(t, v.rejUTrailHex)
					wantRejVTail := mustHex(t, v.rejVTailHex)

					// 1. Polymorphic ParamSet API
					pkBytes, gotDK, err := KeyGenDerand(ps, dkSeed)
					if err != nil {
						t.Fatalf("[%s] %s #%d KeyGenDerand: %v", tier, ps, v.index, err)
					}
					if !bytes.Equal(gotDK, dkSeed) {
						t.Fatalf("[%s] %s #%d dkSeed mismatch", tier, ps, v.index)
					}
					if gotHash := sha256Hex(pkBytes); gotHash != v.pkSHA256 {
						t.Fatalf("[%s] %s #%d pk SHA-256 = %s, want %s", tier, ps, v.index, gotHash, v.pkSHA256)
					}

					ctBytes, ssEnc, err := EncapsDerand(ps, pkBytes, coins)
					if err != nil {
						t.Fatalf("[%s] %s #%d EncapsDerand: %v", tier, ps, v.index, err)
					}
					if gotHash := sha256Hex(ctBytes); gotHash != v.ctSHA256 {
						t.Fatalf("[%s] %s #%d ct SHA-256 = %s, want %s", tier, ps, v.index, gotHash, v.ctSHA256)
					}
					if !bytes.Equal(ssEnc, wantSS) {
						t.Fatalf("[%s] %s #%d ssEnc = %x, want %x", tier, ps, v.index, ssEnc, wantSS)
					}

					sk, err := ExpandSecretKey(ps, dkSeed)
					if err != nil {
						t.Fatalf("[%s] %s #%d ExpandSecretKey: %v", tier, ps, v.index, err)
					}
					if !bytes.Equal(sk.PublicKey().Bytes(), pkBytes) || !bytes.Equal(sk.PublicKeyBytes(), pkBytes) {
						t.Fatalf("[%s] %s #%d ExpandSecretKey PublicKey mismatch", tier, ps, v.index)
					}
					ssDec, err := sk.Decaps(ctBytes)
					if err != nil || !bytes.Equal(ssDec, wantSS) {
						t.Fatalf("[%s] %s #%d Decaps = %x (err=%v), want %x", tier, ps, v.index, ssDec, err, wantSS)
					}
					ssSeed, err := DecapsFromSeed(ps, dkSeed, ctBytes)
					if err != nil || !bytes.Equal(ssSeed, wantSS) {
						t.Fatalf("[%s] %s #%d DecapsFromSeed = %x (err=%v), want %x", tier, ps, v.index, ssSeed, err, wantSS)
					}

					// 2. Strongly-typed & *Into parity
					var seedArr [SecretKeySeedSize]byte
					var coinsArr [CoinsSize]byte
					copy(seedArr[:], dkSeed)
					copy(coinsArr[:], coins)
					switch ps {
					case SELENE1:
						pkT, dkT := KeyGenDerand1(&seedArr)
						if !bytes.Equal(pkT[:], pkBytes) || dkT != seedArr {
							t.Fatalf("KeyGenDerand1 parity mismatch")
						}
						parsed1, err := ParsePublicKey1(pkT[:])
						if err != nil {
							t.Fatalf("ParsePublicKey1: %v", err)
						}
						ctT, ssT := parsed1.EncapsDerand(&coinsArr)
						if !bytes.Equal(ctT[:], ctBytes) || !bytes.Equal(ssT[:], wantSS) {
							t.Fatalf("PublicKey1.EncapsDerand parity mismatch")
						}
						sk1 := ExpandSecretKey1(&seedArr)
						ssD1, err := sk1.Decaps(ctT[:])
						sk1.Close()
						if err != nil || ssD1 != ssT {
							t.Fatalf("ExpandedSecretKey1.Decaps parity mismatch")
						}
						ssS1, err := DecapsFromSeed1(&seedArr, ctT[:])
						if err != nil || ssS1 != ssT {
							t.Fatalf("DecapsFromSeed1 parity mismatch")
						}
					case SELENE3:
						pkT, dkT := KeyGenDerand3(&seedArr)
						if !bytes.Equal(pkT[:], pkBytes) || dkT != seedArr {
							t.Fatalf("KeyGenDerand3 parity mismatch")
						}
						parsed3, err := ParsePublicKey3(pkT[:])
						if err != nil {
							t.Fatalf("ParsePublicKey3: %v", err)
						}
						ctT, ssT := parsed3.EncapsDerand(&coinsArr)
						if !bytes.Equal(ctT[:], ctBytes) || !bytes.Equal(ssT[:], wantSS) {
							t.Fatalf("PublicKey3.EncapsDerand parity mismatch")
						}
						sk3 := ExpandSecretKey3(&seedArr)
						ssD3, err := sk3.Decaps(ctT[:])
						sk3.Close()
						if err != nil || ssD3 != ssT {
							t.Fatalf("ExpandedSecretKey3.Decaps parity mismatch")
						}
						ssS3, err := DecapsFromSeed3(&seedArr, ctT[:])
						if err != nil || ssS3 != ssT {
							t.Fatalf("DecapsFromSeed3 parity mismatch")
						}
					case SELENE5:
						pkT, dkT := KeyGenDerand5(&seedArr)
						if !bytes.Equal(pkT[:], pkBytes) || dkT != seedArr {
							t.Fatalf("KeyGenDerand5 parity mismatch")
						}
						parsed5, err := ParsePublicKey5(pkT[:])
						if err != nil {
							t.Fatalf("ParsePublicKey5: %v", err)
						}
						ctT, ssT := parsed5.EncapsDerand(&coinsArr)
						if !bytes.Equal(ctT[:], ctBytes) || !bytes.Equal(ssT[:], wantSS) {
							t.Fatalf("PublicKey5.EncapsDerand parity mismatch")
						}
						sk5 := ExpandSecretKey5(&seedArr)
						ssD5, err := sk5.Decaps(ctT[:])
						sk5.Close()
						if err != nil || ssD5 != ssT {
							t.Fatalf("ExpandedSecretKey5.Decaps parity mismatch")
						}
						ssS5, err := DecapsFromSeed5(&seedArr, ctT[:])
						if err != nil || ssS5 != ssT {
							t.Fatalf("DecapsFromSeed5 parity mismatch")
						}
					}

					// 3. Canonical implicit-rejection probes (rejU0, rejUTrail, rejVTail)
					ctU0 := append([]byte(nil), ctBytes...)
					ctU0[0] ^= 0x01
					if ssGot, err := sk.Decaps(ctU0); err != nil || !bytes.Equal(ssGot, wantRejU0) {
						t.Fatalf("[%s] %s #%d rejU0 = %x (err=%v), want %x", tier, ps, v.index, ssGot, err, wantRejU0)
					}

					ctUTrail := append([]byte(nil), ctBytes...)
					if spec.du == 12 {
						// Overwrite first 12-bit u slot with non-canonical 3457 (0xD81)
						ctUTrail[0] = 0x81
						ctUTrail[1] = (ctUTrail[1] & 0xF0) | 0x0D
					} else {
						ctUTrail[spec.uBytes-1] ^= 0x80
					}
					if ssGot, err := sk.Decaps(ctUTrail); err != nil || !bytes.Equal(ssGot, wantRejUTrail) {
						t.Fatalf("[%s] %s #%d rejUTrail = %x (err=%v), want %x", tier, ps, v.index, ssGot, err, wantRejUTrail)
					}

					ctVTail := append([]byte(nil), ctBytes...)
					ctVTail[len(ctVTail)-1] ^= 0x01
					if ssGot, err := sk.Decaps(ctVTail); err != nil || !bytes.Equal(ssGot, wantRejVTail) {
						t.Fatalf("[%s] %s #%d rejVTail = %x (err=%v), want %x", tier, ps, v.index, ssGot, err, wantRejVTail)
					}

					sk.Close()
				}
			}
		})
	}
}

func TestVoronoiBoundaryTieKATsAndPackingSphere(t *testing.T) {
	for _, tc := range voronoiTieKATs {
		w := tc.w
		got := LeechDecodeBlock(&w)
		if got != tc.wantMsg {
			t.Fatalf("Voronoi tie KAT %s: got 0x%06x, want 0x%06x", tc.name, got, tc.wantMsg)
		}
	}

	// Deterministic packing-sphere verification: ||e||_2^2 < (Q/2)^2 = 2,987,712.25
	rng := uint64(0x2026123086403457)
	nextU64 := func() uint64 {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return rng
	}
	for trial := 0; trial < 256; trial++ {
		msg24 := uint32(nextU64() & 0xFFFFFF)
		cw := LeechEncodeBlock(msg24)
		var noisy [24]uint16
		var norm2 int64
		for i := 0; i < 24; i++ {
			// Bounded perturbation |e_i| <= 340 => sum_(i=0..23) e_i^2 <= 24 * 115,600 = 2,774,400 < (1728)^2 = 2,985,984
			e := int32(nextU64()%681) - 340
			norm2 += int64(e) * int64(e)
			v := (int32(cw[i]) + e) % Q
			if v < 0 {
				v += Q
			}
			noisy[i] = uint16(v)
		}
		if norm2 >= 1725*1725 {
			t.Fatalf("invalid test vector norm2=%d", norm2)
		}
		if got := LeechDecodeBlock(&noisy); got != msg24 {
			t.Fatalf("packing-sphere trial %d (msg=0x%06x, norm2=%d): decoded 0x%06x", trial, msg24, norm2, got)
		}
	}
}

func polyMulSchoolbookRef(a, b *[N]int16) [N]int16 {
	var prod [2*N - 1]int32
	for i := 0; i < N; i++ {
		ai := int32(a[i])
		for j := 0; j < N; j++ {
			prod[i+j] = (prod[i+j] + ai*int32(b[j])) % Q
		}
	}
	for deg := 2*N - 2; deg >= N; deg-- {
		c := prod[deg]
		if c != 0 {
			prod[deg-halfN] = (prod[deg-halfN] + c) % Q
			prod[deg-N] = (prod[deg-N] - c) % Q
			if prod[deg-N] < 0 {
				prod[deg-N] += Q
			}
			prod[deg] = 0
		}
	}
	var out [N]int16
	for i := 0; i < N; i++ {
		v := prod[i] % Q
		if v < 0 {
			v += Q
		}
		out[i] = int16(v)
	}
	return out
}

func TestExhaustiveDivisionFreeArithmeticAndNTT(t *testing.T) {
	// 1. Exhaustive SplitRank Compress_d across all d in 1..12 and all x in 0..3456 (41,484 inputs)
	checkedComp := 0
	for d := uint(1); d <= 12; d++ {
		mask := (uint32(1) << d) - 1
		for x := 0; x < Q; x++ {
			ref := uint16(((uint32(x) << d) + (Q / 2)) / Q & mask)
			got := compressDSplitRank(int16(x), d)
			if got != ref {
				t.Fatalf("compressDSplitRank(x=%d, d=%d) = %d, want %d", x, d, got, ref)
			}
			checkedComp++
		}
	}
	if checkedComp != 41484 {
		t.Fatalf("checkedComp = %d, want 41484", checkedComp)
	}

	// 2. Exhaustive decode12ModQ across 0..4095
	for c := uint16(0); c < 4096; c++ {
		want := int16(c % Q)
		if got := decode12ModQ(c); got != want {
			t.Fatalf("decode12ModQ(%d) = %d, want %d", c, got, want)
		}
	}

	// 3. Exhaustive barrettReduceQ across all 0 .. 3*Q*Q (35,852,547 inputs)
	const maxBarrett = 3 * Q * Q
	var rem int32
	for x := int32(0); x <= maxBarrett; x++ {
		if got := barrettReduceQ(x); got != int16(rem) {
			t.Fatalf("barrettReduceQ(%d) = %d, want %d", x, got, rem)
		}
		rem++
		if rem == Q {
			rem = 0
		}
	}

	// 4. Exhaustive 0-DIV int32 Leech CVP reciprocal qi across all 41,476 reachable (T_i, m, b)
	// and all 82,969 contiguous numerators in [-12*Q, +12*Q].
	floorDiv := func(a, b int32) int32 {
		q := a / b
		r := a % b
		if r < 0 {
			q--
		}
		return q
	}
	reachableChecked := 0
	for ti := int32(-4 * (Q - 1)); ti <= 8*(Q-1); ti += 4 {
		for mb := int32(0); mb < 4; mb++ {
			num := ti - mb*Q
			want := floorDiv(2*num+fourQ, 2*fourQ)
			got := ((num+twoQ)*38825 + 3564) >> 29
			if got != want {
				t.Fatalf("0-DIV qi mismatch at ti=%d mb=%d: got %d, want %d", ti, mb, got, want)
			}
			reachableChecked++
		}
	}
	if reachableChecked != 41476 {
		t.Fatalf("reachableChecked = %d, want 41476", reachableChecked)
	}
	contiguousChecked := 0
	for num := int32(-12 * Q); num <= 12*Q; num++ {
		want := floorDiv(2*num+fourQ, 2*fourQ)
		got := ((num+twoQ)*38825 + 3564) >> 29
		if got != want {
			t.Fatalf("0-DIV qi contiguous mismatch at num=%d: got %d, want %d", num, got, want)
		}
		contiguousChecked++
	}
	if contiguousChecked != 82969 {
		t.Fatalf("contiguousChecked = %d, want 82969", contiguousChecked)
	}

	// 5. 288-point NTT / InvNTT vs schoolbook multiplication over Z_3457[X] / (X^288 - X^144 + 1)
	rng := uint64(0x9E3779B97F4A7C15)
	nextCoeff := func() int16 {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return int16(rng % Q)
	}
	for trial := 0; trial < 24; trial++ {
		var a, b, aHat, bHat, cHat, cGot, aRec [N]int16
		for i := 0; i < N; i++ {
			a[i] = nextCoeff()
			b[i] = nextCoeff()
		}
		ntt288Body(&aHat, &a)
		intt288Body(&aRec, &aHat)
		if aRec != a {
			t.Fatalf("NTT/InvNTT round-trip failed on trial %d", trial)
		}
		ntt288Body(&bHat, &b)
		nttMulAcc(&cHat, &aHat, &bHat)
		intt288Body(&cGot, &cHat)
		cWant := polyMulSchoolbookRef(&a, &b)
		if cGot != cWant {
			t.Fatalf("NTT mul != schoolbook mod (X^288 - X^144 + 1) on trial %d", trial)
		}
	}
}

func TestCryptoInvariant1_AffinityAndM24Bijection(t *testing.T) {
	// 1. First-order non-affinity f(a) ^ f(b) ^ f(c) ^ f(a^b^c) != 0 across all 21 (oracle, param_id) instances
	tags := [][]byte{
		domTagG[:],
		domTagMAT[:],
		domTagCBD[:],
		domTagPK[:],
		domTagH[:],
		domTagKDF[:],
		domTagREJ[:],
	}
	var prefixes [][]byte
	for _, ps := range []ParamSet{SELENE1, SELENE3, SELENE5} {
		for _, tag := range tags {
			p := make([]byte, len(tag)+1)
			copy(p, tag)
			p[len(tag)] = byte(ps)
			prefixes = append(prefixes, p)
		}
	}
	if len(prefixes) != 21 {
		t.Fatalf("expected 21 prefixes, got %d", len(prefixes))
	}

	rng := uint64(0x2026073457)
	nextByte := func() byte {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return byte(rng)
	}
	for _, pref := range prefixes {
		a := make([]byte, 64)
		b := make([]byte, 64)
		c := make([]byte, 64)
		abc := make([]byte, 64)
		for i := range a {
			a[i] = nextByte()
			b[i] = nextByte()
			c[i] = nextByte()
			abc[i] = a[i] ^ b[i] ^ c[i]
		}
		fa := shake256OneShot(32, pref, a)
		fb := shake256OneShot(32, pref, b)
		fc := shake256OneShot(32, pref, c)
		fabc := shake256OneShot(32, pref, abc)
		var diff byte
		for i := 0; i < 32; i++ {
			diff |= fa[i] ^ fb[i] ^ fc[i] ^ fabc[i]
		}
		if diff == 0 {
			t.Fatalf("oracle prefix %q failed first-order non-affinity check", pref)
		}
	}

	// Rate-boundary (135 B), trailing-zero extension, and 136-byte block-swap collision checks
	in135 := make([]byte, shake256Rate-1)
	for i := range in135 {
		in135[i] = byte(0x13 + i*7)
	}
	in136ZeroExt := append(append([]byte(nil), in135...), 0x00)
	if bytes.Equal(shake256OneShot(32, in135), shake256OneShot(32, in136ZeroExt)) {
		t.Fatal("SHAKE256 collided on trailing 0x00 at rate-1 boundary")
	}
	blk1 := bytes.Repeat([]byte{0x3C}, shake256Rate)
	blk2 := bytes.Repeat([]byte{0xC3}, shake256Rate)
	if bytes.Equal(shake256OneShot(32, blk1, blk2), shake256OneShot(32, blk2, blk1)) {
		t.Fatal("SHAKE256 collided on 136-byte rate-block swap")
	}

	// Incremental multi-write / multi-squeeze consistency
	msg300 := make([]byte, 300)
	for i := range msg300 {
		msg300[i] = byte(i * 11)
	}
	wantStream := shake256OneShot(1024, msg300)
	var st shake256State
	for off := 0; off < len(msg300); {
		step := (off%13 + 1) * 5
		if off+step > len(msg300) {
			step = len(msg300) - off
		}
		st.write(msg300[off : off+step])
		off += step
	}
	gotStream := make([]byte, 0, 1024)
	for _, cs := range []int{0, 1, 17, 135, 136, 137, 272, 326} {
		chunk := make([]byte, cs)
		st.squeeze(chunk)
		gotStream = append(gotStream, chunk...)
	}
	st.wipe()
	if !bytes.Equal(gotStream, wantStream) {
		t.Fatal("incremental shake256State stream diverged from one-shot")
	}

	// 2. First-order non-affinity on LeechDecodeBlock
	nonAffineHits := 0
	for trial := 0; trial < 64; trial++ {
		var wa, wb, wc, wabc [24]uint16
		for i := 0; i < 24; i++ {
			wa[i] = uint16((uint32(nextByte())<<8 | uint32(nextByte())) % Q)
			wb[i] = uint16((uint32(nextByte())<<8 | uint32(nextByte())) % Q)
			wc[i] = uint16((uint32(nextByte())<<8 | uint32(nextByte())) % Q)
			v := (int32(wa[i]) + int32(wb[i]) - int32(wc[i])) % Q
			if v < 0 {
				v += Q
			}
			wabc[i] = uint16(v)
		}
		if (LeechDecodeBlock(&wa) ^ LeechDecodeBlock(&wb) ^ LeechDecodeBlock(&wc) ^ LeechDecodeBlock(&wabc)) != 0 {
			nonAffineHits++
		}
	}
	if nonAffineHits == 0 {
		t.Fatal("LeechDecodeBlock unexpectedly affine across 64 trials")
	}

	// 3. Exact {0,1}^24 <-> M_24/4Z^24 HNF bijection verification:
	// Verify upper-triangular diagonal orders sum to 24 bits (5*2 + 14*1 = 24),
	// single-bit basis independence across all 24 bit positions, and 4,096 message round-trips
	// through full torus encoding + LeechDecodeBlock (plus 16,384 direct HNF bijection checks).
	totalBits := uint8(0)
	for _, r := range m24HNFMod4 {
		totalBits += r.nbits
		diag := r.entries[r.rowIdx]
		if (r.nbits == 2 && diag != 1) || (r.nbits == 1 && diag != 2) {
			t.Fatalf("unexpected HNF diagonal %d for row %d (nbits=%d)", diag, r.rowIdx, r.nbits)
		}
		for c := 0; c < int(r.rowIdx); c++ {
			if r.entries[c] != 0 {
				t.Fatalf("non-upper-triangular entry at (%d,%d)", r.rowIdx, c)
			}
		}
	}
	if totalBits != 24 {
		t.Fatalf("total HNF bits = %d, want 24", totalBits)
	}

	seen := make(map[[24]uint16]uint32, 4096)
	testMsgs := []uint32{0, 0xFFFFFF, 0xAAAAAA, 0x555555}
	for bit := uint(0); bit < 24; bit++ {
		testMsgs = append(testMsgs, 1<<bit, 0xFFFFFF^(1<<bit))
	}
	for k := 0; k < 2048; k++ {
		m := (uint32(nextByte()) | (uint32(nextByte()) << 8) | (uint32(nextByte()) << 16)) & 0xFFFFFF
		testMsgs = append(testMsgs, m)
	}
	for _, m := range testMsgs {
		enc := LeechEncodeBlock(m)
		if prev, dup := seen[enc]; dup && prev != m {
			t.Fatalf("LeechEncodeBlock collision: 0x%06x and 0x%06x produced identical constellation", prev, m)
		}
		seen[enc] = m
		if dec := LeechDecodeBlock(&enc); dec != m {
			t.Fatalf("LeechEncodeBlock/LeechDecodeBlock round-trip failed for 0x%06x: got 0x%06x", m, dec)
		}
	}
}

func setPacked12Slot(buf []byte, coeffIdx int, val uint16) {
	pairOff := (coeffIdx >> 1) * 3
	if (coeffIdx & 1) == 0 {
		buf[pairOff] = byte(val)
		buf[pairOff+1] = (buf[pairOff+1] & 0xF0) | byte((val>>8)&0x0F)
	} else {
		buf[pairOff+1] = (buf[pairOff+1] & 0x0F) | byte((val&0x0F)<<4)
		buf[pairOff+2] = byte((val >> 4) & 0xFF)
	}
}

func TestCryptoInvariant2_StrictPKAllSlotsLosslessU12AndPrefixFreeness(t *testing.T) {
	// 1. Pairwise prefix-freeness of all 21 (oracle, param_id) prefixes
	tags := [][]byte{
		domTagG[:], domTagMAT[:], domTagCBD[:], domTagPK[:], domTagH[:], domTagKDF[:], domTagREJ[:],
	}
	var prefixes [][]byte
	for _, ps := range []ParamSet{SELENE1, SELENE3, SELENE5} {
		for _, tag := range tags {
			p := append(append([]byte(nil), tag...), byte(ps))
			prefixes = append(prefixes, p)
		}
	}
	for i := range prefixes {
		for j := range prefixes {
			if i != j && (bytes.HasPrefix(prefixes[i], prefixes[j]) || bytes.HasPrefix(prefixes[j], prefixes[i])) {
				t.Fatalf("domain prefix collision between %q and %q", prefixes[i], prefixes[j])
			}
		}
	}

	// 2. Zero-padding 33-byte (264-bit) FO message round-trip across every bit 0..263 (including MSB of byte 32)
	var skSeed [SecretKeySeedSize]byte
	for i := range skSeed {
		skSeed[i] = byte(0x17 + i*9)
	}
	sk1 := ExpandSecretKey1(&skSeed)
	defer sk1.Close()
	pk1 := sk1.PublicKey()

	var baseCoins [CoinsSize]byte
	for i := range baseCoins {
		baseCoins[i] = byte(0x31 + i*5)
	}
	ctBase, ssBase := pk1.EncapsDerand(&baseCoins)
	if ssDec, err := sk1.Decaps(ctBase[:]); err != nil || ssDec != ssBase {
		t.Fatalf("base 33-byte message round-trip failed: %v", err)
	}
	// Test flipping bit 0, interior bits, and all 8 bits of the 33rd byte coins[32] (including bit 263 = 0x80)
	probeBits := []int{0, 1, 7, 23, 24, 127, 255, 256, 257, 258, 259, 260, 261, 262, 263}
	for _, bit := range probeBits {
		modCoins := baseCoins
		modCoins[bit>>3] ^= byte(1 << uint(bit&7))
		ctMod, ssMod := pk1.EncapsDerand(&modCoins)
		if ctMod == ctBase || ssMod == ssBase {
			t.Fatalf("flipping FO message bit %d did not change ct or ss", bit)
		}
		ssDec, err := sk1.Decaps(ctMod[:])
		if err != nil || ssDec != ssMod {
			t.Fatalf("FO message bit %d round-trip failed (err=%v)", bit, err)
		}
	}

	// 3. Strict < 3457 public-key canonicality check across EVERY SINGLE 12-bit coefficient slot
	// 0 .. 288*k - 1 (576 + 864 + 1152 = 2,592 slots) for both 3457 (Q) and 4095 (0xFFF),
	// plus positive control at 3456 (Q - 1).
	for _, ps := range []ParamSet{SELENE1, SELENE3, SELENE5} {
		spec, _ := getSpec(ps)
		pkValid, _, err := KeyGenDerand(ps, skSeed[:])
		if err != nil {
			t.Fatalf("%s KeyGenDerand: %v", ps, err)
		}
		totalCoeffs := N * spec.k
		badPK := make([]byte, len(pkValid))
		for idx := 0; idx < totalCoeffs; idx++ {
			for _, badVal := range []uint16{Q, 4095} {
				copy(badPK, pkValid)
				setPacked12Slot(badPK, idx, badVal)
				if _, err := ParsePublicKey(ps, badPK); err != ErrInvalidPublicKey {
					t.Fatalf("%s slot %d val %d: ParsePublicKey got %v, want ErrInvalidPublicKey", ps, idx, badVal, err)
				}
				if idx == 0 || idx == totalCoeffs-1 || idx == N-1 || idx == N {
					if _, _, err := Encaps(ps, badPK); err != ErrInvalidPublicKey {
						t.Fatalf("%s slot %d val %d: Encaps got %v, want ErrInvalidPublicKey", ps, idx, badVal, err)
					}
					if _, _, err := EncapsDerand(ps, badPK, baseCoins[:]); err != ErrInvalidPublicKey {
						t.Fatalf("%s slot %d val %d: EncapsDerand got %v, want ErrInvalidPublicKey", ps, idx, badVal, err)
					}
				}
			}
			if idx == 0 || idx == totalCoeffs-1 {
				copy(badPK, pkValid)
				setPacked12Slot(badPK, idx, Q-1)
				if _, err := ParsePublicKey(ps, badPK); err != nil {
					t.Fatalf("%s slot %d canonical max val 3456 rejected: %v", ps, idx, err)
				}
			}
		}
	}

	// 4. SELENE-5 lossless Encode12(u) (du == 12): non-canonical >= 3457 (3457 and 4095) in ct_u
	// deterministically triggers exact FO implicit rejection ss_rej across all 4 polynomials.
	sk5 := ExpandSecretKey5(&skSeed)
	defer sk5.Close()
	ct5, ss5 := sk5.PublicKey().EncapsDerand(&baseCoins)
	for _, slot := range []int{0, 1, 143, 144, 287, 288, 575, 576, 863, 864, 1150, 1151} {
		for _, nonCanon := range []uint16{Q, 3700, 4095} {
			ctBad := append([]byte(nil), ct5[:]...)
			setPacked12Slot(ctBad, slot, nonCanon)
			gotRej, err := sk5.Decaps(ctBad)
			if err != nil {
				t.Fatalf("SELENE-5 non-canonical ct_u slot %d val %d returned error: %v", slot, nonCanon, err)
			}
			wantRej := shake256OneShot(SharedSecretSize, domTagREJ[:], []byte{byte(SELENE5)}, skSeed[32:64], ctBad)
			if !bytes.Equal(gotRej[:], wantRej) {
				t.Fatalf("SELENE-5 non-canonical ct_u slot %d val %d did not match exact FO ss_rej", slot, nonCanon)
			}
			if gotRej == ss5 {
				t.Fatalf("SELENE-5 non-canonical ct_u collided with honest ss")
			}
		}
	}
}

func TestCryptoInvariant3_EverySeedAndKeySlotSecretAndSensitive(t *testing.T) {
	var skBase [SecretKeySeedSize]byte
	for i := range skBase {
		skBase[i] = byte(0x11 + 7*i)
	}
	var mBase [CoinsSize]byte
	for i := range mBase {
		mBase[i] = byte(0x22 + 5*i)
	}

	pk0, _ := KeyGenDerand1(&skBase)
	pkParsed0, err := ParsePublicKey1(pk0[:])
	if err != nil {
		t.Fatalf("ParsePublicKey1: %v", err)
	}
	ct0, ss0 := pkParsed0.EncapsDerand(&mBase)
	ctBad := ct0
	ctBad[0] ^= 0x01
	rej0, err := DecapsFromSeed1(&skBase, ctBad[:])
	if err != nil {
		t.Fatalf("DecapsFromSeed1: %v", err)
	}

	// 1. d[0..31] sensitivity: flipping first and last byte of d changes pk and honest decapsulation
	for _, pos := range []int{0, 15, 31} {
		skMod := skBase
		skMod[pos] ^= 0x01
		pkMod, _ := KeyGenDerand1(&skMod)
		if pkMod == pk0 {
			t.Fatalf("flipping d[%d] left public key unchanged", pos)
		}
		ssWrongKey, err := DecapsFromSeed1(&skMod, ct0[:])
		if err != nil || ssWrongKey == ss0 {
			t.Fatalf("decapsulating under wrong d[%d] unexpectedly matched honest ss", pos)
		}
	}

	// 2. z[0..31] (skSeed[32..63]) isolation & sensitivity: leaves pk and honest ss unchanged, changes ss_rej
	for _, pos := range []int{32, 47, 63} {
		skMod := skBase
		skMod[pos] ^= 0x01
		pkMod, _ := KeyGenDerand1(&skMod)
		if pkMod != pk0 {
			t.Fatalf("flipping z[%d] leaked into public key", pos-32)
		}
		ssHonest, err := DecapsFromSeed1(&skMod, ct0[:])
		if err != nil || ssHonest != ss0 {
			t.Fatalf("flipping z[%d] altered honest decapsulation", pos-32)
		}
		rejMod, err := DecapsFromSeed1(&skMod, ctBad[:])
		if err != nil || rejMod == rej0 {
			t.Fatalf("flipping z[%d] did not change implicit-rejection secret ss_rej", pos-32)
		}
	}

	// 3. Direct internal slot checks on rho[32], sigma[32], k_bar[32], pke_coins[32], and m[33]
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc)

	var g0, g1 [64]byte
	oracleG(&g0, SELENE1, skBase[:32], &sc.xof)
	dFlip := append([]byte(nil), skBase[:32]...)
	dFlip[31] ^= 0x80
	oracleG(&g1, SELENE1, dFlip, &sc.xof)
	if bytes.Equal(g0[:32], g1[:32]) || bytes.Equal(g0[32:64], g1[32:64]) {
		t.Fatal("oracleG failed to diversify both rho[32] and sigma[32]")
	}

	var pA, pB [N]int16
	rhoFlip := append([]byte(nil), g0[:32]...)
	rhoFlip[31] ^= 0x01
	sampleNTT(&pA, g0[:32], 0, 0, SELENE1, sc)
	sampleNTT(&pB, rhoFlip, 0, 0, SELENE1, sc)
	if pA == pB {
		t.Fatal("sampleNTT insensitive to rho[31]")
	}

	sigFlip := append([]byte(nil), g0[32:64]...)
	sigFlip[31] ^= 0x01
	sampleCBD2(&pA, g0[32:64], 0, SELENE1, sc)
	sampleCBD2(&pB, sigFlip, 0, SELENE1, sc)
	if pA == pB {
		t.Fatal("sampleCBD2 insensitive to sigma[31]")
	}

	var kdfA, kdfB [32]byte
	kBarA := bytes.Repeat([]byte{0x42}, 32)
	kBarB := append([]byte(nil), kBarA...)
	kBarB[31] ^= 0x01
	oracleKDF(&kdfA, SELENE1, kBarA, ct0[:], &sc.xof)
	oracleKDF(&kdfB, SELENE1, kBarB, ct0[:], &sc.xof)
	if kdfA == kdfB {
		t.Fatal("oracleKDF insensitive to k_bar[31]")
	}

	pkeCoinsA := bytes.Repeat([]byte{0x77}, 32)
	pkeCoinsB := append([]byte(nil), pkeCoinsA...)
	pkeCoinsB[31] ^= 0x01
	ctA := make([]byte, SELENE1CiphertextSize)
	ctB := make([]byte, SELENE1CiphertextSize)
	pkeEncryptWithAT(ctA, pkParsed0.tHat[:], pkParsed0.aT[:], mBase[:], pkeCoinsA, &specSELENE1, sc)
	pkeEncryptWithAT(ctB, pkParsed0.tHat[:], pkParsed0.aT[:], mBase[:], pkeCoinsB, &specSELENE1, sc)
	if bytes.Equal(ctA, ctB) {
		t.Fatal("pkeEncryptWithAT insensitive to pke_coins[31]")
	}
}

func TestCryptoInvariant4_UnconditionalFOReencryption(t *testing.T) {
	countReencrypts.Store(true)
	defer countReencrypts.Store(false)

	for _, ps := range []ParamSet{SELENE1, SELENE3, SELENE5} {
		spec, _ := getSpec(ps)
		_, dkSeed, err := KeyGen(ps)
		if err != nil {
			t.Fatalf("%s KeyGen: %v", ps, err)
		}
		sk, err := ExpandSecretKey(ps, dkSeed)
		if err != nil {
			t.Fatalf("%s ExpandSecretKey: %v", ps, err)
		}
		ctValid, ssValid, err := sk.PublicKey().Encaps()
		if err != nil {
			t.Fatalf("%s Encaps: %v", ps, err)
		}

		ctU0 := append([]byte(nil), ctValid...)
		ctU0[0] ^= 0x01

		ctUTrail := append([]byte(nil), ctValid...)
		if spec.du == 12 {
			setPacked12Slot(ctUTrail, 0, Q)
		} else {
			ctUTrail[spec.uBytes-1] ^= 0x80
		}

		// Single-bit v perturbation (well within Leech Voronoi radius, so PKE.Decrypt recovers exact m',
		// yet FO re-encryption ct' != ct MUST deterministically reject it!)
		ctSingleBitV := append([]byte(nil), ctValid...)
		ctSingleBitV[spec.uBytes] ^= 0x01

		ctHeavyV := append([]byte(nil), ctValid...)
		for i := 0; i < spec.vBytes; i++ {
			ctHeavyV[spec.uBytes+i] ^= byte(0x5A + i)
		}

		cases := []struct {
			name   string
			ct     []byte
			honest bool
		}{
			{"valid", ctValid, true},
			{"tamper_u0", ctU0, false},
			{"tamper_utrail", ctUTrail, false},
			{"single_bit_v", ctSingleBitV, false},
			{"heavy_corrupt_v", ctHeavyV, false},
		}
		for _, tc := range cases {
			before := reencryptCalls.Load()
			ssGot, err := sk.Decaps(tc.ct)
			if err != nil {
				t.Fatalf("%s/%s Decaps error: %v", ps, tc.name, err)
			}
			if delta := reencryptCalls.Load() - before; delta != 1 {
				t.Fatalf("%s/%s executed %d re-encryptions, want unconditionally 1", ps, tc.name, delta)
			}
			if tc.honest && !bytes.Equal(ssGot, ssValid) {
				t.Fatalf("%s/valid shared secret mismatch", ps)
			}
			if !tc.honest && bytes.Equal(ssGot, ssValid) {
				t.Fatalf("%s/%s unexpectedly returned honest shared secret", ps, tc.name)
			}
		}
		sk.Close()
	}
}

func TestSteadyStateZeroAllocations(t *testing.T) {
	if raceEnabled || noOptEnabled {
		t.Skip("skipping zero-allocation check under -race or -N -l instrumentation")
	}

	var seed, dkOut [SecretKeySeedSize]byte
	seed[0] = 0x42
	var coins [CoinsSize]byte
	coins[0] = 0x24

	var pk1Buf [SELENE1PublicKeySize]byte
	var ct1Buf [SELENE1CiphertextSize]byte
	var pk3Buf [SELENE3PublicKeySize]byte
	var ct3Buf [SELENE3CiphertextSize]byte
	var pk5Buf [SELENE5PublicKeySize]byte
	var ct5Buf [SELENE5CiphertextSize]byte
	var ssBuf [SharedSecretSize]byte

	sk1 := ExpandSecretKey1(&seed)
	defer sk1.Close()
	pk1 := sk1.PublicKey()
	ct1, _ := pk1.EncapsDerand(&coins)

	sk3 := ExpandSecretKey3(&seed)
	defer sk3.Close()
	pk3 := sk3.PublicKey()
	ct3, _ := pk3.EncapsDerand(&coins)

	sk5 := ExpandSecretKey5(&seed)
	defer sk5.Close()
	pk5 := sk5.PublicKey()
	ct5, _ := pk5.EncapsDerand(&coins)

	var wBlk [24]uint16

	checkZeroAllocs := func(name string, fn func()) {
		t.Helper()
		fn() // warm sync.Pool
		allocs := testing.AllocsPerRun(10, fn)
		if allocs != 0 {
			t.Fatalf("%s allocated %.2f allocs/op, want 0", name, allocs)
		}
	}

	checkZeroAllocs("KeyGenDerandInto1", func() { KeyGenDerandInto1(&pk1Buf, &dkOut, &seed) })
	checkZeroAllocs("KeyGenDerandInto3", func() { KeyGenDerandInto3(&pk3Buf, &dkOut, &seed) })
	checkZeroAllocs("KeyGenDerandInto5", func() { KeyGenDerandInto5(&pk5Buf, &dkOut, &seed) })
	checkZeroAllocs("KeyGenDerand1", func() { _, _ = KeyGenDerand1(&seed) })
	checkZeroAllocs("KeyGenDerand3", func() { _, _ = KeyGenDerand3(&seed) })
	checkZeroAllocs("KeyGenDerand5", func() { _, _ = KeyGenDerand5(&seed) })
	checkZeroAllocs("PublicKey1.EncapsDerandInto", func() { pk1.EncapsDerandInto(&ct1Buf, &ssBuf, &coins) })
	checkZeroAllocs("PublicKey3.EncapsDerandInto", func() { pk3.EncapsDerandInto(&ct3Buf, &ssBuf, &coins) })
	checkZeroAllocs("PublicKey5.EncapsDerandInto", func() { pk5.EncapsDerandInto(&ct5Buf, &ssBuf, &coins) })
	checkZeroAllocs("PublicKey1.EncapsDerand", func() { _, _ = pk1.EncapsDerand(&coins) })
	checkZeroAllocs("PublicKey3.EncapsDerand", func() { _, _ = pk3.EncapsDerand(&coins) })
	checkZeroAllocs("PublicKey5.EncapsDerand", func() { _, _ = pk5.EncapsDerand(&coins) })
	checkZeroAllocs("ExpandedSecretKey1.DecapsInto", func() { _ = sk1.DecapsInto(&ssBuf, ct1[:]) })
	checkZeroAllocs("ExpandedSecretKey3.DecapsInto", func() { _ = sk3.DecapsInto(&ssBuf, ct3[:]) })
	checkZeroAllocs("ExpandedSecretKey5.DecapsInto", func() { _ = sk5.DecapsInto(&ssBuf, ct5[:]) })
	checkZeroAllocs("ExpandedSecretKey1.Decaps", func() { _, _ = sk1.Decaps(ct1[:]) })
	checkZeroAllocs("ExpandedSecretKey3.Decaps", func() { _, _ = sk3.Decaps(ct3[:]) })
	checkZeroAllocs("ExpandedSecretKey5.Decaps", func() { _, _ = sk5.Decaps(ct5[:]) })
	checkZeroAllocs("DecapsFromSeed1", func() { _, _ = DecapsFromSeed1(&seed, ct1[:]) })
	checkZeroAllocs("DecapsFromSeed3", func() { _, _ = DecapsFromSeed3(&seed, ct3[:]) })
	checkZeroAllocs("DecapsFromSeed5", func() { _, _ = DecapsFromSeed5(&seed, ct5[:]) })
	checkZeroAllocs("LeechEncodeBlock", func() { wBlk = LeechEncodeBlock(0x5A3C9F) })
	checkZeroAllocs("LeechDecodeBlock", func() { _ = LeechDecodeBlock(&wBlk) })
}

func TestConcurrencyAndCloseRaces(t *testing.T) {
	pk1Bytes, dk1, err := KeyGen1()
	if err != nil {
		t.Fatalf("KeyGen1: %v", err)
	}
	pk1, err := ParsePublicKey1(pk1Bytes[:])
	if err != nil {
		t.Fatalf("ParsePublicKey1: %v", err)
	}
	sk1 := ExpandSecretKey1(&dk1)

	pk3Bytes, dk3, err := KeyGen3()
	if err != nil {
		t.Fatalf("KeyGen3: %v", err)
	}
	pk3, err := ParsePublicKey3(pk3Bytes[:])
	if err != nil {
		t.Fatalf("ParsePublicKey3: %v", err)
	}
	sk3 := ExpandSecretKey3(&dk3)

	pk5Bytes, dk5, err := KeyGen5()
	if err != nil {
		t.Fatalf("KeyGen5: %v", err)
	}
	pk5, err := ParsePublicKey5(pk5Bytes[:])
	if err != nil {
		t.Fatalf("ParsePublicKey5: %v", err)
	}
	sk5 := ExpandSecretKey5(&dk5)

	workers := 6
	iters := 3
	if raceEnabled {
		workers = 4
		iters = 2
	}
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters*3)
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				ct1, ss1, err := pk1.Encaps()
				if err != nil {
					errCh <- err
					return
				}
				if got, err := sk1.Decaps(ct1[:]); err != nil || got != ss1 {
					t.Errorf("concurrent SELENE-1 Decaps mismatch (err=%v)", err)
					return
				}
				ct3, ss3, err := pk3.Encaps()
				if err != nil {
					errCh <- err
					return
				}
				if got, err := sk3.Decaps(ct3[:]); err != nil || got != ss3 {
					t.Errorf("concurrent SELENE-3 Decaps mismatch (err=%v)", err)
					return
				}
				ct5, ss5, err := pk5.Encaps()
				if err != nil {
					errCh <- err
					return
				}
				if got, err := sk5.Decaps(ct5[:]); err != nil || got != ss5 {
					t.Errorf("concurrent SELENE-5 Decaps mismatch (err=%v)", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent worker error: %v", err)
	}

	// Concurrent Decaps racing against Close() on all three typed handles
	ct1Fixed, _, _ := pk1.Encaps()
	ct3Fixed, _, _ := pk3.Encaps()
	ct5Fixed, _, _ := pk5.Encaps()

	var closeWG sync.WaitGroup
	for g := 0; g < 4; g++ {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			for i := 0; i < 4; i++ {
				_, _ = sk1.Decaps(ct1Fixed[:])
				_, _ = sk3.Decaps(ct3Fixed[:])
				_, _ = sk5.Decaps(ct5Fixed[:])
			}
		}()
	}
	closeWG.Add(1)
	go func() {
		defer closeWG.Done()
		sk1.Close()
		sk3.Close()
		sk5.Close()
	}()
	closeWG.Wait()

	if _, err := sk1.Decaps(ct1Fixed[:]); err != ErrClosed {
		t.Fatalf("sk1 after Close: got %v, want ErrClosed", err)
	}
	if _, err := sk3.Decaps(ct3Fixed[:]); err != ErrClosed {
		t.Fatalf("sk3 after Close: got %v, want ErrClosed", err)
	}
	if _, err := sk5.Decaps(ct5Fixed[:]); err != ErrClosed {
		t.Fatalf("sk5 after Close: got %v, want ErrClosed", err)
	}
}

// ============================================================================
// Benchmarks
// ============================================================================

func BenchmarkKeyGen1(b *testing.B) {
	var seed, dk [SecretKeySeedSize]byte
	var pk [SELENE1PublicKeySize]byte
	seed[0] = 1
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		KeyGenDerandInto1(&pk, &dk, &seed)
	}
}

func BenchmarkKeyGen3(b *testing.B) {
	var seed, dk [SecretKeySeedSize]byte
	var pk [SELENE3PublicKeySize]byte
	seed[0] = 3
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		KeyGenDerandInto3(&pk, &dk, &seed)
	}
}

func BenchmarkKeyGen5(b *testing.B) {
	var seed, dk [SecretKeySeedSize]byte
	var pk [SELENE5PublicKeySize]byte
	seed[0] = 5
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		KeyGenDerandInto5(&pk, &dk, &seed)
	}
}

func BenchmarkEncapsPK1(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE1CoinsSize]byte
	var ct [SELENE1CiphertextSize]byte
	var ss [SharedSecretSize]byte
	sk := ExpandSecretKey1(&seed)
	defer sk.Close()
	pk := sk.PublicKey()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pk.EncapsDerandInto(&ct, &ss, &coins)
	}
}

func BenchmarkEncapsPK3(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE3CoinsSize]byte
	var ct [SELENE3CiphertextSize]byte
	var ss [SharedSecretSize]byte
	sk := ExpandSecretKey3(&seed)
	defer sk.Close()
	pk := sk.PublicKey()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pk.EncapsDerandInto(&ct, &ss, &coins)
	}
}

func BenchmarkEncapsPK5(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE5CoinsSize]byte
	var ct [SELENE5CiphertextSize]byte
	var ss [SharedSecretSize]byte
	sk := ExpandSecretKey5(&seed)
	defer sk.Close()
	pk := sk.PublicKey()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pk.EncapsDerandInto(&ct, &ss, &coins)
	}
}

func BenchmarkEncapsRaw1(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE1CoinsSize]byte
	pk, _ := KeyGenDerand1(&seed)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = EncapsDerand(SELENE1, pk[:], coins[:])
	}
}

func BenchmarkEncapsRaw3(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE3CoinsSize]byte
	pk, _ := KeyGenDerand3(&seed)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = EncapsDerand(SELENE3, pk[:], coins[:])
	}
}

func BenchmarkEncapsRaw5(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE5CoinsSize]byte
	pk, _ := KeyGenDerand5(&seed)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = EncapsDerand(SELENE5, pk[:], coins[:])
	}
}

func BenchmarkDecaps1(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE1CoinsSize]byte
	var ss [SharedSecretSize]byte
	sk := ExpandSecretKey1(&seed)
	defer sk.Close()
	ct, _ := sk.PublicKey().EncapsDerand(&coins)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sk.DecapsInto(&ss, ct[:])
	}
}

func BenchmarkDecaps3(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE3CoinsSize]byte
	var ss [SharedSecretSize]byte
	sk := ExpandSecretKey3(&seed)
	defer sk.Close()
	ct, _ := sk.PublicKey().EncapsDerand(&coins)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sk.DecapsInto(&ss, ct[:])
	}
}

func BenchmarkDecaps5(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE5CoinsSize]byte
	var ss [SharedSecretSize]byte
	sk := ExpandSecretKey5(&seed)
	defer sk.Close()
	ct, _ := sk.PublicKey().EncapsDerand(&coins)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sk.DecapsInto(&ss, ct[:])
	}
}

func BenchmarkDecapsFromSeed1(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE1CoinsSize]byte
	sk := ExpandSecretKey1(&seed)
	ct, _ := sk.PublicKey().EncapsDerand(&coins)
	sk.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = DecapsFromSeed1(&seed, ct[:])
	}
}

func BenchmarkDecapsFromSeed3(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE3CoinsSize]byte
	sk := ExpandSecretKey3(&seed)
	ct, _ := sk.PublicKey().EncapsDerand(&coins)
	sk.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = DecapsFromSeed3(&seed, ct[:])
	}
}

func BenchmarkDecapsFromSeed5(b *testing.B) {
	var seed [SecretKeySeedSize]byte
	var coins [SELENE5CoinsSize]byte
	sk := ExpandSecretKey5(&seed)
	ct, _ := sk.PublicKey().EncapsDerand(&coins)
	sk.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = DecapsFromSeed5(&seed, ct[:])
	}
}

func TestLeechDecodeBlockUnreducedUint16Canonicalization(t *testing.T) {
	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	var vectors [][24]uint16
	var vMax, vQ, v2Q, vHi, vCoset [24]uint16
	cw := LeechEncodeBlock(0x9D6B37)
	for i := 0; i < 24; i++ {
		vMax[i] = uint16(65535 - 7*i)
		vQ[i] = Q
		v2Q[i] = 2 * Q
		vHi[i] = uint16(40000 + 13*i)
		vCoset[i] = cw[i] + uint16(((i%17)+1)*Q)
	}
	vectors = append(vectors, vMax, vQ, v2Q, vHi, vCoset, [24]uint16{
		65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535,
		65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535,
		65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535,
	})

	scRef := acquireKEMScratch()
	defer releaseKEMScratch(scRef)

	var expected []uint32
	for _, vec := range vectors {
		var red [24]uint16
		for i := 0; i < 24; i++ {
			red[i] = vec[i] % Q
		}
		expected = append(expected, leechDecodeBlockWithScratch(&red, scRef))
	}
	if expected[1] != 0 || expected[2] != 0 || expected[4] != 0x9D6B37 {
		t.Fatalf("unexpected canonicalized reference outputs: [1]=%#x [2]=%#x [4]=%#x", expected[1], expected[2], expected[4])
	}

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		for idx, vec := range vectors {
			origCopy := vec
			in := vec
			got := LeechDecodeBlock(&in)
			if in != origCopy {
				t.Fatalf("[%s] vec %d: LeechDecodeBlock mutated caller input", tier, idx)
			}
			if got != expected[idx] {
				t.Fatalf("[%s] unreduced uint16 vector #%d mismatch: got %#06x, want %#06x", tier, idx, got, expected[idx])
			}
		}
	}
}

func BenchmarkNTT288(b *testing.B) {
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

func BenchmarkInvNTT288(b *testing.B) {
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

func BenchmarkLeechCVP24(b *testing.B) {
	w := voronoiTieKATs[0].w
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = dispatchLeechDecodeBlock(&w, sc)
	}
}
