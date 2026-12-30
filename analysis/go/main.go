// Command go verifies canonical Known-Answer Test (KAT) vectors, Voronoi
// boundary tie vectors, tamper implicit-rejection digests, strict < 3457
// public-key canonicality, and cross-tier bit-for-bit parity across all
// supported execution tiers in github.com/everanium/selene.
//
//	go run ./analysis/go [--quick]
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/everanium/selene"
)

type kemKAT struct {
	ps           selene.ParamSet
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

var canonicalKATs = []kemKAT{
	{
		ps:           selene.SELENE1,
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
		ps:           selene.SELENE1,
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
	{
		ps:           selene.SELENE3,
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
		ps:           selene.SELENE3,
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
	{
		ps:           selene.SELENE5,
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
		ps:           selene.SELENE5,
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
}

type voronoiTie struct {
	name    string
	w       [24]uint16
	wantMsg uint32
}

var voronoiTieKATs = []voronoiTie{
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

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func uTotalBytesFor(ps selene.ParamSet) int {
	switch ps {
	case selene.SELENE1:
		return 720
	case selene.SELENE3:
		return 1080
	case selene.SELENE5:
		return 1728
	default:
		panic("bad param set")
	}
}

func kFor(ps selene.ParamSet) int {
	switch ps {
	case selene.SELENE1:
		return selene.SELENE1K
	case selene.SELENE3:
		return selene.SELENE3K
	case selene.SELENE5:
		return selene.SELENE5K
	default:
		panic("bad param set")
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

func failf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func verifyAllOnActiveTier(tier string) {
	if err := selene.SelfTest(); err != nil {
		failf("[%s] SelfTest failed: %v", tier, err)
	}

	// 1. All 5 Voronoi boundary tie KATs + LeechEncodeBlock/LeechDecodeBlock round-trips
	for _, vt := range voronoiTieKATs {
		w := vt.w
		if got := selene.LeechDecodeBlock(&w); got != vt.wantMsg {
			failf("[%s] Voronoi tie KAT %s: got 0x%06x, want 0x%06x", tier, vt.name, got, vt.wantMsg)
		}
	}
	for _, m := range []uint32{0x000000, 0x000001, 0x5A3C9F, 0xAAAAAA, 0x555555, 0xFFFFFF} {
		enc := selene.LeechEncodeBlock(m)
		if dec := selene.LeechDecodeBlock(&enc); dec != m {
			failf("[%s] LeechEncodeBlock/LeechDecodeBlock mismatch for 0x%06x", tier, m)
		}
	}

	// 2. All 6 canonical KEM KAT vectors + strict < 3457 PK canonicality + 18 implicit-rejection vectors
	for _, v := range canonicalKATs {
		skSeed := mustHex(v.skSeedHex)
		coins := mustHex(v.coinsHex)

		pkBytes, dkOut, err := selene.KeyGenDerand(v.ps, skSeed)
		if err != nil || !bytes.Equal(dkOut, skSeed) {
			failf("[%s] %s #%d KeyGenDerand failed: %v", tier, v.ps, v.index, err)
		}
		if sha256Hex(pkBytes) != v.pkSHA256 {
			failf("[%s] %s #%d pk SHA-256 mismatch", tier, v.ps, v.index)
		}

		// Non-canonical public keys (>= 3457 at first and last 12-bit slots) must be strictly rejected
		lastSlot := selene.N*kFor(v.ps) - 1
		for _, slot := range []int{0, lastSlot} {
			for _, badVal := range []uint16{selene.Q, 4095} {
				badPK := append([]byte(nil), pkBytes...)
				setPacked12Slot(badPK, slot, badVal)
				if _, err := selene.ParsePublicKey(v.ps, badPK); err == nil {
					failf("[%s] %s #%d accepted non-canonical PK at slot %d (val=%d)", tier, v.ps, v.index, slot, badVal)
				}
			}
		}

		ct, ssEnc, err := selene.EncapsDerand(v.ps, pkBytes, coins)
		if err != nil {
			failf("[%s] %s #%d EncapsDerand failed: %v", tier, v.ps, v.index, err)
		}
		if sha256Hex(ct) != v.ctSHA256 {
			failf("[%s] %s #%d ct SHA-256 mismatch", tier, v.ps, v.index)
		}
		if hex.EncodeToString(ssEnc) != v.ssHex {
			failf("[%s] %s #%d ss mismatch", tier, v.ps, v.index)
		}

		sk, err := selene.ExpandSecretKey(v.ps, skSeed)
		if err != nil {
			failf("[%s] %s #%d ExpandSecretKey failed: %v", tier, v.ps, v.index, err)
		}
		ssDec, err := sk.Decaps(ct)
		if err != nil || !bytes.Equal(ssDec, ssEnc) {
			sk.Close()
			failf("[%s] %s #%d ExpandedSecretKey.Decaps mismatch", tier, v.ps, v.index)
		}
		ssSeed, err := selene.DecapsFromSeed(v.ps, skSeed, ct)
		if err != nil || !bytes.Equal(ssSeed, ssEnc) {
			sk.Close()
			failf("[%s] %s #%d DecapsFromSeed mismatch", tier, v.ps, v.index)
		}

		// Tamper 1: rejU0 (ct[0] ^= 0x01)
		ctU0 := append([]byte(nil), ct...)
		ctU0[0] ^= 0x01
		ssU0, err := sk.Decaps(ctU0)
		if err != nil || hex.EncodeToString(ssU0) != v.rejU0Hex {
			sk.Close()
			failf("[%s] %s #%d rejU0 implicit-rejection mismatch", tier, v.ps, v.index)
		}

		// Tamper 2: rejUTrail (non-canonical 3457 in u[0] for SELENE-5; trailing u bit flip for SELENE-1/3)
		ctUTrail := append([]byte(nil), ct...)
		if v.ps == selene.SELENE5 {
			setPacked12Slot(ctUTrail, 0, selene.Q)
		} else {
			ctUTrail[uTotalBytesFor(v.ps)-1] ^= 0x80
		}
		ssUT, err := sk.Decaps(ctUTrail)
		if err != nil || hex.EncodeToString(ssUT) != v.rejUTrailHex {
			sk.Close()
			failf("[%s] %s #%d rejUTrail implicit-rejection mismatch", tier, v.ps, v.index)
		}

		// Tamper 3: rejVTail (ct[len(ct)-1] ^= 0x01)
		ctVTail := append([]byte(nil), ct...)
		ctVTail[len(ctVTail)-1] ^= 0x01
		ssVT, err := sk.Decaps(ctVTail)
		if err != nil || hex.EncodeToString(ssVT) != v.rejVTailHex {
			sk.Close()
			failf("[%s] %s #%d rejVTail implicit-rejection mismatch", tier, v.ps, v.index)
		}

		sk.Close()
	}
}

func main() {
	tiers := selene.AvailableTiers()
	if len(tiers) == 0 {
		failf("AvailableTiers returned empty slice")
	}
	for _, t := range tiers {
		if err := selene.SetTier(t); err != nil {
			failf("SetTier(%q) failed: %v", t, err)
		}
		verifyAllOnActiveTier(t)
	}
	_ = selene.SetTier("auto")

	fmt.Println("=== 1. Low-Level Primitives, Voronoi Tie KATs, and Cross-Tier Determinism ===")
	fmt.Println("  SelfTest (SHAKE256, 288-pt NTT/InvNTT, SELENE-1) : PASS")
	fmt.Println("  LeechEncodeBlock / LeechDecodeBlock bijection    : PASS (6 / 6 boundary vectors)")
	for _, vt := range voronoiTieKATs {
		fmt.Printf("  Voronoi tie KAT %-22s           : PASS (msg24=0x%06x)\n", vt.name, vt.wantMsg)
	}

	fmt.Println("\n=== 2. Canonical KEM KAT Vectors, Implicit Rejection, and Canonicality Summary ===")
	fmt.Println("Suite      Idx   PK_B   CT_B   PK SHA-256 (prefix)   CT SHA-256 (prefix)   Shared Secret (prefix)   Tamper & Canon Checks")
	fmt.Println("--------   ---   ----   ----   -------------------   -------------------   ----------------------   ---------------------")
	for _, v := range canonicalKATs {
		fmt.Printf(
			"%-8s    #%d   %4d   %4d   %s..   %s..   %s..   3/3 rej + badPK err\n",
			v.ps.String(),
			v.index,
			v.ps.PublicKeySize(),
			v.ps.CiphertextSize(),
			v.pkSHA256[:16],
			v.ctSHA256[:16],
			v.ssHex[:20],
		)
	}
	fmt.Println("\nALL CANONICAL SELENE KAT VECTORS, VORONOI TIE KATS, AND IMPLICIT-REJECTION INVARIANTS VERIFIED.")
}
