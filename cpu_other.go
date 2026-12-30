//go:build (!amd64 && !arm64) || purego

package selene

func probeCPU() (avx2, avx512, arm64 bool) {
	return false, false, false
}
