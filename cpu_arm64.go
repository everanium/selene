//go:build arm64 && !purego

package selene

import (
	"runtime"

	"golang.org/x/sys/cpu"
)

func probeCPU() (avx2, avx512, arm64 bool) {
	arm64 = cpu.ARM64.HasASIMD ||
		runtime.GOOS == "darwin" ||
		runtime.GOOS == "ios" ||
		runtime.GOOS == "windows"
	return false, false, arm64
}
