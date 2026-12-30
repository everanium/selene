//go:build amd64 && !purego

package selene

import "golang.org/x/sys/cpu"

func probeCPU() (avx2, avx512, arm64 bool) {
	avx2 = cpu.X86.HasSSE41 && cpu.X86.HasAVX && cpu.X86.HasAVX2 && cpu.X86.HasBMI1
	avx512 = avx2 &&
		cpu.X86.HasAVX512 &&
		cpu.X86.HasAVX512F &&
		cpu.X86.HasAVX512BW &&
		cpu.X86.HasAVX512DQ &&
		cpu.X86.HasAVX512VL
	return avx2, avx512, false
}
