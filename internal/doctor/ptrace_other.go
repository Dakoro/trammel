//go:build !linux

package doctor

func checkPtraceScope() Check {
	return Check{
		ID:      CheckPtraceScope,
		Status:  StatusSkip,
		Summary: "kernel.yama.ptrace_scope check applies to Linux hosts only",
	}
}
