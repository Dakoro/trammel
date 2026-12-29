//go:build linux

package doctor

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const ptraceScopePath = "/proc/sys/kernel/yama/ptrace_scope"

func checkPtraceScope() Check {
	raw, err := os.ReadFile(ptraceScopePath)
	if err != nil {
		return Check{
			ID:      CheckPtraceScope,
			Status:  StatusSkip,
			Summary: fmt.Sprintf("unable to read %s (%v)", ptraceScopePath, err),
		}
	}
	valStr := strings.TrimSpace(string(raw))
	val, err := strconv.Atoi(valStr)
	if err != nil {
		return Check{
			ID:      CheckPtraceScope,
			Status:  StatusSkip,
			Summary: fmt.Sprintf("unrecognized value %q in %s", valStr, ptraceScopePath),
		}
	}
	if val >= 1 {
		return Check{
			ID:      CheckPtraceScope,
			Status:  StatusPass,
			Summary: fmt.Sprintf("kernel.yama.ptrace_scope=%d (restricted)", val),
			Details: map[string]any{"ptrace_scope": val, "path": ptraceScopePath},
		}
	}
	return Check{
		ID:      CheckPtraceScope,
		Status:  StatusWarn,
		Summary: fmt.Sprintf("kernel.yama.ptrace_scope=%d (permissive; same-UID processes may ptrace each other; recommend >= 1)", val),
		Details: map[string]any{"ptrace_scope": val, "path": ptraceScopePath},
	}
}
