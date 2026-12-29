//go:build unix

package doctor

import (
	"fmt"
	"os"
	"syscall"
)

func fileOwnerUID(path string) (uint32, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

func checkUIDIsolation(canonRepo string, hostTargets []labeledPath) Check {
	if canonRepo == "" || len(hostTargets) == 0 {
		return Check{
			ID:      CheckUIDIsolation,
			Status:  StatusSkip,
			Summary: "skipped (requires --contract or --repo with host paths)",
		}
	}

	curUID := uint32(os.Getuid())
	repoUID, repoOK := fileOwnerUID(canonRepo)

	var sameUIDTargets []map[string]any
	checked := 0
	for _, t := range hostTargets {
		uid, ok := fileOwnerUID(t.path)
		if !ok {
			continue
		}
		checked++
		if uid == curUID || (repoOK && uid == repoUID) {
			sameUIDTargets = append(sameUIDTargets, map[string]any{
				"label":    t.label,
				"path":     t.path,
				"owner":    uid,
				"cur_uid":  curUID,
				"repo_uid": repoUID,
			})
		}
	}

	if checked == 0 {
		return Check{
			ID:      CheckUIDIsolation,
			Status:  StatusSkip,
			Summary: "no existing host targets available to inspect UID ownership",
		}
	}
	if len(sameUIDTargets) > 0 {
		return Check{
			ID:      CheckUIDIsolation,
			Status:  StatusWarn,
			Summary: fmt.Sprintf("%d host path(s) share UID %d with current user/repo (same-UID bash bypass risk in unconfined local mode; use [sandbox] docker/openshell or separate OS user)", len(sameUIDTargets), curUID),
			Details: sameUIDTargets,
		}
	}
	return Check{
		ID:      CheckUIDIsolation,
		Status:  StatusPass,
		Summary: fmt.Sprintf("all %d inspected host path(s) are owned by a distinct UID from repo/current user", checked),
	}
}
