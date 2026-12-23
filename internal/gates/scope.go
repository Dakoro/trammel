package gates

import (
	"context"
	"fmt"
	"time"

	"github.com/dakoro/trammel/internal/contract"
)

const (
	RuleScopePathSafety   = "scope.path_safety"
	RuleScopeSymlink      = "scope.symlink_forbidden"
	RuleScopeBinaryDiff   = "scope.binary_diff_forbidden"
	RuleScopeDenyWrite    = "scope.deny_write"
	RuleScopeAllowWrite   = "scope.allow_write"
	RuleScopeMaxFiles     = "scope.max_files_changed"
	RuleScopeMaxNetLOC    = "scope.max_net_loc"
)

// ScopeGate enforces path allow/deny globs, symlink/binary restrictions, and size caps.
type ScopeGate struct{}

func (g *ScopeGate) Name() string { return contract.GateScope }

func (g *ScopeGate) Run(_ context.Context, ec EvalContext) (Result, error) {
	start := time.Now()
	res := Result{
		Name:   g.Name(),
		Status: StatusPass,
	}
	if ec.Diff == nil {
		return res, fmt.Errorf("scope gate requires parsed diff")
	}

	sc := ec.Contract.Scope

	for _, f := range ec.Diff.Files {
		rawPaths := f.TouchedRawPaths()

		// 1. Path safety: block traversal, absolute paths, and .git writes.
		pathUnsafe := false
		for _, rawP := range rawPaths {
			if err := contract.ValidateSafeRelPath(rawP); err != nil {
				pathUnsafe = true
				res.Findings = append(res.Findings, Finding{
					RuleID:  RuleScopePathSafety,
					Path:    rawP,
					Message: fmt.Sprintf("unsafe path in diff: %v", err),
				})
			}
		}

		// 2. Symlinks check.
		if f.IsSymlink && !sc.AllowSymlinks {
			res.Findings = append(res.Findings, Finding{
				RuleID:  RuleScopeSymlink,
				Path:    f.PrimaryPath(),
				Message: "symlinks are forbidden by scope (allow_symlinks = false)",
			})
		}

		// 3. Binary diff check.
		if f.IsBinary && !sc.AllowBinaryDiffs {
			res.Findings = append(res.Findings, Finding{
				RuleID:  RuleScopeBinaryDiff,
				Path:    f.PrimaryPath(),
				Message: "binary diffs are forbidden by scope (allow_binary_diffs = false)",
			})
		}

		if pathUnsafe {
			continue
		}

		// 4. deny_write (takes precedence) then allow_write.
		for _, rawP := range rawPaths {
			norm := contract.NormalizeRelPath(rawP)
			if contract.MatchAnyGlob(sc.DenyWrite, norm) {
				res.Findings = append(res.Findings, Finding{
					RuleID:  RuleScopeDenyWrite,
					Path:    norm,
					Message: fmt.Sprintf("path %q matches scope.deny_write", norm),
				})
				continue
			}
			if len(sc.AllowWrite) > 0 && !contract.MatchAnyGlob(sc.AllowWrite, norm) {
				res.Findings = append(res.Findings, Finding{
					RuleID:  RuleScopeAllowWrite,
					Path:    norm,
					Message: fmt.Sprintf("path %q is outside scope.allow_write", norm),
				})
			}
		}
	}

	// 5. File count cap.
	if sc.MaxFilesChanged > 0 && len(ec.Diff.Files) > sc.MaxFilesChanged {
		res.Findings = append(res.Findings, Finding{
			RuleID:  RuleScopeMaxFiles,
			Message: fmt.Sprintf("changed files %d exceeds scope.max_files_changed (%d)", len(ec.Diff.Files), sc.MaxFilesChanged),
		})
	}

	// 6. Net LOC cap (added - deleted).
	if sc.MaxNetLOC > 0 && ec.Diff.NetLOC > sc.MaxNetLOC {
		res.Findings = append(res.Findings, Finding{
			RuleID:  RuleScopeMaxNetLOC,
			Message: fmt.Sprintf("net LOC %d (+%d/-%d) exceeds scope.max_net_loc (%d)", ec.Diff.NetLOC, ec.Diff.TotalAdded, ec.Diff.TotalDeleted, sc.MaxNetLOC),
		})
	}

	res.DurationMS = time.Since(start).Milliseconds()
	if len(res.Findings) > 0 {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("%d scope violation(s)", len(res.Findings))
	} else {
		res.Summary = fmt.Sprintf("%d file(s) changed, net LOC %d", len(ec.Diff.Files), ec.Diff.NetLOC)
	}
	return res, nil
}
