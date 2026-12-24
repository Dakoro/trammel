package gates

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
)

const (
	RuleHermeticityUntracked        = "hermeticity.untracked_file"
	RuleHermeticityIgnoredArtifact  = "hermeticity.ignored_artifact"
	RuleHermeticityHostPathCreated  = "hermeticity.host_path_created"
	RuleHermeticityHostPathDeleted  = "hermeticity.host_path_deleted"
	RuleHermeticityHostPathModified = "hermeticity.host_path_modified"
)

// CaptureHermeticitySnapshot records the pre-test untracked files (those already
// added by the candidate diff), pre-test ignored artifacts, and existence/mtime
// of forbid_host_paths.
func CaptureHermeticitySnapshot(ctx context.Context, worktreeDir string, c *contract.Contract) (*HermeticitySnapshot, error) {
	snap := &HermeticitySnapshot{
		PreUntracked: make(map[string]struct{}),
		PreIgnored:   make(map[string]struct{}),
	}

	if c.Gates.Hermeticity.ForbidUntracked {
		files, err := gitwt.ListUntrackedFiles(ctx, worktreeDir)
		if err != nil {
			return nil, fmt.Errorf("snapshot pre-test untracked files: %w", err)
		}
		for _, f := range files {
			snap.PreUntracked[f] = struct{}{}
		}
	}

	if c.Gates.Hermeticity.ForbidIgnoredArtifacts {
		ignored, err := gitwt.ListIgnoredArtifacts(ctx, worktreeDir)
		if err != nil {
			return nil, fmt.Errorf("snapshot pre-test ignored artifacts: %w", err)
		}
		for _, f := range ignored {
			snap.PreIgnored[f] = struct{}{}
		}
	}

	for _, rawPath := range c.Gates.Hermeticity.ForbidHostPaths {
		resolved, err := resolveHostPath(c.ContractDir, rawPath)
		if err != nil {
			return nil, fmt.Errorf("resolve forbid_host_paths entry %q: %w", rawPath, err)
		}
		st := HostPathState{
			Path:         rawPath,
			ResolvedPath: resolved,
		}
		info, err := os.Lstat(resolved)
		if err == nil {
			st.Exists = true
			st.ModTime = info.ModTime()
			st.IsDir = info.IsDir()
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("stat forbid_host_paths entry %q: %w", resolved, err)
		}
		snap.HostPaths = append(snap.HostPaths, st)
	}

	return snap, nil
}

// HermeticityGate verifies that test execution did not leave untracked files
// behind in the worktree or touch any configured forbid_host_paths.
type HermeticityGate struct{}

func (g *HermeticityGate) Name() string { return contract.GateHermeticity }

func (g *HermeticityGate) Run(ctx context.Context, ec EvalContext) (Result, error) {
	start := time.Now()
	res := Result{
		Name:   g.Name(),
		Status: StatusPass,
	}

	hc := ec.Contract.Gates.Hermeticity
	if !hc.ForbidUntracked && !hc.ForbidIgnoredArtifacts && len(hc.ForbidHostPaths) == 0 {
		res.Status = StatusSkipped
		res.DurationMS = time.Since(start).Milliseconds()
		res.Summary = "hermeticity checks not enabled"
		return res, nil
	}

	if ec.Hermeticity == nil {
		return res, fmt.Errorf("hermeticity snapshot missing")
	}

	if hc.ForbidUntracked {
		afterFiles, err := gitwt.ListUntrackedFiles(ctx, ec.WorktreeDir)
		if err != nil {
			return res, fmt.Errorf("list post-test untracked files: %w", err)
		}
		for _, f := range afterFiles {
			if _, existedBefore := ec.Hermeticity.PreUntracked[f]; !existedBefore {
				res.Findings = append(res.Findings, Finding{
					RuleID:  RuleHermeticityUntracked,
					Path:    f,
					Message: fmt.Sprintf("test execution created untracked file %q in worktree", f),
				})
			}
		}
	}

	if hc.ForbidIgnoredArtifacts {
		afterIgnored, err := gitwt.ListIgnoredArtifacts(ctx, ec.WorktreeDir)
		if err != nil {
			return res, fmt.Errorf("list post-test ignored artifacts: %w", err)
		}
		for _, f := range afterIgnored {
			if _, existedBefore := ec.Hermeticity.PreIgnored[f]; !existedBefore {
				res.Findings = append(res.Findings, Finding{
					RuleID:  RuleHermeticityIgnoredArtifact,
					Path:    f,
					Message: fmt.Sprintf("test execution created ignored artifact %q in worktree", f),
				})
			}
		}
	}

	for _, before := range ec.Hermeticity.HostPaths {
		afterInfo, err := os.Lstat(before.ResolvedPath)
		afterExists := err == nil
		if err != nil && !os.IsNotExist(err) {
			return res, fmt.Errorf("post-test stat %q: %w", before.ResolvedPath, err)
		}

		switch {
		case !before.Exists && afterExists:
			res.Findings = append(res.Findings, Finding{
				RuleID:  RuleHermeticityHostPathCreated,
				Path:    before.Path,
				Message: fmt.Sprintf("forbidden host path %q was created during evaluation", before.Path),
			})
		case before.Exists && !afterExists:
			res.Findings = append(res.Findings, Finding{
				RuleID:  RuleHermeticityHostPathDeleted,
				Path:    before.Path,
				Message: fmt.Sprintf("forbidden host path %q was deleted during evaluation", before.Path),
			})
		case before.Exists && afterExists && !afterInfo.ModTime().Equal(before.ModTime):
			res.Findings = append(res.Findings, Finding{
				RuleID:  RuleHermeticityHostPathModified,
				Path:    before.Path,
				Message: fmt.Sprintf("forbidden host path %q mtime changed during evaluation (%s -> %s)",
					before.Path, before.ModTime.UTC().Format(time.RFC3339Nano), afterInfo.ModTime().UTC().Format(time.RFC3339Nano)),
			})
		}
	}

	res.DurationMS = time.Since(start).Milliseconds()
	if len(res.Findings) > 0 {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("%d hermeticity violation(s)", len(res.Findings))
	} else {
		res.Summary = "worktree and host paths clean"
	}
	return res, nil
}

func resolveHostPath(contractDir, raw string) (string, error) {
	if raw == "~" || strings.HasPrefix(raw, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if raw == "~" {
			return filepath.Clean(home), nil
		}
		return filepath.Clean(filepath.Join(home, raw[2:])), nil
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw), nil
	}
	return filepath.Clean(filepath.Join(contractDir, raw)), nil
}
