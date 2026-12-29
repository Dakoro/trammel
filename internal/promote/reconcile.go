package promote

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
)

// ReconcileOutcome describes how one orphaned IN_FLIGHT promotion row was resolved.
type ReconcileOutcome struct {
	PromotionID string `json:"promotion_id"`
	RepoPath    string `json:"repo_path"`
	BaseSHA     string `json:"base_sha"`
	NewSHA      string `json:"new_sha,omitempty"`
	OldStatus   string `json:"old_status"`
	NewStatus   string `json:"new_status"`
	Detail      string `json:"detail,omitempty"`
}

// ReconcileConflictError indicates that an IN_FLIGHT (or previously flagged
// CONFLICT_MANUAL) promotion could not be safely reconciled automatically
// without risking data loss or overwriting unexpected Git history.
type ReconcileConflictError struct {
	PromotionID string
	RepoPath    string
	Detail      string
}

func (e *ReconcileConflictError) Error() string {
	return fmt.Sprintf("%s: promotion %s in %q requires manual resolution: %s",
		ReasonReconcileConflict, e.PromotionID, e.RepoPath, e.Detail)
}

// IsReconcileConflict reports whether err is (or wraps) a ReconcileConflictError.
func IsReconcileConflict(err error) bool {
	var ce *ReconcileConflictError
	return errors.As(err, &ce)
}

// Reconcile acquires the per-repository exclusive lock and reconciles orphaned
// IN_FLIGHT promotions for repoPath (or across all repositories recorded in st
// when repoPath == ""). Designed for reuse by `trammel doctor --reconcile`.
func Reconcile(ctx context.Context, st *store.Store, repoPath string) ([]ReconcileOutcome, error) {
	if st == nil {
		return nil, fmt.Errorf("store is required for reconciliation")
	}

	lockDir := filepath.Join(os.TempDir(), "trammel-locks")
	if st.Path() != "" {
		lockDir = filepath.Dir(st.Path())
	}

	var repos []string
	if strings.TrimSpace(repoPath) != "" {
		canonRepo, err := contract.CanonicalPath(repoPath)
		if err != nil {
			return nil, fmt.Errorf("canonicalize repo path %q: %w", repoPath, err)
		}
		repos = []string{canonRepo}
	} else {
		inFlight, err := st.ListInFlightPromotions("")
		if err != nil {
			return nil, err
		}
		seen := make(map[string]struct{})
		for _, rec := range inFlight {
			if rec.RepoPath == "" {
				continue
			}
			if _, ok := seen[rec.RepoPath]; !ok {
				seen[rec.RepoPath] = struct{}{}
				repos = append(repos, rec.RepoPath)
			}
		}
		sort.Strings(repos)
	}

	var allOutcomes []ReconcileOutcome
	for _, repo := range repos {
		unlock, err := acquireRepoLock(ctx, lockDir, repo)
		if err != nil {
			return allOutcomes, err
		}
		outcomes, recErr := ReconcileRepo(ctx, st, repo)
		uErr := unlock()
		allOutcomes = append(allOutcomes, outcomes...)
		if recErr != nil {
			return allOutcomes, recErr
		}
		if uErr != nil {
			return allOutcomes, uErr
		}
	}
	return allOutcomes, nil
}

// ReconcileRepo idempotently reconciles all orphaned IN_FLIGHT promotion rows
// for repoPath. Callers holding the exclusive repository Flock guarantee that
// no live `trammel promote` process is actively mutating repoPath.
//
// If any IN_FLIGHT row cannot be unambiguously reconciled (or an unresolved
// CONFLICT_MANUAL row already exists for repoPath), ReconcileRepo returns a
// *ReconcileConflictError (fail-closed, never overwriting Git blindly).
func ReconcileRepo(ctx context.Context, st *store.Store, repoPath string) ([]ReconcileOutcome, error) {
	if st == nil {
		return nil, nil
	}
	canonRepo, err := contract.CanonicalPath(repoPath)
	if err != nil {
		return nil, fmt.Errorf("canonicalize repo path %q: %w", repoPath, err)
	}

	inFlight, err := st.ListInFlightPromotions(canonRepo)
	if err != nil {
		return nil, fmt.Errorf("list in-flight promotions: %w", err)
	}

	var outcomes []ReconcileOutcome
	var firstConflict *ReconcileConflictError

	for _, rec := range inFlight {
		out, conflictErr, err := reconcileOne(ctx, st, canonRepo, rec)
		if err != nil {
			return outcomes, err
		}
		outcomes = append(outcomes, out)
		if conflictErr != nil && firstConflict == nil {
			firstConflict = conflictErr
		}
	}

	if firstConflict != nil {
		return outcomes, firstConflict
	}

	// Fail closed if a previously flagged CONFLICT_MANUAL row remains unresolved on this repo.
	conflicts, err := st.ListConflictManualPromotions(canonRepo)
	if err != nil {
		return outcomes, fmt.Errorf("list conflict promotions: %w", err)
	}
	if len(conflicts) > 0 {
		c := conflicts[0]
		return outcomes, &ReconcileConflictError{
			PromotionID: c.ID,
			RepoPath:    canonRepo,
			Detail:      fmt.Sprintf("unresolved CONFLICT_MANUAL promotion (base_sha=%s, mode=%s)", c.BaseSHA, c.Mode),
		}
	}

	return outcomes, nil
}

func reconcileOne(ctx context.Context, st *store.Store, canonRepo string, rec store.PromotionRecord) (ReconcileOutcome, *ReconcileConflictError, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	out := ReconcileOutcome{
		PromotionID: rec.ID,
		RepoPath:    canonRepo,
		BaseSHA:     rec.BaseSHA,
		OldStatus:   rec.Status,
	}

	headSHA, err := gitwt.ResolveRef(ctx, canonRepo, "HEAD")
	if err != nil {
		return out, nil, fmt.Errorf("reconcile %s: resolve HEAD: %w", rec.ID, err)
	}

	cleanErr := gitwt.CheckRepoClean(ctx, canonRepo)
	isClean := cleanErr == nil

	// Case A: Commit or ff-merge durably landed before crash prior to FinalizePromotion.
	if (rec.Mode == ModeCommit || rec.Mode == ModeFFMerge) && headSHA != rec.BaseSHA && isClean {
		isAnc, ancErr := gitwt.IsAncestor(ctx, canonRepo, rec.BaseSHA, headSHA)
		if ancErr == nil && isAnc {
			matched := false
			switch rec.Mode {
			case ModeCommit:
				body, bodyErr := gitwt.CommitMessageBody(ctx, canonRepo, "HEAD")
				if bodyErr == nil && hasExactTrammelTrailers(body, rec.ContractSHA256, rec.BaseSHA, rec.DiffSHA256) {
					matched = true
				}
			case ModeFFMerge:
				diffBytes, diffErr := gitwt.ExtractDiffBetweenSHAs(ctx, canonRepo, rec.BaseSHA, headSHA)
				if diffErr == nil && report.DiffSHA256(diffBytes) == rec.DiffSHA256 {
					matched = true
				}
			}
			if matched {
				_ = gitwt.PruneWorktrees(ctx, canonRepo)
				if err := st.ReconcilePromotion(rec.ID, store.PromotionStatusCommittedReconciled, headSHA, now); err != nil {
					return out, nil, err
				}
				out.NewSHA = headSHA
				out.NewStatus = store.PromotionStatusCommittedReconciled
				out.Detail = fmt.Sprintf("reconciled committed %s at %s", rec.Mode, headSHA)
				return out, nil, nil
			}
		}
	}

	// Case B: Crash occurred before Git mutation (HEAD == base_sha and repo clean).
	if headSHA == rec.BaseSHA && isClean {
		_ = gitwt.PruneWorktrees(ctx, canonRepo)
		if err := st.ReconcilePromotion(rec.ID, store.PromotionStatusAbortedCrash, "", now); err != nil {
			return out, nil, err
		}
		out.NewStatus = store.PromotionStatusAbortedCrash
		out.Detail = "crash before git mutation; marked ABORTED_CRASH"
		return out, nil, nil
	}

	// Case C: Crash during `git apply --index` before `git commit` on rec.BaseSHA.
	// Only clean up automatically if every dirty path belongs strictly to rec.DiffSHA256.
	if headSHA == rec.BaseSHA && !isClean && rec.Mode == ModeCommit {
		inProg, opErr := gitwt.HasInProgressGitOp(ctx, canonRepo)
		if opErr == nil && inProg == "" {
			if cleaned, detail := tryCleanInterruptedApply(ctx, st, canonRepo, rec); cleaned {
				_ = gitwt.PruneWorktrees(ctx, canonRepo)
				if err := st.ReconcilePromotion(rec.ID, store.PromotionStatusAbortedCrash, "", now); err != nil {
					return out, nil, err
				}
				out.NewStatus = store.PromotionStatusAbortedCrash
				out.Detail = detail
				return out, nil, nil
			}
		}
	}

	// Ambiguous or diverged repository state -> fail closed, never overwrite Git.
	detail := fmt.Sprintf("HEAD=%s (expected base_sha=%s, mode=%s, clean=%t) does not match expected Trammel trailers or diff",
		headSHA, rec.BaseSHA, rec.Mode, isClean)
	if err := st.ReconcilePromotion(rec.ID, store.PromotionStatusConflictManual, "", now); err != nil {
		return out, nil, err
	}
	out.NewStatus = store.PromotionStatusConflictManual
	out.Detail = detail
	return out, &ReconcileConflictError{
		PromotionID: rec.ID,
		RepoPath:    canonRepo,
		Detail:      detail,
	}, nil
}

func tryCleanInterruptedApply(ctx context.Context, st *store.Store, canonRepo string, rec store.PromotionRecord) (bool, string) {
	rawDiff, found, err := st.GetRunDiff(rec.DiffSHA256)
	if err != nil || !found || report.DiffSHA256(rawDiff) != rec.DiffSHA256 {
		return false, ""
	}
	parsed, err := gitwt.ParseDiff(rawDiff)
	if err != nil || len(parsed.Files) == 0 {
		return false, ""
	}

	allowed := make(map[string]struct{}, len(parsed.Files)*2)
	var newPaths []string
	seenNew := make(map[string]struct{})
	for _, f := range parsed.Files {
		if f.OldPath != "" {
			allowed[f.OldPath] = struct{}{}
		}
		if f.NewPath != "" {
			allowed[f.NewPath] = struct{}{}
			if f.IsNew || f.IsRename || f.IsCopy {
				if _, dup := seenNew[f.NewPath]; !dup {
					seenNew[f.NewPath] = struct{}{}
					newPaths = append(newPaths, f.NewPath)
				}
			}
		}
	}

	dirtyPaths, err := gitwt.DirtyPaths(ctx, canonRepo)
	if err != nil || len(dirtyPaths) == 0 {
		return false, ""
	}
	for _, p := range dirtyPaths {
		if _, ok := allowed[p]; !ok {
			// Unrelated dirty file present -> refuse automatic cleanup.
			return false, ""
		}
	}

	if err := gitwt.ResetHard(ctx, canonRepo, rec.BaseSHA); err != nil {
		return false, ""
	}
	if len(newPaths) > 0 {
		if err := gitwt.CleanSpecificUntracked(ctx, canonRepo, newPaths); err != nil {
			return false, ""
		}
		// Remove any empty parent directories created by newly added files.
		for _, rel := range newPaths {
			target := filepath.Join(canonRepo, filepath.FromSlash(rel))
			dir := filepath.Dir(target)
			for dir != canonRepo && contract.IsPathWithin(canonRepo, dir) {
				if os.Remove(dir) != nil {
					break
				}
				dir = filepath.Dir(dir)
			}
		}
	}
	if err := gitwt.CheckRepoClean(ctx, canonRepo); err != nil {
		return false, ""
	}
	return true, fmt.Sprintf("restored interrupted commit apply on %s (%d diff path(s))", rec.BaseSHA, len(dirtyPaths))
}

func hasExactTrammelTrailers(body, contractSHA, baseSHA, diffSHA string) bool {
	if contractSHA == "" || baseSHA == "" || diffSHA == "" {
		return false
	}
	wantContract := "Trammel-Contract-SHA256: " + contractSHA
	wantBase := "Trammel-Base-SHA: " + baseSHA
	wantDiff := "Trammel-Diff-SHA256: " + diffSHA

	var gotContract, gotBase, gotDiff bool
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		switch line {
		case wantContract:
			gotContract = true
		case wantBase:
			gotBase = true
		case wantDiff:
			gotDiff = true
		}
	}
	return gotContract && gotBase && gotDiff
}
