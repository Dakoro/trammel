//go:build unix

package promote_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
)

// TestPromoteSIGKILLHelper acts as the child OS process invoked by real SIGKILL
// tests. It runs promote.Execute and pauses at TRAMMEL_TEST_CRASH_POINT until
// killed with an uncatchable SIGKILL from the parent test.
func TestPromoteSIGKILLHelper(t *testing.T) {
	if os.Getenv("TRAMMEL_SIGKILL_HELPER") != "1" {
		return
	}

	crashPoint := os.Getenv("TRAMMEL_TEST_CRASH_POINT")
	readyFile := os.Getenv("TRAMMEL_TEST_READY_FILE")
	contractPath := os.Getenv("TRAMMEL_TEST_CONTRACT")
	diffPath := os.Getenv("TRAMMEL_TEST_DIFF")
	dbPath := os.Getenv("TRAMMEL_TEST_DB")
	mode := os.Getenv("TRAMMEL_TEST_MODE")
	if mode == "" {
		mode = promote.ModeCommit
	}

	signalReadyAndBlock := func(_ context.Context) error {
		tmp := readyFile + ".tmp"
		if err := os.WriteFile(tmp, []byte("READY\n"), 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, readyFile); err != nil {
			return err
		}
		// Block indefinitely until the parent process sends SIGKILL.
		select {}
	}

	opts := promote.Options{
		ContractPath:  contractPath,
		DiffPath:      diffPath,
		DBPath:        dbPath,
		TargetBranch:  "main",
		Mode:          mode,
		CommitMessage: "sigkill test commit",
		Verify:        realVerify,
	}
	switch crashPoint {
	case "after_intent_before_git":
		promote.WithTestAfterIntentHook(&opts, signalReadyAndBlock)
	case "after_git_before_finalize":
		promote.WithTestAfterGitHook(&opts, signalReadyAndBlock)
	default:
		t.Fatalf("unknown TRAMMEL_TEST_CRASH_POINT %q", crashPoint)
	}

	_, _ = promote.Execute(context.Background(), opts)
}

func spawnAndSIGKILLPromote(t *testing.T, f promoFixture, diffPath, crashPoint string) {
	t.Helper()

	readyFile := filepath.Join(t.TempDir(), "ready.flag")
	cmd := exec.Command(os.Args[0], "-test.run=^TestPromoteSIGKILLHelper$")
	cmd.Env = append(os.Environ(),
		"TRAMMEL_SIGKILL_HELPER=1",
		"TRAMMEL_TEST_CRASH_POINT="+crashPoint,
		"TRAMMEL_TEST_READY_FILE="+readyFile,
		"TRAMMEL_TEST_CONTRACT="+f.contractPath,
		"TRAMMEL_TEST_DIFF="+diffPath,
		"TRAMMEL_TEST_DB="+f.dbPath,
		"TRAMMEL_TEST_MODE="+promote.ModeCommit,
	)

	var stderr strings.Builder
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("start SIGKILL helper: %v", err)
	}

	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("timed out waiting for crash point %q (stderr=%s)", crashPoint, stderr.String())
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Send real uncatchable SIGKILL.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("SIGKILL helper process: %v", err)
	}
	err := cmd.Wait()
	if err == nil {
		t.Fatalf("expected non-zero exit after SIGKILL, got nil")
	}
}

func TestPromoteSIGKILLAfterIntentBeforeGit(t *testing.T) {
	ctx := context.Background()

	t.Run("ReconcileRepo marks ABORTED_CRASH and subsequent promote succeeds", func(t *testing.T) {
		f := setupPromoFixture(t)
		spawnAndSIGKILLPromote(t, f, f.validDiff, "after_intent_before_git")

		// Confirm IN_FLIGHT row survived SIGKILL durably in SQLite WAL and HEAD is untouched.
		st, err := store.Open(f.dbPath)
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		canonRepo, err := contract.CanonicalPath(f.repoDir)
		if err != nil {
			t.Fatal(err)
		}
		inFlight, err := st.ListInFlightPromotions(canonRepo)
		if err != nil {
			t.Fatalf("ListInFlightPromotions: %v", err)
		}
		if len(inFlight) != 1 {
			t.Fatalf("expected 1 IN_FLIGHT promotion after SIGKILL, got %d (%+v)", len(inFlight), inFlight)
		}
		headBefore := strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
		if headBefore != f.baseSHA {
			t.Fatalf("expected HEAD unchanged at baseSHA %s, got %s", f.baseSHA, headBefore)
		}

		// Reconcile must transition IN_FLIGHT -> ABORTED_CRASH.
		outcomes, err := promote.Reconcile(ctx, st, f.repoDir)
		if err != nil {
			t.Fatalf("promote.Reconcile: %v", err)
		}
		if len(outcomes) != 1 || outcomes[0].NewStatus != store.PromotionStatusAbortedCrash {
			t.Fatalf("expected 1 ABORTED_CRASH outcome, got %+v", outcomes)
		}
		_ = st.Close()

		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, "")

		// Subsequent promotion must succeed cleanly.
		res, code := promote.Execute(ctx, promote.Options{
			ContractPath:  f.contractPath,
			DiffPath:      f.validDiff,
			DBPath:        f.dbPath,
			TargetBranch:  "main",
			Mode:          promote.ModeCommit,
			CommitMessage: "promote after crash recovery",
			Verify:        realVerify,
		})
		if code != promote.ExitPass || res.Status != promote.StatusPromoted || res.NewSHA == "" {
			t.Fatalf("expected subsequent promote PASS, got code=%d res=%+v", code, res)
		}
		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, res.NewSHA)
	})

	t.Run("second promote automatically reconciles orphan IN_FLIGHT and succeeds", func(t *testing.T) {
		f := setupPromoFixture(t)
		spawnAndSIGKILLPromote(t, f, f.validDiff, "after_intent_before_git")

		res, code := promote.Execute(ctx, promote.Options{
			ContractPath:  f.contractPath,
			DiffPath:      f.validDiff,
			DBPath:        f.dbPath,
			TargetBranch:  "main",
			Mode:          promote.ModeCommit,
			CommitMessage: "auto-reconciled promote",
			Verify:        realVerify,
		})
		if code != promote.ExitPass || res.Status != promote.StatusPromoted || res.NewSHA == "" {
			t.Fatalf("expected auto-reconciled promote PASS, got code=%d res=%+v", code, res)
		}

		st, err := store.OpenReadOnly(f.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		promos, err := st.ListPromotions(f.contractSHA)
		_ = st.Close()
		if err != nil {
			t.Fatal(err)
		}
		var sawAborted, sawPromoted bool
		for _, p := range promos {
			if p.Status == store.PromotionStatusAbortedCrash {
				sawAborted = true
			}
			if p.Status == store.PromotionStatusPromoted && p.NewSHA == res.NewSHA {
				sawPromoted = true
			}
		}
		if !sawAborted || !sawPromoted {
			t.Fatalf("expected both ABORTED_CRASH and PROMOTED rows, got %+v", promos)
		}
		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, res.NewSHA)
	})
}

func TestPromoteSIGKILLAfterGitBeforeFinalize(t *testing.T) {
	ctx := context.Background()
	f := setupPromoFixture(t)

	spawnAndSIGKILLPromote(t, f, f.addFileDiff, "after_git_before_finalize")

	// Confirm Git commit landed durably and DB still has IN_FLIGHT row.
	headAfterKill := strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
	if headAfterKill == "" || headAfterKill == f.baseSHA {
		t.Fatalf("expected Git commit to have landed before SIGKILL, HEAD=%s baseSHA=%s", headAfterKill, f.baseSHA)
	}

	st, err := store.Open(f.dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	canonRepo, err := contract.CanonicalPath(f.repoDir)
	if err != nil {
		t.Fatal(err)
	}
	inFlight, err := st.ListInFlightPromotions(canonRepo)
	if err != nil {
		t.Fatalf("ListInFlightPromotions: %v", err)
	}
	if len(inFlight) != 1 {
		t.Fatalf("expected 1 IN_FLIGHT promotion before reconcile, got %d", len(inFlight))
	}

	// Reconcile must recognize Trammel trailers on HEAD and mark COMMITTED_RECONCILED.
	outcomes, err := promote.Reconcile(ctx, st, f.repoDir)
	if err != nil {
		t.Fatalf("promote.Reconcile: %v", err)
	}
	if len(outcomes) != 1 {
		t.Fatalf("expected 1 reconcile outcome, got %+v", outcomes)
	}
	if outcomes[0].NewStatus != store.PromotionStatusCommittedReconciled || outcomes[0].NewSHA != headAfterKill {
		t.Fatalf("expected COMMITTED_RECONCILED with new_sha=%s, got %+v", headAfterKill, outcomes[0])
	}

	// Idempotent second reconcile call must produce 0 outcomes and no error.
	outcomes2, err := promote.ReconcileRepo(ctx, st, f.repoDir)
	if err != nil {
		t.Fatalf("second ReconcileRepo: %v", err)
	}
	if len(outcomes2) != 0 {
		t.Fatalf("expected idempotent 0 outcomes on second reconcile, got %+v", outcomes2)
	}
	_ = st.Close()

	assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, headAfterKill)
}

func TestPromoteReconcileConflictManualAndInterruptedApply(t *testing.T) {
	ctx := context.Background()

	t.Run("diverged commit without Trammel trailers triggers CONFLICT_MANUAL fail-closed", func(t *testing.T) {
		f := setupPromoFixture(t)
		canonRepo, err := contract.CanonicalPath(f.repoDir)
		if err != nil {
			t.Fatal(err)
		}
		rawDiff, err := os.ReadFile(f.validDiff)
		if err != nil {
			t.Fatal(err)
		}
		diffSHA := report.DiffSHA256(rawDiff)

		st, err := store.Open(f.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		intentID, err := store.NewPromotionID()
		if err != nil {
			t.Fatal(err)
		}
		if err := st.BeginPromotionIntent(store.PromotionRecord{
			ID:             intentID,
			ContractName:   "promo-demo",
			ContractSHA256: f.contractSHA,
			BaseSHA:        f.baseSHA,
			DiffSHA256:     diffSHA,
			Mode:           promote.ModeCommit,
			PID:            999999,
			RepoPath:       canonRepo,
		}); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()

		// Simulate an external manual commit without Trammel trailers while IN_FLIGHT exists.
		if err := os.WriteFile(filepath.Join(f.repoDir, "app.txt"), []byte("manual diverged commit\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitOut(t, f.repoDir, "add", "app.txt")
		runGitOut(t, f.repoDir, "commit", "-m", "external commit without trammel trailers")
		divergedHead := strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))

		// Attempting a new promotion must fail closed with exit_code=2 and promote.reconcile_conflict,
		// without touching Git HEAD.
		res, code := promote.Execute(ctx, promote.Options{
			ContractPath: f.contractPath,
			DiffPath:     f.validDiff,
			DBPath:       f.dbPath,
			Mode:         promote.ModeCommit,
			Verify:       realVerify,
		})
		if code != promote.ExitError || res.Status != promote.StatusError {
			t.Fatalf("expected ExitError(2), got code=%d res=%+v", code, res)
		}
		if res.Reason != promote.ReasonReconcileConflict {
			t.Fatalf("expected reason %q, got %q (err=%q)", promote.ReasonReconcileConflict, res.Reason, res.Error)
		}

		// Git HEAD must NOT be overwritten.
		headAfter := strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
		if headAfter != divergedHead {
			t.Fatalf("reconciler overwrote Git HEAD: got %s, want %s", headAfter, divergedHead)
		}

		// DB row must be marked CONFLICT_MANUAL.
		stRO, err := store.OpenReadOnly(f.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		conflicts, err := stRO.ListConflictManualPromotions(canonRepo)
		_ = stRO.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(conflicts) != 1 || conflicts[0].ID != intentID || conflicts[0].ReconciledAt == "" {
			t.Fatalf("expected 1 CONFLICT_MANUAL row for %s, got %+v", intentID, conflicts)
		}
	})

	t.Run("Case C cleans interrupted apply matching diff and rejects unrelated dirty file", func(t *testing.T) {
		f := setupPromoFixture(t)
		canonRepo, err := contract.CanonicalPath(f.repoDir)
		if err != nil {
			t.Fatal(err)
		}
		rawDiff, err := os.ReadFile(f.addFileDiff)
		if err != nil {
			t.Fatal(err)
		}
		diffSHA := report.DiffSHA256(rawDiff)

		st, err := store.Open(f.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.PutRunDiff(diffSHA, rawDiff); err != nil {
			t.Fatal(err)
		}
		intentID, err := store.NewPromotionID()
		if err != nil {
			t.Fatal(err)
		}
		if err := st.BeginPromotionIntent(store.PromotionRecord{
			ID:             intentID,
			ContractName:   "promo-demo",
			ContractSHA256: f.contractSHA,
			BaseSHA:        f.baseSHA,
			DiffSHA256:     diffSHA,
			Mode:           promote.ModeCommit,
			PID:            999998,
			RepoPath:       canonRepo,
		}); err != nil {
			t.Fatal(err)
		}

		// Simulate crash right after `git apply --index` and before `git commit`.
		if err := gitwt.ApplyDiffToRepo(ctx, canonRepo, rawDiff, true); err != nil {
			t.Fatal(err)
		}

		outcomes, err := promote.ReconcileRepo(ctx, st, canonRepo)
		if err != nil {
			t.Fatalf("ReconcileRepo Case C failed: %v", err)
		}
		if len(outcomes) != 1 || outcomes[0].NewStatus != store.PromotionStatusAbortedCrash {
			t.Fatalf("expected Case C ABORTED_CRASH, got %+v", outcomes)
		}
		if err := gitwt.CheckRepoClean(ctx, canonRepo); err != nil {
			t.Fatalf("expected clean repo after Case C recovery: %v", err)
		}
		if _, err := os.Stat(filepath.Join(canonRepo, "extra.txt")); !os.IsNotExist(err) {
			t.Fatalf("expected extra.txt removed after Case C recovery")
		}

		// Now test ambiguity: dirty unrelated file must NOT be deleted and must trigger CONFLICT_MANUAL.
		intentID2, _ := store.NewPromotionID()
		if err := st.BeginPromotionIntent(store.PromotionRecord{
			ID:             intentID2,
			ContractName:   "promo-demo",
			ContractSHA256: f.contractSHA,
			BaseSHA:        f.baseSHA,
			DiffSHA256:     diffSHA,
			Mode:           promote.ModeCommit,
			PID:            999997,
			RepoPath:       canonRepo,
		}); err != nil {
			t.Fatal(err)
		}
		if err := gitwt.ApplyDiffToRepo(ctx, canonRepo, rawDiff, true); err != nil {
			t.Fatal(err)
		}
		strayFile := filepath.Join(canonRepo, "user_untracked_important.txt")
		if err := os.WriteFile(strayFile, []byte("do not delete\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		_, recErr := promote.ReconcileRepo(ctx, st, canonRepo)
		_ = st.Close()
		if !promote.IsReconcileConflict(recErr) {
			t.Fatalf("expected ReconcileConflictError when unrelated dirty file exists, got %v", recErr)
		}
		if _, err := os.Stat(strayFile); err != nil {
			t.Fatalf("reconciler must never delete unrelated user file: %v", err)
		}
	})
}
