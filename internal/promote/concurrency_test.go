package promote_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dakoro/trammel/internal/cli"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
	_ "modernc.org/sqlite"
)

func TestPromoteConcurrentDoubleCommit(t *testing.T) {
	f := setupPromoFixture(t)
	ctx := context.Background()

	// Barrier ensures both goroutines complete fresh verify against the exact
	// same base_sha and then race into syscall.Flock simultaneously.
	// If either goroutine fails before reaching the barrier, release the other
	// immediately instead of deadlocking so the exact error is surfaced.
	var mu sync.Mutex
	arrived := 0
	exitedEarly := false
	release := make(chan struct{})
	signalRelease := func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}

	barrier := func(_ context.Context) error {
		mu.Lock()
		arrived++
		if arrived == 2 || exitedEarly {
			signalRelease()
		}
		mu.Unlock()
		<-release
		return nil
	}

	type outcome struct {
		res  promote.Result
		code int
	}
	results := make([]outcome, 2)
	var runWG sync.WaitGroup
	runWG.Add(2)

	for i := 0; i < 2; i++ {
		idx := i
		go func() {
			defer func() {
				mu.Lock()
				exitedEarly = true
				signalRelease()
				mu.Unlock()
				runWG.Done()
			}()
			res, code := promote.Execute(ctx, promote.Options{
				ContractPath:        f.contractPath,
				DiffPath:            f.validDiff,
				DBPath:              f.dbPath,
				TargetBranch:        "main",
				Mode:                promote.ModeCommit,
				CommitMessage:       "concurrent promote attempt",
				Verify:              realVerify,
				TestHookAfterVerify: barrier,
			})
			results[idx] = outcome{res: res, code: code}
		}()
	}

	runWG.Wait()

	var winners, drifters []outcome
	for _, o := range results {
		switch {
		case o.code == promote.ExitPass && o.res.Status == promote.StatusPromoted:
			winners = append(winners, o)
		case o.code == promote.ExitError && o.res.Reason == promote.ReasonTOCTOUDrift:
			drifters = append(drifters, o)
		default:
			t.Errorf("unexpected concurrent promote outcome: code=%d res=%+v", o.code, o.res)
		}
	}

	if len(winners) != 1 || len(drifters) != 1 {
		t.Fatalf("expected exactly 1 PROMOTED and 1 toctou_drift, got winners=%d drifters=%d (results=%+v)",
			len(winners), len(drifters), results)
	}
	winnerSHA := winners[0].res.NewSHA
	if winnerSHA == "" || winnerSHA == f.baseSHA {
		t.Fatalf("expected winner NewSHA to advance beyond baseSHA, got %q", winnerSHA)
	}

	head := strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
	if head != winnerSHA {
		t.Fatalf("HEAD=%s does not match winner NewSHA=%s", head, winnerSHA)
	}

	assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, winnerSHA)
}

func TestPromoteContextCancellationAtEachStage(t *testing.T) {
	t.Run("cancel during verify leaves zero orphan worktrees", func(t *testing.T) {
		f := setupPromoFixture(t)
		ctx, cancel := context.WithCancel(context.Background())

		verifyStarted := make(chan struct{})
		cancellingVerify := func(vctx context.Context, c *contract.Contract, rawDiff []byte, baseSHA, disclosure string) (report.Verdict, error) {
			// Create a real worktree inside verify just like ExecuteVerify does,
			// then cancel ctx mid-flight and run ExecuteVerify to ensure clean teardown.
			close(verifyStarted)
			<-vctx.Done()
			return realVerify(vctx, c, rawDiff, baseSHA, disclosure)
		}

		go func() {
			<-verifyStarted
			cancel()
		}()

		res, code := promote.Execute(ctx, promote.Options{
			ContractPath: f.contractPath,
			DiffPath:     f.validDiff,
			DBPath:       f.dbPath,
			Mode:         promote.ModeCommit,
			Verify:       cancellingVerify,
		})
		if code != promote.ExitError || res.Status != promote.StatusError {
			t.Fatalf("expected ExitError on cancel during verify, got code=%d res=%+v", code, res)
		}

		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, "")
	})

	t.Run("cancel during real verify command leaves zero orphan worktrees", func(t *testing.T) {
		f := setupPromoFixture(t)

		// Add a slow static command so ExecuteVerify has an active ephemeral worktree when cancelled.
		slowContract := filepath.Join(f.hostDir, "slow_trammel.toml")
		if err := os.WriteFile(slowContract, []byte(`
schema_version = 1
name = "promo-slow-cancel"
repo = "`+filepath.ToSlash(f.repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[[gates.static.commands]]
id = "slow-gate"
cmd = ["sh", "-c", "sleep 5"]
timeout = "10s"
`), 0o644); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
		defer cancel()

		res, code := promote.Execute(ctx, promote.Options{
			ContractPath: slowContract,
			DiffPath:     f.validDiff,
			DBPath:       f.dbPath,
			Mode:         promote.ModeCommit,
			Verify:       realVerify,
		})
		if code != promote.ExitError || res.Status != promote.StatusError {
			t.Fatalf("expected ExitError when verify command is cancelled, got code=%d res=%+v", code, res)
		}

		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, "")
	})

	t.Run("cancel while waiting on exclusive Flock", func(t *testing.T) {
		f := setupPromoFixture(t)
		canonRepo, err := contract.CanonicalPath(f.repoDir)
		if err != nil {
			t.Fatal(err)
		}
		lockDir := filepath.Dir(f.dbPath)

		// Hold the exclusive repo lock externally so promote blocks waiting on Flock.
		unlockHolder, err := promote.AcquireRepoLockForTest(context.Background(), lockDir, canonRepo)
		if err != nil {
			t.Fatalf("AcquireRepoLockForTest: %v", err)
		}
		defer func() { _ = unlockHolder() }()

		ctx, cancel := context.WithCancel(context.Background())
		aboutToLock := make(chan struct{})

		go func() {
			<-aboutToLock
			// Give promote a moment to enter the Flock wait loop, then cancel.
			time.Sleep(35 * time.Millisecond)
			cancel()
		}()

		start := time.Now()
		res, code := promote.Execute(ctx, promote.Options{
			ContractPath: f.contractPath,
			DiffPath:     f.validDiff,
			DBPath:       f.dbPath,
			Mode:         promote.ModeCommit,
			Verify:       realVerify,
			TestHookAfterVerify: func(_ context.Context) error {
				close(aboutToLock)
				return nil
			},
		})
		elapsed := time.Since(start)

		if code != promote.ExitError || res.Status != promote.StatusError {
			t.Fatalf("expected ExitError when cancelled waiting on Flock, got code=%d res=%+v", code, res)
		}
		if !strings.Contains(res.Error, "cancelled") && !strings.Contains(res.Error, "canceled") {
			t.Fatalf("expected cancellation message, got %q", res.Error)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("Flock wait did not cancel promptly (took %s)", elapsed)
		}

		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, "")
	})
}

func TestPromoteDBRecordFailureRollback(t *testing.T) {
	ctx := context.Background()

	t.Run("rollback after git commit when SQLite promotion insert fails", func(t *testing.T) {
		f := setupPromoFixture(t)

		var headAtFailure string
		opts := promote.Options{
			ContractPath:  f.contractPath,
			DiffPath:      f.addFileDiff,
			DBPath:        f.dbPath,
			TargetBranch:  "main",
			Mode:          promote.ModeCommit,
			CommitMessage: "should rollback on DB write failure",
			Verify:        realVerify,
		}
		promote.WithTestBeforeRecordPromotionHook(&opts, func(_ context.Context, rec store.PromotionRecord) error {
			if rec.Status == store.PromotionStatusPromoted {
				headAtFailure = strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
				return errors.New("injected SQLite disk I/O error")
			}
			return nil
		})

		res, code := promote.Execute(ctx, opts)
		if code != promote.ExitError || res.Status != promote.StatusError {
			t.Fatalf("expected ExitError(2), got code=%d res=%+v", code, res)
		}
		if res.Reason != promote.ReasonDBRecordFailed {
			t.Fatalf("expected reason %q, got %q (err=%q)", promote.ReasonDBRecordFailed, res.Reason, res.Error)
		}
		if headAtFailure == "" || headAtFailure == f.baseSHA {
			t.Fatalf("expected git commit to have advanced HEAD before DB failure injection, got %q", headAtFailure)
		}
		if res.NewSHA != "" {
			t.Fatalf("expected NewSHA cleared after rollback, got %q", res.NewSHA)
		}

		// JSON payload must be valid and carry ERROR + promote.db_record_failed.
		rawJSON, err := promote.FormatJSON(res)
		if err != nil {
			t.Fatalf("FormatJSON: %v", err)
		}
		var parsed promote.Result
		if err := json.Unmarshal(rawJSON, &parsed); err != nil {
			t.Fatalf("unmarshal promote JSON: %v\n%s", err, string(rawJSON))
		}
		if parsed.Status != promote.StatusError || parsed.Reason != promote.ReasonDBRecordFailed {
			t.Fatalf("unexpected JSON payload: %+v", parsed)
		}

		// Repo must be rolled back to baseSHA with extra.txt removed and app.txt intact.
		if _, err := os.Stat(filepath.Join(f.repoDir, "extra.txt")); !os.IsNotExist(err) {
			t.Fatalf("expected extra.txt removed on rollback, stat err=%v", err)
		}
		data, _ := os.ReadFile(filepath.Join(f.repoDir, "app.txt"))
		if string(data) != "hello\n" {
			t.Fatalf("expected app.txt restored, got %q", string(data))
		}

		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, headAtFailure)
	})

	t.Run("rollback after ff-merge when SQLite promotion insert fails", func(t *testing.T) {
		f := setupPromoFixture(t)

		runGitOut(t, f.repoDir, "checkout", "-b", "cand-ff-rb")
		if err := os.WriteFile(filepath.Join(f.repoDir, "app.txt"), []byte("hello ff rollback\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.repoDir, "extra.txt"), []byte("ff extra\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitOut(t, f.repoDir, "add", "app.txt", "extra.txt")
		runGitOut(t, f.repoDir, "commit", "-m", "ff candidate")
		branchSHA := strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
		runGitOut(t, f.repoDir, "checkout", "main")

		var headAtFailure string
		opts := promote.Options{
			ContractPath: f.contractPath,
			BranchRef:    "cand-ff-rb",
			TargetBranch: "main",
			DBPath:       f.dbPath,
			Mode:         promote.ModeFFMerge,
			Verify:       realVerify,
		}
		promote.WithTestBeforeRecordPromotionHook(&opts, func(_ context.Context, rec store.PromotionRecord) error {
			if rec.Status == store.PromotionStatusPromoted {
				headAtFailure = strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
				return errors.New("injected SQLite failure post ff-merge")
			}
			return nil
		})

		res, code := promote.Execute(ctx, opts)
		if code != promote.ExitError || res.Status != promote.StatusError || res.Reason != promote.ReasonDBRecordFailed {
			t.Fatalf("expected ExitError with %q, got code=%d res=%+v", promote.ReasonDBRecordFailed, code, res)
		}
		if headAtFailure != branchSHA {
			t.Fatalf("expected HEAD=%s right after ff-merge, got %s", branchSHA, headAtFailure)
		}

		if _, err := os.Stat(filepath.Join(f.repoDir, "extra.txt")); !os.IsNotExist(err) {
			t.Fatalf("expected extra.txt removed after ff-merge rollback, stat err=%v", err)
		}
		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, branchSHA)
	})

	t.Run("rollback after git apply removes newly created files when SQLite insert fails", func(t *testing.T) {
		f := setupPromoFixture(t)

		opts := promote.Options{
			ContractPath: f.contractPath,
			DiffPath:     f.addFileDiff,
			DBPath:       f.dbPath,
			Mode:         promote.ModeApply,
			Verify:       realVerify,
		}
		promote.WithTestBeforeRecordPromotionHook(&opts, func(_ context.Context, rec store.PromotionRecord) error {
			if rec.Status == store.PromotionStatusPromoted {
				// Confirm git apply actually wrote extra.txt before failing DB insert.
				if _, err := os.Stat(filepath.Join(f.repoDir, "extra.txt")); err != nil {
					t.Errorf("expected extra.txt to exist before apply rollback: %v", err)
				}
				return errors.New("injected SQLite failure post apply")
			}
			return nil
		})

		res, code := promote.Execute(ctx, opts)
		if code != promote.ExitError || res.Status != promote.StatusError || res.Reason != promote.ReasonDBRecordFailed {
			t.Fatalf("expected ExitError with %q, got code=%d res=%+v", promote.ReasonDBRecordFailed, code, res)
		}

		if _, err := os.Stat(filepath.Join(f.repoDir, "extra.txt")); !os.IsNotExist(err) {
			t.Fatalf("expected newly applied extra.txt to be removed on rollback, stat err=%v", err)
		}
		data, _ := os.ReadFile(filepath.Join(f.repoDir, "app.txt"))
		if string(data) != "hello\n" {
			t.Fatalf("expected app.txt restored to original content, got %q", string(data))
		}
		if err := gitwt.CheckRepoClean(ctx, f.repoDir); err != nil {
			t.Fatalf("repo dirty after apply rollback: %v", err)
		}

		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, "")
	})

	t.Run("CLI JSON ERROR on real SQLite promotions trigger failure after git commit", func(t *testing.T) {
		f := setupPromoFixture(t)

		// Initialize schema and install a SQLite trigger that aborts PROMOTED inserts.
		st, err := store.Open(f.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		_ = st.Close()

		rawDB, err := sql.Open("sqlite", f.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB.Exec(`
CREATE TRIGGER fail_promoted_finalize
BEFORE UPDATE ON promotions
WHEN NEW.status = 'PROMOTED'
BEGIN
    SELECT RAISE(ABORT, 'simulated sqlite write failure');
END;`); err != nil {
			_ = rawDB.Close()
			t.Fatal(err)
		}
		_ = rawDB.Close()

		var stdout, stderr bytes.Buffer
		code := cli.Run(ctx, []string{
			"promote",
			"--contract", f.contractPath,
			"--diff", f.addFileDiff,
			"--db", f.dbPath,
			"--mode", "commit",
			"--format", "json",
		}, nil, &stdout, &stderr)

		if code != cli.ExitError {
			t.Fatalf("expected exit 2, got %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected silent stderr under --format json, got %q", stderr.String())
		}

		var res promote.Result
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("invalid JSON on stdout: %v\n%s", err, stdout.String())
		}
		if res.Status != promote.StatusError || res.Reason != promote.ReasonDBRecordFailed {
			t.Fatalf("expected ERROR + %q, got %+v", promote.ReasonDBRecordFailed, res)
		}

		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, "")
	})
}
