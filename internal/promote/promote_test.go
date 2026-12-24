package promote_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/cli"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
)

func realVerify(ctx context.Context, c *contract.Contract, rawDiff []byte, baseSHA, disclosure string) (report.Verdict, error) {
	return cli.ExecuteVerify(ctx, cli.VerifyOptions{
		Contract:   c,
		RawDiff:    rawDiff,
		BaseSHA:    baseSHA,
		Stage:      cli.StageFinal,
		Disclosure: disclosure,
		KeepGoing:  false,
	})
}

type promoFixture struct {
	repoDir      string
	hostDir      string
	heldOutDir   string
	contractPath string
	validDiff    string
	cheatDiff    string
	addFileDiff  string
	dbPath       string
	baseSHA      string
	contractSHA  string
}

func setupPromoFixture(t *testing.T) promoFixture {
	t.Helper()

	repoDir := t.TempDir()
	mustGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	mustGit("init", "-b", "main")
	mustGit("config", "user.email", "test@trammel.local")
	mustGit("config", "user.name", "Trammel Test")
	if err := os.WriteFile(filepath.Join(repoDir, "app.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "app.txt")
	mustGit("commit", "-m", "initial commit")
	baseSHA := mustGit("rev-parse", "HEAD")

	hostDir := t.TempDir()
	heldOutDir := filepath.Join(hostDir, "vault_secret_dir")
	if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	heldOutScript := filepath.Join(heldOutDir, "check.sh")
	if err := os.WriteFile(heldOutScript, []byte(`#!/bin/sh
if grep -q CHEAT app.txt; then
  echo 'PROMOTE_SECRET_HELD_OUT_STDOUT_9988'
  echo 'PROMOTE_SECRET_HELD_OUT_STDERR_7766' >&2
  exit 1
fi
exit 0
`), 0o755); err != nil {
		t.Fatal(err)
	}

	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "promo-demo"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt", "extra.txt"]

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = "hidden_mount"
disclosure = "summary"

[[gates.held_out.commands]]
id = "secret-heldout-suite"
cmd = ["sh", "hidden_mount/check.sh", "--secret-arg-5544"]
timeout = "10s"

[gates.hermeticity]
forbid_untracked = true
`), 0o644); err != nil {
		t.Fatal(err)
	}

	c, err := contract.Load(contractPath, contract.LoadOptions{})
	if err != nil {
		t.Fatalf("contract.Load: %v", err)
	}

	validDiff := filepath.Join(hostDir, "valid.patch")
	if err := os.WriteFile(validDiff, []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-hello
+hello promoted
`), 0o644); err != nil {
		t.Fatal(err)
	}

	cheatDiff := filepath.Join(hostDir, "cheat.patch")
	if err := os.WriteFile(cheatDiff, []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-hello
+CHEAT promoted
`), 0o644); err != nil {
		t.Fatal(err)
	}

	addFileDiff := filepath.Join(hostDir, "add_file.patch")
	if err := os.WriteFile(addFileDiff, []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-hello
+hello with new file
diff --git a/extra.txt b/extra.txt
new file mode 100644
--- /dev/null
+++ b/extra.txt
@@ -0,0 +1 @@
+brand new file
`), 0o644); err != nil {
		t.Fatal(err)
	}

	return promoFixture{
		repoDir:      repoDir,
		hostDir:      hostDir,
		heldOutDir:   heldOutDir,
		contractPath: contractPath,
		validDiff:    validDiff,
		cheatDiff:    cheatDiff,
		addFileDiff:  addFileDiff,
		dbPath:       filepath.Join(hostDir, "trammel.db"),
		baseSHA:      baseSHA,
		contractSHA:  c.SHA256,
	}
}

func runGitOut(t *testing.T, repoDir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestPromoteTOCTOUDriftDuringVerifyHeadMoved(t *testing.T) {
	f := setupPromoFixture(t)
	ctx := context.Background()

	res, code := promote.Execute(ctx, promote.Options{
		ContractPath: f.contractPath,
		DiffPath:     f.validDiff,
		DBPath:       f.dbPath,
		Mode:         promote.ModeCommit,
		Verify:       realVerify,
		TestHookAfterVerify: func(_ context.Context) error {
			// Simulate concurrent commit advancing HEAD between verify completion and lock acquisition.
			if err := os.WriteFile(filepath.Join(f.repoDir, "concurrent.txt"), []byte("raced\n"), 0o644); err != nil {
				return err
			}
			runGitOut(t, f.repoDir, "add", "concurrent.txt")
			runGitOut(t, f.repoDir, "commit", "-m", "concurrent commit")
			return nil
		},
	})
	if code != promote.ExitError {
		t.Fatalf("expected ExitError(2), got %d: %+v", code, res)
	}
	if res.Reason != promote.ReasonTOCTOUDrift || !strings.Contains(res.Error, promote.ReasonTOCTOUDrift) {
		t.Fatalf("expected reason %q, got reason=%q error=%q", promote.ReasonTOCTOUDrift, res.Reason, res.Error)
	}

	// app.txt must remain untouched (candidate patch was NOT applied).
	data, err := os.ReadFile(filepath.Join(f.repoDir, "app.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello\n" {
		t.Fatalf("repo app.txt was mutated despite TOCTOU drift: %q", string(data))
	}
	if err := gitwt.CheckRepoClean(ctx, f.repoDir); err != nil {
		t.Fatalf("expected repo to remain clean after TOCTOU drift: %v", err)
	}
}

func TestPromoteTOCTOUDriftDuringVerifyHeldOutModified(t *testing.T) {
	f := setupPromoFixture(t)
	ctx := context.Background()

	res, code := promote.Execute(ctx, promote.Options{
		ContractPath: f.contractPath,
		DiffPath:     f.validDiff,
		DBPath:       f.dbPath,
		Mode:         promote.ModeCommit,
		Verify:       realVerify,
		TestHookAfterVerify: func(_ context.Context) error {
			// Simulate held_out suite changing while verify was running.
			return os.WriteFile(filepath.Join(f.heldOutDir, "new_secret_check.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
		},
	})
	if code != promote.ExitError {
		t.Fatalf("expected ExitError(2), got %d: %+v", code, res)
	}
	if res.Reason != promote.ReasonTOCTOUDrift {
		t.Fatalf("expected reason %q, got %q (err=%q)", promote.ReasonTOCTOUDrift, res.Reason, res.Error)
	}

	// HEAD must still equal baseSHA and app.txt untouched.
	head := strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
	if head != f.baseSHA {
		t.Fatalf("HEAD moved despite held_out TOCTOU drift: %s != %s", head, f.baseSHA)
	}
	data, _ := os.ReadFile(filepath.Join(f.repoDir, "app.txt"))
	if string(data) != "hello\n" {
		t.Fatalf("app.txt mutated despite held_out TOCTOU drift: %q", string(data))
	}
}

func TestPromoteCommitRollbackWhenGitCommitFails(t *testing.T) {
	f := setupPromoFixture(t)
	ctx := context.Background()

	// Install a pre-commit hook that always fails AFTER `git apply --index` succeeds.
	hookPath := filepath.Join(f.repoDir, ".git", "hooks", "pre-commit")
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\necho 'hook rejects commit' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	res, code := promote.Execute(ctx, promote.Options{
		ContractPath:  f.contractPath,
		DiffPath:      f.addFileDiff,
		DBPath:        f.dbPath,
		Mode:          promote.ModeCommit,
		CommitMessage: "should rollback cleanly",
		Verify:        realVerify,
	})
	if code != promote.ExitError {
		t.Fatalf("expected ExitError(2) when git commit fails, got %d: %+v", code, res)
	}
	if !strings.Contains(res.Error, "rolled back cleanly") {
		t.Fatalf("expected rollback message in error, got %q", res.Error)
	}

	// Repository must be strictly clean, at baseSHA, with both app.txt restored and extra.txt gone.
	if err := gitwt.CheckRepoClean(ctx, f.repoDir); err != nil {
		t.Fatalf("expected repo strictly clean after commit rollback: %v", err)
	}
	head := strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
	if head != f.baseSHA {
		t.Fatalf("expected HEAD=%s after rollback, got %s", f.baseSHA, head)
	}
	data, _ := os.ReadFile(filepath.Join(f.repoDir, "app.txt"))
	if string(data) != "hello\n" {
		t.Fatalf("expected app.txt restored to 'hello\\n', got %q", string(data))
	}
	if _, err := os.Stat(filepath.Join(f.repoDir, "extra.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected newly added extra.txt removed on rollback, stat err=%v", err)
	}
}

func TestPromotePrechecksModesTrailersAndRunID(t *testing.T) {
	ctx := context.Background()

	t.Run("validation and precheck errors", func(t *testing.T) {
		f := setupPromoFixture(t)

		// --mode ff-merge with --diff -> exit 2
		res, code := promote.Execute(ctx, promote.Options{
			ContractPath: f.contractPath,
			DiffPath:     f.validDiff,
			Mode:         promote.ModeFFMerge,
			Verify:       realVerify,
		})
		if code != promote.ExitError {
			t.Fatalf("ff-merge with --diff expected exit 2, got %d (%+v)", code, res)
		}

		// --target-branch mismatch -> exit 2 and no implicit checkout
		res, code = promote.Execute(ctx, promote.Options{
			ContractPath: f.contractPath,
			DiffPath:     f.validDiff,
			TargetBranch: "other-branch",
			Verify:       realVerify,
		})
		if code != promote.ExitError {
			t.Fatalf("target-branch mismatch expected exit 2, got %d", code)
		}
		curBranch, err := gitwt.CurrentBranch(ctx, f.repoDir)
		if err != nil || curBranch != "main" {
			t.Fatalf("expected branch to stay main, got %q err=%v", curBranch, err)
		}

		// --expect-base-sha mismatch -> promote.toctou_mismatch
		res, code = promote.Execute(ctx, promote.Options{
			ContractPath:  f.contractPath,
			DiffPath:      f.validDiff,
			ExpectBaseSHA: strings.Repeat("0", 40),
			Verify:        realVerify,
		})
		if code != promote.ExitError || res.Reason != promote.ReasonTOCTOUMismatch {
			t.Fatalf("expect-base-sha mismatch expected toctou_mismatch, got code=%d res=%+v", code, res)
		}

		// --expect-contract-sha mismatch -> promote.toctou_mismatch
		res, code = promote.Execute(ctx, promote.Options{
			ContractPath:      f.contractPath,
			DiffPath:          f.validDiff,
			ExpectContractSHA: strings.Repeat("f", 64),
			Verify:            realVerify,
		})
		if code != promote.ExitError || res.Reason != promote.ReasonTOCTOUMismatch {
			t.Fatalf("expect-contract-sha mismatch expected toctou_mismatch, got code=%d res=%+v", code, res)
		}

		// Dirty repo (untracked file) -> exit 2
		dirtyFile := filepath.Join(f.repoDir, "dirty.tmp")
		if err := os.WriteFile(dirtyFile, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		res, code = promote.Execute(ctx, promote.Options{
			ContractPath: f.contractPath,
			DiffPath:     f.validDiff,
			Verify:       realVerify,
		})
		if code != promote.ExitError {
			t.Fatalf("dirty repo expected exit 2, got %d", code)
		}
		_ = os.Remove(dirtyFile)

		// In-progress MERGE_HEAD -> exit 2
		mergeHead := filepath.Join(f.repoDir, ".git", "MERGE_HEAD")
		if err := os.WriteFile(mergeHead, []byte(f.baseSHA+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res, code = promote.Execute(ctx, promote.Options{
			ContractPath: f.contractPath,
			DiffPath:     f.validDiff,
			Verify:       realVerify,
		})
		if code != promote.ExitError {
			t.Fatalf("MERGE_HEAD expected exit 2, got %d", code)
		}
		_ = os.Remove(mergeHead)
	})

	t.Run("dry-run and apply and commit with trailers", func(t *testing.T) {
		f := setupPromoFixture(t)

		// 1. --dry-run -> READY, repo untouched
		res, code := promote.Execute(ctx, promote.Options{
			ContractPath:      f.contractPath,
			DiffPath:          f.validDiff,
			DBPath:            f.dbPath,
			TargetBranch:      "main",
			ExpectBaseSHA:     f.baseSHA,
			ExpectContractSHA: f.contractSHA,
			Mode:              promote.ModeCommit,
			DryRun:            true,
			Verify:            realVerify,
		})
		if code != promote.ExitPass || res.Status != promote.StatusReady || res.NewSHA != "" {
			t.Fatalf("dry-run expected READY(0), got code=%d res=%+v", code, res)
		}
		if err := gitwt.CheckRepoClean(ctx, f.repoDir); err != nil {
			t.Fatalf("repo dirty after dry-run: %v", err)
		}

		// 2. --mode commit with custom message -> PROMOTED with 3 Trammel-* trailers
		res, code = promote.Execute(ctx, promote.Options{
			ContractPath:  f.contractPath,
			DiffPath:      f.validDiff,
			DBPath:        f.dbPath,
			TargetBranch:  "main",
			Mode:          promote.ModeCommit,
			CommitMessage: "feat: promote verified app update",
			Verify:        realVerify,
		})
		if code != promote.ExitPass || res.Status != promote.StatusPromoted || res.NewSHA == "" || res.NewSHA == f.baseSHA {
			t.Fatalf("commit promote failed: code=%d res=%+v", code, res)
		}
		commitBody := runGitOut(t, f.repoDir, "log", "-1", "--format=%B", res.NewSHA)
		for _, want := range []string{
			"feat: promote verified app update",
			"Trammel-Contract-SHA256: " + f.contractSHA,
			"Trammel-Base-SHA: " + f.baseSHA,
			"Trammel-Diff-SHA256: " + res.DiffSHA256,
		} {
			if !strings.Contains(commitBody, want) {
				t.Errorf("commit message missing %q:\n%s", want, commitBody)
			}
		}

		// 3. --mode apply on a fresh fixture -> PROMOTED with empty NewSHA and unstaged changes
		f2 := setupPromoFixture(t)
		resApply, code := promote.Execute(ctx, promote.Options{
			ContractPath: f2.contractPath,
			DiffPath:     f2.validDiff,
			DBPath:       f2.dbPath,
			Mode:         promote.ModeApply,
			Verify:       realVerify,
		})
		if code != promote.ExitPass || resApply.Status != promote.StatusPromoted || resApply.NewSHA != "" {
			t.Fatalf("apply promote failed: code=%d res=%+v", code, resApply)
		}
		data, _ := os.ReadFile(filepath.Join(f2.repoDir, "app.txt"))
		if string(data) != "hello promoted\n" {
			t.Fatalf("expected applied content, got %q", string(data))
		}
		head := strings.TrimSpace(runGitOut(t, f2.repoDir, "rev-parse", "HEAD"))
		if head != f2.baseSHA {
			t.Fatalf("apply mode must not move HEAD: %s != %s", head, f2.baseSHA)
		}
	})

	t.Run("ff-merge mode", func(t *testing.T) {
		f := setupPromoFixture(t)
		runGitOut(t, f.repoDir, "checkout", "-b", "cand-ff")
		if err := os.WriteFile(filepath.Join(f.repoDir, "app.txt"), []byte("hello ff\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitOut(t, f.repoDir, "commit", "-am", "ff candidate commit")
		branchSHA := strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
		runGitOut(t, f.repoDir, "checkout", "main")

		res, code := promote.Execute(ctx, promote.Options{
			ContractPath: f.contractPath,
			BranchRef:    "cand-ff",
			TargetBranch: "main",
			DBPath:       f.dbPath,
			Mode:         promote.ModeFFMerge,
			Verify:       realVerify,
		})
		if code != promote.ExitPass || res.Status != promote.StatusPromoted || res.NewSHA != branchSHA {
			t.Fatalf("ff-merge failed: code=%d res=%+v wantNewSHA=%s", code, res, branchSHA)
		}
		head := strings.TrimSpace(runGitOut(t, f.repoDir, "rev-parse", "HEAD"))
		if head != branchSHA {
			t.Fatalf("HEAD after ff-merge = %s, want %s", head, branchSHA)
		}
	})

	t.Run("held-out failure non-leakage under opaque and summary", func(t *testing.T) {
		for _, disc := range []string{contract.DisclosureOpaque, contract.DisclosureSummary} {
			f := setupPromoFixture(t)
			res, code := promote.Execute(ctx, promote.Options{
				ContractPath: f.contractPath,
				DiffPath:     f.cheatDiff,
				DBPath:       f.dbPath,
				Mode:         promote.ModeCommit,
				Disclosure:   disc,
				Verify:       realVerify,
			})
			if code != promote.ExitFail || res.Status != promote.StatusRejected {
				t.Fatalf("disclosure=%s expected REJECTED(1), got code=%d res=%+v", disc, code, res)
			}
			rawJSON, err := promote.FormatJSON(res)
			if err != nil {
				t.Fatal(err)
			}
			human := promote.FormatHuman(res)
			for _, secret := range []string{
				"PROMOTE_SECRET_HELD_OUT_STDOUT_9988",
				"PROMOTE_SECRET_HELD_OUT_STDERR_7766",
				"--secret-arg-5544",
				"vault_secret_dir",
				"hidden_mount",
			} {
				if strings.Contains(string(rawJSON), secret) {
					t.Errorf("disclosure=%s JSON leaked %q:\n%s", disc, secret, string(rawJSON))
				}
				if strings.Contains(human, secret) {
					t.Errorf("disclosure=%s human leaked %q:\n%s", disc, secret, human)
				}
			}

			// Verify recorded in SQLite: runs, run_diffs, dead_ends, promotions(REJECTED).
			st, err := store.OpenReadOnly(f.dbPath)
			if err != nil {
				t.Fatal(err)
			}
			promos, err := st.ListPromotions(f.contractSHA)
			if err != nil || len(promos) != 1 || promos[0].Status != store.PromotionStatusRejected {
				t.Fatalf("expected 1 REJECTED promotion row, got %+v err=%v", promos, err)
			}
			deadEnds, err := st.ListDeadEnds(store.DeadEndFilter{ContractSHA: f.contractSHA})
			if err != nil || len(deadEnds) != 1 {
				t.Fatalf("expected 1 dead_end row, got %+v err=%v", deadEnds, err)
			}
			if strings.Contains(deadEnds[0].Summary+deadEnds[0].Counterexample, "PROMOTE_SECRET") {
				t.Fatalf("dead_end leaked held_out secret: %+v", deadEnds[0])
			}
			_ = st.Close()
		}
	})
}
