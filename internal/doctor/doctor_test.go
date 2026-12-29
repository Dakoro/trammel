package doctor_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/doctor"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
)

func setupDoctorRepo(t *testing.T) (repoDir, hostDir, contractPath, dbPath, baseSHA, contractSHA string) {
	t.Helper()
	repoDir = t.TempDir()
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
	mustGit("commit", "-m", "initial")
	baseSHA = mustGit("rev-parse", "HEAD")

	hostDir = filepath.Join(t.TempDir(), "host_private")
	if err := os.MkdirAll(hostDir, 0o700); err != nil {
		t.Fatal(err)
	}
	contractPath = filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "doctor-demo"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := contract.Load(contractPath, contract.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	contractSHA = c.SHA256

	dbPath = filepath.Join(hostDir, "trammel.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return repoDir, hostDir, contractPath, dbPath, baseSHA, contractSHA
}

func findCheck(t *testing.T, rep doctor.Report, id string) doctor.Check {
	t.Helper()
	for _, ch := range rep.Checks {
		if ch.ID == id {
			return ch
		}
	}
	t.Fatalf("check %q not found in report %+v", id, rep.Checks)
	return doctor.Check{}
}

func TestDoctorPermissionsSeparationAndNonDestructiveDB(t *testing.T) {
	ctx := context.Background()
	repoDir, hostDir, contractPath, dbPath, _, _ := setupDoctorRepo(t)

	// 1. Strict 0700/0600 permissions -> permissions check PASS.
	rep, code := doctor.Run(ctx, doctor.Options{
		ContractPath: contractPath,
		DBPath:       dbPath,
	})
	if code != doctor.ExitPass {
		t.Fatalf("expected exit 0, got %d (rep=%+v)", code, rep)
	}
	if ch := findCheck(t, rep, doctor.CheckPermissions); ch.Status != doctor.StatusPass {
		t.Fatalf("expected permissions PASS with 0700/0600, got %+v", ch)
	}
	if ch := findCheck(t, rep, doctor.CheckHostRepoSeparation); ch.Status != doctor.StatusPass {
		t.Fatalf("expected host_repo_separation PASS, got %+v", ch)
	}
	if ch := findCheck(t, rep, doctor.CheckDBIntegrity); ch.Status != doctor.StatusPass {
		t.Fatalf("expected db_integrity PASS, got %+v", ch)
	}
	if ch := findCheck(t, rep, doctor.CheckPromoteInFlight); ch.Status != doctor.StatusPass {
		t.Fatalf("expected promote_in_flight PASS, got %+v", ch)
	}

	// JSON and human formatting must succeed.
	rawJSON, err := doctor.FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	var parsed doctor.Report
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if !strings.Contains(doctor.FormatHuman(rep), "host_repo_separation") {
		t.Fatalf("human output missing checks:\n%s", doctor.FormatHuman(rep))
	}

	// 2. Loosen contract permissions to 0644 -> permissions WARN (still exit 0).
	if err := os.Chmod(contractPath, 0o644); err != nil {
		t.Fatal(err)
	}
	repWarn, codeWarn := doctor.Run(ctx, doctor.Options{
		ContractPath: contractPath,
		DBPath:       dbPath,
	})
	if codeWarn != doctor.ExitPass {
		t.Fatalf("expected exit 0 on WARN, got %d", codeWarn)
	}
	if ch := findCheck(t, repWarn, doctor.CheckPermissions); ch.Status != doctor.StatusWarn {
		t.Fatalf("expected permissions WARN for 0644, got %+v", ch)
	}

	// 3. Missing DB -> db_integrity FAIL (exit 1) and DB file NOT auto-created!
	missingDB := filepath.Join(hostDir, "nonexistent.db")
	repMissing, codeMissing := doctor.Run(ctx, doctor.Options{
		ContractPath: contractPath,
		DBPath:       missingDB,
	})
	if codeMissing != doctor.ExitFail {
		t.Fatalf("expected exit 1 on missing DB, got %d", codeMissing)
	}
	if ch := findCheck(t, repMissing, doctor.CheckDBIntegrity); ch.Status != doctor.StatusFail {
		t.Fatalf("expected db_integrity FAIL on missing DB, got %+v", ch)
	}
	if _, err := os.Stat(missingDB); !os.IsNotExist(err) {
		t.Fatalf("doctor must never auto-create missing DB file")
	}

	// 4. --db inside repo -> host_repo_separation FAIL (exit 1).
	badDB := filepath.Join(repoDir, "inside.db")
	repSep, codeSep := doctor.Run(ctx, doctor.Options{
		ContractPath: contractPath,
		DBPath:       badDB,
	})
	if codeSep != doctor.ExitFail {
		t.Fatalf("expected exit 1 when --db inside repo, got %d", codeSep)
	}
	if ch := findCheck(t, repSep, doctor.CheckHostRepoSeparation); ch.Status != doctor.StatusFail {
		t.Fatalf("expected host_repo_separation FAIL, got %+v", ch)
	}
}

func TestDoctorDetectsAndReconcilesOrphanInFlight(t *testing.T) {
	ctx := context.Background()
	repoDir, _, contractPath, dbPath, baseSHA, contractSHA := setupDoctorRepo(t)
	canonRepo, err := contract.CanonicalPath(repoDir)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an orphaned IN_FLIGHT promotion whose Git commit with Trammel trailers landed before crash.
	diffBytes := []byte("diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-hello\n+hello world\n")
	diffSHA := report.DiffSHA256(diffBytes)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := store.NewPromotionID()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BeginPromotionIntent(store.PromotionRecord{
		ID:             intentID,
		ContractName:   "doctor-demo",
		ContractSHA256: contractSHA,
		BaseSHA:        baseSHA,
		DiffSHA256:     diffSHA,
		Mode:           promote.ModeCommit,
		PID:            999991,
		RepoPath:       canonRepo,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	if err := gitwt.ApplyDiffToRepo(ctx, canonRepo, diffBytes, true); err != nil {
		t.Fatal(err)
	}
	msg := promote.BuildCommitMessage("crash before finalize", "doctor-demo", contractSHA, baseSHA, diffSHA)
	newSHA, err := gitwt.CommitRepo(ctx, canonRepo, msg)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Read-only doctor must report promote_in_flight FAIL (exit 1) without mutating DB.
	repRO, codeRO := doctor.Run(ctx, doctor.Options{
		ContractPath: contractPath,
		DBPath:       dbPath,
	})
	if codeRO != doctor.ExitFail {
		t.Fatalf("expected exit 1 on orphan IN_FLIGHT, got %d (rep=%+v)", codeRO, repRO)
	}
	if ch := findCheck(t, repRO, doctor.CheckPromoteInFlight); ch.Status != doctor.StatusFail || !strings.Contains(ch.Summary, "--reconcile") {
		t.Fatalf("expected promote_in_flight FAIL advising --reconcile, got %+v", ch)
	}

	// 2. doctor --reconcile must reconcile to COMMITTED_RECONCILED and return exit 0.
	repRec, codeRec := doctor.Run(ctx, doctor.Options{
		ContractPath: contractPath,
		DBPath:       dbPath,
		Reconcile:    true,
	})
	if codeRec != doctor.ExitPass {
		t.Fatalf("expected exit 0 after --reconcile, got %d (rep=%+v)", codeRec, repRec)
	}
	if ch := findCheck(t, repRec, doctor.CheckPromoteInFlight); ch.Status != doctor.StatusPass {
		t.Fatalf("expected promote_in_flight PASS after --reconcile, got %+v", ch)
	}

	// Verify DB row is COMMITTED_RECONCILED with new_sha == newSHA.
	stRO, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	promos, err := stRO.ListPromotions(contractSHA)
	_ = stRO.Close()
	if err != nil || len(promos) != 1 || promos[0].Status != store.PromotionStatusCommittedReconciled || promos[0].NewSHA != newSHA {
		t.Fatalf("expected 1 COMMITTED_RECONCILED row with new_sha=%s, got %+v err=%v", newSHA, promos, err)
	}
}
