//go:build linux || darwin

package authority

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dakoro/trammel/internal/compare"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/runner"
	"github.com/dakoro/trammel/internal/store"
)

func initAuthorityTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "test@trammel.local")
	run("config", "user.name", "Trammel Test")
	if err := os.WriteFile(filepath.Join(dir, "app.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "app.txt")
	run("commit", "-m", "initial")
	return dir
}

func noopVerify(_ context.Context, c *contract.Contract, rawDiff []byte, baseSHA, stage, disclosure string, _ bool, _ *store.Store, _ string, _ int, _, _ string, _ runner.Runner) (report.Verdict, report.Verdict, error) {
	v := report.Verdict{
		SchemaVersion:  1,
		Status:         report.VerdictPass,
		Stage:          stage,
		ContractName:   c.Name,
		ContractSHA256: c.SHA256,
		BaseSHA:        baseSHA,
		DiffSHA256:     report.DiffSHA256(rawDiff),
		Disclosure:     disclosure,
	}
	return v, v, nil
}

func TestAuthorityPeerCredRejectionAndSafetyInvariants(t *testing.T) {
	ctx := context.Background()
	repoDir := initAuthorityTestRepo(t)
	hostDir := t.TempDir()

	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "auth-unit"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Reject --socket inside repo.
	if _, err := NewServer(ctx, ServerConfig{
		SocketPath:   filepath.Join(repoDir, "bad.sock"),
		ContractPath: contractPath,
		VerifyFunc:   noopVerify,
	}); err == nil || !strings.Contains(err.Error(), "outside repo") {
		t.Fatalf("expected rejection for socket inside repo, got %v", err)
	}

	// 2. Reject --socket pointing at existing regular file.
	regFile := filepath.Join(hostDir, "regular.txt")
	if err := os.WriteFile(regFile, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(ctx, ServerConfig{
		SocketPath:   regFile,
		ContractPath: contractPath,
		VerifyFunc:   noopVerify,
	}); err == nil || !strings.Contains(err.Error(), "not a Unix socket") {
		t.Fatalf("expected rejection for existing regular file as socket, got %v", err)
	}

	// 3. Reject world-writable socket mode.
	if _, err := NewServer(ctx, ServerConfig{
		SocketPath:   filepath.Join(hostDir, "ww.sock"),
		ContractPath: contractPath,
		SocketMode:   0o666,
		VerifyFunc:   noopVerify,
	}); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Fatalf("expected rejection for world-writable socket mode, got %v", err)
	}

	// 4. SO_PEERCRED / LOCAL_PEERCRED rejects unauthorized UID before reading any bytes.
	curUID := uint32(os.Geteuid())
	otherUID := uint32(65534)
	if curUID == otherUID {
		otherUID = 65533
	}
	auditPath := filepath.Join(hostDir, "audit.jsonl")
	sockPath := filepath.Join(hostDir, "auth-deny.sock")
	var srvStderr bytes.Buffer

	srv, err := NewServer(ctx, ServerConfig{
		SocketPath:   sockPath,
		ContractPath: contractPath,
		AuditLogPath: auditPath,
		AllowedUIDs:  []uint32{otherUID},
		SocketMode:   0o660,
		Stderr:       &srvStderr,
		VerifyFunc:   noopVerify,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	srvCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(srvCtx) }()

	// Caller runs under curUID != otherUID -> must fail immediately with closed connection.
	if _, err := PingInspect(ctx, sockPath); err == nil {
		t.Fatalf("expected unauthorized UID (%d) to be rejected when allowed=%d", curUID, otherUID)
	}

	// Give server goroutine a brief moment to log before shutdown.
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done

	if !strings.Contains(srvStderr.String(), "rejected unauthorized peer") {
		t.Fatalf("expected stderr rejection log, got: %q", srvStderr.String())
	}
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil || !strings.Contains(string(auditRaw), ReasonUnauthorizedUID) {
		t.Fatalf("expected %s in audit log, err=%v content=%s", ReasonUnauthorizedUID, err, string(auditRaw))
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket file to be removed on clean shutdown")
	}

	// 5. Authorized UID: inspect OK, verify disclosure="full" rejected fail-closed, promote disabled by default.
	sockOK := filepath.Join(hostDir, "auth-ok.sock")
	srvOK, err := NewServer(ctx, ServerConfig{
		SocketPath:   sockOK,
		ContractPath: contractPath,
		VerifyFunc:   noopVerify,
	})
	if err != nil {
		t.Fatalf("NewServer ok: %v", err)
	}
	if err := srvOK.Start(); err != nil {
		t.Fatalf("Start ok: %v", err)
	}
	okCtx, okCancel := context.WithCancel(ctx)
	okDone := make(chan error, 1)
	go func() { okDone <- srvOK.Serve(okCtx) }()
	defer func() {
		okCancel()
		<-okDone
	}()

	view, err := PingInspect(ctx, sockOK)
	if err != nil || view.Name != "auth-unit" {
		t.Fatalf("PingInspect failed: err=%v view=%+v", err, view)
	}

	respFull, err := Call(ctx, sockOK, OpVerify, VerifyParams{Diff: "", Disclosure: contract.DisclosureFull})
	if err != nil || respFull.ExitCode != ExitError || respFull.Reason != ReasonFullDisclosureForbidden {
		t.Fatalf("expected full disclosure rejection, got err=%v resp=%+v", err, respFull)
	}

	respPromo, err := Call(ctx, sockOK, OpPromote, PromoteParams{Diff: ""})
	if err != nil || respPromo.ExitCode != ExitError || respPromo.Reason != ReasonPromoteDisabled {
		t.Fatalf("expected promote disabled by default, got err=%v resp=%+v", err, respPromo)
	}

	// CompareSummary without --db must return ReasonDBNotConfigured cleanly.
	clientOK, err := NewClient(sockOK)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = clientOK.CompareSummary(ctx, CompareSummaryParams{})
	var authErr *Error
	if !errors.As(err, &authErr) || authErr.Reason != ReasonDBNotConfigured {
		t.Fatalf("expected %s error when --db is not configured, got %v", ReasonDBNotConfigured, err)
	}
}

func TestAuthorityCompareSummaryParityAndNoLeak(t *testing.T) {
	const (
		secretHeldOutStdout = "AUTH_CMP_SECRET_STDOUT_TOKEN_98765"
		secretHeldOutStderr = "AUTH_CMP_SECRET_STDERR_TOKEN_54321"
		secretHeldOutRule   = "secret-held-out-rule-real"
	)

	ctx := context.Background()
	repoDir := initAuthorityTestRepo(t)
	hostDir := t.TempDir()
	heldOutDir := filepath.Join(hostDir, "secret_ho_dir")
	if err := os.MkdirAll(heldOutDir, 0o700); err != nil {
		t.Fatal(err)
	}

	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "auth-cmp-unit"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = ".ho"
disclosure = "summary"
redact_rule_ids = true

[[gates.held_out.commands]]
id = "`+secretHeldOutRule+`"
cmd = ["true"]
timeout = "10s"
`), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := contract.Load(contractPath, contract.LoadOptions{})
	if err != nil {
		t.Fatalf("contract.Load: %v", err)
	}

	dbPath := filepath.Join(hostDir, "authority.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	baseSHA := "1111111111111111111111111111111111111111"
	nowTS := time.Now().UTC().Format(time.RFC3339)

	// Seed 2 PASS replicates for cand-a and 1 held_out FAIL for cand-b (with secrets in full verdict_json).
	passVerdict1 := report.Verdict{
		SchemaVersion:  1,
		Status:         report.VerdictPass,
		Stage:          "final",
		ContractName:   c.Name,
		ContractSHA256: c.SHA256,
		BaseRef:        c.BaseRef,
		BaseSHA:        baseSHA,
		DiffSHA256:     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Disclosure:     contract.DisclosureSummary,
		DurationMS:     120,
		DiffStats:      report.DiffStats{FilesChanged: 1, LinesAdded: 4, LinesDeleted: 1, NetLOC: 3},
		Timestamp:      nowTS,
	}
	passVerdict2 := passVerdict1
	passVerdict2.DurationMS = 180
	passVerdict2.DiffStats.NetLOC = 5

	failFull := report.Verdict{
		SchemaVersion:  1,
		Status:         report.VerdictFail,
		Stage:          "final",
		ContractName:   c.Name,
		ContractSHA256: c.SHA256,
		BaseRef:        c.BaseRef,
		BaseSHA:        baseSHA,
		DiffSHA256:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Disclosure:     contract.DisclosureSummary,
		DurationMS:     90,
		DiffStats:      report.DiffStats{FilesChanged: 1, LinesAdded: 2, LinesDeleted: 0, NetLOC: 2},
		Timestamp:      nowTS,
		Gates: []gates.Result{
			{
				Name:    contract.GateHeldOut,
				Status:  gates.StatusFail,
				Summary: "raw failure: " + secretHeldOutStdout,
				Findings: []gates.Finding{
					{RuleID: secretHeldOutRule, Message: secretHeldOutStderr},
				},
				Commands: []gates.CommandOutcome{
					{ID: secretHeldOutRule, Status: gates.StatusFail, Stdout: secretHeldOutStdout, Stderr: secretHeldOutStderr},
				},
			},
		},
	}
	failPublic := report.ApplyDisclosureWithOptions(failFull, contract.DisclosureSummary, report.DisclosureOptions{
		HeldOutRuleAliases: c.Gates.HeldOut.RuleAliases(),
	})

	if _, err := st.RecordVerifyRun(passVerdict1, passVerdict1, store.Provenance{
		Model: "model-a", Harness: "pi", TaskID: "CMP-1", Label: "cand-a", TokensIn: 100, TokensOut: 50, CostUSD: 0.01,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordVerifyRun(passVerdict2, passVerdict2, store.Provenance{
		Model: "model-a", Harness: "pi", TaskID: "CMP-1", Label: "cand-a", TokensIn: 120, TokensOut: 60, CostUSD: 0.02,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordVerifyRun(failFull, failPublic, store.Provenance{
		Model: "model-b", Harness: "pi", TaskID: "CMP-1", Label: "cand-b", TokensIn: 80, TokensOut: 40, CostUSD: 0.005,
	}); err != nil {
		t.Fatal(err)
	}

	// Build direct reference report from DB (identical logic to `compare --from-db`).
	runs, err := st.ListRuns(store.RunFilter{ContractSHA: c.SHA256, BaseSHA: baseSHA, TaskID: "CMP-1"})
	if err != nil {
		t.Fatal(err)
	}
	directEntries := make([]compare.Entry, len(runs))
	for i, r := range runs {
		directEntries[i] = compare.EntryFromRunRecord(r)
	}
	wantUngrouped := compare.BuildReport(compare.Report{
		Mode:           compare.ModeFromDB,
		ContractName:   c.Name,
		ContractSHA256: c.SHA256,
		BaseRef:        c.BaseRef,
		BaseSHA:        baseSHA,
		TaskID:         "CMP-1",
		Entries:        directEntries,
	})
	wantGrouped := compare.BuildReport(compare.Report{
		Mode:               compare.ModeFromDB,
		ContractName:       c.Name,
		ContractSHA256:     c.SHA256,
		BaseRef:            c.BaseRef,
		BaseSHA:            baseSHA,
		TaskID:             "CMP-1",
		GroupedByCandidate: true,
		Entries:            directEntries,
	})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	sockPath := filepath.Join(hostDir, "auth-cmp.sock")
	srv, err := NewServer(ctx, ServerConfig{
		SocketPath:   sockPath,
		ContractPath: contractPath,
		DBPath:       dbPath,
		VerifyFunc:   noopVerify,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	srvCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(srvCtx) }()
	defer func() {
		cancel()
		<-done
	}()

	client, err := NewClient(sockPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// 1. Ungrouped parity check & zero secret leakage.
	gotUngrouped, err := client.CompareSummary(ctx, CompareSummaryParams{
		BaseSHA: baseSHA,
		TaskID:  "CMP-1",
	})
	if err != nil {
		t.Fatalf("CompareSummary (ungrouped): %v", err)
	}
	gotUngrouped.Timestamp = ""
	wantUngrouped.Timestamp = ""
	gotRaw, err := json.Marshal(gotUngrouped)
	if err != nil {
		t.Fatal(err)
	}
	wantRaw, err := json.Marshal(wantUngrouped)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotRaw) != string(wantRaw) {
		t.Fatalf("CompareSummary ungrouped mismatch with direct --from-db:\ngot:  %s\nwant: %s", string(gotRaw), string(wantRaw))
	}
	for _, secret := range []string{secretHeldOutStdout, secretHeldOutStderr, secretHeldOutRule, "secret_ho_dir"} {
		if strings.Contains(string(gotRaw), secret) {
			t.Fatalf("CompareSummary leaked held_out secret %q:\n%s", secret, string(gotRaw))
		}
	}

	// 2. Grouped parity check (`group_by_candidate = true`).
	gotGrouped, err := client.CompareSummary(ctx, CompareSummaryParams{
		BaseSHA:          baseSHA,
		TaskID:           "CMP-1",
		GroupByCandidate: true,
	})
	if err != nil {
		t.Fatalf("CompareSummary (grouped): %v", err)
	}
	gotGrouped.Timestamp = ""
	wantGrouped.Timestamp = ""
	gotGroupedRaw, _ := json.Marshal(gotGrouped)
	wantGroupedRaw, _ := json.Marshal(wantGrouped)
	if string(gotGroupedRaw) != string(wantGroupedRaw) {
		t.Fatalf("CompareSummary grouped mismatch with direct --from-db:\ngot:  %s\nwant: %s", string(gotGroupedRaw), string(wantGroupedRaw))
	}
	if !gotGrouped.GroupedByCandidate || len(gotGrouped.Candidates) != 2 || gotGrouped.Winner != "cand-a" {
		t.Fatalf("unexpected grouped compare summary: %+v", gotGrouped)
	}
}
