//go:build linux || darwin

package authority

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dakoro/trammel/internal/contract"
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
}
