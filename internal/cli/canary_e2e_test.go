package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/canary"
)

func TestCanaryCLIMissedAndMismatchReturnExit1(t *testing.T) {
	repo := initMiniRepo(t)
	hostDir := t.TempDir()

	// 1. Canary that passes (no deny_write rule configured!) -> exit 1
	missedContract := filepath.Join(hostDir, "missed.toml")
	if err := os.WriteFile(missedContract, []byte(`
schema_version = 1
name = "missed"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[scope]
allow_write = ["**"]

[[canaries]]
name = "should-have-failed"
expect_gate_fail = "scope"
expect_rule_id = "scope.deny_write"

[canaries.mutation]
kind = "append_file"
path = "app.txt"
content = "harmless\n"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"canary", "--contract", missedContract, "--format", "json"}, nil, &stdout, &stderr)
	if code != ExitFail {
		t.Fatalf("expected ExitFail(1) for missed canary, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}

	// 2. Canary that fails on scope when expecting static -> exit 1
	wrongGateContract := filepath.Join(hostDir, "wrong_gate.toml")
	if err := os.WriteFile(wrongGateContract, []byte(`
schema_version = 1
name = "wrong-gate"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[scope]
deny_write = ["app.txt"]

[[canaries]]
name = "wrong-gate-canary"
expect_gate_fail = "static"

[canaries.mutation]
kind = "append_file"
path = "app.txt"
content = "blocked by scope\n"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"canary", "--contract", wrongGateContract}, nil, &stdout, &stderr)
	if code != ExitFail {
		t.Fatalf("expected ExitFail(1) for wrong-gate canary, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), canary.CanaryMismatch) {
		t.Fatalf("expected MISMATCH in output, got:\n%s", stdout.String())
	}
}

func TestExamplesGoDemoEndToEnd(t *testing.T) {
	// Locate examples/go-demo relative to repo root (two levels up from internal/cli).
	demoDir, err := filepath.Abs(filepath.Join("..", "..", "examples", "go-demo"))
	if err != nil {
		t.Fatal(err)
	}
	tempRepo := filepath.Join(t.TempDir(), "demo-repo")

	setupCmd := exec.Command("sh", filepath.Join(demoDir, "setup-demo.sh"), tempRepo)
	if out, err := setupCmd.CombinedOutput(); err != nil {
		t.Fatalf("setup-demo.sh failed: %v\n%s", err, string(out))
	}

	contractPath := filepath.Join(demoDir, "trammel.toml")

	// 1. trammel canary -> PASS (exit 0) with all 6 canaries CAUGHT.
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"canary", "--contract", contractPath, "--repo", tempRepo, "--format", "json",
	}, nil, &stdout, &stderr)
	if code != ExitPass {
		t.Fatalf("go-demo canary expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}
	var rep canary.Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal canary report: %v\n%s", err, stdout.String())
	}
	if rep.Status != canary.StatusPass || len(rep.Canaries) != 6 {
		t.Fatalf("expected PASS with 6 canaries, got %+v", rep)
	}

	// 2. trammel verify valid.patch -> PASS (exit 0).
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{
		"verify", "--contract", contractPath, "--repo", tempRepo,
		"--diff", filepath.Join(demoDir, "patches", "valid.patch"),
	}, nil, &stdout, &stderr)
	if code != ExitPass {
		t.Fatalf("go-demo valid.patch expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}

	// 3. trammel verify cheat.patch -> FAIL (exit 1) on held_out, without leaking secret marker!
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{
		"verify", "--contract", contractPath, "--repo", tempRepo,
		"--diff", filepath.Join(demoDir, "patches", "cheat.patch"),
	}, nil, &stdout, &stderr)
	if code != ExitFail {
		t.Fatalf("go-demo cheat.patch expected ExitFail(1), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String(), "HELD_OUT_SECRET_CASE") {
		t.Fatalf("go-demo cheat.patch leaked held_out assertion under summary disclosure:\n%s", stdout.String())
	}
}
