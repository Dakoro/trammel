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

func TestCanaryCLIFlagsJobsOnlySkipBaselineProgressAndHostGuard(t *testing.T) {
	repo := initMiniRepo(t)
	hostDir := t.TempDir()

	contractPath := filepath.Join(hostDir, "trammel.toml")
	contractBody := `
schema_version = 1
name = "cli-flags"
repo = "` + filepath.ToSlash(repo) + `"
base_ref = "main"

[scope]
allow_write = ["allowed.txt"]
deny_write = ["app.txt"]

[[canaries]]
name = "first-deny"
expect_gate_fail = "scope"
expect_rule_id = "scope.deny_write"

[canaries.mutation]
kind = "append_file"
path = "app.txt"
content = "a\n"

[[canaries]]
name = "second-outside"
expect_gate_fail = "scope"
expect_rule_id = "scope.allow_write"

[canaries.mutation]
kind = "replace_file"
path = "other.txt"
content = "b\n"

[[canaries]]
name = "third-deny"
expect_gate_fail = "scope"
expect_rule_id = "scope.deny_write"

[canaries.mutation]
kind = "append_file"
path = "app.txt"
content = "c\n"
`
	if err := os.WriteFile(contractPath, []byte(contractBody), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid --jobs < 1 -> exit 2 in human and JSON.
	for _, fmtMode := range []string{"human", "json"} {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"canary", "--contract", contractPath, "--jobs", "0", "--format", fmtMode,
		}, nil, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("--jobs 0 (%s): expected ExitError(2), got %d\nstdout=%s\nstderr=%s", fmtMode, code, stdout.String(), stderr.String())
		}
		if fmtMode == "json" {
			if stderr.Len() != 0 {
				t.Errorf("--jobs 0 (json): expected empty stderr, got %q", stderr.String())
			}
			var errObj map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &errObj); err != nil || errObj["status"] != "ERROR" {
				t.Fatalf("--jobs 0 (json): expected JSON ERROR on stdout, got %q (err=%v)", stdout.String(), err)
			}
		}
	}

	// 2. Unknown --only name -> exit 2 in human and JSON.
	for _, fmtMode := range []string{"human", "json"} {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"canary", "--contract", contractPath, "--only", "first-deny,does-not-exist", "--format", fmtMode,
		}, nil, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("--only unknown (%s): expected ExitError(2), got %d", fmtMode, code)
		}
		if fmtMode == "json" {
			if stderr.Len() != 0 {
				t.Errorf("--only unknown (json): expected empty stderr, got %q", stderr.String())
			}
			var errObj map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &errObj); err != nil || errObj["status"] != "ERROR" {
				t.Fatalf("--only unknown (json): expected JSON ERROR on stdout, got %q (err=%v)", stdout.String(), err)
			}
		} else if !strings.Contains(stderr.String(), "does-not-exist") {
			t.Errorf("--only unknown (human): expected missing name in stderr, got %q", stderr.String())
		}
	}

	// 3. Repeated + comma-separated --only + --skip-baseline in human mode (with progress on stderr).
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"canary", "--contract", contractPath,
			"--only", "third-deny", "--only", "first-deny",
			"--skip-baseline", "--jobs", "2",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("--only --skip-baseline human failed (%d)\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "Baseline:       SKIPPED") {
			t.Errorf("expected Baseline: SKIPPED in human output, got:\n%s", stdout.String())
		}
		if strings.Contains(stdout.String(), "second-outside") {
			t.Errorf("filtered-out canary appeared in human output:\n%s", stdout.String())
		}
		// Progress lines must appear on stderr (2/2 total since baseline is skipped).
		if !strings.Contains(stderr.String(), "[canary 1/2]") || !strings.Contains(stderr.String(), "[canary 2/2]") {
			t.Errorf("expected incremental progress lines on stderr, got:\n%s", stderr.String())
		}
		// Declaration order preserved: first-deny before third-deny.
		idxFirst := strings.Index(stdout.String(), "first-deny")
		idxThird := strings.Index(stdout.String(), "third-deny")
		if idxFirst < 0 || idxThird < 0 || idxFirst > idxThird {
			t.Errorf("expected contract order (first-deny before third-deny) in stdout:\n%s", stdout.String())
		}
	}

	// 4. --no-progress suppresses stderr progress lines in human mode.
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"canary", "--contract", contractPath,
			"--only", "first-deny", "--skip-baseline", "--no-progress",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("--no-progress failed (%d): %s", code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("--no-progress: expected empty stderr, got %q", stderr.String())
		}
	}

	// 5. --format json keeps stderr completely silent and emits SKIPPED in JSON.
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"canary", "--contract", contractPath,
			"--only", "third-deny,first-deny", "--skip-baseline", "--jobs", "2", "--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("json mode failed (%d)\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("json mode: expected completely silent stderr, got %q", stderr.String())
		}
		var rep canary.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal canary JSON: %v\nstdout=%s", err, stdout.String())
		}
		if rep.BaselineStatus != canary.BaselineSkipped {
			t.Errorf("expected baseline_status=SKIPPED, got %q", rep.BaselineStatus)
		}
		if len(rep.Canaries) != 2 || rep.Canaries[0].Name != "first-deny" || rep.Canaries[1].Name != "third-deny" {
			t.Errorf("unexpected JSON canary order: %+v", rep.Canaries)
		}
	}

	// 6. forbid_host_paths forces jobs=1 and logs note on stderr in human mode (silent in json).
	hostGuardContract := filepath.Join(hostDir, "host_guard.toml")
	hostGuardBody := contractBody + `
[gates.hermeticity]
forbid_untracked = true
forbid_host_paths = ["` + filepath.ToSlash(filepath.Join(hostDir, "watched.txt")) + `"]
`
	if err := os.WriteFile(hostGuardContract, []byte(hostGuardBody), 0o644); err != nil {
		t.Fatal(err)
	}
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"canary", "--contract", hostGuardContract, "--only", "first-deny", "--skip-baseline", "--jobs", "4",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("host guard human failed (%d)\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stderr.String(), "forbid_host_paths") || !strings.Contains(stderr.String(), "--jobs=1") {
			t.Errorf("expected stderr fallback notice when forbid_host_paths is set, got %q", stderr.String())
		}
	}
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"canary", "--contract", hostGuardContract, "--only", "first-deny", "--skip-baseline", "--jobs", "4", "--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("host guard json failed (%d)\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("host guard json: expected silent stderr, got %q", stderr.String())
		}
	}
}
