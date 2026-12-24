package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/runner"
)

func TestSandboxCLIE2EVerifyPromoteAndFailClosedErrors(t *testing.T) {
	repo := initMiniRepo(t)
	hostDir := t.TempDir()
	heldOutDir := filepath.Join(hostDir, "vault")
	if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(heldOutDir, "ho.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	logFile := filepath.Join(hostDir, "mock-docker.log")
	mockDocker := filepath.Join(hostDir, "mock-docker.sh")
	if err := os.WriteFile(mockDocker, []byte(`#!/bin/sh
echo "DOCKER: $*" >> "`+logFile+`"
if [ "$1" = "info" ]; then
  echo "29.10.2-mock"
  exit 0
fi
exit 0
`), 0o755); err != nil {
		t.Fatal(err)
	}

	contractWithImage := filepath.Join(hostDir, "trammel-docker.toml")
	if err := os.WriteFile(contractWithImage, []byte(`
schema_version = 1
name = "sandbox-cli-e2e"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[sandbox]
driver = "local"
image = "python:3.12-slim"
network = "none"

[scope]
allow_write = ["app.txt"]

[[gates.frozen]]
id = "frozen-cmd"
cmd = ["echo", "frozen", "${WORKTREE}/app.txt"]
timeout = "10s"

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = "ho_mount"
disclosure = "summary"

[[gates.held_out.commands]]
id = "ho-cmd"
cmd = ["echo", "heldout", "${WORKTREE}/ho_mount/ho.txt"]
timeout = "10s"

[gates.hermeticity]
forbid_untracked = true
`), 0o644); err != nil {
		t.Fatal(err)
	}

	contractNoImage := filepath.Join(hostDir, "trammel-noimg.toml")
	if err := os.WriteFile(contractNoImage, []byte(`
schema_version = 1
name = "sandbox-noimg"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]
`), 0o644); err != nil {
		t.Fatal(err)
	}

	contractWithRepoPlaceholder := filepath.Join(hostDir, "trammel-repo-ph.toml")
	if err := os.WriteFile(contractWithRepoPlaceholder, []byte(`
schema_version = 1
name = "sandbox-repo-ph"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[sandbox]
driver = "docker"
image = "python:3.12-slim"

[scope]
allow_write = ["app.txt"]

[[gates.frozen]]
id = "uses-repo"
cmd = ["${REPO}/.venv/bin/pytest"]
timeout = "10s"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	validDiff := filepath.Join(hostDir, "valid.patch")
	if err := os.WriteFile(validDiff, []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-ok
+ok-sandbox
`), 0o644); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(hostDir, "sandbox.db")
	ctx := context.Background()

	// 1. Invalid --sandbox across verify/canary/compare/promote -> exit 2 with JSON ERROR & silent stderr.
	invalidCalls := [][]string{
		{"verify", "--contract", contractWithImage, "--diff", validDiff, "--sandbox", "invalid", "--format", "json"},
		{"canary", "--contract", contractWithImage, "--sandbox", "invalid", "--format", "json"},
		{"compare", "--contract", contractWithImage, "--db", dbPath, "--candidate", "label=a,diff=" + validDiff, "--sandbox", "invalid", "--format", "json"},
		{"promote", "--contract", contractWithImage, "--diff", validDiff, "--sandbox", "invalid", "--format", "json"},
		// --sandbox docker without [sandbox].image -> exit 2 JSON ERROR
		{"verify", "--contract", contractNoImage, "--diff", validDiff, "--sandbox", "docker", "--format", "json"},
	}
	for _, args := range invalidCalls {
		var stdout, stderr bytes.Buffer
		code := Run(ctx, args, nil, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("args %v expected ExitError(2), got %d\nstdout=%s\nstderr=%s", args, code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("args %v expected silent stderr in JSON mode, got %q", args, stderr.String())
		}
		var errObj map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &errObj); err != nil || errObj["status"] != report.VerdictError {
			t.Fatalf("args %v expected JSON ERROR, got %q", args, stdout.String())
		}
	}

	// 2. Unavailable docker binary -> exit 2 JSON ERROR (never silent fallback to local).
	t.Setenv(runner.EnvDockerBin, "/nonexistent/missing-docker-cli")
	{
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{"verify", "--contract", contractWithImage, "--diff", validDiff, "--sandbox", "docker", "--format", "json"}, nil, &stdout, &stderr)
		if code != ExitError || stderr.Len() != 0 {
			t.Fatalf("missing docker bin expected ExitError(2) & silent stderr, got code=%d stderr=%q stdout=%s", code, stderr.String(), stdout.String())
		}
	}

	// 3. With mock TRAMMEL_DOCKER_BIN: ${REPO} in isolated mode -> exit 2 JSON ERROR.
	t.Setenv(runner.EnvDockerBin, mockDocker)
	{
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{"verify", "--contract", contractWithRepoPlaceholder, "--diff", validDiff, "--format", "json"}, nil, &stdout, &stderr)
		if code != ExitError || stderr.Len() != 0 || !strings.Contains(stdout.String(), "${REPO}") {
			t.Fatalf("${REPO} in isolated mode expected ExitError(2) mentioning ${REPO}, got code=%d stderr=%q stdout=%s", code, stderr.String(), stdout.String())
		}
	}

	// 4. `trammel verify --sandbox docker` succeeds end-to-end via mock docker.
	{
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{"verify", "--contract", contractWithImage, "--diff", validDiff, "--sandbox", "docker", "--format", "json"}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("verify --sandbox docker expected 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("expected silent stderr in JSON mode, got %q", stderr.String())
		}
		var v report.Verdict
		if err := json.Unmarshal(stdout.Bytes(), &v); err != nil || v.Status != report.VerdictPass {
			t.Fatalf("unexpected verify verdict: err=%v v=%+v", err, v)
		}
	}

	// 5. `trammel promote --sandbox docker --mode commit` succeeds end-to-end via mock docker.
	{
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{
			"promote",
			"--contract", contractWithImage,
			"--diff", validDiff,
			"--db", dbPath,
			"--sandbox", "docker",
			"--mode", "commit",
			"--commit-message", "feat: sandboxed promote",
			"--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("promote --sandbox docker expected 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var res promote.Result
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil || res.Status != promote.StatusPromoted || res.NewSHA == "" {
			t.Fatalf("unexpected promote result: err=%v res=%+v", err, res)
		}
	}

	// Verify mock docker recorded both frozen (no held_out mount) and held_out (:ro mount).
	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(rawLog)
	if !strings.Contains(logText, "--network=none") || !strings.Contains(logText, "--cap-drop=ALL") || !strings.Contains(logText, ":/work/ho_mount:ro") {
		t.Fatalf("mock docker log missing expected isolation/mount flags:\n%s", logText)
	}
}
