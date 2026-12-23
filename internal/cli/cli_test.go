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

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/report"
)

func TestInitAndInspectCLI(t *testing.T) {
	tmp := t.TempDir()
	out := filepath.Join(tmp, "trammel.toml")

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"init", "--out", out}, nil, &stdout, &stderr)
	if code != ExitPass {
		t.Fatalf("init returned %d (stderr=%s)", code, stderr.String())
	}

	// Refuses to overwrite existing file.
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"init", "--out", out}, nil, &stdout, &stderr)
	if code != ExitError {
		t.Fatalf("second init expected ExitError(2), got %d", code)
	}

	// Inspect generated contract in JSON format.
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{"inspect", "--contract", out, "--format", "json"}, nil, &stdout, &stderr)
	if code != ExitPass {
		t.Fatalf("inspect json returned %d (stderr=%s)", code, stderr.String())
	}

	var view contract.PublicInspection
	if err := json.Unmarshal(stdout.Bytes(), &view); err != nil {
		t.Fatalf("unmarshal inspect json: %v", err)
	}
	if view.ContractSHA256 == "" || view.SchemaVersion != 1 || view.Gates.HeldOut.Enabled {
		t.Fatalf("unexpected inspect view: %+v", view)
	}
}

func TestInspectCLIRedactsHeldOut(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	held := filepath.Join(tmp, "secret_held_out_dir")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(held, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(held, "hidden_test.go"), []byte("package x\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	contractPath := filepath.Join(tmp, "trammel.toml")
	body := `
schema_version = 1
name = "redaction-check"
repo = "` + filepath.ToSlash(repo) + `"
base_ref = "HEAD"

[gates.held_out]
host_dir = "` + filepath.ToSlash(held) + `"
mount_to = "internal/secret_mount"
disclosure = "summary"

[[gates.held_out.commands]]
id = "secret-held-out-runner"
cmd = ["go", "test", "./internal/secret_mount/..."]
timeout = "10s"
`
	if err := os.WriteFile(contractPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, format := range []string{"human", "json"} {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"inspect", "--contract", contractPath, "--format", format}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("inspect %s returned %d (stderr=%s)", format, code, stderr.String())
		}
		outStr := stdout.String()
		for _, leak := range []string{"secret_held_out_dir", "secret_mount", "secret-held-out-runner", "hidden_test.go"} {
			if strings.Contains(outStr, leak) {
				t.Errorf("inspect (%s) leaked %q:\n%s", format, leak, outStr)
			}
		}
	}
}

func TestVerifyStagePlanEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.email", "test@example.com")
	mustGit("config", "user.name", "Test")

	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n\nfunc Add(a, b int) int { return a + b }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "app.go")
	mustGit("commit", "-m", "init")

	contractPath := filepath.Join(tmp, "trammel.toml")
	contractBody := `
schema_version = 1
name = "plan-test"
repo = "` + filepath.ToSlash(repo) + `"
base_ref = "main"

[scope]
allow_write = ["**/*.go"]
deny_write = ["forbidden.go"]
max_net_loc = 10

[[gates.static.regex]]
id = "no-nolint"
applies_to = ["**/*.go"]
forbid = '//\s*nolint\b'
reason = "nolint forbidden"
`
	if err := os.WriteFile(contractPath, []byte(contractBody), 0o644); err != nil {
		t.Fatal(err)
	}

	// Clean patch -> PASS (exit 0)
	goodDiff := `diff --git a/app.go b/app.go
--- a/app.go
+++ b/app.go
@@ -1,3 +1,4 @@
 package app
 
 func Add(a, b int) int { return a + b }
+func Sub(a, b int) int { return a - b }
`
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"verify", "--contract", contractPath, "--diff", "-", "--stage", "plan", "--format", "json",
	}, strings.NewReader(goodDiff), &stdout, &stderr)
	if code != ExitPass {
		t.Fatalf("expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}
	var v report.Verdict
	if err := json.Unmarshal(stdout.Bytes(), &v); err != nil {
		t.Fatalf("unmarshal verdict: %v", err)
	}
	if v.Status != report.VerdictPass || len(v.Gates) != 2 {
		t.Fatalf("unexpected plan verdict: %+v", v)
	}

	// Patch introducing //nolint -> FAIL (exit 1)
	badDiff := `diff --git a/app.go b/app.go
--- a/app.go
+++ b/app.go
@@ -1,3 +1,4 @@
 package app
 
+//nolint:all
 func Add(a, b int) int { return a + b }
`
	stdout.Reset()
	stderr.Reset()
	code = Run(context.Background(), []string{
		"verify", "--contract", contractPath, "--diff", "-", "--stage", "plan", "--format", "json",
	}, strings.NewReader(badDiff), &stdout, &stderr)
	if code != ExitFail {
		t.Fatalf("expected ExitFail(1), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}
}
