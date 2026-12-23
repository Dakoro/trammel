package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initMiniRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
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

	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "app.txt")
	mustGit("commit", "-m", "initial")
	return repo
}

func TestVerifyFinalHeldOutSecretNonLeakage(t *testing.T) {
	const secretMarkerOut = "TRAMMEL_SECRET_HELD_OUT_STDOUT_8F3A19"
	const secretMarkerErr = "TRAMMEL_SECRET_HELD_OUT_STDERR_4C7B21"

	repo := initMiniRepo(t)
	hostBase := t.TempDir()
	heldOutDir := filepath.Join(hostBase, "vault")
	if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	checkScript := filepath.Join(heldOutDir, "check.sh")
	scriptBody := "#!/bin/sh\necho '" + secretMarkerOut + "'\necho '" + secretMarkerErr + "' >&2\nexit 1\n"
	if err := os.WriteFile(checkScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}

	contractPath := filepath.Join(hostBase, "trammel.toml")
	contractBody := `
schema_version = 1
name = "heldout-non-leak"
repo = "` + filepath.ToSlash(repo) + `"
base_ref = "main"

[scope]
allow_write = ["**"]

[gates.held_out]
host_dir = "` + filepath.ToSlash(heldOutDir) + `"
mount_to = "eval_mount"
disclosure = "summary"

[[gates.held_out.commands]]
id = "secret-suite"
cmd = ["sh", "eval_mount/check.sh"]
timeout = "10s"

[gates.hermeticity]
forbid_untracked = true
`
	if err := os.WriteFile(contractPath, []byte(contractBody), 0o644); err != nil {
		t.Fatal(err)
	}

	auditLog := filepath.Join(hostBase, "audit.jsonl")

	// Opaque and summary must NEVER contain either secret marker in human or JSON.
	for _, disc := range []string{"opaque", "summary"} {
		for _, format := range []string{"human", "json"} {
			var stdout, stderr bytes.Buffer
			args := []string{
				"verify",
				"--contract", contractPath,
				"--diff", "-",
				"--stage", "final",
				"--disclosure", disc,
				"--format", format,
			}
			if disc == "opaque" && format == "json" {
				args = append(args, "--audit-log", auditLog)
			}
			code := Run(context.Background(), args, strings.NewReader(""), &stdout, &stderr)
			if code != ExitFail {
				t.Fatalf("disclosure=%s format=%s expected ExitFail(1), got %d (stderr=%s)", disc, format, code, stderr.String())
			}
			combined := stdout.String() + stderr.String()
			for _, secret := range []string{secretMarkerOut, secretMarkerErr} {
				if strings.Contains(combined, secret) {
					t.Fatalf("LEAK DETECTED in disclosure=%s format=%s: found %q in output:\n%s", disc, format, secret, combined)
				}
			}
		}
	}

	// Full disclosure MUST include both secret markers in human and JSON.
	for _, format := range []string{"human", "json"} {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"verify",
			"--contract", contractPath,
			"--diff", "-",
			"--stage", "final",
			"--disclosure", "full",
			"--format", format,
		}, strings.NewReader(""), &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("disclosure=full format=%s expected ExitFail(1), got %d", format, code)
		}
		for _, secret := range []string{secretMarkerOut, secretMarkerErr} {
			if !strings.Contains(stdout.String(), secret) {
				t.Fatalf("disclosure=full format=%s missing %q in:\n%s", format, secret, stdout.String())
			}
		}
	}

	// Host audit log written during opaque run MUST contain both secret markers.
	auditData, err := os.ReadFile(auditLog)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	for _, secret := range []string{secretMarkerOut, secretMarkerErr} {
		if !strings.Contains(string(auditData), secret) {
			t.Fatalf("audit log missing %q:\n%s", secret, string(auditData))
		}
	}
}

func TestVerifyFinalHeldOutUnmountAndHermeticity(t *testing.T) {
	repo := initMiniRepo(t)
	hostBase := t.TempDir()
	heldOutDir := filepath.Join(hostBase, "vault")
	if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(heldOutDir, "ok.sh"), []byte("#!/bin/sh\ntest -f eval_mount/ok.sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sentinelHostPath := filepath.Join(hostBase, "host_sentinel.txt")

	t.Run("held_out unmounts cleanly and candidate new file passes forbid_untracked", func(t *testing.T) {
		contractPath := filepath.Join(hostBase, "clean.toml")
		body := `
schema_version = 1
name = "hermetic-pass"
repo = "` + filepath.ToSlash(repo) + `"
base_ref = "main"

[scope]
allow_write = ["**"]

[gates.held_out]
host_dir = "` + filepath.ToSlash(heldOutDir) + `"
mount_to = "eval_mount"
disclosure = "summary"

[[gates.held_out.commands]]
id = "ok-check"
cmd = ["sh", "eval_mount/ok.sh"]
timeout = "10s"

[gates.hermeticity]
forbid_untracked = true
forbid_host_paths = ["` + filepath.ToSlash(sentinelHostPath) + `"]
`
		if err := os.WriteFile(contractPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}

		// Candidate patch adds a brand-new file -> should NOT trigger forbid_untracked!
		newFileDiff := `diff --git a/added.txt b/added.txt
new file mode 100644
index 0000000..ce01362
--- /dev/null
+++ b/added.txt
@@ -0,0 +1 @@
+hello
`
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"verify", "--contract", contractPath, "--diff", "-", "--stage", "final",
		}, strings.NewReader(newFileDiff), &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
	})

	t.Run("untracked file created by test triggers hermeticity", func(t *testing.T) {
		contractPath := filepath.Join(hostBase, "dirty_untracked.toml")
		body := `
schema_version = 1
name = "hermetic-untracked"
repo = "` + filepath.ToSlash(repo) + `"
base_ref = "main"

[[gates.frozen]]
id = "dirty-test"
cmd = ["sh", "-c", "echo leaked > leftover_artifact.txt"]
timeout = "10s"

[gates.hermeticity]
forbid_untracked = true
`
		if err := os.WriteFile(contractPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"verify", "--contract", contractPath, "--diff", "-", "--stage", "final",
		}, strings.NewReader(""), &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("expected ExitFail(1) on leftover untracked file, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "hermeticity.untracked_file") {
			t.Fatalf("expected hermeticity.untracked_file finding, got:\n%s", stdout.String())
		}
	})

	t.Run("host path touched by test triggers forbid_host_paths", func(t *testing.T) {
		contractPath := filepath.Join(hostBase, "dirty_host.toml")
		body := `
schema_version = 1
name = "hermetic-host"
repo = "` + filepath.ToSlash(repo) + `"
base_ref = "main"

[[gates.frozen]]
id = "touch-host"
cmd = ["sh", "-c", "echo pwn > '` + filepath.ToSlash(sentinelHostPath) + `'"]
timeout = "10s"

[gates.hermeticity]
forbid_untracked = true
forbid_host_paths = ["` + filepath.ToSlash(sentinelHostPath) + `"]
`
		if err := os.WriteFile(contractPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"verify", "--contract", contractPath, "--diff", "-", "--stage", "final",
		}, strings.NewReader(""), &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("expected ExitFail(1) on host path creation, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "hermeticity.host_path_created") {
			t.Fatalf("expected hermeticity.host_path_created finding, got:\n%s", stdout.String())
		}
	})
}
