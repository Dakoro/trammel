package gitwt_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/gitwt"
)

func initHookRepo(t *testing.T, content string) (repoDir, baseSHA string) {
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
	if err := os.WriteFile(filepath.Join(repoDir, "app.txt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "app.txt")
	mustGit("commit", "-m", "initial")
	baseSHA = mustGit("rev-parse", "HEAD")
	return repoDir, baseSHA
}

func TestWorktreeNeutralizesMaliciousGitHooks(t *testing.T) {
	ctx := context.Background()
	repoDir, baseSHA := initHookRepo(t, "line1\nline2\n")

	markerFile := filepath.Join(t.TempDir(), "hook_triggered.marker")
	hookScript := "#!/bin/sh\necho pwned > " + markerFile + "\nexit 0\n"
	hooksDir := filepath.Join(repoDir, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, hookName := range []string{"post-checkout", "pre-applypatch", "post-applypatch"} {
		if err := os.WriteFile(filepath.Join(hooksDir, hookName), []byte(hookScript), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	wt, err := gitwt.CreateWorktree(ctx, repoDir, baseSHA)
	if err != nil {
		t.Fatalf("CreateWorktree: %v", err)
	}
	patch := []byte("diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1,2 +1,2 @@\n line1\n-line2\n+line2-mod\n")
	if err := wt.ApplyDiff(ctx, patch); err != nil {
		_ = wt.Close()
		t.Fatalf("ApplyDiff: %v", err)
	}
	if err := wt.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := os.Stat(markerFile); !os.IsNotExist(err) {
		t.Fatalf("malicious git hook executed during ephemeral worktree lifecycle! marker=%s", markerFile)
	}
}

func TestVerifyPatchNoHunkDrift(t *testing.T) {
	ctx := context.Background()
	content := "L1\nL2\nL3\nL4\nTARGET_BEFORE\nTARGET_LINE\nTARGET_AFTER\nL8\n"
	repoDir, baseSHA := initHookRepo(t, content)

	// 1. Exact offset 0 patch (TARGET_BEFORE is line 5, TARGET_LINE is line 6, TARGET_AFTER is line 7).
	exactPatch := []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -5,3 +5,3 @@
 TARGET_BEFORE
-TARGET_LINE
+MUTATED_LINE
 TARGET_AFTER
`)
	if err := gitwt.VerifyPatchNoHunkDrift(ctx, repoDir, baseSHA, exactPatch); err != nil {
		t.Fatalf("expected exact patch to pass hunk drift check, got %v", err)
	}

	// 2. Drifted patch: claims line 2 instead of line 5 (3-line drift).
	// Standard `git apply` accepts this with offset +3, but VerifyPatchNoHunkDrift must reject it.
	driftedPatch := []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -2,3 +2,3 @@
 TARGET_BEFORE
-TARGET_LINE
+MUTATED_LINE
 TARGET_AFTER
`)
	wt, err := gitwt.CreateWorktree(ctx, repoDir, baseSHA)
	if err != nil {
		t.Fatal(err)
	}
	// Confirm standard git apply DOES accept the drifted patch (proving the test is meaningful).
	if err := wt.ApplyDiff(ctx, driftedPatch); err != nil {
		_ = wt.Close()
		t.Fatalf("expected standard git apply to accept drifted patch with offset: %v", err)
	}
	_ = wt.Close()

	driftErr := gitwt.VerifyPatchNoHunkDrift(ctx, repoDir, baseSHA, driftedPatch)
	if driftErr == nil || !gitwt.IsHunkDrift(driftErr) {
		t.Fatalf("expected HunkDriftError for 3-line drifted patch, got %v", driftErr)
	}
	if !strings.Contains(driftErr.Error(), "canary.hunk_drift") || !strings.Contains(driftErr.Error(), "app.txt") {
		t.Fatalf("unexpected HunkDriftError message: %v", driftErr)
	}
}
