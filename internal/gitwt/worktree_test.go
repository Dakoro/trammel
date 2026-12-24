package gitwt

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func initTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.email", "test@example.com")
	mustGit("config", "user.name", "Test")

	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("line1\nline2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "hello.txt")
	mustGit("commit", "-m", "initial")
	return dir
}

func TestWorktreeLifecycleAndTeardown(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)

	sha, err := ResolveRef(ctx, repo, "HEAD")
	if err != nil {
		t.Fatalf("ResolveRef: %v", err)
	}

	wt, err := CreateWorktree(ctx, repo, sha)
	if err != nil {
		t.Fatalf("CreateWorktree: %v", err)
	}
	wtDir := wt.Dir

	patch := []byte(`diff --git a/hello.txt b/hello.txt
--- a/hello.txt
+++ b/hello.txt
@@ -1,2 +1,3 @@
 line1
 line2
+line3
`)
	if err := wt.ApplyDiff(ctx, patch); err != nil {
		t.Fatalf("ApplyDiff: %v", err)
	}

	// Verify target repo was NOT mutated.
	origBytes, err := os.ReadFile(filepath.Join(repo, "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(origBytes) != "line1\nline2\n" {
		t.Fatalf("source repo was mutated: %q", string(origBytes))
	}

	// Verify worktree received patch.
	wtBytes, err := os.ReadFile(filepath.Join(wtDir, "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(wtBytes) != "line1\nline2\nline3\n" {
		t.Fatalf("unexpected worktree content: %q", string(wtBytes))
	}

	// Close and verify complete teardown.
	if err := wt.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(wtDir); !os.IsNotExist(err) {
		t.Fatalf("worktree dir still exists after Close: %v", err)
	}
	// Idempotent close.
	if err := wt.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}

	// git worktree list should only show the main repo.
	out, err := exec.Command("git", "-C", repo, "worktree", "list", "--porcelain").CombinedOutput()
	if err != nil {
		t.Fatalf("git worktree list: %v", err)
	}
	if strings.Contains(string(out), wtDir) {
		t.Fatalf("worktree still listed in git metadata:\n%s", string(out))
	}
}

func TestExtractDiffFromBranchAndWorktree(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	baseSHA, err := ResolveRef(ctx, repo, "main")
	if err != nil {
		t.Fatal(err)
	}

	// Create a candidate branch with a committed change.
	cmd := exec.Command("git", "-C", repo, "checkout", "-b", "feature")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("checkout -b: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(repo, "hello.txt"), []byte("line1\nchanged\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "added.txt"), []byte("brand new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "."}, {"commit", "-m", "feature"}} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	// Extract from branch and apply onto clean worktree at baseSHA.
	branchDiff, err := ExtractDiffFromBranch(ctx, repo, baseSHA, "feature")
	if err != nil {
		t.Fatalf("ExtractDiffFromBranch: %v", err)
	}
	parsed, err := ParseDiff(branchDiff)
	if err != nil {
		t.Fatalf("ParseDiff(branch): %v", err)
	}
	if len(parsed.Files) != 2 || parsed.TotalAdded != 2 || parsed.TotalDeleted != 1 || parsed.NetLOC != 1 {
		t.Fatalf("unexpected parsed branch diff: files=%d added=%d deleted=%d net=%d",
			len(parsed.Files), parsed.TotalAdded, parsed.TotalDeleted, parsed.NetLOC)
	}

	// Also add an untracked file in candidate worktree and test --worktree extraction.
	if err := os.WriteFile(filepath.Join(repo, "untracked.txt"), []byte("u1\nu2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wtDiff, err := ExtractDiffFromWorktree(ctx, repo, baseSHA)
	if err != nil {
		t.Fatalf("ExtractDiffFromWorktree: %v", err)
	}
	wtParsed, err := ParseDiff(wtDiff)
	if err != nil {
		t.Fatalf("ParseDiff(worktree): %v", err)
	}
	if len(wtParsed.Files) != 3 {
		t.Fatalf("expected 3 files in worktree diff, got %d (%+v)", len(wtParsed.Files), wtParsed.Files)
	}

	// Verify the extracted worktree diff applies cleanly onto a fresh worktree at baseSHA.
	wt, err := CreateWorktree(ctx, repo, baseSHA)
	if err != nil {
		t.Fatal(err)
	}
	defer wt.Close()
	if err := wt.ApplyDiff(ctx, wtDiff); err != nil {
		t.Fatalf("ApplyDiff(worktree diff) failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(wt.Dir, "untracked.txt"))
	if err != nil || string(got) != "u1\nu2\n" {
		t.Fatalf("untracked.txt not applied cleanly: %q (err=%v)", string(got), err)
	}
}

func TestParseDiffDetectsSymlinkBinaryAndNetLOC(t *testing.T) {
	raw := []byte(`diff --git a/normal.go b/normal.go
index 1111111..2222222 100644
--- a/normal.go
+++ b/normal.go
@@ -1,3 +1,4 @@
 package p
-var old = 1
+var x = 1
+var y = 2
diff --git a/evil_link b/evil_link
new file mode 120000
index 0000000..3333333
--- /dev/null
+++ b/evil_link
@@ -0,0 +1 @@
+/etc/passwd
\ No newline at end of file
diff --git a/blob.bin b/blob.bin
new file mode 100644
index 0000000..4444444
GIT binary patch
literal 4
LcmZQzU|<0R00031

literal 0
HcmV?d00001
`)

	d, err := ParseDiff(raw)
	if err != nil {
		t.Fatalf("ParseDiff: %v", err)
	}
	if len(d.Files) != 3 {
		t.Fatalf("expected 3 files, got %d", len(d.Files))
	}
	if d.Files[0].AddedLines != 2 || d.Files[0].DeletedLines != 1 {
		t.Fatalf("unexpected normal.go counts: +%d -%d", d.Files[0].AddedLines, d.Files[0].DeletedLines)
	}
	if !d.Files[1].IsSymlink || !d.Files[1].IsNew {
		t.Fatalf("expected evil_link to be detected as new symlink: %+v", d.Files[1])
	}
	if !d.Files[2].IsBinary || !d.Files[2].IsNew {
		t.Fatalf("expected blob.bin to be detected as binary: %+v", d.Files[2])
	}
	// Total added = 2 (normal.go) + 1 (evil_link target line), deleted = 1 -> net = 2.
	if d.NetLOC != 2 {
		t.Fatalf("expected NetLOC=2, got %d", d.NetLOC)
	}
}

func TestExtractDiffFromStdin(t *testing.T) {
	sample := "diff --git a/a.txt b/a.txt\n"
	got, err := ExtractDiffFromFile("-", bytes.NewBufferString(sample))
	if err != nil {
		t.Fatalf("ExtractDiffFromFile(-): %v", err)
	}
	if string(got) != sample {
		t.Fatalf("got %q, want %q", string(got), sample)
	}
}

func TestGitErrorsForcedToEnglishLocale(t *testing.T) {
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LANG", "fr_FR.UTF-8")
	t.Setenv("LANGUAGE", "fr_FR:fr")
	t.Setenv("LC_MESSAGES", "fr_FR.UTF-8")

	ctx := context.Background()
	repo := initTestRepo(t)
	sha, err := ResolveRef(ctx, repo, "HEAD")
	if err != nil {
		t.Fatalf("ResolveRef(HEAD): %v", err)
	}

	wt, err := CreateWorktree(ctx, repo, sha)
	if err != nil {
		t.Fatalf("CreateWorktree: %v", err)
	}
	defer wt.Close()

	// Apply a deliberately broken patch to trigger a git apply diagnostic.
	badPatch := []byte(`diff --git a/nonexistent.txt b/nonexistent.txt
--- a/nonexistent.txt
+++ b/nonexistent.txt
@@ -1 +1 @@
-old
+new
`)
	err = wt.ApplyDiff(ctx, badPatch)
	if err == nil {
		t.Fatalf("expected error on inapplicable patch, got nil")
	}
	msg := err.Error()
	// Under LC_ALL=C, git emits English ("error: nonexistent.txt: No such file or directory" or "patch does not apply").
	if !strings.Contains(msg, "No such file or directory") && !strings.Contains(msg, "does not exist") {
		t.Fatalf("expected English git error message under LC_ALL=C, got: %s", msg)
	}
	// Ensure French gettext strings do not appear.
	for _, french := range []string{"Aucun fichier", "n'existe pas", "échec"} {
		if strings.Contains(msg, french) {
			t.Fatalf("git error message leaked localized French text (%q): %s", french, msg)
		}
	}
}

func TestConcurrentWorktreeCreateAndClose(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	sha, err := ResolveRef(ctx, repo, "HEAD")
	if err != nil {
		t.Fatalf("ResolveRef: %v", err)
	}

	const workers = 8
	errCh := make(chan error, workers)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			wt, err := CreateWorktree(ctx, repo, sha)
			if err != nil {
				errCh <- fmt.Errorf("worker %d CreateWorktree: %w", id, err)
				return
			}
			patch := []byte(fmt.Sprintf(`diff --git a/hello.txt b/hello.txt
--- a/hello.txt
+++ b/hello.txt
@@ -1,2 +1,3 @@
 line1
 line2
+worker-%d
`, id))
			if err := wt.ApplyDiff(ctx, patch); err != nil {
				_ = wt.Close()
				errCh <- fmt.Errorf("worker %d ApplyDiff: %w", id, err)
				return
			}
			if err := wt.Close(); err != nil {
				errCh <- fmt.Errorf("worker %d Close: %w", id, err)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Error(err)
	}

	out, err := exec.Command("git", "-C", repo, "worktree", "list", "--porcelain").CombinedOutput()
	if err != nil {
		t.Fatalf("git worktree list: %v\n%s", err, string(out))
	}
	if count := strings.Count(string(out), "worktree "); count != 1 {
		t.Fatalf("expected only 1 worktree remaining after concurrent teardown, got %d:\n%s", count, string(out))
	}
}
