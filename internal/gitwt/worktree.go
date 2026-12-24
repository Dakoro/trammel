package gitwt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxDiffBytes = 64 * 1024 * 1024 // 64 MiB safety cap for reading diffs.

// Per-repository mutex serializing git operations that mutate shared
// repository metadata (.git/worktrees/*) such as worktree add/remove/prune,
// while allowing diff application and gate execution to run concurrently.
var (
	repoMetaLocksMu sync.Mutex
	repoMetaLocks   = make(map[string]*sync.Mutex)
)

func lockRepoMetadata(repoDir string) func() {
	key := filepath.Clean(repoDir)
	repoMetaLocksMu.Lock()
	mu, ok := repoMetaLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		repoMetaLocks[key] = mu
	}
	repoMetaLocksMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

// Worktree represents an ephemeral detached git worktree checked out at BaseSHA.
type Worktree struct {
	RepoDir string
	Dir     string
	BaseSHA string

	mu     sync.Mutex
	closed bool
}

// ResolveRef resolves ref in repoDir to an immutable commit SHA.
func ResolveRef(ctx context.Context, repoDir, ref string) (string, error) {
	if strings.TrimSpace(ref) == "" {
		return "", fmt.Errorf("empty git ref")
	}
	out, err := runGit(ctx, repoDir, nil, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve git ref %q in %q: %w", ref, repoDir, err)
	}
	sha := strings.TrimSpace(string(out))
	if !isHexSHA(sha) {
		return "", fmt.Errorf("unexpected commit SHA %q for ref %q", sha, ref)
	}
	return sha, nil
}

// CreateWorktree creates an isolated detached git worktree at baseSHA without
// mutating repoDir's working tree, index, or branches.
func CreateWorktree(ctx context.Context, repoDir, baseSHA string) (*Worktree, error) {
	if !isHexSHA(baseSHA) {
		return nil, fmt.Errorf("baseSHA %q is not a valid commit SHA", baseSHA)
	}
	parentDir, err := os.MkdirTemp("", "trammel-wt-*")
	if err != nil {
		return nil, fmt.Errorf("create temp worktree dir: %w", err)
	}
	wtDir := filepath.Join(parentDir, "wt")

	unlock := lockRepoMetadata(repoDir)
	_, addErr := runGit(ctx, repoDir, nil, "worktree", "add", "--detach", wtDir, baseSHA)
	unlock()
	if addErr != nil {
		_ = os.RemoveAll(parentDir)
		return nil, fmt.Errorf("git worktree add: %w", addErr)
	}

	return &Worktree{
		RepoDir: repoDir,
		Dir:     wtDir,
		BaseSHA: baseSHA,
	}, nil
}

// ApplyDiff checks and applies rawDiff cleanly onto the worktree without 3-way merge.
func (w *Worktree) ApplyDiff(ctx context.Context, rawDiff []byte) error {
	if len(bytes.TrimSpace(rawDiff)) == 0 {
		return nil
	}
	if _, err := runGit(ctx, w.Dir, rawDiff, "apply", "--check", "--whitespace=nowarn"); err != nil {
		return fmt.Errorf("diff check failed (patch does not apply cleanly): %w", err)
	}
	if _, err := runGit(ctx, w.Dir, rawDiff, "apply", "--whitespace=nowarn"); err != nil {
		return fmt.Errorf("diff apply failed: %w", err)
	}
	return nil
}

// UntrackedFiles returns the sorted list of untracked non-ignored files in the worktree.
func (w *Worktree) UntrackedFiles(ctx context.Context) ([]string, error) {
	return ListUntrackedFiles(ctx, w.Dir)
}

// ListUntrackedFiles returns the sorted list of untracked non-ignored files in dir.
func ListUntrackedFiles(ctx context.Context, dir string) ([]string, error) {
	return listUntrackedFiles(ctx, dir)
}

// Close forcefully removes the temporary worktree and prunes git worktree metadata.
// It uses an independent cleanup context so teardown succeeds even on SIGINT/SIGTERM.
func (w *Worktree) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	w.mu.Unlock()

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	unlock := lockRepoMetadata(w.RepoDir)
	defer unlock()

	var errs []error
	if _, err := runGit(cleanupCtx, w.RepoDir, nil, "worktree", "remove", "--force", w.Dir); err != nil {
		errs = append(errs, err)
	}
	parentDir := filepath.Dir(w.Dir)
	if err := os.RemoveAll(parentDir); err != nil {
		errs = append(errs, err)
	}
	if _, err := runGit(cleanupCtx, w.RepoDir, nil, "worktree", "prune"); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		// If directory is gone and prune succeeded, ignore transient remove warnings.
		if _, statErr := os.Stat(parentDir); os.IsNotExist(statErr) {
			return nil
		}
		return errors.Join(errs...)
	}
	return nil
}

// ExtractDiffFromFile reads a diff from path, or from stdin when path == "-".
func ExtractDiffFromFile(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		if stdin == nil {
			return nil, fmt.Errorf("stdin is nil")
		}
		data, err := io.ReadAll(io.LimitReader(stdin, maxDiffBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read diff from stdin: %w", err)
		}
		if len(data) > maxDiffBytes {
			return nil, fmt.Errorf("diff from stdin exceeds %d bytes", maxDiffBytes)
		}
		return data, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat diff file %q: %w", path, err)
	}
	if info.Size() > maxDiffBytes {
		return nil, fmt.Errorf("diff file %q exceeds %d bytes", path, maxDiffBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read diff file %q: %w", path, err)
	}
	return data, nil
}

// ExtractDiffFromBranch computes the exact binary-aware diff between baseSHA and branchRef.
func ExtractDiffFromBranch(ctx context.Context, repoDir, baseSHA, branchRef string) ([]byte, error) {
	branchSHA, err := ResolveRef(ctx, repoDir, branchRef)
	if err != nil {
		return nil, fmt.Errorf("resolve branch %q: %w", branchRef, err)
	}
	out, err := runGit(ctx, repoDir, nil, "diff", "--binary", "--full-index", baseSHA, branchSHA)
	if err != nil {
		return nil, fmt.Errorf("extract diff from branch %q: %w", branchRef, err)
	}
	return out, nil
}

// ExtractDiffFromWorktree extracts both tracked changes against baseSHA and
// untracked non-ignored files from candidateDir without mutating candidateDir.
func ExtractDiffFromWorktree(ctx context.Context, candidateDir, baseSHA string) ([]byte, error) {
	trackedDiff, err := runGit(ctx, candidateDir, nil, "diff", "--binary", "--full-index", baseSHA)
	if err != nil {
		return nil, fmt.Errorf("extract tracked diff from worktree %q: %w", candidateDir, err)
	}

	untracked, err := listUntrackedFiles(ctx, candidateDir)
	if err != nil {
		return nil, fmt.Errorf("list untracked files in %q: %w", candidateDir, err)
	}

	var buf bytes.Buffer
	buf.Write(trackedDiff)

	for _, rel := range untracked {
		patch, err := diffUntrackedFile(ctx, candidateDir, rel)
		if err != nil {
			return nil, fmt.Errorf("diff untracked file %q: %w", rel, err)
		}
		if buf.Len() > 0 && !bytes.HasSuffix(buf.Bytes(), []byte("\n")) {
			buf.WriteByte('\n')
		}
		buf.Write(patch)
	}

	return buf.Bytes(), nil
}

func listUntrackedFiles(ctx context.Context, dir string) ([]string, error) {
	out, err := runGit(ctx, dir, nil, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil
	}
	parts := bytes.Split(out, []byte{0})
	var files []string
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		files = append(files, string(p))
	}
	sort.Strings(files)
	return files, nil
}

func diffUntrackedFile(ctx context.Context, dir, relPath string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "diff", "--no-index", "--binary", "--full-index", "--", "/dev/null", relPath)
	cmd.Env = gitEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		// git diff --no-index exits with 1 when differences are found.
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			return nil, fmt.Errorf("git diff --no-index failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
		}
	}
	return stdout.Bytes(), nil
}

func runGit(ctx context.Context, dir string, stdin []byte, args ...string) ([]byte, error) {
	fullArgs := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Env = gitEnv()
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

// gitEnv returns the process environment normalized with LC_ALL=C and
// GIT_TERMINAL_PROMPT=0 so git diagnostics are deterministic and non-interactive.
func gitEnv() []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+2)
	for _, kv := range base {
		if strings.HasPrefix(kv, "LC_ALL=") ||
			strings.HasPrefix(kv, "LANG=") ||
			strings.HasPrefix(kv, "LANGUAGE=") ||
			strings.HasPrefix(kv, "LC_MESSAGES=") ||
			strings.HasPrefix(kv, "GIT_TERMINAL_PROMPT=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	return out
}

func isHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
