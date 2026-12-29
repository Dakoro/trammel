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

// CommitExists reports whether sha resolves to a commit object in repoDir using
// `git cat-file -e <sha>^{commit}` with LC_ALL=C and GIT_TERMINAL_PROMPT=0.
func CommitExists(ctx context.Context, repoDir, sha string) (bool, error) {
	if !isHexSHA(sha) {
		return false, nil
	}
	_, err := runGit(ctx, repoDir, nil, "cat-file", "-e", sha+"^{commit}")
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return false, nil
		}
		// git cat-file -e returns exit status 128 if repoDir is not a git repo,
		// or exit status 1 when the object does not exist.
		if strings.Contains(err.Error(), "Not a valid object name") || strings.Contains(err.Error(), "exit status 1") {
			return false, nil
		}
		return false, err
	}
	return true, nil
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
	_, addErr := runGitNoHooks(ctx, repoDir, nil, "worktree", "add", "--detach", wtDir, baseSHA)
	if addErr != nil {
		_ = os.RemoveAll(parentDir)
		pruneCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = runGitNoHooks(pruneCtx, repoDir, nil, "worktree", "prune")
		cancel()
		unlock()
		return nil, fmt.Errorf("git worktree add: %w", addErr)
	}
	unlock()

	return &Worktree{
		RepoDir: repoDir,
		Dir:     wtDir,
		BaseSHA: baseSHA,
	}, nil
}

// ApplyDiff checks and applies rawDiff cleanly onto the ephemeral worktree without
// 3-way merge and with Git hooks neutralized (-c core.hooksPath=/dev/null).
func (w *Worktree) ApplyDiff(ctx context.Context, rawDiff []byte) error {
	if len(bytes.TrimSpace(rawDiff)) == 0 {
		return nil
	}
	if _, err := runGitNoHooks(ctx, w.Dir, rawDiff, "apply", "--check", "--whitespace=nowarn"); err != nil {
		return fmt.Errorf("diff check failed (patch does not apply cleanly): %w", err)
	}
	if _, err := runGitNoHooks(ctx, w.Dir, rawDiff, "apply", "--whitespace=nowarn"); err != nil {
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

// ListIgnoredArtifacts returns the sorted list of ignored artifacts reported by
// `git status --porcelain --ignored=matching -uall -z` in dir.
func ListIgnoredArtifacts(ctx context.Context, dir string) ([]string, error) {
	out, err := runGit(ctx, dir, nil, "status", "--porcelain", "--ignored=matching", "-uall", "-z")
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil
	}
	parts := bytes.Split(out, []byte{0})
	var ignored []string
	for i := 0; i < len(parts); i++ {
		tok := parts[i]
		if len(tok) < 4 {
			continue
		}
		// Rename/copy porcelain v1 -z entries emit a second NUL-terminated source path.
		if tok[0] == 'R' || tok[0] == 'C' || tok[1] == 'R' || tok[1] == 'C' {
			i++
			continue
		}
		if tok[0] == '!' && tok[1] == '!' && tok[2] == ' ' {
			ignored = append(ignored, string(tok[3:]))
		}
	}
	sort.Strings(ignored)
	return ignored, nil
}

// HasInProgressGitOp reports whether repoDir has an active merge, rebase, or
// cherry-pick marker inside its git-dir. Returns the marker name if present.
func HasInProgressGitOp(ctx context.Context, repoDir string) (string, error) {
	gitDirOut, err := runGit(ctx, repoDir, nil, "rev-parse", "--git-dir")
	if err != nil {
		return "", fmt.Errorf("resolve git-dir for %q: %w", repoDir, err)
	}
	gitDir := strings.TrimSpace(string(gitDirOut))
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(repoDir, gitDir)
	}
	gitDir = filepath.Clean(gitDir)

	inProgressMarkers := []string{
		"MERGE_HEAD",
		"rebase-merge",
		"rebase-apply",
		"CHERRY_PICK_HEAD",
	}
	for _, marker := range inProgressMarkers {
		if _, err := os.Stat(filepath.Join(gitDir, marker)); err == nil {
			return marker, nil
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("check git state %q: %w", marker, err)
		}
	}
	return "", nil
}

// CheckRepoClean verifies that repoDir has an empty `git status --porcelain`
// and no in-progress merge, rebase, or cherry-pick state.
func CheckRepoClean(ctx context.Context, repoDir string) error {
	marker, err := HasInProgressGitOp(ctx, repoDir)
	if err != nil {
		return err
	}
	if marker != "" {
		return fmt.Errorf("repository %q has an in-progress git operation (%s present)", repoDir, marker)
	}

	statusOut, err := runGit(ctx, repoDir, nil, "status", "--porcelain")
	if err != nil {
		return fmt.Errorf("check git status in %q: %w", repoDir, err)
	}
	if len(bytes.TrimSpace(statusOut)) > 0 {
		return fmt.Errorf("repository %q is not clean (uncommitted or untracked changes present)", repoDir)
	}
	return nil
}

// DirtyPaths returns the sorted unique list of modified, staged, or untracked
// non-ignored repository-relative paths reported by `git status --porcelain -uall -z`.
func DirtyPaths(ctx context.Context, repoDir string) ([]string, error) {
	out, err := runGit(ctx, repoDir, nil, "status", "--porcelain", "-uall", "-z")
	if err != nil {
		return nil, fmt.Errorf("git status --porcelain -uall -z: %w", err)
	}
	if len(out) == 0 {
		return nil, nil
	}
	parts := bytes.Split(out, []byte{0})
	seen := make(map[string]struct{})
	var paths []string
	addPath := func(raw string) {
		clean := strings.TrimPrefix(filepath.ToSlash(raw), "./")
		if clean == "" {
			return
		}
		if _, dup := seen[clean]; dup {
			return
		}
		seen[clean] = struct{}{}
		paths = append(paths, clean)
	}
	for i := 0; i < len(parts); i++ {
		tok := parts[i]
		if len(tok) < 4 {
			continue
		}
		x, y := tok[0], tok[1]
		addPath(string(tok[3:]))
		if x == 'R' || x == 'C' || y == 'R' || y == 'C' {
			if i+1 < len(parts) {
				i++
				addPath(string(parts[i]))
			}
		}
	}
	sort.Strings(paths)
	return paths, nil
}

// CommitMessageBody returns the raw commit message body (`git log -1 --format=%B`)
// for ref in repoDir.
func CommitMessageBody(ctx context.Context, repoDir, ref string) (string, error) {
	if strings.TrimSpace(ref) == "" {
		return "", fmt.Errorf("empty git ref")
	}
	out, err := runGit(ctx, repoDir, nil, "log", "-1", "--format=%B", ref)
	if err != nil {
		return "", fmt.Errorf("read commit message for %q: %w", ref, err)
	}
	return string(out), nil
}

// PruneWorktrees executes `git worktree prune` under the repository metadata lock
// with Git hooks neutralized.
func PruneWorktrees(ctx context.Context, repoDir string) error {
	unlock := lockRepoMetadata(repoDir)
	defer unlock()
	if _, err := runGitNoHooks(ctx, repoDir, nil, "worktree", "prune"); err != nil {
		return fmt.Errorf("git worktree prune: %w", err)
	}
	return nil
}

// ShowFileAtSHA returns the raw bytes of relPath at commit baseSHA without
// mutating repoDir and with Git hooks neutralized.
func ShowFileAtSHA(ctx context.Context, repoDir, baseSHA, relPath string) ([]byte, error) {
	if !isHexSHA(baseSHA) {
		return nil, fmt.Errorf("invalid commit SHA %q", baseSHA)
	}
	if strings.TrimSpace(relPath) == "" {
		return nil, fmt.Errorf("empty repository path")
	}
	clean := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	return runGitNoHooks(ctx, repoDir, nil, "show", baseSHA+":"+clean)
}

// CurrentBranch returns the short branch name currently checked out at HEAD.
// It returns an error when HEAD is detached.
func CurrentBranch(ctx context.Context, repoDir string) (string, error) {
	out, err := runGit(ctx, repoDir, nil, "symbolic-ref", "--short", "HEAD")
	if err != nil {
		return "", fmt.Errorf("determine current branch in %q (HEAD may be detached): %w", repoDir, err)
	}
	branch := strings.TrimSpace(string(out))
	if branch == "" {
		return "", fmt.Errorf("empty current branch name in %q", repoDir)
	}
	return branch, nil
}

// IsAncestor reports whether ancestorSHA is an ancestor of descendantSHA.
func IsAncestor(ctx context.Context, repoDir, ancestorSHA, descendantSHA string) (bool, error) {
	if !isHexSHA(ancestorSHA) || !isHexSHA(descendantSHA) {
		return false, fmt.Errorf("invalid commit SHA for ancestry check")
	}
	cmd := exec.CommandContext(ctx, "git", "-C", repoDir, "merge-base", "--is-ancestor", ancestorSHA, descendantSHA)
	cmd.Env = gitEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	msg := strings.TrimSpace(stderr.String())
	if msg != "" {
		return false, fmt.Errorf("git merge-base --is-ancestor: %w: %s", err, msg)
	}
	return false, fmt.Errorf("git merge-base --is-ancestor: %w", err)
}

// ExtractDiffBetweenSHAs computes the exact binary-aware diff between two pinned commit SHAs.
func ExtractDiffBetweenSHAs(ctx context.Context, repoDir, baseSHA, targetSHA string) ([]byte, error) {
	if !isHexSHA(baseSHA) || !isHexSHA(targetSHA) {
		return nil, fmt.Errorf("invalid commit SHA for diff extraction")
	}
	out, err := runGit(ctx, repoDir, nil, "diff", "--binary", "--full-index", baseSHA, targetSHA)
	if err != nil {
		return nil, fmt.Errorf("extract diff %s..%s: %w", baseSHA, targetSHA, err)
	}
	return out, nil
}

// ApplyDiffToRepo checks and applies rawDiff to repoDir (to the working tree,
// or to both index and working tree when index is true) with core.fsync=all.
func ApplyDiffToRepo(ctx context.Context, repoDir string, rawDiff []byte, index bool) error {
	if len(bytes.TrimSpace(rawDiff)) == 0 {
		return nil
	}
	checkArgs := []string{"apply", "--check", "--whitespace=nowarn"}
	applyArgs := []string{"-c", "core.fsync=all", "apply", "--whitespace=nowarn"}
	if index {
		checkArgs = []string{"apply", "--check", "--index", "--whitespace=nowarn"}
		applyArgs = []string{"-c", "core.fsync=all", "apply", "--index", "--whitespace=nowarn"}
	}
	if _, err := runGit(ctx, repoDir, rawDiff, checkArgs...); err != nil {
		return fmt.Errorf("diff check failed in target repo: %w", err)
	}
	if _, err := runGit(ctx, repoDir, rawDiff, applyArgs...); err != nil {
		return fmt.Errorf("diff apply failed in target repo: %w", err)
	}
	return nil
}

// CommitRepo creates a commit in repoDir with core.fsync=all using the exact
// commit message provided via stdin and returns the resulting HEAD commit SHA.
func CommitRepo(ctx context.Context, repoDir, message string) (string, error) {
	if _, err := runGit(ctx, repoDir, []byte(message), "-c", "core.fsync=all", "commit", "-F", "-"); err != nil {
		return "", fmt.Errorf("git commit failed: %w", err)
	}
	newSHA, err := ResolveRef(ctx, repoDir, "HEAD")
	if err != nil {
		return "", fmt.Errorf("resolve HEAD after commit: %w", err)
	}
	return newSHA, nil
}

// ResetHard resets repoDir's index and working tree to sha with core.fsync=all.
func ResetHard(ctx context.Context, repoDir, sha string) error {
	if !isHexSHA(sha) {
		return fmt.Errorf("invalid commit SHA %q for reset --hard", sha)
	}
	if _, err := runGit(ctx, repoDir, nil, "-c", "core.fsync=all", "reset", "--hard", sha); err != nil {
		return fmt.Errorf("git reset --hard %s failed: %w", sha, err)
	}
	return nil
}

// CleanUntracked removes untracked non-ignored files and directories from repoDir
// (`git clean -fd`). Ignored files are preserved.
func CleanUntracked(ctx context.Context, repoDir string) error {
	if _, err := runGit(ctx, repoDir, nil, "clean", "-fd"); err != nil {
		return fmt.Errorf("git clean -fd failed: %w", err)
	}
	return nil
}

// CleanSpecificUntracked removes only the specified untracked repository-relative
// paths via `git clean -fd -- <paths>`.
func CleanSpecificUntracked(ctx context.Context, repoDir string, relPaths []string) error {
	if len(relPaths) == 0 {
		return nil
	}
	args := make([]string, 0, len(relPaths)+3)
	args = append(args, "clean", "-fd", "--")
	args = append(args, relPaths...)
	if _, err := runGit(ctx, repoDir, nil, args...); err != nil {
		return fmt.Errorf("git clean -fd -- %v failed: %w", relPaths, err)
	}
	return nil
}

// FastForwardMerge fast-forward merges targetSHA onto HEAD with core.fsync=all
// and returns the new HEAD SHA.
func FastForwardMerge(ctx context.Context, repoDir, targetSHA string) (string, error) {
	if !isHexSHA(targetSHA) {
		return "", fmt.Errorf("invalid commit SHA %q for ff-merge", targetSHA)
	}
	if _, err := runGit(ctx, repoDir, nil, "-c", "core.fsync=all", "merge", "--ff-only", targetSHA); err != nil {
		return "", fmt.Errorf("git merge --ff-only %s failed: %w", targetSHA, err)
	}
	newSHA, err := ResolveRef(ctx, repoDir, "HEAD")
	if err != nil {
		return "", fmt.Errorf("resolve HEAD after ff-merge: %w", err)
	}
	return newSHA, nil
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
	if _, err := runGitNoHooks(cleanupCtx, w.RepoDir, nil, "worktree", "remove", "--force", w.Dir); err != nil {
		errs = append(errs, err)
	}
	parentDir := filepath.Dir(w.Dir)
	if err := os.RemoveAll(parentDir); err != nil {
		errs = append(errs, err)
	}
	if _, err := runGitNoHooks(cleanupCtx, w.RepoDir, nil, "worktree", "prune"); err != nil {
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

func runGitNoHooks(ctx context.Context, dir string, stdin []byte, args ...string) ([]byte, error) {
	noHookArgs := make([]string, 0, len(args)+2)
	noHookArgs = append(noHookArgs, "-c", "core.hooksPath=/dev/null")
	noHookArgs = append(noHookArgs, args...)
	return runGit(ctx, dir, stdin, noHookArgs...)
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
