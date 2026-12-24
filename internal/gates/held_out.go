package gates

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/runner"
)

// HeldOutGate temporarily mounts host-side held-out files into mount_to inside
// the ephemeral worktree, executes the held-out commands, and always removes
// all mounted artifacts before returning (prior to HermeticityGate).
type HeldOutGate struct{}

func (g *HeldOutGate) Name() string { return contract.GateHeldOut }

func (g *HeldOutGate) Run(ctx context.Context, ec EvalContext) (Result, error) {
	start := time.Now()
	res := Result{
		Name:   g.Name(),
		Status: StatusPass,
	}

	ho := ec.Contract.Gates.HeldOut
	if !ho.IsConfigured() {
		res.Status = StatusSkipped
		res.DurationMS = time.Since(start).Milliseconds()
		res.Summary = "held-out gate not configured"
		return res, nil
	}

	var (
		cleanup     func() error
		extraMounts []runner.MountSpec
		err         error
	)

	if ec.Runner != nil && ec.Runner.IsIsolated() {
		// In isolated sandbox mode, never copy held_out files onto the worktree disk.
		// Prepare an empty mountpoint directory (removed on defer) and bind-mount
		// held_out.host_dir directly read-only for this gate only.
		cleanup, err = prepareEmptyMountPoint(ec.WorktreeDir, ho.MountTo)
		if err != nil {
			return res, fmt.Errorf("prepare held_out mount point: %w", err)
		}
		extraMounts = []runner.MountSpec{
			{
				HostPath:      ec.Contract.CanonicalHostDir,
				ContainerPath: path.Join(ec.Runner.ContainerWorkdir(), filepath.ToSlash(ho.MountTo)),
				ReadOnly:      true,
			},
		}
	} else {
		cleanup, err = mountHeldOutDir(ec.Contract.CanonicalHostDir, ec.WorktreeDir, ho.MountTo)
		if err != nil {
			return res, fmt.Errorf("mount held_out directory: %w", err)
		}
	}
	// Guarantee unmount / mountpoint cleanup before HermeticityGate executes.
	defer func() {
		_ = cleanup()
	}()

	for _, cmdRule := range ho.Commands {
		outcome, finding, err := runCommandWithMounts(ctx, ec, cmdRule.ID, cmdRule.Cmd, cmdRule.Timeout.Effective(), ec.WorktreeDir, extraMounts)
		if err != nil {
			return res, err
		}
		res.Commands = append(res.Commands, outcome)
		if finding != nil {
			res.Findings = append(res.Findings, *finding)
			if !ec.KeepGoing {
				break
			}
		}
	}

	if err := cleanup(); err != nil {
		return res, fmt.Errorf("unmount held_out directory: %w", err)
	}

	res.DurationMS = time.Since(start).Milliseconds()
	if len(res.Findings) > 0 {
		res.Status = StatusFail
		if len(res.Commands) < len(ho.Commands) {
			res.Summary = fmt.Sprintf("%d failed (%d/%d held-out command(s) executed; stopped fail-fast)",
				len(res.Findings), len(res.Commands), len(ho.Commands))
		} else {
			res.Summary = fmt.Sprintf("%d/%d held-out command(s) failed", len(res.Findings), len(ho.Commands))
		}
	} else {
		res.Summary = fmt.Sprintf("%d/%d held-out command(s) passed", len(ho.Commands), len(ho.Commands))
	}
	return res, nil
}

// mountHeldOutDir copies all regular files from hostDir into worktreeDir/mountTo.
// It verifies no symlink traversal along mountTo, rejects file collisions fail-closed,
// and returns an idempotent cleanup function that removes every copied file and created dir.
func mountHeldOutDir(hostDir, worktreeDir, mountTo string) (func() error, error) {
	if err := contract.ValidateSafeRelPath(mountTo); err != nil {
		return nil, fmt.Errorf("invalid mount_to %q: %w", mountTo, err)
	}

	canonWT, err := contract.CanonicalPath(worktreeDir)
	if err != nil {
		return nil, fmt.Errorf("canonicalize worktree: %w", err)
	}

	dstRoot := filepath.Join(canonWT, filepath.FromSlash(mountTo))
	if !contract.IsPathWithin(canonWT, dstRoot) {
		return nil, fmt.Errorf("mount target %q escapes worktree", mountTo)
	}

	var copiedFiles []string
	var createdDirs []string
	cleaned := false

	cleanup := func() error {
		if cleaned {
			return nil
		}
		cleaned = true
		var firstErr error
		for i := len(copiedFiles) - 1; i >= 0; i-- {
			if err := safeRemovePathWithin(canonWT, copiedFiles[i], false); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		for i := len(createdDirs) - 1; i >= 0; i-- {
			if err := safeRemovePathWithin(canonWT, createdDirs[i], true); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}

	ensureDirNoSymlink := func(relDir string) error {
		if relDir == "" || relDir == "." {
			return nil
		}
		parts := strings.Split(filepath.ToSlash(relDir), "/")
		cur := canonWT
		for _, part := range parts {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, part)
			info, err := os.Lstat(cur)
			if err == nil {
				if info.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("symlink detected in mount path %q", cur)
				}
				if !info.IsDir() {
					return fmt.Errorf("non-directory exists along mount path %q", cur)
				}
				continue
			}
			if !os.IsNotExist(err) {
				return err
			}
			if err := os.Mkdir(cur, 0o755); err != nil {
				return err
			}
			createdDirs = append(createdDirs, cur)
		}
		return nil
	}

	if err := ensureDirNoSymlink(mountTo); err != nil {
		_ = cleanup()
		return nil, err
	}

	walkErr := filepath.WalkDir(hostDir, func(srcPath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if srcPath == hostDir {
			return nil
		}
		rel, err := filepath.Rel(hostDir, srcPath)
		if err != nil {
			return err
		}
		relMount := filepath.ToSlash(filepath.Join(mountTo, rel))

		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q is forbidden in held_out host_dir", rel)
		}
		if d.IsDir() {
			return ensureDirNoSymlink(relMount)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular file %q is forbidden in held_out host_dir", rel)
		}

		dstPath := filepath.Join(canonWT, filepath.FromSlash(relMount))
		if _, err := os.Lstat(dstPath); err == nil {
			return fmt.Errorf("held_out mount collision: %q already exists in worktree", relMount)
		} else if !os.IsNotExist(err) {
			return err
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		if err := copyFile(srcPath, dstPath, info.Mode().Perm()); err != nil {
			return err
		}
		copiedFiles = append(copiedFiles, dstPath)
		return nil
	})
	if walkErr != nil {
		_ = cleanup()
		return nil, walkErr
	}

	return cleanup, nil
}

func safeRemovePathWithin(canonWT, target string, recursive bool) error {
	cleanRoot := filepath.Clean(canonWT)
	cleanTarget := filepath.Clean(target)
	if cleanTarget == cleanRoot || !contract.IsPathWithin(cleanRoot, cleanTarget) {
		return fmt.Errorf("refusing to remove path %q outside worktree %q", target, cleanRoot)
	}

	info, err := os.Lstat(cleanTarget)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	// Never follow a symlink during recursive teardown; remove only the link itself.
	if info.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(cleanTarget); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}

	resolved, err := contract.CanonicalPath(cleanTarget)
	if err != nil {
		return fmt.Errorf("canonicalize unmount path %q: %w", cleanTarget, err)
	}
	if resolved == cleanRoot || !contract.IsPathWithin(cleanRoot, resolved) {
		return fmt.Errorf("refusing to remove canonical path %q outside worktree %q", resolved, cleanRoot)
	}

	if recursive {
		if err := os.RemoveAll(cleanTarget); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.Remove(cleanTarget); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// prepareEmptyMountPoint ensures worktreeDir/mountTo exists as an empty
// directory for an isolated :ro bind mount without copying any held_out files.
// Its idempotent cleanup removes only directories newly created by this call.
func prepareEmptyMountPoint(worktreeDir, mountTo string) (func() error, error) {
	if err := contract.ValidateSafeRelPath(mountTo); err != nil {
		return nil, fmt.Errorf("invalid mount_to %q: %w", mountTo, err)
	}

	canonWT, err := contract.CanonicalPath(worktreeDir)
	if err != nil {
		return nil, fmt.Errorf("canonicalize worktree: %w", err)
	}

	dstRoot := filepath.Join(canonWT, filepath.FromSlash(mountTo))
	if !contract.IsPathWithin(canonWT, dstRoot) {
		return nil, fmt.Errorf("mount target %q escapes worktree", mountTo)
	}

	var createdDirs []string
	cleaned := false
	cleanup := func() error {
		if cleaned {
			return nil
		}
		cleaned = true
		var firstErr error
		for i := len(createdDirs) - 1; i >= 0; i-- {
			if err := safeRemovePathWithin(canonWT, createdDirs[i], true); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}

	parts := strings.Split(filepath.ToSlash(mountTo), "/")
	cur := canonWT
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				_ = cleanup()
				return nil, fmt.Errorf("symlink detected in mount path %q", cur)
			}
			if !info.IsDir() {
				_ = cleanup()
				return nil, fmt.Errorf("non-directory exists along mount path %q", cur)
			}
			continue
		}
		if !os.IsNotExist(err) {
			_ = cleanup()
			return nil, err
		}
		if err := os.Mkdir(cur, 0o755); err != nil {
			_ = cleanup()
			return nil, err
		}
		createdDirs = append(createdDirs, cur)
	}

	return cleanup, nil
}

func copyFile(src, dst string, perm fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
