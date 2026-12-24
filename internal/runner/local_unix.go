//go:build unix

package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// LocalRunner executes commands locally with a sanitized environment, disposable
// HOME/TMPDIR, Unix process-group isolation (Setpgid), full tree kill (-pgid) on
// timeout, and bounded stdout/stderr capture.
type LocalRunner struct {
	DefaultMaxBytes int
}

// NewLocalRunner returns a LocalRunner with default 64 KiB output caps.
func NewLocalRunner() *LocalRunner {
	return &LocalRunner{DefaultMaxBytes: DefaultMaxBytes}
}

func (r *LocalRunner) IsIsolated() bool         { return false }
func (r *LocalRunner) ContainerWorkdir() string { return "" }

func (r *LocalRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if len(spec.Cmd) == 0 || spec.Cmd[0] == "" {
		return CommandResult{}, fmt.Errorf("empty command")
	}

	scratchDir, err := os.MkdirTemp("", "trammel-run-*")
	if err != nil {
		return CommandResult{}, fmt.Errorf("create runner scratch dir: %w", err)
	}
	defer os.RemoveAll(scratchDir)

	homeDir := filepath.Join(scratchDir, "home")
	tmpDir := filepath.Join(scratchDir, "tmp")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return CommandResult{}, fmt.Errorf("create runner HOME: %w", err)
	}
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return CommandResult{}, fmt.Errorf("create runner TMPDIR: %w", err)
	}

	maxBytes := spec.MaxBytes
	if maxBytes <= 0 {
		if r.DefaultMaxBytes > 0 {
			maxBytes = r.DefaultMaxBytes
		} else {
			maxBytes = DefaultMaxBytes
		}
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	stdoutBuf := newLimitedBuffer(maxBytes)
	stderrBuf := newLimitedBuffer(maxBytes)

	cmd := exec.Command(spec.Cmd[0], spec.Cmd[1:]...)
	cmd.Dir = spec.WorkDir
	cmd.Env = buildSanitizedEnv(homeDir, tmpDir, spec.EnvPassthrough, spec.EnvSet)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return CommandResult{Duration: time.Since(start)}, fmt.Errorf("start command %q: %w", spec.Cmd[0], err)
	}

	pid := cmd.Process.Pid
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	parentCancelled := false

	select {
	case waitErr = <-waitCh:
	case <-runCtx.Done():
		// Kill entire process group (-pgid) so grandchildren cannot survive or hold pipes open.
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_ = cmd.Process.Kill()

		if errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			timedOut = true
		} else {
			parentCancelled = true
		}

		select {
		case waitErr = <-waitCh:
		case <-time.After(3 * time.Second):
			waitErr = runCtx.Err()
		}
	}

	res := CommandResult{
		Duration:        time.Since(start),
		TimedOut:        timedOut,
		Stdout:          stdoutBuf.String(),
		Stderr:          stderrBuf.String(),
		StdoutTruncated: stdoutBuf.Truncated(),
		StderrTruncated: stderrBuf.Truncated(),
	}

	if parentCancelled {
		res.ExitCode = -1
		return res, ctx.Err()
	}
	if timedOut {
		res.ExitCode = -1
		return res, nil
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		res.ExitCode = -1
		return res, fmt.Errorf("wait command %q: %w", spec.Cmd[0], waitErr)
	}

	res.ExitCode = 0
	return res, nil
}
