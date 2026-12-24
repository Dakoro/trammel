//go:build unix

package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/dakoro/trammel/internal/contract"
)

const EnvOpenShellBin = "TRAMMEL_OPENSHELL_BIN"

// OpenShellConfig configures an isolated NVIDIA OpenShell CLI runner.
type OpenShellConfig struct {
	Bin             string // Optional; precedence: TRAMMEL_OPENSHELL_BIN > Bin > "openshell".
	Profile         string // Optional OpenShell policy/profile name.
	Image           string // Optional container image passed to OpenShell.
	Network         string // "none" (default) or "host".
	Workdir         string // In-sandbox worktree mount path (default "/work").
	ExtraROMounts   []MountSpec
	DefaultMaxBytes int
}

// OpenShellRunner delegates isolated execution to the OpenShell CLI with
// process-group isolation and bounded stdout/stderr capture.
type OpenShellRunner struct {
	bin             string
	profile         string
	image           string
	network         string
	workdir         string
	extraROMounts   []MountSpec
	defaultMaxBytes int
}

// NewOpenShellRunner constructs a validated OpenShellRunner. Call Preflight
// before executing commands.
func NewOpenShellRunner(cfg OpenShellConfig) (*OpenShellRunner, error) {
	bin := strings.TrimSpace(os.Getenv(EnvOpenShellBin))
	if bin == "" {
		bin = strings.TrimSpace(cfg.Bin)
	}
	if bin == "" {
		bin = contract.DefaultSandboxOpenShellBin
	}

	network := strings.TrimSpace(cfg.Network)
	if network == "" {
		network = contract.SandboxNetworkNone
	}
	if !contract.ValidSandboxNetwork(network) {
		return nil, fmt.Errorf("invalid openshell network policy %q", network)
	}

	workdir := strings.TrimSpace(cfg.Workdir)
	if workdir == "" {
		workdir = contract.DefaultSandboxWorkdir
	}

	maxBytes := cfg.DefaultMaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	return &OpenShellRunner{
		bin:             bin,
		profile:         strings.TrimSpace(cfg.Profile),
		image:           strings.TrimSpace(cfg.Image),
		network:         network,
		workdir:         workdir,
		extraROMounts:   append([]MountSpec(nil), cfg.ExtraROMounts...),
		defaultMaxBytes: maxBytes,
	}, nil
}

func (r *OpenShellRunner) IsIsolated() bool         { return true }
func (r *OpenShellRunner) ContainerWorkdir() string { return r.workdir }

// Preflight verifies that the openshell binary is present in PATH (or directly
// executable). It fails closed and never falls back to LocalRunner.
func (r *OpenShellRunner) Preflight(_ context.Context) error {
	resolvedBin, err := exec.LookPath(r.bin)
	if err != nil {
		return fmt.Errorf("openshell sandbox unavailable: binary %q not found (%w)", r.bin, err)
	}
	r.bin = resolvedBin
	return nil
}

func (r *OpenShellRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if len(spec.Cmd) == 0 || spec.Cmd[0] == "" {
		return CommandResult{}, fmt.Errorf("empty command")
	}
	if strings.TrimSpace(spec.WorkDir) == "" {
		return CommandResult{}, fmt.Errorf("openshell runner requires non-empty host WorkDir")
	}

	absWorkDir, err := filepath.Abs(spec.WorkDir)
	if err != nil {
		return CommandResult{}, fmt.Errorf("resolve worktree dir %q: %w", spec.WorkDir, err)
	}

	args := r.buildRunArgs(absWorkDir, spec)

	maxBytes := spec.MaxBytes
	if maxBytes <= 0 {
		maxBytes = r.defaultMaxBytes
	}
	stdoutBuf := newLimitedBuffer(maxBytes)
	stderrBuf := newLimitedBuffer(maxBytes)

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	cmd := exec.Command(r.bin, args...)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return CommandResult{Duration: time.Since(start)}, fmt.Errorf("start openshell command %q: %w", r.bin, err)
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
		return res, fmt.Errorf("wait openshell command %q: %w", r.bin, waitErr)
	}

	res.ExitCode = 0
	return res, nil
}

func (r *OpenShellRunner) buildRunArgs(absWorkDir string, spec CommandSpec) []string {
	args := []string{
		"run",
		"--network", r.network,
		"--workdir", r.workdir,
		"--mount", fmt.Sprintf("%s:%s:rw", absWorkDir, r.workdir),
	}
	for _, m := range r.extraROMounts {
		args = append(args, "--mount", fmt.Sprintf("%s:%s:ro", m.HostPath, m.ContainerPath))
	}
	for _, m := range spec.ExtraROMounts {
		args = append(args, "--mount", fmt.Sprintf("%s:%s:ro", m.HostPath, m.ContainerPath))
	}
	if r.profile != "" {
		args = append(args, "--profile", r.profile)
	}
	if r.image != "" {
		args = append(args, "--image", r.image)
	}
	for _, kv := range buildIsolatedEnv(spec.EnvPassthrough, spec.EnvSet) {
		args = append(args, "--env", kv)
	}
	args = append(args, "--")
	args = append(args, spec.Cmd...)
	return args
}
