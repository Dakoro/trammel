//go:build unix

package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dakoro/trammel/internal/contract"
)

const (
	EnvAppleContainerBin        = "TRAMMEL_APPLE_CONTAINER_BIN"
	appleContainerPreflightWait = 5 * time.Second
	appleContainerCleanupWait   = 5 * time.Second
)

// AppleContainerConfig configures an isolated macOS Apple Container runner (`container run`).
type AppleContainerConfig struct {
	Bin             string // Optional override; defaults to TRAMMEL_APPLE_CONTAINER_BIN or "container".
	Image           string // Required OCI container image.
	Network         string // "none" (default) or "host".
	CPUs            string // Optional --cpus limit.
	Memory          string // Optional --memory limit.
	Workdir         string // In-container worktree mount path (default "/work").
	ExtraROMounts   []MountSpec
	DefaultMaxBytes int
}

// AppleContainerRunner executes commands inside ephemeral Apple Container VMs via `container run`.
type AppleContainerRunner struct {
	bin             string
	explicitBin     bool
	image           string
	network         string
	cpus            string
	memory          string
	workdir         string
	extraROMounts   []MountSpec
	defaultMaxBytes int

	runID string
	seq   atomic.Uint64
}

// NewAppleContainerRunner constructs a validated AppleContainerRunner.
// Call Preflight before executing commands.
func NewAppleContainerRunner(cfg AppleContainerConfig) (*AppleContainerRunner, error) {
	if strings.TrimSpace(cfg.Image) == "" {
		return nil, fmt.Errorf("apple-container sandbox requires sandbox.image")
	}

	bin := strings.TrimSpace(cfg.Bin)
	explicit := bin != ""
	if bin == "" {
		if envBin := strings.TrimSpace(os.Getenv(EnvAppleContainerBin)); envBin != "" {
			bin = envBin
			explicit = true
		}
	}
	if bin == "" {
		bin = "container"
	}

	network := strings.TrimSpace(cfg.Network)
	if network == "" {
		network = contract.SandboxNetworkNone
	}
	if !contract.ValidSandboxNetwork(network) {
		return nil, fmt.Errorf("invalid apple-container network policy %q", network)
	}

	workdir := strings.TrimSpace(cfg.Workdir)
	if workdir == "" {
		workdir = contract.DefaultSandboxWorkdir
	}

	maxBytes := cfg.DefaultMaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	return &AppleContainerRunner{
		bin:             bin,
		explicitBin:     explicit,
		image:           cfg.Image,
		network:         network,
		cpus:            cfg.CPUs,
		memory:          cfg.Memory,
		workdir:         workdir,
		extraROMounts:   append([]MountSpec(nil), cfg.ExtraROMounts...),
		defaultMaxBytes: maxBytes,
		runID:           randomRunToken(),
	}, nil
}

func (r *AppleContainerRunner) IsIsolated() bool         { return true }
func (r *AppleContainerRunner) ContainerWorkdir() string { return r.workdir }

// Preflight verifies platform support (darwin unless explicitly overridden via
// TRAMMEL_APPLE_CONTAINER_BIN / Config.Bin for testing) and checks `<bin> --version`.
// Fails closed and never falls back to LocalRunner.
func (r *AppleContainerRunner) Preflight(ctx context.Context) error {
	if runtime.GOOS != "darwin" && !r.explicitBin {
		return fmt.Errorf("apple-container sandbox requires macOS (darwin); current OS is %s", runtime.GOOS)
	}
	resolvedBin, err := exec.LookPath(r.bin)
	if err != nil {
		return fmt.Errorf("apple-container sandbox unavailable: binary %q not found in PATH (%w)", r.bin, err)
	}
	r.bin = resolvedBin

	pfCtx, cancel := context.WithTimeout(ctx, appleContainerPreflightWait)
	defer cancel()

	cmd := exec.CommandContext(pfCtx, r.bin, "--version")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return fmt.Errorf("apple-container preflight failed (%s --version): %w: %s", r.bin, err, msg)
		}
		return fmt.Errorf("apple-container preflight failed (%s --version): %w", r.bin, err)
	}
	return nil
}

func (r *AppleContainerRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if len(spec.Cmd) == 0 || spec.Cmd[0] == "" {
		return CommandResult{}, fmt.Errorf("empty command")
	}
	if strings.TrimSpace(spec.WorkDir) == "" {
		return CommandResult{}, fmt.Errorf("apple-container runner requires non-empty host WorkDir")
	}

	absWorkDir, err := filepath.Abs(spec.WorkDir)
	if err != nil {
		return CommandResult{}, fmt.Errorf("resolve worktree dir %q: %w", spec.WorkDir, err)
	}

	seq := r.seq.Add(1)
	containerName := fmt.Sprintf("trammel-%s-%d", r.runID, seq)
	args := r.buildRunArgs(containerName, absWorkDir, spec)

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
		return CommandResult{Duration: time.Since(start)}, fmt.Errorf("start apple-container command %q: %w", r.bin, err)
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
		r.forceCleanupContainer(containerName)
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
		return res, fmt.Errorf("wait apple-container command %q: %w", r.bin, waitErr)
	}

	res.ExitCode = 0
	return res, nil
}

func (r *AppleContainerRunner) buildRunArgs(containerName, absWorkDir string, spec CommandSpec) []string {
	args := []string{
		"run",
		"--rm",
		"--name", containerName,
		"--workdir", r.workdir,
		"--volume", fmt.Sprintf("%s:%s", absWorkDir, r.workdir),
	}

	for _, m := range r.extraROMounts {
		args = append(args, "--mount", fmt.Sprintf("type=bind,source=%s,target=%s,readonly", m.HostPath, m.ContainerPath))
	}
	for _, m := range spec.ExtraROMounts {
		args = append(args, "--mount", fmt.Sprintf("type=bind,source=%s,target=%s,readonly", m.HostPath, m.ContainerPath))
	}

	if r.network == contract.SandboxNetworkNone {
		args = append(args, "--network", "none")
	}
	if r.cpus != "" {
		args = append(args, "--cpus", r.cpus)
	}
	if r.memory != "" {
		args = append(args, "--memory", r.memory)
	}

	for _, kv := range buildIsolatedEnv(spec.EnvPassthrough, spec.EnvSet) {
		args = append(args, "--env", kv)
	}

	args = append(args, r.image)
	args = append(args, spec.Cmd...)
	return args
}

func (r *AppleContainerRunner) forceCleanupContainer(containerName string) {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), appleContainerCleanupWait)
	defer cancel()

	_ = exec.CommandContext(cleanupCtx, r.bin, "stop", containerName).Run()
	_ = exec.CommandContext(cleanupCtx, r.bin, "rm", "-f", containerName).Run()
}
