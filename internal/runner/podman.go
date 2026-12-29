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
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dakoro/trammel/internal/contract"
)

const (
	EnvPodmanBin        = "TRAMMEL_PODMAN_BIN"
	podmanPreflightWait = 5 * time.Second
	podmanCleanupWait   = 5 * time.Second
)

// PodmanConfig configures an isolated Podman container runner (rootless or rootful).
type PodmanConfig struct {
	Bin             string // Optional override; defaults to TRAMMEL_PODMAN_BIN or "podman".
	Image           string // Required OCI container image.
	Network         string // "none" (default) or "host".
	ReadOnlyRoot    bool   // Mount container rootfs read-only with --tmpfs /tmp:rw,nosuid,nodev,exec.
	CPUs            string // Optional --cpus limit.
	Memory          string // Optional --memory limit.
	Workdir         string // In-container worktree mount path (default "/work").
	ExtraROMounts   []MountSpec
	DefaultMaxBytes int
}

// PodmanRunner executes commands inside ephemeral hardened Podman containers,
// automatically adapting user-namespace flags (--userns=keep-id for rootless vs
// --user uid:gid for rootful) based on preflight inspection.
type PodmanRunner struct {
	bin             string
	image           string
	network         string
	readOnlyRoot    bool
	cpus            string
	memory          string
	workdir         string
	extraROMounts   []MountSpec
	defaultMaxBytes int
	rootless        bool

	runID string
	seq   atomic.Uint64
}

// NewPodmanRunner constructs a validated PodmanRunner without contacting podman yet.
// Call Preflight before executing commands.
func NewPodmanRunner(cfg PodmanConfig) (*PodmanRunner, error) {
	if strings.TrimSpace(cfg.Image) == "" {
		return nil, fmt.Errorf("podman sandbox requires sandbox.image")
	}

	bin := strings.TrimSpace(cfg.Bin)
	if bin == "" {
		bin = strings.TrimSpace(os.Getenv(EnvPodmanBin))
	}
	if bin == "" {
		bin = "podman"
	}

	network := strings.TrimSpace(cfg.Network)
	if network == "" {
		network = contract.SandboxNetworkNone
	}
	if !contract.ValidSandboxNetwork(network) {
		return nil, fmt.Errorf("invalid podman network policy %q", network)
	}

	workdir := strings.TrimSpace(cfg.Workdir)
	if workdir == "" {
		workdir = contract.DefaultSandboxWorkdir
	}

	maxBytes := cfg.DefaultMaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	return &PodmanRunner{
		bin:             bin,
		image:           cfg.Image,
		network:         network,
		readOnlyRoot:    cfg.ReadOnlyRoot,
		cpus:            cfg.CPUs,
		memory:          cfg.Memory,
		workdir:         workdir,
		extraROMounts:   append([]MountSpec(nil), cfg.ExtraROMounts...),
		defaultMaxBytes: maxBytes,
		runID:           randomRunToken(),
	}, nil
}

func (r *PodmanRunner) IsIsolated() bool         { return true }
func (r *PodmanRunner) ContainerWorkdir() string { return r.workdir }
func (r *PodmanRunner) IsRootless() bool         { return r.rootless }

// Preflight verifies that podman is available and probes whether the engine
// runs rootless (`podman info --format '{{.Host.Security.Rootless}}'`).
// Fails closed and never falls back to LocalRunner.
func (r *PodmanRunner) Preflight(ctx context.Context) error {
	resolvedBin, err := exec.LookPath(r.bin)
	if err != nil {
		return fmt.Errorf("podman sandbox unavailable: binary %q not found in PATH (%w)", r.bin, err)
	}
	r.bin = resolvedBin

	pfCtx, cancel := context.WithTimeout(ctx, podmanPreflightWait)
	defer cancel()

	cmd := exec.CommandContext(pfCtx, r.bin, "info", "--format", "{{.Host.Security.Rootless}}")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return fmt.Errorf("podman sandbox preflight failed (%s info): %w: %s", r.bin, err, msg)
		}
		return fmt.Errorf("podman sandbox preflight failed (%s info): %w", r.bin, err)
	}
	r.rootless = strings.EqualFold(strings.TrimSpace(stdout.String()), "true")
	return nil
}

func (r *PodmanRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if len(spec.Cmd) == 0 || spec.Cmd[0] == "" {
		return CommandResult{}, fmt.Errorf("empty command")
	}
	if strings.TrimSpace(spec.WorkDir) == "" {
		return CommandResult{}, fmt.Errorf("podman runner requires non-empty host WorkDir")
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
		return CommandResult{Duration: time.Since(start)}, fmt.Errorf("start podman command %q: %w", r.bin, err)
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
		return res, fmt.Errorf("wait podman command %q: %w", r.bin, waitErr)
	}

	res.ExitCode = 0
	return res, nil
}

func (r *PodmanRunner) buildRunArgs(containerName, absWorkDir string, spec CommandSpec) []string {
	args := []string{
		"run",
		"--rm",
		"--name", containerName,
		"--network=" + r.network,
	}
	if r.readOnlyRoot {
		args = append(args, "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,exec")
	}
	args = append(args,
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
	)
	if r.rootless {
		args = append(args, "--userns=keep-id")
	} else {
		args = append(args, "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()))
	}
	args = append(args,
		"-w", r.workdir,
		"-v", fmt.Sprintf("%s:%s:rw", absWorkDir, r.workdir),
	)

	for _, m := range r.extraROMounts {
		args = append(args, "-v", fmt.Sprintf("%s:%s:ro", m.HostPath, m.ContainerPath))
	}
	for _, m := range spec.ExtraROMounts {
		args = append(args, "-v", fmt.Sprintf("%s:%s:ro", m.HostPath, m.ContainerPath))
	}

	if r.cpus != "" {
		args = append(args, "--cpus", r.cpus)
	}
	if r.memory != "" {
		args = append(args, "--memory", r.memory)
	}

	for _, kv := range buildIsolatedEnv(spec.EnvPassthrough, spec.EnvSet) {
		args = append(args, "-e", kv)
	}

	args = append(args, r.image)
	args = append(args, spec.Cmd...)
	return args
}

func (r *PodmanRunner) forceCleanupContainer(containerName string) {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), podmanCleanupWait)
	defer cancel()

	_ = exec.CommandContext(cleanupCtx, r.bin, "kill", containerName).Run()
	_ = exec.CommandContext(cleanupCtx, r.bin, "rm", "-f", containerName).Run()
}
