//go:build unix

package runner_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/runner"
)

func writeMockScript(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDockerRunnerMockArgsHeldOutOnlyAndTimeoutCleanup(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "docker-calls.log")
	mockDocker := writeMockScript(t, "mock-docker", `
printf 'CALL:' >> "`+logFile+`"
for a in "$@"; do
  printf ' [%s]' "$a" >> "`+logFile+`"
done
printf '\n' >> "`+logFile+`"

case "$1" in
  info)
    echo "29.10.2-mock"
    exit 0
    ;;
  kill|rm)
    exit 0
    ;;
  run)
    # Check if command asks to sleep (timeout test).
    for a in "$@"; do
      if [ "$a" = "SLEEP_FOREVER" ]; then
        sleep 30
        exit 0
      fi
    done
    echo "mock-stdout-ok"
    exit 0
    ;;
esac
exit 0
`)

	t.Setenv(runner.EnvDockerBin, mockDocker)
	t.Setenv("ALLOWED_PASS_VAR", "pass_val_123")
	t.Setenv("HOST_SECRET_UNLISTED", "must_never_leak_into_docker_args")

	wtDir := t.TempDir()
	heldOutDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(heldOutDir, "secret_test.py"), []byte("# secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	extraRODir := t.TempDir()

	dr, err := runner.NewDockerRunner(runner.DockerConfig{
		Image:        "python:3.12-slim",
		Network:      "none",
		ReadOnlyRoot: true,
		CPUs:         "2",
		Memory:       "4g",
		Workdir:      "/work",
		ExtraROMounts: []runner.MountSpec{
			{HostPath: extraRODir, ContainerPath: "/opt/cache", ReadOnly: true},
		},
	})
	if err != nil {
		t.Fatalf("NewDockerRunner: %v", err)
	}
	ctx := context.Background()
	if err := dr.Preflight(ctx); err != nil {
		t.Fatalf("Preflight: %v", err)
	}

	c := &contract.Contract{
		Name:             "docker-mock-test",
		ResolvedRepo:     "/host/never-mounted-repo",
		CanonicalRepo:    "/host/never-mounted-repo",
		CanonicalHostDir: heldOutDir,
		Env: contract.Env{
			Passthrough: []string{"ALLOWED_PASS_VAR"},
			Set: map[string]string{
				"WORK_PATH": "${WORKTREE}/src",
			},
		},
		Gates: contract.Gates{
			Static: contract.StaticGate{
				Commands: []contract.StaticCommand{
					{ID: "static-1", Cmd: []string{"echo", "${WORKTREE}/static"}},
				},
			},
			Frozen: []contract.CommandRule{
				{ID: "frozen-1", Cmd: []string{"echo", "${WORKTREE}/frozen"}},
			},
			HeldOut: contract.HeldOutGate{
				HostDir: heldOutDir,
				MountTo: "eval_ro",
				Commands: []contract.CommandRule{
					{ID: "heldout-1", Cmd: []string{"echo", "${WORKTREE}/eval_ro"}},
				},
			},
		},
	}

	ec := gates.EvalContext{
		Contract:    c,
		WorktreeDir: wtDir,
		Runner:      dr,
	}

	if res, err := (&gates.StaticGate{}).Run(ctx, ec); err != nil || res.Status != gates.StatusPass {
		t.Fatalf("StaticGate failed: res=%+v err=%v", res, err)
	}
	if res, err := (&gates.FrozenGate{}).Run(ctx, ec); err != nil || res.Status != gates.StatusPass {
		t.Fatalf("FrozenGate failed: res=%+v err=%v", res, err)
	}
	if res, err := (&gates.HeldOutGate{}).Run(ctx, ec); err != nil || res.Status != gates.StatusPass {
		t.Fatalf("HeldOutGate failed: res=%+v err=%v", res, err)
	}

	// Empty mountpoint dir must have been cleaned up and no held_out file copied to worktree.
	if _, err := os.Stat(filepath.Join(wtDir, "eval_ro")); !os.IsNotExist(err) {
		t.Fatalf("expected worktree/eval_ro cleaned up after HeldOutGate, stat err=%v", err)
	}

	// Timeout test: verify docker kill + docker rm -f are invoked on the exact container name.
	timeoutRes, err := dr.Run(ctx, runner.CommandSpec{
		Cmd:     []string{"SLEEP_FOREVER"},
		WorkDir: wtDir,
		Timeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("timeout Run returned unexpected error: %v", err)
	}
	if !timeoutRes.TimedOut || timeoutRes.ExitCode != -1 {
		t.Fatalf("expected TimedOut=true ExitCode=-1, got %+v", timeoutRes)
	}

	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")

	var staticLine, frozenLine, heldOutLine, sleepLine, killLine, rmLine string
	for _, line := range lines {
		switch {
		case strings.Contains(line, "[/work/static]"):
			staticLine = line
		case strings.Contains(line, "[/work/frozen]"):
			frozenLine = line
		case strings.Contains(line, "[/work/eval_ro]"):
			heldOutLine = line
		case strings.Contains(line, "[SLEEP_FOREVER]"):
			sleepLine = line
		case strings.Contains(line, "CALL: [kill]"):
			killLine = line
		case strings.Contains(line, "CALL: [rm] [-f]"):
			rmLine = line
		}
	}

	if staticLine == "" || frozenLine == "" || heldOutLine == "" {
		t.Fatalf("missing expected gate invocations in docker log:\n%s", string(rawLog))
	}

	uidGid := fmt.Sprintf("[%d:%d]", os.Getuid(), os.Getgid())
	wtMount := fmt.Sprintf("[%s:/work:rw]", wtDir)
	extraMount := fmt.Sprintf("[%s:/opt/cache:ro]", extraRODir)
	heldOutMount := fmt.Sprintf("[%s:/work/eval_ro:ro]", heldOutDir)

	// Verify mandatory hardening flags on every run call.
	for name, line := range map[string]string{
		"static":   staticLine,
		"frozen":   frozenLine,
		"held_out": heldOutLine,
	} {
		for _, want := range []string{
			"[run] [--rm] [--name] [trammel-",
			"[--network=none]",
			"[--read-only] [--tmpfs] [/tmp:rw,nosuid,nodev,exec]",
			"[--cap-drop=ALL]",
			"[--security-opt=no-new-privileges]",
			"[--user] " + uidGid,
			"[-w] [/work]",
			"[-v] " + wtMount,
			"[-v] " + extraMount,
			"[--cpus] [2]",
			"[--memory] [4g]",
			"[-e] [ALLOWED_PASS_VAR=pass_val_123]",
			"[-e] [WORK_PATH=/work/src]",
			"[python:3.12-slim]",
		} {
			if !strings.Contains(line, want) {
				t.Errorf("%s docker call missing %s:\n%s", name, want, line)
			}
		}
		if strings.Contains(line, "HOST_SECRET_UNLISTED") {
			t.Errorf("%s docker call leaked unlisted host env var:\n%s", name, line)
		}
		if strings.Contains(line, "/host/never-mounted-repo") {
			t.Errorf("%s docker call mounted host repo:\n%s", name, line)
		}
	}

	// Held-out :ro mount MUST be absent from static & frozen, and present ONLY on held_out.
	if strings.Contains(staticLine, heldOutMount) || strings.Contains(staticLine, heldOutDir) {
		t.Errorf("static gate received held_out mount:\n%s", staticLine)
	}
	if strings.Contains(frozenLine, heldOutMount) || strings.Contains(frozenLine, heldOutDir) {
		t.Errorf("frozen gate received held_out mount:\n%s", frozenLine)
	}
	if !strings.Contains(heldOutLine, "[-v] "+heldOutMount) {
		t.Errorf("held_out gate missing :ro mount %s:\n%s", heldOutMount, heldOutLine)
	}

	// Timeout cleanup MUST kill and rm -f the exact container name.
	if sleepLine == "" || killLine == "" || rmLine == "" {
		t.Fatalf("expected sleep, kill, and rm -f calls in log:\n%s", string(rawLog))
	}
	// Extract container name from killLine: "CALL: [kill] [trammel-...]"
	killParts := strings.Fields(killLine)
	rmParts := strings.Fields(rmLine)
	if len(killParts) < 3 || len(rmParts) < 4 || killParts[2] != rmParts[3] {
		t.Fatalf("kill/rm container names mismatch:\nkill=%s\nrm=%s", killLine, rmLine)
	}
	if !strings.Contains(sleepLine, killParts[2]) {
		t.Fatalf("killed container %s did not match timed-out container:\n%s", killParts[2], sleepLine)
	}
}

func TestOpenShellRunnerMockArgsAndTimeout(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "openshell-calls.log")
	mockOS := writeMockScript(t, "mock-openshell", `
printf 'CALL:' >> "`+logFile+`"
for a in "$@"; do
  printf ' [%s]' "$a" >> "`+logFile+`"
done
printf '\n' >> "`+logFile+`"
for a in "$@"; do
  if [ "$a" = "SLEEP_NOW" ]; then
    sleep 30
    exit 0
  fi
done
echo "openshell-ok"
`)

	t.Setenv(runner.EnvOpenShellBin, mockOS)
	t.Setenv("OS_PASS", "ok_os")
	t.Setenv("UNLISTED_OS_VAR", "nope")

	wtDir := t.TempDir()
	heldOutDir := t.TempDir()
	extraDir := t.TempDir()

	osr, err := runner.NewOpenShellRunner(runner.OpenShellConfig{
		Profile: "strict-profile",
		Image:   "nvidia/cuda:12.4-base",
		Network: "none",
		Workdir: "/work",
		ExtraROMounts: []runner.MountSpec{
			{HostPath: extraDir, ContainerPath: "/opt/data", ReadOnly: true},
		},
	})
	if err != nil {
		t.Fatalf("NewOpenShellRunner: %v", err)
	}
	ctx := context.Background()
	if err := osr.Preflight(ctx); err != nil {
		t.Fatalf("Preflight: %v", err)
	}

	res, err := osr.Run(ctx, runner.CommandSpec{
		Cmd:            []string{"pytest", "-q"},
		WorkDir:        wtDir,
		EnvPassthrough: []string{"OS_PASS"},
		EnvSet:         map[string]string{"FOO": "bar"},
		ExtraROMounts: []runner.MountSpec{
			{HostPath: heldOutDir, ContainerPath: "/work/ho", ReadOnly: true},
		},
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("OpenShell Run failed: res=%+v err=%v", res, err)
	}

	timeoutRes, err := osr.Run(ctx, runner.CommandSpec{
		Cmd:     []string{"SLEEP_NOW"},
		WorkDir: wtDir,
		Timeout: 150 * time.Millisecond,
	})
	if err != nil || !timeoutRes.TimedOut {
		t.Fatalf("expected OpenShell timeout, got res=%+v err=%v", timeoutRes, err)
	}

	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	firstLine := strings.Split(strings.TrimSpace(string(rawLog)), "\n")[0]
	for _, want := range []string{
		"[run] [--network] [none] [--workdir] [/work]",
		fmt.Sprintf("[--mount] [%s:/work:rw]", wtDir),
		fmt.Sprintf("[--mount] [%s:/opt/data:ro]", extraDir),
		fmt.Sprintf("[--mount] [%s:/work/ho:ro]", heldOutDir),
		"[--profile] [strict-profile]",
		"[--image] [nvidia/cuda:12.4-base]",
		"[--env] [FOO=bar]",
		"[--env] [OS_PASS=ok_os]",
		"[--] [pytest] [-q]",
	} {
		if !strings.Contains(firstLine, want) {
			t.Errorf("openshell call missing %s:\n%s", want, firstLine)
		}
	}
	if strings.Contains(firstLine, "UNLISTED_OS_VAR") {
		t.Errorf("openshell call leaked unlisted host var:\n%s", firstLine)
	}
}

func TestIsolatedRunnerPreflightFailureAndRepoPlaceholderRejection(t *testing.T) {
	ctx := context.Background()

	// 1. Non-existent docker binary -> explicit error, zero fallback.
	t.Setenv(runner.EnvDockerBin, "/nonexistent/trammel-missing-docker-bin")
	cDocker := &contract.Contract{
		Name: "c1",
		Sandbox: &contract.SandboxConfig{
			Driver: contract.SandboxDriverDocker,
			Image:  "alpine:latest",
		},
	}
	if _, err := runner.NewForContract(ctx, cDocker, ""); err == nil || !strings.Contains(err.Error(), "docker sandbox unavailable") {
		t.Fatalf("expected docker binary missing error, got %v", err)
	}

	// 2. Failing `docker info` -> explicit error, zero fallback.
	failingDocker := writeMockScript(t, "failing-docker", `
echo "Cannot connect to the Docker daemon" >&2
exit 1
`)
	t.Setenv(runner.EnvDockerBin, failingDocker)
	if _, err := runner.NewForContract(ctx, cDocker, ""); err == nil || !strings.Contains(err.Error(), "docker sandbox preflight failed") {
		t.Fatalf("expected docker preflight error, got %v", err)
	}

	// 3. Non-existent openshell binary -> explicit error, zero fallback.
	t.Setenv(runner.EnvOpenShellBin, "/nonexistent/trammel-missing-openshell-bin")
	cOS := &contract.Contract{
		Name: "c2",
		Sandbox: &contract.SandboxConfig{
			Driver: contract.SandboxDriverOpenShell,
		},
	}
	if _, err := runner.NewForContract(ctx, cOS, ""); err == nil || !strings.Contains(err.Error(), "openshell sandbox unavailable") {
		t.Fatalf("expected openshell binary missing error, got %v", err)
	}

	// 4. --sandbox docker on contract without [sandbox].image -> explicit error.
	cNoImg := &contract.Contract{Name: "no-image"}
	if _, err := runner.NewForContract(ctx, cNoImg, contract.SandboxDriverDocker); err == nil || !strings.Contains(err.Error(), "image") {
		t.Fatalf("expected missing image error, got %v", err)
	}

	// 5. Reject ${REPO} placeholder in cmd or env.set when isolated (both upfront and in gate execution).
	okDocker := writeMockScript(t, "ok-docker", `
if [ "$1" = "info" ]; then echo "29.0"; exit 0; fi
exit 0
`)
	t.Setenv(runner.EnvDockerBin, okDocker)

	cRepoInCmd := &contract.Contract{
		Name: "repo-in-cmd",
		Sandbox: &contract.SandboxConfig{
			Driver: contract.SandboxDriverDocker,
			Image:  "alpine:latest",
		},
		Gates: contract.Gates{
			Frozen: []contract.CommandRule{
				{ID: "uses-repo", Cmd: []string{"${REPO}/.venv/bin/pytest"}},
			},
		},
	}
	if _, err := runner.NewForContract(ctx, cRepoInCmd, ""); err == nil || !strings.Contains(err.Error(), "${REPO}") {
		t.Fatalf("expected ${REPO} rejection in frozen cmd, got %v", err)
	}

	cRepoInEnv := &contract.Contract{
		Name: "repo-in-env",
		Sandbox: &contract.SandboxConfig{
			Driver: contract.SandboxDriverDocker,
			Image:  "alpine:latest",
		},
		Env: contract.Env{
			Set: map[string]string{"VENV": "${REPO}/.venv"},
		},
	}
	if _, err := runner.NewForContract(ctx, cRepoInEnv, ""); err == nil || !strings.Contains(err.Error(), "${REPO}") {
		t.Fatalf("expected ${REPO} rejection in env.set, got %v", err)
	}

	// Defense-in-depth: held_out ${REPO} rejection must NOT leak the held-out rule ID or cmd.
	cRepoInHeldOut := &contract.Contract{
		Name: "repo-in-heldout",
		Sandbox: &contract.SandboxConfig{
			Driver: contract.SandboxDriverDocker,
			Image:  "alpine:latest",
		},
		Gates: contract.Gates{
			HeldOut: contract.HeldOutGate{
				HostDir: t.TempDir(),
				MountTo: "ho",
				Commands: []contract.CommandRule{
					{ID: "SECRET_HO_RULE_ID", Cmd: []string{"${REPO}/secret_bin"}},
				},
			},
		},
	}
	err := runner.ValidateIsolatedContract(cRepoInHeldOut)
	if err == nil || !strings.Contains(err.Error(), "${REPO}") {
		t.Fatalf("expected ${REPO} rejection in held_out, got %v", err)
	}
	if strings.Contains(err.Error(), "SECRET_HO_RULE_ID") || strings.Contains(err.Error(), "secret_bin") {
		t.Fatalf("held_out ${REPO} error leaked secret rule/cmd: %v", err)
	}

	// Direct gate-level defense-in-depth check.
	dr, err := runner.NewDockerRunner(runner.DockerConfig{Image: "alpine:latest"})
	if err != nil {
		t.Fatal(err)
	}
	if err := dr.Preflight(ctx); err != nil {
		t.Fatal(err)
	}
	_, gateErr := (&gates.FrozenGate{}).Run(ctx, gates.EvalContext{
		Contract:    cRepoInCmd,
		WorktreeDir: t.TempDir(),
		Runner:      dr,
	})
	if gateErr == nil || !strings.Contains(gateErr.Error(), "${REPO}") {
		t.Fatalf("expected direct FrozenGate ${REPO} rejection, got %v", gateErr)
	}
}
