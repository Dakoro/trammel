//go:build unix

package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dakoro/trammel/internal/contract"
)

func writeFakeContainerBin(t *testing.T, dir, name, script string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPodmanRunnerRootlessRootfulMountsAndTimeoutCleanup(t *testing.T) {
	ctx := context.Background()
	binDir := t.TempDir()
	wtDir := t.TempDir()
	hoDir := t.TempDir()
	logFile := filepath.Join(binDir, "podman.log")

	// 1. Rootless podman (`info` returns "true") -> must pass --userns=keep-id (not --user).
	fakeRootless := writeFakeContainerBin(t, binDir, "fake-podman-rootless", `
if [ "$1" = "info" ]; then
  echo "true"
  exit 0
fi
if [ "$1" = "kill" ] || [ "$1" = "rm" ]; then
  echo "CLEANUP:$*" >> "`+logFile+`"
  exit 0
fi
echo "ARGS:$*" >> "`+logFile+`"
for a in "$@"; do
  if [ "$a" = "SLEEP_FOREVER" ]; then
    sleep 10
  fi
done
echo "podman-ok"
`)

	t.Setenv(EnvPodmanBin, fakeRootless)
	pr, err := NewPodmanRunner(PodmanConfig{
		Image:        "python:3.12-slim",
		Network:      contract.SandboxNetworkNone,
		ReadOnlyRoot: true,
		CPUs:         "2",
		Memory:       "2g",
		Workdir:      "/work",
	})
	if err != nil {
		t.Fatalf("NewPodmanRunner: %v", err)
	}
	if err := pr.Preflight(ctx); err != nil {
		t.Fatalf("Preflight rootless: %v", err)
	}
	if !pr.IsRootless() {
		t.Fatalf("expected IsRootless() == true")
	}

	res, err := pr.Run(ctx, CommandSpec{
		Cmd:     []string{"pytest", "-q"},
		WorkDir: wtDir,
		Timeout: 5 * time.Second,
		EnvSet:  map[string]string{"FOO": "bar"},
		ExtraROMounts: []MountSpec{
			{HostPath: hoDir, ContainerPath: "/work/.ho", ReadOnly: true},
		},
	})
	if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "podman-ok" {
		t.Fatalf("Run rootless failed: err=%v res=%+v", err, res)
	}

	loggedBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	logged := string(loggedBytes)
	for _, want := range []string{
		"--userns=keep-id",
		"--network=none",
		"--read-only",
		"--tmpfs /tmp:rw,nosuid,nodev,exec",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"-v " + wtDir + ":/work:rw",
		"-v " + hoDir + ":/work/.ho:ro",
		"--cpus 2",
		"--memory 2g",
		"-e FOO=bar",
		"python:3.12-slim",
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("rootless podman missing expected arg %q in:\n%s", want, logged)
		}
	}
	if strings.Contains(logged, "--user ") {
		t.Fatalf("rootless podman must NOT pass --user uid:gid:\n%s", logged)
	}

	// Timeout must trigger kill + rm -f cleanup.
	resTO, err := pr.Run(ctx, CommandSpec{
		Cmd:     []string{"SLEEP_FOREVER"},
		WorkDir: wtDir,
		Timeout: 150 * time.Millisecond,
	})
	if err != nil || !resTO.TimedOut {
		t.Fatalf("expected timed out result, got err=%v res=%+v", err, resTO)
	}
	loggedBytes, _ = os.ReadFile(logFile)
	if !strings.Contains(string(loggedBytes), "CLEANUP:kill trammel-") || !strings.Contains(string(loggedBytes), "CLEANUP:rm -f trammel-") {
		t.Fatalf("expected podman kill + rm -f cleanup on timeout, log:\n%s", string(loggedBytes))
	}

	// 2. Rootful podman (`info` returns "false") -> must pass --user uid:gid (not --userns=keep-id).
	rootfulLog := filepath.Join(binDir, "podman-rootful.log")
	fakeRootful := writeFakeContainerBin(t, binDir, "fake-podman-rootful", `
if [ "$1" = "info" ]; then
  echo "false"
  exit 0
fi
echo "ARGS:$*" >> "`+rootfulLog+`"
`)
	prRootful, err := NewPodmanRunner(PodmanConfig{
		Bin:          fakeRootful,
		Image:        "alpine:3.20",
		ReadOnlyRoot: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := prRootful.Preflight(ctx); err != nil {
		t.Fatalf("Preflight rootful: %v", err)
	}
	if prRootful.IsRootless() {
		t.Fatalf("expected IsRootless() == false")
	}
	if _, err := prRootful.Run(ctx, CommandSpec{Cmd: []string{"true"}, WorkDir: wtDir}); err != nil {
		t.Fatal(err)
	}
	rfBytes, _ := os.ReadFile(rootfulLog)
	wantUser := fmt.Sprintf("--user %d:%d", os.Getuid(), os.Getgid())
	if !strings.Contains(string(rfBytes), wantUser) || strings.Contains(string(rfBytes), "--userns=keep-id") {
		t.Fatalf("rootful podman expected %q and no --userns=keep-id, got:\n%s", wantUser, string(rfBytes))
	}
}

func TestAppleContainerRunnerArgsPreflightAndTimeoutCleanup(t *testing.T) {
	ctx := context.Background()
	binDir := t.TempDir()
	wtDir := t.TempDir()
	hoDir := t.TempDir()
	logFile := filepath.Join(binDir, "apple.log")

	fakeBin := writeFakeContainerBin(t, binDir, "fake-container", `
if [ "$1" = "--version" ]; then
  echo "container 0.1.0"
  exit 0
fi
if [ "$1" = "stop" ] || [ "$1" = "rm" ]; then
  echo "CLEANUP:$*" >> "`+logFile+`"
  exit 0
fi
echo "ARGS:$*" >> "`+logFile+`"
for a in "$@"; do
  if [ "$a" = "SLEEP_FOREVER" ]; then
    sleep 10
  fi
done
echo "apple-ok"
`)

	t.Setenv(EnvAppleContainerBin, fakeBin)
	ar, err := NewAppleContainerRunner(AppleContainerConfig{
		Image:   "golang:1.24",
		Network: contract.SandboxNetworkNone,
		CPUs:    "4",
		Memory:  "4g",
		Workdir: "/work",
	})
	if err != nil {
		t.Fatalf("NewAppleContainerRunner: %v", err)
	}
	if err := ar.Preflight(ctx); err != nil {
		t.Fatalf("Preflight apple-container: %v", err)
	}

	res, err := ar.Run(ctx, CommandSpec{
		Cmd:     []string{"go", "test", "./..."},
		WorkDir: wtDir,
		Timeout: 5 * time.Second,
		EnvSet:  map[string]string{"CGO_ENABLED": "0"},
		ExtraROMounts: []MountSpec{
			{HostPath: hoDir, ContainerPath: "/work/.ho", ReadOnly: true},
		},
	})
	if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "apple-ok" {
		t.Fatalf("Run apple-container failed: err=%v res=%+v", err, res)
	}

	loggedBytes, _ := os.ReadFile(logFile)
	logged := string(loggedBytes)
	for _, want := range []string{
		"run --rm --name trammel-",
		"--workdir /work",
		"--volume " + wtDir + ":/work",
		"--mount type=bind,source=" + hoDir + ",target=/work/.ho,readonly",
		"--network none",
		"--cpus 4",
		"--memory 4g",
		"--env CGO_ENABLED=0",
		"golang:1.24 go test ./...",
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("apple-container missing expected arg %q in:\n%s", want, logged)
		}
	}

	// Timeout cleanup must invoke stop + rm -f.
	resTO, err := ar.Run(ctx, CommandSpec{
		Cmd:     []string{"SLEEP_FOREVER"},
		WorkDir: wtDir,
		Timeout: 150 * time.Millisecond,
	})
	if err != nil || !resTO.TimedOut {
		t.Fatalf("expected timeout on apple-container, got err=%v res=%+v", err, resTO)
	}
	loggedBytes, _ = os.ReadFile(logFile)
	if !strings.Contains(string(loggedBytes), "CLEANUP:stop trammel-") || !strings.Contains(string(loggedBytes), "CLEANUP:rm -f trammel-") {
		t.Fatalf("expected stop + rm -f cleanup on timeout, log:\n%s", string(loggedBytes))
	}

	// Missing binary -> fail-closed preflight error (zero fallback to local).
	arMissing, err := NewAppleContainerRunner(AppleContainerConfig{
		Bin:   filepath.Join(binDir, "nonexistent-container-bin"),
		Image: "alpine:3.20",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := arMissing.Preflight(ctx); err == nil {
		t.Fatalf("expected fail-closed preflight error when binary is missing")
	}

	// NewForContract rejects ${REPO} and missing image under podman / apple-container.
	for _, drv := range []string{contract.SandboxDriverPodman, contract.SandboxDriverAppleContainer} {
		cNoImg := &contract.Contract{
			Name:    "no-img",
			Sandbox: &contract.SandboxConfig{Driver: drv},
		}
		if _, err := NewForContract(ctx, cNoImg, ""); err == nil || !strings.Contains(err.Error(), "image") {
			t.Fatalf("driver %s expected image required error, got %v", drv, err)
		}
		cRepo := &contract.Contract{
			Name:    "repo-placeholder",
			Sandbox: &contract.SandboxConfig{Driver: drv, Image: "alpine:3.20"},
			Gates: contract.Gates{
				Frozen: []contract.CommandRule{{ID: "bad", Cmd: []string{"cat", "${REPO}/secret"}}},
			},
		}
		if _, err := NewForContract(ctx, cRepo, ""); err == nil || !strings.Contains(err.Error(), "${REPO}") {
			t.Fatalf("driver %s expected ${REPO} rejection, got %v", drv, err)
		}
	}
}
