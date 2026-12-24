//go:build unix

package runner_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/runner"
)

func pickDockerIntegrationImage(t *testing.T) string {
	t.Helper()
	if img := strings.TrimSpace(os.Getenv("TRAMMEL_TEST_DOCKER_IMAGE")); img != "" {
		return img
	}
	bin := strings.TrimSpace(os.Getenv(runner.EnvDockerBin))
	if bin == "" {
		bin = "docker"
	}
	for _, candidate := range []string{"python:3.12-slim", "alpine:latest", "ubuntu:latest", "debian:bookworm-slim"} {
		if err := exec.Command(bin, "image", "inspect", candidate).Run(); err == nil {
			return candidate
		}
	}
	return "alpine:latest"
}

func TestDockerIntegration(t *testing.T) {
	if os.Getenv("TRAMMEL_TEST_DOCKER") != "1" {
		t.Skip("skipping real Docker integration test (set TRAMMEL_TEST_DOCKER=1 to enable)")
	}

	image := pickDockerIntegrationImage(t)
	ctx := context.Background()

	dr, err := runner.NewDockerRunner(runner.DockerConfig{
		Image:        image,
		Network:      contract.SandboxNetworkNone,
		ReadOnlyRoot: true,
		Workdir:      "/work",
	})
	if err != nil {
		t.Fatalf("NewDockerRunner: %v", err)
	}
	if err := dr.Preflight(ctx); err != nil {
		t.Fatalf("Docker preflight failed: %v", err)
	}

	// Host directories: repo (never mounted), host sentinel file, worktree (mounted /work:rw), held_out (mounted :ro during held_out only).
	hostRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostRepo, "HOST_REPO_SECRET.txt"), []byte("HOST_REPO_SENTINEL_111\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hostSentinelDir := t.TempDir()
	hostSentinel := filepath.Join(hostSentinelDir, "sentinel.txt")
	if err := os.WriteFile(hostSentinel, []byte("HOST_SENTINEL_SECRET_222\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	wtDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wtDir, "candidate.txt"), []byte("CANDIDATE_OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Plant an escaping symlink & a .pth-style reference pointing to the host sentinel.
	if err := os.Symlink(hostSentinel, filepath.Join(wtDir, "escape_link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, "evil.pth"), []byte(hostSentinelDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	heldOutDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(heldOutDir, "secret_suite.txt"), []byte("HELD_OUT_OK_333\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	c := &contract.Contract{
		Name:             "docker-real-int",
		ResolvedRepo:     hostRepo,
		CanonicalRepo:    hostRepo,
		CanonicalHostDir: heldOutDir,
		Gates: contract.Gates{
			Frozen: []contract.CommandRule{
				{
					ID: "verify-isolation-during-frozen",
					Cmd: []string{"sh", "-eu", "-c", `
# 1. Candidate worktree is mounted at /work and ${WORKTREE} expands to /work.
test "$(pwd)" = "/work"
test "${WORKTREE}" = "/work"
grep -q "CANDIDATE_OK" /work/candidate.txt

# 2. Held-out directory is NOT mounted during frozen.
if [ -e /work/eval_secret/secret_suite.txt ]; then
  echo "ERROR: held_out visible during frozen" >&2
  exit 1
fi

# 3. Host repo, host sentinel, escaping symlink, and .pth host path are completely unreachable.
if [ -e "` + hostRepo + `/HOST_REPO_SECRET.txt" ]; then
  echo "ERROR: host repo accessible" >&2
  exit 1
fi
if [ -e "` + hostSentinel + `" ]; then
  echo "ERROR: host sentinel accessible" >&2
  exit 1
fi
if cat /work/escape_link.txt 2>/dev/null; then
  echo "ERROR: symlink escaped to host sentinel" >&2
  exit 1
fi
pth_dir="$(cat /work/evil.pth)"
if [ -d "$pth_dir" ]; then
  echo "ERROR: .pth host dir accessible" >&2
  exit 1
fi

# 4. Root filesystem is read-only, while /tmp is writable AND executable (rw,nosuid,nodev,exec).
if touch /trammel-ro-root-probe 2>/dev/null; then
  echo "ERROR: rootfs is writable" >&2
  exit 1
fi
printf '#!/bin/sh\necho TMP_EXEC_OK\n' > /tmp/probe.sh
chmod +x /tmp/probe.sh
test "$(/tmp/probe.sh)" = "TMP_EXEC_OK"
rm -f /tmp/probe.sh

# 5. --network=none: only loopback interface (lo) may exist in /sys/class/net.
for iface in /sys/class/net/*; do
  name="$(basename "$iface")"
  if [ "$name" != "lo" ]; then
    echo "ERROR: non-loopback network interface present: $name" >&2
    exit 1
  fi
done
`},
					Timeout: contract.Duration{Duration: 30 * time.Second, Set: true},
				},
			},
			HeldOut: contract.HeldOutGate{
				HostDir: heldOutDir,
				MountTo: "eval_secret",
				Commands: []contract.CommandRule{
					{
						ID: "verify-heldout-ro",
						Cmd: []string{"sh", "-eu", "-c", `
grep -q "HELD_OUT_OK_333" /work/eval_secret/secret_suite.txt
if touch /work/eval_secret/should_fail 2>/dev/null; then
  echo "ERROR: held_out mount is writable" >&2
  exit 1
fi
`},
						Timeout: contract.Duration{Duration: 30 * time.Second, Set: true},
					},
				},
			},
		},
	}

	ec := gates.EvalContext{
		Contract:    c,
		WorktreeDir: wtDir,
		Runner:      dr,
	}

	frozenRes, err := (&gates.FrozenGate{}).Run(ctx, ec)
	if err != nil {
		t.Fatalf("FrozenGate error: %v", err)
	}
	if frozenRes.Status != gates.StatusPass {
		t.Fatalf("FrozenGate failed (%s): %+v", image, frozenRes)
	}

	hoRes, err := (&gates.HeldOutGate{}).Run(ctx, ec)
	if err != nil {
		t.Fatalf("HeldOutGate error: %v", err)
	}
	if hoRes.Status != gates.StatusPass {
		t.Fatalf("HeldOutGate failed (%s): %+v", image, hoRes)
	}

	// Ensure empty mountpoint directory was cleaned up after HeldOutGate.
	if _, err := os.Stat(filepath.Join(wtDir, "eval_secret")); !os.IsNotExist(err) {
		t.Fatalf("expected worktree/eval_secret removed after HeldOutGate, stat err=%v", err)
	}
}
