//go:build unix

package runner

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestLocalRunnerKillsProcessTreeOnTimeout(t *testing.T) {
	r := NewLocalRunner()
	workDir := t.TempDir()
	pidFile := filepath.Join(workDir, "grandchild.pid")

	// Child spawns a blocked grandchild (sleep 30), records grandchild PID, then blocks.
	script := `sleep 30 &
echo $! > "` + pidFile + `"
wait`

	start := time.Now()
	res, err := r.Run(context.Background(), CommandSpec{
		Cmd:     []string{"sh", "-c", script},
		WorkDir: workDir,
		Timeout: 250 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("timeout took too long (%v); grandchild likely held pipe open", elapsed)
	}

	// Verify the grandchild process is dead.
	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read grandchild.pid: %v", err)
	}
	gpid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil {
		t.Fatalf("parse grandchild pid %q: %v", string(rawPID), err)
	}

	// Poll briefly to allow kernel reap.
	alive := true
	for i := 0; i < 20; i++ {
		if err := syscall.Kill(gpid, 0); err != nil {
			alive = false
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if alive {
		_ = syscall.Kill(gpid, syscall.SIGKILL)
		t.Fatalf("grandchild pid %d survived parent timeout", gpid)
	}
}

func TestLocalRunnerSanitizesEnvironment(t *testing.T) {
	const secretKey = "TRAMMEL_HOST_SECRET_TOKEN_TEST"
	const secretVal = "SUPER_SECRET_DO_NOT_LEAK_42"
	const allowedKey = "TRAMMEL_ALLOWED_PASSTHROUGH_TEST"
	const allowedVal = "PASSTHROUGH_OK_99"

	t.Setenv(secretKey, secretVal)
	t.Setenv(allowedKey, allowedVal)

	r := NewLocalRunner()
	res, err := r.Run(context.Background(), CommandSpec{
		Cmd: []string{"sh", "-c", `printf "SECRET=%s\nALLOWED=%s\nCUSTOM=%s\nHOME=%s\nTMPDIR=%s\n" "$TRAMMEL_HOST_SECRET_TOKEN_TEST" "$TRAMMEL_ALLOWED_PASSTHROUGH_TEST" "$TRAMMEL_CUSTOM_SET" "$HOME" "$TMPDIR"`},
		WorkDir:        t.TempDir(),
		Timeout:        5 * time.Second,
		EnvPassthrough: []string{allowedKey},
		EnvSet:         map[string]string{"TRAMMEL_CUSTOM_SET": "SET_OK"},
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", res.ExitCode, res.Stderr)
	}
	if strings.Contains(res.Stdout, secretVal) {
		t.Fatalf("host secret leaked into runner env:\n%s", res.Stdout)
	}
	if !strings.Contains(res.Stdout, "SECRET=\n") {
		t.Fatalf("expected empty SECRET in runner env, got:\n%s", res.Stdout)
	}
	if !strings.Contains(res.Stdout, "ALLOWED="+allowedVal+"\n") {
		t.Fatalf("expected passthrough var, got:\n%s", res.Stdout)
	}
	if !strings.Contains(res.Stdout, "CUSTOM=SET_OK\n") {
		t.Fatalf("expected env.set var, got:\n%s", res.Stdout)
	}
	// Disposable HOME and TMPDIR should not equal host HOME.
	hostHome := os.Getenv("HOME")
	if hostHome != "" && strings.Contains(res.Stdout, "HOME="+hostHome+"\n") {
		t.Fatalf("expected disposable HOME distinct from host HOME %q, got:\n%s", hostHome, res.Stdout)
	}
}

func TestLocalRunnerTruncatesLargeOutputWithoutBlocking(t *testing.T) {
	r := NewLocalRunner()
	// Emit ~200 KiB to stdout and stderr, cap at 4 KiB.
	res, err := r.Run(context.Background(), CommandSpec{
		Cmd:      []string{"sh", "-c", `head -c 200000 /dev/zero | tr '\0' 'A'; head -c 200000 /dev/zero | tr '\0' 'B' >&2`},
		WorkDir:  t.TempDir(),
		Timeout:  5 * time.Second,
		MaxBytes: 4096,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %d", res.ExitCode)
	}
	if len(res.Stdout) != 4096 || !res.StdoutTruncated {
		t.Fatalf("expected stdout len=4096 truncated=true, got len=%d truncated=%t", len(res.Stdout), res.StdoutTruncated)
	}
	if len(res.Stderr) != 4096 || !res.StderrTruncated {
		t.Fatalf("expected stderr len=4096 truncated=true, got len=%d truncated=%t", len(res.Stderr), res.StderrTruncated)
	}
}
