package runner

import (
	"bytes"
	"context"
	"os"
	"sort"
	"sync"
	"time"
)

const (
	// DefaultMaxBytes caps stdout and stderr individually at 64 KiB.
	DefaultMaxBytes = 64 * 1024

	defaultSafePATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// MountSpec describes a host-to-container bind mount for isolated runners.
type MountSpec struct {
	HostPath      string
	ContainerPath string
	ReadOnly      bool
}

// CommandSpec describes a command invocation for a Runner implementation.
type CommandSpec struct {
	Cmd            []string
	WorkDir        string
	Timeout        time.Duration
	EnvPassthrough []string
	EnvSet         map[string]string
	ExtraROMounts  []MountSpec
	MaxBytes       int
}

// CommandResult captures the bounded outcome of a command invocation.
type CommandResult struct {
	ExitCode        int
	TimedOut        bool
	Duration        time.Duration
	Stdout          string
	Stderr          string
	StdoutTruncated bool
	StderrTruncated bool
}

// Runner is the narrow execution boundary used by all gates.
type Runner interface {
	Run(ctx context.Context, spec CommandSpec) (CommandResult, error)
	IsIsolated() bool
	ContainerWorkdir() string
}

// limitedBuffer captures up to limit bytes while draining any excess writes
// so child processes never deadlock on full pipe buffers.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	if limit <= 0 {
		limit = DefaultMaxBytes
	}
	return &limitedBuffer{limit: limit}
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	n := len(p)
	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		if n > 0 {
			l.truncated = true
		}
		return n, nil
	}
	if n > remaining {
		l.buf.Write(p[:remaining])
		l.truncated = true
		return n, nil
	}
	l.buf.Write(p)
	return n, nil
}

func (l *limitedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *limitedBuffer) Truncated() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.truncated
}

// buildSanitizedEnv constructs a minimal environment from scratch:
// PATH + disposable HOME/TMPDIR + whitelisted passthrough + explicit env.set overrides.
func buildSanitizedEnv(homeDir, tmpDir string, passthrough []string, set map[string]string) []string {
	envMap := make(map[string]string, 3+len(passthrough)+len(set))

	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = defaultSafePATH
	}
	envMap["PATH"] = pathVal
	envMap["HOME"] = homeDir
	envMap["TMPDIR"] = tmpDir

	for _, name := range passthrough {
		if val, ok := os.LookupEnv(name); ok {
			envMap[name] = val
		}
	}
	for k, v := range set {
		envMap[k] = v
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	env := make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+envMap[k])
	}
	return env
}

// buildIsolatedEnv constructs a strictly whitelisted KEY=VAL list containing
// only explicitly passthrough'd host variables and env.set overrides.
func buildIsolatedEnv(passthrough []string, set map[string]string) []string {
	envMap := make(map[string]string, len(passthrough)+len(set))
	for _, name := range passthrough {
		if val, ok := os.LookupEnv(name); ok {
			envMap[name] = val
		}
	}
	for k, v := range set {
		envMap[k] = v
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out
}
