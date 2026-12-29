package gates

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/runner"
)

// Status represents the deterministic outcome of a gate or command.
type Status string

const (
	StatusPass    Status = "PASS"
	StatusFail    Status = "FAIL"
	StatusSkipped Status = "SKIPPED"
)

// Finding describes a specific rule violation reported by a gate.
type Finding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity,omitempty"`
	Path     string `json:"path,omitempty"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

// CommandOutcome records the bounded execution result of one command rule.
type CommandOutcome struct {
	ID              string   `json:"id"`
	Severity        string   `json:"severity,omitempty"`
	Cmd             []string `json:"cmd,omitempty"`
	Status          Status   `json:"status"`
	ExitCode        int      `json:"exit_code"`
	TimedOut        bool     `json:"timed_out,omitempty"`
	DurationMS      int64    `json:"duration_ms"`
	Stdout          string   `json:"stdout,omitempty"`
	Stderr          string   `json:"stderr,omitempty"`
	StdoutTruncated bool     `json:"stdout_truncated,omitempty"`
	StderrTruncated bool     `json:"stderr_truncated,omitempty"`
}

const (
	LadderStatusImproved      = "IMPROVED"
	LadderStatusNoImprovement = "NO_IMPROVEMENT"
)

// MetricResult reports the baseline vs candidate measurement for one quantitative metric.
// When Masked is true (under --disclosure ladder without strict improvement),
// Candidate and Delta are serialized as JSON null to prevent numeric leakage.
type MetricResult struct {
	ID           string  `json:"id"`
	Baseline     float64 `json:"baseline"`
	Candidate    float64 `json:"candidate"`
	Delta        float64 `json:"delta"`
	Direction    string  `json:"direction"`
	Status       Status  `json:"status"`
	LadderStatus string  `json:"ladder_status,omitempty"`
	Masked       bool    `json:"-"`
}

type metricResultWire struct {
	ID           string   `json:"id"`
	Baseline     float64  `json:"baseline"`
	Candidate    *float64 `json:"candidate"`
	Delta        *float64 `json:"delta"`
	Direction    string   `json:"direction"`
	Status       Status   `json:"status"`
	LadderStatus string   `json:"ladder_status,omitempty"`
}

func (m MetricResult) MarshalJSON() ([]byte, error) {
	w := metricResultWire{
		ID:           m.ID,
		Baseline:     m.Baseline,
		Direction:    m.Direction,
		Status:       m.Status,
		LadderStatus: m.LadderStatus,
	}
	if !m.Masked {
		cand := m.Candidate
		delta := m.Delta
		w.Candidate = &cand
		w.Delta = &delta
	}
	return json.Marshal(w)
}

func (m *MetricResult) UnmarshalJSON(data []byte) error {
	var w metricResultWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	m.ID = w.ID
	m.Baseline = w.Baseline
	m.Direction = w.Direction
	m.Status = w.Status
	m.LadderStatus = w.LadderStatus
	if w.Candidate == nil || w.Delta == nil {
		m.Masked = true
		m.Candidate = 0
		m.Delta = 0
	} else {
		m.Masked = false
		m.Candidate = *w.Candidate
		m.Delta = *w.Delta
	}
	return nil
}

// Result is the structured output of one Gate execution.
type Result struct {
	Name       string           `json:"name"`
	Status     Status           `json:"status"`
	DurationMS int64            `json:"duration_ms"`
	Summary    string           `json:"summary,omitempty"`
	Redacted   bool             `json:"redacted,omitempty"`
	Findings   []Finding        `json:"findings,omitempty"`
	Commands   []CommandOutcome `json:"commands,omitempty"`
	Metrics    []MetricResult   `json:"metrics,omitempty"`
}

// HostPathState captures existence and mtime of a host path before test execution.
type HostPathState struct {
	Path         string
	ResolvedPath string
	Exists       bool
	ModTime      time.Time
	IsDir        bool
}

// HermeticitySnapshot records the pre-test worktree and host state used by HermeticityGate.
type HermeticitySnapshot struct {
	PreUntracked map[string]struct{}
	PreIgnored   map[string]struct{}
	HostPaths    []HostPathState
}

// EvalContext bundles all inputs required to evaluate a Gate.
type EvalContext struct {
	Contract            *contract.Contract
	WorktreeDir         string
	BaseSHA             string
	BaselineWorktreeDir string // Optional override used by unit tests; if empty, MetricsGate creates an ephemeral worktree at BaseSHA.
	Diff                *gitwt.Diff
	Runner              runner.Runner
	Hermeticity         *HermeticitySnapshot
	KeepGoing           bool
}

// Gate is the narrow interface implemented by all trammel evaluation gates.
type Gate interface {
	Name() string
	Run(ctx context.Context, ec EvalContext) (Result, error)
}

func contractRepoDir(c *contract.Contract) string {
	if c == nil {
		return ""
	}
	if c.CanonicalRepo != "" {
		return c.CanonicalRepo
	}
	return c.ResolvedRepo
}

func runCommandInDir(ctx context.Context, ec EvalContext, id string, rawCmd []string, timeout time.Duration, workDir string) (CommandOutcome, *Finding, error) {
	return runCommandWithMounts(ctx, ec, id, rawCmd, timeout, workDir, nil)
}

func runCommandWithMounts(ctx context.Context, ec EvalContext, id string, rawCmd []string, timeout time.Duration, workDir string, extraROMounts []runner.MountSpec) (CommandOutcome, *Finding, error) {
	if ec.Runner == nil {
		return CommandOutcome{}, nil, fmt.Errorf("runner is nil")
	}

	var expandedCmd []string
	var expandedEnv map[string]string
	if ec.Runner.IsIsolated() {
		for _, arg := range rawCmd {
			if contract.HasRepoPlaceholder(arg) {
				return CommandOutcome{}, nil, fmt.Errorf("security violation: placeholder ${REPO} is forbidden in isolated sandbox mode")
			}
		}
		for k, v := range ec.Contract.Env.Set {
			if contract.HasRepoPlaceholder(v) {
				return CommandOutcome{}, nil, fmt.Errorf("security violation: placeholder ${REPO} is forbidden in env.set[%q] in isolated sandbox mode", k)
			}
		}
		containerWorkdir := ec.Runner.ContainerWorkdir()
		expandedCmd = contract.ExpandCommand(rawCmd, "", containerWorkdir)
		expandedEnv = contract.ExpandEnvSet(ec.Contract.Env.Set, "", containerWorkdir)
	} else {
		repoDir := contractRepoDir(ec.Contract)
		expandedCmd = contract.ExpandCommand(rawCmd, repoDir, workDir)
		expandedEnv = contract.ExpandEnvSet(ec.Contract.Env.Set, repoDir, workDir)
	}

	res, err := ec.Runner.Run(ctx, runner.CommandSpec{
		Cmd:            expandedCmd,
		WorkDir:        workDir,
		Timeout:        timeout,
		EnvPassthrough: ec.Contract.Env.Passthrough,
		EnvSet:         expandedEnv,
		ExtraROMounts:  extraROMounts,
	})
	if err != nil {
		return CommandOutcome{}, nil, fmt.Errorf("command %q execution error: %w", id, err)
	}

	outcome := CommandOutcome{
		ID:              id,
		Cmd:             expandedCmd,
		Status:          StatusPass,
		ExitCode:        res.ExitCode,
		TimedOut:        res.TimedOut,
		DurationMS:      res.Duration.Milliseconds(),
		Stdout:          res.Stdout,
		Stderr:          res.Stderr,
		StdoutTruncated: res.StdoutTruncated,
		StderrTruncated: res.StderrTruncated,
	}

	if res.TimedOut {
		outcome.Status = StatusFail
		f := &Finding{
			RuleID:  id,
			Message: fmt.Sprintf("command %q timed out after %s", id, timeout),
		}
		return outcome, f, nil
	}
	if res.ExitCode != 0 {
		outcome.Status = StatusFail
		f := &Finding{
			RuleID:  id,
			Message: fmt.Sprintf("command %q exited with status %d", id, res.ExitCode),
		}
		return outcome, f, nil
	}
	return outcome, nil, nil
}

func runCommandRule(ctx context.Context, ec EvalContext, rule contract.CommandRule) (CommandOutcome, *Finding, error) {
	return runCommandInDir(ctx, ec, rule.ID, rule.Cmd, rule.Timeout.Effective(), ec.WorktreeDir)
}
