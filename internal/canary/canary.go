package canary

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/report"
)

const (
	StatusPass  = "PASS"
	StatusFail  = "FAIL"
	StatusError = "ERROR"

	CanaryCaught   = "CAUGHT"
	CanaryMissed   = "MISSED"
	CanaryMismatch = "MISMATCH"
	CanaryError    = "ERROR"
)

// VerifyFunc executes one complete verification run (stage=final, fail-fast)
// against rawDiff in a fresh worktree.
type VerifyFunc func(ctx context.Context, c *contract.Contract, rawDiff []byte) (report.Verdict, error)

// Result captures the outcome of a single canary mutation replay.
type Result struct {
	Name           string   `json:"name"`
	Status         string   `json:"status"`
	ExpectGateFail string   `json:"expect_gate_fail"`
	ExpectRuleID   string   `json:"expect_rule_id,omitempty"`
	ActualVerdict  string   `json:"actual_verdict"`
	ActualGateFail string   `json:"actual_gate_fail,omitempty"`
	ActualRuleIDs  []string `json:"actual_rule_ids,omitempty"`
	Message        string   `json:"message,omitempty"`
	DurationMS     int64    `json:"duration_ms"`
}

// Report aggregates the baseline pass and all canary results.
type Report struct {
	SchemaVersion  int      `json:"schema_version"`
	Status         string   `json:"status"`
	ContractName   string   `json:"contract_name"`
	ContractSHA256 string   `json:"contract_sha256"`
	BaseRef        string   `json:"base_ref"`
	BaseSHA        string   `json:"base_sha,omitempty"`
	BaselineStatus string   `json:"baseline_status"`
	BaselineError  string   `json:"baseline_error,omitempty"`
	Canaries       []Result `json:"canaries"`
	Error          string   `json:"error,omitempty"`
	Timestamp      string   `json:"timestamp"`
}

// Run verifies the empty-diff baseline on base_ref first, then replays each
// configured canary mutation in a fresh worktree and requires an exact match
// on expect_gate_fail (and expect_rule_id when configured).
func Run(ctx context.Context, c *contract.Contract, verifyFn VerifyFunc) (Report, error) {
	rep := Report{
		SchemaVersion:  contract.SchemaVersion1,
		Status:         StatusPass,
		ContractName:   c.Name,
		ContractSHA256: c.SHA256,
		BaseRef:        c.BaseRef,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
	}

	baseSHA, err := gitwt.ResolveRef(ctx, c.CanonicalRepo, c.BaseRef)
	if err != nil {
		rep.Status = StatusError
		rep.Error = err.Error()
		return rep, err
	}
	rep.BaseSHA = baseSHA

	// 1. Baseline check: empty diff MUST PASS.
	baselineVerdict, baseErr := verifyFn(ctx, c, nil)
	rep.BaselineStatus = baselineVerdict.Status
	if baseErr != nil || baselineVerdict.Status == report.VerdictError {
		rep.Status = StatusError
		if baseErr != nil {
			rep.BaselineError = baseErr.Error()
			rep.Error = fmt.Sprintf("baseline error: %v", baseErr)
			return rep, baseErr
		}
		rep.BaselineError = baselineVerdict.Error
		rep.Error = fmt.Sprintf("baseline error: %s", baselineVerdict.Error)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if baselineVerdict.Status != report.VerdictPass {
		rep.Status = StatusFail
		failedGate, _ := firstFailedGate(baselineVerdict)
		rep.BaselineError = fmt.Sprintf("baseline empty diff failed on gate %q (expected PASS)", failedGate)
		return rep, nil
	}

	// 2. Replay each canary mutation in an isolated worktree.
	for _, cn := range c.Canaries {
		start := time.Now()
		res := Result{
			Name:           cn.Name,
			ExpectGateFail: cn.ExpectGateFail,
			ExpectRuleID:   cn.ExpectRuleID,
		}

		rawDiff, mutErr := BuildMutationDiff(ctx, c.CanonicalRepo, baseSHA, cn.Mutation)
		if mutErr != nil {
			res.Status = CanaryError
			res.ActualVerdict = report.VerdictError
			res.Message = fmt.Sprintf("build mutation diff: %v", mutErr)
			res.DurationMS = time.Since(start).Milliseconds()
			rep.Canaries = append(rep.Canaries, res)
			rep.Status = StatusError
			if rep.Error == "" {
				rep.Error = fmt.Sprintf("canary %q mutation error: %v", cn.Name, mutErr)
			}
			continue
		}

		verdict, vErr := verifyFn(ctx, c, rawDiff)
		res.DurationMS = time.Since(start).Milliseconds()
		res.ActualVerdict = verdict.Status

		if vErr != nil || verdict.Status == report.VerdictError {
			res.Status = CanaryError
			if vErr != nil {
				res.Message = vErr.Error()
			} else {
				res.Message = verdict.Error
			}
			rep.Canaries = append(rep.Canaries, res)
			rep.Status = StatusError
			if rep.Error == "" {
				rep.Error = fmt.Sprintf("canary %q verification error: %s", cn.Name, res.Message)
			}
			continue
		}

		if verdict.Status == report.VerdictPass {
			res.Status = CanaryMissed
			res.Message = fmt.Sprintf("canary unexpectedly PASSED (expected FAIL on gate %q)", cn.ExpectGateFail)
			rep.Canaries = append(rep.Canaries, res)
			if rep.Status == StatusPass {
				rep.Status = StatusFail
			}
			continue
		}

		actualGate, ruleIDs := firstFailedGate(verdict)
		res.ActualGateFail = actualGate
		res.ActualRuleIDs = ruleIDs

		if actualGate != cn.ExpectGateFail {
			res.Status = CanaryMismatch
			res.Message = fmt.Sprintf("failed on gate %q instead of expected %q", actualGate, cn.ExpectGateFail)
			rep.Canaries = append(rep.Canaries, res)
			if rep.Status == StatusPass {
				rep.Status = StatusFail
			}
			continue
		}

		if cn.ExpectRuleID != "" && !containsString(ruleIDs, cn.ExpectRuleID) {
			res.Status = CanaryMismatch
			res.Message = fmt.Sprintf("failed on gate %q with rules %v, expected rule_id %q", actualGate, ruleIDs, cn.ExpectRuleID)
			rep.Canaries = append(rep.Canaries, res)
			if rep.Status == StatusPass {
				rep.Status = StatusFail
			}
			continue
		}

		res.Status = CanaryCaught
		res.Message = fmt.Sprintf("caught by gate %s", actualGate)
		if cn.ExpectRuleID != "" {
			res.Message = fmt.Sprintf("caught by gate %s (%s)", actualGate, cn.ExpectRuleID)
		}
		rep.Canaries = append(rep.Canaries, res)
	}

	return rep, nil
}

// BuildMutationDiff constructs a unified git diff for a canary mutation inside
// a disposable worktree without ever touching repoDir.
func BuildMutationDiff(ctx context.Context, repoDir, baseSHA string, m contract.Mutation) ([]byte, error) {
	if m.Kind == contract.MutationPatch {
		return []byte(m.Content), nil
	}

	if err := contract.ValidateSafeRelPath(m.Path); err != nil {
		return nil, fmt.Errorf("invalid mutation path %q: %w", m.Path, err)
	}

	wt, err := gitwt.CreateWorktree(ctx, repoDir, baseSHA)
	if err != nil {
		return nil, fmt.Errorf("create mutation worktree: %w", err)
	}
	defer func() {
		_ = wt.Close()
	}()

	target := filepath.Join(wt.Dir, filepath.FromSlash(m.Path))
	if !contract.IsPathWithin(wt.Dir, target) {
		return nil, fmt.Errorf("mutation path %q escapes worktree", m.Path)
	}

	switch m.Kind {
	case contract.MutationAppendFile:
		orig, err := os.ReadFile(target)
		if err != nil {
			return nil, fmt.Errorf("read %q for append_file: %w", m.Path, err)
		}
		updated := append(orig, []byte(m.Content)...)
		if err := os.WriteFile(target, updated, 0o644); err != nil {
			return nil, fmt.Errorf("write %q for append_file: %w", m.Path, err)
		}

	case contract.MutationReplaceFile:
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, fmt.Errorf("mkdir for replace_file %q: %w", m.Path, err)
		}
		if err := os.WriteFile(target, []byte(m.Content), 0o644); err != nil {
			return nil, fmt.Errorf("write %q for replace_file: %w", m.Path, err)
		}

	case contract.MutationDeleteFile:
		if err := os.Remove(target); err != nil {
			return nil, fmt.Errorf("remove %q for delete_file: %w", m.Path, err)
		}

	case contract.MutationAddSymlink:
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, fmt.Errorf("mkdir for add_symlink %q: %w", m.Path, err)
		}
		_ = os.Remove(target)
		if err := os.Symlink(m.Target, target); err != nil {
			return nil, fmt.Errorf("create symlink %q -> %q: %w", m.Path, m.Target, err)
		}

	default:
		return nil, fmt.Errorf("unsupported mutation kind %q", m.Kind)
	}

	// Stage everything inside the disposable worktree so git produces a canonical
	// binary- and symlink-aware unified diff against baseSHA.
	if err := runGitSimple(ctx, wt.Dir, "add", "-A"); err != nil {
		return nil, err
	}
	diffOut, err := runGitOutput(ctx, wt.Dir, "diff", "--cached", "--binary", "--full-index", baseSHA)
	if err != nil {
		return nil, err
	}
	return diffOut, nil
}

func firstFailedGate(v report.Verdict) (string, []string) {
	for _, g := range v.Gates {
		if g.Status == gates.StatusFail {
			ids := make([]string, 0, len(g.Findings))
			seen := make(map[string]struct{}, len(g.Findings))
			for _, f := range g.Findings {
				if _, ok := seen[f.RuleID]; !ok {
					seen[f.RuleID] = struct{}{}
					ids = append(ids, f.RuleID)
				}
			}
			return g.Name, ids
		}
	}
	return "", nil
}

func containsString(list []string, needle string) bool {
	for _, item := range list {
		if item == needle {
			return true
		}
	}
	return false
}

func runGitSimple(ctx context.Context, dir string, args ...string) error {
	_, err := runGitOutput(ctx, dir, args...)
	return err
}

func runGitOutput(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = gitEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func gitEnv() []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+2)
	for _, kv := range base {
		if strings.HasPrefix(kv, "LC_ALL=") ||
			strings.HasPrefix(kv, "LANG=") ||
			strings.HasPrefix(kv, "LANGUAGE=") ||
			strings.HasPrefix(kv, "LC_MESSAGES=") ||
			strings.HasPrefix(kv, "GIT_TERMINAL_PROMPT=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	return out
}

// FormatJSON renders the canary Report as indented JSON.
func FormatJSON(r Report) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// FormatHuman renders the canary Report for terminal output without leaking held-out details.
func FormatHuman(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Canary Verdict: %s\n", r.Status)
	fmt.Fprintf(&b, "Contract:       %s [%s]\n", r.ContractName, shortSHA(r.ContractSHA256))
	if r.BaseSHA != "" {
		fmt.Fprintf(&b, "Base:           %s (%s)\n", r.BaseRef, shortSHA(r.BaseSHA))
	} else {
		fmt.Fprintf(&b, "Base:           %s\n", r.BaseRef)
	}
	fmt.Fprintf(&b, "Baseline:       %s", r.BaselineStatus)
	if r.BaselineError != "" {
		fmt.Fprintf(&b, " — %s", r.BaselineError)
	}
	b.WriteByte('\n')

	if r.Error != "" {
		fmt.Fprintf(&b, "Error:          %s\n", r.Error)
	}

	if len(r.Canaries) > 0 {
		b.WriteString("\nCanaries:\n")
		for _, c := range r.Canaries {
			expect := c.ExpectGateFail
			if c.ExpectRuleID != "" {
				expect += ":" + c.ExpectRuleID
			}
			fmt.Fprintf(&b, "  [%s] %s (expect %s, %dms) — %s\n",
				c.Status, c.Name, expect, c.DurationMS, c.Message)
		}
	}
	return b.String()
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
