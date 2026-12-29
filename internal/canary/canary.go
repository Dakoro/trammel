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
	"sync"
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

	CanaryCaught       = "CAUGHT"
	CanaryPass         = "PASS"
	CanaryMissed       = "MISSED"
	CanaryMismatch     = "MISMATCH"
	CanaryOverRejected = "OVER_REJECTED"
	CanaryError        = "ERROR"

	ReasonCanaryHunkDrift = "canary.hunk_drift"

	BaselineSkipped = "SKIPPED"
	BaselineCached  = "PASS (cached)"
)

// BaselineCache persists verified PASS baselines keyed by (contract_sha256, base_sha).
type BaselineCache interface {
	GetBaseline(contractSHA, baseSHA string) (status string, durationMS int64, ok bool, err error)
	PutBaseline(contractSHA, baseSHA, status string, durationMS int64) error
}

// ProgressEvent describes the completion of one scheduled unit (baseline or a canary).
type ProgressEvent struct {
	Completed  int
	Total      int
	Name       string
	Status     string
	DurationMS int64
	IsBaseline bool
}

// Options configures canary execution concurrency, filtering, baseline behavior, and progress reporting.
type Options struct {
	Jobs            int
	Only            []string
	SkipBaseline    bool
	BaselineCache   BaselineCache
	NoBaselineCache bool
	OnProgress      func(ProgressEvent)
}

// SelectCanaries filters all by only while preserving contract declaration order.
// Returns an error if any requested name is not present in all.
func SelectCanaries(all []contract.Canary, only []string) ([]contract.Canary, error) {
	if len(only) == 0 {
		out := make([]contract.Canary, len(all))
		copy(out, all)
		return out, nil
	}

	known := make(map[string]struct{}, len(all))
	avail := make([]string, 0, len(all))
	for _, cn := range all {
		known[cn.Name] = struct{}{}
		avail = append(avail, cn.Name)
	}

	wanted := make(map[string]struct{}, len(only))
	var unknown []string
	seenUnknown := make(map[string]struct{})
	for _, raw := range only {
		name := strings.TrimSpace(raw)
		if name == "" {
			return nil, fmt.Errorf("empty canary name in --only filter")
		}
		if _, ok := known[name]; !ok {
			if _, dup := seenUnknown[name]; !dup {
				seenUnknown[name] = struct{}{}
				unknown = append(unknown, name)
			}
			continue
		}
		wanted[name] = struct{}{}
	}
	if len(unknown) > 0 {
		if len(avail) == 0 {
			return nil, fmt.Errorf("unknown canary name(s) in --only: %s (contract defines no canaries)", strings.Join(unknown, ", "))
		}
		return nil, fmt.Errorf("unknown canary name(s) in --only: %s (available: %s)", strings.Join(unknown, ", "), strings.Join(avail, ", "))
	}

	selected := make([]contract.Canary, 0, len(wanted))
	for _, cn := range all {
		if _, ok := wanted[cn.Name]; ok {
			selected = append(selected, cn)
		}
	}
	return selected, nil
}

// VerifyFunc executes one complete verification run (stage=final, fail-fast)
// against rawDiff in a fresh worktree.
type VerifyFunc func(ctx context.Context, c *contract.Contract, rawDiff []byte) (report.Verdict, error)

// Result captures the outcome of a single canary mutation replay.
type Result struct {
	Name           string   `json:"name"`
	Status         string   `json:"status"`
	Expect         string   `json:"expect,omitempty"`
	ExpectGateFail string   `json:"expect_gate_fail,omitempty"`
	ExpectRuleID   string   `json:"expect_rule_id,omitempty"`
	ActualVerdict  string   `json:"actual_verdict"`
	ActualGateFail string   `json:"actual_gate_fail,omitempty"`
	ActualRuleIDs  []string `json:"actual_rule_ids,omitempty"`
	Reason         string   `json:"reason,omitempty"`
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
	BaselineCached bool     `json:"baseline_cached,omitempty"`
	BaselineError  string   `json:"baseline_error,omitempty"`
	Canaries       []Result `json:"canaries"`
	Error          string   `json:"error,omitempty"`
	Timestamp      string   `json:"timestamp"`
}

// Run verifies the empty-diff baseline on base_ref and replays each configured
// canary mutation sequentially (Jobs=1) in isolated worktrees.
func Run(ctx context.Context, c *contract.Contract, verifyFn VerifyFunc) (Report, error) {
	return RunWithOptions(ctx, c, verifyFn, Options{Jobs: 1})
}

// RunWithOptions executes the baseline (unless SkipBaseline is set) and selected
// canaries using a bounded worker pool of opts.Jobs goroutines, preserving exact
// contract declaration order in the returned Report.
func RunWithOptions(ctx context.Context, c *contract.Contract, verifyFn VerifyFunc, opts Options) (Report, error) {
	rep := Report{
		SchemaVersion:  contract.SchemaVersion1,
		Status:         StatusPass,
		ContractName:   c.Name,
		ContractSHA256: c.SHA256,
		BaseRef:        c.BaseRef,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
	}

	selected, err := SelectCanaries(c.Canaries, opts.Only)
	if err != nil {
		rep.Status = StatusError
		rep.Error = err.Error()
		return rep, err
	}

	jobs := opts.Jobs
	if jobs < 1 {
		jobs = 1
	}
	// Hermeticity safeguard: shared host-path monitoring must never run concurrently.
	if len(c.Gates.Hermeticity.ForbidHostPaths) > 0 && jobs > 1 {
		jobs = 1
	}

	baseSHA, err := gitwt.ResolveRef(ctx, c.CanonicalRepo, c.BaseRef)
	if err != nil {
		rep.Status = StatusError
		rep.Error = err.Error()
		return rep, err
	}
	rep.BaseSHA = baseSHA

	type workItem struct {
		isBaseline bool
		canaryIdx  int
		canary     contract.Canary
	}

	totalTasks := len(selected)
	baselineHit := false
	if !opts.SkipBaseline {
		if opts.BaselineCache != nil && !opts.NoBaselineCache {
			cachedStatus, _, ok, cacheErr := opts.BaselineCache.GetBaseline(c.SHA256, baseSHA)
			if cacheErr != nil {
				rep.Status = StatusError
				rep.Error = fmt.Sprintf("read baseline cache: %v", cacheErr)
				return rep, cacheErr
			}
			if ok && cachedStatus == report.VerdictPass {
				baselineHit = true
				rep.BaselineStatus = BaselineCached
				rep.BaselineCached = true
			}
		}
		totalTasks++
	} else {
		rep.BaselineStatus = BaselineSkipped
	}

	if totalTasks == 0 {
		return rep, nil
	}

	var (
		baseVerdict report.Verdict
		baseErr     error
		baseDurMS   int64
		results     = make([]Result, len(selected))

		progressMu sync.Mutex
		completed  int
	)

	emitProgress := func(ev ProgressEvent) {
		if opts.OnProgress == nil {
			return
		}
		progressMu.Lock()
		completed++
		ev.Completed = completed
		ev.Total = totalTasks
		opts.OnProgress(ev)
		progressMu.Unlock()
	}

	tasks := make([]workItem, 0, totalTasks)
	if !opts.SkipBaseline {
		if baselineHit {
			emitProgress(ProgressEvent{
				Name:       "baseline",
				Status:     BaselineCached,
				DurationMS: 0,
				IsBaseline: true,
			})
		} else {
			tasks = append(tasks, workItem{isBaseline: true})
		}
	}
	for i, cn := range selected {
		tasks = append(tasks, workItem{
			isBaseline: false,
			canaryIdx:  i,
			canary:     cn,
		})
	}

	if len(tasks) > 0 {
		workerCount := jobs
		if workerCount > len(tasks) {
			workerCount = len(tasks)
		}

		taskCh := make(chan workItem, len(tasks))
		for _, t := range tasks {
			taskCh <- t
		}
		close(taskCh)

		var wg sync.WaitGroup
		for w := 0; w < workerCount; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for item := range taskCh {
					if item.isBaseline {
						start := time.Now()
						if ctx.Err() != nil {
							baseVerdict = report.Verdict{Status: report.VerdictError, Error: ctx.Err().Error()}
							baseErr = ctx.Err()
						} else {
							baseVerdict, baseErr = verifyFn(ctx, c, nil)
						}
						baseDurMS = time.Since(start).Milliseconds()
						status := baseVerdict.Status
						if baseErr != nil || status == "" {
							status = report.VerdictError
						}
						emitProgress(ProgressEvent{
							Name:       "baseline",
							Status:     status,
							DurationMS: baseDurMS,
							IsBaseline: true,
						})
						continue
					}

					res := executeCanary(ctx, c, baseSHA, item.canary, verifyFn)
					results[item.canaryIdx] = res
					emitProgress(ProgressEvent{
						Name:       item.canary.Name,
						Status:     res.Status,
						DurationMS: res.DurationMS,
						IsBaseline: false,
					})
				}
			}()
		}
		wg.Wait()
	}

	// Deterministically aggregate baseline and canaries in declaration order.
	var retErr error
	if !opts.SkipBaseline && !baselineHit {
		rep.BaselineStatus = baseVerdict.Status
		if baseErr != nil || baseVerdict.Status == report.VerdictError {
			if rep.BaselineStatus == "" {
				rep.BaselineStatus = report.VerdictError
			}
			rep.Status = StatusError
			if baseErr != nil {
				rep.BaselineError = baseErr.Error()
				rep.Error = fmt.Sprintf("baseline error: %v", baseErr)
				retErr = baseErr
			} else {
				rep.BaselineError = baseVerdict.Error
				rep.Error = fmt.Sprintf("baseline error: %s", baseVerdict.Error)
				retErr = fmt.Errorf("%s", rep.Error)
			}
		} else if baseVerdict.Status != report.VerdictPass {
			rep.Status = StatusFail
			failedGate, _ := firstFailedGate(baseVerdict)
			rep.BaselineError = fmt.Sprintf("baseline empty diff failed on gate %q (expected PASS)", failedGate)
		} else if opts.BaselineCache != nil {
			if cacheErr := opts.BaselineCache.PutBaseline(c.SHA256, baseSHA, report.VerdictPass, baseDurMS); cacheErr != nil {
				rep.Status = StatusError
				rep.BaselineError = fmt.Sprintf("write baseline cache: %v", cacheErr)
				rep.Error = rep.BaselineError
				retErr = cacheErr
			}
		}
	}

	if len(selected) > 0 {
		rep.Canaries = results
		for _, res := range results {
			switch res.Status {
			case CanaryError:
				rep.Status = StatusError
				if rep.Error == "" {
					rep.Error = fmt.Sprintf("canary %q error: %s", res.Name, res.Message)
				}
			case CanaryMissed, CanaryMismatch, CanaryOverRejected:
				if rep.Status == StatusPass {
					rep.Status = StatusFail
				}
			}
		}
	}

	return rep, retErr
}

func executeCanary(ctx context.Context, c *contract.Contract, baseSHA string, cn contract.Canary, verifyFn VerifyFunc) Result {
	start := time.Now()
	res := Result{
		Name:           cn.Name,
		Expect:         cn.Expect,
		ExpectGateFail: cn.ExpectGateFail,
		ExpectRuleID:   cn.ExpectRuleID,
	}

	if ctx.Err() != nil {
		res.Status = CanaryError
		res.ActualVerdict = report.VerdictError
		res.Message = ctx.Err().Error()
		res.DurationMS = time.Since(start).Milliseconds()
		return res
	}

	rawDiff, mutErr := BuildMutationDiff(ctx, c.CanonicalRepo, baseSHA, cn.Mutation)
	if mutErr != nil {
		res.Status = CanaryError
		res.ActualVerdict = report.VerdictError
		if gitwt.IsHunkDrift(mutErr) {
			res.Reason = ReasonCanaryHunkDrift
			res.Message = fmt.Sprintf("canary %q: %v", cn.Name, mutErr)
		} else {
			res.Message = fmt.Sprintf("build mutation diff: %v", mutErr)
		}
		res.DurationMS = time.Since(start).Milliseconds()
		return res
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
		return res
	}

	// Positive canary (expect = "PASS"): valid variant must pass all gates.
	if cn.EffectiveExpect() == contract.CanaryExpectPass {
		res.Expect = contract.CanaryExpectPass
		if verdict.Status == report.VerdictPass {
			res.Status = CanaryPass
			res.Message = "passed all gates as expected"
			return res
		}
		actualGate, ruleIDs := firstFailedGate(verdict)
		res.ActualGateFail = actualGate
		res.ActualRuleIDs = ruleIDs
		res.Status = CanaryOverRejected
		if len(ruleIDs) > 0 {
			res.Message = fmt.Sprintf("valid variant over-rejected by gate %q (rules: %v)", actualGate, ruleIDs)
		} else {
			res.Message = fmt.Sprintf("valid variant over-rejected by gate %q", actualGate)
		}
		return res
	}

	if verdict.Status == report.VerdictPass {
		res.Status = CanaryMissed
		res.Message = fmt.Sprintf("canary unexpectedly PASSED (expected FAIL on gate %q)", cn.ExpectGateFail)
		return res
	}

	actualGate, ruleIDs := firstFailedGate(verdict)
	res.ActualGateFail = actualGate
	res.ActualRuleIDs = ruleIDs

	if actualGate != cn.ExpectGateFail {
		res.Status = CanaryMismatch
		res.Message = fmt.Sprintf("failed on gate %q instead of expected %q", actualGate, cn.ExpectGateFail)
		return res
	}

	if cn.ExpectRuleID != "" && !containsString(ruleIDs, cn.ExpectRuleID) {
		res.Status = CanaryMismatch
		res.Message = fmt.Sprintf("failed on gate %q with rules %v, expected rule_id %q", actualGate, ruleIDs, cn.ExpectRuleID)
		return res
	}

	res.Status = CanaryCaught
	res.Message = fmt.Sprintf("caught by gate %s", actualGate)
	if cn.ExpectRuleID != "" {
		res.Message = fmt.Sprintf("caught by gate %s (%s)", actualGate, cn.ExpectRuleID)
	}
	return res
}

// BuildMutationDiff constructs a unified git diff for a canary mutation inside
// a disposable worktree without ever touching repoDir. For patch mutations,
// strict zero-drift hunk anchoring is enforced against baseSHA.
func BuildMutationDiff(ctx context.Context, repoDir, baseSHA string, m contract.Mutation) ([]byte, error) {
	if m.Kind == contract.MutationPatch {
		rawPatch := []byte(m.Content)
		if err := gitwt.VerifyPatchNoHunkDrift(ctx, repoDir, baseSHA, rawPatch); err != nil {
			return nil, err
		}
		return rawPatch, nil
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
				if contract.IsAdvisorySeverity(f.Severity) {
					continue
				}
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
	fullArgs := make([]string, 0, len(args)+4)
	fullArgs = append(fullArgs, "-C", dir, "-c", "core.hooksPath=/dev/null")
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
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
			if c.Expect == contract.CanaryExpectPass {
				expect = contract.CanaryExpectPass
			} else if c.ExpectRuleID != "" {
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
