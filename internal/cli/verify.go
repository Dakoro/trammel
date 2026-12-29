package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/authority"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/runner"
	"github.com/dakoro/trammel/internal/store"
)

const (
	StagePlan  = "plan"
	StageFinal = "final"

	ReasonHeldOutBudgetRequiresDBAndTaskID = "held_out.budget_requires_db_and_task_id"
	ReasonHeldOutQueryBudgetExceeded       = "held_out.query_budget_exceeded"
)

// VerifyOptions configures a programmatic or CLI verification run.
type VerifyOptions struct {
	Contract            *contract.Contract
	RawDiff             []byte
	BaseSHA             string // Optional pinned base commit SHA; resolved from Contract.BaseRef if empty.
	Stage               string
	Disclosure          string
	KeepGoing           bool
	AuditLog            string
	SandboxOverride     string // Optional CLI --sandbox override (local|docker|openshell).
	Runner              runner.Runner
	Store               *store.Store // Optional host SQLite store for query budget, probing detection, and ladder high-water.
	TaskID              string       // Optional task identifier used for query budget, probing detection, and ladder high-water.
	MaxHeldOutQueries   int          // Optional CLI override for gates.held_out.max_queries_per_task (> 0 overrides contract).
	BypassHeldOutBudget bool         // True for host operator self-audits (canary) that must never be budget-capped.
}

// ExecuteVerify runs the full verification pipeline in an ephemeral git worktree
// and returns the unfiltered Verdict alongside any infrastructure error.
func ExecuteVerify(ctx context.Context, opts VerifyOptions) (report.Verdict, error) {
	fullV, _, err := ExecuteVerifyWithPublic(ctx, opts)
	return fullV, err
}

// ExecuteVerifyWithPublic runs the full verification pipeline, applies held-out
// query budgeting, Wiedmann micro-diff probing detection, rule-ID pseudonymization,
// and ladder metric high-water masking, and returns both (fullVerdict, publicVerdict).
func ExecuteVerifyWithPublic(ctx context.Context, opts VerifyOptions) (report.Verdict, report.Verdict, error) {
	start := time.Now()
	c := opts.Contract
	stage := opts.Stage
	if stage == "" {
		stage = StageFinal
	}
	disclosure := opts.Disclosure
	if disclosure == "" {
		disclosure = c.Gates.HeldOut.Disclosure
	}
	if disclosure == "" {
		disclosure = contract.DisclosureSummary
	}

	effectiveQueryLimit := 0
	if !opts.BypassHeldOutBudget && stage == StageFinal && c.Gates.HeldOut.IsConfigured() {
		effectiveQueryLimit = c.Gates.HeldOut.MaxQueriesPerTask
		if opts.MaxHeldOutQueries > 0 {
			effectiveQueryLimit = opts.MaxHeldOutQueries
		}
	}
	taskID := strings.TrimSpace(opts.TaskID)
	if effectiveQueryLimit > 0 && (opts.Store == nil || taskID == "") {
		v := report.NewVerdict(c, stage, opts.BaseSHA, disclosure, nil)
		v.DiffSHA256 = report.DiffSHA256(opts.RawDiff)
		v.DurationMS = time.Since(start).Milliseconds()
		v.Status = report.VerdictError
		v.Reason = ReasonHeldOutBudgetRequiresDBAndTaskID
		v.Error = fmt.Sprintf("%s: held_out query budget is active; both --db and --task-id are required", ReasonHeldOutBudgetRequiresDBAndTaskID)
		return v, v, errors.New(v.Error)
	}

	r := opts.Runner
	if r == nil {
		var rErr error
		r, rErr = runner.NewForContract(ctx, c, opts.SandboxOverride)
		if rErr != nil {
			v := report.NewVerdict(c, stage, "", disclosure, nil)
			v.DiffSHA256 = report.DiffSHA256(opts.RawDiff)
			v.DurationMS = time.Since(start).Milliseconds()
			v.Status = report.VerdictError
			v.Error = rErr.Error()
			return v, v, rErr
		}
	}

	diffHash := report.DiffSHA256(opts.RawDiff)

	parsedDiff, err := gitwt.ParseDiff(opts.RawDiff)
	if err != nil {
		v := report.NewVerdict(c, stage, "", disclosure, nil)
		v.DiffSHA256 = diffHash
		v.DurationMS = time.Since(start).Milliseconds()
		v.Status = report.VerdictError
		v.Error = fmt.Sprintf("parse diff: %v", err)
		return v, v, err
	}

	baseSHA := opts.BaseSHA
	if baseSHA == "" {
		baseSHA, err = gitwt.ResolveRef(ctx, c.CanonicalRepo, c.BaseRef)
		if err != nil {
			v := report.NewVerdict(c, stage, "", disclosure, parsedDiff)
			v.DiffSHA256 = diffHash
			v.DurationMS = time.Since(start).Milliseconds()
			v.Status = report.VerdictError
			v.Error = err.Error()
			return v, v, err
		}
	}

	v := report.NewVerdict(c, stage, baseSHA, disclosure, parsedDiff)
	v.DiffSHA256 = diffHash

	wt, err := gitwt.CreateWorktree(ctx, c.CanonicalRepo, baseSHA)
	if err != nil {
		v.DurationMS = time.Since(start).Milliseconds()
		v.Status = report.VerdictError
		v.Error = err.Error()
		return v, v, err
	}
	defer func() {
		_ = wt.Close()
	}()

	if err := wt.ApplyDiff(ctx, opts.RawDiff); err != nil {
		v.DurationMS = time.Since(start).Milliseconds()
		v.Status = report.VerdictError
		v.Error = err.Error()
		return v, v, err
	}

	var hermSnap *gates.HermeticitySnapshot
	if stage == StageFinal {
		hermSnap, err = gates.CaptureHermeticitySnapshot(ctx, wt.Dir, c)
		if err != nil {
			v.DurationMS = time.Since(start).Milliseconds()
			v.Status = report.VerdictError
			v.Error = err.Error()
			return v, v, err
		}
	}

	ec := gates.EvalContext{
		Contract:    c,
		WorktreeDir: wt.Dir,
		BaseSHA:     baseSHA,
		Diff:        parsedDiff,
		Runner:      r,
		Hermeticity: hermSnap,
		KeepGoing:   opts.KeepGoing,
	}

	var pipeline []gates.Gate
	switch stage {
	case StagePlan:
		pipeline = []gates.Gate{
			&gates.ScopeGate{},
			&gates.StaticGate{},
		}
	case StageFinal:
		pipeline = buildFinalPipeline(c)
	default:
		v.DurationMS = time.Since(start).Milliseconds()
		v.Status = report.VerdictError
		v.Error = fmt.Sprintf("unsupported stage %q", stage)
		return v, v, errors.New(v.Error)
	}

	forceOpaque := false
	heldOutExecuted := false

	for _, g := range pipeline {
		if ctx.Err() != nil {
			v.DurationMS = time.Since(start).Milliseconds()
			v.Status = report.VerdictError
			v.Error = ctx.Err().Error()
			return v, v, ctx.Err()
		}

		// Enforce held_out query budget immediately before executing HeldOutGate.
		if g.Name() == contract.GateHeldOut && effectiveQueryLimit > 0 {
			alreadySeen, bErr := opts.Store.HasHeldOutQueryDiff(c.SHA256, baseSHA, taskID, diffHash)
			if bErr != nil {
				v.DurationMS = time.Since(start).Milliseconds()
				v.Status = report.VerdictError
				v.Error = fmt.Sprintf("check held_out query budget: %v", bErr)
				return v, v, bErr
			}
			if !alreadySeen {
				distinctCount, cErr := opts.Store.CountDistinctHeldOutQueries(c.SHA256, baseSHA, taskID)
				if cErr != nil {
					v.DurationMS = time.Since(start).Milliseconds()
					v.Status = report.VerdictError
					v.Error = fmt.Sprintf("count held_out query budget: %v", cErr)
					return v, v, cErr
				}
				if distinctCount >= effectiveQueryLimit {
					v.BudgetExceeded = true
					if c.Gates.HeldOut.EffectiveOnBudgetExceeded() == contract.BudgetActionOpaque {
						forceOpaque = true
					} else {
						v.DurationMS = time.Since(start).Milliseconds()
						v.Status = report.VerdictError
						v.Reason = ReasonHeldOutQueryBudgetExceeded
						v.Error = fmt.Sprintf("%s: distinct held_out queries (%d) reached limit (%d) for task %q",
							ReasonHeldOutQueryBudgetExceeded, distinctCount, effectiveQueryLimit, taskID)
						if opts.AuditLog != "" {
							_ = report.AppendAuditLog(opts.AuditLog, v)
						}
						pub := report.ApplyDisclosureWithOptions(v, disclosure, report.DisclosureOptions{
							HeldOutRuleAliases: c.Gates.HeldOut.RuleAliases(),
						})
						return v, pub, errors.New(v.Error)
					}
				}
			}
		}

		gr, gateErr := g.Run(ctx, ec)
		if gateErr != nil {
			v.DurationMS = time.Since(start).Milliseconds()
			v.Status = report.VerdictError
			v.Error = fmt.Sprintf("gate %s error: %v", g.Name(), gateErr)
			return v, v, gateErr
		}
		v.Gates = append(v.Gates, gr)
		if g.Name() == contract.GateHeldOut && gr.Status != gates.StatusSkipped {
			heldOutExecuted = true
		}
		if gr.Name == contract.GateMetrics && len(gr.Metrics) > 0 {
			v.Metrics = append([]gates.MetricResult(nil), gr.Metrics...)
		}
		if gr.Status == gates.StatusFail {
			v.Status = report.VerdictFail
			if !opts.KeepGoing {
				break
			}
		}
	}

	v.DurationMS = time.Since(start).Milliseconds()

	effectiveDisclosure := disclosure
	if forceOpaque && effectiveDisclosure != contract.DisclosureLadder {
		effectiveDisclosure = contract.DisclosureOpaque
	}

	// Persist held_out query & run Wiedmann micro-diff burst detection.
	if heldOutExecuted && opts.Store != nil && taskID != "" && !opts.BypassHeldOutBudget {
		filesJSON := canonicalDiffFilesJSON(parsedDiff)
		if err := opts.Store.RecordHeldOutQuery(store.HeldOutQuery{
			QueriedAt:      time.Now().UTC().Format(time.RFC3339),
			ContractSHA256: c.SHA256,
			BaseSHA:        baseSHA,
			TaskID:         taskID,
			DiffSHA256:     diffHash,
			FilesJSON:      filesJSON,
			NetLOC:         parsedDiff.NetLOC,
			VerdictStatus:  v.Status,
			Disclosure:     effectiveDisclosure,
		}); err != nil {
			v.Status = report.VerdictError
			v.Error = fmt.Sprintf("record held_out query: %v", err)
			return v, v, err
		}

		recent, err := opts.Store.RecentDistinctHeldOutQueries(c.SHA256, baseSHA, taskID, 5)
		if err != nil {
			v.Status = report.VerdictError
			v.Error = fmt.Sprintf("inspect recent held_out queries: %v", err)
			return v, v, err
		}
		if DetectMicroDiffProbing(recent) {
			v.ProbingSuspected = true
			if effectiveDisclosure != contract.DisclosureLadder {
				effectiveDisclosure = contract.DisclosureOpaque
			}
		}
	}

	// Build disclosure options (pseudonymized rule IDs + ladder high-water marks).
	discOpts := report.DisclosureOptions{
		HeldOutRuleAliases: c.Gates.HeldOut.RuleAliases(),
	}
	var highWaterBefore map[string]float64
	var minGains map[string]float64
	if effectiveDisclosure == contract.DisclosureLadder && len(v.Metrics) > 0 {
		minGains = make(map[string]float64, len(c.Gates.Metrics.Commands))
		for _, mc := range c.Gates.Metrics.Commands {
			minGains[mc.ID] = mc.MinGain
		}
		if opts.Store != nil && taskID != "" {
			hw, err := opts.Store.GetMetricHighWaters(c.SHA256, baseSHA, taskID)
			if err != nil {
				v.Status = report.VerdictError
				v.Error = fmt.Sprintf("read metric_high_water: %v", err)
				return v, v, err
			}
			highWaterBefore = hw
		}
		discOpts.MetricHighWater = highWaterBefore
		discOpts.MetricMinGains = minGains
	}

	if opts.AuditLog != "" {
		if err := report.AppendAuditLog(opts.AuditLog, v); err != nil {
			v.DurationMS = time.Since(start).Milliseconds()
			v.Status = report.VerdictError
			v.Error = fmt.Sprintf("write audit log: %v", err)
			return v, v, err
		}
	}

	publicVerdict := report.ApplyDisclosureWithOptions(v, effectiveDisclosure, discOpts)

	// Update metric_high_water after computing publicVerdict against prior high-water marks.
	if effectiveDisclosure == contract.DisclosureLadder && opts.Store != nil && taskID != "" && len(v.Metrics) > 0 {
		now := time.Now().UTC().Format(time.RFC3339)
		for _, m := range v.Metrics {
			if report.IsMetricLadderImproved(m, highWaterBefore, minGains[m.ID]) {
				if err := opts.Store.UpsertMetricHighWater(c.SHA256, baseSHA, taskID, m.ID, m.Candidate, now); err != nil {
					v.Status = report.VerdictError
					v.Error = fmt.Sprintf("update metric_high_water: %v", err)
					return v, v, err
				}
			}
		}
	}

	return v, publicVerdict, nil
}

// canonicalDiffFilesJSON returns a deterministically sorted JSON array of unique
// file paths touched by d.
func canonicalDiffFilesJSON(d *gitwt.Diff) string {
	if d == nil || len(d.Files) == 0 {
		return "[]"
	}
	seen := make(map[string]struct{}, len(d.Files))
	paths := make([]string, 0, len(d.Files))
	for _, f := range d.Files {
		p := f.PrimaryPath()
		if p == "" {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	raw, err := json.Marshal(paths)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

// DetectMicroDiffProbing implements the Wiedmann adaptive probing heuristic:
// given up to the 5 most recent distinct held_out queries (in chronological order),
// returns true if at least 4 distinct queries target the exact same file set with
// consecutive |net_loc_i - net_loc_{i-1}| <= 5.
func DetectMicroDiffProbing(recent []store.HeldOutQuery) bool {
	if len(recent) < 4 {
		return false
	}
	byFiles := make(map[string][]store.HeldOutQuery)
	for _, q := range recent {
		byFiles[q.FilesJSON] = append(byFiles[q.FilesJSON], q)
	}
	for _, grp := range byFiles {
		if len(grp) < 4 {
			continue
		}
		// Check any contiguous window of 4 queries in this file-set group.
		for start := 0; start+4 <= len(grp); start++ {
			micro := true
			for i := start + 1; i < start+4; i++ {
				diff := grp[i].NetLOC - grp[i-1].NetLOC
				if diff < 0 {
					diff = -diff
				}
				if diff > 5 {
					micro = false
					break
				}
			}
			if micro {
				return true
			}
		}
	}
	return false
}

func buildFinalPipeline(c *contract.Contract) []gates.Gate {
	pipeline := []gates.Gate{
		&gates.ScopeGate{},
		&gates.StaticGate{},
		&gates.FrozenGate{},
		&gates.HeldOutGate{},
	}
	if c != nil && c.Gates.Metrics.IsConfigured() {
		pipeline = append(pipeline, &gates.MetricsGate{})
	}
	pipeline = append(pipeline, &gates.HermeticityGate{})
	return pipeline
}

// validateHostPathOutsideRepo rejects any host-side file path (such as --db or --audit-log)
// that resolves inside canonicalRepo, including through symlinks.
func validateHostPathOutsideRepo(flagName, rawPath, canonicalRepo string) error {
	canonPath, err := contract.CanonicalPath(rawPath)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", flagName, err)
	}
	if contract.IsPathWithin(canonicalRepo, canonPath) {
		return fmt.Errorf("security violation: %s (%q) must reside outside repo (%q)", flagName, rawPath, canonicalRepo)
	}
	return nil
}

func runVerify(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	contractPath := fs.String("contract", "", "path to trammel.toml")
	authoritySocket := fs.String("authority-socket", "", "Unix socket of a running trammel authority serve daemon")
	diffPath := fs.String("diff", "", "path to unified diff file (or '-' for stdin)")
	branchRef := fs.String("branch", "", "candidate git branch/ref to diff against base_ref")
	worktreeDir := fs.String("worktree", "", "candidate working tree directory to diff against base_ref")
	repoOverride := fs.String("repo", "", "override repo path from contract")
	baseOverride := fs.String("base", "", "override base_ref from contract")
	stage := fs.String("stage", StageFinal, "verification stage: plan|final")
	disclosureFlag := fs.String("disclosure", "", "held-out disclosure level: opaque|summary|ladder|full")
	format := fs.String("format", "human", "output format: human|json")
	keepGoing := fs.Bool("keep-going", false, "continue running subsequent gates after a failure")
	auditLog := fs.String("audit-log", "", "host-side JSONL audit log path")
	dbPath := fs.String("db", "", "host-side SQLite database path")
	maxHeldOutQueries := fs.Int("max-held-out-queries", 0, "override maximum distinct held-out queries per task (>0)")
	sandboxFlag := fs.String("sandbox", "", "sandbox runner override: local|docker|podman|apple-container|openshell")
	model := fs.String("model", "", "provenance: model identifier")
	harness := fs.String("harness", "", "provenance: agent harness identifier")
	harnessVersion := fs.String("harness-version", "", "provenance: agent harness version")
	taskID := fs.String("task-id", "", "provenance: task identifier")
	label := fs.String("label", "", "provenance: optional run label")
	tokensIn := fs.Int("tokens-in", 0, "provenance: input token count")
	tokensOut := fs.Int("tokens-out", 0, "provenance: output token count")
	costUSD := fs.Float64("cost-usd", 0, "provenance: estimated run cost in USD")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if jsonMode {
				fmt.Fprint(stderr, flagErrBuf.String())
			}
			return ExitPass
		}
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	if *format == "json" {
		jsonMode = true
	}
	if fs.NArg() > 0 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("unexpected positional arguments: %v", fs.Args()))
	}
	if *stage != StagePlan && *stage != StageFinal {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--stage must be plan or final (got %q)", *stage))
	}
	if *format != "human" && *format != "json" {
		return emitError(false, stdout, stderr, fmt.Sprintf("--format must be human or json (got %q)", *format))
	}
	if *disclosureFlag != "" && !contract.ValidDisclosure(*disclosureFlag) {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--disclosure must be opaque, summary, ladder, or full (got %q)", *disclosureFlag))
	}
	if *maxHeldOutQueries < 0 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--max-held-out-queries cannot be negative (got %d)", *maxHeldOutQueries))
	}
	if *sandboxFlag != "" && !contract.ValidSandboxDriver(*sandboxFlag) {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--sandbox must be local, docker, podman, apple-container, or openshell (got %q)", *sandboxFlag))
	}
	if *tokensIn < 0 || *tokensOut < 0 || *costUSD < 0 {
		return emitError(jsonMode, stdout, stderr, "--tokens-in, --tokens-out, and --cost-usd cannot be negative")
	}

	inputCount := 0
	if *diffPath != "" {
		inputCount++
	}
	if *branchRef != "" {
		inputCount++
	}
	if *worktreeDir != "" {
		inputCount++
	}
	if inputCount != 1 {
		return emitError(jsonMode, stdout, stderr, "exactly one of --diff, --branch, or --worktree must be provided")
	}

	// Client-transparent proxy to `trammel authority serve` when --authority-socket is provided.
	if strings.TrimSpace(*authoritySocket) != "" {
		var rawDiff []byte
		var err error
		switch {
		case *diffPath != "":
			rawDiff, err = gitwt.ExtractDiffFromFile(*diffPath, stdin)
		case *branchRef != "":
			pubView, pErr := authority.PingInspect(ctx, *authoritySocket)
			if pErr != nil {
				return emitError(jsonMode, stdout, stderr, pErr.Error())
			}
			repoDir := *repoOverride
			if repoDir == "" {
				repoDir = pubView.Repo
			}
			baseRef := *baseOverride
			if baseRef == "" {
				baseRef = pubView.BaseRef
			}
			baseSHA, bErr := gitwt.ResolveRef(ctx, repoDir, baseRef)
			if bErr != nil {
				return emitError(jsonMode, stdout, stderr, bErr.Error())
			}
			rawDiff, err = gitwt.ExtractDiffFromBranch(ctx, repoDir, baseSHA, *branchRef)
		case *worktreeDir != "":
			pubView, pErr := authority.PingInspect(ctx, *authoritySocket)
			if pErr != nil {
				return emitError(jsonMode, stdout, stderr, pErr.Error())
			}
			baseRef := *baseOverride
			if baseRef == "" {
				baseRef = pubView.BaseRef
			}
			baseSHA, bErr := gitwt.ResolveRef(ctx, *worktreeDir, baseRef)
			if bErr != nil {
				return emitError(jsonMode, stdout, stderr, bErr.Error())
			}
			rawDiff, err = gitwt.ExtractDiffFromWorktree(ctx, *worktreeDir, baseSHA)
		}
		if err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}

		resp, err := authority.Call(ctx, *authoritySocket, authority.OpVerify, authority.VerifyParams{
			Diff:              string(rawDiff),
			Stage:             *stage,
			Disclosure:        *disclosureFlag,
			KeepGoing:         *keepGoing,
			MaxHeldOutQueries: *maxHeldOutQueries,
			TaskID:            *taskID,
			Model:             *model,
			Harness:           *harness,
			HarnessVersion:    *harnessVersion,
			Label:             *label,
			TokensIn:          *tokensIn,
			TokensOut:         *tokensOut,
			CostUSD:           *costUSD,
		})
		if err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		if len(resp.Payload) == 0 {
			return emitErrorWithReason(jsonMode, stdout, stderr, resp.Reason, resp.Error)
		}
		var pubV report.Verdict
		if err := json.Unmarshal(resp.Payload, &pubV); err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("decode authority verify verdict: %v", err))
		}
		if *format == "json" {
			data, err := report.FormatJSON(pubV)
			if err != nil {
				return emitError(true, stdout, stderr, fmt.Sprintf("format json: %v", err))
			}
			fmt.Fprintln(stdout, string(data))
		} else {
			if resp.ExitCode == ExitError {
				fmt.Fprintf(stderr, "error: %s\n", pubV.Error)
			} else {
				fmt.Fprint(stdout, report.FormatHuman(pubV))
			}
		}
		return resp.ExitCode
	}

	if *contractPath == "" {
		return emitError(jsonMode, stdout, stderr, "--contract or --authority-socket is required")
	}

	c, err := contract.Load(*contractPath, contract.LoadOptions{
		RepoOverride:    *repoOverride,
		BaseRefOverride: *baseOverride,
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	execRunner, err := runner.NewForContract(ctx, c, *sandboxFlag)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	if *auditLog != "" {
		if err := validateHostPathOutsideRepo("--audit-log", *auditLog, c.CanonicalRepo); err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
	}

	// Fail-closed validation for active held_out query budget before executing any diff/worktree.
	effectiveQueryLimit := c.Gates.HeldOut.MaxQueriesPerTask
	if *maxHeldOutQueries > 0 {
		effectiveQueryLimit = *maxHeldOutQueries
	}
	if *stage == StageFinal && effectiveQueryLimit > 0 && c.Gates.HeldOut.IsConfigured() {
		if *dbPath == "" || strings.TrimSpace(*taskID) == "" {
			return emitErrorWithReason(jsonMode, stdout, stderr,
				ReasonHeldOutBudgetRequiresDBAndTaskID,
				"held_out query budget is active; both --db and --task-id are required")
		}
	}

	var st *store.Store
	if *dbPath != "" {
		if err := validateHostPathOutsideRepo("--db", *dbPath, c.CanonicalRepo); err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		st, err = store.Open(*dbPath)
		if err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("open --db: %v", err))
		}
		defer func() {
			_ = st.Close()
		}()
	}

	// Extract raw diff from the selected source.
	var rawDiff []byte
	switch {
	case *diffPath != "":
		rawDiff, err = gitwt.ExtractDiffFromFile(*diffPath, stdin)
	case *branchRef != "":
		var baseSHA string
		baseSHA, err = gitwt.ResolveRef(ctx, c.CanonicalRepo, c.BaseRef)
		if err == nil {
			rawDiff, err = gitwt.ExtractDiffFromBranch(ctx, c.CanonicalRepo, baseSHA, *branchRef)
		}
	case *worktreeDir != "":
		var baseSHA string
		baseSHA, err = gitwt.ResolveRef(ctx, c.CanonicalRepo, c.BaseRef)
		if err == nil {
			rawDiff, err = gitwt.ExtractDiffFromWorktree(ctx, *worktreeDir, baseSHA)
		}
	}
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	disclosure := *disclosureFlag
	if disclosure == "" {
		disclosure = c.Gates.HeldOut.Disclosure
	}

	fullVerdict, publicVerdict, execErr := ExecuteVerifyWithPublic(ctx, VerifyOptions{
		Contract:          c,
		RawDiff:           rawDiff,
		Stage:             *stage,
		Disclosure:        disclosure,
		KeepGoing:         *keepGoing,
		AuditLog:          *auditLog,
		SandboxOverride:   *sandboxFlag,
		Runner:            execRunner,
		Store:             st,
		TaskID:            *taskID,
		MaxHeldOutQueries: *maxHeldOutQueries,
	})

	if st != nil {
		if _, err := st.RecordVerifyRun(fullVerdict, publicVerdict, store.Provenance{
			Model:          *model,
			Harness:        *harness,
			HarnessVersion: *harnessVersion,
			TaskID:         *taskID,
			Label:          *label,
			TokensIn:       *tokensIn,
			TokensOut:      *tokensOut,
			CostUSD:        *costUSD,
		}); err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("record run in --db: %v", err))
		}
		if fullVerdict.DiffSHA256 != "" {
			if err := st.PutRunDiff(fullVerdict.DiffSHA256, rawDiff); err != nil {
				return emitError(jsonMode, stdout, stderr, fmt.Sprintf("record run diff in --db: %v", err))
			}
		}
	}

	if *format == "json" {
		data, err := report.FormatJSON(publicVerdict)
		if err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("format json: %v", err))
		}
		fmt.Fprintln(stdout, string(data))
	} else {
		fmt.Fprint(stdout, report.FormatHuman(publicVerdict))
	}

	if execErr != nil || publicVerdict.Status == report.VerdictError {
		return ExitError
	}
	if publicVerdict.Status == report.VerdictFail {
		return ExitFail
	}
	return ExitPass
}
