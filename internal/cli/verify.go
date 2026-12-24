package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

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
)

// VerifyOptions configures a programmatic or CLI verification run.
type VerifyOptions struct {
	Contract        *contract.Contract
	RawDiff         []byte
	BaseSHA         string // Optional pinned base commit SHA; resolved from Contract.BaseRef if empty.
	Stage           string
	Disclosure      string
	KeepGoing       bool
	AuditLog        string
	SandboxOverride string // Optional CLI --sandbox override (local|docker|openshell).
	Runner          runner.Runner
}

// ExecuteVerify runs the full verification pipeline in an ephemeral git worktree
// and returns the unfiltered Verdict alongside any infrastructure error.
func ExecuteVerify(ctx context.Context, opts VerifyOptions) (report.Verdict, error) {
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
			return v, rErr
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
		return v, err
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
			return v, err
		}
	}

	v := report.NewVerdict(c, stage, baseSHA, disclosure, parsedDiff)
	v.DiffSHA256 = diffHash

	wt, err := gitwt.CreateWorktree(ctx, c.CanonicalRepo, baseSHA)
	if err != nil {
		v.DurationMS = time.Since(start).Milliseconds()
		v.Status = report.VerdictError
		v.Error = err.Error()
		return v, err
	}
	defer func() {
		_ = wt.Close()
	}()

	if err := wt.ApplyDiff(ctx, opts.RawDiff); err != nil {
		v.DurationMS = time.Since(start).Milliseconds()
		v.Status = report.VerdictError
		v.Error = err.Error()
		return v, err
	}

	var hermSnap *gates.HermeticitySnapshot
	if stage == StageFinal {
		hermSnap, err = gates.CaptureHermeticitySnapshot(ctx, wt.Dir, c)
		if err != nil {
			v.DurationMS = time.Since(start).Milliseconds()
			v.Status = report.VerdictError
			v.Error = err.Error()
			return v, err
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
		return v, errors.New(v.Error)
	}

	for _, g := range pipeline {
		if ctx.Err() != nil {
			v.DurationMS = time.Since(start).Milliseconds()
			v.Status = report.VerdictError
			v.Error = ctx.Err().Error()
			return v, ctx.Err()
		}
		gr, gateErr := g.Run(ctx, ec)
		if gateErr != nil {
			v.DurationMS = time.Since(start).Milliseconds()
			v.Status = report.VerdictError
			v.Error = fmt.Sprintf("gate %s error: %v", g.Name(), gateErr)
			return v, gateErr
		}
		v.Gates = append(v.Gates, gr)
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

	if opts.AuditLog != "" {
		if err := report.AppendAuditLog(opts.AuditLog, v); err != nil {
			v.DurationMS = time.Since(start).Milliseconds()
			v.Status = report.VerdictError
			v.Error = fmt.Sprintf("write audit log: %v", err)
			return v, err
		}
	}

	return v, nil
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
	diffPath := fs.String("diff", "", "path to unified diff file (or '-' for stdin)")
	branchRef := fs.String("branch", "", "candidate git branch/ref to diff against base_ref")
	worktreeDir := fs.String("worktree", "", "candidate working tree directory to diff against base_ref")
	repoOverride := fs.String("repo", "", "override repo path from contract")
	baseOverride := fs.String("base", "", "override base_ref from contract")
	stage := fs.String("stage", StageFinal, "verification stage: plan|final")
	disclosureFlag := fs.String("disclosure", "", "held-out disclosure level: opaque|summary|full")
	format := fs.String("format", "human", "output format: human|json")
	keepGoing := fs.Bool("keep-going", false, "continue running subsequent gates after a failure")
	auditLog := fs.String("audit-log", "", "host-side JSONL audit log path")
	dbPath := fs.String("db", "", "host-side SQLite database path")
	sandboxFlag := fs.String("sandbox", "", "sandbox runner override: local|docker|openshell")
	model := fs.String("model", "", "provenance: model identifier")
	harness := fs.String("harness", "", "provenance: agent harness identifier")
	taskID := fs.String("task-id", "", "provenance: task identifier")
	label := fs.String("label", "", "provenance: optional run label")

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
	if *contractPath == "" {
		return emitError(jsonMode, stdout, stderr, "--contract is required")
	}
	if *stage != StagePlan && *stage != StageFinal {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--stage must be plan or final (got %q)", *stage))
	}
	if *format != "human" && *format != "json" {
		return emitError(false, stdout, stderr, fmt.Sprintf("--format must be human or json (got %q)", *format))
	}
	if *disclosureFlag != "" && !contract.ValidDisclosure(*disclosureFlag) {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--disclosure must be opaque, summary, or full (got %q)", *disclosureFlag))
	}
	if *sandboxFlag != "" && !contract.ValidSandboxDriver(*sandboxFlag) {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--sandbox must be local, docker, or openshell (got %q)", *sandboxFlag))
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

	fullVerdict, execErr := ExecuteVerify(ctx, VerifyOptions{
		Contract:        c,
		RawDiff:         rawDiff,
		Stage:           *stage,
		Disclosure:      disclosure,
		KeepGoing:       *keepGoing,
		AuditLog:        *auditLog,
		SandboxOverride: *sandboxFlag,
		Runner:          execRunner,
	})

	publicVerdict := report.ApplyDisclosure(fullVerdict, disclosure)

	if st != nil {
		if _, err := st.RecordVerifyRun(fullVerdict, publicVerdict, store.Provenance{
			Model:   *model,
			Harness: *harness,
			TaskID:  *taskID,
			Label:   *label,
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
