package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/dakoro/trammel/internal/compare"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/runner"
	"github.com/dakoro/trammel/internal/store"
)

type multiCandidateFlag struct {
	specs []compare.CandidateSpec
}

func (f *multiCandidateFlag) String() string {
	return fmt.Sprintf("%d candidate(s)", len(f.specs))
}

func (f *multiCandidateFlag) Set(raw string) error {
	spec, err := compare.ParseCandidateSpec(raw)
	if err != nil {
		return err
	}
	f.specs = append(f.specs, spec)
	return nil
}

func runCompare(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	contractPath := fs.String("contract", "", "path to trammel.toml (execute mode, or alternative to --contract-sha in --from-db mode)")
	dbPath := fs.String("db", "", "host-side SQLite database path")
	taskID := fs.String("task-id", "", "task identifier")
	var candidates multiCandidateFlag
	fs.Var(&candidates, "candidate", "candidate spec: label=<l>,model=<m>,harness=<h>,(diff=<path>|branch=<ref>)")
	repoOverride := fs.String("repo", "", "override repo path from contract")
	baseOverride := fs.String("base", "", "override base_ref from contract")
	disclosureFlag := fs.String("disclosure", "", "held-out disclosure level: opaque|summary|ladder|full")
	maxHeldOutQueries := fs.Int("max-held-out-queries", 0, "override maximum distinct held-out queries per task (>0)")
	auditLog := fs.String("audit-log", "", "host-side JSONL audit log path")
	sandboxFlag := fs.String("sandbox", "", "sandbox runner override: local|docker|podman|apple-container|openshell")
	jobs := fs.Int("jobs", defaultCanaryJobs(), "maximum number of concurrent candidate workers")
	replicates := fs.Int("replicates", 1, "number of replicate evaluations per candidate (execute mode, >= 1)")
	groupByCandidate := fs.Bool("group-by-candidate", false, "aggregate replicate statistics grouped by (label, model, harness)")
	tokensIn := fs.Int("tokens-in", 0, "default provenance: input token count per run")
	tokensOut := fs.Int("tokens-out", 0, "default provenance: output token count per run")
	costUSD := fs.Float64("cost-usd", 0, "default provenance: estimated cost in USD per run")
	harnessVersion := fs.String("harness-version", "", "default provenance: agent harness version")
	format := fs.String("format", "human", "output format: human|json")

	fromDB := fs.Bool("from-db", false, "rank previously recorded runs from --db without re-executing")
	contractSHA := fs.String("contract-sha", "", "filter by contract SHA-256 (--from-db mode)")
	baseSHAFilter := fs.String("base-sha", "", "filter by base commit SHA (--from-db mode)")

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
	if *format != "human" && *format != "json" {
		return emitError(false, stdout, stderr, fmt.Sprintf("--format must be human or json (got %q)", *format))
	}
	if *sandboxFlag != "" && !contract.ValidSandboxDriver(*sandboxFlag) {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--sandbox must be local, docker, podman, apple-container, or openshell (got %q)", *sandboxFlag))
	}
	if *dbPath == "" {
		return emitError(jsonMode, stdout, stderr, "--db is required")
	}
	if *replicates < 1 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--replicates must be >= 1 (got %d)", *replicates))
	}
	if *tokensIn < 0 || *tokensOut < 0 || *costUSD < 0 {
		return emitError(jsonMode, stdout, stderr, "--tokens-in, --tokens-out, and --cost-usd cannot be negative")
	}

	if *fromDB {
		if *replicates != 1 {
			return emitError(jsonMode, stdout, stderr, "--replicates cannot be used together with --from-db")
		}
		return runCompareFromDB(*dbPath, *contractPath, *repoOverride, *baseOverride, *contractSHA, *baseSHAFilter, *taskID, *groupByCandidate, *format, jsonMode, len(candidates.specs), stdout, stderr)
	}

	// Execute mode validation.
	if *contractPath == "" {
		return emitError(jsonMode, stdout, stderr, "--contract is required in execute mode (or use --from-db)")
	}
	if *jobs < 1 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--jobs must be >= 1 (got %d)", *jobs))
	}
	if *disclosureFlag != "" && !contract.ValidDisclosure(*disclosureFlag) {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--disclosure must be opaque, summary, ladder, or full (got %q)", *disclosureFlag))
	}
	if *maxHeldOutQueries < 0 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--max-held-out-queries cannot be negative (got %d)", *maxHeldOutQueries))
	}
	if err := compare.ValidateCandidates(candidates.specs); err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	c, err := contract.Load(*contractPath, contract.LoadOptions{
		RepoOverride:    *repoOverride,
		BaseRefOverride: *baseOverride,
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	if err := validateHostPathOutsideRepo("--db", *dbPath, c.CanonicalRepo); err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	if *auditLog != "" {
		if err := validateHostPathOutsideRepo("--audit-log", *auditLog, c.CanonicalRepo); err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
	}

	effectiveQueryLimit := c.Gates.HeldOut.MaxQueriesPerTask
	if *maxHeldOutQueries > 0 {
		effectiveQueryLimit = *maxHeldOutQueries
	}
	if effectiveQueryLimit > 0 && c.Gates.HeldOut.IsConfigured() && strings.TrimSpace(*taskID) == "" {
		return emitErrorWithReason(jsonMode, stdout, stderr,
			ReasonHeldOutBudgetRequiresDBAndTaskID,
			"held_out query budget is active; both --db and --task-id are required")
	}

	execRunner, err := runner.NewForContract(ctx, c, *sandboxFlag)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	baseSHA, err := gitwt.ResolveRef(ctx, c.CanonicalRepo, c.BaseRef)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	// Extract all candidate diffs upfront against the exact same pinned baseSHA.
	rawDiffs := make([][]byte, len(candidates.specs))
	for i, cand := range candidates.specs {
		var raw []byte
		if cand.DiffPath != "" {
			raw, err = gitwt.ExtractDiffFromFile(cand.DiffPath, stdin)
		} else {
			raw, err = gitwt.ExtractDiffFromBranch(ctx, c.CanonicalRepo, baseSHA, cand.Branch)
		}
		if err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("candidate %q: %v", cand.Label, err))
		}
		rawDiffs[i] = raw
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("open --db: %v", err))
	}
	defer func() {
		_ = st.Close()
	}()

	disclosure := *disclosureFlag
	if disclosure == "" {
		disclosure = c.Gates.HeldOut.Disclosure
	}
	if disclosure == "" {
		disclosure = contract.DisclosureSummary
	}

	type workItem struct {
		candIdx int
		repIdx  int
	}
	totalWork := len(candidates.specs) * *replicates
	work := make([]workItem, 0, totalWork)
	for i := range candidates.specs {
		for r := 0; r < *replicates; r++ {
			work = append(work, workItem{candIdx: i, repIdx: r})
		}
	}

	effectiveJobs := *jobs
	if len(c.Gates.Hermeticity.ForbidHostPaths) > 0 && effectiveJobs > 1 {
		effectiveJobs = 1
		if !jsonMode {
			fmt.Fprintf(stderr, "note: gates.hermeticity.forbid_host_paths is configured; forcing --jobs=1\n")
		}
	}
	// Serialize candidate execution when stateful budget, probing detection, or
	// ladder high-water tracking is active so SQLite state updates are deterministic.
	if (effectiveQueryLimit > 0 || disclosure == contract.DisclosureLadder || (strings.TrimSpace(*taskID) != "" && c.Gates.HeldOut.IsConfigured())) && effectiveJobs > 1 {
		effectiveJobs = 1
	}
	if effectiveJobs > len(work) {
		effectiveJobs = len(work)
	}

	type candOutcome struct {
		fullVerdict   report.Verdict
		publicVerdict report.Verdict
		execErr       error
	}
	outcomes := make([]candOutcome, len(work))

	idxCh := make(chan int, len(work))
	for i := range work {
		idxCh <- i
	}
	close(idxCh)

	var wg sync.WaitGroup
	for w := 0; w < effectiveJobs; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range idxCh {
				item := work[idx]
				fullV, pubV, execErr := ExecuteVerifyWithPublic(ctx, VerifyOptions{
					Contract:          c,
					RawDiff:           rawDiffs[item.candIdx],
					BaseSHA:           baseSHA,
					Stage:             StageFinal,
					Disclosure:        disclosure,
					KeepGoing:         false,
					AuditLog:          *auditLog,
					SandboxOverride:   *sandboxFlag,
					Runner:            execRunner,
					Store:             st,
					TaskID:            *taskID,
					MaxHeldOutQueries: *maxHeldOutQueries,
				})
				outcomes[idx] = candOutcome{
					fullVerdict:   fullV,
					publicVerdict: pubV,
					execErr:       execErr,
				}
			}
		}()
	}
	wg.Wait()

	// If any candidate was hard-blocked by held_out query budget, fail closed with exit_code=2.
	for _, o := range outcomes {
		if o.fullVerdict.Reason == ReasonHeldOutQueryBudgetExceeded {
			return emitErrorWithReason(jsonMode, stdout, stderr, ReasonHeldOutQueryBudgetExceeded, o.fullVerdict.Error)
		}
	}

	// Persist every run and dead-end deterministically in declaration order.
	entries := make([]compare.Entry, len(work))
	for i, item := range work {
		cand := candidates.specs[item.candIdx]
		hVer := cand.HarnessVersion
		if hVer == "" {
			hVer = *harnessVersion
		}
		tIn := cand.TokensIn
		if tIn == 0 {
			tIn = *tokensIn
		}
		tOut := cand.TokensOut
		if tOut == 0 {
			tOut = *tokensOut
		}
		cost := cand.CostUSD
		if cost == 0 {
			cost = *costUSD
		}
		prov := store.Provenance{
			Model:          cand.Model,
			Harness:        cand.Harness,
			HarnessVersion: hVer,
			TaskID:         *taskID,
			Label:          cand.Label,
			TokensIn:       tIn,
			TokensOut:      tOut,
			CostUSD:        cost,
		}
		runID, err := st.RecordCommandRun("compare", outcomes[i].fullVerdict, outcomes[i].publicVerdict, prov)
		if err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("record candidate %q in --db: %v", cand.Label, err))
		}
		if outcomes[i].fullVerdict.DiffSHA256 != "" {
			if err := st.PutRunDiff(outcomes[i].fullVerdict.DiffSHA256, rawDiffs[item.candIdx]); err != nil {
				return emitError(jsonMode, stdout, stderr, fmt.Sprintf("record candidate %q diff in --db: %v", cand.Label, err))
			}
		}
		entries[i] = compare.EntryFromPublicVerdict(runID, prov, outcomes[i].publicVerdict)
	}

	repReplicates := 0
	if *replicates > 1 {
		repReplicates = *replicates
	}
	rep := compare.BuildReport(compare.Report{
		Mode:               compare.ModeExecute,
		ContractName:       c.Name,
		ContractSHA256:     c.SHA256,
		BaseRef:            c.BaseRef,
		BaseSHA:            baseSHA,
		TaskID:             *taskID,
		Disclosure:         disclosure,
		Replicates:         repReplicates,
		GroupedByCandidate: *groupByCandidate || *replicates > 1,
		Entries:            entries,
	})

	return emitCompareReport(rep, *format, stdout, stderr)
}

func runCompareFromDB(dbPath, contractPath, repoOverride, baseOverride, contractSHA, baseSHA, taskID string, groupByCandidate bool, format string, jsonMode bool, candCount int, stdout, stderr io.Writer) int {
	if candCount > 0 {
		return emitError(jsonMode, stdout, stderr, "--candidate cannot be used together with --from-db")
	}
	if contractPath != "" && contractSHA != "" {
		return emitError(jsonMode, stdout, stderr, "--contract and --contract-sha are mutually exclusive with --from-db")
	}
	if contractPath == "" && contractSHA == "" {
		return emitError(jsonMode, stdout, stderr, "either --contract or --contract-sha is required with --from-db")
	}

	contractName := ""
	baseRef := ""
	if contractPath != "" {
		c, err := contract.Load(contractPath, contract.LoadOptions{
			RepoOverride:    repoOverride,
			BaseRefOverride: baseOverride,
		})
		if err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		if err := validateHostPathOutsideRepo("--db", dbPath, c.CanonicalRepo); err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		contractSHA = c.SHA256
		contractName = c.Name
		baseRef = c.BaseRef
	}

	st, err := store.Open(dbPath)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("open --db: %v", err))
	}
	defer func() {
		_ = st.Close()
	}()

	runs, err := st.ListRuns(store.RunFilter{
		ContractSHA: contractSHA,
		BaseSHA:     baseSHA,
		TaskID:      taskID,
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	entries := make([]compare.Entry, len(runs))
	resolvedBaseSHA := baseSHA
	for i, rec := range runs {
		if contractName == "" {
			contractName = rec.ContractName
		}
		if baseRef == "" {
			baseRef = rec.BaseRef
		}
		if resolvedBaseSHA == "" {
			resolvedBaseSHA = rec.BaseSHA
		}
		entries[i] = compare.EntryFromRunRecord(rec)
	}

	rep := compare.BuildReport(compare.Report{
		Mode:               compare.ModeFromDB,
		ContractName:       contractName,
		ContractSHA256:     contractSHA,
		BaseRef:            baseRef,
		BaseSHA:            resolvedBaseSHA,
		TaskID:             taskID,
		GroupedByCandidate: groupByCandidate,
		Entries:            entries,
	})

	return emitCompareReport(rep, format, stdout, stderr)
}

func emitCompareReport(rep compare.Report, format string, stdout, stderr io.Writer) int {
	if format == "json" {
		data, err := compare.FormatJSON(rep)
		if err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("format json: %v", err))
		}
		fmt.Fprintln(stdout, string(data))
	} else {
		fmt.Fprint(stdout, compare.FormatHuman(rep))
	}

	if rep.PassCount > 0 {
		return ExitPass
	}
	return ExitFail
}
