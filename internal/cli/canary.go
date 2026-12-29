package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"

	"github.com/dakoro/trammel/internal/canary"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/runner"
	"github.com/dakoro/trammel/internal/store"
)

type multiCanaryFilter struct {
	values []string
}

func (f *multiCanaryFilter) String() string {
	return strings.Join(f.values, ",")
}

func (f *multiCanaryFilter) Set(raw string) error {
	parts := strings.Split(raw, ",")
	for _, p := range parts {
		name := strings.TrimSpace(p)
		if name == "" {
			return fmt.Errorf("empty canary name in --only %q", raw)
		}
		f.values = append(f.values, name)
	}
	return nil
}

func defaultCanaryJobs() int {
	n := runtime.NumCPU()
	if n < 1 {
		return 1
	}
	if n > 4 {
		return 4
	}
	return n
}

func runCanary(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("canary", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	contractPath := fs.String("contract", "", "path to trammel.toml")
	repoOverride := fs.String("repo", "", "override repo path from contract")
	baseOverride := fs.String("base", "", "override base_ref from contract")
	format := fs.String("format", "human", "output format: human|json")
	jobs := fs.Int("jobs", defaultCanaryJobs(), "maximum number of concurrent canary workers")
	var onlyFilter multiCanaryFilter
	fs.Var(&onlyFilter, "only", "comma-separated or repeated canary name(s) to run")
	skipBaseline := fs.Bool("skip-baseline", false, "skip empty-diff baseline check (reported as SKIPPED)")
	noProgress := fs.Bool("no-progress", false, "disable incremental progress lines on stderr in human mode")
	dbPath := fs.String("db", "", "host-side SQLite database path for baseline caching")
	noBaselineCache := fs.Bool("no-baseline-cache", false, "bypass cached baseline and re-execute baseline check")
	sandboxFlag := fs.String("sandbox", "", "sandbox runner override: local|docker|podman|apple-container|openshell")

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
	if *format != "human" && *format != "json" {
		return emitError(false, stdout, stderr, fmt.Sprintf("--format must be human or json (got %q)", *format))
	}
	if *jobs < 1 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--jobs must be >= 1 (got %d)", *jobs))
	}
	if *sandboxFlag != "" && !contract.ValidSandboxDriver(*sandboxFlag) {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--sandbox must be local, docker, podman, apple-container, or openshell (got %q)", *sandboxFlag))
	}

	c, err := contract.Load(*contractPath, contract.LoadOptions{
		RepoOverride:    *repoOverride,
		BaseRefOverride: *baseOverride,
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	if _, err := canary.SelectCanaries(c.Canaries, onlyFilter.values); err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	execRunner, err := runner.NewForContract(ctx, c, *sandboxFlag)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	var baselineCache canary.BaselineCache
	if *dbPath != "" {
		if err := validateHostPathOutsideRepo("--db", *dbPath, c.CanonicalRepo); err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		st, err := store.Open(*dbPath)
		if err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("open --db: %v", err))
		}
		defer func() {
			_ = st.Close()
		}()
		baselineCache = st
	}

	effectiveJobs := *jobs
	if len(c.Gates.Hermeticity.ForbidHostPaths) > 0 && effectiveJobs > 1 {
		effectiveJobs = 1
		if !jsonMode {
			fmt.Fprintf(stderr, "note: gates.hermeticity.forbid_host_paths is configured; forcing --jobs=1\n")
		}
	}

	var stderrMu sync.Mutex
	var onProgress func(canary.ProgressEvent)
	if !jsonMode && !*noProgress {
		onProgress = func(ev canary.ProgressEvent) {
			stderrMu.Lock()
			fmt.Fprintf(stderr, "[canary %d/%d] [%s] %s (%dms)\n",
				ev.Completed, ev.Total, ev.Status, ev.Name, ev.DurationMS)
			stderrMu.Unlock()
		}
	}

	verifyFn := func(vctx context.Context, ct *contract.Contract, rawDiff []byte) (report.Verdict, error) {
		return ExecuteVerify(vctx, VerifyOptions{
			Contract:            ct,
			RawDiff:             rawDiff,
			Stage:               StageFinal,
			Disclosure:          ct.Gates.HeldOut.Disclosure,
			KeepGoing:           false,
			SandboxOverride:     *sandboxFlag,
			Runner:              execRunner,
			BypassHeldOutBudget: true,
		})
	}

	rep, runErr := canary.RunWithOptions(ctx, c, verifyFn, canary.Options{
		Jobs:            effectiveJobs,
		Only:            onlyFilter.values,
		SkipBaseline:    *skipBaseline,
		BaselineCache:   baselineCache,
		NoBaselineCache: *noBaselineCache,
		OnProgress:      onProgress,
	})

	if *format == "json" {
		data, err := canary.FormatJSON(rep)
		if err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("format json: %v", err))
		}
		fmt.Fprintln(stdout, string(data))
	} else {
		fmt.Fprint(stdout, canary.FormatHuman(rep))
	}

	if runErr != nil || rep.Status == canary.StatusError {
		return ExitError
	}
	if rep.Status == canary.StatusFail {
		return ExitFail
	}
	return ExitPass
}
