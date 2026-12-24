package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
)

func runPromote(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("promote", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	contractPath := fs.String("contract", "", "path to trammel.toml")
	diffPath := fs.String("diff", "", "path to unified diff file (or '-' for stdin)")
	branchRef := fs.String("branch", "", "candidate git branch/ref to promote")
	runID := fs.String("run-id", "", "verified run ID stored in --db")
	repoOverride := fs.String("repo", "", "override repo path from contract")
	targetBranch := fs.String("target-branch", "", "require this branch to be checked out (no implicit checkout)")
	expectBaseSHA := fs.String("expect-base-sha", "", "expected HEAD commit SHA (anti-TOCTOU precheck)")
	expectContractSHA := fs.String("expect-contract-sha", "", "expected contract_sha256 (anti-TOCTOU precheck)")
	dbPath := fs.String("db", "", "host-side SQLite database path")
	mode := fs.String("mode", promote.ModeCommit, "promotion mode: apply|commit|ff-merge")
	commitMessage := fs.String("commit-message", "", "commit message for --mode commit (defaults to 'trammel promote: <contract> (<diff_sha>)')")
	disclosureFlag := fs.String("disclosure", "", "held-out disclosure level: opaque|summary|full")
	sandboxFlag := fs.String("sandbox", "", "sandbox runner override: local|docker|openshell")
	dryRun := fs.Bool("dry-run", false, "run precheck, fresh verify, and lock checks without modifying the repository")
	format := fs.String("format", "human", "output format: human|json")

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
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--sandbox must be local, docker, or openshell (got %q)", *sandboxFlag))
	}

	res, exitCode := promote.Execute(ctx, promote.Options{
		ContractPath:      *contractPath,
		DiffPath:          *diffPath,
		BranchRef:         *branchRef,
		RunID:             *runID,
		RepoOverride:      *repoOverride,
		TargetBranch:      *targetBranch,
		ExpectBaseSHA:     *expectBaseSHA,
		ExpectContractSHA: *expectContractSHA,
		DBPath:            *dbPath,
		Mode:              *mode,
		CommitMessage:     *commitMessage,
		Disclosure:        *disclosureFlag,
		DryRun:            *dryRun,
		Stdin:             stdin,
		Verify: func(vctx context.Context, c *contract.Contract, rawDiff []byte, baseSHA, disclosure string) (report.Verdict, error) {
			return ExecuteVerify(vctx, VerifyOptions{
				Contract:        c,
				RawDiff:         rawDiff,
				BaseSHA:         baseSHA,
				Stage:           StageFinal,
				Disclosure:      disclosure,
				KeepGoing:       false,
				SandboxOverride: *sandboxFlag,
			})
		},
	})

	if *format == "json" {
		data, err := promote.FormatJSON(res)
		if err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("format json: %v", err))
		}
		fmt.Fprintln(stdout, string(data))
		return exitCode
	}

	if exitCode == ExitError {
		fmt.Fprintf(stderr, "error: %s\n", res.Error)
		return exitCode
	}
	fmt.Fprint(stdout, promote.FormatHuman(res))
	return exitCode
}
