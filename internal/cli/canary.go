package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/dakoro/trammel/internal/canary"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/report"
)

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

	c, err := contract.Load(*contractPath, contract.LoadOptions{
		RepoOverride:    *repoOverride,
		BaseRefOverride: *baseOverride,
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	verifyFn := func(vctx context.Context, ct *contract.Contract, rawDiff []byte) (report.Verdict, error) {
		return ExecuteVerify(vctx, VerifyOptions{
			Contract:   ct,
			RawDiff:    rawDiff,
			Stage:      StageFinal,
			Disclosure: ct.Gates.HeldOut.Disclosure,
			KeepGoing:  false,
		})
	}

	rep, runErr := canary.Run(ctx, c, verifyFn)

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
