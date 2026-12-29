package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/dakoro/trammel/internal/doctor"
)

func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	contractPath := fs.String("contract", "", "optional path to trammel.toml")
	dbPath := fs.String("db", "", "optional host-side SQLite database path")
	repoOverride := fs.String("repo", "", "optional override repo path")
	authoritySocket := fs.String("authority-socket", "", "optional Unix socket path of a running trammel authority serve daemon")
	reconcile := fs.Bool("reconcile", false, "reconcile orphaned IN_FLIGHT promotions via Flock-protected promote.Reconcile")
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

	rep, exitCode := doctor.Run(ctx, doctor.Options{
		ContractPath:    *contractPath,
		DBPath:          *dbPath,
		RepoOverride:    *repoOverride,
		AuthoritySocket: *authoritySocket,
		Reconcile:       *reconcile,
	})

	if *format == "json" {
		data, err := doctor.FormatJSON(rep)
		if err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("format json: %v", err))
		}
		fmt.Fprintln(stdout, string(data))
		return exitCode
	}

	if exitCode == ExitError {
		fmt.Fprintf(stderr, "error: %s\n", rep.Error)
		return exitCode
	}
	fmt.Fprint(stdout, doctor.FormatHuman(rep))
	return exitCode
}
