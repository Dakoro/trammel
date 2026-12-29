package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/dakoro/trammel/internal/contract"
	trammelmcp "github.com/dakoro/trammel/internal/mcp"
	"github.com/dakoro/trammel/internal/store"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }

func runMCP(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: mcp requires a subcommand: serve")
		printMCPUsage(stderr)
		return ExitError
	}

	switch args[0] {
	case "serve":
		return runMCPServe(ctx, args[1:], stdin, stdout, stderr)
	case "help", "-h", "--help":
		printMCPUsage(stdout)
		return ExitPass
	default:
		fmt.Fprintf(stderr, "error: unknown mcp subcommand %q (expected serve)\n", args[0])
		printMCPUsage(stderr)
		return ExitError
	}
}

func printMCPUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  trammel mcp serve --readonly --contract <path> [--db <host-sqlite>] [--repo <dir>] [--mcp-audit-log <host-jsonl>] [--transport stdio]
`)
}

func runMCPServe(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	readOnly := fs.Bool("readonly", false, "required explicit confirmation of read-only MCP server mode")
	contractPath := fs.String("contract", "", "path to trammel.toml")
	dbPath := fs.String("db", "", "optional host-side SQLite database path (opened strictly read-only)")
	repoOverride := fs.String("repo", "", "override repo path from contract")
	mcpAuditLog := fs.String("mcp-audit-log", "", "optional host-side JSONL audit log path for MCP tool/resource invocations (must reside outside repo)")
	transport := fs.String("transport", "stdio", "MCP transport (only stdio is supported)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitPass
		}
		return ExitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments: %v\n", fs.Args())
		return ExitError
	}
	if !*readOnly {
		fmt.Fprintln(stderr, "error: --readonly is required for `trammel mcp serve`")
		return ExitError
	}
	if *transport != "stdio" {
		fmt.Fprintf(stderr, "error: unsupported --transport %q (only stdio is supported)\n", *transport)
		return ExitError
	}
	if *contractPath == "" {
		fmt.Fprintln(stderr, "error: --contract is required")
		return ExitError
	}

	c, err := contract.Load(*contractPath, contract.LoadOptions{
		RepoOverride: *repoOverride,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}

	if *mcpAuditLog != "" {
		if err := validateHostPathOutsideRepo("--mcp-audit-log", *mcpAuditLog, c.CanonicalRepo); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitError
		}
	}

	var st *store.Store
	if *dbPath != "" {
		if err := validateHostPathOutsideRepo("--db", *dbPath, c.CanonicalRepo); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitError
		}
		st, err = store.OpenReadOnly(*dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: open --db read-only: %v\n", err)
			return ExitError
		}
		defer func() {
			_ = st.Close()
		}()
	}

	srv, err := trammelmcp.NewServer(trammelmcp.Config{
		Contract:     c,
		Store:        st,
		Version:      Version,
		AuditLogPath: *mcpAuditLog,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: initialize mcp server: %v\n", err)
		return ExitError
	}

	var mcpTransport sdkmcp.Transport
	if stdin == os.Stdin && stdout == os.Stdout {
		mcpTransport = &sdkmcp.StdioTransport{}
	} else {
		mcpTransport = &sdkmcp.IOTransport{
			Reader: io.NopCloser(stdin),
			Writer: nopWriteCloser{Writer: stdout},
		}
	}

	if err := srv.Run(ctx, mcpTransport); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
			return ExitPass
		}
		fmt.Fprintf(stderr, "error: mcp server: %v\n", err)
		return ExitError
	}
	return ExitPass
}
