package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dakoro/trammel/internal/authority"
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
  trammel mcp serve --readonly --authority-socket <path.sock> [--mcp-audit-log <host-jsonl>] [--transport stdio]
`)
}

func runMCPServe(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	readOnly := fs.Bool("readonly", false, "required explicit confirmation of read-only MCP server mode")
	contractPath := fs.String("contract", "", "path to trammel.toml (mutually exclusive with --authority-socket)")
	authoritySocket := fs.String("authority-socket", "", "Unix socket of a running trammel authority serve daemon (mutually exclusive with --contract and --db)")
	dbPath := fs.String("db", "", "optional host-side SQLite database path (opened strictly read-only; mutually exclusive with --authority-socket)")
	repoOverride := fs.String("repo", "", "override repo path from contract (direct --contract mode only)")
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

	hasContract := strings.TrimSpace(*contractPath) != ""
	hasAuthority := strings.TrimSpace(*authoritySocket) != ""
	hasDB := strings.TrimSpace(*dbPath) != ""
	hasRepo := strings.TrimSpace(*repoOverride) != ""

	if hasAuthority && (hasContract || hasDB) {
		fmt.Fprintln(stderr, "error: --authority-socket is mutually exclusive with --contract and --db")
		return ExitError
	}
	if hasAuthority && hasRepo {
		fmt.Fprintln(stderr, "error: --repo cannot be combined with --authority-socket")
		return ExitError
	}
	if !hasAuthority && !hasContract {
		fmt.Fprintln(stderr, "error: either --contract or --authority-socket is required")
		return ExitError
	}

	var srv *trammelmcp.Server
	if hasAuthority {
		authClient, err := authority.NewClient(*authoritySocket)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitError
		}
		preflightView, err := authClient.Inspect(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "error: authority preflight failed: %v\n", err)
			return ExitError
		}
		if *mcpAuditLog != "" {
			if strings.TrimSpace(preflightView.Repo) == "" {
				fmt.Fprintln(stderr, "error: security violation: authority inspect returned empty repo; cannot validate --mcp-audit-log")
				return ExitError
			}
			canonRepo, err := contract.CanonicalPath(preflightView.Repo)
			if err != nil {
				fmt.Fprintf(stderr, "error: resolve authority repo path: %v\n", err)
				return ExitError
			}
			if err := validateHostPathOutsideRepo("--mcp-audit-log", *mcpAuditLog, canonRepo); err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return ExitError
			}
		}
		srv, err = trammelmcp.NewServer(trammelmcp.Config{
			AuthorityClient:    authClient,
			AuthorityPreflight: &preflightView,
			Version:            Version,
			AuditLogPath:       *mcpAuditLog,
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: initialize mcp server: %v\n", err)
			return ExitError
		}
	} else {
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

		srv, err = trammelmcp.NewServer(trammelmcp.Config{
			Contract:     c,
			Store:        st,
			Version:      Version,
			AuditLogPath: *mcpAuditLog,
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: initialize mcp server: %v\n", err)
			return ExitError
		}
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
