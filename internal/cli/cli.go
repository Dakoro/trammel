package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/authority"
	"github.com/dakoro/trammel/internal/contract"
)

type jsonErrorPayload struct {
	SchemaVersion int    `json:"schema_version"`
	Status        string `json:"status"`
	Reason        string `json:"reason,omitempty"`
	Error         string `json:"error"`
	Timestamp     string `json:"timestamp"`
}

// wantsJSON inspects raw CLI arguments to detect `--format json` or `--format=json`
// even if flag parsing later fails or an error occurs before contract.Load.
func wantsJSON(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "--format=json" || a == "-format=json" {
			return true
		}
		if (a == "--format" || a == "-format") && i+1 < len(args) && args[i+1] == "json" {
			return true
		}
	}
	return false
}

// emitError outputs a structured JSON ERROR payload to stdout when jsonMode is true,
// or a plain error line to stderr otherwise, always returning ExitError (2).
func emitError(jsonMode bool, stdout, stderr io.Writer, msg string) int {
	return emitErrorWithReason(jsonMode, stdout, stderr, "", msg)
}

func emitErrorWithReason(jsonMode bool, stdout, stderr io.Writer, reason, msg string) int {
	cleanMsg := strings.TrimSpace(msg)
	if reason != "" && !strings.Contains(cleanMsg, reason) {
		cleanMsg = fmt.Sprintf("%s: %s", reason, cleanMsg)
	}
	if jsonMode {
		payload := jsonErrorPayload{
			SchemaVersion: contract.SchemaVersion1,
			Status:        "ERROR",
			Reason:        reason,
			Error:         cleanMsg,
			Timestamp:     time.Now().UTC().Format(time.RFC3339),
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		return ExitError
	}
	fmt.Fprintf(stderr, "error: %s\n", cleanMsg)
	return ExitError
}

const (
	ExitPass  = 0
	ExitFail  = 1
	ExitError = 2

	Version = "1.0.1"
)

// Run executes the trammel CLI with explicit streams and returns the process exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return ExitError
	}

	switch args[0] {
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(ctx, args[1:], stdout, stderr)
	case "verify":
		return runVerify(ctx, args[1:], stdin, stdout, stderr)
	case "canary":
		return runCanary(ctx, args[1:], stdout, stderr)
	case "dead-ends":
		return runDeadEnds(ctx, args[1:], stdin, stdout, stderr)
	case "compare":
		return runCompare(ctx, args[1:], stdin, stdout, stderr)
	case "blind-diff":
		return runBlindDiff(ctx, args[1:], stdout, stderr)
	case "score":
		return runScore(args[1:], stdout, stderr)
	case "promote":
		return runPromote(ctx, args[1:], stdin, stdout, stderr)
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "receipt":
		return runReceipt(ctx, args[1:], stdout, stderr)
	case "escalate":
		return runEscalate(ctx, args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(ctx, args[1:], stdout, stderr)
	case "authority":
		return runAuthority(ctx, args[1:], stdout, stderr)
	case "mcp":
		return runMCP(ctx, args[1:], stdin, stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "trammel v%s\n", Version)
		return ExitPass
	case "help", "-h", "--help":
		printUsage(stdout)
		return ExitPass
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return ExitError
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `trammel — deterministic out-of-sandbox judge for coding agents

Usage:
  trammel init [--out trammel.toml]
  trammel inspect (--contract <path> | --authority-socket <path.sock>) [--repo <dir>] [--base <ref>] [--format human|json]
  trammel verify (--contract <path> | --authority-socket <path.sock>) (--diff <file|-> | --branch <ref> | --worktree <dir>) [--sandbox local|docker|podman|apple-container|openshell] [options]
  trammel canary --contract <path> [--repo <dir>] [--base <ref>] [--sandbox local|docker|podman|apple-container|openshell] [--jobs N] [--only name,...] [--skip-baseline] [--no-progress] [--db <host-sqlite>] [--no-baseline-cache] [--format human|json]
  trammel dead-ends [--db <host-sqlite> | --authority-socket <path.sock>] [--format human|json] (list | show <id> | check | export) [options]
  trammel compare --contract <path> --db <host-sqlite> --candidate <spec> [...] [--replicates N] [--group-by-candidate] [--sandbox local|docker|podman|apple-container|openshell] [options]
  trammel compare --db <host-sqlite> --from-db (--contract <path> | --contract-sha <sha>) [--base-sha <sha>] [--task-id <id>] [--group-by-candidate] [--format human|json]
  trammel promote (--contract <path> | --authority-socket <path.sock>) (--diff <file|-> | --branch <ref> | --run-id <id>) [--repo <dir>] [--target-branch <branch>] [--expect-base-sha <sha>] [--expect-contract-sha <sha>] [--db <host-sqlite>] [--mode apply|commit|ff-merge] [--commit-message <msg>] [--sign-key <host.pem> --receipt-out <path.intoto.json>] [--disclosure opaque|summary|ladder|full] [--task-id <id>] [--max-held-out-queries <N>] [--audit-log <host-path>] [--sandbox local|docker|podman|apple-container|openshell] [--dry-run] [--format human|json]
  trammel keygen --out-private <host.pem> --out-public <host.pub.pem> [--repo <dir>] [--format human|json]
  trammel receipt verify --receipt <path.intoto.json> --pub-key <host.pub.pem> [--repo <dir>] [--expect-commit <sha>] [--expect-contract-sha <sha>] [--format human|json]
  trammel escalate (--contract <path> --out <host-escalations.jsonl> | --authority-socket <path.sock>) --reason <spec_conflict|insufficient_spec|env_defect> --evidence-file <path> [--repo <dir>] [--base <ref>] [--task-id <id>] [--model <m>] [--harness <h>] [--format human|json]
  trammel doctor [--contract <path>] [--db <host-sqlite>] [--repo <dir>] [--authority-socket <path.sock>] [--reconcile] [--format human|json]
  trammel authority serve --socket <path.sock> --contract <path> [--repo <dir>] [--base <ref>] [--db <host-sqlite>] [--audit-log <host-jsonl>] [--escalations-out <host-jsonl>] [--sign-key <host.pem>] [--allow-promote] [--allowed-uid <uids>] [--socket-mode 0660] [--max-diff-bytes 10485760] [--sandbox local|docker|podman|apple-container|openshell]
  trammel mcp serve --readonly (--contract <path> [--db <host-sqlite>] [--repo <dir>] | --authority-socket <path.sock>) [--mcp-audit-log <host-jsonl>] [--transport stdio]
  trammel blind-diff --repo <dir> --base <ref> --out <dir> --manifest <host-manifest.json> [--seed N] <cond:rep:ref_or_diff> ...
  trammel score --spec <prereg.json> --manifest <host-manifest.json> --results <graded.json> [--format human|json]

Exit codes:
  0  PASS (or all canaries caught / compare >=1 PASS / score PROMOTE|HOLD)
  1  FAIL (gate rejected / canary missed / known dead-end / compare 0 PASS / score REJECT)
  2  ERROR (invalid contract, security violation, ref/diff error, infrastructure error)
`)
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("out", "trammel.toml", "output path for generated contract")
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

	absOut, err := filepath.Abs(*outPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: resolve output path: %v\n", err)
		return ExitError
	}
	if _, err := os.Stat(absOut); err == nil {
		fmt.Fprintf(stderr, "error: %s already exists (refusing to overwrite)\n", *outPath)
		return ExitError
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
		fmt.Fprintf(stderr, "error: create parent directory: %v\n", err)
		return ExitError
	}
	if err := os.WriteFile(absOut, []byte(contract.DefaultTemplate), 0o644); err != nil {
		fmt.Fprintf(stderr, "error: write %s: %v\n", *outPath, err)
		return ExitError
	}
	fmt.Fprintf(stdout, "Wrote contract template to %s\n", *outPath)
	return ExitPass
}

func runInspect(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	contractPath := fs.String("contract", "", "path to trammel.toml")
	authoritySocket := fs.String("authority-socket", "", "Unix socket of a running trammel authority serve daemon")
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
	if *format != "human" && *format != "json" {
		return emitError(false, stdout, stderr, fmt.Sprintf("--format must be human or json (got %q)", *format))
	}

	var view contract.PublicInspection
	if strings.TrimSpace(*authoritySocket) != "" {
		v, err := authority.PingInspect(ctx, *authoritySocket)
		if err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		view = v
	} else {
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
		view = c.Inspect()
	}

	switch *format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(view); err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
		}
	default:
		fmt.Fprintf(stdout, "%s", view.FormatHuman())
	}
	return ExitPass
}
