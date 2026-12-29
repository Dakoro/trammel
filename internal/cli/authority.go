package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/dakoro/trammel/internal/authority"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/runner"
	"github.com/dakoro/trammel/internal/store"
)

func runAuthority(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	if len(args) == 0 {
		return emitError(jsonMode, stdout, stderr, "authority subcommand required (usage: trammel authority serve ...)")
	}
	switch args[0] {
	case "serve":
		return runAuthorityServe(ctx, args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, `Usage:
  trammel authority serve --socket <path.sock> --contract <path> [--repo <dir>] [--base <ref>] [--db <host-sqlite>] [--audit-log <host-jsonl>] [--escalations-out <host-jsonl>] [--sign-key <host-ed25519.pem>] [--allow-promote] [--allowed-uid <uid>[,<uid>...]] [--socket-mode 0660] [--max-diff-bytes 10485760] [--sandbox local|docker|podman|apple-container|openshell]
`)
		return ExitPass
	default:
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("unknown authority subcommand %q (expected: serve)", args[0]))
	}
}

func runAuthorityServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("authority serve", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	socketPath := fs.String("socket", "", "host-side Unix domain socket path (must reside outside repo)")
	contractPath := fs.String("contract", "", "path to trammel.toml")
	repoOverride := fs.String("repo", "", "override repo path from contract")
	baseOverride := fs.String("base", "", "override base_ref from contract")
	dbPath := fs.String("db", "", "host-side SQLite database path")
	auditLog := fs.String("audit-log", "", "host-side JSONL audit log path")
	escalationsOut := fs.String("escalations-out", "", "host-side JSONL escalations output path")
	signKey := fs.String("sign-key", "", "host-side PKCS#8 Ed25519 private key PEM for signing promote receipts")
	allowPromote := fs.Bool("allow-promote", false, "explicitly enable promote over the authority socket (disabled by default)")
	allowedUIDFlag := fs.String("allowed-uid", "", "comma-separated list of authorized client OS UIDs (defaults to current EUID)")
	socketModeFlag := fs.String("socket-mode", "0660", "octal Unix socket file permissions (default 0660; world-writable forbidden)")
	maxDiffBytes := fs.Int64("max-diff-bytes", authority.DefaultMaxDiffBytes, "maximum request diff size in bytes")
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
	if fs.NArg() > 0 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("unexpected positional arguments: %v", fs.Args()))
	}

	allowedUIDs, err := parseAllowedUIDs(*allowedUIDFlag)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	sockMode, err := parseSocketMode(*socketModeFlag)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	if *maxDiffBytes <= 0 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--max-diff-bytes must be positive (got %d)", *maxDiffBytes))
	}

	srv, err := authority.NewServer(ctx, authority.ServerConfig{
		SocketPath:      *socketPath,
		ContractPath:    *contractPath,
		RepoOverride:    *repoOverride,
		BaseOverride:    *baseOverride,
		DBPath:          *dbPath,
		AuditLogPath:    *auditLog,
		EscalationsOut:  *escalationsOut,
		SignKeyPath:     *signKey,
		AllowPromote:    *allowPromote,
		AllowedUIDs:     allowedUIDs,
		SocketMode:      sockMode,
		MaxDiffBytes:    *maxDiffBytes,
		SandboxOverride: *sandboxFlag,
		TrammelVersion:  Version,
		Stderr:          stderr,
		VerifyFunc: func(vctx context.Context, c *contract.Contract, rawDiff []byte, baseSHA, stage, disclosure string, keepGoing bool, st *store.Store, taskID string, maxQueries int, aLog, sbOverride string, r runner.Runner) (report.Verdict, report.Verdict, error) {
			return ExecuteVerifyWithPublic(vctx, VerifyOptions{
				Contract:          c,
				RawDiff:           rawDiff,
				BaseSHA:           baseSHA,
				Stage:             stage,
				Disclosure:        disclosure,
				KeepGoing:         keepGoing,
				AuditLog:          aLog,
				SandboxOverride:   sbOverride,
				Runner:            r,
				Store:             st,
				TaskID:            taskID,
				MaxHeldOutQueries: maxQueries,
			})
		},
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	if err := srv.Start(); err != nil {
		_ = srv.Close()
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	fmt.Fprintf(stderr, "trammel authority v%s listening on %s (euid=%d)\n", Version, srv.SocketPath(), os.Geteuid())
	if err := srv.Serve(ctx); err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	return ExitPass
}

func parseAllowedUIDs(raw string) ([]uint32, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("invalid --allowed-uid %q: empty UID entry", raw)
		}
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid --allowed-uid entry %q: must be a non-negative integer", p)
		}
		out = append(out, uint32(v))
	}
	return out, nil
}

func parseSocketMode(raw string) (os.FileMode, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return authority.DefaultSocketMode, nil
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o777 {
		return 0, fmt.Errorf("invalid --socket-mode %q: expected octal permissions (e.g. 0660)", raw)
	}
	mode := os.FileMode(v)
	if mode&0o002 != 0 {
		return 0, fmt.Errorf("security violation: --socket-mode %04o is world-writable (forbidden)", mode)
	}
	return mode, nil
}
