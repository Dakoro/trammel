package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/dakoro/trammel/internal/attest"
	"github.com/dakoro/trammel/internal/contract"
)

func runKeygen(args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	outPrivate := fs.String("out-private", "", "host-side output path for PKCS#8 Ed25519 private key PEM (mode 0600)")
	outPublic := fs.String("out-public", "", "host-side output path for PKIX Ed25519 public key PEM (mode 0644)")
	repoDir := fs.String("repo", "", "optional repository directory to enforce host/repo separation against")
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
	if strings.TrimSpace(*outPrivate) == "" {
		return emitError(jsonMode, stdout, stderr, "--out-private is required")
	}
	if strings.TrimSpace(*outPublic) == "" {
		return emitError(jsonMode, stdout, stderr, "--out-public is required")
	}

	// Enforce physical host/repo separation on both key paths (including dangling symlinks).
	if strings.TrimSpace(*repoDir) != "" {
		canonRepo, err := contract.CanonicalPath(*repoDir)
		if err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("resolve --repo: %v", err))
		}
		if err := validateHostPathOutsideRepo("--out-private", *outPrivate, canonRepo); err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		if err := validateHostPathOutsideRepo("--out-public", *outPublic, canonRepo); err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
	}
	for _, check := range []struct {
		flagName string
		path     string
	}{
		{"--out-private", *outPrivate},
		{"--out-public", *outPublic},
	} {
		gitRoot, err := attest.FindEnclosingGitRepo(check.path)
		if err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("resolve %s: %v", check.flagName, err))
		}
		if gitRoot != "" {
			return emitError(jsonMode, stdout, stderr,
				fmt.Sprintf("security violation: %s (%q) must reside outside git repository (%q)", check.flagName, check.path, gitRoot))
		}
	}

	res, err := attest.GenerateKeyPair(*outPrivate, *outPublic)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
		}
	} else {
		fmt.Fprint(stdout, attest.FormatKeyPairHuman(res))
	}
	return ExitPass
}

func runReceipt(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	if len(args) == 0 {
		return emitError(jsonMode, stdout, stderr, "receipt subcommand required (usage: trammel receipt verify ...)")
	}
	switch args[0] {
	case "verify":
		return runReceiptVerify(ctx, args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, "Usage:\n  trammel receipt verify --receipt <path.intoto.json> --pub-key <host.pub.pem> [--repo <dir>] [--expect-commit <sha>] [--expect-contract-sha <sha>] [--format human|json]\n")
		return ExitPass
	default:
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("unknown receipt subcommand %q (expected: verify)", args[0]))
	}
}

func runReceiptVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("receipt verify", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	receiptPath := fs.String("receipt", "", "path to DSSE in-toto receipt (.intoto.json)")
	pubKeyPath := fs.String("pub-key", "", "path to PKIX Ed25519 public key PEM")
	repoDir := fs.String("repo", "", "optional git repository directory to verify commit existence")
	expectCommit := fs.String("expect-commit", "", "optional expected git commit SHA")
	expectContractSHA := fs.String("expect-contract-sha", "", "optional expected contract_sha256")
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

	res, exitCode := attest.VerifyReceipt(ctx, *receiptPath, *pubKeyPath, attest.VerifyOptions{
		RepoDir:           *repoDir,
		ExpectCommit:      *expectCommit,
		ExpectContractSHA: *expectContractSHA,
	})

	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
		}
		return exitCode
	}

	if exitCode == ExitError {
		fmt.Fprintf(stderr, "error: %s\n", res.Error)
		return exitCode
	}
	fmt.Fprint(stdout, attest.FormatVerifyHuman(res))
	return exitCode
}
