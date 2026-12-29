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

	"github.com/dakoro/trammel/internal/authority"
	"github.com/dakoro/trammel/internal/escalate"
)

func runEscalate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("escalate", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	contractPath := fs.String("contract", "", "path to trammel.toml")
	authoritySocket := fs.String("authority-socket", "", "Unix socket of a running trammel authority serve daemon")
	reason := fs.String("reason", "", "escalation reason: spec_conflict|insufficient_spec|env_defect")
	evidenceFile := fs.String("evidence-file", "", "path to non-empty text evidence file (excerpt capped at 64 KiB)")
	outPath := fs.String("out", "", "host-side JSONL escalations output path (must reside outside repo)")
	repoOverride := fs.String("repo", "", "override repo path from contract")
	baseOverride := fs.String("base", "", "override base_ref from contract")
	taskID := fs.String("task-id", "", "provenance: task identifier")
	model := fs.String("model", "", "provenance: model identifier")
	harness := fs.String("harness", "", "provenance: agent harness identifier")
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

	var (
		summary escalate.Summary
		err     error
	)
	if strings.TrimSpace(*authoritySocket) != "" {
		if strings.TrimSpace(*reason) == "" {
			return emitError(jsonMode, stdout, stderr, "--reason is required")
		}
		if !escalate.ValidReason(*reason) {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--reason must be spec_conflict, insufficient_spec, or env_defect (got %q)", *reason))
		}
		if strings.TrimSpace(*evidenceFile) == "" {
			return emitError(jsonMode, stdout, stderr, "--evidence-file is required")
		}
		evSHA, evBytes, evExcerpt, evTrunc, rErr := escalate.ReadEvidenceFile(*evidenceFile)
		if rErr != nil {
			return emitError(jsonMode, stdout, stderr, rErr.Error())
		}
		resp, cErr := authority.Call(ctx, *authoritySocket, authority.OpEscalate, authority.EscalateParams{
			Reason:            *reason,
			BaseOverride:      *baseOverride,
			TaskID:            *taskID,
			Model:             *model,
			Harness:           *harness,
			EvidenceSHA256:    evSHA,
			EvidenceBytes:     evBytes,
			EvidenceTruncated: evTrunc,
			EvidenceExcerpt:   evExcerpt,
		})
		if cErr != nil {
			return emitError(jsonMode, stdout, stderr, cErr.Error())
		}
		if resp.ExitCode != ExitPass {
			return emitErrorWithReason(jsonMode, stdout, stderr, resp.Reason, resp.Error)
		}
		if uErr := json.Unmarshal(resp.Payload, &summary); uErr != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("decode authority escalate summary: %v", uErr))
		}
	} else {
		summary, err = escalate.Execute(ctx, escalate.Options{
			ContractPath: *contractPath,
			RepoOverride: *repoOverride,
			BaseOverride: *baseOverride,
			Reason:       *reason,
			EvidenceFile: *evidenceFile,
			OutPath:      *outPath,
			TaskID:       *taskID,
			Model:        *model,
			Harness:      *harness,
		})
		if err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
	}

	if *format == "json" {
		data, err := escalate.FormatJSON(summary)
		if err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("format json: %v", err))
		}
		fmt.Fprintln(stdout, string(data))
	} else {
		fmt.Fprint(stdout, escalate.FormatHuman(summary))
	}
	return ExitPass
}
