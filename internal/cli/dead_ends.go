package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/authority"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
)

type deadEndListJSON struct {
	SchemaVersion int             `json:"schema_version"`
	Count         int             `json:"count"`
	DeadEnds      []store.DeadEnd `json:"dead_ends"`
}

type deadEndExportJSON struct {
	SchemaVersion int                     `json:"schema_version"`
	Count         int                     `json:"count"`
	DeadEnds      []store.ExportedDeadEnd `json:"dead_ends"`
}

type deadEndShowJSON struct {
	SchemaVersion int           `json:"schema_version"`
	DeadEnd       store.DeadEnd `json:"dead_end"`
}

type deadEndCheckJSON struct {
	SchemaVersion  int            `json:"schema_version"`
	Status         string         `json:"status"`
	Matched        bool           `json:"matched"`
	ContractSHA256 string         `json:"contract_sha256"`
	BaseSHA        string         `json:"base_sha"`
	DiffSHA256     string         `json:"diff_sha256"`
	DeadEnd        *store.DeadEnd `json:"dead_end,omitempty"`
}

func runDeadEnds(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)

	fs := flag.NewFlagSet("dead-ends", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	parentDB := fs.String("db", "", "host-side SQLite database path")
	parentSock := fs.String("authority-socket", "", "Unix socket of a running trammel authority serve daemon")
	parentFormat := fs.String("format", "", "output format")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if !jsonMode {
				printDeadEndsUsage(stdout)
			} else {
				printDeadEndsUsage(stderr)
			}
			return ExitPass
		}
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return emitError(jsonMode, stdout, stderr, "dead-ends requires a subcommand: list, show, check, or export")
	}

	subcmd := rest[0]
	subArgs := rest[1:]

	switch subcmd {
	case "list":
		return runDeadEndsList(ctx, subArgs, *parentDB, *parentSock, *parentFormat, jsonMode, stdout, stderr)
	case "show":
		return runDeadEndsShow(subArgs, *parentDB, *parentFormat, jsonMode, stdout, stderr)
	case "check":
		return runDeadEndsCheck(ctx, subArgs, *parentDB, *parentSock, *parentFormat, jsonMode, stdin, stdout, stderr)
	case "export":
		return runDeadEndsExport(ctx, subArgs, *parentDB, *parentSock, *parentFormat, jsonMode, stdout, stderr)
	case "help", "-h", "--help":
		printDeadEndsUsage(stdout)
		return ExitPass
	default:
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("unknown dead-ends subcommand %q (expected list, show, check, or export)", subcmd))
	}
}

func printDeadEndsUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  trammel dead-ends [--db <host-sqlite>] [--format human|json] <subcommand> [options]

Subcommands:
  list   [--db <path>] [--contract-sha <sha>] [--base-sha <sha>] [--since <dur|RFC3339>] [--model <m>] [--harness <h>] [--gate <g>] [--task-id <t>] [--limit 50] [--format human|json]
  show   [--db <path>] [--format human|json] <id>
  check  [--db <path>] --contract <path> --diff <file|-> [--repo <dir>] [--base <ref>] [--format human|json]
  export [--db <path>] [--contract-sha <sha>] [--base-sha <sha>] [--since <dur|RFC3339>] [--task-id <t>] [--format json|markdown]
`)
}

func runDeadEndsList(ctx context.Context, args []string, parentDB, parentSock, parentFormat string, jsonMode bool, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dead-ends list", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	defaultFmt := parentFormat
	if defaultFmt == "" {
		defaultFmt = "human"
	}

	dbPath := fs.String("db", parentDB, "host-side SQLite database path")
	authoritySocket := fs.String("authority-socket", parentSock, "Unix socket of a running trammel authority serve daemon")
	format := fs.String("format", defaultFmt, "output format: human|json")
	contractSHA := fs.String("contract-sha", "", "filter by contract SHA-256")
	baseSHA := fs.String("base-sha", "", "filter by base commit SHA")
	since := fs.String("since", "", "filter dead-ends seen since duration (e.g. 24h, 7d) or RFC3339 timestamp")
	model := fs.String("model", "", "filter by model")
	harness := fs.String("harness", "", "filter by harness")
	gate := fs.String("gate", "", "filter by failed gate")
	taskID := fs.String("task-id", "", "filter by task ID")
	limit := fs.Int("limit", 50, "maximum number of dead-ends to return")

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
	if *limit < 1 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--limit must be >= 1 (got %d)", *limit))
	}

	if strings.TrimSpace(*authoritySocket) != "" {
		resp, err := authority.Call(ctx, *authoritySocket, authority.OpDeadEndsList, authority.DeadEndsListParams{
			ContractSHA: *contractSHA,
			BaseSHA:     *baseSHA,
			Since:       *since,
			Model:       *model,
			Harness:     *harness,
			Gate:        *gate,
			TaskID:      *taskID,
			Limit:       *limit,
		})
		if err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		if resp.ExitCode != ExitPass {
			return emitErrorWithReason(jsonMode, stdout, stderr, resp.Reason, resp.Error)
		}
		var payload authority.DeadEndsListPayload
		if err := json.Unmarshal(resp.Payload, &payload); err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("decode authority dead-ends list: %v", err))
		}
		if *format == "json" {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(payload); err != nil {
				return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
			}
			return ExitPass
		}
		if len(payload.DeadEnds) == 0 {
			fmt.Fprintln(stdout, "No dead-ends recorded.")
			return ExitPass
		}
		for _, de := range payload.DeadEnds {
			fmt.Fprintf(stdout, "#%d  %s  [gate=%s rule=%s code=%s occ=%d diff=%s]\n",
				de.ID, de.LastSeenAt, de.FailedGate, de.RuleID, de.ErrorCode, de.Occurrences, shortHash(de.DiffSHA256))
		}
		return ExitPass
	}

	if *dbPath == "" {
		return emitError(jsonMode, stdout, stderr, "--db or --authority-socket is required")
	}
	sinceCutoff, err := store.ParseSinceFilter(*since, time.Now())
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("open --db: %v", err))
	}
	defer func() {
		_ = st.Close()
	}()

	items, err := st.ListDeadEnds(store.DeadEndFilter{
		ContractSHA: *contractSHA,
		BaseSHA:     *baseSHA,
		Since:       sinceCutoff,
		Model:       *model,
		Harness:     *harness,
		Gate:        *gate,
		TaskID:      *taskID,
		Limit:       *limit,
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	if *format == "json" {
		payload := deadEndListJSON{
			SchemaVersion: contract.SchemaVersion1,
			Count:         len(items),
			DeadEnds:      items,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
		}
		return ExitPass
	}

	if len(items) == 0 {
		fmt.Fprintln(stdout, "No dead-ends recorded.")
		return ExitPass
	}
	for _, de := range items {
		fmt.Fprintln(stdout, formatDeadEndListLine(de))
	}
	return ExitPass
}

func runDeadEndsShow(args []string, parentDB, parentFormat string, jsonMode bool, stdout, stderr io.Writer) int {
	// Allow flags both before and after positional <id> (e.g. `dead-ends show 1 --db x.db --format json`).
	reordered := reorderFlagsBeforePositionals(args, map[string]bool{
		"--db": true, "-db": true,
		"--format": true, "-format": true,
	})

	fs := flag.NewFlagSet("dead-ends show", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	defaultFmt := parentFormat
	if defaultFmt == "" {
		defaultFmt = "human"
	}

	dbPath := fs.String("db", parentDB, "host-side SQLite database path")
	format := fs.String("format", defaultFmt, "output format: human|json")

	if err := fs.Parse(reordered); err != nil {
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
	if *format != "human" && *format != "json" {
		return emitError(false, stdout, stderr, fmt.Sprintf("--format must be human or json (got %q)", *format))
	}
	if *dbPath == "" {
		return emitError(jsonMode, stdout, stderr, "--db is required")
	}
	if fs.NArg() != 1 {
		return emitError(jsonMode, stdout, stderr, "dead-ends show requires exactly one <id> argument")
	}

	id, err := strconv.ParseInt(fs.Arg(0), 10, 64)
	if err != nil || id <= 0 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("invalid dead-end id %q", fs.Arg(0)))
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("open --db: %v", err))
	}
	defer func() {
		_ = st.Close()
	}()

	de, found, err := st.GetDeadEnd(id)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	if !found {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("dead-end #%d not found", id))
	}
	de = store.SanitizeDeadEnd(de)

	if *format == "json" {
		payload := deadEndShowJSON{
			SchemaVersion: contract.SchemaVersion1,
			DeadEnd:       de,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
		}
		return ExitPass
	}

	fmt.Fprint(stdout, formatDeadEndDetail(de))
	return ExitPass
}

func runDeadEndsCheck(ctx context.Context, args []string, parentDB, parentSock, parentFormat string, jsonMode bool, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dead-ends check", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	defaultFmt := parentFormat
	if defaultFmt == "" {
		defaultFmt = "human"
	}

	dbPath := fs.String("db", parentDB, "host-side SQLite database path")
	authoritySocket := fs.String("authority-socket", parentSock, "Unix socket of a running trammel authority serve daemon")
	format := fs.String("format", defaultFmt, "output format: human|json")
	contractPath := fs.String("contract", "", "path to trammel.toml")
	diffPath := fs.String("diff", "", "path to unified diff file (or '-' for stdin)")
	repoOverride := fs.String("repo", "", "override repo path from contract")
	baseOverride := fs.String("base", "", "override base_ref from contract")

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
	if *diffPath == "" {
		return emitError(jsonMode, stdout, stderr, "--diff is required")
	}

	if strings.TrimSpace(*authoritySocket) != "" {
		rawDiff, err := gitwt.ExtractDiffFromFile(*diffPath, stdin)
		if err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		resp, err := authority.Call(ctx, *authoritySocket, authority.OpDeadEndsCheck, authority.DeadEndsCheckParams{
			Diff:    string(rawDiff),
			BaseRef: *baseOverride,
		})
		if err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		if resp.ExitCode == ExitError {
			return emitErrorWithReason(jsonMode, stdout, stderr, resp.Reason, resp.Error)
		}
		var payload authority.DeadEndsCheckPayload
		if err := json.Unmarshal(resp.Payload, &payload); err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("decode authority dead-ends check: %v", err))
		}
		if *format == "json" {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(payload); err != nil {
				return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
			}
			return resp.ExitCode
		}
		if payload.Matched && payload.DeadEnd != nil {
			fmt.Fprintf(stdout, "KNOWN DEAD-END (#%d, gate=%s, rule=%s, code=%s, occurrences=%d)\n",
				payload.DeadEnd.ID, payload.DeadEnd.FailedGate, payload.DeadEnd.RuleID, payload.DeadEnd.ErrorCode, payload.DeadEnd.Occurrences)
			return ExitFail
		}
		fmt.Fprintf(stdout, "No known dead-end (contract=%s base=%s diff=%s)\n",
			shortHash(payload.ContractSHA256), shortHash(payload.BaseSHA), shortHash(payload.DiffSHA256))
		return ExitPass
	}

	if *dbPath == "" {
		return emitError(jsonMode, stdout, stderr, "--db or --authority-socket is required")
	}
	if *contractPath == "" {
		return emitError(jsonMode, stdout, stderr, "--contract is required")
	}

	c, err := contract.Load(*contractPath, contract.LoadOptions{
		RepoOverride:    *repoOverride,
		BaseRefOverride: *baseOverride,
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	if err := validateHostPathOutsideRepo("--db", *dbPath, c.CanonicalRepo); err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	// Compute base_sha and diff_sha256 directly without creating any worktree.
	baseSHA, err := gitwt.ResolveRef(ctx, c.CanonicalRepo, c.BaseRef)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	rawDiff, err := gitwt.ExtractDiffFromFile(*diffPath, stdin)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	diffSHA := report.DiffSHA256(rawDiff)

	st, err := store.Open(*dbPath)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("open --db: %v", err))
	}
	defer func() {
		_ = st.Close()
	}()

	de, found, err := st.FindDeadEnd(c.SHA256, baseSHA, diffSHA)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	if found {
		de = store.SanitizeDeadEnd(de)
		if *format == "json" {
			payload := deadEndCheckJSON{
				SchemaVersion:  contract.SchemaVersion1,
				Status:         "KNOWN_DEAD_END",
				Matched:        true,
				ContractSHA256: c.SHA256,
				BaseSHA:        baseSHA,
				DiffSHA256:     diffSHA,
				DeadEnd:        &de,
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(payload); err != nil {
				return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
			}
			return ExitFail
		}
		fmt.Fprintf(stdout, "KNOWN DEAD-END (#%d, occurrences=%d)\n", de.ID, de.Occurrences)
		fmt.Fprint(stdout, formatDeadEndDetail(de))
		return ExitFail
	}

	if *format == "json" {
		payload := deadEndCheckJSON{
			SchemaVersion:  contract.SchemaVersion1,
			Status:         "UNKNOWN",
			Matched:        false,
			ContractSHA256: c.SHA256,
			BaseSHA:        baseSHA,
			DiffSHA256:     diffSHA,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
		}
		return ExitPass
	}

	fmt.Fprintf(stdout, "No known dead-end (contract=%s base=%s diff=%s)\n",
		shortHash(c.SHA256), shortHash(baseSHA), shortHash(diffSHA))
	return ExitPass
}

func runDeadEndsExport(ctx context.Context, args []string, parentDB, parentSock, parentFormat string, jsonMode bool, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dead-ends export", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	defaultFmt := parentFormat
	if defaultFmt == "" {
		defaultFmt = "markdown"
	}

	dbPath := fs.String("db", parentDB, "host-side SQLite database path")
	authoritySocket := fs.String("authority-socket", parentSock, "Unix socket of a running trammel authority serve daemon")
	format := fs.String("format", defaultFmt, "export format: json|markdown")
	contractSHA := fs.String("contract-sha", "", "filter by contract SHA-256")
	baseSHA := fs.String("base-sha", "", "filter by base commit SHA")
	since := fs.String("since", "", "filter dead-ends seen since duration (e.g. 24h, 7d) or RFC3339 timestamp")
	taskID := fs.String("task-id", "", "filter by task ID")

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
	if *format != "json" && *format != "markdown" {
		return emitError(false, stdout, stderr, fmt.Sprintf("--format must be json or markdown (got %q)", *format))
	}

	if strings.TrimSpace(*authoritySocket) != "" {
		resp, err := authority.Call(ctx, *authoritySocket, authority.OpDeadEndsExport, authority.DeadEndsExportParams{
			ContractSHA: *contractSHA,
			BaseSHA:     *baseSHA,
			Since:       *since,
			TaskID:      *taskID,
			Format:      *format,
		})
		if err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		if resp.ExitCode != ExitPass {
			return emitErrorWithReason(jsonMode, stdout, stderr, resp.Reason, resp.Error)
		}
		var payload authority.DeadEndsExportPayload
		if err := json.Unmarshal(resp.Payload, &payload); err != nil {
			return emitError(jsonMode, stdout, stderr, fmt.Sprintf("decode authority dead-ends export: %v", err))
		}
		if *format == "json" {
			out := deadEndExportJSON{
				SchemaVersion: contract.SchemaVersion1,
				Count:         payload.Count,
				DeadEnds:      payload.DeadEnds,
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(out); err != nil {
				return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
			}
			return ExitPass
		}
		fmt.Fprint(stdout, payload.Markdown)
		return ExitPass
	}

	if *dbPath == "" {
		return emitError(jsonMode, stdout, stderr, "--db or --authority-socket is required")
	}
	sinceCutoff, err := store.ParseSinceFilter(*since, time.Now())
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("open --db: %v", err))
	}
	defer func() {
		_ = st.Close()
	}()

	items, err := st.ListDeadEnds(store.DeadEndFilter{
		ContractSHA: *contractSHA,
		BaseSHA:     *baseSHA,
		Since:       sinceCutoff,
		TaskID:      *taskID,
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	exported := store.BuildExportedDeadEnds(items, nil)

	if *format == "json" {
		payload := deadEndExportJSON{
			SchemaVersion: contract.SchemaVersion1,
			Count:         len(exported),
			DeadEnds:      exported,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
		}
		return ExitPass
	}

	fmt.Fprint(stdout, store.FormatDeadEndsExportMarkdown(exported))
	return ExitPass
}

func formatDeadEndListLine(de store.DeadEnd) string {
	var meta []string
	meta = append(meta, fmt.Sprintf("gate=%s", de.FailedGate))
	if de.RuleID != "" {
		meta = append(meta, fmt.Sprintf("rule=%s", de.RuleID))
	}
	meta = append(meta, fmt.Sprintf("occ=%d", de.Occurrences))
	meta = append(meta, fmt.Sprintf("diff=%s", shortHash(de.DiffSHA256)))
	if de.Model != "" {
		meta = append(meta, fmt.Sprintf("model=%s", de.Model))
	}
	if de.Harness != "" {
		meta = append(meta, fmt.Sprintf("harness=%s", de.Harness))
	}
	if de.TaskID != "" {
		meta = append(meta, fmt.Sprintf("task=%s", de.TaskID))
	}
	return fmt.Sprintf("#%d  %s  [%s] — %s", de.ID, de.CreatedAt, strings.Join(meta, " "), de.Summary)
}

func formatDeadEndDetail(de store.DeadEnd) string {
	de = store.SanitizeDeadEnd(de)
	var b strings.Builder
	fmt.Fprintf(&b, "ID:           #%d\n", de.ID)
	fmt.Fprintf(&b, "Created at:   %s\n", de.CreatedAt)
	fmt.Fprintf(&b, "Contract:     %s [%s]\n", de.ContractName, de.ContractSHA256)
	fmt.Fprintf(&b, "Base SHA:     %s\n", de.BaseSHA)
	fmt.Fprintf(&b, "Diff SHA-256: %s\n", de.DiffSHA256)
	fmt.Fprintf(&b, "Failed gate:  %s\n", de.FailedGate)
	if de.RuleID != "" {
		fmt.Fprintf(&b, "Rule ID:      %s\n", de.RuleID)
	}
	fmt.Fprintf(&b, "Occurrences:  %d\n", de.Occurrences)
	if de.Model != "" || de.Harness != "" || de.TaskID != "" {
		var prov []string
		if de.Model != "" {
			prov = append(prov, "model="+de.Model)
		}
		if de.Harness != "" {
			prov = append(prov, "harness="+de.Harness)
		}
		if de.TaskID != "" {
			prov = append(prov, "task_id="+de.TaskID)
		}
		fmt.Fprintf(&b, "Provenance:   %s\n", strings.Join(prov, ", "))
	}
	fmt.Fprintf(&b, "Summary:      %s\n", de.Summary)
	if de.Counterexample != "" && de.FailedGate != contract.GateHeldOut {
		fmt.Fprintf(&b, "Counterexample:\n")
		for _, line := range strings.Split(de.Counterexample, "\n") {
			fmt.Fprintf(&b, "  %s\n", line)
		}
	}
	return b.String()
}

func shortHash(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// reorderFlagsBeforePositionals moves recognized flags (with their values) ahead of
// positional arguments so standard flag.FlagSet accepts `show 1 --db x.db --format json`.
func reorderFlagsBeforePositionals(args []string, valueFlags map[string]bool) []string {
	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posPart = append(posPart, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagsPart = append(flagsPart, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
			continue
		}
		posPart = append(posPart, a)
	}
	return append(flagsPart, posPart...)
}
