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
		return runDeadEndsList(subArgs, *parentDB, *parentFormat, jsonMode, stdout, stderr)
	case "show":
		return runDeadEndsShow(subArgs, *parentDB, *parentFormat, jsonMode, stdout, stderr)
	case "check":
		return runDeadEndsCheck(ctx, subArgs, *parentDB, *parentFormat, jsonMode, stdin, stdout, stderr)
	case "export":
		return runDeadEndsExport(subArgs, *parentDB, *parentFormat, jsonMode, stdout, stderr)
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
  list   [--db <path>] [--contract-sha <sha>] [--model <m>] [--harness <h>] [--gate <g>] [--task-id <t>] [--limit 50] [--format human|json]
  show   [--db <path>] [--format human|json] <id>
  check  [--db <path>] --contract <path> --diff <file|-> [--repo <dir>] [--base <ref>] [--format human|json]
  export [--db <path>] [--contract-sha <sha>] [--task-id <t>] [--format json|markdown]
`)
}

func runDeadEndsList(args []string, parentDB, parentFormat string, jsonMode bool, stdout, stderr io.Writer) int {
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
	format := fs.String("format", defaultFmt, "output format: human|json")
	contractSHA := fs.String("contract-sha", "", "filter by contract SHA-256")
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
	if *dbPath == "" {
		return emitError(jsonMode, stdout, stderr, "--db is required")
	}
	if *limit < 1 {
		return emitError(jsonMode, stdout, stderr, fmt.Sprintf("--limit must be >= 1 (got %d)", *limit))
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

func runDeadEndsCheck(ctx context.Context, args []string, parentDB, parentFormat string, jsonMode bool, stdin io.Reader, stdout, stderr io.Writer) int {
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
	if *dbPath == "" {
		return emitError(jsonMode, stdout, stderr, "--db is required")
	}
	if *contractPath == "" {
		return emitError(jsonMode, stdout, stderr, "--contract is required")
	}
	if *diffPath == "" {
		return emitError(jsonMode, stdout, stderr, "--diff is required")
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

func runDeadEndsExport(args []string, parentDB, parentFormat string, jsonMode bool, stdout, stderr io.Writer) int {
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
	format := fs.String("format", defaultFmt, "export format: json|markdown")
	contractSHA := fs.String("contract-sha", "", "filter by contract SHA-256")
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
	if *dbPath == "" {
		return emitError(jsonMode, stdout, stderr, "--db is required")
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
		TaskID:      *taskID,
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	for i := range items {
		items[i] = store.SanitizeDeadEnd(items[i])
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

	fmt.Fprint(stdout, formatDeadEndsMarkdown(items))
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

func formatDeadEndsMarkdown(items []store.DeadEnd) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Known Dead-Ends (%d)\n\n", len(items))
	if len(items) == 0 {
		b.WriteString("No recorded dead-ends.\n")
		return b.String()
	}
	b.WriteString("Avoid repeating these previously rejected approaches:\n\n")
	for _, de := range items {
		de = store.SanitizeDeadEnd(de)
		var tags []string
		tags = append(tags, fmt.Sprintf("gate: `%s`", de.FailedGate))
		if de.RuleID != "" {
			tags = append(tags, fmt.Sprintf("rule: `%s`", de.RuleID))
		}
		tags = append(tags, fmt.Sprintf("diff: `%s`", shortHash(de.DiffSHA256)))
		tags = append(tags, fmt.Sprintf("seen: %dx", de.Occurrences))
		if de.Model != "" {
			tags = append(tags, fmt.Sprintf("model: `%s`", de.Model))
		}
		if de.Harness != "" {
			tags = append(tags, fmt.Sprintf("harness: `%s`", de.Harness))
		}
		if de.TaskID != "" {
			tags = append(tags, fmt.Sprintf("task: `%s`", de.TaskID))
		}
		fmt.Fprintf(&b, "- **#%d** (%s) — %s\n", de.ID, strings.Join(tags, ", "), de.Summary)
		if de.Counterexample != "" && de.FailedGate != contract.GateHeldOut {
			compact := strings.ReplaceAll(strings.TrimSpace(de.Counterexample), "\n", " | ")
			if len(compact) > 240 {
				compact = compact[:240] + "..."
			}
			fmt.Fprintf(&b, "  - Counterexample: `%s`\n", strings.ReplaceAll(compact, "`", "'"))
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
