package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/dakoro/trammel/internal/ablation"
)

func runBlindDiff(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("blind-diff", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	repoDir := fs.String("repo", "", "git repository directory")
	baseRef := fs.String("base", "", "base git ref to diff against")
	outDir := fs.String("out", "", "output directory for anonymized cand-XX.diff files")
	manifestPath := fs.String("manifest", "", "host-side secret manifest JSON path (outside --repo and --out)")
	seed := fs.Int64("seed", 0, "optional deterministic shuffle seed (defaults to cryptographic random seed)")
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
	if *format != "human" && *format != "json" {
		return emitError(false, stdout, stderr, fmt.Sprintf("--format must be human or json (got %q)", *format))
	}

	seedSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "seed" {
			seedSet = true
		}
	})

	posArgs := fs.Args()
	if len(posArgs) == 0 {
		return emitError(jsonMode, stdout, stderr, "at least one <condition:replicate:ref_or_diff> positional argument is required")
	}

	items := make([]ablation.BlindItem, 0, len(posArgs))
	for _, raw := range posArgs {
		it, err := ablation.ParseBlindItem(raw)
		if err != nil {
			return emitError(jsonMode, stdout, stderr, err.Error())
		}
		items = append(items, it)
	}

	res, err := ablation.RunBlindDiff(ctx, ablation.BlindDiffOptions{
		RepoDir:      *repoDir,
		BaseRef:      *baseRef,
		OutDir:       *outDir,
		ManifestPath: *manifestPath,
		Seed:         *seed,
		SeedSet:      seedSet,
		Items:        items,
	})
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("encode json: %v", err))
		}
		return ExitPass
	}

	fmt.Fprint(stdout, ablation.FormatBlindDiffHuman(res))
	return ExitPass
}

func runScore(args []string, stdout, stderr io.Writer) int {
	jsonMode := wantsJSON(args)
	fs := flag.NewFlagSet("score", flag.ContinueOnError)
	var flagErrBuf bytes.Buffer
	if jsonMode {
		fs.SetOutput(&flagErrBuf)
	} else {
		fs.SetOutput(stderr)
	}

	specPath := fs.String("spec", "", "path to pre-registration spec JSON (prereg.json)")
	manifestPath := fs.String("manifest", "", "path to host-side blind-diff manifest JSON")
	resultsPath := fs.String("results", "", "path to blind-graded results JSON")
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
	if *specPath == "" {
		return emitError(jsonMode, stdout, stderr, "--spec is required")
	}
	if *manifestPath == "" {
		return emitError(jsonMode, stdout, stderr, "--manifest is required")
	}
	if *resultsPath == "" {
		return emitError(jsonMode, stdout, stderr, "--results is required")
	}

	spec, err := ablation.LoadPreregSpec(*specPath)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	manifest, err := ablation.LoadManifest(*manifestPath)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}
	results, err := ablation.LoadGradedResults(*resultsPath)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	rep, err := ablation.Score(spec, manifest, results)
	if err != nil {
		return emitError(jsonMode, stdout, stderr, err.Error())
	}

	if *format == "json" {
		data, err := ablation.FormatScoreJSON(rep)
		if err != nil {
			return emitError(true, stdout, stderr, fmt.Sprintf("format json: %v", err))
		}
		fmt.Fprintln(stdout, string(data))
	} else {
		fmt.Fprint(stdout, ablation.FormatScoreHuman(rep))
	}

	if rep.Decision == ablation.DecisionReject {
		return ExitFail
	}
	return ExitPass
}
