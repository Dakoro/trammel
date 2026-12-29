package gates

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
)

const (
	RuleStaticRootEscape = "static.root_escape"
	maxStaticReadBytes   = 8 * 1024 * 1024 // 8 MiB safety cap per scanned file
)

// StaticGate evaluates RE2 regex prohibitions using os.OpenRoot(worktreeDir)
// and executes configured static commands via Runner.
type StaticGate struct{}

func (g *StaticGate) Name() string { return contract.GateStatic }

func (g *StaticGate) Run(ctx context.Context, ec EvalContext) (Result, error) {
	start := time.Now()
	res := Result{
		Name:   g.Name(),
		Status: StatusPass,
	}

	// 1. Regex rules using os.OpenRoot for strict filesystem confinement.
	if len(ec.Contract.Gates.Static.Regex) > 0 {
		root, err := os.OpenRoot(ec.WorktreeDir)
		if err != nil {
			return res, fmt.Errorf("open worktree root %q: %w", ec.WorktreeDir, err)
		}
		defer root.Close()

		findings, err := evaluateRegexRules(root, ec.Contract.Gates.Static.Regex, ec.Diff)
		if err != nil {
			return res, err
		}
		res.Findings = append(res.Findings, findings...)
	}

	// 2. Static commands via Runner (fail-fast on blocking failures unless KeepGoing is true).
	for _, cmdRule := range ec.Contract.Gates.Static.Commands {
		outcome, finding, err := runCommandInDir(ctx, ec, cmdRule.ID, cmdRule.Cmd, cmdRule.Timeout.Effective(), ec.WorktreeDir)
		if err != nil {
			return res, err
		}
		isAdvisory := contract.IsAdvisorySeverity(cmdRule.Severity)
		if isAdvisory {
			outcome.Severity = contract.SeverityAdvisory
		}

		if cmdRule.OutputFormat == contract.StaticOutputSARIF {
			if outcome.TimedOut {
				res.Commands = append(res.Commands, outcome)
				if finding != nil {
					if isAdvisory {
						finding.Severity = contract.SeverityAdvisory
					}
					res.Findings = append(res.Findings, *finding)
					if !isAdvisory && !ec.KeepGoing {
						break
					}
				}
				continue
			}

			sarifFindings, sarifBlocking, totalResults, parseErr := parseSARIFOutput(outcome.Stdout, isAdvisory)
			if parseErr != nil {
				return res, fmt.Errorf("static command %q (output_format=sarif): %w", cmdRule.ID, parseErr)
			}

			if sarifBlocking > 0 {
				outcome.Status = StatusFail
			} else if outcome.ExitCode != 0 && totalResults == 0 {
				outcome.Status = StatusFail
				f := Finding{
					RuleID:  cmdRule.ID,
					Message: fmt.Sprintf("command %q exited with code %d with no SARIF results", cmdRule.ID, outcome.ExitCode),
				}
				if isAdvisory {
					f.Severity = contract.SeverityAdvisory
				} else {
					sarifBlocking++
				}
				sarifFindings = append(sarifFindings, f)
			} else {
				outcome.Status = StatusPass
			}

			res.Commands = append(res.Commands, outcome)
			res.Findings = append(res.Findings, sarifFindings...)
			if sarifBlocking > 0 && !isAdvisory && !ec.KeepGoing {
				break
			}
			continue
		}

		res.Commands = append(res.Commands, outcome)
		if finding != nil {
			if isAdvisory {
				finding.Severity = contract.SeverityAdvisory
			}
			res.Findings = append(res.Findings, *finding)
			if !isAdvisory && !ec.KeepGoing {
				break
			}
		}
	}

	blockingCount := 0
	advisoryCount := 0
	for _, f := range res.Findings {
		if contract.IsAdvisorySeverity(f.Severity) {
			advisoryCount++
		} else {
			blockingCount++
		}
	}

	res.DurationMS = time.Since(start).Milliseconds()
	if blockingCount > 0 {
		res.Status = StatusFail
		if len(res.Commands) < len(ec.Contract.Gates.Static.Commands) {
			res.Summary = fmt.Sprintf("%d static violation(s) (%d/%d command(s) executed; stopped fail-fast)",
				blockingCount, len(res.Commands), len(ec.Contract.Gates.Static.Commands))
		} else {
			res.Summary = fmt.Sprintf("%d static violation(s)", blockingCount)
		}
		if advisoryCount > 0 {
			res.Summary += fmt.Sprintf(" (%d advisory warning(s))", advisoryCount)
		}
	} else {
		res.Summary = fmt.Sprintf("%d regex rule(s), %d command(s) passed",
			len(ec.Contract.Gates.Static.Regex), len(ec.Contract.Gates.Static.Commands))
		if advisoryCount > 0 {
			res.Summary += fmt.Sprintf(" (%d advisory warning(s))", advisoryCount)
		}
	}
	return res, nil
}

func evaluateRegexRules(root *os.Root, rules []contract.RegexRule, diff *gitwt.Diff) ([]Finding, error) {
	var findings []Finding
	visited := make(map[string]struct{})

	// Collect all candidate relative paths from the worktree using root.FS().
	var paths []string
	err := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." {
			return nil
		}
		if rel == ".git" || strings.HasPrefix(rel, ".git/") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		paths = append(paths, rel)
		visited[rel] = struct{}{}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk worktree root: %w", err)
	}

	// Also verify any paths referenced in the diff (e.g., if a crafted path wasn't walked).
	if diff != nil {
		for _, f := range diff.Files {
			if f.IsDelete || f.RawNewPath == "" {
				continue
			}
			if _, ok := visited[f.RawNewPath]; !ok {
				paths = append(paths, f.RawNewPath)
				visited[f.RawNewPath] = struct{}{}
			}
		}
	}

	sort.Strings(paths)

	for _, rel := range paths {
		// Determine which rules apply to this path.
		var applicable []contract.RegexRule
		for _, r := range rules {
			if contract.MatchAnyGlob(r.AppliesTo, rel) {
				applicable = append(applicable, r)
			}
		}

		// Even if no regex matches a symlink, verify symlinks do not escape root when matched
		// or check directly via root.Open when applicable.
		if len(applicable) == 0 {
			// Check if path itself is a symlink escaping root when explicitly in diff.
			if diff != nil && isSymlinkInDiff(diff, rel) {
				if f, openErr := root.Open(rel); openErr != nil {
					findings = append(findings, Finding{
						RuleID:  RuleStaticRootEscape,
						Path:    rel,
						Message: fmt.Sprintf("os.Root blocked access to %q: %v", rel, openErr),
					})
				} else {
					_ = f.Close()
				}
			}
			continue
		}

		file, openErr := root.Open(rel)
		if openErr != nil {
			findings = append(findings, Finding{
				RuleID:  RuleStaticRootEscape,
				Path:    rel,
				Message: fmt.Sprintf("os.Root blocked access to %q: %v", rel, openErr),
			})
			continue
		}

		data, readErr := io.ReadAll(io.LimitReader(file, maxStaticReadBytes+1))
		_ = file.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read %q via os.Root: %w", rel, readErr)
		}
		if len(data) > maxStaticReadBytes {
			data = data[:maxStaticReadBytes]
		}

		for _, r := range applicable {
			severity := ""
			if contract.IsAdvisorySeverity(r.Severity) {
				severity = contract.SeverityAdvisory
			}
			locs := r.Compiled.FindAllIndex(data, -1)
			for _, loc := range locs {
				lineNum := 1 + bytes.Count(data[:loc[0]], []byte{'\n'})
				msg := r.Reason
				if msg == "" {
					msg = fmt.Sprintf("matched forbidden pattern %q", r.Forbid)
				}
				findings = append(findings, Finding{
					RuleID:   r.ID,
					Severity: severity,
					Path:     rel,
					Line:     lineNum,
					Message:  msg,
				})
			}
		}
	}

	return findings, nil
}

func isSymlinkInDiff(diff *gitwt.Diff, rel string) bool {
	for _, f := range diff.Files {
		if f.IsSymlink && (f.RawNewPath == rel || f.NewPath == rel) {
			return true
		}
	}
	return false
}
