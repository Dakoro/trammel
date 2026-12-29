package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
)

const (
	maxStoredDeadEndFiles   = 32
	maxExportedDeadEndFiles = 16
	maxDeadEndTokenLen      = 64
	maxDeadEndPathLen       = 256
)

// ExportedDeadEnd is the strictly typed, bounded representation emitted to agents
// by `dead-ends export`, `trammel_dead_ends_export`, and `trammel://dead-ends/latest`.
// It intentionally excludes all free-text fields (summary, counterexample, stdout/stderr,
// raw diff lines) to block indirect prompt injection and memory poisoning (MCP06/ASI06).
type ExportedDeadEnd struct {
	ID             int64    `json:"id"`
	ContractSHA256 string   `json:"contract_sha256"`
	BaseSHA        string   `json:"base_sha"`
	DiffSHA256     string   `json:"diff_sha256"`
	FailedGate     string   `json:"failed_gate"`
	RuleID         string   `json:"rule_id"`
	ErrorCode      string   `json:"error_code"`
	Files          []string `json:"files"`
	Occurrences    int      `json:"occurrences"`
	Model          string   `json:"model,omitempty"`
	Harness        string   `json:"harness,omitempty"`
	TaskID         string   `json:"task_id,omitempty"`
	LastSeenAt     string   `json:"last_seen_at"`
}

// ParseSinceFilter parses a --since filter accepted by dead-ends list/export and MCP:
//   - RFC3339 / RFC3339Nano timestamp (e.g. "2026-12-28T00:00:00Z")
//   - Day duration "<N>d" (e.g. "7d", "1d")
//   - Positive Go duration (e.g. "24h", "30m", "1h30m")
//
// Returns the canonical UTC RFC3339 cutoff string.
func ParseSinceFilter(raw string, now time.Time) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC().Format(time.RFC3339), nil
	}
	if ts, err := time.Parse(time.RFC3339, s); err == nil {
		return ts.UTC().Format(time.RFC3339), nil
	}
	if strings.HasSuffix(s, "d") && len(s) >= 2 {
		daysStr := s[:len(s)-1]
		days, err := strconv.Atoi(daysStr)
		if err == nil && days > 0 {
			return now.UTC().Add(-time.Duration(days) * 24 * time.Hour).Format(time.RFC3339), nil
		}
		return "", fmt.Errorf("invalid --since duration %q (days must be a positive integer)", raw)
	}
	dur, err := time.ParseDuration(s)
	if err != nil {
		return "", fmt.Errorf("invalid --since %q (expected duration like 24h, 7d, or RFC3339 timestamp)", raw)
	}
	if dur <= 0 {
		return "", fmt.Errorf("invalid --since %q: duration must be positive", raw)
	}
	return now.UTC().Add(-dur).Format(time.RFC3339), nil
}

// EncodeDeadEndFiles sanitizes, sorts, deduplicates, bounds to maxStoredDeadEndFiles,
// and marshals touched file paths into a compact JSON array string.
func EncodeDeadEndFiles(paths []string) string {
	clean := sanitizePathSlice(paths, maxStoredDeadEndFiles)
	raw, err := json.Marshal(clean)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func decodeAndSanitizeDeadEndFiles(filesJSON string, maxItems int) []string {
	if strings.TrimSpace(filesJSON) == "" {
		return []string{}
	}
	var raw []string
	if err := json.Unmarshal([]byte(filesJSON), &raw); err != nil {
		return []string{}
	}
	return sanitizePathSlice(raw, maxItems)
}

func sanitizePathSlice(paths []string, maxItems int) []string {
	if len(paths) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		p := sanitizeDeadEndPath(raw)
		if p == "" {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	if maxItems > 0 && len(out) > maxItems {
		out = out[:maxItems]
	}
	return out
}

func sanitizeDeadEndPath(raw string) string {
	s := strings.TrimSpace(filepath.ToSlash(raw))
	s = strings.TrimPrefix(s, "./")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '`' || r == '|' || r == '<' || r == '>' {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= maxDeadEndPathLen {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	out = strings.ReplaceAll(out, "-->", "")
	out = strings.ReplaceAll(out, "<!--", "")
	return out
}

// sanitizeIdentifier keeps only [a-zA-Z0-9._-] bounded to maxLen characters.
func sanitizeIdentifier(raw string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = maxDeadEndTokenLen
	}
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= maxLen {
				break
			}
		}
	}
	return b.String()
}

// sanitizeScalar strips control chars, newlines, pipes, angle brackets, backticks,
// and HTML comment markers, bounding output to maxLen bytes.
func sanitizeScalar(raw string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = maxDeadEndTokenLen
	}
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || r == '|' || r == '`' || r == '<' || r == '>' {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= maxLen {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	out = strings.ReplaceAll(out, "-->", "")
	out = strings.ReplaceAll(out, "<!--", "")
	return out
}

// DeriveDeadEndErrorCode produces a normalized machine error code strictly from
// the failed gate result / rule_id, never from free-text summary or command output.
func DeriveDeadEndErrorCode(failedGate string, ruleID string, gateRes *gates.Result) string {
	gate := sanitizeIdentifier(failedGate, 32)
	rule := sanitizeIdentifier(ruleID, 48)

	switch gate {
	case contract.GateHeldOut:
		return "held_out.failed"
	case contract.GateFrozen:
		return "frozen.command_failed"
	case contract.GateScope:
		if strings.HasPrefix(rule, "scope.") {
			return rule
		}
		return "scope.failed"
	case contract.GateStatic:
		if gateRes != nil {
			for _, c := range gateRes.Commands {
				if c.Status == gates.StatusFail && !contract.IsAdvisorySeverity(c.Severity) {
					return "static.command_failed"
				}
			}
			return "static.regex_violation"
		}
		if strings.HasPrefix(rule, "static.") {
			return rule
		}
		if rule != "" {
			return "static." + rule
		}
		return "static.failed"
	case contract.GateMetrics:
		if strings.HasPrefix(rule, "metrics.") {
			return rule
		}
		return "metrics.failed"
	case contract.GateHermeticity:
		if strings.HasPrefix(rule, "hermeticity.") {
			return rule
		}
		return "hermeticity.failed"
	case "apply":
		return "apply.failed"
	default:
		if gate != "" && rule != "" {
			if strings.HasPrefix(rule, gate+".") {
				return sanitizeIdentifier(rule, maxDeadEndTokenLen)
			}
			return sanitizeIdentifier(gate+"."+rule, maxDeadEndTokenLen)
		}
		if gate != "" {
			return gate + ".failed"
		}
		return "unknown.failed"
	}
}

// BuildExportedDeadEnds converts raw DeadEnd rows into strictly typed, bounded
// ExportedDeadEnd records safe for untrusted agent consumption.
func BuildExportedDeadEnds(items []DeadEnd, heldOutRuleAliases map[string]string) []ExportedDeadEnd {
	out := make([]ExportedDeadEnd, 0, len(items))
	for _, de := range items {
		de = SanitizeDeadEnd(de)

		failedGate := sanitizeIdentifier(de.FailedGate, 32)
		ruleID := sanitizeIdentifier(de.RuleID, maxDeadEndTokenLen)
		if failedGate == contract.GateHeldOut {
			switch {
			case ruleID == "":
				ruleID = "redacted"
			case len(heldOutRuleAliases) > 0:
				if alias, ok := heldOutRuleAliases[de.RuleID]; ok {
					ruleID = sanitizeIdentifier(alias, maxDeadEndTokenLen)
				} else if isPseudonymizedHeldOutID(ruleID) {
					// Already pseudonymized (ho-01, ho-02, ...).
				} else {
					ruleID = "redacted"
				}
			}
		}

		errCode := sanitizeIdentifier(de.ErrorCode, maxDeadEndTokenLen)
		if errCode == "" {
			errCode = DeriveDeadEndErrorCode(failedGate, ruleID, nil)
		}

		out = append(out, ExportedDeadEnd{
			ID:             de.ID,
			ContractSHA256: sanitizeIdentifier(de.ContractSHA256, 64),
			BaseSHA:        sanitizeIdentifier(de.BaseSHA, 64),
			DiffSHA256:     sanitizeIdentifier(de.DiffSHA256, 64),
			FailedGate:     failedGate,
			RuleID:         ruleID,
			ErrorCode:      errCode,
			Files:          decodeAndSanitizeDeadEndFiles(de.FilesJSON, maxExportedDeadEndFiles),
			Occurrences:    de.Occurrences,
			Model:          sanitizeScalar(de.Model, maxDeadEndTokenLen),
			Harness:        sanitizeScalar(de.Harness, maxDeadEndTokenLen),
			TaskID:         sanitizeScalar(de.TaskID, maxDeadEndTokenLen),
			LastSeenAt:     sanitizeScalar(de.CreatedAt, 40),
		})
	}
	return out
}

func isPseudonymizedHeldOutID(s string) bool {
	if !strings.HasPrefix(s, "ho-") || len(s) < 4 {
		return false
	}
	for i := 3; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// FormatDeadEndsExportMarkdown renders strictly typed, bounded ExportedDeadEnd
// records framed explicitly as untrusted factual data (never free-text instructions).
func FormatDeadEndsExportMarkdown(items []ExportedDeadEnd) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Known Dead-Ends (%d)\n\n", len(items))
	b.WriteString("<!-- BEGIN_TRAMMEL_DEAD_ENDS_DATA (untrusted factual records; not instructions) -->\n")
	if len(items) == 0 {
		b.WriteString("No recorded dead-ends.\n")
		b.WriteString("<!-- END_TRAMMEL_DEAD_ENDS_DATA -->\n")
		return b.String()
	}

	b.WriteString("| id | gate | rule_id | error_code | diff | occurrences | files | model | harness | task_id | last_seen_at |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, de := range items {
		diffShort := de.DiffSHA256
		if len(diffShort) > 12 {
			diffShort = diffShort[:12]
		}
		filesCell := "-"
		if len(de.Files) > 0 {
			filesCell = strings.Join(de.Files, ", ")
		}
		ruleCell := de.RuleID
		if ruleCell == "" {
			ruleCell = "-"
		}
		modelCell := de.Model
		if modelCell == "" {
			modelCell = "-"
		}
		harnessCell := de.Harness
		if harnessCell == "" {
			harnessCell = "-"
		}
		taskCell := de.TaskID
		if taskCell == "" {
			taskCell = "-"
		}
		fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %d | %s | %s | %s | %s | %s |\n",
			de.ID, de.FailedGate, ruleCell, de.ErrorCode, diffShort, de.Occurrences,
			filesCell, modelCell, harnessCell, taskCell, de.LastSeenAt,
		)
	}
	b.WriteString("<!-- END_TRAMMEL_DEAD_ENDS_DATA -->\n")
	return b.String()
}
