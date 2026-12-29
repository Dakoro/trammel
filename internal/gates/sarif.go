package gates

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"github.com/dakoro/trammel/internal/contract"
)

const (
	maxSARIFFindings   = 200
	maxSARIFRuleIDLen  = 96
	maxSARIFPathLen    = 256
	maxSARIFMessageLen = 512
)

type sarifLog struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Results []sarifResult `json:"results"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation *sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// parseSARIFOutput parses SARIF v2.1 JSON emitted on stdout by a static command
// and maps each result into a bounded, control-character-free Finding.
//
// Severity rules:
//   - When cmdAdvisory is true (command severity == "advisory"), all SARIF
//     findings are marked advisory and never block.
//   - Otherwise, SARIF level == "error" produces a blocking finding, while
//     "warning", "note", "none", or omitted level (SARIF 2.1 default: warning)
//     are recorded as advisory findings.
func parseSARIFOutput(stdout string, cmdAdvisory bool) (findings []Finding, blockingCount int, totalResults int, err error) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return nil, 0, 0, fmt.Errorf("empty SARIF output")
	}

	var log sarifLog
	if err := json.Unmarshal([]byte(trimmed), &log); err != nil {
		return nil, 0, 0, fmt.Errorf("invalid SARIF JSON: %w", err)
	}
	if log.Runs == nil {
		return nil, 0, 0, fmt.Errorf("SARIF payload missing required \"runs\" array")
	}
	if v := strings.TrimSpace(log.Version); v != "" && !strings.HasPrefix(v, "2.1") {
		return nil, 0, 0, fmt.Errorf("unsupported SARIF version %q (expected 2.1.x)", v)
	}

	for _, run := range log.Runs {
		for _, res := range run.Results {
			totalResults++
			if len(findings) >= maxSARIFFindings {
				// Still count blocking errors even beyond the display cap so we
				// never silently drop a blocking error due to truncation.
				if !cmdAdvisory && strings.EqualFold(strings.TrimSpace(res.Level), "error") {
					blockingCount++
				}
				continue
			}

			ruleID := sanitizeSARIFText(res.RuleID, maxSARIFRuleIDLen)
			if ruleID == "" {
				ruleID = "sarif.result"
			}

			path := ""
			line := 0
			if len(res.Locations) > 0 && res.Locations[0].PhysicalLocation != nil {
				pl := res.Locations[0].PhysicalLocation
				if pl.ArtifactLocation != nil {
					uri := strings.TrimPrefix(strings.TrimSpace(pl.ArtifactLocation.URI), "file://")
					path = sanitizeSARIFText(uri, maxSARIFPathLen)
				}
				if pl.Region != nil && pl.Region.StartLine > 0 {
					line = pl.Region.StartLine
				}
			}

			msg := sanitizeSARIFText(res.Message.Text, maxSARIFMessageLen)
			if msg == "" {
				msg = sanitizeSARIFText(res.Message.Markdown, maxSARIFMessageLen)
			}
			if msg == "" {
				msg = fmt.Sprintf("SARIF finding %q", ruleID)
			}

			level := strings.ToLower(strings.TrimSpace(res.Level))
			severity := ""
			if cmdAdvisory || level != "error" {
				severity = contract.SeverityAdvisory
			} else {
				blockingCount++
			}

			findings = append(findings, Finding{
				RuleID:   ruleID,
				Severity: severity,
				Path:     path,
				Line:     line,
				Message:  msg,
			})
		}
	}

	return findings, blockingCount, totalResults, nil
}

// sanitizeSARIFText strips control characters (replacing newlines/tabs with single
// spaces), trims surrounding whitespace, and bounds the string to maxLen bytes.
func sanitizeSARIFText(raw string, maxLen int) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range strings.TrimSpace(raw) {
		if r == '\n' || r == '\r' || r == '\t' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		if b.Len()+len(string(r)) > maxLen {
			break
		}
		b.WriteRune(r)
		prevSpace = (r == ' ')
	}
	return strings.TrimSpace(b.String())
}
