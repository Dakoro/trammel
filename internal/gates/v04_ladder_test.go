package gates_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/report"
)

func TestMetricResultJSONMaskingAndLadderDisclosure(t *testing.T) {
	raw := report.Verdict{
		SchemaVersion:  1,
		Status:         report.VerdictPass,
		Stage:          "final",
		ContractName:   "ladder-unit",
		ContractSHA256: "abc123",
		BaseRef:        "main",
		BaseSHA:        "def456",
		Disclosure:     contract.DisclosureFull,
		Metrics: []gates.MetricResult{
			{
				ID:        "score",
				Baseline:  100,
				Candidate: 103,
				Delta:     3,
				Direction: contract.DirectionHigherIsBetter,
				Status:    gates.StatusPass,
			},
		},
		Gates: []gates.Result{
			{
				Name:   contract.GateHeldOut,
				Status: gates.StatusFail,
				Findings: []gates.Finding{
					{RuleID: "secret-ho-name", Message: "secret detail"},
				},
				Commands: []gates.CommandOutcome{
					{ID: "secret-ho-name", Status: gates.StatusFail, ExitCode: 1, Stdout: "SECRET_HO_OUT"},
				},
			},
			{
				Name:   contract.GateMetrics,
				Status: gates.StatusPass,
				Metrics: []gates.MetricResult{
					{
						ID:        "score",
						Baseline:  100,
						Candidate: 103,
						Delta:     3,
						Direction: contract.DirectionHigherIsBetter,
						Status:    gates.StatusPass,
					},
				},
				Commands: []gates.CommandOutcome{
					{ID: "score:candidate", Status: gates.StatusFail, ExitCode: 1, Stdout: "103.000000"},
				},
			},
		},
	}

	// Case 1: High-water mark already at 105 -> candidate 103 is NOT an improvement -> masked.
	masked := report.ApplyDisclosureWithOptions(raw, contract.DisclosureLadder, report.DisclosureOptions{
		MetricHighWater: map[string]float64{"score": 105},
		MetricMinGains:  map[string]float64{"score": 1},
	})
	rawJSON, err := report.FormatJSON(masked)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	jsonStr := string(rawJSON)
	if strings.Contains(jsonStr, "103") || strings.Contains(jsonStr, "secret-ho-name") || strings.Contains(jsonStr, "SECRET_HO_OUT") {
		t.Fatalf("ladder disclosure leaked masked metric or held_out info:\n%s", jsonStr)
	}
	if !strings.Contains(jsonStr, `"candidate": null`) || !strings.Contains(jsonStr, `"delta": null`) || !strings.Contains(jsonStr, `"ladder_status": "NO_IMPROVEMENT"`) {
		t.Fatalf("expected null candidate/delta and NO_IMPROVEMENT in ladder JSON:\n%s", jsonStr)
	}

	// Round-trip unmarshal must preserve Masked=true.
	var roundTrip report.Verdict
	if err := json.Unmarshal(rawJSON, &roundTrip); err != nil {
		t.Fatalf("unmarshal ladder JSON: %v", err)
	}
	if len(roundTrip.Metrics) != 1 || !roundTrip.Metrics[0].Masked || roundTrip.Metrics[0].LadderStatus != gates.LadderStatusNoImprovement {
		t.Fatalf("unexpected round-trip masked metric: %+v", roundTrip.Metrics)
	}

	// Case 2: No high-water yet -> candidate 103 improves over baseline 100 by 3 >= min_gain(1) -> revealed.
	revealed := report.ApplyDisclosureWithOptions(raw, contract.DisclosureLadder, report.DisclosureOptions{
		MetricMinGains: map[string]float64{"score": 1},
	})
	if len(revealed.Metrics) != 1 || revealed.Metrics[0].Masked || revealed.Metrics[0].Candidate != 103 || revealed.Metrics[0].LadderStatus != gates.LadderStatusImproved {
		t.Fatalf("expected revealed improved metric, got %+v", revealed.Metrics)
	}
	// Held-out gate must still be opaque-sealed under ladder.
	hoGate := revealed.Gates[0]
	if !hoGate.Redacted || len(hoGate.Findings) != 0 || len(hoGate.Commands) != 0 {
		t.Fatalf("expected held_out opaque-sealed under ladder, got %+v", hoGate)
	}
}
