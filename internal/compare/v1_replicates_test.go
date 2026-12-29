package compare

import (
	"math"
	"testing"

	"github.com/dakoro/trammel/internal/report"
)

func TestAggregateCandidatesReplicatesVarianceAndCosts(t *testing.T) {
	entries := []Entry{
		// Candidate A: 3/3 PASS, durations [100, 200, 400], net_loc [2, 4, 8], cost $0.30 each
		{Label: "cand-a", Model: "sonnet", Harness: "pi", HarnessVersion: "1.2.0", Status: report.VerdictPass, DurationMS: 100, NetLOC: 2, TokensIn: 1000, TokensOut: 200, CostUSD: 0.30},
		{Label: "cand-a", Model: "sonnet", Harness: "pi", HarnessVersion: "1.2.0", Status: report.VerdictPass, DurationMS: 200, NetLOC: 4, TokensIn: 1100, TokensOut: 250, CostUSD: 0.30},
		{Label: "cand-a", Model: "sonnet", Harness: "pi", HarnessVersion: "1.2.0", Status: report.VerdictPass, DurationMS: 400, NetLOC: 8, TokensIn: 900, TokensOut: 150, CostUSD: 0.30},
		// Candidate B: 1/3 PASS, total cost $0.60 -> cost_per_pass = $0.60
		{Label: "cand-b", Model: "flash", Harness: "cli", Status: report.VerdictPass, DurationMS: 50, NetLOC: 1, TokensIn: 500, TokensOut: 100, CostUSD: 0.20},
		{Label: "cand-b", Model: "flash", Harness: "cli", Status: report.VerdictFail, DurationMS: 60, NetLOC: 3, TokensIn: 500, TokensOut: 100, CostUSD: 0.20},
		{Label: "cand-b", Model: "flash", Harness: "cli", Status: report.VerdictFail, DurationMS: 70, NetLOC: 5, TokensIn: 500, TokensOut: 100, CostUSD: 0.20},
		// Candidate C: 0/2 PASS -> cost_per_pass must be nil
		{Label: "cand-c", Model: "bad", Harness: "cli", Status: report.VerdictFail, DurationMS: 10, NetLOC: 0, TokensIn: 100, TokensOut: 50, CostUSD: 0.10},
		{Label: "cand-c", Model: "bad", Harness: "cli", Status: report.VerdictFail, DurationMS: 30, NetLOC: 2, TokensIn: 100, TokensOut: 50, CostUSD: 0.10},
	}

	rep := BuildReport(Report{
		Mode:               ModeFromDB,
		ContractSHA256:     "abc",
		GroupedByCandidate: true,
		Entries:            entries,
	})

	if len(rep.Candidates) != 3 {
		t.Fatalf("expected 3 grouped candidates, got %d", len(rep.Candidates))
	}
	if rep.Winner != "cand-a" {
		t.Fatalf("expected winner cand-a, got %q", rep.Winner)
	}

	cA := rep.Candidates[0]
	if cA.Rank != 1 || cA.Label != "cand-a" || cA.RunsCount != 3 || cA.PassCount != 3 || math.Abs(cA.PassRate-1.0) > 1e-9 {
		t.Fatalf("unexpected cand-a summary: %+v", cA)
	}
	if math.Abs(cA.MedianDurationMS-200) > 1e-9 || math.Abs(cA.IQRDurationMS-150) > 1e-9 {
		t.Fatalf("unexpected cand-a duration stats: med=%v iqr=%v", cA.MedianDurationMS, cA.IQRDurationMS)
	}
	if math.Abs(cA.MedianNetLOC-4) > 1e-9 || math.Abs(cA.IQRNetLOC-3) > 1e-9 {
		t.Fatalf("unexpected cand-a net_loc stats: med=%v iqr=%v", cA.MedianNetLOC, cA.IQRNetLOC)
	}
	if cA.TotalTokensIn != 3000 || cA.TotalTokensOut != 600 || math.Abs(cA.TotalCostUSD-0.90) > 1e-9 {
		t.Fatalf("unexpected cand-a totals: %+v", cA)
	}
	if cA.CostPerPassUSD == nil || math.Abs(*cA.CostPerPassUSD-0.30) > 1e-9 {
		t.Fatalf("expected cand-a cost_per_pass=0.30, got %v", cA.CostPerPassUSD)
	}
	if cA.HarnessVersion != "1.2.0" {
		t.Fatalf("expected harness_version 1.2.0, got %q", cA.HarnessVersion)
	}

	cB := rep.Candidates[1]
	if cB.Rank != 2 || cB.Label != "cand-b" || cB.PassCount != 1 || cB.RunsCount != 3 {
		t.Fatalf("unexpected cand-b: %+v", cB)
	}
	if cB.CostPerPassUSD == nil || math.Abs(*cB.CostPerPassUSD-0.60) > 1e-9 {
		t.Fatalf("expected cand-b cost_per_pass=0.60, got %v", cB.CostPerPassUSD)
	}

	cC := rep.Candidates[2]
	if cC.Rank != 3 || cC.Label != "cand-c" || cC.PassCount != 0 || cC.CostPerPassUSD != nil {
		t.Fatalf("expected cand-c with nil cost_per_pass, got %+v", cC)
	}
}
