package compare

import (
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
)

func TestParseCandidateSpecStrict(t *testing.T) {
	c1, err := ParseCandidateSpec("label=a,model=claude,harness=pi,diff=/tmp/a.patch")
	if err != nil {
		t.Fatalf("expected valid diff candidate, got %v", err)
	}
	if c1.Label != "a" || c1.Model != "claude" || c1.Harness != "pi" || c1.DiffPath != "/tmp/a.patch" || c1.Branch != "" {
		t.Fatalf("unexpected spec: %+v", c1)
	}

	c2, err := ParseCandidateSpec("branch=feat/x,label=b,model=gemini")
	if err != nil {
		t.Fatalf("expected valid branch candidate, got %v", err)
	}
	if c2.Label != "b" || c2.Branch != "feat/x" || c2.Model != "gemini" || c2.DiffPath != "" {
		t.Fatalf("unexpected spec: %+v", c2)
	}

	badSpecs := []string{
		"",
		"label=a",                                   // neither diff nor branch
		"diff=/tmp/a.patch",                         // missing label
		"label=a,diff=/tmp/a.patch,branch=feat/x",   // both diff and branch
		"label=a,diff=/tmp/a.patch,unknown=1",       // unknown key
		"label=a,label=b,diff=/tmp/a.patch",         // duplicate key
		"label=a,diff=/tmp/a.patch,",                // trailing comma
		"label=a,malformedtoken,diff=/tmp/a.patch",  // missing =
		"label=a,diff=",                             // empty value
	}
	for _, raw := range badSpecs {
		if _, err := ParseCandidateSpec(raw); err == nil {
			t.Errorf("ParseCandidateSpec(%q): expected error, got nil", raw)
		}
	}

	// Duplicate labels across specs rejected.
	if err := ValidateCandidates([]CandidateSpec{
		{Label: "dup", DiffPath: "a.patch"},
		{Label: "dup", Branch: "b"},
	}); err == nil {
		t.Fatalf("expected error on duplicate labels")
	}
}

func TestRankEntriesDeterministicOrdering(t *testing.T) {
	f64 := func(v float64) *float64 { return &v }

	entries := []Entry{
		{Label: "err-1", Status: report.VerdictError, NetLOC: -10, DurationMS: 1},
		{Label: "fail-1", Status: report.VerdictFail, NetLOC: -5, DurationMS: 5},
		{Label: "pass-tie-b", Status: report.VerdictPass, MetricGain: f64(5.0), NetLOC: 10, DurationMS: 100},
		{Label: "pass-tie-a", Status: report.VerdictPass, MetricGain: f64(5.0), NetLOC: 10, DurationMS: 100},
		{Label: "pass-faster", Status: report.VerdictPass, MetricGain: f64(5.0), NetLOC: 10, DurationMS: 50},
		{Label: "pass-leaner", Status: report.VerdictPass, MetricGain: f64(5.0), NetLOC: -3, DurationMS: 900},
		{Label: "pass-best-metric", Status: report.VerdictPass, MetricGain: f64(8.5), NetLOC: 40, DurationMS: 999},
	}

	RankEntries(entries)

	want := []string{
		"pass-best-metric", // 1. highest metric gain
		"pass-leaner",      // 2. same metric gain (5.0), lowest net_loc (-3)
		"pass-faster",      // 3. same metric gain (5.0), same net_loc (10), lowest duration (50)
		"pass-tie-a",       // 4. tie-breaker: label "pass-tie-a" < "pass-tie-b"
		"pass-tie-b",       // 5.
		"fail-1",           // 6. FAIL after PASS
		"err-1",            // 7. ERROR after FAIL
	}
	if len(entries) != len(want) {
		t.Fatalf("len=%d want %d", len(entries), len(want))
	}
	for i, w := range want {
		if entries[i].Label != w || entries[i].Rank != i+1 {
			t.Errorf("pos %d: got (rank=%d, label=%q), want (rank=%d, label=%q)",
				i, entries[i].Rank, entries[i].Label, i+1, w)
		}
	}
}

func TestEntryFromRunRecordNeverUsesPrivateVerdictJSON(t *testing.T) {
	const secret = "PRIVATE_HELD_OUT_SECRET_CMP_99"
	rawV := report.Verdict{
		SchemaVersion: 1,
		Status:        report.VerdictFail,
		Disclosure:    contract.DisclosureOpaque,
		Gates: []gates.Result{
			{
				Name:    contract.GateHeldOut,
				Status:  gates.StatusFail,
				Summary: "failed",
				Findings: []gates.Finding{
					{RuleID: "secret-rule", Message: secret},
				},
				Commands: []gates.CommandOutcome{
					{ID: "secret-rule", Status: gates.StatusFail, Stdout: secret},
				},
			},
		},
	}
	pubV := report.ApplyDisclosure(rawV, contract.DisclosureOpaque)
	pubJSON, _ := report.FormatJSON(pubV)
	fullJSON, _ := report.FormatJSON(rawV)

	entry := EntryFromRunRecord(store.RunRecord{
		ID:                  "run-1",
		Label:               "cand-a",
		Status:              report.VerdictFail,
		VerdictJSON:         string(fullJSON),
		RedactedVerdictJSON: string(pubJSON),
	})
	rep := BuildReport(Report{
		Mode:           ModeFromDB,
		ContractSHA256: "abc",
		Entries:        []Entry{entry},
	})
	jBytes, _ := FormatJSON(rep)
	hStr := FormatHuman(rep)
	for _, needle := range []string{secret, "secret-rule"} {
		if strings.Contains(string(jBytes), needle) || strings.Contains(hStr, needle) {
			t.Fatalf("compare report leaked %q:\njson=%s\nhuman=%s", needle, string(jBytes), hStr)
		}
	}
}
