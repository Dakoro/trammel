package canary

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/report"
)

type memBaselineCache struct {
	entries map[string]string
	puts    int
}

func (m *memBaselineCache) GetBaseline(contractSHA, baseSHA string) (string, int64, bool, error) {
	st, ok := m.entries[contractSHA+"|"+baseSHA]
	return st, 12, ok, nil
}

func (m *memBaselineCache) PutBaseline(contractSHA, baseSHA, status string, _ int64) error {
	if m.entries == nil {
		m.entries = make(map[string]string)
	}
	m.entries[contractSHA+"|"+baseSHA] = status
	m.puts++
	return nil
}

func TestCanaryBaselineCacheHitAndBypass(t *testing.T) {
	repo := initCanaryRepo(t)
	c := &contract.Contract{
		SchemaVersion: 1,
		Name:          "cached-canary",
		SHA256:        "contract-sha-cache-test",
		CanonicalRepo: repo,
		BaseRef:       "main",
		Canaries: []contract.Canary{
			{Name: "c1", ExpectGateFail: contract.GateScope, Mutation: contract.Mutation{Kind: contract.MutationPatch, Content: "c1"}},
		},
	}

	var baselineRuns atomic.Int32
	verifyFn := func(_ context.Context, _ *contract.Contract, rawDiff []byte) (report.Verdict, error) {
		if len(rawDiff) == 0 {
			baselineRuns.Add(1)
			return report.Verdict{Status: report.VerdictPass}, nil
		}
		return report.Verdict{
			Status: report.VerdictFail,
			Gates:  []gates.Result{{Name: contract.GateScope, Status: gates.StatusFail}},
		}, nil
	}

	cache := &memBaselineCache{}

	// 1. Cold cache: runs baseline and stores PASS.
	rep1, err := RunWithOptions(context.Background(), c, verifyFn, Options{
		Jobs:          1,
		BaselineCache: cache,
	})
	if err != nil {
		t.Fatalf("run 1 error: %v", err)
	}
	if rep1.Status != StatusPass || rep1.BaselineStatus != report.VerdictPass || rep1.BaselineCached {
		t.Fatalf("run 1 unexpected report: %+v", rep1)
	}
	if baselineRuns.Load() != 1 || cache.puts != 1 {
		t.Fatalf("run 1 expected 1 baseline run & 1 cache put, got runs=%d puts=%d", baselineRuns.Load(), cache.puts)
	}

	// 2. Warm cache: skips baseline execution and marks PASS (cached).
	rep2, err := RunWithOptions(context.Background(), c, verifyFn, Options{
		Jobs:          1,
		BaselineCache: cache,
	})
	if err != nil {
		t.Fatalf("run 2 error: %v", err)
	}
	if rep2.Status != StatusPass || rep2.BaselineStatus != BaselineCached || !rep2.BaselineCached {
		t.Fatalf("run 2 expected PASS (cached), got %+v", rep2)
	}
	if baselineRuns.Load() != 1 {
		t.Fatalf("run 2 should NOT have re-executed baseline, got runs=%d", baselineRuns.Load())
	}

	// 3. Bypass with NoBaselineCache=true: re-executes baseline and updates cache.
	rep3, err := RunWithOptions(context.Background(), c, verifyFn, Options{
		Jobs:            1,
		BaselineCache:   cache,
		NoBaselineCache: true,
	})
	if err != nil {
		t.Fatalf("run 3 error: %v", err)
	}
	if rep3.Status != StatusPass || rep3.BaselineStatus != report.VerdictPass || rep3.BaselineCached {
		t.Fatalf("run 3 expected fresh PASS, got %+v", rep3)
	}
	if baselineRuns.Load() != 2 || cache.puts != 2 {
		t.Fatalf("run 3 expected 2 baseline runs & 2 cache puts, got runs=%d puts=%d", baselineRuns.Load(), cache.puts)
	}
}
