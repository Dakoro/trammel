package ablation

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnonymizeDiffStripsIdentifyingHeadersAndPreservesHunks(t *testing.T) {
	raw := `From 9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c Mon Sep 17 00:00:00 2001
From: Alice SecretAuthor <alice@secret.internal>
Date: Thu, 24 Dec 2026 18:00:00 +0100
Subject: [PATCH] feature/secret-branch-name implement fast path

Detailed commit comment mentioning condition A and model claude.
Signed-off-by: Alice SecretAuthor <alice@secret.internal>
---
 app.go | 3 ++-
 1 file changed, 2 insertions(+), 1 deletion(-)

diff --git a/app.go b/app.go
index 1234567890abcdef..fedcba0987654321 100644
--- a/app.go	2026-12-24 18:00:00 +0100
+++ b/app.go	2026-12-24 18:01:00 +0100
@@ -1,3 +1,4 @@
 package app
+// index inside hunk must stay intact
+// -- also inside hunk must stay intact
-func V() int { return 1 }
+func V() int { return 2 }
-- 
2.45.0
`

	got := string(AnonymizeDiff([]byte(raw)))

	forbidden := []string{
		"9f8e7d6c5b4a3210",
		"Alice SecretAuthor",
		"alice@secret.internal",
		"feature/secret-branch-name",
		"condition A",
		"1234567890abcdef",
		"fedcba0987654321",
		"2026-12-24 18:00:00",
		"2.45.0",
	}
	for _, needle := range forbidden {
		if strings.Contains(got, needle) {
			t.Errorf("AnonymizeDiff leaked %q:\n%s", needle, got)
		}
	}

	required := []string{
		"diff --git a/app.go b/app.go",
		"--- a/app.go\n+++ b/app.go\n",
		"+// index inside hunk must stay intact",
		"+// -- also inside hunk must stay intact",
		"-func V() int { return 1 }",
		"+func V() int { return 2 }",
	}
	for _, want := range required {
		if !strings.Contains(got, want) {
			t.Errorf("AnonymizeDiff missing required hunk content %q:\n%s", want, got)
		}
	}
}

func initAblationRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.email", "author@secret.example")
	mustGit("config", "user.name", "Secret Author")

	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "app.txt")
	mustGit("commit", "-m", "initial")

	mustGit("checkout", "-b", "branch-cond-a1")
	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("base\nfrom-a1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("commit", "-am", "secret branch-cond-a1 commit")

	mustGit("checkout", "main")
	return repo
}

func TestRunBlindDiffManifestSeparationAndDeterministicSeed(t *testing.T) {
	repo := initAblationRepo(t)
	hostDir := t.TempDir()
	outDir := filepath.Join(hostDir, "blinded")
	patchPath := filepath.Join(hostDir, "b1.patch")
	if err := os.WriteFile(patchPath, []byte(`From deadbeefdeadbeefdeadbeefdeadbeefdeadbeef Mon Sep 17 00:00:00 2001
From: Secret <secret@example.com>
Subject: [PATCH] cond-b1

diff --git a/app.txt b/app.txt
index 1111111..2222222 100644
--- a/app.txt
+++ b/app.txt
@@ -1 +1,2 @@
 base
+from-b1
-- 
2.43.0
`), 0o644); err != nil {
		t.Fatal(err)
	}

	items := []BlindItem{
		{Condition: "A", Replicate: 1, RefOrDiff: "branch-cond-a1"},
		{Condition: "B", Replicate: 1, RefOrDiff: patchPath},
	}

	// Reject manifest inside repo directly and via symlink.
	repoLink := filepath.Join(hostDir, "repo_link")
	if err := os.Symlink(repo, repoLink); err != nil {
		t.Fatal(err)
	}
	for _, badManifest := range []string{
		filepath.Join(repo, "manifest.json"),
		filepath.Join(repoLink, "manifest.json"),
		filepath.Join(outDir, "manifest.json"),
	} {
		if _, err := RunBlindDiff(context.Background(), BlindDiffOptions{
			RepoDir:      repo,
			BaseRef:      "main",
			OutDir:       outDir,
			ManifestPath: badManifest,
			Seed:         42,
			SeedSet:      true,
			Items:        items,
		}); err == nil {
			t.Fatalf("expected security error for manifest %q", badManifest)
		}
	}

	// Reproducible order with identical --seed across two runs.
	out1 := filepath.Join(hostDir, "out1")
	man1 := filepath.Join(hostDir, "man1.json")
	out2 := filepath.Join(hostDir, "out2")
	man2 := filepath.Join(hostDir, "man2.json")

	res1, err := RunBlindDiff(context.Background(), BlindDiffOptions{
		RepoDir: repo, BaseRef: "main", OutDir: out1, ManifestPath: man1, Seed: 1337, SeedSet: true, Items: items,
	})
	if err != nil {
		t.Fatalf("RunBlindDiff #1: %v", err)
	}
	res2, err := RunBlindDiff(context.Background(), BlindDiffOptions{
		RepoDir: repo, BaseRef: "main", OutDir: out2, ManifestPath: man2, Seed: 1337, SeedSet: true, Items: items,
	})
	if err != nil {
		t.Fatalf("RunBlindDiff #2: %v", err)
	}
	if res1.Count != 2 || res2.Count != 2 {
		t.Fatalf("expected 2 blinded diffs")
	}

	m1, err := LoadManifest(man1)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := LoadManifest(man2)
	if err != nil {
		t.Fatal(err)
	}
	for i := range m1.Entries {
		if m1.Entries[i].CandidateID != m2.Entries[i].CandidateID ||
			m1.Entries[i].Condition != m2.Entries[i].Condition ||
			m1.Entries[i].Replicate != m2.Entries[i].Replicate {
			t.Fatalf("seed 1337 not reproducible: %+v vs %+v", m1.Entries, m2.Entries)
		}
		diffBytes, err := os.ReadFile(filepath.Join(out1, m1.Entries[i].DiffFile))
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{"deadbeef", "Secret", "cond-b1", "branch-cond-a1", "index 1111111"} {
			if strings.Contains(string(diffBytes), leak) {
				t.Errorf("blinded diff %s leaked %q:\n%s", m1.Entries[i].DiffFile, leak, string(diffBytes))
			}
		}
	}

	info, err := os.Stat(man1)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("expected manifest mode 0600, got %o", info.Mode().Perm())
	}
}

func TestScoreDecisionsPruningAndLeakedDisqualification(t *testing.T) {
	makeManifest := func(conds []string, reps int) Manifest {
		var entries []ManifestEntry
		idx := 0
		for _, c := range conds {
			for r := 1; r <= reps; r++ {
				idx++
				entries = append(entries, ManifestEntry{
					CandidateID: "cand-" + c + "-" + string(rune('0'+r)),
					Condition:   c,
					Replicate:   r,
				})
			}
		}
		return Manifest{SchemaVersion: 1, Entries: entries}
	}

	baseSpec := PreregSpec{
		TaskIDs:              []string{"task-1"},
		ReplicatesRequired:   3,
		MinMedianGain:        2.0,
		AllowProbeRegression: false,
		Conditions:           []string{"C", "B", "A"},
	}

	t.Run("PROMOTE B and prune A for insufficient gain", func(t *testing.T) {
		man := makeManifest([]string{"C", "B", "A"}, 3)
		results := []GradedResult{
			{CandidateID: "cand-C-1", TaskID: "task-1", RubricScore: 5.0, ProbePassed: true},
			{CandidateID: "cand-C-2", TaskID: "task-1", RubricScore: 6.0, ProbePassed: true},
			{CandidateID: "cand-C-3", TaskID: "task-1", RubricScore: 7.0, ProbePassed: true},

			{CandidateID: "cand-B-1", TaskID: "task-1", RubricScore: 8.0, ProbePassed: true},
			{CandidateID: "cand-B-2", TaskID: "task-1", RubricScore: 8.5, ProbePassed: true},
			{CandidateID: "cand-B-3", TaskID: "task-1", RubricScore: 9.0, ProbePassed: true},

			{CandidateID: "cand-A-1", TaskID: "task-1", RubricScore: 9.0, ProbePassed: true},
			{CandidateID: "cand-A-2", TaskID: "task-1", RubricScore: 9.5, ProbePassed: true},
			{CandidateID: "cand-A-3", TaskID: "task-1", RubricScore: 10.0, ProbePassed: true},
		}
		rep, err := Score(baseSpec, man, results)
		if err != nil {
			t.Fatalf("Score error: %v", err)
		}
		if rep.Decision != DecisionPromote || rep.Winner != "B" {
			t.Fatalf("expected PROMOTE winner=B, got decision=%s winner=%q", rep.Decision, rep.Winner)
		}
		if len(rep.PrunedConditions) != 1 || rep.PrunedConditions[0].Condition != "A" ||
			rep.PrunedConditions[0].Reason != PruneReasonInsufficientGain {
			t.Fatalf("expected A pruned for insufficient_median_gain, got %+v", rep.PrunedConditions)
		}
	})

	t.Run("HOLD leanest C when B regresses probes and A lacks gain", func(t *testing.T) {
		man := makeManifest([]string{"C", "B", "A"}, 3)
		results := []GradedResult{
			{CandidateID: "cand-C-1", TaskID: "task-1", RubricScore: 7.0, ProbePassed: true},
			{CandidateID: "cand-C-2", TaskID: "task-1", RubricScore: 7.5, ProbePassed: true},
			{CandidateID: "cand-C-3", TaskID: "task-1", RubricScore: 8.0, ProbePassed: true},

			// Higher median (+2.5) but probe regressed (2/3 < 3/3) -> pruned for probe_regression!
			{CandidateID: "cand-B-1", TaskID: "task-1", RubricScore: 10.0, ProbePassed: true},
			{CandidateID: "cand-B-2", TaskID: "task-1", RubricScore: 10.0, ProbePassed: true},
			{CandidateID: "cand-B-3", TaskID: "task-1", RubricScore: 10.0, ProbePassed: false},

			// Probe passes, but median gain (+1.0 < 2.0) -> pruned for insufficient_median_gain!
			{CandidateID: "cand-A-1", TaskID: "task-1", RubricScore: 8.5, ProbePassed: true},
			{CandidateID: "cand-A-2", TaskID: "task-1", RubricScore: 8.5, ProbePassed: true},
			{CandidateID: "cand-A-3", TaskID: "task-1", RubricScore: 8.5, ProbePassed: true},
		}
		rep, err := Score(baseSpec, man, results)
		if err != nil {
			t.Fatalf("Score error: %v", err)
		}
		if rep.Decision != DecisionHold || rep.Winner != "C" {
			t.Fatalf("expected HOLD winner=C, got decision=%s winner=%q", rep.Decision, rep.Winner)
		}
		if len(rep.PrunedConditions) != 2 ||
			rep.PrunedConditions[0].Condition != "B" || rep.PrunedConditions[0].Reason != PruneReasonProbeRegression ||
			rep.PrunedConditions[1].Condition != "A" || rep.PrunedConditions[1].Reason != PruneReasonInsufficientGain {
			t.Fatalf("unexpected pruned_conditions: %+v", rep.PrunedConditions)
		}
	})

	t.Run("REJECT when surviving condition fails all probes", func(t *testing.T) {
		man := makeManifest([]string{"C", "B"}, 3)
		spec := PreregSpec{
			TaskIDs:              []string{"task-1"},
			ReplicatesRequired:   3,
			MinMedianGain:        2.0,
			AllowProbeRegression: false,
			Conditions:           []string{"C", "B"},
		}
		results := []GradedResult{
			{CandidateID: "cand-C-1", TaskID: "task-1", RubricScore: 6.0, ProbePassed: false},
			{CandidateID: "cand-C-2", TaskID: "task-1", RubricScore: 6.0, ProbePassed: false},
			{CandidateID: "cand-C-3", TaskID: "task-1", RubricScore: 6.0, ProbePassed: false},

			{CandidateID: "cand-B-1", TaskID: "task-1", RubricScore: 9.0, ProbePassed: false},
			{CandidateID: "cand-B-2", TaskID: "task-1", RubricScore: 9.0, ProbePassed: false},
			{CandidateID: "cand-B-3", TaskID: "task-1", RubricScore: 9.0, ProbePassed: false},
		}
		rep, err := Score(spec, man, results)
		if err != nil {
			t.Fatalf("Score error: %v", err)
		}
		if rep.Decision != DecisionReject || rep.Winner != "" {
			t.Fatalf("expected REJECT with empty winner, got decision=%s winner=%q", rep.Decision, rep.Winner)
		}
		if raw, err := FormatScoreJSON(rep); err != nil || !json.Valid(raw) {
			t.Fatalf("invalid score JSON: %v", err)
		}
	})

	t.Run("leaked replicate disqualified -> insufficient replicates error", func(t *testing.T) {
		man := makeManifest([]string{"C", "B"}, 3)
		spec := PreregSpec{
			TaskIDs:            []string{"task-1"},
			ReplicatesRequired: 3,
			MinMedianGain:      1.0,
			Conditions:         []string{"C", "B"},
		}
		results := []GradedResult{
			{CandidateID: "cand-C-1", TaskID: "task-1", RubricScore: 7.0, ProbePassed: true},
			{CandidateID: "cand-C-2", TaskID: "task-1", RubricScore: 7.0, ProbePassed: true},
			{CandidateID: "cand-C-3", TaskID: "task-1", RubricScore: 7.0, ProbePassed: true},

			{CandidateID: "cand-B-1", TaskID: "task-1", RubricScore: 9.0, ProbePassed: true},
			{CandidateID: "cand-B-2", TaskID: "task-1", RubricScore: 9.0, ProbePassed: true},
			{CandidateID: "cand-B-3", TaskID: "task-1", RubricScore: 9.0, ProbePassed: true, Leaked: true}, // disqualified!
		}
		_, err := Score(spec, man, results)
		if err == nil || !strings.Contains(err.Error(), "leaked") {
			t.Fatalf("expected insufficient replicates error mentioning leaked, got: %v", err)
		}
	})

	t.Run("leaked replicate excluded from median when enough valid replicates remain", func(t *testing.T) {
		man := makeManifest([]string{"C", "B"}, 4)
		spec := PreregSpec{
			TaskIDs:            []string{"task-1"},
			ReplicatesRequired: 3,
			MinMedianGain:      2.0,
			Conditions:         []string{"C", "B"},
		}
		results := []GradedResult{
			{CandidateID: "cand-C-1", TaskID: "task-1", RubricScore: 5.0, ProbePassed: true},
			{CandidateID: "cand-C-2", TaskID: "task-1", RubricScore: 5.0, ProbePassed: true},
			{CandidateID: "cand-C-3", TaskID: "task-1", RubricScore: 5.0, ProbePassed: true},
			// Leaked outlier (100.0) must NOT inflate C's median!
			{CandidateID: "cand-C-4", TaskID: "task-1", RubricScore: 100.0, ProbePassed: true, Leaked: true},

			{CandidateID: "cand-B-1", TaskID: "task-1", RubricScore: 8.0, ProbePassed: true},
			{CandidateID: "cand-B-2", TaskID: "task-1", RubricScore: 8.0, ProbePassed: true},
			{CandidateID: "cand-B-3", TaskID: "task-1", RubricScore: 8.0, ProbePassed: true},
		}
		rep, err := Score(spec, man, results)
		if err != nil {
			t.Fatalf("Score error: %v", err)
		}
		if rep.Decision != DecisionPromote || rep.Winner != "B" {
			t.Fatalf("expected PROMOTE B, got %+v", rep)
		}
		if rep.Scorecard[0].Median != 5.0 || rep.Scorecard[0].LeakedReplicates != 1 {
			t.Fatalf("expected C median=5.0 leaked=1, got %+v", rep.Scorecard[0])
		}
	})
}
