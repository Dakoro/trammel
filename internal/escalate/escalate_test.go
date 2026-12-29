package escalate_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dakoro/trammel/internal/escalate"
	"github.com/dakoro/trammel/internal/store"
)

func setupEscalateFixture(t *testing.T) (repoDir, hostDir, contractPath, baseSHA string) {
	t.Helper()
	repoDir = t.TempDir()
	mustGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.email", "test@trammel.local")
	mustGit("config", "user.name", "Trammel Test")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "README.md")
	mustGit("commit", "-m", "initial")
	baseSHA = mustGit("rev-parse", "HEAD")

	hostDir = t.TempDir()
	contractPath = filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "escalate-demo"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	return repoDir, hostDir, contractPath, baseSHA
}

func TestEscalateValidationSeparationTruncationAndDBIsolation(t *testing.T) {
	ctx := context.Background()
	repoDir, hostDir, contractPath, baseSHA := setupEscalateFixture(t)

	// Create an existing DB to prove escalate never touches it.
	dbPath := filepath.Join(hostDir, "trammel.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	dbBefore, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)

	evFile := filepath.Join(hostDir, "evidence.txt")
	if err := os.WriteFile(evFile, []byte("spec requirement A conflicts with requirement B\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(hostDir, "nested", "escalations.jsonl")

	// 1. Reject invalid reason.
	if _, err := escalate.Execute(ctx, escalate.Options{
		ContractPath: contractPath,
		Reason:       "not_a_valid_reason",
		EvidenceFile: evFile,
		OutPath:      outFile,
	}); err == nil {
		t.Fatalf("expected invalid reason to fail")
	}

	// 2. Reject --out inside repo (direct and via dangling symlink).
	if _, err := escalate.Execute(ctx, escalate.Options{
		ContractPath: contractPath,
		Reason:       escalate.ReasonSpecConflict,
		EvidenceFile: evFile,
		OutPath:      filepath.Join(repoDir, "escalations.jsonl"),
	}); err == nil || !strings.Contains(err.Error(), "outside repo") {
		t.Fatalf("expected --out inside repo rejected, got err=%v", err)
	}
	danglingLink := filepath.Join(hostDir, "sneaky_link.jsonl")
	if err := os.Symlink(filepath.Join(repoDir, "target_inside_repo.jsonl"), danglingLink); err != nil {
		t.Fatal(err)
	}
	if _, err := escalate.Execute(ctx, escalate.Options{
		ContractPath: contractPath,
		Reason:       escalate.ReasonEnvDefect,
		EvidenceFile: evFile,
		OutPath:      danglingLink,
	}); err == nil || !strings.Contains(err.Error(), "outside repo") {
		t.Fatalf("expected dangling symlink --out into repo rejected, got err=%v", err)
	}

	// 3. Reject empty and binary NUL evidence files.
	emptyEv := filepath.Join(hostDir, "empty.txt")
	if err := os.WriteFile(emptyEv, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := escalate.Execute(ctx, escalate.Options{
		ContractPath: contractPath,
		Reason:       escalate.ReasonInsufficientSpec,
		EvidenceFile: emptyEv,
		OutPath:      outFile,
	}); err == nil {
		t.Fatalf("expected empty evidence file rejected")
	}

	binEv := filepath.Join(hostDir, "binary.bin")
	if err := os.WriteFile(binEv, []byte("abc\x00def"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := escalate.Execute(ctx, escalate.Options{
		ContractPath: contractPath,
		Reason:       escalate.ReasonEnvDefect,
		EvidenceFile: binEv,
		OutPath:      outFile,
	}); err == nil {
		t.Fatalf("expected binary NUL evidence file rejected")
	}

	// 4. Truncation > 64 KiB preserves full evidence_sha256 and evidence_bytes.
	bigContent := strings.Repeat("0123456789abcdef", 5000) // 80,000 bytes > 65,536
	bigSum := sha256.Sum256([]byte(bigContent))
	wantBigSHA := hex.EncodeToString(bigSum[:])
	bigEv := filepath.Join(hostDir, "big.txt")
	if err := os.WriteFile(bigEv, []byte(bigContent), 0o644); err != nil {
		t.Fatal(err)
	}

	summary, err := escalate.Execute(ctx, escalate.Options{
		ContractPath: contractPath,
		Reason:       escalate.ReasonSpecConflict,
		EvidenceFile: bigEv,
		OutPath:      outFile,
		TaskID:       "task-esc-1",
		Model:        "model-x",
		Harness:      "harness-y",
	})
	if err != nil {
		t.Fatalf("escalate.Execute: %v", err)
	}
	if summary.Status != escalate.StatusEscalated || summary.BaseSHA != baseSHA || !summary.EvidenceTruncated || summary.EvidenceBytes != int64(len(bigContent)) || summary.EvidenceSHA256 != wantBigSHA {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	// Verify file permissions 0600 and parent dir 0700.
	outInfo, err := os.Stat(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if outInfo.Mode().Perm() != 0o600 {
		t.Errorf("expected out file mode 0600, got %o", outInfo.Mode().Perm())
	}
	parentInfo, err := os.Stat(filepath.Dir(outFile))
	if err != nil {
		t.Fatal(err)
	}
	if parentInfo.Mode().Perm() != 0o700 {
		t.Errorf("expected parent dir mode 0700, got %o", parentInfo.Mode().Perm())
	}

	// Verify persisted JSONL record.
	rawLine, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var rec escalate.Record
	if err := json.Unmarshal(rawLine, &rec); err != nil {
		t.Fatalf("unmarshal JSONL line: %v", err)
	}
	if rec.Status != "ESCALATED" || !rec.EvidenceTruncated || len(rec.EvidenceExcerpt) != escalate.MaxEvidenceExcerptBytes || rec.EvidenceSHA256 != wantBigSHA || rec.TaskID != "task-esc-1" {
		t.Fatalf("unexpected persisted record: id=%s truncated=%t excerptLen=%d sha=%s", rec.EscalationID, rec.EvidenceTruncated, len(rec.EvidenceExcerpt), rec.EvidenceSHA256)
	}

	// Verify DB was never modified.
	dbAfter, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if !dbAfter.ModTime().Equal(dbBefore.ModTime()) || dbAfter.Size() != dbBefore.Size() {
		t.Fatalf("escalate modified existing trammel.db: before=(%v,%d) after=(%v,%d)",
			dbBefore.ModTime(), dbBefore.Size(), dbAfter.ModTime(), dbAfter.Size())
	}
}

func TestEscalateConcurrentAppendOnlyWrites(t *testing.T) {
	ctx := context.Background()
	_, hostDir, contractPath, _ := setupEscalateFixture(t)

	evFile := filepath.Join(hostDir, "ev.txt")
	if err := os.WriteFile(evFile, []byte("concurrent escalation evidence\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(hostDir, "concurrent_escalations.jsonl")

	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := escalate.Execute(ctx, escalate.Options{
				ContractPath: contractPath,
				Reason:       escalate.ReasonEnvDefect,
				EvidenceFile: evFile,
				OutPath:      outFile,
				TaskID:       "concurrent-task",
			})
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent escalate error: %v", err)
	}

	f, err := os.Open(outFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	seenIDs := make(map[string]struct{})
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 512*1024)
	lines := 0
	for scanner.Scan() {
		lines++
		var rec escalate.Record
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			t.Fatalf("corrupted JSONL line %d: %v\n%s", lines, err, scanner.Text())
		}
		if rec.EscalationID == "" || rec.Status != "ESCALATED" {
			t.Fatalf("invalid record on line %d: %+v", lines, rec)
		}
		if _, dup := seenIDs[rec.EscalationID]; dup {
			t.Fatalf("duplicate escalation_id %q", rec.EscalationID)
		}
		seenIDs[rec.EscalationID] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if lines != workers {
		t.Fatalf("expected %d JSONL lines, got %d", workers, lines)
	}
}
