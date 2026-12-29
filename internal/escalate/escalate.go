package escalate

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
)

const (
	ReasonSpecConflict     = "spec_conflict"
	ReasonInsufficientSpec = "insufficient_spec"
	ReasonEnvDefect        = "env_defect"

	StatusEscalated = "ESCALATED"

	MaxEvidenceExcerptBytes = 64 * 1024 // 64 KiB cap for inline evidence_excerpt.
)

// ValidReason reports whether r is one of the accepted escalation reasons.
func ValidReason(r string) bool {
	return r == ReasonSpecConflict || r == ReasonInsufficientSpec || r == ReasonEnvDefect
}

// Options configures a structured out-of-verdicts escalation write.
type Options struct {
	ContractPath string
	RepoOverride string
	BaseOverride string
	Reason       string
	EvidenceFile string
	OutPath      string
	TaskID       string
	Model        string
	Harness      string
}

// Record is the JSONL line persisted to the host-side escalations file.
type Record struct {
	SchemaVersion     int    `json:"schema_version"`
	EscalationID      string `json:"escalation_id"`
	EscalatedAt       string `json:"escalated_at"`
	Status            string `json:"status"`
	ContractName      string `json:"contract_name"`
	ContractSHA256    string `json:"contract_sha256"`
	BaseSHA           string `json:"base_sha"`
	TaskID            string `json:"task_id"`
	Model             string `json:"model"`
	Harness           string `json:"harness"`
	Reason            string `json:"reason"`
	EvidenceSHA256    string `json:"evidence_sha256"`
	EvidenceBytes     int64  `json:"evidence_bytes"`
	EvidenceTruncated bool   `json:"evidence_truncated"`
	EvidenceExcerpt   string `json:"evidence_excerpt"`
}

// Summary is the structured output returned to the caller on exit_code = 0.
type Summary struct {
	SchemaVersion     int    `json:"schema_version"`
	Status            string `json:"status"`
	EscalationID      string `json:"escalation_id"`
	EscalatedAt       string `json:"escalated_at"`
	ContractName      string `json:"contract_name"`
	ContractSHA256    string `json:"contract_sha256"`
	BaseSHA           string `json:"base_sha"`
	Reason            string `json:"reason"`
	EvidenceSHA256    string `json:"evidence_sha256"`
	EvidenceBytes     int64  `json:"evidence_bytes"`
	EvidenceTruncated bool   `json:"evidence_truncated"`
	Out               string `json:"out"`
}

// Execute validates all inputs fail-closed, reads and bounds the evidence file,
// and appends one atomic JSONL record to OutPath under an exclusive Flock.
// It never opens or modifies trammel.db.
func Execute(ctx context.Context, opts Options) (Summary, error) {
	if strings.TrimSpace(opts.ContractPath) == "" {
		return Summary{}, fmt.Errorf("--contract is required")
	}
	if strings.TrimSpace(opts.Reason) == "" {
		return Summary{}, fmt.Errorf("--reason is required")
	}
	if !ValidReason(opts.Reason) {
		return Summary{}, fmt.Errorf("--reason must be one of %s, %s, %s (got %q)",
			ReasonSpecConflict, ReasonInsufficientSpec, ReasonEnvDefect, opts.Reason)
	}
	if strings.TrimSpace(opts.EvidenceFile) == "" {
		return Summary{}, fmt.Errorf("--evidence-file is required")
	}
	if strings.TrimSpace(opts.OutPath) == "" {
		return Summary{}, fmt.Errorf("--out is required")
	}

	c, err := contract.Load(opts.ContractPath, contract.LoadOptions{
		RepoOverride:    opts.RepoOverride,
		BaseRefOverride: opts.BaseOverride,
	})
	if err != nil {
		return Summary{}, err
	}

	// Physical host/repo separation: --out must never resolve inside repo (including dangling symlinks).
	canonOut, err := contract.CanonicalPath(opts.OutPath)
	if err != nil {
		return Summary{}, fmt.Errorf("resolve --out %q: %w", opts.OutPath, err)
	}
	if contract.IsPathWithin(c.CanonicalRepo, canonOut) {
		return Summary{}, fmt.Errorf("security violation: --out (%q) must reside outside repo (%q)", opts.OutPath, c.CanonicalRepo)
	}

	baseSHA, err := gitwt.ResolveRef(ctx, c.CanonicalRepo, c.BaseRef)
	if err != nil {
		return Summary{}, err
	}

	evSHA, evBytes, evExcerpt, evTruncated, err := ReadEvidenceFile(opts.EvidenceFile)
	if err != nil {
		return Summary{}, err
	}

	return AppendRecord(ctx, c, baseSHA, opts.OutPath, AppendInput{
		Reason:            opts.Reason,
		TaskID:            opts.TaskID,
		Model:             opts.Model,
		Harness:           opts.Harness,
		EvidenceSHA256:    evSHA,
		EvidenceBytes:     evBytes,
		EvidenceExcerpt:   evExcerpt,
		EvidenceTruncated: evTruncated,
	})
}

// AppendInput carries already-validated evidence metadata for AppendRecord
// (used by both the local CLI and the authority daemon).
type AppendInput struct {
	Reason            string
	TaskID            string
	Model             string
	Harness           string
	EvidenceSHA256    string
	EvidenceBytes     int64
	EvidenceExcerpt   string
	EvidenceTruncated bool
}

// AppendRecord writes one Flock-synchronized atomic JSONL escalation record
// to outPath (validated outside c.CanonicalRepo) without touching trammel.db.
func AppendRecord(ctx context.Context, c *contract.Contract, baseSHA, outPath string, in AppendInput) (Summary, error) {
	if c == nil {
		return Summary{}, fmt.Errorf("contract is required")
	}
	if !ValidReason(in.Reason) {
		return Summary{}, fmt.Errorf("--reason must be one of %s, %s, %s (got %q)",
			ReasonSpecConflict, ReasonInsufficientSpec, ReasonEnvDefect, in.Reason)
	}
	if strings.TrimSpace(outPath) == "" {
		return Summary{}, fmt.Errorf("--out is required")
	}
	if in.EvidenceBytes <= 0 || len(in.EvidenceExcerpt) == 0 {
		return Summary{}, fmt.Errorf("evidence content is empty")
	}
	if strings.IndexByte(in.EvidenceExcerpt, 0) >= 0 {
		return Summary{}, fmt.Errorf("evidence appears to be binary (contains NUL byte)")
	}

	excerpt := in.EvidenceExcerpt
	truncated := in.EvidenceTruncated
	if len(excerpt) > MaxEvidenceExcerptBytes {
		raw := []byte(excerpt[:MaxEvidenceExcerptBytes])
		for len(raw) > 0 && !utf8.Valid(raw) && len(raw) > MaxEvidenceExcerptBytes-4 {
			raw = raw[:len(raw)-1]
		}
		excerpt = string(raw)
		truncated = true
	}

	evSHA := strings.TrimSpace(in.EvidenceSHA256)
	if evSHA == "" {
		sum := sha256.Sum256([]byte(excerpt))
		evSHA = hex.EncodeToString(sum[:])
	}

	// Physical host/repo separation: outPath must never resolve inside repo (including dangling symlinks).
	canonOut, err := contract.CanonicalPath(outPath)
	if err != nil {
		return Summary{}, fmt.Errorf("resolve --out %q: %w", outPath, err)
	}
	if contract.IsPathWithin(c.CanonicalRepo, canonOut) {
		return Summary{}, fmt.Errorf("security violation: --out (%q) must reside outside repo (%q)", outPath, c.CanonicalRepo)
	}

	escID, err := newUUIDv4()
	if err != nil {
		return Summary{}, fmt.Errorf("generate escalation_id: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)

	rec := Record{
		SchemaVersion:     contract.SchemaVersion1,
		EscalationID:      escID,
		EscalatedAt:       now,
		Status:            StatusEscalated,
		ContractName:      c.Name,
		ContractSHA256:    c.SHA256,
		BaseSHA:           baseSHA,
		TaskID:            in.TaskID,
		Model:             in.Model,
		Harness:           in.Harness,
		Reason:            in.Reason,
		EvidenceSHA256:    evSHA,
		EvidenceBytes:     in.EvidenceBytes,
		EvidenceTruncated: truncated,
		EvidenceExcerpt:   excerpt,
	}

	line, err := json.Marshal(rec)
	if err != nil {
		return Summary{}, fmt.Errorf("marshal escalation record: %w", err)
	}
	line = append(line, '\n')

	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return Summary{}, fmt.Errorf("resolve --out path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o700); err != nil {
		return Summary{}, fmt.Errorf("create --out parent dir: %w", err)
	}

	// Re-check canonical path after parent creation in case of symlink manipulation.
	canonOutAfter, err := contract.CanonicalPath(absOut)
	if err != nil {
		return Summary{}, fmt.Errorf("verify --out path: %w", err)
	}
	if contract.IsPathWithin(c.CanonicalRepo, canonOutAfter) {
		return Summary{}, fmt.Errorf("security violation: --out (%q) must reside outside repo (%q)", outPath, c.CanonicalRepo)
	}

	unlock, err := acquireFileLock(ctx, absOut+".lock")
	if err != nil {
		return Summary{}, err
	}
	defer func() {
		_ = unlock()
	}()

	f, err := os.OpenFile(absOut, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return Summary{}, fmt.Errorf("open --out %q: %w", absOut, err)
	}
	_, writeErr := f.Write(line)
	var syncErr error
	if writeErr == nil {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return Summary{}, fmt.Errorf("append escalation record: %w", writeErr)
	}
	if syncErr != nil {
		return Summary{}, fmt.Errorf("fsync escalation record: %w", syncErr)
	}
	if closeErr != nil {
		return Summary{}, fmt.Errorf("close escalation output: %w", closeErr)
	}

	return Summary{
		SchemaVersion:     contract.SchemaVersion1,
		Status:            StatusEscalated,
		EscalationID:      escID,
		EscalatedAt:       now,
		ContractName:      c.Name,
		ContractSHA256:    c.SHA256,
		BaseSHA:           baseSHA,
		Reason:            in.Reason,
		EvidenceSHA256:    evSHA,
		EvidenceBytes:     in.EvidenceBytes,
		EvidenceTruncated: truncated,
		Out:               absOut,
	}, nil
}

// ReadEvidenceFile reads a non-empty text file, hashes its complete content,
// rejects binary NUL bytes, and caps the inline excerpt at MaxEvidenceExcerptBytes (64 KiB).
func ReadEvidenceFile(path string) (shaHex string, totalBytes int64, excerpt string, truncated bool, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", 0, "", false, fmt.Errorf("stat --evidence-file %q: %w", path, err)
	}
	if info.IsDir() {
		return "", 0, "", false, fmt.Errorf("--evidence-file %q is a directory", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return "", 0, "", false, fmt.Errorf("open --evidence-file %q: %w", path, err)
	}
	defer f.Close()

	hasher := sha256.New()
	var excerptBuf bytes.Buffer
	buf := make([]byte, 32*1024)

	for {
		n, rErr := f.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if bytes.IndexByte(chunk, 0) >= 0 {
				return "", 0, "", false, fmt.Errorf("--evidence-file %q appears to be binary (contains NUL byte)", path)
			}
			_, _ = hasher.Write(chunk)
			totalBytes += int64(n)

			rem := MaxEvidenceExcerptBytes - excerptBuf.Len()
			if rem > 0 {
				if n <= rem {
					_, _ = excerptBuf.Write(chunk)
				} else {
					_, _ = excerptBuf.Write(chunk[:rem])
					truncated = true
				}
			} else {
				truncated = true
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return "", 0, "", false, fmt.Errorf("read --evidence-file %q: %w", path, rErr)
		}
	}

	if totalBytes == 0 {
		return "", 0, "", false, fmt.Errorf("--evidence-file %q is empty", path)
	}

	rawExcerpt := excerptBuf.Bytes()
	if truncated {
		// Trim any trailing incomplete UTF-8 multi-byte sequence caused by the byte cap.
		for len(rawExcerpt) > 0 && !utf8.Valid(rawExcerpt) && len(rawExcerpt) > excerptBuf.Len()-4 {
			rawExcerpt = rawExcerpt[:len(rawExcerpt)-1]
		}
	}

	return hex.EncodeToString(hasher.Sum(nil)), totalBytes, string(rawExcerpt), truncated, nil
}

// FormatJSON marshals Summary as indented JSON.
func FormatJSON(s Summary) ([]byte, error) {
	return json.MarshalIndent(s, "", "  ")
}

// FormatHuman renders Summary for terminal display.
func FormatHuman(s Summary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Status:     %s\n", s.Status)
	fmt.Fprintf(&b, "Escalation: %s\n", s.EscalationID)
	fmt.Fprintf(&b, "Contract:   %s [%s]\n", s.ContractName, shortHash(s.ContractSHA256))
	fmt.Fprintf(&b, "Base SHA:   %s\n", s.BaseSHA)
	fmt.Fprintf(&b, "Reason:     %s\n", s.Reason)
	fmt.Fprintf(&b, "Evidence:   %d byte(s), sha256=%s (truncated=%t)\n", s.EvidenceBytes, shortHash(s.EvidenceSHA256), s.EvidenceTruncated)
	fmt.Fprintf(&b, "Output:     %s\n", s.Out)
	return b.String()
}

func shortHash(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:]), nil
}
