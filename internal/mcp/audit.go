package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
)

const (
	AuditKindTool     = "tool"
	AuditKindResource = "resource"

	AuditStatusOK    = "ok"
	AuditStatusError = "error"
)

// AuditRecord is one JSONL audit entry written by `trammel mcp serve --mcp-audit-log`.
// Raw tool arguments (such as candidate diffs) are never written in cleartext;
// only their canonical SHA-256 digest (args_sha256) is logged.
type AuditRecord struct {
	SchemaVersion  int    `json:"schema_version"`
	Timestamp      string `json:"timestamp"`
	Kind           string `json:"kind"`
	Name           string `json:"name"`
	ContractSHA256 string `json:"contract_sha256"`
	ArgsSHA256     string `json:"args_sha256"`
	DurationMS     int64  `json:"duration_ms"`
	Status         string `json:"status"`
	ResultBytes    int    `json:"result_bytes"`
	Error          string `json:"error,omitempty"`
}

func hashCanonicalArgs(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte("{}")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *Server) writeAudit(ctx context.Context, kind, name string, args any, start time.Time, resultBytes int, callErr error) {
	if strings.TrimSpace(s.auditLogPath) == "" {
		return
	}
	rec := AuditRecord{
		SchemaVersion:  contract.SchemaVersion1,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Kind:           kind,
		Name:           name,
		ContractSHA256: s.currentContractSHA(),
		ArgsSHA256:     hashCanonicalArgs(args),
		DurationMS:     time.Since(start).Milliseconds(),
		Status:         AuditStatusOK,
		ResultBytes:    resultBytes,
	}
	if callErr != nil {
		rec.Status = AuditStatusError
		rec.Error = callErr.Error()
	}

	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = appendAuditRecord(writeCtx, s.auditLogPath, rec)
}

func appendAuditRecord(ctx context.Context, logPath string, rec AuditRecord) error {
	absPath, err := filepath.Abs(logPath)
	if err != nil {
		return fmt.Errorf("resolve mcp audit log path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return fmt.Errorf("create mcp audit log parent dir: %w", err)
	}

	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal mcp audit record: %w", err)
	}
	line = append(line, '\n')

	unlock, err := acquireAuditLock(ctx, absPath+".lock")
	if err != nil {
		return err
	}
	defer func() {
		_ = unlock()
	}()

	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open mcp audit log %q: %w", absPath, err)
	}
	_, writeErr := f.Write(line)
	var syncErr error
	if writeErr == nil {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
