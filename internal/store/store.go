package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/report"
	_ "modernc.org/sqlite"
)

const (
	currentSchemaVersion = 2
	maxCounterexampleLen = 1024

	PromotionStatusPromoted = "PROMOTED"
	PromotionStatusReady    = "READY"
	PromotionStatusRejected = "REJECTED"
	PromotionStatusError    = "ERROR"
)

// Store manages the host-side SQLite database for runs, run_diffs, promotions,
// dead-ends, and baseline cache.
type Store struct {
	db       *sql.DB
	path     string
	readOnly bool
}

// PromotionRecord corresponds to one row in the `promotions` table.
type PromotionRecord struct {
	ID             string `json:"id"`
	PromotedAt     string `json:"promoted_at"`
	ContractName   string `json:"contract_name"`
	ContractSHA256 string `json:"contract_sha256"`
	BaseSHA        string `json:"base_sha"`
	NewSHA         string `json:"new_sha"`
	DiffSHA256     string `json:"diff_sha256"`
	Mode           string `json:"mode"`
	RunID          string `json:"run_id"`
	Status         string `json:"status"`
}

// Provenance holds optional caller metadata associated with a verification run.
type Provenance struct {
	Model   string
	Harness string
	TaskID  string
	Label   string
}

// RunRecord corresponds to one row in the `runs` table.
type RunRecord struct {
	ID                  string `json:"id"`
	Timestamp           string `json:"timestamp"`
	Command             string `json:"command"`
	ContractName        string `json:"contract_name"`
	ContractSHA256      string `json:"contract_sha256"`
	BaseRef             string `json:"base_ref"`
	BaseSHA             string `json:"base_sha"`
	DiffSHA256          string `json:"diff_sha256"`
	Stage               string `json:"stage"`
	Disclosure          string `json:"disclosure"`
	Status              string `json:"status"`
	DurationMS          int64  `json:"duration_ms"`
	FilesChanged        int    `json:"files_changed"`
	LinesAdded          int    `json:"lines_added"`
	LinesDeleted        int    `json:"lines_deleted"`
	NetLOC              int    `json:"net_loc"`
	Model               string `json:"model,omitempty"`
	Harness             string `json:"harness,omitempty"`
	TaskID              string `json:"task_id,omitempty"`
	Label               string `json:"label,omitempty"`
	MetricsJSON         string `json:"metrics_json,omitempty"`
	VerdictJSON         string `json:"verdict_json"`
	RedactedVerdictJSON string `json:"redacted_verdict_json"`
}

// DeadEnd corresponds to one row in the `dead_ends` table.
// Counterexample is strictly guaranteed to never contain held_out output or commands.
type DeadEnd struct {
	ID             int64  `json:"id"`
	CreatedAt      string `json:"created_at"`
	ContractName   string `json:"contract_name"`
	ContractSHA256 string `json:"contract_sha256"`
	BaseSHA        string `json:"base_sha"`
	DiffSHA256     string `json:"diff_sha256"`
	FailedGate     string `json:"failed_gate"`
	RuleID         string `json:"rule_id,omitempty"`
	Summary        string `json:"summary"`
	Counterexample string `json:"counterexample,omitempty"`
	Model          string `json:"model,omitempty"`
	Harness        string `json:"harness,omitempty"`
	TaskID         string `json:"task_id,omitempty"`
	Occurrences    int    `json:"occurrences"`
}

// DeadEndFilter narrows dead-end queries.
type DeadEndFilter struct {
	ContractSHA string
	Model       string
	Harness     string
	Gate        string
	TaskID      string
	Limit       int
}

// Open opens (or creates) the host SQLite database at dbPath in WAL mode and
// applies all pending schema migrations.
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("database path is required")
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve db path %q: %w", dbPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return nil, fmt.Errorf("create db parent dir %q: %w", filepath.Dir(absPath), err)
	}

	_, statErr := os.Stat(absPath)
	existed := statErr == nil

	db, err := sql.Open("sqlite", absPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", absPath, err)
	}

	// Single open connection guarantees all queries reuse the configured PRAGMAs
	// and avoids intra-process SQLITE_BUSY contention.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	// Apply busy_timeout first so subsequent PRAGMAs (including WAL activation)
	// and concurrent schema migrations wait instead of failing immediately with SQLITE_BUSY.
	if _, err := db.Exec("PRAGMA busy_timeout=5000;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply PRAGMA busy_timeout=5000;: %w", err)
	}
	if err := ensureWALMode(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply PRAGMA journal_mode=WAL;: %w", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply PRAGMA foreign_keys=ON;: %w", err)
	}

	s := &Store{db: db, path: absPath}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate sqlite schema: %w", err)
	}

	if !existed {
		// Restrict host DB permissions because runs.verdict_json stores private held_out output.
		_ = os.Chmod(absPath, 0o600)
	}

	return s, nil
}

// OpenReadOnly opens an existing host SQLite database strictly in read-only mode
// (?mode=ro + PRAGMA query_only = ON). It never creates the file and never runs
// schema migrations or writes.
func OpenReadOnly(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("database path is required")
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve db path %q: %w", dbPath, err)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("database file %q does not exist (refusing to create in read-only mode)", absPath)
		}
		return nil, fmt.Errorf("stat db %q: %w", absPath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("database path %q is a directory", absPath)
	}

	dsn := (&url.URL{
		Scheme:   "file",
		Path:     absPath,
		RawQuery: "mode=ro",
	}).String()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite read-only %q: %w", absPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if _, err := db.Exec("PRAGMA busy_timeout = 5000;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set busy_timeout: %w", err)
	}
	if _, err := db.Exec("PRAGMA query_only = ON;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable PRAGMA query_only: %w", err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping read-only sqlite %q: %w", absPath, err)
	}

	return &Store{db: db, path: absPath, readOnly: true}, nil
}

// ReadOnly reports whether the store was opened in strict read-only mode.
func (s *Store) ReadOnly() bool {
	return s != nil && s.readOnly
}

// Close closes the underlying SQLite database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Path returns the resolved absolute path of the SQLite database file.
func (s *Store) Path() string {
	return s.path
}

// SchemaVersion returns the highest applied migration version.
func (s *Store) SchemaVersion() (int, error) {
	var v sql.NullInt64
	if err := s.db.QueryRow("SELECT MAX(version) FROM schema_migrations").Scan(&v); err != nil {
		return 0, err
	}
	if !v.Valid {
		return 0, nil
	}
	return int(v.Int64), nil
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sqlite_busy") || strings.Contains(msg, "database is locked")
}

// ensureWALMode transitions the database into WAL mode, retrying boundedly on
// SQLITE_BUSY when multiple processes open a brand-new database simultaneously
// (SQLite can return SQLITE_BUSY immediately during journal mode transitions
// without invoking busy_timeout).
func ensureWALMode(db *sql.DB) error {
	deadline := time.Now().Add(5 * time.Second)
	backoff := 10 * time.Millisecond
	for {
		var cur string
		if err := db.QueryRow("PRAGMA journal_mode;").Scan(&cur); err == nil && strings.EqualFold(cur, "wal") {
			return nil
		}
		var mode string
		err := db.QueryRow("PRAGMA journal_mode=WAL;").Scan(&mode)
		if err == nil {
			return nil
		}
		if !isSQLiteBusy(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(backoff)
		if backoff < 100*time.Millisecond {
			backoff *= 2
		}
	}
}

func (s *Store) migrate() error {
	// Fast path: if schema_migrations already exists and is at currentSchemaVersion,
	// avoid taking an immediate write lock on every Open().
	var fastVer sql.NullInt64
	if err := s.db.QueryRow("SELECT MAX(version) FROM schema_migrations").Scan(&fastVer); err == nil && fastVer.Valid {
		v := int(fastVer.Int64)
		if v > currentSchemaVersion {
			return fmt.Errorf("database schema version %d is newer than supported version %d", v, currentSchemaVersion)
		}
		if v == currentSchemaVersion {
			return nil
		}
	}

	// Acquire an IMMEDIATE write transaction on our single connection so concurrent
	// Open() callers serialize cleanly via busy_timeout without deferred-upgrade SQLITE_BUSY.
	deadline := time.Now().Add(5 * time.Second)
	backoff := 10 * time.Millisecond
	for {
		_, err := s.db.Exec("BEGIN IMMEDIATE;")
		if err == nil {
			break
		}
		if !isSQLiteBusy(err) || time.Now().After(deadline) {
			return fmt.Errorf("begin immediate migration: %w", err)
		}
		time.Sleep(backoff)
		if backoff < 100*time.Millisecond {
			backoff *= 2
		}
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.db.Exec("ROLLBACK;")
		}
	}()

	if _, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	applied_at TEXT NOT NULL
);`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	curVersion, err := s.SchemaVersion()
	if err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	if curVersion > currentSchemaVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d", curVersion, currentSchemaVersion)
	}

	if curVersion < 1 {
		stmts := []string{
			`CREATE TABLE IF NOT EXISTS runs (
				id TEXT PRIMARY KEY,
				timestamp TEXT NOT NULL,
				command TEXT NOT NULL,
				contract_name TEXT NOT NULL,
				contract_sha256 TEXT NOT NULL,
				base_ref TEXT NOT NULL,
				base_sha TEXT NOT NULL,
				diff_sha256 TEXT NOT NULL,
				stage TEXT NOT NULL,
				disclosure TEXT NOT NULL,
				status TEXT NOT NULL,
				duration_ms INTEGER NOT NULL,
				files_changed INTEGER NOT NULL,
				lines_added INTEGER NOT NULL,
				lines_deleted INTEGER NOT NULL,
				net_loc INTEGER NOT NULL,
				model TEXT NOT NULL DEFAULT '',
				harness TEXT NOT NULL DEFAULT '',
				task_id TEXT NOT NULL DEFAULT '',
				label TEXT NOT NULL DEFAULT '',
				metrics_json TEXT NOT NULL DEFAULT '',
				verdict_json TEXT NOT NULL,
				redacted_verdict_json TEXT NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_runs_contract_sha ON runs(contract_sha256);`,
			`CREATE INDEX IF NOT EXISTS idx_runs_timestamp ON runs(timestamp DESC);`,
			`CREATE INDEX IF NOT EXISTS idx_runs_task_id ON runs(task_id);`,
			`CREATE TABLE IF NOT EXISTS dead_ends (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				created_at TEXT NOT NULL,
				contract_name TEXT NOT NULL,
				contract_sha256 TEXT NOT NULL,
				base_sha TEXT NOT NULL,
				diff_sha256 TEXT NOT NULL,
				failed_gate TEXT NOT NULL,
				rule_id TEXT NOT NULL DEFAULT '',
				summary TEXT NOT NULL,
				counterexample TEXT NOT NULL DEFAULT '',
				model TEXT NOT NULL DEFAULT '',
				harness TEXT NOT NULL DEFAULT '',
				task_id TEXT NOT NULL DEFAULT '',
				occurrences INTEGER NOT NULL DEFAULT 1,
				UNIQUE(contract_sha256, base_sha, diff_sha256)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_dead_ends_lookup ON dead_ends(contract_sha256, base_sha, diff_sha256);`,
			`CREATE INDEX IF NOT EXISTS idx_dead_ends_created_at ON dead_ends(created_at DESC);`,
			`CREATE TABLE IF NOT EXISTS baseline_cache (
				contract_sha256 TEXT NOT NULL,
				base_sha TEXT NOT NULL,
				status TEXT NOT NULL,
				duration_ms INTEGER NOT NULL,
				verified_at TEXT NOT NULL,
				PRIMARY KEY (contract_sha256, base_sha)
			);`,
		}
		for _, stmt := range stmts {
			if _, err := s.db.Exec(stmt); err != nil {
				return fmt.Errorf("apply migration v1: %w", err)
			}
		}
		if _, err := s.db.Exec(
			"INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
			1, time.Now().UTC().Format(time.RFC3339),
		); err != nil {
			return fmt.Errorf("record migration v1: %w", err)
		}
	}

	if curVersion < 2 {
		stmts := []string{
			`CREATE TABLE IF NOT EXISTS run_diffs (
				diff_sha256 TEXT PRIMARY KEY,
				diff_content BLOB NOT NULL,
				created_at TEXT NOT NULL
			);`,
			`CREATE TABLE IF NOT EXISTS promotions (
				id TEXT PRIMARY KEY,
				promoted_at TEXT NOT NULL,
				contract_name TEXT NOT NULL,
				contract_sha256 TEXT NOT NULL,
				base_sha TEXT NOT NULL,
				new_sha TEXT NOT NULL,
				diff_sha256 TEXT NOT NULL,
				mode TEXT NOT NULL,
				run_id TEXT NOT NULL,
				status TEXT NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_promotions_contract_sha ON promotions(contract_sha256);`,
			`CREATE INDEX IF NOT EXISTS idx_promotions_promoted_at ON promotions(promoted_at DESC);`,
		}
		for _, stmt := range stmts {
			if _, err := s.db.Exec(stmt); err != nil {
				return fmt.Errorf("apply migration v2: %w", err)
			}
		}
		if _, err := s.db.Exec(
			"INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
			2, time.Now().UTC().Format(time.RFC3339),
		); err != nil {
			return fmt.Errorf("record migration v2: %w", err)
		}
	}

	if _, err := s.db.Exec("COMMIT;"); err != nil {
		return fmt.Errorf("commit migrations: %w", err)
	}
	committed = true
	return nil
}

// RecordRun inserts a run record into the `runs` table and returns its ID.
func (s *Store) RecordRun(rec RunRecord) (string, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return "", fmt.Errorf("generate run id: %w", err)
		}
		rec.ID = id
	}
	if rec.Timestamp == "" {
		rec.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}

	_, err := s.db.Exec(`
INSERT INTO runs (
	id, timestamp, command, contract_name, contract_sha256,
	base_ref, base_sha, diff_sha256, stage, disclosure,
	status, duration_ms, files_changed, lines_added, lines_deleted,
	net_loc, model, harness, task_id, label,
	metrics_json, verdict_json, redacted_verdict_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Timestamp, rec.Command, rec.ContractName, rec.ContractSHA256,
		rec.BaseRef, rec.BaseSHA, rec.DiffSHA256, rec.Stage, rec.Disclosure,
		rec.Status, rec.DurationMS, rec.FilesChanged, rec.LinesAdded, rec.LinesDeleted,
		rec.NetLOC, rec.Model, rec.Harness, rec.TaskID, rec.Label,
		rec.MetricsJSON, rec.VerdictJSON, rec.RedactedVerdictJSON,
	)
	if err != nil {
		return "", fmt.Errorf("insert run: %w", err)
	}
	return rec.ID, nil
}

// GetRun retrieves a single run by its ID.
func (s *Store) GetRun(id string) (RunRecord, bool, error) {
	var rec RunRecord
	err := s.db.QueryRow(`
SELECT id, timestamp, command, contract_name, contract_sha256,
       base_ref, base_sha, diff_sha256, stage, disclosure,
       status, duration_ms, files_changed, lines_added, lines_deleted,
       net_loc, model, harness, task_id, label,
       metrics_json, verdict_json, redacted_verdict_json
FROM runs WHERE id = ?`, id).Scan(
		&rec.ID, &rec.Timestamp, &rec.Command, &rec.ContractName, &rec.ContractSHA256,
		&rec.BaseRef, &rec.BaseSHA, &rec.DiffSHA256, &rec.Stage, &rec.Disclosure,
		&rec.Status, &rec.DurationMS, &rec.FilesChanged, &rec.LinesAdded, &rec.LinesDeleted,
		&rec.NetLOC, &rec.Model, &rec.Harness, &rec.TaskID, &rec.Label,
		&rec.MetricsJSON, &rec.VerdictJSON, &rec.RedactedVerdictJSON,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return RunRecord{}, false, nil
	}
	if err != nil {
		return RunRecord{}, false, fmt.Errorf("select run %q: %w", id, err)
	}
	return rec, true, nil
}

// RunFilter narrows queries against the `runs` table.
type RunFilter struct {
	ContractSHA string
	BaseSHA     string
	TaskID      string
}

// ListRuns returns run records matching f ordered by timestamp DESC, rowid DESC.
func (s *Store) ListRuns(f RunFilter) ([]RunRecord, error) {
	var where []string
	var args []any

	if f.ContractSHA != "" {
		where = append(where, "contract_sha256 = ?")
		args = append(args, f.ContractSHA)
	}
	if f.BaseSHA != "" {
		where = append(where, "base_sha = ?")
		args = append(args, f.BaseSHA)
	}
	if f.TaskID != "" {
		where = append(where, "task_id = ?")
		args = append(args, f.TaskID)
	}

	query := `
SELECT id, timestamp, command, contract_name, contract_sha256,
       base_ref, base_sha, diff_sha256, stage, disclosure,
       status, duration_ms, files_changed, lines_added, lines_deleted,
       net_loc, model, harness, task_id, label,
       metrics_json, verdict_json, redacted_verdict_json
FROM runs`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY timestamp DESC, rowid DESC"

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list runs: %w", err)
	}
	defer rows.Close()

	out := make([]RunRecord, 0)
	for rows.Next() {
		var rec RunRecord
		if err := rows.Scan(
			&rec.ID, &rec.Timestamp, &rec.Command, &rec.ContractName, &rec.ContractSHA256,
			&rec.BaseRef, &rec.BaseSHA, &rec.DiffSHA256, &rec.Stage, &rec.Disclosure,
			&rec.Status, &rec.DurationMS, &rec.FilesChanged, &rec.LinesAdded, &rec.LinesDeleted,
			&rec.NetLOC, &rec.Model, &rec.Harness, &rec.TaskID, &rec.Label,
			&rec.MetricsJSON, &rec.VerdictJSON, &rec.RedactedVerdictJSON,
		); err != nil {
			return nil, fmt.Errorf("scan run: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate runs: %w", err)
	}
	return out, nil
}

// RecordVerifyRun persists both the full/redacted verdict in `runs` (command="verify")
// and, when status == FAIL, upserts the corresponding safe record into `dead_ends`.
func (s *Store) RecordVerifyRun(fullVerdict, publicVerdict report.Verdict, prov Provenance) (string, error) {
	return s.RecordCommandRun("verify", fullVerdict, publicVerdict, prov)
}

// RecordCommandRun persists both the full/redacted verdict in `runs` under command
// and, when status == FAIL, upserts the corresponding safe record into `dead_ends`.
func (s *Store) RecordCommandRun(command string, fullVerdict, publicVerdict report.Verdict, prov Provenance) (string, error) {
	if command == "" {
		command = "verify"
	}
	fullJSON, err := json.Marshal(fullVerdict)
	if err != nil {
		return "", fmt.Errorf("marshal full verdict: %w", err)
	}
	redactedJSON, err := json.Marshal(publicVerdict)
	if err != nil {
		return "", fmt.Errorf("marshal redacted verdict: %w", err)
	}
	metricsJSON := ""
	if len(fullVerdict.Metrics) > 0 {
		mb, err := json.Marshal(fullVerdict.Metrics)
		if err != nil {
			return "", fmt.Errorf("marshal metrics: %w", err)
		}
		metricsJSON = string(mb)
	}

	rec := RunRecord{
		Timestamp:           fullVerdict.Timestamp,
		Command:             command,
		ContractName:        fullVerdict.ContractName,
		ContractSHA256:      fullVerdict.ContractSHA256,
		BaseRef:             fullVerdict.BaseRef,
		BaseSHA:             fullVerdict.BaseSHA,
		DiffSHA256:          fullVerdict.DiffSHA256,
		Stage:               fullVerdict.Stage,
		Disclosure:          publicVerdict.Disclosure,
		Status:              fullVerdict.Status,
		DurationMS:          fullVerdict.DurationMS,
		FilesChanged:        fullVerdict.DiffStats.FilesChanged,
		LinesAdded:          fullVerdict.DiffStats.LinesAdded,
		LinesDeleted:        fullVerdict.DiffStats.LinesDeleted,
		NetLOC:              fullVerdict.DiffStats.NetLOC,
		Model:               prov.Model,
		Harness:             prov.Harness,
		TaskID:              prov.TaskID,
		Label:               prov.Label,
		MetricsJSON:         metricsJSON,
		VerdictJSON:         string(fullJSON),
		RedactedVerdictJSON: string(redactedJSON),
	}

	runID, err := s.RecordRun(rec)
	if err != nil {
		return "", err
	}

	if publicVerdict.Status == report.VerdictFail {
		if de, ok := BuildDeadEndFromVerdict(publicVerdict, prov); ok {
			if _, err := s.UpsertDeadEnd(de); err != nil {
				return runID, fmt.Errorf("upsert dead-end: %w", err)
			}
		}
	}

	return runID, nil
}

// SanitizeDeadEnd enforces defense-in-depth held_out non-leakage on any DeadEnd.
// For held_out failures, counterexample is always stripped so raw output or
// commands can never leak via dead-ends list/show/check/export.
func SanitizeDeadEnd(de DeadEnd) DeadEnd {
	if de.FailedGate == contract.GateHeldOut {
		de.Counterexample = ""
		if strings.TrimSpace(de.Summary) == "" {
			de.Summary = "held-out verification failed"
		}
	}
	return de
}

// BuildDeadEndFromVerdict constructs a strictly non-leaking DeadEnd from a
// disclosure-filtered publicVerdict.
func BuildDeadEndFromVerdict(publicVerdict report.Verdict, prov Provenance) (DeadEnd, bool) {
	if publicVerdict.Status != report.VerdictFail {
		return DeadEnd{}, false
	}

	var failedGate *gates.Result
	for i := range publicVerdict.Gates {
		if publicVerdict.Gates[i].Status == gates.StatusFail {
			failedGate = &publicVerdict.Gates[i]
			break
		}
	}
	if failedGate == nil {
		return DeadEnd{}, false
	}

	ruleID := ""
	for _, f := range failedGate.Findings {
		if !contract.IsAdvisorySeverity(f.Severity) {
			ruleID = f.RuleID
			break
		}
	}
	if ruleID == "" && len(failedGate.Findings) > 0 {
		ruleID = failedGate.Findings[0].RuleID
	}

	summary := strings.TrimSpace(failedGate.Summary)
	if summary == "" && len(failedGate.Findings) > 0 {
		summary = strings.TrimSpace(failedGate.Findings[0].Message)
	}
	if summary == "" {
		summary = fmt.Sprintf("gate %s failed", failedGate.Name)
	}

	counterexample := ""
	if failedGate.Name == contract.GateHeldOut {
		// Strict held_out isolation: never record raw stdout/stderr/commands.
		// Under opaque disclosure, rule_id is also empty and summary is generic.
		switch publicVerdict.Disclosure {
		case contract.DisclosureOpaque:
			ruleID = ""
			summary = "held-out verification failed"
		case contract.DisclosureSummary:
			if summary == "" || !strings.Contains(summary, "held-out") {
				summary = "held-out verification failed (output redacted under summary disclosure)"
			}
		default:
			// Even under full disclosure, dead_ends stays strictly exempt of held_out leaks.
			summary = "held-out verification failed"
		}
		counterexample = ""
	} else {
		counterexample = formatCounterexample(*failedGate)
	}

	createdAt := publicVerdict.Timestamp
	if createdAt == "" {
		createdAt = time.Now().UTC().Format(time.RFC3339)
	}

	de := DeadEnd{
		CreatedAt:      createdAt,
		ContractName:   publicVerdict.ContractName,
		ContractSHA256: publicVerdict.ContractSHA256,
		BaseSHA:        publicVerdict.BaseSHA,
		DiffSHA256:     publicVerdict.DiffSHA256,
		FailedGate:     failedGate.Name,
		RuleID:         ruleID,
		Summary:        summary,
		Counterexample: counterexample,
		Model:          prov.Model,
		Harness:        prov.Harness,
		TaskID:         prov.TaskID,
		Occurrences:    1,
	}
	return SanitizeDeadEnd(de), true
}

func formatCounterexample(gr gates.Result) string {
	var parts []string
	var blockingFindings []gates.Finding
	for _, f := range gr.Findings {
		if !contract.IsAdvisorySeverity(f.Severity) {
			blockingFindings = append(blockingFindings, f)
		}
	}
	sourceFindings := blockingFindings
	if len(sourceFindings) == 0 {
		sourceFindings = gr.Findings
	}

	maxFindings := 5
	if len(sourceFindings) < maxFindings {
		maxFindings = len(sourceFindings)
	}
	for i := 0; i < maxFindings; i++ {
		f := sourceFindings[i]
		loc := ""
		if f.Path != "" {
			if f.Line > 0 {
				loc = fmt.Sprintf(" %s:%d", f.Path, f.Line)
			} else {
				loc = fmt.Sprintf(" %s", f.Path)
			}
		}
		parts = append(parts, fmt.Sprintf("(%s)%s: %s", f.RuleID, loc, strings.TrimSpace(f.Message)))
	}
	if len(sourceFindings) > maxFindings {
		parts = append(parts, fmt.Sprintf("(+%d more findings)", len(sourceFindings)-maxFindings))
	}

	for _, c := range gr.Commands {
		if c.Status == gates.StatusFail && !contract.IsAdvisorySeverity(c.Severity) {
			if out := strings.TrimSpace(c.Stdout); out != "" {
				parts = append(parts, fmt.Sprintf("stdout[%s]: %s", c.ID, out))
			}
			if errOut := strings.TrimSpace(c.Stderr); errOut != "" {
				parts = append(parts, fmt.Sprintf("stderr[%s]: %s", c.ID, errOut))
			}
			break
		}
	}

	joined := strings.Join(parts, "\n")
	if len(joined) > maxCounterexampleLen {
		joined = joined[:maxCounterexampleLen] + "...(truncated)"
	}
	return joined
}

// UpsertDeadEnd inserts a dead-end or increments `occurrences` if
// (contract_sha256, base_sha, diff_sha256) already exists.
func (s *Store) UpsertDeadEnd(de DeadEnd) (int64, error) {
	de = SanitizeDeadEnd(de)
	if de.CreatedAt == "" {
		de.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}

	_, err := s.db.Exec(`
INSERT INTO dead_ends (
	created_at, contract_name, contract_sha256, base_sha, diff_sha256,
	failed_gate, rule_id, summary, counterexample, model, harness, task_id, occurrences
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
ON CONFLICT(contract_sha256, base_sha, diff_sha256) DO UPDATE SET
	occurrences = dead_ends.occurrences + 1,
	created_at = excluded.created_at,
	failed_gate = excluded.failed_gate,
	rule_id = excluded.rule_id,
	summary = excluded.summary,
	counterexample = excluded.counterexample,
	model = CASE WHEN excluded.model != '' THEN excluded.model ELSE dead_ends.model END,
	harness = CASE WHEN excluded.harness != '' THEN excluded.harness ELSE dead_ends.harness END,
	task_id = CASE WHEN excluded.task_id != '' THEN excluded.task_id ELSE dead_ends.task_id END`,
		de.CreatedAt, de.ContractName, de.ContractSHA256, de.BaseSHA, de.DiffSHA256,
		de.FailedGate, de.RuleID, de.Summary, de.Counterexample, de.Model, de.Harness, de.TaskID,
	)
	if err != nil {
		return 0, fmt.Errorf("upsert dead_end: %w", err)
	}

	var id int64
	if err := s.db.QueryRow(
		"SELECT id FROM dead_ends WHERE contract_sha256 = ? AND base_sha = ? AND diff_sha256 = ?",
		de.ContractSHA256, de.BaseSHA, de.DiffSHA256,
	).Scan(&id); err != nil {
		return 0, fmt.Errorf("fetch upserted dead_end id: %w", err)
	}
	return id, nil
}

// ListDeadEnds returns dead-ends matching filter ordered by created_at DESC, id DESC.
func (s *Store) ListDeadEnds(f DeadEndFilter) ([]DeadEnd, error) {
	var where []string
	var args []any

	if f.ContractSHA != "" {
		where = append(where, "contract_sha256 = ?")
		args = append(args, f.ContractSHA)
	}
	if f.Model != "" {
		where = append(where, "model = ?")
		args = append(args, f.Model)
	}
	if f.Harness != "" {
		where = append(where, "harness = ?")
		args = append(args, f.Harness)
	}
	if f.Gate != "" {
		where = append(where, "failed_gate = ?")
		args = append(args, f.Gate)
	}
	if f.TaskID != "" {
		where = append(where, "task_id = ?")
		args = append(args, f.TaskID)
	}

	query := `
SELECT id, created_at, contract_name, contract_sha256, base_sha, diff_sha256,
       failed_gate, rule_id, summary, counterexample, model, harness, task_id, occurrences
FROM dead_ends`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY created_at DESC, id DESC"
	if f.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, f.Limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list dead_ends: %w", err)
	}
	defer rows.Close()

	out := make([]DeadEnd, 0)
	for rows.Next() {
		var de DeadEnd
		if err := rows.Scan(
			&de.ID, &de.CreatedAt, &de.ContractName, &de.ContractSHA256, &de.BaseSHA, &de.DiffSHA256,
			&de.FailedGate, &de.RuleID, &de.Summary, &de.Counterexample, &de.Model, &de.Harness, &de.TaskID, &de.Occurrences,
		); err != nil {
			return nil, fmt.Errorf("scan dead_end: %w", err)
		}
		out = append(out, SanitizeDeadEnd(de))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate dead_ends: %w", err)
	}
	return out, nil
}

// GetDeadEnd retrieves a single dead-end by primary key ID.
func (s *Store) GetDeadEnd(id int64) (DeadEnd, bool, error) {
	var de DeadEnd
	err := s.db.QueryRow(`
SELECT id, created_at, contract_name, contract_sha256, base_sha, diff_sha256,
       failed_gate, rule_id, summary, counterexample, model, harness, task_id, occurrences
FROM dead_ends WHERE id = ?`, id).Scan(
		&de.ID, &de.CreatedAt, &de.ContractName, &de.ContractSHA256, &de.BaseSHA, &de.DiffSHA256,
		&de.FailedGate, &de.RuleID, &de.Summary, &de.Counterexample, &de.Model, &de.Harness, &de.TaskID, &de.Occurrences,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DeadEnd{}, false, nil
	}
	if err != nil {
		return DeadEnd{}, false, fmt.Errorf("select dead_end #%d: %w", id, err)
	}
	return SanitizeDeadEnd(de), true, nil
}

// FindDeadEnd looks up a dead-end by its unique (contract_sha256, base_sha, diff_sha256) tuple.
func (s *Store) FindDeadEnd(contractSHA, baseSHA, diffSHA string) (DeadEnd, bool, error) {
	var de DeadEnd
	err := s.db.QueryRow(`
SELECT id, created_at, contract_name, contract_sha256, base_sha, diff_sha256,
       failed_gate, rule_id, summary, counterexample, model, harness, task_id, occurrences
FROM dead_ends
WHERE contract_sha256 = ? AND base_sha = ? AND diff_sha256 = ?`,
		contractSHA, baseSHA, diffSHA,
	).Scan(
		&de.ID, &de.CreatedAt, &de.ContractName, &de.ContractSHA256, &de.BaseSHA, &de.DiffSHA256,
		&de.FailedGate, &de.RuleID, &de.Summary, &de.Counterexample, &de.Model, &de.Harness, &de.TaskID, &de.Occurrences,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DeadEnd{}, false, nil
	}
	if err != nil {
		return DeadEnd{}, false, fmt.Errorf("find dead_end: %w", err)
	}
	return SanitizeDeadEnd(de), true, nil
}

// GetBaseline looks up a cached baseline result for (contract_sha256, base_sha).
func (s *Store) GetBaseline(contractSHA, baseSHA string) (status string, durationMS int64, ok bool, err error) {
	err = s.db.QueryRow(
		"SELECT status, duration_ms FROM baseline_cache WHERE contract_sha256 = ? AND base_sha = ?",
		contractSHA, baseSHA,
	).Scan(&status, &durationMS)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, fmt.Errorf("select baseline_cache: %w", err)
	}
	return status, durationMS, true, nil
}

// PutBaseline inserts or updates a cached baseline verification result.
func (s *Store) PutBaseline(contractSHA, baseSHA, status string, durationMS int64) error {
	_, err := s.db.Exec(`
INSERT INTO baseline_cache (contract_sha256, base_sha, status, duration_ms, verified_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(contract_sha256, base_sha) DO UPDATE SET
	status = excluded.status,
	duration_ms = excluded.duration_ms,
	verified_at = excluded.verified_at`,
		contractSHA, baseSHA, status, durationMS, time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("upsert baseline_cache: %w", err)
	}
	return nil
}

// PutRunDiff stores the raw diff bytes keyed by diff_sha256 using INSERT OR IGNORE
// so repeated verifications of the same patch are idempotent.
func (s *Store) PutRunDiff(diffSHA256 string, diffContent []byte) error {
	if strings.TrimSpace(diffSHA256) == "" {
		return fmt.Errorf("diff_sha256 is required")
	}
	if diffContent == nil {
		diffContent = []byte{}
	}
	_, err := s.db.Exec(
		"INSERT OR IGNORE INTO run_diffs (diff_sha256, diff_content, created_at) VALUES (?, ?, ?)",
		diffSHA256, diffContent, time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("insert run_diff %q: %w", diffSHA256, err)
	}
	return nil
}

// GetRunDiff retrieves raw diff bytes from `run_diffs` by diff_sha256.
func (s *Store) GetRunDiff(diffSHA256 string) ([]byte, bool, error) {
	var content []byte
	err := s.db.QueryRow(
		"SELECT diff_content FROM run_diffs WHERE diff_sha256 = ?",
		diffSHA256,
	).Scan(&content)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("select run_diff %q: %w", diffSHA256, err)
	}
	if content == nil {
		content = []byte{}
	}
	return content, true, nil
}

// RecordPromotion inserts a promotion outcome into `promotions` and returns its ID.
func (s *Store) RecordPromotion(rec PromotionRecord) (string, error) {
	if rec.ID == "" {
		id, err := newUUIDv4()
		if err != nil {
			return "", fmt.Errorf("generate promotion id: %w", err)
		}
		rec.ID = id
	}
	if rec.PromotedAt == "" {
		rec.PromotedAt = time.Now().UTC().Format(time.RFC3339)
	}

	_, err := s.db.Exec(`
INSERT INTO promotions (
	id, promoted_at, contract_name, contract_sha256,
	base_sha, new_sha, diff_sha256, mode, run_id, status
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.PromotedAt, rec.ContractName, rec.ContractSHA256,
		rec.BaseSHA, rec.NewSHA, rec.DiffSHA256, rec.Mode, rec.RunID, rec.Status,
	)
	if err != nil {
		return "", fmt.Errorf("insert promotion: %w", err)
	}
	return rec.ID, nil
}

// ListPromotions returns recorded promotions ordered by promoted_at DESC, rowid DESC.
func (s *Store) ListPromotions(contractSHA string) ([]PromotionRecord, error) {
	query := `
SELECT id, promoted_at, contract_name, contract_sha256,
       base_sha, new_sha, diff_sha256, mode, run_id, status
FROM promotions`
	var args []any
	if contractSHA != "" {
		query += " WHERE contract_sha256 = ?"
		args = append(args, contractSHA)
	}
	query += " ORDER BY promoted_at DESC, rowid DESC"

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list promotions: %w", err)
	}
	defer rows.Close()

	out := make([]PromotionRecord, 0)
	for rows.Next() {
		var rec PromotionRecord
		if err := rows.Scan(
			&rec.ID, &rec.PromotedAt, &rec.ContractName, &rec.ContractSHA256,
			&rec.BaseSHA, &rec.NewSHA, &rec.DiffSHA256, &rec.Mode, &rec.RunID, &rec.Status,
		); err != nil {
			return nil, fmt.Errorf("scan promotion: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate promotions: %w", err)
	}
	return out, nil
}

// FormatDeadEndsMarkdown renders a sanitized markdown brief of dead-ends suitable
// for prompt injection, CLI export, and MCP responses.
func FormatDeadEndsMarkdown(items []DeadEnd) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Known Dead-Ends (%d)\n\n", len(items))
	if len(items) == 0 {
		b.WriteString("No recorded dead-ends.\n")
		return b.String()
	}
	b.WriteString("Avoid repeating these previously rejected approaches:\n\n")
	for _, de := range items {
		de = SanitizeDeadEnd(de)
		var tags []string
		tags = append(tags, fmt.Sprintf("gate: `%s`", de.FailedGate))
		if de.RuleID != "" {
			tags = append(tags, fmt.Sprintf("rule: `%s`", de.RuleID))
		}
		diffShort := de.DiffSHA256
		if len(diffShort) > 12 {
			diffShort = diffShort[:12]
		}
		tags = append(tags, fmt.Sprintf("diff: `%s`", diffShort))
		tags = append(tags, fmt.Sprintf("seen: %dx", de.Occurrences))
		if de.Model != "" {
			tags = append(tags, fmt.Sprintf("model: `%s`", de.Model))
		}
		if de.Harness != "" {
			tags = append(tags, fmt.Sprintf("harness: `%s`", de.Harness))
		}
		if de.TaskID != "" {
			tags = append(tags, fmt.Sprintf("task: `%s`", de.TaskID))
		}
		fmt.Fprintf(&b, "- **#%d** (%s) — %s\n", de.ID, strings.Join(tags, ", "), de.Summary)
		if de.Counterexample != "" && de.FailedGate != contract.GateHeldOut {
			compact := strings.ReplaceAll(strings.TrimSpace(de.Counterexample), "\n", " | ")
			if len(compact) > 240 {
				compact = compact[:240] + "..."
			}
			fmt.Fprintf(&b, "  - Counterexample: `%s`\n", strings.ReplaceAll(compact, "`", "'"))
		}
	}
	return b.String()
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
