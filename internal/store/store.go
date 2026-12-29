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
	currentSchemaVersion = 5
	maxCounterexampleLen = 1024

	PromotionStatusInFlight            = "IN_FLIGHT"
	PromotionStatusPromoted            = "PROMOTED"
	PromotionStatusCommittedReconciled = "COMMITTED_RECONCILED"
	PromotionStatusAbortedCrash        = "ABORTED_CRASH"
	PromotionStatusConflictManual      = "CONFLICT_MANUAL"
	PromotionStatusReady               = "READY"
	PromotionStatusRejected            = "REJECTED"
	PromotionStatusError               = "ERROR"
)

// ValidPromotionStatus reports whether s is a valid status for the promotions table.
func ValidPromotionStatus(s string) bool {
	switch s {
	case PromotionStatusInFlight,
		PromotionStatusPromoted,
		PromotionStatusCommittedReconciled,
		PromotionStatusAbortedCrash,
		PromotionStatusConflictManual,
		PromotionStatusReady,
		PromotionStatusRejected,
		PromotionStatusError:
		return true
	default:
		return false
	}
}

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
	PID            int    `json:"pid,omitempty"`
	StartedAt      string `json:"started_at,omitempty"`
	ReconciledAt   string `json:"reconciled_at,omitempty"`
	RepoPath       string `json:"repo_path,omitempty"`
}

// HeldOutQuery corresponds to one row in the `held_out_queries` table.
type HeldOutQuery struct {
	ID             int64  `json:"id"`
	QueriedAt      string `json:"queried_at"`
	ContractSHA256 string `json:"contract_sha256"`
	BaseSHA        string `json:"base_sha"`
	TaskID         string `json:"task_id"`
	DiffSHA256     string `json:"diff_sha256"`
	FilesJSON      string `json:"files_json"`
	NetLOC         int    `json:"net_loc"`
	VerdictStatus  string `json:"verdict_status"`
	Disclosure     string `json:"disclosure"`
}

// Provenance holds optional caller metadata associated with a verification run.
type Provenance struct {
	Model          string
	Harness        string
	HarnessVersion string
	TaskID         string
	Label          string
	TokensIn       int
	TokensOut      int
	CostUSD        float64
}

// RunRecord corresponds to one row in the `runs` table.
type RunRecord struct {
	ID                  string  `json:"id"`
	Timestamp           string  `json:"timestamp"`
	Command             string  `json:"command"`
	ContractName        string  `json:"contract_name"`
	ContractSHA256      string  `json:"contract_sha256"`
	BaseRef             string  `json:"base_ref"`
	BaseSHA             string  `json:"base_sha"`
	DiffSHA256          string  `json:"diff_sha256"`
	Stage               string  `json:"stage"`
	Disclosure          string  `json:"disclosure"`
	Status              string  `json:"status"`
	DurationMS          int64   `json:"duration_ms"`
	FilesChanged        int     `json:"files_changed"`
	LinesAdded          int     `json:"lines_added"`
	LinesDeleted        int     `json:"lines_deleted"`
	NetLOC              int     `json:"net_loc"`
	Model               string  `json:"model,omitempty"`
	Harness             string  `json:"harness,omitempty"`
	HarnessVersion      string  `json:"harness_version,omitempty"`
	TaskID              string  `json:"task_id,omitempty"`
	Label               string  `json:"label,omitempty"`
	TokensIn            int     `json:"tokens_in,omitempty"`
	TokensOut           int     `json:"tokens_out,omitempty"`
	CostUSD             float64 `json:"cost_usd,omitempty"`
	MetricsJSON         string  `json:"metrics_json,omitempty"`
	VerdictJSON         string  `json:"verdict_json"`
	RedactedVerdictJSON string  `json:"redacted_verdict_json"`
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
	FilesJSON      string `json:"files_json,omitempty"`
	ErrorCode      string `json:"error_code,omitempty"`
}

// DeadEndFilter narrows dead-end queries.
type DeadEndFilter struct {
	ContractSHA string
	BaseSHA     string
	Since       string // Canonical RFC3339 UTC lower bound on created_at (>=).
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
	if _, err := db.Exec("PRAGMA synchronous = FULL;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply PRAGMA synchronous=FULL;: %w", err)
	}
	if err := applyPlatformDurability(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply platform durability pragmas: %w", err)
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

// CheckIntegrity executes `PRAGMA integrity_check;` and reports whether the
// SQLite database returned strictly ["ok"]. Safe on read-only stores.
func (s *Store) CheckIntegrity() (bool, []string, error) {
	rows, err := s.db.Query("PRAGMA integrity_check;")
	if err != nil {
		return false, nil, fmt.Errorf("PRAGMA integrity_check: %w", err)
	}
	defer rows.Close()

	var results []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return false, nil, fmt.Errorf("scan integrity_check: %w", err)
		}
		results = append(results, line)
	}
	if err := rows.Err(); err != nil {
		return false, nil, fmt.Errorf("iterate integrity_check: %w", err)
	}
	ok := len(results) == 1 && results[0] == "ok"
	return ok, results, nil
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

	if curVersion < 3 {
		promoCols, err := s.tableColumns("promotions")
		if err != nil {
			return fmt.Errorf("inspect promotions columns for v3: %w", err)
		}
		alterCols := []struct {
			name string
			ddl  string
		}{
			{"pid", "ALTER TABLE promotions ADD COLUMN pid INTEGER NOT NULL DEFAULT 0;"},
			{"started_at", "ALTER TABLE promotions ADD COLUMN started_at TEXT NOT NULL DEFAULT '';"},
			{"reconciled_at", "ALTER TABLE promotions ADD COLUMN reconciled_at TEXT NOT NULL DEFAULT '';"},
			{"repo_path", "ALTER TABLE promotions ADD COLUMN repo_path TEXT NOT NULL DEFAULT '';"},
		}
		for _, col := range alterCols {
			if !promoCols[col.name] {
				if _, err := s.db.Exec(col.ddl); err != nil {
					return fmt.Errorf("apply migration v3 add promotions.%s: %w", col.name, err)
				}
			}
		}

		stmts := []string{
			`CREATE INDEX IF NOT EXISTS idx_promotions_status_repo ON promotions(status, repo_path);`,
			`CREATE TABLE IF NOT EXISTS held_out_queries (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				queried_at TEXT NOT NULL,
				contract_sha256 TEXT NOT NULL,
				base_sha TEXT NOT NULL,
				task_id TEXT NOT NULL,
				diff_sha256 TEXT NOT NULL,
				files_json TEXT NOT NULL,
				net_loc INTEGER NOT NULL,
				verdict_status TEXT NOT NULL,
				disclosure TEXT NOT NULL
			);`,
			`CREATE INDEX IF NOT EXISTS idx_held_out_queries_lookup ON held_out_queries(contract_sha256, base_sha, task_id, queried_at);`,
			`CREATE TABLE IF NOT EXISTS metric_high_water (
				contract_sha256 TEXT NOT NULL,
				base_sha TEXT NOT NULL,
				task_id TEXT NOT NULL,
				metric_id TEXT NOT NULL,
				best_value REAL NOT NULL,
				updated_at TEXT NOT NULL,
				PRIMARY KEY (contract_sha256, base_sha, task_id, metric_id)
			);`,
		}
		for _, stmt := range stmts {
			if _, err := s.db.Exec(stmt); err != nil {
				return fmt.Errorf("apply migration v3: %w", err)
			}
		}
		if _, err := s.db.Exec(
			"INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
			3, time.Now().UTC().Format(time.RFC3339),
		); err != nil {
			return fmt.Errorf("record migration v3: %w", err)
		}
	}

	if curVersion < 4 {
		deCols, err := s.tableColumns("dead_ends")
		if err != nil {
			return fmt.Errorf("inspect dead_ends columns for v4: %w", err)
		}
		alterCols := []struct {
			name string
			ddl  string
		}{
			{"files_json", "ALTER TABLE dead_ends ADD COLUMN files_json TEXT NOT NULL DEFAULT '[]';"},
			{"error_code", "ALTER TABLE dead_ends ADD COLUMN error_code TEXT NOT NULL DEFAULT '';"},
		}
		for _, col := range alterCols {
			if !deCols[col.name] {
				if _, err := s.db.Exec(col.ddl); err != nil {
					return fmt.Errorf("apply migration v4 add dead_ends.%s: %w", col.name, err)
				}
			}
		}
		if _, err := s.db.Exec(
			"INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
			4, time.Now().UTC().Format(time.RFC3339),
		); err != nil {
			return fmt.Errorf("record migration v4: %w", err)
		}
	}

	if curVersion < 5 {
		runCols, err := s.tableColumns("runs")
		if err != nil {
			return fmt.Errorf("inspect runs columns for v5: %w", err)
		}
		alterCols := []struct {
			name string
			ddl  string
		}{
			{"tokens_in", "ALTER TABLE runs ADD COLUMN tokens_in INTEGER NOT NULL DEFAULT 0;"},
			{"tokens_out", "ALTER TABLE runs ADD COLUMN tokens_out INTEGER NOT NULL DEFAULT 0;"},
			{"cost_usd", "ALTER TABLE runs ADD COLUMN cost_usd REAL NOT NULL DEFAULT 0;"},
			{"harness_version", "ALTER TABLE runs ADD COLUMN harness_version TEXT NOT NULL DEFAULT '';"},
		}
		for _, col := range alterCols {
			if !runCols[col.name] {
				if _, err := s.db.Exec(col.ddl); err != nil {
					return fmt.Errorf("apply migration v5 add runs.%s: %w", col.name, err)
				}
			}
		}
		if _, err := s.db.Exec(
			"INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
			5, time.Now().UTC().Format(time.RFC3339),
		); err != nil {
			return fmt.Errorf("record migration v5: %w", err)
		}
	}

	if _, err := s.db.Exec("COMMIT;"); err != nil {
		return fmt.Errorf("commit migrations: %w", err)
	}
	committed = true
	return nil
}

func (s *Store) tableColumns(table string) (map[string]bool, error) {
	rows, err := s.db.Query("PRAGMA table_info(" + table + ");")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return cols, nil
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
	net_loc, model, harness, harness_version, task_id, label,
	tokens_in, tokens_out, cost_usd,
	metrics_json, verdict_json, redacted_verdict_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Timestamp, rec.Command, rec.ContractName, rec.ContractSHA256,
		rec.BaseRef, rec.BaseSHA, rec.DiffSHA256, rec.Stage, rec.Disclosure,
		rec.Status, rec.DurationMS, rec.FilesChanged, rec.LinesAdded, rec.LinesDeleted,
		rec.NetLOC, rec.Model, rec.Harness, rec.HarnessVersion, rec.TaskID, rec.Label,
		rec.TokensIn, rec.TokensOut, rec.CostUSD,
		rec.MetricsJSON, rec.VerdictJSON, rec.RedactedVerdictJSON,
	)
	if err != nil {
		return "", fmt.Errorf("insert run: %w", err)
	}
	return rec.ID, nil
}

func (s *Store) runsHasV5Columns() bool {
	cols, err := s.tableColumns("runs")
	if err != nil {
		return false
	}
	return cols["tokens_in"] && cols["tokens_out"] && cols["cost_usd"] && cols["harness_version"]
}

// GetRun retrieves a single run by its ID.
func (s *Store) GetRun(id string) (RunRecord, bool, error) {
	var rec RunRecord
	var err error
	if s.runsHasV5Columns() {
		err = s.db.QueryRow(`
SELECT id, timestamp, command, contract_name, contract_sha256,
       base_ref, base_sha, diff_sha256, stage, disclosure,
       status, duration_ms, files_changed, lines_added, lines_deleted,
       net_loc, model, harness, harness_version, task_id, label,
       tokens_in, tokens_out, cost_usd,
       metrics_json, verdict_json, redacted_verdict_json
FROM runs WHERE id = ?`, id).Scan(
			&rec.ID, &rec.Timestamp, &rec.Command, &rec.ContractName, &rec.ContractSHA256,
			&rec.BaseRef, &rec.BaseSHA, &rec.DiffSHA256, &rec.Stage, &rec.Disclosure,
			&rec.Status, &rec.DurationMS, &rec.FilesChanged, &rec.LinesAdded, &rec.LinesDeleted,
			&rec.NetLOC, &rec.Model, &rec.Harness, &rec.HarnessVersion, &rec.TaskID, &rec.Label,
			&rec.TokensIn, &rec.TokensOut, &rec.CostUSD,
			&rec.MetricsJSON, &rec.VerdictJSON, &rec.RedactedVerdictJSON,
		)
	} else {
		err = s.db.QueryRow(`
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
	}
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

	hasV5 := s.runsHasV5Columns()
	selectCols := `id, timestamp, command, contract_name, contract_sha256,
       base_ref, base_sha, diff_sha256, stage, disclosure,
       status, duration_ms, files_changed, lines_added, lines_deleted,
       net_loc, model, harness, task_id, label,
       metrics_json, verdict_json, redacted_verdict_json`
	if hasV5 {
		selectCols = `id, timestamp, command, contract_name, contract_sha256,
       base_ref, base_sha, diff_sha256, stage, disclosure,
       status, duration_ms, files_changed, lines_added, lines_deleted,
       net_loc, model, harness, harness_version, task_id, label,
       tokens_in, tokens_out, cost_usd,
       metrics_json, verdict_json, redacted_verdict_json`
	}

	query := "SELECT " + selectCols + " FROM runs"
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
		var scanErr error
		if hasV5 {
			scanErr = rows.Scan(
				&rec.ID, &rec.Timestamp, &rec.Command, &rec.ContractName, &rec.ContractSHA256,
				&rec.BaseRef, &rec.BaseSHA, &rec.DiffSHA256, &rec.Stage, &rec.Disclosure,
				&rec.Status, &rec.DurationMS, &rec.FilesChanged, &rec.LinesAdded, &rec.LinesDeleted,
				&rec.NetLOC, &rec.Model, &rec.Harness, &rec.HarnessVersion, &rec.TaskID, &rec.Label,
				&rec.TokensIn, &rec.TokensOut, &rec.CostUSD,
				&rec.MetricsJSON, &rec.VerdictJSON, &rec.RedactedVerdictJSON,
			)
		} else {
			scanErr = rows.Scan(
				&rec.ID, &rec.Timestamp, &rec.Command, &rec.ContractName, &rec.ContractSHA256,
				&rec.BaseRef, &rec.BaseSHA, &rec.DiffSHA256, &rec.Stage, &rec.Disclosure,
				&rec.Status, &rec.DurationMS, &rec.FilesChanged, &rec.LinesAdded, &rec.LinesDeleted,
				&rec.NetLOC, &rec.Model, &rec.Harness, &rec.TaskID, &rec.Label,
				&rec.MetricsJSON, &rec.VerdictJSON, &rec.RedactedVerdictJSON,
			)
		}
		if scanErr != nil {
			return nil, fmt.Errorf("scan run: %w", scanErr)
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
		HarnessVersion:      prov.HarnessVersion,
		TaskID:              prov.TaskID,
		Label:               prov.Label,
		TokensIn:            prov.TokensIn,
		TokensOut:           prov.TokensOut,
		CostUSD:             prov.CostUSD,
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
		case contract.DisclosureOpaque, contract.DisclosureLadder:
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
		FilesJSON:      EncodeDeadEndFiles(publicVerdict.TouchedFiles),
		ErrorCode:      DeriveDeadEndErrorCode(failedGate.Name, ruleID, failedGate),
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
	if strings.TrimSpace(de.FilesJSON) == "" {
		de.FilesJSON = "[]"
	}
	if strings.TrimSpace(de.ErrorCode) == "" {
		de.ErrorCode = DeriveDeadEndErrorCode(de.FailedGate, de.RuleID, nil)
	}

	_, err := s.db.Exec(`
INSERT INTO dead_ends (
	created_at, contract_name, contract_sha256, base_sha, diff_sha256,
	failed_gate, rule_id, summary, counterexample, model, harness, task_id, occurrences,
	files_json, error_code
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
ON CONFLICT(contract_sha256, base_sha, diff_sha256) DO UPDATE SET
	occurrences = dead_ends.occurrences + 1,
	created_at = excluded.created_at,
	failed_gate = excluded.failed_gate,
	rule_id = excluded.rule_id,
	summary = excluded.summary,
	counterexample = excluded.counterexample,
	model = CASE WHEN excluded.model != '' THEN excluded.model ELSE dead_ends.model END,
	harness = CASE WHEN excluded.harness != '' THEN excluded.harness ELSE dead_ends.harness END,
	task_id = CASE WHEN excluded.task_id != '' THEN excluded.task_id ELSE dead_ends.task_id END,
	files_json = CASE WHEN excluded.files_json != '[]' THEN excluded.files_json ELSE dead_ends.files_json END,
	error_code = CASE WHEN excluded.error_code != '' THEN excluded.error_code ELSE dead_ends.error_code END`,
		de.CreatedAt, de.ContractName, de.ContractSHA256, de.BaseSHA, de.DiffSHA256,
		de.FailedGate, de.RuleID, de.Summary, de.Counterexample, de.Model, de.Harness, de.TaskID,
		de.FilesJSON, de.ErrorCode,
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
	if f.BaseSHA != "" {
		where = append(where, "base_sha = ?")
		args = append(args, f.BaseSHA)
	}
	if f.Since != "" {
		where = append(where, "created_at >= ?")
		args = append(args, f.Since)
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

	hasV4Cols := s.deadEndsHasV4Columns()
	selectCols := `id, created_at, contract_name, contract_sha256, base_sha, diff_sha256,
       failed_gate, rule_id, summary, counterexample, model, harness, task_id, occurrences`
	if hasV4Cols {
		selectCols += `, files_json, error_code`
	}

	query := "SELECT " + selectCols + " FROM dead_ends"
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
		var scanErr error
		if hasV4Cols {
			scanErr = rows.Scan(
				&de.ID, &de.CreatedAt, &de.ContractName, &de.ContractSHA256, &de.BaseSHA, &de.DiffSHA256,
				&de.FailedGate, &de.RuleID, &de.Summary, &de.Counterexample, &de.Model, &de.Harness, &de.TaskID, &de.Occurrences,
				&de.FilesJSON, &de.ErrorCode,
			)
		} else {
			scanErr = rows.Scan(
				&de.ID, &de.CreatedAt, &de.ContractName, &de.ContractSHA256, &de.BaseSHA, &de.DiffSHA256,
				&de.FailedGate, &de.RuleID, &de.Summary, &de.Counterexample, &de.Model, &de.Harness, &de.TaskID, &de.Occurrences,
			)
		}
		if scanErr != nil {
			return nil, fmt.Errorf("scan dead_end: %w", scanErr)
		}
		out = append(out, SanitizeDeadEnd(de))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate dead_ends: %w", err)
	}
	return out, nil
}

func (s *Store) deadEndsHasV4Columns() bool {
	cols, err := s.tableColumns("dead_ends")
	if err != nil {
		return false
	}
	return cols["files_json"] && cols["error_code"]
}

// GetDeadEnd retrieves a single dead-end by primary key ID.
func (s *Store) GetDeadEnd(id int64) (DeadEnd, bool, error) {
	var de DeadEnd
	var err error
	if s.deadEndsHasV4Columns() {
		err = s.db.QueryRow(`
SELECT id, created_at, contract_name, contract_sha256, base_sha, diff_sha256,
       failed_gate, rule_id, summary, counterexample, model, harness, task_id, occurrences,
       files_json, error_code
FROM dead_ends WHERE id = ?`, id).Scan(
			&de.ID, &de.CreatedAt, &de.ContractName, &de.ContractSHA256, &de.BaseSHA, &de.DiffSHA256,
			&de.FailedGate, &de.RuleID, &de.Summary, &de.Counterexample, &de.Model, &de.Harness, &de.TaskID, &de.Occurrences,
			&de.FilesJSON, &de.ErrorCode,
		)
	} else {
		err = s.db.QueryRow(`
SELECT id, created_at, contract_name, contract_sha256, base_sha, diff_sha256,
       failed_gate, rule_id, summary, counterexample, model, harness, task_id, occurrences
FROM dead_ends WHERE id = ?`, id).Scan(
			&de.ID, &de.CreatedAt, &de.ContractName, &de.ContractSHA256, &de.BaseSHA, &de.DiffSHA256,
			&de.FailedGate, &de.RuleID, &de.Summary, &de.Counterexample, &de.Model, &de.Harness, &de.TaskID, &de.Occurrences,
		)
	}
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
	var err error
	if s.deadEndsHasV4Columns() {
		err = s.db.QueryRow(`
SELECT id, created_at, contract_name, contract_sha256, base_sha, diff_sha256,
       failed_gate, rule_id, summary, counterexample, model, harness, task_id, occurrences,
       files_json, error_code
FROM dead_ends
WHERE contract_sha256 = ? AND base_sha = ? AND diff_sha256 = ?`,
			contractSHA, baseSHA, diffSHA,
		).Scan(
			&de.ID, &de.CreatedAt, &de.ContractName, &de.ContractSHA256, &de.BaseSHA, &de.DiffSHA256,
			&de.FailedGate, &de.RuleID, &de.Summary, &de.Counterexample, &de.Model, &de.Harness, &de.TaskID, &de.Occurrences,
			&de.FilesJSON, &de.ErrorCode,
		)
	} else {
		err = s.db.QueryRow(`
SELECT id, created_at, contract_name, contract_sha256, base_sha, diff_sha256,
       failed_gate, rule_id, summary, counterexample, model, harness, task_id, occurrences
FROM dead_ends
WHERE contract_sha256 = ? AND base_sha = ? AND diff_sha256 = ?`,
			contractSHA, baseSHA, diffSHA,
		).Scan(
			&de.ID, &de.CreatedAt, &de.ContractName, &de.ContractSHA256, &de.BaseSHA, &de.DiffSHA256,
			&de.FailedGate, &de.RuleID, &de.Summary, &de.Counterexample, &de.Model, &de.Harness, &de.TaskID, &de.Occurrences,
		)
	}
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

// GetBaselineVerifiedAt returns the RFC3339 verified_at timestamp for a PASS
// baseline_cache entry matching (contract_sha256, base_sha), if present.
func (s *Store) GetBaselineVerifiedAt(contractSHA, baseSHA string) (string, bool, error) {
	var status, verifiedAt string
	err := s.db.QueryRow(
		"SELECT status, verified_at FROM baseline_cache WHERE contract_sha256 = ? AND base_sha = ?",
		contractSHA, baseSHA,
	).Scan(&status, &verifiedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("select baseline_cache verified_at: %w", err)
	}
	if status != report.VerdictPass || strings.TrimSpace(verifiedAt) == "" {
		return "", false, nil
	}
	return verifiedAt, true, nil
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

// NewPromotionID generates a new UUIDv4 identifier for a promotion intent.
func NewPromotionID() (string, error) {
	return newUUIDv4()
}

// BeginPromotionIntent inserts an IN_FLIGHT write-ahead intent row into `promotions`
// before any Git repository mutation takes place.
func (s *Store) BeginPromotionIntent(rec PromotionRecord) error {
	if strings.TrimSpace(rec.ID) == "" {
		return fmt.Errorf("promotion intent id is required")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if rec.StartedAt == "" {
		rec.StartedAt = now
	}
	if rec.PromotedAt == "" {
		rec.PromotedAt = rec.StartedAt
	}
	rec.Status = PromotionStatusInFlight

	_, err := s.db.Exec(`
INSERT INTO promotions (
	id, promoted_at, contract_name, contract_sha256,
	base_sha, new_sha, diff_sha256, mode, run_id, status,
	pid, started_at, reconciled_at, repo_path
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.PromotedAt, rec.ContractName, rec.ContractSHA256,
		rec.BaseSHA, "", rec.DiffSHA256, rec.Mode, rec.RunID, rec.Status,
		rec.PID, rec.StartedAt, "", rec.RepoPath,
	)
	if err != nil {
		return fmt.Errorf("begin promotion intent %q: %w", rec.ID, err)
	}
	return nil
}

// FinalizePromotion transitions a promotion row (typically IN_FLIGHT) to its
// terminal status with resulting newSHA and promotedAt timestamp.
func (s *Store) FinalizePromotion(id, status, newSHA, promotedAt string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("promotion id is required")
	}
	if !ValidPromotionStatus(status) {
		return fmt.Errorf("invalid promotion status %q", status)
	}
	if promotedAt == "" {
		promotedAt = time.Now().UTC().Format(time.RFC3339)
	}
	res, err := s.db.Exec(`
UPDATE promotions
SET status = ?, new_sha = ?, promoted_at = ?
WHERE id = ?`,
		status, newSHA, promotedAt, id,
	)
	if err != nil {
		return fmt.Errorf("finalize promotion %q: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("finalize promotion %q rows affected: %w", id, err)
	}
	if affected == 0 {
		return fmt.Errorf("promotion %q not found for finalization", id)
	}
	return nil
}

// ListInFlightPromotions returns all IN_FLIGHT promotion rows (optionally filtered
// by canonical repoPath; if repoPath == "", returns all IN_FLIGHT rows).
func (s *Store) ListInFlightPromotions(repoPath string) ([]PromotionRecord, error) {
	return s.listPromotionsByStatus(PromotionStatusInFlight, repoPath)
}

// ListConflictManualPromotions returns all CONFLICT_MANUAL promotion rows
// (optionally filtered by canonical repoPath; if repoPath == "", returns all).
func (s *Store) ListConflictManualPromotions(repoPath string) ([]PromotionRecord, error) {
	return s.listPromotionsByStatus(PromotionStatusConflictManual, repoPath)
}

func (s *Store) listPromotionsByStatus(status, repoPath string) ([]PromotionRecord, error) {
	query := `
SELECT id, promoted_at, contract_name, contract_sha256,
       base_sha, new_sha, diff_sha256, mode, run_id, status,
       pid, started_at, reconciled_at, repo_path
FROM promotions
WHERE status = ?`
	args := []any{status}
	if repoPath != "" {
		query += " AND repo_path = ?"
		args = append(args, repoPath)
	}
	query += " ORDER BY started_at ASC, rowid ASC"

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list %s promotions: %w", status, err)
	}
	defer rows.Close()

	out := make([]PromotionRecord, 0)
	for rows.Next() {
		var rec PromotionRecord
		if err := rows.Scan(
			&rec.ID, &rec.PromotedAt, &rec.ContractName, &rec.ContractSHA256,
			&rec.BaseSHA, &rec.NewSHA, &rec.DiffSHA256, &rec.Mode, &rec.RunID, &rec.Status,
			&rec.PID, &rec.StartedAt, &rec.ReconciledAt, &rec.RepoPath,
		); err != nil {
			return nil, fmt.Errorf("scan %s promotion: %w", status, err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s promotions: %w", status, err)
	}
	return out, nil
}

// ReconcilePromotion resolves an orphaned IN_FLIGHT promotion row with a
// reconciliation status, optional newSHA, and reconciledAt timestamp.
func (s *Store) ReconcilePromotion(id, status, newSHA, reconciledAt string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("promotion id is required")
	}
	if !ValidPromotionStatus(status) {
		return fmt.Errorf("invalid promotion status %q", status)
	}
	if reconciledAt == "" {
		reconciledAt = time.Now().UTC().Format(time.RFC3339)
	}
	res, err := s.db.Exec(`
UPDATE promotions
SET status = ?, new_sha = ?, reconciled_at = ?
WHERE id = ?`,
		status, newSHA, reconciledAt, id,
	)
	if err != nil {
		return fmt.Errorf("reconcile promotion %q: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("reconcile promotion %q rows affected: %w", id, err)
	}
	if affected == 0 {
		return fmt.Errorf("promotion %q not found for reconciliation", id)
	}
	return nil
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
	if rec.Status != "" && !ValidPromotionStatus(rec.Status) {
		return "", fmt.Errorf("invalid promotion status %q", rec.Status)
	}

	_, err := s.db.Exec(`
INSERT INTO promotions (
	id, promoted_at, contract_name, contract_sha256,
	base_sha, new_sha, diff_sha256, mode, run_id, status,
	pid, started_at, reconciled_at, repo_path
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.PromotedAt, rec.ContractName, rec.ContractSHA256,
		rec.BaseSHA, rec.NewSHA, rec.DiffSHA256, rec.Mode, rec.RunID, rec.Status,
		rec.PID, rec.StartedAt, rec.ReconciledAt, rec.RepoPath,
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
       base_sha, new_sha, diff_sha256, mode, run_id, status,
       pid, started_at, reconciled_at, repo_path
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
			&rec.PID, &rec.StartedAt, &rec.ReconciledAt, &rec.RepoPath,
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

// CountDistinctHeldOutQueries returns the number of distinct diff_sha256 values
// evaluated against held_out for (contractSHA, baseSHA, taskID).
func (s *Store) CountDistinctHeldOutQueries(contractSHA, baseSHA, taskID string) (int, error) {
	var count int
	err := s.db.QueryRow(`
SELECT COUNT(DISTINCT diff_sha256)
FROM held_out_queries
WHERE contract_sha256 = ? AND base_sha = ? AND task_id = ?`,
		contractSHA, baseSHA, taskID,
	).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count distinct held_out queries: %w", err)
	}
	return count, nil
}

// HasHeldOutQueryDiff reports whether diffSHA has already been evaluated against
// held_out for (contractSHA, baseSHA, taskID).
func (s *Store) HasHeldOutQueryDiff(contractSHA, baseSHA, taskID, diffSHA string) (bool, error) {
	var exists int
	err := s.db.QueryRow(`
SELECT EXISTS(
	SELECT 1 FROM held_out_queries
	WHERE contract_sha256 = ? AND base_sha = ? AND task_id = ? AND diff_sha256 = ?
)`,
		contractSHA, baseSHA, taskID, diffSHA,
	).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check held_out query diff: %w", err)
	}
	return exists == 1, nil
}

// RecordHeldOutQuery persists a single held-out evaluation query record.
func (s *Store) RecordHeldOutQuery(q HeldOutQuery) error {
	if q.QueriedAt == "" {
		q.QueriedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if q.FilesJSON == "" {
		q.FilesJSON = "[]"
	}
	_, err := s.db.Exec(`
INSERT INTO held_out_queries (
	queried_at, contract_sha256, base_sha, task_id,
	diff_sha256, files_json, net_loc, verdict_status, disclosure
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		q.QueriedAt, q.ContractSHA256, q.BaseSHA, q.TaskID,
		q.DiffSHA256, q.FilesJSON, q.NetLOC, q.VerdictStatus, q.Disclosure,
	)
	if err != nil {
		return fmt.Errorf("insert held_out_query: %w", err)
	}
	return nil
}

// RecentDistinctHeldOutQueries returns up to limit most recent distinct-diff
// held-out query entries for (contractSHA, baseSHA, taskID), ordered chronologically
// from oldest to newest.
func (s *Store) RecentDistinctHeldOutQueries(contractSHA, baseSHA, taskID string, limit int) ([]HeldOutQuery, error) {
	if limit <= 0 {
		limit = 5
	}
	rows, err := s.db.Query(`
SELECT q.id, q.queried_at, q.contract_sha256, q.base_sha, q.task_id,
       q.diff_sha256, q.files_json, q.net_loc, q.verdict_status, q.disclosure
FROM held_out_queries q
JOIN (
	SELECT diff_sha256, MAX(id) AS max_id
	FROM held_out_queries
	WHERE contract_sha256 = ? AND base_sha = ? AND task_id = ?
	GROUP BY diff_sha256
) latest ON q.id = latest.max_id
ORDER BY q.id DESC
LIMIT ?`,
		contractSHA, baseSHA, taskID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list recent distinct held_out queries: %w", err)
	}
	defer rows.Close()

	desc := make([]HeldOutQuery, 0, limit)
	for rows.Next() {
		var q HeldOutQuery
		if err := rows.Scan(
			&q.ID, &q.QueriedAt, &q.ContractSHA256, &q.BaseSHA, &q.TaskID,
			&q.DiffSHA256, &q.FilesJSON, &q.NetLOC, &q.VerdictStatus, &q.Disclosure,
		); err != nil {
			return nil, fmt.Errorf("scan held_out_query: %w", err)
		}
		desc = append(desc, q)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate held_out_queries: %w", err)
	}

	// Reverse to chronological order (oldest -> newest).
	for i, j := 0, len(desc)-1; i < j; i, j = i+1, j-1 {
		desc[i], desc[j] = desc[j], desc[i]
	}
	return desc, nil
}

// GetMetricHighWaters returns all stored best metric values for (contractSHA, baseSHA, taskID).
func (s *Store) GetMetricHighWaters(contractSHA, baseSHA, taskID string) (map[string]float64, error) {
	rows, err := s.db.Query(`
SELECT metric_id, best_value
FROM metric_high_water
WHERE contract_sha256 = ? AND base_sha = ? AND task_id = ?`,
		contractSHA, baseSHA, taskID,
	)
	if err != nil {
		return nil, fmt.Errorf("query metric_high_water: %w", err)
	}
	defer rows.Close()

	out := make(map[string]float64)
	for rows.Next() {
		var metricID string
		var bestVal float64
		if err := rows.Scan(&metricID, &bestVal); err != nil {
			return nil, fmt.Errorf("scan metric_high_water: %w", err)
		}
		out[metricID] = bestVal
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate metric_high_water: %w", err)
	}
	return out, nil
}

// UpsertMetricHighWater inserts or updates the high-water mark for a metric.
func (s *Store) UpsertMetricHighWater(contractSHA, baseSHA, taskID, metricID string, bestValue float64, updatedAt string) error {
	if updatedAt == "" {
		updatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	_, err := s.db.Exec(`
INSERT INTO metric_high_water (
	contract_sha256, base_sha, task_id, metric_id, best_value, updated_at
) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(contract_sha256, base_sha, task_id, metric_id) DO UPDATE SET
	best_value = excluded.best_value,
	updated_at = excluded.updated_at`,
		contractSHA, baseSHA, taskID, metricID, bestValue, updatedAt,
	)
	if err != nil {
		return fmt.Errorf("upsert metric_high_water: %w", err)
	}
	return nil
}

// FormatDeadEndsMarkdown renders a strictly typed, bounded markdown brief of
// dead-ends suitable for prompt injection, CLI export, and MCP responses.
func FormatDeadEndsMarkdown(items []DeadEnd) string {
	return FormatDeadEndsExportMarkdown(BuildExportedDeadEnds(items, nil))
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
