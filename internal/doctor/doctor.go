package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/authority"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/store"
)

const (
	StatusPass  = "PASS"
	StatusWarn  = "WARN"
	StatusFail  = "FAIL"
	StatusSkip  = "SKIP"
	StatusError = "ERROR"

	CheckHostRepoSeparation = "host_repo_separation"
	CheckPermissions        = "permissions"
	CheckUIDIsolation       = "uid_isolation"
	CheckPtraceScope        = "ptrace_scope"
	CheckSandboxRunners     = "sandbox_runners"
	CheckDBIntegrity        = "db_integrity"
	CheckPromoteInFlight    = "promote_in_flight"
	CheckAuthoritySocket    = "authority_socket"

	ExitPass  = 0
	ExitFail  = 1
	ExitError = 2
)

// Options configures a `trammel doctor` diagnostic (and optional reconciliation) run.
type Options struct {
	ContractPath    string
	DBPath          string
	RepoOverride    string
	AuthoritySocket string
	Reconcile       bool
}

// Check captures the structured result of one doctor check.
type Check struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Details any    `json:"details,omitempty"`
}

// Report is the structured output of `trammel doctor`.
type Report struct {
	SchemaVersion  int     `json:"schema_version"`
	Status         string  `json:"status"`
	ContractName   string  `json:"contract_name,omitempty"`
	ContractSHA256 string  `json:"contract_sha256,omitempty"`
	Repo           string  `json:"repo,omitempty"`
	DBPath         string  `json:"db_path,omitempty"`
	Reconciled     bool    `json:"reconciled,omitempty"`
	Checks         []Check `json:"checks"`
	Error          string  `json:"error,omitempty"`
	Timestamp      string  `json:"timestamp"`
}

type labeledPath struct {
	label string
	path  string
}

// Run executes all doctor checks (strictly read-only unless opts.Reconcile is true)
// and returns (Report, exitCode).
func Run(ctx context.Context, opts Options) (Report, int) {
	rep := Report{
		SchemaVersion: contract.SchemaVersion1,
		Status:        StatusPass,
		Reconciled:    opts.Reconcile,
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
	}

	var (
		c            *contract.Contract
		absContract  string
		canonRepo    string
		absDB        string
		canonDB      string
		err          error
		hostTargets  []labeledPath
		permTargets  []labeledPath
		dbInsideRepo bool
	)

	if strings.TrimSpace(opts.ContractPath) != "" {
		absContract, err = filepath.Abs(opts.ContractPath)
		if err != nil {
			return makeDoctorError(rep, fmt.Sprintf("resolve --contract: %v", err))
		}
		c, err = contract.Load(opts.ContractPath, contract.LoadOptions{
			RepoOverride: opts.RepoOverride,
		})
		if err != nil {
			return makeDoctorError(rep, err.Error())
		}
		rep.ContractName = c.Name
		rep.ContractSHA256 = c.SHA256
		canonRepo = c.CanonicalRepo
		rep.Repo = canonRepo

		hostTargets = append(hostTargets, labeledPath{label: "contract", path: absContract})
		permTargets = append(permTargets,
			labeledPath{label: "contract_dir", path: filepath.Dir(absContract)},
			labeledPath{label: "contract", path: absContract},
		)
		if c.CanonicalHostDir != "" {
			hostTargets = append(hostTargets, labeledPath{label: "held_out.host_dir", path: c.CanonicalHostDir})
			permTargets = append(permTargets, labeledPath{label: "held_out.host_dir", path: c.CanonicalHostDir})
		}
	} else if strings.TrimSpace(opts.RepoOverride) != "" {
		canonRepo, err = contract.CanonicalPath(opts.RepoOverride)
		if err != nil {
			return makeDoctorError(rep, fmt.Sprintf("resolve --repo: %v", err))
		}
		rep.Repo = canonRepo
	}

	if strings.TrimSpace(opts.DBPath) != "" {
		absDB, err = filepath.Abs(opts.DBPath)
		if err != nil {
			return makeDoctorError(rep, fmt.Sprintf("resolve --db: %v", err))
		}
		canonDB, err = contract.CanonicalPath(absDB)
		if err != nil {
			return makeDoctorError(rep, fmt.Sprintf("canonicalize --db: %v", err))
		}
		rep.DBPath = absDB
		hostTargets = append(hostTargets, labeledPath{label: "db", path: absDB})
		permTargets = append(permTargets,
			labeledPath{label: "db_dir", path: filepath.Dir(absDB)},
			labeledPath{label: "db", path: absDB},
		)
	}

	// 1. host_repo_separation
	sepCheck, dbInRepo := checkHostRepoSeparation(canonRepo, absContract, c, absDB, canonDB)
	dbInsideRepo = dbInRepo
	rep.Checks = append(rep.Checks, sepCheck)

	// 2. permissions
	rep.Checks = append(rep.Checks, checkPermissions(permTargets))

	// 3. uid_isolation
	rep.Checks = append(rep.Checks, checkUIDIsolation(canonRepo, hostTargets))

	// 4. ptrace_scope
	rep.Checks = append(rep.Checks, checkPtraceScope())

	// 5. sandbox_runners
	rep.Checks = append(rep.Checks, checkSandboxRunners(ctx))

	// 6. db_integrity
	dbCheck, dbUsable := checkDBIntegrity(absDB, dbInsideRepo)
	rep.Checks = append(rep.Checks, dbCheck)

	// 7. promote_in_flight (read-only inspection or Flock-protected reconcile)
	rep.Checks = append(rep.Checks, checkPromoteInFlight(ctx, absDB, canonRepo, dbUsable, dbInsideRepo, opts.Reconcile))

	// 8. authority_socket (optional)
	if strings.TrimSpace(opts.AuthoritySocket) != "" {
		rep.Checks = append(rep.Checks, checkAuthoritySocket(ctx, opts.AuthoritySocket, canonRepo))
	}

	hasFail := false
	hasWarn := false
	for _, ch := range rep.Checks {
		switch ch.Status {
		case StatusFail:
			hasFail = true
		case StatusWarn:
			hasWarn = true
		}
	}
	switch {
	case hasFail:
		rep.Status = StatusFail
		return rep, ExitFail
	case hasWarn:
		rep.Status = StatusWarn
		return rep, ExitPass
	default:
		rep.Status = StatusPass
		return rep, ExitPass
	}
}

func makeDoctorError(rep Report, msg string) (Report, int) {
	rep.Status = StatusError
	rep.Error = msg
	return rep, ExitError
}

func checkHostRepoSeparation(canonRepo, absContract string, c *contract.Contract, absDB, canonDB string) (Check, bool) {
	if canonRepo == "" || (absContract == "" && absDB == "") {
		return Check{
			ID:      CheckHostRepoSeparation,
			Status:  StatusSkip,
			Summary: "skipped (requires --contract or both --db and --repo)",
		}, false
	}

	var violations []string
	dbInsideRepo := false

	if absContract != "" {
		canonContract, err := contract.CanonicalPath(absContract)
		if err != nil {
			violations = append(violations, fmt.Sprintf("cannot canonicalize contract %q: %v", absContract, err))
		} else if contract.IsPathWithin(canonRepo, canonContract) {
			violations = append(violations, fmt.Sprintf("contract (%q -> %q) resides inside repo (%q)", absContract, canonContract, canonRepo))
		}
	}
	if c != nil && c.CanonicalHostDir != "" {
		if contract.IsPathWithin(canonRepo, c.CanonicalHostDir) || contract.IsPathWithin(c.CanonicalHostDir, canonRepo) {
			violations = append(violations, fmt.Sprintf("held_out.host_dir (%q) overlaps repo (%q)", c.CanonicalHostDir, canonRepo))
		}
	}
	if absDB != "" {
		if contract.IsPathWithin(canonRepo, canonDB) {
			dbInsideRepo = true
			violations = append(violations, fmt.Sprintf("--db (%q -> %q) resides inside repo (%q)", absDB, canonDB, canonRepo))
		}
	}

	if len(violations) > 0 {
		return Check{
			ID:      CheckHostRepoSeparation,
			Status:  StatusFail,
			Summary: fmt.Sprintf("%d host/repo physical separation violation(s)", len(violations)),
			Details: violations,
		}, dbInsideRepo
	}
	return Check{
		ID:      CheckHostRepoSeparation,
		Status:  StatusPass,
		Summary: "all host paths reside strictly outside repo",
	}, false
}

func checkPermissions(targets []labeledPath) Check {
	if len(targets) == 0 {
		return Check{
			ID:      CheckPermissions,
			Status:  StatusSkip,
			Summary: "skipped (requires --contract or --db)",
		}
	}

	seen := make(map[string]struct{}, len(targets))
	var exposed []map[string]any
	checked := 0

	for _, t := range targets {
		clean := filepath.Clean(t.path)
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}

		info, err := os.Stat(clean)
		if err != nil {
			continue
		}
		checked++
		perm := info.Mode().Perm()
		if perm&0o077 != 0 {
			exposed = append(exposed, map[string]any{
				"label": t.label,
				"path":  clean,
				"mode":  fmt.Sprintf("%04o", perm),
			})
		}
	}

	if checked == 0 {
		return Check{
			ID:      CheckPermissions,
			Status:  StatusSkip,
			Summary: "no existing host paths to inspect permissions",
		}
	}
	if len(exposed) > 0 {
		return Check{
			ID:      CheckPermissions,
			Status:  StatusWarn,
			Summary: fmt.Sprintf("%d host path(s) have group/other permissions set (recommend chmod 0700/0600)", len(exposed)),
			Details: exposed,
		}
	}
	return Check{
		ID:      CheckPermissions,
		Status:  StatusPass,
		Summary: fmt.Sprintf("all %d inspected host path(s) restrict group/other permissions (mode & 0077 == 0)", checked),
	}
}

func checkSandboxRunners(ctx context.Context) Check {
	details := make(map[string]any)
	var available []string

	if p, err := exec.LookPath("docker"); err == nil {
		available = append(available, "docker")
		details["docker"] = p
	}
	if p, err := exec.LookPath("podman"); err == nil {
		podInfo := map[string]any{"path": p}
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		out, ierr := exec.CommandContext(pctx, p, "info", "--format", "{{.Host.Security.Rootless}}").Output()
		cancel()
		if ierr == nil {
			if strings.EqualFold(strings.TrimSpace(string(out)), "true") {
				podInfo["rootless"] = true
				available = append(available, "podman (rootless)")
			} else {
				podInfo["rootless"] = false
				available = append(available, "podman (rootful)")
			}
		} else {
			podInfo["rootless"] = "unknown"
			available = append(available, "podman")
		}
		details["podman"] = podInfo
	}
	if runtime.GOOS == "darwin" {
		if p, err := exec.LookPath("container"); err == nil {
			available = append(available, "apple-container")
			details["apple_container"] = p
		}
	}
	if p, err := exec.LookPath("openshell"); err == nil {
		available = append(available, "openshell")
		details["openshell"] = p
	}

	if len(available) > 0 {
		return Check{
			ID:      CheckSandboxRunners,
			Status:  StatusPass,
			Summary: fmt.Sprintf("isolated runner(s) detected: %s", strings.Join(available, ", ")),
			Details: details,
		}
	}
	return Check{
		ID:      CheckSandboxRunners,
		Status:  StatusWarn,
		Summary: "only local runner available (docker, podman, apple-container, and openshell not found in PATH)",
	}
}

func checkDBIntegrity(absDB string, dbInsideRepo bool) (Check, bool) {
	if absDB == "" {
		return Check{
			ID:      CheckDBIntegrity,
			Status:  StatusSkip,
			Summary: "skipped (--db not provided)",
		}, false
	}
	if dbInsideRepo {
		return Check{
			ID:      CheckDBIntegrity,
			Status:  StatusFail,
			Summary: "refusing to inspect --db residing inside repo",
		}, false
	}
	info, err := os.Stat(absDB)
	if err != nil {
		if os.IsNotExist(err) {
			return Check{
				ID:      CheckDBIntegrity,
				Status:  StatusFail,
				Summary: fmt.Sprintf("database %q does not exist (doctor does not auto-create DB)", absDB),
			}, false
		}
		return Check{
			ID:      CheckDBIntegrity,
			Status:  StatusFail,
			Summary: fmt.Sprintf("stat database %q failed: %v", absDB, err),
		}, false
	}
	if info.IsDir() {
		return Check{
			ID:      CheckDBIntegrity,
			Status:  StatusFail,
			Summary: fmt.Sprintf("database path %q is a directory", absDB),
		}, false
	}

	st, err := store.OpenReadOnly(absDB)
	if err != nil {
		return Check{
			ID:      CheckDBIntegrity,
			Status:  StatusFail,
			Summary: fmt.Sprintf("open database read-only failed: %v", err),
		}, false
	}
	defer func() {
		_ = st.Close()
	}()

	ok, lines, err := st.CheckIntegrity()
	if err != nil {
		return Check{
			ID:      CheckDBIntegrity,
			Status:  StatusFail,
			Summary: fmt.Sprintf("PRAGMA integrity_check error: %v", err),
		}, false
	}
	if !ok {
		return Check{
			ID:      CheckDBIntegrity,
			Status:  StatusFail,
			Summary: "SQLite PRAGMA integrity_check reported errors",
			Details: lines,
		}, false
	}
	ver, _ := st.SchemaVersion()
	return Check{
		ID:      CheckDBIntegrity,
		Status:  StatusPass,
		Summary: fmt.Sprintf("SQLite integrity_check ok (schema v%d)", ver),
		Details: map[string]any{"schema_version": ver, "integrity_check": "ok"},
	}, true
}

func checkPromoteInFlight(ctx context.Context, absDB, canonRepo string, dbUsable, dbInsideRepo, doReconcile bool) Check {
	if absDB == "" {
		return Check{
			ID:      CheckPromoteInFlight,
			Status:  StatusSkip,
			Summary: "skipped (--db not provided)",
		}
	}
	if dbInsideRepo || !dbUsable {
		return Check{
			ID:      CheckPromoteInFlight,
			Status:  StatusSkip,
			Summary: "skipped (database unavailable or failed integrity/separation check)",
		}
	}

	if !doReconcile {
		st, err := store.OpenReadOnly(absDB)
		if err != nil {
			return Check{
				ID:      CheckPromoteInFlight,
				Status:  StatusFail,
				Summary: fmt.Sprintf("open database read-only: %v", err),
			}
		}
		defer func() {
			_ = st.Close()
		}()

		ver, err := st.SchemaVersion()
		if err == nil && ver < 3 {
			return Check{
				ID:      CheckPromoteInFlight,
				Status:  StatusPass,
				Summary: fmt.Sprintf("no in-flight promotions (database at schema v%d)", ver),
			}
		}

		inFlight, err := st.ListInFlightPromotions(canonRepo)
		if err != nil {
			return Check{
				ID:      CheckPromoteInFlight,
				Status:  StatusFail,
				Summary: fmt.Sprintf("query IN_FLIGHT promotions: %v", err),
			}
		}
		conflicts, err := st.ListConflictManualPromotions(canonRepo)
		if err != nil {
			return Check{
				ID:      CheckPromoteInFlight,
				Status:  StatusFail,
				Summary: fmt.Sprintf("query CONFLICT_MANUAL promotions: %v", err),
			}
		}

		if len(inFlight) == 0 && len(conflicts) == 0 {
			return Check{
				ID:      CheckPromoteInFlight,
				Status:  StatusPass,
				Summary: "no IN_FLIGHT or CONFLICT_MANUAL promotions found",
			}
		}

		var inFlightIDs, conflictIDs []string
		for _, r := range inFlight {
			inFlightIDs = append(inFlightIDs, r.ID)
		}
		for _, r := range conflicts {
			conflictIDs = append(conflictIDs, r.ID)
		}
		advice := "run `trammel doctor --reconcile` to recover orphaned IN_FLIGHT promotions"
		if len(conflictIDs) > 0 && len(inFlightIDs) == 0 {
			advice = "CONFLICT_MANUAL promotion(s) require manual Git/DB inspection before promoting again"
		}
		return Check{
			ID:      CheckPromoteInFlight,
			Status:  StatusFail,
			Summary: fmt.Sprintf("found %d IN_FLIGHT and %d CONFLICT_MANUAL promotion(s); %s", len(inFlightIDs), len(conflictIDs), advice),
			Details: map[string]any{
				"in_flight_ids":       inFlightIDs,
				"conflict_manual_ids": conflictIDs,
			},
		}
	}

	// --reconcile mode: open RW and invoke promote.Reconcile under exclusive Flock.
	st, err := store.Open(absDB)
	if err != nil {
		return Check{
			ID:      CheckPromoteInFlight,
			Status:  StatusFail,
			Summary: fmt.Sprintf("open database for reconcile: %v", err),
		}
	}
	defer func() {
		_ = st.Close()
	}()

	outcomes, recErr := promote.Reconcile(ctx, st, canonRepo)
	remInFlight, _ := st.ListInFlightPromotions(canonRepo)
	remConflicts, _ := st.ListConflictManualPromotions(canonRepo)

	details := map[string]any{
		"reconciled":                outcomes,
		"remaining_in_flight":       len(remInFlight),
		"remaining_conflict_manual": len(remConflicts),
	}
	if recErr != nil {
		details["error"] = recErr.Error()
		return Check{
			ID:      CheckPromoteInFlight,
			Status:  StatusFail,
			Summary: fmt.Sprintf("reconciliation encountered conflict/error (%d reconciled, %d CONFLICT_MANUAL remaining): %v", len(outcomes), len(remConflicts), recErr),
			Details: details,
		}
	}
	if len(remInFlight) > 0 || len(remConflicts) > 0 {
		return Check{
			ID:      CheckPromoteInFlight,
			Status:  StatusFail,
			Summary: fmt.Sprintf("reconciliation incomplete (%d IN_FLIGHT, %d CONFLICT_MANUAL remaining)", len(remInFlight), len(remConflicts)),
			Details: details,
		}
	}
	if len(outcomes) == 0 {
		return Check{
			ID:      CheckPromoteInFlight,
			Status:  StatusPass,
			Summary: "reconcile complete: no IN_FLIGHT or CONFLICT_MANUAL promotions found",
			Details: details,
		}
	}
	return Check{
		ID:      CheckPromoteInFlight,
		Status:  StatusPass,
		Summary: fmt.Sprintf("reconciled %d orphaned promotion(s); zero IN_FLIGHT or CONFLICT_MANUAL remaining", len(outcomes)),
		Details: details,
	}
}

func checkAuthoritySocket(ctx context.Context, rawSocketPath, canonRepo string) Check {
	absSock, err := filepath.Abs(rawSocketPath)
	if err != nil {
		return Check{
			ID:      CheckAuthoritySocket,
			Status:  StatusFail,
			Summary: fmt.Sprintf("resolve --authority-socket: %v", err),
		}
	}
	if canonRepo != "" {
		if canonSock, cErr := contract.CanonicalPath(absSock); cErr == nil && contract.IsPathWithin(canonRepo, canonSock) {
			return Check{
				ID:      CheckAuthoritySocket,
				Status:  StatusFail,
				Summary: fmt.Sprintf("security violation: authority socket (%q) resides inside repo (%q)", absSock, canonRepo),
			}
		}
	}
	info, err := os.Lstat(absSock)
	if err != nil {
		return Check{
			ID:      CheckAuthoritySocket,
			Status:  StatusFail,
			Summary: fmt.Sprintf("authority socket %q not accessible: %v", absSock, err),
		}
	}
	if info.Mode()&os.ModeSocket == 0 {
		return Check{
			ID:      CheckAuthoritySocket,
			Status:  StatusFail,
			Summary: fmt.Sprintf("path %q is not a Unix domain socket (mode=%s)", absSock, info.Mode()),
		}
	}
	perm := info.Mode().Perm()
	if perm&0o002 != 0 {
		return Check{
			ID:      CheckAuthoritySocket,
			Status:  StatusFail,
			Summary: fmt.Sprintf("authority socket %q is world-writable (mode %04o; recommend 0660)", absSock, perm),
			Details: map[string]any{"path": absSock, "mode": fmt.Sprintf("%04o", perm)},
		}
	}

	view, pingErr := authority.PingInspect(ctx, absSock)
	if pingErr != nil {
		return Check{
			ID:      CheckAuthoritySocket,
			Status:  StatusFail,
			Summary: fmt.Sprintf("authority socket inspect ping failed: %v", pingErr),
			Details: map[string]any{"path": absSock, "mode": fmt.Sprintf("%04o", perm)},
		}
	}

	details := map[string]any{
		"path":            absSock,
		"mode":            fmt.Sprintf("%04o", perm),
		"contract_name":   view.Name,
		"contract_sha256": view.ContractSHA256,
	}
	curUID := uint32(os.Geteuid())
	if sockUID, ok := fileOwnerUID(absSock); ok {
		details["socket_uid"] = sockUID
		details["caller_uid"] = curUID
		if sockUID == curUID {
			return Check{
				ID:      CheckAuthoritySocket,
				Status:  StatusWarn,
				Summary: fmt.Sprintf("authority socket reachable (%s, mode %04o) but owned by same UID %d as caller (run daemon under dedicated trammel OS user for full UID isolation)", view.Name, perm, curUID),
				Details: details,
			}
		}
		return Check{
			ID:      CheckAuthoritySocket,
			Status:  StatusPass,
			Summary: fmt.Sprintf("authority socket reachable (%s, mode %04o) with distinct authority UID %d (caller UID %d)", view.Name, perm, sockUID, curUID),
			Details: details,
		}
	}
	return Check{
		ID:      CheckAuthoritySocket,
		Status:  StatusPass,
		Summary: fmt.Sprintf("authority socket reachable (%s, mode %04o)", view.Name, perm),
		Details: details,
	}
}

// FormatJSON marshals a doctor Report as indented JSON.
func FormatJSON(rep Report) ([]byte, error) {
	return json.MarshalIndent(rep, "", "  ")
}

// FormatHuman renders a doctor Report for terminal output.
func FormatHuman(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Doctor:   %s", rep.Status)
	if rep.Reconciled {
		b.WriteString(" (reconcile=true)")
	}
	b.WriteByte('\n')
	if rep.ContractName != "" {
		short := rep.ContractSHA256
		if len(short) > 12 {
			short = short[:12]
		}
		fmt.Fprintf(&b, "Contract: %s [%s]\n", rep.ContractName, short)
	}
	if rep.Repo != "" {
		fmt.Fprintf(&b, "Repo:     %s\n", rep.Repo)
	}
	if rep.DBPath != "" {
		fmt.Fprintf(&b, "DB:       %s\n", rep.DBPath)
	}
	if rep.Error != "" {
		fmt.Fprintf(&b, "Error:    %s\n", rep.Error)
	}
	if len(rep.Checks) > 0 {
		b.WriteString("\nChecks:\n")
		for _, ch := range rep.Checks {
			fmt.Fprintf(&b, "  [%s] %s — %s\n", ch.Status, ch.ID, ch.Summary)
		}
	}
	return b.String()
}
