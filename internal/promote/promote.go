package promote

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/attest"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
)

const (
	ModeApply   = "apply"
	ModeCommit  = "commit"
	ModeFFMerge = "ff-merge"

	StatusPromoted = "PROMOTED"
	StatusReady    = "READY"
	StatusRejected = "REJECTED"
	StatusError    = "ERROR"

	ReasonTOCTOUMismatch    = "promote.toctou_mismatch"
	ReasonTOCTOUDrift       = "promote.toctou_drift"
	ReasonDBRecordFailed    = "promote.db_record_failed"
	ReasonRollbackFailed    = "promote.rollback_failed"
	ReasonReconcileConflict = "promote.reconcile_conflict"

	ExitPass  = 0
	ExitFail  = 1
	ExitError = 2
)

type promoteTestHooks struct {
	afterLockAcquired      func(ctx context.Context) error
	afterIntentBeforeGit   func(ctx context.Context) error
	afterGitBeforeFinalize func(ctx context.Context) error
	beforeRecordPromotion  func(ctx context.Context, rec store.PromotionRecord) error
}

// VerifyFunc executes a fresh --stage final verification pinned to (baseSHA, rawDiff).
type VerifyFunc func(ctx context.Context, c *contract.Contract, rawDiff []byte, baseSHA, disclosure string) (report.Verdict, error)

// VerifyWithContextFunc executes a fresh --stage final verification with store,
// task provenance, held-out query budget, ladder disclosure, and audit-log hooks.
// It returns (fullVerdict, publicVerdict, err).
type VerifyWithContextFunc func(ctx context.Context, c *contract.Contract, rawDiff []byte, baseSHA, disclosure string, st *store.Store, taskID string, maxQueries int, auditLog string) (report.Verdict, report.Verdict, error)

// Options configures an atomic anti-TOCTOU promotion operation.
type Options struct {
	ContractPath      string
	DiffPath          string
	BranchRef         string
	RunID             string
	RepoOverride      string
	TargetBranch      string
	ExpectBaseSHA     string
	ExpectContractSHA string
	DBPath            string
	Mode              string
	CommitMessage     string
	Disclosure        string
	TaskID            string
	Model             string
	Harness           string
	HarnessVersion    string
	TokensIn          int
	TokensOut         int
	CostUSD           float64
	MaxHeldOutQueries int
	AuditLog          string
	SignKeyPath       string
	ReceiptOutPath    string
	TrammelVersion    string
	DryRun            bool
	Stdin             io.Reader

	Verify            VerifyFunc
	VerifyWithContext VerifyWithContextFunc

	// TestHookAfterVerify is an optional test-only hook executed after fresh
	// verification passes and before acquiring the exclusive repository lock.
	TestHookAfterVerify func(ctx context.Context) error

	// testHooks holds internal fault-injection and synchronization hooks used
	// exclusively by unit/concurrency tests via export_test.go.
	testHooks *promoteTestHooks
}

// Result is the structured report emitted by `trammel promote`.
type Result struct {
	SchemaVersion  int             `json:"schema_version"`
	Status         string          `json:"status"`
	Mode           string          `json:"mode,omitempty"`
	ContractName   string          `json:"contract_name,omitempty"`
	ContractSHA256 string          `json:"contract_sha256,omitempty"`
	TargetBranch   string          `json:"target_branch,omitempty"`
	BaseSHA        string          `json:"base_sha,omitempty"`
	NewSHA         string          `json:"new_sha,omitempty"`
	DiffSHA256     string          `json:"diff_sha256,omitempty"`
	RunID          string          `json:"run_id,omitempty"`
	PromotionID    string          `json:"promotion_id,omitempty"`
	ReceiptPath    string          `json:"receipt_path,omitempty"`
	DryRun         bool            `json:"dry_run,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	Error          string          `json:"error,omitempty"`
	Verdict        *report.Verdict `json:"verdict,omitempty"`
	Timestamp      string          `json:"timestamp"`
}

// ValidMode reports whether m is a supported promote mode.
func ValidMode(m string) bool {
	return m == ModeApply || m == ModeCommit || m == ModeFFMerge
}

// BuildCommitMessage constructs the commit message with required Trammel trailers.
func BuildCommitMessage(userMsg, contractName, contractSHA, baseSHA, diffSHA string) string {
	body := strings.TrimSpace(userMsg)
	if body == "" {
		shortDiff := diffSHA
		if len(shortDiff) > 12 {
			shortDiff = shortDiff[:12]
		}
		body = fmt.Sprintf("trammel promote: %s (%s)", contractName, shortDiff)
	}
	return fmt.Sprintf("%s\n\nTrammel-Contract-SHA256: %s\nTrammel-Base-SHA: %s\nTrammel-Diff-SHA256: %s\n",
		body, contractSHA, baseSHA, diffSHA)
}

func makeError(res Result, reason, msg string) (Result, int) {
	res.Status = StatusError
	res.Reason = reason
	if reason != "" && !strings.Contains(msg, reason) {
		res.Error = fmt.Sprintf("%s: %s", reason, msg)
	} else {
		res.Error = msg
	}
	if res.Timestamp == "" {
		res.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	return res, ExitError
}

// Execute runs the strict precheck -> verify -> lock -> apply promotion sequence.
func Execute(ctx context.Context, opts Options) (Result, int) {
	res := Result{
		SchemaVersion: contract.SchemaVersion1,
		Mode:          opts.Mode,
		TargetBranch:  opts.TargetBranch,
		DryRun:        opts.DryRun,
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
	}

	// 1. Validate arguments.
	if res.Mode == "" {
		res.Mode = ModeCommit
		opts.Mode = ModeCommit
	}
	if !ValidMode(opts.Mode) {
		return makeError(res, "", fmt.Sprintf("--mode must be apply, commit, or ff-merge (got %q)", opts.Mode))
	}
	if strings.TrimSpace(opts.ContractPath) == "" {
		return makeError(res, "", "--contract is required")
	}
	if opts.Verify == nil && opts.VerifyWithContext == nil {
		return makeError(res, "", "internal error: verify function is required")
	}
	if opts.Disclosure != "" && !contract.ValidDisclosure(opts.Disclosure) {
		return makeError(res, "", fmt.Sprintf("--disclosure must be opaque, summary, ladder, or full (got %q)", opts.Disclosure))
	}
	if opts.MaxHeldOutQueries < 0 {
		return makeError(res, "", fmt.Sprintf("--max-held-out-queries cannot be negative (got %d)", opts.MaxHeldOutQueries))
	}

	sources := 0
	if opts.DiffPath != "" {
		sources++
	}
	if opts.BranchRef != "" {
		sources++
	}
	if opts.RunID != "" {
		sources++
	}
	if sources != 1 {
		return makeError(res, "", "exactly one of --diff, --branch, or --run-id must be provided")
	}
	if opts.RunID != "" && strings.TrimSpace(opts.DBPath) == "" {
		return makeError(res, "", "--run-id requires --db")
	}
	if opts.Mode == ModeFFMerge && opts.BranchRef == "" {
		return makeError(res, "", "--mode ff-merge is only allowed with --branch")
	}
	if opts.TokensIn < 0 || opts.TokensOut < 0 || opts.CostUSD < 0 {
		return makeError(res, "", "--tokens-in, --tokens-out, and --cost-usd cannot be negative")
	}

	wantReceipt := strings.TrimSpace(opts.SignKeyPath) != "" || strings.TrimSpace(opts.ReceiptOutPath) != ""
	if wantReceipt {
		if strings.TrimSpace(opts.SignKeyPath) == "" || strings.TrimSpace(opts.ReceiptOutPath) == "" {
			return makeError(res, "", "--sign-key and --receipt-out must both be provided together")
		}
		if opts.DryRun {
			return makeError(res, "", "--sign-key/--receipt-out cannot be used with --dry-run")
		}
		if opts.Mode != ModeCommit && opts.Mode != ModeFFMerge {
			return makeError(res, "", fmt.Sprintf("--sign-key/--receipt-out requires --mode commit or ff-merge (got %q)", opts.Mode))
		}
	}

	// 2. Precheck.
	loadOpts := contract.LoadOptions{
		RepoOverride: opts.RepoOverride,
	}
	c, err := contract.Load(opts.ContractPath, loadOpts)
	if err != nil {
		return makeError(res, "", err.Error())
	}
	res.ContractName = c.Name
	res.ContractSHA256 = c.SHA256

	var signPrivKey ed25519.PrivateKey
	if wantReceipt {
		canonSignKey, err := contract.CanonicalPath(opts.SignKeyPath)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("resolve --sign-key: %v", err))
		}
		if contract.IsPathWithin(c.CanonicalRepo, canonSignKey) {
			return makeError(res, "", fmt.Sprintf("security violation: --sign-key (%q) must reside outside repo (%q)", opts.SignKeyPath, c.CanonicalRepo))
		}
		canonReceipt, err := contract.CanonicalPath(opts.ReceiptOutPath)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("resolve --receipt-out: %v", err))
		}
		if contract.IsPathWithin(c.CanonicalRepo, canonReceipt) {
			return makeError(res, "", fmt.Sprintf("security violation: --receipt-out (%q) must reside outside repo (%q)", opts.ReceiptOutPath, c.CanonicalRepo))
		}
		signPrivKey, err = attest.LoadPrivateKey(opts.SignKeyPath)
		if err != nil {
			return makeError(res, "", err.Error())
		}
	}

	if opts.AuditLog != "" {
		canonAudit, err := contract.CanonicalPath(opts.AuditLog)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("resolve --audit-log: %v", err))
		}
		if contract.IsPathWithin(c.CanonicalRepo, canonAudit) {
			return makeError(res, "", fmt.Sprintf("security violation: --audit-log (%q) must reside outside repo (%q)", opts.AuditLog, c.CanonicalRepo))
		}
	}

	lockDir := filepath.Join(os.TempDir(), "trammel-locks")
	if opts.DBPath != "" {
		canonDB, err := contract.CanonicalPath(opts.DBPath)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("resolve --db: %v", err))
		}
		if contract.IsPathWithin(c.CanonicalRepo, canonDB) {
			return makeError(res, "", fmt.Sprintf("security violation: --db (%q) must reside outside repo (%q)", opts.DBPath, c.CanonicalRepo))
		}
		absDB, err := filepath.Abs(opts.DBPath)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("resolve --db dir for lock: %v", err))
		}
		lockDir = filepath.Dir(absDB)
	}

	var st *store.Store
	if opts.DBPath != "" {
		st, err = store.Open(opts.DBPath)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("open --db: %v", err))
		}
		defer func() {
			_ = st.Close()
		}()

		// Reconcile any orphaned IN_FLIGHT or unresolved CONFLICT_MANUAL rows
		// for this repository under lock before precheck inspects repo cleanliness.
		inFlight, err := st.ListInFlightPromotions(c.CanonicalRepo)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("inspect in-flight promotions: %v", err))
		}
		conflicts, err := st.ListConflictManualPromotions(c.CanonicalRepo)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("inspect conflict promotions: %v", err))
		}
		if len(inFlight) > 0 || len(conflicts) > 0 {
			preUnlock, err := acquireRepoLock(ctx, lockDir, c.CanonicalRepo)
			if err != nil {
				return makeError(res, "", err.Error())
			}
			_, recErr := ReconcileRepo(ctx, st, c.CanonicalRepo)
			_ = preUnlock()
			if recErr != nil {
				if IsReconcileConflict(recErr) {
					return makeError(res, ReasonReconcileConflict, recErr.Error())
				}
				return makeError(res, "", fmt.Sprintf("reconcile in-flight promotions: %v", recErr))
			}
		}
	}

	if err := gitwt.CheckRepoClean(ctx, c.CanonicalRepo); err != nil {
		return makeError(res, "", err.Error())
	}

	if opts.TargetBranch != "" {
		curBranch, err := gitwt.CurrentBranch(ctx, c.CanonicalRepo)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("verify --target-branch %q: %v", opts.TargetBranch, err))
		}
		if curBranch != opts.TargetBranch {
			return makeError(res, "", fmt.Sprintf("current checked-out branch is %q, expected --target-branch %q (refusing implicit checkout)", curBranch, opts.TargetBranch))
		}
	}

	baseSHA, err := gitwt.ResolveRef(ctx, c.CanonicalRepo, "HEAD")
	if err != nil {
		return makeError(res, "", fmt.Sprintf("resolve HEAD: %v", err))
	}
	res.BaseSHA = baseSHA

	if opts.ExpectBaseSHA != "" && !strings.EqualFold(baseSHA, opts.ExpectBaseSHA) {
		return makeError(res, ReasonTOCTOUMismatch,
			fmt.Sprintf("HEAD is %s, expected --expect-base-sha %s", baseSHA, opts.ExpectBaseSHA))
	}
	if opts.ExpectContractSHA != "" && !strings.EqualFold(c.SHA256, opts.ExpectContractSHA) {
		return makeError(res, ReasonTOCTOUMismatch,
			fmt.Sprintf("contract_sha256 is %s, expected --expect-contract-sha %s", c.SHA256, opts.ExpectContractSHA))
	}

	effectiveTaskID := strings.TrimSpace(opts.TaskID)

	// Resolve and pin candidate diff (and branchSHA for ff-merge) in memory.
	var rawDiff []byte
	var branchSHA string
	switch {
	case opts.DiffPath != "":
		rawDiff, err = gitwt.ExtractDiffFromFile(opts.DiffPath, opts.Stdin)
		if err != nil {
			return makeError(res, "", err.Error())
		}
	case opts.BranchRef != "":
		branchSHA, err = gitwt.ResolveRef(ctx, c.CanonicalRepo, opts.BranchRef)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("resolve --branch %q: %v", opts.BranchRef, err))
		}
		if opts.Mode == ModeFFMerge {
			isAnc, err := gitwt.IsAncestor(ctx, c.CanonicalRepo, baseSHA, branchSHA)
			if err != nil {
				return makeError(res, "", fmt.Sprintf("check ancestry for ff-merge: %v", err))
			}
			if !isAnc {
				return makeError(res, "", fmt.Sprintf("base_sha %s is not an ancestor of --branch %q (%s); fast-forward merge not possible", baseSHA, opts.BranchRef, branchSHA))
			}
		}
		rawDiff, err = gitwt.ExtractDiffBetweenSHAs(ctx, c.CanonicalRepo, baseSHA, branchSHA)
		if err != nil {
			return makeError(res, "", err.Error())
		}
	case opts.RunID != "":
		rec, found, err := st.GetRun(opts.RunID)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("lookup --run-id %q: %v", opts.RunID, err))
		}
		if !found {
			return makeError(res, "", fmt.Sprintf("run %q not found in --db", opts.RunID))
		}
		if rec.ContractSHA256 != c.SHA256 {
			return makeError(res, "", fmt.Sprintf("run %q contract_sha256 (%s) does not match loaded contract (%s)", opts.RunID, rec.ContractSHA256, c.SHA256))
		}
		if rec.BaseSHA != baseSHA {
			return makeError(res, "", fmt.Sprintf("run %q base_sha (%s) does not match current HEAD (%s)", opts.RunID, rec.BaseSHA, baseSHA))
		}
		if rec.Status != report.VerdictPass {
			return makeError(res, "", fmt.Sprintf("run %q has status %q (must be PASS to promote)", opts.RunID, rec.Status))
		}
		rawDiff, found, err = st.GetRunDiff(rec.DiffSHA256)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("load diff for run %q: %v", opts.RunID, err))
		}
		if !found {
			return makeError(res, "", fmt.Sprintf("diff %s for run %q is missing from run_diffs (run recorded without stored diff)", rec.DiffSHA256, opts.RunID))
		}
		if gotHash := report.DiffSHA256(rawDiff); gotHash != rec.DiffSHA256 {
			return makeError(res, "", fmt.Sprintf("stored diff integrity mismatch for run %q: expected %s, got %s", opts.RunID, rec.DiffSHA256, gotHash))
		}
		if effectiveTaskID == "" && strings.TrimSpace(rec.TaskID) != "" {
			effectiveTaskID = strings.TrimSpace(rec.TaskID)
		}
	}

	// Enforce held_out query budget prerequisites fail-closed before running verify.
	effectiveQueryLimit := c.Gates.HeldOut.MaxQueriesPerTask
	if opts.MaxHeldOutQueries > 0 {
		effectiveQueryLimit = opts.MaxHeldOutQueries
	}
	if effectiveQueryLimit > 0 && c.Gates.HeldOut.IsConfigured() {
		if st == nil || effectiveTaskID == "" {
			return makeError(res, "held_out.budget_requires_db_and_task_id",
				"held_out query budget is active; both --db and --task-id are required")
		}
	}

	diffSHA256 := report.DiffSHA256(rawDiff)
	res.DiffSHA256 = diffSHA256

	recordPromo := func(status, newSHA string) error {
		if st == nil {
			return nil
		}
		rec := store.PromotionRecord{
			ContractName:   c.Name,
			ContractSHA256: c.SHA256,
			BaseSHA:        baseSHA,
			NewSHA:         newSHA,
			DiffSHA256:     diffSHA256,
			Mode:           opts.Mode,
			RunID:          res.RunID,
			Status:         status,
			PID:            os.Getpid(),
			RepoPath:       c.CanonicalRepo,
		}
		if opts.testHooks != nil && opts.testHooks.beforeRecordPromotion != nil {
			if herr := opts.testHooks.beforeRecordPromotion(ctx, rec); herr != nil {
				return herr
			}
		}
		promoID, rerr := st.RecordPromotion(rec)
		if rerr != nil {
			return rerr
		}
		res.PromotionID = promoID
		return nil
	}
	recordPromoBestEffort := func(status, newSHA string) {
		_ = recordPromo(status, newSHA)
	}

	// 3. Fresh verification (--stage final) pinned to (baseSHA, rawDiff).
	disclosure := opts.Disclosure
	if disclosure == "" {
		disclosure = c.Gates.HeldOut.Disclosure
	}
	if disclosure == "" {
		disclosure = contract.DisclosureSummary
	}

	var fullVerdict, publicVerdict report.Verdict
	var execErr error
	if opts.VerifyWithContext != nil {
		fullVerdict, publicVerdict, execErr = opts.VerifyWithContext(ctx, c, rawDiff, baseSHA, disclosure, st, effectiveTaskID, opts.MaxHeldOutQueries, opts.AuditLog)
	} else {
		fullVerdict, execErr = opts.Verify(ctx, c, rawDiff, baseSHA, disclosure)
		publicVerdict = report.ApplyDisclosureWithOptions(fullVerdict, disclosure, report.DisclosureOptions{
			HeldOutRuleAliases: c.Gates.HeldOut.RuleAliases(),
		})
	}
	res.Verdict = &publicVerdict

	if st != nil {
		freshRunID, err := st.RecordCommandRun("promote", fullVerdict, publicVerdict, store.Provenance{
			Model:          opts.Model,
			Harness:        opts.Harness,
			HarnessVersion: opts.HarnessVersion,
			TaskID:         effectiveTaskID,
			TokensIn:       opts.TokensIn,
			TokensOut:      opts.TokensOut,
			CostUSD:        opts.CostUSD,
		})
		if err != nil {
			return makeError(res, "", fmt.Sprintf("record promote verify run in --db: %v", err))
		}
		res.RunID = freshRunID
		if err := st.PutRunDiff(diffSHA256, rawDiff); err != nil {
			return makeError(res, "", fmt.Sprintf("record promote diff in --db: %v", err))
		}
	}

	if execErr != nil || publicVerdict.Status == report.VerdictError {
		recordPromoBestEffort(store.PromotionStatusError, "")
		errMsg := publicVerdict.Error
		if errMsg == "" && execErr != nil {
			errMsg = execErr.Error()
		}
		if fullVerdict.Reason != "" {
			return makeError(res, fullVerdict.Reason, errMsg)
		}
		return makeError(res, "", fmt.Sprintf("fresh verification error: %s", errMsg))
	}

	if publicVerdict.Status == report.VerdictFail {
		recordPromoBestEffort(store.PromotionStatusRejected, "")
		res.Status = StatusRejected
		return res, ExitFail
	}

	// Optional hook for testing TOCTOU drift occurring between verify and lock acquisition.
	if opts.TestHookAfterVerify != nil {
		if err := opts.TestHookAfterVerify(ctx); err != nil {
			return makeError(res, "", fmt.Sprintf("test hook error: %v", err))
		}
	}

	if err := ctx.Err(); err != nil {
		recordPromoBestEffort(store.PromotionStatusError, "")
		return makeError(res, "", fmt.Sprintf("promotion cancelled before lock: %v", err))
	}

	// 4. Exclusive cross-process lock, crash reconciliation & anti-TOCTOU re-verification.
	unlock, err := acquireRepoLock(ctx, lockDir, c.CanonicalRepo)
	if err != nil {
		recordPromoBestEffort(store.PromotionStatusError, "")
		return makeError(res, "", err.Error())
	}
	defer func() {
		_ = unlock()
	}()

	if opts.testHooks != nil && opts.testHooks.afterLockAcquired != nil {
		if err := opts.testHooks.afterLockAcquired(ctx); err != nil {
			recordPromoBestEffort(store.PromotionStatusError, "")
			return makeError(res, "", fmt.Sprintf("under-lock hook error: %v", err))
		}
	}

	if err := ctx.Err(); err != nil {
		recordPromoBestEffort(store.PromotionStatusError, "")
		return makeError(res, "", fmt.Sprintf("promotion cancelled under lock: %v", err))
	}

	// Idempotent reconciliation of any orphaned IN_FLIGHT promotion rows under exclusive Flock.
	if st != nil {
		if _, recErr := ReconcileRepo(ctx, st, c.CanonicalRepo); recErr != nil {
			if IsReconcileConflict(recErr) {
				return makeError(res, ReasonReconcileConflict, recErr.Error())
			}
			return makeError(res, "", fmt.Sprintf("reconcile in-flight promotions under lock: %v", recErr))
		}
	}

	// Re-check HEAD, target branch, repo cleanliness, and full contract + held_out tree under lock.
	curHead, err := gitwt.ResolveRef(ctx, c.CanonicalRepo, "HEAD")
	if err != nil {
		recordPromoBestEffort(store.PromotionStatusError, "")
		return makeError(res, ReasonTOCTOUDrift, fmt.Sprintf("re-resolve HEAD under lock failed: %v", err))
	}
	if curHead != baseSHA {
		recordPromoBestEffort(store.PromotionStatusError, "")
		return makeError(res, ReasonTOCTOUDrift,
			fmt.Sprintf("HEAD moved during verification (%s -> %s)", baseSHA, curHead))
	}

	if opts.TargetBranch != "" {
		curBranch, err := gitwt.CurrentBranch(ctx, c.CanonicalRepo)
		if err != nil {
			recordPromoBestEffort(store.PromotionStatusError, "")
			return makeError(res, ReasonTOCTOUDrift, fmt.Sprintf("re-check current branch under lock failed: %v", err))
		}
		if curBranch != opts.TargetBranch {
			recordPromoBestEffort(store.PromotionStatusError, "")
			return makeError(res, ReasonTOCTOUDrift,
				fmt.Sprintf("checked-out branch changed during verification (%q -> %q)", opts.TargetBranch, curBranch))
		}
	}

	if err := gitwt.CheckRepoClean(ctx, c.CanonicalRepo); err != nil {
		recordPromoBestEffort(store.PromotionStatusError, "")
		return makeError(res, ReasonTOCTOUDrift, fmt.Sprintf("repository became dirty during verification: %v", err))
	}

	reloaded, err := contract.Load(opts.ContractPath, loadOpts)
	if err != nil {
		recordPromoBestEffort(store.PromotionStatusError, "")
		return makeError(res, ReasonTOCTOUDrift, fmt.Sprintf("reload contract under lock failed: %v", err))
	}
	if reloaded.SHA256 != c.SHA256 {
		recordPromoBestEffort(store.PromotionStatusError, "")
		return makeError(res, ReasonTOCTOUDrift,
			fmt.Sprintf("contract or held_out tree changed during verification (%s -> %s)", c.SHA256, reloaded.SHA256))
	}

	// 5. Write-Ahead Intent, atomic Git mutation, rollback & finalization (under lock).
	if opts.DryRun {
		if err := recordPromo(store.PromotionStatusReady, ""); err != nil {
			return makeError(res, ReasonDBRecordFailed, fmt.Sprintf("record dry-run promotion in --db failed: %v", err))
		}
		res.Status = StatusReady
		return res, ExitPass
	}

	if err := ctx.Err(); err != nil {
		recordPromoBestEffort(store.PromotionStatusError, "")
		return makeError(res, "", fmt.Sprintf("promotion cancelled before apply: %v", err))
	}

	// Write-Ahead Intent: durably insert IN_FLIGHT before invoking Git.
	var intentID string
	if st != nil {
		id, err := store.NewPromotionID()
		if err != nil {
			return makeError(res, ReasonDBRecordFailed, fmt.Sprintf("generate promotion intent id: %v", err))
		}
		intentRec := store.PromotionRecord{
			ID:             id,
			ContractName:   c.Name,
			ContractSHA256: c.SHA256,
			BaseSHA:        baseSHA,
			DiffSHA256:     diffSHA256,
			Mode:           opts.Mode,
			RunID:          res.RunID,
			Status:         store.PromotionStatusInFlight,
			PID:            os.Getpid(),
			StartedAt:      time.Now().UTC().Format(time.RFC3339),
			RepoPath:       c.CanonicalRepo,
		}
		if err := st.BeginPromotionIntent(intentRec); err != nil {
			return makeError(res, ReasonDBRecordFailed, fmt.Sprintf("begin promotion intent in --db failed: %v", err))
		}
		intentID = id
		res.PromotionID = id
	}

	if opts.testHooks != nil && opts.testHooks.afterIntentBeforeGit != nil {
		if err := opts.testHooks.afterIntentBeforeGit(ctx); err != nil {
			if st != nil && intentID != "" {
				_ = st.FinalizePromotion(intentID, store.PromotionStatusError, "", "")
			}
			return makeError(res, "", fmt.Sprintf("after-intent hook error: %v", err))
		}
	}

	finalizeIntent := func(status, newSHA string) error {
		if st == nil {
			return nil
		}
		now := time.Now().UTC().Format(time.RFC3339)
		rec := store.PromotionRecord{
			ID:             intentID,
			PromotedAt:     now,
			ContractName:   c.Name,
			ContractSHA256: c.SHA256,
			BaseSHA:        baseSHA,
			NewSHA:         newSHA,
			DiffSHA256:     diffSHA256,
			Mode:           opts.Mode,
			RunID:          res.RunID,
			Status:         status,
			PID:            os.Getpid(),
			RepoPath:       c.CanonicalRepo,
		}
		if opts.testHooks != nil && opts.testHooks.beforeRecordPromotion != nil {
			if herr := opts.testHooks.beforeRecordPromotion(ctx, rec); herr != nil {
				return herr
			}
		}
		return st.FinalizePromotion(intentID, status, newSHA, now)
	}
	finalizeIntentBestEffort := func(status, newSHA string) {
		if st != nil && intentID != "" {
			_ = st.FinalizePromotion(intentID, status, newSHA, time.Now().UTC().Format(time.RFC3339))
		}
	}

	switch opts.Mode {
	case ModeApply:
		if err := gitwt.ApplyDiffToRepo(ctx, c.CanonicalRepo, rawDiff, false); err != nil {
			finalizeIntentBestEffort(store.PromotionStatusError, "")
			return makeError(res, "", err.Error())
		}
		res.NewSHA = ""
		if opts.testHooks != nil && opts.testHooks.afterGitBeforeFinalize != nil {
			if err := opts.testHooks.afterGitBeforeFinalize(ctx); err != nil {
				return makeError(res, "", fmt.Sprintf("after-git hook error: %v", err))
			}
		}
		if err := finalizeIntent(store.PromotionStatusPromoted, ""); err != nil {
			rbCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			rbErr := rollbackAppliedWorkingTree(rbCtx, c.CanonicalRepo, baseSHA, rawDiff)
			cancel()
			if rbErr != nil {
				return makeError(res, ReasonRollbackFailed, fmt.Sprintf("finalize promotion in --db failed (%v) and working tree rollback failed: %v", err, rbErr))
			}
			finalizeIntentBestEffort(store.PromotionStatusError, "")
			return makeError(res, ReasonDBRecordFailed, fmt.Sprintf("finalize promotion in --db failed (%v); rolled back working tree cleanly to %s", err, baseSHA))
		}

	case ModeCommit:
		if err := gitwt.ApplyDiffToRepo(ctx, c.CanonicalRepo, rawDiff, true); err != nil {
			finalizeIntentBestEffort(store.PromotionStatusError, "")
			return makeError(res, "", err.Error())
		}
		msg := BuildCommitMessage(opts.CommitMessage, c.Name, c.SHA256, baseSHA, diffSHA256)
		newSHA, err := gitwt.CommitRepo(ctx, c.CanonicalRepo, msg)
		if err != nil {
			rbCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			rbErr := gitwt.ResetHard(rbCtx, c.CanonicalRepo, baseSHA)
			cancel()
			if rbErr != nil {
				return makeError(res, ReasonRollbackFailed, fmt.Sprintf("%v (rollback reset --hard %s also failed: %v)", err, baseSHA, rbErr))
			}
			finalizeIntentBestEffort(store.PromotionStatusError, "")
			return makeError(res, "", fmt.Sprintf("%v (rolled back cleanly to %s)", err, baseSHA))
		}
		res.NewSHA = newSHA
		if opts.testHooks != nil && opts.testHooks.afterGitBeforeFinalize != nil {
			if err := opts.testHooks.afterGitBeforeFinalize(ctx); err != nil {
				return makeError(res, "", fmt.Sprintf("after-git hook error: %v", err))
			}
		}
		if err := finalizeIntent(store.PromotionStatusPromoted, newSHA); err != nil {
			rbCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			rbErr := gitwt.ResetHard(rbCtx, c.CanonicalRepo, baseSHA)
			cancel()
			if rbErr != nil {
				return makeError(res, ReasonRollbackFailed, fmt.Sprintf("finalize promotion in --db failed (%v) and rollback reset --hard %s also failed: %v", err, baseSHA, rbErr))
			}
			finalizeIntentBestEffort(store.PromotionStatusError, "")
			res.NewSHA = ""
			return makeError(res, ReasonDBRecordFailed, fmt.Sprintf("finalize promotion in --db failed (%v); rolled back cleanly to %s", err, baseSHA))
		}

	case ModeFFMerge:
		newSHA, err := gitwt.FastForwardMerge(ctx, c.CanonicalRepo, branchSHA)
		if err != nil {
			finalizeIntentBestEffort(store.PromotionStatusError, "")
			return makeError(res, "", err.Error())
		}
		res.NewSHA = newSHA
		if opts.testHooks != nil && opts.testHooks.afterGitBeforeFinalize != nil {
			if err := opts.testHooks.afterGitBeforeFinalize(ctx); err != nil {
				return makeError(res, "", fmt.Sprintf("after-git hook error: %v", err))
			}
		}
		if err := finalizeIntent(store.PromotionStatusPromoted, newSHA); err != nil {
			rbCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			rbErr := gitwt.ResetHard(rbCtx, c.CanonicalRepo, baseSHA)
			cancel()
			if rbErr != nil {
				return makeError(res, ReasonRollbackFailed, fmt.Sprintf("finalize promotion in --db failed (%v) and rollback reset --hard %s also failed: %v", err, baseSHA, rbErr))
			}
			finalizeIntentBestEffort(store.PromotionStatusError, "")
			res.NewSHA = ""
			return makeError(res, ReasonDBRecordFailed, fmt.Sprintf("finalize promotion in --db failed (%v); rolled back cleanly to %s", err, baseSHA))
		}
	}

	if wantReceipt {
		promotedAt := time.Now().UTC().Format(time.RFC3339)
		canaryVerifiedAt := ""
		if st != nil {
			if ts, ok, bErr := st.GetBaselineVerifiedAt(c.SHA256, baseSHA); bErr == nil && ok {
				canaryVerifiedAt = ts
			}
		}
		trammelVer := strings.TrimSpace(opts.TrammelVersion)
		if trammelVer == "" {
			trammelVer = "dev"
		}
		stmt, err := attest.BuildPromoteStatement(attest.PromotePredicate{
			TrammelVersion:   trammelVer,
			PromotionID:      res.PromotionID,
			PromotedAt:       promotedAt,
			ContractName:     c.Name,
			ContractSHA256:   c.SHA256,
			BaseSHA:          baseSHA,
			NewSHA:           res.NewSHA,
			DiffSHA256:       diffSHA256,
			Mode:             opts.Mode,
			CanaryVerifiedAt: canaryVerifiedAt,
			GatesSummary:     attest.BuildGatesSummary(&publicVerdict),
		})
		if err != nil {
			return makeError(res, "", fmt.Sprintf("build in-toto statement: %v", err))
		}
		env, err := attest.SignStatement(stmt, signPrivKey)
		if err != nil {
			return makeError(res, "", fmt.Sprintf("sign DSSE receipt: %v", err))
		}
		if err := attest.WriteReceipt(opts.ReceiptOutPath, env); err != nil {
			return makeError(res, "", fmt.Sprintf("write DSSE receipt: %v", err))
		}
		absReceipt, err := filepath.Abs(opts.ReceiptOutPath)
		if err == nil {
			res.ReceiptPath = absReceipt
		} else {
			res.ReceiptPath = opts.ReceiptOutPath
		}
	}

	res.Status = StatusPromoted
	return res, ExitPass
}

// rollbackAppliedWorkingTree restores a repository after a failed --mode apply
// promotion by resetting tracked files to baseSHA, deleting any newly created
// files introduced by rawDiff (and empty parent directories), running git clean -fd,
// and verifying the repository is strictly clean.
func rollbackAppliedWorkingTree(ctx context.Context, canonRepo, baseSHA string, rawDiff []byte) error {
	var errs []error
	if err := gitwt.ResetHard(ctx, canonRepo, baseSHA); err != nil {
		errs = append(errs, err)
	}
	if parsed, err := gitwt.ParseDiff(rawDiff); err == nil {
		for _, f := range parsed.Files {
			if (!f.IsNew && !f.IsRename && !f.IsCopy) || f.NewPath == "" {
				continue
			}
			target := filepath.Join(canonRepo, filepath.FromSlash(f.NewPath))
			if !contract.IsPathWithin(canonRepo, target) {
				continue
			}
			if rmErr := os.Remove(target); rmErr != nil && !os.IsNotExist(rmErr) {
				errs = append(errs, fmt.Errorf("remove newly applied file %q: %w", f.NewPath, rmErr))
			}
			// Remove newly empty parent directories created by the patch, stopping at canonRepo.
			dir := filepath.Dir(target)
			for dir != canonRepo && contract.IsPathWithin(canonRepo, dir) {
				if os.Remove(dir) != nil {
					break
				}
				dir = filepath.Dir(dir)
			}
		}
	}
	if err := gitwt.CleanUntracked(ctx, canonRepo); err != nil {
		errs = append(errs, err)
	}
	if err := gitwt.CheckRepoClean(ctx, canonRepo); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		var msgs []string
		for _, e := range errs {
			msgs = append(msgs, e.Error())
		}
		return fmt.Errorf("%s", strings.Join(msgs, "; "))
	}
	return nil
}

// FormatJSON marshals a promote Result as indented JSON.
func FormatJSON(res Result) ([]byte, error) {
	return json.MarshalIndent(res, "", "  ")
}

// FormatHuman renders a promote Result for terminal consumption.
func FormatHuman(res Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Promote:  %s (mode=%s", res.Status, res.Mode)
	if res.DryRun {
		b.WriteString(", dry_run=true")
	}
	b.WriteString(")\n")
	if res.ContractName != "" {
		fmt.Fprintf(&b, "Contract: %s [%s]\n", res.ContractName, shortHash(res.ContractSHA256))
	}
	if res.TargetBranch != "" {
		fmt.Fprintf(&b, "Branch:   %s\n", res.TargetBranch)
	}
	if res.BaseSHA != "" {
		fmt.Fprintf(&b, "Base SHA: %s\n", res.BaseSHA)
	}
	if res.NewSHA != "" {
		fmt.Fprintf(&b, "New SHA:  %s\n", res.NewSHA)
	}
	if res.DiffSHA256 != "" {
		fmt.Fprintf(&b, "Diff SHA: %s\n", res.DiffSHA256)
	}
	if res.RunID != "" {
		fmt.Fprintf(&b, "Run ID:   %s\n", res.RunID)
	}
	if res.PromotionID != "" {
		fmt.Fprintf(&b, "Promo ID: %s\n", res.PromotionID)
	}
	if res.ReceiptPath != "" {
		fmt.Fprintf(&b, "Receipt:  %s\n", res.ReceiptPath)
	}
	if res.Reason != "" {
		fmt.Fprintf(&b, "Reason:   %s\n", res.Reason)
	}
	if res.Error != "" {
		fmt.Fprintf(&b, "Error:    %s\n", res.Error)
	}
	if res.Verdict != nil {
		b.WriteByte('\n')
		b.WriteString(report.FormatHuman(*res.Verdict))
	}
	return b.String()
}

func shortHash(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
