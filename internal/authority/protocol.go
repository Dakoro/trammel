package authority

import (
	"encoding/json"

	"github.com/dakoro/trammel/internal/attest"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/store"
)

const (
	OpInspect        = "inspect"
	OpVerify         = "verify"
	OpDeadEndsList   = "dead_ends_list"
	OpDeadEndsCheck  = "dead_ends_check"
	OpDeadEndsExport = "dead_ends_export"
	OpCompareSummary = "compare_summary"
	OpEscalate       = "escalate"
	OpPromote        = "promote"

	ReasonFullDisclosureForbidden = "authority.full_disclosure_forbidden"
	ReasonPromoteDisabled         = "authority.promote_disabled"
	ReasonEscalateDisabled        = "authority.escalate_disabled"
	ReasonDBDisabled              = "authority.db_disabled"
	ReasonDBNotConfigured         = "authority.db_not_configured"
	ReasonUnauthorizedUID         = "authority.unauthorized_uid"

	DefaultSocketMode   = 0o660
	DefaultMaxDiffBytes = 10 * 1024 * 1024 // 10 MiB

	ExitPass  = 0
	ExitFail  = 1
	ExitError = 2
)

// Request is one bounded JSON request sent over the Unix domain socket.
type Request struct {
	SchemaVersion int             `json:"schema_version"`
	Op            string          `json:"op"`
	Params        json.RawMessage `json:"params,omitempty"`
}

// Response is one bounded JSON response returned by `trammel authority serve`.
type Response struct {
	SchemaVersion int             `json:"schema_version"`
	ExitCode      int             `json:"exit_code"`
	Reason        string          `json:"reason,omitempty"`
	Error         string          `json:"error,omitempty"`
	Payload       json.RawMessage `json:"payload,omitempty"`
}

// VerifyParams carries client parameters for OpVerify.
type VerifyParams struct {
	Diff              string  `json:"diff"`
	Stage             string  `json:"stage,omitempty"`
	Disclosure        string  `json:"disclosure,omitempty"`
	KeepGoing         bool    `json:"keep_going,omitempty"`
	MaxHeldOutQueries int     `json:"max_held_out_queries,omitempty"`
	TaskID            string  `json:"task_id,omitempty"`
	Model             string  `json:"model,omitempty"`
	Harness           string  `json:"harness,omitempty"`
	HarnessVersion    string  `json:"harness_version,omitempty"`
	Label             string  `json:"label,omitempty"`
	TokensIn          int     `json:"tokens_in,omitempty"`
	TokensOut         int     `json:"tokens_out,omitempty"`
	CostUSD           float64 `json:"cost_usd,omitempty"`
}

// DeadEndsListParams carries client filter parameters for OpDeadEndsList.
type DeadEndsListParams struct {
	ContractSHA string `json:"contract_sha,omitempty"`
	BaseSHA     string `json:"base_sha,omitempty"`
	Since       string `json:"since,omitempty"`
	Model       string `json:"model,omitempty"`
	Harness     string `json:"harness,omitempty"`
	Gate        string `json:"gate,omitempty"`
	TaskID      string `json:"task_id,omitempty"`
	Limit       int    `json:"limit,omitempty"`
}

// DeadEndsListPayload is the strictly typed payload for OpDeadEndsList / OpDeadEndsExport(json).
type DeadEndsListPayload struct {
	SchemaVersion int                     `json:"schema_version"`
	Count         int                     `json:"count"`
	DeadEnds      []store.ExportedDeadEnd `json:"dead_ends"`
}

// DeadEndsCheckParams carries client parameters for OpDeadEndsCheck.
type DeadEndsCheckParams struct {
	Diff    string `json:"diff"`
	BaseRef string `json:"base_ref,omitempty"`
}

// DeadEndsCheckPayload is the strictly typed payload for OpDeadEndsCheck.
type DeadEndsCheckPayload struct {
	SchemaVersion  int                    `json:"schema_version"`
	Status         string                 `json:"status"`
	Matched        bool                   `json:"matched"`
	ContractSHA256 string                 `json:"contract_sha256"`
	BaseSHA        string                 `json:"base_sha"`
	DiffSHA256     string                 `json:"diff_sha256"`
	DeadEnd        *store.ExportedDeadEnd `json:"dead_end,omitempty"`
}

// DeadEndsExportParams carries client parameters for OpDeadEndsExport.
type DeadEndsExportParams struct {
	ContractSHA string `json:"contract_sha,omitempty"`
	BaseSHA     string `json:"base_sha,omitempty"`
	Since       string `json:"since,omitempty"`
	TaskID      string `json:"task_id,omitempty"`
	Limit       int    `json:"limit,omitempty"`
	Format      string `json:"format,omitempty"` // "markdown" | "json"
}

// CompareSummaryParams carries client filter parameters for OpCompareSummary.
type CompareSummaryParams struct {
	ContractSHA      string `json:"contract_sha,omitempty"`
	BaseSHA          string `json:"base_sha,omitempty"`
	TaskID           string `json:"task_id,omitempty"`
	GroupByCandidate bool   `json:"group_by_candidate,omitempty"`
}

// DeadEndsExportPayload carries either formatted markdown or strictly typed ExportedDeadEnd rows.
type DeadEndsExportPayload struct {
	SchemaVersion int                     `json:"schema_version"`
	Format        string                  `json:"format"`
	Count         int                     `json:"count"`
	Markdown      string                  `json:"markdown,omitempty"`
	DeadEnds      []store.ExportedDeadEnd `json:"dead_ends,omitempty"`
}

// EscalateParams carries client-validated evidence for OpEscalate.
type EscalateParams struct {
	Reason            string `json:"reason"`
	BaseOverride      string `json:"base_override,omitempty"`
	TaskID            string `json:"task_id,omitempty"`
	Model             string `json:"model,omitempty"`
	Harness           string `json:"harness,omitempty"`
	EvidenceSHA256    string `json:"evidence_sha256"`
	EvidenceBytes     int64  `json:"evidence_bytes"`
	EvidenceTruncated bool   `json:"evidence_truncated"`
	EvidenceExcerpt   string `json:"evidence_excerpt"`
}

// PromoteParams carries client parameters for OpPromote.
type PromoteParams struct {
	Diff              string  `json:"diff,omitempty"`
	BranchRef         string  `json:"branch_ref,omitempty"`
	RunID             string  `json:"run_id,omitempty"`
	TargetBranch      string  `json:"target_branch,omitempty"`
	ExpectBaseSHA     string  `json:"expect_base_sha,omitempty"`
	ExpectContractSHA string  `json:"expect_contract_sha,omitempty"`
	Mode              string  `json:"mode,omitempty"`
	CommitMessage     string  `json:"commit_message,omitempty"`
	Disclosure        string  `json:"disclosure,omitempty"`
	TaskID            string  `json:"task_id,omitempty"`
	Model             string  `json:"model,omitempty"`
	Harness           string  `json:"harness,omitempty"`
	HarnessVersion    string  `json:"harness_version,omitempty"`
	TokensIn          int     `json:"tokens_in,omitempty"`
	TokensOut         int     `json:"tokens_out,omitempty"`
	CostUSD           float64 `json:"cost_usd,omitempty"`
	MaxHeldOutQueries int     `json:"max_held_out_queries,omitempty"`
	DryRun            bool    `json:"dry_run,omitempty"`
	WantReceipt       bool    `json:"want_receipt,omitempty"`
}

// PromotePayload carries the promote Result and an optional signed DSSE receipt
// when the daemon holds --sign-key (private key never leaves the authority).
type PromotePayload struct {
	Result  promote.Result       `json:"result"`
	Receipt *attest.DSSEEnvelope `json:"receipt,omitempty"`
}
