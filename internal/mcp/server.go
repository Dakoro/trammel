package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dakoro/trammel/internal/authority"
	"github.com/dakoro/trammel/internal/compare"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	ResourceContractPublicURI = "trammel://contract/public"
	ResourceDeadEndsLatestURI = "trammel://dead-ends/latest"

	ToolInspect        = "trammel_inspect"
	ToolDeadEndsList   = "trammel_dead_ends_list"
	ToolDeadEndsCheck  = "trammel_dead_ends_check"
	ToolDeadEndsExport = "trammel_dead_ends_export"
	ToolCompareSummary = "trammel_compare_summary"
)

// Config configures the strictly read-only Trammel MCP server.
type Config struct {
	Contract           *contract.Contract
	Store              *store.Store               // Optional; when non-nil it MUST be opened via store.OpenReadOnly.
	AuthorityClient    *authority.Client          // Optional authority daemon client; mutually exclusive with Contract and Store.
	AuthorityPreflight *contract.PublicInspection // Optional preflight inspect result from AuthorityClient (computed automatically if nil).
	Version            string
	AuditLogPath       string // Optional host-side JSONL audit log path (must reside outside repo).
}

// Server wraps the configured MCP SDK server instance.
type Server struct {
	mcp          *sdkmcp.Server
	contract     *contract.Contract
	store        *store.Store
	authority    *authority.Client
	auditLogPath string

	mu          sync.RWMutex
	contractSHA string
}

// DeadEndsListInput defines parameters for trammel_dead_ends_list.
type DeadEndsListInput struct {
	ContractSHA string `json:"contract_sha,omitempty" jsonschema:"optional contract SHA-256 filter"`
	BaseSHA     string `json:"base_sha,omitempty" jsonschema:"optional base commit SHA filter"`
	Since       string `json:"since,omitempty" jsonschema:"optional lower-bound duration (e.g. 24h, 7d) or RFC3339 timestamp"`
	Model       string `json:"model,omitempty" jsonschema:"optional model provenance filter"`
	Harness     string `json:"harness,omitempty" jsonschema:"optional harness provenance filter"`
	Gate        string `json:"gate,omitempty" jsonschema:"optional failed gate filter"`
	TaskID      string `json:"task_id,omitempty" jsonschema:"optional task ID filter"`
	Limit       int    `json:"limit,omitempty" jsonschema:"maximum number of dead-ends to return (default 50)"`
}

// DeadEndsCheckInput defines parameters for trammel_dead_ends_check.
type DeadEndsCheckInput struct {
	Diff    string `json:"diff" jsonschema:"unified diff text to check against recorded dead-ends"`
	BaseRef string `json:"base_ref,omitempty" jsonschema:"optional git base ref or commit SHA (defaults to contract base_ref)"`
}

// DeadEndsCheckOutput defines the structured result of trammel_dead_ends_check.
type DeadEndsCheckOutput struct {
	Known          bool                   `json:"known"`
	ContractSHA256 string                 `json:"contract_sha256"`
	BaseSHA        string                 `json:"base_sha"`
	DiffSHA256     string                 `json:"diff_sha256"`
	DeadEnd        *store.ExportedDeadEnd `json:"dead_end,omitempty"`
}

// DeadEndsExportInput defines parameters for trammel_dead_ends_export.
type DeadEndsExportInput struct {
	ContractSHA string `json:"contract_sha,omitempty" jsonschema:"optional contract SHA-256 filter"`
	BaseSHA     string `json:"base_sha,omitempty" jsonschema:"optional base commit SHA filter"`
	Since       string `json:"since,omitempty" jsonschema:"optional lower-bound duration (e.g. 24h, 7d) or RFC3339 timestamp"`
	TaskID      string `json:"task_id,omitempty" jsonschema:"optional task ID filter"`
	Format      string `json:"format,omitempty" jsonschema:"output format: markdown (default) or json"`
}

// CompareSummaryInput defines parameters for trammel_compare_summary.
type CompareSummaryInput struct {
	ContractSHA      string `json:"contract_sha,omitempty" jsonschema:"optional contract SHA-256 filter (defaults to loaded contract)"`
	BaseSHA          string `json:"base_sha,omitempty" jsonschema:"optional base commit SHA filter"`
	TaskID           string `json:"task_id,omitempty" jsonschema:"optional task ID filter"`
	GroupByCandidate bool   `json:"group_by_candidate,omitempty" jsonschema:"optional aggregate replicate statistics grouped by (label, model, harness)"`
}

type deadEndsListPayload struct {
	SchemaVersion int                     `json:"schema_version"`
	Count         int                     `json:"count"`
	DeadEnds      []store.ExportedDeadEnd `json:"dead_ends"`
}

type deadEndsExportPayload struct {
	SchemaVersion int                     `json:"schema_version"`
	Count         int                     `json:"count"`
	DeadEnds      []store.ExportedDeadEnd `json:"dead_ends"`
}

// NewServer builds a strictly read-only MCP server exposing Trammel's public
// contract inspection, sanitized dead-end queries, and redacted compare summaries.
func NewServer(cfg Config) (*Server, error) {
	hasContract := cfg.Contract != nil
	hasAuthority := cfg.AuthorityClient != nil

	if hasAuthority && (hasContract || cfg.Store != nil) {
		return nil, fmt.Errorf("security violation: authority client is mutually exclusive with local contract and database")
	}
	if !hasAuthority && !hasContract {
		return nil, fmt.Errorf("contract or authority client is required for MCP server")
	}

	var initialSHA string
	var repoForAudit string

	if hasAuthority {
		var preflight contract.PublicInspection
		if cfg.AuthorityPreflight != nil {
			preflight = *cfg.AuthorityPreflight
		} else {
			preflightCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			v, err := cfg.AuthorityClient.Inspect(preflightCtx)
			if err != nil {
				return nil, fmt.Errorf("authority preflight inspect: %w", err)
			}
			preflight = v
		}
		initialSHA = preflight.ContractSHA256
		if strings.TrimSpace(cfg.AuditLogPath) != "" {
			if strings.TrimSpace(preflight.Repo) == "" {
				return nil, fmt.Errorf("security violation: authority inspect returned empty repo; cannot validate --mcp-audit-log")
			}
			canonRepo, err := contract.CanonicalPath(preflight.Repo)
			if err != nil {
				return nil, fmt.Errorf("resolve authority repo path: %w", err)
			}
			repoForAudit = canonRepo
		}
	} else {
		if cfg.Store != nil && !cfg.Store.ReadOnly() {
			return nil, fmt.Errorf("security violation: MCP server requires a read-only store opened via store.OpenReadOnly")
		}
		initialSHA = cfg.Contract.SHA256
		repoForAudit = cfg.Contract.CanonicalRepo
	}

	if strings.TrimSpace(cfg.AuditLogPath) != "" && repoForAudit != "" {
		canonAudit, err := contract.CanonicalPath(cfg.AuditLogPath)
		if err != nil {
			return nil, fmt.Errorf("resolve mcp audit log path: %w", err)
		}
		if contract.IsPathWithin(repoForAudit, canonAudit) {
			return nil, fmt.Errorf("security violation: --mcp-audit-log (%q) must reside outside repo (%q)", cfg.AuditLogPath, repoForAudit)
		}
	}

	ver := cfg.Version
	if ver == "" {
		ver = "dev"
	}

	s := &Server{
		mcp: sdkmcp.NewServer(&sdkmcp.Implementation{
			Name:    "trammel",
			Version: ver,
		}, nil),
		contract:     cfg.Contract,
		store:        cfg.Store,
		authority:    cfg.AuthorityClient,
		auditLogPath: strings.TrimSpace(cfg.AuditLogPath),
		contractSHA:  initialSHA,
	}

	s.registerDeterministicListingMiddleware()
	s.registerTools()
	s.registerResources()
	return s, nil
}

func (s *Server) currentContractSHA() string {
	if s.contract != nil {
		return s.contract.SHA256
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.contractSHA
}

func (s *Server) setContractSHA(sha string) {
	if sha == "" || s.contract != nil {
		return
	}
	s.mu.Lock()
	s.contractSHA = sha
	s.mu.Unlock()
}

// registerDeterministicListingMiddleware guarantees stable alphabetical ordering
// on tools/list (by Name) and resources/list (by URI), aligned with MCP 2026-07-28.
func (s *Server) registerDeterministicListingMiddleware() {
	s.mcp.AddReceivingMiddleware(func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(ctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			res, err := next(ctx, method, req)
			if err != nil {
				return res, err
			}
			switch r := res.(type) {
			case *sdkmcp.ListToolsResult:
				sort.Slice(r.Tools, func(i, j int) bool {
					return r.Tools[i].Name < r.Tools[j].Name
				})
			case *sdkmcp.ListResourcesResult:
				sort.Slice(r.Resources, func(i, j int) bool {
					return r.Resources[i].URI < r.Resources[j].URI
				})
			}
			return res, nil
		}
	})
}

// MCPServer returns the underlying SDK server (useful for in-memory transport tests).
func (s *Server) MCPServer() *sdkmcp.Server {
	return s.mcp
}

// Run serves MCP requests on transport until ctx is cancelled or the peer disconnects.
func (s *Server) Run(ctx context.Context, transport sdkmcp.Transport) error {
	return s.mcp.Run(ctx, transport)
}

func readOnlyAnnotations(title string) *sdkmcp.ToolAnnotations {
	f := false
	return &sdkmcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    true,
		IdempotentHint:  true,
		DestructiveHint: &f,
		OpenWorldHint:   &f,
	}
}

func (s *Server) registerTools() {
	// 1. trammel_inspect
	sdkmcp.AddTool[struct{}, any](s.mcp, &sdkmcp.Tool{
		Name:        ToolInspect,
		Description: "Return the public non-leaking contract inspection view (identical to `trammel inspect --format json`). Never exposes held-out paths, commands, or test contents.",
		Annotations: readOnlyAnnotations("Inspect Trammel Contract"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in struct{}) (*sdkmcp.CallToolResult, any, error) {
		start := time.Now()
		var view contract.PublicInspection
		if s.authority != nil {
			v, err := s.authority.Inspect(ctx)
			if err != nil {
				s.writeAudit(ctx, AuditKindTool, ToolInspect, in, start, 0, err)
				return nil, nil, err
			}
			s.setContractSHA(v.ContractSHA256)
			view = v
		} else {
			view = s.contract.Inspect()
		}
		raw, err := json.MarshalIndent(view, "", "  ")
		if err != nil {
			retErr := fmt.Errorf("marshal public inspection: %w", err)
			s.writeAudit(ctx, AuditKindTool, ToolInspect, in, start, 0, retErr)
			return nil, nil, retErr
		}
		s.writeAudit(ctx, AuditKindTool, ToolInspect, in, start, len(raw), nil)
		return textResult(string(raw)), nil, nil
	})

	// 2. trammel_dead_ends_list
	sdkmcp.AddTool[DeadEndsListInput, any](s.mcp, &sdkmcp.Tool{
		Name:        ToolDeadEndsList,
		Description: "List strictly typed, bounded dead-ends (free of raw summaries/counterexamples) from the read-only host SQLite database with optional filters (including base_sha and since).",
		Annotations: readOnlyAnnotations("List Known Dead-Ends"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in DeadEndsListInput) (*sdkmcp.CallToolResult, any, error) {
		start := time.Now()
		limit := in.Limit
		if limit <= 0 {
			limit = 50
		}
		var exported []store.ExportedDeadEnd
		if s.authority != nil {
			payload, err := s.authority.DeadEndsList(ctx, authority.DeadEndsListParams{
				ContractSHA: in.ContractSHA,
				BaseSHA:     in.BaseSHA,
				Since:       in.Since,
				Model:       in.Model,
				Harness:     in.Harness,
				Gate:        in.Gate,
				TaskID:      in.TaskID,
				Limit:       limit,
			})
			if err != nil {
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsList, in, start, 0, err)
				return nil, nil, err
			}
			exported = payload.DeadEnds
			if exported == nil {
				exported = []store.ExportedDeadEnd{}
			}
		} else {
			if s.store == nil {
				retErr := fmt.Errorf("read-only database is not configured (--db required)")
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsList, in, start, 0, retErr)
				return nil, nil, retErr
			}
			sinceCutoff, err := store.ParseSinceFilter(in.Since, time.Now())
			if err != nil {
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsList, in, start, 0, err)
				return nil, nil, err
			}
			items, err := s.store.ListDeadEnds(store.DeadEndFilter{
				ContractSHA: in.ContractSHA,
				BaseSHA:     in.BaseSHA,
				Since:       sinceCutoff,
				Model:       in.Model,
				Harness:     in.Harness,
				Gate:        in.Gate,
				TaskID:      in.TaskID,
				Limit:       limit,
			})
			if err != nil {
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsList, in, start, 0, err)
				return nil, nil, err
			}
			exported = store.BuildExportedDeadEnds(items, s.contract.Gates.HeldOut.RuleAliases())
		}
		raw, err := json.MarshalIndent(deadEndsListPayload{
			SchemaVersion: contract.SchemaVersion1,
			Count:         len(exported),
			DeadEnds:      exported,
		}, "", "  ")
		if err != nil {
			retErr := fmt.Errorf("marshal dead-ends list: %w", err)
			s.writeAudit(ctx, AuditKindTool, ToolDeadEndsList, in, start, 0, retErr)
			return nil, nil, retErr
		}
		s.writeAudit(ctx, AuditKindTool, ToolDeadEndsList, in, start, len(raw), nil)
		return textResult(string(raw)), nil, nil
	})

	// 3. trammel_dead_ends_check
	sdkmcp.AddTool[DeadEndsCheckInput, any](s.mcp, &sdkmcp.Tool{
		Name:        ToolDeadEndsCheck,
		Description: "Check in-memory (without creating a worktree) whether a candidate unified diff matches a known dead-end.",
		Annotations: readOnlyAnnotations("Check Diff Against Dead-Ends"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in DeadEndsCheckInput) (*sdkmcp.CallToolResult, any, error) {
		start := time.Now()
		var out DeadEndsCheckOutput
		if s.authority != nil {
			payload, err := s.authority.DeadEndsCheck(ctx, authority.DeadEndsCheckParams{
				Diff:    in.Diff,
				BaseRef: in.BaseRef,
			})
			if err != nil {
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsCheck, in, start, 0, err)
				return nil, nil, err
			}
			s.setContractSHA(payload.ContractSHA256)
			out = DeadEndsCheckOutput{
				Known:          payload.Matched,
				ContractSHA256: payload.ContractSHA256,
				BaseSHA:        payload.BaseSHA,
				DiffSHA256:     payload.DiffSHA256,
				DeadEnd:        payload.DeadEnd,
			}
		} else {
			if s.store == nil {
				retErr := fmt.Errorf("read-only database is not configured (--db required)")
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsCheck, in, start, 0, retErr)
				return nil, nil, retErr
			}
			diffSHA := report.DiffSHA256([]byte(in.Diff))
			ref := strings.TrimSpace(in.BaseRef)
			if ref == "" {
				ref = s.contract.BaseRef
			}

			baseSHA, err := s.resolveBaseRefReadOnly(ctx, ref)
			if err != nil {
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsCheck, in, start, 0, err)
				return nil, nil, err
			}

			de, found, err := s.store.FindDeadEnd(s.contract.SHA256, baseSHA, diffSHA)
			if err != nil {
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsCheck, in, start, 0, err)
				return nil, nil, err
			}

			out = DeadEndsCheckOutput{
				Known:          found,
				ContractSHA256: s.contract.SHA256,
				BaseSHA:        baseSHA,
				DiffSHA256:     diffSHA,
			}
			if found {
				exported := store.BuildExportedDeadEnds([]store.DeadEnd{de}, s.contract.Gates.HeldOut.RuleAliases())
				out.DeadEnd = &exported[0]
			}
		}

		raw, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			retErr := fmt.Errorf("marshal dead-end check: %w", err)
			s.writeAudit(ctx, AuditKindTool, ToolDeadEndsCheck, in, start, 0, retErr)
			return nil, nil, retErr
		}
		s.writeAudit(ctx, AuditKindTool, ToolDeadEndsCheck, in, start, len(raw), nil)
		return textResult(string(raw)), nil, nil
	})

	// 4. trammel_dead_ends_export
	sdkmcp.AddTool[DeadEndsExportInput, any](s.mcp, &sdkmcp.Tool{
		Name:        ToolDeadEndsExport,
		Description: "Export strictly typed, bounded dead-end records (free of raw summaries/counterexamples) as an untrusted-data-framed markdown table or JSON list.",
		Annotations: readOnlyAnnotations("Export Dead-Ends Brief"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in DeadEndsExportInput) (*sdkmcp.CallToolResult, any, error) {
		start := time.Now()
		format := strings.TrimSpace(in.Format)
		if format == "" {
			format = "markdown"
		}
		if format != "markdown" && format != "json" {
			retErr := fmt.Errorf("format must be markdown or json (got %q)", format)
			s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, 0, retErr)
			return nil, nil, retErr
		}

		if s.authority != nil {
			payload, err := s.authority.DeadEndsExport(ctx, authority.DeadEndsExportParams{
				ContractSHA: in.ContractSHA,
				BaseSHA:     in.BaseSHA,
				Since:       in.Since,
				TaskID:      in.TaskID,
				Format:      format,
			})
			if err != nil {
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, 0, err)
				return nil, nil, err
			}
			if format == "json" {
				exported := payload.DeadEnds
				if exported == nil {
					exported = []store.ExportedDeadEnd{}
				}
				raw, err := json.MarshalIndent(deadEndsExportPayload{
					SchemaVersion: contract.SchemaVersion1,
					Count:         len(exported),
					DeadEnds:      exported,
				}, "", "  ")
				if err != nil {
					retErr := fmt.Errorf("marshal dead-ends export: %w", err)
					s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, 0, retErr)
					return nil, nil, retErr
				}
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, len(raw), nil)
				return textResult(string(raw)), nil, nil
			}
			s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, len(payload.Markdown), nil)
			return textResult(payload.Markdown), nil, nil
		}

		if s.store == nil {
			retErr := fmt.Errorf("read-only database is not configured (--db required)")
			s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, 0, retErr)
			return nil, nil, retErr
		}
		sinceCutoff, err := store.ParseSinceFilter(in.Since, time.Now())
		if err != nil {
			s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, 0, err)
			return nil, nil, err
		}

		items, err := s.store.ListDeadEnds(store.DeadEndFilter{
			ContractSHA: in.ContractSHA,
			BaseSHA:     in.BaseSHA,
			Since:       sinceCutoff,
			TaskID:      in.TaskID,
		})
		if err != nil {
			s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, 0, err)
			return nil, nil, err
		}

		exported := store.BuildExportedDeadEnds(items, s.contract.Gates.HeldOut.RuleAliases())

		if format == "json" {
			raw, err := json.MarshalIndent(deadEndsExportPayload{
				SchemaVersion: contract.SchemaVersion1,
				Count:         len(exported),
				DeadEnds:      exported,
			}, "", "  ")
			if err != nil {
				retErr := fmt.Errorf("marshal dead-ends export: %w", err)
				s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, 0, retErr)
				return nil, nil, retErr
			}
			s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, len(raw), nil)
			return textResult(string(raw)), nil, nil
		}
		md := store.FormatDeadEndsExportMarkdown(exported)
		s.writeAudit(ctx, AuditKindTool, ToolDeadEndsExport, in, start, len(md), nil)
		return textResult(md), nil, nil
	})

	// 5. trammel_compare_summary
	sdkmcp.AddTool[CompareSummaryInput, any](s.mcp, &sdkmcp.Tool{
		Name:        ToolCompareSummary,
		Description: "Compute a read-only --from-db tournament ranking from redacted_verdict_json only (never exposes held-out raw verdict_json).",
		Annotations: readOnlyAnnotations("Compare Runs Summary"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in CompareSummaryInput) (*sdkmcp.CallToolResult, any, error) {
		start := time.Now()
		var rep compare.Report
		if s.authority != nil {
			r, err := s.authority.CompareSummary(ctx, authority.CompareSummaryParams{
				ContractSHA:      in.ContractSHA,
				BaseSHA:          in.BaseSHA,
				TaskID:           in.TaskID,
				GroupByCandidate: in.GroupByCandidate,
			})
			if err != nil {
				s.writeAudit(ctx, AuditKindTool, ToolCompareSummary, in, start, 0, err)
				return nil, nil, err
			}
			if strings.TrimSpace(in.ContractSHA) == "" && r.ContractSHA256 != "" {
				s.setContractSHA(r.ContractSHA256)
			}
			rep = r
		} else {
			if s.store == nil {
				retErr := fmt.Errorf("read-only database is not configured (--db required)")
				s.writeAudit(ctx, AuditKindTool, ToolCompareSummary, in, start, 0, retErr)
				return nil, nil, retErr
			}
			contractSHA := strings.TrimSpace(in.ContractSHA)
			contractName := ""
			baseRef := ""
			if contractSHA == "" {
				contractSHA = s.contract.SHA256
				contractName = s.contract.Name
				baseRef = s.contract.BaseRef
			}

			runs, err := s.store.ListRuns(store.RunFilter{
				ContractSHA: contractSHA,
				BaseSHA:     in.BaseSHA,
				TaskID:      in.TaskID,
			})
			if err != nil {
				s.writeAudit(ctx, AuditKindTool, ToolCompareSummary, in, start, 0, err)
				return nil, nil, err
			}

			entries := make([]compare.Entry, len(runs))
			resolvedBaseSHA := in.BaseSHA
			for i, rec := range runs {
				if contractName == "" {
					contractName = rec.ContractName
				}
				if baseRef == "" {
					baseRef = rec.BaseRef
				}
				if resolvedBaseSHA == "" {
					resolvedBaseSHA = rec.BaseSHA
				}
				// Strictly uses redacted_verdict_json (never verdict_json).
				entries[i] = compare.EntryFromRunRecord(rec)
			}

			rep = compare.BuildReport(compare.Report{
				Mode:               compare.ModeFromDB,
				ContractName:       contractName,
				ContractSHA256:     contractSHA,
				BaseRef:            baseRef,
				BaseSHA:            resolvedBaseSHA,
				TaskID:             in.TaskID,
				GroupedByCandidate: in.GroupByCandidate,
				Entries:            entries,
			})
		}

		raw, err := compare.FormatJSON(rep)
		if err != nil {
			retErr := fmt.Errorf("marshal compare summary: %w", err)
			s.writeAudit(ctx, AuditKindTool, ToolCompareSummary, in, start, 0, retErr)
			return nil, nil, retErr
		}
		s.writeAudit(ctx, AuditKindTool, ToolCompareSummary, in, start, len(raw), nil)
		return textResult(string(raw)), nil, nil
	})
}

func (s *Server) registerResources() {
	type resourceAuditArgs struct {
		URI string `json:"uri"`
	}

	s.mcp.AddResource(&sdkmcp.Resource{
		URI:         ResourceContractPublicURI,
		Name:        "contract-public",
		Title:       "Public Trammel Contract Inspection",
		Description: "Public non-leaking contract view identical to `trammel inspect --format json`.",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *sdkmcp.ReadResourceRequest) (*sdkmcp.ReadResourceResult, error) {
		start := time.Now()
		args := resourceAuditArgs{URI: req.Params.URI}
		var view contract.PublicInspection
		if s.authority != nil {
			v, err := s.authority.Inspect(ctx)
			if err != nil {
				s.writeAudit(ctx, AuditKindResource, ResourceContractPublicURI, args, start, 0, err)
				return nil, err
			}
			s.setContractSHA(v.ContractSHA256)
			view = v
		} else {
			view = s.contract.Inspect()
		}
		raw, err := json.MarshalIndent(view, "", "  ")
		if err != nil {
			retErr := fmt.Errorf("marshal public contract resource: %w", err)
			s.writeAudit(ctx, AuditKindResource, ResourceContractPublicURI, args, start, 0, retErr)
			return nil, retErr
		}
		s.writeAudit(ctx, AuditKindResource, ResourceContractPublicURI, args, start, len(raw), nil)
		return &sdkmcp.ReadResourceResult{
			Contents: []*sdkmcp.ResourceContents{
				{
					URI:      req.Params.URI,
					MIMEType: "application/json",
					Text:     string(raw),
				},
			},
		}, nil
	})

	s.mcp.AddResource(&sdkmcp.Resource{
		URI:         ResourceDeadEndsLatestURI,
		Name:        "dead-ends-latest",
		Title:       "Latest 20 Dead-Ends",
		Description: "Strictly typed, bounded markdown table of the latest 20 dead-ends for the active contract.",
		MIMEType:    "text/markdown",
	}, func(ctx context.Context, req *sdkmcp.ReadResourceRequest) (*sdkmcp.ReadResourceResult, error) {
		start := time.Now()
		args := resourceAuditArgs{URI: req.Params.URI}
		if s.authority != nil {
			view, err := s.authority.Inspect(ctx)
			if err != nil {
				s.writeAudit(ctx, AuditKindResource, ResourceDeadEndsLatestURI, args, start, 0, err)
				return nil, err
			}
			s.setContractSHA(view.ContractSHA256)
			payload, err := s.authority.DeadEndsExport(ctx, authority.DeadEndsExportParams{
				ContractSHA: view.ContractSHA256,
				Limit:       20,
				Format:      "markdown",
			})
			if err != nil {
				var authErr *authority.Error
				if errors.As(err, &authErr) && (authErr.Reason == authority.ReasonDBDisabled || authErr.Reason == authority.ReasonDBNotConfigured) {
					md := store.FormatDeadEndsExportMarkdown(nil)
					s.writeAudit(ctx, AuditKindResource, ResourceDeadEndsLatestURI, args, start, len(md), nil)
					return &sdkmcp.ReadResourceResult{
						Contents: []*sdkmcp.ResourceContents{
							{
								URI:      req.Params.URI,
								MIMEType: "text/markdown",
								Text:     md,
							},
						},
					}, nil
				}
				s.writeAudit(ctx, AuditKindResource, ResourceDeadEndsLatestURI, args, start, 0, err)
				return nil, err
			}
			s.writeAudit(ctx, AuditKindResource, ResourceDeadEndsLatestURI, args, start, len(payload.Markdown), nil)
			return &sdkmcp.ReadResourceResult{
				Contents: []*sdkmcp.ResourceContents{
					{
						URI:      req.Params.URI,
						MIMEType: "text/markdown",
						Text:     payload.Markdown,
					},
				},
			}, nil
		}

		if s.store == nil {
			md := store.FormatDeadEndsExportMarkdown(nil)
			s.writeAudit(ctx, AuditKindResource, ResourceDeadEndsLatestURI, args, start, len(md), nil)
			return &sdkmcp.ReadResourceResult{
				Contents: []*sdkmcp.ResourceContents{
					{
						URI:      req.Params.URI,
						MIMEType: "text/markdown",
						Text:     md,
					},
				},
			}, nil
		}

		items, err := s.store.ListDeadEnds(store.DeadEndFilter{
			ContractSHA: s.contract.SHA256,
			Limit:       20,
		})
		if err != nil {
			s.writeAudit(ctx, AuditKindResource, ResourceDeadEndsLatestURI, args, start, 0, err)
			return nil, err
		}
		exported := store.BuildExportedDeadEnds(items, s.contract.Gates.HeldOut.RuleAliases())
		md := store.FormatDeadEndsExportMarkdown(exported)
		s.writeAudit(ctx, AuditKindResource, ResourceDeadEndsLatestURI, args, start, len(md), nil)
		return &sdkmcp.ReadResourceResult{
			Contents: []*sdkmcp.ResourceContents{
				{
					URI:      req.Params.URI,
					MIMEType: "text/markdown",
					Text:     md,
				},
			},
		}, nil
	})
}

func (s *Server) resolveBaseRefReadOnly(ctx context.Context, ref string) (string, error) {
	repoDir := s.contract.CanonicalRepo
	if repoDir == "" {
		repoDir = s.contract.ResolvedRepo
	}
	if repoDir != "" {
		if sha, err := gitwt.ResolveRef(ctx, repoDir, ref); err == nil {
			return sha, nil
		} else if !isHexSHA(ref) {
			return "", err
		}
	}
	if isHexSHA(ref) {
		return ref, nil
	}
	return "", fmt.Errorf("cannot resolve base_ref %q (repo unavailable)", ref)
}

func textResult(text string) *sdkmcp.CallToolResult {
	return &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{
			&sdkmcp.TextContent{Text: text},
		},
	}
}

func isHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
