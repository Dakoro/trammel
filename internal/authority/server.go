package authority

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dakoro/trammel/internal/attest"
	"github.com/dakoro/trammel/internal/compare"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/escalate"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/runner"
	"github.com/dakoro/trammel/internal/store"
)

const (
	serverReadTimeout  = 30 * time.Second
	serverWriteTimeout = 30 * time.Second
	requestOverheadCap = 256 * 1024 // 256 KiB JSON framing overhead beyond maxDiffBytes
)

// VerifyFunc executes a verification run on the daemon side and returns
// (fullVerdict, publicVerdict, err).
type VerifyFunc func(ctx context.Context, c *contract.Contract, rawDiff []byte, baseSHA, stage, disclosure string, keepGoing bool, st *store.Store, taskID string, maxQueries int, auditLog, sandboxOverride string, r runner.Runner) (report.Verdict, report.Verdict, error)

// ServerConfig configures `trammel authority serve`.
type ServerConfig struct {
	SocketPath      string
	ContractPath    string
	RepoOverride    string
	BaseOverride    string
	DBPath          string
	AuditLogPath    string
	EscalationsOut  string
	SignKeyPath     string
	AllowPromote    bool
	AllowedUIDs     []uint32 // If empty, defaults strictly to {uint32(os.Geteuid())}.
	SocketMode      os.FileMode
	MaxDiffBytes    int64
	SandboxOverride string
	TrammelVersion  string
	Stderr          io.Writer
	VerifyFunc      VerifyFunc
}

// Server serves privileged Trammel judge operations over a local Unix domain
// socket under a dedicated authority OS UID with kernel peer-credential checks.
type Server struct {
	cfg         ServerConfig
	contract    *contract.Contract
	store       *store.Store
	execRunner  runner.Runner
	allowedUIDs map[uint32]struct{}
	socketPath  string
	socketMode  os.FileMode
	maxReqBytes int64
	stderr      io.Writer

	mu       sync.Mutex
	listener *net.UnixListener
}

// NewServer validates all paths, host/repo separation invariants, socket safety,
// signing key, sandbox preflight, and SQLite store before listening.
func NewServer(ctx context.Context, cfg ServerConfig) (*Server, error) {
	if strings.TrimSpace(cfg.SocketPath) == "" {
		return nil, fmt.Errorf("--socket is required")
	}
	if strings.TrimSpace(cfg.ContractPath) == "" {
		return nil, fmt.Errorf("--contract is required")
	}
	if cfg.VerifyFunc == nil {
		return nil, fmt.Errorf("internal error: VerifyFunc is required")
	}
	if cfg.SandboxOverride != "" && !contract.ValidSandboxDriver(cfg.SandboxOverride) {
		return nil, fmt.Errorf("--sandbox must be local, docker, podman, apple-container, or openshell (got %q)", cfg.SandboxOverride)
	}

	sockMode := cfg.SocketMode
	if sockMode == 0 {
		sockMode = DefaultSocketMode
	}
	if sockMode&0o002 != 0 {
		return nil, fmt.Errorf("security violation: --socket-mode %04o is world-writable (forbidden)", sockMode)
	}

	maxDiff := cfg.MaxDiffBytes
	if maxDiff <= 0 {
		maxDiff = DefaultMaxDiffBytes
	}

	c, err := contract.Load(cfg.ContractPath, contract.LoadOptions{
		RepoOverride:    cfg.RepoOverride,
		BaseRefOverride: cfg.BaseOverride,
	})
	if err != nil {
		return nil, err
	}

	// Enforce physical host/repo separation on all host paths (including dangling symlinks).
	hostChecks := []struct {
		flag string
		path string
	}{
		{"--socket", cfg.SocketPath},
		{"--contract", cfg.ContractPath},
		{"--db", cfg.DBPath},
		{"--audit-log", cfg.AuditLogPath},
		{"--escalations-out", cfg.EscalationsOut},
		{"--sign-key", cfg.SignKeyPath},
	}
	for _, hc := range hostChecks {
		if strings.TrimSpace(hc.path) == "" {
			continue
		}
		canon, err := contract.CanonicalPath(hc.path)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", hc.flag, err)
		}
		if contract.IsPathWithin(c.CanonicalRepo, canon) {
			return nil, fmt.Errorf("security violation: %s (%q) must reside outside repo (%q)", hc.flag, hc.path, c.CanonicalRepo)
		}
	}

	absSocket, err := filepath.Abs(cfg.SocketPath)
	if err != nil {
		return nil, fmt.Errorf("resolve --socket: %w", err)
	}
	// Refuse overwriting non-socket paths (regular file, dir, symlink, FIFO).
	if info, statErr := os.Lstat(absSocket); statErr == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("security violation: --socket %q already exists and is not a Unix socket (mode=%s)", absSocket, info.Mode())
		}
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("lstat --socket %q: %w", absSocket, statErr)
	}

	// Validate signing key upfront if provided.
	if strings.TrimSpace(cfg.SignKeyPath) != "" {
		if _, err := attest.LoadPrivateKey(cfg.SignKeyPath); err != nil {
			return nil, err
		}
	}

	// Preflight configured sandbox runner fail-closed.
	execRunner, err := runner.NewForContract(ctx, c, cfg.SandboxOverride)
	if err != nil {
		return nil, err
	}

	var st *store.Store
	if strings.TrimSpace(cfg.DBPath) != "" {
		st, err = store.Open(cfg.DBPath)
		if err != nil {
			return nil, fmt.Errorf("open --db: %w", err)
		}
	}

	allowed := make(map[uint32]struct{})
	if len(cfg.AllowedUIDs) == 0 {
		allowed[uint32(os.Geteuid())] = struct{}{}
	} else {
		for _, uid := range cfg.AllowedUIDs {
			allowed[uid] = struct{}{}
		}
	}

	stderr := cfg.Stderr
	if stderr == nil {
		stderr = io.Discard
	}

	return &Server{
		cfg:         cfg,
		contract:    c,
		store:       st,
		execRunner:  execRunner,
		allowedUIDs: allowed,
		socketPath:  absSocket,
		socketMode:  sockMode,
		maxReqBytes: maxDiff + requestOverheadCap,
		stderr:      stderr,
	}, nil
}

// SocketPath returns the resolved absolute Unix socket path.
func (s *Server) SocketPath() string { return s.socketPath }

// Close releases the underlying SQLite store (if open).
func (s *Server) Close() error {
	if s.store != nil {
		return s.store.Close()
	}
	return nil
}

// Start binds the Unix socket with safe permissions and returns a ready listener
// so callers (including tests) know the socket is accepting connections before Serve runs.
func (s *Server) Start() error {
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0o750); err != nil {
		return fmt.Errorf("create socket parent dir: %w", err)
	}
	if info, err := os.Lstat(s.socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("security violation: --socket %q exists and is not a socket", s.socketPath)
		}
		if err := os.Remove(s.socketPath); err != nil {
			return fmt.Errorf("remove stale socket %q: %w", s.socketPath, err)
		}
	}

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.socketPath, Net: "unix"})
	if err != nil {
		return fmt.Errorf("listen unix %q: %w", s.socketPath, err)
	}
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(s.socketPath, s.socketMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
		return fmt.Errorf("chmod socket %q to %04o: %w", s.socketPath, s.socketMode, err)
	}

	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	return nil
}

// Serve accepts connections until ctx is cancelled, then closes the listener,
// waits for in-flight requests, and removes the Unix socket file cleanly.
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln == nil {
		if err := s.Start(); err != nil {
			return err
		}
		s.mu.Lock()
		ln = s.listener
		s.mu.Unlock()
	}

	defer func() {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
		_ = s.Close()
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			fmt.Fprintf(s.stderr, "authority accept error: %v\n", err)
			continue
		}
		wg.Add(1)
		go func(c *net.UnixConn) {
			defer wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
	wg.Wait()
	return nil
}

func (s *Server) handleConn(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()

	// 1. Kernel peer-credential verification BEFORE reading a single byte.
	cred, err := getPeerCred(conn)
	if err != nil {
		fmt.Fprintf(s.stderr, "authority rejected connection: peercred error: %v\n", err)
		s.recordUnauthorizedAudit(0, 0, err.Error())
		return
	}
	if _, ok := s.allowedUIDs[cred.UID]; !ok {
		fmt.Fprintf(s.stderr, "authority rejected unauthorized peer uid=%d pid=%d\n", cred.UID, cred.PID)
		s.recordUnauthorizedAudit(cred.UID, cred.PID, fmt.Sprintf("unauthorized peer uid=%d pid=%d", cred.UID, cred.PID))
		return
	}

	// 2. Read bounded single JSON request.
	if err := conn.SetReadDeadline(time.Now().Add(serverReadTimeout)); err != nil {
		return
	}
	lr := io.LimitReader(conn, s.maxReqBytes+1)
	line, readErr := bufio.NewReader(lr).ReadBytes('\n')
	if readErr != nil && readErr != io.EOF {
		s.writeResponse(conn, makeErrResp("", fmt.Sprintf("read request: %v", readErr)))
		return
	}
	if int64(len(line)) > s.maxReqBytes {
		s.writeResponse(conn, makeErrResp("", fmt.Sprintf("request exceeds maximum allowed size (%d bytes)", s.maxReqBytes)))
		return
	}
	if len(strings.TrimSpace(string(line))) == 0 {
		s.writeResponse(conn, makeErrResp("", "empty authority request"))
		return
	}

	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		s.writeResponse(conn, makeErrResp("", fmt.Sprintf("invalid JSON request: %v", err)))
		return
	}

	resp := s.dispatch(ctx, req)
	s.writeResponse(conn, resp)
}

func (s *Server) writeResponse(conn *net.UnixConn, resp Response) {
	if resp.SchemaVersion == 0 {
		resp.SchemaVersion = contract.SchemaVersion1
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		raw, _ = json.Marshal(makeErrResp("", fmt.Sprintf("marshal response: %v", err)))
	}
	raw = append(raw, '\n')
	_ = conn.SetWriteDeadline(time.Now().Add(serverWriteTimeout))
	_, _ = conn.Write(raw)
}

func (s *Server) recordUnauthorizedAudit(uid uint32, pid int32, msg string) {
	if strings.TrimSpace(s.cfg.AuditLogPath) == "" {
		return
	}
	v := report.Verdict{
		SchemaVersion:  contract.SchemaVersion1,
		Status:         report.VerdictError,
		Reason:         ReasonUnauthorizedUID,
		ContractName:   s.contract.Name,
		ContractSHA256: s.contract.SHA256,
		Error:          fmt.Sprintf("%s: %s (uid=%d pid=%d)", ReasonUnauthorizedUID, msg, uid, pid),
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
	}
	_ = report.AppendAuditLog(s.cfg.AuditLogPath, v)
}

func makeErrResp(reason, msg string) Response {
	clean := strings.TrimSpace(msg)
	if reason != "" && !strings.Contains(clean, reason) {
		clean = fmt.Sprintf("%s: %s", reason, clean)
	}
	return Response{
		SchemaVersion: contract.SchemaVersion1,
		ExitCode:      ExitError,
		Reason:        reason,
		Error:         clean,
	}
}

func makeOKResp(exitCode int, payload any) Response {
	raw, err := json.Marshal(payload)
	if err != nil {
		return makeErrResp("", fmt.Sprintf("marshal payload: %v", err))
	}
	return Response{
		SchemaVersion: contract.SchemaVersion1,
		ExitCode:      exitCode,
		Payload:       raw,
	}
}

func (s *Server) dispatch(ctx context.Context, req Request) Response {
	switch req.Op {
	case OpInspect:
		return makeOKResp(ExitPass, s.contract.Inspect())
	case OpVerify:
		return s.handleVerify(ctx, req.Params)
	case OpDeadEndsList:
		return s.handleDeadEndsList(req.Params)
	case OpDeadEndsCheck:
		return s.handleDeadEndsCheck(ctx, req.Params)
	case OpDeadEndsExport:
		return s.handleDeadEndsExport(req.Params)
	case OpCompareSummary:
		return s.handleCompareSummary(req.Params)
	case OpEscalate:
		return s.handleEscalate(ctx, req.Params)
	case OpPromote:
		return s.handlePromote(ctx, req.Params)
	default:
		return makeErrResp("", fmt.Sprintf("unsupported authority operation %q", req.Op))
	}
}

func (s *Server) handleVerify(ctx context.Context, raw json.RawMessage) Response {
	var p VerifyParams
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return makeErrResp("", fmt.Sprintf("invalid verify params: %v", err))
		}
	}
	stage := p.Stage
	if stage == "" {
		stage = "final"
	}
	if stage != "plan" && stage != "final" {
		return makeErrResp("", fmt.Sprintf("stage must be plan or final (got %q)", stage))
	}
	if p.MaxHeldOutQueries < 0 {
		return makeErrResp("", fmt.Sprintf("max_held_out_queries cannot be negative (got %d)", p.MaxHeldOutQueries))
	}
	if p.TokensIn < 0 || p.TokensOut < 0 || p.CostUSD < 0 {
		return makeErrResp("", "tokens_in, tokens_out, and cost_usd cannot be negative")
	}

	disclosure := strings.TrimSpace(p.Disclosure)
	if disclosure == contract.DisclosureFull {
		return makeErrResp(ReasonFullDisclosureForbidden, "disclosure=\"full\" is forbidden over the authority socket")
	}
	if disclosure != "" && !contract.ValidDisclosure(disclosure) {
		return makeErrResp("", fmt.Sprintf("disclosure must be opaque, summary, or ladder (got %q)", disclosure))
	}
	if disclosure == "" {
		disclosure = s.contract.Gates.HeldOut.Disclosure
		if disclosure == "" || disclosure == contract.DisclosureFull {
			disclosure = contract.DisclosureSummary
		}
	}

	fullV, pubV, execErr := s.cfg.VerifyFunc(
		ctx,
		s.contract,
		[]byte(p.Diff),
		"",
		stage,
		disclosure,
		p.KeepGoing,
		s.store,
		p.TaskID,
		p.MaxHeldOutQueries,
		s.cfg.AuditLogPath,
		s.cfg.SandboxOverride,
		s.execRunner,
	)

	if s.store != nil && fullV.Reason != "held_out.budget_requires_db_and_task_id" {
		if _, err := s.store.RecordVerifyRun(fullV, pubV, store.Provenance{
			Model:          p.Model,
			Harness:        p.Harness,
			HarnessVersion: p.HarnessVersion,
			TaskID:         p.TaskID,
			Label:          p.Label,
			TokensIn:       p.TokensIn,
			TokensOut:      p.TokensOut,
			CostUSD:        p.CostUSD,
		}); err != nil {
			return makeErrResp("", fmt.Sprintf("record run in daemon --db: %v", err))
		}
		if fullV.DiffSHA256 != "" {
			if err := s.store.PutRunDiff(fullV.DiffSHA256, []byte(p.Diff)); err != nil {
				return makeErrResp("", fmt.Sprintf("record run diff in daemon --db: %v", err))
			}
		}
	}

	if execErr != nil || pubV.Status == report.VerdictError {
		reason := fullV.Reason
		if reason == "" {
			reason = pubV.Reason
		}
		errMsg := pubV.Error
		if errMsg == "" && execErr != nil {
			errMsg = execErr.Error()
		}
		resp := makeOKResp(ExitError, pubV)
		resp.Reason = reason
		resp.Error = errMsg
		return resp
	}

	exitCode := ExitPass
	if pubV.Status == report.VerdictFail {
		exitCode = ExitFail
	}
	return makeOKResp(exitCode, pubV)
}

func (s *Server) handleDeadEndsList(raw json.RawMessage) Response {
	if s.store == nil {
		return makeErrResp(ReasonDBDisabled, "authority daemon was started without --db")
	}
	var p DeadEndsListParams
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return makeErrResp("", fmt.Sprintf("invalid dead_ends_list params: %v", err))
		}
	}
	limit := p.Limit
	if limit <= 0 {
		limit = 50
	}
	sinceCutoff, err := store.ParseSinceFilter(p.Since, time.Now())
	if err != nil {
		return makeErrResp("", err.Error())
	}
	items, err := s.store.ListDeadEnds(store.DeadEndFilter{
		ContractSHA: p.ContractSHA,
		BaseSHA:     p.BaseSHA,
		Since:       sinceCutoff,
		Model:       p.Model,
		Harness:     p.Harness,
		Gate:        p.Gate,
		TaskID:      p.TaskID,
		Limit:       limit,
	})
	if err != nil {
		return makeErrResp("", err.Error())
	}
	exported := store.BuildExportedDeadEnds(items, s.contract.Gates.HeldOut.RuleAliases())
	return makeOKResp(ExitPass, DeadEndsListPayload{
		SchemaVersion: contract.SchemaVersion1,
		Count:         len(exported),
		DeadEnds:      exported,
	})
}

func (s *Server) handleDeadEndsCheck(ctx context.Context, raw json.RawMessage) Response {
	if s.store == nil {
		return makeErrResp(ReasonDBDisabled, "authority daemon was started without --db")
	}
	var p DeadEndsCheckParams
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return makeErrResp("", fmt.Sprintf("invalid dead_ends_check params: %v", err))
		}
	}
	ref := strings.TrimSpace(p.BaseRef)
	if ref == "" {
		ref = s.contract.BaseRef
	}
	baseSHA, err := gitwt.ResolveRef(ctx, s.contract.CanonicalRepo, ref)
	if err != nil {
		return makeErrResp("", err.Error())
	}
	diffSHA := report.DiffSHA256([]byte(p.Diff))
	de, found, err := s.store.FindDeadEnd(s.contract.SHA256, baseSHA, diffSHA)
	if err != nil {
		return makeErrResp("", err.Error())
	}

	if found {
		exported := store.BuildExportedDeadEnds([]store.DeadEnd{de}, s.contract.Gates.HeldOut.RuleAliases())
		return makeOKResp(ExitFail, DeadEndsCheckPayload{
			SchemaVersion:  contract.SchemaVersion1,
			Status:         "KNOWN_DEAD_END",
			Matched:        true,
			ContractSHA256: s.contract.SHA256,
			BaseSHA:        baseSHA,
			DiffSHA256:     diffSHA,
			DeadEnd:        &exported[0],
		})
	}
	return makeOKResp(ExitPass, DeadEndsCheckPayload{
		SchemaVersion:  contract.SchemaVersion1,
		Status:         "UNKNOWN",
		Matched:        false,
		ContractSHA256: s.contract.SHA256,
		BaseSHA:        baseSHA,
		DiffSHA256:     diffSHA,
	})
}

func (s *Server) handleDeadEndsExport(raw json.RawMessage) Response {
	if s.store == nil {
		return makeErrResp(ReasonDBDisabled, "authority daemon was started without --db")
	}
	var p DeadEndsExportParams
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return makeErrResp("", fmt.Sprintf("invalid dead_ends_export params: %v", err))
		}
	}
	format := strings.TrimSpace(p.Format)
	if format == "" {
		format = "markdown"
	}
	if format != "markdown" && format != "json" {
		return makeErrResp("", fmt.Sprintf("export format must be markdown or json (got %q)", format))
	}
	if p.Limit < 0 {
		return makeErrResp("", fmt.Sprintf("export limit cannot be negative (got %d)", p.Limit))
	}
	sinceCutoff, err := store.ParseSinceFilter(p.Since, time.Now())
	if err != nil {
		return makeErrResp("", err.Error())
	}
	items, err := s.store.ListDeadEnds(store.DeadEndFilter{
		ContractSHA: p.ContractSHA,
		BaseSHA:     p.BaseSHA,
		Since:       sinceCutoff,
		TaskID:      p.TaskID,
		Limit:       p.Limit,
	})
	if err != nil {
		return makeErrResp("", err.Error())
	}
	exported := store.BuildExportedDeadEnds(items, s.contract.Gates.HeldOut.RuleAliases())
	payload := DeadEndsExportPayload{
		SchemaVersion: contract.SchemaVersion1,
		Format:        format,
		Count:         len(exported),
	}
	if format == "json" {
		payload.DeadEnds = exported
	} else {
		payload.Markdown = store.FormatDeadEndsExportMarkdown(exported)
	}
	return makeOKResp(ExitPass, payload)
}

func (s *Server) handleCompareSummary(raw json.RawMessage) Response {
	if s.store == nil {
		return makeErrResp(ReasonDBNotConfigured, "authority daemon was started without --db")
	}
	var p CompareSummaryParams
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return makeErrResp("", fmt.Sprintf("invalid compare_summary params: %v", err))
		}
	}

	contractSHA := strings.TrimSpace(p.ContractSHA)
	contractName := ""
	baseRef := ""
	if contractSHA == "" || contractSHA == s.contract.SHA256 {
		contractSHA = s.contract.SHA256
		contractName = s.contract.Name
		baseRef = s.contract.BaseRef
	}

	runs, err := s.store.ListRuns(store.RunFilter{
		ContractSHA: contractSHA,
		BaseSHA:     p.BaseSHA,
		TaskID:      p.TaskID,
	})
	if err != nil {
		return makeErrResp("", err.Error())
	}

	entries := make([]compare.Entry, len(runs))
	resolvedBaseSHA := p.BaseSHA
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

	rep := compare.BuildReport(compare.Report{
		Mode:               compare.ModeFromDB,
		ContractName:       contractName,
		ContractSHA256:     contractSHA,
		BaseRef:            baseRef,
		BaseSHA:            resolvedBaseSHA,
		TaskID:             p.TaskID,
		GroupedByCandidate: p.GroupByCandidate,
		Entries:            entries,
	})
	return makeOKResp(ExitPass, rep)
}

func (s *Server) handleEscalate(ctx context.Context, raw json.RawMessage) Response {
	if strings.TrimSpace(s.cfg.EscalationsOut) == "" {
		return makeErrResp(ReasonEscalateDisabled, "authority daemon was started without --escalations-out")
	}
	var p EscalateParams
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return makeErrResp("", fmt.Sprintf("invalid escalate params: %v", err))
		}
	}
	baseRef := strings.TrimSpace(p.BaseOverride)
	if baseRef == "" {
		baseRef = s.contract.BaseRef
	}
	baseSHA, err := gitwt.ResolveRef(ctx, s.contract.CanonicalRepo, baseRef)
	if err != nil {
		return makeErrResp("", err.Error())
	}
	summary, err := escalate.AppendRecord(ctx, s.contract, baseSHA, s.cfg.EscalationsOut, escalate.AppendInput{
		Reason:            p.Reason,
		TaskID:            p.TaskID,
		Model:             p.Model,
		Harness:           p.Harness,
		EvidenceSHA256:    p.EvidenceSHA256,
		EvidenceBytes:     p.EvidenceBytes,
		EvidenceExcerpt:   p.EvidenceExcerpt,
		EvidenceTruncated: p.EvidenceTruncated,
	})
	if err != nil {
		return makeErrResp("", err.Error())
	}
	// Do not leak daemon host path to unprivileged client.
	summary.Out = "(authority)"
	return makeOKResp(ExitPass, summary)
}

func (s *Server) handlePromote(ctx context.Context, raw json.RawMessage) Response {
	if !s.cfg.AllowPromote {
		return makeErrResp(ReasonPromoteDisabled, "promote is disabled on this authority daemon (start with --allow-promote)")
	}
	var p PromoteParams
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return makeErrResp("", fmt.Sprintf("invalid promote params: %v", err))
		}
	}
	disclosure := strings.TrimSpace(p.Disclosure)
	if disclosure == contract.DisclosureFull {
		return makeErrResp(ReasonFullDisclosureForbidden, "disclosure=\"full\" is forbidden over the authority socket")
	}
	if disclosure == "" {
		disclosure = s.contract.Gates.HeldOut.Disclosure
		if disclosure == "" || disclosure == contract.DisclosureFull {
			disclosure = contract.DisclosureSummary
		}
	}

	var diffFile string
	if p.BranchRef == "" && p.RunID == "" {
		tmpDiff, err := os.CreateTemp("", "trammel-auth-diff-*.patch")
		if err != nil {
			return makeErrResp("", fmt.Sprintf("create temp diff file: %v", err))
		}
		diffFile = tmpDiff.Name()
		defer os.Remove(diffFile)
		_ = tmpDiff.Chmod(0o600)
		if _, err := tmpDiff.WriteString(p.Diff); err != nil {
			_ = tmpDiff.Close()
			return makeErrResp("", fmt.Sprintf("write temp diff file: %v", err))
		}
		if err := tmpDiff.Close(); err != nil {
			return makeErrResp("", fmt.Sprintf("close temp diff file: %v", err))
		}
	}

	mode := p.Mode
	if mode == "" {
		mode = promote.ModeCommit
	}

	var tmpReceiptPath string
	signKey := ""
	if strings.TrimSpace(s.cfg.SignKeyPath) != "" && !p.DryRun && (mode == promote.ModeCommit || mode == promote.ModeFFMerge) {
		tmpDir, err := os.MkdirTemp("", "trammel-auth-receipt-*")
		if err != nil {
			return makeErrResp("", fmt.Sprintf("create temp receipt dir: %v", err))
		}
		defer os.RemoveAll(tmpDir)
		tmpReceiptPath = filepath.Join(tmpDir, "receipt.intoto.json")
		signKey = s.cfg.SignKeyPath
	}

	res, exitCode := promote.Execute(ctx, promote.Options{
		ContractPath:      s.cfg.ContractPath,
		DiffPath:          diffFile,
		BranchRef:         p.BranchRef,
		RunID:             p.RunID,
		RepoOverride:      s.cfg.RepoOverride,
		TargetBranch:      p.TargetBranch,
		ExpectBaseSHA:     p.ExpectBaseSHA,
		ExpectContractSHA: p.ExpectContractSHA,
		DBPath:            s.cfg.DBPath,
		Mode:              mode,
		CommitMessage:     p.CommitMessage,
		Disclosure:        disclosure,
		TaskID:            p.TaskID,
		Model:             p.Model,
		Harness:           p.Harness,
		HarnessVersion:    p.HarnessVersion,
		TokensIn:          p.TokensIn,
		TokensOut:         p.TokensOut,
		CostUSD:           p.CostUSD,
		MaxHeldOutQueries: p.MaxHeldOutQueries,
		AuditLog:          s.cfg.AuditLogPath,
		SignKeyPath:       signKey,
		ReceiptOutPath:    tmpReceiptPath,
		TrammelVersion:    s.cfg.TrammelVersion,
		DryRun:            p.DryRun,
		VerifyWithContext: func(vctx context.Context, c *contract.Contract, rawDiff []byte, baseSHA, disc string, st *store.Store, tid string, maxQ int, aLog string) (report.Verdict, report.Verdict, error) {
			return s.cfg.VerifyFunc(vctx, c, rawDiff, baseSHA, "final", disc, false, st, tid, maxQ, aLog, s.cfg.SandboxOverride, s.execRunner)
		},
	})

	var receiptEnv *attest.DSSEEnvelope
	if exitCode == ExitPass && tmpReceiptPath != "" {
		if rawRec, rErr := os.ReadFile(tmpReceiptPath); rErr == nil {
			var env attest.DSSEEnvelope
			if json.Unmarshal(rawRec, &env) == nil {
				receiptEnv = &env
			}
		}
		// Never leak daemon-side temp receipt path to client.
		res.ReceiptPath = ""
	}

	resp := makeOKResp(exitCode, PromotePayload{
		Result:  res,
		Receipt: receiptEnv,
	})
	if exitCode == ExitError {
		resp.Reason = res.Reason
		resp.Error = res.Error
	}
	return resp
}
