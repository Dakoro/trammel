package authority

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/compare"
	"github.com/dakoro/trammel/internal/contract"
)

const (
	clientDialTimeout  = 5 * time.Second
	clientWriteTimeout = 30 * time.Second
	clientReadTimeout  = 15 * time.Minute
	maxResponseBytes   = 16 * 1024 * 1024 // 16 MiB
)

// Call sends one bounded JSON request to a running `trammel authority serve`
// Unix domain socket and returns its structured Response.
func Call(ctx context.Context, socketPath, op string, params any) (Response, error) {
	if strings.TrimSpace(socketPath) == "" {
		return Response{}, fmt.Errorf("--authority-socket is required")
	}

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return Response{}, fmt.Errorf("marshal authority request params: %w", err)
		}
		rawParams = b
	}

	req := Request{
		SchemaVersion: contract.SchemaVersion1,
		Op:            op,
		Params:        rawParams,
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return Response{}, fmt.Errorf("marshal authority request: %w", err)
	}
	reqBytes = append(reqBytes, '\n')

	dialer := net.Dialer{Timeout: clientDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return Response{}, fmt.Errorf("connect to authority socket %q: %w", socketPath, err)
	}
	defer conn.Close()

	// Cancel in-flight I/O promptly if ctx is cancelled.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()

	if err := conn.SetWriteDeadline(time.Now().Add(clientWriteTimeout)); err != nil {
		return Response{}, fmt.Errorf("set write deadline: %w", err)
	}
	if _, err := conn.Write(reqBytes); err != nil {
		return Response{}, fmt.Errorf("write authority request: %w", err)
	}
	if uconn, ok := conn.(*net.UnixConn); ok {
		_ = uconn.CloseWrite()
	}

	if err := conn.SetReadDeadline(time.Now().Add(clientReadTimeout)); err != nil {
		return Response{}, fmt.Errorf("set read deadline: %w", err)
	}
	lr := io.LimitReader(conn, maxResponseBytes+1)
	rawResp, err := bufio.NewReader(lr).ReadBytes('\n')
	if err != nil && err != io.EOF {
		return Response{}, fmt.Errorf("read authority response (connection rejected or closed): %w", err)
	}
	if len(rawResp) == 0 {
		return Response{}, fmt.Errorf("authority socket closed connection without response (unauthorized UID or server error)")
	}
	if len(rawResp) > maxResponseBytes {
		return Response{}, fmt.Errorf("authority response exceeded maximum size (%d bytes)", maxResponseBytes)
	}

	var resp Response
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return Response{}, fmt.Errorf("decode authority response: %w", err)
	}
	return resp, nil
}

// Error represents a structured error response returned by `trammel authority serve`.
type Error struct {
	Op       string
	ExitCode int
	Reason   string
	Message  string
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Reason != "" {
		return fmt.Sprintf("authority %s failed (exit=%d): %s", e.Op, e.ExitCode, e.Reason)
	}
	return fmt.Sprintf("authority %s failed (exit=%d)", e.Op, e.ExitCode)
}

// Client is a typed Unix-socket client for `trammel authority serve`.
type Client struct {
	socketPath string
}

// NewClient constructs a Client targeting socketPath.
func NewClient(socketPath string) (*Client, error) {
	s := strings.TrimSpace(socketPath)
	if s == "" {
		return nil, fmt.Errorf("--authority-socket is required")
	}
	return &Client{socketPath: s}, nil
}

// SocketPath returns the configured Unix socket path.
func (c *Client) SocketPath() string {
	return c.socketPath
}

// Inspect performs a live OpInspect call and returns the daemon's public contract view.
func (c *Client) Inspect(ctx context.Context) (contract.PublicInspection, error) {
	resp, err := Call(ctx, c.socketPath, OpInspect, nil)
	if err != nil {
		return contract.PublicInspection{}, err
	}
	if resp.ExitCode != ExitPass {
		return contract.PublicInspection{}, &Error{
			Op:       OpInspect,
			ExitCode: resp.ExitCode,
			Reason:   resp.Reason,
			Message:  resp.Error,
		}
	}
	var view contract.PublicInspection
	if err := json.Unmarshal(resp.Payload, &view); err != nil {
		return contract.PublicInspection{}, fmt.Errorf("decode authority inspect payload: %w", err)
	}
	return view, nil
}

// DeadEndsList queries typed, sanitized dead-ends from the authority daemon.
func (c *Client) DeadEndsList(ctx context.Context, params DeadEndsListParams) (DeadEndsListPayload, error) {
	resp, err := Call(ctx, c.socketPath, OpDeadEndsList, params)
	if err != nil {
		return DeadEndsListPayload{}, err
	}
	if resp.ExitCode != ExitPass {
		return DeadEndsListPayload{}, &Error{
			Op:       OpDeadEndsList,
			ExitCode: resp.ExitCode,
			Reason:   resp.Reason,
			Message:  resp.Error,
		}
	}
	var payload DeadEndsListPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		return DeadEndsListPayload{}, fmt.Errorf("decode authority dead_ends_list payload: %w", err)
	}
	return payload, nil
}

// DeadEndsCheck checks whether a candidate diff matches a recorded dead-end via the daemon.
func (c *Client) DeadEndsCheck(ctx context.Context, params DeadEndsCheckParams) (DeadEndsCheckPayload, error) {
	resp, err := Call(ctx, c.socketPath, OpDeadEndsCheck, params)
	if err != nil {
		return DeadEndsCheckPayload{}, err
	}
	if resp.ExitCode != ExitPass && resp.ExitCode != ExitFail {
		return DeadEndsCheckPayload{}, &Error{
			Op:       OpDeadEndsCheck,
			ExitCode: resp.ExitCode,
			Reason:   resp.Reason,
			Message:  resp.Error,
		}
	}
	var payload DeadEndsCheckPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		return DeadEndsCheckPayload{}, fmt.Errorf("decode authority dead_ends_check payload: %w", err)
	}
	return payload, nil
}

// DeadEndsExport exports typed, sanitized dead-ends (markdown or json) via the daemon.
func (c *Client) DeadEndsExport(ctx context.Context, params DeadEndsExportParams) (DeadEndsExportPayload, error) {
	resp, err := Call(ctx, c.socketPath, OpDeadEndsExport, params)
	if err != nil {
		return DeadEndsExportPayload{}, err
	}
	if resp.ExitCode != ExitPass {
		return DeadEndsExportPayload{}, &Error{
			Op:       OpDeadEndsExport,
			ExitCode: resp.ExitCode,
			Reason:   resp.Reason,
			Message:  resp.Error,
		}
	}
	var payload DeadEndsExportPayload
	if err := json.Unmarshal(resp.Payload, &payload); err != nil {
		return DeadEndsExportPayload{}, fmt.Errorf("decode authority dead_ends_export payload: %w", err)
	}
	return payload, nil
}

// CompareSummary computes a read-only --from-db tournament ranking via the daemon
// using redacted_verdict_json only.
func (c *Client) CompareSummary(ctx context.Context, params CompareSummaryParams) (compare.Report, error) {
	resp, err := Call(ctx, c.socketPath, OpCompareSummary, params)
	if err != nil {
		return compare.Report{}, err
	}
	if resp.ExitCode != ExitPass {
		return compare.Report{}, &Error{
			Op:       OpCompareSummary,
			ExitCode: resp.ExitCode,
			Reason:   resp.Reason,
			Message:  resp.Error,
		}
	}
	var rep compare.Report
	if err := json.Unmarshal(resp.Payload, &rep); err != nil {
		return compare.Report{}, fmt.Errorf("decode authority compare_summary payload: %w", err)
	}
	return rep, nil
}

// PingInspect connects to socketPath and performs an OpInspect call, returning
// the daemon's public non-leaking contract inspection view.
func PingInspect(ctx context.Context, socketPath string) (contract.PublicInspection, error) {
	client, err := NewClient(socketPath)
	if err != nil {
		return contract.PublicInspection{}, err
	}
	return client.Inspect(ctx)
}
