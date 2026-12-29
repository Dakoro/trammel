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

// PingInspect connects to socketPath and performs an OpInspect call, returning
// the daemon's public non-leaking contract inspection view.
func PingInspect(ctx context.Context, socketPath string) (contract.PublicInspection, error) {
	resp, err := Call(ctx, socketPath, OpInspect, nil)
	if err != nil {
		return contract.PublicInspection{}, err
	}
	if resp.ExitCode != ExitPass {
		return contract.PublicInspection{}, fmt.Errorf("authority inspect failed (exit=%d): %s", resp.ExitCode, resp.Error)
	}
	var view contract.PublicInspection
	if err := json.Unmarshal(resp.Payload, &view); err != nil {
		return contract.PublicInspection{}, fmt.Errorf("decode authority inspect payload: %w", err)
	}
	return view, nil
}
