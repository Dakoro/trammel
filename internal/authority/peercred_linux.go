//go:build linux

package authority

import (
	"fmt"
	"net"
	"syscall"
)

// PeerCred holds kernel-verified Unix domain socket peer identity.
type PeerCred struct {
	UID uint32
	GID uint32
	PID int32
}

func getPeerCred(conn *net.UnixConn) (PeerCred, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("get raw unix socket conn: %w", err)
	}
	var (
		ucred   *syscall.Ucred
		sockErr error
	)
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); ctrlErr != nil {
		return PeerCred{}, fmt.Errorf("socket control: %w", ctrlErr)
	}
	if sockErr != nil {
		return PeerCred{}, fmt.Errorf("getsockopt SO_PEERCRED: %w", sockErr)
	}
	if ucred == nil {
		return PeerCred{}, fmt.Errorf("SO_PEERCRED returned nil credentials")
	}
	return PeerCred{
		UID: ucred.Uid,
		GID: ucred.Gid,
		PID: ucred.Pid,
	}, nil
}
