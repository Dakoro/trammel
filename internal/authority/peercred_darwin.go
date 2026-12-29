//go:build darwin

package authority

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

const (
	solLocal      = 0
	localPeerCred = 0x001
)

// PeerCred holds kernel-verified Unix domain socket peer identity.
type PeerCred struct {
	UID uint32
	GID uint32
	PID int32
}

// xucred matches Darwin <sys/ucred.h> struct xucred layout (CGO_ENABLED=0).
type xucred struct {
	Version uint32
	UID     uint32
	Ngroups int16
	Pad     int16
	Groups  [16]uint32
}

func getPeerCred(conn *net.UnixConn) (PeerCred, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("get raw unix socket conn: %w", err)
	}
	var (
		cred    xucred
		sockErr error
	)
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		credLen := uint32(unsafe.Sizeof(cred))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(solLocal),
			uintptr(localPeerCred),
			uintptr(unsafe.Pointer(&cred)),
			uintptr(unsafe.Pointer(&credLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	}); ctrlErr != nil {
		return PeerCred{}, fmt.Errorf("socket control: %w", ctrlErr)
	}
	if sockErr != nil {
		return PeerCred{}, fmt.Errorf("getsockopt LOCAL_PEERCRED: %w", sockErr)
	}
	gid := uint32(0)
	if cred.Ngroups > 0 {
		gid = cred.Groups[0]
	}
	return PeerCred{
		UID: cred.UID,
		GID: gid,
		PID: 0,
	}, nil
}
