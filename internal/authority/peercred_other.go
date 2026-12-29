//go:build !linux && !darwin

package authority

import (
	"fmt"
	"net"
)

// PeerCred holds kernel-verified Unix domain socket peer identity.
type PeerCred struct {
	UID uint32
	GID uint32
	PID int32
}

func getPeerCred(_ *net.UnixConn) (PeerCred, error) {
	return PeerCred{}, fmt.Errorf("unix domain socket peer credential verification is not supported on this platform")
}
