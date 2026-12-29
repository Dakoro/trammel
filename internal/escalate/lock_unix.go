//go:build unix

package escalate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// acquireFileLock acquires an exclusive cross-process advisory lock on lockPath
// via syscall.Flock (pure Go, CGO_ENABLED=0) while respecting ctx cancellation.
func acquireFileLock(ctx context.Context, lockPath string) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("acquire escalation lock cancelled: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open escalation lock %q: %w", lockPath, err)
	}

	for {
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("acquire escalation lock %q cancelled: %w", lockPath, err)
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			if cerr := ctx.Err(); cerr != nil {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
				return nil, fmt.Errorf("acquire escalation lock %q cancelled: %w", lockPath, cerr)
			}
			break
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			timer := time.NewTimer(5 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				_ = f.Close()
				return nil, fmt.Errorf("acquire escalation lock %q cancelled: %w", lockPath, ctx.Err())
			case <-timer.C:
				continue
			}
		}
		_ = f.Close()
		return nil, fmt.Errorf("acquire exclusive flock on %q: %w", lockPath, err)
	}

	return func() error {
		uErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		cErr := f.Close()
		if uErr != nil {
			return uErr
		}
		return cErr
	}, nil
}
