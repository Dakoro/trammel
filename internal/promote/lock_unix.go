//go:build unix

package promote

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// LockPath returns the deterministic per-repository lock file path:
// <lockDir>/<sha256(canonicalRepo)>.lock
func LockPath(lockDir, canonicalRepo string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(canonicalRepo)))
	return filepath.Join(lockDir, hex.EncodeToString(sum[:])+".lock")
}

// acquireRepoLock acquires an exclusive cross-process advisory lock via
// syscall.Flock (pure Go, CGO_ENABLED=0) while respecting ctx cancellation.
// The returned unlock function releases the lock and closes the file descriptor.
func acquireRepoLock(ctx context.Context, lockDir, canonicalRepo string) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("acquire lock cancelled: %w", err)
	}
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return nil, fmt.Errorf("create lock directory %q: %w", lockDir, err)
	}
	lockFile := LockPath(lockDir, canonicalRepo)
	f, err := os.OpenFile(lockFile, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %q: %w", lockFile, err)
	}

	for {
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("acquire exclusive flock on %q cancelled: %w", lockFile, err)
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			if cerr := ctx.Err(); cerr != nil {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
				return nil, fmt.Errorf("acquire exclusive flock on %q cancelled: %w", lockFile, cerr)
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
				return nil, fmt.Errorf("acquire exclusive flock on %q cancelled: %w", lockFile, ctx.Err())
			case <-timer.C:
				continue
			}
		}
		_ = f.Close()
		return nil, fmt.Errorf("acquire exclusive flock on %q: %w", lockFile, err)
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
