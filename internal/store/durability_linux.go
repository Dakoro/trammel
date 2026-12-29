//go:build linux

package store

import (
	"database/sql"
	"errors"

	sqlite "modernc.org/sqlite"
)

// init enables Linux Open File Description (OFD) locks in modernc.org/sqlite
// before the first database file is opened in this process. OFD locks prevent
// an unrelated os.File close in the same process from silently releasing
// SQLite's POSIX record locks. Cross-process coordination for promotions is
// additionally enforced via syscall.Flock and BEGIN IMMEDIATE transactions.
func init() {
	if _, err := sqlite.OFDLocking(true); err != nil {
		// On kernels/filesystems without OFD support or if a database was
		// already opened prior to package init, modernc.org/sqlite falls back
		// cleanly to POSIX locks; ignore expected fallback errors.
		if !errors.Is(err, sqlite.ErrOFDLockingUnavailable) && !errors.Is(err, sqlite.ErrOFDLockingTooLate) {
			_ = err
		}
	}
}

func applyPlatformDurability(_ *sql.DB) error {
	return nil
}
