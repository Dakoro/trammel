//go:build darwin

package store

import (
	"database/sql"
	"fmt"
)

// applyPlatformDurability enforces macOS F_FULLFSYNC guarantees on WAL commits
// and checkpoints so committed SQLite transactions survive sudden power loss or
// SIGKILL without relying on volatile drive write caches.
func applyPlatformDurability(db *sql.DB) error {
	if _, err := db.Exec("PRAGMA fullfsync = ON;"); err != nil {
		return fmt.Errorf("apply PRAGMA fullfsync=ON;: %w", err)
	}
	if _, err := db.Exec("PRAGMA checkpoint_fullfsync = ON;"); err != nil {
		return fmt.Errorf("apply PRAGMA checkpoint_fullfsync=ON;: %w", err)
	}
	return nil
}
