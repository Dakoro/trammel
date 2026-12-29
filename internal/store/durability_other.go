//go:build !darwin && !linux

package store

import "database/sql"

func applyPlatformDurability(_ *sql.DB) error {
	return nil
}
