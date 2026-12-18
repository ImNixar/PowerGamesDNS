package bootstrap

import (
	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

const migrationKey = "migrations"

// MigrateDefaultAllowAll ensures whitelist mode (allow_all = false) is set once on upgraded DBs.
func MigrateDefaultAllowAll(db *database.DB) error {
	var markers map[string]bool
	found, err := db.GetSetting(migrationKey, &markers)
	if err != nil {
		return err
	}
	if found && markers["whitelist_default_v1"] {
		return nil
	}
	if err := db.SetSetting("allow_all", false); err != nil {
		return err
	}
	if markers == nil {
		markers = make(map[string]bool)
	}
	markers["whitelist_default_v1"] = true
	return db.SetSetting(migrationKey, markers)
}
