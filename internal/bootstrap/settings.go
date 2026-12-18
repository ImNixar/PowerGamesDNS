package bootstrap

import (
	"fmt"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

// SettingSpec pairs a BoltDB setting key with its typed destination pointer.
type SettingSpec struct {
	Key    string
	Target any
}

// LoadPresentSettings reads every present setting in specs fail-closed on decode/DB errors.
func LoadPresentSettings(db *database.DB, specs ...SettingSpec) error {
	for _, spec := range specs {
		exists, err := db.SettingExists(spec.Key)
		if err != nil {
			return fmt.Errorf("check setting %q: %w", spec.Key, err)
		}
		if !exists {
			continue
		}
		if _, err := db.GetSetting(spec.Key, spec.Target); err != nil {
			return fmt.Errorf("decode setting %q: %w", spec.Key, err)
		}
	}
	return nil
}
