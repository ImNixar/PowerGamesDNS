package bootstrap

import (
	"errors"
	"fmt"
	"os"
)

type PathState int

const (
	PathsFresh PathState = iota
	PathsComplete
	PathsIncomplete
)

var (
	ErrMissingMasterKey = errors.New("database exists without master key")
	ErrMissingDatabase  = errors.New("master key exists without database")
)

// ClassifyPaths inspects whether dbPath and keyPath both exist, neither exist, or only one exists.
func ClassifyPaths(dbPath, keyPath string) (PathState, error) {
	_, dbErr := os.Stat(dbPath)
	_, keyErr := os.Stat(keyPath)

	dbExists := dbErr == nil
	keyExists := keyErr == nil

	if dbErr != nil && !errors.Is(dbErr, os.ErrNotExist) {
		return PathsIncomplete, fmt.Errorf("stat database %s: %w", dbPath, dbErr)
	}
	if keyErr != nil && !errors.Is(keyErr, os.ErrNotExist) {
		return PathsIncomplete, fmt.Errorf("stat master key %s: %w", keyPath, keyErr)
	}

	switch {
	case dbExists && keyExists:
		return PathsComplete, nil
	case !dbExists && !keyExists:
		return PathsFresh, nil
	case dbExists && !keyExists:
		return PathsIncomplete, fmt.Errorf("%w (%s)", ErrMissingMasterKey, dbPath)
	default:
		return PathsIncomplete, fmt.Errorf("%w (%s)", ErrMissingDatabase, keyPath)
	}
}
