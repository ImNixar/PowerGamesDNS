package powergamesdns

import _ "embed"

// EmbeddedVersionJSON holds the release manifest compiled directly into the binary.
//
//go:embed version.json
var EmbeddedVersionJSON []byte
