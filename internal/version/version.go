package version

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	root "github.com/ImNixar/PowerGamesDNS"
)

// Build metadata injected at link time via -ldflags.
var (
	GitCommit = "dev"
	BuildDate = "unknown"
)

// Info describes the running PowerGamesDNS release.
type Info struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Channel   string `json:"channel"`
	Codename  string `json:"codename"`
	Homepage  string `json:"homepage"`
	GitCommit string `json:"git_commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Digest    string `json:"digest"`
}

// DriftError signals a mismatch between the embedded version.json and one on disk.
type DriftError struct {
	Path     string
	Embedded string
	Disk     string
}

func (e *DriftError) Error() string {
	return fmt.Sprintf("version drift in %s: binary=%s disk=%s", e.Path, e.Embedded, e.Disk)
}

var embedded Info

func init() {
	_ = json.Unmarshal(root.EmbeddedVersionJSON, &embedded)
	if embedded.Name == "" {
		embedded.Name = "PowerGamesDNS"
	}
	if embedded.Version == "" {
		embedded.Version = "1.0.0"
	}
	if embedded.Channel == "" {
		embedded.Channel = "stable"
	}
	if embedded.Codename == "" {
		embedded.Codename = "Apex"
	}
	if embedded.Homepage == "" {
		embedded.Homepage = "https://github.com/ImNixar/PowerGamesDNS"
	}
	embedded.Digest = semanticDigest(embedded)
}

func semanticDigest(i Info) string {
	payload := fmt.Sprintf("%s|%s|%s|%s", i.Name, i.Version, i.Channel, i.Codename)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:4])
}

// Get returns the full runtime build metadata.
func Get() Info {
	out := embedded
	out.GitCommit = GitCommit
	out.BuildDate = BuildDate
	out.GoVersion = runtime.Version()
	out.OS = runtime.GOOS
	out.Arch = runtime.GOARCH
	return out
}

// Short returns "v1.0.0" or "v1.0.0-beta.1".
func Short() string {
	v := strings.TrimPrefix(embedded.Version, "v")
	if embedded.Channel != "" && embedded.Channel != "stable" && !strings.Contains(v, embedded.Channel) {
		return fmt.Sprintf("v%s-%s", v, embedded.Channel)
	}
	return "v" + v
}

// Display returns a human-readable banner string.
func Display() string {
	return fmt.Sprintf("%s %s (%s) [%s/%s]", embedded.Name, Short(), embedded.Codename, runtime.GOOS, runtime.GOARCH)
}

// CheckDiskFile verifies an optional version.json in dir matches the binary.
func CheckDiskFile(dir string) error {
	p := filepath.Join(dir, "version.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var disk Info
	if err := json.Unmarshal(raw, &disk); err != nil {
		return fmt.Errorf("parse %s: %w", p, err)
	}
	if disk.Version == "" {
		return nil
	}
	if disk.Version != embedded.Version || (disk.Channel != "" && disk.Channel != embedded.Channel) {
		return &DriftError{
			Path:     p,
			Embedded: embedded.Version + "/" + embedded.Channel,
			Disk:     disk.Version + "/" + disk.Channel,
		}
	}
	return nil
}
