package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/version"
)

const (
	DefaultGitHubRepo = "ImNixar/PowerGamesDNS"
	maxBinarySize     = 128 * 1024 * 1024
)

// ReleaseAsset describes a binary release artifact on GitHub.
type ReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// UpdateCheckResult reports current vs latest GitHub Release state.
type UpdateCheckResult struct {
	Repo            string `json:"repo"`
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseURL      string `json:"release_url"`
	BinaryURL       string `json:"binary_url,omitempty"`
	ChecksumsURL    string `json:"checksums_url,omitempty"`
	PublishedAt     string `json:"published_at,omitempty"`
}

type githubRelease struct {
	TagName     string         `json:"tag_name"`
	HTMLURL     string         `json:"html_url"`
	PublishedAt string         `json:"published_at"`
	Assets      []ReleaseAsset `json:"assets"`
}

// CheckForUpdate queries GitHub Releases API for the latest PowerGamesDNS tag.
func CheckForUpdate(repo string) (UpdateCheckResult, error) {
	if strings.TrimSpace(repo) == "" {
		repo = DefaultGitHubRepo
	}
	cur := version.Short()
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)

	client := &http.Client{Timeout: 12 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return UpdateCheckResult{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "PowerGamesDNS/"+cur)

	resp, err := client.Do(req)
	if err != nil {
		return UpdateCheckResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return UpdateCheckResult{}, fmt.Errorf("github releases API returned HTTP %d", resp.StatusCode)
	}

	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rel); err != nil {
		return UpdateCheckResult{}, err
	}

	expectedAsset := fmt.Sprintf("powergamesdns-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		expectedAsset += ".exe"
	}

	res := UpdateCheckResult{
		Repo:            repo,
		CurrentVersion:  cur,
		LatestVersion:   rel.TagName,
		UpdateAvailable: isNewerVersion(rel.TagName, cur),
		ReleaseURL:      rel.HTMLURL,
		PublishedAt:     rel.PublishedAt,
	}
	for _, a := range rel.Assets {
		if a.Name == expectedAsset {
			res.BinaryURL = a.BrowserDownloadURL
		} else if a.Name == "checksums.txt" {
			res.ChecksumsURL = a.BrowserDownloadURL
		}
	}
	return res, nil
}

// ApplySelfUpdate downloads the latest release binary, verifies its SHA-256 against checksums.txt,
// saves a .bak copy of the current executable, and atomically replaces exePath.
func ApplySelfUpdate(exePath string, check UpdateCheckResult) (backupPath string, err error) {
	if check.BinaryURL == "" {
		return "", fmt.Errorf("no binary asset found for %s/%s in release %s", runtime.GOOS, runtime.GOARCH, check.LatestVersion)
	}
	if check.ChecksumsURL == "" {
		return "", errors.New("release is missing checksums.txt; refusing unverified binary swap")
	}

	client := &http.Client{Timeout: 90 * time.Second}
	expectedHash, err := fetchExpectedChecksum(client, check.ChecksumsURL, filepath.Base(check.BinaryURL))
	if err != nil {
		return "", err
	}

	resp, err := client.Get(check.BinaryURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("binary download returned HTTP %d", resp.StatusCode)
	}

	dir := filepath.Dir(exePath)
	tmp, err := os.CreateTemp(dir, ".pgdns-update-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxBinarySize+1))
	_ = tmp.Close()
	if err != nil {
		return "", err
	}
	if n > maxBinarySize {
		return "", errors.New("downloaded binary exceeds maximum allowed size")
	}

	actualHash := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actualHash, expectedHash) {
		return "", fmt.Errorf("checksum mismatch: expected %s got %s", expectedHash, actualHash)
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return "", err
	}

	backupPath = exePath + ".bak"
	if curBytes, rErr := os.ReadFile(exePath); rErr == nil {
		_ = os.WriteFile(backupPath, curBytes, 0o755)
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		return backupPath, err
	}
	cleanupTmp = false
	return backupPath, nil
}

func fetchExpectedChecksum(client *http.Client, checksumURL, assetName string) (string, error) {
	resp, err := client.Get(checksumURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksums.txt download returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && filepath.Base(fields[1]) == assetName {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("asset %s not listed in checksums.txt", assetName)
}

func isNewerVersion(latest, current string) bool {
	lParts := parseSemver(latest)
	cParts := parseSemver(current)
	for i := 0; i < 3; i++ {
		if lParts[i] != cParts[i] {
			return lParts[i] > cParts[i]
		}
	}
	return false
}

func parseSemver(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if dash := strings.IndexByte(v, '-'); dash >= 0 {
		v = v[:dash]
	}
	segs := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(segs); i++ {
		out[i], _ = strconv.Atoi(segs[i])
	}
	return out
}
