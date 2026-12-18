package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/ImNixar/PowerGamesDNS/internal/httpx"
	webassets "github.com/ImNixar/PowerGamesDNS/web"
)

type cachedAsset struct {
	raw         []byte
	gz          []byte
	etag        string
	gzETag      string
	contentType string
}

type staticServer struct {
	assets map[string]cachedAsset
}

func newStaticServer() *staticServer {
	s := &staticServer{
		assets: make(map[string]cachedAsset),
	}
	_ = fs.WalkDir(webassets.StaticFS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		raw, rErr := webassets.StaticFS.ReadFile(p)
		if rErr != nil {
			return nil
		}
		clean := "/" + strings.TrimPrefix(path.Clean(p), "/")
		sum := sha256.Sum256(raw)
		etag := `"` + hex.EncodeToString(sum[:8]) + `"`

		ct := mime.TypeByExtension(path.Ext(clean))
		if ct == "" {
			ct = "application/octet-stream"
		}
		if strings.HasPrefix(ct, "text/") || strings.Contains(ct, "javascript") || strings.Contains(ct, "json") {
			if !strings.Contains(ct, "charset=") {
				ct += "; charset=utf-8"
			}
		}

		ca := cachedAsset{
			raw:         raw,
			etag:        etag,
			contentType: ct,
		}
		if shouldGzip(clean) && len(raw) >= 1024 {
			var buf bytes.Buffer
			gw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
			if gw != nil {
				_, _ = gw.Write(raw)
				_ = gw.Close()
				if buf.Len() > 0 && buf.Len()*10 <= len(raw)*9 {
					ca.gz = buf.Bytes()
					ca.gzETag = `"` + hex.EncodeToString(sum[:8]) + `+gz"`
				}
			}
		}
		s.assets[clean] = ca
		return nil
	})
	return s
}

func shouldGzip(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".html", ".css", ".js", ".svg", ".json":
		return true
	default:
		return false
	}
}

func (s *staticServer) has(p string) bool {
	_, ok := s.assets[p]
	return ok
}

func (s *staticServer) serveAsset(w http.ResponseWriter, r *http.Request, assetPath string) bool {
	ca, ok := s.assets[assetPath]
	if !ok {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return true
	}
	w.Header().Set("Content-Type", ca.contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Vary", "Accept-Encoding")

	useGz := len(ca.gz) > 0 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")
	etag := ca.etag
	body := ca.raw
	if useGz {
		etag = ca.gzETag
		body = ca.gz
		w.Header().Set("Content-Encoding", "gzip")
	}
	w.Header().Set("ETag", etag)
	if inm := r.Header.Get("If-None-Match"); inm != "" && strings.Contains(inm, etag) {
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
	return true
}

func (s *staticServer) serveLogin(w http.ResponseWriter, r *http.Request, adminPath string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	ca, ok := s.assets["/login.html"]
	if !ok {
		http.NotFound(w, r)
		return
	}
	rendered := bytes.ReplaceAll(ca.raw, []byte("__PGDNS_ADMIN_BASE__"), []byte("/"+adminPath))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(rendered)
	}
}

func (s *staticServer) serveIndex(w http.ResponseWriter, r *http.Request, adminPath string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	ca, ok := s.assets["/index.html"]
	if !ok {
		http.NotFound(w, r)
		return
	}
	base := "/" + adminPath
	rendered := bytes.ReplaceAll(ca.raw, []byte("__PGDNS_ADMIN_BASE__"), []byte(base))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(rendered)
	}
}
