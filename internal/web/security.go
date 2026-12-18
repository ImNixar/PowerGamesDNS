package web

import (
	"net"
	"net/http"
	"regexp"
	"strings"
)

const ContentSecurityPolicy = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

var (
	adminPathRegex = regexp.MustCompile(`^[0-9a-f]{16}$`)
	cssUnsafeRegex = regexp.MustCompile(`(?is)(@import|expression\s*\(|javascript:|</?\s*style|</?\s*script|url\s*\(\s*['"]?\s*(?:https?:|//|javascript:|data:text/html))`)
)

// IsValidAdminPath verifies a 16-lowercase-hex hidden admin prefix.
func IsValidAdminPath(p string) bool {
	return adminPathRegex.MatchString(p)
}

// SafeRedirectHost strips ports/brackets and rejects schemes, paths, or userinfo to prevent open redirects.
func SafeRedirectHost(hostHeader string) string {
	h := strings.TrimSpace(hostHeader)
	if h == "" || strings.ContainsAny(h, "/\\@? \t\r\n") {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		} else {
			h = strings.Trim(h, "[]")
		}
	} else if strings.Count(h, ":") == 1 {
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
	}
	if h == "" || strings.Contains(h, "..") {
		return ""
	}
	return h
}

// SanitizeThemeCSS neutralizes dangerous CSS constructs before injecting custom portal stylesheets.
func SanitizeThemeCSS(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if len(raw) > 32*1024 {
		raw = raw[:32*1024]
	}
	return cssUnsafeRegex.ReplaceAllString(raw, "/* blocked */")
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-XSS-Protection", "1; mode=block")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		h.Set("Content-Security-Policy", ContentSecurityPolicy)
		if h.Get("Cache-Control") == "" {
			h.Set("Cache-Control", "no-store")
		}
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MiB ceiling
		}
		next.ServeHTTP(w, r)
	})
}
