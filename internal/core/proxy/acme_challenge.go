package proxy

import (
	"fmt"
	"net"
	"strings"
)

// ChallengeResponder supplies active ACME HTTP-01 challenge responses on port 80.
type ChallengeResponder interface {
	ChallengeResponse(host, token string) (body string, ok bool)
}

func parseHTTPRequestHead(data []byte) (method, path, host string, ok bool) {
	s := string(data)
	end := strings.Index(s, "\r\n\r\n")
	if end < 0 {
		end = strings.Index(s, "\n\n")
		if end < 0 {
			return "", "", "", false
		}
	}
	lines := strings.Split(s[:end], "\n")
	if len(lines) == 0 {
		return "", "", "", false
	}
	reqLine := strings.TrimSuffix(lines[0], "\r")
	parts := strings.Fields(reqLine)
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return "", "", "", false
	}
	method = parts[0]
	path = parts[1]
	for _, raw := range lines[1:] {
		line := strings.TrimSuffix(raw, "\r")
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			if strings.EqualFold(strings.TrimSpace(line[:colon]), "Host") {
				host = strings.TrimSpace(line[colon+1:])
				break
			}
		}
	}
	return method, path, host, true
}

func isACMEToken(token string) bool {
	if token == "" || len(token) > 256 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (s *Server) maybeServeACMEChallenge(conn net.Conn, head []byte) bool {
	if s.acme == nil {
		return false
	}
	method, path, host, ok := parseHTTPRequestHead(head)
	if !ok || method != "GET" || host == "" {
		return false
	}
	const prefix = "/.well-known/acme-challenge/"
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	token := strings.TrimPrefix(path, prefix)
	if q := strings.IndexByte(token, '?'); q >= 0 {
		token = token[:q]
	}
	if !isACMEToken(token) {
		return false
	}
	body, known := s.acme.ChallengeResponse(host, token)
	if !known {
		return false
	}
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body,
	)
	_, _ = conn.Write([]byte(resp))
	s.acmeAnswered.Add(1)
	return true
}
