package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
)

var (
	ErrNotTLS        = errors.New("not a TLS handshake record")
	ErrTruncated     = errors.New("truncated TLS handshake")
	ErrNoSNI         = errors.New("no SNI extension in ClientHello")
	ErrNoHostHeader  = errors.New("no HTTP Host header")
	ErrHostAmbiguous = errors.New("ambiguous or malformed HTTP Host header")
)

const (
	tlsHandshakeRecord = 0x16
	tlsClientHello     = 0x01
	extServerName      = 0x0000
	sniHostName        = 0x00
	maxTLSRecord       = 16384
)

type cursor struct {
	b []byte
}

func (c *cursor) rem() int { return len(c.b) }

func (c *cursor) u8() (byte, bool) {
	if len(c.b) < 1 {
		return 0, false
	}
	v := c.b[0]
	c.b = c.b[1:]
	return v, true
}

func (c *cursor) u16() (uint16, bool) {
	if len(c.b) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(c.b[:2])
	c.b = c.b[2:]
	return v, true
}

func (c *cursor) u24() (int, bool) {
	if len(c.b) < 3 {
		return 0, false
	}
	v := int(c.b[0])<<16 | int(c.b[1])<<8 | int(c.b[2])
	c.b = c.b[3:]
	return v, true
}

func (c *cursor) take(n int) ([]byte, bool) {
	if n < 0 || len(c.b) < n {
		return nil, false
	}
	v := c.b[:n]
	c.b = c.b[n:]
	return v, true
}

func (c *cursor) takeVec(lenBytes int) ([]byte, bool) {
	var n int
	switch lenBytes {
	case 1:
		v, ok := c.u8()
		if !ok {
			return nil, false
		}
		n = int(v)
	case 2:
		v, ok := c.u16()
		if !ok {
			return nil, false
		}
		n = int(v)
	default:
		return nil, false
	}
	return c.take(n)
}

func handshakeComplete(buf []byte, isTLS bool) bool {
	if isTLS {
		if len(buf) < 5 {
			return false
		}
		if buf[0] != tlsHandshakeRecord {
			return true // fail fast on non-TLS
		}
		recLen := int(binary.BigEndian.Uint16(buf[3:5]))
		if recLen == 0 || recLen > maxTLSRecord {
			return true
		}
		return len(buf) >= 5+recLen
	}
	return bytes.Contains(buf, []byte("\r\n\r\n")) || bytes.Contains(buf, []byte("\n\n"))
}

// ExtractSNI parses a TLS ClientHello record and returns the SNI hostname.
func ExtractSNI(data []byte) (string, error) {
	c := cursor{b: data}
	recType, ok := c.u8()
	if !ok {
		return "", ErrTruncated
	}
	if recType != tlsHandshakeRecord {
		return "", ErrNotTLS
	}
	if _, ok := c.u16(); !ok { // TLS record version
		return "", ErrTruncated
	}
	recLen, ok := c.u16()
	if !ok {
		return "", ErrTruncated
	}
	if recLen == 0 || int(recLen) > maxTLSRecord {
		return "", ErrNotTLS
	}
	recBody, ok := c.take(int(recLen))
	if !ok {
		return "", ErrTruncated
	}

	hc := cursor{b: recBody}
	hsType, ok := hc.u8()
	if !ok {
		return "", ErrTruncated
	}
	if hsType != tlsClientHello {
		return "", ErrNotTLS
	}
	hsLen, ok := hc.u24()
	if !ok {
		return "", ErrTruncated
	}
	helloBody, ok := hc.take(hsLen)
	if !ok {
		return "", ErrTruncated
	}

	ch := cursor{b: helloBody}
	if _, ok := ch.take(2 + 32); !ok { // client_version + random
		return "", ErrTruncated
	}
	if _, ok := ch.takeVec(1); !ok { // session_id
		return "", ErrTruncated
	}
	if _, ok := ch.takeVec(2); !ok { // cipher_suites
		return "", ErrTruncated
	}
	if _, ok := ch.takeVec(1); !ok { // compression_methods
		return "", ErrTruncated
	}
	if ch.rem() == 0 {
		return "", ErrNoSNI
	}
	extsBytes, ok := ch.takeVec(2)
	if !ok {
		return "", ErrTruncated
	}

	ec := cursor{b: extsBytes}
	for ec.rem() > 0 {
		extType, ok := ec.u16()
		if !ok {
			return "", ErrTruncated
		}
		extData, ok := ec.takeVec(2)
		if !ok {
			return "", ErrTruncated
		}
		if extType != extServerName {
			continue
		}
		sc := cursor{b: extData}
		listBytes, ok := sc.takeVec(2)
		if !ok {
			return "", ErrTruncated
		}
		lc := cursor{b: listBytes}
		for lc.rem() > 0 {
			nameType, ok := lc.u8()
			if !ok {
				return "", ErrTruncated
			}
			nameBytes, ok := lc.takeVec(2)
			if !ok {
				return "", ErrTruncated
			}
			if nameType == sniHostName {
				host := strings.TrimSpace(string(nameBytes))
				if host == "" {
					return "", ErrNoSNI
				}
				return host, nil
			}
		}
	}
	return "", ErrNoSNI
}

// ExtractHTTPHost extracts the Host header strictly, rejecting obsolete line folding and conflicting Host lines.
func ExtractHTTPHost(data []byte) (string, error) {
	idx := bytes.Index(data, []byte("\r\n\r\n"))
	if idx < 0 {
		idx = bytes.Index(data, []byte("\n\n"))
		if idx < 0 {
			return "", ErrNoHostHeader
		}
	}
	head := string(data[:idx])
	lines := strings.Split(head, "\n")
	if len(lines) < 2 {
		return "", ErrNoHostHeader
	}

	var found string
	for _, rawLine := range lines[1:] {
		line := strings.TrimSuffix(rawLine, "\r")
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			return "", ErrHostAmbiguous
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return "", ErrHostAmbiguous
		}
		name := line[:colon]
		if strings.TrimSpace(name) != name {
			return "", ErrHostAmbiguous
		}
		if strings.EqualFold(name, "Host") {
			val := strings.TrimSpace(line[colon+1:])
			if val == "" {
				return "", ErrHostAmbiguous
			}
			if found != "" && !strings.EqualFold(found, val) {
				return "", ErrHostAmbiguous
			}
			found = val
		}
	}
	if found == "" {
		return "", ErrNoHostHeader
	}
	return stripPort(found), nil
}

func stripPort(hostport string) string {
	if strings.HasPrefix(hostport, "[") {
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			return h
		}
		return strings.Trim(hostport, "[]")
	}
	if strings.Count(hostport, ":") == 1 {
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			return h
		}
	}
	return hostport
}
