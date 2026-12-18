package dns

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/miekg/dns"

	"github.com/ImNixar/PowerGamesDNS/internal/netutil"
)

const maxDoHBodySize = 4096

// DoHHandler implements RFC 8484 DNS-over-HTTPS (/dns-query).
type DoHHandler struct {
	dnsHandler *Handler
	mu         sync.RWMutex
	tokens     []string
}

// NewDoHHandler creates a DoH HTTP handler backed by dnsHandler.
func NewDoHHandler(dnsHandler *Handler) *DoHHandler {
	return &DoHHandler{dnsHandler: dnsHandler}
}

// SetTokens updates allowed ?token= values (empty disables token requirement).
func (h *DoHHandler) SetTokens(tokens []string) {
	clean := make([]string, 0, len(tokens))
	for _, t := range tokens {
		if t != "" {
			clean = append(clean, t)
		}
	}
	h.mu.Lock()
	h.tokens = clean
	h.mu.Unlock()
}

func (h *DoHHandler) tokenOK(candidate string) bool {
	h.mu.RLock()
	tokens := h.tokens
	h.mu.RUnlock()
	if len(tokens) == 0 {
		return true
	}
	for _, t := range tokens {
		if subtle.ConstantTimeCompare([]byte(t), []byte(candidate)) == 1 {
			return true
		}
	}
	return false
}

func (h *DoHHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.tokenOK(r.URL.Query().Get("token")) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var wire []byte
	var err error
	if r.Method == http.MethodGet {
		param := r.URL.Query().Get("dns")
		if param == "" {
			http.Error(w, "missing dns query parameter", http.StatusBadRequest)
			return
		}
		wire, err = base64.RawURLEncoding.DecodeString(param)
		if err != nil {
			wire, err = base64.URLEncoding.DecodeString(param)
		}
		if err != nil {
			http.Error(w, "invalid base64url dns parameter", http.StatusBadRequest)
			return
		}
	} else {
		wire, err = io.ReadAll(io.LimitReader(r.Body, maxDoHBodySize+1))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		if len(wire) > maxDoHBodySize {
			http.Error(w, "dns message too large", http.StatusRequestEntityTooLarge)
			return
		}
	}

	reqMsg := new(dns.Msg)
	if err := reqMsg.Unpack(wire); err != nil {
		http.Error(w, "malformed dns wire message", http.StatusBadRequest)
		return
	}

	clientIP := netutil.ClientIP(r)
	peerIP := netutil.PeerIP(r)
	respMsg := h.dnsHandler.ProcessQuery(reqMsg, clientIP, "DoH", peerIP)
	if respMsg == nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	outWire, err := respMsg.Pack()
	if err != nil {
		http.Error(w, "pack error", http.StatusInternalServerError)
		return
	}

	ttl := minAnswerTTL(respMsg)
	w.Header().Set("Content-Type", "application/dns-message")
	if ttl > 0 {
		w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", ttl))
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(outWire)
}

func minAnswerTTL(msg *dns.Msg) uint32 {
	var minTTL uint32
	found := false
	scan := func(rrs []dns.RR) {
		for _, rr := range rrs {
			hdr := rr.Header()
			if hdr.Rrtype == dns.TypeOPT {
				continue
			}
			if !found || hdr.Ttl < minTTL {
				minTTL = hdr.Ttl
				found = true
			}
		}
	}
	scan(msg.Answer)
	scan(msg.Ns)
	scan(msg.Extra)
	if !found {
		return 0
	}
	return minTTL
}
