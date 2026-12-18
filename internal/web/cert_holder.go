package web

import (
	"crypto/tls"
	"sync"
)

// certHolder stores an active *tls.Certificate behind an RWMutex for zero-downtime hot-swaps.
type certHolder struct {
	mu   sync.RWMutex
	cert *tls.Certificate
}

func newCertHolder(cert *tls.Certificate) *certHolder {
	return &certHolder{cert: cert}
}

func (h *certHolder) Load(certPath, keyPath string) error {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.cert = &pair
	h.mu.Unlock()
	return nil
}

func (h *certHolder) Set(cert *tls.Certificate) {
	h.mu.Lock()
	h.cert = cert
	h.mu.Unlock()
}

func (h *certHolder) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	h.mu.RLock()
	c := h.cert
	h.mu.RUnlock()
	if c == nil {
		return nil, tls.RecordHeaderError{Msg: "no certificate loaded"}
	}
	return c, nil
}
