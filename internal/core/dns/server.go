package dns

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/ImNixar/PowerGamesDNS/internal/netutil"
)

const (
	maxTCPConns        = 512
	maxDoTConns        = 1024
	maxHTTPSConns      = 512
	tcpIdleTimeout     = 30 * time.Second
	dotIdleTimeout     = 60 * time.Second
	httpsHeaderTimeout = 10 * time.Second
	httpsIdleTimeout   = 60 * time.Second
	shutdownGrace      = 3 * time.Second
	alpnDoT            = "dot"
)

// CertSource supplies live TLS certificates without restarting listeners.
type CertSource interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// Server manages UDP/TCP (:53), DoT (:853), and DoH/HTTPS (:8443) DNS listeners.
type Server struct {
	bindHost  string
	dnsPort   int
	dotPort   int
	dohPort   int
	handler   *Handler
	tlsConfig *tls.Config
	webMux    http.Handler

	mu            sync.Mutex
	tlsMu         sync.Mutex
	dotCertSource CertSource
	udpServer     *dns.Server
	tcpServer     *dns.Server
	dotServer     *dns.Server
	dohServer     *http.Server
	dohListener   net.Listener
}

// NewServer constructs a multi-transport DNS server.
func NewServer(bindHost string, dnsPort, dotPort, dohPort int, handler *Handler, tlsCfg *tls.Config, webMux http.Handler) *Server {
	if dnsPort <= 0 {
		dnsPort = 53
	}
	if dotPort <= 0 {
		dotPort = 853
	}
	if dohPort <= 0 {
		dohPort = 8443
	}
	return &Server{
		bindHost:  bindHost,
		dnsPort:   dnsPort,
		dotPort:   dotPort,
		dohPort:   dohPort,
		handler:   handler,
		tlsConfig: tlsCfg,
		webMux:    webMux,
	}
}

func (s *Server) addr(port int) string {
	host := s.bindHost
	if host == "" || host == "0.0.0.0" {
		host = "::"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// SetDOTCertSource configures an optional hot-swappable certificate source for DoT/DoH.
func (s *Server) SetDOTCertSource(src CertSource) {
	s.tlsMu.Lock()
	s.dotCertSource = src
	s.tlsMu.Unlock()
}

func (s *Server) applyDOTCertSourceLocked(cfg *tls.Config) {
	if cfg == nil {
		return
	}
	src := s.dotCertSource
	if src != nil {
		cfg.Certificates = nil
		cfg.GetCertificate = src.GetCertificate
	}
}

// Start binds mandatory UDP/TCP listeners and optional DoT/DoH listeners.
func (s *Server) Start() error {
	udpAddr := s.addr(s.dnsPort)
	pc, err := net.ListenPacket("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("dns udp listen %s: %w", udpAddr, err)
	}

	tcpAddr := s.addr(s.dnsPort)
	tcpLn, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("dns tcp listen %s: %w", tcpAddr, err)
	}
	limitedTCP := netutil.LimitListener(tcpLn, maxTCPConns)

	udpStarted := make(chan struct{})
	udpDone := make(chan struct{})
	var udpStartOnce sync.Once
	udpSrv := &dns.Server{
		PacketConn:        pc,
		Handler:           s.handler,
		NotifyStartedFunc: func() { udpStartOnce.Do(func() { close(udpStarted) }) },
	}

	tcpStarted := make(chan struct{})
	tcpDone := make(chan struct{})
	var tcpStartOnce sync.Once
	tcpSrv := &dns.Server{
		Listener:          limitedTCP,
		Handler:           s.handler,
		IdleTimeout:       func() time.Duration { return tcpIdleTimeout },
		MaxTCPQueries:     -1,
		NotifyStartedFunc: func() { tcpStartOnce.Do(func() { close(tcpStarted) }) },
	}

	s.mu.Lock()
	s.udpServer = udpSrv
	s.tcpServer = tcpSrv
	s.mu.Unlock()

	go func() {
		defer close(udpDone)
		if err := udpSrv.ActivateAndServe(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("[DNS] UDP server stopped: %v", err)
		}
	}()
	go func() {
		defer close(tcpDone)
		if err := tcpSrv.ActivateAndServe(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("[DNS] TCP server stopped: %v", err)
		}
	}()

	select {
	case <-udpStarted:
	case <-udpDone:
	}
	select {
	case <-tcpStarted:
	case <-tcpDone:
	}

	if s.tlsConfig != nil {
		s.tlsMu.Lock()
		if err := s.startDoTLocked(); err != nil {
			log.Printf("[DNS] DoT disabled (listen error): %v", err)
		}
		if err := s.startHTTPSLocked(); err != nil {
			log.Printf("[DNS] DoH disabled (listen error): %v", err)
		}
		s.tlsMu.Unlock()
	}
	return nil
}

func (s *Server) startDoTLocked() error {
	if s.tlsConfig == nil || s.dotPort <= 0 {
		return nil
	}
	cfg := s.tlsConfig.Clone()
	cfg.NextProtos = []string{alpnDoT}
	s.applyDOTCertSourceLocked(cfg)

	rawLn, err := net.Listen("tcp", s.addr(s.dotPort))
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(netutil.LimitListener(rawLn, maxDoTConns), cfg)
	dotStarted := make(chan struct{})
	dotDone := make(chan struct{})
	var dotStartOnce sync.Once
	dotSrv := &dns.Server{
		Listener:          tlsLn,
		Net:               "tcp-tls",
		Handler:           s.handler.ServeWithProto("DoT"),
		IdleTimeout:       func() time.Duration { return dotIdleTimeout },
		MaxTCPQueries:     -1,
		NotifyStartedFunc: func() { dotStartOnce.Do(func() { close(dotStarted) }) },
	}
	s.mu.Lock()
	s.dotServer = dotSrv
	s.mu.Unlock()
	go func() {
		defer close(dotDone)
		if err := dotSrv.ActivateAndServe(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("[DNS] DoT server stopped: %v", err)
		}
	}()
	select {
	case <-dotStarted:
	case <-dotDone:
	}
	return nil
}

func (s *Server) startHTTPSLocked() error {
	if s.tlsConfig == nil || s.dohPort <= 0 || s.webMux == nil {
		return nil
	}
	cfg := s.tlsConfig.Clone()
	cfg.NextProtos = []string{"h2", "http/1.1"}
	s.applyDOTCertSourceLocked(cfg)

	rawLn, err := net.Listen("tcp", s.addr(s.dohPort))
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(netutil.LimitListener(rawLn, maxHTTPSConns), cfg)
	httpSrv := &http.Server{
		Handler:           s.webMux,
		TLSConfig:         cfg,
		ReadHeaderTimeout: httpsHeaderTimeout,
		WriteTimeout:      0,
		IdleTimeout:       httpsIdleTimeout,
	}
	s.mu.Lock()
	s.dohServer = httpSrv
	s.dohListener = tlsLn
	s.mu.Unlock()
	go func() {
		if err := httpSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[DNS] DoH server stopped: %v", err)
		}
	}()
	return nil
}

// RebindTLS restarts DoT and DoH listeners to apply a new TLS certificate source.
func (s *Server) RebindTLS() error {
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()

	s.mu.Lock()
	oldDoT := s.dotServer
	oldDoH := s.dohServer
	oldDoHLn := s.dohListener
	s.dotServer = nil
	s.dohServer = nil
	s.dohListener = nil
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if oldDoT != nil {
		_ = oldDoT.ShutdownContext(ctx)
	}
	if oldDoH != nil {
		_ = oldDoH.Shutdown(ctx)
	}
	if oldDoHLn != nil {
		_ = oldDoHLn.Close()
	}
	if s.tlsConfig == nil {
		return nil
	}
	if err := s.startDoTLocked(); err != nil {
		return err
	}
	return s.startHTTPSLocked()
}

// Stop gracefully shuts down all active DNS listeners.
func (s *Server) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()

	s.mu.Lock()
	udp := s.udpServer
	tcp := s.tcpServer
	dot := s.dotServer
	doh := s.dohServer
	dohLn := s.dohListener
	s.udpServer = nil
	s.tcpServer = nil
	s.dotServer = nil
	s.dohServer = nil
	s.dohListener = nil
	s.mu.Unlock()

	if udp != nil {
		_ = udp.ShutdownContext(ctx)
	}
	if tcp != nil {
		_ = tcp.ShutdownContext(ctx)
	}
	if dot != nil {
		_ = dot.ShutdownContext(ctx)
	}
	if doh != nil {
		_ = doh.Shutdown(ctx)
	}
	if dohLn != nil {
		_ = dohLn.Close()
	}
}
