package proxy

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/netutil"
)

const (
	handshakeBufSize    = 16 * 1024
	relayBufSize        = 32 * 1024
	maxConcurrentRelays = 4096
	handshakeTimeout    = 5 * time.Second
	defaultIdleTimeout  = 120 * time.Second
	meterFlushBytes     = 256 << 10
	meterFlushInterval  = time.Second
	unreadableLogSample = 64
)

var (
	handshakeBufPool = sync.Pool{New: func() any { b := make([]byte, handshakeBufSize); return &b }}
	relayBufPool     = sync.Pool{New: func() any { b := make([]byte, relayBufSize); return &b }}
)

// AccessValidator looks up subscriber permissions by source IP.
type AccessValidator interface {
	IsIPAllowed(ip string) (allowed bool, client *database.Client)
}

// TrafficMeter tracks byte consumption and enforces subscriber quotas mid-relay.
type TrafficMeter interface {
	AddTraffic(clientID string, bytes uint64)
	QuotaExceeded(client *database.Client) bool
}

// DirectionalTrafficMeter optionally tracks download (target->client) and upload (client->target) bytes separately.
type DirectionalTrafficMeter interface {
	AddTrafficDirection(clientID string, downBytes, upBytes uint64)
}

// Stats exposes runtime SNI relay counters.
type Stats struct {
	Enabled       bool   `json:"enabled"`
	ActiveRelays  int64  `json:"active_relays"`
	TotalRelays   uint64 `json:"total_relays"`
	BytesSent     uint64 `json:"bytes_sent"`
	BytesReceived uint64 `json:"bytes_received"`
	Refused       uint64 `json:"refused"`
	Unreadable    uint64 `json:"unreadable"`
	ACMEAnswered  uint64 `json:"acme_answered"`
}

// Server implements a zero-MITM Layer-4 SNI and HTTP Host TCP relay.
type Server struct {
	bindHost string
	settings database.SNIProxySettings
	access   AccessValidator
	meter    TrafficMeter
	guard    *targetGuard

	mu        sync.Mutex
	listeners []net.Listener
	acme      ChallengeResponder
	slots     chan struct{}
	stopCh    chan struct{}
	stopped   bool

	activeRelays atomic.Int64
	totalRelays  atomic.Uint64
	bytesSent    atomic.Uint64
	bytesRecv    atomic.Uint64
	refused      atomic.Uint64
	unreadable   atomic.Uint64
	acmeAnswered atomic.Uint64
}

// NewServer constructs an SNI/HTTP relay Server.
func NewServer(bindHost string, settings database.SNIProxySettings, access AccessValidator, meter TrafficMeter) *Server {
	return &Server{
		bindHost: bindHost,
		settings: settings,
		access:   access,
		meter:    meter,
		guard:    newTargetGuard(),
		slots:    make(chan struct{}, maxConcurrentRelays),
		stopCh:   make(chan struct{}),
	}
}

// SetChallengeResponder attaches an ACME HTTP-01 handler to port 80.
func (s *Server) SetChallengeResponder(r ChallengeResponder) {
	s.mu.Lock()
	s.acme = r
	s.mu.Unlock()
}

type portSpec struct {
	port  int
	isTLS bool
}

// Start binds all configured relay listeners and begins accepting connections.
func (s *Server) Start() error {
	if !s.settings.Enabled {
		return nil
	}
	specs := []portSpec{
		{s.settings.HTTPSPort, true},
		{s.settings.HTTPPort, false},
		{s.settings.GameChatTLSPort, true},
		{s.settings.GameChatXMPPPort, false},
		{s.settings.RiotRTMPort, true},
		{s.settings.RiotPatcherPort, false},
	}
	for _, p := range s.settings.ExtraTLSPorts {
		specs = append(specs, portSpec{p, true})
	}
	for _, p := range s.settings.ExtraPlainPorts {
		specs = append(specs, portSpec{p, false})
	}

	host := s.bindHost
	if host == "" || host == "0.0.0.0" {
		host = "::"
	}

	seen := make(map[int]bool)
	for _, sp := range specs {
		if sp.port <= 0 || sp.port > 65535 || seen[sp.port] {
			continue
		}
		seen[sp.port] = true
		addr := net.JoinHostPort(host, strconv.Itoa(sp.port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			s.Stop()
			return fmt.Errorf("sni proxy listen %s: %w", addr, err)
		}
		s.mu.Lock()
		s.listeners = append(s.listeners, ln)
		s.mu.Unlock()
		go s.acceptLoop(ln, sp.port, sp.isTLS)
	}
	return nil
}

// Stop closes all SNI relay listeners.
func (s *Server) Stop() {
	s.mu.Lock()
	if !s.stopped {
		s.stopped = true
		close(s.stopCh)
	}
	lns := append([]net.Listener(nil), s.listeners...)
	s.listeners = nil
	s.mu.Unlock()

	for _, ln := range lns {
		_ = ln.Close()
	}
}

func (s *Server) acceptLoop(ln net.Listener, listenPort int, isTLS bool) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		go s.handleConnection(conn, listenPort, isTLS)
	}
}

func (s *Server) handleConnection(clientConn net.Conn, listenPort int, isTLS bool) {
	defer clientConn.Close()
	tuneTCP(clientConn)

	clientIP := netutil.NormalizeAddr(clientConn.RemoteAddr().String())
	var earlyHandshake []byte

	// Port-80 ACME HTTP-01 challenge runs prior to subscriber ACL so Let's Encrypt validation works with whitelist ON.
	if !isTLS && listenPort == s.settings.HTTPPort && s.acme != nil {
		bufPtr := handshakeBufPool.Get().(*[]byte)
		buf := *bufPtr
		n, err := readHandshake(clientConn, buf, false)
		if err == nil && n > 0 {
			if s.maybeServeACMEChallenge(clientConn, buf[:n]) {
				handshakeBufPool.Put(bufPtr)
				return
			}
			earlyHandshake = append([]byte(nil), buf[:n]...)
		}
		handshakeBufPool.Put(bufPtr)
		if err != nil && len(earlyHandshake) == 0 {
			return
		}
	}

	var activeClient *database.Client
	if s.access != nil {
		allowed, c := s.access.IsIPAllowed(clientIP)
		if !allowed {
			s.refused.Add(1)
			return
		}
		activeClient = c
	}
	if activeClient != nil && s.meter != nil && s.meter.QuotaExceeded(activeClient) {
		s.refused.Add(1)
		return
	}

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.refused.Add(1)
		return
	}

	var handshake []byte
	var bufPtr *[]byte
	if len(earlyHandshake) > 0 {
		handshake = earlyHandshake
	} else {
		bufPtr = handshakeBufPool.Get().(*[]byte)
		buf := *bufPtr
		n, err := readHandshake(clientConn, buf, isTLS)
		if err != nil || n == 0 {
			handshakeBufPool.Put(bufPtr)
			return
		}
		handshake = buf[:n]
	}
	defer func() {
		if bufPtr != nil {
			handshakeBufPool.Put(bufPtr)
		}
	}()

	var hostname string
	var parseErr error
	if isTLS {
		hostname, parseErr = ExtractSNI(handshake)
	} else {
		hostname, parseErr = ExtractHTTPHost(handshake)
	}
	if parseErr != nil || hostname == "" {
		cnt := s.unreadable.Add(1)
		if cnt%unreadableLogSample == 1 {
			log.Printf("[SNI] unreadable handshake port=%d tls=%v from=%s head=%s err=%v",
				listenPort, isTLS, clientIP, openingBytes(handshake), parseErr)
		}
		return
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	vettedAddrs, err := s.guard.resolve(dialCtx, hostname)
	cancel()
	if err != nil || len(vettedAddrs) == 0 {
		s.refused.Add(1)
		return
	}

	targetConn, err := s.dialVetted(vettedAddrs, listenPort)
	if err != nil {
		return
	}
	defer targetConn.Close()
	tuneTCP(targetConn)

	if isTLS && s.settings.EnableFragmentation && s.settings.FragmentSize > 0 {
		if err := SendFragmented(targetConn, handshake, s.settings.FragmentSize, s.settings.FragmentDelayMs); err != nil {
			return
		}
	} else {
		if _, err := targetConn.Write(handshake); err != nil {
			return
		}
	}

	initialBytes := uint64(len(handshake))
	s.bytesSent.Add(initialBytes)
	if activeClient != nil && s.meter != nil {
		if dirMeter, ok := s.meter.(DirectionalTrafficMeter); ok {
			dirMeter.AddTrafficDirection(activeClient.ID, 0, initialBytes)
		} else {
			s.meter.AddTraffic(activeClient.ID, initialBytes)
		}
	}

	s.activeRelays.Add(1)
	s.totalRelays.Add(1)
	defer s.activeRelays.Add(-1)

	s.relay(clientConn, targetConn, clientIP, activeClient)
}

func (s *Server) dialVetted(addrs []netip.Addr, port int) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: handshakeTimeout, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, a := range addrs {
		ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
		c, err := dialTargetAddr(ctx, net.JoinHostPort(a.String(), strconv.Itoa(port)), s.settings.OutboundSOCKS5, dialer)
		cancel()
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (s *Server) idleTimeout() time.Duration {
	if s.settings.TimeoutSeconds <= 0 {
		return defaultIdleTimeout
	}
	return time.Duration(s.settings.TimeoutSeconds) * time.Second
}

func (s *Server) relay(clientConn, targetConn net.Conn, clientIP string, initialClient *database.Client) {
	idle := s.idleTimeout()
	dirMeter, _ := s.meter.(DirectionalTrafficMeter)
	reportDir := func(down, up uint64) {
		if (down == 0 && up == 0) || initialClient == nil || s.meter == nil {
			return
		}
		if dirMeter != nil {
			dirMeter.AddTrafficDirection(initialClient.ID, down, up)
		} else {
			s.meter.AddTraffic(initialClient.ID, down+up)
		}
		if s.access != nil {
			if _, fresh := s.access.IsIPAllowed(clientIP); fresh != nil && s.meter.QuotaExceeded(fresh) {
				_ = clientConn.Close()
				_ = targetConn.Close()
			}
		}
	}
	reportUp := func(delta uint64) { reportDir(0, delta) }
	reportDown := func(delta uint64) { reportDir(delta, 0) }

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.copyIdle(targetConn, clientConn, idle, &s.bytesSent, reportUp)
		closeWrite(targetConn)
	}()
	go func() {
		defer wg.Done()
		s.copyIdle(clientConn, targetConn, idle, &s.bytesRecv, reportDown)
		closeWrite(clientConn)
	}()
	wg.Wait()
}

func (s *Server) copyIdle(dst, src net.Conn, idle time.Duration, counter *atomic.Uint64, report func(uint64)) {
	bufPtr := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(bufPtr)
	buf := *bufPtr

	var unreported uint64
	lastReport := time.Now()
	defer func() {
		if unreported > 0 {
			report(unreported)
		}
	}()

	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		nr, rErr := src.Read(buf)
		if nr > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(idle))
			nw, wErr := dst.Write(buf[:nr])
			if nw > 0 {
				u := uint64(nw)
				counter.Add(u)
				unreported += u
				if unreported >= meterFlushBytes || time.Since(lastReport) >= meterFlushInterval {
					report(unreported)
					unreported = 0
					lastReport = time.Now()
				}
			}
			if wErr != nil || nw != nr {
				return
			}
		}
		if rErr != nil {
			return
		}
	}
}

func readHandshake(conn net.Conn, buf []byte, isTLS bool) (int, error) {
	total := 0
	deadline := time.Now().Add(handshakeTimeout)
	for total < len(buf) {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf[total:])
		if n > 0 {
			total += n
			if handshakeComplete(buf[:total], isTLS) {
				_ = conn.SetReadDeadline(time.Time{})
				return total, nil
			}
		}
		if err != nil {
			_ = conn.SetReadDeadline(time.Time{})
			if errors.Is(err, io.EOF) && total > 0 {
				return total, nil
			}
			return total, err
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	return total, nil
}

func tuneTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

func openingBytes(b []byte) string {
	n := len(b)
	if n > 4 {
		n = 4
	}
	return hex.EncodeToString(b[:n])
}

// GetStats returns live SNI relay counters.
func (s *Server) GetStats() Stats {
	return Stats{
		Enabled:       s.settings.Enabled,
		ActiveRelays:  s.activeRelays.Load(),
		TotalRelays:   s.totalRelays.Load(),
		BytesSent:     s.bytesSent.Load(),
		BytesReceived: s.bytesRecv.Load(),
		Refused:       s.refused.Load(),
		Unreadable:    s.unreadable.Load(),
		ACMEAnswered:  s.acmeAnswered.Load(),
	}
}
