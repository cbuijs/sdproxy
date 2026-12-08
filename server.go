/*
File:    server.go
Version: 2.1.0
Last Updated: 08-Dec-2026 13:41 CET
Description:
  DNS listener orchestration, connection/stream supervisors, bounded payload
  readers, and request/response handlers for UDP, TCP, DoT, DoH, DoH3, and DoQ.

Changes:
  2.1.0  - [PERF/SECURITY] Pooled inbound DoQ payload buffers via `getSizedBuf`,
           coalesced RFC 9250 DoQ length-prefix + payload writes into a single
           `stream.Write` in `doqResponseWriter.WriteMsg`, and enforced
           `MaxHeaderBytes: 8192` on DoH3 `http3.Server`.
  2.0.0  - [CONSOLIDATE/SECURITY] Merged `server_init.go` into `server.go`
           (retiring `server_init.go`), extracted `netAddrIP` across peer IP
           parsers, folded `peerHost` into `baseDNSWriter`, collapsed
           `tlsHandshakeConn` deadline methods into `setDeadlines`, closed
           ACL-denied DoQ QUIC connections immediately before stream loops, and
           set RFC 9110 `Allow: GET, POST` on DoH `405` replies.
  1.49.0 - [SECURITY/PERF] Zero-alloc `rawQueryParam` on DoH GET, RFC 8484 §6
           65535B wire caps, lazy `baseDNSWriter.RemoteAddr()`, and
           `s.CancelRead(0)` teardown on DoQ streams.
  1.48.0 - [OPTIMIZE/CLEANUP] Compacted DoH POST error dispatch.
  1.47.0 - [OPTIMIZE/DEDUP] Extracted `readBoundedPayload`, `remoteHostAddr`,
           `logSecurityRateLimited`, and `baseDNSWriter`.
  1.46.0 - [PERF/SECURITY] Rejected `<12B` DoH and DoQ payloads prior to
           `dns.Msg` allocation.
  1.45.0 - [SECURITY/FIX] Added HTTP security headers to `dohResponseWriter`
           and rejected zero-length DoQ messages.
  1.44.0 - [SECURITY/FIX] Preserved `dns.ConnectionStater` on `tlsHandshakeConn`.
  1.43.0 - [FIX] Guarded `[SECURITY]` log lines with `if logSystem`.
  1.42.0 - [SECURITY/FIX] Restored `localAddr` propagation across DoH and DoQ.
*/

package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/netutil"
)

const (
	maxDoQStreamsPerConn = 64
	doqSheddingErrorCode = 0
	minDNSHeaderBytes    = 12
	maxDNSWireBytes      = 65535
	dohMediaType         = "application/dns-message"
)

var (
	errStreamStalled   = errors.New("stream stalled")
	errPayloadTooBig   = errors.New("payload exceeded 64KB limit")
	errPayloadTooShort = errors.New("payload shorter than minimum")
)

var (
	shutdownCh          = make(chan struct{})
	shutdownOnce        sync.Once
	doqStreamSem        chan struct{}
	doqShedLastLog      atomic.Int64
	dohMediaTypeLastLog atomic.Int64
)

func Shutdown() {
	shutdownOnce.Do(func() {
		close(shutdownCh)
	})
}

func isShuttingDown() bool {
	select {
	case <-shutdownCh:
		return true
	default:
		return false
	}
}

func closeOnShutdown(closeFn func()) func() {
	served := make(chan struct{})
	go func() {
		select {
		case <-shutdownCh:
			closeFn()
		case <-served:
		}
	}()
	return func() { close(served) }
}

func initDoQStreamBudget(maxConns int) {
	doqStreamSem = make(chan struct{}, max(maxConns*4, maxDoQStreamsPerConn))
}

func acquireDoQStream(connSem chan struct{}) bool {
	select {
	case connSem <- struct{}{}:
	default:
		return false
	}
	if doqStreamSem == nil {
		return true
	}
	select {
	case doqStreamSem <- struct{}{}:
		return true
	default:
		<-connSem
		return false
	}
}

func releaseDoQStream(connSem chan struct{}) {
	if doqStreamSem != nil {
		<-doqStreamSem
	}
	<-connSem
}

func logSecurityRateLimited(last *atomic.Int64, interval time.Duration, format string, args ...any) {
	now := time.Now().UnixNano()
	prev := last.Load()
	if (now < prev || now-prev > int64(interval)) && last.CompareAndSwap(prev, now) && logSystem {
		log.Printf(format, args...)
	}
}

func readBoundedPayload(r io.Reader, minBytes int) ([]byte, error) {
	bufPtr := largeBufPool.Get().(*[]byte)
	defer largeBufPool.Put(bufPtr)
	buf := *bufPtr

	n, zeroReads := 0, 0
	for {
		c, readErr := r.Read(buf[n:])
		n += c
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
		if c == 0 {
			if zeroReads++; zeroReads > 64 {
				return nil, errStreamStalled
			}
		} else {
			zeroReads = 0
		}
		if n == len(buf) {
			var dummy [1]byte
			if extra, _ := r.Read(dummy[:]); extra > 0 {
				return nil, errPayloadTooBig
			}
			break
		}
	}
	if n < minBytes {
		return nil, errPayloadTooShort
	}
	return bytes.Clone(buf[:n]), nil
}

func netAddrIP(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.UDPAddr:
		return v.IP
	case *net.TCPAddr:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		return nil
	}
}

func remoteIPFromAddr(a net.Addr) string {
	if a == nil {
		return ""
	}
	if ip := netAddrIP(a); len(ip) > 0 {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			return addr.Unmap().String()
		}
		return ip.String()
	}
	s := a.String()
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}

func peerFromNetAddr(a net.Addr) (string, netip.Addr) {
	if a == nil {
		return "", netip.Addr{}
	}
	if ip := netAddrIP(a); len(ip) > 0 {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			u := addr.Unmap()
			return u.String(), u
		}
	}
	return remoteHostAddr(a.String())
}

func remoteHostAddr(raw string) (string, netip.Addr) {
	if raw == "" {
		return "", netip.Addr{}
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	if a, err := netip.ParseAddr(host); err == nil {
		u := a.Unmap().WithZone("")
		return u.String(), u
	}
	return host, netip.Addr{}
}

func sameListenAddr(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == b {
		return true
	}
	h1, p1, err1 := net.SplitHostPort(a)
	h2, p2, err2 := net.SplitHostPort(b)
	if err1 != nil || err2 != nil || p1 != p2 {
		return false
	}
	if strings.EqualFold(h1, h2) {
		return true
	}
	ip1, e1 := netip.ParseAddr(h1)
	ip2, e2 := netip.ParseAddr(h2)
	return e1 == nil && e2 == nil && ip1.Unmap() == ip2.Unmap()
}

func containsFoldASCII(s, lowerSub string) bool {
	n := len(lowerSub)
	if n == 0 {
		return true
	}
	if len(s) < n {
		return false
	}
	first := lowerSub[0]
	for i := 0; i <= len(s)-n; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != first {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			sc := s[i+j]
			if sc >= 'A' && sc <= 'Z' {
				sc += 32
			}
			if sc != lowerSub[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func isDoHMediaType(v string) bool {
	media, _, _ := strings.Cut(v, ";")
	return strings.EqualFold(strings.TrimSpace(media), dohMediaType)
}

func rawQueryParam(rawQuery, key string) (string, bool) {
	for rawQuery != "" {
		var part string
		part, rawQuery, _ = strings.Cut(rawQuery, "&")
		k, v, hasEq := strings.Cut(part, "=")
		if k == key {
			if !hasEq {
				return "", true
			}
			if strings.IndexAny(v, "%+") >= 0 {
				if unesc, err := url.QueryUnescape(v); err == nil {
					return unesc, true
				}
			}
			return v, true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// Transport Request Handlers (TCP, DoT, DoH, DoQ)
// ---------------------------------------------------------------------------

func handleTCP(w dns.ResponseWriter, r *dns.Msg) {
	ProcessDNS(w, r, remoteIPFromAddr(w.RemoteAddr()), "TCP", "", "")
}

func handleDoT(w dns.ResponseWriter, r *dns.Msg) {
	ip := remoteIPFromAddr(w.RemoteAddr())
	var sni string
	proto := "DoT"

	var state *tls.ConnectionState
	if cs, ok := w.(dns.ConnectionStater); ok {
		state = cs.ConnectionState()
	}
	if state == nil {
		if rw, ok := w.(interface{ Conn() net.Conn }); ok {
			if tc, ok := rw.Conn().(interface{ ConnectionState() tls.ConnectionState }); ok {
				st := tc.ConnectionState()
				state = &st
			}
		}
	}
	if state != nil {
		sni = state.ServerName
		if state.ECHAccepted {
			proto += "+ECH"
		}
	}
	ProcessDNS(w, r, ip, proto, sni, "")
}

func handleDoH(w http.ResponseWriter, r *http.Request) {
	host, parsedRemote := remoteHostAddr(r.RemoteAddr)
	var (
		payload []byte
		err     error
	)

	switch r.Method {
	case http.MethodPost:
		if !isDoHMediaType(r.Header.Get("Content-Type")) {
			_ = r.Body.Close()
			logSecurityRateLimited(&dohMediaTypeLastLog, 60*time.Second,
				"[SECURITY] Rejected a DoH POST from %s with Content-Type %q; RFC 8484 requires %q.",
				host, r.Header.Get("Content-Type"), dohMediaType)
			http.Error(w, "Unsupported Media Type", http.StatusUnsupportedMediaType)
			return
		}

		payload, err = readBoundedPayload(r.Body, minDNSHeaderBytes)
		_ = r.Body.Close()
		if err != nil || len(payload) > maxDNSWireBytes {
			status, msg, penalize := http.StatusBadRequest, "Bad request", false
			switch {
			case err == nil || errors.Is(err, errPayloadTooBig):
				status, msg, penalize = http.StatusRequestEntityTooLarge, "Payload Too Large", true
			case errors.Is(err, errStreamStalled):
				status, msg, penalize = http.StatusRequestTimeout, "Request body stalled", true
			case errors.Is(err, errPayloadTooShort):
				msg, penalize = "Malformed DNS payload", true
			}
			if penalize {
				PenalizeClient(host, parsedRemote, -1)
			}
			http.Error(w, msg, status)
			return
		}

	case http.MethodGet:
		b64, _ := rawQueryParam(r.URL.RawQuery, "dns")
		if b64 == "" {
			http.Error(w, "Missing dns parameter", http.StatusBadRequest)
			return
		}
		if len(b64) > 87384 {
			PenalizeClient(host, parsedRemote, -1)
			http.Error(w, "Payload Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		b64 = strings.TrimRight(b64, "=")
		payload, err = base64.RawURLEncoding.DecodeString(b64)
		if err != nil || len(payload) < minDNSHeaderBytes {
			http.Error(w, "Invalid base64 payload", http.StatusBadRequest)
			return
		}
		if len(payload) > maxDNSWireBytes {
			PenalizeClient(host, parsedRemote, -1)
			http.Error(w, "Payload Too Large", http.StatusRequestEntityTooLarge)
			return
		}

	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(payload); err != nil {
		PenalizeClient(host, parsedRemote, -1)
		http.Error(w, "Malformed DNS payload", http.StatusBadRequest)
		return
	}

	var localAddr net.Addr
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		localAddr = la
	}

	proto := "DoH"
	if r.ProtoMajor == 3 || strings.HasPrefix(r.Proto, "HTTP/3") {
		proto = "DoH3"
	}
	var sni string
	if r.TLS != nil {
		sni = r.TLS.ServerName
		if r.TLS.ECHAccepted {
			proto += "+ECH"
		}
	}

	ProcessDNS(&dohResponseWriter{
		baseDNSWriter: baseDNSWriter{remoteIP: parsedRemote, localAddr: localAddr, peerHost: host},
		w:             w,
	}, msg, host, proto, sni, r.URL.Path)
}

func handleDoQConnection(conn *quic.Conn) {
	remoteAddr := conn.RemoteAddr()
	host, parsedRemote := peerFromNetAddr(remoteAddr)
	if hasDNSACL && parsedRemote.IsValid() && !checkACL(parsedRemote, dnsACLAllow, dnsACLDeny) {
		_ = conn.CloseWithError(0, "")
		return
	}

	localAddr := conn.LocalAddr()
	cs := conn.ConnectionState()
	sni := cs.TLS.ServerName
	proto := "DoQ"
	if cs.TLS.ECHAccepted {
		proto += "+ECH"
	}

	connStreamSem := make(chan struct{}, maxDoQStreamsPerConn)

	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}

		if !acquireDoQStream(connStreamSem) {
			stream.CancelRead(doqSheddingErrorCode)
			stream.CancelWrite(doqSheddingErrorCode)
			logSecurityRateLimited(&doqShedLastLog, 60*time.Second,
				"[SECURITY] DoQ stream shed from %s: stream capacity reached (per-connection limit %d, global limit %d).",
				host, maxDoQStreamsPerConn, cap(doqStreamSem))
			continue
		}

		go func(s *quic.Stream) {
			defer releaseDoQStream(connStreamSem)
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[PANIC] Recovered in DoQ stream handler: %v", r)
				}
			}()
			defer s.CancelRead(0)
			defer s.Close()

			_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))

			var lenBuf [2]byte
			if _, err := io.ReadFull(s, lenBuf[:]); err != nil {
				return
			}
			length := binary.BigEndian.Uint16(lenBuf[:])
			if length < minDNSHeaderBytes {
				if length > 0 {
					PenalizeClient(host, parsedRemote, -1)
				}
				return
			}

			bufPtr, isSmall := getSizedBuf(int(length))
			payload := (*bufPtr)[:length]
			if _, err := io.ReadFull(s, payload); err != nil {
				putSizedBuf(bufPtr, isSmall)
				return
			}
			msg := new(dns.Msg)
			unpackErr := msg.Unpack(payload)
			putSizedBuf(bufPtr, isSmall)
			if unpackErr != nil {
				PenalizeClient(host, parsedRemote, -1)
				return
			}
			ProcessDNS(&doqResponseWriter{
				baseDNSWriter: baseDNSWriter{remoteAddr: remoteAddr, localAddr: localAddr, peerHost: host},
				stream:        s,
			}, msg, host, proto, sni, "")
		}(stream)
	}
}

func buildAltSvc(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "443"
	}
	return `h3=":` + port + `"; ma=86400`
}

// ---------------------------------------------------------------------------
// Response Writers (DoH / DoQ)
// ---------------------------------------------------------------------------

type baseDNSWriter struct {
	remoteAddr net.Addr
	localAddr  net.Addr
	remoteIP   netip.Addr
	peerHost   string
}

func (b *baseDNSWriter) LocalAddr() net.Addr { return b.localAddr }
func (b *baseDNSWriter) RemoteAddr() net.Addr {
	if b.remoteAddr != nil {
		return b.remoteAddr
	}
	if b.remoteIP.IsValid() {
		return &net.IPAddr{IP: b.remoteIP.AsSlice()}
	}
	return nil
}
func (b *baseDNSWriter) TsigStatus() error   { return nil }
func (b *baseDNSWriter) TsigTimersOnly(bool) {}
func (b *baseDNSWriter) Hijack()             {}

func packTruncatedWire(msg *dns.Msg, buf []byte, protoLabel, remotePeer string) ([]byte, error) {
	packed, err := msg.PackBuffer(buf[:0])
	if err != nil {
		return nil, err
	}
	if len(packed) <= maxDNSWireBytes {
		return packed, nil
	}
	oversize := len(packed)
	truncated := msgPool.Get().(*dns.Msg)
	*truncated = dns.Msg{}
	truncated.SetReply(msg)
	truncated.Truncated = true
	packed, err = truncated.PackBuffer(buf[:0])
	msgPool.Put(truncated)
	if err != nil {
		return nil, err
	}
	if logSystem {
		log.Printf("[SECURITY] %s response to %s exceeded 65535B wire limit (%d bytes); replaced with empty TC=1 answer.",
			protoLabel, remotePeer, oversize)
	}
	return packed, nil
}

type dohResponseWriter struct {
	baseDNSWriter
	w http.ResponseWriter
}

func (dw *dohResponseWriter) WriteMsg(msg *dns.Msg) error {
	bufPtr := largeBufPool.Get().(*[]byte)
	defer largeBufPool.Put(bufPtr)

	packed, err := packTruncatedWire(msg, *bufPtr, "DoH", dw.peerHost)
	if err != nil {
		return err
	}
	hdr := dw.w.Header()
	hdr.Set("Content-Type", dohMediaType)
	hdr.Set("Content-Length", strconv.Itoa(len(packed)))
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	_, err = dw.w.Write(packed)
	return err
}

func (dw *dohResponseWriter) Write(b []byte) (int, error) { return dw.w.Write(b) }
func (dw *dohResponseWriter) Close() error                { return nil }

type doqResponseWriter struct {
	baseDNSWriter
	stream *quic.Stream
}

func (dw *doqResponseWriter) WriteMsg(msg *dns.Msg) error {
	bufPtr := largeBufPool.Get().(*[]byte)
	defer largeBufPool.Put(bufPtr)

	buf := *bufPtr
	packed, err := packTruncatedWire(msg, buf[2:], "DoQ", dw.peerHost)
	if err != nil {
		return err
	}

	_ = dw.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if len(packed) > 0 && len(packed) <= len(buf)-2 && &packed[0] == &buf[2] {
		binary.BigEndian.PutUint16(buf[:2], uint16(len(packed)))
		_, err = dw.stream.Write(buf[:2+len(packed)])
		return err
	}

	frame := make([]byte, 2+len(packed))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(packed)))
	copy(frame[2:], packed)
	_, err = dw.stream.Write(frame)
	return err
}

func (dw *doqResponseWriter) Write(b []byte) (int, error) { return dw.stream.Write(b) }
func (dw *doqResponseWriter) Close() error                { return dw.stream.Close() }

// ---------------------------------------------------------------------------
// Hardened TCP / TLS Listener Wrappers & Supervisors (merged from server_init.go)
// ---------------------------------------------------------------------------

type keepAliveListener struct {
	net.Listener
}

func (kl *keepAliveListener) Accept() (net.Conn, error) {
	c, err := kl.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	return c, nil
}

func listenLimitedTCP(proto, addr string, attempt, maxConns int) (net.Listener, error) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		if attempt == 0 {
			log.Fatalf("[FATAL] %s listen failed on %s: %v", proto, addr, err)
		}
		return nil, fmt.Errorf("rebind: %w", err)
	}
	return &keepAliveListener{Listener: netutil.LimitListener(l, maxConns)}, nil
}

type tlsHandshakeConn struct {
	*tls.Conn
	timeout       time.Duration
	idleTimeout   time.Duration
	hsOnce        sync.Once
	hsDone        atomic.Bool
	hsErr         error
	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
}

func (tc *tlsHandshakeConn) ensureHandshake() error {
	tc.hsOnce.Do(func() {
		_ = tc.Conn.SetDeadline(time.Now().Add(tc.timeout))
		ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
		defer cancel()
		tc.hsErr = tc.Conn.HandshakeContext(ctx)
		if tc.hsErr == nil {
			tc.mu.Lock()
			rd, wd := tc.readDeadline, tc.writeDeadline
			if rd.IsZero() {
				rd = time.Now().Add(cmp.Or(tc.idleTimeout, tc.timeout))
			}
			_ = tc.Conn.SetReadDeadline(rd)
			_ = tc.Conn.SetWriteDeadline(wd)
			tc.hsDone.Store(true)
			tc.mu.Unlock()
		}
	})
	return tc.hsErr
}

func (tc *tlsHandshakeConn) Read(b []byte) (int, error) {
	if !tc.hsDone.Load() {
		if err := tc.ensureHandshake(); err != nil {
			return 0, err
		}
	}
	return tc.Conn.Read(b)
}

func (tc *tlsHandshakeConn) Write(b []byte) (int, error) {
	if !tc.hsDone.Load() {
		if err := tc.ensureHandshake(); err != nil {
			return 0, err
		}
	}
	return tc.Conn.Write(b)
}

func (tc *tlsHandshakeConn) setDeadlines(rd, wd time.Time, setR, setW bool) error {
	tc.mu.Lock()
	if setR {
		tc.readDeadline = rd
	}
	if setW {
		tc.writeDeadline = wd
	}
	var err error
	if tc.hsDone.Load() {
		switch {
		case setR && setW:
			err = tc.Conn.SetDeadline(rd)
		case setR:
			err = tc.Conn.SetReadDeadline(rd)
		case setW:
			err = tc.Conn.SetWriteDeadline(wd)
		}
	}
	tc.mu.Unlock()
	return err
}

func (tc *tlsHandshakeConn) SetDeadline(t time.Time) error {
	return tc.setDeadlines(t, t, true, true)
}
func (tc *tlsHandshakeConn) SetReadDeadline(t time.Time) error {
	return tc.setDeadlines(t, time.Time{}, true, false)
}
func (tc *tlsHandshakeConn) SetWriteDeadline(t time.Time) error {
	return tc.setDeadlines(time.Time{}, t, false, true)
}

func (tc *tlsHandshakeConn) ConnectionState() tls.ConnectionState {
	if !tc.hsDone.Load() {
		_ = tc.ensureHandshake()
	}
	return tc.Conn.ConnectionState()
}

type tlsHandshakeListener struct {
	net.Listener
	tlsConfig   *tls.Config
	timeout     time.Duration
	idleTimeout time.Duration
}

func (tl *tlsHandshakeListener) Accept() (net.Conn, error) {
	c, err := tl.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &tlsHandshakeConn{
		Conn:        tls.Server(c, tl.tlsConfig),
		timeout:     tl.timeout,
		idleTimeout: tl.idleTimeout,
	}, nil
}

func listenerBackoff(n int) time.Duration {
	shift := min(max(n, 1)-1, 5)
	return min(time.Duration(1<<uint(shift))*time.Second, 30*time.Second)
}

func superviseListener(proto, addr string, serve func(attempt int) error) {
	const maxRestarts = 10

	for attempt := 0; ; attempt++ {
		err := serve(attempt)

		if isShuttingDown() {
			if logSystem {
				log.Printf("[LISTEN] %s listener on %s stopped (shutdown).", proto, addr)
			}
			return
		}
		if err == nil || errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
			if logSystem {
				log.Printf("[LISTEN] %s listener on %s closed.", proto, addr)
			}
			return
		}
		if attempt >= maxRestarts {
			log.Printf("[LISTEN] CRITICAL: %s listener on %s failed %d consecutive times and has been retired: %v. "+
				"Remaining transports continue serving. Restart sdproxy once the underlying fault is resolved.",
				proto, addr, attempt+1, err)
			return
		}

		delay := listenerBackoff(attempt + 1)
		log.Printf("[LISTEN] WARNING: %s listener on %s terminated: %v. Restarting in %s (attempt %d/%d).",
			proto, addr, err, delay, attempt+1, maxRestarts)

		select {
		case <-time.After(delay):
		case <-shutdownCh:
			return
		}
	}
}

func filterListeners(addrs []string) []string {
	if ipVersionSupport == "both" {
		return addrs
	}
	var out []string
	for _, a := range addrs {
		host, _, err := net.SplitHostPort(a)
		if err != nil {
			host = a
		}
		if addr, err := netip.ParseAddr(host); err == nil && !addrMatchesIPVersion(addr) {
			if logSystem {
				log.Printf("[LISTEN] Skipping %s: support_ip_version is '%s' only", a, ipVersionSupport)
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

func startStreamDNSServer(proto, addr string, maxTCP int, rdTimeout, wrTimeout, idleTimeout time.Duration, tlsConf *tls.Config, handler dns.HandlerFunc) {
	go superviseListener(proto, addr, func(attempt int) error {
		l, err := listenLimitedTCP(proto, addr, attempt, maxTCP)
		if err != nil {
			return err
		}
		if tlsConf != nil {
			dotTLS := tlsConf.Clone()
			dotTLS.NextProtos = alpnDoT
			l = &tlsHandshakeListener{
				Listener:    l,
				tlsConfig:   dotTLS,
				timeout:     rdTimeout,
				idleTimeout: idleTimeout,
			}
		}

		server := &dns.Server{
			Listener:     l,
			Handler:      handler,
			ReadTimeout:  rdTimeout,
			WriteTimeout: wrTimeout,
			IdleTimeout:  func() time.Duration { return idleTimeout },
		}
		if logSystem {
			log.Printf("[LISTEN] %s on %s (Max Conns: %d)", proto, addr, maxTCP)
		}
		defer closeOnShutdown(func() { _ = server.Shutdown() })()
		return server.ActivateAndServe()
	})
}

func serveWellKnownECH(altSvc, contentType string, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Alt-Svc", altSvc)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		if len(body) == 0 {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		h.Set("Content-Type", contentType)
		h.Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(body)
	}
}

func StartServers(tlsConf *tls.Config) {
	maxTCP := cfg.Server.MaxTCPConnections
	if maxTCP <= 0 {
		maxTCP = 250
	}

	initDoQStreamBudget(maxTCP)

	tcpReadTimeout := 5 * time.Second
	tcpWriteTimeout := 30 * time.Second
	if cfg.Server.UpstreamTimeoutMs > 0 {
		tcpWriteTimeout = time.Duration(cfg.Server.UpstreamTimeoutMs)*time.Millisecond + 2*time.Second
	}
	tcpIdleTimeout := 15 * time.Second

	// 1. Classic UDP
	startUDPServers(filterListeners(cfg.Server.ListenUDP), cfg.Server.UDPWorkers)

	// 2. DNS over TCP
	for _, addr := range filterListeners(cfg.Server.ListenTCP) {
		startStreamDNSServer("TCP", addr, maxTCP, tcpReadTimeout, tcpWriteTimeout, tcpIdleTimeout, nil, handleTCP)
	}

	if tlsConf == nil {
		return
	}

	// 3. DNS over TLS (DoT)
	for _, addr := range filterListeners(cfg.Server.ListenDoT) {
		startStreamDNSServer("DoT", addr, maxTCP, tcpReadTimeout, tcpWriteTimeout, tcpIdleTimeout, tlsConf, handleDoT)
	}

	// 4. DNS over HTTPS (DoH/HTTP1.1 + HTTP/2) + DNS over HTTP/3 (DoH3/QUIC)
	filteredWebUIHTTPS := filterListeners(cfg.WebUI.ListenHTTPS)
	var originSVCBPayload []byte
	if len(ddrECHConfig) > 0 {
		originSVCBPayload = []byte(`{"endpoints":[{"ech":"` + base64.StdEncoding.EncodeToString(ddrECHConfig) + `"}]}`)
	}

	for _, addr := range filterListeners(cfg.Server.ListenDoH) {
		muxWebUI := cfg.WebUI.Enabled && cfg.WebUI.Password != "" && slices.ContainsFunc(filteredWebUIHTTPS, func(uiAddr string) bool {
			return sameListenAddr(uiAddr, addr)
		})

		mux := http.NewServeMux()
		altSvc := buildAltSvc(addr)

		mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Alt-Svc", altSvc)
			handleDoH(w, r)
		})
		mux.HandleFunc("/.well-known/origin-svcb", serveWellKnownECH(altSvc, "application/json", originSVCBPayload))
		mux.HandleFunc("/.well-known/ech", serveWellKnownECH(altSvc, "application/echconfig-list", ddrECHConfig))

		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Alt-Svc", altSvc)
			dnsParam, _ := rawQueryParam(r.URL.RawQuery, "dns")
			if dnsParam != "" || isDoHMediaType(r.Header.Get("Content-Type")) || containsFoldASCII(r.Header.Get("Accept"), dohMediaType) {
				handleDoH(w, r)
				return
			}
			if muxWebUI && WebUIMux != nil {
				WebUIMux.ServeHTTP(w, r)
			} else {
				http.Error(w, "Not Found", http.StatusNotFound)
			}
		})

		dohTLS := tlsConf.Clone()
		dohTLS.NextProtos = []string{"h2", "http/1.1"}

		go superviseListener("DoH", addr, func(attempt int) error {
			l, err := listenLimitedTCP("DoH", addr, attempt, maxTCP)
			if err != nil {
				return err
			}
			tlsL := &tlsHandshakeListener{
				Listener:    l,
				tlsConfig:   dohTLS,
				timeout:     tcpReadTimeout,
				idleTimeout: tcpIdleTimeout,
			}

			h2Server := &http.Server{
				Handler:           mux,
				ReadTimeout:       tcpReadTimeout,
				ReadHeaderTimeout: 3 * time.Second,
				WriteTimeout:      tcpWriteTimeout,
				IdleTimeout:       tcpIdleTimeout,
				MaxHeaderBytes:    8192,
				ConnContext: func(ctx context.Context, c net.Conn) context.Context {
					return context.WithValue(ctx, http.LocalAddrContextKey, c.LocalAddr())
				},
				ErrorLog: log.New(io.Discard, "", 0),
			}

			if logSystem {
				log.Printf("[LISTEN] DoH (HTTP/1.1 + HTTP/2) on %s (Max Conns: %d)", addr, maxTCP)
				if len(ddrECHConfig) > 0 {
					log.Printf("[LISTEN] Registered /.well-known/origin-svcb & /.well-known/ech L7 discovery endpoints natively on %s", addr)
				}
			}

			defer closeOnShutdown(func() { _ = h2Server.Close() })()
			return h2Server.Serve(tlsL)
		})

		doh3TLS := tlsConf.Clone()
		doh3TLS.NextProtos = []string{"h3"}

		go superviseListener("DoH3", addr, func(_ int) error {
			h3Server := &http3.Server{
				Addr:           addr,
				Handler:        mux,
				TLSConfig:      doh3TLS,
				MaxHeaderBytes: 8192,
				ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
					return context.WithValue(ctx, http.LocalAddrContextKey, c.LocalAddr())
				},
				QUICConfig: &quic.Config{
					Allow0RTT:          true,
					MaxIdleTimeout:     tcpIdleTimeout,
					KeepAlivePeriod:    15 * time.Second,
					MaxIncomingStreams: 256,
				},
			}
			if logSystem {
				log.Printf("[LISTEN] DoH3 (QUIC) on %s", addr)
			}
			defer closeOnShutdown(func() { _ = h3Server.Close() })()
			return h3Server.ListenAndServe()
		})
	}

	// 5. DNS over QUIC (DoQ) — RFC 9250
	for _, addr := range filterListeners(cfg.Server.ListenDoQ) {
		var activeDoQConns atomic.Int32
		go superviseListener("DoQ", addr, func(attempt int) error {
			doqTLS := tlsConf.Clone()
			doqTLS.NextProtos = alpnDoQ
			listener, err := quic.ListenAddr(addr, doqTLS, &quic.Config{
				Allow0RTT:          true,
				MaxIdleTimeout:     tcpIdleTimeout,
				KeepAlivePeriod:    15 * time.Second,
				MaxIncomingStreams: maxDoQStreamsPerConn,
			})
			if err != nil {
				if attempt == 0 {
					log.Fatalf("[FATAL] DoQ failed on %s: %v", addr, err)
				}
				return fmt.Errorf("rebind: %w", err)
			}
			if logSystem {
				log.Printf("[LISTEN] DoQ on %s (Max Conns: %d, Streams: %d/conn, %d global)",
					addr, maxTCP, maxDoQStreamsPerConn, cap(doqStreamSem))
			}

			defer closeOnShutdown(func() { _ = listener.Close() })()
			defer listener.Close()

			consecutiveAcceptErrs := 0
			for {
				conn, err := listener.Accept(context.Background())
				if err != nil {
					if isShuttingDown() {
						return nil
					}
					if logSystem {
						log.Printf("[DOQ] Accept error on %s: %v", addr, err)
					}
					if consecutiveAcceptErrs++; consecutiveAcceptErrs >= 20 {
						return fmt.Errorf("accept failed %d consecutive times: %w", consecutiveAcceptErrs, err)
					}
					time.Sleep(250 * time.Millisecond)
					continue
				}
				consecutiveAcceptErrs = 0

				if activeDoQConns.Add(1) > int32(maxTCP) {
					activeDoQConns.Add(-1)
					_ = conn.CloseWithError(0x0, "server busy")
					if logSystem {
						log.Printf("[SECURITY] DoQ connection rejected on %s: Max Connections (%d) reached", addr, maxTCP)
					}
					continue
				}

				go func(c *quic.Conn) {
					defer activeDoQConns.Add(-1)
					handleDoQConnection(c)
				}(conn)
			}
		})
	}
}
