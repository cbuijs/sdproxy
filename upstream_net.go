/*
File:    upstream_net.go
Version: 1.51.0
Last Updated: 08-Dec-2026 12:40 CET
Description:
  TCP, DoT, HTTP, and QUIC stream network dialers and protocol implementations.

Changes:
  1.51.0 - [CLEANUP/CONCURRENCY] Simplified `canTry0RTT` and `record0RTTLocked`
           onto atomic CAS `u.lockNo0RTT()`, preventing duplicate concurrent
           0-RTT lock log lines.
  1.50.0 - [SECURITY/FIX] Partitioned `exchangeStream` connection pool keys by
           `tlsHost` to prevent cross-client TLS SNI reuse on `{client-name}`
           DoT templates, handled RFC 8470 HTTP `425 Too Early` as a retryable
           0-RTT rejection, switched HTTP/3 and DoQ retries to context-scoped
           `withNo0RTT` without provisional cross-goroutine `u.no0RTT` mutation,
           and resolved dynamic `{client-name}` dial targets in `exchangeDoQ`.
  1.49.0 - [SECURITY/PERF] Unified QUIC 0-RTT state checks, released pool
           buffers prior to network I/O in `exchangeHTTP`, and collapsed dual
           `exchangeDoQ` retry blocks into `dialAndExchange`.
  1.48.0 - [OPTIMIZE/FIX] Delegated `doqStreamExchange` wire framing to shared
           `doqWriteRead`, moved replaced QUIC `CloseWithError` outside `doqMu`,
           and hoisted `retryableHTTPTokens` to package scope.
  1.47.0 - [OPTIMIZE/DEDUP] Replaced manual HTTP response body reader in
           `exchangeHTTP` with `readBoundedPayload` and wired `cloneTLSConfig`.
  1.46.0 - [PERF/CONCURRENCY] Replaced per-query cancellation goroutines with
           `context.AfterFunc` hooks across stream/HTTP/DoQ.
  1.45.0 - [SECURITY/FIX] Used `u.lockNo0RTT()` and `u.revertUnverifiedNo0RTT()`.
  1.44.0 - [FEAT/FIX] Sticky `Allow0RTT` disabling (`u.no0RTT`) in HTTP/3 and DoQ.
  1.43.0 - [FEAT] Guarded dynamic `Alt-Svc: h3=` auto-upgrade with `!u.dohSticky.Load()`.
  1.42.0 - [CRITICAL/FIX] Used `CloseIdleConnections()` on `exchangeHTTP` retry.
*/

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	maxIdleStreamConns = 10
	httpAttemptTimeout = 5 * time.Second
)

var errHTTPTooEarly = errors.New("http 425 too early")

var retryableHTTPTokens = []string{
	"H3 error", "http3:", "EOF", "connection reset", "server closed",
	"PROTOCOL_ERROR", "FRAME_ERROR", "NO_ERROR", "CANCELLED",
	"Application error", "Transport error", "timeout", "Client.Timeout",
	"0-RTT", "early data",
}

func (u *Upstream) canTry0RTT() bool {
	return u != nil && !u.no0RTT.Load()
}

func (u *Upstream) record0RTTLocked(urlStr, desc string, firstErr error) {
	if u.lockNo0RTT() && (logTLS || logSystem) {
		log.Printf("[TLS] [QUIC] Upstream %s: %s succeeded after disabling Allow0RTT (previous error: %v); keeping 0-RTT disabled.",
			urlStr, desc, firstErr)
	}
}

func (u *Upstream) takeStreamConn(addr string) *dns.Conn {
	var expiredConns []*dns.Conn

	u.streamMu.Lock()
	conns := u.streamConns[addr]
	var entry *streamConnEntry

	for len(conns) > 0 {
		entry = conns[len(conns)-1]
		conns[len(conns)-1] = nil
		conns = conns[:len(conns)-1]
		if time.Since(entry.idleAt) > streamIdleMax {
			expiredConns = append(expiredConns, entry.conn)
			entry = nil
			continue
		}
		break
	}

	if len(conns) == 0 {
		delete(u.streamConns, addr)
	} else {
		u.streamConns[addr] = conns
	}
	u.streamMu.Unlock()

	for _, c := range expiredConns {
		_ = c.Close()
	}
	if entry == nil {
		return nil
	}
	return entry.conn
}

func (u *Upstream) putStreamConn(addr string, conn *dns.Conn) {
	u.streamMu.Lock()
	conns := u.streamConns[addr]
	if len(conns) >= maxIdleStreamConns {
		u.streamMu.Unlock()
		_ = conn.Close()
		return
	}
	u.streamConns[addr] = append(conns, &streamConnEntry{conn: conn, idleAt: time.Now()})
	u.streamMu.Unlock()
}

func (u *Upstream) dialStream(ctx context.Context, addr, tlsHost string, fallbackNoECH bool) (*dns.Conn, error) {
	dialTimeout := streamTimeout
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < dialTimeout {
			dialTimeout = rem
		}
	}
	netDialer := &net.Dialer{Timeout: dialTimeout}

	if u.Proto == "dot" {
		tlsDialer := &tls.Dialer{
			NetDialer: netDialer,
			Config:    u.cloneTLSConfig(fallbackNoECH, "dot", tlsHost),
		}
		c, err := tlsDialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("dot dial: %w", err)
		}
		return &dns.Conn{Conn: c}, nil
	}

	c, err := netDialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("tcp dial: %w", err)
	}
	return &dns.Conn{Conn: c}, nil
}

func (u *Upstream) exchangeStream(ctx context.Context, req *dns.Msg, dialAddr, tlsHost string, fallbackNoECH bool) (*dns.Msg, bool, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(streamTimeout)
	} else if maxDL := time.Now().Add(streamTimeout); deadline.After(maxDL) {
		deadline = maxDL
	}

	poolKey := dialAddr
	if tlsHost != "" {
		poolKey += "|" + tlsHost
	}
	if fallbackNoECH {
		poolKey += "|noech"
	}
	check0x20 := u.DNS0x20 && u.Proto != "dot"

	executeExchange := func(conn *dns.Conn) (*dns.Msg, bool, error) {
		var connClosed atomic.Bool
		closeOnce := func() {
			if connClosed.CompareAndSwap(false, true) {
				_ = conn.Close()
			}
		}
		stopCancel := context.AfterFunc(ctx, closeOnce)

		_ = conn.SetDeadline(deadline)
		if err := conn.WriteMsg(req); err != nil {
			stopCancel()
			closeOnce()
			return nil, false, fmt.Errorf("write msg: %w", err)
		}

		resp, err := conn.ReadMsg()
		if err != nil || resp == nil {
			stopCancel()
			closeOnce()
			if err == nil {
				return nil, false, errors.New("empty response")
			}
			return nil, false, fmt.Errorf("read msg: %w", err)
		}

		if valErr := u.validateUpstreamResponse(req, resp, true, check0x20, false); valErr != nil {
			stopCancel()
			closeOnce()
			return nil, false, valErr
		}

		var echAccepted bool
		if tlsConn, ok := conn.Conn.(*tls.Conn); ok {
			echAccepted = tlsConn.ConnectionState().ECHAccepted
		}

		if stopCancel() && ctx.Err() == nil && connClosed.CompareAndSwap(false, true) {
			_ = conn.SetDeadline(time.Time{})
			u.putStreamConn(poolKey, conn)
		} else {
			closeOnce()
		}
		return resp, echAccepted, nil
	}

	if conn := u.takeStreamConn(poolKey); conn != nil {
		resp, ech, err := executeExchange(conn)
		if err == nil {
			return resp, ech, nil
		}
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
	}

	conn, err := u.dialStream(ctx, dialAddr, tlsHost, fallbackNoECH)
	if err != nil {
		return nil, false, err
	}
	return executeExchange(conn)
}

// ---------------------------------------------------------------------------
// HTTP (DoH / DoH3)
// ---------------------------------------------------------------------------

func isRetryableHTTPError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errHTTPTooEarly) {
		return true
	}
	errMsg := err.Error()
	for _, tok := range retryableHTTPTokens {
		if strings.Contains(errMsg, tok) {
			return true
		}
	}
	return false
}

func (u *Upstream) exchangeHTTP(ctx context.Context, req *dns.Msg, targetURL string, client *http.Client) (*dns.Msg, string, bool, error) {
	bufPtr := smallBufPool.Get().(*[]byte)
	rawPacked, err := req.PackBuffer((*bufPtr)[:0])
	if err != nil {
		smallBufPool.Put(bufPtr)
		return nil, "", false, fmt.Errorf("pack buffer: %w", err)
	}
	var getURL string
	var postBody []byte
	if u.useGET {
		sep := "?"
		if strings.IndexByte(targetURL, '?') >= 0 {
			sep = "&"
		}
		getURL = targetURL + sep + "dns=" + base64.RawURLEncoding.EncodeToString(rawPacked)
	} else {
		postBody = bytes.Clone(rawPacked)
	}
	smallBufPool.Put(bufPtr)

	var remoteAddr string
	trace := &httptrace.ClientTrace{
		GotConn: func(connInfo httptrace.GotConnInfo) {
			if connInfo.Conn != nil {
				remoteAddr = connInfo.Conn.RemoteAddr().String()
			}
		},
	}

	doSingleAttempt := func(attemptCtx context.Context) (*dns.Msg, bool, error) {
		attemptTimeout := httpAttemptTimeout
		if dl, ok := attemptCtx.Deadline(); ok {
			if rem := time.Until(dl); rem > 0 && rem < attemptTimeout {
				attemptTimeout = rem
			}
		}
		reqCtx, reqCancel := context.WithTimeout(httptrace.WithClientTrace(attemptCtx, trace), attemptTimeout)
		defer reqCancel()

		var hReq *http.Request
		var reqErr error
		if u.useGET {
			hReq, reqErr = http.NewRequestWithContext(reqCtx, http.MethodGet, getURL, nil)
		} else {
			hReq, reqErr = http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(postBody))
		}
		if reqErr != nil {
			return nil, false, fmt.Errorf("new http request: %w", reqErr)
		}

		if !u.useGET {
			hReq.Header.Set("Content-Type", dohMediaType)
		}
		hReq.Header.Set("Accept", dohMediaType)
		hReq.Header.Set("User-Agent", cfg.Server.UserAgent)

		resp, doErr := client.Do(hReq)
		if doErr != nil {
			return nil, false, doErr
		}

		var bodyClosed atomic.Bool
		closeBody := func() {
			if bodyClosed.CompareAndSwap(false, true) {
				_ = resp.Body.Close()
			}
		}
		stopBodyCancel := context.AfterFunc(reqCtx, closeBody)
		defer func() {
			stopBodyCancel()
			closeBody()
		}()

		var echAccepted bool
		if resp.TLS != nil {
			echAccepted = resp.TLS.ECHAccepted
		}
		if resp.StatusCode == http.StatusTooEarly {
			return nil, echAccepted, errHTTPTooEarly
		}
		if resp.StatusCode != http.StatusOK {
			return nil, echAccepted, fmt.Errorf("bad status code: %d", resp.StatusCode)
		}

		if u.Proto == "doh" && cfg.Server.UpgradeDoH3 && !u.dohSticky.Load() && !u.h3Upgraded.Load() &&
			strings.Contains(resp.Header.Get("Alt-Svc"), "h3=") {
			u.h3Upgraded.Store(true)
		}

		tightBuf, readErr := readBoundedPayload(resp.Body, minDNSHeaderBytes)
		if readErr != nil {
			return nil, echAccepted, fmt.Errorf("read body: %w", readErr)
		}

		dnsResp := new(dns.Msg)
		if err := dnsResp.Unpack(tightBuf); err != nil {
			return nil, echAccepted, fmt.Errorf("unpack response: %w", err)
		}
		if valErr := u.validateUpstreamResponse(req, dnsResp, false, false, false); valErr != nil {
			return nil, echAccepted, valErr
		}
		return dnsResp, echAccepted, nil
	}

	_, isH3 := client.Transport.(*http3.Transport)
	was0RTT := isH3 && !isNo0RTTCtx(ctx) && u.canTry0RTT()

	dnsResp, echAccepted, err := doSingleAttempt(ctx)
	if err == nil {
		return dnsResp, remoteAddr, echAccepted, nil
	}

	if ctx.Err() == nil && isRetryableHTTPError(err) {
		firstErr := err
		retryCtx := ctx
		if was0RTT {
			retryCtx = withNo0RTT(ctx)
		}
		if !errors.Is(err, errHTTPTooEarly) {
			client.CloseIdleConnections()
		}
		dnsResp, echAccepted, err = doSingleAttempt(retryCtx)
		if err == nil {
			if was0RTT {
				u.record0RTTLocked(targetURL, "HTTP/3", firstErr)
			}
			return dnsResp, remoteAddr, echAccepted, nil
		}
	}

	return nil, remoteAddr, echAccepted, fmt.Errorf("http request: %w", err)
}

// ---------------------------------------------------------------------------
// QUIC (DoQ)
// ---------------------------------------------------------------------------

func (u *Upstream) exchangeDoQ(ctx context.Context, req *dns.Msg, host string, fallbackNoECH bool) (*dns.Msg, string, bool, error) {
	key := host
	if fallbackNoECH {
		key += "_noech"
	}

	dialAddrs := u.dialAddrs
	if u.hasClientNameTemplate && len(u.BootstrapIPs) == 0 && host != "" && strings.Contains(u.dialHost, "{client-name}") {
		_, port := parseHostPort(u.RawURL, u.Proto)
		dialAddrs = []string{net.JoinHostPort(host, port)}
	}

	if entry := u.getDoQConn(key); entry != nil {
		echAccepted := entry.conn.ConnectionState().TLS.ECHAccepted
		resp, err := u.doqStreamExchange(ctx, entry.conn, req)
		if err == nil {
			u.updateDoQIdle(key, entry)
			return resp, entry.dialAddr, echAccepted, nil
		}
		u.removeDoQConn(key, entry, "stale")
		if ctx.Err() != nil {
			return nil, entry.dialAddr, echAccepted, ctx.Err()
		}
	}

	dialWithSF := func(sfKey string, forceNo0RTT bool) (*doqConnEntry, error) {
		resCh := u.doqDialGroup.DoChan(sfKey, func() (any, error) {
			if !forceNo0RTT {
				if entry := u.getDoQConn(key); entry != nil {
					return entry, nil
				}
			}
			dialCtx, dialCancel := context.WithTimeout(context.Background(), streamTimeout)
			if forceNo0RTT {
				dialCtx = withNo0RTT(dialCtx)
			}
			defer dialCancel()

			newConn, dialAddr, err := u.dialDoQ(dialCtx, host, dialAddrs, fallbackNoECH)
			if err != nil {
				return nil, err
			}

			entry := &doqConnEntry{conn: newConn, dialAddr: dialAddr, idleAt: time.Now()}
			u.doqMu.Lock()
			old := u.doqConns[key]
			u.doqConns[key] = entry
			u.doqMu.Unlock()
			if old != nil && old.conn != newConn {
				_ = old.conn.CloseWithError(0, "replaced")
			}
			return entry, nil
		})

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-resCh:
			if r.Err != nil {
				return nil, r.Err
			}
			if e, ok := r.Val.(*doqConnEntry); ok {
				return e, nil
			}
			return nil, errors.New("doq dial failed")
		}
	}

	dialAndExchange := func(sfKey string, forceNo0RTT bool) (*dns.Msg, string, bool, bool, error) {
		entry, err := dialWithSF(sfKey, forceNo0RTT)
		if err != nil {
			return nil, u.RawURL, false, false, err
		}
		ech := entry.conn.ConnectionState().TLS.ECHAccepted
		resp, err := u.doqStreamExchange(ctx, entry.conn, req)
		if err != nil {
			u.removeDoQConn(key, entry, "exchange failed")
			return nil, entry.dialAddr, ech, true, err
		}
		u.updateDoQIdle(key, entry)
		return resp, entry.dialAddr, ech, true, nil
	}

	was0RTT := !isNo0RTTCtx(ctx) && u.canTry0RTT()
	resp, addr, ech, dialedOK, err := dialAndExchange(key, isNo0RTTCtx(ctx))
	if err == nil {
		return resp, addr, ech, nil
	}

	if (dialedOK || was0RTT) && ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		firstErr := err
		rResp, rAddr, rEch, rDialed, rErr := dialAndExchange(key+"_retry", was0RTT || isNo0RTTCtx(ctx))
		if rErr == nil {
			if was0RTT {
				u.record0RTTLocked(u.RawURL, "DoQ", firstErr)
			}
			return rResp, rAddr, rEch, nil
		}
		if rDialed {
			addr, ech, err = rAddr, rEch, rErr
		}
	}

	return nil, addr, ech, err
}

func (u *Upstream) getDoQConn(key string) *doqConnEntry {
	u.doqMu.Lock()
	entry := u.doqConns[key]
	u.doqMu.Unlock()

	if entry == nil {
		return nil
	}
	if time.Since(entry.idleAt) > doqIdleMax || entry.conn.Context().Err() != nil {
		u.removeDoQConn(key, entry, "idle or dead session")
		return nil
	}
	return entry
}

func (u *Upstream) updateDoQIdle(key string, entry *doqConnEntry) {
	u.doqMu.Lock()
	if u.doqConns[key] == entry {
		entry.idleAt = time.Now()
	}
	u.doqMu.Unlock()
}

func (u *Upstream) removeDoQConn(key string, entry *doqConnEntry, reason string) {
	u.doqMu.Lock()
	if u.doqConns[key] == entry {
		delete(u.doqConns, key)
	}
	u.doqMu.Unlock()
	_ = entry.conn.CloseWithError(0, reason)
}

func (u *Upstream) dialDoQ(ctx context.Context, host string, addrs []string, fallbackNoECH bool) (*quic.Conn, string, error) {
	tlsConf := u.cloneTLSConfig(fallbackNoECH, "doq", host)
	qConf := &quic.Config{
		HandshakeIdleTimeout: 3 * time.Second,
		MaxIdleTimeout:       doqIdleMax,
		KeepAlivePeriod:      15 * time.Second,
		MaxIncomingStreams:   0,
	}

	var lastErr error
	for _, addr := range addrs {
		var conn *quic.Conn
		conn, lastErr = u.dialQUIC(ctx, addr, tlsConf, qConf)
		if lastErr == nil {
			return conn, addr, nil
		}
	}
	if lastErr != nil {
		return nil, "", fmt.Errorf("doq: all dial addresses failed for %s: %w", host, lastErr)
	}
	return nil, "", fmt.Errorf("doq: all dial addresses failed for %s", host)
}

func (u *Upstream) doqStreamExchange(ctx context.Context, conn *quic.Conn, req *dns.Msg) (*dns.Msg, error) {
	if conn == nil {
		return nil, errors.New("doq: nil connection")
	}

	streamCtx := ctx
	var streamCancel context.CancelFunc
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > streamTimeout {
		streamCtx, streamCancel = context.WithTimeout(ctx, streamTimeout)
		defer streamCancel()
	}

	pBufPtr := smallBufPool.Get().(*[]byte)
	packed, err := req.PackBuffer((*pBufPtr)[:0])
	if err != nil {
		smallBufPool.Put(pBufPtr)
		return nil, fmt.Errorf("pack buffer: %w", err)
	}
	resp, err := doqWriteRead(streamCtx, conn, packed)
	smallBufPool.Put(pBufPtr)
	if err != nil {
		return nil, err
	}
	if valErr := u.validateUpstreamResponse(req, resp, false, false, false); valErr != nil {
		return nil, valErr
	}
	return resp, nil
}
