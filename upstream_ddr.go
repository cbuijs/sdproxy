/*
File:    upstream_ddr.go
Version: 2.67.0
Last Updated: 03-Dec-2026 10:41 CET
Description:
  Discovery of Designated Resolvers (DDR), Encrypted Client Hello (ECH), and
  Application-Layer Protocol Negotiation (ALPN) extraction mechanics.

Changes:
  2.67.0 - [SECURITY/FIX] Switched `doOneShotHTTP` and `probeDoQ` to race-free
           context-scoped `withNo0RTT` retries, enforced RCODE failover checks
           in `sendProbe` and `bootstrapResolveECH` so `SERVFAIL`/`REFUSED`
           responses fail over to remaining bootstrap targets, checked
           `walkBailiwickChain` overflow flags, and wired `substituteClientName`.
  2.66.0 - [SECURITY/DEDUP] Enforced RFC 9460 SVCB `Priority` ordering,
           validated extracted SVCB and L7 ECH bytes via `isValidECHConfigList`,
           and unified `doDDRPost` and `fetchWellKnownFallback` onto `doOneShotHTTP`.
  2.65.0 - [FIX/SECURITY] Switched `probeDoQOnce` to shared `doqWriteRead`,
           enforced socket deadlines on DoT DDR probes, and validated DDR
           responses via `validateUpstreamResponse`.
  2.64.0 - [OPTIMIZE/DEDUP] Extracted `newOneShotProbeClient` and `doDDRPost`.
  2.63.0 - [OPTIMIZE/DEDUP] Collapsed SVCB/HTTPS ECH+ALPN loops into `scanSVCBValues`.
  2.62.0 - [SECURITY/FIX] Added CNAME/DNAME chain awareness to `extractSVCBParams`.
  2.61.0 - [CRITICAL/FIX] Substituted `{client-name}` on `echDomain` L7 probes.
  2.60.0 - [FEAT/FIX] Routed QUIC dials through `u.dialQUIC` with `no0RTT` retry.
  2.59.0 - [SECURITY/FIX] Unified `matchSVCBTarget` and `extractSVCBParams`.
  2.58.0 - [FEAT/PERF] Optimized `fetchDDRParams` when `echDomain` is set.
*/

package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func isValidECHConfigList(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	cfgs, err := extractECHConfigs(b)
	return err == nil && len(cfgs) > 0
}

func matchSVCBTarget(svcbTarget, expectedHost string, isDDR bool, validChainNames []string) bool {
	if expectedHost == "" && len(validChainNames) == 0 {
		return true
	}
	targetClean := lowerTrimDot(svcbTarget)
	expectedClean := lowerTrimDot(expectedHost)

	switch cfg.Server.HostnameECH {
	case "any":
		return true
	case "apex":
		if targetClean == "" || sameDomainApex(targetClean, expectedClean) {
			return true
		}
		for _, cn := range validChainNames {
			if sameDomainApex(targetClean, cn) {
				return true
			}
		}
		return false
	case "loose":
		if targetClean == "" || (expectedClean != "" && targetClean == expectedClean) {
			return true
		}
		return isValidBailiwickName(validChainNames, targetClean+".")
	default: // "strict"
		if targetClean == "" {
			return !isDDR
		}
		if expectedClean != "" && targetClean == expectedClean {
			return true
		}
		return !isDDR && isValidBailiwickName(validChainNames, targetClean+".")
	}
}

func extractSVCBParams(rr dns.RR, expectedHost string, isDDR bool, validChainNames []string) (priority uint16, target string, values []dns.SVCBKeyValue, matched bool) {
	switch r := rr.(type) {
	case *dns.HTTPS:
		priority, target, values = r.Priority, r.Target, r.Value
	case *dns.SVCB:
		priority, target, values = r.Priority, r.Target, r.Value
	default:
		return 0, "", nil, false
	}
	if len(validChainNames) > 0 && !isValidBailiwickName(validChainNames, strings.ToLower(dns.Fqdn(rr.Header().Name))) {
		return 0, "", nil, false
	}
	if priority == 0 {
		return 0, target, nil, false
	}
	return priority, target, values, matchSVCBTarget(target, expectedHost, isDDR, validChainNames)
}

func scanSVCBValues(values []dns.SVCBKeyValue, checkALPN bool) (ech []byte, h3, h2 bool) {
	for _, v := range values {
		switch kv := v.(type) {
		case *dns.SVCBECHConfig:
			if isValidECHConfigList(kv.ECH) {
				ech = kv.ECH
			}
		case *dns.SVCBAlpn:
			if checkALPN {
				for _, a := range kv.Alpn {
					switch a {
					case "h3":
						h3 = true
					case "h2", "http/1.1":
						h2 = true
					}
				}
			}
		}
	}
	return ech, h3, h2
}

func newOneShotProbeClient(u *Upstream, sni, dialAddr string, useH3 bool) (*http.Client, func()) {
	tlsConf := getHardenedTLSConfig()
	tlsConf.ServerName = sni
	if useH3 {
		tr := &http3.Transport{
			TLSClientConfig: tlsConf,
			QUICConfig:      &quic.Config{HandshakeIdleTimeout: 3 * time.Second},
			Dial: func(dCtx context.Context, _ string, tlsCfg *tls.Config, qCfg *quic.Config) (*quic.Conn, error) {
				return u.dialQUIC(dCtx, dialAddr, tlsCfg, qCfg)
			},
		}
		return &http.Client{Timeout: 5 * time.Second, Transport: tr}, func() { _ = tr.Close() }
	}

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		TLSClientConfig:   tlsConf,
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dCtx, network, dialAddr)
		},
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: tr}, tr.CloseIdleConnections
}

func doOneShotHTTP(ctx context.Context, u *Upstream, method, sni, dialAddr, targetURL, contentType, accept string, reqBody []byte, minBytes int, useH3 bool, desc string) ([]byte, error) {
	tryOnce := func(attemptCtx context.Context) ([]byte, error) {
		reqCtx, reqCancel := context.WithTimeout(attemptCtx, 5*time.Second)
		defer reqCancel()

		client, cleanup := newOneShotProbeClient(u, sni, dialAddr, useH3)
		defer cleanup()

		var bodyReader io.Reader
		if reqBody != nil {
			bodyReader = bytes.NewReader(reqBody)
		}
		hReq, err := http.NewRequestWithContext(reqCtx, method, targetURL, bodyReader)
		if err != nil {
			return nil, err
		}
		if contentType != "" {
			hReq.Header.Set("Content-Type", contentType)
		}
		hReq.Header.Set("Accept", accept)
		hReq.Header.Set("User-Agent", cfg.Server.UserAgent)

		resp, err := client.Do(hReq)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("http status %d", resp.StatusCode)
		}
		return readBoundedPayload(resp.Body, minBytes)
	}

	was0RTT := useH3 && !isNo0RTTCtx(ctx) && u.canTry0RTT()
	b, err := tryOnce(ctx)
	if err != nil && was0RTT && ctx.Err() == nil {
		firstErr := err
		b, err = tryOnce(withNo0RTT(ctx))
		if err == nil {
			u.record0RTTLocked(u.RawURL, desc, firstErr)
		}
	}
	return b, err
}

func doDDRPost(ctx context.Context, u *Upstream, sni, dialAddr, targetURL string, fwdBytes []byte, useH3 bool) (*dns.Msg, error) {
	bodyBytes, err := doOneShotHTTP(ctx, u, http.MethodPost, sni, dialAddr, targetURL, dohMediaType, dohMediaType, fwdBytes, minDNSHeaderBytes, useH3, "DDR HTTP/3 probe")
	if err != nil {
		return nil, err
	}
	resp := new(dns.Msg)
	return resp, resp.Unpack(bodyBytes)
}

func fetchDDRParams(u *Upstream, expectedHost, echDomain string) ([]byte, bool, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	targetURL := u.RawURL
	if u.hasClientNameTemplate {
		targetURL = substituteClientName(targetURL, "bootstrap")
		expectedHost = substituteClientName(expectedHost, "bootstrap")
	}
	echDomain = substituteClientName(echDomain, "bootstrap")
	probeSNI := cmp.Or(expectedHost, echDomain)

	if logDDR {
		log.Printf("[DDR] Initiating extended bootstrap for upstream %s via %s", probeSNI, u.Proto)
	}

	rawHost, defPort := parseHostPort(u.RawURL, u.Proto)
	var targets []string
	switch {
	case len(u.dialAddrs) > 0:
		targets = make([]string, len(u.dialAddrs))
		for i, da := range u.dialAddrs {
			if _, _, err := net.SplitHostPort(da); err == nil {
				targets[i] = da
			} else {
				targets[i] = net.JoinHostPort(da, defPort)
			}
		}
	case len(u.BootstrapIPs) > 0:
		targets = make([]string, len(u.BootstrapIPs))
		for i, ip := range u.BootstrapIPs {
			targets[i] = net.JoinHostPort(ip, defPort)
		}
	default:
		targets = []string{net.JoinHostPort(cmp.Or(expectedHost, rawHost), defPort)}
	}

	probeDoQ := func(dialAddr string, fwdBytes []byte) (*dns.Msg, error) {
		tryOnce := func(attemptCtx context.Context) (*dns.Msg, error) {
			dialCtx, dialCancel := context.WithTimeout(attemptCtx, 5*time.Second)
			defer dialCancel()

			tlsConf := newProtoTLSConfig("doq", nil)
			tlsConf.ServerName = probeSNI
			conn, err := u.dialQUIC(dialCtx, dialAddr, tlsConf, &quic.Config{HandshakeIdleTimeout: 3 * time.Second})
			if err != nil {
				return nil, err
			}
			defer conn.CloseWithError(0, "ddr complete")
			return doqWriteRead(dialCtx, conn, fwdBytes)
		}

		was0RTT := !isNo0RTTCtx(ctx) && u.canTry0RTT()
		resp, err := tryOnce(ctx)
		if err != nil && was0RTT && ctx.Err() == nil {
			firstErr := err
			resp, err = tryOnce(withNo0RTT(ctx))
			if err == nil {
				u.record0RTTLocked(u.RawURL, "DDR DoQ probe", firstErr)
			}
		}
		return resp, err
	}

	sendProbe := func(qName string, qType uint16) (*dns.Msg, error) {
		var req dns.Msg
		req.SetQuestion(qName, qType)
		req.RecursionDesired = true
		fwd := prepareForwardQuery(&req, true, nil, netip.Addr{})
		if u.Proto != "dot" {
			fwd.Id = 0
		}
		fwdBytes, packErr := fwd.Pack()
		if packErr != nil {
			if logDDR || logSystem {
				log.Printf("[DDR] WARNING: Failed to pack SVCB/HTTPS query payload: %v", packErr)
			}
			return nil, packErr
		}

		var resp *dns.Msg
		var err error
		checkID := u.Proto == "dot"

		for _, dialAddr := range targets {
			err, resp = nil, nil
			switch u.Proto {
			case "dot":
				tlsConf := newProtoTLSConfig("dot", nil)
				tlsConf.ServerName = probeSNI
				if conn, dErr := dns.DialTimeoutWithTLS("tcp-tls", dialAddr, tlsConf, 5*time.Second); dErr == nil {
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					if err = conn.WriteMsg(fwd); err == nil {
						resp, err = conn.ReadMsg()
					}
					_ = conn.Close()
				} else {
					err = dErr
				}

			case "doh":
				if cfg.Server.UpgradeDoH3 {
					resp, err = doDDRPost(ctx, u, probeSNI, dialAddr, targetURL, fwdBytes, true)
				}
				if !cfg.Server.UpgradeDoH3 || err != nil || resp == nil {
					resp, err = doDDRPost(ctx, u, probeSNI, dialAddr, targetURL, fwdBytes, false)
				}

			case "doh3":
				resp, err = doDDRPost(ctx, u, probeSNI, dialAddr, targetURL, fwdBytes, true)

			case "doq":
				resp, err = probeDoQ(dialAddr, fwdBytes)
			}

			if err == nil && resp != nil {
				if valErr := (*Upstream)(nil).validateUpstreamResponse(fwd, resp, checkID, false, false); valErr != nil {
					err, resp = valErr, nil
					continue
				}
				if rc := fullMsgRcode(resp); rc != dns.RcodeSuccess && rc != dns.RcodeNameError {
					err, resp = fmt.Errorf("ddr rcode %s", RcodeStr(rc)), nil
					continue
				}
				break
			}
		}
		return resp, err
	}

	var extractedECH []byte
	var supportsH3, supportsH2 bool

	absorbSVCB := func(resp *dns.Msg, qName, matchHost string, isDDR, checkALPN bool) {
		var chainBuf [64]string
		validChain, _, exceeded := walkBailiwickChain(resp.Answer, qName, 8, &chainBuf)
		if exceeded {
			return
		}
		expectedHostFqdn := dns.Fqdn(matchHost)
		bestPrio := ^uint16(0)

		for _, rr := range resp.Answer {
			prio, target, values, isMatch := extractSVCBParams(rr, matchHost, isDDR, validChain)
			if prio == 0 {
				continue
			}
			if isDDR && logDDR {
				log.Printf("[DDR] Found SVCB record for Target: %s (Expected: %s)", target, expectedHostFqdn)
			}
			if isMatch {
				ech, h3, h2 := scanSVCBValues(values, checkALPN)
				if len(ech) > 0 && prio < bestPrio {
					extractedECH, bestPrio = ech, prio
				}
				supportsH3 = supportsH3 || h3
				supportsH2 = supportsH2 || h2
			} else if isDDR && logDDR {
				log.Printf("[DDR] Skipping SVCB record: Target mismatch (Target: %s, Expected: %s, Mode: %s)", target, expectedHostFqdn, cfg.Server.HostnameECH)
			}
		}
	}

	needsALPN := (u.Proto == "doh" && cfg.Server.UpgradeDoH3 && !u.h3Upgraded.Load()) ||
		(u.Proto == "doh3" && !u.dohAvailable.Load())

	if expectedHost != "" && (echDomain == "" || needsALPN) {
		if logDDR {
			log.Printf("[DDR] Executing _dns.resolver.arpa SVCB query against %s using native protocol %s", expectedHost, u.Proto)
		}
		resp, err := sendProbe("_dns.resolver.arpa.", dns.TypeSVCB)
		switch {
		case err != nil:
			if logDDR || logSystem {
				log.Printf("[DDR] WARNING: Failed to query upstream %s for DDR parameters via DNS: %v", expectedHost, err)
			}
		case resp == nil:
			if logDDR {
				log.Printf("[DDR] Received empty DNS response from upstream %s", expectedHost)
			}
		default:
			if logDDR {
				log.Printf("[DDR] Received response (RCODE: %s) with %d Answer records from %s", RcodeStr(fullMsgRcode(resp)), len(resp.Answer), expectedHost)
			}
			absorbSVCB(resp, "_dns.resolver.arpa.", expectedHost, true, true)
		}
	}

	if echDomain != "" {
		if logDDR {
			log.Printf("[DDR] Executing explicit ECH discovery query for %s (HTTPS) directly via %s", echDomain, u.Proto)
		}
		echFqdn := dns.Fqdn(echDomain)
		if respEch, errEch := sendProbe(echFqdn, dns.TypeHTTPS); errEch == nil && respEch != nil {
			absorbSVCB(respEch, echFqdn, echDomain, false, echDomain == expectedHost)
		} else if logDDR || logSystem {
			log.Printf("[DDR] WARNING: Explicit ECH discovery query for %s failed: %v", echDomain, errEch)
		}
	} else if len(extractedECH) == 0 && expectedHost != "" {
		if logDDR {
			log.Printf("[DDR] Executing direct HTTPS record query for %s via %s", expectedHost, u.Proto)
		}
		hostFqdn := dns.Fqdn(expectedHost)
		if respHost, errHost := sendProbe(hostFqdn, dns.TypeHTTPS); errHost == nil && respHost != nil {
			absorbSVCB(respHost, hostFqdn, expectedHost, false, true)
		}
	}

	if logDDR {
		if len(extractedECH) > 0 {
			log.Printf("[DDR] Successfully extracted ECH Config payload (%d bytes) via DNS SVCB/HTTPS for %s", len(extractedECH), probeSNI)
		}
		if supportsH3 {
			log.Printf("[DDR] Successfully discovered HTTP/3 (ALPN: h3) support via DNS SVCB for %s", probeSNI)
		}
		if supportsH2 {
			log.Printf("[DDR] Successfully discovered DoH (ALPN: h2/http/1.1) support via DNS SVCB for %s", probeSNI)
		}
	}

	if len(extractedECH) == 0 && (u.Proto == "doh" || u.Proto == "doh3") {
		if l7Host := cmp.Or(echDomain, expectedHost); l7Host != "" {
			tryH3 := u.Proto == "doh3" || (u.Proto == "doh" && cfg.Server.UpgradeDoH3)
			allowH2Fallback := u.Proto == "doh" || u.dohAvailable.Load() || u.DoH3FallbackThreshold > 0

			for _, ep := range [2]struct {
				path   string
				isJSON bool
			}{
				{"/.well-known/origin-svcb", true},
				{"/.well-known/ech", false},
			} {
				if logDDR {
					log.Printf("[DDR] Attempting Out-of-Band L7 ECH fallback for %s via %s", l7Host, ep.path)
				}
				wkECH, wkErr := fetchWellKnownFallback(ctx, u, l7Host, targets, tryH3, allowH2Fallback, ep.path, ep.isJSON)
				if wkErr == nil && len(wkECH) > 0 {
					extractedECH = wkECH
					if logDDR {
						log.Printf("[DDR] Successfully extracted ECH Config payload (%d bytes) for %s via Out-of-Band L7 %s", len(extractedECH), l7Host, ep.path)
					}
					break
				}
				if logDDR {
					log.Printf("[DDR] L7 fallback via %s failed for %s: %v", ep.path, l7Host, wkErr)
				}
			}
		}
	}

	if len(extractedECH) > 0 || supportsH3 || supportsH2 {
		return extractedECH, supportsH3, supportsH2
	}
	if logDDR {
		log.Printf("[DDR] No valid ECH/ALPN configurations discovered for upstream %s", probeSNI)
	}
	return nil, false, false
}

func bootstrapResolveECH(host, echDomain string, servers []*Upstream) ([]byte, []string, bool, bool) {
	var ech []byte
	var hints []string
	var supportsH3, supportsH2 bool
	seenMap := make(map[string]struct{})

	addHint := func(ip net.IP) {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return
		}
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || !addrMatchesIPVersion(addr) {
			return
		}
		ipStr := addr.String()
		if _, dup := seenMap[ipStr]; !dup {
			seenMap[ipStr] = struct{}{}
			hints = append(hints, ipStr)
		}
	}

	queryHTTPS := func(target string, extractECHOnly bool) {
		fqdn := dns.Fqdn(target)
		m := newProbeQuery(fqdn, dns.TypeHTTPS)

		for _, u := range servers {
			if u == nil {
				continue
			}
			ctx, cancel := context.WithTimeout(WithBypassUpstreamThrottle(context.Background()), 3*time.Second)
			resp, _, err := u.Exchange(ctx, m, "bootstrap", "bootstrap", netip.Addr{})
			cancel()
			if err != nil || resp == nil {
				continue
			}
			rc := fullMsgRcode(resp)
			if rc != dns.RcodeSuccess && rc != dns.RcodeNameError {
				continue
			}

			var chainBuf [64]string
			validChain, _, exceeded := walkBailiwickChain(resp.Answer, fqdn, 8, &chainBuf)
			if exceeded {
				continue
			}
			bestPrio := ^uint16(0)

			for _, rr := range resp.Answer {
				prio, _, values, isMatch := extractSVCBParams(rr, target, false, validChain)
				if prio == 0 || !isMatch {
					continue
				}
				gotECH, h3, h2 := scanSVCBValues(values, !extractECHOnly)
				if len(gotECH) > 0 && prio < bestPrio {
					ech, bestPrio = gotECH, prio
				}
				supportsH3 = supportsH3 || h3
				supportsH2 = supportsH2 || h2

				if !extractECHOnly {
					for _, v := range values {
						switch kv := v.(type) {
						case *dns.SVCBIPv4Hint:
							for _, ip := range kv.Hint {
								addHint(ip)
							}
						case *dns.SVCBIPv6Hint:
							for _, ip := range kv.Hint {
								addHint(ip)
							}
						}
					}
				}
			}
			break
		}
	}

	if host != "" {
		queryHTTPS(host, false)
	}
	if echDomain != "" && echDomain != host {
		queryHTTPS(echDomain, true)
	}
	return ech, hints, supportsH3, supportsH2
}

func fetchWellKnownFallback(ctx context.Context, u *Upstream, l7Host string, targets []string, tryH3, allowH2Fallback bool, uriPath string, isJSON bool) ([]byte, error) {
	if l7Host == "" {
		return nil, errors.New("empty L7 discovery host")
	}
	wkURL := "https://" + l7Host + uriPath

	modes := []bool{false}
	if tryH3 {
		if allowH2Fallback {
			modes = []bool{true, false}
		} else {
			modes = []bool{true}
		}
	}

	const wkAccept = "application/json, application/echconfig-list, application/octet-stream"
	var lastErr error

	for _, dialAddr := range targets {
		for _, useH3 := range modes {
			bodyBytes, err := doOneShotHTTP(ctx, u, http.MethodGet, l7Host, dialAddr, wkURL, "", wkAccept, nil, 1, useH3, "L7 well-known HTTP/3 probe")
			if err != nil {
				lastErr = err
				continue
			}
			if !isJSON {
				if isValidECHConfigList(bodyBytes) {
					return bodyBytes, nil
				}
				lastErr = errors.New("malformed ECHConfigList in well-known response")
				continue
			}
			var svcbResp struct {
				Endpoints []struct {
					ECH string `json:"ech"`
				} `json:"endpoints"`
			}
			if err := json.Unmarshal(bodyBytes, &svcbResp); err != nil {
				lastErr = fmt.Errorf("failed to parse origin-svcb JSON: %w", err)
				continue
			}
			for _, ep := range svcbResp.Endpoints {
				if ep.ECH != "" {
					if echBytes, decErr := decodeBase64Flex(ep.ECH); decErr == nil && isValidECHConfigList(echBytes) {
						return echBytes, nil
					}
				}
			}
			lastErr = errors.New("no valid ECH config in origin-svcb endpoints")
		}
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("no responsive targets for L7 discovery")
}
