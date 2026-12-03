/*
File:    upstream_exchange.go
Version: 3.11.0
Last Updated: 03-Dec-2026 10:33 CET
Description:
  Protocol multiplexer and connection fallback orchestrator for sdproxy.
  Evaluates upstream bindings and switches between UDP, TCP, DoT, DoH, DoH3,
  and DoQ transports.

Changes:
  3.11.0 - [SECURITY/FIX] Fixed RFC 7873 `BADCOOKIE` detection by checking
           12-bit `fullMsgRcode(resp) == dns.RcodeBadCookie` instead of 4-bit
           `resp.Rcode` (`0..15`, where `RcodeBadCookie == 23` was unreachable),
           sanitized `{client-name}` substitutions via `substituteClientName`,
           and resolved dynamic `{client-name}` host dial targets when no static
           `BootstrapIPs` are configured.
  3.10.0 - [OPTIMIZE/DEDUP] Unified `"doh"` and `"doh3"` transport dispatch and
           return formatting into `exchangeDoH` and `finishTransport`, compacted
           `recordDoH3Failure` logging, and wired `u.isEncrypted()`.
  3.9.0  - [OPTIMIZE/DEDUP] Extracted `(u *Upstream) runHTTP`,
           `(u *Upstream) effectiveDialHost`, and `protoLabel`.
  3.8.0  - [OPTIMIZE/DEDUP] Consolidated DoH3 consecutive-strike, sticky-DoH
           latch, and exponential cooldown logic into `recordDoH3Failure`.
  3.7.0  - [SECURITY/FIX] Counted `u.h3Fails` on explicit `doh3://` upstreams
           when `u.dohAvailable.Load()` was verified via SVCB/HTTPS ALPN.
  3.6.1  - [FIX] Scoped DoH downgrade on explicit `doh3://` to `DoH3FallbackThreshold > 0`.
  3.6.0  - [FEAT] Configurable sticky DoH fallback (`DoH3FallbackThreshold`).
  3.5.0  - [CRITICAL/FIX] Honored `IsBypassUpstreamThrottle(ctx)` in `Exchange`.
  3.4.0  - [SECURITY/FIX] Cleared stale `serverCookieHex` on `BADCOOKIE` retry.
  3.3.0  - [SECURITY/FIX] Stripped `EDNS0_COOKIE` before UDP->TCP fallback.
*/

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type echAttempt func(fallbackNoECH bool) (msg *dns.Msg, addr string, echAccepted bool, err error)

func echBackoff(fails int32) time.Duration {
	switch fails {
	case 1:
		return 15 * time.Second
	case 2:
		return 60 * time.Second
	default:
		return 5 * time.Minute
	}
}

func (u *Upstream) runWithECHFallback(ctx context.Context, label string, fn echAttempt) (*dns.Msg, string, bool, error) {
	tryMode := cfg.Server.UseUpstreamECH == "try" && len(u.ECHConfigList) > 0
	noECH := tryMode && time.Now().UnixNano() < u.echCooldown.Load()

	msg, addr, ech, err := fn(noECH)
	if err == nil {
		if tryMode && !noECH {
			u.echFails.Store(0)
		}
		return msg, addr, ech, nil
	}
	if !tryMode || noECH || errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return msg, addr, ech, err
	}

	cd := echBackoff(u.echFails.Add(1))
	u.echCooldown.Store(time.Now().Add(cd).UnixNano())
	if logTLS || logSystem {
		log.Printf("[TLS] [ECH] WARNING: Upstream %s: %s connection failed (%v). Falling back to plaintext SNI (%s cooldown).",
			u.RawURL, label, err, cd)
	}
	return fn(true)
}

func (u *Upstream) pickHTTPClient(h3, noECH bool) *http.Client {
	if h3 {
		if noECH && u.h3ClientNoECH != nil {
			return u.h3ClientNoECH
		}
		return u.h3Client
	}
	if noECH && u.h2ClientNoECH != nil {
		return u.h2ClientNoECH
	}
	return u.h2Client
}

func (u *Upstream) runHTTP(ctx context.Context, fwd *dns.Msg, targetURL, label string, h3 bool) (*dns.Msg, string, bool, error) {
	return u.runWithECHFallback(ctx, label, func(noECH bool) (*dns.Msg, string, bool, error) {
		return u.exchangeHTTP(ctx, fwd, targetURL, u.pickHTTPClient(h3, noECH))
	})
}

func (u *Upstream) effectiveDialHost(clientName string) string {
	if u.hasClientNameTemplate {
		return substituteClientName(u.dialHost, clientName)
	}
	return u.dialHost
}

func (u *Upstream) effectiveDialAddrs(clientName string) []string {
	if u.hasClientNameTemplate && len(u.BootstrapIPs) == 0 && strings.Contains(u.dialHost, "{client-name}") {
		_, port := parseHostPort(u.RawURL, u.Proto)
		return []string{net.JoinHostPort(u.effectiveDialHost(clientName), port)}
	}
	return u.dialAddrs
}

func (u *Upstream) protoLabel(base string, echAccepted bool) string {
	if echAccepted || u.isECHActive() {
		return base + "+ECH"
	}
	return base
}

func (u *Upstream) finishTransport(resp *dns.Msg, baseProto, errPrefix, targetURL, remote string, ech bool, err error) (*dns.Msg, string, error) {
	formatted := formatUpstreamLog(u.protoLabel(baseProto, ech), targetURL, remote)
	if err != nil {
		return nil, formatted, fmt.Errorf("%s: %w", errPrefix, err)
	}
	return resp, formatted, nil
}

func (u *Upstream) recordDoH3Failure(targetURL string, h3Err error, explicitDoH3, logCooldown bool) {
	fails := u.h3Fails.Add(1)
	tag, dohKind := "UPGRADE", "standard DoH"
	if explicitDoH3 {
		tag, dohKind = "DOWNGRADE", "verified DoH"
	}

	if u.DoH3FallbackThreshold > 0 && fails >= u.DoH3FallbackThreshold && u.dohAvailable.Load() {
		if u.dohSticky.CompareAndSwap(false, true) {
			if !explicitDoH3 {
				u.h3Upgraded.Store(false)
			}
			if logTLS || logSystem {
				log.Printf("[TLS] [%s] WARNING: Upstream %s: DoH3 failed %d consecutive times (%v). Permanently sticking to %s.",
					tag, targetURL, fails, h3Err, dohKind)
			}
		}
		return
	}

	cd := echBackoff(fails)
	u.h3Cooldown.Store(time.Now().Add(cd).UnixNano())
	if logCooldown && (logTLS || logSystem) {
		if explicitDoH3 {
			log.Printf("[TLS] [%s] WARNING: Upstream %s: DoH3 connection failed (%v). Falling back to %s (%s cooldown, strike %d/%d).",
				tag, targetURL, h3Err, dohKind, cd, fails, u.DoH3FallbackThreshold)
		} else {
			log.Printf("[TLS] [%s] WARNING: Upstream %s: DoH3 connection failed (%v). Falling back to %s (%s cooldown, strike %d).",
				tag, targetURL, h3Err, dohKind, cd, fails)
		}
	}
}

func (u *Upstream) exchangeDoH(ctx context.Context, fwd *dns.Msg, targetURL string) (*dns.Msg, string, error) {
	nowNano := time.Now().UnixNano()
	if u.Proto == "doh" {
		if cfg.Server.UpgradeDoH3 && u.h3Upgraded.Load() && !u.dohSticky.Load() && nowNano > u.h3Cooldown.Load() && u.h3Client != nil {
			resp, remote, ech, err := u.runHTTP(ctx, fwd, targetURL, "DoH3", true)
			if err == nil {
				u.h3Fails.Store(0)
				return resp, formatUpstreamLog(u.protoLabel("DoH3", ech), targetURL, remote), nil
			}
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				return nil, formatUpstreamLog(u.protoLabel("DoH3", ech), targetURL, remote), err
			}
			u.recordDoH3Failure(targetURL, err, false, true)
		}
		resp, remote, ech, err := u.runHTTP(ctx, fwd, targetURL, "DoH", false)
		return u.finishTransport(resp, "doh", "doh exchange", targetURL, remote, ech, err)
	}

	// Explicit doh3://
	if !u.dohSticky.Load() && (u.DoH3FallbackThreshold <= 0 || nowNano > u.h3Cooldown.Load()) {
		resp, remote, ech, err := u.runHTTP(ctx, fwd, targetURL, "DoH3", true)
		if err == nil {
			u.h3Fails.Store(0)
			return resp, formatUpstreamLog(u.protoLabel("doh3", ech), targetURL, remote), nil
		}
		if errors.Is(err, context.Canceled) || ctx.Err() != nil || u.DoH3FallbackThreshold <= 0 || u.h2Client == nil {
			return u.finishTransport(nil, "doh3", "doh3 exchange", targetURL, remote, ech, err)
		}

		h3Err := err
		resp, remote, ech, err = u.runHTTP(ctx, fwd, targetURL, "DoH", false)
		if err != nil {
			if u.dohAvailable.Load() {
				u.recordDoH3Failure(targetURL, h3Err, true, false)
			}
			return u.finishTransport(nil, "doh3", "doh3 exchange", targetURL, remote, ech, h3Err)
		}
		u.dohAvailable.Store(true)
		u.recordDoH3Failure(targetURL, h3Err, true, true)
		return resp, formatUpstreamLog(u.protoLabel("doh", ech), targetURL, remote), nil
	}

	resp, remote, ech, err := u.runHTTP(ctx, fwd, targetURL, "DoH", false)
	return u.finishTransport(resp, "doh", "doh fallback exchange", targetURL, remote, ech, err)
}

func (u *Upstream) Exchange(ctx context.Context, req *dns.Msg, _ string, clientName string, clientAddr netip.Addr) (*dns.Msg, string, error) {
	if !IsBypassUpstreamThrottle(ctx) {
		if !AcquireUpstream() {
			return nil, u.Proto + "://" + u.RawURL, errors.New("upstream throttled: concurrency limit reached")
		}
		defer ReleaseUpstream()
	}

	dialAddrs := u.effectiveDialAddrs(clientName)
	switch u.Proto {
	case "udp", "tcp", "dot", "doq":
		if len(dialAddrs) == 0 {
			return nil, u.Proto + "://" + u.RawURL,
				fmt.Errorf("no dial addresses for %s://%s (hostname resolution failed at startup)", u.Proto, u.RawURL)
		}
	}

	targetURL := u.RawURL
	if u.hasClientNameTemplate {
		targetURL = substituteClientName(u.RawURL, clientName)
	}

	fwd := prepareForwardQuery(req, u.isEncrypted(), u, clientAddr)

	switch u.Proto {
	case "udp":
		var (
			resp         *dns.Msg
			err          error
			lastDialAddr string
		)
		for _, dialAddr := range dialAddrs {
			lastDialAddr = dialAddr
			resp, _, err = u.udpClient.ExchangeContext(ctx, fwd, dialAddr)
			if err != nil || resp == nil {
				continue
			}

			prevCookie, _ := u.serverCookieHex.Load().(string)
			if valErr := u.validateUpstreamResponse(fwd, resp, true, u.DNS0x20, true); valErr != nil {
				err, resp = valErr, nil
				continue
			}

			if u.DNSCookies && fullMsgRcode(resp) == dns.RcodeBadCookie {
				if curCookie, _ := u.serverCookieHex.Load().(string); curCookie == prevCookie {
					u.serverCookieHex.Store("")
				}
				fwdRetry := prepareForwardQuery(req, false, u, clientAddr)
				respRetry, _, retryErr := u.udpClient.ExchangeContext(ctx, fwdRetry, dialAddr)
				if retryErr != nil || respRetry == nil {
					err, resp = fmt.Errorf("badcookie retry failed: %v", retryErr), nil
					continue
				}
				if valErr := u.validateUpstreamResponse(fwdRetry, respRetry, true, u.DNS0x20, true); valErr != nil {
					err, resp = valErr, nil
					continue
				}
				if fullMsgRcode(respRetry) == dns.RcodeBadCookie {
					err, resp = errors.New("upstream returned persistent BADCOOKIE"), nil
					continue
				}
				resp, fwd = respRetry, fwdRetry
			}

			if resp.Truncated {
				tcpFwd := prepareForwardQuery(req, false, u, clientAddr)
				stripEDNS0Cookie(tcpFwd)
				if tcpResp, _, tcpErr := u.exchangeStream(ctx, tcpFwd, dialAddr, "", false); tcpErr == nil && tcpResp != nil {
					return tcpResp, formatUpstreamLog("tcp", targetURL, dialAddr), nil
				}
			}

			return resp, formatUpstreamLog(u.Proto, targetURL, dialAddr), nil
		}
		if err == nil {
			err = errors.New("udp exchange failed")
		} else {
			err = fmt.Errorf("udp exchange: %w", err)
		}
		return nil, formatUpstreamLog(u.Proto, targetURL, lastDialAddr), err

	case "tcp", "dot":
		effectiveHost := u.effectiveDialHost(clientName)
		var lastAddr string
		resp, addr, ech, err := u.runWithECHFallback(ctx, u.Proto, func(noECH bool) (*dns.Msg, string, bool, error) {
			var lastErr error
			for _, dialAddr := range dialAddrs {
				lastAddr = dialAddr
				if r, e, dErr := u.exchangeStream(ctx, fwd, dialAddr, effectiveHost, noECH); dErr == nil && r != nil {
					return r, dialAddr, e, nil
				} else {
					lastErr = dErr
				}
			}
			if lastErr == nil {
				lastErr = errors.New("stream exchange failed")
			}
			return nil, lastAddr, false, lastErr
		})
		return u.finishTransport(resp, u.Proto, "stream exchange", targetURL, addr, ech, err)

	case "doh", "doh3":
		return u.exchangeDoH(ctx, fwd, targetURL)

	case "doq":
		resp, dialAddr, ech, err := u.runWithECHFallback(ctx, "DoQ", func(noECH bool) (*dns.Msg, string, bool, error) {
			return u.exchangeDoQ(ctx, fwd, u.effectiveDialHost(clientName), noECH)
		})
		return u.finishTransport(resp, u.Proto, "doq exchange", targetURL, dialAddr, ech, err)

	default:
		return nil, targetURL, fmt.Errorf("unknown protocol: %s", u.Proto)
	}
}
