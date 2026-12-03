/*
File:    upstream_parser.go
Version: 2.63.0
Last Updated: 02-Dec-2026 12:18 CET
Description:
  Configuration parsing, group initialization, bootstrap/ECH/ALPN discovery,
  and transport client allocation for sdproxy upstreams.

Changes:
  2.63.0 - [CONSOLIDATE/FIX] Merged `init_upstreams.go` (`initUpstreams`) into
           `upstream_parser.go` (retiring `init_upstreams.go`), propagated
           `DoH3FallbackThreshold` prior to `fetchDDRParams` so explicit `doh3://`
           L7 ECH probes honor per-group fallback thresholds, deferred HTTP/TLS
           transport allocation until after validation/ECH discovery (eliminating
           transport cloning boilerplate), hoisted `dohDialer`, and added
           `(u *Upstream) isEncrypted()`.
  2.62.0 - [FIX/OPTIMIZE] Stripped brackets on portless IPv6 literals and
           extracted `bootstrapDialPort` and `clientTLSConfig`.
  2.61.0 - [OPTIMIZE/DEDUP] Unified IPv4/IPv6 literal host validation via
           `validateUpstreamIPHost` and `addrMatchesIPVersion`.
  2.60.0 - [CRITICAL/SECURITY] Prevented OS DNS fallback when explicit
           `BootstrapIPs` fail in `newDoHHTTP2Client` and `newDoHHTTP3Client`.
  2.59.0 - [SECURITY/FIX] Populated `u.BootstrapIPs` on literal-IP DoH/DoH3 URLs.
  2.58.0 - [FEAT/FIX] Extracted `newDoHHTTP3Client(u)` and routed via `u.dialQUIC`.
  2.57.0 - [FEAT/FIX] Direct-first ECH/ALPN discovery on literal-IP URLs.
  2.56.0 - [FEAT/SECURITY] Reordered ECH/DDR/ALPN discovery in `ParseUpstream`.
  2.55.0 - [FEAT] Initialized HTTP/2 fallback client on `doh3://` upstreams.
  2.54.0 - [CRITICAL/FIX] Configured `ReadIdleTimeout` and `PingTimeout` on HTTP/2.
*/

package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

const maxConcurrentUpstreamInit = 16

var dohDialer = &net.Dialer{
	Timeout:   3 * time.Second,
	KeepAlive: 15 * time.Second,
}

func (u *Upstream) isEncrypted() bool {
	return u != nil && (u.Proto == "dot" || u.Proto == "doh" || u.Proto == "doh3" || u.Proto == "doq")
}

func decodeBase64Flex(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
	} {
		if d, err := enc.DecodeString(s); err == nil {
			return d, nil
		}
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func stripMethodModifier(url string) (stripped string, useGET bool) {
	if baseURL, query, hasQ := strings.Cut(url, "?"); hasQ {
		base, get := stripMethodModifier(baseURL)
		if get || len(base) != len(baseURL) {
			return base + "?" + query, get
		}
	}
	lower := strings.ToLower(url)
	switch {
	case strings.HasSuffix(lower, "+get"):
		return url[:len(url)-4], true
	case strings.HasSuffix(lower, "+post"):
		return url[:len(url)-5], false
	default:
		return url, false
	}
}

func stripDefaultHTTPSPort(rawURL string) string {
	if !strings.HasPrefix(rawURL, "https://") {
		return rawURL
	}
	hostPart, pathPart, hasSlash := strings.Cut(rawURL[8:], "/")
	hostPart = strings.TrimSuffix(hostPart, ":443")
	if hasSlash {
		return "https://" + hostPart + "/" + pathPart
	}
	return "https://" + hostPart
}

func newProtoTLSConfig(alpn string, ech []byte) *tls.Config {
	tlsCfg := getHardenedTLSConfig()
	if alpn != "" {
		tlsCfg.NextProtos = []string{alpn}
	}
	if len(ech) > 0 {
		tlsCfg.EncryptedClientHelloConfigList = ech
		tlsCfg.MinVersion = tls.VersionTLS13
	}
	return tlsCfg
}

func bootstrapDialPort(addr string) string {
	if _, port, err := net.SplitHostPort(addr); err == nil && port != "" {
		return port
	}
	return "443"
}

func validateUpstreamIPHost(host string) (netip.Addr, bool, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false, nil
	}
	addr = addr.Unmap()
	if !addrMatchesIPVersion(addr) {
		return netip.Addr{}, true, fmt.Errorf("upstream %s is incompatible with support_ip_version %q", host, ipVersionSupport)
	}
	return addr, true, nil
}

func newDoHHTTP2Client(u *Upstream, ech []byte) *http.Client {
	h2Tr := &http.Transport{
		TLSClientConfig:       newProtoTLSConfig("", ech),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second,
		DisableCompression:    true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if len(u.BootstrapIPs) > 0 {
				port := bootstrapDialPort(addr)
				var lastErr error
				for _, ip := range u.BootstrapIPs {
					if conn, dErr := dohDialer.DialContext(ctx, network, net.JoinHostPort(ip, port)); dErr == nil {
						return conn, nil
					} else {
						lastErr = dErr
					}
				}
				return nil, fmt.Errorf("doh: all bootstrap IPs failed for %s: %w", addr, lastErr)
			}
			return dohDialer.DialContext(ctx, network, addr)
		},
	}
	if h2Conf, err := http2.ConfigureTransports(h2Tr); err == nil && h2Conf != nil {
		h2Conf.ReadIdleTimeout = 10 * time.Second
		h2Conf.PingTimeout = 5 * time.Second
	}
	return &http.Client{Transport: h2Tr}
}

func newDoHHTTP3Client(u *Upstream, ech []byte) *http.Client {
	return &http.Client{
		Transport: &http3.Transport{
			TLSClientConfig:    newProtoTLSConfig("", ech),
			DisableCompression: true,
			QUICConfig: &quic.Config{
				Allow0RTT:            true,
				HandshakeIdleTimeout: 3 * time.Second,
				MaxIdleTimeout:       30 * time.Second,
				KeepAlivePeriod:      15 * time.Second,
			},
			Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, qCfg *quic.Config) (*quic.Conn, error) {
				if len(u.BootstrapIPs) > 0 {
					port := bootstrapDialPort(addr)
					var lastErr error
					for _, ip := range u.BootstrapIPs {
						if conn, dErr := u.dialQUIC(ctx, net.JoinHostPort(ip, port), tlsCfg, qCfg); dErr == nil {
							return conn, nil
						} else {
							lastErr = dErr
						}
					}
					return nil, fmt.Errorf("doh3: all bootstrap IPs failed for %s: %w", addr, lastErr)
				}
				return u.dialQUIC(ctx, addr, tlsCfg, qCfg)
			},
		},
	}
}

func ParseUpstream(raw string, bootstrapNodes []*Upstream) (*Upstream, error) {
	return parseUpstream(raw, bootstrapNodes, int32(max(cfg.Server.DoH3FallbackThreshold, 0)))
}

func parseUpstream(raw string, bootstrapNodes []*Upstream, doh3Thresh int32) (*Upstream, error) {
	u := &Upstream{DoH3FallbackThreshold: doh3Thresh}
	urlPart, bootPart, hasBoot := strings.Cut(raw, "#")

	var echBase64, echDomain string
	if baseURL, rawQuery, hasQ := strings.Cut(urlPart, "?"); hasQ {
		var keptParams []string
		for _, param := range strings.Split(rawQuery, "&") {
			switch {
			case strings.HasPrefix(param, "echdomain="):
				echDomain = strings.TrimSpace(param[len("echdomain="):])
			case strings.HasPrefix(param, "ech="):
				echBase64 = strings.TrimSpace(param[len("ech="):])
			case param != "":
				keptParams = append(keptParams, param)
			}
		}
		if len(keptParams) > 0 {
			urlPart = baseURL + "?" + strings.Join(keptParams, "&")
		} else {
			urlPart = baseURL
		}
	}

	u.echDomain = echDomain
	useECH := cmp.Or(cfg.Server.UseUpstreamECH, "disable")

	if echBase64 != "" {
		if useECH == "disable" {
			if logTLS {
				log.Printf("[TLS] [ECH] Upstream %s: ECH is explicitly disabled globally ('use_upstream_ech: disable'), ignoring manual URL config", urlPart)
			}
		} else {
			decoded, err := decodeBase64Flex(echBase64)
			if err == nil && len(decoded) > 0 {
				if cfgs, cfgErr := extractECHConfigs(decoded); cfgErr == nil && len(cfgs) > 0 {
					u.ECHConfigList = decoded
					if logTLS {
						log.Printf("[TLS] [ECH] Upstream %s: Loaded manual ECH config via URL parameter (%d bytes)", urlPart, len(decoded))
					}
				} else if useECH == "strict" {
					return nil, fmt.Errorf("upstream %s: malformed manual ECHConfigList: %v", urlPart, cfgErr)
				} else if logTLS || logSystem {
					log.Printf("[TLS] [ECH] Upstream %s: WARNING - Malformed manual ECHConfigList ignored: %v", urlPart, cfgErr)
				}
			} else if useECH == "strict" {
				return nil, fmt.Errorf("upstream %s: invalid manual ECH base64 string: %v", urlPart, err)
			} else if logTLS || logSystem {
				log.Printf("[TLS] [ECH] Upstream %s: WARNING - Invalid manual ECH base64 string: %v", urlPart, err)
			}
		}
	}

	if hasBoot && bootPart != "" {
		for _, rip := range strings.Split(bootPart, ",") {
			rip = strings.TrimSpace(rip)
			if addr, err := netip.ParseAddr(rip); err == nil {
				if addrMatchesIPVersion(addr) {
					u.BootstrapIPs = append(u.BootstrapIPs, addr.Unmap().String())
				}
			} else if rip != "" && logSystem {
				log.Printf("[WARN] Invalid bootstrap IP %q ignored for upstream %s", rip, urlPart)
			}
		}
	}

	u.hasClientNameTemplate = strings.Contains(urlPart, "{client-name}")

	scheme, afterScheme, hasScheme := strings.Cut(urlPart, "://")
	if !hasScheme {
		return nil, fmt.Errorf("unsupported upstream scheme in %q", raw)
	}
	switch scheme {
	case "udp", "tcp", "doq":
		u.Proto, u.RawURL = scheme, afterScheme
	case "dot", "tls":
		u.Proto, u.RawURL = "dot", afterScheme
	case "doh", "https":
		u.Proto = "doh"
		afterScheme, u.useGET = stripMethodModifier(afterScheme)
		u.RawURL = stripDefaultHTTPSPort("https://" + afterScheme)
		u.dohAvailable.Store(true)
	case "doh3":
		u.Proto = "doh3"
		afterScheme, u.useGET = stripMethodModifier(afterScheme)
		u.RawURL = stripDefaultHTTPSPort("https://" + afterScheme)
	default:
		return nil, fmt.Errorf("unsupported upstream scheme in %q", raw)
	}

	var resolveHost string
	switch u.Proto {
	case "udp", "tcp", "dot", "doq":
		host, port := parseHostPort(u.RawURL, u.Proto)
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
		if addr, isIP, err := validateUpstreamIPHost(host); err != nil {
			return nil, err
		} else if isIP {
			host = addr.String()
		} else {
			u.dialHost = host
			resolveHost = strings.ReplaceAll(host, "{client-name}", "bootstrap")
		}
		if len(u.BootstrapIPs) > 0 {
			u.dialAddrs = make([]string, len(u.BootstrapIPs))
			for i, ip := range u.BootstrapIPs {
				u.dialAddrs[i] = net.JoinHostPort(ip, port)
			}
		} else {
			u.dialAddrs = []string{net.JoinHostPort(host, port)}
		}

	case "doh", "doh3":
		rest, _, _ := strings.Cut(strings.TrimPrefix(u.RawURL, "https://"), "/")
		rest, _, _ = strings.Cut(rest, "?")
		if h, _, err := net.SplitHostPort(rest); err == nil {
			rest = h
		} else {
			rest = strings.TrimPrefix(strings.TrimSuffix(rest, "]"), "[")
		}
		if addr, isIP, err := validateUpstreamIPHost(rest); err != nil {
			return nil, err
		} else if isIP {
			if len(u.BootstrapIPs) == 0 {
				u.BootstrapIPs = []string{addr.String()}
			}
		} else {
			resolveHost = strings.ReplaceAll(rest, "{client-name}", "bootstrap")
		}
	}

	hasDirectIPs := len(u.BootstrapIPs) > 0 || resolveHost == ""
	hasDiscoveryTarget := resolveHost != "" || u.echDomain != ""
	logTarget := cmp.Or(resolveHost, u.echDomain, u.RawURL)

	var hintedIPs []string
	var nativeH3, nativeH2 bool
	isEncrypted := u.isEncrypted()

	needsDiscovery := func() bool {
		needECH := (useECH == "try" || useECH == "strict") && len(u.ECHConfigList) == 0
		needH3 := u.Proto == "doh" && cfg.Server.UpgradeDoH3 && !nativeH3 && !u.h3Upgraded.Load()
		needH2 := u.Proto == "doh3" && !nativeH2 && !u.dohAvailable.Load()
		return needECH || needH3 || needH2
	}

	absorbDiscovery := func(echBytes []byte, h3Supported, h2Supported bool, echLogFmt string) {
		if len(echBytes) > 0 && len(u.ECHConfigList) == 0 && useECH != "disable" {
			u.ECHConfigList = echBytes
			if logDDR {
				log.Printf(echLogFmt, logTarget, len(echBytes))
			}
		}
		nativeH3 = nativeH3 || h3Supported
		nativeH2 = nativeH2 || h2Supported
	}

	if hasDirectIPs && isEncrypted && hasDiscoveryTarget && needsDiscovery() {
		if logDDR {
			log.Printf("[DDR] Upstream %s: Direct IP(s) available — probing upstream directly first via %s (no ECH)...", logTarget, u.Proto)
		}
		echBytes, h3Sup, h2Sup := fetchDDRParams(u, resolveHost, u.echDomain)
		absorbDiscovery(echBytes, h3Sup, h2Sup, "[DDR] Upstream %s: Successfully secured ECH config (%d bytes) directly from upstream")
	}

	if isEncrypted && hasDiscoveryTarget && len(bootstrapNodes) > 0 && (!hasDirectIPs || needsDiscovery()) {
		if logDDR {
			log.Printf("[DDR] Upstream %s: Querying bootstrap servers for ECH, IP hints, and ALPN...", logTarget)
		}
		echConfig, hIPs, h3Sup, h2Sup := bootstrapResolveECH(resolveHost, u.echDomain, bootstrapNodes)
		absorbDiscovery(echConfig, h3Sup, h2Sup, "[DDR] Upstream %s: Extracted ECH config (%d bytes) via bootstrap HTTPS record")
		if !hasDirectIPs && len(hIPs) > 0 {
			hintedIPs = hIPs
			if logDDR {
				log.Printf("[DDR] Upstream %s: Discovered %d IP hint(s) via HTTPS/SVCB record: %v", logTarget, len(hIPs), hIPs)
			}
		}
	}

	if !hasDirectIPs && resolveHost != "" {
		ips := hintedIPs
		if len(ips) == 0 && len(bootstrapNodes) > 0 {
			ips = bootstrapResolve(resolveHost, bootstrapNodes)
		}

		if len(ips) > 0 {
			u.BootstrapIPs = ips
			if len(hintedIPs) == 0 && logSystem {
				log.Printf("[INIT] Bootstrap: %s -> %v", resolveHost, ips)
			}
			if u.dialHost != "" {
				_, port := parseHostPort(u.RawURL, u.Proto)
				u.dialAddrs = make([]string, len(ips))
				for i, ip := range ips {
					u.dialAddrs[i] = net.JoinHostPort(ip, port)
				}
			}
		} else {
			if u.dialHost != "" && strings.Contains(u.dialHost, "{client-name}") {
				_, port := parseHostPort(u.RawURL, u.Proto)
				u.dialAddrs = []string{net.JoinHostPort(resolveHost, port)}
			}
			if logSystem {
				log.Printf("[WARN] Bootstrap: could not resolve %s — OS resolver will be used at dial time", resolveHost)
			}
		}
	}

	if !hasDirectIPs && isEncrypted && hasDiscoveryTarget && needsDiscovery() && (len(u.dialAddrs) > 0 || len(u.BootstrapIPs) > 0) {
		echBytes, h3Sup, h2Sup := fetchDDRParams(u, resolveHost, u.echDomain)
		absorbDiscovery(echBytes, h3Sup, h2Sup, "[DDR] Upstream %s: Successfully secured ECH config (%d bytes)")
	}

	if u.Proto == "doh" && cfg.Server.UpgradeDoH3 && nativeH3 && !u.h3Upgraded.Load() {
		u.h3Upgraded.Store(true)
		if logTLS {
			log.Printf("[TLS] [UPGRADE] Upstream %s: Proactively upgraded DoH to DoH3 (QUIC) based on SVCB/HTTPS ALPN discovery natively.", logTarget)
		}
	}
	if u.Proto == "doh3" && nativeH2 {
		u.dohAvailable.Store(true)
		if logTLS {
			log.Printf("[TLS] [DOWNGRADE] Upstream %s: Verified standard DoH (HTTP/2) availability on same server via SVCB/HTTPS ALPN.", logTarget)
		}
	}

	if useECH == "strict" && len(u.ECHConfigList) == 0 && isEncrypted {
		return nil, fmt.Errorf("upstream %s: strict ECH enforced but no ECH config could be discovered", u.RawURL)
	}

	hasECH := len(u.ECHConfigList) > 0
	if hasECH && logTLS {
		log.Printf("[TLS] [ECH] Upstream %s: TLS Transport strictly enforcing Encrypted Client Hello (Requires TLS 1.3+)", logTarget)
	}
	tryECH := hasECH && useECH == "try"

	switch u.Proto {
	case "udp":
		u.udpClient = &dns.Client{Net: "udp", Timeout: 3 * time.Second}
		u.streamConns = make(map[string][]*streamConnEntry)
		var cookieBytes [8]byte
		_, _ = rand.Read(cookieBytes[:])
		u.clientCookieHex = hex.EncodeToString(cookieBytes[:])
	case "tcp":
		u.streamConns = make(map[string][]*streamConnEntry)
	case "dot":
		u.streamConns = make(map[string][]*streamConnEntry)
		u.baseTLSConf = newProtoTLSConfig("dot", u.ECHConfigList)
		if tryECH {
			u.baseTLSConfNoECH = newProtoTLSConfig("dot", nil)
		}
	case "doh":
		u.h2Client = newDoHHTTP2Client(u, u.ECHConfigList)
		if tryECH {
			u.h2ClientNoECH = newDoHHTTP2Client(u, nil)
		}
		if cfg.Server.UpgradeDoH3 {
			u.h3Client = newDoHHTTP3Client(u, u.ECHConfigList)
			if tryECH {
				u.h3ClientNoECH = newDoHHTTP3Client(u, nil)
			}
		}
	case "doh3":
		u.h2Client = newDoHHTTP2Client(u, u.ECHConfigList)
		u.h3Client = newDoHHTTP3Client(u, u.ECHConfigList)
		if tryECH {
			u.h2ClientNoECH = newDoHHTTP2Client(u, nil)
			u.h3ClientNoECH = newDoHHTTP3Client(u, nil)
		}
	case "doq":
		u.doqConns = make(map[string]*doqConnEntry)
		u.baseTLSConf = newProtoTLSConfig("doq", u.ECHConfigList)
		if tryECH {
			u.baseTLSConfNoECH = newProtoTLSConfig("doq", nil)
		}
	}

	return u, nil
}

// ---------------------------------------------------------------------------
// Upstream Group Initialization (merged from init_upstreams.go)
// ---------------------------------------------------------------------------

func initUpstreams() {
	routeUpstreams = make(map[string]*UpstreamGroup, len(cfg.Upstreams))

	globalStrategy := cmp.Or(cfg.Server.UpstreamSelection, "stagger")
	maxSecureUpstreams := cfg.Server.MaxSecureUpstreams
	if maxSecureUpstreams <= 0 {
		maxSecureUpstreams = 5
	}

	upstreamInitSem := make(chan struct{}, maxConcurrentUpstreamInit)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for groupName, ugc := range cfg.Upstreams {
		wg.Add(1)
		go func(gName string, gConf UpstreamGroupConfig) {
			defer wg.Done()

			grpECSAction := cmp.Or(strings.ToLower(gConf.ECS.Action), cfg.Server.ECS.Action)
			grpECSV4 := gConf.ECS.IPv4Mask
			if grpECSV4 <= 0 || grpECSV4 > 32 {
				grpECSV4 = cfg.Server.ECS.IPv4Mask
			}
			grpECSV6 := gConf.ECS.IPv6Mask
			if grpECSV6 <= 0 || grpECSV6 > 128 {
				grpECSV6 = cfg.Server.ECS.IPv6Mask
			}

			grpDNS0x20 := boolOr(gConf.DNS0x20, cfg.Server.DNS0x20)
			grpDNSCookies := boolOr(gConf.DNSCookies, cfg.Server.DNSCookies)
			grpRequireAD := boolOr(gConf.RequireDNSSECAD, cfg.Server.RequireDNSSECAD)
			grpDoH3Thresh := cfg.Server.DoH3FallbackThreshold
			if gConf.DoH3FallbackThreshold != nil {
				grpDoH3Thresh = *gConf.DoH3FallbackThreshold
			}
			grpDoH3Thresh = max(grpDoH3Thresh, 0)

			var serverWg sync.WaitGroup
			parsedServers := make([]*Upstream, len(gConf.Servers))

			for i, rawURL := range gConf.Servers {
				serverWg.Add(1)
				go func(idx int, url string) {
					defer serverWg.Done()

					upstreamInitSem <- struct{}{}
					defer func() { <-upstreamInitSem }()

					u, err := parseUpstream(url, globalBootstrapServers, int32(grpDoH3Thresh))
					if err != nil {
						if logSystem {
							log.Printf("[WARN] Failed to parse upstream %q in group %q: %v", url, gName, err)
						}
						return
					}
					u.ECSAction, u.ECSV4Mask, u.ECSV6Mask = grpECSAction, grpECSV4, grpECSV6
					u.DNS0x20 = grpDNS0x20
					u.DNSCookies = grpDNSCookies
					u.RequireDNSSECAD = grpRequireAD
					parsedServers[idx] = u
				}(i, rawURL)
			}
			serverWg.Wait()

			ups := make([]*Upstream, 0, len(parsedServers))
			uniqueEndpoints := make(map[string]struct{}, len(parsedServers))
			hasGrpClientName := false

			for i, u := range parsedServers {
				if u == nil {
					continue
				}
				ups = append(ups, u)
				if strings.Contains(gConf.Servers[i], "{client-name}") {
					hasGrpClientName = true
				}
				for _, ip := range u.BootstrapIPs {
					uniqueEndpoints[ip] = struct{}{}
				}
				for _, dialAddr := range u.dialAddrs {
					if host, _, err := net.SplitHostPort(dialAddr); err == nil {
						uniqueEndpoints[host] = struct{}{}
					} else {
						uniqueEndpoints[dialAddr] = struct{}{}
					}
				}
			}

			strategy := cmp.Or(strings.ToLower(gConf.Strategy), globalStrategy)
			if len(uniqueEndpoints) <= 1 && strategy != "stagger" {
				strategy = "stagger"
			}
			pref := cmp.Or(strings.ToLower(gConf.Preference), "fastest")
			mode := cmp.Or(strings.ToLower(gConf.Mode), "loose")

			mu.Lock()
			routeUpstreams[gName] = &UpstreamGroup{
				Name:                  gName,
				Strategy:              strategy,
				Preference:            pref,
				Mode:                  mode,
				IgnoreQnameLabels:     gConf.IgnoreQnameLabels,
				DNS0x20:               grpDNS0x20,
				DNSCookies:            grpDNSCookies,
				RequireDNSSECAD:       grpRequireAD,
				DoH3FallbackThreshold: grpDoH3Thresh,
				ECSAction:             grpECSAction,
				ECSV4Mask:             grpECSV4,
				ECSV6Mask:             grpECSV6,
				HasClientName:         hasGrpClientName,
				MaxSecureUpstreams:    maxSecureUpstreams,
				Servers:               ups,
			}
			if logSystem {
				log.Printf("[INIT] Upstream group %q: %d server(s), strategy: %s (pref: %s, mode: %s, ignore_labels: %v, ecs: %s, isolated_cache: %v, max_secure_upstreams: %d, 0x20: %v, cookies: %v, require_ad: %v, doh3_fallback_threshold: %d)",
					gName, len(ups), strategy, pref, mode, gConf.IgnoreQnameLabels, grpECSAction, hasGrpClientName, maxSecureUpstreams, grpDNS0x20, grpDNSCookies, grpRequireAD, grpDoH3Thresh)
			}
			mu.Unlock()
		}(groupName, ugc)
	}

	wg.Wait()
}
