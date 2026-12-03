/*
File:    globals.go
Version: 2.0.0
Last Updated: 03-Dec-2026 09:27 CET
Description:
  Package-level runtime state, ACL helpers, background ticker runner, domain
  suffix matcher, and core global subsystem initializers for sdproxy.

Changes:
  2.0.0  - [CONSOLIDATE/OPTIMIZE] Merged `init_core.go` and `parseACL` into
           `globals.go` (retiring `init_core.go`), delegated `readConfigListFile`
           to shared `scanCleanLines` (eliminating duplicate scanner code),
           included `cfg.Groups` upstreams in `initRouteIndex`, deduplicated
           `rec.IPs` in `initRRs`, and sorted `probeTargets` in
           `initProximityAddrs` for deterministic startup logs.
  1.50.0 - [OPTIMIZE/PERF] Replaced `atomic.Value` boxing structs with
           `atomic.Pointer` globals.
  1.49.0 - [OPTIMIZE/DEDUP] Added `boolOr`, `startTicker`, and `inDomainSet`.
  1.48.0 - [OPTIMIZE/DEDUP] Replaced 28 individual client-route globals with
           unified `clientRoutes`, and added `inPrefixes` and `checkACL`.
  1.47.0 - [CLEANUP] Removed unused `routeIdxLocal` variable.
  1.46.0 - [FEAT] Added `hasIDNHomograph` feature-presence flag.
  1.45.0 - [FEAT] Added `hasRFCCompliance` feature-presence flag.
  1.44.0 - [FEAT] Added `proximityRefV4` and `proximityRefV6` slices.
  1.43.0 - [FEAT] Added `logSimple` global boolean flag.
  1.42.0 - [FEAT] Added `hasParked` feature-presence flag.
*/

package main

import (
	"cmp"
	"encoding/binary"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const maxRemoteListBytes = 10 * 1024 * 1024

func historyDir() string { return cfg.WebUI.HistoryDir }

func retentionHours() int {
	if cfg.WebUI.HistoryRetentionHours > 0 {
		return cfg.WebUI.HistoryRetentionHours
	}
	return 24
}

func boolOr(p *bool, def bool) bool {
	if p != nil {
		return *p
	}
	return def
}

// startTicker runs fn periodically until shutdownCh closes.
func startTicker(interval time.Duration, fn func()) {
	if interval <= 0 {
		return
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				fn()
			case <-shutdownCh:
				return
			}
		}
	}()
}

// inDomainSet walks label boundaries of domain against set with zero allocations.
func inDomainSet(domain string, set map[string]bool) bool {
	if len(set) == 0 || domain == "" {
		return false
	}
	for search := domain; ; {
		if set[search] {
			return true
		}
		idx := strings.IndexByte(search, '.')
		if idx < 0 {
			return false
		}
		search = search[idx+1:]
	}
}

const (
	BlockActionNull = iota
	BlockActionDrop
	BlockActionIP
	BlockActionLog
	BlockActionRcode
)

var (
	globalBlockAction int
	globalBlockRcode  int
	globalBlockIPv4   []net.IP
	globalBlockIPv6   []net.IP
)

var (
	clientRoutes     clientRouteTable
	clientNameRoutes map[string]ParsedRoute
	domainRoutes     map[string]domainRouteEntry
	routeUpstreams   map[string]*UpstreamGroup
)

var (
	proximityRefV4 []uint32
	proximityRefV6 [][2]uint64
)

type spoofRecord struct {
	IPs   []netip.Addr
	CNAME string
}

type spoofRegexRecord struct {
	raw string
	re  *regexp.Regexp
	rec spoofRecord
}

var (
	globalRRs       map[string]spoofRecord
	globalRRRegexes []spoofRegexRecord
	groupRRs        map[string]map[string]spoofRecord
	groupRRRegexes  map[string][]spoofRegexRecord
	hasRRs          bool
)

var (
	ddrHostnames       map[string]bool
	ddrHostnamesList   []string
	ddrIPv4            []net.IP
	ddrIPv6            []net.IP
	ddrDoHPort         uint16 = 443
	ddrDoTPort         uint16 = 853
	ddrDoQPort         uint16 = 853
	ddrECHConfig       []byte
	tlsAuthorizedNames []string
)

type dpCidrEntry struct {
	prefix netip.Prefix
	action int
}

type dpRegexEntry struct {
	raw    string
	re     *regexp.Regexp
	action int
}

var (
	rtypePolicy           map[uint16]int
	domainPolicySnap      atomic.Pointer[map[string]int]
	domainPolicyCIDRSnap  atomic.Pointer[[]dpCidrEntry]
	domainPolicyRegexSnap atomic.Pointer[[]dpRegexEntry]
)

const (
	PolicyActionDrop  = -1
	PolicyActionBlock = -2
)

var (
	routeIdxByName  map[string]uint16
	routeIdxDefault uint16
)

var (
	dnsACLAllow []netip.Prefix
	dnsACLDeny  []netip.Prefix
	hasDNSACL   bool

	webUIACLAllow []netip.Prefix
	webUIACLDeny  []netip.Prefix
	hasWebUIACL   bool

	trustedProxies []netip.Prefix
)

func parseACL(entries []string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, s := range entries {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.IndexByte(s, '/') < 0 {
			if addr, err := netip.ParseAddr(s); err == nil {
				addr = addr.Unmap().WithZone("")
				bits := 128
				if addr.Is4() {
					bits = 32
				}
				prefixes = append(prefixes, netip.PrefixFrom(addr, bits))
				continue
			}
		}
		if prefix, err := ParsePrefixUnmapped(s); err == nil {
			prefixes = append(prefixes, prefix.Masked())
		} else if logSystem {
			log.Printf("[WARN] Invalid ACL entry %q: %v", s, err)
		}
	}
	return prefixes
}

func inPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func checkACL(addr netip.Addr, allow, deny []netip.Prefix) bool {
	if inPrefixes(addr, deny) {
		return false
	}
	return len(allow) == 0 || inPrefixes(addr, allow)
}

func isTrustedProxy(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if len(trustedProxies) == 0 {
		return addr.IsLoopback()
	}
	return inPrefixes(addr, trustedProxies)
}

var (
	hasMACRoutes        bool
	hasMACWildRoutes    bool
	hasClientNameRoutes bool
	hasDomainRoutes     bool
	hasRtypePolicy      bool
	hasDomainPolicy     atomic.Bool
	blockUnknownQtypes  bool

	hasRateLimit               bool
	hasRebindingProtection     bool
	searchDomainLeakPrevention bool
	hasDGA                     bool
	hasExfiltration            bool
	hasSubdomainLimit          bool
	hasForSale                 bool
	hasParked                  bool
	hasRFCCompliance           bool
	hasIDNHomograph            bool

	forceRefreshStartup     bool
	catMapInitialized       atomic.Bool
	autoEnabledFlattenCNAME bool

	logSimple     bool
	logQueries    bool
	logASNDetails bool
	logStrategy   bool
	logParental   bool
	logIdentity   bool
	logCaching    bool
	logDDR        bool
	logTLS        bool
	logSystem     bool
	logWebUI      bool
	logRouting    bool

	syntheticTTL     uint32
	ipVersionSupport string
)

var obsoleteQtypes = map[uint16]string{
	3: "MD", 4: "MF", 7: "MB", 8: "MG", 9: "MR", 10: "NULL",
	11: "WKS", 14: "MINFO", 19: "X25", 20: "ISDN", 21: "RT",
	22: "NSAP", 23: "NSAP-PTR", 24: "SIG", 25: "KEY", 26: "PX",
	27: "GPOS", 30: "NXT", 31: "EID", 32: "NIMLOC", 34: "ATMA",
	38: "A6", 40: "SINK", 99: "SPF", 100: "UINFO", 101: "UID",
	102: "GID", 103: "UNSPEC", 253: "MAILB", 254: "MAILA",
}

var globalBootstrapServers []*Upstream

var untriggerLogTimers sync.Map

var (
	smallBufPool = sync.Pool{New: func() any { b := make([]byte, 4096); return &b }}
	largeBufPool = sync.Pool{New: func() any { b := make([]byte, 65536); return &b }}
)

// ---------------------------------------------------------------------------
// Core Global Initializers (merged from init_core.go)
// ---------------------------------------------------------------------------

func readConfigListFile(filePath string) ([]string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return scanCleanLines(f)
}

func parseCanonIPs(entries []string) (v4s, v6s []net.IP) {
	for _, s := range entries {
		addr, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() {
			v4s = append(v4s, net.IP(addr.AsSlice()))
		} else if addr.Is6() {
			v6s = append(v6s, net.IP(addr.AsSlice()))
		}
	}
	return v4s, v6s
}

func initBlockAction() {
	globalBlockIPv4, globalBlockIPv6 = nil, nil

	action := cmp.Or(strings.ToUpper(strings.TrimSpace(cfg.Server.BlockAction)), "NULL")
	switch action {
	case "NULL":
		globalBlockAction = BlockActionNull
	case "DROP":
		globalBlockAction = BlockActionDrop
	case "LOG":
		globalBlockAction = BlockActionLog
	case "IP":
		globalBlockAction = BlockActionIP
		globalBlockIPv4, globalBlockIPv6 = parseCanonIPs(cfg.Server.BlockIPs)
		if len(globalBlockIPv4) == 0 && len(globalBlockIPv6) == 0 {
			globalBlockAction = BlockActionNull
		}
	default:
		if rcode, ok := dns.StringToRcode[action]; ok {
			globalBlockAction = BlockActionRcode
			globalBlockRcode = rcode
		} else {
			globalBlockAction = BlockActionNull
		}
	}
	if logSystem {
		log.Printf("[INIT] Global Block Action: %s", action)
	}
}

func initDGA() {
	if !cfg.Server.DGA.Enabled {
		return
	}
	hasDGA = true
	if cfg.Server.DGA.Threshold <= 0 {
		cfg.Server.DGA.Threshold = 80.0
	}
	cfg.Server.DGA.Action = cmp.Or(cfg.Server.DGA.Action, "BLOCK")
	if logSystem {
		log.Printf("[INIT] DGA ML Detection enabled (Threshold: %.1f, Action: %s)", cfg.Server.DGA.Threshold, cfg.Server.DGA.Action)
	}
}

func initRouteIndex() {
	routeIdxByName = make(map[string]uint16, len(cfg.Upstreams)+4)

	var names []string
	addName := func(name string) {
		if name != "" {
			names = append(names, name)
		}
	}

	for groupName := range routeUpstreams {
		addName(groupName)
	}
	for _, dr := range domainRoutes {
		addName(dr.upstream)
	}
	for _, grp := range cfg.Groups {
		addName(grp.Upstream)
	}
	clientRoutes.collectUpstreams(addName)

	slices.Sort(names)
	names = slices.Compact(names)

	nextIdx := uint16(1)
	for _, name := range names {
		if nextIdx == 65535 {
			log.Fatalf("[FATAL] Maximum number of isolated routing groups (65535) exceeded.")
		}
		routeIdxByName[name] = nextIdx
		nextIdx++
	}

	routeIdxDefault = routeIdxByName["default"]
}

func initRRs() {
	globalRRs = make(map[string]spoofRecord)
	globalRRRegexes = nil
	groupRRs = make(map[string]map[string]spoofRecord)
	groupRRRegexes = make(map[string][]spoofRegexRecord)

	parseRRMap := func(source map[string]any, dest map[string]spoofRecord) []spoofRegexRecord {
		var regexes []spoofRegexRecord
		seenRegex := make(map[string]int)

		for _, k := range slices.Sorted(maps.Keys(source)) {
			var rec spoofRecord
			switch val := source[k].(type) {
			case string:
				s := strings.TrimSpace(val)
				if ip, err := netip.ParseAddr(s); err == nil {
					rec.IPs = []netip.Addr{ip.Unmap().WithZone("")}
				} else {
					rec.CNAME = lowerTrimDot(s)
				}
			case []any:
				for _, item := range val {
					if str, ok := item.(string); ok {
						if ip, err := netip.ParseAddr(strings.TrimSpace(str)); err == nil {
							u := ip.Unmap().WithZone("")
							if !slices.Contains(rec.IPs, u) {
								rec.IPs = append(rec.IPs, u)
							}
						}
					}
				}
			}

			if rec.CNAME == "" && len(rec.IPs) == 0 {
				if logSystem || logRouting {
					log.Printf("[WARN] rrs: entry %q has no valid IP or CNAME target — skipped", k)
				}
				continue
			}

			for _, tok := range splitDomainPolicyKeys(k) {
				if isRegexKey(tok) {
					re, err := compileDomainRegex(tok)
					if err != nil {
						log.Fatalf("[FATAL] rrs: %v", err)
					}
					if idx, exists := seenRegex[tok]; exists {
						regexes[idx].rec = rec
					} else {
						seenRegex[tok] = len(regexes)
						regexes = append(regexes, spoofRegexRecord{raw: tok, re: re, rec: rec})
					}
					continue
				}
				if domain := lowerTrimDot(tok); domain != "" {
					dest[domain] = rec
				}
			}
		}
		return regexes
	}

	globalRRRegexes = parseRRMap(cfg.RRs, globalRRs)
	hasGroupRRs := false
	for grpName, grpCfg := range cfg.Groups {
		if len(grpCfg.RRs) > 0 {
			gm := make(map[string]spoofRecord)
			gr := parseRRMap(grpCfg.RRs, gm)
			if len(gm) > 0 {
				groupRRs[grpName] = gm
				hasGroupRRs = true
			}
			if len(gr) > 0 {
				groupRRRegexes[grpName] = gr
				hasGroupRRs = true
			}
		}
	}
	hasRRs = len(globalRRs) > 0 || len(globalRRRegexes) > 0 || hasGroupRRs
}

func pickDDRPort(addrs []string, defaultPort uint16) uint16 {
	active := filterListeners(addrs)
	if len(active) == 0 {
		return 0
	}
	var fallback uint16
	for _, addr := range active {
		p := extractPort(addr, defaultPort)
		fallback = cmp.Or(fallback, p)
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return p
		}
		if a, pErr := netip.ParseAddr(host); pErr == nil && a.Unmap().IsLoopback() {
			continue
		}
		return p
	}
	return fallback
}

func initDDR() {
	ddrECHConfig = nil
	if cfg.Server.ECHConfigList != "" {
		if b, err := os.ReadFile(cfg.Server.ECHConfigList); err == nil {
			ddrECHConfig = b
		}
	}
	if !cfg.Server.DDR.Enabled {
		return
	}

	ddrHostnames = make(map[string]bool)
	ddrHostnamesList, ddrIPv4, ddrIPv6 = nil, nil, nil

	source := cmp.Or(cfg.Server.DDR.HostnameSource, "strict")
	var raw []string
	if source == "strict" || source == "both" {
		raw = append(raw, cfg.Server.DDR.Hostnames...)
	}
	if source == "tls" || source == "both" {
		raw = append(raw, tlsAuthorizedNames...)
	}
	for _, h := range raw {
		clean := lowerTrimDot(strings.TrimSpace(h))
		if isValidNonIPHostname(clean, dns.TypeA) && !ddrHostnames[clean] {
			ddrHostnames[clean] = true
			ddrHostnamesList = append(ddrHostnamesList, clean)
		}
	}
	if ipVersionSupport != "ipv6" {
		ddrIPv4, _ = parseCanonIPs(cfg.Server.DDR.IPv4)
	}
	if ipVersionSupport != "ipv4" {
		_, ddrIPv6 = parseCanonIPs(cfg.Server.DDR.IPv6)
	}
	ddrDoHPort = pickDDRPort(cfg.Server.ListenDoH, 443)
	ddrDoTPort = pickDDRPort(cfg.Server.ListenDoT, 853)
	ddrDoQPort = pickDDRPort(cfg.Server.ListenDoQ, 853)
}

func initProximityAddrs() {
	if cfg.Cache.AnswerSort != "proximity" {
		proximityRefV4, proximityRefV6 = nil, nil
		return
	}

	seen := make(map[netip.Addr]struct{})
	var v4s []uint32
	var v6s [][2]uint64
	var logList []string

	addAddr := func(addr netip.Addr) {
		if !addr.IsValid() {
			return
		}
		addr = addr.Unmap().WithZone("")
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || !addrMatchesIPVersion(addr) {
			return
		}
		if _, exists := seen[addr]; exists {
			return
		}
		seen[addr] = struct{}{}
		logList = append(logList, addr.String())

		if addr.Is4() {
			b := addr.As4()
			v4s = append(v4s, binary.BigEndian.Uint32(b[:]))
		} else if addr.Is6() {
			b := addr.As16()
			v6s = append(v6s, [2]uint64{
				binary.BigEndian.Uint64(b[0:8]),
				binary.BigEndian.Uint64(b[8:16]),
			})
		}
	}

	addAddrStr := func(s string) bool {
		s = strings.TrimSpace(s)
		if s == "" {
			return false
		}
		host := s
		if h, _, err := net.SplitHostPort(s); err == nil {
			host = h
		}
		if host == "" {
			return true
		}
		if a, err := netip.ParseAddr(host); err == nil {
			a = a.Unmap().WithZone("")
			if a.IsUnspecified() {
				return true
			}
			addAddr(a)
		}
		return false
	}

	hasWildcardListener := false
	for _, list := range [5][]string{
		cfg.Server.ListenUDP, cfg.Server.ListenTCP, cfg.Server.ListenDoT, cfg.Server.ListenDoH, cfg.Server.ListenDoQ,
	} {
		for _, raw := range filterListeners(list) {
			if addAddrStr(raw) {
				hasWildcardListener = true
			}
		}
	}

	for _, s := range cfg.Server.DDR.IPv4 {
		addAddrStr(s)
	}
	for _, s := range cfg.Server.DDR.IPv6 {
		addAddrStr(s)
	}

	probeTargets := make(map[string]struct{})
	addProbeTargets := func(ups []*Upstream) {
		for _, u := range ups {
			if u == nil {
				continue
			}
			for _, list := range [2][]string{u.dialAddrs, u.BootstrapIPs} {
				for _, raw := range list {
					raw = strings.TrimSpace(raw)
					if raw == "" {
						continue
					}
					host, port, err := net.SplitHostPort(raw)
					if err != nil {
						host, port = raw, "53"
					}
					if a, err := netip.ParseAddr(host); err == nil {
						a = a.Unmap().WithZone("")
						if a.IsValid() && !a.IsUnspecified() {
							probeTargets[net.JoinHostPort(a.String(), port)] = struct{}{}
						}
					}
				}
			}
		}
	}

	for _, grp := range routeUpstreams {
		if grp != nil {
			addProbeTargets(grp.Servers)
		}
	}
	addProbeTargets(globalBootstrapServers)

	for _, target := range slices.Sorted(maps.Keys(probeTargets)) {
		conn, err := net.Dial("udp", target)
		if err != nil {
			continue
		}
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
			if a, ok := netip.AddrFromSlice(ua.IP); ok {
				addAddr(a)
			}
		} else {
			addAddrStr(conn.LocalAddr().String())
		}
		_ = conn.Close()
	}

	if hasWildcardListener || len(seen) == 0 {
		if ifAddrs, err := net.InterfaceAddrs(); err == nil {
			for _, ifa := range ifAddrs {
				var ip net.IP
				switch v := ifa.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if a, ok := netip.AddrFromSlice(ip); ok {
					a = a.Unmap().WithZone("")
					if !a.IsLoopback() || len(seen) == 0 {
						addAddr(a)
					}
				}
			}
		}
	}

	proximityRefV4, proximityRefV6 = v4s, v6s

	if logCaching || logSystem {
		log.Printf("[CACHE] Proximity answer sorting reference IPs (%d IPv4, %d IPv6): %s",
			len(v4s), len(v6s), strings.Join(logList, ", "))
	}
}
