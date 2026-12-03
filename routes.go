/*
File:    routes.go
Version: 2.4.0
Last Updated: 03-Dec-2026 10:57 CET
Description:
  Unified client/domain route key parser, deterministic route compiler,
  precedence matcher, and per-query routing stage for sdproxy.

Changes:
  2.4.0  - [SECURITY/FIX] Rejected all-zero MAC route keys (`00:00:00:00:00:00`
           and `mac:00:00:00:00:00:00`), and prevented malformed IPv4/IPv6/MAC
           literals, unknown `prefix:` tokens, and wildcards from silently
           falling through to `rkClientName` in `parseRouteKey`.
  2.3.1  - [FIX] Scoped `cc:` country-code classification in `parseRouteKey` to
           single-colon tokens (`strings.IndexByte(key[3:], ':') < 0`) so MAC
           addresses (`cc:dd:ee:ff:00:11`), MAC globs (`cc:??:??:??:??:??`), and
           IPv6 literals/prefixes starting with `cc:` are not rejected as
           invalid country codes.
  2.3.0  - [CONSOLIDATE/PERF] Merged `init_routing.go` and `process_routing.go`
           into `routes.go`, unified key switches into `parseRouteKey`, and
           switched `ip` and `ecsIP` tables to `map[netip.Addr]`.
  2.2.0  - [PERF/OPTIMIZE] Pre-compiled `force-and` compound conditions and
           short-circuited `clientRouteTable.match` when no `force` rules exist.
  2.1.0  - [OPTIMIZE/DEDUP] Shared callback-driven `splitValidRouteKeys`.
  2.0.0  - [OPTIMIZE/DEDUP] Introduced `clientRouteTable` and `clientMatchQuery`.
  1.10.0 - [FIX] Accepted 12-byte unseparated hex strings in `parseEDNS0MAC`.
  1.9.0  - [FEAT] Added `rkEDNSMAC`, `rkEDNSMACGlob`, and `parseEDNS0MAC`.
  1.8.0  - [FIX] Added `rkInvalid` and address family check in `matchECSCIDR`.
  1.7.0  - [FEAT] Added `rkECSIP`, `rkECSCIDR`, and `matchECSCIDR`.
*/

package main

import (
	"cmp"
	"log"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

const edns0OptMAC uint16 = 65001

type routeKeyType uint8

const (
	rkMAC routeKeyType = iota
	rkMACGlob
	rkEDNSMAC
	rkEDNSMACGlob
	rkIP
	rkCIDR
	rkECSIP
	rkECSCIDR
	rkASN
	rkCountry
	rkPath
	rkSNI
	rkPort
	rkClientName
	rkInvalid
)

type parsedRouteKey struct {
	kind   routeKeyType
	canon  string
	origin string
	addr   netip.Addr
	prefix netip.Prefix
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func upperASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'a' && c <= 'z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'a' && b[j] <= 'z' {
					b[j] -= 32
				}
			}
			return string(b)
		}
	}
	return s
}

func normPathKey(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p != "" && p[0] != '/' {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

func parsePortVal(raw string) (string, bool) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", false
	}
	if p, err := strconv.ParseUint(clean, 10, 16); err == nil && p > 0 {
		return strconv.FormatUint(p, 10), true
	}
	return "", false
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isNonZeroEUI48(mac net.HardwareAddr) bool {
	return len(mac) == 6 && (mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5]) != 0
}

func isDottedDigitsOnly(s string) bool {
	hasDot := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			hasDot = true
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return hasDot
}

func isValidClientNameRouteKey(s string) bool {
	clean := lowerTrimDot(s)
	if clean == "" || strings.IndexByte(clean, ':') >= 0 || strings.ContainsAny(clean, "*?/+=") {
		return false
	}
	if isDottedDigitsOnly(clean) {
		return false
	}
	return isValidQNAME(clean, dns.TypeA)
}

func isMACGlob(s string) bool {
	if len(s) < 11 || len(s) > 17 {
		return false
	}
	hasWild := false
	octets, segLen := 1, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ':' {
			if segLen == 0 || segLen > 2 {
				return false
			}
			octets++
			segLen = 0
			continue
		}
		if c == '?' || c == '*' {
			hasWild = true
		} else if parseHexNibble(c) > 15 {
			return false
		}
		segLen++
	}
	return hasWild && octets == 6 && segLen >= 1 && segLen <= 2
}

func parseRouteKey(raw string) (parsedRouteKey, bool) {
	key := strings.TrimSpace(raw)
	if key == "" {
		return parsedRouteKey{kind: rkInvalid}, false
	}

	switch {
	case hasPrefixFold(key, "sni:"):
		s := lowerTrimDot(strings.TrimSpace(key[4:]))
		if s == "" || !isValidNonIPHostname(s, dns.TypeA) {
			return parsedRouteKey{kind: rkInvalid}, false
		}
		return parsedRouteKey{kind: rkSNI, canon: s, origin: "SNI"}, true

	case hasPrefixFold(key, "path:"):
		rest := strings.TrimSpace(key[5:])
		if rest == "" {
			return parsedRouteKey{kind: rkInvalid}, false
		}
		return parsedRouteKey{kind: rkPath, canon: normPathKey(rest), origin: "PATH"}, true

	case key[0] == '/':
		return parsedRouteKey{kind: rkPath, canon: normPathKey(key), origin: "PATH"}, true

	case hasPrefixFold(key, "port:"):
		p, ok := parsePortVal(key[5:])
		if !ok {
			return parsedRouteKey{kind: rkInvalid}, false
		}
		return parsedRouteKey{kind: rkPort, canon: p, origin: "PORT"}, true

	case hasPrefixFold(key, "mac:"):
		rest := strings.TrimSpace(key[4:])
		if mac, err := net.ParseMAC(rest); err == nil && isNonZeroEUI48(mac) {
			return parsedRouteKey{kind: rkEDNSMAC, canon: mac.String(), origin: "EDNS-MAC"}, true
		}
		if isMACGlob(rest) {
			return parsedRouteKey{kind: rkEDNSMACGlob, canon: strings.ToLower(rest), origin: "EDNS-MAC-GLOB"}, true
		}
		return parsedRouteKey{kind: rkInvalid}, false

	case hasPrefixFold(key, "ecs:"):
		rest := strings.TrimSpace(key[4:])
		if ip, err := netip.ParseAddr(rest); err == nil {
			u := ip.Unmap().WithZone("")
			return parsedRouteKey{kind: rkECSIP, canon: u.String(), origin: "ECS-IP", addr: u}, true
		}
		if pfx, err := ParsePrefixUnmapped(rest); err == nil {
			m := pfx.Masked()
			return parsedRouteKey{kind: rkECSCIDR, canon: m.String(), origin: "ECS-CIDR", prefix: m}, true
		}
		return parsedRouteKey{kind: rkInvalid}, false

	case hasPrefixFold(key, "as") && isAllDigits(key[2:]):
		return parsedRouteKey{kind: rkASN, canon: upperASCII(key), origin: "ASN"}, true

	case hasPrefixFold(key, "cc:") && strings.IndexByte(key[3:], ':') < 0:
		cc := upperASCII(strings.TrimSpace(key[3:]))
		if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
			return parsedRouteKey{kind: rkInvalid}, false
		}
		return parsedRouteKey{kind: rkCountry, canon: cc, origin: "COUNTRY"}, true
	}

	if len(key) >= 11 && strings.IndexAny(key, ":-.") >= 0 {
		if mac, err := net.ParseMAC(key); err == nil {
			if !isNonZeroEUI48(mac) {
				return parsedRouteKey{kind: rkInvalid}, false
			}
			return parsedRouteKey{kind: rkMAC, canon: mac.String(), origin: "MAC"}, true
		}
	}
	if isMACGlob(key) {
		return parsedRouteKey{kind: rkMACGlob, canon: strings.ToLower(key), origin: "MAC-GLOB"}, true
	}
	if strings.IndexByte(key, '/') >= 0 {
		if pfx, err := ParsePrefixUnmapped(key); err == nil {
			m := pfx.Masked()
			return parsedRouteKey{kind: rkCIDR, canon: m.String(), origin: "CIDR", prefix: m}, true
		}
		return parsedRouteKey{kind: rkInvalid}, false
	}
	if looksLikeIPLiteral(key) {
		if ip, err := netip.ParseAddr(key); err == nil {
			u := ip.Unmap().WithZone("")
			return parsedRouteKey{kind: rkIP, canon: u.String(), origin: "IP", addr: u}, true
		}
	}
	if !isValidClientNameRouteKey(key) {
		return parsedRouteKey{kind: rkInvalid}, false
	}
	return parsedRouteKey{kind: rkClientName, canon: lowerTrimDot(key), origin: "CLIENT-NAME"}, true
}

func classifyRouteKey(key string) routeKeyType {
	if pk, ok := parseRouteKey(key); ok {
		return pk.kind
	}
	return rkInvalid
}

func routeKindLabel(k routeKeyType) string {
	switch k {
	case rkMAC:
		return "MAC"
	case rkMACGlob:
		return "MAC Glob"
	case rkEDNSMAC:
		return "EDNS0 MAC"
	case rkEDNSMACGlob:
		return "EDNS0 MAC Glob"
	case rkIP:
		return "IP"
	case rkCIDR:
		return "CIDR"
	case rkECSIP:
		return "ECS IP"
	case rkECSCIDR:
		return "ECS CIDR"
	case rkASN:
		return "ASN"
	case rkCountry:
		return "Country"
	case rkSNI:
		return "SNI"
	case rkPath:
		return "Path"
	case rkPort:
		return "Port"
	default:
		return "Client Name"
	}
}

func staticDeviceID(key string) string {
	pk, ok := parseRouteKey(key)
	if !ok {
		return ""
	}
	switch pk.kind {
	case rkMAC, rkIP:
		return pk.canon
	case rkEDNSMAC:
		return "mac:" + pk.canon
	case rkECSIP:
		return "ecs:" + pk.canon
	default:
		return ""
	}
}

const hexDigits = "0123456789abcdef"

func parseEDNS0MAC(b []byte) string {
	if len(b) == 6 {
		if b[0]|b[1]|b[2]|b[3]|b[4]|b[5] == 0 {
			return ""
		}
		var buf [17]byte
		for i := range 6 {
			if i > 0 {
				buf[i*3-1] = ':'
			}
			buf[i*3] = hexDigits[b[i]>>4]
			buf[i*3+1] = hexDigits[b[i]&0x0f]
		}
		return string(buf[:])
	}
	if len(b) >= 11 && len(b) <= 32 {
		s := strings.Trim(string(b), "\x00 \t\r\n")
		if len(s) == 12 {
			var buf [17]byte
			var nonZero byte
			for i := range 6 {
				hi := parseHexNibble(s[i*2])
				lo := parseHexNibble(s[i*2+1])
				if hi > 15 || lo > 15 {
					return ""
				}
				nonZero |= (hi << 4) | lo
				if i > 0 {
					buf[i*3-1] = ':'
				}
				buf[i*3] = hexDigits[hi]
				buf[i*3+1] = hexDigits[lo]
			}
			if nonZero == 0 {
				return ""
			}
			return string(buf[:])
		}
		if mac, err := net.ParseMAC(s); err == nil && isNonZeroEUI48(mac) {
			return mac.String()
		}
	}
	return ""
}

func matchECSCIDR(rulePrefix, ecsPrefix netip.Prefix, ecsAddr netip.Addr) bool {
	if !ecsAddr.IsValid() || !rulePrefix.Contains(ecsAddr) {
		return false
	}
	if ecsPrefix.IsValid() && ecsPrefix.Addr().Is4() == rulePrefix.Addr().Is4() {
		return ecsPrefix.Bits() >= rulePrefix.Bits()
	}
	return true
}

func splitValidRouteKeys(rawKey string, forceAnd bool, onInvalid func(string)) ([]string, bool) {
	var valid []string
	for _, key := range strings.Split(rawKey, ",") {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if classifyRouteKey(key) == rkInvalid {
			if onInvalid != nil {
				onInvalid(key)
			}
			if forceAnd {
				return nil, false
			}
			continue
		}
		valid = append(valid, key)
	}
	return valid, len(valid) > 0
}

// ---------------------------------------------------------------------------
// Unified Client Route Table & Precedence Matcher
// ---------------------------------------------------------------------------

type clientRouteItem struct {
	route ParsedRoute
	sk    string
	group string
	force bool
}

func (it clientRouteItem) needsDynamicDevID() bool {
	return it.sk == "" && it.group != ""
}

type wildRouteItem struct {
	pattern string
	item    clientRouteItem
}

type cidrRouteItem struct {
	net  netip.Prefix
	item clientRouteItem
}

type compiledCompoundCond struct {
	kind   routeKeyType
	str    string
	addr   netip.Addr
	prefix netip.Prefix
}

type compoundRouteItem struct {
	conds  []compiledCompoundCond
	origin string
	item   clientRouteItem
}

type clientRouteTable struct {
	compound    []compoundRouteItem
	mac         map[string]clientRouteItem
	macWild     []wildRouteItem
	ednsMAC     map[string]clientRouteItem
	ednsMACWild []wildRouteItem
	ip          map[netip.Addr]clientRouteItem
	cidr        []cidrRouteItem
	ecsIP       map[netip.Addr]clientRouteItem
	ecsCIDR     []cidrRouteItem
	asn         map[string]clientRouteItem
	country     map[string]clientRouteItem
	name        map[string]clientRouteItem
	sni         map[string]clientRouteItem
	path        map[string]clientRouteItem
	port        map[string]clientRouteItem
	hasForce    bool
	hasForceASN bool
}

type clientMatchQuery struct {
	clientMAC       string
	ednsMAC         string
	clientIP        string
	clientAddr      netip.Addr
	ecsAddr         netip.Addr
	ecsPrefix       netip.Prefix
	clientName      string
	clientNameLower string
	cleanSNI        string
	cleanPath       string
	portStr         string
}

func newClientMatchQuery(clientMAC, ednsMAC, clientIP string, clientAddr, ecsAddr netip.Addr, ecsPrefix netip.Prefix, clientName, clientNameLower, sniLower, pathLower, portStr string) clientMatchQuery {
	cleanPath := pathLower
	if len(cleanPath) > 1 {
		cleanPath = strings.TrimSuffix(cleanPath, "/")
	}
	return clientMatchQuery{
		clientMAC:       clientMAC,
		ednsMAC:         ednsMAC,
		clientIP:        clientIP,
		clientAddr:      clientAddr.Unmap().WithZone(""),
		ecsAddr:         ecsAddr.Unmap().WithZone(""),
		ecsPrefix:       ecsPrefix,
		clientName:      clientName,
		clientNameLower: clientNameLower,
		cleanSNI:        lowerTrimDot(sniLower),
		cleanPath:       cleanPath,
		portStr:         portStr,
	}
}

func fallbackParentalDeviceID(q clientMatchQuery) string {
	switch {
	case q.clientMAC != "":
		return q.clientMAC
	case q.ednsMAC != "":
		return "mac:" + q.ednsMAC
	case q.clientIP != "":
		return q.clientIP
	case q.ecsAddr.IsValid():
		return "ecs:" + q.ecsAddr.String()
	case q.clientName != "":
		return q.clientName
	case q.cleanSNI != "":
		return "sni:" + q.cleanSNI
	case q.cleanPath != "":
		return "path:" + q.cleanPath
	case q.portStr != "":
		return "port:" + q.portStr
	default:
		return ""
	}
}

func (t *clientRouteTable) reset() {
	*t = clientRouteTable{
		mac:     make(map[string]clientRouteItem),
		ednsMAC: make(map[string]clientRouteItem),
		ip:      make(map[netip.Addr]clientRouteItem),
		ecsIP:   make(map[netip.Addr]clientRouteItem),
		asn:     make(map[string]clientRouteItem),
		country: make(map[string]clientRouteItem),
		name:    make(map[string]clientRouteItem),
		sni:     make(map[string]clientRouteItem),
		path:    make(map[string]clientRouteItem),
		port:    make(map[string]clientRouteItem),
	}
}

func (t *clientRouteTable) addCompound(keys []string, item clientRouteItem) {
	conds := make([]compiledCompoundCond, 0, len(keys))
	origins := make([]string, 0, len(keys))
	for _, k := range keys {
		pk, ok := parseRouteKey(k)
		if !ok {
			return
		}
		conds = append(conds, compiledCompoundCond{
			kind:   pk.kind,
			str:    pk.canon,
			addr:   pk.addr,
			prefix: pk.prefix,
		})
		origins = append(origins, pk.origin)
	}
	if item.force {
		t.hasForce = true
	}
	t.compound = append(t.compound, compoundRouteItem{
		conds:  conds,
		origin: strings.Join(origins, "+"),
		item:   item,
	})
}

func (t *clientRouteTable) addKey(key string, item clientRouteItem) (routeKeyType, string, bool) {
	pk, ok := parseRouteKey(key)
	if !ok {
		return rkInvalid, "", false
	}
	if item.force {
		t.hasForce = true
		if pk.kind == rkASN || pk.kind == rkCountry {
			t.hasForceASN = true
		}
	}

	switch pk.kind {
	case rkMAC:
		t.mac[pk.canon] = item
	case rkMACGlob:
		t.macWild = append(t.macWild, wildRouteItem{pattern: pk.canon, item: item})
	case rkEDNSMAC:
		t.ednsMAC[pk.canon] = item
	case rkEDNSMACGlob:
		t.ednsMACWild = append(t.ednsMACWild, wildRouteItem{pattern: pk.canon, item: item})
	case rkIP:
		t.ip[pk.addr] = item
	case rkCIDR:
		t.cidr = append(t.cidr, cidrRouteItem{net: pk.prefix, item: item})
	case rkECSIP:
		t.ecsIP[pk.addr] = item
	case rkECSCIDR:
		t.ecsCIDR = append(t.ecsCIDR, cidrRouteItem{net: pk.prefix, item: item})
	case rkASN:
		t.asn[pk.canon] = item
	case rkCountry:
		t.country[pk.canon] = item
	case rkSNI:
		t.sni[pk.canon] = item
	case rkPath:
		t.path[pk.canon] = item
	case rkPort:
		t.port[pk.canon] = item
	case rkClientName:
		t.name[pk.canon] = item
	default:
		return rkInvalid, "", false
	}
	return pk.kind, pk.canon, true
}

func (t *clientRouteTable) finalize() {
	cmpCIDR := func(a, b cidrRouteItem) int {
		return cmp.Compare(b.net.Bits(), a.net.Bits())
	}
	if len(t.cidr) > 1 {
		slices.SortStableFunc(t.cidr, cmpCIDR)
	}
	if len(t.ecsCIDR) > 1 {
		slices.SortStableFunc(t.ecsCIDR, cmpCIDR)
	}
}

func (t *clientRouteTable) collectUpstreams(add func(string)) {
	for _, m := range []map[string]clientRouteItem{
		t.mac, t.ednsMAC, t.asn, t.country, t.name, t.sni, t.path, t.port,
	} {
		for _, it := range m {
			add(it.route.Upstream)
		}
	}
	for _, it := range t.ip {
		add(it.route.Upstream)
	}
	for _, it := range t.ecsIP {
		add(it.route.Upstream)
	}
	for _, w := range t.macWild {
		add(w.item.route.Upstream)
	}
	for _, w := range t.ednsMACWild {
		add(w.item.route.Upstream)
	}
	for _, c := range t.cidr {
		add(c.item.route.Upstream)
	}
	for _, c := range t.ecsCIDR {
		add(c.item.route.Upstream)
	}
	for _, cm := range t.compound {
		add(cm.item.route.Upstream)
	}
}

func matchCompiledCond(c *compiledCompoundCond, q *clientMatchQuery, getASN func() (string, string), needDev bool) (bool, string) {
	switch c.kind {
	case rkMAC:
		if q.clientMAC != "" && (q.clientMAC == c.str || strings.EqualFold(q.clientMAC, c.str)) {
			return true, q.clientMAC
		}
	case rkMACGlob:
		if q.clientMAC != "" && matchGlob(c.str, q.clientMAC) {
			return true, q.clientMAC
		}
	case rkEDNSMAC:
		if q.ednsMAC != "" && (q.ednsMAC == c.str || strings.EqualFold(q.ednsMAC, c.str)) {
			if needDev {
				return true, "mac:" + q.ednsMAC
			}
			return true, ""
		}
	case rkEDNSMACGlob:
		if q.ednsMAC != "" && matchGlob(c.str, q.ednsMAC) {
			if needDev {
				return true, "mac:" + q.ednsMAC
			}
			return true, ""
		}
	case rkIP:
		if q.clientAddr.IsValid() && q.clientAddr == c.addr {
			return true, q.clientIP
		}
	case rkCIDR:
		if q.clientAddr.IsValid() && c.prefix.Contains(q.clientAddr) {
			return true, q.clientIP
		}
	case rkECSIP:
		if q.ecsAddr.IsValid() && q.ecsAddr == c.addr {
			if needDev {
				return true, "ecs:" + q.ecsAddr.String()
			}
			return true, ""
		}
	case rkECSCIDR:
		if q.ecsAddr.IsValid() && matchECSCIDR(c.prefix, q.ecsPrefix, q.ecsAddr) {
			if needDev {
				return true, "ecs:" + q.ecsAddr.String()
			}
			return true, ""
		}
	case rkASN:
		if asn, _ := getASN(); asn != "" && (asn == c.str || strings.EqualFold(asn, c.str)) {
			return true, q.clientIP
		}
	case rkCountry:
		if _, cc := getASN(); cc != "" && (cc == c.str || strings.EqualFold(cc, c.str)) {
			return true, q.clientIP
		}
	case rkClientName:
		if q.clientNameLower != "" && q.clientNameLower == c.str {
			return true, q.clientName
		}
	case rkSNI:
		if q.cleanSNI != "" && q.cleanSNI == c.str {
			if needDev {
				return true, "sni:" + q.cleanSNI
			}
			return true, ""
		}
	case rkPath:
		if q.cleanPath != "" && q.cleanPath == c.str {
			if needDev {
				return true, "path:" + q.cleanPath
			}
			return true, ""
		}
	case rkPort:
		if q.portStr != "" && q.portStr == c.str {
			if needDev {
				return true, "port:" + q.portStr
			}
			return true, ""
		}
	}
	return false, ""
}

func (t *clientRouteTable) match(q clientMatchQuery) (clientRouteItem, string, string, bool) {
	var (
		normalItem    clientRouteItem
		normalOrigin  string
		normalDev     string
		normalMatched bool
		asnCached     bool
		asnVal, ccVal string
	)

	getASN := func() (string, string) {
		if !asnCached {
			asnCached = true
			if q.clientAddr.IsValid() {
				asnVal, _, ccVal = LookupASNDetails(q.clientAddr)
			}
		}
		return asnVal, ccVal
	}

	consider := func(it clientRouteItem, orig, dev string) bool {
		if it.force || !t.hasForce {
			normalItem, normalOrigin, normalDev, normalMatched = it, orig, dev, true
			return true
		}
		if !normalMatched {
			normalItem, normalOrigin, normalDev, normalMatched = it, orig, dev, true
		}
		return false
	}

	prefixedDev := func(it clientRouteItem, prefix, val string) string {
		if it.needsDynamicDevID() {
			return prefix + val
		}
		return ""
	}

	for i := range t.compound {
		cm := &t.compound[i]
		if normalMatched && !cm.item.force {
			continue
		}
		needCompDev := cm.item.needsDynamicDevID()
		var compDev string
		allOK := true
		for j := range cm.conds {
			ok, dev := matchCompiledCond(&cm.conds[j], &q, getASN, needCompDev && compDev == "")
			if !ok {
				allOK = false
				break
			}
			if compDev == "" {
				compDev = dev
			}
		}
		if allOK && consider(cm.item, cm.origin, compDev) {
			return normalItem, normalOrigin, normalDev, true
		}
	}

	if len(t.mac) > 0 && q.clientMAC != "" {
		if it, ok := t.mac[q.clientMAC]; ok && consider(it, "MAC", q.clientMAC) {
			return normalItem, normalOrigin, normalDev, true
		}
	}
	if len(t.macWild) > 0 && q.clientMAC != "" {
		for _, w := range t.macWild {
			if (!normalMatched || w.item.force) && matchGlob(w.pattern, q.clientMAC) && consider(w.item, "MAC-GLOB", q.clientMAC) {
				return normalItem, normalOrigin, normalDev, true
			}
		}
	}
	if len(t.ednsMAC) > 0 && q.ednsMAC != "" {
		if it, ok := t.ednsMAC[q.ednsMAC]; ok && consider(it, "EDNS-MAC", prefixedDev(it, "mac:", q.ednsMAC)) {
			return normalItem, normalOrigin, normalDev, true
		}
	}
	if len(t.ednsMACWild) > 0 && q.ednsMAC != "" {
		for _, w := range t.ednsMACWild {
			if (!normalMatched || w.item.force) && matchGlob(w.pattern, q.ednsMAC) && consider(w.item, "EDNS-MAC-GLOB", prefixedDev(w.item, "mac:", q.ednsMAC)) {
				return normalItem, normalOrigin, normalDev, true
			}
		}
	}
	if len(t.ip) > 0 && q.clientAddr.IsValid() {
		if it, ok := t.ip[q.clientAddr]; ok && consider(it, "IP", q.clientIP) {
			return normalItem, normalOrigin, normalDev, true
		}
	}
	if len(t.cidr) > 0 && q.clientAddr.IsValid() {
		for _, cr := range t.cidr {
			if (!normalMatched || cr.item.force) && cr.net.Contains(q.clientAddr) && consider(cr.item, "CIDR", q.clientIP) {
				return normalItem, normalOrigin, normalDev, true
			}
		}
	}
	if len(t.ecsIP) > 0 && q.ecsAddr.IsValid() {
		if it, ok := t.ecsIP[q.ecsAddr]; ok {
			var dev string
			if it.needsDynamicDevID() {
				dev = "ecs:" + q.ecsAddr.String()
			}
			if consider(it, "ECS-IP", dev) {
				return normalItem, normalOrigin, normalDev, true
			}
		}
	}
	if len(t.ecsCIDR) > 0 && q.ecsAddr.IsValid() {
		var ecsDev string
		for _, cr := range t.ecsCIDR {
			if (!normalMatched || cr.item.force) && matchECSCIDR(cr.net, q.ecsPrefix, q.ecsAddr) {
				var dev string
				if cr.item.needsDynamicDevID() {
					if ecsDev == "" {
						ecsDev = "ecs:" + q.ecsAddr.String()
					}
					dev = ecsDev
				}
				if consider(cr.item, "ECS-CIDR", dev) {
					return normalItem, normalOrigin, normalDev, true
				}
			}
		}
	}
	if (len(t.asn) > 0 || len(t.country) > 0) && q.clientAddr.IsValid() && (!normalMatched || t.hasForceASN) {
		asn, cc := getASN()
		if len(t.asn) > 0 && asn != "" {
			if it, ok := t.asn[upperASCII(asn)]; ok && consider(it, "ASN", q.clientIP) {
				return normalItem, normalOrigin, normalDev, true
			}
		}
		if len(t.country) > 0 && cc != "" {
			if it, ok := t.country[upperASCII(cc)]; ok && consider(it, "COUNTRY", q.clientIP) {
				return normalItem, normalOrigin, normalDev, true
			}
		}
	}
	if len(t.name) > 0 && q.clientNameLower != "" {
		if it, ok := t.name[q.clientNameLower]; ok && consider(it, "CLIENT-NAME", q.clientName) {
			return normalItem, normalOrigin, normalDev, true
		}
	}
	if len(t.sni) > 0 && q.cleanSNI != "" {
		if it, ok := t.sni[q.cleanSNI]; ok && consider(it, "SNI", prefixedDev(it, "sni:", q.cleanSNI)) {
			return normalItem, normalOrigin, normalDev, true
		}
	}
	if len(t.path) > 0 && q.cleanPath != "" {
		if it, ok := t.path[q.cleanPath]; ok && consider(it, "PATH", prefixedDev(it, "path:", q.cleanPath)) {
			return normalItem, normalOrigin, normalDev, true
		}
	}
	if len(t.port) > 0 && q.portStr != "" {
		if it, ok := t.port[q.portStr]; ok && consider(it, "PORT", prefixedDev(it, "port:", q.portStr)) {
			return normalItem, normalOrigin, normalDev, true
		}
	}

	return normalItem, normalOrigin, normalDev, normalMatched
}

// ---------------------------------------------------------------------------
// Route Initialization (merged from init_routing.go)
// ---------------------------------------------------------------------------

func initClientRoutes() {
	clientRoutes.reset()
	clientNameRoutes = make(map[string]ParsedRoute)

	processRoute := func(rawKey string, route RouteConfig) {
		pr := ParsedRoute{
			Upstream:     route.Upstream,
			ClientName:   route.ClientName,
			BypassLocal:  route.BypassLocal,
			BypassGlobal: route.BypassGlobal,
			Force:        route.Force,
			ForceAnd:     route.ForceAnd,
		}

		targetStr := route.Upstream
		if route.Rcode != "" {
			if code, ok := parsePolicyActionCode(route.Rcode); ok {
				pr.HasRcode, pr.Rcode = true, code
				targetStr = "RCODE:" + strings.ToUpper(strings.TrimSpace(route.Rcode))
			} else if logRouting || logSystem {
				log.Printf("[WARN] routes: unknown RCODE %q for %q — ignored", route.Rcode, rawKey)
			}
		}

		if pr.Upstream == "" && route.Group != "" && !pr.HasRcode {
			if grp, ok := cfg.Groups[route.Group]; ok {
				if grp.Upstream != "" {
					pr.Upstream = grp.Upstream
					targetStr = pr.Upstream
				}
				if !pr.BypassLocal {
					pr.BypassLocal = grp.BypassLocal
				}
			}
		}
		if targetStr == "" && !pr.HasRcode {
			targetStr = "default"
		}

		var propStr string
		if logRouting {
			var props []string
			if pr.BypassLocal {
				props = append(props, "bypass_local=true")
			}
			if pr.BypassGlobal {
				props = append(props, "bypass_global=true")
			}
			if pr.Force {
				props = append(props, "force=true")
			}
			if pr.ForceAnd {
				props = append(props, "force-and=true")
			}
			if len(props) > 0 {
				propStr = " (" + strings.Join(props, ", ") + ")"
			}
		}

		validKeys, ok := splitValidRouteKeys(rawKey, pr.ForceAnd, func(bad string) {
			if logRouting || logSystem {
				log.Printf("[WARN] routes: invalid route key %q — skipped", bad)
			}
		})
		if !ok {
			return
		}

		item := clientRouteItem{route: pr, force: pr.Force}
		if pr.ForceAnd && len(validKeys) > 1 {
			clientRoutes.addCompound(validKeys, item)
			if logRouting {
				log.Printf("[INIT] Compound Route (AND): %s -> %s%s", strings.Join(validKeys, " + "), targetStr, propStr)
			}
			return
		}

		for _, key := range validKeys {
			if kind, canon, added := clientRoutes.addKey(key, item); added {
				if kind == rkClientName {
					clientNameRoutes[canon] = pr
				}
				if logRouting {
					log.Printf("[INIT] %s Route: %s -> %s%s", routeKindLabel(kind), canon, targetStr, propStr)
				}
			}
		}
	}

	for _, rawKey := range slices.Sorted(maps.Keys(cfg.Routes)) {
		processRoute(rawKey, cfg.Routes[rawKey])
	}
	for _, filePath := range slices.Sorted(maps.Keys(cfg.RoutesFiles)) {
		route := cfg.RoutesFiles[filePath]
		lines, err := readConfigListFile(filePath)
		if err != nil {
			if logRouting || logSystem {
				log.Printf("[WARN] routes_files: cannot read %q: %v", filePath, err)
			}
			continue
		}
		if logRouting {
			log.Printf("[INIT] Loaded %d route(s) from file: %s", len(lines), filePath)
		}
		for _, line := range lines {
			processRoute(line, route)
		}
	}

	clientRoutes.finalize()
	hasMACRoutes = len(clientRoutes.mac) > 0
	hasMACWildRoutes = len(clientRoutes.macWild) > 0
	hasClientNameRoutes = len(clientNameRoutes) > 0
}

func initDomainRoutes() {
	domainRoutes = make(map[string]domainRouteEntry, len(cfg.DomainRoutes))
	minR, maxR := 128, 1

	processDomainRoute := func(rawDomain string, dr DomainRouteConfig) {
		if dr.Upstream == "" {
			if logRouting || logSystem {
				log.Printf("[WARN] domain_routes: entry %q has no upstream — skipped", rawDomain)
			}
			return
		}
		for _, domain := range strings.Split(rawDomain, ",") {
			clean := lowerTrimDot(strings.TrimSpace(domain))
			if clean == "" {
				continue
			}
			domainRoutes[clean] = domainRouteEntry{upstream: dr.Upstream, bypassLocal: dr.BypassLocal}
			n := countDomainLabels(clean)
			minR, maxR = min(minR, n), max(maxR, n)
			if logRouting {
				suffix := ""
				if dr.BypassLocal {
					suffix = " (bypass_local=true)"
				}
				log.Printf("[INIT] Domain Route: *.%s -> %s%s", clean, dr.Upstream, suffix)
			}
		}
	}

	for _, rawDomain := range slices.Sorted(maps.Keys(cfg.DomainRoutes)) {
		processDomainRoute(rawDomain, cfg.DomainRoutes[rawDomain])
	}
	for _, filePath := range slices.Sorted(maps.Keys(cfg.DomainRoutesFiles)) {
		dr := cfg.DomainRoutesFiles[filePath]
		lines, err := readConfigListFile(filePath)
		if err != nil {
			if logRouting || logSystem {
				log.Printf("[WARN] domain_routes_files: cannot read %q: %v", filePath, err)
			}
			continue
		}
		if logRouting {
			log.Printf("[INIT] Loaded %d domain route(s) from file: %s", len(lines), filePath)
		}
		for _, line := range lines {
			processDomainRoute(line, dr)
		}
	}

	storeLabelBounds(len(domainRoutes) == 0, minR, maxR, &domainRoutesMinLabels, &domainRoutesMaxLabels)
	hasDomainRoutes = len(domainRoutes) > 0
}

// ---------------------------------------------------------------------------
// Per-Query Routing Stage (merged from process_routing.go)
// ---------------------------------------------------------------------------

type routingContext struct {
	routeName       string
	routeIdx        uint16
	routeOriginType string
	bypassLocal     bool
}

func policyActionLogStr(action int, qtype uint16) string {
	switch action {
	case PolicyActionBlock:
		return getBlockActionLogStr(qtype)
	case PolicyActionDrop:
		return "DROP"
	default:
		return RcodeStr(action)
	}
}

func resolveClientRoute(clientMAC, ednsMAC, clientIP string, clientAddr, ecsAddr netip.Addr, ecsPrefix netip.Prefix, clientNameLower, sniLower, pathLower, portStr string) (ParsedRoute, bool, string) {
	q := newClientMatchQuery(clientMAC, ednsMAC, clientIP, clientAddr, ecsAddr, ecsPrefix, clientNameLower, clientNameLower, sniLower, pathLower, portStr)
	it, origin, _, ok := clientRoutes.match(q)
	if !ok {
		return ParsedRoute{}, false, ""
	}
	return it.route, true, origin
}

func (qc *queryCtx) executeRouteIntercept(action int, clientIDOverride, recordReason, simpleLabel string) bool {
	IncrPolicyBlock()
	RecordBlockEvent(qc.clientIP, qc.originalQNameTrimmed, recordReason)
	qStr := qc.qtypeStr()
	cID := cmp.Or(clientIDOverride, qc.clientID)

	if action == PolicyActionBlock && globalBlockAction == BlockActionLog {
		if logQueries {
			if logSimple {
				log.Printf("[DNS] [%s] %s -> %s %s | POLICY BLOCK (LOG ONLY): %s",
					qc.protoEndpoint, qc.clientIP, qc.originalQName, qStr, simpleLabel)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | POLICY BLOCK (LOG ONLY) (%s) | %s",
					qc.protocol, cID, qc.originalQName, qStr, simpleLabel, getBlockActionLogStr(qc.q.Qtype))
			}
		}
		return false
	}

	dropped := writePolicyAction(qc.w, qc.r, action)
	if logQueries {
		actionLogStr := policyActionLogStr(action, qc.q.Qtype)
		if logSimple {
			logQuerySimple(qc.protoEndpoint, qc.clientIP, qc.originalQName, qStr, actionLogStr, simpleLabel, false)
		} else {
			statusMark := "POLICY BLOCK"
			if dropped {
				statusMark = "POLICY DROP"
			}
			log.Printf("[DNS] [%s] %s -> %s %s | %s (%s) | %s",
				qc.protocol, cID, qc.originalQName, qStr, statusMark, simpleLabel, actionLogStr)
		}
	}
	return true
}

func (qc *queryCtx) determineRouting(clientRoute ParsedRoute, clientRouteMatched bool, routeOriginType string) bool {
	ctx := routingContext{
		routeIdx:        routeIdxDefault,
		routeName:       "default",
		routeOriginType: "DEFAULT",
	}

	var (
		domainRouteMatched  bool
		domainRouteUpstream string
		domainRouteBypass   bool
	)

	evalPolicy := hasDomainPolicy.Load() && !qc.bypassPolicies && !qc.bypassGlobal
	if hasDomainRoutes || evalPolicy {
		var (
			policyAction  int
			policyBlocked bool
			policyMatched string
			drUpstream    string
			drBypass      bool
			drMatched     bool
		)
		if qc.originalQNameTrimmed != "" && qc.originalQNameTrimmed != qc.qNameTrimmed {
			policyAction, policyBlocked, policyMatched, drUpstream, drBypass, drMatched = walkDomainMaps(qc.originalQNameTrimmed)
		}
		pa2, pb2, pm2, dru2, drb2, drm2 := walkDomainMaps(qc.qNameTrimmed)
		if !policyBlocked && pb2 {
			policyAction, policyBlocked, policyMatched = pa2, pb2, pm2
		}
		if drm2 {
			drUpstream, drBypass, drMatched = dru2, drb2, drm2
		}

		if evalPolicy && policyBlocked {
			label := "Domain Policy (" + policyMatched + ")"
			if qc.executeRouteIntercept(policyAction, "", label, label) {
				qc.route = ctx
				return true
			}
		}
		domainRouteMatched, domainRouteUpstream, domainRouteBypass = drMatched, drUpstream, drBypass
	}

	if clientRouteMatched {
		ctx.routeOriginType = routeOriginType

		if clientRoute.HasRcode && !qc.bypassPolicies {
			var localClientID string
			if clientRoute.ClientName != "" && clientRoute.ClientName != qc.clientName {
				localClientID = buildClientIDFull(qc.clientIP, clientRoute.ClientName, qc.clientAddr, qc.ecsAddr, qc.ecsPrefix, qc.ednsMAC)
			}
			if qc.executeRouteIntercept(clientRoute.Rcode, localClientID, "Client Route Policy ("+ctx.routeOriginType+")", "Client Route ("+ctx.routeOriginType+")") {
				qc.route = ctx
				return true
			}
		}

		if clientRoute.Upstream != "" {
			ctx.routeName = clientRoute.Upstream
			ctx.routeIdx = getRouteIdx(clientRoute.Upstream)
		}
		ctx.bypassLocal = clientRoute.BypassLocal
	}

	if domainRouteMatched && !(clientRouteMatched && clientRoute.Force) {
		ctx.routeName = domainRouteUpstream
		ctx.routeIdx = getRouteIdx(domainRouteUpstream)
		ctx.routeOriginType = "DOMAIN"
		ctx.bypassLocal = domainRouteBypass
	}

	qc.route = ctx
	return false
}
