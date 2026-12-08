/*
File:    process_helpers.go
Version: 1.28.0
Last Updated: 02-Dec-2026 16:25 CET
Description:
  Synchronization pools, string builders, UDP fragmentation/EDNS0 defenses,
  and high-performance global utilities for the sdproxy DNS pipeline.

Changes:
  1.28.0 - [CONSOLIDATE/PERF] Merged `process_defense.go` (`enforceUDPDefenses`)
           into `process_helpers.go` (retiring `process_defense.go`), unified
           in-place `dns.OPT` sanitization across single- and multi-RR `Extra`
           slices, preserved Extended RCODE OPT headers on non-EDNS queries,
           removed dead `extractIPFromPTR`, and avoided double URL scans in
           `cleanUpstreamHost`.
  1.27.0 - [OPTIMIZE] Simplified `sfKeyFromCache` to consume `DNSCacheKey.Flags`
           directly.
  1.26.0 - [FIX/PERF] Added zero-alloc `localAddrPort`, `buildClientIDFull`,
           `parsePTRAddr`, fixed duplicate OPT in `PreserveEDNS0`, and stack-
           backed `buildSFKey`.
  1.25.0 - [OPTIMIZE/PERF] Avoided intermediate heap allocation in `buildClientID`.
  1.24.0 - [SECURITY/FIX] Hardened `PreserveEDNS0` to emit sanitized `dns.OPT`.
  1.23.1 - [CLEANUP] Direct `uint32` signature on `SetNegativeSOA`.
  1.23.0 - [FEAT] Added `formatProtoEndpoint`, `qtypeName`, and `logQuerySimple`.
  1.22.0 - [SECURITY/FIX] Added `bypassPolicies` and `bypassLocal` to `buildSFKey`.
  1.21.0 - [FEAT] Added `appendClientEDNS` for EDNS0 MAC & ECS log enrichment.
  1.20.0 - [FEAT] Added ECS log enrichment.
*/

package main

import (
	"errors"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

var ErrSilentDrop = errors.New("silent_drop")

var clientIDPool = sync.Pool{New: func() any { return new(strings.Builder) }}

var sfGroup singleflight.Group

type sfResult struct {
	msg  *dns.Msg
	addr string
}

var coalescedTotal atomic.Int64

const revalSemCap = 32

var revalSem = make(chan struct{}, revalSemCap)

var msgPool = sync.Pool{New: func() any { return new(dns.Msg) }}

func fastPortStr(port int) string {
	switch port {
	case 53:
		return "53"
	case 443:
		return "443"
	case 853:
		return "853"
	case 5353:
		return "5353"
	default:
		if port > 0 {
			return itoa64(int64(port))
		}
		return ""
	}
}

func localAddrPort(a net.Addr) string {
	if a == nil {
		return ""
	}
	switch v := a.(type) {
	case *net.UDPAddr:
		return fastPortStr(v.Port)
	case *net.TCPAddr:
		return fastPortStr(v.Port)
	}
	s := a.String()
	if _, p, err := net.SplitHostPort(s); err == nil {
		return p
	}
	if p, err := strconv.ParseUint(s, 10, 16); err == nil && p > 0 {
		return fastPortStr(int(p))
	}
	return ""
}

func formatProtoEndpoint(proto, port, path string) string {
	if port == "" && path == "" {
		return proto
	}
	if path == "" {
		switch {
		case proto == "UDP" && port == "53":
			return "UDP:53"
		case proto == "TCP" && port == "53":
			return "TCP:53"
		case proto == "DoT" && port == "853":
			return "DoT:853"
		case proto == "DoT+ECH" && port == "853":
			return "DoT+ECH:853"
		case proto == "DoQ" && port == "853":
			return "DoQ:853"
		case proto == "DoQ+ECH" && port == "853":
			return "DoQ+ECH:853"
		}
	} else if port == "443" && path == "/dns-query" {
		switch proto {
		case "DoH":
			return "DoH:443/dns-query"
		case "DoH+ECH":
			return "DoH+ECH:443/dns-query"
		case "DoH3":
			return "DoH3:443/dns-query"
		case "DoH3+ECH":
			return "DoH3+ECH:443/dns-query"
		}
	}

	sb := clientIDPool.Get().(*strings.Builder)
	sb.Reset()
	sb.WriteString(proto)
	if port != "" {
		sb.WriteByte(':')
		sb.WriteString(port)
	}
	if path != "" {
		if path[0] != '/' {
			sb.WriteByte('/')
		}
		sb.WriteString(path)
	}
	s := sb.String()
	clientIDPool.Put(sb)
	return s
}

func qtypeName(qtype uint16) string {
	if s, ok := dns.TypeToString[qtype]; ok {
		return s
	}
	return "TYPE" + itoa64(int64(qtype))
}

func logQuerySimple(protoEndpoint, clientIP, qName, qTypeStr, rcodeStr, policyUsed string, cacheHit bool) {
	if !logQueries {
		return
	}
	cacheStr := "MISS"
	if cacheHit {
		cacheStr = "HIT"
	}
	if policyUsed == "" {
		policyUsed = "default"
	}
	log.Printf("[DNS] [%s] %s -> %s %s | %s | Policy: %s | Cache: %s",
		protoEndpoint, clientIP, qName, qTypeStr, rcodeStr, policyUsed, cacheStr)
}

func buildClientID(ip, name string, addr netip.Addr) string {
	return buildClientIDFull(ip, name, addr, netip.Addr{}, netip.Prefix{}, "")
}

func buildClientIDFull(ip, name string, addr, ecsAddr netip.Addr, ecsPrefix netip.Prefix, ednsMAC string) string {
	if name == "" && !logASNDetails && !ecsAddr.IsValid() && ednsMAC == "" {
		return ip
	}

	sb := clientIDPool.Get().(*strings.Builder)
	sb.Reset()
	sb.WriteString(ip)
	if name != "" {
		sb.WriteString(" (")
		sb.WriteString(name)
		sb.WriteByte(')')
	}

	if logASNDetails {
		asn, asnName, asnCountry := LookupASNDetails(addr)
		if asn != "" {
			sb.WriteString(" [")
			sb.WriteString(asn)
			if asnName != "" {
				sb.WriteByte(' ')
				sb.WriteString(asnName)
			}
			if asnCountry != "" {
				sb.WriteString(", ")
				sb.WriteString(asnCountry)
			}
			sb.WriteByte(']')
		} else if addr.IsValid() && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
			sb.WriteString(" [UNKNOWN-ASN]")
		}
	}

	if ecsAddr.IsValid() {
		sb.WriteString(" [ECS: ")
		sb.WriteString(ecsAddr.String())
		if ecsPrefix.IsValid() {
			sb.WriteByte('/')
			sb.WriteString(itoa64(int64(ecsPrefix.Bits())))
		}
		sb.WriteByte(']')
	}
	if ednsMAC != "" {
		sb.WriteString(" [MAC: ")
		sb.WriteString(ednsMAC)
		sb.WriteByte(']')
	}

	s := sb.String()
	clientIDPool.Put(sb)
	return s
}

func sfKeyFromCache(k DNSCacheKey) string {
	need := len(k.Name) + 10 + len(k.ClientName) + len(k.ECS)
	var stack [384]byte
	b := stack[:0]
	if need > len(stack) {
		b = make([]byte, 0, need)
	}
	b = append(b, k.Name...)
	b = append(b, 0,
		byte(k.Qtype>>8), byte(k.Qtype),
		byte(k.Qclass>>8), byte(k.Qclass),
		byte(k.RouteIdx>>8), byte(k.RouteIdx),
		k.Flags, 0)
	b = append(b, k.ClientName...)
	b = append(b, 0)
	b = append(b, k.ECS...)
	return string(b)
}

func cleanUpstreamHost(s string) string {
	if s == "" {
		return ""
	}
	echMarker := ""
	if idx := strings.Index(s, "://"); idx >= 0 {
		if idx >= 4 && s[idx-4:idx] == "+ECH" {
			echMarker = "[ECH] "
		}
		s = s[idx+3:]
	}
	hostPart, ipPart, hasIP := strings.Cut(s, " (")
	if slashIdx := strings.IndexByte(hostPart, '/'); slashIdx >= 0 {
		hostPart = hostPart[:slashIdx]
	}
	if hasIP {
		ipPart = strings.TrimSuffix(ipPart, ")")
		if host, _, err := net.SplitHostPort(ipPart); err == nil {
			ipPart = host
		}
		return echMarker + hostPart + " (" + ipPart + ")"
	}
	if host, _, err := net.SplitHostPort(hostPart); err == nil {
		hostPart = host
	}
	return echMarker + hostPart
}

func parseHexNibble(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10
	}
	return 16
}

func parsePTRAddr(name string) (netip.Addr, bool) {
	if strings.HasSuffix(name, ".in-addr.arpa") {
		p := name[:len(name)-13]
		var b [4]byte
		var octet, val int
		var hasVal bool

		for i := 0; i < len(p); i++ {
			c := p[i]
			if c == '.' {
				if !hasVal || octet >= 3 {
					return netip.Addr{}, false
				}
				b[3-octet] = byte(val)
				octet++
				val, hasVal = 0, false
			} else if c >= '0' && c <= '9' {
				val = val*10 + int(c-'0')
				if val > 255 {
					return netip.Addr{}, false
				}
				hasVal = true
			} else {
				return netip.Addr{}, false
			}
		}
		if !hasVal || octet != 3 {
			return netip.Addr{}, false
		}
		b[0] = byte(val)
		return netip.AddrFrom4(b), true
	}

	if strings.HasSuffix(name, ".ip6.arpa") {
		p := name[:len(name)-9]
		if len(p) != 63 {
			return netip.Addr{}, false
		}
		var b [16]byte
		for i := range 16 {
			off := 60 - i*4
			if p[off+1] != '.' || (off > 0 && p[off-1] != '.') {
				return netip.Addr{}, false
			}
			hi := parseHexNibble(p[off+2])
			lo := parseHexNibble(p[off])
			if hi > 15 || lo > 15 {
				return netip.Addr{}, false
			}
			b[i] = (hi << 4) | lo
		}
		return netip.AddrFrom16(b).Unmap(), true
	}
	return netip.Addr{}, false
}

func SetNegativeSOA(msg *dns.Msg, name string, ttl uint32) {
	msg.Ns = []dns.RR{&dns.SOA{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:  "ns.sdproxy.", Mbox: "hostmaster.sdproxy.",
		Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: ttl,
	}}
}

func PreserveEDNS0(req, resp *dns.Msg) {
	if req == nil || resp == nil {
		return
	}
	if reqOpt := req.IsEdns0(); reqOpt != nil {
		udpSize := min(max(reqOpt.UDPSize(), 512), 1232)
		respOpt := ensureEDNS0Opt(resp, udpSize)
		respOpt.SetUDPSize(udpSize)
		if reqOpt.Do() {
			respOpt.SetDo()
		}
	}
}

// enforceUDPDefenses normalizes EDNS0 OPT records and enforces the DNS Flag Day
// 2020 1232B UDP payload ceiling to prevent IP fragmentation and amplification.
func enforceUDPDefenses(r, resp *dns.Msg, protocol string, clientAddr netip.Addr, group *UpstreamGroup) (upstreamSize, clientAdvertised int) {
	if r == nil || resp == nil {
		return 0, 512
	}

	clientAdvertised, limitApplied := 512, 512
	reqOpt := r.IsEdns0()
	if reqOpt != nil {
		clientAdvertised = int(reqOpt.UDPSize())
		limitApplied = max(clientAdvertised, 512)
	}
	isUDP := protocol == "UDP"
	if isUDP {
		limitApplied = min(limitApplied, 1232)
	}

	var respOpt *dns.OPT
	if reqOpt != nil {
		var clientSentTrustedECS bool
		if group != nil && group.ECSAction == "pass" && isTrustedProxy(clientAddr) {
			for _, o := range reqOpt.Option {
				if _, ok := o.(*dns.EDNS0_SUBNET); ok {
					clientSentTrustedECS = true
					break
				}
			}
		}

		if upOpt := resp.IsEdns0(); upOpt != nil {
			extRcode := uint16(upOpt.ExtendedRcode())
			upOpt.Hdr = dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}
			upOpt.SetUDPSize(uint16(limitApplied))
			if reqOpt.Do() {
				upOpt.SetDo()
			}
			if extRcode > 0 {
				upOpt.SetExtendedRcode(extRcode)
			}
			if len(upOpt.Option) > 0 {
				w := 0
				for _, o := range upOpt.Option {
					switch o.(type) {
					case *dns.EDNS0_EDE:
						upOpt.Option[w] = o
						w++
					case *dns.EDNS0_SUBNET:
						if clientSentTrustedECS {
							upOpt.Option[w] = o
							w++
						}
					}
				}
				clear(upOpt.Option[w:])
				upOpt.Option = upOpt.Option[:w]
			}
			respOpt = upOpt
			if len(resp.Extra) == 1 {
				resp.Extra[0] = respOpt
			} else {
				resp.Extra = []dns.RR{respOpt}
			}
		} else {
			respOpt = &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
			respOpt.SetUDPSize(uint16(limitApplied))
			if reqOpt.Do() {
				respOpt.SetDo()
			}
			resp.Extra = []dns.RR{respOpt}
		}
	} else if upOpt := resp.IsEdns0(); upOpt != nil && upOpt.ExtendedRcode() > 0 {
		extRcode := uint16(upOpt.ExtendedRcode())
		upOpt.Hdr = dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}
		upOpt.SetUDPSize(512)
		upOpt.SetExtendedRcode(extRcode)
		upOpt.Option = nil
		respOpt = upOpt
		if len(resp.Extra) == 1 {
			resp.Extra[0] = respOpt
		} else {
			resp.Extra = []dns.RR{respOpt}
		}
	} else {
		resp.Extra = nil
	}

	if !isUDP {
		if resp.Truncated {
			return resp.Len(), clientAdvertised
		}
		return 0, clientAdvertised
	}

	if !resp.Truncated && len(resp.Answer) == 0 && len(resp.Ns) == 0 && (respOpt == nil || len(respOpt.Option) == 0) {
		return 0, clientAdvertised
	}

	upstreamSize = resp.Len()
	if upstreamSize > limitApplied {
		resp.Truncated = true
		resp.Authoritative = false
		resp.Answer = nil
		resp.Ns = nil
	}
	return upstreamSize, clientAdvertised
}

func RcodeStr(rcode int) string {
	if str, ok := dns.RcodeToString[rcode]; ok {
		return str
	}
	return "RCODE:" + itoa64(int64(rcode))
}

func ParsePrefixUnmapped(s string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return prefix, err
	}
	if prefix.Addr().Is4In6() {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), max(prefix.Bits()-96, 0))
	}
	return prefix, nil
}
