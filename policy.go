/*
File:    policy.go
Version: 1.21.0
Last Updated: 02-Dec-2026 16:18 CET
Description:
  Policy response synthesis, shared DNS message/block helpers, feature action
  parsing, and label-bounded domain-map suffix walking for sdproxy.

Changes:
  1.21.0 - [FIX/OPTIMIZE] Deduplicated `hasNullIPAnswer` via `rrAnswerIP` and
           `BlockActionIP` answer construction in `generateBlockMsg`, wired
           `recordBlockMsgStats` in `writePolicyAction` with original spoofed
           QNAME attribution, removed dead `&& false` branch in
           `getBlockActionLogStr`, added `lookupDomainPolicy` (skipping
           `domainRoutes` probes on target-name checks), and gated per-step map
           lookups by `minPol` / `minRte` floors in `walkDomainMapsOpts`.
  1.20.0 - [FIX/OPTIMIZE] Added `setMsgRcode`, `isUDPWriter`, hoisted atomic
           min-label loads, and simplified `CapResponseTTL`.
  1.19.0 - [OPTIMIZE/DEDUP] Added shared `hasNullIPAnswer`, `sendSynthesizedBlock`,
           `setQuestionName`, `isConsensusFailureAddr`, and `parseFeatureAction`.
  1.18.0 - [FIX] Applied `applyRcodeOnlyWireTTL` to synthesized block/RCODE replies.
  1.17.0 - [FEAT] Applied `applyRcodeOnlyWireTTL` on `NXDOMAIN` / `NODATA` SOA TTLs.
  1.16.0 - [PERF] Used immutable `staticIPv4Zero` / `staticIPv6Zero` slices and
           `RcodeStr` in `getBlockActionLogStr`.
  1.15.0 - [SECURITY/FIX] Enforced `enforceUDPDefenses` in `writePolicyAction`.
  1.14.0 - [SECURITY/FIX] Sanitized EDNS0 OPT records in synthesized replies.
  1.13.0 - [FEAT] Extended `walkDomainMaps` with `domainPolicyRegexSnap`.
  1.12.0 - [SECURITY/FIX] Injected RFC 2308 negative SOA on synthesized `NODATA`.
*/

package main

import (
	"log"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/miekg/dns"
)

var (
	staticIPv4Zero = net.IP{0, 0, 0, 0}
	staticIPv6Zero = net.IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
)

func hasNullIPAnswer(msg *dns.Msg) bool {
	if msg == nil {
		return false
	}
	for _, rr := range msg.Answer {
		if addr, ok := rrAnswerIP(rr); ok && addr.IsUnspecified() {
			return true
		}
	}
	return false
}

func setMsgRcode(msg *dns.Msg, rcode int) {
	if msg == nil || rcode < 0 {
		return
	}
	msg.Rcode = rcode & 0x0F
	if rcode > 0x0F {
		opt := ensureEDNS0Opt(msg, 1232)
		opt.SetExtendedRcode(uint16(rcode))
	}
}

func isUDPWriter(w dns.ResponseWriter) bool {
	if w == nil {
		return false
	}
	if srw, ok := w.(*spoofResponseWriter); ok {
		return srw.protocol == "UDP"
	}
	switch w.(type) {
	case *dohResponseWriter, *doqResponseWriter:
		return false
	}
	ra := w.RemoteAddr()
	return ra != nil && strings.HasPrefix(ra.Network(), "udp")
}

func sendSynthesizedBlock(w dns.ResponseWriter, r *dns.Msg, ttl uint32, qNameTrimmed, protocol string) {
	resp := generateBlockMsg(r, ttl)
	recordBlockMsgStats(resp, qNameTrimmed)
	enforceUDPDefenses(r, resp, protocol, netip.Addr{}, nil)
	_ = w.WriteMsg(resp)
	msgPool.Put(resp)
}

func setQuestionName(msg *dns.Msg, name string) {
	if msg == nil || len(msg.Question) == 0 || msg.Question[0].Name == name {
		return
	}
	qCopy := make([]dns.Question, len(msg.Question))
	copy(qCopy, msg.Question)
	qCopy[0].Name = name
	msg.Question = qCopy
}

func isConsensusFailureAddr(addr string) bool {
	return strings.HasPrefix(addr, "consensus(") || strings.HasPrefix(addr, "consensus-log(")
}

func parseFeatureAction(raw, logTag, field string, allowDropAndRcode bool) (enabled bool, act string, code int) {
	a := strings.ToUpper(strings.TrimSpace(raw))
	switch a {
	case "", "DISABLE", "DISABLED", "OFF", "FALSE", "NONE":
		return false, "DISABLED", 0
	case "LOG":
		return true, "LOG", 0
	case "BLOCK":
		return true, "BLOCK", PolicyActionBlock
	case "DROP":
		if allowDropAndRcode {
			return true, "DROP", PolicyActionDrop
		}
	default:
		if allowDropAndRcode {
			if rc, ok := dns.StringToRcode[a]; ok {
				return true, a, rc
			}
		}
	}
	if logSystem {
		log.Printf("[%s] WARNING: unknown %s action %q — disabling feature", logTag, field, raw)
	}
	return false, "DISABLED", 0
}

func generateBlockMsg(r *dns.Msg, ttl uint32) *dns.Msg {
	msg := msgPool.Get().(*dns.Msg)
	*msg = dns.Msg{}
	msg.SetReply(r)
	msg.RecursionAvailable = true
	msg.Authoritative = true

	if len(r.Question) == 0 {
		msg.Rcode = dns.RcodeFormatError
		return msg
	}
	q := r.Question[0]

	switch globalBlockAction {
	case BlockActionIP:
		var ips []net.IP
		switch q.Qtype {
		case dns.TypeA:
			ips = globalBlockIPv4
		case dns.TypeAAAA:
			ips = globalBlockIPv6
		}
		if len(ips) > 0 {
			msg.Rcode = dns.RcodeSuccess
			msg.Answer = make([]dns.RR, len(ips))
			for i, ip := range ips {
				if q.Qtype == dns.TypeA {
					msg.Answer[i] = &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
						A:   ip,
					}
				} else {
					msg.Answer[i] = &dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
						AAAA: ip,
					}
				}
			}
		} else if q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA {
			msg.Rcode = dns.RcodeSuccess
		} else {
			msg.Rcode = dns.RcodeNameError
		}
	case BlockActionRcode:
		setMsgRcode(msg, globalBlockRcode)
	default:
		switch q.Qtype {
		case dns.TypeA:
			msg.Rcode = dns.RcodeSuccess
			msg.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   staticIPv4Zero,
			}}
		case dns.TypeAAAA:
			msg.Rcode = dns.RcodeSuccess
			msg.Answer = []dns.RR{&dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: staticIPv6Zero,
			}}
		default:
			msg.Rcode = dns.RcodeNameError
		}
	}

	effRcode := fullMsgRcode(msg)
	if effRcode == dns.RcodeNameError || (effRcode == dns.RcodeSuccess && len(msg.Answer) == 0) {
		SetNegativeSOA(msg, q.Name, ttl)
	}
	if ttl == syntheticTTL {
		applyRcodeOnlyWireTTL(msg)
	}

	PreserveEDNS0(r, msg)
	return msg
}

func writePolicyAction(w dns.ResponseWriter, r *dns.Msg, action int) bool {
	if action == PolicyActionDrop || (action == PolicyActionBlock && globalBlockAction == BlockActionDrop) {
		return true
	}

	var msg *dns.Msg
	if action == PolicyActionBlock {
		msg = generateBlockMsg(r, syntheticTTL)
	} else {
		msg = msgPool.Get().(*dns.Msg)
		*msg = dns.Msg{}
		msg.SetReply(r)
		msg.RecursionAvailable = true
		msg.Authoritative = true
		setMsgRcode(msg, action)

		if (action == dns.RcodeNameError || action == dns.RcodeSuccess) && len(r.Question) > 0 {
			SetNegativeSOA(msg, r.Question[0].Name, syntheticTTL)
			applyRcodeOnlyWireTTL(msg)
		}
		PreserveEDNS0(r, msg)
	}

	var nxName string
	if srw, ok := w.(*spoofResponseWriter); ok && srw.originalQname != "" {
		nxName = lowerTrimDot(srw.originalQname)
	} else if len(r.Question) > 0 {
		nxName = lowerTrimDot(r.Question[0].Name)
	}
	recordBlockMsgStats(msg, nxName)

	proto := "TCP"
	if isUDPWriter(w) {
		proto = "UDP"
	}
	enforceUDPDefenses(r, msg, proto, netip.Addr{}, nil)

	_ = w.WriteMsg(msg)
	msgPool.Put(msg)
	return false
}

func getBlockActionLogStr(qtype uint16) string {
	switch globalBlockAction {
	case BlockActionDrop:
		return "DROP"
	case BlockActionLog:
		return "LOG ONLY"
	case BlockActionIP:
		if (qtype == dns.TypeA && len(globalBlockIPv4) > 0) || (qtype == dns.TypeAAAA && len(globalBlockIPv6) > 0) {
			return "NOERROR (CUSTOM-IP)"
		}
		if qtype == dns.TypeA || qtype == dns.TypeAAAA {
			return "NODATA (NO-CUSTOM-IP)"
		}
		return "NXDOMAIN"
	case BlockActionRcode:
		return RcodeStr(globalBlockRcode)
	default:
		if qtype == dns.TypeA || qtype == dns.TypeAAAA {
			return "NOERROR (NULL-IP)"
		}
		return "NXDOMAIN"
	}
}

var (
	domainPolicyMinLabels atomic.Int32
	domainPolicyMaxLabels atomic.Int32
	domainRoutesMinLabels atomic.Int32
	domainRoutesMaxLabels atomic.Int32
)

func init() {
	domainPolicyMinLabels.Store(1)
	domainPolicyMaxLabels.Store(128)
	domainRoutesMinLabels.Store(1)
	domainRoutesMaxLabels.Store(128)
}

func countDomainLabels(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(s, ".") + 1
}

func lookupDomainPolicy(qname string) (action int, blocked bool, matched string) {
	action, blocked, matched, _, _, _ = walkDomainMapsOpts(qname, hasDomainPolicy.Load(), false)
	return
}

func walkDomainMaps(qname string) (policyAction int, policyBlocked bool, policyMatched string, routeUpstream string, routeBypassLocal bool, routeMatched bool) {
	return walkDomainMapsOpts(qname, hasDomainPolicy.Load(), hasDomainRoutes)
}

func walkDomainMapsOpts(qname string, checkPolicy, checkRoutes bool) (policyAction int, policyBlocked bool, policyMatched string, routeUpstream string, routeBypassLocal bool, routeMatched bool) {
	var dp *map[string]int
	hasDPMap := false
	if checkPolicy {
		dp = domainPolicySnap.Load()
		hasDPMap = dp != nil && len(*dp) > 0
	}
	hasDR := checkRoutes && hasDomainRoutes

	if hasDPMap || hasDR {
		search := qname
		labels := countDomainLabels(qname)

		var ceiling, minPol, minRte int
		if hasDPMap {
			ceiling = int(domainPolicyMaxLabels.Load())
			minPol = int(domainPolicyMinLabels.Load())
		}
		if hasDR {
			ceiling = max(ceiling, int(domainRoutesMaxLabels.Load()))
			minRte = int(domainRoutesMinLabels.Load())
		}
		for labels > ceiling {
			idx := strings.IndexByte(search, '.')
			if idx < 0 {
				break
			}
			search = search[idx+1:]
			labels--
		}

		for {
			if hasDPMap && !policyBlocked && labels >= minPol {
				if action, ok := (*dp)[search]; ok {
					policyAction, policyBlocked, policyMatched = action, true, search
				}
			}
			if hasDR && !routeMatched && labels >= minRte {
				if entry, ok := domainRoutes[search]; ok {
					routeUpstream, routeBypassLocal, routeMatched = entry.upstream, entry.bypassLocal, true
				}
			}
			if (policyBlocked || !hasDPMap) && (routeMatched || !hasDR) {
				break
			}
			idx := strings.IndexByte(search, '.')
			if idx < 0 {
				break
			}
			search = search[idx+1:]
			labels--
			if (!hasDPMap || policyBlocked || labels < minPol) && (!hasDR || routeMatched || labels < minRte) {
				break
			}
		}
	}

	if checkPolicy && !policyBlocked {
		if regexes := domainPolicyRegexSnap.Load(); regexes != nil {
			for i := range *regexes {
				entry := &(*regexes)[i]
				if entry.re.MatchString(qname) {
					policyAction, policyBlocked, policyMatched = entry.action, true, entry.raw
					break
				}
			}
		}
	}
	return
}

func getRouteIdx(name string) uint16 {
	if idx, ok := routeIdxByName[name]; ok {
		return idx
	}
	return routeIdxDefault
}

func lowerTrimDot(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 32
				}
			}
			return strings.TrimSuffix(string(b), ".")
		}
	}
	return strings.TrimSuffix(s, ".")
}

func isValidReversePTR(name string) bool {
	return strings.HasSuffix(name, ".in-addr.arpa") || strings.HasSuffix(name, ".ip6.arpa")
}

func CapResponseTTL(msg *dns.Msg, cap uint32) {
	if msg == nil {
		return
	}
	forEachDataRR(msg, func(rr dns.RR) {
		if rr.Header().Ttl > cap {
			rr.Header().Ttl = cap
		}
	})
}
