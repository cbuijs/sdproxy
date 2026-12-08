/*
File:    process_spoof.go
Version: 1.47.0
Last Updated: 03-Dec-2026 10:25 CET
Description:
  Spoofed Records (RRs) processor for sdproxy.
  Intercepts explicit A, AAAA, and CNAME queries matching global or
  per-group overrides (both exact domains and `/pattern/` regexes).

Changes:
  1.47.0 - [SECURITY/FIX] Aborted circular `rrs:` CNAME alias loops with
           `SERVFAIL` instead of forwarding cyclic targets upstream, and
           preserved `res.Ns` SOA TTL extraction before clearing `res.Answer` /
           `res.Ns` on negative spoofed alias responses.
  1.46.0 - [PERF/FIX] Deduplicated `lookupSpoofRecord` via `matchSpoofScope`,
           reused `staticIPv4Zero`/`staticIPv6Zero` and pre-sized `resp.Answer`
           on spoofed IP replies, wired `recordBlockMsgStats` in
           `sendSpoofReply`, and logged `NOERROR (NODATA)` consistently in
           verbose mode when a spoofed IP record has no family-matching RRs.
  1.45.0 - [PERF/FIX] Deferred `cnames` RR cloning in `spoofResponseWriter.WriteMsg`
           until `!hasTerminal`, reused `filterRRs`, and checked `fullMsgRcode`.
  1.44.0 - [OPTIMIZE/DEDUP] Consolidated spoofed CNAME, NODATA, and A/AAAA
           response builders/dispatchers into `newSpoofReply` / `sendSpoofReply`.
  1.43.0 - [SECURITY/FIX] Unwrapped `*spoofResponseWriter` (`baseW`) on direct
           terminal replies and recognized `w.originalQname` in `WriteMsg`.
  1.42.0 - [SECURITY/FIX] Derived `soaTTL` via `extractAuthorityTTL(res.Ns)`.
  1.41.0 - [SECURITY/FIX] Preserved configured RCODE/negative TTL floors on SOA.
  1.40.0 - [SECURITY/FIX] Capped negative SOA wire TTLs by `minAliasTTL`.
  1.39.0 - [SECURITY/FIX] Clamped terminal record TTLs to `minAliasTTL`.
  1.38.0 - [FIX] Applied `applyRcodeOnlyWireTTL` to positive spoofed responses.
*/

package main

import (
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

type spoofResponseWriter struct {
	dns.ResponseWriter
	originalQname string
	cnameTarget   string
	protocol      string
	maxUDPSize    int
	qtype         uint16
}

func (w *spoofResponseWriter) WriteMsg(res *dns.Msg) error {
	if res == nil {
		return nil
	}
	targetFqdn := strings.ToLower(dns.Fqdn(w.cnameTarget))
	origFqdn := strings.ToLower(dns.Fqdn(w.originalQname))

	var chainStack [64]string
	chainNames, minAliasTTL, exceeded := walkBailiwickChain(res.Answer, targetFqdn, 16, &chainStack)

	var finals []dns.RR
	hasCNAME := false

	if !exceeded {
		for _, rr := range res.Answer {
			if rr == nil {
				continue
			}
			rt := rr.Header().Rrtype
			ownerLower := strings.ToLower(rr.Header().Name)
			if ownerLower != origFqdn && !isValidBailiwickName(chainNames, ownerLower) {
				continue
			}
			switch {
			case rt == dns.TypeCNAME:
				hasCNAME = true
			case rt == dns.TypeDNAME || rt == dns.TypeRRSIG:
				continue
			case rt == w.qtype || w.qtype == dns.TypeANY:
				cloned := dns.Copy(rr)
				cloned.Header().Name = w.originalQname
				if minAliasTTL != ^uint32(0) && minAliasTTL > 0 && cloned.Header().Ttl > minAliasTTL {
					cloned.Header().Ttl = minAliasTTL
				}
				finals = append(finals, cloned)
			}
		}
	}

	origNs := res.Ns
	res.AuthenticatedData = false

	switch {
	case len(finals) > 0:
		res.Answer = finals
		res.Ns = nil
	case hasCNAME && w.qtype != dns.TypeRRSIG:
		var cnames []dns.RR
		rewroteHead := false
		for _, rr := range res.Answer {
			cname, ok := rr.(*dns.CNAME)
			if !ok {
				continue
			}
			ownerLower := strings.ToLower(cname.Hdr.Name)
			if ownerLower != origFqdn && !isValidBailiwickName(chainNames, ownerLower) {
				continue
			}
			cp := dns.Copy(cname).(*dns.CNAME)
			if !rewroteHead && strings.EqualFold(dns.Fqdn(cp.Hdr.Name), targetFqdn) {
				cp.Hdr.Name = w.originalQname
				rewroteHead = true
			}
			cnames = append(cnames, cp)
		}
		res.Answer = cnames
		res.Ns = nil
	default:
		res.Answer = nil
	}

	setQuestionName(res, w.originalQname)

	if len(res.Extra) > 0 {
		res.Extra = filterRRs(res.Extra, func(rr dns.RR) bool {
			return rr.Header().Rrtype == dns.TypeOPT
		})
	}

	if len(res.Answer) == 0 && !res.Truncated {
		effRcode := fullMsgRcode(res)
		if effRcode == dns.RcodeNameError || effRcode == dns.RcodeSuccess {
			soaTTL, hasSOATTL := extractAuthorityTTL(origNs)
			if !hasSOATTL || soaTTL == 0 {
				soaTTL = syntheticTTL
			}
			SetNegativeSOA(res, w.originalQname, soaTTL)
			applyRcodeOnlyWireTTL(res)
			capTTL := ^uint32(0)
			if minAliasTTL != ^uint32(0) && minAliasTTL > 0 {
				capTTL = minAliasTTL
			}
			if hasSOATTL && soaTTL > 0 && soaTTL < capTTL {
				minFloor, _ := rcodeTTLBounds(effRcode)
				if !isHardRcodeTTLOverride(effRcode) && soaTTL >= minFloor {
					capTTL = soaTTL
				}
			}
			if capTTL != ^uint32(0) {
				for _, rr := range res.Ns {
					if rr.Header().Ttl > capTTL {
						rr.Header().Ttl = capTTL
					}
					if soa, ok := rr.(*dns.SOA); ok && soa.Minttl > capTTL {
						soa.Minttl = capTTL
					}
				}
			}
		} else {
			res.Ns = nil
		}
	}

	if w.protocol == "UDP" && !res.Truncated && w.maxUDPSize > 0 && res.Len() > w.maxUDPSize {
		res.Truncated = true
		res.Authoritative = false
		res.Answer = nil
		res.Ns = nil
	}

	return w.ResponseWriter.WriteMsg(res)
}

func matchSpoofScope(exact map[string]spoofRecord, regexes []spoofRegexRecord, domain string) (spoofRecord, bool) {
	if exact != nil {
		if rec, ok := exact[domain]; ok {
			return rec, true
		}
	}
	for i := range regexes {
		if regexes[i].re.MatchString(domain) {
			return regexes[i].rec, true
		}
	}
	return spoofRecord{}, false
}

func lookupSpoofRecord(domain, clientGroup string, bypassGlobal bool) (spoofRecord, bool) {
	if clientGroup != "" {
		if rec, ok := matchSpoofScope(groupRRs[clientGroup], groupRRRegexes[clientGroup], domain); ok {
			return rec, true
		}
	}
	if !bypassGlobal {
		return matchSpoofScope(globalRRs, globalRRRegexes, domain)
	}
	return spoofRecord{}, false
}

func handleSpoofedRecords(w *dns.ResponseWriter, r *dns.Msg, q *dns.Question, qNameTrimmed *string, clientGroup, clientIP, clientID, protocol, protoEndpoint string, bypassGlobal bool) (bool, string) {
	record, found := lookupSpoofRecord(*qNameTrimmed, clientGroup, bypassGlobal)
	if !found || (record.CNAME == "" && len(record.IPs) == 0) {
		return false, ""
	}

	baseW := *w
	originalQname := q.Name
	var lastAlias string
	var visited [12]string
	visitedCount := 0

	if srw, ok := (*w).(*spoofResponseWriter); ok && srw.originalQname != "" {
		baseW = srw.ResponseWriter
		originalQname = srw.originalQname
		if origClean := lowerTrimDot(srw.originalQname); origClean != "" {
			visited[visitedCount] = origClean
			visitedCount++
		}
		if srw.cnameTarget != "" && (visitedCount == 0 || visited[visitedCount-1] != srw.cnameTarget) {
			visited[visitedCount] = srw.cnameTarget
			visitedCount++
		}
	}
	origTrimmed := lowerTrimDot(originalQname)

	newSpoofReply := func() *dns.Msg {
		resp := msgPool.Get().(*dns.Msg)
		*resp = dns.Msg{}
		resp.SetReply(r)
		resp.Authoritative = true
		setQuestionName(resp, originalQname)
		return resp
	}

	sendSpoofReply := func(resp *dns.Msg) {
		applyRcodeOnlyWireTTL(resp)
		recordBlockMsgStats(resp, origTrimmed)
		enforceUDPDefenses(r, resp, protocol, netip.Addr{}, nil)
		_ = baseW.WriteMsg(resp)
		msgPool.Put(resp)
	}

	abortLoop := func() (bool, string) {
		resp := newSpoofReply()
		resp.Authoritative = false
		resp.Rcode = dns.RcodeServerFailure
		PreserveEDNS0(r, resp)
		sendSpoofReply(resp)
		if logQueries || logSystem {
			if logSimple {
				logQuerySimple(protoEndpoint, clientIP, originalQname, qtypeName(q.Qtype), "SERVFAIL", "RRs Loop", false)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | [SPOOFED CNAME LOOP] | SERVFAIL", protocol, clientID, originalQname, qtypeName(q.Qtype))
			}
		}
		return true, ""
	}

	for hop := 0; record.CNAME != ""; hop++ {
		if hop >= 8 {
			return abortLoop()
		}
		targetClean := lowerTrimDot(record.CNAME)
		if targetClean == "" || !isValidQNAME(targetClean, dns.TypeA) {
			break
		}
		if strings.EqualFold(*qNameTrimmed, targetClean) || slices.Contains(visited[:visitedCount], targetClean) {
			return abortLoop()
		}
		if visitedCount < len(visited) {
			visited[visitedCount] = *qNameTrimmed
			visitedCount++
		}

		if q.Qtype == dns.TypeCNAME {
			resp := newSpoofReply()
			resp.Answer = []dns.RR{&dns.CNAME{
				Hdr:    dns.RR_Header{Name: originalQname, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: syntheticTTL},
				Target: dns.Fqdn(targetClean),
			}}
			sendSpoofReply(resp)
			if logQueries {
				if logSimple {
					logQuerySimple(protoEndpoint, clientIP, originalQname, "CNAME", "NOERROR", "RRs CNAME ("+targetClean+")", false)
				} else {
					log.Printf("[DNS] [%s] %s -> %s CNAME | [SPOOFED CNAME] | NOERROR", protocol, clientID, originalQname)
				}
			}
			return true, ""
		}

		q.Name = dns.Fqdn(targetClean)
		*qNameTrimmed = targetClean
		lastAlias = targetClean

		nextRec, nextFound := lookupSpoofRecord(targetClean, clientGroup, bypassGlobal)
		if !nextFound || (nextRec.CNAME == "" && len(nextRec.IPs) == 0) {
			record = spoofRecord{}
			break
		}
		record = nextRec
	}

	if lastAlias != "" {
		setQuestionName(r, q.Name)

		if len(record.IPs) == 0 {
			if srw, ok := (*w).(*spoofResponseWriter); ok {
				srw.cnameTarget = lastAlias
				return false, lastAlias
			}
			maxUDP := 512
			if opt := r.IsEdns0(); opt != nil && int(opt.UDPSize()) >= 512 {
				maxUDP = min(int(opt.UDPSize()), 1232)
			}
			*w = &spoofResponseWriter{
				ResponseWriter: baseW,
				originalQname:  originalQname,
				cnameTarget:    lastAlias,
				protocol:       protocol,
				maxUDPSize:     maxUDP,
				qtype:          q.Qtype,
			}
			return false, lastAlias
		}
	}

	if len(record.IPs) == 0 {
		return false, lastAlias
	}

	if q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA {
		IncrPolicyBlock()
		resp := newSpoofReply()
		SetNegativeSOA(resp, originalQname, syntheticTTL)
		sendSpoofReply(resp)
		if logQueries {
			if logSimple {
				logQuerySimple(protoEndpoint, clientIP, originalQname, qtypeName(q.Qtype), "NOERROR (NODATA)", "RRs", false)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | [SPOOFED] Unsupported Type | NODATA", protocol, clientID, originalQname, qtypeName(q.Qtype))
			}
		}
		return true, ""
	}

	wantV4 := q.Qtype == dns.TypeA
	matchCount := 0
	for _, ip := range record.IPs {
		if (wantV4 && ip.Is4()) || (!wantV4 && ip.Is6()) {
			matchCount++
		}
	}

	resp := newSpoofReply()
	isNullIP := false
	if matchCount > 0 {
		resp.Answer = make([]dns.RR, 0, matchCount)
		for _, ip := range record.IPs {
			if wantV4 && ip.Is4() {
				var rawIP net.IP
				if ip.IsUnspecified() {
					isNullIP = true
					rawIP = staticIPv4Zero
				} else {
					rawIP = ip.AsSlice()
				}
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: originalQname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: syntheticTTL},
					A:   rawIP,
				})
			} else if !wantV4 && ip.Is6() {
				var rawIP net.IP
				if ip.IsUnspecified() {
					isNullIP = true
					rawIP = staticIPv6Zero
				} else {
					rawIP = ip.AsSlice()
				}
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: originalQname, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: syntheticTTL},
					AAAA: rawIP,
				})
			}
		}
	} else {
		SetNegativeSOA(resp, originalQname, syntheticTTL)
	}

	if isNullIP {
		IncrPolicyBlock()
		RecordBlockEvent(clientIP, origTrimmed, "RRs (NULL-IP)")
	}
	sendSpoofReply(resp)

	if logQueries {
		rcStr := "NOERROR"
		switch {
		case matchCount == 0:
			rcStr = "NOERROR (NODATA)"
		case isNullIP:
			rcStr = "NOERROR (NULL-IP)"
		}
		if logSimple {
			logQuerySimple(protoEndpoint, clientIP, originalQname, qtypeName(q.Qtype), rcStr, "RRs IP", false)
		} else {
			log.Printf("[DNS] [%s] %s -> %s %s | [SPOOFED IP] | %s", protocol, clientID, originalQname, qtypeName(q.Qtype), rcStr)
		}
	}

	return true, ""
}
