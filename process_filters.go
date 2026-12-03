/*
File:    process_filters.go
Version: 2.44.0
Last Updated: 03-Dec-2026 07:32 CET
Description:
  Deep packet filtering for Target-Names, IP addresses, DNS Rebinding (SSRF)
  defense, shared global-block response dispatch, and RFC 1035 QNAME validation.

Changes:
  2.44.0 - [PERF/DEDUP] Replaced 36 `netip.Prefix` globals and linear scans in
           `isBogonAddr` with O(1) register bitmask checks (removing dead
           `bogonPrefixes`), deduplicated IDN/Domain-Policy target exits via
           `respondTargetAction`, skipped self-targets and duplicate targets in
           `checkTargetNames`, and wired `lookupDomainPolicy`.
  2.43.0 - [FIX/PERF] Case-insensitive `.arpa` suffix validation in
           `isValidQNAME`, skipped `checkTargetNames` on `A`/`AAAA` IPs, and
           fast-pathed `filterResponseIPs`.
  2.42.0 - [OPTIMIZE/DEDUP] Converted `checkTargetNames`, `filterResponseIPs`,
           and `filterRebinding` into `queryCtx` methods and extracted
           `respondGlobalBlock`.
  2.41.0 - [SECURITY/FIX] Permitted 254-byte trailing-dot FQDNs in `isValidQNAME`,
           checked `CheckRules` in `checkTargetNames`, and stripped invalidated
           `RRSIG` records in `filterResponseIPs`.
  2.40.0 - [FEAT] Applied `applyRcodeOnlyWireTTL` when `filterResponseIPs` strips all IPs.
  2.39.0 - [SECURITY/FIX] Cleared `resp.AuthenticatedData = false` when stripping IPs.
  2.38.0 - [SECURITY/FIX] Added `*dns.DNAME` target extraction in `checkTargetNames`.
  2.37.0 - [FEAT] Evaluated target names against `AnalyzeIDNHomograph`.
  2.36.0 - [SECURITY/FIX] Continued target scan when `globalBlockAction == BlockActionLog`.
  2.35.0 - [FIX] Emitted Simple Logging Mode audit lines on `BlockActionLog`.
*/

package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

var validQNAMEChars = func() [256]bool {
	var v [256]bool
	for i := '0'; i <= '9'; i++ {
		v[i] = true
	}
	for i := 'a'; i <= 'z'; i++ {
		v[i] = true
	}
	for i := 'A'; i <= 'Z'; i++ {
		v[i] = true
	}
	v['-'], v['_'], v['*'], v['/'], v['+'], v['='] = true, true, true, true, true, true
	return v
}()

func hasSuffixFold(s, suffix string) bool {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

func isValidQNAME(name string, qtype uint16) bool {
	l := len(name)
	maxLen := 253
	if l > 1 && name[l-1] == '.' {
		maxLen = 254
	}
	if l == 0 || l > maxLen {
		return false
	}
	if name == "." {
		return true
	}

	labelLen := 0
	var lastChar byte
	hasSlash := false

	for i := 0; i < l; i++ {
		c := name[i]
		if c == '.' {
			if labelLen == 0 || labelLen > 63 || lastChar == '-' {
				return false
			}
			labelLen = 0
			lastChar = c
			continue
		}
		if (labelLen == 0 && c == '-') || !validQNAMEChars[c] {
			return false
		}
		if c == '*' && ((i != 0 && name[i-1] != '.') || (i+1 < l && name[i+1] != '.')) {
			return false
		}
		if c == '/' {
			hasSlash = true
		}
		labelLen++
		lastChar = c
	}

	if labelLen > 0 && (labelLen > 63 || lastChar == '-') {
		return false
	}
	if hasSlash {
		if qtype != dns.TypePTR && qtype != dns.TypeSOA && qtype != dns.TypeNS && qtype != dns.TypeTXT {
			return false
		}
		if !hasSuffixFold(name, ".arpa.") && !hasSuffixFold(name, ".arpa") {
			return false
		}
	}
	return true
}

// isBogonAddr evaluates IANA special-purpose, RFC 1918, CGNAT, loopback,
// link-local, ULA, documentation, and multicast ranges in O(1).
func isBogonAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		switch b[0] {
		case 0, 10, 127:
			return true
		case 100:
			return b[1]&0xc0 == 64
		case 169:
			return b[1] == 254
		case 172:
			return b[1]&0xf0 == 16
		case 192:
			return (b[1] == 0 && (b[2] == 0 || b[2] == 2)) ||
				(b[1] == 31 && b[2] == 196) ||
				(b[1] == 52 && b[2] == 193) ||
				(b[1] == 88 && b[2] == 99) ||
				b[1] == 168 ||
				(b[1] == 175 && b[2] == 48)
		case 198:
			return b[1]&0xfe == 18 || (b[1] == 51 && b[2] == 100)
		case 203:
			return b[1] == 0 && b[2] == 113
		default:
			return b[0] >= 224
		}
	}

	b := addr.As16()
	if b[0] == 0xff || b[0]&0xfe == 0xfc || (b[0] == 0xfe && b[1]&0x80 != 0) {
		return true
	}
	hi := binary.BigEndian.Uint64(b[:8])
	switch {
	case hi == 0:
		top32 := binary.BigEndian.Uint32(b[8:12])
		return top32 == 0 || top32 == 0x0000ffff
	case hi == 0x0100000000000000:
		return true
	case hi == 0x0064ff9b00000000:
		return binary.BigEndian.Uint32(b[8:12]) == 0
	case hi>>16 == 0x0064ff9b0001,
		hi>>16 == 0x200100020000,
		hi>>16 == 0x200100040112:
		return true
	case hi>>32 == 0x20010003,
		hi>>32 == 0x20010db8:
		return true
	case hi>>36 == 0x2001001,
		hi>>36 == 0x2001002:
		return true
	case hi>>48 == 0x3ffe:
		return true
	}
	return false
}

func respondGlobalBlock(w dns.ResponseWriter, r *dns.Msg, qtype uint16, ttl uint32, cacheHit bool, protocol, protoEndpoint, clientIP, clientID, qNameDisplay, qTypeDisplay, qNameTrimmed, simpleReason, simpleLogOnly, verboseDrop, verboseLogOnly, verboseBlock string) bool {
	switch globalBlockAction {
	case BlockActionDrop:
		if logQueries {
			if logSimple {
				logQuerySimple(protoEndpoint, clientIP, qNameDisplay, qTypeDisplay, "DROP", simpleReason, cacheHit)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | %s | DROP", protocol, clientID, qNameDisplay, qTypeDisplay, verboseDrop)
			}
		}
		return true
	case BlockActionLog:
		if logQueries {
			if logSimple {
				log.Printf("[DNS] [%s] %s -> %s %s | %s", protoEndpoint, clientIP, qNameDisplay, qTypeDisplay, simpleLogOnly)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | %s | %s", protocol, clientID, qNameDisplay, qTypeDisplay, verboseLogOnly, getBlockActionLogStr(qtype))
			}
		}
		return false
	default:
		sendSynthesizedBlock(w, r, ttl, qNameTrimmed, protocol)
		if logQueries {
			rcStr := getBlockActionLogStr(qtype)
			if logSimple {
				logQuerySimple(protoEndpoint, clientIP, qNameDisplay, qTypeDisplay, rcStr, simpleReason, cacheHit)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | %s | %s", protocol, clientID, qNameDisplay, qTypeDisplay, verboseBlock, rcStr)
			}
		}
		return true
	}
}

func (qc *queryCtx) respondBlock(ttl uint32, cacheHit bool, simpleReason, simpleLogOnly, verboseDrop, verboseLogOnly, verboseBlock string) bool {
	return respondGlobalBlock(qc.w, qc.r, qc.q.Qtype, ttl, cacheHit, qc.protocol, qc.protoEndpoint, qc.clientIP, qc.clientID, qc.originalQName, qc.qtypeStr(), qc.originalQNameTrimmed, simpleReason, simpleLogOnly, verboseDrop, verboseLogOnly, verboseBlock)
}

func (qc *queryCtx) enforceResponseChecks(msg *dns.Msg, cacheHit bool) bool {
	return qc.enforceForSaleResponseCheck(msg, cacheHit) ||
		qc.enforceParkedResponseCheck(msg, cacheHit) ||
		qc.enforceRFCComplianceResponseCheck(msg, cacheHit)
}

func (qc *queryCtx) runPostFilters(msg **dns.Msg, cacheHit bool) bool {
	if qc.checkTargetNames(*msg, cacheHit) {
		return true
	}
	*msg = transformResponse(*msg, qc.q.Qtype, qc.doBit, true)
	return qc.filterResponseIPs(*msg, cacheHit) || qc.filterRebinding(*msg, cacheHit)
}

func rrAnswerIP(rr dns.RR) (netip.Addr, bool) {
	switch rec := rr.(type) {
	case *dns.A:
		if a, ok := netip.AddrFromSlice(rec.A); ok {
			return a.Unmap(), true
		}
	case *dns.AAAA:
		if a, ok := netip.AddrFromSlice(rec.AAAA); ok {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func rrTargetDomain(rr dns.RR) string {
	switch rec := rr.(type) {
	case *dns.CNAME:
		return rec.Target
	case *dns.DNAME:
		return rec.Target
	case *dns.MX:
		return rec.Mx
	case *dns.NS:
		return rec.Ns
	case *dns.PTR:
		return rec.Ptr
	case *dns.SRV:
		return rec.Target
	case *dns.SOA:
		return rec.Ns
	case *dns.SVCB:
		return rec.Target
	case *dns.HTTPS:
		return rec.Target
	default:
		return ""
	}
}

func ipFilterLogParts(reason, cat, matchedApex string) (logPrefix, catStr string) {
	logPrefix = "PARENTAL"
	if strings.HasPrefix(reason, "Domain Policy") {
		logPrefix = "POLICY"
		if _, after, ok := strings.Cut(reason, "("); ok {
			catStr = " (" + after
		}
	} else if cat != "" {
		catStr = fmt.Sprintf(" (Category: %s, rule: %s)", cat, matchedApex)
	}
	return logPrefix, catStr
}

func (qc *queryCtx) respondTargetAction(target string, actionCode int, logOnly, cacheHit, isIDN bool, recordReason, simpleLogOnly, verboseLogPrefix, detail, verboseLogAction string) bool {
	if isIDN {
		IncrIDNHomographBlock()
	} else {
		IncrPolicyBlock()
	}
	RecordBlockEvent(qc.clientIP, target, recordReason)

	qStr := qc.qtypeStr()
	if logOnly {
		if logQueries {
			if logSimple {
				log.Printf("[DNS] [%s] %s -> %s %s | %s",
					qc.protoEndpoint, qc.clientIP, qc.originalQName, qStr, simpleLogOnly)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | %s (%s) | %s",
					qc.protocol, qc.clientID, qc.originalQName, qStr,
					qc.annotateAlias(verboseLogPrefix+" BLOCK TARGET (LOG ONLY)"), detail, verboseLogAction)
			}
		}
		return false
	}

	dropped := writePolicyAction(qc.w, qc.r, actionCode)
	if logQueries {
		actionLogStr := policyActionLogStr(actionCode, qc.q.Qtype)
		if logSimple {
			logQuerySimple(qc.protoEndpoint, qc.clientIP, qc.originalQName, qStr, actionLogStr, recordReason, cacheHit)
		} else {
			statusMark := verboseLogPrefix + " BLOCK TARGET"
			if dropped {
				statusMark = verboseLogPrefix + " DROP TARGET"
			}
			log.Printf("[DNS] [%s] %s -> %s %s | %s (%s) | %s",
				qc.protocol, qc.clientID, qc.originalQName, qStr,
				qc.annotateAlias(statusMark), detail, actionLogStr)
		}
	}
	return true
}

func (qc *queryCtx) checkTargetNames(resp *dns.Msg, cacheHit bool) bool {
	if !cfg.Server.TargetName || resp == nil || len(resp.Answer) == 0 {
		return false
	}

	hasPar := qc.hasParentalIdentity()
	hasDP := hasDomainPolicy.Load()
	var seenBuf [8]string
	seen := seenBuf[:0]

	for _, rr := range resp.Answer {
		if rr == nil {
			continue
		}
		rawTarget := rrTargetDomain(rr)
		if rawTarget == "" || rawTarget == "." {
			continue
		}
		target := lowerTrimDot(rawTarget)
		if target == "" || !isValidQNAME(target, dns.TypeA) {
			continue
		}
		if qc.q.Qtype != dns.TypePTR && (target == qc.qNameTrimmed || target == qc.originalQNameTrimmed) {
			continue
		}
		if slices.Contains(seen, target) {
			continue
		}
		if len(seen) < len(seenBuf) {
			seen = append(seen, target)
		}

		targetBypass := qc.bypassPolicies

		// 0. Custom Rules
		if !targetBypass {
			if ruleAct, ruleMatch := CheckRules(target, qc.clientGroup); ruleAct == "ALLOW" {
				targetBypass = true
			} else if ruleAct == "BLOCK" {
				IncrPolicyBlock()
				reason := "Custom Rule Target (" + ruleMatch + ")"
				if qc.clientGroup != "" && qc.clientGroup != "global" {
					reason += " [" + qc.clientGroup + "]"
				}
				RecordBlockEvent(qc.clientIP, target, reason)
				if qc.respondBlock(syntheticTTL, cacheHit, reason,
					"CUSTOM RULE BLOCK TARGET (LOG ONLY): "+reason,
					"CUSTOM RULE DROP TARGET ("+ruleMatch+")",
					"CUSTOM RULE BLOCK TARGET (LOG ONLY) ("+ruleMatch+")",
					"CUSTOM RULE BLOCK TARGET ("+ruleMatch+")") {
					return true
				}
				continue
			}
		}

		// 1. IDN Homograph / Punycode Protection
		if hasIDNHomograph && !targetBypass && !qc.bypassGlobal {
			if violated, reason := AnalyzeIDNHomograph(target); violated {
				logOnly := idnAction == "LOG" || (idnAction == "BLOCK" && globalBlockAction == BlockActionLog)
				if qc.respondTargetAction(target, idnActionCode, logOnly, cacheHit, true,
					reason+" (Target)", "IDN HOMOGRAPH TARGET (LOG ONLY): "+reason,
					"IDN HOMOGRAPH", reason, "LOG") {
					return true
				}
			}
		}

		// 2. Global Domain Policies
		if hasDP && !targetBypass && !qc.bypassGlobal {
			if policyAction, policyBlocked, policyMatched := lookupDomainPolicy(target); policyBlocked {
				polLabel := "Domain Policy (" + policyMatched + ")"
				logOnly := policyAction == PolicyActionBlock && globalBlockAction == BlockActionLog
				if qc.respondTargetAction(target, policyAction, logOnly, cacheHit, false,
					"Domain Policy Target ("+policyMatched+")",
					"POLICY BLOCK TARGET (LOG ONLY): "+polLabel,
					"POLICY", polLabel, getBlockActionLogStr(qc.q.Qtype)) {
					return true
				}
				continue
			}
		}

		// 3. Parental Control Profiles
		if hasPar {
			blocked, blockTTL, _, reason, cat, matchedApex := qc.checkParentalTarget(target, netip.Addr{}, true, targetBypass)
			if blocked {
				IncrParentalBlock()
				RecordBlockEvent(qc.clientIP, target, reason+" (Target)")

				catStr := ""
				if cat != "" {
					catStr = fmt.Sprintf(" (Category: %s, apex: %s)", cat, matchedApex)
				}
				if qc.respondBlock(blockTTL, cacheHit, "Parental Target ("+reason+")",
					"PARENTAL BLOCK TARGET (LOG ONLY): "+reason,
					"PARENTAL DROP TARGET",
					"PARENTAL BLOCK TARGET (LOG ONLY)"+catStr,
					"PARENTAL BLOCK TARGET"+catStr) {
					return true
				}
			}
		}
	}
	return false
}

func (qc *queryCtx) filterResponseIPs(resp *dns.Msg, cacheHit bool) bool {
	if !cfg.Server.FilterIPs || resp == nil || len(resp.Answer) == 0 {
		return false
	}

	var policyCIDRs []dpCidrEntry
	if hasDomainPolicy.Load() && !qc.bypassPolicies && !qc.bypassGlobal {
		if cidrs := domainPolicyCIDRSnap.Load(); cidrs != nil {
			policyCIDRs = *cidrs
		}
	}

	checkPar := false
	if qc.hasParentalIdentity() && !qc.bypassPolicies {
		if cd := catMap.Load(); cd != nil && (len(cd.ips) > 0 || len(cd.cidrs) > 0) {
			checkPar = true
		}
	}
	if !checkPar && len(policyCIDRs) == 0 {
		return false
	}

	var (
		keptAnswers   []dns.RR
		removedIPs    int
		totalIPs      int
		blockCat      string
		blockApex     string
		blockBlockTTL uint32
		blockReason   string
	)

	qStr := qc.qtypeStr()

	for i, rr := range resp.Answer {
		targetAddr, isIP := rrAnswerIP(rr)
		if !isIP {
			if keptAnswers != nil {
				keptAnswers = append(keptAnswers, rr)
			}
			continue
		}

		totalIPs++
		var (
			blocked     bool
			blockTTL    uint32
			reason      string
			cat         string
			matchedApex string
		)
		if checkPar {
			blocked, blockTTL, _, reason, cat, matchedApex = qc.checkParentalTarget("", targetAddr, true, false)
		}
		if !blocked && len(policyCIDRs) > 0 {
			for _, c := range policyCIDRs {
				if c.prefix.Contains(targetAddr) {
					blocked, blockTTL = true, syntheticTTL
					matchedApex = c.prefix.String()
					reason = "Domain Policy IP Filter (" + matchedApex + ")"
					break
				}
			}
		}

		if !blocked {
			if keptAnswers != nil {
				keptAnswers = append(keptAnswers, rr)
			}
			continue
		}

		ipStr := targetAddr.String()
		IncrFilteredIP(ipStr, qc.originalQNameTrimmed)
		RecordBlockEvent(qc.clientIP, qc.originalQNameTrimmed, reason+" (IP Filter: "+ipStr+" rule: "+matchedApex+")")

		if globalBlockAction == BlockActionLog {
			if keptAnswers != nil {
				keptAnswers = append(keptAnswers, rr)
			}
			if logQueries {
				if logSimple {
					log.Printf("[DNS] [%s] %s -> %s %s | IP FILTERED (LOG ONLY): %s (%s)",
						qc.protoEndpoint, qc.clientIP, qc.originalQName, qStr, ipStr, reason)
				} else {
					logPrefix, catStr := ipFilterLogParts(reason, cat, matchedApex)
					log.Printf("[DNS] [%s] %s -> %s %s | %s IP FILTERED (LOG ONLY)%s | Retained %s",
						qc.protocol, qc.clientID, qc.originalQName, qStr, logPrefix, catStr, ipStr)
				}
			}
			continue
		}

		if keptAnswers == nil {
			keptAnswers = make([]dns.RR, 0, len(resp.Answer)-1)
			keptAnswers = append(keptAnswers, resp.Answer[:i]...)
		}
		removedIPs++
		blockCat, blockApex, blockBlockTTL, blockReason = cat, matchedApex, blockTTL, reason

		if logQueries && !logSimple {
			logPrefix, catStr := ipFilterLogParts(reason, cat, matchedApex)
			log.Printf("[DNS] [%s] %s -> %s %s | %s IP FILTERED%s | Removed %s",
				qc.protocol, qc.clientID, qc.originalQName, qStr, logPrefix, catStr, ipStr)
		}
	}

	if removedIPs == 0 {
		return false
	}

	if removedIPs == totalIPs {
		if strings.HasPrefix(blockReason, "Domain Policy") {
			IncrPolicyBlock()
		} else {
			IncrParentalBlock()
		}
		logPrefix, catStr := ipFilterLogParts(blockReason, blockCat, blockApex)
		return qc.respondBlock(blockBlockTTL, cacheHit, "IP Filter ("+blockReason+")", "",
			logPrefix+" DROP IP FILTER"+catStr, "",
			logPrefix+" BLOCK IP FILTER"+catStr)
	}

	resp.AuthenticatedData = false
	resp.Answer = stripRRSIGRecords(keptAnswers)
	if len(resp.Answer) == 0 && len(qc.r.Question) > 0 {
		SetNegativeSOA(resp, qc.r.Question[0].Name, syntheticTTL)
		applyRcodeOnlyWireTTL(resp)
	}
	return false
}

func (qc *queryCtx) filterRebinding(resp *dns.Msg, cacheHit bool) bool {
	if !hasRebindingProtection || resp == nil || len(resp.Answer) == 0 {
		return false
	}

	var blockedIP string
	for _, rr := range resp.Answer {
		addr, ok := rrAnswerIP(rr)
		if !ok || !addr.IsValid() || addr.IsUnspecified() {
			continue
		}
		if isBogonAddr(addr) {
			blockedIP = addr.String()
			break
		}
	}
	if blockedIP == "" {
		return false
	}

	IncrRebindingBlock()
	RecordBlockEvent(qc.clientIP, qc.originalQNameTrimmed, "DNS Rebinding Protection")

	return qc.respondBlock(syntheticTTL, cacheHit,
		"DNS Rebinding ("+blockedIP+")",
		"REBINDING BLOCK (LOG ONLY): Bogon IP "+blockedIP,
		"DROPPED (DNS Rebinding/Bogon IP: "+blockedIP+")",
		"BLOCKED (DNS Rebinding/Bogon IP: "+blockedIP+") (LOG ONLY)",
		"BLOCKED (DNS Rebinding/Bogon IP: "+blockedIP+")")
}
