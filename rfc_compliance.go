/*
File:    rfc_compliance.go
Version: 1.22.0
Last Updated: 02-Dec-2026 15:35 CET
Description:
  RFC Compliance & CNAME/DNAME Indirection validation engine for sdproxy.
  Enforces structural invariants across NS, MX, SRV, SOA, PTR, CNAME, and DNAME.

Changes:
  1.22.0 - [CONSOLIDATE/PERF] Wired `probeKindRFCDomain` / `probeKindRFCTarget`,
           `runSingleFlightProbe`, and `checkDomainProbe` onto `sharedProbeCache`
           (retiring `rfcSFGroup`), unified CNAME/DNAME chain resolution into
           `aliasTable` with RFC 6672 longest-suffix DNAME matching (retiring
           `expandDNAMEAliases`), eliminated per-RR `dns.Fqdn` + `ToLower` heap
           allocations in `inspectMsgRFCCompliance`, and gated `isIPLiteralHost`
           with `looksLikeIPLiteral`.
  1.21.0 - [FIX/OPTIMIZE] Checked `fullMsgRcode` across probes and response
           checks, fixed `PTR` cross-apex false positives under `strict: true`,
           and deduplicated indirection checks via `checkIndirection`.
  1.20.0 - [OPTIMIZE/DEDUP] Wired `walkProbeAncestors`, `raceDomainProbes`,
           `isProtectedZoneBoundary`, and `expandDNAMEAliases`.
  1.19.0 - [OPTIMIZE/DEDUP] Unified `InitRFCCompliance` via `parseFeatureAction`
           and delegated probe/verdict helpers onto `probeTargetParams` and `queryCtx`.
  1.18.0 - [SECURITY/CONCURRENCY] Isolated sub-probes inside `probeDomainNSIndirection`
           SingleFlight and tracked transient probe failures (`matchedTag: "fail"`).
  1.17.0 - [SECURITY/FIX] Used `isSynth` from `CacheGet` and added nil `group` guards.
  1.16.0 - [SECURITY/FIX] Checked `exceeded` returned by `walkBailiwickChain`.
  1.15.0 - [REFACTOR/PERF] Switched to shared `probeVerdictCache` and `walkBailiwickChain`.
  1.14.0 - [PERF/FIX] Guarded `CacheSetSynth` with `!cacheHit`.
  1.13.0 - [PERF/FIX] Added `allowNetworkProbe` to `probeTargetHasCNAME`.
*/

package main

import (
	"context"
	"log"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	rfcMinTTL          = 300 * time.Second
	rfcMaxTTL          = 3600 * time.Second
	rfcNegTTL          = 900 * time.Second
	rfcFailTTL         = 60 * time.Second
	rfcProbeBudget     = 1500 * time.Millisecond
	rfcMaxTargetProbes = 4
)

var (
	rfcAction     string
	rfcActionCode int
	rfcStrict     bool

	rfcCheckNS    bool
	rfcCheckMX    bool
	rfcCheckSRV   bool
	rfcCheckSOA   bool
	rfcCheckPTR   bool
	rfcCheckCNAME bool

	rfcCache *probeVerdictCache
)

func InitRFCCompliance() {
	var ok bool
	ok, rfcAction, rfcActionCode = parseFeatureAction(cfg.Server.RFCCompliance.Action, "RFC-COMPLIANCE", "server.rfc_compliance.action", false)
	if !ok {
		hasRFCCompliance = false
		return
	}

	rfcStrict = cfg.Server.RFCCompliance.Strict
	rfcCheckNS, rfcCheckMX, rfcCheckSRV, rfcCheckSOA, rfcCheckPTR, rfcCheckCNAME = false, false, false, false, false, false

	allChecks := [...]struct {
		name string
		flag *bool
	}{
		{"NS", &rfcCheckNS},
		{"MX", &rfcCheckMX},
		{"SRV", &rfcCheckSRV},
		{"SOA", &rfcCheckSOA},
		{"PTR", &rfcCheckPTR},
		{"CNAME", &rfcCheckCNAME},
	}

	var activeChecks []string
	enableCheck := func(name string, fp *bool) {
		if !*fp {
			*fp = true
			activeChecks = append(activeChecks, name)
		}
	}

	if len(cfg.Server.RFCCompliance.Checks) == 0 {
		for _, c := range allChecks {
			if c.name != "PTR" {
				enableCheck(c.name, c.flag)
			}
		}
	} else {
		for _, raw := range cfg.Server.RFCCompliance.Checks {
			for _, tok := range strings.Split(raw, ",") {
				switch c := strings.ToUpper(strings.TrimSpace(tok)); c {
				case "ALL", "*":
					for _, item := range allChecks {
						enableCheck(item.name, item.flag)
					}
				default:
					for _, item := range allChecks {
						if item.name == c {
							enableCheck(item.name, item.flag)
							break
						}
					}
				}
			}
		}
	}

	if len(activeChecks) == 0 {
		hasRFCCompliance = false
		rfcAction = "DISABLED"
		return
	}

	rfcCache = newProbeVerdictCache()
	hasRFCCompliance = true

	if logSystem {
		log.Printf("[RFC-COMPLIANCE] Active (Action: %s, Strict Cross-Apex: %v, Checks: %s)",
			rfcAction, rfcStrict, strings.Join(activeChecks, ", "))
	}
}

func sameDomainApex(a, b string) bool {
	ca, cb := lowerTrimDot(a), lowerTrimDot(b)
	if ca == "" || cb == "" {
		return false
	}
	if ca == cb {
		return true
	}
	apexA, _ := extractETLDPlusOne(ca)
	apexB, _ := extractETLDPlusOne(cb)
	return apexA != "" && apexA == apexB
}

func isIndirectionActionable(refName, cnameTarget string) bool {
	return !rfcStrict || !sameDomainApex(refName, cnameTarget)
}

func isIPLiteralHost(h string) bool {
	clean := lowerTrimDot(h)
	if !looksLikeIPLiteral(clean) {
		return false
	}
	_, err := netip.ParseAddr(clean)
	return err == nil
}

func matchesBailiwickClean(validNames []string, cleanOwner string) bool {
	for _, vn := range validNames {
		if strings.TrimSuffix(vn, ".") == cleanOwner {
			return true
		}
	}
	return false
}

type aliasTable struct {
	cnames map[string]string
	dnames [][2]string
}

func (a *aliasTable) addCNAME(owner, target string) {
	if a.cnames == nil {
		a.cnames = make(map[string]string, 4)
	}
	a.cnames[owner] = target
}

func (a *aliasTable) addDNAME(owner, target string) {
	a.dnames = append(a.dnames, [2]string{owner, target})
}

func (a *aliasTable) step(name string) (string, bool) {
	if next, ok := a.cnames[name]; ok && next != "" {
		return next, true
	}
	bestIdx, bestLen := -1, 0
	for i, dn := range a.dnames {
		if len(dn[0]) > bestLen && hasDotSuffix(name, dn[0]) {
			bestIdx, bestLen = i, len(dn[0])
		}
	}
	if bestIdx >= 0 {
		dn := a.dnames[bestIdx]
		if synth := lowerTrimDot(name[:len(name)-bestLen] + dn[1]); len(synth) <= 253 && synth != "" {
			return synth, true
		}
	}
	return "", false
}

func (a *aliasTable) resolve(startOwner, refOwner string) (target string, found bool, hasLoop bool) {
	cur, ok := a.step(startOwner)
	if !ok {
		return "", false, false
	}
	var visited [10]string
	visited[0] = startOwner
	visitedCount := 1
	last := cur

	for range 8 {
		if slices.Contains(visited[:visitedCount], cur) {
			return cur, true, true
		}
		if visitedCount < len(visited) {
			visited[visitedCount] = cur
			visitedCount++
		}
		if rfcStrict && (!sameDomainApex(refOwner, cur) || !sameDomainApex(startOwner, cur)) {
			last = cur
		}
		next, exists := a.step(cur)
		if !exists {
			break
		}
		if !rfcStrict {
			last = next
		}
		cur = next
	}
	return last, true, false
}

func probeTargetHasCNAME(parentCtx context.Context, p probeTargetParams, target string, allowNetworkProbe bool) (hasCNAME bool, cnameTarget string, probeOK bool) {
	cleanTarget := lowerTrimDot(target)
	if cleanTarget == "" || len(cleanTarget) > 253 {
		return false, "", true
	}

	ck := probeCacheKey{routeIdx: p.routeIdx, kind: probeKindRFCTarget, domain: cleanTarget}
	fqdn := dns.Fqdn(cleanTarget)

	buildCacheEntry := func(msg *dns.Msg) probeCacheEntry {
		if msg == nil {
			return probeCacheEntry{matchedTag: "fail", expireNano: time.Now().Add(rfcFailTTL).UnixNano()}
		}
		if rc := fullMsgRcode(msg); rc != dns.RcodeSuccess && rc != dns.RcodeNameError {
			return probeCacheEntry{matchedTag: "fail", expireNano: time.Now().Add(rfcFailTTL).UnixNano()}
		}
		var chainBuf [64]string
		validNames, _, exceeded := walkBailiwickChain(msg.Answer, fqdn, 8, &chainBuf)
		if exceeded {
			return probeCacheEntry{matchedTag: "fail", expireNano: time.Now().Add(rfcFailTTL).UnixNano()}
		}

		minTTL := uint32(3600)
		var aliases aliasTable

		for _, rr := range msg.Answer {
			if rr == nil || !matchesBailiwickClean(validNames, lowerTrimDot(rr.Header().Name)) {
				continue
			}
			switch r := rr.(type) {
			case *dns.CNAME:
				aliases.addCNAME(lowerTrimDot(r.Hdr.Name), lowerTrimDot(r.Target))
				if r.Hdr.Ttl > 0 && r.Hdr.Ttl < minTTL {
					minTTL = r.Hdr.Ttl
				}
			case *dns.DNAME:
				aliases.addDNAME(lowerTrimDot(r.Hdr.Name), lowerTrimDot(r.Target))
				if r.Hdr.Ttl > 0 && r.Hdr.Ttl < minTTL {
					minTTL = r.Hdr.Ttl
				}
			}
		}

		if resolved, ok, _ := aliases.resolve(cleanTarget, cleanTarget); ok {
			return probeCacheEntry{
				positive:   true,
				secondary:  resolved,
				expireNano: time.Now().Add(clampProbeTTL(minTTL, rfcMinTTL, rfcMaxTTL)).UnixNano(),
			}
		}
		return probeCacheEntry{expireNano: time.Now().Add(rfcNegTTL).UnixNano()}
	}

	checkMainCache := func(storeNow int64) (probeCacheEntry, bool) {
		var cached probeCacheEntry
		for _, qtype := range [3]uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME} {
			if p.tryMainCache(cleanTarget, qtype, func(pooled *dns.Msg) bool {
				cached = buildCacheEntry(pooled)
				rfcCache.Set(ck, cached, storeNow)
				return true
			}) {
				return cached, true
			}
		}
		return probeCacheEntry{}, false
	}

	if !allowNetworkProbe || p.group == nil {
		now := time.Now().UnixNano()
		if entry, ok := rfcCache.Get(ck, now); ok {
			return entry.positive, entry.secondary, entry.matchedTag != "fail"
		}
		if parentCtx.Err() != nil {
			return false, "", false
		}
		if entry, hit := checkMainCache(now); hit {
			return entry.positive, entry.secondary, entry.matchedTag != "fail"
		}
		return false, "", false
	}

	res, ok := runSingleFlightProbe(parentCtx, rfcCache, "rt|", ck, checkMainCache, func(_ int64) probeCacheEntry {
		ctx, cancel := context.WithTimeout(WithBypassUpstreamThrottle(context.Background()), rfcProbeBudget)
		resp, exOK := p.exchangeProbe(ctx, fqdn, dns.TypeA)
		cancel()

		var entry probeCacheEntry
		if !exOK {
			entry = probeCacheEntry{matchedTag: "fail", expireNano: time.Now().Add(rfcFailTTL).UnixNano()}
		} else {
			entry = buildCacheEntry(resp)
		}
		rfcCache.Set(ck, entry, time.Now().UnixNano())
		return entry
	})
	if !ok {
		return false, "", false
	}
	return res.positive, res.secondary, res.matchedTag != "fail"
}

func (qc *queryCtx) inspectMsgRFCCompliance(msg *dns.Msg, allowNetworkProbe bool) (violated bool, reason, ownerZone string) {
	if msg == nil || (len(msg.Answer) == 0 && len(msg.Ns) == 0) {
		return false, "", ""
	}
	if rc := fullMsgRcode(msg); rc != dns.RcodeSuccess && rc != dns.RcodeNameError {
		return false, "", ""
	}

	var initQName, qDomainClean string
	if len(msg.Question) > 0 {
		initQName = strings.ToLower(msg.Question[0].Name)
		qDomainClean = strings.TrimSuffix(initQName, ".")
	} else if qc.qNameTrimmed != "" {
		qDomainClean = qc.qNameTrimmed
		initQName = dns.Fqdn(qc.qNameTrimmed)
	}

	var chainStack [64]string
	validNames, _, exceeded := walkBailiwickChain(msg.Answer, initQName, 16, &chainStack)
	if exceeded {
		if rfcCheckCNAME {
			return true, "RFC 1034 CNAME/DNAME Chain Exceeded (" + qDomainClean + ")", ""
		}
		return false, "", ""
	}

	isInBailiwick := func(cleanOwner string, allowAncestor bool) bool {
		if len(validNames) == 0 || matchesBailiwickClean(validNames, cleanOwner) {
			return true
		}
		if !allowAncestor || isProtectedZoneBoundary(cleanOwner) {
			return false
		}
		for _, vn := range validNames {
			if hasDotSuffix(strings.TrimSuffix(vn, "."), cleanOwner) {
				return true
			}
		}
		return false
	}

	var aliases aliasTable
	var inPacketCanonical map[string]bool

	for _, rr := range msg.Answer {
		if rr == nil {
			continue
		}
		ownerLower := lowerTrimDot(rr.Header().Name)
		if !isInBailiwick(ownerLower, false) {
			continue
		}
		switch r := rr.(type) {
		case *dns.CNAME:
			aliases.addCNAME(ownerLower, lowerTrimDot(r.Target))
		case *dns.DNAME:
			aliases.addDNAME(ownerLower, lowerTrimDot(r.Target))
		case *dns.A, *dns.AAAA:
			if inPacketCanonical == nil {
				inPacketCanonical = make(map[string]bool, 4)
			}
			inPacketCanonical[ownerLower] = true
		}
	}

	if rfcCheckCNAME && len(msg.Answer) > 0 {
		type ownerMask struct {
			cnameCount int
			cnameTarg  string
			dnameCount int
			dnameTarg  string
			hasOther   bool
			otherType  uint16
		}
		type ownerEntry struct {
			name string
			info ownerMask
		}
		var ownersBuf [16]ownerEntry
		owners := ownersBuf[:0]

		findOwner := func(name string) *ownerMask {
			for i := range owners {
				if owners[i].name == name {
					return &owners[i].info
				}
			}
			owners = append(owners, ownerEntry{name: name})
			return &owners[len(owners)-1].info
		}

		crossApex := func(owner, targ string) bool {
			return !sameDomainApex(qc.qNameTrimmed, targ) || !sameDomainApex(owner, targ)
		}

		for _, rr := range msg.Answer {
			if rr == nil {
				continue
			}
			hdr := rr.Header()
			rt := hdr.Rrtype
			if rt == dns.TypeRRSIG || rt == dns.TypeNSEC || rt == dns.TypeNSEC3 || rt == dns.TypeOPT {
				continue
			}
			ownerLower := lowerTrimDot(hdr.Name)
			if !isInBailiwick(ownerLower, false) {
				continue
			}
			om := findOwner(ownerLower)

			switch r := rr.(type) {
			case *dns.CNAME:
				targLower := lowerTrimDot(r.Target)
				if targLower == "" || isIPLiteralHost(targLower) {
					return true, "RFC 1035 CNAME Target IP Literal (" + ownerLower + " -> " + targLower + ")", ""
				}
				if ownerLower == targLower {
					return true, "RFC 2181 CNAME Self-Loop (" + ownerLower + ")", ""
				}
				if resolvedTarg, _, hasLoop := aliases.resolve(ownerLower, ownerLower); hasLoop {
					return true, "RFC 1034 CNAME Loop (" + ownerLower + " -> " + targLower + ")", ""
				} else if rfcStrict && resolvedTarg != "" && crossApex(ownerLower, resolvedTarg) {
					return true, "RFC Strict Cross-Apex CNAME (" + ownerLower + " -> " + resolvedTarg + ")", ""
				}
				if rfcStrict && crossApex(ownerLower, targLower) {
					return true, "RFC Strict Cross-Apex CNAME (" + ownerLower + " -> " + targLower + ")", ""
				}
				om.cnameCount++
				if om.cnameCount > 1 && om.cnameTarg != targLower {
					return true, "RFC 2181 Multiple CNAMEs (" + ownerLower + ")", ""
				}
				om.cnameTarg = targLower
				if om.dnameCount > 0 {
					return true, "RFC 6672 CNAME/DNAME Coexistence Violation (" + ownerLower + ")", ""
				}
				if om.hasOther {
					return true, "RFC 2181 CNAME Exclusivity Violation (" + ownerLower + " with " + qtypeName(om.otherType) + ")", ""
				}

			case *dns.DNAME:
				targLower := lowerTrimDot(r.Target)
				if targLower == "" || isIPLiteralHost(targLower) {
					return true, "RFC 6672 DNAME Target IP Literal (" + ownerLower + " -> " + targLower + ")", ""
				}
				if ownerLower == targLower || hasDotSuffix(targLower, ownerLower) {
					return true, "RFC 6672 DNAME Self-Loop (" + ownerLower + " -> " + targLower + ")", ""
				}
				for _, vn := range validNames {
					vnClean := strings.TrimSuffix(vn, ".")
					if hasDotSuffix(vnClean, ownerLower) {
						if resolvedTarg, _, hasLoop := aliases.resolve(vnClean, ownerLower); hasLoop {
							return true, "RFC 6672 DNAME Loop (" + ownerLower + " -> " + targLower + ")", ""
						} else if rfcStrict && resolvedTarg != "" && crossApex(ownerLower, resolvedTarg) {
							return true, "RFC Strict Cross-Apex DNAME (" + ownerLower + " -> " + resolvedTarg + ")", ""
						}
					}
				}
				if rfcStrict && crossApex(ownerLower, targLower) {
					return true, "RFC Strict Cross-Apex DNAME (" + ownerLower + " -> " + targLower + ")", ""
				}
				om.dnameCount++
				if om.dnameCount > 1 && om.dnameTarg != targLower {
					return true, "RFC 6672 Multiple DNAMEs (" + ownerLower + ")", ""
				}
				om.dnameTarg = targLower
				if om.cnameCount > 0 {
					return true, "RFC 6672 CNAME/DNAME Coexistence Violation (" + ownerLower + ")", ""
				}

			default:
				om.hasOther, om.otherType = true, rt
				if om.cnameCount > 0 {
					return true, "RFC 2181 CNAME Exclusivity Violation (" + ownerLower + " with " + qtypeName(rt) + ")", ""
				}
			}
		}

		if len(msg.Ns) > 0 {
			for i := range owners {
				if owners[i].info.cnameCount > 0 {
					cOwner := owners[i].name
					for _, nsRR := range msg.Ns {
						if nsRR == nil {
							continue
						}
						nsType := nsRR.Header().Rrtype
						if (nsType == dns.TypeSOA || nsType == dns.TypeNS) && lowerTrimDot(nsRR.Header().Name) == cOwner && isInBailiwick(cOwner, true) {
							return true, "RFC 2181 CNAME at Zone Apex (" + cOwner + " with " + qtypeName(nsType) + ")", cOwner
						}
					}
				}
			}
		}
	}

	type targetSpec struct {
		rrLabel string
		owner   string
		target  string
	}
	var targetsBuf [rfcMaxTargetProbes]targetSpec
	targets := targetsBuf[:0]

	addTarget := func(rrLabel, owner, target string) {
		if len(targets) >= rfcMaxTargetProbes {
			return
		}
		for i := range targets {
			if targets[i].target == target && targets[i].rrLabel == rrLabel {
				return
			}
		}
		targets = append(targets, targetSpec{rrLabel: rrLabel, owner: owner, target: target})
	}

	type mxOwnerEntry struct {
		owner   string
		count   int
		hasNull bool
	}
	var mxOwnersBuf [8]mxOwnerEntry
	mxOwners := mxOwnersBuf[:0]
	recordMXOwner := func(owner string, isNull bool) bool {
		for i := range mxOwners {
			if mxOwners[i].owner == owner {
				mxOwners[i].count++
				if isNull {
					mxOwners[i].hasNull = true
				}
				return mxOwners[i].hasNull && mxOwners[i].count > 1
			}
		}
		mxOwners = append(mxOwners, mxOwnerEntry{owner: owner, count: 1, hasNull: isNull})
		return false
	}

	checkIndirection := func(rrLabel, ipLitTitle, indirTitle, owner, rawTarget, oz string, ptrMode, allowProbe bool) (bool, string, string) {
		targ := lowerTrimDot(rawTarget)
		if targ == "" || isIPLiteralHost(targ) {
			return true, ipLitTitle + " (" + owner + " -> " + rawTarget + ")", oz
		}
		refOwner := owner
		if ptrMode {
			refOwner = targ
		}
		if cnameTarg, isCNAME, _ := aliases.resolve(targ, refOwner); isCNAME {
			if isIndirectionActionable(targ, cnameTarg) || (!ptrMode && isIndirectionActionable(owner, cnameTarg)) {
				return true, indirTitle + " (" + owner + " " + rrLabel + " " + targ + " -> CNAME " + cnameTarg + ")", oz
			}
			return false, "", ""
		}
		if allowProbe && !inPacketCanonical[targ] {
			addTarget(rrLabel, owner, targ)
		}
		return false, "", ""
	}

	inspectSection := func(rrs []dns.RR, isAuthority bool) (bool, string, string) {
		for _, rr := range rrs {
			if rr == nil {
				continue
			}
			owner := lowerTrimDot(rr.Header().Name)
			if !isInBailiwick(owner, isAuthority) {
				continue
			}

			switch r := rr.(type) {
			case *dns.NS:
				if rfcCheckNS {
					if v, rsn, oz := checkIndirection("NS", "RFC 2181 NS Target IP Literal", "RFC 2181 NS CNAME Indirection", owner, r.Ns, owner, false, true); v {
						return true, rsn, oz
					}
				}
			case *dns.MX:
				if !rfcCheckMX {
					continue
				}
				targ := lowerTrimDot(r.Mx)
				if r.Mx == "." || targ == "" {
					if r.Preference != 0 {
						return true, "RFC 7505 Null MX Non-Zero Preference (" + owner + ")", ""
					}
					if recordMXOwner(owner, true) {
						return true, "RFC 7505 Null MX Coexistence Violation (" + owner + ")", ""
					}
					continue
				}
				if recordMXOwner(owner, false) {
					return true, "RFC 7505 Null MX Coexistence Violation (" + owner + ")", ""
				}
				if v, rsn, oz := checkIndirection("MX", "RFC 2181 MX Target IP Literal", "RFC 2181 MX CNAME Indirection", owner, r.Mx, "", false, true); v {
					return true, rsn, oz
				}
			case *dns.SRV:
				if rfcCheckSRV && r.Target != "." {
					if v, rsn, oz := checkIndirection("SRV", "RFC 2782 SRV Target IP Literal", "RFC 2782 SRV CNAME Indirection", owner, r.Target, "", false, true); v {
						return true, rsn, oz
					}
				}
			case *dns.SOA:
				if rfcCheckSOA && r.Ns != "ns.sdproxy." {
					if v, rsn, oz := checkIndirection("SOA", "RFC 1035 SOA MNAME IP Literal", "RFC 2181 SOA MNAME CNAME Indirection", owner, r.Ns, "", false, !isAuthority || qc.q.Qtype == dns.TypeSOA); v {
						return true, rsn, oz
					}
				}
			case *dns.PTR:
				if rfcCheckPTR {
					if v, rsn, oz := checkIndirection("PTR", "RFC 1035 PTR Target IP Literal", "RFC 2181 PTR CNAME Indirection", owner, r.Ptr, "", true, true); v {
						return true, rsn, oz
					}
				}
			}
		}
		return false, "", ""
	}

	if v, r, oz := inspectSection(msg.Answer, false); v {
		return true, r, oz
	}
	if v, r, oz := inspectSection(msg.Ns, true); v {
		return true, r, oz
	}
	if len(targets) == 0 || qc.group == nil {
		return false, "", ""
	}

	p := qc.probeParams()
	for _, t := range targets {
		if isDGASafeDomain(t.target) || isVerifiedAWSDNS(t.target) {
			continue
		}
		hasCNAME, cnameTarg, _ := probeTargetHasCNAME(context.Background(), p, t.target, allowNetworkProbe)
		if hasCNAME && (isIndirectionActionable(t.target, cnameTarg) || (t.rrLabel != "PTR" && isIndirectionActionable(t.owner, cnameTarg))) {
			rfcRef := "RFC 2181"
			if t.rrLabel == "SRV" {
				rfcRef = "RFC 2782"
			}
			oz := ""
			if t.rrLabel == "NS" && (qDomainClean == "" || t.owner == qDomainClean || hasDotSuffix(qDomainClean, t.owner)) {
				oz = t.owner
			}
			return true, rfcRef + " " + t.rrLabel + " CNAME Indirection (" + t.owner + " " + t.rrLabel + " " + t.target + " -> CNAME " + cnameTarg + ")", oz
		}
	}

	return false, "", ""
}

func hasCachedRFCDomainViolation(routeIdx uint16, qname, apex string, now int64) (violated bool, matchedTarget, reason string, qnameCachedNeg, apexCachedNeg bool) {
	hit, qNeg, aNeg := walkProbeAncestors(qname, apex, func(search string) (bool, bool) {
		entry, ok := rfcCache.Get(probeCacheKey{routeIdx: routeIdx, kind: probeKindRFCDomain, domain: search}, now)
		if !ok {
			return false, false
		}
		if entry.positive {
			matchedTarget, reason = search, entry.matchedTag
			return true, false
		}
		return false, true
	})
	return hit, matchedTarget, reason, qNeg, aNeg
}

func probeDomainNSIndirection(parentCtx context.Context, p probeTargetParams, domain string) (bool, string) {
	if p.group == nil || len(domain) == 0 || len(domain) > 253 {
		return false, ""
	}

	ck := probeCacheKey{routeIdx: p.routeIdx, kind: probeKindRFCDomain, domain: domain}
	res, ok := runSingleFlightProbe(parentCtx, rfcCache, "rd|", ck, nil, func(_ int64) probeCacheEntry {
		fqdn := dns.Fqdn(domain)
		var nsResp *dns.Msg
		p.tryMainCache(domain, dns.TypeNS, func(pooled *dns.Msg) bool {
			if rc := fullMsgRcode(pooled); rc == dns.RcodeSuccess || rc == dns.RcodeNameError {
				nsResp = pooled.Copy()
				return true
			}
			return false
		})

		if nsResp == nil {
			ctx, cancel := context.WithTimeout(WithBypassUpstreamThrottle(context.Background()), rfcProbeBudget)
			resp, exOK := p.exchangeProbe(ctx, fqdn, dns.TypeNS)
			cancel()
			if !exOK {
				entry := probeCacheEntry{expireNano: time.Now().Add(rfcFailTTL).UnixNano()}
				rfcCache.Set(ck, entry, time.Now().UnixNano())
				return entry
			}
			if rc := fullMsgRcode(resp); rc != dns.RcodeSuccess && rc != dns.RcodeNameError {
				entry := probeCacheEntry{expireNano: time.Now().Add(rfcFailTTL).UnixNano()}
				rfcCache.Set(ck, entry, time.Now().UnixNano())
				return entry
			}
			nsResp = resp
		}

		storeViolation := func(reason, oz string, ttl time.Duration) probeCacheEntry {
			nowStore := time.Now().UnixNano()
			entry := probeCacheEntry{
				positive:   true,
				matchedTag: reason,
				expireNano: time.Now().Add(ttl).UnixNano(),
			}
			rfcCache.SetWithZone(p.routeIdx, probeKindRFCDomain, domain, oz, entry, nowStore)
			return entry
		}

		var chainBuf [64]string
		validNames, _, exceeded := walkBailiwickChain(nsResp.Answer, fqdn, 8, &chainBuf)
		if exceeded {
			return storeViolation("RFC 1034 NS CNAME/DNAME Chain Exceeded ("+domain+")", "", rfcMinTTL)
		}

		type nsTargetItem struct {
			owner string
			host  string
		}
		var nsTargetsBuf [rfcMaxTargetProbes]nsTargetItem
		nsTargets := nsTargetsBuf[:0]
		minTTL := uint32(3600)

		var nsAliases aliasTable
		for _, rr := range nsResp.Answer {
			if rr == nil || !matchesBailiwickClean(validNames, lowerTrimDot(rr.Header().Name)) {
				continue
			}
			switch r := rr.(type) {
			case *dns.CNAME:
				nsAliases.addCNAME(lowerTrimDot(r.Hdr.Name), lowerTrimDot(r.Target))
			case *dns.DNAME:
				ownerClean := lowerTrimDot(r.Hdr.Name)
				if !isProtectedZoneBoundary(ownerClean) && (ownerClean == domain || hasDotSuffix(domain, ownerClean)) {
					nsAliases.addDNAME(ownerClean, lowerTrimDot(r.Target))
				}
			}
		}

		collectNS := func(rrs []dns.RR, allowAncestor bool) (bool, string, string) {
			for _, rr := range rrs {
				if rr == nil || (!allowAncestor && !matchesBailiwickClean(validNames, lowerTrimDot(rr.Header().Name))) {
					continue
				}
				switch r := rr.(type) {
				case *dns.CNAME:
					if strings.EqualFold(r.Hdr.Name, fqdn) {
						t := lowerTrimDot(r.Target)
						if cTarg, resolved, _ := nsAliases.resolve(domain, domain); resolved {
							t = cTarg
						}
						if isIndirectionActionable(domain, t) {
							return true, "RFC 2181 NS Owner is CNAME (" + domain + " -> CNAME " + t + ")", domain
						}
					}
				case *dns.DNAME:
					ownerClean := lowerTrimDot(r.Hdr.Name)
					if !isProtectedZoneBoundary(ownerClean) && hasDotSuffix(domain, ownerClean) {
						t := lowerTrimDot(r.Target)
						synth := lowerTrimDot(domain[:len(domain)-len(ownerClean)] + t)
						if cTarg, resolved, _ := nsAliases.resolve(synth, domain); resolved {
							t = cTarg
						} else if synth != "" {
							t = synth
						}
						if isIndirectionActionable(domain, t) {
							return true, "RFC 6672 NS Owner is DNAME (" + domain + " -> DNAME " + t + ")", domain
						}
					}
				case *dns.NS:
					owner := lowerTrimDot(r.Hdr.Name)
					if (owner != domain && !hasDotSuffix(domain, owner)) || isProtectedZoneBoundary(owner) {
						continue
					}
					targ := lowerTrimDot(r.Ns)
					if targ == "" || isIPLiteralHost(targ) {
						return true, "RFC 2181 NS Target IP Literal (" + owner + " -> " + r.Ns + ")", owner
					}
					if cTarg, isCNAME, _ := nsAliases.resolve(targ, owner); isCNAME {
						if isIndirectionActionable(owner, cTarg) || isIndirectionActionable(targ, cTarg) {
							return true, "RFC 2181 NS CNAME Indirection (" + owner + " NS " + targ + " -> CNAME " + cTarg + ")", owner
						}
						continue
					}
					if r.Hdr.Ttl > 0 && r.Hdr.Ttl < minTTL {
						minTTL = r.Hdr.Ttl
					}
					if len(nsTargets) < rfcMaxTargetProbes {
						dup := false
						for _, ex := range nsTargets {
							if ex.host == targ {
								dup = true
								break
							}
						}
						if !dup {
							nsTargets = append(nsTargets, nsTargetItem{owner: owner, host: targ})
						}
					}
				}
			}
			return false, "", ""
		}

		if v, r, oz := collectNS(nsResp.Answer, false); v {
			return storeViolation(r, oz, rfcMinTTL)
		}
		if len(nsTargets) == 0 {
			if v, r, oz := collectNS(nsResp.Ns, true); v {
				return storeViolation(r, oz, rfcMinTTL)
			}
		}

		subCtx, subCancel := context.WithTimeout(WithBypassUpstreamThrottle(context.Background()), rfcProbeBudget)
		defer subCancel()

		allProbesOK := true
		for _, item := range nsTargets {
			if isDGASafeDomain(item.host) || isVerifiedAWSDNS(item.host) {
				continue
			}
			hasCNAME, cnameTarg, probeOK := probeTargetHasCNAME(subCtx, p, item.host, true)
			allProbesOK = allProbesOK && probeOK
			if hasCNAME && (isIndirectionActionable(item.owner, cnameTarg) || isIndirectionActionable(item.host, cnameTarg)) {
				reason := "RFC 2181 NS CNAME Indirection (" + item.owner + " NS " + item.host + " -> CNAME " + cnameTarg + ")"
				return storeViolation(reason, item.owner, clampProbeTTL(minTTL, rfcMinTTL, rfcMaxTTL))
			}
		}

		negTTL := rfcNegTTL
		if !allProbesOK {
			negTTL = rfcFailTTL
		}
		entry := probeCacheEntry{expireNano: time.Now().Add(negTTL).UnixNano()}
		rfcCache.Set(ck, entry, time.Now().UnixNano())
		return entry
	})
	if !ok {
		return false, ""
	}
	return res.positive, res.matchedTag
}

func checkRFCDomainNS(p probeTargetParams, qname string) (bool, string) {
	if !rfcCheckNS {
		return false, ""
	}
	ok, _, winReason := checkDomainProbe(p, qname, hasCachedRFCDomainViolation, func(ctx context.Context, t string) (bool, string) {
		return probeDomainNSIndirection(ctx, p, t)
	})
	return ok, winReason
}

func (qc *queryCtx) applyRFCComplianceVerdict(reason string, cacheHit bool) bool {
	return qc.applyFeatureVerdict(
		rfcAction,
		rfcActionCode,
		reason,
		"RFC COMPLIANCE (LOG ONLY): "+reason,
		"RFC COMPLIANCE DETECTION (LOG ONLY) ("+reason+")",
		"RFC COMPLIANCE BLOCK",
		"RFC COMPLIANCE DROP",
		reason,
		cacheHit,
		false,
	)
}

func (qc *queryCtx) enforceRFCComplianceCachedOnly() bool {
	return qc.checkProbeCandidates(hasRFCCompliance && rfcCheckNS, func(targetQName string) bool {
		_, _, walkStop := probeApexWalkStop(targetQName)
		hit, _, reason, _, _ := hasCachedRFCDomainViolation(qc.route.routeIdx, targetQName, walkStop, time.Now().UnixNano())
		return hit && qc.applyRFCComplianceVerdict(reason, true)
	})
}

func (qc *queryCtx) enforceRFCComplianceCheck() bool {
	if !hasRFCCompliance || !rfcCheckNS || qc.bypassPolicies || qc.bypassGlobal {
		return false
	}
	p := qc.probeParams()
	return qc.checkBothQNames(func(cand string) bool {
		if qc.q.Qtype == dns.TypeNS && cand == qc.qNameTrimmed {
			apex, _ := extractETLDPlusOne(cand)
			if apex == "" || apex == cand || isProtectedZoneBoundary(apex) {
				return false
			}
			cand = apex
		}
		targetQName, ok := validProbeCandidate(cand, qc.q.Qtype)
		if !ok {
			return false
		}
		violated, reason := checkRFCDomainNS(p, targetQName)
		return violated && qc.applyRFCComplianceVerdict(reason, false)
	})
}

func (qc *queryCtx) enforceRFCComplianceResponseCheck(resp *dns.Msg, cacheHit bool) bool {
	if !hasRFCCompliance || resp == nil || qc.bypassPolicies || qc.bypassGlobal ||
		(ddrHostnames != nil && ddrHostnames[qc.qNameTrimmed]) {
		return false
	}

	violated, reason, ownerZone := qc.inspectMsgRFCCompliance(resp, !cacheHit)
	if !violated {
		return false
	}

	if ownerZone != "" && !shouldSkipForSaleCheck(ownerZone, dns.TypeA) {
		now := time.Now().UnixNano()
		entry := probeCacheEntry{
			positive:   true,
			matchedTag: reason,
			expireNano: time.Now().Add(rfcMinTTL).UnixNano(),
		}
		rfcCache.SetWithZone(qc.route.routeIdx, probeKindRFCDomain, ownerZone, qc.qNameTrimmed, entry, now)
		if qc.originalQNameTrimmed != qc.qNameTrimmed && qc.originalQNameTrimmed != ownerZone && !shouldSkipForSaleCheck(qc.originalQNameTrimmed, dns.TypeA) {
			rfcCache.Set(probeCacheKey{routeIdx: qc.route.routeIdx, kind: probeKindRFCDomain, domain: qc.originalQNameTrimmed}, entry, now)
		}
	}

	return qc.applyRFCComplianceVerdict(reason, cacheHit)
}
