/*
File:    process.go
Version: 3.163.0
Last Updated: 03-Dec-2026 10:25 CET
Description:
  Master orchestrator for the sdproxy per-query DNS resolution pipeline.

Changes:
  3.163.0 - [SECURITY/FIX] Tracked visited spoofed targets across outer Step 1.6
            iterations and aborted circular `rrs:` CNAME loops with `SERVFAIL`
            instead of leaking looping target QNAMEs to upstream resolvers.
  3.162.0 - [OPTIMIZE] Wired `qc.serveFromLocal()` at Step 6, eliminating the
            15-parameter `handleLocalIdentity` call frame.
  3.161.0 - [SECURITY/PERF] Gated `enforceClientAdmission` ahead of EDNS0, ARP,
            and Identity lookups; skipped `buildClientIDFull` under
            `logging.simple` when unused; unified Step 6.5 Strict PTR onto
            `qc.execPolicyExit`.
  3.160.0 - [FIX/PERF] Added `localAddrPort`, `buildClientIDFull`, `parsePTRAddr`,
            and constructed `queryCtx` prior to `determineRouting`.
  3.159.0 - [OPTIMIZE/DEDUP] Assembled `queryCtx` immediately after routing and
            unified Custom Rule and Parental blocks onto `respondGlobalBlock`.
  3.158.0 - [FIX] Fixed multi-hop `client_name` route chaining in `ProcessDNS`.
  3.157.0 - [SECURITY/FIX] Re-evaluated group-specific `rrs:` on alias rewrites.
  3.156.0 - [SECURITY/FIX] Multi-hop `rrs:` evaluation up to 4 hops.
  3.155.0 - [CLEANUP] Removed unreachable dead code in Step 2.
  3.154.0 - [SECURITY/FIX] Executed `handleSpoofedRecords` after `client_name` overrides.
*/

package main

import (
	"cmp"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

var ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

func recordBlockMsgStats(resp *dns.Msg, qNameTrimmed string) {
	if resp == nil {
		return
	}
	effRcode := fullMsgRcode(resp)
	IncrReturnCode(effRcode, hasNullIPAnswer(resp))
	if effRcode == dns.RcodeNameError && qNameTrimmed != "" {
		IncrNXDomain(qNameTrimmed)
	}
}

func mergeClientRouteAttrs(dst *ParsedRoute, src ParsedRoute) {
	if dst.Upstream == "" && src.Upstream != "" && !dst.HasRcode {
		dst.Upstream = src.Upstream
	}
	if !dst.HasRcode && src.HasRcode {
		dst.HasRcode, dst.Rcode = true, src.Rcode
	}
	if !dst.BypassLocal && src.BypassLocal {
		dst.BypassLocal = true
	}
	if !dst.BypassGlobal && src.BypassGlobal {
		dst.BypassGlobal = true
	}
}

func extractQueryEDNS(r *dns.Msg, trustedForwarder bool) (doBit bool, ecsAddr netip.Addr, ecsPrefix netip.Prefix, ednsMAC string) {
	opt := r.IsEdns0()
	if opt == nil {
		return false, netip.Addr{}, netip.Prefix{}, ""
	}
	doBit = opt.Do()
	if !trustedForwarder {
		return doBit, netip.Addr{}, netip.Prefix{}, ""
	}
	for _, o := range opt.Option {
		switch v := o.(type) {
		case *dns.EDNS0_SUBNET:
			if !ecsAddr.IsValid() && v.Address != nil {
				if addr, ok := netip.AddrFromSlice(v.Address); ok {
					ecsAddr = addr.Unmap()
					maxBits := 128
					if ecsAddr.Is4() {
						maxBits = 32
					}
					if bits := int(v.SourceNetmask); bits >= 0 && bits <= maxBits {
						if p, err := ecsAddr.Prefix(bits); err == nil {
							ecsPrefix = p.Masked()
						}
					}
				}
			}
		case *dns.EDNS0_LOCAL:
			if v.Code == edns0OptMAC && ednsMAC == "" {
				ednsMAC = parseEDNS0MAC(v.Data)
			}
		}
	}
	return doBit, ecsAddr, ecsPrefix, ednsMAC
}

func ProcessDNS(w dns.ResponseWriter, r *dns.Msg, clientIP, protocol, sni, path string) {
	var clientAddr netip.Addr
	if clientIP != "" {
		if a, err := netip.ParseAddr(clientIP); err == nil {
			clientAddr = a.Unmap().WithZone("")
			if clientAddr != a {
				clientIP = clientAddr.String()
			}
			if clientAddr.IsValid() && (clientAddr.IsMulticast() || clientAddr.IsUnspecified() || clientAddr == ipv4Broadcast) {
				IncrDroppedRateLimit()
				return
			}
		}
	}

	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[PANIC] Recovered in ProcessDNS (%s / %s): %v", protocol, clientIP, rec)
			func() {
				defer func() {
					if r2 := recover(); r2 != nil {
						log.Printf("[PANIC] Secondary panic recovered during error handling: %v", r2)
					}
				}()
				PenalizeClient(clientIP, clientAddr, -1)
				if r != nil {
					IncrReturnCode(dns.RcodeServerFailure, false)
					dns.HandleFailed(w, r)
				}
			}()
		}
	}()

	// ── 0. Sanity, throttle & pre-lookup ACL / Rate-Limit admission ──────
	if r == nil || len(r.Question) != 1 {
		if r != nil {
			dns.HandleFailed(w, r)
		}
		return
	}
	if !AcquireQuery() {
		if protocol != "UDP" {
			dns.HandleFailed(w, r)
		}
		return
	}
	defer ReleaseQuery()

	q := r.Question[0]
	if enforceClientAdmission(w, r, q, clientIP, clientAddr, protocol, path) {
		return
	}

	qNameTrimmed := lowerTrimDot(q.Name)
	originalQName := q.Name
	originalQNameTrimmed := qNameTrimmed
	originalID := r.Id

	trustedForwarder := isTrustedProxy(clientAddr)
	if !cfg.Server.AllowCDBit && !trustedForwarder {
		r.CheckingDisabled = false
	}
	doBit, ecsAddr, ecsPrefix, ednsMAC := extractQueryEDNS(r, trustedForwarder)

	clientMAC := LookupMAC(clientIP)
	clientName := LookupNameByMACOrIP(cmp.Or(clientMAC, ednsMAC), clientIP)

	localPort := localAddrPort(w.LocalAddr())
	protoEndpoint := formatProtoEndpoint(protocol, localPort, path)
	clientNameLower := strings.ToLower(clientName)
	sniLower := strings.ToLower(sni)
	pathLower := strings.ToLower(path)

	needFullClientID := !logSimple || logDDR || logStrategy
	clientID := clientIP
	if needFullClientID {
		clientID = buildClientIDFull(clientIP, clientName, clientAddr, ecsAddr, ecsPrefix, ednsMAC)
	}

	// ── 1. Security & Payload Guards ──────────────────────────────────────
	if enforceSecurityGuards(w, r, q, originalQNameTrimmed, clientIP, clientAddr, clientMAC, ednsMAC, clientName, clientID, protocol, protoEndpoint) {
		return
	}

	// ── 1.5 DDR interception ──────────────────────────────────────────────
	if handleDDR(w, r, q, originalQNameTrimmed, clientIP, clientID, protocol, protoEndpoint) {
		return
	}

	var sk, clientGroup string
	if hasParental {
		sk, clientGroup = ResolveStateKeyAndGroup(clientMAC, ednsMAC, clientIP, clientAddr, ecsAddr, ecsPrefix, clientName, clientNameLower, sni, sniLower, path, pathLower, localPort)
	}
	clientRoute, clientRouteMatched, routeOriginType := resolveClientRoute(clientMAC, ednsMAC, clientIP, clientAddr, ecsAddr, ecsPrefix, clientNameLower, sniLower, pathLower, localPort)
	bypassGlobal := clientRouteMatched && clientRoute.BypassGlobal

	nameChanged := false
	canChainNameRoute := hasClientNameRoutes || len(clientRoutes.compound) > 0
	for hop := 0; hop < 3 && clientRouteMatched && clientRoute.ClientName != "" && clientRoute.ClientName != clientName; hop++ {
		clientName = clientRoute.ClientName
		clientNameLower = strings.ToLower(clientName)
		nameChanged = true
		if hasParental {
			sk, clientGroup = ResolveStateKeyAndGroup(clientMAC, ednsMAC, clientIP, clientAddr, ecsAddr, ecsPrefix, clientName, clientNameLower, sni, sniLower, path, pathLower, localPort)
		}
		if !canChainNameRoute {
			break
		}

		var (
			crNext   ParsedRoute
			okNext   bool
			origNext string
		)
		if len(clientRoutes.compound) > 0 {
			if crFull, okFull, origFull := resolveClientRoute(clientMAC, ednsMAC, clientIP, clientAddr, ecsAddr, ecsPrefix, clientNameLower, sniLower, pathLower, localPort); okFull && strings.Contains(origFull, "CLIENT-NAME") {
				crNext, okNext, origNext = crFull, true, origFull
			}
		}
		if !okNext && hasClientNameRoutes {
			if cnRoute, cnOK := clientNameRoutes[clientNameLower]; cnOK {
				crNext, okNext, origNext = cnRoute, true, "CLIENT-NAME"
			}
		}
		if !okNext {
			break
		}

		if crNext.Force && (!clientRoute.Force || strings.Contains(origNext, "CLIENT-NAME")) {
			nextName := crNext.ClientName
			if nextName == "" {
				crNext.ClientName = clientName
			}
			mergeClientRouteAttrs(&crNext, clientRoute)
			clientRoute, clientRouteMatched, routeOriginType = crNext, true, origNext
			bypassGlobal = clientRoute.BypassGlobal
			if nextName != "" && nextName != clientName {
				continue
			}
			break
		}

		if !clientRoute.Force {
			mergeClientRouteAttrs(&clientRoute, crNext)
			bypassGlobal = clientRoute.BypassGlobal
			if crNext.ClientName != "" && crNext.ClientName != clientName {
				clientRoute.ClientName = crNext.ClientName
				continue
			}
		} else if clientRoute.Upstream == "" && crNext.Upstream != "" && !clientRoute.HasRcode {
			clientRoute.Upstream = crNext.Upstream
		}
		bypassGlobal = clientRoute.BypassGlobal
		break
	}
	if nameChanged && needFullClientID {
		clientID = buildClientIDFull(clientIP, clientName, clientAddr, ecsAddr, ecsPrefix, ednsMAC)
	}

	if clientRouteMatched && clientRoute.Upstream == "" && clientGroup != "" && !clientRoute.HasRcode {
		if grp, ok := cfg.Groups[clientGroup]; ok {
			if grp.Upstream != "" {
				clientRoute.Upstream = grp.Upstream
			}
			if !clientRoute.BypassLocal && grp.BypassLocal {
				clientRoute.BypassLocal = true
			}
		}
	}

	// ── 1.6 Spoofed Records (RRs) ─────────────────────────────────────────
	var spoofedAlias string
	if hasRRs {
		var outerSeenBuf [6]string
		outerSeen := outerSeenBuf[:0]
		outerSeen = append(outerSeen, qNameTrimmed)

		for range 4 {
			prevQName := qNameTrimmed
			intercepted, alias := handleSpoofedRecords(&w, r, &q, &qNameTrimmed, clientGroup, clientIP, clientID, protocol, protoEndpoint, bypassGlobal)
			if intercepted {
				return
			}
			if alias != "" {
				spoofedAlias = alias
			}
			if qNameTrimmed == prevQName {
				break
			}
			if slices.Contains(outerSeen, qNameTrimmed) {
				setQuestionName(r, originalQName)
				writePolicyAction(w, r, dns.RcodeServerFailure)
				return
			}
			if len(outerSeen) < cap(outerSeen) {
				outerSeen = append(outerSeen, qNameTrimmed)
			}
			if handleDDR(w, r, q, qNameTrimmed, clientIP, clientID, protocol, protoEndpoint) {
				return
			}
		}
	}

	// ── 1.8 Custom Rules Engine ───────────────────────────────────────────
	ruleAction, ruleMatch := CheckRules(originalQNameTrimmed, clientGroup)
	if ruleAction == "" && qNameTrimmed != originalQNameTrimmed {
		ruleAction, ruleMatch = CheckRules(qNameTrimmed, clientGroup)
	}

	if ruleAction == "BLOCK" {
		IncrPolicyBlock()
		reason := "Custom Rule (" + ruleMatch + ")"
		if clientGroup != "" && clientGroup != "global" {
			reason += " [" + clientGroup + "]"
		}
		RecordBlockEvent(clientIP, originalQNameTrimmed, reason)
		if respondGlobalBlock(w, r, q.Qtype, syntheticTTL, false, protocol, protoEndpoint, clientIP, clientID, originalQName, qtypeName(q.Qtype), originalQNameTrimmed,
			reason, "CUSTOM RULE BLOCK (LOG ONLY): "+reason, "CUSTOM RULE DROP", "CUSTOM RULE BLOCK (LOG ONLY)", "CUSTOM RULE BLOCK") {
			return
		}
	}

	bypassPolicies := ruleAction == "ALLOW"
	if bypassPolicies && logQueries && !logSimple {
		log.Printf("[DNS] [%s] %s -> %s %s | CUSTOM RULE ALLOW | Bypassing policies", protocol, clientID, originalQName, qtypeName(q.Qtype))
	}

	qc := &queryCtx{
		w: w, r: r, q: q,
		qNameTrimmed:         qNameTrimmed,
		originalQName:        originalQName,
		originalQNameTrimmed: originalQNameTrimmed,
		originalID:           originalID,
		doBit:                doBit,
		clientIP:             clientIP,
		clientAddr:           clientAddr,
		ecsAddr:              ecsAddr,
		ecsPrefix:            ecsPrefix,
		clientMAC:            clientMAC,
		ednsMAC:              ednsMAC,
		clientName:           clientName,
		clientNameLower:      clientNameLower,
		clientID:             clientID,
		protocol:             protocol,
		protoEndpoint:        protoEndpoint,
		sni:                  sni,
		sniLower:             sniLower,
		path:                 path,
		pathLower:            pathLower,
		localPort:            localPort,
		sk:                   sk,
		clientGroup:          clientGroup,
		bypassGlobal:         bypassGlobal,
		bypassPolicies:       bypassPolicies,
		spoofedAlias:         spoofedAlias,
	}

	// ── 2. Routing Engine ─────────────────────────────────────────────────
	if qc.determineRouting(clientRoute, clientRouteMatched, routeOriginType) {
		return
	}

	// ── 3. Parental Controls ──────────────────────────────────────────────
	if qc.hasParentalIdentity() {
		checkTarget := originalQNameTrimmed
		isPTR := false
		var targetAddr netip.Addr

		if q.Qtype == dns.TypePTR {
			if addr, ok := parsePTRAddr(originalQNameTrimmed); ok {
				targetAddr = addr
				checkTarget = ""
				isPTR = true
			}
		}

		blocked, blockTTL, forcedTTL, reason, cat, matchedApex := qc.checkParentalTarget(checkTarget, targetAddr, false, bypassPolicies)
		if !blocked && qNameTrimmed != originalQNameTrimmed {
			b2, btl2, ftl2, r2, c2, ma2 := qc.checkParentalTarget(qNameTrimmed, netip.Addr{}, true, bypassPolicies)
			if b2 {
				blocked, blockTTL, forcedTTL, reason, cat, matchedApex = b2, btl2, ftl2, r2, c2, ma2
				isPTR = false
			} else if c2 != "" && cat == "" {
				forcedTTL, reason, cat, matchedApex = ftl2, r2, c2, ma2
			}
		}

		if blocked {
			IncrParentalBlock()
			blockReason := reason
			ptrLogStr := ""
			if isPTR {
				ptrTarget := targetAddr.String()
				blockReason += " (PTR IP: " + ptrTarget + ")"
				ptrLogStr = " [PTR Target IP: " + ptrTarget + "]"
			}
			RecordBlockEvent(clientIP, originalQNameTrimmed, blockReason)

			catStr := ""
			if cat != "" {
				catStr = fmt.Sprintf(" (Category: %s, apex: %s)", cat, matchedApex)
			}
			qTypeDisp := qc.qtypeStr()
			if ptrLogStr != "" && globalBlockAction != BlockActionDrop && globalBlockAction != BlockActionLog && !logSimple {
				qTypeDisp += ptrLogStr
			}
			if respondGlobalBlock(w, r, q.Qtype, blockTTL, false, protocol, protoEndpoint, clientIP, clientID, originalQName, qTypeDisp, originalQNameTrimmed,
				"Parental ("+blockReason+")", "PARENTAL BLOCK (LOG ONLY): "+blockReason,
				"PARENTAL DROP", "PARENTAL BLOCK (LOG ONLY)"+catStr, "PARENTAL BLOCK"+catStr) {
				return
			}
		}
		qc.parentalForcedTTL = forcedTTL
		qc.parentalReason = reason
		qc.parentalCategory = cat
		qc.parentalMatchedApex = matchedApex
	} else {
		IncrGroup("default")
	}

	qc.deriveCacheKey()
	if !needFullClientID && qc.group != nil && qc.group.Strategy == "secure" {
		qc.clientID = buildClientIDFull(clientIP, clientName, clientAddr, ecsAddr, ecsPrefix, ednsMAC)
	}

	// ── 3.55–3.7 Pre-cache IDN & cached probe checks ──────────────────────
	if qc.enforceIDNHomographCheck() ||
		qc.enforceForSaleCachedOnly() ||
		qc.enforceParkedCachedOnly() ||
		qc.enforceRFCComplianceCachedOnly() {
		return
	}

	// ── 4. Cache lookup ───────────────────────────────────────────────────
	if qc.serveFromCache() {
		return
	}

	// ── 5. Policy exits ───────────────────────────────────────────────────
	if qc.enforcePolicyExits() {
		return
	}

	// ── 6. Local A/AAAA/PTR answers ───────────────────────────────────────
	if qc.serveFromLocal() {
		return
	}

	// ── 6.5 Strict PTR Leakage Prevention ─────────────────────────────────
	if cfg.Server.StrictPTR && qc.q.Qtype == dns.TypePTR && !qc.bypassPolicies && !qc.bypassGlobal {
		if addr, ok := parsePTRAddr(qc.qNameTrimmed); ok && (addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast()) {
			qc.execPolicyExit(dns.RcodeNameError, "Strict PTR (LAN Leakage Prevention)", "")
			return
		}
	}

	// ── 7. Upstream group, label bounds & active miss probes ──────────────
	if !qc.resolveUpstreamGroup() ||
		qc.enforceQnameLabelBounds() ||
		qc.enforceForSaleCheck() ||
		qc.enforceParkedCheck() ||
		qc.enforceRFCComplianceCheck() {
		return
	}

	// ── 8. Upstream exchange ──────────────────────────────────────────────
	qc.serveFromUpstream()
}
