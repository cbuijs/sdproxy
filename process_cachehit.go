/*
File:    process_cachehit.go
Version: 1.44.0 (Split)
Last Updated: 08-Dec-2026 12:40 CET
Description:
  Cache-hit serving stage for the sdproxy resolution pipeline.

Changes:
  1.44.0 - [SECURITY/FIX] Skipped `runPostFilters` on cached synthetic and
           local-identity (`isSynth`) entries so `rebinding_protection` does
           not block cached RFC 1918 `/etc/hosts` / DHCP answers or custom-IP
           blocks, and skipped redundant `ip-sort` re-sorting on non-synthetic
           cache hits already sorted prior to `CacheSet`.
  1.43.0 - [OPTIMIZE] Built `DNSCacheKey` with `makeCacheFlags` bitmask packing
           `DNSCacheKey` by 8 bytes on 64-bit architectures.
  1.42.0 - [FIX/OPTIMIZE] Reused `probeCacheKeyPartitions` in `deriveCacheKey`
           and consumed `routeTag` directly from `cacheGet`.
  1.41.0 - [OPTIMIZE/DEDUP] Removed dead `hasLocalUnspecifiedFamilyAddr` lookup,
           deduplicated custom-IP block matching, and wired `qc` helpers.
  1.40.0 - [CLEANUP/PERF] Used `fullMsgRcode` on cache hits and `routeLocalTag`.
  1.39.0 - [FIX] Recorded `IncrCacheLookup()` in `serveFromCache`.
  1.38.0 - [SECURITY/PERF] Consumed `isSynth` directly from `CacheGet`.
  1.37.0 - [SECURITY/FIX] Extended `isCachedSynthBlock` for cached synthetic `NODATA`.
  1.36.0 - [SECURITY/FIX] Aligned `RRSIG` stripping with `CacheSet`.
  1.35.0 - [SECURITY/FIX] Handled local-identity PTR entries.
*/

package main

import (
	"fmt"
	"log"

	"github.com/miekg/dns"
)

func (qc *queryCtx) deriveCacheKey() {
	qc.group = effectiveUpstreamGroup(qc.route.routeName)
	clientNameForCache, ecsForCache := probeCacheKeyPartitions(qc.group, qc.clientName, qc.clientAddr, qc.ecsAddr, qc.ecsPrefix)

	qc.cacheKey = DNSCacheKey{
		Name:       qc.qNameTrimmed,
		ClientName: clientNameForCache,
		ECS:        ecsForCache,
		Qtype:      qc.q.Qtype,
		Qclass:     qc.q.Qclass,
		RouteIdx:   qc.route.routeIdx,
		Flags: makeCacheFlags(
			qc.doBit || (qc.group != nil && qc.group.RequireDNSSECAD),
			qc.r.CheckingDisabled,
			qc.bypassGlobal,
			qc.bypassPolicies,
			qc.route.bypassLocal,
			qc.r.RecursionDesired,
		),
	}
}

func matchesCustomBlockAnswer(ans []dns.RR, qtype uint16) bool {
	if qtype == dns.TypeA && len(globalBlockIPv4) > 0 && len(ans) == len(globalBlockIPv4) {
		for i, rr := range ans {
			if a, ok := rr.(*dns.A); !ok || !a.A.Equal(globalBlockIPv4[i]) {
				return false
			}
		}
		return true
	}
	if qtype == dns.TypeAAAA && len(globalBlockIPv6) > 0 && len(ans) == len(globalBlockIPv6) {
		for i, rr := range ans {
			if aaaa, ok := rr.(*dns.AAAA); !ok || !aaaa.AAAA.Equal(globalBlockIPv6[i]) {
				return false
			}
		}
		return true
	}
	return false
}

func (qc *queryCtx) isCachedSynthBlock(resp *dns.Msg, isSynth, isLocal bool) (isBlock, isCustomIP bool, reason string) {
	if !isSynth || isLocal || !cacheSynthFlag || resp == nil || !resp.Authoritative || qc.bypassPolicies || qc.bypassGlobal {
		return false, false, ""
	}

	if effRcode := fullMsgRcode(resp); effRcode != dns.RcodeSuccess {
		return true, false, "Cached Policy (" + RcodeStr(effRcode) + ")"
	}

	if len(resp.Answer) == 0 {
		if cfg.Server.FilterAAAA && qc.q.Qtype == dns.TypeAAAA {
			return true, false, "Cached Policy (Filter AAAA)"
		}
		if globalBlockAction == BlockActionIP && ((qc.q.Qtype == dns.TypeA && len(globalBlockIPv4) == 0) || (qc.q.Qtype == dns.TypeAAAA && len(globalBlockIPv6) == 0)) {
			return true, false, "Cached Policy (Custom-IP NODATA)"
		}
		return true, false, "Cached Policy (NODATA)"
	}

	if globalBlockAction == BlockActionIP && matchesCustomBlockAnswer(resp.Answer, qc.q.Qtype) {
		return true, true, "Cached Custom-IP (" + qc.route.routeName + ")"
	}

	return false, false, ""
}

func (qc *queryCtx) serveFromCache() bool {
	if !cfg.Cache.Enabled {
		return false
	}

	IncrCacheLookup()

	poolMsg := msgPool.Get().(*dns.Msg)
	*poolMsg = dns.Msg{}

	isStale, isPrefetch, cacheOK, routeTag := cacheGet(qc.cacheKey, qc.q.Name, poolMsg)
	if !cacheOK {
		msgPool.Put(poolMsg)
		return false
	}
	defer msgPool.Put(poolMsg)

	IncrCacheHit()

	isSynth := isSyntheticRoute(routeTag)
	isLocalEntry := cacheLocalIdentity && routeTag == routeLocalTag

	if !isSynth && qc.enforceResponseChecks(poolMsg, true) {
		return true
	}

	qc.stripUnsignedRRSIG(poolMsg)

	if cfg.Cache.AnswerSort != "none" && !cacheRotateAnswers && (isSynth || cfg.Cache.AnswerSort != "ip-sort") {
		qc.sortAnswers(poolMsg)
	}
	if qc.parentalForcedTTL > 0 {
		CapResponseTTL(poolMsg, qc.parentalForcedTTL)
	}
	poolMsg.Id = qc.originalID

	resp := poolMsg
	if !isSynth && qc.runPostFilters(&resp, true) {
		return true
	}

	isNullIP := hasNullIPAnswer(resp)
	var isSynthBlock, isCustomBlockIP bool
	var blockReason string

	if isNullIP {
		isSynthBlock = true
		if isLocalEntry && !qc.route.bypassLocal {
			blockReason = "Local Hosts (NULL-IP)"
		} else {
			blockReason = "Cached NULL-IP (" + qc.route.routeName + ")"
		}
	} else {
		isSynthBlock, isCustomBlockIP, blockReason = qc.isCachedSynthBlock(resp, isSynth, isLocalEntry)
	}
	if isSynthBlock {
		IncrPolicyBlock()
		RecordBlockEvent(qc.clientIP, qc.originalQNameTrimmed, blockReason)
	}

	effRcode := fullMsgRcode(resp)
	IncrReturnCode(effRcode, isNullIP)
	if effRcode == dns.RcodeNameError {
		IncrNXDomain(qc.originalQNameTrimmed)
	}

	upstreamSize, clientAdvertised := enforceUDPDefenses(qc.r, resp, qc.protocol, qc.clientAddr, qc.group)
	_ = qc.w.WriteMsg(resp)

	if logQueries {
		rcodeStr := RcodeStr(effRcode)
		switch {
		case isNullIP:
			rcodeStr += " (NULL-IP)"
		case isCustomBlockIP:
			rcodeStr += " (CUSTOM-IP)"
		case (isSynthBlock || isLocalEntry) && effRcode == dns.RcodeSuccess && len(resp.Answer) == 0:
			rcodeStr += " (NODATA)"
		}

		if logSimple {
			if qc.parentalReason == "ACTIVATING_UNTRIGGER" {
				qc.scheduleUntriggerExpiry()
			}
			polLabel := qc.effectivePolicyLabel()
			if isLocalEntry {
				if isNullIP {
					polLabel = "Local Identity Block"
				} else {
					polLabel = "Local Identity"
				}
			}
			logQuerySimple(qc.protoEndpoint, qc.clientIP, qc.originalQName, qc.qtypeStr(), rcodeStr, polLabel, true)
			return true
		}

		var status string
		switch {
		case isStale:
			status = "STALE (revalidating) | " + rcodeStr
		case isPrefetch:
			status = "CACHE HIT (prefetching) | " + rcodeStr
		case resp.Truncated:
			status = fmt.Sprintf("CACHE HIT (Truncated TC=1, Upstream:%dB, Client:%dB) | %s",
				upstreamSize, clientAdvertised, rcodeStr)
		default:
			status = "CACHE HIT | " + rcodeStr
		}

		status = qc.annotateECS(qc.annotateAlias(qc.annotateParental(status)))
		log.Printf("[DNS] [%s] %s -> %s %s | ROUTE: %s (%s) | %s",
			qc.protocol, qc.clientID, qc.originalQName, qc.qtypeStr(),
			qc.route.routeName, qc.route.routeOriginType, status)
	}

	return true
}
