/*
File:    process_upstream.go
Version: 1.36.0
Last Updated: 02-Dec-2026 16:25 CET
Description:
  Upstream exchange stage for the sdproxy resolution pipeline — the cache-miss
  path. Owns upstream group resolution, QNAME label-bounds enforcement,
  SingleFlight coalescing, outbound exchange, post-response checks, and reply write.

Changes:
  1.36.0 - [OPTIMIZE/FIX] Delegated `enforceQnameLabelBounds` to `qc.execPolicyExit`
           (~30 lines removed), deduplicated consensus block/drop/log-only stat
           and event recording via `recordConsensusBlock`, and guarded upstream
           failure log lines with `logQueries || logSystem`.
  1.35.0 - [PERF/FIX] Skipped `res.msg.Copy()` on unshared SingleFlight misses,
           reused `sfKeyFromCache(qc.cacheKey)`, and synced question casing on
           coalesced `consensus(...)` blocks.
  1.34.0 - [OPTIMIZE/DEDUP] Wired `qc.cacheSynth`, `isConsensusFailureAddr`,
           `qc.enforceResponseChecks`, `qc.stripUnsignedRRSIG`, `qc.sortAnswers`,
           `qc.runPostFilters`, and `hasNullIPAnswer`.
  1.33.0 - [FIX] Recorded `IncrCacheHit()` on `stale-fallback` and used `fullMsgRcode`.
  1.32.0 - [SECURITY/FIX] Skipped `applyRcodeOnlyWireTTL` on `stale-fallback`.
  1.31.0 - [FEAT] Applied `applyRcodeOnlyWireTTL` on upstream RCODE-only responses.
  1.30.0 - [SECURITY/FIX] Aligned `RRSIG` stripping in `serveFromUpstream`.
  1.29.0 - [FIX] Passed `cacheHit = false` into passive response checks.
  1.28.0 - [FIX] Emitted Simple Logging Mode audit lines in `enforceQnameLabelBounds`.
  1.27.0 - [FIX] Recorded `IncrPolicyBlock()` and `RecordBlockEvent()` on `LOG` consensus.
*/

package main

import (
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/miekg/dns"
)

func effectiveUpstreamGroup(routeName string) *UpstreamGroup {
	group := routeUpstreams[routeName]
	if group == nil || len(group.Servers) == 0 {
		group = routeUpstreams["default"]
	}
	if group == nil || len(group.Servers) == 0 {
		return nil
	}
	return group
}

func (qc *queryCtx) resolveUpstreamGroup() bool {
	if qc.group == nil {
		qc.group = effectiveUpstreamGroup(qc.route.routeName)
	}
	if qc.group != nil {
		return true
	}
	if logQueries || logSystem {
		if logSimple {
			log.Printf("[DNS] [%s] %s -> %s %s | SERVFAIL | Policy: %s | Cache: MISS | FAILED: no upstreams configured",
				qc.protoEndpoint, qc.clientIP, qc.originalQName, qc.qtypeStr(), qc.effectivePolicyLabel())
		} else {
			log.Printf("[DNS] [%s] %s -> %s %s | ROUTE: %s (%s) | NO UPSTREAMS CONFIGURED",
				qc.protocol, qc.clientID, qc.originalQName, qc.qtypeStr(),
				qc.route.routeName, qc.route.routeOriginType)
		}
	}
	IncrReturnCode(dns.RcodeServerFailure, false)
	dns.HandleFailed(qc.w, qc.r)
	return false
}

func (qc *queryCtx) enforceQnameLabelBounds() bool {
	if qc.group.IgnoreQnameLabels || qc.bypassPolicies {
		return false
	}
	labels := countDomainLabels(qc.qNameTrimmed)
	if labels >= cfg.Server.QnameMinLabels && labels <= cfg.Server.QnameMaxLabels {
		return false
	}
	reason := "QNAME Label Bounds (" + itoa64(int64(labels)) + " labels)"
	if qc.originalQNameTrimmed != qc.qNameTrimmed {
		reason += " (Target: " + qc.qNameTrimmed + ")"
	}
	return qc.execPolicyExit(PolicyActionBlock, reason, "")
}

func (qc *queryCtx) serveFromUpstream() {
	sfKey := sfKeyFromCache(qc.cacheKey)

	didUpstream := false
	v, sfErr, shared := sfGroup.Do(sfKey, func() (any, error) {
		didUpstream = true
		IncrUpstreamCall()

		ctx, cancel := newUpstreamCtx()
		defer cancel()

		msg, addr, err := qc.group.Exchange(ctx, qc.r, qc.clientID, qc.clientName, qc.clientAddr)
		if err != nil || msg == nil {
			if cfg.Cache.ServeStaleInfinite && !errors.Is(err, ErrSilentDrop) {
				fallbackMsg := new(dns.Msg)
				if CacheGetExpired(qc.cacheKey, qc.q.Name, fallbackMsg) {
					return sfResult{msg: fallbackMsg, addr: "stale-fallback"}, nil
				}
			}
			return sfResult{msg: msg, addr: addr}, err
		}

		if !isConsensusFailureAddr(addr) {
			if cfg.Cache.AnswerSort == "ip-sort" {
				applyAnswerSort(msg, "ip-sort")
			}
			CacheSet(qc.cacheKey, msg, qc.route.routeName)
		}
		return sfResult{msg: msg, addr: addr}, nil
	})

	if shared && !didUpstream {
		coalescedTotal.Add(1)
	}
	if didUpstream {
		IncrUpstream(qc.route.routeName)
	}

	var finalResp *dns.Msg
	var upstreamUsed string
	if res, ok := v.(sfResult); ok {
		upstreamUsed = res.addr
		if res.msg != nil && sfErr == nil {
			if shared {
				finalResp = res.msg.Copy()
			} else {
				finalResp = res.msg
			}
		}
	}

	recordConsensusBlock := func() string {
		IncrPolicyBlock()
		RecordBlockEvent(qc.clientIP, qc.originalQNameTrimmed, "Consensus Validation ("+qc.route.routeName+")")
		return "Consensus (" + qc.route.routeName + ")"
	}

	if finalResp == nil {
		if sfErr != nil && errors.Is(sfErr, ErrSilentDrop) {
			pol := recordConsensusBlock()
			if logQueries {
				if logSimple {
					logQuerySimple(qc.protoEndpoint, qc.clientIP, qc.originalQName, qc.qtypeStr(), "DROP", pol, false)
				} else {
					log.Printf("[DNS] [%s] %s -> %s %s | ROUTE: %s (%s) | CONSENSUS DROP | DROP",
						qc.protocol, qc.clientID, qc.originalQName, qc.qtypeStr(),
						qc.route.routeName, qc.route.routeOriginType)
				}
			}
			return
		}

		if logQueries || logSystem {
			if logSimple {
				log.Printf("[DNS] [%s] %s -> %s %s | SERVFAIL | Policy: %s | Cache: MISS | FAILED: %v",
					qc.protoEndpoint, qc.clientIP, qc.originalQName, qc.qtypeStr(),
					qc.effectivePolicyLabel(), sfErr)
			} else {
				upstreamLog := ""
				if upstreamUsed != "" {
					upstreamLog = " | UPSTREAM: " + cleanUpstreamHost(upstreamUsed)
				}
				log.Printf("[DNS] [%s] %s -> %s %s | ROUTE: %s (%s)%s | FAILED: %v",
					qc.protocol, qc.clientID, qc.originalQName, qc.qtypeStr(),
					qc.route.routeName, qc.route.routeOriginType, upstreamLog, sfErr)
			}
		}
		IncrReturnCode(dns.RcodeServerFailure, false)
		dns.HandleFailed(qc.w, qc.r)
		return
	}

	isStaleFallback := upstreamUsed == "stale-fallback"
	if isStaleFallback {
		IncrCacheHit()
	}

	isConsensusLog := false
	if after, ok := strings.CutPrefix(upstreamUsed, "consensus-log("); ok {
		isConsensusLog = true
		upstreamUsed = strings.TrimSuffix(after, ")")
		pol := recordConsensusBlock()
		if logQueries {
			if logSimple {
				log.Printf("[DNS] [%s] %s -> %s %s | CONSENSUS BLOCK (LOG ONLY): %s",
					qc.protoEndpoint, qc.clientIP, qc.originalQName, qc.qtypeStr(), pol)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | ROUTE: %s (%s) | CONSENSUS BLOCK (LOG ONLY) | Allowing fallback response",
					qc.protocol, qc.clientID, qc.originalQName, qc.qtypeStr(),
					qc.route.routeName, qc.route.routeOriginType)
			}
		}
	}

	if strings.HasPrefix(upstreamUsed, "consensus(") {
		pol := recordConsensusBlock()
		finalResp.Id = qc.originalID
		syncQuestionCasing(finalResp, qc.q.Name)
		recordBlockMsgStats(finalResp, qc.originalQNameTrimmed)
		enforceUDPDefenses(qc.r, finalResp, qc.protocol, qc.clientAddr, qc.group)
		_ = qc.w.WriteMsg(finalResp)
		if logQueries {
			rcStr := getBlockActionLogStr(qc.q.Qtype)
			if logSimple {
				logQuerySimple(qc.protoEndpoint, qc.clientIP, qc.originalQName, qc.qtypeStr(), rcStr, pol, false)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | ROUTE: %s (%s) | CONSENSUS BLOCK | %s",
					qc.protocol, qc.clientID, qc.originalQName, qc.qtypeStr(),
					qc.route.routeName, qc.route.routeOriginType, rcStr)
			}
		}
		return
	}

	qc.stripUnsignedRRSIG(finalResp)
	syncQuestionCasing(finalResp, qc.q.Name)

	if qc.enforceResponseChecks(finalResp, isStaleFallback) {
		return
	}

	if cfg.Cache.AnswerSort != "none" && (cfg.Cache.AnswerSort != "ip-sort" || isConsensusLog) {
		qc.sortAnswers(finalResp)
	}

	if qc.runPostFilters(&finalResp, isStaleFallback) {
		return
	}

	if !isStaleFallback {
		applyRcodeOnlyWireTTL(finalResp)
	}

	isNullIP := hasNullIPAnswer(finalResp)
	if isNullIP {
		IncrPolicyBlock()
		RecordBlockEvent(qc.clientIP, qc.originalQNameTrimmed, "Upstream NULL-IP ("+qc.route.routeName+")")
	}

	effRcode := fullMsgRcode(finalResp)
	upstreamSize, clientAdvertised := enforceUDPDefenses(qc.r, finalResp, qc.protocol, qc.clientAddr, qc.group)

	if qc.parentalForcedTTL > 0 {
		CapResponseTTL(finalResp, qc.parentalForcedTTL)
	}
	finalResp.Id = qc.originalID

	IncrReturnCode(effRcode, isNullIP)
	if effRcode == dns.RcodeNameError {
		IncrNXDomain(qc.originalQNameTrimmed)
	}

	var cleanHost string
	if upstreamUsed != "" && (cfg.WebUI.Enabled || (logQueries && !logSimple)) {
		cleanHost = cleanUpstreamHost(upstreamUsed)
		IncrUpstreamHost(cleanHost)
	}

	_ = qc.w.WriteMsg(finalResp)

	if logQueries {
		rcodeStr := RcodeStr(effRcode)
		if isNullIP {
			rcodeStr += " (NULL-IP)"
		}

		if logSimple {
			if qc.parentalReason == "ACTIVATING_UNTRIGGER" {
				qc.scheduleUntriggerExpiry()
			}
			logQuerySimple(qc.protoEndpoint, qc.clientIP, qc.originalQName, qc.qtypeStr(), rcodeStr, qc.effectivePolicyLabel(), isStaleFallback)
			return
		}

		var status string
		switch {
		case shared && !didUpstream:
			status = "COALESCED | " + rcodeStr
		case isNullIP:
			status = rcodeStr
		case finalResp.Truncated:
			status = fmt.Sprintf("TRUNCATED (TC=1, Upstream:%dB, Client:%dB) | %s",
				upstreamSize, clientAdvertised, rcodeStr)
		case upstreamUsed != "":
			status = "OK | " + rcodeStr
		default:
			status = "MISS | " + rcodeStr
		}

		if isStaleFallback {
			status = "INFINITE STALE FALLBACK | " + status
		}
		status = qc.annotateECS(qc.annotateAlias(qc.annotateParental(status)))

		log.Printf("[DNS] [%s] %s -> %s %s | ROUTE: %s (%s) | UPSTREAM: %s (%s) | %s",
			qc.protocol, qc.clientID, qc.originalQName, qc.qtypeStr(),
			qc.route.routeName, qc.route.routeOriginType,
			cleanHost, qc.route.routeName, status)
	}
}
