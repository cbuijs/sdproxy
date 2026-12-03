/*
File:    process_query.go
Version: 2.0.0
Last Updated: 02-Dec-2026 16:18 CET
Description:
  Per-query execution context, policy-exit handlers, and log/status annotation
  methods for the sdproxy resolution pipeline.

Changes:
  2.0.0 - [CONSOLIDATE/PERF] Merged `process_policy.go` and `process_status.go`
          into `process_query.go` (retiring both micro-files), removed duplicate
          `blockUnknownQtypes` branch in `enforcePolicyExits`, annotated
          `spoofedAlias` on verbose `LOG` feature verdicts, wired precompiled
          `compiledGroups` untrigger durations in `scheduleUntriggerExpiry`
          (eliminating query-time `time.ParseDuration`), and guarded timer
          callbacks with `isShuttingDown()`.
  1.8.0 - [DEDUP] Delegated `stripUnsignedRRSIG` to shared `stripMsgRRSIGs`.
  1.7.0 - [FIX/PERF] Tightened `hasParentalIdentity()` and short-circuited silent
          `checkParentalTarget` calls when ungrouped.
  1.6.0 - [OPTIMIZE/DEDUP] Added `cacheSynth`, `checkBothQNames`,
          `hasParentalIdentity`, `checkParentalTarget`, `applyFeatureVerdict`,
          `stripUnsignedRRSIG`, and `sortAnswers`.
  1.5.0 - [FEAT] Added `protoEndpoint` and `effectivePolicyLabel` helpers.
  1.4.0 - [FEAT] Added `ednsMAC` to `queryCtx`.
  1.3.0 - [FIX] Added `ecsAddr` and `ecsPrefix` to `queryCtx`.
  1.2.0 - [FIX] Added `localPort` to `queryCtx`.
  1.1.0 - [FIX] Documented `group` population at stage 4 and used `itoa64`.
*/

package main

import (
	"cmp"
	"fmt"
	"log"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type queryCtx struct {
	w dns.ResponseWriter
	r *dns.Msg
	q dns.Question

	qNameTrimmed         string
	originalQName        string
	originalQNameTrimmed string
	originalID           uint16
	doBit                bool

	clientIP        string
	clientAddr      netip.Addr
	ecsAddr         netip.Addr
	ecsPrefix       netip.Prefix
	clientMAC       string
	ednsMAC         string
	clientName      string
	clientID        string
	clientNameLower string

	protocol      string
	protoEndpoint string
	sni           string
	sniLower      string
	path          string
	pathLower     string
	localPort     string

	sk          string
	clientGroup string

	bypassGlobal   bool
	bypassPolicies bool
	spoofedAlias   string

	route routingContext

	parentalForcedTTL   uint32
	parentalReason      string
	parentalCategory    string
	parentalMatchedApex string

	cacheKey DNSCacheKey
	group    *UpstreamGroup
}

func (qc *queryCtx) qtypeStr() string {
	return qtypeName(qc.q.Qtype)
}

func (qc *queryCtx) effectivePolicyLabel() string {
	switch {
	case qc.spoofedAlias != "":
		return "RRs (" + qc.spoofedAlias + ")"
	case qc.bypassPolicies:
		return "Custom Rule ALLOW"
	case qc.parentalCategory != "":
		return "Parental (" + qc.parentalCategory + ")"
	case qc.clientGroup != "" && qc.clientGroup != "default":
		return "Group (" + qc.clientGroup + ")"
	case qc.route.routeName != "":
		if qc.route.routeOriginType != "" && qc.route.routeOriginType != "DEFAULT" {
			return qc.route.routeName + " (" + qc.route.routeOriginType + ")"
		}
		return qc.route.routeName
	default:
		return "default"
	}
}

func (qc *queryCtx) cacheSynth(action int) {
	if !cacheSynthFlag || action == PolicyActionDrop || (action == PolicyActionBlock && globalBlockAction == BlockActionDrop) {
		return
	}
	synthMsg := buildSynthCacheMsg(qc.r, qc.q, action)
	CacheSetSynth(qc.cacheKey, synthMsg)
	msgPool.Put(synthMsg)
}

func (qc *queryCtx) checkBothQNames(fn func(string) bool) bool {
	if qc.originalQNameTrimmed != qc.qNameTrimmed && fn(qc.originalQNameTrimmed) {
		return true
	}
	return fn(qc.qNameTrimmed)
}

func (qc *queryCtx) hasParentalIdentity() bool {
	return hasParental && (qc.sk != "" || qc.clientGroup != "")
}

func (qc *queryCtx) checkParentalTarget(target string, targetAddr netip.Addr, silentStats, bypass bool) (bool, uint32, uint32, string, string, string) {
	if silentStats && !qc.hasParentalIdentity() {
		return false, 0, 0, "", "", ""
	}
	return CheckParental(qc.sk, qc.clientGroup, qc.clientMAC, qc.ednsMAC, qc.clientIP,
		qc.clientAddr, qc.ecsAddr, qc.clientName, qc.clientNameLower,
		qc.sni, qc.sniLower, qc.path, qc.pathLower, qc.localPort,
		target, targetAddr, silentStats, bypass)
}

func (qc *queryCtx) applyFeatureVerdict(act string, actCode int, reason, simpleLogOnly, verboseLogOnly, blockMark, dropMark, detailSuffix string, cacheHit, isIDN bool) bool {
	if isIDN {
		IncrIDNHomographBlock()
	} else {
		IncrPolicyBlock()
	}
	RecordBlockEvent(qc.clientIP, qc.originalQNameTrimmed, reason)

	if act == "LOG" || (act == "BLOCK" && globalBlockAction == BlockActionLog) {
		if logQueries {
			if logSimple {
				log.Printf("[DNS] [%s] %s -> %s %s | %s",
					qc.protoEndpoint, qc.clientIP, qc.originalQName, qc.qtypeStr(), simpleLogOnly)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | %s | LOG",
					qc.protocol, qc.clientID, qc.originalQName, qc.qtypeStr(), qc.annotateAlias(verboseLogOnly))
			}
		}
		return false
	}

	dropped := writePolicyAction(qc.w, qc.r, actCode)
	if !cacheHit && !dropped {
		qc.cacheSynth(actCode)
	}

	if logQueries {
		actionLogStr := policyActionLogStr(actCode, qc.q.Qtype)
		if logSimple {
			logQuerySimple(qc.protoEndpoint, qc.clientIP, qc.originalQName, qc.qtypeStr(), actionLogStr, reason, cacheHit)
		} else {
			statusMark := blockMark
			if dropped {
				statusMark = dropMark
			}
			log.Printf("[DNS] [%s] %s -> %s %s | %s (%s) | %s",
				qc.protocol, qc.clientID, qc.originalQName, qc.qtypeStr(),
				qc.annotateAlias(statusMark), detailSuffix, actionLogStr)
		}
	}
	return true
}

func (qc *queryCtx) stripUnsignedRRSIG(msg *dns.Msg) {
	if !qc.doBit {
		stripMsgRRSIGs(msg, qc.q.Qtype, qc.r.AuthenticatedData)
	}
}

func (qc *queryCtx) sortAnswers(msg *dns.Msg) {
	var lAddr netip.Addr
	if cfg.Cache.AnswerSort == "proximity" {
		if ip := localAddrIP(qc.w); ip != nil {
			if a, ok := netip.AddrFromSlice(ip); ok {
				lAddr = a.Unmap()
			}
		}
	}
	applyAnswerSort(msg, cfg.Cache.AnswerSort, lAddr)
}

// ---------------------------------------------------------------------------
// Query-Level Policy Exits (merged from process_policy.go)
// ---------------------------------------------------------------------------

func (qc *queryCtx) execPolicyExit(action int, reason, simpleRcodeOverride string) bool {
	qStr := qc.qtypeStr()
	IncrPolicyBlock()
	RecordBlockEvent(qc.clientIP, qc.originalQNameTrimmed, reason)

	if action == PolicyActionBlock && globalBlockAction == BlockActionLog {
		if logQueries {
			if logSimple {
				log.Printf("[DNS] [%s] %s -> %s %s | POLICY BLOCK (LOG ONLY): %s",
					qc.protoEndpoint, qc.clientIP, qc.originalQName, qStr, reason)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | %s (%s) | %s",
					qc.protocol, qc.clientID, qc.originalQName, qStr,
					qc.annotateAlias("POLICY BLOCK (LOG ONLY)"), reason, getBlockActionLogStr(qc.q.Qtype))
			}
		}
		return false
	}

	dropped := writePolicyAction(qc.w, qc.r, action)
	if !dropped {
		qc.cacheSynth(action)
	}

	if logQueries {
		verboseAction := policyActionLogStr(action, qc.q.Qtype)
		simpleAction := verboseAction
		if simpleRcodeOverride != "" && !dropped {
			simpleAction = simpleRcodeOverride
		}
		if logSimple {
			logQuerySimple(qc.protoEndpoint, qc.clientIP, qc.originalQName, qStr, simpleAction, reason, false)
		} else {
			mark := "POLICY BLOCK"
			if dropped {
				mark = "POLICY DROP"
			}
			log.Printf("[DNS] [%s] %s -> %s %s | %s (%s) | %s",
				qc.protocol, qc.clientID, qc.originalQName, qStr, qc.annotateAlias(mark), reason, verboseAction)
		}
	}
	return true
}

func (qc *queryCtx) enforcePolicyExits() bool {
	if qc.bypassPolicies || qc.bypassGlobal {
		return false
	}
	rtypeMatched := false
	if hasRtypePolicy {
		if action, blocked := rtypePolicy[qc.q.Qtype]; blocked {
			rtypeMatched = true
			if qc.execPolicyExit(action, "RType Policy ("+qc.qtypeStr()+")", "") {
				return true
			}
		}
	}
	if !rtypeMatched && blockUnknownQtypes {
		if _, obsolete := obsoleteQtypes[qc.q.Qtype]; obsolete {
			return qc.execPolicyExit(dns.RcodeNotImplemented, "Obsolete QType ("+qc.qtypeStr()+")", "")
		}
	}
	if cfg.Server.FilterAAAA && qc.q.Qtype == dns.TypeAAAA {
		return qc.execPolicyExit(dns.RcodeSuccess, "Filter AAAA", "NOERROR (NODATA)")
	}
	if cfg.Server.StrictPTR && qc.q.Qtype == dns.TypePTR && !isValidReversePTR(qc.qNameTrimmed) {
		return qc.execPolicyExit(dns.RcodeNameError, "Strict PTR", "")
	}
	return false
}

// ---------------------------------------------------------------------------
// Query Status Annotations & Untrigger Timers (merged from process_status.go)
// ---------------------------------------------------------------------------

var untriggerTimerMu sync.Mutex

var parentalReasonLabels = map[string]string{
	"FREE":                 "PARENTAL FREE",
	"ALLOW":                "PARENTAL ALLOW",
	"LOG":                  "PARENTAL LOG",
	"UNTRIGGER":            "UNTRIGGERED BYPASS",
	"ACTIVATING_UNTRIGGER": "ACTIVATING UNTRIGGER WINDOW",
	"UNTRIGGER_SOURCE":     "UNTRIGGER SOURCE",
}

func (qc *queryCtx) annotateParental(status string) string {
	if qc.parentalReason == "ACTIVATING_UNTRIGGER" {
		qc.scheduleUntriggerExpiry()
	}
	if label, ok := parentalReasonLabels[qc.parentalReason]; ok {
		if qc.parentalCategory == "" {
			return status + " (" + label + ")"
		}
		return status + fmt.Sprintf(" (%s: %s, apex: %s)", label, qc.parentalCategory, qc.parentalMatchedApex)
	}
	if qc.parentalCategory != "" {
		return status + fmt.Sprintf(" (CATEGORY: %s, apex: %s)", qc.parentalCategory, qc.parentalMatchedApex)
	}
	return status
}

func (qc *queryCtx) scheduleUntriggerExpiry() {
	if (logSimple && !logParental) || (!logQueries && !logParental) {
		return
	}

	dur := 5 * time.Minute
	if qc.clientGroup != "" {
		if cm := compiledGroups[qc.clientGroup]; cm != nil {
			if d := cmp.Or(cm.untrigger[qc.parentalCategory], cm.untrigger["total"]); d > 0 {
				dur = d
			}
		}
	}

	timerKey := cmp.Or(qc.sk, qc.clientID) + "|" + qc.parentalCategory
	logProtocol := qc.protocol
	logClientID := cmp.Or(qc.clientID, qc.clientIP)

	untriggerTimerMu.Lock()
	defer untriggerTimerMu.Unlock()

	if existing, ok := untriggerLogTimers.Load(timerKey); ok {
		existing.(*time.Timer).Stop()
	}

	var self *time.Timer
	self = time.AfterFunc(dur, func() {
		if !isShuttingDown() && (!logSimple || logParental) {
			log.Printf("[DNS] [%s] %s | PARENTAL UNTRIGGER WINDOW ENDED | Normal strict BLOCK policies resumed.",
				logProtocol, logClientID)
		}
		untriggerTimerMu.Lock()
		if cur, ok := untriggerLogTimers.Load(timerKey); ok && cur.(*time.Timer) == self {
			untriggerLogTimers.Delete(timerKey)
		}
		untriggerTimerMu.Unlock()
	})
	untriggerLogTimers.Store(timerKey, self)
}

func (qc *queryCtx) annotateAlias(status string) string {
	if qc.spoofedAlias == "" {
		return status
	}
	return "SPOOFED ALIAS (" + qc.spoofedAlias + ") | " + status
}

func (qc *queryCtx) annotateECS(status string) string {
	switch {
	case qc.cacheKey.ECS == "":
		return status
	case qc.group == nil:
		return status + " [ECS: " + qc.cacheKey.ECS + "]"
	case qc.group.ECSAction == "add":
		return status + " [ECS: ADD " + qc.cacheKey.ECS + "]"
	default:
		return status + " [ECS: PASS]"
	}
}
