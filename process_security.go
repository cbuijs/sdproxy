/*
File:    process_security.go
Version: 2.0.0
Last Updated: 02-Dec-2026 16:08 CET
Description:
  Pre-routing Security, Admission & Search-Domain Leak Guards for sdproxy:
    - Pre-lookup Source Admissibility, ACL, Rate Limiting & Penalty Box
    - Web UI Client Blocks, QClass/QNAME Validation, Anti-Amplification
    - DGA ML, Exfiltration, Subdomain Limit & Search Domain Leak Prevention

Changes:
  2.0.0  - [CONSOLIDATE/PERF] Merged `process_leak.go` into `process_security.go`
           (retiring `process_leak.go`), split `enforceClientAdmission` ahead of
           ARP/Identity/EDNS lookups, collapsed QClass/QNAME/ANY rejection
           blocks into `rejectQuery` + `writePolicyAction`, deduplicated
           in-place domain hits in `recordRecentBlock` so parallel A/AAAA/HTTPS
           queries do not wrap the 4-slot leak ring, and wired `evictSampledMap`.
  1.40.0 - [SECURITY/PERF] Fixed Exfiltration Penalty Box bypass when
           `exfiltration.action` is `"LOG"`, delegated `executeSecurityBlock` to
           `writePolicyAction`, and lazily formatted anomaly log strings.
  1.39.0 - [OPTIMIZE/DEDUP] Unified DGA, Exfiltration, and Subdomain Limit
           action/logging handlers into `handleAnomalyVerdict`.
  1.38.0 - [SECURITY/FIX] Skipped underscored service labels and `ddrHostnames`
           in DGA/Subdomain Limit, and returned `SERVFAIL` on non-UDP cold boot.
  1.37.0 - [FEAT] Applied `applyRcodeOnlyWireTTL` in `executeSecurityBlock`.
  1.36.0 - [SECURITY/FIX] Moved IDN Homograph evaluation to `queryCtx`.
  1.35.0 - [FEAT] Wired `AnalyzeIDNHomograph`.
  1.34.0 - [SECURITY/FIX] Recorded block stats/events in `LOG` mode.
  1.33.0 - [FIX] Emitted Simple Logging Mode notices in `LOG` mode.
  1.32.0 - [CLEANUP] Removed unused `localPort` parameter.
*/

package main

import (
	"cmp"
	"fmt"
	"hash/maphash"
	"log"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

var unidentifiedSourceLastLog atomic.Int64

func parseSecurityActionCode(actionStr string) int {
	if actionStr == "BLOCK" {
		return PolicyActionBlock
	}
	if rcode, ok := dns.StringToRcode[actionStr]; ok {
		return rcode
	}
	return dns.RcodeNameError
}

func handleAnomalyVerdict(w dns.ResponseWriter, r *dns.Msg, q dns.Question, actionRaw, qNameTrimmed, clientIP, clientID, protocol, protoEndpoint, reason, simplePolicy, simpleBlockPol, simpleLogMsg, verbosePrefix, detailTag string) bool {
	actionStr := strings.ToUpper(actionRaw)
	RecordBlockEvent(clientIP, qNameTrimmed, reason)

	withDetail := func(base string) string {
		if detailTag == "" {
			return base
		}
		return base + " " + detailTag
	}

	if actionStr == "LOG" || (actionStr == "BLOCK" && globalBlockAction == BlockActionLog) {
		if logQueries {
			if logSimple {
				log.Printf("[DNS] [%s] %s -> %s %s | %s", protoEndpoint, clientIP, q.Name, qtypeName(q.Qtype), simpleLogMsg)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | %s | LOG", protocol, clientID, q.Name, qtypeName(q.Qtype), withDetail(verbosePrefix+" DETECTION (LOG ONLY)"))
			}
		}
		return false
	}

	if actionStr == "DROP" || (actionStr == "BLOCK" && globalBlockAction == BlockActionDrop) {
		if logQueries {
			if logSimple {
				logQuerySimple(protoEndpoint, clientIP, q.Name, qtypeName(q.Qtype), "DROP", simplePolicy, false)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | %s | DROP", protocol, clientID, q.Name, qtypeName(q.Qtype), withDetail(verbosePrefix+" DROP"))
			}
		}
		return true
	}

	actCode := parseSecurityActionCode(actionStr)
	writePolicyAction(w, r, actCode)
	if logQueries {
		logAction := policyActionLogStr(actCode, q.Qtype)
		if logSimple {
			logQuerySimple(protoEndpoint, clientIP, q.Name, qtypeName(q.Qtype), logAction, simpleBlockPol, false)
		} else {
			log.Printf("[DNS] [%s] %s -> %s %s | %s | %s",
				protocol, clientID, q.Name, qtypeName(q.Qtype), withDetail(verbosePrefix+" INTERCEPT"), logAction)
		}
	}
	return true
}

func isWebUIClientBlocked(clientIP, clientMAC, ednsMAC string) bool {
	if clientIP != "" {
		if _, ok := webuiClientBlocks.Load(clientIP); ok {
			return true
		}
	}
	if clientMAC != "" {
		if _, ok := webuiClientBlocks.Load(clientMAC); ok {
			return true
		}
	}
	if ednsMAC != "" && ednsMAC != clientMAC {
		if _, ok := webuiClientBlocks.Load(ednsMAC); ok {
			return true
		}
	}
	return false
}

// enforceClientAdmission runs Steps 0.0–0.2 prior to EDNS0, ARP, and Identity lookups.
func enforceClientAdmission(w dns.ResponseWriter, r *dns.Msg, q dns.Question, clientIP string, clientAddr netip.Addr, protocol, path string) bool {
	if !clientAddr.IsValid() && (hasDNSACL || hasRateLimit) {
		IncrDroppedRateLimit()
		logSecurityRateLimited(&unidentifiedSourceLastLog, 60*time.Second,
			"[SECURITY] Dropping query from an unidentifiable source address on %s (raw: %q). "+
				"ACLs and/or rate limiting are enabled and cannot evaluate an unparseable origin, so the query fails closed. "+
				"If sdproxy sits behind a proxy or tunnel, verify it preserves the real client address.",
			protocol, clientIP)
		return true
	}

	if hasDNSACL && !checkACL(clientAddr, dnsACLAllow, dnsACLDeny) {
		return true
	}

	if hasRateLimit {
		allowed, isBanned := AllowClient(clientIP, clientAddr)
		if !allowed {
			IncrDroppedRateLimit()
			if logQueries && !isBanned {
				if logSimple {
					ep := formatProtoEndpoint(protocol, localAddrPort(w.LocalAddr()), path)
					logQuerySimple(ep, clientIP, q.Name, qtypeName(q.Qtype), "DROP", "Rate Limit", false)
				} else {
					_, ecsAddr, ecsPfx, ednsMAC := extractQueryEDNS(r, isTrustedProxy(clientAddr))
					mac := cmp.Or(LookupMAC(clientIP), ednsMAC)
					name := LookupNameByMACOrIP(mac, clientIP)
					cID := buildClientIDFull(clientIP, name, clientAddr, ecsAddr, ecsPfx, ednsMAC)
					log.Printf("[DNS] [%s] %s -> %s %s | DROPPED (Rate Limit Exceeded)",
						protocol, cID, q.Name, qtypeName(q.Qtype))
				}
			}
			return true
		}
	}

	return false
}

func enforceSecurityGuards(w dns.ResponseWriter, r *dns.Msg, q dns.Question, qNameTrimmed, clientIP string, clientAddr netip.Addr, clientMAC, ednsMAC, clientName, clientID, protocol, protoEndpoint string) bool {
	IncrQueryTotal()
	IncrTalker(clientIP, clientName)
	TouchClientSeen(clientIP, clientMAC)
	if ednsMAC != "" && ednsMAC != clientMAC {
		TouchClientSeen("", ednsMAC)
	}

	// 0.25 WebUI Client Block
	if cfg.WebUI.Enabled && isWebUIClientBlocked(clientIP, clientMAC, ednsMAC) {
		IncrPolicyBlock()
		RecordBlockEvent(clientIP, qNameTrimmed, "WebUI Client Block")
		if respondGlobalBlock(w, r, q.Qtype, syntheticTTL, false, protocol, protoEndpoint, clientIP, clientID, q.Name, qtypeName(q.Qtype), qNameTrimmed,
			"WebUI Client Block", "WEBUI CLIENT BLOCK (LOG ONLY)",
			"WEBUI CLIENT DROP", "WEBUI CLIENT BLOCK (LOG ONLY)", "WEBUI CLIENT BLOCK") {
			return true
		}
	}

	rejectQuery := func(action, severity int, recordReason, simplePolicy, verboseMark, rcodeLabel string) bool {
		IncrPolicyBlock()
		RecordBlockEvent(clientIP, qNameTrimmed, recordReason)
		PenalizeClient(clientIP, clientAddr, severity)
		writePolicyAction(w, r, action)
		if logQueries {
			qStr := qtypeName(q.Qtype)
			if logSimple {
				logQuerySimple(protoEndpoint, clientIP, q.Name, qStr, rcodeLabel, simplePolicy, false)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | %s | %s",
					protocol, clientID, q.Name, qStr, verboseMark, rcodeLabel)
			}
		}
		return true
	}

	// 0.3 Class Check
	if q.Qclass != dns.ClassINET {
		reason := "Non-INET Class (" + itoa64(int64(q.Qclass)) + ")"
		return rejectQuery(dns.RcodeRefused, 1, reason, reason, "POLICY BLOCK ("+reason+")", "REFUSED")
	}

	// 0.4 QNAME Validation (RFC 1035 / RFC 1123)
	if !isValidQNAME(q.Name, q.Qtype) {
		return rejectQuery(dns.RcodeFormatError, 2, "Malformed QNAME (RFC Violation)", "Malformed QNAME", "POLICY BLOCK (Malformed QNAME)", "FORMERR")
	}

	// 0.5 Anti-Amplification (ANY over UDP)
	if q.Qtype == dns.TypeANY && protocol == "UDP" {
		return rejectQuery(PolicyActionDrop, 1, "Anti-Amplification (ANY over UDP)", "Anti-Amplification", "POLICY DROP (Anti-Amplification)", "DROP")
	}

	// 0.6 Startup Guard
	if hasParental && !(cfg.Server.FastStart || cfg.Parental.FastStart) && !catMapInitialized.Load() {
		rcLabel := "DROP"
		if protocol != "UDP" {
			IncrReturnCode(dns.RcodeServerFailure, false)
			dns.HandleFailed(w, r)
			rcLabel = "SERVFAIL"
		}
		if logQueries {
			if logSimple {
				logQuerySimple(protoEndpoint, clientIP, q.Name, qtypeName(q.Qtype), rcLabel, "Startup Guard", false)
			} else {
				log.Printf("[DNS] [%s] %s -> %s %s | %s (Waiting for parental categories to load)",
					protocol, clientID, q.Name, qtypeName(q.Qtype), rcLabel)
			}
		}
		return true
	}

	IncrDomain(qNameTrimmed)
	isDDRHost := ddrHostnames != nil && ddrHostnames[qNameTrimmed]

	// 0.7 DGA ML Detection
	if hasDGA && !isDDRHost && !strings.HasPrefix(qNameTrimmed, "_") && !strings.Contains(qNameTrimmed, "._") {
		_, eTLD := extractETLDPlusOne(qNameTrimmed)
		domainCore := qNameTrimmed
		if eTLD != "" && hasDotSuffix(qNameTrimmed, eTLD) {
			domainCore = qNameTrimmed[:len(qNameTrimmed)-len(eTLD)-1]
		}

		if score := AnalyzeDGA(qNameTrimmed, domainCore); score >= (cfg.Server.DGA.Threshold - 1e-9) {
			IncrDGABlock()
			scoreTag := fmt.Sprintf("(Score: %.1f)", score)
			var simpleLog string
			if logQueries && logSimple {
				simpleLog = fmt.Sprintf("DGA (LOG ONLY): Score %.1f", score)
			}
			if handleAnomalyVerdict(w, r, q, cfg.Server.DGA.Action, qNameTrimmed, clientIP, clientID, protocol, protoEndpoint,
				"DGA Detected "+scoreTag, "DGA", "DGA", simpleLog, "DGA", scoreTag) {
				return true
			}
		}
	}

	// 0.8 Exfiltration Volumetric Profiling
	if hasExfiltration && clientAddr.IsValid() {
		if allowed, isBanned, bps := AnalyzeExfiltration(clientAddr, r.Len()); !allowed {
			IncrExfilBlock()
			if isBanned {
				if bps > 0 {
					RecordBlockEvent(clientIP, qNameTrimmed, "Data Exfiltration (Blackholed)")
				}
				return true
			}
			bpsTag := fmt.Sprintf("(BPS: %.0f)", bps)
			var simpleLog string
			if logQueries && logSimple {
				simpleLog = fmt.Sprintf("EXFILTRATION (LOG ONLY): %.0f BPS", bps)
			}
			if handleAnomalyVerdict(w, r, q, cfg.Server.Exfiltration.Action, qNameTrimmed, clientIP, clientID, protocol, protoEndpoint,
				"Data Exfiltration Anomaly "+bpsTag, "Exfiltration", "Exfiltration", simpleLog, "EXFIL", bpsTag) {
				return true
			}
		}
	}

	// 0.85 Subdomain Limit / Info-Stealer Defense
	if hasSubdomainLimit && !isDDRHost {
		if allowed, actionStr := AnalyzeSubdomainLimit(clientAddr, qNameTrimmed); !allowed {
			IncrSubdomainBlock()
			if handleAnomalyVerdict(w, r, q, actionStr, qNameTrimmed, clientIP, clientID, protocol, protoEndpoint,
				"Subdomain Exfiltration Limit Exceeded", "Subdomain Limit", "SUBDOMAIN LIMIT",
				"SUBDOMAIN LIMIT (LOG ONLY)", "SUBDOMAIN LIMIT", "") {
				return true
			}
		}
	}

	// 0.9 Search Domain Leak Prevention
	if searchDomainLeakPrevention && clientAddr.IsValid() {
		if baseDomain, baseReason := checkRecentBlockAppend(clientAddr, qNameTrimmed); baseDomain != "" {
			reason := "Search Append of " + baseDomain
			IncrPolicyBlock()
			IncrBlockedDomain(qNameTrimmed, reason)
			var verboseDetail string
			if logQueries && !logSimple {
				verboseDetail = "(" + reason + ", original reason: " + baseReason + ")"
			}
			if respondGlobalBlock(w, r, q.Qtype, syntheticTTL, false, protocol, protoEndpoint, clientIP, clientID, q.Name, qtypeName(q.Qtype), qNameTrimmed,
				"Search Leak ("+baseDomain+")", "SEARCH LEAK (LOG ONLY): "+reason,
				"POLICY DROP "+verboseDetail, "POLICY BLOCK (LOG ONLY) "+verboseDetail, "POLICY BLOCK "+verboseDetail) {
				return true
			}
		}
	}

	return false
}

// ---------------------------------------------------------------------------
// Search-Domain Leak Prevention Ring (merged from process_leak.go)
// ---------------------------------------------------------------------------

const (
	rbShardCount  = 32
	rbMaxPerShard = 512
)

type rbShard struct {
	sync.RWMutex
	clients map[netip.Addr]*clientRecentBlocks
}

type recentBlock struct {
	domain string
	reason string
	ts     int64
}

type clientRecentBlocks struct {
	blocks [4]recentBlock
	idx    int
}

func (c *clientRecentBlocks) newestTS() int64 {
	var newest int64
	for _, b := range c.blocks {
		newest = max(newest, b.ts)
	}
	return newest
}

var (
	rbShards   [rbShardCount]*rbShard
	rbHashSeed maphash.Seed
)

func init() {
	rbHashSeed = maphash.MakeSeed()
	for i := range rbShards {
		rbShards[i] = &rbShard{clients: make(map[netip.Addr]*clientRecentBlocks)}
	}
}

func InitRecentBlocks() {
	if !searchDomainLeakPrevention {
		if logSystem {
			log.Println("[LEAK] Search-domain leak prevention disabled — recent-blocks tracker inactive.")
		}
		return
	}
	if logSystem {
		log.Printf("[LEAK] Search-domain leak prevention active (tracker bound: %d shards × %d clients).",
			rbShardCount, rbMaxPerShard)
	}
	startTicker(10*time.Minute, pruneRecentBlocks)
}

func getRBShard(key netip.Addr) *rbShard {
	return rbShards[hashAddr(rbHashSeed, key)&(rbShardCount-1)]
}

func recordRecentBlock(ipStr, domain, reason string) {
	if !searchDomainLeakPrevention || ipStr == "" || domain == "" {
		return
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return
	}
	addr = addr.Unmap().WithZone("")

	shard := getRBShard(addr)
	now := time.Now().UnixNano()

	shard.Lock()
	c, exists := shard.clients[addr]
	if !exists {
		if len(shard.clients) >= rbMaxPerShard {
			evictSampledMap(shard.clients, 32, func(cRef *clientRecentBlocks) (bool, int64) {
				ts := cRef.newestTS()
				return ts == 0 || now < ts || now-ts > 2e9, ts
			})
		}
		c = &clientRecentBlocks{}
		shard.clients[addr] = c
	} else {
		for i := range c.blocks {
			if c.blocks[i].domain == domain {
				c.blocks[i].reason = strings.Clone(reason)
				c.blocks[i].ts = now
				shard.Unlock()
				return
			}
		}
	}
	c.blocks[c.idx] = recentBlock{
		domain: strings.Clone(domain),
		reason: strings.Clone(reason),
		ts:     now,
	}
	c.idx = (c.idx + 1) & 3
	shard.Unlock()
}

func checkRecentBlockAppend(addr netip.Addr, qname string) (string, string) {
	if !addr.IsValid() || qname == "" {
		return "", ""
	}
	shard := getRBShard(addr)
	now := time.Now().UnixNano()

	shard.RLock()
	defer shard.RUnlock()

	c, exists := shard.clients[addr]
	if !exists {
		return "", ""
	}
	for _, b := range c.blocks {
		if b.ts == 0 || now < b.ts || now-b.ts > 2e9 {
			continue
		}
		dLen := len(b.domain)
		if len(qname) > dLen+1 && qname[dLen] == '.' && strings.HasPrefix(qname, b.domain) {
			return b.domain, b.reason
		}
	}
	return "", ""
}

func pruneRecentBlocks() {
	const staleAfter = int64(10 * time.Minute)
	now := time.Now().UnixNano()

	for _, shard := range rbShards {
		shard.Lock()
		for ip, c := range shard.clients {
			newest := c.newestTS()
			if newest == 0 || now < newest || now-newest > staleAfter {
				delete(shard.clients, ip)
			}
		}
		shard.Unlock()
	}
}
