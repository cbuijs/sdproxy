/*
File:    process_cache.go
Version: 1.40.0
Last Updated: 02-Dec-2026 10:30 CET
Description:
  Background cache revalidation and synthetic message builders.

Changes:
  1.40.0 - [OPTIMIZE/DEDUP] Replaced manual Extended RCODE OPT construction in
           `buildSynthCacheMsg` with `setMsgRcode` and adopted compacted
           `DNSCacheKey` flag accessors in `backgroundRevalidate`.
  1.39.0 - [FIX/OPTIMIZE] Wired `CacheSet` store result into `onFail` retry
           cooldowns and reused `ensureEDNS0Opt`.
  1.38.0 - [OPTIMIZE/DEDUP] Replaced manual `EDNS0_SUBNET` construction with
           `injectPassedECS` and switched onto `isConsensusFailureAddr`.
  1.37.0 - [FIX] Used `fullMsgRcode(msg)` in `backgroundRevalidate`.
  1.36.0 - [FIX] Applied `applyRcodeOnlyWireTTL` inside `buildSynthCacheMsg`.
  1.35.0 - [FEAT] Broadened `isRcodeOnly` check in `backgroundRevalidate`.
  1.34.0 - [SECURITY/FIX] Rejected `consensus-log(...)` responses.
  1.33.0 - [SECURITY/FIX] Rejected synthetic `consensus(...)` responses.
  1.32.0 - [CRITICAL/FIX] Marked `backgroundRevalidate` context with `WithBypassUpstreamThrottle`.
  1.31.0 - [FIX] Replaced raw `dns.TypeToString` with `qtypeName`.
*/

package main

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

func buildSynthCacheMsg(r *dns.Msg, q dns.Question, action int) *dns.Msg {
	rd := r == nil || r.RecursionDesired
	if action == PolicyActionBlock {
		var dummy dns.Msg
		dummy.RecursionDesired = rd
		dummy.Question = []dns.Question{q}
		return generateBlockMsg(&dummy, syntheticTTL)
	}

	msg := msgPool.Get().(*dns.Msg)
	*msg = dns.Msg{}
	msg.Response = true
	msg.Authoritative = true
	msg.RecursionDesired = rd
	msg.RecursionAvailable = true
	msg.Question = []dns.Question{q}

	if action >= 0 {
		setMsgRcode(msg, action)
		if action == dns.RcodeNameError || action == dns.RcodeSuccess {
			SetNegativeSOA(msg, q.Name, syntheticTTL)
			applyRcodeOnlyWireTTL(msg)
		}
	}
	return msg
}

func TriggerBackgroundRevalidate(key DNSCacheKey, routeName, clientName string, previousHits uint32, onFail func(retryDelay int64)) {
	select {
	case revalSem <- struct{}{}:
		go func() {
			defer func() { <-revalSem }()
			backgroundRevalidate(key, routeName, clientName, previousHits, onFail)
		}()
	default:
		if onFail != nil {
			onFail(0)
		}
	}
}

func backgroundRevalidate(key DNSCacheKey, routeName, clientName string, previousHits uint32, onFail func(retryDelay int64)) {
	stored := false
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[PANIC] Recovered in backgroundRevalidate: %v", r)
		}
		if !stored && onFail != nil {
			onFail(revalRetryCooldown)
		}
	}()

	group := effectiveUpstreamGroup(routeName)
	if group == nil {
		return
	}

	req := msgPool.Get().(*dns.Msg)
	*req = dns.Msg{}
	req.SetQuestion(dns.Fqdn(key.Name), key.Qtype)
	if key.Qclass != 0 {
		req.Question[0].Qclass = key.Qclass
	}
	req.RecursionDesired = key.RecursionDesired()
	req.CheckingDisabled = key.CdBit()

	opt := ensureEDNS0Opt(req, 4096)
	if key.DoBit() {
		opt.SetDo()
	}

	var bgAddr netip.Addr
	if key.ECS != "" {
		if prefix, err := netip.ParsePrefix(key.ECS); err == nil {
			bgAddr = prefix.Addr()
			if group.ECSAction == "pass" {
				injectPassedECS(req, bgAddr, prefix)
			}
		} else if addr, err := netip.ParseAddr(key.ECS); err == nil {
			bgAddr = addr.Unmap()
			if group.ECSAction == "pass" {
				injectPassedECS(req, bgAddr, netip.Prefix{})
			}
		}
	}

	bgTimeout := 10 * time.Second
	if upstreamTimeout > 0 && upstreamTimeout < bgTimeout {
		bgTimeout = upstreamTimeout
	}
	ctx, cancel := context.WithTimeout(WithBypassUpstreamThrottle(context.Background()), bgTimeout)
	defer cancel()

	clientID := "background-worker"
	if clientName != "" {
		clientID += " (" + clientName + ")"
	}

	msg, addr, err := group.Exchange(ctx, req, clientID, clientName, bgAddr)
	isConsensusFail := isConsensusFailureAddr(addr)

	if logCaching {
		var status string
		switch {
		case err != nil:
			status = fmt.Sprintf("FAILED: %v", err)
		case isConsensusFail:
			status = "CONSENSUS FAILED"
		case msg != nil:
			status = RcodeStr(fullMsgRcode(msg))
		}
		log.Printf("[CACHE] [BG-REVAL] %s -> %s %s | ROUTE: %s | UPSTREAM: %s | HITS: %d | %s",
			clientID, key.Name, qtypeName(key.Qtype), routeName, cleanUpstreamHost(addr), previousHits, status)
	}

	msgPool.Put(req)
	if err != nil || msg == nil || isConsensusFail {
		return
	}

	if cfg.Cache.AnswerSort == "ip-sort" {
		applyAnswerSort(msg, "ip-sort")
	}

	stored = CacheSet(key, msg, routeName)
}
