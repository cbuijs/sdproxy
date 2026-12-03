/*
File:    cache_rw.go
Version: 1.56.0 (Split)
Last Updated: 03-Dec-2026 10:33 CET
Description:
  Hot-path Read/Write operations, TTL clamping, EDNS0 sanitization, background
  revalidation gating, and bailiwick enforcement for the sdproxy cache.

Changes:
  1.56.0 - [SECURITY/FIX] Replaced mutating `stripMsgRRSIGs` inside `CacheSet`
           with non-mutating `cloneWithoutRRSIG` so `DO=0` caching never shifts
           elements in `msg.Answer` or `msg.Ns` backing arrays shared with
           concurrent SingleFlight callers, and stripped unsigned `Extra` RRSIGs.
  1.55.0 - [FIX/DEDUP] Stripped RRSIGs for `DO=0` callers inside `CacheSet` with
           shared `stripMsgRRSIGs`, simplified `syncQuestionCasing`, and adopted
           compacted `DNSCacheKey` flag accessors.
  1.54.0 - [FIX/OPTIMIZE] Returned store status from `CacheSet` and gated
           revalidation with `revalAfter` cooldowns, added `cacheGet`,
           `hardRcodeTTL`, and `cloneRewriteNs`.
  1.53.0 - [OPTIMIZE/DEDUP] Extracted `clampTTL`, `isNonCacheableRcode`,
           `forEachDataRR`, `unpackCacheItem`, and `packAndStoreCacheItem`.
  1.52.0 - [CRITICAL/RFC 6891] Added `sanitizeExtraForCache`, fixed
           `syncQuestionCasing`, and added `CacheSetLocal` (`routeLocalTag`).
  1.51.0 - [SECURITY/FIX] Fixed authority bailiwick validation on negative
           responses and preserved `SOA.Minttl` RDATA on cache reads.
  1.50.0 - [SECURITY/FIX] Capped authority `Hdr.Ttl` and `SOA.Minttl` by
           `targetTTL` and returned `isSynth` from `CacheGet`.
  1.49.0 - [SECURITY/FIX] Excluded `dns.TypeRRSIG` from `minAnsTTL` clamping.
  1.48.0 - [SECURITY/FIX] Aligned `applyRcodeOnlyWireTTL` on non-`NOERROR` answers.
  1.47.0 - [FIX] Clamped `targetTTL` by `minAnsTTL` in `applyRcodeOnlyWireTTL`.
*/

package main

import (
	"bytes"
	"log"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func clampTTL(t, minFloor, maxCeil uint32) uint32 {
	if minFloor > 0 && t < minFloor {
		t = minFloor
	}
	if maxCeil > 0 && t > maxCeil {
		t = maxCeil
	}
	return t
}

func isNonCacheableRcode(rc int) bool {
	switch rc {
	case dns.RcodeFormatError, dns.RcodeBadVers, dns.RcodeBadCookie, dns.RcodeBadKey,
		dns.RcodeBadTime, dns.RcodeBadMode, dns.RcodeBadName, dns.RcodeBadAlg, dns.RcodeBadTrunc:
		return true
	}
	return false
}

func forEachDataRR(msg *dns.Msg, fn func(dns.RR)) {
	for _, rr := range msg.Answer {
		if rr != nil {
			fn(rr)
		}
	}
	for _, rr := range msg.Ns {
		if rr != nil {
			fn(rr)
		}
	}
	for _, rr := range msg.Extra {
		if rr != nil && rr.Header().Rrtype != dns.TypeOPT {
			fn(rr)
		}
	}
}

func sanitizeExtraForCache(extra []dns.RR, doBit, keepECS bool) []dns.RR {
	for _, rr := range extra {
		opt, ok := rr.(*dns.OPT)
		if !ok {
			continue
		}
		extRcode := uint16(opt.ExtendedRcode())
		var keptOpts []dns.EDNS0
		for _, o := range opt.Option {
			switch v := o.(type) {
			case *dns.EDNS0_EDE:
				cp := *v
				keptOpts = append(keptOpts, &cp)
			case *dns.EDNS0_SUBNET:
				if keepECS {
					cp := *v
					cp.Address = bytes.Clone(v.Address)
					keptOpts = append(keptOpts, &cp)
				}
			}
		}
		if extRcode == 0 && len(keptOpts) == 0 {
			return nil
		}
		cleanOpt := &dns.OPT{
			Hdr:    dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT},
			Option: keptOpts,
		}
		cleanOpt.SetUDPSize(1232)
		if doBit {
			cleanOpt.SetDo()
		}
		if extRcode > 0 {
			cleanOpt.SetExtendedRcode(extRcode)
		}
		return []dns.RR{cleanOpt}
	}
	return nil
}

func extractAuthorityTTL(ns []dns.RR) (ttl uint32, hasAuth bool) {
	for _, rr := range ns {
		if soa, ok := rr.(*dns.SOA); ok {
			t := soa.Hdr.Ttl
			if soa.Minttl > 0 && (t == 0 || soa.Minttl < t) {
				t = soa.Minttl
			}
			return t, t > 0
		}
	}
	minT := ^uint32(0)
	for _, rr := range ns {
		if rr == nil || rr.Header().Rrtype == dns.TypeRRSIG {
			continue
		}
		if t := rr.Header().Ttl; t > 0 && t < minT {
			minT = t
		}
	}
	if minT != ^uint32(0) {
		return minT, true
	}
	return 0, false
}

func hardRcodeTTL(rcode int) (uint32, bool) {
	if cfg.Cache.RcodeMinTTL != 0 || cfg.Cache.RcodeMaxTTL != 0 {
		return 0, false
	}
	if cfg.Cache.RcodeTTL > 0 {
		return uint32(cfg.Cache.RcodeTTL), true
	}
	if cfg.Cache.NegativeTTL > 0 && (rcode == dns.RcodeNameError || rcode == dns.RcodeSuccess) {
		return uint32(cfg.Cache.NegativeTTL), true
	}
	return 0, false
}

func isHardRcodeTTLOverride(rcode int) bool {
	_, ok := hardRcodeTTL(rcode)
	return ok
}

func computeRcodeOnlyTTL(authTTL uint32, hasAuth bool, rcode int) uint32 {
	isNeg := rcode == dns.RcodeNameError || rcode == dns.RcodeSuccess
	if !isNeg && cfg.Cache.RcodeTTL <= 0 && cfg.Cache.RcodeMinTTL <= 0 {
		return 0
	}

	ttl := authTTL
	if hard, ok := hardRcodeTTL(rcode); ok {
		ttl = hard
	} else if !hasAuth || ttl == 0 {
		switch {
		case cfg.Cache.RcodeTTL > 0:
			ttl = uint32(cfg.Cache.RcodeTTL)
		case cfg.Cache.NegativeTTL > 0 && isNeg:
			ttl = uint32(cfg.Cache.NegativeTTL)
		case cfg.Cache.RcodeMinTTL > 0:
			ttl = uint32(cfg.Cache.RcodeMinTTL)
		case isNeg:
			ttl = uint32(cfg.Cache.MinTTL)
		}
	}

	minFloor, maxCeil := rcodeTTLBounds(rcode)
	return clampTTL(ttl, minFloor, maxCeil)
}

func rcodeTTLBounds(rcode int) (minFloor, maxCeil uint32) {
	isNeg := rcode == dns.RcodeNameError || rcode == dns.RcodeSuccess
	switch {
	case cfg.Cache.RcodeMinTTL > 0:
		minFloor = uint32(cfg.Cache.RcodeMinTTL)
	case cfg.Cache.NegativeTTL > 0 && isNeg:
		minFloor = uint32(cfg.Cache.NegativeTTL)
	case isNeg:
		minFloor = uint32(cfg.Cache.MinTTL)
	}

	if cfg.Cache.RcodeMaxTTL > 0 {
		maxCeil = uint32(cfg.Cache.RcodeMaxTTL)
	} else if cfg.Cache.MaxTTL > 0 {
		maxCeil = uint32(cfg.Cache.MaxTTL)
	}
	return minFloor, maxCeil
}

func rewriteAuthorityTTLInPlace(cp dns.RR, targetTTL uint32, rcode int) {
	if cp == nil || cp.Header().Rrtype == dns.TypeRRSIG {
		return
	}
	hardOverride := isHardRcodeTTLOverride(rcode)
	minFloor, maxCeil := rcodeTTLBounds(rcode)

	clampVal := func(v uint32) uint32 {
		if hardOverride || v == 0 {
			return targetTTL
		}
		v = clampTTL(v, minFloor, maxCeil)
		if targetTTL > 0 && v > targetTTL {
			v = targetTTL
		}
		return v
	}

	cp.Header().Ttl = clampVal(cp.Header().Ttl)
	if soa, ok := cp.(*dns.SOA); ok {
		soa.Minttl = clampVal(soa.Minttl)
	}
}

func cloneRewriteNs(ns []dns.RR, targetTTL uint32, rcode int) []dns.RR {
	if len(ns) == 0 {
		return ns
	}
	out := make([]dns.RR, len(ns))
	for i, rr := range ns {
		if rr == nil {
			continue
		}
		cp := dns.Copy(rr)
		rewriteAuthorityTTLInPlace(cp, targetTTL, rcode)
		out[i] = cp
	}
	return out
}

func fullMsgRcode(msg *dns.Msg) int {
	if msg == nil {
		return 0
	}
	rc := msg.Rcode
	if opt := msg.IsEdns0(); opt != nil {
		rc |= opt.ExtendedRcode()
	}
	return rc
}

func applyRcodeOnlyWireTTL(msg *dns.Msg) {
	if msg == nil || hasAnyRRSIG(msg) {
		return
	}
	effRcode := fullMsgRcode(msg)
	minAnsTTL := ^uint32(0)
	if len(msg.Answer) > 0 {
		minFloor := uint32(cfg.Cache.MinTTL)
		maxCeil := uint32(cfg.Cache.MaxTTL)
		for i, rr := range msg.Answer {
			if rr == nil || rr.Header().Rrtype == dns.TypeRRSIG {
				continue
			}
			t := rr.Header().Ttl
			if nt := clampTTL(t, minFloor, maxCeil); nt != t {
				cp := dns.Copy(rr)
				cp.Header().Ttl = nt
				msg.Answer[i] = cp
				t = nt
			}
			minAnsTTL = min(minAnsTTL, t)
		}
		if effRcode == dns.RcodeSuccess {
			return
		}
	}
	if len(msg.Ns) == 0 || isNonCacheableRcode(effRcode) || (!hasTTLBoundsConfig() && minAnsTTL == ^uint32(0)) {
		return
	}
	if minAnsTTL == 0 {
		for i, rr := range msg.Ns {
			if rr == nil || rr.Header().Rrtype == dns.TypeRRSIG {
				continue
			}
			cp := dns.Copy(rr)
			cp.Header().Ttl = 0
			if soa, ok := cp.(*dns.SOA); ok {
				soa.Minttl = 0
			}
			msg.Ns[i] = cp
		}
		return
	}

	authTTL, hasAuth := extractAuthorityTTL(msg.Ns)
	if !hasAuth && msg.Authoritative {
		authTTL, hasAuth = syntheticTTL, true
	}
	targetTTL := computeRcodeOnlyTTL(authTTL, hasAuth, effRcode)
	if minAnsTTL != ^uint32(0) && (targetTTL == 0 || minAnsTTL < targetTTL) {
		targetTTL = minAnsTTL
	}
	if targetTTL > 0 {
		msg.Ns = cloneRewriteNs(msg.Ns, targetTTL, effRcode)
	}
}

func isValidBailiwickName(names []string, name string) bool {
	return slices.Contains(names, name)
}

func hasDotSuffix(s, suffix string) bool {
	if len(s) <= len(suffix) {
		return false
	}
	cut := len(s) - len(suffix)
	return s[cut-1] == '.' && s[cut:] == suffix
}

func walkBailiwickChain(rrs []dns.RR, initialQName string, maxDepth int, stackBuf *[64]string) (validNames []string, minAliasTTL uint32, exceeded bool) {
	validNames = stackBuf[:0]
	minAliasTTL = ^uint32(0)

	if initialQName != "" {
		validNames = append(validNames, strings.ToLower(initialQName))
	}
	if maxDepth <= 0 {
		maxDepth = 16
	}

	for depth := 0; ; {
		added := false
		addName := func(name string) bool {
			if !isValidBailiwickName(validNames, name) {
				if len(validNames) >= len(stackBuf) {
					return false
				}
				validNames = append(validNames, name)
				added = true
			}
			return true
		}

		for _, rr := range rrs {
			if rr == nil {
				continue
			}
			ansName := strings.ToLower(rr.Header().Name)
			switch r := rr.(type) {
			case *dns.CNAME:
				if len(validNames) == 0 || isValidBailiwickName(validNames, ansName) {
					if len(validNames) == 0 {
						validNames = append(validNames, ansName)
					}
					minAliasTTL = min(minAliasTTL, r.Hdr.Ttl)
					if !addName(strings.ToLower(r.Target)) {
						return validNames, minAliasTTL, true
					}
				}
			case *dns.DNAME:
				for _, vn := range validNames {
					if hasDotSuffix(vn, ansName) {
						minAliasTTL = min(minAliasTTL, r.Hdr.Ttl)
						if !addName(ansName) {
							return validNames, minAliasTTL, true
						}
						synthTarget := vn[:len(vn)-len(ansName)] + strings.ToLower(r.Target)
						if len(synthTarget) <= 254 && !addName(synthTarget) {
							return validNames, minAliasTTL, true
						}
					}
				}
			}
		}
		if !added {
			break
		}
		if depth++; depth > maxDepth {
			return validNames, minAliasTTL, true
		}
	}
	return validNames, minAliasTTL, false
}

func isAllowedAnswerRR(rr dns.RR, qtype uint16, doBit bool) bool {
	if rr == nil {
		return false
	}
	hdr := rr.Header()
	if hdr.Class != dns.ClassINET && qtype != dns.TypeANY {
		return false
	}
	rt := hdr.Rrtype
	if qtype == dns.TypeANY {
		return rt != dns.TypeOPT && (rt != dns.TypeRRSIG || doBit)
	}
	if rt == qtype || rt == dns.TypeCNAME || rt == dns.TypeDNAME {
		return true
	}
	if sig, ok := rr.(*dns.RRSIG); ok && doBit {
		return sig.TypeCovered == qtype || sig.TypeCovered == dns.TypeCNAME || sig.TypeCovered == dns.TypeDNAME
	}
	return false
}

func isAllowedAuthorityRR(rr dns.RR, doBit bool) bool {
	if rr == nil {
		return false
	}
	hdr := rr.Header()
	if hdr.Class != dns.ClassINET {
		return false
	}
	switch hdr.Rrtype {
	case dns.TypeSOA, dns.TypeNS:
		return true
	case dns.TypeDS, dns.TypeNSEC, dns.TypeNSEC3:
		return doBit
	case dns.TypeRRSIG:
		if sig, ok := rr.(*dns.RRSIG); ok && doBit {
			switch sig.TypeCovered {
			case dns.TypeSOA, dns.TypeNS, dns.TypeDS, dns.TypeNSEC, dns.TypeNSEC3:
				return true
			}
		}
	}
	return false
}

func cloneWithoutRRSIG(rrs []dns.RR) []dns.RR {
	hasSig := false
	for _, rr := range rrs {
		if rr != nil && rr.Header().Rrtype == dns.TypeRRSIG {
			hasSig = true
			break
		}
	}
	if !hasSig {
		return rrs
	}
	kept := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		if rr == nil || rr.Header().Rrtype != dns.TypeRRSIG {
			kept = append(kept, rr)
		}
	}
	return kept
}

func stripRRSIGRecords(rrs []dns.RR) []dns.RR {
	return filterRRs(rrs, func(rr dns.RR) bool {
		return rr != nil && rr.Header().Rrtype != dns.TypeRRSIG
	})
}

func stripMsgRRSIGs(msg *dns.Msg, qtype uint16, keepAD bool) {
	if msg == nil {
		return
	}
	if qtype != dns.TypeRRSIG {
		msg.Answer = stripRRSIGRecords(msg.Answer)
	}
	msg.Ns = stripRRSIGRecords(msg.Ns)
	msg.Extra = stripRRSIGRecords(msg.Extra)
	if !keepAD {
		msg.AuthenticatedData = false
	}
}

func rotateAnswersInPlace(msg *dns.Msg, offset uint32) {
	if msg == nil || len(msg.Answer) < 2 {
		return
	}

	var aIdxBuf, aaaaIdxBuf [16]int
	aIdx, aaaaIdx := aIdxBuf[:0], aaaaIdxBuf[:0]

	for i, rr := range msg.Answer {
		switch rr.Header().Rrtype {
		case dns.TypeA:
			aIdx = append(aIdx, i)
		case dns.TypeAAAA:
			aaaaIdx = append(aaaaIdx, i)
		}
	}

	rotate := func(idx []int) {
		n := len(idx)
		if n < 2 {
			return
		}
		shift := int(offset % uint32(n))
		if shift == 0 {
			return
		}

		var origBuf [16]dns.RR
		orig := origBuf[:0]
		if n <= 16 {
			orig = origBuf[:n]
		} else {
			orig = make([]dns.RR, n)
		}
		for i, pos := range idx {
			orig[i] = msg.Answer[pos]
		}
		for i, pos := range idx {
			msg.Answer[pos] = orig[(i+shift)%n]
		}
	}

	rotate(aIdx)
	rotate(aaaaIdx)
}

func syncQuestionCasingWithSig(out *dns.Msg, qName string, hasSig bool) {
	if qName == "" || len(out.Question) == 0 {
		return
	}
	setQuestionName(out, qName)
	if hasSig {
		return
	}
	forEachDataRR(out, func(rr dns.RR) {
		if h := rr.Header(); h.Name != qName && strings.EqualFold(h.Name, qName) {
			h.Name = qName
		}
	})
}

func syncQuestionCasing(out *dns.Msg, qName string) {
	if qName == "" || len(out.Question) == 0 {
		return
	}
	syncQuestionCasingWithSig(out, qName, hasAnyRRSIG(out))
}

func inspectRRSIGBounds(msg *dns.Msg, nowTime time.Time) (hasRRSIG bool, maxSigTTL uint32, sigExpired bool) {
	maxSigTTL = ^uint32(0)
	nowUnix := uint32(nowTime.Unix())
	for _, section := range [3][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			sig, ok := rr.(*dns.RRSIG)
			if !ok {
				continue
			}
			hasRRSIG = true
			if !sig.ValidityPeriod(nowTime) || sig.Expiration <= nowUnix {
				return true, 0, true
			}
			maxSigTTL = min(maxSigTTL, sig.Expiration-nowUnix)
			if sig.Hdr.Ttl > 0 {
				maxSigTTL = min(maxSigTTL, sig.Hdr.Ttl)
			}
		}
	}
	return hasRRSIG, maxSigTTL, false
}

func unpackCacheItem(item *cacheItem, key DNSCacheKey, qName string, nowTime time.Time, out *dns.Msg) (hasRRSIG bool, maxSigTTL uint32, ok bool) {
	packedData := item.packed.Load()
	if packedData == nil {
		return false, 0, false
	}
	if err := out.Unpack(*packedData); err != nil {
		return false, 0, false
	}
	hasRRSIG, maxSigTTL, sigExpired := inspectRRSIGBounds(out, nowTime)
	if hasRRSIG && (sigExpired || maxSigTTL == 0) {
		return false, 0, false
	}
	out.RecursionDesired = key.RecursionDesired()
	syncQuestionCasingWithSig(out, qName, hasRRSIG)
	return hasRRSIG, maxSigTTL, true
}

func packAndStoreCacheItem(key DNSCacheKey, cacheMsg *dns.Msg, expireNano, staleNano, now int64, routeName, fnName string) bool {
	bufp := largeBufPool.Get().(*[]byte)
	packed, err := cacheMsg.PackBuffer((*bufp)[:0])
	if err != nil || len(packed) > 65535 {
		largeBufPool.Put(bufp)
		if logCaching || logSystem {
			log.Printf("[CACHE] WARNING: %s pack failed for %q (len=%d): %v", fnName, key.Name, len(packed), err)
		}
		return false
	}
	stored := bytes.Clone(packed)
	largeBufPool.Put(bufp)

	ci := &cacheItem{
		expireNano:   expireNano,
		staleNano:    staleNano,
		cachedAtNano: now,
		routeName:    routeName,
	}
	ci.packed.Store(&stored)
	storeItem(key, ci)
	return true
}

// ---------------------------------------------------------------------------
// Public read/write API
// ---------------------------------------------------------------------------

func CacheGet(key DNSCacheKey, qName string, out *dns.Msg) (isStale, isPrefetch, ok, isSynth bool) {
	st, pf, ok, rt := cacheGet(key, qName, out)
	return st, pf, ok, isSyntheticRoute(rt)
}

func cacheGet(key DNSCacheKey, qName string, out *dns.Msg) (isStale, isPrefetch, ok bool, routeName string) {
	if !cfg.Cache.Enabled {
		return false, false, false, ""
	}

	shard := getShard(key)
	if shard == nil {
		return false, false, false, ""
	}
	shard.RLock()
	item, found := shard.items[key]
	shard.RUnlock()
	if !found {
		return false, false, false, ""
	}

	nowTime := time.Now()
	now := nowTime.UnixNano()
	if now >= item.staleNano {
		return false, false, false, ""
	}

	isStale = now >= item.expireNano
	if isStale && !staleEnabled {
		return false, false, false, ""
	}

	remaining := uint32(1)
	if !isStale {
		r := item.expireNano - now
		if r < int64(time.Second) {
			if !staleEnabled {
				return false, false, false, ""
			}
			isStale = true
		} else {
			remaining = uint32(r / int64(time.Second))
		}
	}

	hasRRSIG, maxSigTTL, unpackedOK := unpackCacheItem(item, key, qName, nowTime, out)
	if !unpackedOK {
		return false, false, false, ""
	}
	if hasRRSIG && maxSigTTL < remaining {
		remaining = maxSigTTL
	}

	var elapsed uint32
	if item.cachedAtNano > 0 && now > item.cachedAtNano {
		elapsed = uint32((now - item.cachedAtNano) / int64(time.Second))
	}

	forEachDataRR(out, func(rr dns.RR) {
		if isStale {
			rr.Header().Ttl = remaining
			return
		}
		decayed := uint32(1)
		if orig := rr.Header().Ttl; orig > elapsed {
			decayed = orig - elapsed
		}
		rr.Header().Ttl = max(min(decayed, remaining), 1)
	})

	if cacheRotateAnswers {
		rotateAnswersInPlace(out, item.rotation.Add(1))
	}

	currentHits := item.hits.Add(1)
	triggerBG := false

	if !isSyntheticRoute(item.routeName) {
		if isStale {
			triggerBG = true
		} else if hasPrefetch && remaining > 0 && remaining <= uint32(cfg.Cache.PrefetchBefore) && currentHits >= uint32(cfg.Cache.PrefetchMinHits) {
			triggerBG, isPrefetch = true, true
		}
	}

	if triggerBG {
		if nextReval := item.revalAfter.Load(); now >= nextReval && item.revalAfter.CompareAndSwap(nextReval, math.MaxInt64) {
			TriggerBackgroundRevalidate(key, item.routeName, key.ClientName, currentHits, func(retryDelay int64) {
				if retryDelay <= 0 {
					item.revalAfter.Store(0)
				} else {
					item.revalAfter.Store(time.Now().UnixNano() + retryDelay)
				}
			})
		}
	}

	return isStale, isPrefetch, true, item.routeName
}

func CacheGetExpired(key DNSCacheKey, qName string, out *dns.Msg) bool {
	if !cfg.Cache.Enabled {
		return false
	}

	shard := getShard(key)
	if shard == nil {
		return false
	}
	shard.RLock()
	item, found := shard.items[key]
	shard.RUnlock()
	if !found || isSyntheticRoute(item.routeName) {
		return false
	}

	hasRRSIG, maxSigTTL, unpackedOK := unpackCacheItem(item, key, qName, time.Now(), out)
	if !unpackedOK {
		return false
	}

	staleTTL := uint32(30)
	if hasRRSIG && maxSigTTL < staleTTL {
		staleTTL = maxSigTTL
	}

	forEachDataRR(out, func(rr dns.RR) {
		if rr.Header().Ttl == 0 || staleTTL < rr.Header().Ttl {
			rr.Header().Ttl = staleTTL
		}
	})

	if cacheRotateAnswers {
		rotateAnswersInPlace(out, item.rotation.Add(1))
	}

	item.hits.Add(1)
	return true
}

func CacheSet(key DNSCacheKey, msg *dns.Msg, routeName string) bool {
	if !cfg.Cache.Enabled || msg == nil || msg.Truncated {
		return false
	}

	effRcode := fullMsgRcode(msg)
	if (len(msg.Answer) == 0 || effRcode != dns.RcodeSuccess) && !cacheUpstreamNeg {
		return false
	}
	if isNonCacheableRcode(effRcode) {
		return false
	}
	if effRcode != dns.RcodeSuccess && effRcode != dns.RcodeNameError && cfg.Cache.RcodeTTL <= 0 && cfg.Cache.RcodeMinTTL <= 0 {
		return false
	}

	if len(msg.Question) != 1 {
		if logCaching || logSystem {
			log.Printf("[CACHE] SECURITY: Dropped suspicious upstream response for %q. Invalid Question count (%d).", key.Name, len(msg.Question))
		}
		return false
	}

	qName := strings.ToLower(msg.Question[0].Name)
	cleanQName := strings.TrimSuffix(qName, ".")
	if cleanQName != key.Name || msg.Question[0].Qtype != key.Qtype || msg.Question[0].Qclass != key.Qclass {
		if logCaching || logSystem {
			log.Printf("[CACHE] SECURITY: Dropped suspicious upstream response. Question section (%q/%d/%d) does not match requested cache key (%q/%d/%d).",
				cleanQName, msg.Question[0].Qtype, msg.Question[0].Qclass, key.Name, key.Qtype, key.Qclass)
		}
		return false
	}

	var validStack [64]string
	validNames, _, exceeded := walkBailiwickChain(msg.Answer, qName, 16, &validStack)
	if exceeded {
		if logCaching || logSystem {
			log.Printf("[CACHE] SECURITY: Dropped suspicious upstream response for %q. CNAME/DNAME chain exceeds maximum safe limit.", qName)
		}
		return false
	}

	doBit := key.DoBit()
	cacheMsg := *msg
	cacheMsg.Id = 0
	cacheMsg.Extra = sanitizeExtraForCache(msg.Extra, doBit, key.ECS != "")
	if !doBit {
		if key.Qtype != dns.TypeRRSIG {
			cacheMsg.Answer = cloneWithoutRRSIG(msg.Answer)
		}
		cacheMsg.Ns = cloneWithoutRRSIG(msg.Ns)
		cacheMsg.AuthenticatedData = false
	}

	for i, rr := range cacheMsg.Answer {
		if rr == nil {
			return false
		}
		ansName := strings.ToLower(rr.Header().Name)
		if !isValidBailiwickName(validNames, ansName) {
			if logCaching || logSystem {
				log.Printf("[CACHE] SECURITY: Dropped suspicious upstream response for %q. Record %d (%q) breaks Bailiwick/CNAME chain.", qName, i, ansName)
			}
			return false
		}
		if !isAllowedAnswerRR(rr, key.Qtype, doBit) {
			if logCaching || logSystem {
				log.Printf("[CACHE] SECURITY: Dropped suspicious upstream response for %q. Unexpected Answer RRtype %s for query type %s.",
					qName, qtypeName(rr.Header().Rrtype), qtypeName(key.Qtype))
			}
			return false
		}
	}

	for i, rr := range cacheMsg.Ns {
		if !isAllowedAuthorityRR(rr, doBit) {
			if logCaching || logSystem {
				log.Printf("[CACHE] SECURITY: Dropped suspicious upstream response for %q. Disallowed Authority RRtype %s in Ns section.",
					qName, qtypeName(rr.Header().Rrtype))
			}
			return false
		}

		ansName := strings.ToLower(rr.Header().Name)
		isValid := ansName == "."
		if !isValid {
			for _, vn := range validNames {
				if ansName == vn || hasDotSuffix(vn, ansName) {
					isValid = true
					break
				}
			}
		}

		cleanAnsName := strings.TrimSuffix(ansName, ".")
		if isValid && cleanAnsName != key.Name {
			isDelegationNS := rr.Header().Rrtype == dns.TypeNS
			if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeNS {
				isDelegationNS = true
			}
			if isDelegationNS && (ansName == "." || isPublicSuffix(cleanAnsName)) {
				isValid = false
			}
		}

		if !isValid {
			if logCaching || logSystem {
				log.Printf("[CACHE] SECURITY: Dropped suspicious upstream response for %q. Authority Record %d (%q) breaks Bailiwick.", qName, i, ansName)
			}
			return false
		}
	}

	effCleanRcode := fullMsgRcode(&cacheMsg)
	isRcodeOnlyAfterClean := len(cacheMsg.Answer) == 0 || effCleanRcode != dns.RcodeSuccess
	if isRcodeOnlyAfterClean && !cacheUpstreamNeg {
		return false
	}

	nowTime := time.Now()
	now := nowTime.UnixNano()
	hasRRSIG, maxSigTTL, sigExpired := inspectRRSIGBounds(&cacheMsg, nowTime)
	if hasRRSIG && (sigExpired || maxSigTTL == 0) {
		return false
	}

	var ttl uint32
	if !isRcodeOnlyAfterClean {
		ttl = ^uint32(0)
		for _, rr := range cacheMsg.Answer {
			if rr.Header().Rrtype == dns.TypeRRSIG && key.Qtype != dns.TypeRRSIG {
				continue
			}
			ttl = min(ttl, rr.Header().Ttl)
		}
		if ttl == ^uint32(0) {
			ttl = maxSigTTL
		}
		ttl = max(ttl, uint32(cfg.Cache.MinTTL))
		if hasRRSIG {
			ttl = min(ttl, maxSigTTL)
		}
		if cfg.Cache.MaxTTL > 0 {
			ttl = min(ttl, uint32(cfg.Cache.MaxTTL))
		}
	} else {
		authTTL, hasAuth := extractAuthorityTTL(cacheMsg.Ns)
		if hasRRSIG && authTTL == 0 {
			authTTL, hasAuth = maxSigTTL, true
		}
		ttl = computeRcodeOnlyTTL(authTTL, hasAuth, effCleanRcode)
		if hasRRSIG {
			ttl = min(ttl, maxSigTTL)
		}
	}

	if ttl == 0 || ttl == ^uint32(0) {
		return false
	}

	if len(cacheMsg.Answer) > 0 {
		minFloor := ttl
		if isRcodeOnlyAfterClean {
			minFloor = uint32(cfg.Cache.MinTTL)
		}
		maxCeil := uint32(cfg.Cache.MaxTTL)
		if hasRRSIG && (maxCeil == 0 || maxSigTTL < maxCeil) {
			maxCeil = maxSigTTL
		}
		minAnsTTL := ^uint32(0)
		ansCopy := make([]dns.RR, len(cacheMsg.Answer))
		for i, rr := range cacheMsg.Answer {
			cp := dns.Copy(rr)
			t := cp.Header().Ttl
			isSig := cp.Header().Rrtype == dns.TypeRRSIG
			if !hasRRSIG && !isSig {
				t = clampTTL(t, minFloor, maxCeil)
				cp.Header().Ttl = t
			}
			if (!isSig || key.Qtype == dns.TypeRRSIG) && t < minAnsTTL {
				minAnsTTL = t
			}
			ansCopy[i] = cp
		}
		cacheMsg.Answer = ansCopy
		if isRcodeOnlyAfterClean && minAnsTTL != ^uint32(0) && minAnsTTL < ttl {
			ttl = minAnsTTL
		}
		if ttl == 0 {
			return false
		}
	}
	if isRcodeOnlyAfterClean && !hasRRSIG && len(cacheMsg.Ns) > 0 {
		cacheMsg.Ns = cloneRewriteNs(cacheMsg.Ns, ttl, effCleanRcode)
	}

	expireNano := now + int64(ttl)*int64(time.Second)
	staleNano := expireNano
	if staleEnabled {
		staleNano = expireNano + int64(cfg.Cache.StaleTTL)*int64(time.Second)
		if hasRRSIG {
			staleNano = min(staleNano, now+int64(maxSigTTL)*int64(time.Second))
		}
		staleNano = max(staleNano, expireNano)
	}

	return packAndStoreCacheItem(key, &cacheMsg, expireNano, staleNano, now, routeName, "CacheSet")
}

func CacheSetSynth(key DNSCacheKey, msg *dns.Msg) {
	cacheSetSyntheticTagged(key, msg, "")
}

func CacheSetLocal(key DNSCacheKey, msg *dns.Msg) {
	cacheSetSyntheticTagged(key, msg, routeLocalTag)
}

func cacheSetSyntheticTagged(key DNSCacheKey, msg *dns.Msg, routeTag string) {
	if !cfg.Cache.Enabled || msg == nil || msg.Truncated {
		return
	}

	cacheMsg := *msg
	cacheMsg.Id = 0
	cacheMsg.Extra = sanitizeExtraForCache(msg.Extra, key.DoBit(), false)

	effRcode := fullMsgRcode(&cacheMsg)
	ttl := syntheticTTL
	isRcodeOnly := len(cacheMsg.Answer) == 0 || effRcode != dns.RcodeSuccess
	minRRTTL := ^uint32(0)

	if len(cacheMsg.Answer) > 0 {
		minFloor := uint32(cfg.Cache.MinTTL)
		maxCeil := uint32(cfg.Cache.MaxTTL)
		ansCopy := make([]dns.RR, len(cacheMsg.Answer))
		for i, rr := range cacheMsg.Answer {
			cp := dns.Copy(rr)
			t := cp.Header().Ttl
			if t == 0 {
				t = syntheticTTL
			}
			t = clampTTL(t, minFloor, maxCeil)
			cp.Header().Ttl = t
			minRRTTL = min(minRRTTL, t)
			ansCopy[i] = cp
		}
		cacheMsg.Answer = ansCopy
		if !isRcodeOnly && minRRTTL != ^uint32(0) && minRRTTL > 0 {
			ttl = minRRTTL
		}
	}

	if isRcodeOnly {
		authTTL, hasAuth := extractAuthorityTTL(cacheMsg.Ns)
		if !hasAuth {
			authTTL, hasAuth = syntheticTTL, true
		}
		if hasTTLBoundsConfig() {
			if rTTL := computeRcodeOnlyTTL(authTTL, hasAuth, effRcode); rTTL > 0 {
				ttl = rTTL
			}
		} else if authTTL > 0 {
			ttl = authTTL
		}
		if minRRTTL != ^uint32(0) && minRRTTL > 0 {
			ttl = min(ttl, minRRTTL)
		}
		if len(cacheMsg.Ns) > 0 {
			cacheMsg.Ns = cloneRewriteNs(cacheMsg.Ns, ttl, effRcode)
		}
	}

	ttl = max(ttl, 1)
	now := time.Now().UnixNano()
	expireNano := now + int64(ttl)*int64(time.Second)

	packAndStoreCacheItem(key, &cacheMsg, expireNano, expireNano, now, routeTag, "CacheSetSynth")
}
