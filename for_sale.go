/*
File:    for_sale.go
Version: 1.24.0
Last Updated: 02-Dec-2026 15:28 CET
Description:
  RFC 10023 ("_for-sale.") detection engine and shared 64-shard probe verdict
  cache, SingleFlight coalescer, ancestor walker, and parallel apex/qname probe
  racer reused by `parked.go` and `rfc_compliance.go`.

Changes:
  1.24.0 - [CONSOLIDATE/PERF] Consolidated per-engine verdict caches and
           SingleFlight groups onto lazy singleton `sharedProbeCache` (saving
           128 shards + 2 sweeper goroutines when multiple probe engines are
           active), extracted `runSingleFlightProbe` and `checkDomainProbe`,
           and rejected `exceeded` CNAME/DNAME chains in `parseForSaleResponse`
           with `fsFailTTL` instead of caching 15m negative verdicts.
  1.23.0 - [OPTIMIZE] Updated `tryMainCache` to construct `DNSCacheKey` via
           `makeCacheFlags` bitmask.
  1.22.0 - [SECURITY/PERF] Eliminated `msgPool` data-race hazard in `exchangeProbe`,
           used `fullMsgRcode`, and extracted `SetWithZone`, `clampProbeTTL`,
           and `checkProbeCandidates`.
  1.21.0 - [OPTIMIZE/DEDUP] Extracted `isProtectedZoneBoundary`, `walkProbeAncestors`,
           `raceDomainProbes`, and `trimForSalePrefixes`.
  1.20.0 - [OPTIMIZE/DEDUP] Added `probeTargetParams`, `tryMainCache`,
           `exchangeProbe`, `probeApexWalkStop`, and `qc.applyFeatureVerdict`.
  1.19.0 - [SECURITY/FIX] Used `isSynth` from `CacheGet` and guarded nil `group`.
  1.18.0 - [REFACTOR/PERF] Extracted shared 64-shard `probeVerdictCache` and
           switched `parseForSaleResponse` to `walkBailiwickChain`.
  1.17.0 - [PERF/FIX] Guarded `CacheSetSynth` with `!cacheHit`.
  1.16.0 - [FIX] Recorded `IncrPolicyBlock()` and `RecordBlockEvent()` in `LOG` mode.
  1.15.0 - [FIX] Emitted Simple Logging Mode notice in `LOG` mode.
*/

package main

import (
	"context"
	"hash/maphash"
	"log"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

const (
	probeShardCount      = 64
	probeMaxEntries      = 65536
	probeMaxPerShard     = probeMaxEntries / probeShardCount
	probeEvictSampleSize = 16

	probeKindForSale   uint8 = 0
	probeKindRFCDomain uint8 = 1
	probeKindRFCTarget uint8 = 2
	probeKindParked    uint8 = 3
)

type probeCacheKey struct {
	routeIdx uint16
	kind     uint8
	domain   string
}

type probeCacheEntry struct {
	positive   bool
	matchedTag string
	secondary  string
	expireNano int64
}

type probeShard struct {
	sync.RWMutex
	items map[probeCacheKey]probeCacheEntry
}

type probeVerdictCache struct {
	seed   maphash.Seed
	shards [probeShardCount]*probeShard
}

var (
	sharedProbeCache *probeVerdictCache
	probeCacheOnce   sync.Once
	probeSFGroup     singleflight.Group
)

func newProbeVerdictCache() *probeVerdictCache {
	probeCacheOnce.Do(func() {
		c := &probeVerdictCache{seed: maphash.MakeSeed()}
		for i := range c.shards {
			c.shards[i] = &probeShard{items: make(map[probeCacheKey]probeCacheEntry, 64)}
		}
		startTicker(2*time.Minute, c.sweep)
		sharedProbeCache = c
	})
	return sharedProbeCache
}

func (c *probeVerdictCache) getShard(key probeCacheKey) *probeShard {
	h := maphash.String(c.seed, key.domain)
	h ^= (uint64(key.routeIdx)<<8 | uint64(key.kind)) * 0x9e3779b97f4a7c15
	return c.shards[h&(probeShardCount-1)]
}

func (c *probeVerdictCache) Get(key probeCacheKey, now int64) (probeCacheEntry, bool) {
	if c == nil {
		return probeCacheEntry{}, false
	}
	sh := c.getShard(key)
	sh.RLock()
	entry, ok := sh.items[key]
	sh.RUnlock()
	if !ok || now >= entry.expireNano {
		return probeCacheEntry{}, false
	}
	return entry, true
}

func (c *probeVerdictCache) Set(key probeCacheKey, entry probeCacheEntry, now int64) {
	if c == nil {
		return
	}
	sh := c.getShard(key)
	sh.Lock()
	defer sh.Unlock()

	if _, exists := sh.items[key]; !exists && len(sh.items) >= probeMaxPerShard {
		var (
			victimKey    probeCacheKey
			victimExpire int64
			sampled      int
		)
		for k, v := range sh.items {
			if now >= v.expireNano {
				victimKey = k
				sampled = 1
				break
			}
			if sampled == 0 || v.expireNano < victimExpire {
				victimKey, victimExpire = k, v.expireNano
			}
			if sampled++; sampled >= probeEvictSampleSize {
				break
			}
		}
		if sampled > 0 {
			delete(sh.items, victimKey)
		}
	}
	sh.items[key] = entry
}

func (c *probeVerdictCache) SetWithZone(routeIdx uint16, kind uint8, target, ownerZone string, entry probeCacheEntry, now int64) {
	c.Set(probeCacheKey{routeIdx: routeIdx, kind: kind, domain: target}, entry, now)
	if ownerZone != "" && ownerZone != target && !shouldSkipForSaleCheck(ownerZone, dns.TypeA) {
		c.Set(probeCacheKey{routeIdx: routeIdx, kind: kind, domain: ownerZone}, entry, now)
	}
}

func (c *probeVerdictCache) sweep() {
	now := time.Now().UnixNano()
	for _, sh := range c.shards {
		sh.Lock()
		for k, v := range sh.items {
			if now >= v.expireNano {
				delete(sh.items, k)
			}
		}
		sh.Unlock()
	}
}

func runSingleFlightProbe(
	parentCtx context.Context,
	cache *probeVerdictCache,
	sfPrefix string,
	key probeCacheKey,
	fastCheck func(now int64) (probeCacheEntry, bool),
	compute func(nowInner int64) probeCacheEntry,
) (probeCacheEntry, bool) {
	now := time.Now().UnixNano()
	if entry, ok := cache.Get(key, now); ok {
		return entry, true
	}
	if fastCheck != nil {
		if entry, ok := fastCheck(now); ok {
			return entry, true
		}
	}
	if parentCtx.Err() != nil {
		return probeCacheEntry{}, false
	}

	sfKey := sfPrefix + itoa64(int64(key.routeIdx)) + "|" + key.domain
	resCh := probeSFGroup.DoChan(sfKey, func() (any, error) {
		nowInner := time.Now().UnixNano()
		if entry, ok := cache.Get(key, nowInner); ok {
			return entry, nil
		}
		if fastCheck != nil {
			if entry, ok := fastCheck(nowInner); ok {
				return entry, nil
			}
		}
		return compute(nowInner), nil
	})

	select {
	case <-parentCtx.Done():
		return probeCacheEntry{}, false
	case r := <-resCh:
		entry, ok := r.Val.(probeCacheEntry)
		return entry, ok
	}
}

func clampProbeTTL(rrTTL uint32, minD, maxD time.Duration) time.Duration {
	if rrTTL == 0 {
		return maxD
	}
	return min(max(time.Duration(rrTTL)*time.Second, minD), maxD)
}

type probeTargetParams struct {
	group          *UpstreamGroup
	routeIdx       uint16
	clientID       string
	clientName     string
	cNameKey       string
	ecsKey         string
	clientAddr     netip.Addr
	ecsAddr        netip.Addr
	ecsPrefix      netip.Prefix
	doBit          bool
	cdBit          bool
	bypassLocal    bool
	bypassGlobal   bool
	bypassPolicies bool
}

func (qc *queryCtx) probeParams() probeTargetParams {
	cNameKey, ecsKey := qc.cacheKey.ClientName, qc.cacheKey.ECS
	if cNameKey == "" && ecsKey == "" && qc.group != nil {
		cNameKey, ecsKey = probeCacheKeyPartitions(qc.group, qc.clientName, qc.clientAddr, qc.ecsAddr, qc.ecsPrefix)
	}
	return probeTargetParams{
		group:          qc.group,
		routeIdx:       qc.route.routeIdx,
		clientID:       qc.clientID,
		clientName:     qc.clientName,
		cNameKey:       cNameKey,
		ecsKey:         ecsKey,
		clientAddr:     qc.clientAddr,
		ecsAddr:        qc.ecsAddr,
		ecsPrefix:      qc.ecsPrefix,
		doBit:          qc.doBit,
		cdBit:          qc.r.CheckingDisabled,
		bypassLocal:    qc.route.bypassLocal,
		bypassGlobal:   qc.bypassGlobal,
		bypassPolicies: qc.bypassPolicies,
	}
}

func probeCacheKeyPartitions(group *UpstreamGroup, clientName string, clientAddr, ecsAddr netip.Addr, ecsPrefix netip.Prefix) (cName, ecsStr string) {
	if group == nil {
		return "", ""
	}
	if group.HasClientName {
		cName = clientName
	}
	if group.ECSAction == "add" && clientAddr.IsValid() {
		m := group.ECSV6Mask
		if clientAddr.Is4() {
			m = group.ECSV4Mask
		}
		if prefix, err := clientAddr.Prefix(m); err == nil {
			ecsStr = prefix.Masked().String()
		}
	} else if group.ECSAction == "pass" && ecsAddr.IsValid() {
		if ecsPrefix.IsValid() {
			ecsStr = ecsPrefix.String()
		} else {
			ecsStr = ecsAddr.String()
		}
	}
	return cName, ecsStr
}

func (p probeTargetParams) tryMainCache(name string, qtype uint16, inspect func(*dns.Msg) (stop bool)) bool {
	effectiveDo := p.doBit || (p.group != nil && p.group.RequireDNSSECAD)
	fqdn := dns.Fqdn(name)

	for _, tryDO := range [2]bool{effectiveDo, false} {
		mainKey := DNSCacheKey{
			Name:       name,
			ClientName: p.cNameKey,
			ECS:        p.ecsKey,
			Qtype:      qtype,
			Qclass:     dns.ClassINET,
			RouteIdx:   p.routeIdx,
			Flags:      makeCacheFlags(tryDO, p.cdBit, p.bypassGlobal, p.bypassPolicies, p.bypassLocal, true),
		}
		pooled := msgPool.Get().(*dns.Msg)
		*pooled = dns.Msg{}
		_, _, cacheOK, isSynth := CacheGet(mainKey, fqdn, pooled)
		stop := cacheOK && !isSynth && inspect(pooled)
		msgPool.Put(pooled)
		if stop || !effectiveDo {
			return stop
		}
	}
	return false
}

func (p probeTargetParams) exchangeProbe(ctx context.Context, fqdn string, qtype uint16) (*dns.Msg, bool) {
	if p.group == nil {
		return nil, false
	}
	req := new(dns.Msg)
	req.SetQuestion(fqdn, qtype)
	req.RecursionDesired = true
	if p.group.ECSAction == "pass" && p.ecsAddr.IsValid() {
		injectPassedECS(req, p.ecsAddr, p.ecsPrefix)
	}
	resp, uAddr, err := p.group.Exchange(ctx, req, p.clientID, p.clientName, p.clientAddr)
	if err != nil || resp == nil || isConsensusFailureAddr(uAddr) {
		return nil, false
	}
	return resp, true
}

func isProtectedZoneBoundary(domain string) bool {
	if isPublicSuffix(domain) || isDGASafeDomain(domain) {
		return true
	}
	_, isShared := sharedHostingDomains[domain]
	return isShared
}

func probeApexWalkStop(qname string) (apex string, checkApex bool, walkStop string) {
	apex, _ = extractETLDPlusOne(qname)
	checkApex = apex != "" && apex != qname && !isProtectedZoneBoundary(apex)
	walkStop = qname
	if checkApex {
		walkStop = apex
	}
	return apex, checkApex, walkStop
}

func walkProbeAncestors(qname, apex string, check func(search string) (hit, neg bool)) (hit, qnameNeg, apexNeg bool) {
	for search := qname; ; {
		h, neg := check(search)
		if h {
			return true, false, false
		}
		if neg {
			if search == qname {
				qnameNeg = true
			}
			if search == apex {
				apexNeg = true
			}
		}
		if search == apex || apex == "" {
			break
		}
		_, rest, ok := strings.Cut(search, ".")
		if !ok || len(rest) < len(apex) || isPublicSuffix(rest) {
			break
		}
		search = rest
	}
	return false, qnameNeg, apexNeg
}

func raceDomainProbes(qname, apex string, checkApex, qNeg, aNeg bool, probeFn func(ctx context.Context, target string) (bool, string)) (bool, string, string) {
	if qNeg && (!checkApex || aNeg) {
		return false, "", ""
	}
	if !checkApex || aNeg {
		if ok, info := probeFn(context.Background(), qname); ok {
			return true, qname, info
		}
		return false, "", ""
	}
	if qNeg {
		if ok, info := probeFn(context.Background(), apex); ok {
			return true, apex, info
		}
		return false, "", ""
	}

	type probeRes struct {
		ok     bool
		target string
		info   string
	}
	ch := make(chan probeRes, 2)
	probeCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for _, cand := range [2]string{apex, qname} {
		go func(t string) {
			ok, info := probeFn(probeCtx, t)
			ch <- probeRes{ok: ok, target: t, info: info}
		}(cand)
	}
	for range 2 {
		if r := <-ch; r.ok {
			cancel()
			return true, r.target, r.info
		}
	}
	return false, "", ""
}

func checkDomainProbe(
	p probeTargetParams,
	qname string,
	cachedFn func(routeIdx uint16, qname, walkStop string, now int64) (bool, string, string, bool, bool),
	probeFn func(ctx context.Context, target string) (bool, string),
) (bool, string, string) {
	if p.group == nil || shouldSkipForSaleCheck(qname, dns.TypeA) {
		return false, "", ""
	}
	apex, checkApex, walkStop := probeApexWalkStop(qname)
	hit, target, info, qNeg, aNeg := cachedFn(p.routeIdx, qname, walkStop, time.Now().UnixNano())
	if hit {
		return true, target, info
	}
	return raceDomainProbes(qname, apex, checkApex, qNeg, aNeg, probeFn)
}

func trimForSalePrefixes(s string) string {
	for strings.HasPrefix(s, forSalePrefix) {
		s = strings.TrimPrefix(s, forSalePrefix)
	}
	return s
}

func validProbeCandidate(cand string, qtype uint16) (string, bool) {
	targetQName, skip := normalizeForSaleTarget(cand, qtype)
	if skip || (ddrHostnames != nil && ddrHostnames[targetQName]) {
		return "", false
	}
	return targetQName, true
}

func (qc *queryCtx) checkProbeCandidates(enabled bool, fn func(target string) bool) bool {
	if !enabled || qc.bypassPolicies || qc.bypassGlobal {
		return false
	}
	return qc.checkBothQNames(func(cand string) bool {
		target, ok := validProbeCandidate(cand, qc.q.Qtype)
		return ok && fn(target)
	})
}

// ---------------------------------------------------------------------------
// RFC 10023 "_for-sale." Engine
// ---------------------------------------------------------------------------

const (
	forSalePrefix     = "_for-sale."
	forSaleVersionTag = "v=FORSALE1;"

	fsMinTTL      = 300 * time.Second
	fsMaxTTL      = 3600 * time.Second
	fsNegTTL      = 900 * time.Second
	fsFailTTL     = 60 * time.Second
	fsProbeBudget = 1500 * time.Millisecond
)

var (
	forSaleAction     string
	forSaleActionCode int
	fsCache           *probeVerdictCache
)

func InitForSale() {
	var ok bool
	ok, forSaleAction, forSaleActionCode = parseFeatureAction(cfg.Server.ForSale, "FOR-SALE", "server.for_sale", true)
	if !ok {
		hasForSale = false
		return
	}
	fsCache = newProbeVerdictCache()
	hasForSale = true
	if logSystem {
		log.Printf("[FOR-SALE] RFC 10023 '_for-sale.' detection enabled (Action: %s)", forSaleAction)
	}
}

func getFSCache(routeIdx uint16, domain string, now int64) (probeCacheEntry, bool) {
	return fsCache.Get(probeCacheKey{routeIdx: routeIdx, kind: probeKindForSale, domain: domain}, now)
}

func setFSCache(routeIdx uint16, domain string, entry probeCacheEntry, now int64) {
	fsCache.Set(probeCacheKey{routeIdx: routeIdx, kind: probeKindForSale, domain: domain}, entry, now)
}

func isValidRFC10023TXT(txt *dns.TXT) (bool, string) {
	if txt == nil || len(txt.Txt) != 1 {
		return false, ""
	}
	raw := txt.Txt[0]
	if len(raw) > 255 || !strings.HasPrefix(raw, forSaleVersionTag) {
		return false, ""
	}
	return true, raw
}

func parseForSaleResponse(msg *dns.Msg, target string) (isForSale bool, matchedTxt string, ttl time.Duration) {
	if msg == nil {
		return false, "", fsFailTTL
	}
	if rc := fullMsgRcode(msg); rc != dns.RcodeSuccess {
		if rc == dns.RcodeNameError {
			return false, "", fsNegTTL
		}
		return false, "", fsFailTTL
	}
	if len(msg.Answer) == 0 {
		return false, "", fsNegTTL
	}

	var chainBuf [64]string
	validNames, _, exceeded := walkBailiwickChain(msg.Answer, forSalePrefix+target+".", 8, &chainBuf)
	if exceeded {
		return false, "", fsFailTTL
	}

	minRRTTL := uint32(3600)
	for _, rr := range msg.Answer {
		txt, ok := rr.(*dns.TXT)
		if !ok || !isValidBailiwickName(validNames, strings.ToLower(txt.Hdr.Name)) {
			continue
		}
		if valid, raw := isValidRFC10023TXT(txt); valid {
			isForSale = true
			if matchedTxt == "" {
				matchedTxt = raw
			}
			if txt.Hdr.Ttl > 0 && txt.Hdr.Ttl < minRRTTL {
				minRRTTL = txt.Hdr.Ttl
			}
		}
	}

	if !isForSale {
		return false, "", fsNegTTL
	}
	return true, matchedTxt, clampProbeTTL(minRRTTL, fsMinTTL, fsMaxTTL)
}

func hasCachedForSaleAncestor(routeIdx uint16, qname, apex string, now int64) (forSale bool, matchedTarget, matchedTxt string, qnameCachedNeg, apexCachedNeg bool) {
	hit, qNeg, aNeg := walkProbeAncestors(qname, apex, func(search string) (bool, bool) {
		entry, ok := getFSCache(routeIdx, search, now)
		if !ok {
			return false, false
		}
		if entry.positive {
			matchedTarget, matchedTxt = forSalePrefix+search, entry.matchedTag
			return true, false
		}
		return false, true
	})
	return hit, matchedTarget, matchedTxt, qNeg, aNeg
}

func probeForSaleTarget(parentCtx context.Context, p probeTargetParams, target string) (bool, string) {
	if p.group == nil || len(target) == 0 || len(target)+len(forSalePrefix) > 253 {
		return false, ""
	}
	ck := probeCacheKey{routeIdx: p.routeIdx, kind: probeKindForSale, domain: target}
	res, ok := runSingleFlightProbe(parentCtx, fsCache, "fs|", ck, nil, func(nowInner int64) probeCacheEntry {
		var cachedEntry probeCacheEntry
		if p.tryMainCache(forSalePrefix+target, dns.TypeTXT, func(pooled *dns.Msg) bool {
			forSale, txtVal, ttl := parseForSaleResponse(pooled, target)
			cachedEntry = probeCacheEntry{
				positive:   forSale,
				matchedTag: txtVal,
				expireNano: time.Now().Add(ttl).UnixNano(),
			}
			setFSCache(p.routeIdx, target, cachedEntry, nowInner)
			return true
		}) {
			return cachedEntry
		}

		ctx, cancel := context.WithTimeout(WithBypassUpstreamThrottle(context.Background()), fsProbeBudget)
		resp, exOK := p.exchangeProbe(ctx, dns.Fqdn(forSalePrefix+target), dns.TypeTXT)
		cancel()

		var entry probeCacheEntry
		if !exOK {
			entry = probeCacheEntry{positive: false, expireNano: time.Now().Add(fsFailTTL).UnixNano()}
		} else {
			forSale, txtVal, ttl := parseForSaleResponse(resp, target)
			entry = probeCacheEntry{
				positive:   forSale,
				matchedTag: txtVal,
				expireNano: time.Now().Add(ttl).UnixNano(),
			}
		}
		setFSCache(p.routeIdx, target, entry, time.Now().UnixNano())
		return entry
	})
	if !ok {
		return false, ""
	}
	return res.positive, res.matchedTag
}

func normalizeForSaleTarget(qname string, qtype uint16) (string, bool) {
	if qname == "" || qtype == dns.TypePTR {
		return "", true
	}
	target := qname
	if strings.HasPrefix(target, forSalePrefix) {
		if qtype == dns.TypeTXT {
			return "", true
		}
		target = trimForSalePrefixes(target)
	}
	if shouldSkipForSaleCheck(target, qtype) {
		return "", true
	}
	return target, false
}

func shouldSkipForSaleCheck(qname string, qtype uint16) bool {
	return qname == "" || qtype == dns.TypePTR ||
		strings.HasPrefix(qname, "_") || strings.Contains(qname, "._") ||
		strings.HasSuffix(qname, ".arpa") || strings.HasSuffix(qname, ".local") || strings.HasSuffix(qname, ".localhost") ||
		strings.IndexByte(qname, '.') < 0 ||
		isPublicSuffix(qname) || isDGASafeDomain(qname) || isVerifiedAWSDNS(qname)
}

func checkForSaleDomain(p probeTargetParams, qname string) (forSale bool, matchedTarget, matchedTxt string) {
	ok, winTarget, winTxt := checkDomainProbe(p, qname, hasCachedForSaleAncestor, func(ctx context.Context, t string) (bool, string) {
		return probeForSaleTarget(ctx, p, t)
	})
	if ok && !strings.HasPrefix(winTarget, forSalePrefix) {
		winTarget = forSalePrefix + winTarget
	}
	return ok, winTarget, winTxt
}

func (qc *queryCtx) applyForSaleVerdict(matchedLabel, matchedTxt string, cacheHit bool) bool {
	qTxt := strconvQuote(matchedTxt)
	return qc.applyFeatureVerdict(
		forSaleAction,
		forSaleActionCode,
		"RFC10023 For-Sale ("+matchedLabel+")",
		"FOR-SALE (LOG ONLY): "+matchedLabel+" TXT "+qTxt,
		"FOR-SALE DETECTION (LOG ONLY) ("+matchedLabel+" TXT "+qTxt+")",
		"FOR-SALE BLOCK",
		"FOR-SALE DROP",
		matchedLabel+" TXT "+qTxt,
		cacheHit,
		false,
	)
}

func strconvQuote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		if c < 0x20 || c == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func (qc *queryCtx) enforceForSaleCachedOnly() bool {
	return qc.checkProbeCandidates(hasForSale, func(targetQName string) bool {
		_, _, walkStop := probeApexWalkStop(targetQName)
		hit, matchedLabel, matchedTxt, _, _ := hasCachedForSaleAncestor(qc.route.routeIdx, targetQName, walkStop, time.Now().UnixNano())
		return hit && qc.applyForSaleVerdict(matchedLabel, matchedTxt, true)
	})
}

func (qc *queryCtx) enforceForSaleCheck() bool {
	if !hasForSale || qc.bypassPolicies || qc.bypassGlobal {
		return false
	}
	p := qc.probeParams()
	return qc.checkProbeCandidates(true, func(targetQName string) bool {
		isSale, matchedLabel, matchedTxt := checkForSaleDomain(p, targetQName)
		return isSale && qc.applyForSaleVerdict(matchedLabel, matchedTxt, false)
	})
}

func (qc *queryCtx) enforceForSaleResponseCheck(resp *dns.Msg, cacheHit bool) bool {
	if !hasForSale || resp == nil || qc.bypassPolicies || qc.bypassGlobal ||
		qc.q.Qtype != dns.TypeTXT || !strings.HasPrefix(qc.qNameTrimmed, forSalePrefix) {
		return false
	}
	baseDomain := trimForSalePrefixes(qc.qNameTrimmed)
	if shouldSkipForSaleCheck(baseDomain, dns.TypeA) || (ddrHostnames != nil && ddrHostnames[baseDomain]) {
		return false
	}

	forSale, matchedTxt, ttl := parseForSaleResponse(resp, baseDomain)
	now := time.Now().UnixNano()
	entry := probeCacheEntry{
		positive:   forSale,
		matchedTag: matchedTxt,
		expireNano: time.Now().Add(ttl).UnixNano(),
	}
	var origBase string
	if qc.originalQNameTrimmed != qc.qNameTrimmed {
		origBase = trimForSalePrefixes(qc.originalQNameTrimmed)
	}
	fsCache.SetWithZone(qc.route.routeIdx, probeKindForSale, baseDomain, origBase, entry, now)
	return forSale && qc.applyForSaleVerdict(forSalePrefix+baseDomain, matchedTxt, cacheHit)
}
