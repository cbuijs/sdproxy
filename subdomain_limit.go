/*
File:    subdomain_limit.go
Version: 1.10.0
Last Updated: 02-Dec-2026 15:40 CET
Description:
  Subdomain enumeration and info-stealer rate limiting per `(client subnet, apex)`.

Changes:
  1.10.0 - [PERF/MEM] Added 4-slot inline hash storage (`inline [4]uint64`) to
           `sdlBucket` so normal apex domains (<=4 subdomains) never allocate a
           heap `map[uint64]struct{}`, wired generic `evictSampledMap`, and
           detached inserted `apex` keys via `strings.Clone`.
  1.9.0  - [PERF/MEM] Released `bucket.subs` map backing memory upon latching
           `bucket.blocked = true` and skipped underscored service labels.
  1.8.0  - [OPTIMIZE/DEDUP] Delegated `isSDLExempt` to shared `inDomainSet` and
           wired `startTicker` for `sweepSubdomainLimit`.
  1.7.0  - [OPTIMIZE/DEDUP] Replaced `groupSDLIP` with `groupIPByPrefix`.
  1.6.0  - [FIX/PERF] Ceiling division on `sdlMaxPerShard` and NTP-jump guard.
  1.5.0  - [SECURITY/FIX] Partitioned subdomain limiter tracking by `(client subnet, apex)`.
  1.4.0  - [SECURITY/FIX] Suffix walk on `exempt:` domains.
  1.3.0  - [FEAT] Added `cfg.Server.SubdomainLimit.ExemptSharedHosting`.
  1.2.0  - [SECURITY/FIX] Protected blocked buckets from premature eviction.
  1.1.0  - [SECURITY/FIX] Fixed `windowStart` tracking.
*/

package main

import (
	"cmp"
	"hash/maphash"
	"log"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const sdlShardCount = 64

type sdlKey struct {
	client netip.Addr
	apex   string
}

type sdlBucket struct {
	subs        map[uint64]struct{}
	inline      [4]uint64
	windowStart int64
	lastUpdate  int64
	inlineLen   uint8
	blocked     bool
}

type sdlShard struct {
	sync.Mutex
	buckets map[sdlKey]*sdlBucket
}

var (
	sdlShards      [sdlShardCount]*sdlShard
	sdlHashSeed    maphash.Seed
	sdlExempt      map[string]bool
	sdlMaxPerShard int
	sdlThreshold   int
	sdlWindowNanos int64
	sdlAction      string
)

func addSDLExempt(raw string) {
	for _, part := range strings.Split(raw, ",") {
		if clean := strings.TrimPrefix(normalizeDomain(part), "*."); clean != "" {
			sdlExempt[clean] = true
		}
	}
}

func isSDLExempt(qname, apex string) bool {
	return (apex != "" && sdlExempt[apex]) || inDomainSet(qname, sdlExempt)
}

func InitSubdomainLimit() {
	if !cfg.Server.SubdomainLimit.Enabled {
		return
	}
	hasSubdomainLimit = true
	sdlHashSeed = maphash.MakeSeed()

	maxKeys := cfg.Server.SubdomainLimit.MaxTrackedApexes
	if maxKeys <= 0 {
		maxKeys = 10000
	}
	sdlMaxPerShard = max((maxKeys+sdlShardCount-1)/sdlShardCount, 1)

	sdlThreshold = cfg.Server.SubdomainLimit.Threshold
	if sdlThreshold <= 0 {
		sdlThreshold = 100
	}
	winMins := cfg.Server.SubdomainLimit.WindowMinutes
	if winMins <= 0 {
		winMins = 60
	}
	sdlWindowNanos = int64(winMins) * int64(time.Minute)
	sdlAction = cmp.Or(cfg.Server.SubdomainLimit.Action, "BLOCK")

	for i := range sdlShards {
		sdlShards[i] = &sdlShard{buckets: make(map[sdlKey]*sdlBucket)}
	}

	sdlExempt = make(map[string]bool, len(cfg.Server.SubdomainLimit.Exempt)+len(dgaSafeDomains))
	for _, d := range cfg.Server.SubdomainLimit.Exempt {
		addSDLExempt(d)
	}
	for _, d := range dgaSafeDomains {
		addSDLExempt(d)
	}
	if cfg.Server.SubdomainLimit.ExemptSharedHosting {
		for d := range sharedHostingDomains {
			addSDLExempt(d)
		}
	}

	if logSystem {
		log.Printf("[SUBDOMAIN-LIMIT] Active: Threshold %d unique subdomains per %d mins | Max Tracked Keys: %d | Exempt Rules: %d (User: %d) | Exempt Shared Hosting: %v | Action: %s",
			sdlThreshold, winMins, maxKeys, len(sdlExempt), len(cfg.Server.SubdomainLimit.Exempt), cfg.Server.SubdomainLimit.ExemptSharedHosting, sdlAction)
	}

	startTicker(5*time.Minute, sweepSubdomainLimit)
}

func getSDLShard(key sdlKey) *sdlShard {
	h := maphash.String(sdlHashSeed, key.apex)
	if key.client.IsValid() {
		h ^= hashAddr(sdlHashSeed, key.client) * 0x9e3779b97f4a7c15
	}
	return sdlShards[h&(sdlShardCount-1)]
}

func AnalyzeSubdomainLimit(clientAddr netip.Addr, qname string) (bool, string) {
	if strings.HasPrefix(qname, "_") || strings.Contains(qname, "._") || strings.HasSuffix(qname, ".localhost") {
		return true, ""
	}
	apex, _ := extractETLDPlusOne(qname)
	if apex == "" || apex == qname || isSDLExempt(qname, apex) ||
		(cfg.Server.SubdomainLimit.ExemptSharedHosting && isSharedHostingDomain(qname)) ||
		isVerifiedAWSDNS(qname) {
		return true, ""
	}

	subdomain := qname
	if len(qname) > len(apex)+1 {
		subdomain = qname[:len(qname)-len(apex)-1]
	}

	key := sdlKey{client: groupIPByPrefix(clientAddr, 32, 64), apex: apex}
	shard := getSDLShard(key)
	now := time.Now().UnixNano()

	shard.Lock()
	defer shard.Unlock()

	bucket, exists := shard.buckets[key]
	if !exists {
		if len(shard.buckets) >= sdlMaxPerShard {
			evictSampledMap(shard.buckets, 32, func(b *sdlBucket) (bool, int64) {
				unblocked := !b.blocked || now < b.windowStart || now-b.windowStart > sdlWindowNanos
				return unblocked, b.lastUpdate
			})
		}
		bucket = &sdlBucket{windowStart: now, lastUpdate: now}
		shard.buckets[sdlKey{client: key.client, apex: strings.Clone(apex)}] = bucket
	} else if now < bucket.windowStart || now-bucket.windowStart > sdlWindowNanos {
		bucket.subs = nil
		bucket.inlineLen = 0
		bucket.blocked = false
		bucket.windowStart = now
	}

	bucket.lastUpdate = now
	if bucket.blocked {
		return false, sdlAction
	}

	h := maphash.String(sdlHashSeed, subdomain)
	if bucket.subs == nil {
		for i := range bucket.inlineLen {
			if bucket.inline[i] == h {
				return true, ""
			}
		}
		if int(bucket.inlineLen)+1 > sdlThreshold {
			bucket.blocked = true
			bucket.inlineLen = 0
			return false, sdlAction
		}
		if int(bucket.inlineLen) < len(bucket.inline) {
			bucket.inline[bucket.inlineLen] = h
			bucket.inlineLen++
			return true, ""
		}
		bucket.subs = make(map[uint64]struct{}, 16)
		for _, prev := range bucket.inline {
			bucket.subs[prev] = struct{}{}
		}
		bucket.inlineLen = 0
	}

	bucket.subs[h] = struct{}{}
	if len(bucket.subs) > sdlThreshold {
		bucket.blocked = true
		bucket.subs = nil
		return false, sdlAction
	}

	return true, ""
}

func sweepSubdomainLimit() {
	now := time.Now().UnixNano()
	horizon := now - sdlWindowNanos
	for _, shard := range sdlShards {
		if shard == nil {
			continue
		}
		shard.Lock()
		for k, b := range shard.buckets {
			if (now < b.lastUpdate || b.lastUpdate < horizon) && (!b.blocked || now < b.windowStart || now-b.windowStart > sdlWindowNanos) {
				delete(shard.buckets, k)
			}
		}
		shard.Unlock()
	}
}
