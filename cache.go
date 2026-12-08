/*
File:    cache.go
Version: 2.63.0
Last Updated: 02-Dec-2026 10:30 CET
Description:
  Sharded, non-blocking DNS cache core, maphash shard selector, sampled
  eviction, background sweeper, and Web UI cache introspection for sdproxy.

Changes:
  2.63.0 - [CONSOLIDATE/DEDUP] Merged `cache_ui.go` (`CacheEntryCount`,
           `CacheEntryDump`, `DumpCache`) into `cache.go` (retiring `cache_ui.go`),
           packed `DNSCacheKey` booleans into a single bitmask byte (`Flags`),
           and extracted `forEachShard` to eliminate repeated nil-shard loops.
  2.62.0 - [PERF/FIX] Replaced `prefetched` bool with `revalAfter` atomic timestamp,
           added `hasTTLBoundsConfig`, and guarded nil shards.
  2.61.0 - [OPTIMIZE/DEDUP] Wired shared `startTicker` for shard sweeping and
           periodic cache persistence.
  2.60.0 - [PERF/SECURITY] 2-tier sampled eviction policy and `routeLocalTag`
           distinction from synthetic policy entries.
  2.59.0 - [FIX] Ceiling division for `cacheMaxPerShard`.
  2.58.0 - [CLEANUP] Removed unused second parameter from `InitCache`.
  2.57.0 - [FIX] Emitted `InitCache` summary when `logSystem` or `logCaching` is active.
  2.56.0 - [SECURITY/FIX] Kept sweeper active under `serveStaleInfinite`.
  2.55.0 - [SECURITY/FIX] Added `BypassPolicies` and `BypassLocal` to `DNSCacheKey`.
  2.54.0 - [SECURITY/FIX] Added `RecursionDesired` to cache partitioning.
*/

package main

import (
	"fmt"
	"hash/maphash"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	routeLocalTag      = "\x00local"
	revalRetryCooldown = int64(3 * time.Second)
	shardCount         = 32
	evictionSampleSize = 8
	hitBonusStepNano   = int64(5 * time.Second)
	hitBonusMaxCount   = 64
)

const (
	ckDoBit uint8 = 1 << iota
	ckCdBit
	ckBypassGlobal
	ckRecursionDesired
	ckBypassPolicies
	ckBypassLocal
)

func makeCacheFlags(doBit, cdBit, bypassGlobal, bypassPolicies, bypassLocal, rd bool) uint8 {
	var f uint8
	if doBit {
		f |= ckDoBit
	}
	if cdBit {
		f |= ckCdBit
	}
	if bypassGlobal {
		f |= ckBypassGlobal
	}
	if rd {
		f |= ckRecursionDesired
	}
	if bypassPolicies {
		f |= ckBypassPolicies
	}
	if bypassLocal {
		f |= ckBypassLocal
	}
	return f
}

func isSyntheticRoute(routeName string) bool {
	return routeName == "" || routeName == routeLocalTag
}

func isEntryDead(v *cacheItem, now int64) bool {
	return now >= v.staleNano && (!serveStaleInfinite || isSyntheticRoute(v.routeName))
}

func hasTTLBoundsConfig() bool {
	return cfg.Cache.RcodeTTL > 0 || cfg.Cache.RcodeMinTTL > 0 || cfg.Cache.RcodeMaxTTL > 0 ||
		cfg.Cache.NegativeTTL > 0 || cfg.Cache.MinTTL > 0 || cfg.Cache.MaxTTL > 0
}

type DNSCacheKey struct {
	Name       string
	ClientName string
	ECS        string
	Qtype      uint16
	Qclass     uint16
	RouteIdx   uint16
	Flags      uint8
}

func (k DNSCacheKey) DoBit() bool            { return k.Flags&ckDoBit != 0 }
func (k DNSCacheKey) CdBit() bool            { return k.Flags&ckCdBit != 0 }
func (k DNSCacheKey) RecursionDesired() bool { return k.Flags&ckRecursionDesired != 0 }

// 64-byte single-cache-line layout on 64-bit targets.
type cacheItem struct {
	packed       atomic.Pointer[[]byte]
	revalAfter   atomic.Int64
	expireNano   int64
	staleNano    int64
	cachedAtNano int64
	routeName    string
	hits         atomic.Uint32
	rotation     atomic.Uint32
}

type cacheShard struct {
	sync.RWMutex
	items map[DNSCacheKey]*cacheItem
}

var (
	shards           [shardCount]*cacheShard
	cacheMaxPerShard int
	cacheHashSeed    maphash.Seed

	hasPrefetch        bool
	staleEnabled       bool
	cacheUpstreamNeg   bool
	cacheRotateAnswers bool
	serveStaleInfinite bool
	cacheSynthFlag     bool
	cacheLocalIdentity bool
)

func forEachShard(fn func(*cacheShard)) {
	for _, s := range shards {
		if s != nil {
			fn(s)
		}
	}
}

func InitCache(maxSize int) {
	if !cfg.Cache.Enabled {
		return
	}

	cacheHashSeed = maphash.MakeSeed()
	for i := range shards {
		shards[i] = &cacheShard{items: make(map[DNSCacheKey]*cacheItem)}
	}
	cacheMaxPerShard = max((maxSize+shardCount-1)/shardCount, 1)

	hasPrefetch = cfg.Cache.PrefetchBefore > 0 && cfg.Cache.PrefetchMinHits > 0
	staleEnabled = cfg.Cache.StaleTTL > 0
	cacheUpstreamNeg = cfg.Cache.CacheUpstreamNegative
	cacheSynthFlag = cfg.Cache.CacheSynthetic
	cacheLocalIdentity = cfg.Cache.CacheLocalIdentity
	serveStaleInfinite = cfg.Cache.ServeStaleInfinite
	cacheRotateAnswers = cfg.Cache.AnswerSort == "round-robin"

	sweepInterval := 60 * time.Second
	if cfg.Cache.SweepIntervalS > 0 {
		sweepInterval = time.Duration(cfg.Cache.SweepIntervalS) * time.Second
	}

	if logCaching || logSystem {
		log.Printf("[CACHE] Initialised: size=%d shards=%d sweep=%s stale=%ds prefetch=%ds/%dhits synth=%v localid=%v upneg=%v sort=%s inf_stale=%v persist=%v",
			maxSize, shardCount, sweepInterval,
			cfg.Cache.StaleTTL, cfg.Cache.PrefetchBefore, cfg.Cache.PrefetchMinHits,
			cacheSynthFlag, cacheLocalIdentity, cacheUpstreamNeg, cfg.Cache.AnswerSort, serveStaleInfinite, cfg.Cache.Persist)
	}

	toDelete := make([]DNSCacheKey, 0, max(cacheMaxPerShard/4, 16))
	startTicker(sweepInterval, func() { sweepShards(&toDelete) })

	if cfg.Cache.Persist {
		LoadCache()
		if s := cfg.Cache.PersistSaveInterval; s != "" && s != "0" && s != "0s" {
			if interval, err := time.ParseDuration(s); err == nil && interval > 0 {
				startTicker(interval, SaveCache)
			} else if logCaching || logSystem {
				log.Printf("[CACHE] WARNING: Invalid persist_save_interval %q: %v", s, err)
			}
		}
	}
}

func sweepShards(toDelete *[]DNSCacheKey) {
	now := time.Now().UnixNano()
	buf := *toDelete

	forEachShard(func(shard *cacheShard) {
		buf = buf[:0]
		shard.RLock()
		for k, v := range shard.items {
			if isEntryDead(v, now) {
				buf = append(buf, k)
			}
		}
		shard.RUnlock()

		if len(buf) == 0 {
			return
		}
		shard.Lock()
		for _, k := range buf {
			if v, ok := shard.items[k]; ok && isEntryDead(v, now) {
				delete(shard.items, k)
			}
		}
		shard.Unlock()
	})
	*toDelete = buf
}

func getShard(key DNSCacheKey) *cacheShard {
	h := maphash.String(cacheHashSeed, key.Name)
	if key.ClientName != "" {
		h ^= maphash.String(cacheHashSeed, key.ClientName) * 0x5bd1e9955bd1e995
	}
	if key.ECS != "" {
		h ^= maphash.String(cacheHashSeed, key.ECS) * 0x9e3779b97f4a7c15
	}
	h ^= uint64(key.Flags)<<48 | uint64(key.Qtype)<<32 | uint64(key.Qclass)<<16 | uint64(key.RouteIdx)
	h ^= h >> 32
	h ^= h >> 16
	h ^= h >> 8
	h ^= h >> 4
	return shards[h&(shardCount-1)]
}

func storeItem(key DNSCacheKey, item *cacheItem) {
	shard := getShard(key)
	if shard == nil {
		return
	}
	now := item.cachedAtNano
	if now <= 0 {
		now = time.Now().UnixNano()
	}

	shard.Lock()
	defer shard.Unlock()

	if _, exists := shard.items[key]; !exists && len(shard.items) >= cacheMaxPerShard {
		var (
			victim        DNSCacheKey
			victimScore   int64
			victimExpired bool
			sampled       int
		)
		for k, v := range shard.items {
			if isEntryDead(v, now) {
				victim = k
				sampled = 1
				break
			}
			expired := now >= v.expireNano
			score := v.staleNano
			if !expired {
				score += min(int64(v.hits.Load()), hitBonusMaxCount) * hitBonusStepNano
			}
			if sampled == 0 || (expired && !victimExpired) || (expired == victimExpired && score < victimScore) {
				victim, victimScore, victimExpired = k, score, expired
			}
			if sampled++; sampled >= evictionSampleSize {
				break
			}
		}
		if sampled > 0 {
			delete(shard.items, victim)
		}
	}

	shard.items[key] = item
}

// ---------------------------------------------------------------------------
// Web UI Cache Introspection (merged from cache_ui.go)
// ---------------------------------------------------------------------------

func CacheEntryCount() int {
	if !cfg.Cache.Enabled {
		return 0
	}
	n := 0
	forEachShard(func(s *cacheShard) {
		s.RLock()
		n += len(s.items)
		s.RUnlock()
	})
	return n
}

type CacheEntryDump struct {
	QName    string `json:"qname"`
	QType    string `json:"qtype"`
	Route    string `json:"upstream_group"`
	Response string `json:"response"`
	Hits     uint32 `json:"hits"`
	CachedAt string `json:"timestamp"`
	TimeLeft string `json:"time_left"`
}

func DumpCache() []CacheEntryDump {
	if !cfg.Cache.Enabled {
		return nil
	}

	now := time.Now().UnixNano()
	type snapshot struct {
		Key    DNSCacheKey
		Item   *cacheItem
		Packed []byte
		Hits   uint32
	}
	var snaps []snapshot

	forEachShard(func(shard *cacheShard) {
		shard.RLock()
		for k, v := range shard.items {
			if !isEntryDead(v, now) {
				if p := v.packed.Load(); p != nil {
					snaps = append(snaps, snapshot{Key: k, Item: v, Packed: *p, Hits: v.hits.Load()})
				}
			}
		}
		shard.RUnlock()
	})

	dumps := make([]CacheEntryDump, 0, len(snaps))
	msg := new(dns.Msg)
	var ansBuf strings.Builder

	for _, s := range snaps {
		*msg = dns.Msg{}
		if err := msg.Unpack(s.Packed); err != nil {
			continue
		}

		var textValue string
		if len(msg.Answer) > 0 {
			ansBuf.Reset()
			for i, rr := range msg.Answer {
				if i > 0 {
					ansBuf.WriteByte('\n')
				}
				ansBuf.WriteString(strings.ReplaceAll(rr.String(), "\t", " "))
			}
			textValue = ansBuf.String()
		} else if effRcode := fullMsgRcode(msg); effRcode != dns.RcodeSuccess {
			textValue = RcodeStr(effRcode)
		} else {
			textValue = "NODATA"
		}

		timeLeftSec := (s.Item.expireNano - now) / int64(time.Second)
		timeLeft := fmt.Sprintf("%ds", timeLeftSec)
		if timeLeftSec < 0 {
			timeLeft = fmt.Sprintf("Expired (%ds)", timeLeftSec)
		}

		route := s.Item.routeName
		switch route {
		case "":
			route = "synthetic"
		case routeLocalTag:
			route = "local"
		}
		if s.Key.ClientName != "" {
			route += " [" + s.Key.ClientName + "]"
		}
		if s.Key.ECS != "" {
			route += " [ECS: " + s.Key.ECS + "]"
		}
		if s.Key.DoBit() {
			route += " [DO]"
		}
		if s.Key.CdBit() {
			route += " [CD]"
		}
		if !s.Key.RecursionDesired() {
			route += " [RD=0]"
		}

		dumps = append(dumps, CacheEntryDump{
			QName:    s.Key.Name,
			QType:    qtypeName(s.Key.Qtype),
			Route:    route,
			Response: textValue,
			Hits:     s.Hits,
			CachedAt: time.Unix(0, s.Item.cachedAtNano).Format("2006-01-02 15:04:05"),
			TimeLeft: timeLeft,
		})
	}
	return dumps
}
