/*
File:    stats_topn.go
Version: 2.0.0
Last Updated: 03-Dec-2026 09:40 CET
Description:
  Sharded hourly Top-N frequency trackers, sharded per-client last-seen
  timestamp tracker, and telemetry helpers for sdproxy.

Changes:
  2.0.0  - [CONSOLIDATE/FIX] Merged `stats_lastseen.go` into `stats_topn.go`
           (retiring `stats_lastseen.go`), wired generic `evictSampledMap` and
           `strings.Clone` into `clientSeenTracker.Touch`, capped `Import`
           buckets at `topMaxPerShard`, simplified `IncrDomain` TLD slicing via
           `hasDotSuffix`, and switched `itoa64` to `strconv.FormatInt` (giving
           zero-alloc static string table hits on `0..99` and fixing `< 0` bugs).
  1.11.0 - [PERF/MEM] Eliminated `"." + eTLD` per-query string allocation in
           `IncrDomain`, detached inserted `trackKey` strings via `strings.Clone`,
           and pruned expired hours during `Import`.
  1.10.0 - [OPTIMIZE/CLEANUP] Switched `TopN` sorting to `slices.SortFunc`,
           replaced map re-allocations in `Clear()` with `clear()`, and used
           `strings.Cut` in `Import()`.
  1.9.0  - [PERF] Hoisted `time.Now().Unix()` outside shard mutex locks.
  1.8.0  - [PERF] Skipped `recordRecentBlock` when `searchDomainLeakPrevention` is off.
  1.7.0  - [REFACTOR] Standardized RCODE formatting via `RcodeStr`.
  1.6.0  - [REFACTOR] Added `RecordBlockEvent` combining Top-N and leak tracking.
  1.5.0  - [PERF/FIX] Raised `topMaxSize` ceiling to 50000.
*/

package main

import (
	"cmp"
	"hash/maphash"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	topMaxSize     = 50000
	topShardCount  = 32
	topMaxPerShard = topMaxSize / topShardCount
)

type TopEntry struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
	Hint  string `json:"hint,omitempty"`
}

type trackKey struct {
	id   string
	hint string
}

type topTrackerShard struct {
	mu         sync.Mutex
	hourlyHits map[int64]map[trackKey]int64
}

type topTracker struct {
	seed   maphash.Seed
	shards [topShardCount]*topTrackerShard
}

func newTopTracker() *topTracker {
	t := &topTracker{seed: maphash.MakeSeed()}
	for i := range t.shards {
		t.shards[i] = &topTrackerShard{
			hourlyHits: make(map[int64]map[trackKey]int64),
		}
	}
	return t
}

func (t *topTracker) getShard(id string) *topTrackerShard {
	return t.shards[maphash.String(t.seed, id)&(topShardCount-1)]
}

func (t *topTracker) Add(id, hint string) {
	ep := time.Now().Unix() / 3600

	shard := t.getShard(id)
	shard.mu.Lock()
	bucket := shard.hourlyHits[ep]
	if bucket == nil {
		bucket = make(map[trackKey]int64)
		shard.hourlyHits[ep] = bucket
	}

	k := trackKey{id: id, hint: hint}
	if cnt, exists := bucket[k]; exists {
		bucket[k] = cnt + 1
	} else if len(bucket) < topMaxPerShard {
		bucket[trackKey{id: strings.Clone(id), hint: strings.Clone(hint)}] = 1
	}
	shard.mu.Unlock()
}

func (t *topTracker) TopN(n int) []TopEntry {
	minHour := (time.Now().Unix() / 3600) - int64(retentionHours()) + 1
	totals := make(map[trackKey]int64)

	for _, shard := range t.shards {
		shard.mu.Lock()
		for ep, bucket := range shard.hourlyHits {
			if ep >= minHour {
				for k, v := range bucket {
					totals[k] += v
				}
			}
		}
		shard.mu.Unlock()
	}

	out := make([]TopEntry, 0, len(totals))
	for k, v := range totals {
		out = append(out, TopEntry{Name: k.id, Count: v, Hint: k.hint})
	}
	slices.SortFunc(out, func(a, b TopEntry) int { return cmp.Compare(b.Count, a.Count) })
	return out[:min(n, len(out))]
}

func (t *topTracker) Prune(rh int) {
	minHour := (time.Now().Unix() / 3600) - int64(rh) + 1
	for _, shard := range t.shards {
		shard.mu.Lock()
		for ep := range shard.hourlyHits {
			if ep < minHour {
				delete(shard.hourlyHits, ep)
			}
		}
		shard.mu.Unlock()
	}
}

func (t *topTracker) Clear() {
	for _, shard := range t.shards {
		shard.mu.Lock()
		clear(shard.hourlyHits)
		shard.mu.Unlock()
	}
}

func (t *topTracker) Export() map[string]map[string]int64 {
	res := make(map[string]map[string]int64)
	for _, shard := range t.shards {
		shard.mu.Lock()
		for ep, bucket := range shard.hourlyHits {
			strEp := strconv.FormatInt(ep, 10)
			b := res[strEp]
			if b == nil {
				b = make(map[string]int64, len(bucket))
				res[strEp] = b
			}
			for k, v := range bucket {
				b[k.id+"\x00"+k.hint] = v
			}
		}
		shard.mu.Unlock()
	}
	return res
}

func (t *topTracker) Import(data map[string]map[string]int64) {
	t.Clear()
	minHour := (time.Now().Unix() / 3600) - int64(retentionHours()) + 1
	for strEp, bucket := range data {
		ep, err := strconv.ParseInt(strEp, 10, 64)
		if err != nil || ep < minHour {
			continue
		}
		for strKey, v := range bucket {
			if v <= 0 {
				continue
			}
			delim := "\x00"
			if strings.IndexByte(strKey, 0) < 0 && strings.IndexByte(strKey, '|') >= 0 {
				delim = "|"
			}
			id, hint, _ := strings.Cut(strKey, delim)

			shard := t.getShard(id)
			shard.mu.Lock()
			b := shard.hourlyHits[ep]
			if b == nil {
				b = make(map[trackKey]int64)
				shard.hourlyHits[ep] = b
			}
			tk := trackKey{id: id, hint: hint}
			if cur, exists := b[tk]; exists {
				b[tk] = cur + v
			} else if len(b) < topMaxPerShard {
				b[tk] = v
			}
			shard.mu.Unlock()
		}
	}
}

var (
	statTopDomains       = newTopTracker()
	statTopBlocked       = newTopTracker()
	statTopTalkers       = newTopTracker()
	statTopFilteredIPs   = newTopTracker()
	statTopCategories    = newTopTracker()
	statTopTLDs          = newTopTracker()
	statTopVendors       = newTopTracker()
	statTopGroups        = newTopTracker()
	statTopBlockReasons  = newTopTracker()
	statTopUpstreams     = newTopTracker()
	statTopUpstreamHosts = newTopTracker()
	statTopReturnCodes   = newTopTracker()
	statTopNXDomain      = newTopTracker()
)

func IncrDomain(domain string) {
	if !cfg.WebUI.Enabled || domain == "" {
		return
	}
	statTopDomains.Add(domain, "")

	eTLDPlusOne, eTLD := extractETLDPlusOne(domain)
	tld := eTLD
	if idx := strings.LastIndexByte(eTLD, '.'); idx >= 0 {
		tld = eTLD[idx+1:]
	}

	var displayTLD string
	switch {
	case strings.HasPrefix(eTLD, "."):
		displayTLD = eTLD
	case hasDotSuffix(domain, eTLD):
		displayTLD = domain[len(domain)-len(eTLD)-1:]
	default:
		displayTLD = "." + eTLD
	}
	statTopTLDs.Add(displayTLD, getTLDHint(tld))

	if vendor := getVendor(eTLDPlusOne); vendor != "" {
		statTopVendors.Add(vendor, "")
	}
}

func IncrBlockedDomain(domain, reason string) {
	if !cfg.WebUI.Enabled {
		return
	}
	statTopBlocked.Add(domain, reason)
	if reason != "" {
		statTopBlockReasons.Add(reason, "")
	}
}

func RecordBlockEvent(clientIP, domain, reason string) {
	IncrBlockedDomain(domain, reason)
	if searchDomainLeakPrevention {
		recordRecentBlock(clientIP, domain, reason)
	}
}

func IncrTalker(ip, name string) {
	if cfg.WebUI.Enabled && ip != "" {
		statTopTalkers.Add(ip, name)
	}
}

func IncrFilteredIP(ip, reason string) {
	if cfg.WebUI.Enabled {
		statTopFilteredIPs.Add(ip, reason)
	}
}

func IncrCategory(cat string) {
	if !cfg.WebUI.Enabled {
		return
	}
	statTopCategories.Add(cmp.Or(cat, "unknown"), "")
}

func IncrGroup(group string) {
	if cfg.WebUI.Enabled && group != "" {
		statTopGroups.Add(group, "")
	}
}

func IncrUpstream(upstream string) {
	if cfg.WebUI.Enabled && upstream != "" {
		statTopUpstreams.Add(upstream, "")
	}
}

func IncrUpstreamHost(host string) {
	if cfg.WebUI.Enabled && host != "" {
		statTopUpstreamHosts.Add(host, "")
	}
}

func IncrReturnCode(rcode int, isNullIP bool) {
	if !cfg.WebUI.Enabled {
		return
	}
	if isNullIP {
		statTopReturnCodes.Add("NULL-IP", "")
		return
	}
	statTopReturnCodes.Add(RcodeStr(rcode), "")
}

func IncrNXDomain(domain string) {
	if cfg.WebUI.Enabled && domain != "" {
		statTopNXDomain.Add(domain, "")
	}
}

// ---------------------------------------------------------------------------
// Sharded Client Last-Seen Tracker & Formatting (merged from stats_lastseen.go)
// ---------------------------------------------------------------------------

const (
	clientSeenShardCount  = 32
	clientSeenMaxEntries  = 8192
	clientSeenPerShardMax = clientSeenMaxEntries / clientSeenShardCount
	clientSeenMaxAge      = 30 * 24 * time.Hour
)

type clientSeenShard struct {
	mu   sync.RWMutex
	seen map[string]*atomic.Int64
}

type clientSeenTracker struct {
	seed   maphash.Seed
	shards [clientSeenShardCount]*clientSeenShard
}

func newClientSeenTracker() *clientSeenTracker {
	t := &clientSeenTracker{seed: maphash.MakeSeed()}
	for i := range t.shards {
		t.shards[i] = &clientSeenShard{
			seen: make(map[string]*atomic.Int64, clientSeenPerShardMax),
		}
	}
	return t
}

func (t *clientSeenTracker) getShard(key string) *clientSeenShard {
	return t.shards[maphash.String(t.seed, key)&(clientSeenShardCount-1)]
}

var statClientSeen = newClientSeenTracker()

func (t *clientSeenTracker) Touch(key string, unixSec int64) {
	if key == "" {
		return
	}
	sh := t.getShard(key)

	sh.mu.RLock()
	cell, ok := sh.seen[key]
	sh.mu.RUnlock()
	if ok {
		if cell.Load() != unixSec {
			cell.Store(unixSec)
		}
		return
	}

	sh.mu.Lock()
	if cell, ok := sh.seen[key]; ok {
		sh.mu.Unlock()
		if cell.Load() != unixSec {
			cell.Store(unixSec)
		}
		return
	}

	if len(sh.seen) >= clientSeenPerShardMax {
		cutoff := unixSec - int64(clientSeenMaxAge.Seconds())
		evictSampledMap(sh.seen, 32, func(v *atomic.Int64) (bool, int64) {
			ts := v.Load()
			return ts < cutoff, ts
		})
	}

	fresh := &atomic.Int64{}
	fresh.Store(unixSec)
	sh.seen[strings.Clone(key)] = fresh
	sh.mu.Unlock()
}

func TouchClientSeen(ip, mac string) {
	if !cfg.WebUI.Enabled {
		return
	}
	now := time.Now().Unix()
	if ip != "" {
		statClientSeen.Touch(ip, now)
	}
	if mac != "" {
		statClientSeen.Touch(mac, now)
	}
}

func (t *clientSeenTracker) Get(key string) int64 {
	if key == "" {
		return 0
	}
	sh := t.getShard(key)
	sh.mu.RLock()
	cell, ok := sh.seen[key]
	sh.mu.RUnlock()
	if !ok {
		return 0
	}
	return cell.Load()
}

func (t *clientSeenTracker) Snapshot() map[string]int64 {
	out := make(map[string]int64, clientSeenMaxEntries/4)
	for _, sh := range t.shards {
		sh.mu.RLock()
		for k, v := range sh.seen {
			out[k] = v.Load()
		}
		sh.mu.RUnlock()
	}
	return out
}

func (t *clientSeenTracker) Export() map[string]int64 { return t.Snapshot() }

func (t *clientSeenTracker) Import(data map[string]int64) {
	if len(data) == 0 {
		return
	}
	cutoff := time.Now().Add(-clientSeenMaxAge).Unix()
	for k, ts := range data {
		if k != "" && ts >= cutoff {
			t.Touch(k, ts)
		}
	}
}

func (t *clientSeenTracker) Prune(maxAge time.Duration) {
	cutoff := time.Now().Add(-maxAge).Unix()
	for _, sh := range t.shards {
		sh.mu.Lock()
		for k, v := range sh.seen {
			if v.Load() < cutoff {
				delete(sh.seen, k)
			}
		}
		sh.mu.Unlock()
	}
}

func (t *clientSeenTracker) Clear() {
	for _, sh := range t.shards {
		sh.mu.Lock()
		clear(sh.seen)
		sh.mu.Unlock()
	}
}

func fmtLastSeenAgo(ts int64) string {
	if ts <= 0 {
		return "never"
	}
	delta := max(time.Now().Unix()-ts, 0)
	switch {
	case delta < 60:
		return "just now"
	case delta < 3600:
		return fmtSeconds((delta/60)*60) + " ago"
	case delta < 86400:
		return fmtSeconds((delta/3600)*3600) + " ago"
	default:
		days := delta / 86400
		if days == 1 {
			return "1 day ago"
		}
		return itoa64(days) + " days ago"
	}
}

func itoa64(v int64) string {
	return strconv.FormatInt(v, 10)
}
