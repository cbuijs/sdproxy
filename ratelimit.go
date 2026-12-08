/*
File:    ratelimit.go
Version: 2.0.0
Last Updated: 02-Dec-2026 15:40 CET
Description:
  Sharded token-bucket client rate limiter, volumetric DNS tunneling /
  exfiltration profiler, fast-path penalty box (`fastBanTable`), and generic
  2-tier sampled map eviction for sdproxy.

Changes:
  2.0.0  - [CONSOLIDATE/SECURITY] Merged `exfiltration.go` into `ratelimit.go`
           (retiring `exfiltration.go`) under a single shared 2-minute sweeper
           ticker, extracted generic `evictSampledMap` across fast-bans, rate
           buckets, exfiltration buckets, and subdomain limiters, and evaluated
           `exempt` lists prior to `fastBanTable` checks so subnet grouping
           (`/24`, `/64`) never blackholes exempted IPs.
  1.24.0 - [FIX/PERF] Per-shard caps + earliest-expiry eviction on `fastBanTable`,
           shared `penaltyState` and `hashAddr`, and normalized `groupIPByPrefix`.
  1.23.0 - [OPTIMIZE/DEDUP] Wired shared `startTicker` for `sweepRateLimiter`.
  1.22.0 - [OPTIMIZE/DEDUP] Extracted reusable `fastBanTable` and `groupIPByPrefix`.
  1.21.0 - [SECURITY/FIX] Re-verified expiry under write lock and ceiling-divided
           `rlMaxPerShard`.
  1.20.0 - [FIX] Guarded `[RATELIMIT]` log lines with `if logSystem`.
  1.19.0 - [CLEANUP] Streamlined `groupIPFast`.
  1.18.0 - [PERF] Replaced `fastPenaltyBox` `sync.Map` with 256-shard `RWMutex`.
  1.17.0 - [SECURITY/PERF] 2-tier sampled shard eviction policy.
*/

package main

import (
	"cmp"
	"hash/maphash"
	"log"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	rlShardCount        = 256
	rlEvictSampleSize   = 32
	banLogInterval      = int64(10 * time.Second)
	exfilIdleResetNanos = int64(10 * time.Second)
)

func hashAddr(seed maphash.Seed, addr netip.Addr) uint64 {
	b := addr.As16()
	return maphash.Bytes(seed, b[:])
}

func evictSampledMap[K comparable, V any](m map[K]V, sampleSize int, eval func(V) (prefer bool, score int64)) {
	var (
		bestKey    K
		bestScore  int64
		bestPrefer bool
		found      bool
		scanned    int
	)
	for k, v := range m {
		prefer, score := eval(v)
		if !found || (prefer && !bestPrefer) || (prefer == bestPrefer && score < bestScore) {
			bestKey, bestScore, bestPrefer, found = k, score, prefer, true
		}
		if scanned++; scanned >= sampleSize {
			break
		}
	}
	if found {
		delete(m, bestKey)
	}
}

type fastBanEntry struct {
	expires atomic.Int64
	lastLog atomic.Int64
}

type fastBanShard struct {
	sync.RWMutex
	bans map[netip.Addr]*fastBanEntry
}

type fastBanTable struct {
	seed        maphash.Seed
	shards      [rlShardCount]*fastBanShard
	maxPerShard int
}

func (t *fastBanTable) init(seed maphash.Seed, maxCount int) {
	t.seed = seed
	t.maxPerShard = max((maxCount+rlShardCount-1)/rlShardCount, 1)
	for i := range t.shards {
		t.shards[i] = &fastBanShard{bans: make(map[netip.Addr]*fastBanEntry)}
	}
}

func (t *fastBanTable) shard(key netip.Addr) *fastBanShard {
	return t.shards[hashAddr(t.seed, key)&(rlShardCount-1)]
}

func (t *fastBanTable) hasActive(key netip.Addr, now int64) bool {
	fShard := t.shard(key)
	fShard.RLock()
	entry, ok := fShard.bans[key]
	fShard.RUnlock()
	return ok && now < entry.expires.Load()
}

func (t *fastBanTable) isBanned(key netip.Addr, logFmt string) bool {
	fShard := t.shard(key)
	fShard.RLock()
	entry, ok := fShard.bans[key]
	fShard.RUnlock()
	if !ok {
		return false
	}

	nowNanos := time.Now().UnixNano()
	if nowNanos < entry.expires.Load() {
		last := entry.lastLog.Load()
		if (nowNanos < last || nowNanos-last > banLogInterval) && entry.lastLog.CompareAndSwap(last, nowNanos) && logSystem {
			log.Printf(logFmt, key.String())
		}
		return true
	}

	fShard.Lock()
	if cur, loaded := fShard.bans[key]; loaded && nowNanos >= cur.expires.Load() {
		delete(fShard.bans, key)
	}
	fShard.Unlock()
	return false
}

func (t *fastBanTable) admit(key netip.Addr, banUntil, now int64) {
	fShard := t.shard(key)
	fShard.RLock()
	existing, ok := fShard.bans[key]
	fShard.RUnlock()
	if ok {
		existing.expires.Store(banUntil)
		return
	}

	fShard.Lock()
	if existing, stillOk := fShard.bans[key]; stillOk {
		existing.expires.Store(banUntil)
		fShard.Unlock()
		return
	}
	if len(fShard.bans) >= t.maxPerShard {
		evictSampledMap(fShard.bans, 8, func(v *fastBanEntry) (bool, int64) {
			exp := v.expires.Load()
			return now >= exp, exp
		})
	}

	e := &fastBanEntry{}
	e.expires.Store(banUntil)
	e.lastLog.Store(now)
	fShard.bans[key] = e
	fShard.Unlock()
}

func (t *fastBanTable) sweep(now int64) {
	for _, fShard := range t.shards {
		if fShard == nil {
			continue
		}
		fShard.Lock()
		for key, val := range fShard.bans {
			if now >= val.expires.Load() {
				delete(fShard.bans, key)
			}
		}
		fShard.Unlock()
	}
}

type penaltyState struct {
	lastLog     int64
	strikes     int
	bannedUntil int64
}

func (p *penaltyState) isUnpunished(now int64) bool {
	return p.strikes == 0 && p.bannedUntil <= now
}

func (p *penaltyState) allowRateLog(now int64) bool {
	if now < p.lastLog || now-p.lastLog > banLogInterval {
		p.lastLog = now
		return true
	}
	return false
}

func (p *penaltyState) checkBan(enabled bool, now int64, key netip.Addr, bans *fastBanTable, dropFmt, expireFmt string) bool {
	if !enabled || p.bannedUntil <= 0 {
		return false
	}
	if p.bannedUntil > now {
		bans.admit(key, p.bannedUntil, now)
		if p.allowRateLog(now) && logSystem {
			log.Printf(dropFmt, key.String())
		}
		return true
	}
	p.bannedUntil, p.strikes = 0, 0
	if logSystem {
		log.Printf(expireFmt, key.String())
	}
	return false
}

func (p *penaltyState) triggerBan(key netip.Addr, now, banDurationNanos int64, bans *fastBanTable, logFmt string, banMins int) {
	banUntil := now + banDurationNanos
	p.bannedUntil, p.lastLog = banUntil, now
	bans.admit(key, banUntil, now)
	if logSystem {
		log.Printf(logFmt, key.String(), banMins)
	}
}

func groupIPByPrefix(addr netip.Addr, v4Bits, v6Bits int) netip.Addr {
	if !addr.IsValid() {
		return addr
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		if v4Bits > 0 && v4Bits < 32 {
			p, _ := addr.Prefix(v4Bits)
			return p.Addr()
		}
		return addr
	}
	if v6Bits > 0 && v6Bits < 128 {
		p, _ := addr.Prefix(v6Bits)
		return p.Addr()
	}
	return addr
}

var clientDefSweepOnce sync.Once

func startClientDefenseSweeper() {
	clientDefSweepOnce.Do(func() {
		startTicker(2*time.Minute, sweepClientDefenses)
	})
}

func sweepClientDefenses() {
	now := time.Now().UnixNano()
	if hasRateLimit {
		rlHorizon := now - rlIdleHorizonNanos
		rlFastBans.sweep(now)
		for _, shard := range rlShards {
			if shard == nil {
				continue
			}
			shard.Lock()
			for k, b := range shard.buckets {
				if (now < b.lastRefill || b.lastRefill < rlHorizon) && b.bannedUntil < now {
					delete(shard.buckets, k)
				}
			}
			shard.Unlock()
		}
	}
	if hasExfiltration {
		exfilHorizon := now - int64(5*time.Minute)
		exfilFastBans.sweep(now)
		for _, shard := range exfilShards {
			if shard == nil {
				continue
			}
			shard.Lock()
			for k, b := range shard.buckets {
				if (now < b.lastUpdate || b.lastUpdate < exfilHorizon) && b.bannedUntil < now {
					delete(shard.buckets, k)
				}
			}
			shard.Unlock()
		}
	}
}

// ---------------------------------------------------------------------------
// Per-Client Token-Bucket Rate Limiter
// ---------------------------------------------------------------------------

type rlBucket struct {
	tokens     float64
	lastRefill int64
	penaltyState
}

type rlShard struct {
	sync.Mutex
	buckets map[netip.Addr]*rlBucket
}

var (
	rlShards           [rlShardCount]*rlShard
	rlFastBans         fastBanTable
	rlQPS              float64
	rlBurst            float64
	rlV4Bits           int
	rlV6Bits           int
	rlMaxPerShard      int
	rlExempt           []netip.Prefix
	rlPenaltyEnabled   bool
	rlStrikeThreshold  int
	rlBanMins          int
	rlBanDurationNanos int64
	rlIdleHorizonNanos int64
	rlHashSeed         maphash.Seed
)

func InitRateLimiter() {
	if !cfg.Server.RateLimit.Enabled {
		return
	}

	rlHashSeed = maphash.MakeSeed()
	rlQPS = cfg.Server.RateLimit.QPS
	if rlQPS <= 0 {
		rlQPS = 20
	}
	rlBurst = cfg.Server.RateLimit.Burst
	if rlBurst <= 0 {
		rlBurst = 100
	}

	rlV4Bits = cfg.Server.RateLimit.IPv4PrefixLength
	if rlV4Bits <= 0 || rlV4Bits > 32 {
		rlV4Bits = 32
	}
	rlV6Bits = cfg.Server.RateLimit.IPv6PrefixLength
	if rlV6Bits <= 0 || rlV6Bits > 128 {
		rlV6Bits = 128
	}

	maxIPs := cfg.Server.RateLimit.MaxTrackedIPs
	if maxIPs <= 0 {
		maxIPs = 1000
	}
	cfg.Server.RateLimit.MaxTrackedIPs = maxIPs
	rlMaxPerShard = max((maxIPs+rlShardCount-1)/rlShardCount, 1)

	rlExempt = parseACL(cfg.Server.RateLimit.Exempt)
	rlPenaltyEnabled = cfg.Server.RateLimit.PenaltyBox.Enabled
	rlStrikeThreshold = cfg.Server.RateLimit.PenaltyBox.StrikeThreshold
	if rlStrikeThreshold <= 0 {
		rlStrikeThreshold = 100
	}
	rlBanMins = cfg.Server.RateLimit.PenaltyBox.BanDurationMin
	if rlBanMins <= 0 {
		rlBanMins = 15
	}
	rlBanDurationNanos = int64(rlBanMins) * int64(time.Minute)
	rlIdleHorizonNanos = int64((rlBurst/rlQPS + 60.0) * float64(time.Second))

	rlFastBans.init(rlHashSeed, maxIPs)
	for i := range rlShards {
		rlShards[i] = &rlShard{buckets: make(map[netip.Addr]*rlBucket)}
	}
	hasRateLimit = true

	if logSystem {
		log.Printf("[RATELIMIT] Active: %.1f QPS (Burst: %.0f) | Grouping: IPv4 /%d, IPv6 /%d | Max Tracked IPs: %d",
			rlQPS, rlBurst, rlV4Bits, rlV6Bits, maxIPs)
		if rlPenaltyEnabled {
			log.Printf("[RATELIMIT] Penalty Box Enabled: Blackholing offenders for %d mins after %d strikes.", rlBanMins, rlStrikeThreshold)
		}
		if len(rlExempt) > 0 {
			log.Printf("[RATELIMIT] Exemption List: %d IP/Subnet rule(s) configured for unlimited access.", len(rlExempt))
		}
	}

	startClientDefenseSweeper()
}

func getRLShard(key netip.Addr) *rlShard {
	return rlShards[hashAddr(rlHashSeed, key)&(rlShardCount-1)]
}

func evictRLOneLocked(shard *rlShard, now int64) {
	evictSampledMap(shard.buckets, rlEvictSampleSize, func(b *rlBucket) (bool, int64) {
		return b.isUnpunished(now), b.lastRefill
	})
}

func AllowClient(_ string, addr netip.Addr) (allowed bool, isBanned bool) {
	if !addr.IsValid() {
		return false, false
	}
	if len(rlExempt) > 0 && inPrefixes(addr, rlExempt) {
		return true, false
	}

	key := groupIPByPrefix(addr, rlV4Bits, rlV6Bits)
	if rlFastBans.isBanned(key, "[RATELIMIT] SECURITY: Silently dropping traffic from %s (IP is blackholed/in Penalty Box - Fast Path)") {
		return false, true
	}

	shard := getRLShard(key)
	now := time.Now().UnixNano()

	shard.Lock()
	defer shard.Unlock()

	bucket, exists := shard.buckets[key]
	if !exists {
		if len(shard.buckets) >= rlMaxPerShard {
			evictRLOneLocked(shard, now)
		}
		shard.buckets[key] = &rlBucket{tokens: rlBurst - 1.0, lastRefill: now}
		return true, false
	}

	if bucket.checkBan(rlPenaltyEnabled, now, key, &rlFastBans,
		"[RATELIMIT] SECURITY: Silently dropping traffic from %s (IP is blackholed/in Penalty Box)",
		"[RATELIMIT] SECURITY: Client/Subnet %s Penalty Box ban expired. Access restored.") {
		return false, true
	}

	if deltaNanos := now - bucket.lastRefill; deltaNanos > 0 {
		bucket.tokens = min(bucket.tokens+float64(deltaNanos)*rlQPS/1e9, rlBurst)
		bucket.lastRefill = now
	} else if deltaNanos < 0 {
		bucket.lastRefill = now
	}

	if bucket.tokens >= rlBurst && bucket.strikes > 0 {
		bucket.strikes = 0
	}
	if bucket.tokens >= 1.0 {
		bucket.tokens -= 1.0
		return true, false
	}

	if rlPenaltyEnabled {
		bucket.strikes++
		if bucket.strikes >= rlStrikeThreshold {
			bucket.triggerBan(key, now, rlBanDurationNanos, &rlFastBans,
				"[RATELIMIT] SECURITY: Client/Subnet %s instantly blackholed for %d mins (Strike threshold reached)", rlBanMins)
			return false, true
		}
	}

	if bucket.allowRateLog(now) && logSystem {
		log.Printf("[RATELIMIT] SECURITY: Client/Subnet %s exceeded limit of %.1f QPS (Burst: %.0f). Queries dropped.", key.String(), rlQPS, rlBurst)
	}
	return false, false
}

func PenalizeClient(_ string, addr netip.Addr, severity int) {
	if !hasRateLimit || !rlPenaltyEnabled || severity == 0 || !addr.IsValid() {
		return
	}
	if len(rlExempt) > 0 && inPrefixes(addr, rlExempt) {
		return
	}

	key := groupIPByPrefix(addr, rlV4Bits, rlV6Bits)
	now := time.Now().UnixNano()
	if rlFastBans.hasActive(key, now) {
		return
	}

	shard := getRLShard(key)
	shard.Lock()
	defer shard.Unlock()

	bucket, exists := shard.buckets[key]
	if !exists {
		if len(shard.buckets) >= rlMaxPerShard {
			evictRLOneLocked(shard, now)
		}
		bucket = &rlBucket{tokens: rlBurst, lastRefill: now}
		shard.buckets[key] = bucket
	}
	if bucket.bannedUntil > now {
		rlFastBans.admit(key, bucket.bannedUntil, now)
		return
	}

	if severity < 0 {
		bucket.strikes = rlStrikeThreshold
	} else {
		bucket.strikes += severity
	}

	if bucket.strikes >= rlStrikeThreshold {
		bucket.triggerBan(key, now, rlBanDurationNanos, &rlFastBans,
			"[RATELIMIT] SECURITY: Client/Subnet %s instantly blackholed for %d mins (Severe Infraction/Malformed Traffic)", rlBanMins)
	}
}

// ---------------------------------------------------------------------------
// Volumetric Exfiltration / DNS Tunneling Profiler (merged from exfiltration.go)
// ---------------------------------------------------------------------------

type exfilBucket struct {
	emaBps      float64
	recentBytes int
	lastUpdate  int64
	lastStrike  int64
	penaltyState
}

type exfilShard struct {
	sync.Mutex
	buckets map[netip.Addr]*exfilBucket
}

var (
	exfilShards           [rlShardCount]*exfilShard
	exfilFastBans         fastBanTable
	exfilHashSeed         maphash.Seed
	exfilExempt           []netip.Prefix
	exfilMaxPerShard      int
	exfilV4Bits           int
	exfilV6Bits           int
	exfilThreshold        float64
	exfilMultiplier       float64
	exfilPenaltyEnabled   bool
	exfilStrikeThreshold  int
	exfilBanMins          int
	exfilBanDurationNanos int64
)

func InitExfiltration() {
	if !cfg.Server.Exfiltration.Enabled {
		return
	}

	exfilHashSeed = maphash.MakeSeed()
	exfilExempt = parseACL(cfg.Server.Exfiltration.Exempt)

	maxIPs := cfg.Server.Exfiltration.MaxTrackedIPs
	if maxIPs <= 0 {
		maxIPs = 50000
	}
	cfg.Server.Exfiltration.MaxTrackedIPs = maxIPs
	exfilMaxPerShard = max((maxIPs+rlShardCount-1)/rlShardCount, 1)

	exfilV4Bits = cfg.Server.Exfiltration.IPv4PrefixLength
	exfilV6Bits = cfg.Server.Exfiltration.IPv6PrefixLength
	exfilThreshold = cfg.Server.Exfiltration.MinThresholdBPS
	if exfilThreshold <= 0 {
		exfilThreshold = 1500
	}
	exfilMultiplier = cfg.Server.Exfiltration.AnomalyMultiplier
	if exfilMultiplier <= 0 {
		exfilMultiplier = 3.0
	}
	exfilPenaltyEnabled = cfg.Server.Exfiltration.PenaltyBox.Enabled
	exfilStrikeThreshold = cfg.Server.Exfiltration.PenaltyBox.StrikeThreshold
	if exfilStrikeThreshold <= 0 {
		exfilStrikeThreshold = 3
	}
	exfilBanMins = cfg.Server.Exfiltration.PenaltyBox.BanDurationMin
	if exfilBanMins <= 0 {
		exfilBanMins = 15
	}
	exfilBanDurationNanos = int64(exfilBanMins) * int64(time.Minute)

	exfilFastBans.init(exfilHashSeed, maxIPs)
	for i := range exfilShards {
		exfilShards[i] = &exfilShard{buckets: make(map[netip.Addr]*exfilBucket)}
	}
	hasExfiltration = true

	if logSystem {
		log.Printf("[EXFILTRATION] Active: Threshold %.0f BPS | Multiplier %.1fx | Action: %s",
			exfilThreshold, exfilMultiplier, cmp.Or(cfg.Server.Exfiltration.Action, "LOG"))
		if exfilPenaltyEnabled {
			log.Printf("[EXFILTRATION] Penalty Box Enabled: Blackholing offenders for %d mins after %d strikes.",
				exfilBanMins, exfilStrikeThreshold)
		}
	}

	startClientDefenseSweeper()
}

func AnalyzeExfiltration(addr netip.Addr, reqSize int) (allowed bool, isBanned bool, bps float64) {
	if !addr.IsValid() {
		return true, false, 0
	}
	if len(exfilExempt) > 0 && inPrefixes(addr, exfilExempt) {
		return true, false, 0
	}

	key := groupIPByPrefix(addr, exfilV4Bits, exfilV6Bits)
	if exfilFastBans.isBanned(key, "[EXFILTRATION] SECURITY: Silently dropping traffic from %s (IP is blackholed - Fast Path)") {
		return false, true, 0
	}

	shard := exfilShards[hashAddr(exfilHashSeed, key)&(rlShardCount-1)]
	now := time.Now().UnixNano()

	shard.Lock()
	defer shard.Unlock()

	b, exists := shard.buckets[key]
	if !exists {
		if len(shard.buckets) >= exfilMaxPerShard {
			evictSampledMap(shard.buckets, rlEvictSampleSize, func(eb *exfilBucket) (bool, int64) {
				return eb.isUnpunished(now), eb.lastUpdate
			})
		}
		shard.buckets[key] = &exfilBucket{lastUpdate: now, recentBytes: reqSize}
		return true, false, 0
	}

	if b.checkBan(exfilPenaltyEnabled, now, key, &exfilFastBans,
		"[EXFILTRATION] SECURITY: Silently dropping traffic from %s (IP is blackholed)",
		"[EXFILTRATION] SECURITY: Client/Subnet %s Penalty Box ban expired. Access restored.") {
		return false, true, 0
	}

	deltaNanos := now - b.lastUpdate
	if deltaNanos < 0 {
		b.lastUpdate, deltaNanos = now, 0
	} else if deltaNanos > exfilIdleResetNanos {
		if b.strikes > 0 {
			b.strikes--
		}
		b.recentBytes, b.lastUpdate = reqSize, now
		if reqSize < 32768 {
			return true, false, 0
		}
		deltaNanos = 0
	} else {
		b.recentBytes += reqSize
	}

	var currentBPS float64
	var anomalous bool
	evalBaseline := b.emaBps
	if evalBaseline == 0 {
		evalBaseline = exfilThreshold
	}

	if deltaNanos >= 1e9 {
		currentBPS = float64(b.recentBytes) / (float64(deltaNanos) / 1e9)
		if currentBPS > exfilThreshold && currentBPS > evalBaseline*exfilMultiplier {
			anomalous = true
		} else {
			if b.strikes > 0 {
				b.strikes--
			}
			if b.emaBps == 0 {
				b.emaBps = exfilThreshold
			} else {
				b.emaBps = max((0.2*currentBPS)+(0.8*b.emaBps), exfilThreshold*0.5)
			}
		}
		b.recentBytes, b.lastUpdate = 0, now
	} else {
		deltaSecs := max(float64(deltaNanos)/1e9, 0.001)
		currentBPS = float64(b.recentBytes) / deltaSecs
		if b.recentBytes >= 32768 {
			effMult := exfilMultiplier
			if deltaSecs < 0.25 {
				effMult *= 2.0
			} else if deltaSecs < 0.5 {
				effMult *= 1.5
			}
			if currentBPS > exfilThreshold && currentBPS > evalBaseline*effMult {
				anomalous = true
			}
		}
	}

	if !anomalous {
		return true, false, currentBPS
	}
	if b.lastStrike > 0 && now >= b.lastStrike && now-b.lastStrike < 1e9 {
		return false, false, currentBPS
	}
	b.strikes++
	b.lastStrike = now

	if exfilPenaltyEnabled && b.strikes >= exfilStrikeThreshold {
		b.triggerBan(key, now, exfilBanDurationNanos, &exfilFastBans,
			"[EXFILTRATION] SECURITY: Client/Subnet %s instantly blackholed for %d mins (Exfiltration Detected)", exfilBanMins)
		return false, true, currentBPS
	}

	return false, false, currentBPS
}
