/*
File:    cache_persistence.go
Version: 2.30.0 (Split)
Last Updated: 02-Dec-2026 10:30 CET
Description:
  Disk persistence for the sdproxy cache engine. Serializes and restores the
  live memory cache across router reboots with config-hash invalidation.

Changes:
  2.30.0 - [OPTIMIZE/CLEANUP] Bumped `cacheDiskVersion` to 5 for compacted
           `DNSCacheKey.Flags` layout, replaced nil-shard loops in `SaveCache`
           with `forEachShard`, and removed single-call memo wrapper methods.
  2.29.0 - [SECURITY/OPTIMIZE] Rejected malformed `<12B` packed records and
           orphaned `RouteIdx` entries, unified route-hash checks via `memo.hashFor`.
  2.28.0 - [OPTIMIZE/DEDUP] Replaced repetitive `sha256` writes and manual sort
           loops with `digestBuilder` and `slices.Sorted(maps.Keys(...))`.
  2.27.0 - [FIX/PERF] Distinguished `routeLocalTag` (`CacheLocalIdentity`) from
           `""` (`CacheSynthetic`).
  2.26.0 - [PERF/FIX] Precomputed shared digests once per pass via `routeHashMemo`.
  2.25.0 - [SECURITY/FIX] Included `IgnoreQnameLabels` in synthetic fingerprint.
  2.24.0 - [SECURITY/FIX] Included `CacheUpstreamNegative` in upstream fingerprint.
  2.23.0 - [SECURITY/FIX] Included `MinTTL`, `MaxTTL`, and `NegativeTTL`.
  2.22.0 - [FEAT/SECURITY] Included `RcodeTTL`, `RcodeMinTTL`, and `RcodeMaxTTL`.
  2.21.0 - [SECURITY/FIX] Included `ipVersionSupport` in route fingerprints.
*/

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const cacheDiskVersion uint8 = 5

type cacheDiskRecord struct {
	Version   uint8
	Key       DNSCacheKey
	Packed    []byte
	Expire    int64
	Stale     int64
	CachedAt  int64
	Route     string
	RouteHash string
	Hits      uint32
}

var saveCacheMu sync.Mutex

func digestBuilder(fn func(*strings.Builder)) string {
	var sb strings.Builder
	fn(&sb)
	return sha256ShortHex(sb.String())
}

func computeCompiledPolicyDigest() string {
	return digestBuilder(func(sb *strings.Builder) {
		if dpSnap := domainPolicySnap.Load(); dpSnap != nil && len(*dpSnap) > 0 {
			for _, k := range slices.Sorted(maps.Keys(*dpSnap)) {
				sb.WriteString(k)
				sb.WriteByte('=')
				sb.WriteString(strconv.Itoa((*dpSnap)[k]))
				sb.WriteByte(';')
			}
		}
		sb.WriteByte('|')
		if dpCIDRs := domainPolicyCIDRSnap.Load(); dpCIDRs != nil {
			for _, c := range *dpCIDRs {
				sb.WriteString(c.prefix.String())
				sb.WriteByte('=')
				sb.WriteString(strconv.Itoa(c.action))
				sb.WriteByte(';')
			}
		}
		sb.WriteByte('|')
		if dpRegexes := domainPolicyRegexSnap.Load(); dpRegexes != nil {
			for _, r := range *dpRegexes {
				sb.WriteString(r.raw)
				sb.WriteByte('=')
				sb.WriteString(strconv.Itoa(r.action))
				sb.WriteByte(';')
			}
		}
	})
}

func computeCompiledRRsDigest() string {
	if !hasRRs {
		return ""
	}
	return digestBuilder(func(sb *strings.Builder) {
		writeRec := func(rec spoofRecord) {
			sb.WriteString(rec.CNAME)
			sb.WriteByte('/')
			for _, ip := range rec.IPs {
				sb.WriteString(ip.String())
				sb.WriteByte(',')
			}
		}
		writeMap := func(m map[string]spoofRecord) {
			for _, k := range slices.Sorted(maps.Keys(m)) {
				sb.WriteString(k)
				sb.WriteByte('=')
				writeRec(m[k])
				sb.WriteByte(';')
			}
		}
		writeRegexes := func(rs []spoofRegexRecord) {
			for _, r := range rs {
				sb.WriteString(r.raw)
				sb.WriteByte('=')
				writeRec(r.rec)
				sb.WriteByte(';')
			}
		}

		writeMap(globalRRs)
		sb.WriteByte('|')
		writeRegexes(globalRRRegexes)
		sb.WriteByte('|')
		for _, g := range slices.Sorted(maps.Keys(groupRRs)) {
			sb.WriteString(g)
			sb.WriteByte(':')
			writeMap(groupRRs[g])
		}
		sb.WriteByte('|')
		for _, g := range slices.Sorted(maps.Keys(groupRRRegexes)) {
			sb.WriteString(g)
			sb.WriteByte(':')
			writeRegexes(groupRRRegexes[g])
		}
	})
}

func computeCustomRulesDigest() string {
	rules := GetRules()
	if len(rules) == 0 {
		return ""
	}
	return digestBuilder(func(sb *strings.Builder) {
		for _, r := range rules {
			if !r.Enabled {
				continue
			}
			sb.WriteString(r.Group)
			sb.WriteByte(':')
			sb.WriteString(r.Domain)
			sb.WriteByte('=')
			sb.WriteString(r.Action)
			sb.WriteByte(';')
		}
	})
}

func computeLocalIdentityDigest() string {
	if !cfg.Cache.CacheLocalIdentity {
		return ""
	}
	snap := identSnap.Load()
	if snap == nil {
		return ""
	}
	return digestBuilder(func(sb *strings.Builder) {
		for _, k := range slices.Sorted(maps.Keys(snap.nameToIPs)) {
			sb.WriteString(k)
			sb.WriteByte('=')
			for _, a := range snap.nameToIPs[k] {
				sb.WriteString(a.String())
				sb.WriteByte(',')
			}
			sb.WriteByte(';')
		}
		sb.WriteByte('|')
		for _, k := range slices.Sorted(maps.Keys(snap.arpaToNames)) {
			sb.WriteString(k)
			sb.WriteByte('=')
			for _, n := range snap.arpaToNames[k] {
				sb.WriteString(n)
				sb.WriteByte(',')
			}
			sb.WriteByte(';')
		}
	})
}

type routeHashMemo struct {
	routeHashes     map[string]string
	synthHashes     map[uint16]string
	localHashVal    string
	nameByIdx       map[uint16]string
	rtJSON          string
	localIdentHash  string
	policyCfgHash   string
	compiledPolHash string
	compiledRRsHash string
	customRulesHash string
}

func newRouteHashMemo() *routeHashMemo {
	rtBytes, _ := json.Marshal(struct {
		RP  map[uint16]int
		RPF map[string]string
	}{RP: rtypePolicy, RPF: cfg.RtypePolicyFiles})

	nameByIdx := make(map[uint16]string, len(routeIdxByName))
	for name, idx := range routeIdxByName {
		nameByIdx[idx] = name
	}

	m := &routeHashMemo{
		routeHashes:     make(map[string]string, len(routeIdxByName)+2),
		synthHashes:     make(map[uint16]string, len(routeIdxByName)+2),
		nameByIdx:       nameByIdx,
		rtJSON:          string(rtBytes),
		localIdentHash:  computeLocalIdentityDigest(),
		policyCfgHash:   computePolicyConfigHash(),
		compiledPolHash: computeCompiledPolicyDigest(),
		compiledRRsHash: computeCompiledRRsDigest(),
		customRulesHash: computeCustomRulesDigest(),
	}

	m.localHashVal = sha256ShortHex(fmt.Sprintf("local|ipv:%s|cli:%v:%s|sttl:%d|ttl:%d:%d:%d|rttl:%d:%d:%d|rrs:%s|cr:%s",
		ipVersionSupport, cfg.Cache.CacheLocalIdentity, m.localIdentHash, syntheticTTL,
		cfg.Cache.MinTTL, cfg.Cache.MaxTTL, cfg.Cache.NegativeTTL,
		cfg.Cache.RcodeTTL, cfg.Cache.RcodeMinTTL, cfg.Cache.RcodeMaxTTL,
		m.compiledRRsHash, m.customRulesHash,
	))
	for name, idx := range routeIdxByName {
		m.routeHashes[name] = m.computeUpstreamHash(name)
		m.synthHashes[idx] = m.computeSynthHash(idx)
	}
	return m
}

func (m *routeHashMemo) hashFor(route string, routeIdx uint16) string {
	switch route {
	case "":
		if h, ok := m.synthHashes[routeIdx]; ok {
			return h
		}
		h := m.computeSynthHash(routeIdx)
		m.synthHashes[routeIdx] = h
		return h
	case routeLocalTag:
		return m.localHashVal
	default:
		if h, ok := m.routeHashes[route]; ok {
			return h
		}
		h := m.computeUpstreamHash(route)
		m.routeHashes[route] = h
		return h
	}
}

func (m *routeHashMemo) computeSynthHash(routeIdx uint16) string {
	idxTarget := m.nameByIdx[routeIdx]
	var ignoreLabels bool
	if grp := effectiveUpstreamGroup(idxTarget); grp != nil {
		ignoreLabels = grp.IgnoreQnameLabels
	}

	return sha256ShortHex(fmt.Sprintf("synth:%s|ipv:%s|cs:%v|sttl:%d|ttl:%d:%d:%d|rttl:%d:%d:%d|boq:%v|qmin:%d|qmax:%d|igl:%v|act:%s|ips:%s|faaaa:%v|sptr:%v|fs:%s|pk:%s|rfc:%s:%v:%s|idn:%s:%v:%v:%v:%s:%s|rt:%s|dp:%s:%s|rrs:%s|cr:%s",
		idxTarget, ipVersionSupport, cfg.Cache.CacheSynthetic, syntheticTTL,
		cfg.Cache.MinTTL, cfg.Cache.MaxTTL, cfg.Cache.NegativeTTL,
		cfg.Cache.RcodeTTL, cfg.Cache.RcodeMinTTL, cfg.Cache.RcodeMaxTTL,
		cfg.Server.BlockObsoleteQtypes, cfg.Server.QnameMinLabels, cfg.Server.QnameMaxLabels,
		ignoreLabels, strings.ToUpper(strings.TrimSpace(cfg.Server.BlockAction)),
		strings.Join(cfg.Server.BlockIPs, ","), cfg.Server.FilterAAAA, cfg.Server.StrictPTR,
		cfg.Server.ForSale, cfg.Server.Parked,
		cfg.Server.RFCCompliance.Action, cfg.Server.RFCCompliance.Strict, strings.Join(cfg.Server.RFCCompliance.Checks, ","),
		cfg.Server.IDNHomograph.Action, cfg.Server.IDNHomograph.BlockAllIDN,
		boolOr(cfg.Server.IDNHomograph.MixedScript, true), boolOr(cfg.Server.IDNHomograph.ASCIILookalikes, true),
		strings.Join(cfg.Server.IDNHomograph.Protect, ","), strings.Join(cfg.Server.IDNHomograph.Exempt, ","),
		m.rtJSON, m.policyCfgHash, m.compiledPolHash, m.compiledRRsHash, m.customRulesHash,
	))
}

func (m *routeHashMemo) computeUpstreamHash(routeName string) string {
	ugc, hasGrp := cfg.Upstreams[routeName]
	b, _ := json.Marshal(struct {
		RouteName        string
		IPVersion        string
		Group            UpstreamGroupConfig
		HasGroup         bool
		Default          UpstreamGroupConfig
		GlobalDNS0x20    bool
		GlobalCookies    bool
		GlobalRequireAD  bool
		GlobalUpgradeH3  bool
		GlobalDoH3Thresh int
		GlobalUseECH     string
		GlobalHostECH    string
		GlobalSelection  string
		GlobalECS        ECSConfig
		PreCacheIPSort   bool
		MinTTL           int
		MaxTTL           int
		NegativeTTL      int
		RcodeTTL         int
		RcodeMinTTL      int
		RcodeMaxTTL      int
		CacheUpNeg       bool
	}{
		RouteName:        routeName,
		IPVersion:        ipVersionSupport,
		Group:            ugc,
		HasGroup:         hasGrp,
		Default:          cfg.Upstreams["default"],
		GlobalDNS0x20:    cfg.Server.DNS0x20,
		GlobalCookies:    cfg.Server.DNSCookies,
		GlobalRequireAD:  cfg.Server.RequireDNSSECAD,
		GlobalUpgradeH3:  cfg.Server.UpgradeDoH3,
		GlobalDoH3Thresh: cfg.Server.DoH3FallbackThreshold,
		GlobalUseECH:     cfg.Server.UseUpstreamECH,
		GlobalHostECH:    cfg.Server.HostnameECH,
		GlobalSelection:  cfg.Server.UpstreamSelection,
		GlobalECS:        cfg.Server.ECS,
		PreCacheIPSort:   cfg.Cache.AnswerSort == "ip-sort",
		MinTTL:           cfg.Cache.MinTTL,
		MaxTTL:           cfg.Cache.MaxTTL,
		NegativeTTL:      cfg.Cache.NegativeTTL,
		RcodeTTL:         cfg.Cache.RcodeTTL,
		RcodeMinTTL:      cfg.Cache.RcodeMinTTL,
		RcodeMaxTTL:      cfg.Cache.RcodeMaxTTL,
		CacheUpNeg:       cfg.Cache.CacheUpstreamNegative,
	})
	return sha256ShortHex(string(b))
}

func LoadCache() {
	if !cfg.Cache.Enabled || !cfg.Cache.Persist || cfg.Cache.PersistFile == "" {
		return
	}

	var records []cacheDiskRecord
	if err := loadGobInto(cfg.Cache.PersistFile, &records); err != nil {
		if (logCaching || logSystem) && !os.IsNotExist(err) {
			log.Printf("[CACHE] WARNING: cannot restore persistent cache: %v — file may be corrupt or from an older version", err)
		}
		return
	}

	now := time.Now().UnixNano()
	memo := newRouteHashMemo()
	loaded := 0

	for _, r := range records {
		if r.Version != cacheDiskVersion || r.RouteHash == "" || len(r.Packed) < minDNSHeaderBytes {
			continue
		}
		if now >= r.Stale && (!serveStaleInfinite || isSyntheticRoute(r.Route)) {
			continue
		}

		switch r.Route {
		case "":
			if !cfg.Cache.CacheSynthetic || (r.Key.RouteIdx != 0 && memo.nameByIdx[r.Key.RouteIdx] == "") {
				continue
			}
		case routeLocalTag:
			if !cfg.Cache.CacheLocalIdentity || (r.Key.RouteIdx != 0 && memo.nameByIdx[r.Key.RouteIdx] == "") {
				continue
			}
		default:
			if idx, ok := routeIdxByName[r.Route]; !ok || idx != r.Key.RouteIdx {
				continue
			}
		}
		if r.RouteHash != memo.hashFor(r.Route, r.Key.RouteIdx) {
			continue
		}

		ci := &cacheItem{
			expireNano:   r.Expire,
			staleNano:    r.Stale,
			cachedAtNano: r.CachedAt,
			routeName:    r.Route,
		}
		ci.hits.Store(r.Hits)
		packed := bytes.Clone(r.Packed)
		ci.packed.Store(&packed)

		storeItem(r.Key, ci)
		loaded++
	}

	if logCaching || logSystem {
		log.Printf("[CACHE] Restored %d active entries from persistent storage (%s)", loaded, cfg.Cache.PersistFile)
	}
}

func SaveCache() {
	if !cfg.Cache.Enabled || !cfg.Cache.Persist || cfg.Cache.PersistFile == "" {
		return
	}

	saveCacheMu.Lock()
	defer saveCacheMu.Unlock()

	now := time.Now().UnixNano()
	memo := newRouteHashMemo()

	totalEst := 0
	forEachShard(func(shard *cacheShard) {
		shard.RLock()
		totalEst += len(shard.items)
		shard.RUnlock()
	})

	var records []cacheDiskRecord
	if totalEst > 0 {
		records = make([]cacheDiskRecord, 0, totalEst)
	}

	forEachShard(func(shard *cacheShard) {
		shard.RLock()
		for k, v := range shard.items {
			if isEntryDead(v, now) {
				continue
			}
			if p := v.packed.Load(); p != nil {
				records = append(records, cacheDiskRecord{
					Version:   cacheDiskVersion,
					Key:       k,
					Packed:    *p,
					Expire:    v.expireNano,
					Stale:     v.staleNano,
					CachedAt:  v.cachedAtNano,
					Route:     v.routeName,
					RouteHash: memo.hashFor(v.routeName, k.RouteIdx),
					Hits:      v.hits.Load(),
				})
			}
		}
		shard.RUnlock()
		runtime.Gosched()
	})

	if len(records) == 0 {
		if err := os.Remove(cfg.Cache.PersistFile); err != nil && !os.IsNotExist(err) {
			_ = saveGob(cfg.Cache.PersistFile, []cacheDiskRecord{})
		} else if err == nil {
			syncDirForFile(cfg.Cache.PersistFile)
		}
		return
	}

	if err := saveGob(cfg.Cache.PersistFile, records); err != nil {
		if logCaching || logSystem {
			log.Printf("[CACHE] WARNING: failed to persist cache: %v", err)
		}
		return
	}

	if logCaching && !logSimple {
		log.Printf("[CACHE] Successfully persisted %d entries to disk", len(records))
	}
}
