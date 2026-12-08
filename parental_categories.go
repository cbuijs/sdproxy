/*
File:    parental_categories.go
Version: 3.6.0
Last Updated: 02-Dec-2026 15:13 CET
Description:
  Category data management, parent synthesis/deduplication, binary cache I/O,
  and hot-path domain/IP lookups for the sdproxy parental subsystem.

Changes:
  3.6.0  - [CONSOLIDATE/PERF] Merged `parental_consolidation.go` into
           `parental_categories.go` (retiring `parental_consolidation.go`),
           extracted interior literal `substr` pre-filters on compiled wildcards,
           fixed IPv6 hex-prefix matching and skipped `netip.ParseAddr` on
           digit-prefixed domains (`1password.com`) in `categoryOf`, scoped
           legacy wildcard cache fallback strictly to `activeCategoryNames()`,
           and filtered public/shared-hosting parents prior to `votes` map allocs.
  3.5.0  - [FIX/PERF] Moved `minLabels` and `maxLabels` into `categoryData` and
           switched `catMap` to `atomic.Pointer[categoryData]`.
  3.4.0  - [OPTIMIZE/DEDUP] Deduplicated IP/CIDR lookup inside `categoryOf`,
           wired `addrMatchesIPVersion`, and simplified `loadCatCache`.
  3.3.0  - [SECURITY/FIX] Enforced `cfg.Server.FilterIPs` and `ipVersionSupport`
           when restoring `data.IPs` and `data.CIDRs` in `loadCatCache`.
  3.2.0  - [FIX] Enabled cache warning and parse error logs when `logSystem` or
           `logParental` is active.
  3.1.0  - [FIX] Switched `loadCatCache` to `loadGobInto` and `catMapHolder`.
  3.0.0  - [TIER 2] Binary cache load/save moved onto shared gob helpers.
  2.12.0 - [LOGGING/FIX] `.bin` decode errors bound to `logParental`.
  2.11.0 - [PERF] Persistent cache migrated from JSON to gob.
*/

package main

import (
	"cmp"
	"encoding/json"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

type wildcardCatEntry struct {
	Pattern string `json:"pattern"`
	Cat     string `json:"cat"`
}

type compiledWildcard struct {
	pattern    string
	cat        string
	minLen     int
	literalLen int
	prefix     string
	suffix     string
	substr     string
}

type cidrCatEntry struct {
	prefix netip.Prefix
	cat    string
}

type categoryData struct {
	apex             map[string]string
	compiledPatterns []compiledWildcard
	ips              map[netip.Addr]string
	cidrs            []cidrCatEntry
	minLabels        int
	maxLabels        int
}

var catMap atomic.Pointer[categoryData]

func activeCategoryNames() []string {
	needed := make(map[string]bool)
	for _, grp := range cfg.Groups {
		for key := range grp.Budget {
			if key != "total" {
				needed[key] = true
			}
		}
	}
	names := make([]string, 0, len(needed))
	for cat := range cfg.Parental.Categories {
		if needed[cat] {
			names = append(names, cat)
		}
	}
	slices.Sort(names)
	return names
}

func isWildcard(s string) bool {
	return strings.ContainsAny(s, "*?")
}

func matchGlob(p, s string) bool {
	starP, starS := -1, 0
	pi, si := 0, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			starP, starS = pi, si
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case starP >= 0:
			starS++
			si = starS
			pi = starP + 1
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func longestInteriorLiteral(p, prefix, suffix string) string {
	bestLen := max(len(prefix), len(suffix))
	var best string
	start := 0
	for i := 0; i <= len(p); i++ {
		if i == len(p) || p[i] == '*' || p[i] == '?' {
			if seg := p[start:i]; len(seg) > bestLen {
				best, bestLen = seg, len(seg)
			}
			start = i + 1
		}
	}
	return best
}

func CompileWildcards(raw []wildcardCatEntry) []compiledWildcard {
	compiled := make([]compiledWildcard, len(raw))
	for i, r := range raw {
		stars := strings.Count(r.Pattern, "*")
		qs := strings.Count(r.Pattern, "?")

		cw := compiledWildcard{
			pattern:    r.Pattern,
			cat:        r.Cat,
			minLen:     len(r.Pattern) - stars,
			literalLen: len(r.Pattern) - stars - qs,
		}

		if firstWild := strings.IndexAny(r.Pattern, "*?"); firstWild < 0 {
			cw.prefix, cw.suffix = r.Pattern, r.Pattern
		} else {
			cw.prefix = r.Pattern[:firstWild]
			cw.suffix = r.Pattern[strings.LastIndexAny(r.Pattern, "*?")+1:]
			cw.substr = longestInteriorLiteral(r.Pattern, cw.prefix, cw.suffix)
		}
		compiled[i] = cw
	}

	slices.SortFunc(compiled, func(a, b compiledWildcard) int {
		if c := cmp.Compare(b.literalLen, a.literalLen); c != 0 {
			return c
		}
		return strings.Compare(a.pattern, b.pattern)
	})
	return compiled
}

func storeCategoryData(apex map[string]string, patterns []wildcardCatEntry, ips map[netip.Addr]string, cidrs []cidrCatEntry) {
	if len(cidrs) > 1 {
		slices.SortFunc(cidrs, func(a, b cidrCatEntry) int {
			if c := cmp.Compare(b.prefix.Bits(), a.prefix.Bits()); c != 0 {
				return c
			}
			return a.prefix.Addr().Compare(b.prefix.Addr())
		})
	}

	minL, maxL := 1, 128
	if len(apex) > 0 {
		minL, maxL = 128, 1
		for k := range apex {
			n := countDomainLabels(k)
			minL, maxL = min(minL, n), max(maxL, n)
		}
	}

	catMap.Store(&categoryData{
		apex:             apex,
		compiledPatterns: CompileWildcards(patterns),
		ips:              ips,
		cidrs:            cidrs,
		minLabels:        minL,
		maxLabels:        maxL,
	})
	catMapInitialized.Store(true)

	if len(apex) > 0 && logParental {
		log.Printf("[PARENTAL] Category walk bounds: [%d..%d] labels (%d apex entries)",
			minL, maxL, len(apex))
	}
}

func looksLikeIPLiteral(s string) bool {
	n := len(s)
	if n < 2 {
		return false
	}
	if s[0] >= '0' && s[0] <= '9' && s[n-1] >= '0' && s[n-1] <= '9' {
		return true
	}
	return strings.IndexByte(s, ':') >= 0
}

func categoryOf(qname string, targetAddr netip.Addr) (string, string) {
	data := catMap.Load()
	if data == nil {
		return "", ""
	}

	hasIPs := len(data.ips) > 0 || len(data.cidrs) > 0
	lookupIP := func(ip netip.Addr) (string, string) {
		ip = ip.Unmap()
		if cat, ok := data.ips[ip]; ok {
			return cat, ip.String()
		}
		for _, c := range data.cidrs {
			if c.prefix.Contains(ip) {
				return c.cat, c.prefix.String()
			}
		}
		return "", ""
	}

	if targetAddr.IsValid() {
		if hasIPs {
			if cat, match := lookupIP(targetAddr); cat != "" {
				return cat, match
			}
		}
		if qname == "" {
			return "", ""
		}
	} else if qname == "" {
		return "", ""
	}

	if looksLikeIPLiteral(qname) {
		if ip, err := netip.ParseAddr(qname); err == nil {
			if hasIPs && !targetAddr.IsValid() {
				return lookupIP(ip)
			}
			return "", ""
		}
	}

	for _, e := range data.compiledPatterns {
		if len(qname) < e.minLen ||
			!strings.HasPrefix(qname, e.prefix) ||
			!strings.HasSuffix(qname, e.suffix) ||
			(e.substr != "" && !strings.Contains(qname, e.substr)) {
			continue
		}
		if matchGlob(e.pattern, qname) {
			return e.cat, e.pattern
		}
	}

	if len(data.apex) == 0 {
		return "", ""
	}

	labels := countDomainLabels(qname)
	ceiling := min(data.maxLabels, labels)
	search := qname
	for labels > ceiling {
		idx := strings.IndexByte(search, '.')
		if idx < 0 {
			break
		}
		search = search[idx+1:]
		labels--
	}
	floor := data.minLabels
	for {
		if cat, ok := data.apex[search]; ok {
			return cat, search
		}
		idx := strings.IndexByte(search, '.')
		if idx < 0 || labels <= floor {
			break
		}
		search = search[idx+1:]
		labels--
	}
	return "", ""
}

// ---------------------------------------------------------------------------
// Parent Consolidation & Redundant Subdomain Deduplication
// ---------------------------------------------------------------------------

func consolidateParentDomains(apex map[string]string, threshold, homogeneityPct int) int {
	if threshold <= 0 {
		return 0
	}
	if homogeneityPct <= 0 || homogeneityPct > 100 {
		homogeneityPct = 90
	}

	total := 0
	votes := make(map[string]map[string]int)

	for {
		clear(votes)
		yieldCounter := 0
		for d, cat := range apex {
			if yieldCounter++; yieldCounter%10000 == 0 {
				time.Sleep(time.Millisecond)
			}
			_, parent, ok := strings.Cut(d, ".")
			if !ok || strings.IndexByte(parent, '.') < 0 {
				continue
			}
			if _, exists := apex[parent]; exists {
				continue
			}
			m := votes[parent]
			if m == nil {
				if isPublicSuffix(parent) || isSharedHostingDomain(parent) {
					continue
				}
				m = make(map[string]int, 2)
				votes[parent] = m
			}
			m[cat]++
		}

		added := 0
		for parent, catCounts := range votes {
			childCount, winCat, winCount := 0, "", 0
			for cat, n := range catCounts {
				childCount += n
				if n > winCount {
					winCat, winCount = cat, n
				}
			}
			if childCount >= threshold && winCount*100/childCount >= homogeneityPct {
				apex[parent] = winCat
				added++
			}
		}
		if added == 0 {
			break
		}
		total += added
	}
	return total
}

func dedupeApex(apex map[string]string) int {
	removed, yieldCounter := 0, 0
	for k, cat := range apex {
		if yieldCounter++; yieldCounter%10000 == 0 {
			time.Sleep(time.Millisecond)
		}
		for search := k; ; {
			_, rest, ok := strings.Cut(search, ".")
			if !ok {
				break
			}
			search = rest
			if parentCat, parentExists := apex[search]; parentExists {
				if parentCat == cat {
					delete(apex, k)
					removed++
				}
				break
			}
		}
	}
	return removed
}

// ---------------------------------------------------------------------------
// Persistent Category Cache I/O
// ---------------------------------------------------------------------------

type catCacheData struct {
	Apex     map[string]string  `json:"apex"`
	Patterns []wildcardCatEntry `json:"patterns"`
	IPs      map[string]string  `json:"ips"`
	CIDRs    []cidrCatEntryStr  `json:"cidrs"`
}

type cidrCatEntryStr struct {
	Prefix string `json:"prefix"`
	Cat    string `json:"cat"`
}

func catBinPath() string {
	return filepath.Join(snapshotDir(), "parental-catcache.bin")
}

func loadCatCache() {
	var data catCacheData
	loadedBin := false

	if err := loadGobInto(catBinPath(), &data); err == nil {
		loadedBin = true
	} else if (logParental || logSystem) && !os.IsNotExist(err) {
		log.Printf("[PARENTAL] WARNING: binary cache unusable: %v — may be corrupt or from an older version", err)
	}

	if !loadedBin {
		b, err := os.ReadFile(filepath.Join(snapshotDir(), catCacheFile))
		if err != nil {
			return
		}
		if err := json.Unmarshal(b, &data); err != nil {
			var apex map[string]string
			if err := json.Unmarshal(b, &apex); err != nil {
				if logParental || logSystem {
					log.Printf("[PARENTAL] WARNING: Cat-cache parse error: %v", err)
				}
				return
			}
			data.Apex = apex
		}
	}

	patterns := data.Patterns
	if !loadedBin && len(patterns) == 0 {
		for _, cat := range activeCategoryNames() {
			for _, d := range cfg.Parental.Categories[cat].Add {
				if d = lowerTrimDot(d); isWildcard(d) {
					patterns = append(patterns, wildcardCatEntry{Pattern: d, Cat: cat})
				}
			}
		}
	}

	ips := make(map[netip.Addr]string)
	var cidrs []cidrCatEntry
	if cfg.Server.FilterIPs {
		for k, v := range data.IPs {
			if ip, err := netip.ParseAddr(k); err == nil && addrMatchesIPVersion(ip) {
				ips[ip.Unmap()] = v
			}
		}
		for _, c := range data.CIDRs {
			if prefix, err := ParsePrefixUnmapped(c.Prefix); err == nil && addrMatchesIPVersion(prefix.Addr()) {
				cidrs = append(cidrs, cidrCatEntry{prefix: prefix.Masked(), cat: c.Cat})
			}
		}
	}

	storeCategoryData(data.Apex, patterns, ips, cidrs)

	if logParental {
		src := "JSON"
		if loadedBin {
			src = "Binary"
		}
		log.Printf("[PARENTAL] %s category cache loaded: %d apex, %d patterns, %d IPs, %d CIDRs",
			src, len(data.Apex), len(patterns), len(ips), len(cidrs))
	}
}

func saveCatCache(apex map[string]string, patterns []wildcardCatEntry, ips map[netip.Addr]string, cidrs []cidrCatEntry) {
	data := catCacheData{
		Apex:     apex,
		Patterns: patterns,
		IPs:      make(map[string]string, len(ips)),
		CIDRs:    make([]cidrCatEntryStr, len(cidrs)),
	}
	for k, v := range ips {
		data.IPs[k.String()] = v
	}
	for i, c := range cidrs {
		data.CIDRs[i] = cidrCatEntryStr{Prefix: c.prefix.String(), Cat: c.cat}
	}

	if err := saveGob(catBinPath(), data); err != nil {
		if logParental || logSystem {
			log.Printf("[PARENTAL] WARNING: failed to write category cache: %v", err)
		}
		return
	}
	_ = os.Remove(filepath.Join(snapshotDir(), catCacheFile))
}
