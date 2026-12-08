/*
File:    parental_loader.go
Version: 2.8.0
Last Updated: 02-Dec-2026 15:13 CET
Description:
  Category list fetching, local/remote DOMAIN/HOSTS/AdBlock parsing, and
  compilation for the sdproxy parental subsystem.

Changes:
  2.8.0  - [CONSOLIDATE/PERF] Merged `parental_parser.go` into `parental_loader.go`
           (retiring `parental_parser.go`), eliminated `strings.Fields` slice
           allocations on HOSTS lines via zero-alloc `nextField`, deduplicated
           `newCIDRs` via `map[netip.Prefix]string` (making CIDR `Remove` O(1)),
           and replaced `delayedCacheLoad` state with on-demand `urlData` loading.
  2.7.0  - [FIX/OPTIMIZE] Serialized `loadAllCategoryLists` with `catLoadMu` and
           included `activeCats` and `FilterIPs` in `computeConfigHash`.
  2.6.0  - [OPTIMIZE/DEDUP] Wired `loadJSONFile`, `saveJSONAtomic`,
           `sha256ShortHex`, `newCondGetRequest`, `writeLinesAtomic`, and
           `addrMatchesIPVersion`.
  2.5.0  - [CLEANUP] Moved `isSourceURL` here from `parental_parser.go`.
  2.4.0  - [FIX] Enabled error and warning logs when `logSystem` or `logParental`
           is active.
  2.3.0  - [SECURITY/FIX] Checked `sc.Err()` in `loadURLCache` and removed dead
           `cidrsCount` helper.
  2.2.0  - [SECURITY/FIX] Saved `parental-catmeta.json` on `304 Not Modified`
           and cleared stale `HTTPMeta` entries when local cache is missing.
  2.1.0  - [SECURITY/FIX] Aborted saving partial blocklists when `scanErr != nil`.
  2.0.0  - [TIER 2] Meta and URL cache writes moved onto shared atomic helpers.
*/

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	catCacheFile = "parental-catcache.json"
	catMetaFile  = "parental-catmeta.json"

	catMaxListBytes = 50 * 1024 * 1024
	catFreshnessTTL = 3 * 3600
)

type catListHeaders struct {
	LastModified string `json:"last_modified"`
	ETag         string `json:"etag"`
	LastFetch    int64  `json:"last_fetch"`
}

type catMetaState struct {
	ConfigHash string                    `json:"config_hash"`
	HTTPMeta   map[string]catListHeaders `json:"http_meta"`
	FileMeta   map[string]int64          `json:"file_meta"`
}

var catLoadMu sync.Mutex

var catHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       getHardenedTLSConfig(),
	},
}

func isSourceURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// ---------------------------------------------------------------------------
// List Line Parsing (DOMAIN, HOSTS, AdBlock) — merged from parental_parser.go
// ---------------------------------------------------------------------------

var serviceLabels = map[string]struct{}{
	"www": {}, "www2": {}, "www3": {}, "web": {},
	"cdn": {}, "static": {}, "assets": {}, "media": {}, "img": {}, "images": {},
	"api": {}, "app": {}, "apps": {},
	"mail": {}, "smtp": {}, "pop": {}, "pop3": {}, "imap": {}, "mx": {},
	"ftp": {}, "sftp": {},
	"vpn": {}, "proxy": {}, "gate": {},
	"ns": {}, "ns1": {}, "ns2": {}, "ns3": {}, "ns4": {},
	"download": {}, "downloads": {}, "update": {}, "updates": {},
	"secure": {}, "ssl": {},
	"dev": {}, "staging": {}, "stage": {}, "test": {}, "beta": {}, "alpha": {},
	"blog": {}, "shop": {}, "store": {}, "portal": {},
}

func stripServiceLabel(d string) (string, bool) {
	label, rest, ok := strings.Cut(d, ".")
	if !ok || rest == "" || isPublicSuffix(rest) {
		return "", false
	}
	if len(label) == 1 {
		return rest, true
	}
	_, found := serviceLabels[label]
	return rest, found
}

func isIPOrCIDR(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	_, err := netip.ParsePrefix(s)
	return err == nil
}

func isPseudoHost(s string) bool {
	switch s {
	case "localhost", "local", "broadcasthost",
		"ip6-localhost", "ip6-loopback", "ip6-localnet",
		"ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
		"ip6-allhosts", "0.0.0.0", "::", "127.0.0.1", "::1":
		return true
	}
	return false
}

func nextField(s string) (tok, rest string) {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	s = s[i:]
	if s == "" {
		return "", ""
	}
	j := 0
	for j < len(s) && s[j] != ' ' && s[j] != '\t' {
		j++
	}
	return s[:j], s[j:]
}

func emitCategoryLine(line string, emit func(entry string, isAddr bool)) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' || line[0] == '!' || strings.HasPrefix(line, "@@||") {
		return
	}

	if strings.HasPrefix(line, "||") {
		d, _, _ := strings.Cut(line[2:], "^")
		d = strings.TrimPrefix(d, "*.")
		if strings.ContainsAny(d, "/*? \t[]") {
			return
		}
		d = lowerTrimDot(d)
		if d != "" && !isPseudoHost(d) && !isIPOrCIDR(d) {
			emit(d, false)
		}
		return
	}

	cleanLine, _, _ := strings.Cut(line, "#")
	cleanLine = strings.TrimSpace(cleanLine)
	if cleanLine == "" {
		return
	}

	if strings.IndexAny(cleanLine, " \t") >= 0 {
		ipTok, rest := nextField(cleanLine)
		if rest == "" {
			return
		}
		if _, err := netip.ParseAddr(ipTok); err != nil {
			return
		}
		for rest != "" {
			var f string
			f, rest = nextField(rest)
			if f == "" || strings.ContainsAny(f, "[]") {
				continue
			}
			f = lowerTrimDot(f)
			if f != "" && !isPseudoHost(f) && !isIPOrCIDR(f) {
				emit(f, false)
			}
		}
		return
	}

	if strings.ContainsAny(cleanLine, "[]") {
		return
	}
	d := lowerTrimDot(cleanLine)
	if d == "" || isPseudoHost(d) {
		return
	}

	if looksLikeIPLiteral(d) || strings.IndexByte(d, '/') >= 0 {
		if addr, err := netip.ParseAddr(d); err == nil {
			if addrMatchesIPVersion(addr) {
				if addr.Is4In6() {
					d = addr.Unmap().String()
				}
				emit(d, true)
			}
			return
		}
		if prefix, err := ParsePrefixUnmapped(d); err == nil {
			if addrMatchesIPVersion(prefix.Addr()) {
				emit(d, true)
			}
			return
		}
	}

	emit(d, false)
}

func parseSourceBody(r io.Reader) ([]string, int, error) {
	var lines []string
	eTLDs := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)

	for sc.Scan() {
		emitCategoryLine(sc.Text(), func(d string, isAddr bool) {
			if !isAddr && isPublicSuffix(d) {
				eTLDs++
			}
			lines = append(lines, d)
		})
	}
	return lines, eTLDs, sc.Err()
}

func parseLocalFile(path string) ([]string, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	return parseSourceBody(f)
}

// ---------------------------------------------------------------------------
// Metadata & Raw URL Cache Persistence
// ---------------------------------------------------------------------------

func loadCategoryMeta() catMetaState {
	var meta catMetaState
	_ = loadJSONFile(filepath.Join(snapshotDir(), catMetaFile), &meta)
	if meta.HTTPMeta == nil {
		meta.HTTPMeta = make(map[string]catListHeaders)
	}
	if meta.FileMeta == nil {
		meta.FileMeta = make(map[string]int64)
	}
	return meta
}

func saveCategoryMeta(meta catMetaState) {
	path := filepath.Join(snapshotDir(), catMetaFile)
	if err := saveJSONAtomic(path, meta); err != nil && (logParental || logSystem) {
		log.Printf("[PARENTAL] WARNING: failed to persist category meta: %v", err)
	}
}

func computeConfigHash(activeCats []string) string {
	b, _ := json.Marshal(struct {
		ActiveCats   []string
		Categories   map[string]CategoryConfig
		Consol       *bool
		SynthParents *bool
		RemoveSub    *bool
		StripLabels  *bool
		ParentThresh int
		HomogPct     int
		FilterIPs    bool
		IPVersion    string
	}{
		ActiveCats:   activeCats,
		Categories:   cfg.Parental.Categories,
		Consol:       cfg.Parental.Consolidation,
		SynthParents: cfg.Parental.SynthesiseParents,
		RemoveSub:    cfg.Parental.RemoveRedundantSubdomains,
		StripLabels:  cfg.Parental.StripServiceLabels,
		ParentThresh: cfg.Parental.ParentConsolidationThreshold,
		HomogPct:     cfg.Parental.ConsolidationHomogeneityPct,
		FilterIPs:    cfg.Server.FilterIPs,
		IPVersion:    ipVersionSupport,
	})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func getURLCachePath(url string) string {
	return filepath.Join(snapshotDir(), "src-"+sha256ShortHex(url)+".txt")
}

func loadURLCache(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)

	for sc.Scan() {
		if txt := strings.TrimSpace(sc.Text()); txt != "" {
			lines = append(lines, txt)
		}
	}
	if err := sc.Err(); err != nil {
		if logParental || logSystem {
			log.Printf("[PARENTAL] WARNING: error reading local URL cache %s: %v", filepath.Base(path), err)
		}
		return nil
	}
	return lines
}

func saveURLCache(path string, lines []string) {
	if err := writeLinesAtomic(path, lines); err != nil && (logParental || logSystem) {
		log.Printf("[PARENTAL] WARNING: failed to write list cache %s: %v", filepath.Base(path), err)
	}
}

// ---------------------------------------------------------------------------
// Category List Loader & Compiler
// ---------------------------------------------------------------------------

func loadAllCategoryLists(force bool) {
	catLoadMu.Lock()
	defer catLoadMu.Unlock()

	catNames := activeCategoryNames()
	meta := loadCategoryMeta()
	needsRebuild, metaDirty := false, false

	if force {
		if logParental {
			log.Printf("[PARENTAL] Force-refresh enabled. Bypassing metadata caches.")
		}
		needsRebuild, metaDirty = true, true
		meta.HTTPMeta = make(map[string]catListHeaders)
		meta.FileMeta = make(map[string]int64)
	}

	if currentHash := computeConfigHash(catNames); meta.ConfigHash != currentHash {
		needsRebuild, metaDirty = true, true
		meta.ConfigHash = currentHash
		if !force && logParental {
			log.Printf("[PARENTAL] Category configuration changed, full rebuild triggered")
		}
	}

	if data := catMap.Load(); data == nil || (len(catNames) > 0 && len(data.apex) == 0 && len(data.compiledPatterns) == 0 && len(data.ips) == 0 && len(data.cidrs) == 0) {
		needsRebuild = true
		if !force && logParental {
			log.Printf("[PARENTAL] In-memory category cache missing, full rebuild triggered")
		}
	}

	activeURLs := make(map[string]bool)
	urlData := make(map[string][]string)
	currentFileMeta := make(map[string]int64)

	for _, cat := range catNames {
		for _, src := range cfg.Parental.Categories[cat].ListURLs {
			if !isSourceURL(src) {
				if info, err := os.Stat(src); err == nil {
					mtime := info.ModTime().UnixNano()
					currentFileMeta[src] = mtime
					if meta.FileMeta[src] != mtime {
						needsRebuild = true
					}
				} else if _, ok := meta.FileMeta[src]; ok {
					needsRebuild = true
				}
			}
		}
	}

	logFallback := func(cat, cachePath string, hasCacheFile bool, detail, noCacheLevel string) {
		if !(logParental || logSystem) {
			return
		}
		if !hasCacheFile {
			log.Printf("[PARENTAL] Category %q: %s — %s", cat, noCacheLevel, detail)
			return
		}
		log.Printf("[PARENTAL] Category %q: WARNING — %s — falling back to local cache (%s)",
			cat, detail, filepath.Base(cachePath))
	}

	nowUnix := time.Now().Unix()

	for _, cat := range catNames {
		for _, src := range cfg.Parental.Categories[cat].ListURLs {
			if !isSourceURL(src) || activeURLs[src] {
				continue
			}
			activeURLs[src] = true

			cachePath := getURLCachePath(src)
			_, statErr := os.Stat(cachePath)
			hasCacheFile := statErr == nil

			var m catListHeaders
			var hasMeta bool
			if !force {
				m, hasMeta = meta.HTTPMeta[src]
				if hasMeta && !hasCacheFile {
					delete(meta.HTTPMeta, src)
					hasMeta = false
					needsRebuild, metaDirty = true, true
				}
			}

			if !force && hasCacheFile && hasMeta && (nowUnix-m.LastFetch) < catFreshnessTTL {
				if logParental {
					log.Printf("[PARENTAL] Category %q: fresh in cache (<3h) for %s (%s)", cat, src, filepath.Base(cachePath))
				}
				continue
			}

			if logParental {
				log.Printf("[PARENTAL] Category %q: Checking/Fetching remote source: %s", cat, src)
			}
			if !hasCacheFile {
				needsRebuild = true
			}

			req, err := newCondGetRequest(src, hasCacheFile, hasMeta, force, m)
			if err != nil {
				if logParental || logSystem {
					log.Printf("[PARENTAL] Category %q: ERROR — request build error %s: %v", cat, src, err)
				}
				continue
			}

			resp, err := catHTTPClient.Do(req)
			if err != nil {
				logFallback(cat, cachePath, hasCacheFile, fmt.Sprintf("list fetch error %s: %v", src, err), "ERROR")
				continue
			}

			switch resp.StatusCode {
			case http.StatusNotModified:
				_ = resp.Body.Close()
				m.LastFetch = nowUnix
				meta.HTTPMeta[src] = m
				metaDirty = true
				if hasCacheFile && logParental {
					log.Printf("[PARENTAL] Category %q: not modified (304) for %s (%s)", cat, src, filepath.Base(cachePath))
				}

			case http.StatusOK:
				limitReader := io.LimitReader(resp.Body, catMaxListBytes+1).(*io.LimitedReader)
				lines, eTLDs, scanErr := parseSourceBody(limitReader)
				if scanErr == nil && limitReader.N == 0 {
					scanErr = fmt.Errorf("payload exceeded %dMB safety limit", catMaxListBytes/(1024*1024))
				}
				_ = resp.Body.Close()

				if scanErr != nil {
					logFallback(cat, cachePath, hasCacheFile, fmt.Sprintf("aborting update from %s: %v", src, scanErr), "ERROR")
					continue
				}

				needsRebuild = true
				saveURLCache(cachePath, lines)
				urlData[src] = lines
				meta.HTTPMeta[src] = catListHeaders{
					LastModified: resp.Header.Get("Last-Modified"),
					ETag:         resp.Header.Get("ETag"),
					LastFetch:    nowUnix,
				}
				metaDirty = true

				if eTLDs > 0 && (logParental || logSystem) {
					log.Printf("[PARENTAL] Category %q: WARNING — loaded %d eTLD/bare-TLD entries from %s", cat, eTLDs, src)
				}
				if logParental {
					log.Printf("[PARENTAL] Category %q: fetched %d entries from %s — saved to cache (%s)",
						cat, len(lines), src, filepath.Base(cachePath))
				}

			default:
				status := resp.StatusCode
				_ = resp.Body.Close()
				logFallback(cat, cachePath, hasCacheFile, fmt.Sprintf("HTTP %d for %s", status, src), "WARNING")
			}
		}
	}

	for url := range meta.HTTPMeta {
		if !activeURLs[url] {
			delete(meta.HTTPMeta, url)
			_ = os.Remove(getURLCachePath(url))
			needsRebuild, metaDirty = true, true
			if logParental {
				log.Printf("[PARENTAL] Garbage collected stale cache for removed URL: %s", url)
			}
		}
	}
	for file := range meta.FileMeta {
		if _, exists := currentFileMeta[file]; !exists {
			delete(meta.FileMeta, file)
			needsRebuild, metaDirty = true, true
		}
	}

	if !needsRebuild {
		if metaDirty {
			saveCategoryMeta(meta)
		}
		if logParental {
			log.Printf("[PARENTAL] All lists and configs up to date. Processing skipped.")
		}
		catMapInitialized.Store(true)
		return
	}

	meta.FileMeta = currentFileMeta
	saveCategoryMeta(meta)

	newApex := make(map[string]string, 4096)
	var newPatterns []wildcardCatEntry
	newIPs := make(map[netip.Addr]string)
	cidrMap := make(map[netip.Prefix]string)

	doStrip := boolOr(cfg.Parental.StripServiceLabels, false)
	localFileData := make(map[string][]string)

	for _, cat := range catNames {
		cc := cfg.Parental.Categories[cat]
		discardedIPs := 0

		ingestIPOrCIDR := func(d string, overwrite bool) bool {
			if !looksLikeIPLiteral(d) && strings.IndexByte(d, '/') < 0 {
				return false
			}
			if ip, err := netip.ParseAddr(d); err == nil {
				if !cfg.Server.FilterIPs {
					discardedIPs++
					return true
				}
				unmapped := ip.Unmap()
				if addrMatchesIPVersion(unmapped) {
					if overwrite {
						newIPs[unmapped] = cat
					} else if _, exists := newIPs[unmapped]; !exists {
						newIPs[unmapped] = cat
					}
				}
				return true
			}
			if prefix, err := ParsePrefixUnmapped(d); err == nil {
				if !cfg.Server.FilterIPs {
					discardedIPs++
					return true
				}
				if addrMatchesIPVersion(prefix.Addr()) {
					masked := prefix.Masked()
					if overwrite {
						cidrMap[masked] = cat
					} else if _, exists := cidrMap[masked]; !exists {
						cidrMap[masked] = cat
					}
				}
				return true
			}
			return false
		}

		for i, d := range cc.Add {
			if (i+1)%5000 == 0 {
				time.Sleep(time.Millisecond)
			}
			d = lowerTrimDot(d)
			if d == "" || ingestIPOrCIDR(d, true) {
				continue
			}
			if isWildcard(d) {
				newPatterns = append(newPatterns, wildcardCatEntry{Pattern: d, Cat: cat})
				continue
			}
			if isPublicSuffix(d) && (logParental || logSystem) {
				log.Printf("[PARENTAL] Category %q: WARNING — manual 'add:' entry includes eTLD/bare-TLD %q", cat, d)
			}
			if doStrip {
				if stripped, ok := stripServiceLabel(d); ok {
					if logParental {
						log.Printf("[PARENTAL] Category %q: stripped service label %q → %q (add: entry)", cat, d, stripped)
					}
					d = stripped
				}
			}
			newApex[d] = cat
		}

		for _, src := range cc.ListURLs {
			var lines []string
			if isSourceURL(src) {
				var ok bool
				if lines, ok = urlData[src]; !ok {
					cPath := getURLCachePath(src)
					lines = loadURLCache(cPath)
					urlData[src] = lines
					if logParental && len(lines) > 0 {
						log.Printf("[PARENTAL] Category %q: loaded %d entries from local cache (%s) for %s",
							cat, len(lines), filepath.Base(cPath), src)
					}
				}
			} else if cachedLines, ok := localFileData[src]; ok {
				lines = cachedLines
			} else {
				if logParental {
					log.Printf("[PARENTAL] Category %q: Loading local file source: %s", cat, src)
				}
				fLines, eTLDs, err := parseLocalFile(src)
				if err != nil && len(fLines) == 0 {
					if logParental || logSystem {
						log.Printf("[PARENTAL] Category %q: ERROR — Failed to parse local file %s: %v", cat, src, err)
					}
					continue
				}
				if err != nil && (logParental || logSystem) {
					log.Printf("[PARENTAL] Category %q: WARNING — partial scanner error reading local file %s: %v", cat, src, err)
				}
				if eTLDs > 0 && (logParental || logSystem) {
					log.Printf("[PARENTAL] Category %q: WARNING — loaded %d eTLD/bare-TLD entries from %s (override with 'remove:' if unintended)", cat, eTLDs, src)
				}
				lines = fLines
				localFileData[src] = lines
				if logParental {
					log.Printf("[PARENTAL] Category %q: Fetched %d entries from local file: %s", cat, len(lines), src)
				}
			}

			for i, d := range lines {
				if (i+1)%5000 == 0 {
					time.Sleep(time.Millisecond)
				}
				if ingestIPOrCIDR(d, false) {
					continue
				}
				if doStrip {
					if stripped, ok := stripServiceLabel(d); ok {
						if logParental {
							log.Printf("[PARENTAL] Category %q: stripped service label %q → %q", cat, d, stripped)
						}
						d = stripped
					}
				}
				if _, exists := newApex[d]; !exists {
					newApex[d] = cat
				}
			}
		}

		for i, d := range cc.Remove {
			if (i+1)%5000 == 0 {
				time.Sleep(time.Millisecond)
			}
			d = lowerTrimDot(d)
			if d == "" {
				continue
			}
			if looksLikeIPLiteral(d) || strings.IndexByte(d, '/') >= 0 {
				if ip, err := netip.ParseAddr(d); err == nil {
					unmapped := ip.Unmap()
					if newIPs[unmapped] == cat {
						delete(newIPs, unmapped)
					}
					continue
				}
				if prefix, err := ParsePrefixUnmapped(d); err == nil {
					masked := prefix.Masked()
					if cidrMap[masked] == cat {
						delete(cidrMap, masked)
					}
					continue
				}
			}
			if isWildcard(d) {
				for k, c := range newApex {
					if c == cat && matchGlob(d, k) {
						delete(newApex, k)
					}
				}
				newPatterns = slices.DeleteFunc(newPatterns, func(p wildcardCatEntry) bool {
					return p.Cat == cat && p.Pattern == d
				})
			} else if newApex[d] == cat {
				delete(newApex, d)
			}
		}

		if discardedIPs > 0 && logParental {
			log.Printf("[PARENTAL] Category %q: Discarded %d IP/CIDR entries (server.filter_ips is false)", cat, discardedIPs)
		}
	}

	if boolOr(cfg.Parental.Consolidation, true) {
		if boolOr(cfg.Parental.SynthesiseParents, false) {
			threshold := cfg.Parental.ParentConsolidationThreshold
			if threshold <= 0 {
				threshold = 10
			}
			homogPct := cfg.Parental.ConsolidationHomogeneityPct
			if homogPct <= 0 || homogPct > 100 {
				homogPct = 90
			}
			if n := consolidateParentDomains(newApex, threshold, homogPct); n > 0 && logParental {
				log.Printf("[PARENTAL] Synthesised %d parent domain(s) via consolidation", n)
			}
		}

		if boolOr(cfg.Parental.RemoveRedundantSubdomains, true) {
			var catCounts map[string]int
			if logParental {
				catCounts = make(map[string]int, len(catNames))
				for _, cat := range newApex {
					catCounts[cat]++
				}
			}

			if n := dedupeApex(newApex); n > 0 && logParental {
				afterCounts := make(map[string]int, len(catCounts))
				for _, cat := range newApex {
					afterCounts[cat]++
				}
				for _, cat := range catNames {
					if removed := catCounts[cat] - afterCounts[cat]; removed > 0 {
						log.Printf("[PARENTAL] Category %q: dedupped from %d to %d (removed %d redundant sub-domain apex entries)",
							cat, catCounts[cat], afterCounts[cat], removed)
					}
				}
			}
		}
	}

	var newCIDRs []cidrCatEntry
	if len(cidrMap) > 0 {
		newCIDRs = make([]cidrCatEntry, 0, len(cidrMap))
		for p, c := range cidrMap {
			newCIDRs = append(newCIDRs, cidrCatEntry{prefix: p, cat: c})
		}
	}

	storeCategoryData(newApex, newPatterns, newIPs, newCIDRs)
	saveCatCache(newApex, newPatterns, newIPs, newCIDRs)

	if logParental {
		log.Printf("[PARENTAL] Category maps ready: %d apex entries, %d wildcard pattern(s), %d IPs, %d CIDRs",
			len(newApex), len(newPatterns), len(newIPs), len(newCIDRs))
	}
}
