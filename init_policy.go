/*
File:    init_policy.go
Version: 3.0.0
Last Updated: 03-Dec-2026 09:12 CET
Description:
  Compiles and refreshes RType policies, Domain policies, and Web UI Custom
  Rules (lock-free hot-path allow/block lists) for sdproxy.

Changes:
  3.0.0 - [CONSOLIDATE/FIX] Merged `rules.go` (`CustomRule`, `CheckRules`,
          `InitRules`, `LoadRules`, `SaveRules`, `GetRules`, `SetRules`) into
          `init_policy.go` (retiring `rules.go`), deduplicated CIDR policy rules
          in O(1) via `cidrIdx`, sorted `rtype_policy` and `rtype_policy_files`
          map keys for deterministic rule compilation, stripped leading `*.` in
          `normalizeDomain`, and eliminated per-query `strings.ToLower` allocs
          in `CheckRules` via `lowerTrimDot`.
  2.7.1 - [FIX] Corrected `c.action` field casing in `saveCompiledPolicy`.
  2.7.0 - [CRITICAL/FIX] Removed concurrent `domainRoutes` map iteration from
          policy label bounds computation and widened label walk bounds before
          swapping `domainPolicySnap`.
  2.6.0 - [OPTIMIZE/DEDUP] Wired shared `startTicker` in `initPolicies`.
  2.5.0 - [OPTIMIZE/DEDUP] Extracted shared loader helpers and simplified
          IP/CIDR filtering and deterministic map iteration.
  2.4.0 - [FIX] Enabled error, warning, and security logs when `logSystem` or
          `logRouting` is active.
  2.3.0 - [SECURITY/FIX] Saved `policy-meta.json` on `304 Not Modified`, checked
          `scanner.Err()`, and filtered IP/CIDR entries by `ipVersionSupport`.
  2.2.0 - [SECURITY/FIX] Cleared `meta.HTTPMeta` when raw cache file is missing.
  2.1.1 - [FIX] Used `loadCompiledPolicyGob(binPath)`.
  2.1.0 - [FEAT] Added regex domain matching (`/pattern/`) support.
*/

package main

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const policyFreshnessTTL = 3 * 3600

var policyMu sync.Mutex

func sha256ShortHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

func newCondGetRequest(urlStr string, hasCache, hasMeta, force bool, m catListHeaders) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", cfg.Server.UserAgent)
	if !force && hasCache && hasMeta {
		if m.LastModified != "" {
			req.Header.Set("If-Modified-Since", m.LastModified)
		}
		if m.ETag != "" {
			req.Header.Set("If-None-Match", m.ETag)
		}
	}
	return req, nil
}

func writeLinesAtomic(path string, lines []string) error {
	return atomicWriteBuf(path, 0644, func(bw *bufio.Writer) error {
		for _, l := range lines {
			if _, err := bw.WriteString(l); err != nil {
				return err
			}
			if err := bw.WriteByte('\n'); err != nil {
				return err
			}
		}
		return nil
	})
}

func scanCleanLines(r io.Reader) ([]string, error) {
	var lines []string
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines, scanner.Err()
}

func parsePolicyActionCode(raw string) (int, bool) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	switch upper {
	case "DROP":
		return PolicyActionDrop, true
	case "BLOCK":
		return PolicyActionBlock, true
	default:
		rc, ok := dns.StringToRcode[upper]
		return rc, ok
	}
}

type CompiledPolicy struct {
	Map     map[string]int
	CIDRs   []DpCidrEntryGob
	Regexes []DpRegexEntryGob
}

type DpCidrEntryGob struct {
	Prefix string
	Action int
}

type DpRegexEntryGob struct {
	Raw    string
	Action int
}

type policyMetaState struct {
	ConfigHash string                    `json:"config_hash"`
	HTTPMeta   map[string]catListHeaders `json:"http_meta"`
	FileMeta   map[string]int64          `json:"file_meta"`
}

func policyBinPath() string {
	if cfg.Server.PolicyCacheDir == "" {
		return ""
	}
	return filepath.Join(cfg.Server.PolicyCacheDir, "policy-compiled.bin")
}

func policyRawPath(urlStr string) string {
	if cfg.Server.PolicyCacheDir == "" {
		return ""
	}
	return filepath.Join(cfg.Server.PolicyCacheDir, "policy-"+sha256ShortHex(urlStr)+".raw")
}

func loadPolicyMeta() policyMetaState {
	var meta policyMetaState
	if cfg.Server.PolicyCacheDir != "" {
		_ = loadJSONFile(filepath.Join(cfg.Server.PolicyCacheDir, "policy-meta.json"), &meta)
	}
	if meta.HTTPMeta == nil {
		meta.HTTPMeta = make(map[string]catListHeaders)
	}
	if meta.FileMeta == nil {
		meta.FileMeta = make(map[string]int64)
	}
	return meta
}

func savePolicyMeta(meta policyMetaState) {
	if cfg.Server.PolicyCacheDir == "" {
		return
	}
	path := filepath.Join(cfg.Server.PolicyCacheDir, "policy-meta.json")
	if err := saveJSONAtomic(path, meta); err != nil && (logRouting || logSystem) {
		log.Printf("[POLICY] WARNING: failed to persist meta file: %v", err)
	}
}

func publishDomainPolicy(m map[string]int, cidrs []dpCidrEntry, regexes []dpRegexEntry) {
	minP, maxP := 1, 128
	if len(m) > 0 {
		minP, maxP = 128, 1
		for k := range m {
			n := countDomainLabels(k)
			minP, maxP = min(minP, n), max(maxP, n)
		}
	}
	if int32(minP) < domainPolicyMinLabels.Load() {
		domainPolicyMinLabels.Store(int32(minP))
	}
	if int32(maxP) > domainPolicyMaxLabels.Load() {
		domainPolicyMaxLabels.Store(int32(maxP))
	}

	domainPolicySnap.Store(&m)
	domainPolicyCIDRSnap.Store(&cidrs)
	domainPolicyRegexSnap.Store(&regexes)
	hasDomainPolicy.Store(len(m) > 0 || len(cidrs) > 0 || len(regexes) > 0)

	storeLabelBounds(len(m) == 0, minP, maxP, &domainPolicyMinLabels, &domainPolicyMaxLabels)
}

func loadCompiledPolicy() bool {
	binPath := policyBinPath()
	if binPath == "" {
		return false
	}

	var comp CompiledPolicy
	if err := loadGobInto(binPath, &comp); err != nil {
		if (logRouting || logSystem) && !os.IsNotExist(err) {
			log.Printf("[POLICY] WARNING: binary cache unusable (%s): %v — may be corrupt or from an older version",
				filepath.Base(binPath), err)
		}
		return false
	}

	var newCIDRs []dpCidrEntry
	if cfg.Server.FilterIPs {
		newCIDRs = make([]dpCidrEntry, 0, len(comp.CIDRs))
		for _, c := range comp.CIDRs {
			if p, err := ParsePrefixUnmapped(c.Prefix); err == nil && addrMatchesIPVersion(p.Addr()) {
				newCIDRs = append(newCIDRs, dpCidrEntry{prefix: p.Masked(), action: c.Action})
			}
		}
	}

	newRegexes := make([]dpRegexEntry, 0, len(comp.Regexes))
	for _, r := range comp.Regexes {
		re, err := compileDomainRegex(r.Raw)
		if err != nil {
			if logRouting || logSystem {
				log.Printf("[POLICY] WARNING: invalid regex %q in binary cache: %v — triggering rebuild", r.Raw, err)
			}
			return false
		}
		newRegexes = append(newRegexes, dpRegexEntry{raw: r.Raw, re: re, action: r.Action})
	}

	publishDomainPolicy(comp.Map, newCIDRs, newRegexes)

	if logRouting {
		log.Printf("[POLICY] Loaded compiled BINARY policy map instantly. Bound %d rule(s) globally (%d regex).",
			len(comp.Map)+len(newCIDRs)+len(newRegexes), len(newRegexes))
	}
	return true
}

func saveCompiledPolicy(m map[string]int, cidrs []dpCidrEntry, regexes []dpRegexEntry) {
	binPath := policyBinPath()
	if binPath == "" {
		return
	}
	gobCidrs := make([]DpCidrEntryGob, len(cidrs))
	for i, c := range cidrs {
		gobCidrs[i] = DpCidrEntryGob{Prefix: c.prefix.String(), Action: c.action}
	}
	gobRegexes := make([]DpRegexEntryGob, len(regexes))
	for i, r := range regexes {
		gobRegexes[i] = DpRegexEntryGob{Raw: r.raw, Action: r.action}
	}
	if err := saveGob(binPath, CompiledPolicy{Map: m, CIDRs: gobCidrs, Regexes: gobRegexes}); err != nil && (logRouting || logSystem) {
		log.Printf("[POLICY] WARNING: failed to write binary cache: %v", err)
	}
}

func computePolicyConfigHash() string {
	b, _ := json.Marshal(struct {
		Policy    map[string]string
		Files     map[string]string
		URLs      map[string]string
		FilterIPs bool
		IPVersion string
	}{
		Policy:    cfg.DomainPolicy,
		Files:     cfg.DomainPolicyFiles,
		URLs:      cfg.DomainPolicyURLs,
		FilterIPs: cfg.Server.FilterIPs,
		IPVersion: ipVersionSupport,
	})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func pollDomainPolicies(force bool) {
	policyMu.Lock()
	defer policyMu.Unlock()

	isStartup := domainPolicySnap.Load() == nil
	changed, metaDirty := false, false
	activeFiles := make(map[string]bool)
	activeURLs := make(map[string]bool)

	meta := loadPolicyMeta()
	if force {
		changed, metaDirty = true, true
		meta.HTTPMeta = make(map[string]catListHeaders)
		meta.FileMeta = make(map[string]int64)
	}

	if currentHash := computePolicyConfigHash(); meta.ConfigHash != currentHash {
		changed, metaDirty = true, true
		meta.ConfigHash = currentHash
		if logRouting && !force {
			log.Printf("[POLICY] Inline configuration changed, triggering rebuild.")
		}
	}

	for filePath := range cfg.DomainPolicyFiles {
		activeFiles[filePath] = true
		info, err := os.Stat(filePath)
		if err != nil {
			if _, exists := meta.FileMeta[filePath]; exists {
				delete(meta.FileMeta, filePath)
				changed, metaDirty = true, true
				if logRouting {
					log.Printf("[POLICY] File %s was removed. Flagging policy maps for rebuild.", filePath)
				}
			}
			continue
		}
		if mtime := info.ModTime().UnixNano(); meta.FileMeta[filePath] != mtime {
			meta.FileMeta[filePath] = mtime
			changed, metaDirty = true, true
		}
	}

	if isStartup && !changed && !force && loadCompiledPolicy() {
		return
	}

	urlData := make(map[string][]string)
	nowUnix := time.Now().Unix()

	for urlStr := range cfg.DomainPolicyURLs {
		activeURLs[urlStr] = true

		cachePath := policyRawPath(urlStr)
		hasCacheFile := false
		if cachePath != "" {
			_ = os.MkdirAll(cfg.Server.PolicyCacheDir, 0755)
			_, errStat := os.Stat(cachePath)
			hasCacheFile = errStat == nil
		}

		var m catListHeaders
		var hasMeta bool
		if !force {
			m, hasMeta = meta.HTTPMeta[urlStr]
			if hasMeta && !hasCacheFile && cachePath != "" {
				delete(meta.HTTPMeta, urlStr)
				hasMeta = false
				changed, metaDirty = true, true
			}
		}

		if !force && hasCacheFile && hasMeta && (nowUnix-m.LastFetch) < policyFreshnessTTL {
			if logRouting {
				log.Printf("[POLICY] Fresh in cache (<3h) — queued local cache for %s", urlStr)
			}
			continue
		}

		req, err := newCondGetRequest(urlStr, hasCacheFile, hasMeta, force, m)
		if err != nil {
			continue
		}

		resp, err := catHTTPClient.Do(req)
		if err != nil {
			if logRouting || logSystem {
				if hasCacheFile {
					log.Printf("[POLICY] WARNING: Fetch failed for %s: %v — falling back to local cache", urlStr, err)
				} else {
					log.Printf("[POLICY] WARNING: Fetch failed for %s: %v", urlStr, err)
				}
			}
			continue
		}

		switch resp.StatusCode {
		case http.StatusNotModified:
			_ = resp.Body.Close()
			m.LastFetch = nowUnix
			meta.HTTPMeta[urlStr] = m
			metaDirty = true
			if hasCacheFile && logRouting {
				log.Printf("[POLICY] Not modified (304) for %s — queued local cache", urlStr)
			}

		case http.StatusOK:
			lr := io.LimitReader(resp.Body, maxRemoteListBytes+1).(*io.LimitedReader)
			lines, scanErr := scanCleanLines(lr)
			overflow := scanErr == nil && lr.N == 0
			_ = resp.Body.Close()

			if scanErr != nil {
				if logRouting || logSystem {
					log.Printf("[POLICY] ERROR: Stream read error for %s: %v — aborting update", urlStr, scanErr)
				}
				continue
			}
			if overflow {
				if logRouting || logSystem {
					log.Printf("[POLICY] SECURITY: payload exceeded %dMB safety limit for %s",
						maxRemoteListBytes/(1024*1024), urlStr)
				}
				continue
			}

			meta.HTTPMeta[urlStr] = catListHeaders{
				LastModified: resp.Header.Get("Last-Modified"),
				ETag:         resp.Header.Get("ETag"),
				LastFetch:    nowUnix,
			}
			metaDirty = true
			urlData[urlStr] = lines

			if cachePath != "" {
				if err := writeLinesAtomic(cachePath, lines); err != nil && (logRouting || logSystem) {
					log.Printf("[POLICY] WARNING: failed to write raw cache for %s: %v", urlStr, err)
				} else if err == nil && logRouting {
					log.Printf("[POLICY] Fetched %d entries from %s — saved to cache", len(lines), urlStr)
				}
			}
			changed = true

		default:
			status := resp.StatusCode
			_ = resp.Body.Close()
			if logRouting || logSystem {
				if hasCacheFile {
					log.Printf("[POLICY] WARNING: HTTP %d for %s — falling back to local cache", status, urlStr)
				} else {
					log.Printf("[POLICY] WARNING: HTTP %d for %s", status, urlStr)
				}
			}
		}
	}

	for f := range meta.FileMeta {
		if !activeFiles[f] {
			delete(meta.FileMeta, f)
			changed, metaDirty = true, true
		}
	}
	for u := range meta.HTTPMeta {
		if !activeURLs[u] {
			delete(meta.HTTPMeta, u)
			changed, metaDirty = true, true
		}
	}

	if !isStartup && !changed {
		if metaDirty {
			savePolicyMeta(meta)
		}
		return
	}
	if !changed && !force && loadCompiledPolicy() {
		if metaDirty {
			savePolicyMeta(meta)
		}
		return
	}

	savePolicyMeta(meta)

	newMap := make(map[string]int)
	var newCIDRs []dpCidrEntry
	cidrIdx := make(map[netip.Prefix]int)
	var newRegexes []dpRegexEntry
	seenRegex := make(map[string]int)

	upsertCIDR := func(p netip.Prefix, rcode int) {
		p = p.Masked()
		if idx, exists := cidrIdx[p]; exists {
			newCIDRs[idx].action = rcode
		} else {
			cidrIdx[p] = len(newCIDRs)
			newCIDRs = append(newCIDRs, dpCidrEntry{prefix: p, action: rcode})
		}
	}

	processDomainPolicy := func(rawKey, actionName string, fatalOnBadRegex bool) {
		rcode, ok := parsePolicyActionCode(actionName)
		if !ok {
			return
		}

		for _, domainStr := range splitDomainPolicyKeys(rawKey) {
			if isRegexKey(domainStr) {
				re, err := compileDomainRegex(domainStr)
				if err != nil {
					if fatalOnBadRegex {
						log.Fatalf("[FATAL] domain_policy: %v", err)
					}
					if logRouting || logSystem {
						log.Printf("[POLICY] ERROR: invalid regex %q skipped: %v", domainStr, err)
					}
					continue
				}
				if idx, exists := seenRegex[domainStr]; exists {
					newRegexes[idx].action = rcode
				} else {
					seenRegex[domainStr] = len(newRegexes)
					newRegexes = append(newRegexes, dpRegexEntry{raw: domainStr, re: re, action: rcode})
				}
				continue
			}

			if looksLikeIPLiteral(domainStr) || strings.IndexByte(domainStr, '/') >= 0 {
				if addr, err := netip.ParseAddr(domainStr); err == nil {
					if cfg.Server.FilterIPs && addrMatchesIPVersion(addr) {
						addr = addr.Unmap()
						bits := 128
						if addr.Is4() {
							bits = 32
						}
						upsertCIDR(netip.PrefixFrom(addr, bits), rcode)
					}
					continue
				}
				if prefix, err := ParsePrefixUnmapped(domainStr); err == nil {
					if cfg.Server.FilterIPs && addrMatchesIPVersion(prefix.Addr()) {
						upsertCIDR(prefix, rcode)
					}
					continue
				}
			}

			if clean := lowerTrimDot(domainStr); clean != "" {
				newMap[clean] = rcode
			}
		}
	}

	for _, rawKey := range slices.Sorted(maps.Keys(cfg.DomainPolicy)) {
		processDomainPolicy(rawKey, cfg.DomainPolicy[rawKey], isStartup)
	}

	for _, filePath := range slices.Sorted(maps.Keys(cfg.DomainPolicyFiles)) {
		actionName := cfg.DomainPolicyFiles[filePath]
		if lines, err := readConfigListFile(filePath); err == nil {
			for i, line := range lines {
				processDomainPolicy(line, actionName, isStartup)
				if (i+1)%5000 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}
	}

	for _, urlStr := range slices.Sorted(maps.Keys(cfg.DomainPolicyURLs)) {
		actionName := cfg.DomainPolicyURLs[urlStr]
		lines, ok := urlData[urlStr]
		if !ok {
			if cachePath := policyRawPath(urlStr); cachePath != "" {
				lines, _ = readConfigListFile(cachePath)
			}
		}
		for i, line := range lines {
			processDomainPolicy(line, actionName, isStartup && !cfg.Server.FastStart)
			if (i+1)%5000 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}

	if len(newCIDRs) > 1 {
		slices.SortStableFunc(newCIDRs, func(a, b dpCidrEntry) int {
			return cmp.Compare(b.prefix.Bits(), a.prefix.Bits())
		})
	}

	publishDomainPolicy(newMap, newCIDRs, newRegexes)
	saveCompiledPolicy(newMap, newCIDRs, newRegexes)

	if logRouting {
		log.Printf("[POLICY] Rebuilt domain policy map. Loaded %d rule(s) globally (%d regex).",
			len(newMap)+len(newCIDRs)+len(newRegexes), len(newRegexes))
	}
}

func initPolicies() {
	rtypePolicy = make(map[uint16]int, len(cfg.RtypePolicy))
	processRtype := func(rawKey, actionName string) {
		rcode, ok := parsePolicyActionCode(actionName)
		if !ok {
			return
		}
		for _, typeName := range strings.Split(rawKey, ",") {
			if qtype, ok := dns.StringToType[strings.ToUpper(strings.TrimSpace(typeName))]; ok {
				rtypePolicy[qtype] = rcode
			}
		}
	}

	for _, rawKey := range slices.Sorted(maps.Keys(cfg.RtypePolicy)) {
		processRtype(rawKey, cfg.RtypePolicy[rawKey])
	}
	for _, filePath := range slices.Sorted(maps.Keys(cfg.RtypePolicyFiles)) {
		actionName := cfg.RtypePolicyFiles[filePath]
		if lines, err := readConfigListFile(filePath); err == nil {
			for _, line := range lines {
				processRtype(line, actionName)
			}
		}
	}

	if cfg.Server.FastStart {
		go pollDomainPolicies(forceRefreshStartup)
	} else {
		pollDomainPolicies(forceRefreshStartup)
	}

	pollStr := cmp.Or(cfg.Server.PolicyPollInterval, "6h")
	if interval, err := time.ParseDuration(pollStr); err == nil && interval > 0 {
		startTicker(interval, func() { pollDomainPolicies(false) })
	}

	if cfg.Server.BlockObsoleteQtypes {
		for qtype := range obsoleteQtypes {
			if _, userSet := rtypePolicy[qtype]; !userSet {
				rtypePolicy[qtype] = dns.RcodeNotImplemented
			}
		}
		blockUnknownQtypes = true
	}
	hasRtypePolicy = len(rtypePolicy) > 0
}

func storeLabelBounds(empty bool, minL, maxL int, minAtom, maxAtom *atomic.Int32) {
	if empty {
		minAtom.Store(1)
		maxAtom.Store(128)
		return
	}
	minAtom.Store(int32(minL))
	maxAtom.Store(int32(maxL))
}

// ---------------------------------------------------------------------------
// Custom Rules Engine (merged from rules.go)
// ---------------------------------------------------------------------------

type CustomRule struct {
	Domain  string `json:"domain"`
	Action  string `json:"action"`
	Group   string `json:"group"`
	Enabled bool   `json:"enabled"`
}

type rulesSnapshot struct {
	byGroup   map[string]map[string]string
	minLabels int
	maxLabels int
}

var (
	customRulesMu sync.RWMutex
	customRules   []CustomRule
	rulesSnap     atomic.Pointer[rulesSnapshot]
)

func normalizeDomain(d string) string {
	return strings.TrimPrefix(strings.Trim(lowerTrimDot(strings.TrimSpace(d)), "."), "*.")
}

func rulesPath() string {
	dir := historyDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "custom-rules.json")
}

func InitRules() {
	customRulesMu.Lock()
	customRules = nil
	rulesSnap.Store(nil)
	customRulesMu.Unlock()
	LoadRules()
}

func rebuildRulesIndexLocked() int {
	byGroup := make(map[string]map[string]string)
	activeCount := 0
	minL, maxL := 128, 0

	for i := range customRules {
		r := &customRules[i]
		r.Group = cmp.Or(strings.ToLower(strings.TrimSpace(r.Group)), "global")
		r.Domain = normalizeDomain(r.Domain)
		r.Action = strings.ToUpper(strings.TrimSpace(r.Action))

		if !r.Enabled || r.Domain == "" || (r.Action != "ALLOW" && r.Action != "BLOCK") {
			continue
		}

		gm := byGroup[r.Group]
		if gm == nil {
			gm = make(map[string]string)
			byGroup[r.Group] = gm
		}
		gm[r.Domain] = r.Action
		activeCount++

		n := countDomainLabels(r.Domain)
		minL, maxL = min(minL, n), max(maxL, n)
	}

	if activeCount == 0 {
		rulesSnap.Store(nil)
		return 0
	}

	rulesSnap.Store(&rulesSnapshot{
		byGroup:   byGroup,
		minLabels: minL,
		maxLabels: maxL,
	})
	return activeCount
}

func LoadRules() {
	path := rulesPath()
	if path == "" {
		return
	}
	var rules []CustomRule
	if err := loadJSONFile(path, &rules); err != nil {
		if !os.IsNotExist(err) && (logRouting || logSystem) {
			log.Printf("[RULES] WARNING: Failed to parse custom-rules.json: %v", err)
		}
		return
	}

	customRulesMu.Lock()
	customRules = rules
	activeCount := rebuildRulesIndexLocked()
	customRulesMu.Unlock()

	if logRouting || logSystem {
		log.Printf("[RULES] Loaded %d custom rules (%d active)", len(rules), activeCount)
	}
}

func SaveRules() {
	path := rulesPath()
	if path == "" {
		return
	}

	customRulesMu.RLock()
	snapshot := slices.Clone(customRules)
	customRulesMu.RUnlock()

	if err := saveJSONAtomic(path, snapshot); err != nil && (logRouting || logSystem) {
		log.Printf("[RULES] WARNING: failed to persist custom rules: %v", err)
	}
}

func CheckRules(domain, group string) (action, match string) {
	if domain == "" {
		return "", ""
	}
	snap := rulesSnap.Load()
	if snap == nil {
		return "", ""
	}

	var groupRules map[string]string
	if group != "" {
		if gLower := lowerTrimDot(group); gLower != "global" {
			groupRules = snap.byGroup[gLower]
		}
	}
	globalRules := snap.byGroup["global"]
	if groupRules == nil && globalRules == nil {
		return "", ""
	}

	search := domain
	labels := countDomainLabels(domain)
	for labels > snap.maxLabels {
		idx := strings.IndexByte(search, '.')
		if idx < 0 {
			break
		}
		search = search[idx+1:]
		labels--
	}

	for {
		if groupRules != nil {
			if act, ok := groupRules[search]; ok {
				return act, search
			}
		}
		if globalRules != nil {
			if act, ok := globalRules[search]; ok {
				return act, search
			}
		}
		idx := strings.IndexByte(search, '.')
		if idx < 0 || labels <= snap.minLabels {
			break
		}
		search = search[idx+1:]
		labels--
	}
	return "", ""
}

func GetRules() []CustomRule {
	customRulesMu.RLock()
	defer customRulesMu.RUnlock()
	return slices.Clone(customRules)
}

func SetRules(rules []CustomRule) {
	customRulesMu.Lock()
	defer customRulesMu.Unlock()
	customRules = slices.Clone(rules)
	rebuildRulesIndexLocked()
}
