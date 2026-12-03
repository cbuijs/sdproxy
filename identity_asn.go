/*
File:    identity_asn.go
Version: 2.7.0
Last Updated: 03-Dec-2026 09:12 CET
Description:
  Autonomous System Number (ASN) identity resolution and 3-tier cached database
  fetching (.bin gob -> .raw payload -> conditional HTTP GET).

Changes:
  2.7.0 - [PERF/FIX] Switched `.bin` serialization directly onto `[]AsnRange`
          (leveraging native `netip.Addr` binary marshaling and retiring
          `AsnRangeGob` conversion slices), partitioned `asnBinPath` by
          `ipVersionSupport`, fixed partial cold-boot `isStartup` rebuilds,
          replaced per-field `fastExtractJSONStr` heap allocations with
          zero-alloc `fastExtractJSONBytes`, and interned repeated ASN/Name/CC
          strings (~75% heap savings on router ASN tables).
  2.6.0 - [FIX/SECURITY] Flattened overlapping/nested ASN intervals into
          strictly disjoint most-specific segments in `flattenASNRanges`.
  2.5.0 - [OPTIMIZE/DEDUP] Wired shared `startTicker` in `InitASN` and
          streamlined active-source cleanup in `pollASN`.
  2.4.0 - [OPTIMIZE/DEDUP] Reused `sha256ShortHex`, `isSourceURL`,
          `newCondGetRequest`, `loadJSONFile`, `saveJSONAtomic`, and
          `addrMatchesIPVersion`.
  2.3.0 - [FIX] Enabled error, warning, and security logs when `logSystem` or
          `logIdentity` is active.
  2.2.0 - [SECURITY/FIX] Persisted `asn-meta.json` on HTTP `304 Not Modified`
          and validated local ASN file mtimes before cold-boot `.bin` fast-path.
  2.1.0 - [SECURITY/FIX] Added `User-Agent` header and `asnMaxDecompressedBytes+1`
          gzip bomb abort check.
  2.0.0 - [TIER 2] Collapsed gob-load blocks into `loadASNBinCache`.
*/

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	asnMaxRawBytes          = 256 * 1024 * 1024
	asnMaxDecompressedBytes = 2048 * 1024 * 1024
	asnFreshnessTTL         = 3 * 3600
)

type AsnRange struct {
	Start   netip.Addr
	End     netip.Addr
	ASN     string
	Name    string
	Country string
}

type asnLookupTable struct {
	ranges []AsnRange
}

var asnSnap atomic.Pointer[asnLookupTable]

func LookupASNDetails(addr netip.Addr) (asn, name, country string) {
	if !addr.IsValid() {
		return "", "", ""
	}
	addr = addr.Unmap()
	table := asnSnap.Load()
	if table == nil || len(table.ranges) == 0 {
		return "", "", ""
	}

	ranges := table.ranges
	i, j := 0, len(ranges)
	for i < j {
		h := int(uint(i+j) >> 1)
		if ranges[h].Start.Compare(addr) <= 0 {
			i = h + 1
		} else {
			j = h
		}
	}
	if i > 0 && ranges[i-1].End.Compare(addr) >= 0 {
		r := ranges[i-1]
		return r.ASN, r.Name, r.Country
	}
	return "", "", ""
}

var (
	asnHTTPMeta   = make(map[string]catListHeaders)
	asnFileMeta   = make(map[string]int64)
	asnFileRanges = make(map[string][]AsnRange)
	asnMu         sync.Mutex
)

type strInterner map[string]string

func (si strInterner) bytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if s, ok := si[string(b)]; ok {
		return s
	}
	s := string(b)
	si[s] = s
	return s
}

func (si strInterner) str(s string) string {
	if s == "" {
		return ""
	}
	if v, ok := si[s]; ok {
		return v
	}
	si[s] = s
	return s
}

func asnBinPath(src string) string {
	if cfg.Identity.ASNCacheDir == "" {
		return ""
	}
	prefix := "local-asn-"
	if isSourceURL(src) {
		prefix = "asn-"
	}
	return filepath.Join(cfg.Identity.ASNCacheDir, prefix+sha256ShortHex(ipVersionSupport+"|"+src)+".bin")
}

func asnRawPath(src string) string {
	if cfg.Identity.ASNCacheDir == "" {
		return ""
	}
	return filepath.Join(cfg.Identity.ASNCacheDir, "asn-"+sha256ShortHex(src)+".raw")
}

func loadASNBinCache(path string) ([]AsnRange, bool) {
	var parsed []AsnRange
	if err := loadGobInto(path, &parsed); err != nil {
		if (logIdentity || logSystem) && !os.IsNotExist(err) {
			log.Printf("[IDENTITY-ASN] WARNING: binary cache unusable (%s): %v — rebuilding from source",
				filepath.Base(path), err)
		}
		return nil, false
	}
	intern := make(strInterner, 1024)
	w := 0
	for i := range parsed {
		r := parsed[i]
		s, e := r.Start.Unmap(), r.End.Unmap()
		if !s.IsValid() || !e.IsValid() || !addrMatchesIPVersion(s) {
			continue
		}
		parsed[w] = AsnRange{
			Start:   s,
			End:     e,
			ASN:     intern.str(r.ASN),
			Name:    intern.str(r.Name),
			Country: intern.str(r.Country),
		}
		w++
	}
	return parsed[:w], true
}

func loadASNMeta() map[string]catListHeaders {
	meta := make(map[string]catListHeaders)
	if cfg.Identity.ASNCacheDir != "" {
		_ = loadJSONFile(filepath.Join(cfg.Identity.ASNCacheDir, "asn-meta.json"), &meta)
	}
	if meta == nil {
		meta = make(map[string]catListHeaders)
	}
	return meta
}

func saveASNMeta(meta map[string]catListHeaders) {
	if cfg.Identity.ASNCacheDir == "" {
		return
	}
	path := filepath.Join(cfg.Identity.ASNCacheDir, "asn-meta.json")
	if err := saveJSONAtomic(path, meta); err != nil && (logIdentity || logSystem) {
		log.Printf("[IDENTITY-ASN] WARNING: failed to persist meta file: %v", err)
	}
}

func InitASN() {
	if len(cfg.Identity.IPInfoASN) == 0 {
		return
	}
	if logIdentity || logSystem {
		log.Printf("[IDENTITY-ASN] Initialising ASN databases from %d source(s)", len(cfg.Identity.IPInfoASN))
	}

	if cfg.Server.FastStart || cfg.Identity.ASNFastStart {
		if logIdentity || logSystem {
			log.Printf("[IDENTITY-ASN] Fast start enabled. ASN databases will load in the background.")
		}
		go pollASN(forceRefreshStartup)
	} else {
		pollASN(forceRefreshStartup)
	}

	pollStr := cmp.Or(cfg.Identity.ASNPollInterval, "6h")
	if pollStr != "0s" && pollStr != "0" {
		if interval, err := time.ParseDuration(pollStr); err == nil && interval > 0 {
			startTicker(interval, func() { pollASN(false) })
		} else if logIdentity || logSystem {
			log.Printf("[IDENTITY-ASN] WARNING: Invalid asn_poll_interval %q: %v", pollStr, err)
		}
	}
}

func pollASN(force bool) {
	asnMu.Lock()
	defer asnMu.Unlock()

	changed, metaDirty := false, false
	activeSources := make(map[string]bool)
	isStartup := asnSnap.Load() == nil || len(asnSnap.Load().ranges) == 0

	if force {
		if logIdentity {
			log.Printf("[IDENTITY-ASN] Force-refresh enabled. Bypassing metadata caches.")
		}
		asnHTTPMeta = make(map[string]catListHeaders)
		metaDirty = true
	} else if len(asnHTTPMeta) == 0 && cfg.Identity.ASNCacheDir != "" {
		asnHTTPMeta = loadASNMeta()
	}

	loadBin := func(src, reason string) bool {
		binPath := asnBinPath(src)
		if binPath == "" {
			return false
		}
		parsed, ok := loadASNBinCache(binPath)
		if !ok {
			return false
		}
		asnFileRanges[src] = parsed
		changed = true
		if logIdentity {
			log.Printf("[IDENTITY-ASN] %s — loaded BINARY cache (%s) for %s", reason, filepath.Base(binPath), src)
		}
		return true
	}

	restore := func(src, reason string) (io.ReadCloser, bool) {
		if loadBin(src, reason) {
			return nil, true
		}
		cachePath := asnRawPath(src)
		if cachePath == "" {
			return nil, false
		}
		f, err := os.Open(cachePath)
		if err != nil {
			return nil, false
		}
		changed = true
		if logIdentity {
			log.Printf("[IDENTITY-ASN] %s — falling back to raw local cache (%s) for %s", reason, filepath.Base(cachePath), src)
		}
		return f, false
	}

	if isStartup && !force && cfg.Identity.ASNCacheDir != "" && len(cfg.Identity.IPInfoASN) > 0 {
		allLoaded := true
		for _, src := range cfg.Identity.IPInfoASN {
			binPath := asnBinPath(src)
			if !isSourceURL(src) {
				srcInfo, err1 := os.Stat(src)
				binInfo, err2 := os.Stat(binPath)
				if err1 != nil || err2 != nil || srcInfo.ModTime().After(binInfo.ModTime()) {
					allLoaded = false
					continue
				}
				asnFileMeta[src] = srcInfo.ModTime().UnixNano()
			}
			parsed, ok := loadASNBinCache(binPath)
			if !ok {
				allLoaded = false
				continue
			}
			asnFileRanges[src] = parsed
			activeSources[src] = true
			changed = true
		}
		if allLoaded {
			rebuildASNTable()
			return
		}
	}

	nowUnix := time.Now().Unix()

	for _, src := range cfg.Identity.IPInfoASN {
		activeSources[src] = true
		var reader io.ReadCloser

		if isSourceURL(src) {
			cachePath := asnRawPath(src)
			hasCacheFile := false
			if cachePath != "" {
				_ = os.MkdirAll(cfg.Identity.ASNCacheDir, 0755)
				_, err := os.Stat(cachePath)
				hasCacheFile = err == nil
			}

			var m catListHeaders
			var hasMeta bool
			if !force {
				m, hasMeta = asnHTTPMeta[src]
			}

			if !force && hasCacheFile && hasMeta && (nowUnix-m.LastFetch) < asnFreshnessTTL {
				if len(asnFileRanges[src]) == 0 {
					r, handled := restore(src, "Fresh in cache (<3h)")
					if handled {
						continue
					}
					reader = r
				} else if logIdentity {
					log.Printf("[IDENTITY-ASN] Fresh in cache (<3h) — %s already loaded in memory", src)
				}
				if reader == nil {
					continue
				}
			} else {
				if logIdentity {
					log.Printf("[IDENTITY-ASN] Checking/Fetching remote ASN database: %s", src)
				}
				req, err := newCondGetRequest(src, hasCacheFile, hasMeta, force, m)
				if err != nil {
					if logIdentity || logSystem {
						log.Printf("[IDENTITY-ASN] ERROR: Bad URL %s: %v", src, err)
					}
					continue
				}

				resp, err := catHTTPClient.Do(req)
				switch {
				case err != nil:
					if len(asnFileRanges[src]) == 0 && hasCacheFile {
						r, handled := restore(src, fmt.Sprintf("Fetch failed for %s: %v", src, err))
						if handled {
							continue
						}
						reader = r
					} else if logIdentity || logSystem {
						log.Printf("[IDENTITY-ASN] WARNING: Fetch failed for %s: %v", src, err)
					}

				case resp.StatusCode == http.StatusNotModified:
					_ = resp.Body.Close()
					m.LastFetch = nowUnix
					asnHTTPMeta[src] = m
					metaDirty = true

					if len(asnFileRanges[src]) == 0 && hasCacheFile {
						r, handled := restore(src, "Not modified (304)")
						if handled {
							continue
						}
						reader = r
					} else {
						continue
					}

				case resp.StatusCode == http.StatusOK:
					asnHTTPMeta[src] = catListHeaders{
						LastModified: resp.Header.Get("Last-Modified"),
						ETag:         resp.Header.Get("ETag"),
						LastFetch:    nowUnix,
					}
					metaDirty = true

					if cachePath != "" {
						err := saveASNRawCache(cachePath, resp.Body)
						_ = resp.Body.Close()
						if err != nil {
							if logIdentity || logSystem {
								log.Printf("[IDENTITY-ASN] ERROR: saving payload for %s: %v", src, err)
							}
							continue
						}
						if logIdentity {
							log.Printf("[IDENTITY-ASN] Saved remote database to local cache (%s) for %s", filepath.Base(cachePath), src)
						}
						if f, openErr := os.Open(cachePath); openErr == nil {
							reader = f
						} else if logIdentity || logSystem {
							log.Printf("[IDENTITY-ASN] ERROR: reopening cache file %s: %v", cachePath, openErr)
						}
					} else {
						reader = resp.Body
					}
					if reader != nil {
						changed = true
					}

				default:
					status := resp.StatusCode
					_ = resp.Body.Close()
					if len(asnFileRanges[src]) == 0 && hasCacheFile {
						r, handled := restore(src, fmt.Sprintf("Failed to fetch. HTTP %d", status))
						if handled {
							continue
						}
						reader = r
					} else if logIdentity || logSystem {
						log.Printf("[IDENTITY-ASN] WARNING: Failed to fetch. HTTP %d for %s", status, src)
					}
				}
			}
		} else {
			if logIdentity {
				log.Printf("[IDENTITY-ASN] Checking local ASN database: %s", src)
			}
			info, err := os.Stat(src)
			if err != nil {
				if _, exists := asnFileMeta[src]; exists {
					delete(asnFileMeta, src)
					delete(asnFileRanges, src)
					changed = true
					if logIdentity {
						log.Printf("[IDENTITY-ASN] Local file %s was removed. Flagging routing arrays for rebuild.", src)
					}
				}
				if logIdentity || logSystem {
					log.Printf("[IDENTITY-ASN] WARNING: Cannot stat %s: %v", src, err)
				}
				continue
			}

			mtime := info.ModTime().UnixNano()
			if lastMtime, ok := asnFileMeta[src]; ok && lastMtime == mtime && !force {
				if len(asnFileRanges[src]) > 0 || loadBin(src, "Unchanged local file") {
					continue
				}
			}

			f, err := os.Open(src)
			if err != nil {
				if logIdentity || logSystem {
					log.Printf("[IDENTITY-ASN] WARNING: Cannot open %s: %v", src, err)
				}
				continue
			}
			asnFileMeta[src] = mtime
			reader = f
			changed = true
		}

		if reader != nil {
			parseAndCompile(src, reader)
		}
	}

	for src := range asnFileRanges {
		if !activeSources[src] {
			delete(asnFileRanges, src)
			changed = true
			if logIdentity {
				log.Printf("[IDENTITY-ASN] Garbage collected removed database source: %s", src)
			}
		}
	}
	for src := range asnFileMeta {
		if !activeSources[src] {
			delete(asnFileMeta, src)
		}
	}
	for src := range asnHTTPMeta {
		if !activeSources[src] {
			delete(asnHTTPMeta, src)
			metaDirty = true
		}
	}

	if metaDirty || changed {
		saveASNMeta(asnHTTPMeta)
	}
	if changed {
		rebuildASNTable()
	}
}

func saveASNRawCache(path string, body io.Reader) error {
	return atomicWriteBuf(path, 0644, func(bw *bufio.Writer) error {
		n, err := io.Copy(bw, io.LimitReader(body, asnMaxRawBytes+1))
		if err != nil {
			return err
		}
		if n > asnMaxRawBytes {
			return fmt.Errorf("payload exceeded %dMB safety limit", asnMaxRawBytes/(1024*1024))
		}
		return nil
	})
}

func parseAndCompile(src string, reader io.ReadCloser) {
	defer reader.Close()

	var header [2]byte
	n, _ := io.ReadFull(reader, header[:])
	mr := io.MultiReader(bytes.NewReader(header[:n]), reader)

	var stream io.Reader = mr
	if n == 2 && header[0] == 0x1f && header[1] == 0x8b {
		gzr, err := gzip.NewReader(mr)
		if err != nil {
			if logIdentity || logSystem {
				log.Printf("[IDENTITY-ASN] ERROR: Gzip initialization error for %s: %v", src, err)
			}
			return
		}
		defer gzr.Close()
		stream = gzr
	}

	lr := io.LimitReader(stream, asnMaxDecompressedBytes+1).(*io.LimitedReader)
	parsed := parseASNStream(lr)
	if lr.N == 0 {
		if logIdentity || logSystem {
			log.Printf("[IDENTITY-ASN] SECURITY: Decompressed ASN payload exceeded %dMB limit for %s — aborting update to prevent truncated routing tables.",
				asnMaxDecompressedBytes/(1024*1024), src)
		}
		return
	}

	asnFileRanges[src] = parsed
	if logIdentity {
		log.Printf("[IDENTITY-ASN] Parsed and loaded %d IP/ASN boundaries from: %s", len(parsed), src)
	}

	if binPath := asnBinPath(src); binPath != "" {
		if err := saveGob(binPath, parsed); err != nil && (logIdentity || logSystem) {
			log.Printf("[IDENTITY-ASN] WARNING: failed to write binary cache: %v", err)
		}
	}
}

func addrStep(a netip.Addr, delta int) (netip.Addr, bool) {
	if a.Is4() {
		b := a.As4()
		u := binary.BigEndian.Uint32(b[:])
		if delta > 0 {
			if u == ^uint32(0) {
				return netip.Addr{}, false
			}
			u++
		} else {
			if u == 0 {
				return netip.Addr{}, false
			}
			u--
		}
		binary.BigEndian.PutUint32(b[:], u)
		return netip.AddrFrom4(b), true
	}
	b := a.As16()
	hi, lo := binary.BigEndian.Uint64(b[0:8]), binary.BigEndian.Uint64(b[8:16])
	if delta > 0 {
		if lo == ^uint64(0) {
			if hi == ^uint64(0) {
				return netip.Addr{}, false
			}
			hi, lo = hi+1, 0
		} else {
			lo++
		}
	} else {
		if lo == 0 {
			if hi == 0 {
				return netip.Addr{}, false
			}
			hi, lo = hi-1, ^uint64(0)
		} else {
			lo--
		}
	}
	binary.BigEndian.PutUint64(b[0:8], hi)
	binary.BigEndian.PutUint64(b[8:16], lo)
	return netip.AddrFrom16(b), true
}

func flattenASNRanges(ranges []AsnRange) []AsnRange {
	valid := ranges[:0]
	for _, r := range ranges {
		s, e := r.Start.Unmap(), r.End.Unmap()
		if !s.IsValid() || !e.IsValid() || s.Is4() != e.Is4() || !addrMatchesIPVersion(s) {
			continue
		}
		if s.Compare(e) > 0 {
			s, e = e, s
		}
		r.Start, r.End = s, e
		valid = append(valid, r)
	}
	ranges = valid
	if len(ranges) <= 1 {
		return ranges
	}

	slices.SortFunc(ranges, func(a, b AsnRange) int {
		if c := a.Start.Compare(b.Start); c != 0 {
			return c
		}
		return b.End.Compare(a.End)
	})

	hasOverlap := false
	for i := 1; i < len(ranges); i++ {
		if ranges[i].Start.Is4() == ranges[i-1].Start.Is4() && ranges[i].Start.Compare(ranges[i-1].End) <= 0 {
			hasOverlap = true
			break
		}
	}
	if !hasOverlap {
		return ranges
	}

	out := make([]AsnRange, 0, len(ranges))
	emitSeg := func(s, e netip.Addr, meta AsnRange) {
		if s.Compare(e) > 0 {
			return
		}
		if n := len(out); n > 0 {
			last := &out[n-1]
			if last.End.Is4() == s.Is4() && last.ASN == meta.ASN && last.Name == meta.Name && last.Country == meta.Country {
				if next, ok := addrStep(last.End, 1); ok && next == s {
					last.End = e
					return
				}
			}
		}
		out = append(out, AsnRange{Start: s, End: e, ASN: meta.ASN, Name: meta.Name, Country: meta.Country})
	}

	var stack []AsnRange
	var cur netip.Addr
	hasCur := false

	flushBefore := func(limit netip.Addr) {
		prevLimit, hasPrev := addrStep(limit, -1)
		for hasCur && len(stack) > 0 && cur.Compare(limit) < 0 {
			top := stack[len(stack)-1]
			if top.End.Compare(cur) < 0 {
				stack = stack[:len(stack)-1]
				continue
			}
			if !hasPrev {
				break
			}
			segEnd := top.End
			if prevLimit.Compare(segEnd) < 0 {
				segEnd = prevLimit
			}
			emitSeg(cur, segEnd, top)
			if segEnd == top.End {
				stack = stack[:len(stack)-1]
			}
			next, ok := addrStep(segEnd, 1)
			if !ok {
				hasCur = false
				stack = stack[:0]
				break
			}
			cur = next
		}
	}

	flushAll := func() {
		for hasCur && len(stack) > 0 {
			top := stack[len(stack)-1]
			if top.End.Compare(cur) < 0 {
				stack = stack[:len(stack)-1]
				continue
			}
			emitSeg(cur, top.End, top)
			stack = stack[:len(stack)-1]
			next, ok := addrStep(top.End, 1)
			if !ok {
				hasCur = false
				stack = stack[:0]
				break
			}
			cur = next
		}
	}

	for _, r := range ranges {
		if hasCur && cur.Is4() != r.Start.Is4() {
			flushAll()
			hasCur = false
		}
		if hasCur && cur.Compare(r.Start) < 0 {
			flushBefore(r.Start)
		}
		kept := stack[:0]
		for _, s := range stack {
			if s.End.Compare(r.Start) >= 0 {
				kept = append(kept, s)
			}
		}
		stack = kept
		if !hasCur || len(stack) == 0 || cur.Compare(r.Start) < 0 {
			cur, hasCur = r.Start, true
		}
		pos := len(stack)
		for pos > 0 && stack[pos-1].End.Compare(r.End) < 0 {
			pos--
		}
		stack = slices.Insert(stack, pos, r)
	}
	flushAll()
	return out
}

func rebuildASNTable() {
	total := 0
	for _, src := range cfg.Identity.IPInfoASN {
		total += len(asnFileRanges[src])
	}
	var allRanges []AsnRange
	if total > 0 {
		allRanges = make([]AsnRange, 0, total)
		for _, src := range cfg.Identity.IPInfoASN {
			allRanges = append(allRanges, asnFileRanges[src]...)
		}
		allRanges = flattenASNRanges(allRanges)
	}

	if len(allRanges) > 0 {
		asnSnap.Store(&asnLookupTable{ranges: allRanges})
		if logIdentity {
			log.Printf("[IDENTITY-ASN] Rebuilt routing arrays. Loaded %d disjoint IP/ASN boundaries globally.", len(allRanges))
		}
	} else {
		asnSnap.Store(&asnLookupTable{ranges: nil})
		if logIdentity {
			log.Printf("[IDENTITY-ASN] Rebuilt routing arrays. No IP/ASN boundaries active.")
		}
	}
}

func fastExtractJSONBytes(line, key []byte) []byte {
	idx := bytes.Index(line, key)
	if idx < 0 {
		return nil
	}
	s := line[idx+len(key):]
	colon := bytes.IndexByte(s, ':')
	if colon < 0 {
		return nil
	}
	s = s[colon+1:]
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	if len(s) == 0 || s[0] != '"' {
		return nil
	}
	s = s[1:]

	for end := 0; ; {
		i := bytes.IndexByte(s[end:], '"')
		if i < 0 {
			return nil
		}
		end += i
		bsCount := 0
		for j := end - 1; j >= 0 && s[j] == '\\'; j-- {
			bsCount++
		}
		if bsCount%2 == 0 {
			return s[:end]
		}
		end++
	}
}

var (
	keyStartIP     = []byte(`"start_ip"`)
	keyEndIP       = []byte(`"end_ip"`)
	keyNetwork     = []byte(`"network"`)
	keyASN         = []byte(`"asn"`)
	keyASName      = []byte(`"as_name"`)
	keyName        = []byte(`"name"`)
	keyCountryCode = []byte(`"country_code"`)
	keyCountry     = []byte(`"country"`)
)

func internUpperBytes(si strInterner, raw []byte, ensureAS bool) string {
	if len(raw) == 0 {
		return ""
	}
	hasAS := len(raw) >= 2 && (raw[0] == 'A' || raw[0] == 'a') && (raw[1] == 'S' || raw[1] == 's')
	needCopy := ensureAS && !hasAS
	if !needCopy {
		for _, c := range raw {
			if c >= 'a' && c <= 'z' {
				needCopy = true
				break
			}
		}
		if !needCopy {
			return si.bytes(raw)
		}
	}

	var stack [32]byte
	buf := stack[:0]
	if ensureAS && !hasAS {
		buf = append(buf, 'A', 'S')
	}
	for _, c := range raw {
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		buf = append(buf, c)
	}
	return si.bytes(buf)
}

func parseASNStream(r io.Reader) []AsnRange {
	var ranges []AsnRange
	intern := make(strInterner, 4096)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)

	linesProcessed := 0
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] == '[' || line[0] == ']' {
			continue
		}

		asnBytes := fastExtractJSONBytes(line, keyASN)
		if len(asnBytes) == 0 {
			continue
		}

		var start, end netip.Addr
		var ok bool
		if netBytes := fastExtractJSONBytes(line, keyNetwork); len(netBytes) > 0 {
			if prefix, err := ParsePrefixUnmapped(string(netBytes)); err == nil {
				start, end, ok = prefix.Masked().Addr(), lastAddr(prefix), true
			}
		} else {
			sBytes := fastExtractJSONBytes(line, keyStartIP)
			eBytes := fastExtractJSONBytes(line, keyEndIP)
			if len(sBytes) > 0 && len(eBytes) > 0 {
				s, err1 := netip.ParseAddr(string(sBytes))
				e, err2 := netip.ParseAddr(string(eBytes))
				if err1 == nil && err2 == nil {
					start, end, ok = s, e, true
				}
			}
		}

		if ok {
			start, end = start.Unmap(), end.Unmap()
			if start.Is4() != end.Is4() || !addrMatchesIPVersion(start) {
				continue
			}
			if start.Compare(end) > 0 {
				start, end = end, start
			}

			ownerBytes := fastExtractJSONBytes(line, keyASName)
			if len(ownerBytes) == 0 {
				ownerBytes = fastExtractJSONBytes(line, keyName)
			}
			ccBytes := fastExtractJSONBytes(line, keyCountryCode)
			if len(ccBytes) == 0 {
				ccBytes = fastExtractJSONBytes(line, keyCountry)
			}

			ranges = append(ranges, AsnRange{
				Start:   start,
				End:     end,
				ASN:     internUpperBytes(intern, asnBytes, true),
				Name:    intern.bytes(ownerBytes),
				Country: internUpperBytes(intern, ccBytes, false),
			})
		}

		if linesProcessed++; linesProcessed%10000 == 0 {
			time.Sleep(time.Millisecond)
		}
	}

	if err := scanner.Err(); err != nil && (logIdentity || logSystem) {
		log.Printf("[IDENTITY-ASN] WARNING: Partial scanner error during ASN parsing: %v", err)
	}
	return ranges
}

func lastAddr(p netip.Prefix) netip.Addr {
	addr := p.Masked().Addr()
	if addr.Is4() {
		b := addr.As4()
		var mask uint32
		if p.Bits() < 32 {
			mask = uint32(0xffffffff) >> p.Bits()
		}
		binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|mask)
		return netip.AddrFrom4(b)
	}

	b := addr.As16()
	rem := 128 - p.Bits()
	for i := 15; i >= 0 && rem > 0; i-- {
		if rem >= 8 {
			b[i] = 0xff
			rem -= 8
		} else {
			b[i] |= byte((1 << rem) - 1)
			rem = 0
		}
	}
	return netip.AddrFrom16(b)
}
