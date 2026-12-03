/*
File:    identity.go
Version: 3.0.0
Last Updated: 03-Dec-2026 08:53 CET
Description:
  Local client identity resolution and zero-allocation byte parsers for hosts,
  dnsmasq, ISC DHCP, Kea DHCP4 CSV, and odhcpd lease files.

Changes:
  3.0.0  - [CONSOLIDATE/PERF] Merged `identity_parsers.go` into `identity.go`
           (retiring `identity_parsers.go`), replaced `bytes.Fields` and
           `net.ParseMAC` allocations with zero-alloc `nextByteField` and
           `parseCanonMACBytes` (also rejecting all-zero/non-EUI48 MACs),
           replaced `dns.ReverseAddr` IP re-parsing with stack-buffered
           `reverseARPAKey`, and added `hasNullBlock` to `identitySnapshot` so
           `LookupIPsByNameLower` skips label-boundary walks when no `0.0.0.0` /
           `::` sinkhole entries exist.
  2.18.0 - [FIX/MEM] Removed retained `parsedFile.seen` map, skipped
           `arpaToNames` PTR registration for unspecified sinkhole IPs, and
           stripped trailing dots from hostnames.
  2.17.0 - [OPTIMIZE/DEDUP] Wired `startTicker` for periodic identity polling
           and merged duplicate startup summary logs in `InitIdentity`.
  2.16.0 - [OPTIMIZE/DEDUP] Extracted `addrMatchesIPVersion`, deduplicated
           `mergePartial` via `slices.Contains`, and simplified `filterNullIPs`.
  2.15.0 - [FIX] Canonicalized parsed IP strings in `storeEntry` and tracked
           `fileSize` alongside `cachedAt` mtime in `parsedFile`.
  2.14.0 - [FIX] Enabled startup messages and file warnings when `logSystem` or
           `logIdentity` is active.
  2.13.0 - [SECURITY/FIX] Bounded periodic `pollIdentity` loop to `shutdownCh`.
  2.12.0 - [REFACTOR] Consolidated file parsing loops in `pollIdentity`.
  2.11.0 - [LOGGING] Controlled rebuild logs via `logIdentity`.
  2.10.0 - [SECURITY/FIX] Triggered identity map rebuild when source files are deleted.
*/

package main

import (
	"bytes"
	"cmp"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	kindHosts   = "hosts"
	kindDnsmasq = "dnsmasq"
	kindIsc     = "isc"
	kindKea     = "kea"
	kindOdhcpd  = "odhcpd"
)

type identitySnapshot struct {
	ipToName     map[string]string
	macToName    map[string]string
	nameToIPs    map[string][]netip.Addr
	arpaToNames  map[string][]string
	hasNullBlock bool
}

var identSnap atomic.Pointer[identitySnapshot]

func init() {
	identSnap.Store(&identitySnapshot{
		ipToName:    make(map[string]string),
		macToName:   make(map[string]string),
		nameToIPs:   make(map[string][]netip.Addr),
		arpaToNames: make(map[string][]string),
	})
}

type parsedFile struct {
	cachedAt    time.Time
	fileSize    int64
	ipToName    map[string]string
	macToName   map[string]string
	nameToIPs   map[string][]netip.Addr
	arpaToNames map[string][]string
}

var (
	fileCache  = make(map[string]*parsedFile)
	identityMu sync.Mutex
)

func addrMatchesIPVersion(addr netip.Addr) bool {
	addr = addr.Unmap()
	switch ipVersionSupport {
	case "ipv4":
		return addr.Is4()
	case "ipv6":
		return addr.Is6()
	default:
		return addr.IsValid()
	}
}

func nextByteField(b []byte) (field, rest []byte) {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r') {
		i++
	}
	b = b[i:]
	if len(b) == 0 {
		return nil, nil
	}
	j := 0
	for j < len(b) && b[j] != ' ' && b[j] != '\t' && b[j] != '\r' {
		j++
	}
	return b[:j], b[j:]
}

func parseCanonMACBytes(b []byte) (string, bool) {
	if len(b) == 17 && b[2] == ':' && b[5] == ':' && b[8] == ':' && b[11] == ':' && b[14] == ':' {
		var out [17]byte
		var nonZero byte
		for i := range 6 {
			off := i * 3
			hi := parseHexNibble(b[off])
			lo := parseHexNibble(b[off+1])
			if hi > 15 || lo > 15 {
				return "", false
			}
			nonZero |= (hi << 4) | lo
			if i > 0 {
				out[off-1] = ':'
			}
			out[off] = hexDigits[hi]
			out[off+1] = hexDigits[lo]
		}
		if nonZero == 0 {
			return "", false
		}
		return string(out[:]), true
	}
	if len(b) >= 11 && len(b) <= 32 {
		if mac, err := net.ParseMAC(string(b)); err == nil && len(mac) == 6 {
			if mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5] != 0 {
				return mac.String(), true
			}
		}
	}
	return "", false
}

func reverseARPAKey(addr netip.Addr) string {
	var buf [72]byte
	out := buf[:0]
	if addr.Is4() {
		b := addr.As4()
		out = strconv.AppendUint(out, uint64(b[3]), 10)
		out = append(out, '.')
		out = strconv.AppendUint(out, uint64(b[2]), 10)
		out = append(out, '.')
		out = strconv.AppendUint(out, uint64(b[1]), 10)
		out = append(out, '.')
		out = strconv.AppendUint(out, uint64(b[0]), 10)
		out = append(out, ".in-addr.arpa"...)
		return string(out)
	}
	b := addr.As16()
	for i := 15; i >= 0; i-- {
		out = append(out, hexDigits[b[i]&0x0f], '.', hexDigits[b[i]>>4], '.')
	}
	out = append(out, "ip6.arpa"...)
	return string(out)
}

func InitIdentity() {
	InitASN()

	totalLeases := len(cfg.Identity.DnsmasqLeases) + len(cfg.Identity.IscLeases) +
		len(cfg.Identity.KeaLeases) + len(cfg.Identity.OdhcpdLeases)
	if len(cfg.Identity.HostsFiles) == 0 && totalLeases == 0 {
		if logIdentity || logSystem {
			log.Println("[IDENTITY] No local lease/hosts files configured — local identity resolution disabled.")
		}
		return
	}

	pollInterval := cfg.Identity.PollInterval
	var interval time.Duration
	modeDesc := "loading ONCE at startup (poll_interval: 0)"
	if pollInterval != 0 {
		if pollInterval < 0 {
			pollInterval = 30
		} else {
			pollInterval = max(pollInterval, 5)
		}
		interval = time.Duration(pollInterval) * time.Second
		modeDesc = "poll interval: " + interval.String()
	}

	if logIdentity || logSystem {
		log.Printf("[IDENTITY] Initialising: %d hosts file(s), %d lease file(s) (dnsmasq:%d isc:%d kea:%d odhcpd:%d), %s",
			len(cfg.Identity.HostsFiles), totalLeases,
			len(cfg.Identity.DnsmasqLeases), len(cfg.Identity.IscLeases),
			len(cfg.Identity.KeaLeases), len(cfg.Identity.OdhcpdLeases), modeDesc)
	}

	pollIdentity()
	startTicker(interval, pollIdentity)
}

func LookupNameByMACOrIP(mac, ip string) string {
	snap := identSnap.Load()
	if mac != "" {
		if name := snap.macToName[mac]; name != "" {
			return name
		}
	}
	return snap.ipToName[ip]
}

func LookupIPsByNameLower(name string) ([]netip.Addr, string) {
	snap := identSnap.Load()
	if addrs := snap.nameToIPs[name]; len(addrs) > 0 {
		return addrs, name
	}
	if !snap.hasNullBlock {
		return nil, ""
	}
	for search := name; ; {
		idx := strings.IndexByte(search, '.')
		if idx < 0 {
			return nil, ""
		}
		search = search[idx+1:]
		if addrs := snap.nameToIPs[search]; slices.ContainsFunc(addrs, netip.Addr.IsUnspecified) {
			return addrs, search
		}
	}
}

func LookupNamesByARPA(arpa string) []string {
	return identSnap.Load().arpaToNames[arpa]
}

func pollIdentity() {
	identityMu.Lock()
	defer identityMu.Unlock()

	hint := len(identSnap.Load().ipToName) + 8
	freshIP := make(map[string]string, hint)
	freshMAC := make(map[string]string, hint)
	freshName := make(map[string][]netip.Addr, hint)
	freshARPA := make(map[string][]string, hint)

	anyChanged := false
	activePaths := make(map[string]bool)

	for _, src := range [5]struct {
		paths []string
		kind  string
	}{
		{cfg.Identity.HostsFiles, kindHosts},
		{cfg.Identity.DnsmasqLeases, kindDnsmasq},
		{cfg.Identity.IscLeases, kindIsc},
		{cfg.Identity.KeaLeases, kindKea},
		{cfg.Identity.OdhcpdLeases, kindOdhcpd},
	} {
		for _, path := range src.paths {
			activePaths[path] = true
			pf, changed := getOrParse(path, src.kind)
			anyChanged = anyChanged || changed
			if pf != nil {
				mergePartial(pf, freshIP, freshMAC, freshName, freshARPA)
			}
		}
	}

	for path := range fileCache {
		if !activePaths[path] {
			delete(fileCache, path)
			anyChanged = true
			if logIdentity {
				log.Printf("[IDENTITY] Garbage collected removed file source: %s", path)
			}
		}
	}
	if !anyChanged {
		return
	}

	cleanedNames, hasNullBlock := filterNullIPs(freshName)
	if len(cleanedNames) > 0 && logIdentity {
		log.Printf("[IDENTITY] Cleaned %d hostnames: removed NULL-IPs (0.0.0.0 or ::) because valid alternate IPs were present: %s",
			len(cleanedNames), strings.Join(cleanedNames, ", "))
	}

	identSnap.Store(&identitySnapshot{
		ipToName:     freshIP,
		macToName:    freshMAC,
		nameToIPs:    freshName,
		arpaToNames:  freshARPA,
		hasNullBlock: hasNullBlock,
	})

	if logIdentity {
		log.Printf("[IDENTITY] Maps rebuilt: %d IPs, %d MACs, %d hostnames, %d PTR records",
			len(freshIP), len(freshMAC), len(freshName), len(freshARPA))
	}
}

func getOrParse(path, kind string) (*parsedFile, bool) {
	info, err := os.Stat(path)
	if err != nil {
		if _, exists := fileCache[path]; exists {
			delete(fileCache, path)
			if logIdentity || logSystem {
				log.Printf("[IDENTITY] WARNING: File %s was removed. Clearing from memory to purge stale records.", path)
			}
			return nil, true
		}
		if logIdentity || logSystem {
			log.Printf("[IDENTITY] WARNING: Cannot stat %s: %v — skipping", path, err)
		}
		return nil, false
	}

	mtime, fsize := info.ModTime(), info.Size()
	if cached, ok := fileCache[path]; ok && cached.cachedAt.Equal(mtime) && cached.fileSize == fsize {
		return cached, false
	}

	if logIdentity {
		log.Printf("[IDENTITY] Loading/Parsing modified %s file: %s", kind, path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if logIdentity || logSystem {
			log.Printf("[IDENTITY] WARNING: Cannot read %s: %v — skipping", path, err)
		}
		return nil, false
	}

	var pf *parsedFile
	switch kind {
	case kindDnsmasq:
		pf = parseDnsmasqLeasesBytes(data)
	case kindIsc:
		pf = parseIscLeasesBytes(data)
	case kindKea:
		pf = parseKeaLeasesBytes(data)
	case kindOdhcpd:
		pf = parseOdhcpdLeasesBytes(data)
	default:
		pf = parseHostsBytes(data)
	}
	pf.cachedAt, pf.fileSize = mtime, fsize
	fileCache[path] = pf

	if logIdentity {
		log.Printf("[IDENTITY] Parsed %s file %s: %d IPs, %d MACs, %d hostnames",
			kind, path, len(pf.ipToName), len(pf.macToName), len(pf.nameToIPs))
	}
	return pf, true
}

func mergeSliceMap[T comparable](dst, src map[string][]T) {
	for k, v := range src {
		if existing, ok := dst[k]; ok {
			for _, item := range v {
				if !slices.Contains(existing, item) {
					existing = append(existing, item)
				}
			}
			dst[k] = existing
		} else {
			dst[k] = slices.Clone(v)
		}
	}
}

func mergePartial(pf *parsedFile, freshIP, freshMAC map[string]string, freshName map[string][]netip.Addr, freshARPA map[string][]string) {
	for k, v := range pf.ipToName {
		freshIP[k] = v
	}
	for k, v := range pf.macToName {
		freshMAC[k] = v
	}
	mergeSliceMap(freshName, pf.nameToIPs)
	mergeSliceMap(freshARPA, pf.arpaToNames)
}

func newParsedFile() *parsedFile {
	return &parsedFile{
		ipToName:    make(map[string]string),
		macToName:   make(map[string]string),
		nameToIPs:   make(map[string][]netip.Addr),
		arpaToNames: make(map[string][]string),
	}
}

func storeEntry(ip, rawName string, pf *parsedFile) string {
	cleanName := strings.TrimSuffix(rawName, ".")
	if cleanName == "" {
		return ""
	}
	parsedAddr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	parsedAddr = parsedAddr.Unmap().WithZone("")
	if !addrMatchesIPVersion(parsedAddr) {
		return ""
	}

	shortName, _, _ := strings.Cut(cleanName, ".")
	shortName = cmp.Or(shortName, cleanName)

	fullKey := lowerTrimDot(cleanName)
	isUnspec := parsedAddr.IsUnspecified()

	if !slices.Contains(pf.nameToIPs[fullKey], parsedAddr) {
		pf.nameToIPs[fullKey] = append(pf.nameToIPs[fullKey], parsedAddr)
		if !isUnspec {
			key := reverseARPAKey(parsedAddr)
			pf.arpaToNames[key] = append(pf.arpaToNames[key], cleanName)
		}
	}

	if !isUnspec && !parsedAddr.IsLoopback() {
		pf.ipToName[parsedAddr.String()] = shortName
	}
	return shortName
}

func filterNullIPs(nameToIPs map[string][]netip.Addr) ([]string, bool) {
	var cleaned []string
	anyNullRemaining := false

	for name, addrs := range nameToIPs {
		if len(addrs) == 1 {
			if addrs[0].IsUnspecified() {
				anyNullRemaining = true
			}
			continue
		}
		hasNull, hasValid := false, false
		for _, a := range addrs {
			if a.IsUnspecified() {
				hasNull = true
			} else {
				hasValid = true
			}
		}
		if !hasNull {
			continue
		}
		if !hasValid {
			anyNullRemaining = true
			continue
		}

		filtered := make([]netip.Addr, 0, len(addrs)-1)
		for _, a := range addrs {
			if !a.IsUnspecified() {
				filtered = append(filtered, a)
			}
		}
		nameToIPs[name] = filtered
		cleaned = append(cleaned, name)
	}
	return cleaned, anyNullRemaining
}

// ---------------------------------------------------------------------------
// Hosts & DHCP Lease Byte Parsers (merged from identity_parsers.go)
// ---------------------------------------------------------------------------

func splitLine(data []byte) (line, rest []byte) {
	idx := bytes.IndexByte(data, '\n')
	if idx < 0 {
		return data, nil
	}
	line = data[:idx]
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return line, data[idx+1:]
}

func parseLines(data []byte, fn func(pf *parsedFile, line []byte)) *parsedFile {
	pf := newParsedFile()
	linesProcessed := 0

	for len(data) > 0 {
		line, rest := splitLine(data)
		data = rest

		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		fn(pf, line)

		if linesProcessed++; linesProcessed%10000 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	return pf
}

func storeMACBytes(pf *parsedFile, rawMAC []byte, shortName string) {
	if shortName != "" && len(rawMAC) > 0 {
		if canon, ok := parseCanonMACBytes(rawMAC); ok {
			pf.macToName[canon] = shortName
		}
	}
}

func parseHostsBytes(data []byte) *parsedFile {
	return parseLines(data, func(pf *parsedFile, line []byte) {
		if line[0] == '#' {
			return
		}
		if ci := bytes.IndexByte(line, '#'); ci >= 0 {
			line = bytes.TrimSpace(line[:ci])
			if len(line) == 0 {
				return
			}
		}

		ipTok, rest := nextByteField(line)
		if len(rest) == 0 {
			return
		}
		ipStr := string(ipTok)

		for len(rest) > 0 {
			var name []byte
			name, rest = nextByteField(rest)
			if len(name) == 0 {
				break
			}
			storeEntry(ipStr, string(name), pf)
		}
	})
}

func parseDnsmasqLeasesBytes(data []byte) *parsedFile {
	return parseLines(data, func(pf *parsedFile, line []byte) {
		_, rest := nextByteField(line)
		macTok, rest := nextByteField(rest)
		ipTok, rest := nextByteField(rest)
		nameTok, _ := nextByteField(rest)
		if len(nameTok) == 0 || (len(nameTok) == 1 && nameTok[0] == '*') {
			return
		}
		storeMACBytes(pf, macTok, storeEntry(string(ipTok), string(nameTok), pf))
	})
}

func parseIscLeasesBytes(data []byte) *parsedFile {
	var (
		inLease     bool
		leaseIP     string
		leaseMAC    []byte
		leaseName   string
		leaseActive bool
	)

	return parseLines(data, func(pf *parsedFile, line []byte) {
		if after, ok := bytes.CutPrefix(line, []byte("lease ")); ok {
			inLease, leaseMAC, leaseName, leaseActive = true, nil, "", false
			leaseIP = string(bytes.TrimSpace(bytes.TrimSuffix(bytes.TrimSpace(after), []byte("{"))))
			return
		}
		if !inLease {
			return
		}
		if len(line) == 1 && line[0] == '}' {
			if leaseActive && leaseName != "" {
				storeMACBytes(pf, leaseMAC, storeEntry(leaseIP, leaseName, pf))
			}
			inLease = false
			return
		}
		if after, ok := bytes.CutPrefix(line, []byte("binding state ")); ok {
			state := bytes.TrimSpace(bytes.TrimSuffix(after, []byte(";")))
			leaseActive = string(state) == "active" || string(state) == "static"
			return
		}
		if after, ok := bytes.CutPrefix(line, []byte("hardware ethernet ")); ok {
			leaseMAC = bytes.TrimSpace(bytes.TrimSuffix(after, []byte(";")))
			return
		}
		if after, ok := bytes.CutPrefix(line, []byte("client-hostname ")); ok {
			leaseName = string(bytes.TrimSpace(bytes.Trim(bytes.TrimSuffix(after, []byte(";")), `"`)))
		}
	})
}

func parseKeaLeasesBytes(data []byte) *parsedFile {
	firstLine := true
	return parseLines(data, func(pf *parsedFile, line []byte) {
		if firstLine {
			firstLine = false
			if bytes.HasPrefix(line, []byte("address,")) {
				return
			}
		}
		var cols [10][]byte
		rest := line
		for i := range cols {
			idx := bytes.IndexByte(rest, ',')
			if idx < 0 {
				if i < 9 {
					return
				}
				cols[i] = rest
				break
			}
			cols[i], rest = rest[:idx], rest[idx+1:]
		}
		stateBytes := bytes.TrimSpace(cols[9])
		nameBytes := bytes.TrimSpace(cols[8])
		if len(stateBytes) != 1 || stateBytes[0] != '0' || len(nameBytes) == 0 {
			return
		}
		shortName := storeEntry(string(bytes.TrimSpace(cols[0])), string(nameBytes), pf)
		storeMACBytes(pf, bytes.TrimSpace(cols[1]), shortName)
	})
}

func parseOdhcpdLeasesBytes(data []byte) *parsedFile {
	return parseLines(data, func(pf *parsedFile, line []byte) {
		if line[0] != '#' {
			return
		}
		_, rest := nextByteField(line[1:])
		macTok, rest := nextByteField(rest)
		_, rest = nextByteField(rest)
		nameTok, rest := nextByteField(rest)
		_, rest = nextByteField(rest)
		addrTok, rest := nextByteField(rest)
		if len(addrTok) == 0 || len(nameTok) == 0 || (len(nameTok) == 1 && nameTok[0] == '-') {
			return
		}

		hostname := string(nameTok)
		var shortName string
		for len(addrTok) > 0 {
			ipBytes := addrTok
			if slash := bytes.IndexByte(ipBytes, '/'); slash >= 0 {
				ipBytes = ipBytes[:slash]
			}
			if sn := storeEntry(string(ipBytes), hostname, pf); sn != "" && shortName == "" {
				shortName = sn
			}
			addrTok, rest = nextByteField(rest)
		}
		storeMACBytes(pf, macTok, shortName)
	})
}
