/*
File:    webui_api.go
Version: 2.1.0
Last Updated: 03-Dec-2026 10:57 CET
Description:
  JSON API endpoints, client-tracking/blocking handlers, and live SSE log
  broadcaster/persistence for the sdproxy Web UI.

Changes:
  2.1.0  - [FIX/SECURITY] Fixed `getKnownClients` dropping IPv6 global-unicast
           LAN clients, public-IP talkers, and blocked public IPs due to an
           inverted `!isBogonAddr(parsedIP)` filter (now rejecting only
           invalid, unspecified, multicast, and broadcast addresses), and
           rejected negative or unbounded override durations in `handleApiSet`.
  2.0.0  - [CONSOLIDATE/PERF] Merged `webui_logs.go` into `webui_api.go`
           (retiring `webui_logs.go`), eliminated `statClientSeen.Snapshot()`
           and `net.ParseMAC` heap allocations in `getKnownClients`, removed
           duplicate `isAuthed` checks, enforced EUI-48 MAC validation, and
           switched client sorting to `slices.SortStableFunc`.
  1.23.0 - [PERF/FIX] Replaced `statTopTalkers.Export()` in `getKnownClients`
           with `forEachActiveTalker`, wired `isBogonAddr`, and added SSE
           `: ping` keepalives in `handleApiLogs`.
  1.22.0 - [OPTIMIZE/DEDUP] Extracted `requireAuthedPost`, `writeAuthedJSON`,
           and `applyWebUIClientBlock`, and wired `WebUILogStreamer.Subscribe`.
  1.21.0 - [FIX] Checked `webuiClientBlocks.Load(id)` before evicting at capacity.
  1.20.0 - [CRITICAL/FIX] Enforced per-write deadlines on SSE `/api/logs` writes.
  1.19.0 - [CLEANUP] Guarded routine client block notices with `logWebUI && !logSimple`.
  1.18.0 - [SECURITY/FIX] Validated group existence in `handleApiSet`.
  1.17.0 - [FEAT/FIX] Included MACs from `statClientSeen` in `getKnownClients`.
  1.16.0 - [SECURITY/FIX] Validated rule actions and domains in `handleApiRulesSet`.
*/

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

func writeJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func sendAPIError(w http.ResponseWriter, errStr string) {
	writeJSON(w, map[string]any{"ok": false, "error": errStr})
}

func sendAPISuccess(w http.ResponseWriter, extra map[string]any) {
	res := map[string]any{"ok": true}
	maps.Copy(res, extra)
	writeJSON(w, res)
}

func requireAuthedPost(w http.ResponseWriter, r *http.Request, maxBytes int64) bool {
	if !isAuthed(r) {
		sendAPIError(w, "unauthorized")
		return false
	}
	if r.Method != http.MethodPost {
		sendAPIError(w, "method not allowed")
		return false
	}
	if maxBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	}
	return true
}

func writeAuthedJSON(w http.ResponseWriter, r *http.Request, payload any) {
	if !isAuthed(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeJSON(w, payload)
}

func handleApiSet(w http.ResponseWriter, r *http.Request) {
	if !requireAuthedPost(w, r, 32*1024) {
		return
	}
	if err := r.ParseForm(); err != nil {
		sendAPIError(w, "invalid form")
		return
	}

	group := strings.ToLower(strings.TrimSpace(r.FormValue("group")))
	mode := strings.ToUpper(strings.TrimSpace(r.FormValue("mode")))
	var dur int
	if rawDur := strings.TrimSpace(r.FormValue("duration")); rawDur != "" {
		parsedDur, err := strconv.Atoi(rawDur)
		if err != nil || parsedDur < 0 || parsedDur > 525600 {
			sendAPIError(w, "invalid duration")
			return
		}
		dur = parsedDur
	}

	if group == "" {
		sendAPIError(w, "missing group")
		return
	}
	if _, exists := cfg.Groups[group]; !exists {
		sendAPIError(w, "unknown group")
		return
	}
	if !isValidOverrideMode(mode) {
		sendAPIError(w, "invalid mode")
		return
	}

	resultingMode := SetGroupOverride(group, mode, dur)
	sendAPISuccess(w, map[string]any{"group": group, "mode": resultingMode, "duration": dur})
}

func handleApiStats(w http.ResponseWriter, r *http.Request) {
	writeAuthedJSON(w, r, GetStats())
}

func handleApiReset(w http.ResponseWriter, r *http.Request) {
	if !requireAuthedPost(w, r, 0) {
		return
	}
	ResetStats()
	WebUILogStreamer.Clear()
	SaveLogs()
	sendAPISuccess(w, nil)
}

func handleApiLogs(w http.ResponseWriter, r *http.Request) {
	if !isAuthed(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	limit := 500
	if rawLim, ok := rawQueryParam(r.URL.RawQuery, "limit"); ok {
		if parsed, err := strconv.Atoi(rawLim); err == nil {
			limit = parsed
		}
	}
	limit = min(max(limit, 10), logRingSize)

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")

	rc := http.NewResponseController(w)
	ch, history, unsub := WebUILogStreamer.Subscribe(limit)
	defer unsub()

	writeSSE := func(line string) bool {
		for line != "" {
			var part string
			var hasNL bool
			part, line, hasNL = strings.Cut(line, "\n")
			if _, err := fmt.Fprintf(w, "data: %s\n", part); err != nil {
				return false
			}
			if !hasNL {
				break
			}
		}
		_, err := fmt.Fprint(w, "\n")
		return err == nil
	}

	_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
	for _, line := range history {
		if !writeSSE(line) {
			return
		}
	}
	flusher.Flush()

	pingTicker := time.NewTicker(20 * time.Second)
	defer pingTicker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-shutdownCh:
			return
		case <-pingTicker.C:
			_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case line := <-ch:
			_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !writeSSE(line) {
				return
			}
			flusher.Flush()
		}
	}
}

type RulesResponse struct {
	Rules  []CustomRule `json:"rules"`
	Groups []string     `json:"groups"`
}

func handleApiRulesGet(w http.ResponseWriter, r *http.Request) {
	if !isAuthed(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	groups := append([]string{"global"}, slices.Sorted(maps.Keys(cfg.Groups))...)
	writeJSON(w, RulesResponse{Rules: GetRules(), Groups: groups})
}

func handleApiRulesSet(w http.ResponseWriter, r *http.Request) {
	if !requireAuthedPost(w, r, 1*1024*1024) {
		return
	}

	var newRules []CustomRule
	if err := json.NewDecoder(r.Body).Decode(&newRules); err != nil {
		sendAPIError(w, "invalid payload")
		return
	}

	sanitized := make([]CustomRule, 0, len(newRules))
	for _, rule := range newRules {
		dom := normalizeDomain(rule.Domain)
		if dom == "" {
			continue
		}
		act := strings.ToUpper(strings.TrimSpace(rule.Action))
		if act != "ALLOW" && act != "BLOCK" {
			sendAPIError(w, "invalid rule action: "+rule.Action)
			return
		}
		sanitized = append(sanitized, CustomRule{
			Domain:  dom,
			Action:  act,
			Group:   cmp.Or(strings.ToLower(strings.TrimSpace(rule.Group)), "global"),
			Enabled: rule.Enabled,
		})
	}

	SetRules(sanitized)
	SaveRules()
	sendAPISuccess(w, nil)
}

func handleApiCacheGet(w http.ResponseWriter, r *http.Request) {
	writeAuthedJSON(w, r, DumpCache())
}

func handleApiGroups(w http.ResponseWriter, r *http.Request) {
	if !isAuthed(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	desk, mob := buildGroupsHTML()
	writeJSON(w, map[string]string{"desktop": desk, "mobile": mob})
}

// ---------------------------------------------------------------------------
// Client Tracking & Enforcement Interfaces
// ---------------------------------------------------------------------------

type ClientInfo struct {
	ID        string `json:"id"`
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Name      string `json:"name"`
	IsBlocked bool   `json:"is_blocked"`
	IsRandMAC bool   `json:"is_rand_mac"`
	LastSeen  int64  `json:"last_seen"`
}

type clientSortWrapper struct {
	info ClientInfo
	addr netip.Addr
	isIP bool
}

func isRandomizedMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	switch mac[1] | 0x20 {
	case '2', '6', 'a', 'e':
		return true
	}
	return false
}

func forEachActiveTalker(fn func(ip, name string)) {
	minHour := (time.Now().Unix() / 3600) - int64(retentionHours()) + 1
	for _, shard := range statTopTalkers.shards {
		shard.mu.Lock()
		for ep, bucket := range shard.hourlyHits {
			if ep >= minHour {
				for k := range bucket {
					fn(k.id, k.hint)
				}
			}
		}
		shard.mu.Unlock()
	}
}

func countWebUIClientBlocks() int {
	n := 0
	webuiClientBlocks.Range(func(_, _ any) bool {
		n++
		return true
	})
	return n
}

func applyWebUIClientBlock(id string, block bool, count *int) bool {
	if block {
		if _, exists := webuiClientBlocks.Load(id); exists {
			return false
		}
		c := 0
		if count != nil {
			c = *count
		} else {
			c = countWebUIClientBlocks()
		}
		if c >= 1000 {
			webuiClientBlocks.Range(func(k, _ any) bool {
				webuiClientBlocks.Delete(k)
				c--
				return false
			})
		}
		webuiClientBlocks.Store(id, true)
		if count != nil {
			*count = c + 1
		}
		return true
	}

	if _, loaded := webuiClientBlocks.LoadAndDelete(id); loaded {
		if count != nil {
			*count--
		}
		return true
	}
	return false
}

func getKnownClients() []ClientInfo {
	clientsMap := make(map[string]*ClientInfo, 64)

	if arpMap := arpSnap.Load(); arpMap != nil {
		for ip, mac := range *arpMap {
			clientsMap[ip] = &ClientInfo{ID: ip, IP: ip, MAC: mac}
		}
	}

	byMAC := make(map[string]*ClientInfo, len(clientsMap))
	for _, c := range clientsMap {
		if c.MAC != "" {
			if _, seen := byMAC[c.MAC]; !seen {
				byMAC[c.MAC] = c
			}
		}
	}

	upsertIPName := func(ip, name string) {
		if c, ok := clientsMap[ip]; ok {
			if c.Name == "" && name != "" {
				c.Name = name
			}
		} else {
			clientsMap[ip] = &ClientInfo{ID: ip, IP: ip, Name: name}
		}
	}

	if idSnap := identSnap.Load(); idSnap != nil {
		for ip, name := range idSnap.ipToName {
			upsertIPName(ip, name)
		}
		for mac, name := range idSnap.macToName {
			if c, found := byMAC[mac]; found {
				if c.Name == "" {
					c.Name = name
				}
				continue
			}
			entry := &ClientInfo{ID: mac, MAC: mac, Name: name}
			clientsMap[mac] = entry
			byMAC[mac] = entry
		}
	}

	forEachActiveTalker(upsertIPName)

	webuiClientBlocks.Range(func(key, _ any) bool {
		kStr := key.(string)
		if c, ok := clientsMap[kStr]; ok {
			c.IsBlocked = true
		} else if c, ok := byMAC[kStr]; ok {
			c.IsBlocked = true
		} else {
			c = &ClientInfo{ID: kStr, IsBlocked: true}
			if _, err := netip.ParseAddr(kStr); err == nil {
				c.IP = kStr
			} else {
				c.MAC = kStr
				byMAC[kStr] = c
			}
			clientsMap[kStr] = c
		}
		return true
	})

	for _, sh := range statClientSeen.shards {
		sh.mu.RLock()
		for k, cell := range sh.seen {
			ts := cell.Load()
			if c, ok := clientsMap[k]; ok {
				c.LastSeen = max(c.LastSeen, ts)
				continue
			}
			if c, ok := byMAC[k]; ok {
				c.LastSeen = max(c.LastSeen, ts)
				continue
			}
			if macStr, ok := parseCanonMACBytes([]byte(k)); ok {
				if c, ok := byMAC[macStr]; ok {
					c.LastSeen = max(c.LastSeen, ts)
				} else {
					entry := &ClientInfo{ID: macStr, MAC: macStr, LastSeen: ts}
					clientsMap[macStr] = entry
					byMAC[macStr] = entry
				}
			}
		}
		sh.mu.RUnlock()
	}

	wrappers := make([]clientSortWrapper, 0, len(clientsMap))
	for _, v := range clientsMap {
		var parsedIP netip.Addr
		var hasIP bool
		if v.IP != "" {
			a, err := netip.ParseAddr(v.IP)
			if err != nil {
				continue
			}
			parsedIP = a.Unmap().WithZone("")
			if !parsedIP.IsValid() || parsedIP.IsUnspecified() || parsedIP.IsMulticast() || parsedIP == ipv4Broadcast {
				continue
			}
			hasIP = true
		}
		if v.MAC != "" {
			v.IsRandMAC = isRandomizedMAC(v.MAC)
		}
		wrappers = append(wrappers, clientSortWrapper{info: *v, addr: parsedIP, isIP: hasIP})
	}

	slices.SortStableFunc(wrappers, func(a, b clientSortWrapper) int {
		if a.isIP && b.isIP {
			return a.addr.Compare(b.addr)
		}
		if a.isIP != b.isIP {
			if a.isIP {
				return -1
			}
			return 1
		}
		return strings.Compare(a.info.ID, b.info.ID)
	})

	res := make([]ClientInfo, len(wrappers))
	for i, w := range wrappers {
		res[i] = w.info
	}
	return res
}

func handleApiClients(w http.ResponseWriter, r *http.Request) {
	writeAuthedJSON(w, r, getKnownClients())
}

func handleApiClientBlock(w http.ResponseWriter, r *http.Request) {
	if !requireAuthedPost(w, r, 32*1024) {
		return
	}
	if err := r.ParseForm(); err != nil {
		sendAPIError(w, "invalid form")
		return
	}

	id := strings.TrimSpace(r.FormValue("id"))
	action := strings.ToUpper(strings.TrimSpace(r.FormValue("action")))
	if id == "" {
		sendAPIError(w, "missing id parameter")
		return
	}

	if addr, err := netip.ParseAddr(id); err == nil {
		u := addr.Unmap().WithZone("")
		if !u.IsValid() || u.IsUnspecified() || u.IsMulticast() || u == ipv4Broadcast {
			sendAPIError(w, "invalid IP address")
			return
		}
		id = u.String()
	} else if canonMAC, ok := parseCanonMACBytes([]byte(id)); ok {
		id = canonMAC
	} else {
		sendAPIError(w, "invalid identifier format")
		return
	}

	if action != "BLOCK" && action != "UNBLOCK" {
		sendAPIError(w, "invalid action")
		return
	}

	applyWebUIClientBlock(id, action == "BLOCK", nil)
	if logWebUI && !logSimple {
		log.Printf("[WEBUI] Client %q %sed via Web UI.", id, strings.ToLower(action))
	}
	sendAPISuccess(w, nil)
}

func handleApiClientsBulkBlock(w http.ResponseWriter, r *http.Request) {
	if !requireAuthedPost(w, r, 32*1024) {
		return
	}
	if err := r.ParseForm(); err != nil {
		sendAPIError(w, "invalid form")
		return
	}

	action := strings.ToUpper(strings.TrimSpace(r.FormValue("action")))
	if action != "BLOCK" && action != "UNBLOCK" {
		sendAPIError(w, "invalid action")
		return
	}

	block := action == "BLOCK"
	count := countWebUIClientBlocks()
	modifiedCount := 0

	for _, c := range getKnownClients() {
		if (c.IsRandMAC || c.Name == "") && applyWebUIClientBlock(c.ID, block, &count) {
			modifiedCount++
		}
	}

	if logWebUI && !logSimple {
		log.Printf("[WEBUI] Bulk %s applied to %d privacy/unnamed clients natively.", action, modifiedCount)
	}
	sendAPISuccess(w, map[string]any{"modified": modifiedCount})
}

// ---------------------------------------------------------------------------
// Live Log Broadcaster & Persistence (merged from webui_logs.go)
// ---------------------------------------------------------------------------

const logRingSize = 5000

type logBroadcaster struct {
	mu      sync.Mutex
	clients map[chan string]struct{}
	ring    []string
	ringIdx int
}

var WebUILogStreamer = &logBroadcaster{
	clients: make(map[chan string]struct{}),
	ring:    make([]string, 0, logRingSize),
}

func (b *logBroadcaster) appendLocked(line string) {
	if len(b.ring) < logRingSize {
		b.ring = append(b.ring, line)
	} else {
		b.ring[b.ringIdx] = line
		b.ringIdx = (b.ringIdx + 1) % logRingSize
	}
}

func (b *logBroadcaster) snapshotLocked(limit int) []string {
	count := len(b.ring)
	if limit > 0 && count > limit {
		count = limit
	}
	if count == 0 {
		return nil
	}
	if len(b.ring) < logRingSize {
		return slices.Clone(b.ring[len(b.ring)-count:])
	}
	out := make([]string, 0, count)
	startIdx := (b.ringIdx + logRingSize - count) % logRingSize
	if startIdx < b.ringIdx {
		out = append(out, b.ring[startIdx:b.ringIdx]...)
	} else {
		out = append(out, b.ring[startIdx:]...)
		out = append(out, b.ring[:b.ringIdx]...)
	}
	return out
}

func (b *logBroadcaster) Subscribe(limit int) (chan string, []string, func()) {
	ch := make(chan string, limit)
	b.mu.Lock()
	history := b.snapshotLocked(limit)
	b.clients[ch] = struct{}{}
	b.mu.Unlock()

	unsub := func() {
		b.mu.Lock()
		delete(b.clients, ch)
		b.mu.Unlock()
	}
	return ch, history, unsub
}

func (b *logBroadcaster) Write(p []byte) (n int, err error) {
	trimmed := bytes.TrimRight(p, "\r\n")
	var msg string
	if cfg.Logging.StripTime {
		var tsBuf [20]byte
		ts := time.Now().AppendFormat(tsBuf[:0], "2006/01/02 15:04:05 ")
		buf := make([]byte, len(ts)+len(trimmed))
		copy(buf, ts)
		copy(buf[len(ts):], trimmed)
		msg = string(buf)
	} else {
		msg = string(trimmed)
	}

	b.mu.Lock()
	b.appendLocked(msg)
	for c := range b.clients {
		select {
		case c <- msg:
		default:
		}
	}
	b.mu.Unlock()
	return len(p), nil
}

func (b *logBroadcaster) Clear() {
	b.mu.Lock()
	clear(b.ring)
	b.ring = b.ring[:0]
	b.ringIdx = 0
	b.mu.Unlock()
}

func logsPath() string {
	dir := historyDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "webui_logs.json")
}

func isExpiredLogLine(line, minTimeStr string) bool {
	return len(line) > 19 && line[4] == '/' && line[7] == '/' && line[19] == ' ' && line[:19] < minTimeStr
}

func SaveLogs() {
	if !cfg.WebUI.Enabled {
		return
	}
	path := logsPath()
	if path == "" {
		return
	}

	WebUILogStreamer.mu.Lock()
	out := WebUILogStreamer.snapshotLocked(0)
	WebUILogStreamer.mu.Unlock()

	minTimeStr := time.Now().Add(-time.Duration(retentionHours()) * time.Hour).Format("2006/01/02 15:04:05")
	filtered := make([]string, 0, len(out))
	for _, line := range out {
		if !isExpiredLogLine(line, minTimeStr) {
			filtered = append(filtered, line)
		}
	}

	err := atomicWriteBuf(path, 0644, func(bw *bufio.Writer) error {
		return json.NewEncoder(bw).Encode(filtered)
	})
	if err != nil && (logWebUI || logSystem) {
		fmt.Fprintf(os.Stderr, "[WEBUI] WARNING: failed to persist logs: %v\n", err)
	}
}

func LoadLogs() {
	if !cfg.WebUI.Enabled {
		return
	}
	path := logsPath()
	if path == "" {
		return
	}

	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	var logs []string
	if err := json.NewDecoder(bufio.NewReaderSize(f, 64*1024)).Decode(&logs); err != nil {
		if logWebUI || logSystem {
			log.Printf("[WEBUI] Failed to load log history: %v", err)
		}
		return
	}

	minTimeStr := time.Now().Add(-time.Duration(retentionHours()) * time.Hour).Format("2006/01/02 15:04:05")
	valid := logs[:0]
	for _, line := range logs {
		if isExpiredLogLine(line, minTimeStr) {
			continue
		}
		if strings.Contains(line, "[WEBUI] Loaded ") && strings.HasSuffix(line, " historical log lines") {
			continue
		}
		valid = append(valid, line)
	}

	restored := 0
	WebUILogStreamer.mu.Lock()
	current := WebUILogStreamer.snapshotLocked(0)
	if avail := logRingSize - len(current); avail > 0 && len(valid) > 0 {
		if len(valid) > avail {
			valid = valid[len(valid)-avail:]
		}
		restored = len(valid)
		clear(WebUILogStreamer.ring)
		WebUILogStreamer.ring = append(append(WebUILogStreamer.ring[:0], valid...), current...)
		WebUILogStreamer.ringIdx = 0
	}
	WebUILogStreamer.mu.Unlock()

	if logWebUI && restored > 0 {
		log.Printf("[WEBUI] Loaded %d historical log lines", restored)
	}
}
