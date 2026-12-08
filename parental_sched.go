/*
File:    parental_sched.go
Version: 2.1.0
Last Updated: 08-Dec-2026 12:40 CET
Description:
  Compiled schedule evaluation, budget formatting, daily snapshot persistence,
  and background debit / weekly-refresh / midnight-reset workers for sdproxy.

Changes:
  2.1.0 - [FIX] Fixed midnight-spanning schedule weekday evaluation in
          `compiledSchedule.matches()` so post-midnight minutes (`cur < end`)
          check yesterday's weekday bit (`(t.Weekday()+6)%7`) instead of today's.
  2.0.0 - [CONSOLIDATE/PERF] Merged `parental_bg.go` and `parental_io.go` into
          `parental_sched.go` (retiring both split files), compiled schedule
          entries into zero-allocation 8-byte bitmask structs (`compiledSchedule`)
          and category idle-pause durations into O(1) lookup tables, and
          lazily initialized `gs.warnedThresholds` and `gs.lastBlockLog`.
  1.7.0 - [PERF/OPTIMIZE] Eliminated per-query string allocations in
          `checkBudgetWarning`, replaced `logBlockRateLimited` with
          `allowBlockLog`, and extracted `parentalNow()`.
  1.6.0 - [OPTIMIZE/DEDUP] Collapsed `effectiveIdlePause` fallback cascade and
          simplified day/time range splitting with `strings.Cut`.
  1.5.0 - [FIX] Guarded `checkBudgetWarning` log output with `if logParental`.
  1.4.0 - [FEAT] Guarded `logBlockRateLimited` with `!logSimple && logParental`.
  1.3.0 - [FEAT] Incorporated `cfg.Parental.TimeOffsetHours` into schedules.
  1.2.0 - [SECURITY/FIX] Explicit `.Local()` evaluation in `inAnyScheduleWindow`.
  1.1.0 - [FIX] Supported `weekdays` and `weekend` schedule macros.
*/

package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type compiledSchedule struct {
	days  uint8  // 1 << time.Weekday
	start uint16 // minutes since midnight
	end   uint16 // minutes since midnight (1439 -> 1440)
}

func (cs compiledSchedule) matches(t time.Time) bool {
	cur := uint16(t.Hour()*60 + t.Minute())
	if cs.start <= cs.end {
		return cs.days&(1<<uint(t.Weekday())) != 0 && cur >= cs.start && cur < cs.end
	}
	if cur >= cs.start {
		return cs.days&(1<<uint(t.Weekday())) != 0
	}
	if cur < cs.end {
		prevDay := (t.Weekday() + 6) % 7
		return cs.days&(1<<uint(prevDay)) != 0
	}
	return false
}

var (
	compiledSchedSnap atomic.Pointer[map[string]compiledSchedule]
	catIdlePause      map[string]time.Duration
	defaultIdlePause  time.Duration
)

var dayNamesMap = map[string]time.Weekday{
	"sun": time.Sunday, "sunday": time.Sunday,
	"mon": time.Monday, "monday": time.Monday,
	"tue": time.Tuesday, "tuesday": time.Tuesday,
	"wed": time.Wednesday, "wednesday": time.Wednesday,
	"thu": time.Thursday, "thursday": time.Thursday,
	"fri": time.Friday, "friday": time.Friday,
	"sat": time.Saturday, "saturday": time.Saturday,
}

func initParentalSchedulesAndTimers() {
	defaultIdlePause = 2 * time.Minute
	for _, raw := range [2]string{cfg.Parental.DefaultIdlePause, cfg.Parental.DefaultSessionWindow} {
		if raw != "" {
			if d, err := time.ParseDuration(raw); err == nil && d > 0 {
				defaultIdlePause = d
				break
			}
		}
	}

	catIdlePause = make(map[string]time.Duration, len(cfg.Parental.Categories))
	for cat, cc := range cfg.Parental.Categories {
		dur := defaultIdlePause
		for _, raw := range [2]string{cc.IdlePause, cc.SessionWindow} {
			if raw != "" {
				if d, err := time.ParseDuration(raw); err == nil && d > 0 {
					dur = d
					break
				}
			}
		}
		catIdlePause[cat] = dur
	}

	schedMap := make(map[string]compiledSchedule)
	for _, grp := range cfg.Groups {
		for _, entry := range grp.Schedule {
			if _, seen := schedMap[entry]; !seen {
				if cs, ok := compileScheduleEntry(entry); ok {
					schedMap[entry] = cs
				}
			}
		}
	}
	compiledSchedSnap.Store(&schedMap)
}

func parentalNow() time.Time {
	return time.Now().Local().Add(time.Duration(cfg.Parental.TimeOffsetHours) * time.Hour)
}

func effectiveBlockTTL(groupTTL int) int {
	if groupTTL > 0 {
		return groupTTL
	}
	if cfg.Parental.BlockTTL > 0 {
		return cfg.Parental.BlockTTL
	}
	return 20
}

func idlePauseFor(cat string) time.Duration {
	if d, ok := catIdlePause[cat]; ok {
		return d
	}
	if defaultIdlePause > 0 {
		return defaultIdlePause
	}
	return 2 * time.Minute
}

func allowBlockLog(gs *groupState, key string) bool {
	if logSimple || !logParental {
		return false
	}
	now := time.Now()
	if last, ok := gs.lastBlockLog[key]; ok && now.Sub(last) < blockLogRateLimit {
		return false
	}
	if gs.lastBlockLog == nil {
		gs.lastBlockLog = make(map[string]time.Time, 2)
	}
	gs.lastBlockLog[key] = now
	return true
}

func checkBudgetWarning(gs *groupState, sk, key string) {
	rem, limited := gs.remaining[key]
	if !limited || rem <= 0 || rem > budgetWarnThresholds[0] {
		return
	}
	for _, thresh := range budgetWarnThresholds {
		if rem > thresh {
			continue
		}
		wk := key + ":" + itoa64(thresh)
		if !gs.warnedThresholds[wk] {
			if gs.warnedThresholds == nil {
				gs.warnedThresholds = make(map[string]bool, 4)
			}
			gs.warnedThresholds[wk] = true
			if logParental {
				log.Printf("[PARENTAL] [%s] Budget warning: %q has %s left", sk, key, fmtSeconds(rem))
			}
		}
	}
}

func remainingStr(gs *groupState, key string) string {
	rem, limited := gs.remaining[key]
	if !limited {
		return "unlimited"
	}
	if rem <= 0 {
		return "exhausted"
	}
	return fmtSeconds(rem)
}

func fmtSeconds(sec int64) string {
	if sec <= 0 {
		return "0s"
	}
	h, m, s := sec/3600, (sec%3600)/60, sec%60
	switch {
	case h > 0 && m > 0:
		return fmt.Sprintf("%dh%dm", h, m)
	case h > 0:
		return fmt.Sprintf("%dh", h)
	case m > 0 && s > 0:
		return fmt.Sprintf("%dm%ds", m, s)
	case m > 0:
		return fmt.Sprintf("%dm", m)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func compileScheduleDays(spec string) uint8 {
	spec = strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(spec), "weekdays", "mon-fri"), "weekend", "sat,sun")
	var mask uint8
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if d1, d2, hasRange := strings.Cut(part, "-"); hasRange && d1 != "" {
			start, ok1 := dayNamesMap[d1]
			end, ok2 := dayNamesMap[d2]
			if !ok1 || !ok2 {
				continue
			}
			for d := start; ; d = (d + 1) % 7 {
				mask |= 1 << uint(d)
				if d == end {
					break
				}
			}
		} else if d, ok := dayNamesMap[part]; ok {
			mask |= 1 << uint(d)
		}
	}
	return mask
}

func compileScheduleEntry(entry string) (compiledSchedule, bool) {
	parts := strings.Fields(strings.TrimSpace(entry))
	if len(parts) == 0 {
		return compiledSchedule{}, false
	}
	days := uint8(0x7f)
	rangeStr := parts[0]
	if len(parts) > 1 {
		days = compileScheduleDays(parts[0])
		rangeStr = parts[1]
	}
	if days == 0 {
		return compiledSchedule{}, false
	}
	s1, s2, ok := strings.Cut(rangeStr, "-")
	if !ok {
		return compiledSchedule{}, false
	}
	startH, startM, ok1 := parseHHMM(s1)
	endH, endM, ok2 := parseHHMM(s2)
	if !ok1 || !ok2 {
		return compiledSchedule{}, false
	}
	end := uint16(endH*60 + endM)
	if end == 1439 {
		end = 1440
	}
	return compiledSchedule{
		days:  days,
		start: uint16(startH*60 + startM),
		end:   end,
	}, true
}

func inCompiledSchedules(schedules []compiledSchedule) bool {
	now := parentalNow()
	for _, cs := range schedules {
		if cs.matches(now) {
			return true
		}
	}
	return false
}

func inAnyScheduleWindow(schedule []string) bool {
	now := parentalNow()
	snap := compiledSchedSnap.Load()
	for _, entry := range schedule {
		if snap != nil {
			if cs, ok := (*snap)[entry]; ok {
				if cs.matches(now) {
					return true
				}
				continue
			}
		}
		if cs, ok := compileScheduleEntry(entry); ok && cs.matches(now) {
			return true
		}
	}
	return false
}

func parseHHMM(s string) (int, int, bool) {
	hStr, mStr, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok {
		return 0, 0, false
	}
	h, err1 := strconv.Atoi(hStr)
	m, err2 := strconv.Atoi(mStr)
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, false
	}
	return h, m, true
}

// ---------------------------------------------------------------------------
// Daily Snapshot Persistence (merged from parental_io.go)
// ---------------------------------------------------------------------------

type snapshotData struct {
	Remaining map[string]int64 `json:"remaining"`
}

func snapshotDir() string {
	return cmp.Or(cfg.Parental.SnapshotDir, "/tmp/sdproxy")
}

func today() string {
	return parentalNow().Format("2006-01-02")
}

func sanitizeSnapshotKey(sk string) string {
	var b strings.Builder
	b.Grow(len(sk))
	for i := 0; i < len(sk); i++ {
		c := sk[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_':
			b.WriteByte(c)
		case c == ':':
			b.WriteByte('-')
		case c == '.':
			if i+1 < len(sk) && sk[i+1] == '.' {
				b.WriteByte('_')
			} else {
				b.WriteByte('.')
			}
		default:
			b.WriteByte('_')
		}
	}
	safe := cmp.Or(strings.Trim(b.String(), "."), "default")
	if len(safe) > 120 {
		h := sha256.Sum256([]byte(sk))
		safe = safe[:96] + "-" + hex.EncodeToString(h[:8])
	}
	return safe
}

func snapshotPathForKey(sk string) string {
	return filepath.Join(snapshotDir(), "parental-"+sanitizeSnapshotKey(sk)+"-"+today()+".json")
}

func saveSnapshot(sk string, gs *groupState) {
	gs.mu.Lock()
	rem := maps.Clone(gs.remaining)
	gs.mu.Unlock()

	if len(rem) == 0 {
		return
	}
	if err := saveJSONAtomic(snapshotPathForKey(sk), snapshotData{Remaining: rem}); err != nil && (logParental || logSystem) {
		log.Printf("[PARENTAL] WARNING: Failed to write snapshot for %q: %v", sk, err)
	}
}

func loadSnapshot(sk string, gs *groupState) {
	if len(gs.remaining) == 0 {
		return
	}
	path := snapshotPathForKey(sk)
	var data snapshotData
	if err := loadJSONFile(path, &data); err != nil {
		return
	}
	for k, v := range data.Remaining {
		if cfgMax, active := gs.remaining[k]; active {
			gs.remaining[k] = min(max(v, 0), cfgMax)
		}
	}
	if logParental {
		log.Printf("[PARENTAL] [%s] Restored budget snapshot from %s", sk, path)
	}
}

func pruneOldSnapshots() {
	dir := snapshotDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	const suffixLen = len("-2006-01-02.json")
	keepSuffix := "-" + today() + ".json"

	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if len(name) < len("parental-x")+suffixLen ||
			!strings.HasPrefix(name, "parental-") ||
			!strings.HasSuffix(name, ".json") ||
			strings.HasSuffix(name, keepSuffix) {
			continue
		}
		cut := len(name) - suffixLen
		if name[cut] != '-' {
			continue
		}
		if _, err := time.Parse("2006-01-02", name[cut+1:len(name)-len(".json")]); err == nil {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

// ---------------------------------------------------------------------------
// Background Debit, Weekly Refresh & Midnight Reset (merged from parental_bg.go)
// ---------------------------------------------------------------------------

func snapshotStateKeys() []string {
	parentalStateMu.RLock()
	sks := slices.Collect(maps.Keys(groupStates))
	parentalStateMu.RUnlock()
	return sks
}

func (gs *groupState) clientLogID() string {
	addr, _ := netip.ParseAddr(gs.lastClientIP)
	return buildClientID(gs.lastClientIP, gs.lastClientName, addr.Unmap())
}

func sleepUntil(target, now time.Time) bool {
	timer := time.NewTimer(max(target.Sub(now), time.Second))
	select {
	case <-timer.C:
		return true
	case <-shutdownCh:
		timer.Stop()
		return false
	}
}

func startDebitTicker() {
	interval := cfg.Parental.TickerInterval
	if interval <= 0 {
		interval = 10
	}
	startTicker(time.Duration(interval)*time.Second, func() {
		debitActiveSessions(int64(interval))
	})
}

func debitActiveSessions(intervalSec int64) {
	now := time.Now()
	for _, sk := range snapshotStateKeys() {
		parentalStateMu.RLock()
		gs := groupStates[sk]
		parentalStateMu.RUnlock()
		if gs == nil {
			continue
		}

		gs.mu.Lock()
		dirty := false
		for cat, ls := range gs.lastSeen {
			idleWin := idlePauseFor(cat)
			if now.Sub(ls) < idleWin {
				if lds, ok := gs.lastDeductibleSeen[cat]; ok && now.Sub(lds) < idleWin {
					if rem, ok := gs.remaining[cat]; ok && rem > 0 {
						gs.remaining[cat] = max(rem-intervalSec, 0)
						dirty = true
					}
				}
				if now.Sub(gs.lastProgressLog[cat]) >= 5*time.Minute {
					gs.lastProgressLog[cat] = now
					if logParental {
						log.Printf("[PARENTAL] [%s] Session %q progress | client: %s | remaining: %s",
							sk, cat, gs.clientLogID(), remainingStr(gs, cat))
					}
				}
			} else if gs.sessionActive[cat] {
				if logParental {
					log.Printf("[PARENTAL] [%s] Session %q timer paused | client: %s | remaining: %s",
						sk, cat, gs.clientLogID(), remainingStr(gs, cat))
				}
				gs.sessionActive[cat] = false
			}
		}
		gs.mu.Unlock()

		if dirty {
			saveSnapshot(sk, gs)
		}
	}
}

func runWeeklyListRefresh() {
	for {
		now := parentalNow()
		daysUntilSunday := (7 - int(now.Weekday())) % 7
		if daysUntilSunday == 0 && now.Hour() >= 3 {
			daysUntilSunday = 7
		}
		next := time.Date(now.Year(), now.Month(), now.Day()+daysUntilSunday, 3, 0, 0, 0, now.Location())
		if !sleepUntil(next, now) {
			return
		}
		if logParental {
			log.Printf("[PARENTAL] Weekly category list refresh starting")
		}
		loadAllCategoryLists(false)
	}
}

func runMidnightReset() {
	for {
		now := parentalNow()
		next := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 1, 0, now.Location())
		if !sleepUntil(next, now) {
			return
		}
		if logParental {
			log.Printf("[PARENTAL] Midnight reset — resetting all budgets")
		}

		for _, sk := range snapshotStateKeys() {
			parentalStateMu.RLock()
			gs := groupStates[sk]
			cm := compiledGroups[stateToGroup[sk]]
			parentalStateMu.RUnlock()
			if gs == nil || cm == nil {
				continue
			}

			gs.mu.Lock()
			if len(cm.initRemaining) > 0 {
				gs.remaining = maps.Clone(cm.initRemaining)
			} else {
				clear(gs.remaining)
			}
			hasBudgets := len(gs.remaining) > 0
			gs.untriggerUntil = time.Time{}
			clear(gs.warnedThresholds)
			clear(gs.lastSeen)
			clear(gs.lastDeductibleSeen)
			clear(gs.sessionActive)
			clear(gs.lastProgressLog)
			gs.mu.Unlock()

			if hasBudgets {
				saveSnapshot(sk, gs)
			}
		}

		pruneOldSnapshots()
	}
}
