/*
File:    parental.go
Version: 3.59.0
Last Updated: 02-Dec-2026 15:01 CET
Description:
  Parental control hot-path runtime, precompiled group budget/schedule tables,
  and state initialization for sdproxy.

Changes:
  3.59.0 - [FIX/PERF] Precompiled group budgets, bitmask schedules, and category
           idle-pause durations at init (`compiledGroupMeta`, eliminating
           per-device static-rule map allocations and runtime `ParseDuration` /
           schedule string splits), collapsed double `parentalStateMu.RLock()`
           in `CheckParental` into a single read lock, lazily allocated warning
           and block-log maps, and fixed WebUI `FREE` override so explicit
           category `BLOCK` rules remain enforced per specification.
  3.58.0 - [PERF/FIX] Eliminated hot-path `fmt.Sprintf` and `buildClientID`
           allocations on suppressed block logs via `allowBlockLog` and tracked
           monotonic `lastTouch` LRU timestamps.
  3.57.0 - [OPTIMIZE/DEDUP] Wired `splitValidRouteKeys` and `startDebitTicker`
           in `InitParental`.
  3.56.0 - [OPTIMIZE/DEDUP] Unified parental route tables onto `clientRouteTable`
           and `fallbackParentalDeviceID`.
  3.55.0 - [SECURITY/HYGIENE] Protected group-wide states from dynamic device
           eviction and invoked `pruneOldSnapshots()` in `InitParental`.
  3.54.0 - [FIX] Normalized fallback `path` `deviceID` using `cleanPath`.
  3.53.0 - [FIX] Honored `force: true` rules across wildcards and CIDRs.
  3.52.0 - [FIX] Enabled configuration and startup warnings when `logSystem` or
           `logParental` is active.
  3.51.0 - [FIX] Preserved `matchedDeviceID` and `force` priority tier.
  3.50.0 - [FIX] Preserved matched route origin when constructing `deviceID`.
*/

package main

import (
	"cmp"
	"fmt"
	"log"
	"maps"
	"math"
	"net/netip"
	"strings"
	"sync"
	"time"
)

var budgetWarnThresholds = []int64{1800, 900, 300, 60}

const blockLogRateLimit = 60 * time.Second

const (
	bModeNone uint8 = iota
	bModeAllow
	bModeBlock
	bModeFree
	bModeLog
)

type compiledGroupMeta struct {
	initRemaining map[string]int64
	modes         map[string]uint8
	hardBlocked   map[string]bool
	untrigger     map[string]time.Duration
	schedules     []compiledSchedule
	blockTTL      uint32
}

type groupState struct {
	mu sync.Mutex

	lastSeen           map[string]time.Time
	lastDeductibleSeen map[string]time.Time
	remaining          map[string]int64
	warnedThresholds   map[string]bool
	lastBlockLog       map[string]time.Time
	sessionActive      map[string]bool
	lastProgressLog    map[string]time.Time

	hardBlocked map[string]bool // shared immutable reference from compiledGroupMeta

	untriggerUntil time.Time
	lastTouch      int64
	lastClientIP   string
	lastClientName string
}

var (
	parentalRoutes       clientRouteTable
	compiledGroups       map[string]*compiledGroupMeta
	stateToGroup         map[string]string
	groupStates          map[string]*groupState
	parentalStateMu      sync.RWMutex
	ParentalGroupClients map[string]int
	hasParental          bool
)

func makeStateKey(groupName, clientID, mode string) string {
	if mode == "device" {
		return groupName + "/" + cmp.Or(clientID, "unknown")
	}
	return groupName
}

func compileGroupMeta(grp GroupConfig) *compiledGroupMeta {
	cm := &compiledGroupMeta{
		blockTTL: uint32(effectiveBlockTTL(grp.BlockTTL)),
	}

	for key, val := range grp.Budget {
		trimmed := strings.TrimSpace(val)
		upperVal := strings.ToUpper(trimmed)
		switch {
		case upperVal == "ALLOW":
			if cm.modes == nil {
				cm.modes = make(map[string]uint8, len(grp.Budget))
			}
			cm.modes[key] = bModeAllow
		case upperVal == "BLOCK":
			if cm.modes == nil {
				cm.modes = make(map[string]uint8, len(grp.Budget))
			}
			if cm.hardBlocked == nil {
				cm.hardBlocked = make(map[string]bool, 2)
			}
			cm.modes[key] = bModeBlock
			cm.hardBlocked[key] = true
		case upperVal == "FREE":
			if cm.modes == nil {
				cm.modes = make(map[string]uint8, len(grp.Budget))
			}
			cm.modes[key] = bModeFree
		case upperVal == "LOG":
			if cm.modes == nil {
				cm.modes = make(map[string]uint8, len(grp.Budget))
			}
			cm.modes[key] = bModeLog
		case upperVal == "UNLIMITED":
		case strings.HasPrefix(upperVal, "UNTRIGGER"):
			if cm.untrigger == nil {
				cm.untrigger = make(map[string]time.Duration, 2)
			}
			var durStr string
			if len(trimmed) > 9 {
				durStr = strings.TrimSpace(trimmed[9:])
			}
			if durStr == "" {
				cm.untrigger[key] = 5 * time.Minute
			} else if d, err := time.ParseDuration(durStr); err == nil && d > 0 {
				cm.untrigger[key] = d
			} else {
				if logParental || logSystem {
					log.Printf("[PARENTAL] WARNING: Invalid UNTRIGGER duration %q for key %q, defaulting to 5m", durStr, key)
				}
				cm.untrigger[key] = 5 * time.Minute
			}
		default:
			d, err := time.ParseDuration(trimmed)
			if err != nil {
				if logParental || logSystem {
					log.Printf("[PARENTAL] WARNING: Invalid budget value %q for key %q: %v", val, key, err)
				}
				continue
			}
			if cm.initRemaining == nil {
				cm.initRemaining = make(map[string]int64, len(grp.Budget))
			}
			cm.initRemaining[key] = int64(d.Seconds())
		}
	}

	if len(grp.Schedule) > 0 {
		cm.schedules = make([]compiledSchedule, 0, len(grp.Schedule))
		for _, s := range grp.Schedule {
			if cs, ok := compileScheduleEntry(s); ok {
				cm.schedules = append(cm.schedules, cs)
			}
		}
	}
	return cm
}

func newGroupState(cm *compiledGroupMeta) *groupState {
	gs := &groupState{
		lastSeen:        make(map[string]time.Time, 2),
		sessionActive:   make(map[string]bool, 2),
		lastProgressLog: make(map[string]time.Time, 2),
		hardBlocked:     cm.hardBlocked,
		lastTouch:       time.Now().UnixNano(),
	}
	if len(cm.initRemaining) > 0 {
		gs.remaining = maps.Clone(cm.initRemaining)
		gs.lastDeductibleSeen = make(map[string]time.Time, len(cm.initRemaining))
	}
	return gs
}

func InitParental() {
	if len(cfg.Groups) == 0 {
		return
	}

	initParentalSchedulesAndTimers()

	parentalRoutes.reset()
	ParentalGroupClients = make(map[string]int, len(cfg.Groups))
	compiledGroups = make(map[string]*compiledGroupMeta, len(cfg.Groups))
	stateToGroup = make(map[string]string, len(cfg.Groups))
	groupStates = make(map[string]*groupState, len(cfg.Groups))

	for name, grp := range cfg.Groups {
		compiledGroups[name] = compileGroupMeta(grp)
	}

	ensureState := func(sk, groupName string) {
		if _, exists := groupStates[sk]; exists {
			return
		}
		cm := compiledGroups[groupName]
		if cm == nil {
			return
		}
		gs := newGroupState(cm)
		if len(gs.remaining) > 0 {
			gs.mu.Lock()
			loadSnapshot(sk, gs)
			gs.mu.Unlock()
		}
		stateToGroup[sk] = groupName
		groupStates[sk] = gs
	}

	for name, grp := range cfg.Groups {
		if !strings.EqualFold(grp.BudgetTracking, "device") {
			ensureState(name, name)
		}
	}

	processParentalRoute := func(rawKey string, route RouteConfig) {
		if route.Group == "" {
			return
		}
		grp, ok := cfg.Groups[route.Group]
		if !ok {
			return
		}

		validKeys, valid := splitValidRouteKeys(rawKey, route.ForceAnd, func(bad string) {
			if logParental || logSystem {
				log.Printf("[WARN] parental: invalid route key %q for group %q — skipped", bad, route.Group)
			}
		})
		if !valid {
			return
		}

		mode := strings.ToLower(grp.BudgetTracking)
		if route.ForceAnd && len(validKeys) > 1 {
			ParentalGroupClients[route.Group]++
			sk := ""
			if mode != "device" {
				sk = route.Group
			}
			parentalRoutes.addCompound(validKeys, clientRouteItem{sk: sk, group: route.Group, force: route.Force})
			return
		}

		for _, key := range validKeys {
			ParentalGroupClients[route.Group]++
			sk := ""
			if mode == "device" {
				if devID := staticDeviceID(key); devID != "" {
					sk = makeStateKey(route.Group, devID, "device")
				}
			} else {
				sk = route.Group
			}
			if _, _, added := parentalRoutes.addKey(key, clientRouteItem{sk: sk, group: route.Group, force: route.Force}); added && sk != "" {
				ensureState(sk, route.Group)
			}
		}
	}

	for key, route := range cfg.Routes {
		processParentalRoute(key, route)
	}
	for filePath, route := range cfg.RoutesFiles {
		lines, err := readConfigListFile(filePath)
		if err != nil {
			if logParental || logSystem {
				log.Printf("[WARN] parental: cannot read routes file %q: %v", filePath, err)
			}
			continue
		}
		for _, line := range lines {
			processParentalRoute(line, route)
		}
	}

	parentalRoutes.finalize()

	if logParental {
		for name, grp := range cfg.Groups {
			log.Printf("[PARENTAL] Group %q: %s tracking — %d client rule(s)",
				name, cmp.Or(strings.ToLower(grp.BudgetTracking), "group"), ParentalGroupClients[name])
		}
	}

	hasParental = true

	pruneOldSnapshots()
	loadCatCache()

	go loadAllCategoryLists(forceRefreshStartup)
	startDebitTicker()
	go runWeeklyListRefresh()
	go runMidnightReset()

	if logParental || logSystem {
		log.Printf("[PARENTAL] Initialised: %d group(s), %d state(s)", len(cfg.Groups), len(groupStates))
	}
}

func ResolveStateKeyAndGroup(clientMAC, ednsMAC, clientIP string, clientAddr, ecsAddr netip.Addr, ecsPrefix netip.Prefix, clientName, clientNameLower, _, sniLower, _, pathLower, portStr string) (string, string) {
	parentalStateMu.RLock()
	defer parentalStateMu.RUnlock()

	q := newClientMatchQuery(clientMAC, ednsMAC, clientIP, clientAddr, ecsAddr, ecsPrefix, clientName, clientNameLower, sniLower, pathLower, portStr)
	it, _, matchedDevID, matched := parentalRoutes.match(q)
	if !matched {
		return "", ""
	}

	sk, groupName := it.sk, it.group
	if sk != "" && groupName == "" {
		groupName = stateToGroup[sk]
		if groupName == "" {
			groupName, _, _ = strings.Cut(sk, "/")
		}
	}

	if sk == "" && groupName != "" {
		if grpCfg, ok := cfg.Groups[groupName]; ok {
			if strings.EqualFold(grpCfg.BudgetTracking, "device") {
				devID := cmp.Or(matchedDevID, fallbackParentalDeviceID(q))
				sk = makeStateKey(groupName, devID, "device")
			} else {
				sk = groupName
			}
		}
	}

	return sk, groupName
}

func CheckParental(sk, groupName, clientMAC, ednsMAC, clientIP string, clientAddr, ecsAddr netip.Addr, clientName, clientNameLower, _, sniLower, _, pathLower, portStr, domain string, targetAddr netip.Addr, silentStats bool, bypassPolicies bool) (blocked bool, blockTTL, forcedTTL uint32, reason string, category string, matchedApex string) {
	if bypassPolicies {
		return false, 0, 0, "ALLOW", "", ""
	}
	if sk == "" && groupName == "" {
		if !silentStats {
			IncrGroup("default")
		}
		return false, 0, 0, "", "", ""
	}

	targetType := "domain"
	if targetAddr.IsValid() {
		targetType = "IP"
	} else if a, err := netip.ParseAddr(domain); err == nil {
		targetType = "IP"
		targetAddr = a.Unmap()
	}

	if sk == "" {
		grpCfg, ok := cfg.Groups[groupName]
		if !ok {
			return false, 0, 0, "", "", ""
		}
		if strings.EqualFold(grpCfg.BudgetTracking, "device") {
			q := newClientMatchQuery(clientMAC, ednsMAC, clientIP, clientAddr, ecsAddr, netip.Prefix{}, clientName, clientNameLower, sniLower, pathLower, portStr)
			sk = makeStateKey(groupName, cmp.Or(fallbackParentalDeviceID(q), clientIP), "device")
		} else {
			sk = groupName
		}
	}

	parentalStateMu.RLock()
	gs, stateExists := groupStates[sk]
	if stateExists {
		groupName = stateToGroup[sk]
	} else if groupName == "" {
		groupName, _, _ = strings.Cut(sk, "/")
	}
	cm := compiledGroups[groupName]
	parentalStateMu.RUnlock()

	if !stateExists {
		if cm == nil {
			return false, 0, 0, "", "", ""
		}
		var needsLoad bool

		parentalStateMu.Lock()
		if existing, existsNow := groupStates[sk]; existsNow {
			gs = existing
		} else {
			if len(groupStates) >= 50000 {
				var (
					oldestKey string
					oldestTS  int64 = math.MaxInt64
					sampled   int
					found     bool
				)
				for evictKey, evictState := range groupStates {
					if strings.IndexByte(evictKey, '/') < 0 {
						continue
					}
					if evictState.mu.TryLock() {
						ts := evictState.lastTouch
						evictState.mu.Unlock()
						if !found || ts < oldestTS {
							oldestTS, oldestKey, found = ts, evictKey, true
						}
						if sampled++; sampled >= 64 {
							break
						}
					}
				}
				if found && oldestKey != "" {
					delete(groupStates, oldestKey)
					delete(stateToGroup, oldestKey)
				}
			}

			gs = newGroupState(cm)
			if len(gs.remaining) > 0 {
				gs.mu.Lock()
				needsLoad = true
			}
			stateToGroup[sk] = groupName
			groupStates[sk] = gs
		}
		parentalStateMu.Unlock()

		if needsLoad {
			loadSnapshot(sk, gs)
			gs.mu.Unlock()
		}
	}

	if !silentStats {
		IncrGroup(cmp.Or(groupName, "default"))
	}

	grpCfg, ok := cfg.Groups[groupName]
	if !ok || gs == nil || cm == nil {
		return false, 0, 0, "", "", ""
	}

	cat, matchedApex := categoryOf(domain, targetAddr)
	if !silentStats {
		IncrCategory(cat)
	}

	btl := cm.blockTTL
	ftl := uint32(cfg.Parental.ForcedTTL)
	if ftl == 0 {
		ftl = 60
	}

	ov := GetGroupOverride(groupName)

	gs.mu.Lock()
	defer gs.mu.Unlock()

	now := time.Now()
	gs.lastTouch = now.UnixNano()
	gs.lastClientIP = clientIP
	gs.lastClientName = clientName

	if ov == "BLOCK" {
		return true, btl, 0, "Manual Override (" + groupName + ")", cat, matchedApex
	}

	catConfigured := false
	if cat != "" {
		_, catConfigured = grpCfg.Budget[cat]
	}
	effKey := "total"
	if catConfigured {
		effKey = cat
	}

	domainStr := domain
	if domainStr == "" && targetAddr.IsValid() {
		domainStr = targetAddr.String()
	}

	var (
		isUntriggered      bool
		untriggerRemaining uint32
		newlyActivated     bool
		isUntriggerSource  bool
	)

	if uDur := cm.untrigger[effKey]; uDur > 0 {
		isUntriggerSource = true
		if gs.untriggerUntil.IsZero() || now.After(gs.untriggerUntil) {
			newlyActivated = true
			gs.untriggerUntil = now.Add(uDur)
			if logParental {
				if catConfigured {
					log.Printf("[PARENTAL] [%s] UNTRIGGER activated by category %q. Unblocking strict 'BLOCK' domains for %s", sk, cat, uDur)
				} else {
					log.Printf("[PARENTAL] [%s] UNTRIGGER activated by 'total'. Unblocking strict 'BLOCK' domains for %s", sk, uDur)
				}
			}
		}
	}

	if !gs.untriggerUntil.IsZero() && now.Before(gs.untriggerUntil) {
		isUntriggered = true
		untriggerRemaining = uint32(gs.untriggerUntil.Sub(now).Seconds())
	}

	catAnnotation := func() string {
		if cat != "" {
			return " (Category: " + cat + ", match: " + matchedApex + ")"
		}
		return ""
	}

	logBlocked := func(key, detail string) {
		if allowBlockLog(gs, key) {
			log.Printf("[PARENTAL] [%s] Blocked: %s | client: %s | %s: %s",
				sk, detail, buildClientID(clientIP, clientName, clientAddr), targetType, domainStr)
		}
	}

	keyMode := cm.modes[effKey]
	bypassReason := ""

	switch {
	case ov == "LOG":
		bypassReason = "LOG"
	case ov == "ALLOW":
		bypassReason = "ALLOW"
	case keyMode == bModeLog:
		bypassReason = "LOG"
	case keyMode == bModeFree:
		bypassReason = "FREE"
	case keyMode == bModeAllow:
		bypassReason = "ALLOW"
	case isUntriggerSource:
		if newlyActivated {
			bypassReason = "ACTIVATING_UNTRIGGER"
		} else {
			bypassReason = "UNTRIGGER_SOURCE"
		}
	case isUntriggered:
		bypassReason = "UNTRIGGER"
		if logParental {
			log.Printf("[PARENTAL] [%s] UNTRIGGER actively bypassing blocks%s | client: %s | %s: %s",
				sk, catAnnotation(), buildClientID(clientIP, clientName, clientAddr), targetType, domainStr)
		}
	case keyMode == bModeBlock:
		if catConfigured {
			if allowBlockLog(gs, cat) {
				log.Printf("[PARENTAL] [%s] Blocked: %q is BLOCK (match: %s) | client: %s | %s: %s",
					sk, cat, matchedApex, buildClientID(clientIP, clientName, clientAddr), targetType, domainStr)
			}
			return true, btl, 0, "Blocked: " + cat + " (" + groupName + ")", cat, matchedApex
		}
		logBlocked("total", "total is BLOCK"+catAnnotation())
		return true, btl, 0, "Blocked: total (" + groupName + ")", cat, matchedApex
	case ov == "FREE":
		bypassReason = "FREE"
	}

	if bypassReason == "" {
		if len(cm.schedules) > 0 && !inCompiledSchedules(cm.schedules) {
			logBlocked("schedule", "outside schedule"+catAnnotation())
			return true, btl, 0, "Schedule (" + groupName + ")", cat, matchedApex
		}

		if cat != "" {
			if rem, limited := gs.remaining[cat]; limited && rem <= 0 {
				if allowBlockLog(gs, cat) {
					log.Printf("[PARENTAL] [%s] Blocked: %q budget exhausted (match: %s) | client: %s | %s: %s",
						sk, cat, matchedApex, buildClientID(clientIP, clientName, clientAddr), targetType, domainStr)
				}
				return true, btl, 0, "Budget: " + cat + " (" + groupName + ")", cat, matchedApex
			}
		}

		if rem, limited := gs.remaining["total"]; limited && rem <= 0 {
			logBlocked("total", "total budget exhausted"+catAnnotation())
			return true, btl, 0, "Budget: total (" + groupName + ")", cat, matchedApex
		}
	}

	touchSession := func(key, startMsg string) {
		gs.lastSeen[key] = now
		if bypassReason == "" && len(gs.remaining) > 0 {
			if gs.lastDeductibleSeen == nil {
				gs.lastDeductibleSeen = make(map[string]time.Time, 2)
			}
			gs.lastDeductibleSeen[key] = now
		}
		if !gs.sessionActive[key] {
			gs.sessionActive[key] = true
			gs.lastProgressLog[key] = now
			if logParental {
				log.Printf("[PARENTAL] [%s] %s | client: %s | remaining: %s",
					sk, startMsg, buildClientID(clientIP, clientName, clientAddr), remainingStr(gs, key))
			}
		}
		if bypassReason == "" {
			checkBudgetWarning(gs, sk, key)
		}
	}

	touchSession("total", "Total screen-time session started")
	if cat != "" {
		touchSession(cat, fmt.Sprintf("Category %q session started", cat))
	}

	if bypassReason == "LOG" && cat != "" && logParental {
		log.Printf("[PARENTAL] [%s] PARENTAL LOG: %q (match: %s) | client: %s | %s: %s",
			sk, cat, matchedApex, buildClientID(clientIP, clientName, clientAddr), targetType, domainStr)
	}

	forcedReturn := ftl
	switch bypassReason {
	case "ALLOW":
		forcedReturn = 0
	case "UNTRIGGER", "ACTIVATING_UNTRIGGER", "UNTRIGGER_SOURCE":
		if untriggerRemaining < forcedReturn || forcedReturn == 0 {
			forcedReturn = max(untriggerRemaining, 1)
		}
	}

	return false, 0, forcedReturn, bypassReason, cat, matchedApex
}
