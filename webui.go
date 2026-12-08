/*
File:    webui.go
Version: 2.1.0
Last Updated: 08-Dec-2026 13:41 CET
Description:
  Password-protected single-page web admin server, constant-time session/token
  authentication, security middleware, and runtime group-override state for sdproxy.

Changes:
  2.1.0  - [SECURITY/FIX] Clamped `durationMinutes` to `[0, maxOverrideDurationMin]`
           in `SetGroupOverride` to prevent `time.Duration` overflow from
           unbounded override durations.
  2.0.0  - [CONSOLIDATE/SECURITY] Merged `webui_state.go` into `webui.go`
           (retiring `webui_state.go`), hashed inputs with SHA-256 inside
           `secretsEqual` so password/token comparisons remain constant-time
           even across differing lengths, upgraded `sessMu` to `sync.RWMutex`,
           cached `webUIHTTPSPort` at startup for zero-alloc `ForceHTTPS`
           redirects, and added `hasActiveOverrides` atomic fast-path so
           `GetGroupOverride` is lock-free on the DNS hot path when idle.
  1.71.0 - [SECURITY/PERF] Zero-alloc `rawQueryParam` and RFC 6750 `Bearer`
           matching in `isAuthed`, shared `RLock` lockout fast-path, and nil
           `tlsConf` guard on dedicated HTTPS listeners.
  1.70.0 - [OPTIMIZE/DEDUP] Unified dedicated HTTP and HTTPS server startup
           into `startWebUIServer`, extracted `isValidOverrideMode`, and wired
           `checkACL` into `webUIMiddleware`.
  1.69.0 - [SECURITY/FIX] Matched `webui.listen_https` against `server.listen_doh`
           via `sameListenAddr` and guarded `ForceHTTPS` against empty `r.Host`.
  1.68.0 - [FIX] Explicit `idleTimeout: 30 * time.Second` on `tlsHandshakeListener`.
  1.67.0 - [SECURITY/FIX] Wrapped dedicated listeners in `keepAliveListener`
           and `netutil.LimitListener`.
  1.66.0 - [FIX] Enabled `[WEBUI]` startup status messages when `logSystem` or
           `logWebUI` is active.
  1.65.0 - [SECURITY/FIX] Hardened `isSameOriginPost` to fail closed.
  1.64.0 - [SECURITY/FIX] Enforced CSRF origin validation on `POST` requests.
*/

package main

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "embed"
)

//go:embed web/static/script.js
var uiScript string

//go:embed web/static/style.css
var css string

const (
	cookieName             = "sdp_sess"
	webUIWriteTimeout      = 30 * time.Second
	maxOverrideDurationMin = 525600
)

var (
	sessToken      string
	sessExp        time.Time
	sessMu         sync.RWMutex
	WebUIMux       *http.ServeMux
	webUIHTTPSPort string
)

func newSession() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	tok := hex.EncodeToString(b[:])
	sessMu.Lock()
	sessToken = tok
	sessExp = time.Now().Add(8 * time.Hour)
	sessMu.Unlock()
	return tok
}

// secretsEqual compares two non-empty secrets in constant time without leaking length.
func secretsEqual(given, want string) bool {
	if want == "" || given == "" {
		return false
	}
	gh := sha256.Sum256([]byte(given))
	wh := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gh[:], wh[:]) == 1
}

func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func isValidOverrideMode(m string) bool {
	switch m {
	case "DEFAULT", "LOG", "ALLOW", "FREE", "BLOCK", "CANCEL_TIMER":
		return true
	}
	return false
}

func isSameOriginPost(r *http.Request) bool {
	if isSafeMethod(r.Method) {
		return true
	}

	sfs := strings.ToLower(r.Header.Get("Sec-Fetch-Site"))
	if sfs == "cross-site" || sfs == "same-site" {
		return false
	}

	if origin := r.Header.Get("Origin"); origin != "" {
		if origin == "null" {
			return false
		}
		u, err := url.Parse(origin)
		return err == nil && strings.EqualFold(u.Host, r.Host)
	}

	if ref := r.Header.Get("Referer"); ref != "" {
		u, err := url.Parse(ref)
		return err == nil && strings.EqualFold(u.Host, r.Host)
	}

	return sfs == "same-origin" || sfs == "none"
}

func isAuthed(r *http.Request) bool {
	if cfg.WebUI.APIToken != "" && isSafeMethod(r.Method) {
		if authHdr := r.Header.Get("Authorization"); hasPrefixFold(authHdr, "Bearer ") &&
			secretsEqual(strings.TrimSpace(authHdr[7:]), cfg.WebUI.APIToken) {
			return true
		}
		if tok, ok := rawQueryParam(r.URL.RawQuery, "token"); ok && secretsEqual(tok, cfg.WebUI.APIToken) {
			return true
		}
	}

	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	sessMu.RLock()
	tok, exp := sessToken, sessExp
	sessMu.RUnlock()

	return time.Now().Before(exp) && secretsEqual(c.Value, tok)
}

func resolveWebUIHTTPSPort() string {
	for _, list := range [2][]string{filterListeners(cfg.WebUI.ListenHTTPS), filterListeners(cfg.Server.ListenDoH)} {
		if len(list) > 0 {
			if _, p, _ := net.SplitHostPort(list[0]); p != "" {
				return p
			}
		}
	}
	return "443"
}

func webUIMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-XSS-Protection", "1; mode=block")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self';")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		ipStr, parsedAddr := remoteHostAddr(r.RemoteAddr)

		// Brute-Force Lockout Check (shared RLock fast path)
		if cfg.WebUI.LoginRatelimit.Enabled {
			maxAtt := max(cfg.WebUI.LoginRatelimit.MaxAttempts, 1)
			loginStatesMu.RLock()
			st, exists := loginStates[ipStr]
			lockedOut := exists && st.attempts >= maxAtt
			loginStatesMu.RUnlock()

			if lockedOut {
				loginStatesMu.Lock()
				if state, ok := loginStates[ipStr]; ok && state.attempts >= maxAtt {
					now := time.Now()
					if now.After(state.lockoutExpires) {
						delete(loginStates, ipStr)
						loginStatesMu.Unlock()
						if logWebUI || logSystem {
							log.Printf("[WEBUI] SECURITY: IP %s lockout expired. Access restored.", ipStr)
						}
					} else {
						if now.Sub(state.lastDropLog) > 10*time.Second {
							state.lastDropLog = now
							if logWebUI || logSystem {
								log.Printf("[WEBUI] SECURITY: Silently dropping connection from %s (IP is locked out until %s)",
									ipStr, state.lockoutExpires.Format("15:04:05"))
							}
						}
						loginStatesMu.Unlock()
						panic(http.ErrAbortHandler)
					}
				} else {
					loginStatesMu.Unlock()
				}
			}
		}

		// HTTPS Redirection
		if cfg.WebUI.ForceHTTPS && r.TLS == nil {
			host, _, err := net.SplitHostPort(r.Host)
			if err != nil {
				host = r.Host
			}
			host = strings.TrimSpace(host)
			if host == "" {
				http.Error(w, "Bad Request - Missing Host", http.StatusBadRequest)
				return
			}

			httpsPort := cmp.Or(webUIHTTPSPort, "443")
			targetHost := host
			if httpsPort != "443" {
				targetHost = net.JoinHostPort(host, httpsPort)
			}

			reqURI := r.URL.RequestURI()
			if !strings.HasPrefix(reqURI, "/") || strings.HasPrefix(reqURI, "//") {
				reqURI = "/"
			}
			http.Redirect(w, r, "https://"+targetHost+reqURI, http.StatusMovedPermanently)
			return
		}

		// Access Control List (ACL) Check
		if hasWebUIACL {
			if !parsedAddr.IsValid() {
				http.Error(w, "Forbidden - Invalid Source IP", http.StatusForbidden)
				return
			}
			if !checkACL(parsedAddr, webUIACLAllow, webUIACLDeny) {
				http.Error(w, "Forbidden - ACL Block", http.StatusForbidden)
				return
			}
		}

		if !isSameOriginPost(r) {
			http.Error(w, "Forbidden - Cross-Origin Request Blocked", http.StatusForbidden)
			return
		}

		next(w, r)
	}
}

func startWebUIServer(protoLabel, scheme, addr string, maxConns int, tlsConf *tls.Config) {
	go superviseListener(protoLabel, addr, func(attempt int) error {
		l, err := listenLimitedTCP(protoLabel, addr, attempt, maxConns)
		if err != nil {
			return err
		}
		if tlsConf != nil {
			uiTLS := tlsConf.Clone()
			uiTLS.NextProtos = []string{"h2", "http/1.1"}
			l = &tlsHandshakeListener{
				Listener:    l,
				tlsConfig:   uiTLS,
				timeout:     5 * time.Second,
				idleTimeout: 30 * time.Second,
			}
		}

		srv := &http.Server{
			Addr:              addr,
			Handler:           WebUIMux,
			ReadTimeout:       10 * time.Second,
			ReadHeaderTimeout: 5 * time.Second,
			WriteTimeout:      webUIWriteTimeout,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    4096,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
		if logWebUI || logSystem {
			log.Printf("[WEBUI] Admin UI (%s) at %s://%s", strings.ToUpper(scheme), scheme, addr)
		}

		defer closeOnShutdown(func() { _ = srv.Close() })()
		return srv.Serve(l)
	})
}

func StartWebUI(tlsConf *tls.Config) {
	if !cfg.WebUI.Enabled {
		if logWebUI || logSystem {
			log.Println("[WEBUI] Disabled via config (webui.enabled: false).")
		}
		return
	}
	if cfg.WebUI.Password == "" {
		if logWebUI || logSystem {
			log.Println("[WEBUI] WARNING: No password configured — web UI disabled.")
		}
		return
	}

	if cfg.WebUI.APIToken != "" && (logWebUI || logSystem) {
		log.Println("[WEBUI] API token configured: grants READ-ONLY access (GET/HEAD/OPTIONS). " +
			"State-changing requests require an interactive session. " +
			"Prefer the 'Authorization: Bearer <token>' header over the ?token= query parameter — " +
			"a secret in a URL is recorded in proxy logs, browser history and Referer headers.")
	}

	webUIHTTPSPort = resolveWebUIHTTPSPort()

	WebUIMux = http.NewServeMux()
	for _, rt := range [...]struct {
		pattern string
		handler http.HandlerFunc
	}{
		{"/", handleRoot},
		{"/login", handleLogin},
		{"/logout", handleLogout},
		{"/set", handleSet},
		{"/api/set", handleApiSet},
		{"/api/stats", handleApiStats},
		{"/api/reset", handleApiReset},
		{"/api/logs", handleApiLogs},
		{"/api/rules/get", handleApiRulesGet},
		{"/api/rules/set", handleApiRulesSet},
		{"/api/cache/get", handleApiCacheGet},
		{"/api/groups", handleApiGroups},
		{"/api/clients", handleApiClients},
		{"/api/clients/block", handleApiClientBlock},
		{"/api/clients/bulk_block", handleApiClientsBulkBlock},
	} {
		WebUIMux.HandleFunc(rt.pattern, webUIMiddleware(rt.handler))
	}

	maxConns := cfg.Server.MaxTCPConnections
	if maxConns <= 0 {
		maxConns = 250
	}

	httpAddrs := cfg.WebUI.ListenHTTP
	if len(httpAddrs) == 0 && cfg.WebUI.Listen != "" {
		httpAddrs = []string{cfg.WebUI.Listen}
	}
	if len(httpAddrs) == 0 && len(cfg.WebUI.ListenHTTPS) == 0 {
		httpAddrs = []string{"127.0.0.1:8080"}
	}

	for _, addr := range filterListeners(httpAddrs) {
		startWebUIServer("WebUI-HTTP", "http", addr, maxConns, nil)
	}

	filteredDoH := filterListeners(cfg.Server.ListenDoH)
	for _, addr := range filterListeners(cfg.WebUI.ListenHTTPS) {
		if slices.ContainsFunc(filteredDoH, func(dAddr string) bool { return sameListenAddr(dAddr, addr) }) {
			if logWebUI || logSystem {
				log.Printf("[WEBUI] Admin UI (HTTPS) multiplexed natively on DoH listener at https://%s", addr)
			}
			continue
		}
		if tlsConf == nil {
			if logWebUI || logSystem {
				log.Printf("[WEBUI] ERROR: Skipping HTTPS listener %s because TLS configuration is unavailable.", addr)
			}
			continue
		}
		startWebUIServer("WebUI-HTTPS", "https", addr, maxConns, tlsConf)
	}
}

// ---------------------------------------------------------------------------
// Runtime Group Override & Client Block State (merged from webui_state.go)
// ---------------------------------------------------------------------------

type OverrideState struct {
	Mode       string    `json:"mode"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	RevertMode string    `json:"revert_mode,omitempty"`
}

var (
	groupOverride        = make(map[string]OverrideState)
	groupOverrideMu      sync.RWMutex
	hasActiveOverrides   atomic.Bool
	expirationTickerOnce sync.Once

	webuiClientBlocks sync.Map
)

func refreshActiveOverridesFlagLocked() {
	for _, v := range groupOverride {
		if (v.Mode != "" && v.Mode != "DEFAULT") || !v.ExpiresAt.IsZero() {
			hasActiveOverrides.Store(true)
			return
		}
	}
	hasActiveOverrides.Store(false)
}

func GetGroupOverride(name string) string {
	if !hasActiveOverrides.Load() {
		return "DEFAULT"
	}
	key := lowerTrimDot(name)
	groupOverrideMu.RLock()
	v, ok := groupOverride[key]
	groupOverrideMu.RUnlock()
	if !ok || v.Mode == "" {
		return "DEFAULT"
	}
	if !v.ExpiresAt.IsZero() && time.Now().After(v.ExpiresAt) {
		return cmp.Or(v.RevertMode, "DEFAULT")
	}
	return v.Mode
}

func SetGroupOverride(name, mode string, durationMinutes int) string {
	name = strings.ToLower(name)
	if _, exists := cfg.Groups[name]; !exists {
		return "DEFAULT"
	}
	durationMinutes = min(max(durationMinutes, 0), maxOverrideDurationMin)

	groupOverrideMu.Lock()
	v, ok := groupOverride[name]
	if !ok {
		v = OverrideState{Mode: "DEFAULT"}
	}

	switch {
	case mode == "CANCEL_TIMER":
		if !v.ExpiresAt.IsZero() {
			revert := cmp.Or(v.RevertMode, "DEFAULT")
			if logWebUI && !logSimple {
				log.Printf("[WEBUI] Timer canceled for group %q. Reverted to %s.", name, revert)
			}
			v = OverrideState{Mode: revert}
		}
	case durationMinutes > 0:
		revert := v.RevertMode
		if v.ExpiresAt.IsZero() {
			revert = cmp.Or(v.Mode, "DEFAULT")
		}
		v = OverrideState{
			Mode:       mode,
			ExpiresAt:  time.Now().Add(time.Duration(durationMinutes) * time.Minute),
			RevertMode: revert,
		}
		if logWebUI && !logSimple {
			log.Printf("[WEBUI] Set temporary override for group %q: %s for %dm", name, mode, durationMinutes)
		}
	default:
		v = OverrideState{Mode: mode}
		if logWebUI && !logSimple {
			log.Printf("[WEBUI] Set permanent override for group %q: %s", name, mode)
		}
	}

	groupOverride[name] = v
	refreshActiveOverridesFlagLocked()
	resultMode := cmp.Or(v.Mode, "DEFAULT")
	groupOverrideMu.Unlock()
	SaveGroupOverrides()
	return resultMode
}

func expireGroupOverrides() {
	if !hasActiveOverrides.Load() {
		return
	}
	now := time.Now()
	changed := false

	groupOverrideMu.Lock()
	for k, v := range groupOverride {
		if !v.ExpiresAt.IsZero() && now.After(v.ExpiresAt) {
			revert := cmp.Or(v.RevertMode, "DEFAULT")
			if logWebUI && !logSimple {
				log.Printf("[WEBUI] Temporary override for group %q expired. Reverted to %s.", k, revert)
			}
			groupOverride[k] = OverrideState{Mode: revert}
			changed = true
		}
	}
	if changed {
		refreshActiveOverridesFlagLocked()
	}
	groupOverrideMu.Unlock()

	if changed {
		SaveGroupOverrides()
	}
}

func overridesPath() string {
	dir := snapshotDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "parental-overrides.json")
}

func SaveGroupOverrides() {
	path := overridesPath()
	if path == "" {
		return
	}

	groupOverrideMu.RLock()
	snap := maps.Clone(groupOverride)
	groupOverrideMu.RUnlock()

	if err := saveJSONAtomic(path, snap); err != nil && (logWebUI || logSystem) {
		log.Printf("[WEBUI] WARNING: failed to persist group overrides: %v", err)
	}
}

func isValidStoredOverrideMode(m string) bool {
	return m != "CANCEL_TIMER" && isValidOverrideMode(m)
}

func LoadGroupOverrides() {
	defer expirationTickerOnce.Do(func() {
		startTicker(time.Second, expireGroupOverrides)
	})

	path := overridesPath()
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}

	storeValid := func(src map[string]OverrideState, logFmt string) {
		now := time.Now()
		loaded := 0
		dirty := false

		groupOverrideMu.Lock()
		for k, v := range src {
			kLower := strings.ToLower(strings.TrimSpace(k))
			if _, exists := cfg.Groups[kLower]; !exists {
				dirty = true
				continue
			}
			v.Mode = strings.ToUpper(strings.TrimSpace(v.Mode))
			v.RevertMode = strings.ToUpper(strings.TrimSpace(v.RevertMode))
			if !isValidStoredOverrideMode(v.Mode) {
				dirty = true
				continue
			}
			if v.RevertMode != "" && !isValidStoredOverrideMode(v.RevertMode) {
				v.RevertMode = "DEFAULT"
			}
			if !v.ExpiresAt.IsZero() && now.After(v.ExpiresAt) {
				v = OverrideState{Mode: cmp.Or(v.RevertMode, "DEFAULT")}
				dirty = true
			}
			groupOverride[kLower] = v
			loaded++
		}
		refreshActiveOverridesFlagLocked()
		groupOverrideMu.Unlock()

		if dirty {
			SaveGroupOverrides()
		}
		if logWebUI && loaded > 0 {
			log.Printf(logFmt, loaded)
		}
	}

	var newFmt map[string]OverrideState
	if err := json.Unmarshal(b, &newFmt); err == nil {
		storeValid(newFmt, "[WEBUI] Loaded %d group overrides")
		return
	}

	var oldFmt map[string]string
	if err := json.Unmarshal(b, &oldFmt); err == nil {
		converted := make(map[string]OverrideState, len(oldFmt))
		for k, v := range oldFmt {
			converted[k] = OverrideState{Mode: v}
		}
		storeValid(converted, "[WEBUI] Migrated %d group overrides from legacy format")
	}
}
