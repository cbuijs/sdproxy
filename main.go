/*
File:    main.go
Version: 1.266.0
Last Updated: 03-Dec-2026 10:25 CET
Description:
  Application entry point, CLI dispatcher, and boot orchestrator for sdproxy.

Changes:
  1.266.0 - [FIX] Initialized `syntheticTTL`, `upstreamStagger`, and
            `upstreamTimeout` prior to parallel boot loaders and `InitCache`
            so `LoadCache()` computes matching `routeHashMemo` digests instead
            of invalidating persisted synthetic/local cache records at boot.
  1.265.0 - [OPTIMIZE/CLEANUP] Moved `parseACL` to `globals.go` alongside ACL
            state, replaced 12 `fmt.Fprintf` calls in `flag.Usage` with a single
            `usageFmt` constant, and streamlined fatal config load/parse and
            CLI IP-version override blocks.
  1.264.0 - [FIX/OPTIMIZE] Fixed `normalizeBootstrapURL` for schemeless `#ip`
            and bracketed IPv6 literals, normalized `parseACL`, and avoided
            `ListenUDP` slice mutation.
  1.263.0 - [OPTIMIZE/DEDUP] Replaced repetitive flag bindings, subcommand
            switches, one-shot CLI error branches, and bootstrap IP checks with
            shared helpers.
  1.262.0 - [FEAT] Logged `rcode_ttl`, `rcode_min_ttl`, and `rcode_max_ttl`
            bounds at startup when configured under `cache:`.
  1.261.0 - [CLEANUP] Updated `InitCache(cfg.Cache.Size)` call site.
  1.260.0 - [FEAT] Wired `InitIDNHomograph()` at startup.
  1.259.0 - [FEAT] Wired `InitRFCCompliance()` at startup.
  1.258.0 - [FEAT] Wired `initProximityAddrs()` at startup before `InitCache`.
  1.257.0 - [FEAT] Added `-F` / `--full-clean-config` CLI flag and subcommand.
*/

package main

import (
	"cmp"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

const usageFmt = `Usage of %s:

Options:
  -c, --config <file>      Path to YAML configuration file (default: config.yaml)
  -t, --test               Test the configuration file for syntax/logic errors and exit
  -C, --clean-config       Clean the configuration file (strip comments and default values) to stdout and exit
  -F, --full-clean-config  Clean the configuration file (strip comments, keep all options including defaults) to stdout and exit
  -U, --update-config      Update/complement the configuration file with all comments and missing options to stdout and exit
  -E, --example-config     Print the full documented default/reference configuration to stdout and exit
  -f, --force-refresh      Force fetching/loading fresh copies of all external lists and databases on startup
  -4, --ipv4               Limit resource loading and listeners to IPv4 only
  -6, --ipv6               Limit resource loading and listeners to IPv6 only
  -v, --version            Show current sdproxy version and exit
  -h, --help               Show this help message
`

var cliSubcommands = map[string]string{
	"clean-config":      "--clean-config",
	"full-clean-config": "--full-clean-config",
	"update-config":     "--update-config",
	"example-config":    "--example-config",
	"test":              "--test",
	"test-config":       "--test",
	"version":           "--version",
	"help":              "--help",
}

func normalizeCLIArgs(args []string) []string {
	if len(args) <= 1 {
		return args
	}
	norm := make([]string, 0, len(args))
	norm = append(norm, args[0])
	expectConfigVal := false

	for _, arg := range args[1:] {
		if expectConfigVal {
			norm = append(norm, arg)
			expectConfigVal = false
			continue
		}
		if strings.HasPrefix(arg, "-") {
			name, _, hasEq := strings.Cut(arg, "=")
			if !strings.HasPrefix(name, "--") && len(name) > 2 {
				fmt.Fprintf(os.Stderr, "Error: Long parameters must use a double dash (e.g., --%s)\n\n", name[1:])
				flag.Usage()
				os.Exit(1)
			}
			if strings.HasPrefix(name, "--") && len(name) == 3 {
				fmt.Fprintf(os.Stderr, "Error: Short parameters must use a single dash (e.g., -%s)\n\n", name[2:])
				flag.Usage()
				os.Exit(1)
			}
			expectConfigVal = (name == "-c" || name == "--config") && !hasEq
			norm = append(norm, arg)
			continue
		}
		mapped, ok := cliSubcommands[strings.ToLower(strings.TrimSpace(arg))]
		if !ok {
			fmt.Fprintf(os.Stderr, "Error: Unknown command or unexpected positional argument %q\n\n", arg)
			flag.Usage()
			os.Exit(1)
		}
		norm = append(norm, mapped)
	}
	return norm
}

func runOneShotCLI(configFile string, rawData []byte, rawCfg Config, valErr error, updateCfg, fullCleanCfg, cleanCfg bool) {
	tag := "TEST"
	switch {
	case updateCfg:
		tag = "UPDATE"
	case fullCleanCfg, cleanCfg:
		tag = "CLEAN"
	}
	if valErr != nil {
		fmt.Fprintf(os.Stderr, "[%s] FAILED: Configuration constraint error in %s: %v\n", tag, configFile, valErr)
		os.Exit(1)
	}

	var (
		out []byte
		err error
	)
	switch {
	case updateCfg:
		out, err = UpdateConfigYAML(rawData)
	case fullCleanCfg:
		out, err = FullCleanConfigYAML(rawData)
	case cleanCfg:
		out, err = CleanConfigYAML(rawCfg, rawData)
	default:
		fmt.Printf("[TEST] OK: Configuration %s is valid and structurally sound.\n", configFile)
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] FAILED: %v\n", tag, err)
		os.Exit(1)
	}
	_, _ = os.Stdout.Write(out)
	os.Exit(0)
}

func normalizeBootstrapURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "://") {
		return trimmed
	}
	addrPart, hashSuffix, hasHash := strings.Cut(trimmed, "#")
	if hasHash {
		hashSuffix = "#" + hashSuffix
	}
	host, port, err := net.SplitHostPort(addrPart)
	if err != nil {
		host = strings.TrimPrefix(strings.TrimSuffix(addrPart, "]"), "[")
		port = "53"
	}
	return "udp://" + net.JoinHostPort(host, port) + hashSuffix
}

func hasBootstrapIP(u *Upstream) bool {
	if len(u.BootstrapIPs) > 0 {
		return true
	}
	for _, dialAddr := range u.dialAddrs {
		host, _, err := net.SplitHostPort(dialAddr)
		if err != nil {
			host = dialAddr
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return true
		}
	}
	return false
}

func initBootstrapServers() {
	if len(cfg.Server.BootstrapServers) == 0 {
		return
	}
	parsed := make([]*Upstream, len(cfg.Server.BootstrapServers))
	var wg sync.WaitGroup

	for i, s := range cfg.Server.BootstrapServers {
		rawURL := normalizeBootstrapURL(s)
		if rawURL == "" {
			continue
		}

		wg.Add(1)
		go func(idx int, url, orig string) {
			defer wg.Done()
			u, err := ParseUpstream(url, nil)
			if err != nil {
				log.Fatalf("[FATAL] Bootstrap server %q is invalid: %v", orig, err)
			}
			if !hasBootstrapIP(u) {
				log.Fatalf("[FATAL] Bootstrap server %q MUST contain a mandatory IP address (e.g., #1.1.1.1) to avoid resolution deadlocks.", orig)
			}
			parsed[idx] = u
		}(i, rawURL, s)
	}
	wg.Wait()

	cleaned := make([]*Upstream, 0, len(parsed))
	names := make([]string, 0, len(parsed))
	for _, u := range parsed {
		if u != nil {
			cleaned = append(cleaned, u)
			names = append(names, u.RawURL)
		}
	}
	globalBootstrapServers = cleaned
	if logSystem && len(names) > 0 {
		log.Printf("[BOOT] Bootstrap servers mapped: %s", strings.Join(names, ", "))
	}
}

func fatalBootOrCLI(oneShot bool, cliFmt, bootFmt string, args ...any) {
	if oneShot {
		fmt.Fprintf(os.Stderr, cliFmt+"\n", args...)
		os.Exit(1)
	}
	log.Fatalf(bootFmt, args...)
}

func main() {
	debug.SetGCPercent(100)

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, usageFmt, os.Args[0])
	}

	os.Args = normalizeCLIArgs(os.Args)

	var (
		configFile       string
		testConfig       bool
		cleanConfig      bool
		fullCleanConfig  bool
		updateConfig     bool
		exampleConfig    bool
		forceRefreshFlag bool
		ipv4Only         bool
		ipv6Only         bool
		showVersion      bool
		showHelp         bool
	)

	flag.StringVar(&configFile, "c", "config.yaml", "")
	flag.StringVar(&configFile, "config", "config.yaml", "")
	for _, b := range [...]struct {
		dst         *bool
		short, long string
	}{
		{&testConfig, "t", "test"},
		{&cleanConfig, "C", "clean-config"},
		{&fullCleanConfig, "F", "full-clean-config"},
		{&updateConfig, "U", "update-config"},
		{&exampleConfig, "E", "example-config"},
		{&forceRefreshFlag, "f", "force-refresh"},
		{&ipv4Only, "4", "ipv4"},
		{&ipv6Only, "6", "ipv6"},
		{&showVersion, "v", "version"},
		{&showHelp, "h", "help"},
	} {
		flag.BoolVar(b.dst, b.short, false, "")
		flag.BoolVar(b.dst, b.long, false, "")
	}

	flag.Parse()

	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "Error: Unexpected argument(s): %s\n\n", strings.Join(flag.Args(), " "))
		flag.Usage()
		os.Exit(1)
	}
	if showHelp {
		flag.Usage()
		os.Exit(0)
	}
	if showVersion {
		fmt.Printf("sdproxy %s (Built: %s, Build: %s)\n", BuildVersion, BuildTime, BuildNumber)
		os.Exit(0)
	}
	if exampleConfig {
		fmt.Print(FullReferenceConfigYAML)
		if !strings.HasSuffix(FullReferenceConfigYAML, "\n") {
			fmt.Println()
		}
		os.Exit(0)
	}

	oneShotCLI := testConfig || cleanConfig || fullCleanConfig || updateConfig
	quietInit = oneShotCLI
	forceRefreshStartup = forceRefreshFlag

	rawData, err := os.ReadFile(configFile)
	if err != nil {
		fatalBootOrCLI(oneShotCLI, "[ERROR] FATAL: Cannot read config file %s: %v", "[FATAL] Cannot read config %s: %v", configFile, err)
	}

	data := sanitizeYAMLRegexEscapes(rawData)
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		fatalBootOrCLI(oneShotCLI, "[ERROR] FATAL: Cannot parse YAML in %s: %v", "[FATAL] Cannot parse config %s: %v", configFile, err)
	}

	rawCfg := cfg
	valErr := validateConfig()
	if oneShotCLI {
		runOneShotCLI(configFile, rawData, rawCfg, valErr, updateConfig, fullCleanConfig, cleanConfig)
	}
	if valErr != nil {
		log.Fatalf("[FATAL] Configuration validation failed: %v", valErr)
	}

	logSimple = boolOr(cfg.Logging.Simple, true)
	logQueries = boolOr(cfg.Logging.LogQueries, true)
	logSystem = boolOr(cfg.Logging.LogSystem, true)
	logWebUI = boolOr(cfg.Logging.LogWebUI, true)
	if !logSimple {
		logASNDetails = cfg.Logging.LogASNDetails
		logStrategy = cfg.Logging.LogStrategy
		logParental = boolOr(cfg.Logging.LogParental, false)
		logIdentity = boolOr(cfg.Logging.LogIdentity, false)
		logCaching = boolOr(cfg.Logging.LogCaching, false)
		logDDR = boolOr(cfg.Logging.LogDDR, false)
		logTLS = boolOr(cfg.Logging.LogTLS, false)
		logRouting = boolOr(cfg.Logging.LogRouting, false)
	}

	if logSystem {
		log.Printf("[BOOT] Starting sdproxy (Simple DNS Proxy) - %s", BuildVersion)
		if autoEnabledFlattenCNAME {
			log.Println("[BOOT] [INFO] Upstream group with 'consolidate' preference detected. Automatically forced 'server.flatten_cname: true' to ensure RFC-compliant, single-CNAME flattened client payloads.")
		}
	}

	if cfg.Logging.StripTime {
		log.SetFlags(0)
	} else {
		log.SetFlags(log.Ldate | log.Ltime)
	}

	if cfg.WebUI.Enabled {
		log.SetOutput(io.MultiWriter(os.Stderr, WebUILogStreamer))
		if logSystem {
			log.Println("[BOOT] Web UI and background statistics trackers are ENABLED")
		}
	} else {
		log.SetOutput(os.Stderr)
		if logSystem {
			log.Println("[BOOT] Web UI and background statistics trackers are DISABLED")
		}
	}

	if forceRefreshStartup && logSystem {
		log.Println("[BOOT] CLI Override: Force-refresh enabled. Ignoring persistent cache metadata.")
	}

	if logSystem {
		switch {
		case !logQueries:
			log.Println("[BOOT] Per-query logging disabled (logging.log_queries: false)")
		case logSimple:
			log.Println("[BOOT] Simple per-query logging enabled (logging.simple: true)")
		default:
			log.Println("[BOOT] Verbose per-query logging enabled (logging.simple: false)")
			if logASNDetails {
				log.Println("[BOOT] ASN details in logs enabled (logging.log_asn_details: true)")
			}
		}
		if logStrategy {
			log.Println("[BOOT] Strategy logging enabled (logging.log_strategy: true)")
		}
	}

	var ipOverrideMsg string
	switch {
	case ipv4Only && ipv6Only:
		ipVersionSupport, ipOverrideMsg = "both", "Both IPv4 and IPv6 requested via flags."
	case ipv4Only:
		ipVersionSupport, ipOverrideMsg = "ipv4", "IPv4 only requested via flags."
	case ipv6Only:
		ipVersionSupport, ipOverrideMsg = "ipv6", "IPv6 only requested via flags."
	default:
		ipVersionSupport = cmp.Or(cfg.Server.SupportIPVersion, "both")
	}
	if logSystem {
		if ipOverrideMsg != "" {
			log.Printf("[BOOT] CLI Override: %s", ipOverrideMsg)
		}
		log.Printf("[BOOT] IP version support: %s", ipVersionSupport)
	}

	// Set runtime timing & synthetic TTL globals before cache/route hashers run.
	globalSelection := cmp.Or(cfg.Server.UpstreamSelection, "stagger")
	upstreamStagger = time.Duration(cfg.Server.UpstreamStaggerMs) * time.Millisecond
	upstreamTimeout = time.Duration(cfg.Server.UpstreamTimeoutMs) * time.Millisecond
	syntheticTTL = 60
	if cfg.Server.SyntheticTTL > 0 {
		syntheticTTL = uint32(cfg.Server.SyntheticTTL)
	}

	// 1. Core subsystems & bootstrap servers
	initBlockAction()
	if cfg.Server.UDPWorkers <= 0 {
		cfg.Server.UDPWorkers = 10
	}
	InitThrottle()
	initBootstrapServers()
	initUpstreams()
	InitUpstreamSweeper()
	initDGA()
	initRRs()
	InitStats()

	// 2. Parallel boot loaders
	var bootWg sync.WaitGroup
	for _, task := range [...]func(){
		LoadStats, LoadLogs, LoadGroupOverrides, InitRules,
		initClientRoutes, initDomainRoutes, initPolicies, InitIdentity, InitParental,
	} {
		bootWg.Add(1)
		go func(fn func()) {
			defer bootWg.Done()
			fn()
		}(task)
	}
	bootWg.Wait()

	// 3. Dependent indexes, cache, ARP, and defense engines
	initRouteIndex()
	initProximityAddrs()

	InitCache(cfg.Cache.Size)
	if cfg.Cache.Enabled && logSystem {
		if cfg.Cache.MaxTTL > 0 {
			log.Printf("[INIT] Cache TTL bounds: min=%ds, max=%ds", cfg.Cache.MinTTL, cfg.Cache.MaxTTL)
		} else {
			log.Printf("[INIT] Cache TTL bounds: min=%ds, max=unlimited", cfg.Cache.MinTTL)
		}
		if cfg.Cache.NegativeTTL > 0 {
			log.Printf("[INIT] Cache negative TTL: %ds", cfg.Cache.NegativeTTL)
		}
		if cfg.Cache.RcodeTTL > 0 || cfg.Cache.RcodeMinTTL > 0 || cfg.Cache.RcodeMaxTTL > 0 {
			log.Printf("[INIT] Cache RCODE-only TTL bounds: hard=%ds, min=%ds, max=%ds",
				cfg.Cache.RcodeTTL, cfg.Cache.RcodeMinTTL, cfg.Cache.RcodeMaxTTL)
		}
		if cfg.Cache.StaleTTL > 0 {
			log.Printf("[INIT] Cache serve-stale window: %ds (RFC 8767)", cfg.Cache.StaleTTL)
		}
		if cfg.Cache.PrefetchBefore > 0 && cfg.Cache.PrefetchMinHits > 0 {
			log.Printf("[INIT] Cache prefetch: trigger %ds before expiry, min %d hits",
				cfg.Cache.PrefetchBefore, cfg.Cache.PrefetchMinHits)
		}
		if cfg.Cache.SweepIntervalS > 0 {
			log.Printf("[INIT] Cache sweep interval: %ds", cfg.Cache.SweepIntervalS)
		}
	}

	if hasMACRoutes || hasMACWildRoutes || hasParental ||
		len(cfg.Identity.DnsmasqLeases) > 0 || len(cfg.Identity.IscLeases) > 0 ||
		len(cfg.Identity.KeaLeases) > 0 || len(cfg.Identity.OdhcpdLeases) > 0 || cfg.WebUI.Enabled {
		InitARP()
	} else if logSystem {
		log.Println("[ARP] No MAC routes, DHCP leases, or WebUI configured — ARP polling disabled.")
	}

	InitRateLimiter()
	InitExfiltration()
	InitSubdomainLimit()
	InitForSale()
	InitParked()
	InitRFCCompliance()
	InitIDNHomograph()

	var tlsConfig *tls.Config
	if len(cfg.Server.ListenDoT) > 0 || len(cfg.Server.ListenDoH) > 0 || len(cfg.Server.ListenDoQ) > 0 || len(cfg.WebUI.ListenHTTPS) > 0 {
		tlsConfig = setupTLS()
	} else if logTLS {
		log.Println("[TLS] No encrypted listeners configured — skipping TLS.")
	}

	initDDR()

	if cfg.Server.MemoryLimitMB > 0 {
		debug.SetMemoryLimit(int64(cfg.Server.MemoryLimitMB) * 1024 * 1024)
		if logSystem {
			log.Printf("[BOOT] Runtime memory limit: %d MB", cfg.Server.MemoryLimitMB)
		}
	}

	if logSystem {
		log.Printf("[BOOT] Upstream global selection strategy: %s", globalSelection)
		if upstreamStagger > 0 {
			log.Printf("[BOOT] Upstream stagger: %s (parallel racing enabled)", upstreamStagger)
		} else {
			log.Println("[BOOT] Upstream stagger: 0 (sequential mode)")
		}
		if upstreamTimeout > 0 {
			log.Printf("[BOOT] Upstream timeout: %s per exchange", upstreamTimeout)
		} else {
			log.Println("[BOOT] Upstream timeout: disabled (transport default governs)")
		}
		log.Printf("[BOOT] Synthetic TTL: %d s (DDR, local identity, NXDOMAIN SOA)", syntheticTTL)
	}

	dnsACLAllow = parseACL(cfg.Server.ACL.Allow)
	dnsACLDeny = parseACL(cfg.Server.ACL.Deny)
	hasDNSACL = len(dnsACLAllow) > 0 || len(dnsACLDeny) > 0
	if hasDNSACL && logSystem {
		log.Printf("[BOOT] DNS ACL enabled: %d allow rules, %d deny rules", len(dnsACLAllow), len(dnsACLDeny))
	}

	trustedProxies = parseACL(cfg.Server.TrustedProxies)
	if len(trustedProxies) > 0 && logSystem {
		log.Printf("[BOOT] Trusted EDNS proxies configured: %d rule(s)", len(trustedProxies))
	}

	webUIACLAllow = parseACL(cfg.WebUI.ACL.Allow)
	webUIACLDeny = parseACL(cfg.WebUI.ACL.Deny)
	hasWebUIACL = len(webUIACLAllow) > 0 || len(webUIACLDeny) > 0
	if hasWebUIACL && logSystem {
		log.Printf("[BOOT] Web UI ACL enabled: %d allow rules, %d deny rules", len(webUIACLAllow), len(webUIACLDeny))
	}

	hasRateLimit = cfg.Server.RateLimit.Enabled
	hasRebindingProtection = cfg.Server.RebindingProtection
	searchDomainLeakPrevention = boolOr(cfg.Server.SearchDomainLeakPrevention, true)

	InitRecentBlocks()

	if !hasDNSACL && !hasRateLimit && logSystem {
	openCheck:
		for _, list := range [2][]string{filterListeners(cfg.Server.ListenUDP), filterListeners(cfg.Server.ListenTCP)} {
			for _, addr := range list {
				if strings.HasPrefix(addr, "0.0.0.0:") || strings.HasPrefix(addr, "[::]:") || strings.HasPrefix(addr, ":") {
					log.Printf("[SECURITY WARNING] Listening on all interfaces (0.0.0.0 / [::]) without DNS ACLs or Rate Limiting enabled. Your server is highly vulnerable to being abused in DNS Amplification attacks!")
					break openCheck
				}
			}
		}
	}

	StartServers(tlsConfig)
	StartWebUI(tlsConfig)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	s := <-sig
	if logSystem {
		log.Printf("[BOOT] Received signal %v — shutting down", s)
	}

	Shutdown()

	SaveStats()
	SaveLogs()
	SaveGroupOverrides()
	SaveRules()
	SaveCache()
}
