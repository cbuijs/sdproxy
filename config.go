/*
File:    config.go
Version: 3.0.0
Last Updated: 03-Dec-2026 09:19 CET
Description:
  Core YAML-mapped configuration structs, custom YAML marshalers/unmarshalers,
  YAML regex-escape pre-sanitization, domain/regex key tokenizers, embedded
  reference config, and global `cfg` state for sdproxy.

Changes:
  3.0.0   - [CONSOLIDATE/FIX] Merged `config_parse.go` into `config.go`
            (retiring `config_parse.go`), unified scalar-or-sequence YAML
            decoding across `ScheduleList` and `CategoryConfig.Source` via
            `unmarshalStringOrSlice`, and preserved negative numeric values in
            `mergeSubdomainLimitConfig` so legacy alias blocks fail closed in
            `validateConfig`.
  2.2.0   - [OPTIMIZE/CLEANUP] Added `foldSubdomainLimitAliases`, fast-returned
            empty sources in `mergeSubdomainLimitConfig`, and replaced
            `interface{}` with `any`.
  2.1.0   - [OPTIMIZE/DEDUP] Consolidated scalar-or-map `UnmarshalYAML` methods
            behind `unmarshalScalarOrMap` and extracted `PenaltyBoxConfig`.
  2.0.0   - [REFACTOR] Split `config.go` into `config.go`, `config_parse.go`,
            `config_validate.go`, and `config_yaml.go`.
  1.106.0 - [SECURITY/FIX] Strict fail-closed validation in `validateConfig`.
  1.105.0 - [FEAT] Added `RcodeTTL`, `RcodeMinTTL`, and `RcodeMaxTTL` under `cache:`.
  1.104.0 - [SECURITY/FIX] Validated `server.block_action` at startup.
  1.103.0 - [SECURITY/FIX] Validated `dga`, `exfiltration`, and `subdomain_limit` actions.
  1.102.1 - [FIX] Normalized `RFCCompliance` and `IDNHomograph` actions in `CleanConfigYAML`.
  1.102.0 - [FEAT] Added `IDNHomographConfig` (`server.idn_homograph`).
*/

package main

import (
	"bytes"
	"cmp"
	_ "embed"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed full_reference_config.yaml
var FullReferenceConfigYAML string

var quietInit bool

func unmarshalScalarOrMap(value *yaml.Node, field string, scalarDst *string, mapDst any) error {
	switch value.Kind {
	case yaml.ScalarNode:
		*scalarDst = value.Value
		return nil
	case yaml.MappingNode:
		return value.Decode(mapDst)
	default:
		return fmt.Errorf("%s: expected string or map, got %s", field, value.Tag)
	}
}

func unmarshalStringOrSlice(value *yaml.Node, field string) ([]string, error) {
	if value.Kind == 0 || value.Tag == "!!null" {
		return nil, nil
	}
	switch value.Kind {
	case yaml.ScalarNode:
		if value.Value != "" {
			return []string{value.Value}, nil
		}
		return nil, nil
	case yaml.SequenceNode:
		var list []string
		if err := value.Decode(&list); err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		return list, nil
	default:
		return nil, fmt.Errorf("%s: expected string or list of strings, got %s", field, value.Tag)
	}
}

type ACLConfig struct {
	Deny  []string `yaml:"deny,omitempty"`
	Allow []string `yaml:"allow,omitempty"`
}

type ECSConfig struct {
	Action   string `yaml:"action,omitempty"`
	IPv4Mask int    `yaml:"ipv4_mask,omitempty"`
	IPv6Mask int    `yaml:"ipv6_mask,omitempty"`
}

type PenaltyBoxConfig struct {
	Enabled         bool `yaml:"enabled,omitempty"`
	StrikeThreshold int  `yaml:"strike_threshold,omitempty"`
	BanDurationMin  int  `yaml:"ban_duration_min,omitempty"`
}

type RFCComplianceConfig struct {
	Action string   `yaml:"action,omitempty"`
	Strict bool     `yaml:"strict,omitempty"`
	Checks []string `yaml:"checks,omitempty"`
}

func (r *RFCComplianceConfig) UnmarshalYAML(value *yaml.Node) error {
	type plain RFCComplianceConfig
	return unmarshalScalarOrMap(value, "rfc_compliance", &r.Action, (*plain)(r))
}

type IDNHomographConfig struct {
	Action          string   `yaml:"action,omitempty"`
	BlockAllIDN     bool     `yaml:"block_all_idn,omitempty"`
	MixedScript     *bool    `yaml:"mixed_script,omitempty"`
	ASCIILookalikes *bool    `yaml:"ascii_lookalikes,omitempty"`
	Protect         []string `yaml:"protect,omitempty"`
	Exempt          []string `yaml:"exempt,omitempty"`
}

func (h *IDNHomographConfig) UnmarshalYAML(value *yaml.Node) error {
	type plain IDNHomographConfig
	return unmarshalScalarOrMap(value, "idn_homograph", &h.Action, (*plain)(h))
}

type SubdomainLimitConfig struct {
	Enabled             bool     `yaml:"enabled,omitempty"`
	Threshold           int      `yaml:"threshold,omitempty"`
	WindowMinutes       int      `yaml:"window_minutes,omitempty"`
	Action              string   `yaml:"action,omitempty"`
	MaxTrackedApexes    int      `yaml:"max_tracked_apexes,omitempty"`
	ExemptSharedHosting bool     `yaml:"exempt_shared_hosting,omitempty"`
	Exempt              []string `yaml:"exempt,omitempty"`
}

func mergeSubdomainLimitConfig(dst *SubdomainLimitConfig, src SubdomainLimitConfig) {
	if !src.Enabled && src.Threshold == 0 && src.WindowMinutes == 0 && src.Action == "" &&
		src.MaxTrackedApexes == 0 && !src.ExemptSharedHosting && len(src.Exempt) == 0 {
		return
	}
	dst.Enabled = dst.Enabled || src.Enabled
	dst.Threshold = cmp.Or(dst.Threshold, src.Threshold)
	dst.WindowMinutes = cmp.Or(dst.WindowMinutes, src.WindowMinutes)
	dst.Action = cmp.Or(dst.Action, src.Action)
	dst.MaxTrackedApexes = cmp.Or(dst.MaxTrackedApexes, src.MaxTrackedApexes)
	dst.ExemptSharedHosting = dst.ExemptSharedHosting || src.ExemptSharedHosting

	if len(src.Exempt) > 0 {
		total := len(dst.Exempt) + len(src.Exempt)
		combined := make([]string, 0, total)
		seen := make(map[string]struct{}, total)
		for _, list := range [2][]string{dst.Exempt, src.Exempt} {
			for _, e := range list {
				k := lowerTrimDot(strings.TrimSpace(e))
				if k == "" {
					continue
				}
				if _, ok := seen[k]; !ok {
					seen[k] = struct{}{}
					combined = append(combined, e)
				}
			}
		}
		dst.Exempt = combined
	}
}

func foldSubdomainLimitAliases(c *Config) {
	mergeSubdomainLimitConfig(&c.Server.SubdomainLimit, c.Server.SubdomainLimiter)
	mergeSubdomainLimitConfig(&c.Server.SubdomainLimit, c.Server.SubnetLimiter)
	mergeSubdomainLimitConfig(&c.Server.SubdomainLimit, c.Server.SubnetLimit)
	c.Server.SubdomainLimiter = SubdomainLimitConfig{}
	c.Server.SubnetLimiter = SubdomainLimitConfig{}
	c.Server.SubnetLimit = SubdomainLimitConfig{}
}

type RouteConfig struct {
	Rcode        string `yaml:"rcode,omitempty"`
	Upstream     string `yaml:"upstream,omitempty"`
	ClientName   string `yaml:"client_name,omitempty"`
	BypassLocal  bool   `yaml:"bypass_local,omitempty"`
	BypassGlobal bool   `yaml:"bypass_global,omitempty"`
	Group        string `yaml:"group,omitempty"`
	Force        bool   `yaml:"force,omitempty"`
	ForceAnd     bool   `yaml:"force-and,omitempty"`
}

type ParsedRoute struct {
	HasRcode     bool
	Rcode        int
	Upstream     string
	ClientName   string
	BypassLocal  bool
	BypassGlobal bool
	Force        bool
	ForceAnd     bool
}

type DomainRouteConfig struct {
	Upstream    string `yaml:"upstream,omitempty"`
	BypassLocal bool   `yaml:"bypass_local,omitempty"`
}

func (d *DomainRouteConfig) UnmarshalYAML(value *yaml.Node) error {
	type plain DomainRouteConfig
	return unmarshalScalarOrMap(value, "domain_routes", &d.Upstream, (*plain)(d))
}

func (d DomainRouteConfig) MarshalYAML() (any, error) {
	if !d.BypassLocal {
		return d.Upstream, nil
	}
	type plain DomainRouteConfig
	return plain(d), nil
}

type domainRouteEntry struct {
	upstream    string
	bypassLocal bool
}

type UpstreamGroupConfig struct {
	Strategy              string    `yaml:"strategy,omitempty"`
	Preference            string    `yaml:"preference,omitempty"`
	Mode                  string    `yaml:"mode,omitempty"`
	IgnoreQnameLabels     bool      `yaml:"ignore_qname_labels,omitempty"`
	DNS0x20               *bool     `yaml:"dns_0x20,omitempty"`
	DNSCookies            *bool     `yaml:"dns_cookies,omitempty"`
	RequireDNSSECAD       *bool     `yaml:"require_dnssec_ad,omitempty"`
	DoH3FallbackThreshold *int      `yaml:"doh3_fallback_threshold,omitempty"`
	ECS                   ECSConfig `yaml:"ecs,omitempty"`
	Servers               []string  `yaml:"servers,omitempty"`
}

func (u *UpstreamGroupConfig) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.SequenceNode:
		return value.Decode(&u.Servers)
	case yaml.MappingNode:
		type plain UpstreamGroupConfig
		return value.Decode((*plain)(u))
	default:
		return fmt.Errorf("upstreams: expected list of strings or map, got %s", value.Tag)
	}
}

func (u UpstreamGroupConfig) MarshalYAML() (any, error) {
	if u.Strategy == "" && u.Preference == "" && u.Mode == "" && !u.IgnoreQnameLabels &&
		u.DNS0x20 == nil && u.DNSCookies == nil && u.RequireDNSSECAD == nil &&
		u.DoH3FallbackThreshold == nil && u.ECS == (ECSConfig{}) {
		return u.Servers, nil
	}
	type plain UpstreamGroupConfig
	return plain(u), nil
}

type ScheduleList []string

func (sl *ScheduleList) UnmarshalYAML(value *yaml.Node) error {
	list, err := unmarshalStringOrSlice(value, "schedule")
	if err != nil {
		return err
	}
	*sl = ScheduleList(list)
	return nil
}

func (sl ScheduleList) MarshalYAML() (any, error) {
	if len(sl) == 1 {
		return sl[0], nil
	}
	return []string(sl), nil
}

type GroupConfig struct {
	Upstream       string            `yaml:"upstream,omitempty"`
	BypassLocal    bool              `yaml:"bypass_local,omitempty"`
	Schedule       ScheduleList      `yaml:"schedule,omitempty"`
	BlockTTL       int               `yaml:"block_ttl,omitempty"`
	BudgetTracking string            `yaml:"budget_tracking,omitempty"`
	RRs            map[string]any    `yaml:"rrs,omitempty"`
	Budget         map[string]string `yaml:"budget,omitempty"`
}

type CategoryConfig struct {
	ListURLs      []string `yaml:"-"`
	IdlePause     string   `yaml:"idle_pause,omitempty"`
	SessionWindow string   `yaml:"session_window,omitempty"`
	Add           []string `yaml:"add,omitempty"`
	Remove        []string `yaml:"remove,omitempty"`
}

func (c *CategoryConfig) UnmarshalYAML(value *yaml.Node) error {
	type plain CategoryConfig
	type withURL struct {
		plain    `yaml:",inline"`
		Source   yaml.Node `yaml:"source"`
		ListURL  string    `yaml:"list_url"`
		ListURLs []string  `yaml:"list_urls"`
	}
	var w withURL
	if err := value.Decode(&w); err != nil {
		return err
	}
	*c = CategoryConfig(w.plain)

	srcList, err := unmarshalStringOrSlice(&w.Source, "source")
	if err != nil {
		return err
	}
	switch {
	case len(srcList) > 0:
		c.ListURLs = srcList
	case len(w.ListURLs) > 0:
		c.ListURLs = w.ListURLs
	case w.ListURL != "":
		c.ListURLs = []string{w.ListURL}
	}
	return nil
}

func (c CategoryConfig) MarshalYAML() (any, error) {
	var src any
	if len(c.ListURLs) == 1 {
		src = c.ListURLs[0]
	} else if len(c.ListURLs) > 1 {
		src = c.ListURLs
	}
	return struct {
		Source        any      `yaml:"source,omitempty"`
		IdlePause     string   `yaml:"idle_pause,omitempty"`
		SessionWindow string   `yaml:"session_window,omitempty"`
		Add           []string `yaml:"add,omitempty"`
		Remove        []string `yaml:"remove,omitempty"`
	}{
		Source:        src,
		IdlePause:     c.IdlePause,
		SessionWindow: c.SessionWindow,
		Add:           c.Add,
		Remove:        c.Remove,
	}, nil
}

type ParentalConfig struct {
	FastStart                    bool                      `yaml:"fast_start,omitempty"`
	ForcedTTL                    int                       `yaml:"forced_ttl,omitempty"`
	BlockTTL                     int                       `yaml:"block_ttl,omitempty"`
	TickerInterval               int                       `yaml:"ticker_interval,omitempty"`
	DefaultIdlePause             string                    `yaml:"default_idle_pause,omitempty"`
	DefaultSessionWindow         string                    `yaml:"default_session_window,omitempty"`
	TimeOffsetHours              int                       `yaml:"time_offset_hours,omitempty"`
	SnapshotDir                  string                    `yaml:"snapshot_dir,omitempty"`
	Consolidation                *bool                     `yaml:"consolidation,omitempty"`
	SynthesiseParents            *bool                     `yaml:"synthesise_parents,omitempty"`
	RemoveRedundantSubdomains    *bool                     `yaml:"remove_redundant_subdomains,omitempty"`
	StripServiceLabels           *bool                     `yaml:"strip_service_labels,omitempty"`
	ParentConsolidationThreshold int                       `yaml:"parent_consolidation_threshold,omitempty"`
	ConsolidationHomogeneityPct  int                       `yaml:"consolidation_homogeneity_pct,omitempty"`
	Categories                   map[string]CategoryConfig `yaml:"categories,omitempty"`
}

type WebUIConfig struct {
	Enabled     bool      `yaml:"enabled,omitempty"`
	Listen      string    `yaml:"listen,omitempty"`
	ListenHTTP  []string  `yaml:"listen_http,omitempty"`
	ListenHTTPS []string  `yaml:"listen_https,omitempty"`
	ForceHTTPS  bool      `yaml:"force_https,omitempty"`
	Password    string    `yaml:"password,omitempty"`
	APIToken    string    `yaml:"api_token,omitempty"`
	ACL         ACLConfig `yaml:"acl,omitempty"`

	LoginRatelimit struct {
		Enabled        bool `yaml:"enabled,omitempty"`
		MaxAttempts    int  `yaml:"max_attempts,omitempty"`
		LockoutMinutes int  `yaml:"lockout_minutes,omitempty"`
	} `yaml:"login_ratelimit,omitempty"`

	StatsEnabled          bool   `yaml:"stats_enabled,omitempty"`
	StatsRefreshSec       int    `yaml:"stats_refresh_sec,omitempty"`
	StatsTopN             int    `yaml:"stats_top_n,omitempty"`
	StatsGraphsEnabled    bool   `yaml:"stats_graphs_enabled,omitempty"`
	HistoryDir            string `yaml:"history_dir,omitempty"`
	HistoryRetentionHours int    `yaml:"history_retention_hours,omitempty"`
	HistorySaveInterval   string `yaml:"history_save_interval,omitempty"`
}

type Config struct {
	Server struct {
		FastStart         bool      `yaml:"fast_start,omitempty"`
		ListenUDP         []string  `yaml:"listen_udp,omitempty"`
		ListenTCP         []string  `yaml:"listen_tcp,omitempty"`
		ListenDoT         []string  `yaml:"listen_dot,omitempty"`
		ListenDoH         []string  `yaml:"listen_doh,omitempty"`
		ListenDoQ         []string  `yaml:"listen_doq,omitempty"`
		SupportIPVersion  string    `yaml:"support_ip_version,omitempty"`
		BlockAction       string    `yaml:"block_action,omitempty"`
		BlockIPs          []string  `yaml:"block_ips,omitempty"`
		UDPWorkers        int       `yaml:"udp_workers,omitempty"`
		TLSCert           string    `yaml:"tls_cert,omitempty"`
		TLSKey            string    `yaml:"tls_key,omitempty"`
		ECHConfigList     string    `yaml:"ech_config_list,omitempty"`
		ECHKey            string    `yaml:"ech_key,omitempty"`
		MemoryLimitMB     int       `yaml:"memory_limit_mb,omitempty"`
		MaxTCPConnections int       `yaml:"max_tcp_connections,omitempty"`
		ACL               ACLConfig `yaml:"acl,omitempty"`

		RateLimit struct {
			Enabled          bool             `yaml:"enabled,omitempty"`
			QPS              float64          `yaml:"qps,omitempty"`
			Burst            float64          `yaml:"burst,omitempty"`
			IPv4PrefixLength int              `yaml:"ipv4_prefix_length,omitempty"`
			IPv6PrefixLength int              `yaml:"ipv6_prefix_length,omitempty"`
			MaxTrackedIPs    int              `yaml:"max_tracked_ips,omitempty"`
			Exempt           []string         `yaml:"exempt,omitempty"`
			PenaltyBox       PenaltyBoxConfig `yaml:"penalty_box,omitempty"`
		} `yaml:"rate_limit,omitempty"`

		Exfiltration struct {
			Enabled           bool             `yaml:"enabled,omitempty"`
			MinThresholdBPS   float64          `yaml:"min_threshold_bps,omitempty"`
			AnomalyMultiplier float64          `yaml:"anomaly_multiplier,omitempty"`
			Action            string           `yaml:"action,omitempty"`
			IPv4PrefixLength  int              `yaml:"ipv4_prefix_length,omitempty"`
			IPv6PrefixLength  int              `yaml:"ipv6_prefix_length,omitempty"`
			MaxTrackedIPs     int              `yaml:"max_tracked_ips,omitempty"`
			Exempt            []string         `yaml:"exempt,omitempty"`
			PenaltyBox        PenaltyBoxConfig `yaml:"penalty_box,omitempty"`
		} `yaml:"exfiltration,omitempty"`

		SubdomainLimit   SubdomainLimitConfig `yaml:"subdomain_limit,omitempty"`
		SubdomainLimiter SubdomainLimitConfig `yaml:"subdomain_limiter,omitempty"`
		SubnetLimiter    SubdomainLimitConfig `yaml:"subnet_limiter,omitempty"`
		SubnetLimit      SubdomainLimitConfig `yaml:"subnet_limit,omitempty"`

		ForSale       string              `yaml:"for_sale,omitempty"`
		Parked        string              `yaml:"parked,omitempty"`
		RFCCompliance RFCComplianceConfig `yaml:"rfc_compliance,omitempty"`
		IDNHomograph  IDNHomographConfig  `yaml:"idn_homograph,omitempty"`

		DGA struct {
			Enabled   bool    `yaml:"enabled,omitempty"`
			Threshold float64 `yaml:"threshold,omitempty"`
			Action    string  `yaml:"action,omitempty"`
		} `yaml:"dga,omitempty"`

		SearchDomainLeakPrevention *bool     `yaml:"search_domain_leak_prevention,omitempty"`
		QnameMinLabels             int       `yaml:"qname_min_labels,omitempty"`
		QnameMaxLabels             int       `yaml:"qname_max_labels,omitempty"`
		TrustedProxies             []string  `yaml:"trusted_proxies,omitempty"`
		ECS                        ECSConfig `yaml:"ecs,omitempty"`
		RebindingProtection        bool      `yaml:"rebinding_protection,omitempty"`
		FilterAAAA                 bool      `yaml:"filter_aaaa,omitempty"`
		FilterIPs                  bool      `yaml:"filter_ips,omitempty"`
		StrictPTR                  bool      `yaml:"strict_ptr,omitempty"`
		FlattenCNAME               bool      `yaml:"flatten_cname,omitempty"`
		TargetName                 bool      `yaml:"target_name,omitempty"`
		MinimizeAnswer             bool      `yaml:"minimize_answer,omitempty"`
		BlockObsoleteQtypes        bool      `yaml:"block_obsolete_qtypes,omitempty"`
		DNS0x20                    bool      `yaml:"dns_0x20,omitempty"`
		DNSCookies                 bool      `yaml:"dns_cookies,omitempty"`
		RequireDNSSECAD            bool      `yaml:"require_dnssec_ad,omitempty"`
		AllowCDBit                 bool      `yaml:"allow_cd_bit,omitempty"`

		DDR struct {
			Enabled        bool     `yaml:"enabled,omitempty"`
			HostnameSource string   `yaml:"hostname_source,omitempty"`
			Hostnames      []string `yaml:"hostnames,omitempty"`
			IPv4           []string `yaml:"ipv4,omitempty"`
			IPv6           []string `yaml:"ipv6,omitempty"`
		} `yaml:"ddr,omitempty"`

		UpstreamSelection     string   `yaml:"upstream_selection,omitempty"`
		UpstreamStaggerMs     int      `yaml:"upstream_stagger_ms,omitempty"`
		UpstreamTimeoutMs     int      `yaml:"upstream_timeout_ms,omitempty"`
		MaxSecureUpstreams    int      `yaml:"max_secure_upstreams,omitempty"`
		BootstrapServers      []string `yaml:"bootstrap_servers,omitempty"`
		UseUpstreamECH        string   `yaml:"use_upstream_ech,omitempty"`
		HostnameECH           string   `yaml:"hostname_ech,omitempty"`
		UpgradeDoH3           bool     `yaml:"upgrade_doh3,omitempty"`
		DoH3FallbackThreshold int      `yaml:"doh3_fallback_threshold,omitempty"`
		PolicyCacheDir        string   `yaml:"policy_cache_dir,omitempty"`
		PolicyPollInterval    string   `yaml:"policy_poll_interval,omitempty"`
		UserAgent             string   `yaml:"user_agent,omitempty"`
		SyntheticTTL          int      `yaml:"synthetic_ttl,omitempty"`
	} `yaml:"server,omitempty"`

	Logging struct {
		Simple        *bool `yaml:"simple,omitempty"`
		StripTime     bool  `yaml:"strip_time,omitempty"`
		LogQueries    *bool `yaml:"log_queries,omitempty"`
		LogASNDetails bool  `yaml:"log_asn_details,omitempty"`
		LogStrategy   bool  `yaml:"log_strategy,omitempty"`
		LogParental   *bool `yaml:"log_parental,omitempty"`
		LogIdentity   *bool `yaml:"log_identity,omitempty"`
		LogCaching    *bool `yaml:"log_caching,omitempty"`
		LogDDR        *bool `yaml:"log_ddr,omitempty"`
		LogTLS        *bool `yaml:"log_tls,omitempty"`
		LogSystem     *bool `yaml:"log_system,omitempty"`
		LogWebUI      *bool `yaml:"log_webui,omitempty"`
		LogRouting    *bool `yaml:"log_routing,omitempty"`
	} `yaml:"logging,omitempty"`

	Cache struct {
		Enabled               bool   `yaml:"enabled,omitempty"`
		Size                  int    `yaml:"size,omitempty"`
		Persist               bool   `yaml:"persist,omitempty"`
		PersistFile           string `yaml:"persist_file,omitempty"`
		PersistSaveInterval   string `yaml:"persist_save_interval,omitempty"`
		MinTTL                int    `yaml:"min_ttl,omitempty"`
		MaxTTL                int    `yaml:"max_ttl,omitempty"`
		NegativeTTL           int    `yaml:"negative_ttl,omitempty"`
		RcodeTTL              int    `yaml:"rcode_ttl,omitempty"`
		RcodeMinTTL           int    `yaml:"rcode_min_ttl,omitempty"`
		RcodeMaxTTL           int    `yaml:"rcode_max_ttl,omitempty"`
		StaleTTL              int    `yaml:"stale_ttl,omitempty"`
		ServeStaleInfinite    bool   `yaml:"serve_stale_infinite,omitempty"`
		PrefetchBefore        int    `yaml:"prefetch_before,omitempty"`
		PrefetchMinHits       int    `yaml:"prefetch_min_hits,omitempty"`
		SweepIntervalS        int    `yaml:"sweep_interval_s,omitempty"`
		CacheSynthetic        bool   `yaml:"cache_synthetic,omitempty"`
		CacheLocalIdentity    bool   `yaml:"cache_local_identity,omitempty"`
		CacheUpstreamNegative bool   `yaml:"cache_upstream_negative,omitempty"`
		AnswerSort            string `yaml:"answer_sort,omitempty"`
	} `yaml:"cache,omitempty"`

	Identity struct {
		HostsFiles      []string `yaml:"hosts_files,omitempty"`
		DnsmasqLeases   []string `yaml:"dnsmasq_leases,omitempty"`
		IscLeases       []string `yaml:"isc_leases,omitempty"`
		KeaLeases       []string `yaml:"kea_leases,omitempty"`
		OdhcpdLeases    []string `yaml:"odhcpd_leases,omitempty"`
		IPInfoASN       []string `yaml:"ipinfo_asn,omitempty"`
		ASNCacheDir     string   `yaml:"asn_cache_dir,omitempty"`
		ASNPollInterval string   `yaml:"asn_poll_interval,omitempty"`
		ASNFastStart    bool     `yaml:"asn_fast_start,omitempty"`
		PollInterval    int      `yaml:"poll_interval,omitempty"`
	} `yaml:"identity,omitempty"`

	RRs map[string]any `yaml:"rrs,omitempty"`

	RtypePolicy      map[string]string `yaml:"rtype_policy,omitempty"`
	RtypePolicyFiles map[string]string `yaml:"rtype_policy_files,omitempty"`

	DomainPolicy      map[string]string `yaml:"domain_policy,omitempty"`
	DomainPolicyFiles map[string]string `yaml:"domain_policy_files,omitempty"`
	DomainPolicyURLs  map[string]string `yaml:"domain_policy_urls,omitempty"`

	Upstreams map[string]UpstreamGroupConfig `yaml:"upstreams,omitempty"`

	Routes      map[string]RouteConfig `yaml:"routes,omitempty"`
	RoutesFiles map[string]RouteConfig `yaml:"routes_files,omitempty"`

	DomainRoutes      map[string]DomainRouteConfig `yaml:"domain_routes,omitempty"`
	DomainRoutesFiles map[string]DomainRouteConfig `yaml:"domain_routes_files,omitempty"`

	Groups   map[string]GroupConfig `yaml:"groups,omitempty"`
	Parental ParentalConfig         `yaml:"parental,omitempty"`
	WebUI    WebUIConfig            `yaml:"webui,omitempty"`
}

var cfg Config

// ---------------------------------------------------------------------------
// YAML Regex-Escape Sanitizer & Comma-Aware Key Tokenizer (from config_parse.go)
// ---------------------------------------------------------------------------

func isRegexKey(s string) bool {
	return len(s) >= 2 && s[0] == '/' && s[len(s)-1] == '/'
}

func compileDomainRegex(s string) (*regexp.Regexp, error) {
	if !isRegexKey(s) {
		return nil, fmt.Errorf("regex key %q must start and end with '/'", s)
	}
	pattern := s[1 : len(s)-1]
	if pattern == "" {
		return nil, fmt.Errorf("empty regex pattern in %q", s)
	}
	re, err := regexp.Compile("(?i)" + strings.ReplaceAll(pattern, `\/`, `/`))
	if err != nil {
		return nil, fmt.Errorf("invalid regex %q: %w", s, err)
	}
	return re, nil
}

func scanRegexTokenEnd[T ~string | ~[]byte](s T, start int) (int, bool) {
	n := len(s)
	j := start + 1
	inCharClass := false
	classStart := 0
	for j < n {
		if s[j] == '\\' && j+1 < n {
			j += 2
			continue
		}
		if s[j] == '[' && !inCharClass {
			inCharClass = true
			classStart = j + 1
			j++
			continue
		}
		if s[j] == ']' && inCharClass {
			if j == classStart || (j == classStart+1 && s[classStart] == '^') {
				j++
				continue
			}
			inCharClass = false
			j++
			continue
		}
		if s[j] == '/' && !inCharClass {
			return j + 1, true
		}
		j++
	}
	return j, false
}

func rewriteQuotedRegexTokens(content []byte) ([]byte, bool) {
	if bytes.IndexByte(content, '\\') < 0 || bytes.IndexByte(content, '/') < 0 {
		return nil, false
	}

	type span struct{ start, end int }
	var spansBuf [8]span
	spans := spansBuf[:0]
	n := len(content)

	for k := 0; k < n; {
		for k < n && (content[k] == ' ' || content[k] == '\t' || content[k] == ',') {
			k++
		}
		if k >= n {
			break
		}
		if content[k] == '/' {
			if endSpan, closed := scanRegexTokenEnd(content, k); closed && endSpan > k+2 {
				j := endSpan
				onlyWS := true
				for j < n && content[j] != ',' {
					if content[j] != ' ' && content[j] != '\t' {
						onlyWS = false
					}
					j++
				}
				if onlyWS && bytes.IndexByte(content[k:endSpan], '\\') >= 0 {
					spans = append(spans, span{start: k, end: endSpan})
				}
				k = j
				continue
			}
		}
		for k < n && content[k] != ',' {
			k++
		}
	}

	if len(spans) == 0 {
		return nil, false
	}

	var buf bytes.Buffer
	buf.Grow(n + 16)
	pos := 0
	hasRewrite := false
	for _, sp := range spans {
		buf.Write(content[pos:sp.start])
		for j := sp.start; j < sp.end; j++ {
			if content[j] == '\\' {
				if j+1 < sp.end {
					next := content[j+1]
					if next == '\\' || next == '"' {
						buf.WriteByte('\\')
						buf.WriteByte(next)
					} else {
						hasRewrite = true
						buf.WriteByte('\\')
						buf.WriteByte('\\')
						buf.WriteByte(next)
					}
					j++
				} else {
					hasRewrite = true
					buf.WriteByte('\\')
					buf.WriteByte('\\')
				}
			} else {
				buf.WriteByte(content[j])
			}
		}
		pos = sp.end
	}
	if !hasRewrite {
		return nil, false
	}
	buf.Write(content[pos:])
	return buf.Bytes(), true
}

func sanitizeYAMLRegexEscapes(data []byte) []byte {
	if bytes.IndexByte(data, '\\') < 0 {
		return data
	}

	var out bytes.Buffer
	lastCopied := 0
	anyRewritten := false

	for i, n := 0, len(data); i < n; {
		c := data[i]

		if c == '#' && (i == 0 || data[i-1] == ' ' || data[i-1] == '\t' || data[i-1] == '\n' || data[i-1] == '\r') {
			for i < n && data[i] != '\n' {
				i++
			}
			continue
		}

		if c == '\'' {
			i++
			for i < n {
				if data[i] == '\'' {
					if i+1 < n && data[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}

		if c == '"' {
			start := i
			i++
			for i < n {
				if data[i] == '\\' {
					if i+1 < n && data[i+1] != '\n' && data[i+1] != '\r' {
						i += 2
						continue
					}
					i++
					continue
				}
				if data[i] == '"' || data[i] == '\n' {
					break
				}
				i++
			}
			if i < n && data[i] == '"' {
				if rewritten, changed := rewriteQuotedRegexTokens(data[start+1 : i]); changed {
					if !anyRewritten {
						out.Grow(n + 64)
						anyRewritten = true
					}
					out.Write(data[lastCopied:start])
					out.WriteByte('"')
					out.Write(rewritten)
					out.WriteByte('"')
					lastCopied = i + 1
				}
				i++
			}
			continue
		}

		i++
	}

	if !anyRewritten {
		return data
	}
	out.Write(data[lastCopied:])
	return out.Bytes()
}

func splitDomainPolicyKeys(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var out []string
	for i, n := 0, len(trimmed); i < n; {
		for i < n && (trimmed[i] == ' ' || trimmed[i] == '\t' || trimmed[i] == ',') {
			i++
		}
		if i >= n {
			break
		}
		if trimmed[i] == '/' {
			if j, closed := scanRegexTokenEnd(trimmed, i); closed {
				for j < n && trimmed[j] != ',' {
					j++
				}
				if tok := strings.TrimSpace(trimmed[i:j]); tok != "" {
					out = append(out, tok)
				}
				i = j
				continue
			}
		}

		start := i
		for i < n && trimmed[i] != ',' {
			i++
		}
		if tok := strings.TrimSpace(trimmed[start:i]); tok != "" {
			out = append(out, tok)
		}
	}
	return out
}
