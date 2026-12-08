/*
File:    config_validate.go
Version: 1.6.0
Last Updated: 03-Dec-2026 11:06 CET
Description:
  Strict fail-closed configuration validation and default normalization
  executed at startup and during `--test` CLI runs.

Changes:
  1.6.0 - [SECURITY/FIX] Validated plain domain syntax and rejected unsupported
          glob wildcards across `rrs`, `domain_policy`, `domain_routes`, and
          `domain_routes_files`, rejected empty file paths and non-`ENOENT` I/O
          errors on `*_files` maps, validated `domain_policy_urls` and category
          `source`/`add`/`remove` URLs and CIDRs, and validated `routes.client_name`.
  1.5.0 - [SECURITY/DEDUP] Reused `normalizeBootstrapURL` and scheme `strings.Cut`
          in `validateUpstreamURLSyntax`, rejected malformed non-`.arpa` CIDR
          prefixes in `validateDomainPolicyKey`, and wired `isValidNonIPHostname`.
  1.4.0 - [SECURITY/OPTIMIZE] Validated CNAME targets in `validateRRMap`,
          rejected empty/colliding `upstreams` and `groups` names, validated
          `routes_files`, and deduplicated `validatePolicyMaps`.
  1.3.0 - [OPTIMIZE/DEDUP] Consolidated enum/action/mask/key validators into
          shared helpers.
  1.2.0 - [SECURITY/FIX] Validated `server.ddr.hostnames`, `identity.poll_interval`,
          `?ech=`, and `?echdomain=`.
  1.1.0 - [SECURITY/FIX] Failed closed on empty `webui.password`, unknown budget
          categories, groups, or upstream references.
  1.0.0 - [REFACTOR] Extracted `validateConfig` and helpers from `config.go`.
*/

package main

import (
	"cmp"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func normEnum(field, raw, emptyDefault string, allowed ...string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return emptyDefault, nil
	}
	if slices.Contains(allowed, v) {
		return v, nil
	}
	return "", fmt.Errorf("%s %q must be one of: %s", field, raw, strings.Join(allowed, ", "))
}

func validateMaskBounds(field string, val, maxBits int) error {
	if val < 0 || val > maxBits {
		return fmt.Errorf("%s (%d) must be between 0 and %d", field, val, maxBits)
	}
	return nil
}

func isValidNonIPHostname(clean string, qtype uint16) bool {
	return clean != "" && !strings.Contains(clean, "*") && !isIPLiteralHost(clean) && isValidQNAME(clean, qtype)
}

func validateRemoteHTTPURL(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if !isSourceURL(trimmed) {
		return fmt.Errorf("%s: %q must start with http:// or https://", field, raw)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s: malformed URL %q", field, raw)
	}
	return nil
}

func validateSecurityAction(field, raw, defaultAct string) (string, error) {
	act := strings.ToUpper(strings.TrimSpace(raw))
	if act == "" {
		return defaultAct, nil
	}
	switch act {
	case "BLOCK", "DROP", "LOG":
		return act, nil
	default:
		if _, ok := dns.StringToRcode[act]; !ok {
			return "", fmt.Errorf("%s %q must be 'BLOCK', 'DROP', 'LOG', or a valid DNS RCODE", field, raw)
		}
		return act, nil
	}
}

func validateToggleSecurityAction(field string, enabled bool, action *string, defaultAct string) error {
	if !enabled && *action == "" {
		return nil
	}
	act, err := validateSecurityAction(field, *action, defaultAct)
	if err != nil {
		return err
	}
	if enabled {
		*action = act
	}
	return nil
}

func validateOptionalFeatureAction(field, raw string, allowDropAndRcode bool) (string, error) {
	act := strings.ToUpper(strings.TrimSpace(raw))
	switch act {
	case "", "DISABLE", "DISABLED", "OFF", "FALSE", "NONE":
		return "disabled", nil
	case "BLOCK", "LOG":
		return act, nil
	case "DROP":
		if allowDropAndRcode {
			return act, nil
		}
	default:
		if allowDropAndRcode {
			if _, ok := dns.StringToRcode[act]; ok {
				return act, nil
			}
		}
	}
	if allowDropAndRcode {
		return "", fmt.Errorf("%s %q must be 'disabled', 'BLOCK', 'DROP', 'LOG', or a valid DNS RCODE", field, raw)
	}
	return "", fmt.Errorf("%s %q must be 'disabled', 'LOG', or 'BLOCK'", field, raw)
}

func validatePolicyActionStr(field, raw string) error {
	if _, ok := parsePolicyActionCode(raw); !ok {
		return fmt.Errorf("%s %q must be 'BLOCK', 'DROP', or a valid DNS RCODE", field, raw)
	}
	return nil
}

func validateListenAddrs(field string, addrs []string) error {
	for _, raw := range addrs {
		a := strings.TrimSpace(raw)
		if a == "" {
			return fmt.Errorf("%s contains an empty listener address", field)
		}
		_, portStr, err := net.SplitHostPort(a)
		if err != nil {
			return fmt.Errorf("%s %q must be in host:port format: %w", field, raw, err)
		}
		if p, err := strconv.ParseUint(portStr, 10, 16); err != nil || p == 0 {
			return fmt.Errorf("%s %q has invalid port %q", field, raw, portStr)
		}
	}
	return nil
}

func validatePrefixEntries(field string, entries []string) error {
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.IndexByte(s, '/') < 0 {
			if _, err := netip.ParseAddr(s); err != nil {
				return fmt.Errorf("%s: invalid IP address %q: %w", field, raw, err)
			}
			continue
		}
		if _, err := ParsePrefixUnmapped(s); err != nil {
			return fmt.Errorf("%s: invalid CIDR prefix %q: %w", field, raw, err)
		}
	}
	return nil
}

func validateOptionalDuration(field, raw string, allowZero bool) error {
	s := strings.TrimSpace(raw)
	if s == "" || (allowZero && (s == "0" || s == "0s")) {
		return nil
	}
	if d, err := time.ParseDuration(s); err != nil || d <= 0 {
		if allowZero {
			return fmt.Errorf("%s %q must be a positive duration or 0s", field, raw)
		}
		return fmt.Errorf("%s %q must be a positive duration", field, raw)
	}
	return nil
}

func validateUpstreamURLSyntax(field, raw string, requireBootstrapIP bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if requireBootstrapIP {
			return nil
		}
		return fmt.Errorf("%s contains an empty upstream URL", field)
	}

	full := trimmed
	if requireBootstrapIP {
		full = normalizeBootstrapURL(full)
	}

	urlPart, bootPart, hasBoot := strings.Cut(full, "#")
	scheme, clean, hasScheme := strings.Cut(urlPart, "://")
	if !hasScheme {
		return fmt.Errorf("%s: unsupported upstream scheme in %q", field, raw)
	}

	isHTTP := false
	switch scheme {
	case "udp", "tcp", "dot", "tls", "doq":
	case "doh", "https", "doh3":
		isHTTP = true
	default:
		return fmt.Errorf("%s: unsupported upstream scheme in %q", field, raw)
	}

	var hasExplicitIP bool
	if hasBoot && strings.TrimSpace(bootPart) != "" {
		for _, rip := range strings.Split(bootPart, ",") {
			rip = strings.TrimSpace(rip)
			if rip == "" {
				continue
			}
			if _, err := netip.ParseAddr(rip); err != nil {
				return fmt.Errorf("%s: invalid bootstrap IP %q in %q: %w", field, rip, raw, err)
			}
			hasExplicitIP = true
		}
	}

	if base, queryPart, hasQ := strings.Cut(clean, "?"); hasQ {
		clean = base
		for _, param := range strings.Split(queryPart, "&") {
			switch {
			case strings.HasPrefix(param, "ech="):
				decoded, decErr := decodeBase64Flex(param[4:])
				if decErr != nil || len(decoded) == 0 {
					return fmt.Errorf("%s: invalid base64 in ?ech= parameter of %q: %v", field, raw, decErr)
				}
				if cfgs, cfgErr := extractECHConfigs(decoded); cfgErr != nil || len(cfgs) == 0 {
					return fmt.Errorf("%s: malformed ECHConfigList in ?ech= parameter of %q: %v", field, raw, cfgErr)
				}
			case strings.HasPrefix(param, "echdomain="):
				echDom := lowerTrimDot(strings.TrimSpace(strings.ReplaceAll(param[10:], "{client-name}", "client")))
				if !isValidNonIPHostname(echDom, dns.TypeHTTPS) {
					return fmt.Errorf("%s: invalid domain in ?echdomain= parameter of %q", field, raw)
				}
			}
		}
	}
	clean, _ = stripMethodModifier(clean)

	if isHTTP {
		parsedURL, uErr := url.Parse("https://" + strings.ReplaceAll(clean, "{client-name}", "client"))
		if uErr != nil || parsedURL.Host == "" {
			return fmt.Errorf("%s: malformed HTTP/DoH URL %q", field, raw)
		}
	}

	hostPart, _, _ := strings.Cut(clean, "/")
	if strings.TrimSpace(hostPart) == "" {
		return fmt.Errorf("%s: missing host in %q", field, raw)
	}
	hostOnly, portStr, splitErr := net.SplitHostPort(hostPart)
	if splitErr == nil {
		if p, pErr := strconv.ParseUint(portStr, 10, 16); pErr != nil || p == 0 {
			return fmt.Errorf("%s: invalid port %q in %q", field, portStr, raw)
		}
	} else {
		hostOnly = strings.TrimPrefix(strings.TrimSuffix(hostPart, "]"), "[")
	}

	if _, err := netip.ParseAddr(hostOnly); err == nil {
		hasExplicitIP = true
	}
	if requireBootstrapIP && !hasExplicitIP {
		return fmt.Errorf("%s: bootstrap server %q must contain an explicit IP address (e.g. #1.1.1.1)", field, raw)
	}
	return nil
}

func validateScheduleSpec(groupName, entry string) error {
	parts := strings.Fields(strings.TrimSpace(entry))
	if len(parts) == 0 || len(parts) > 2 {
		return fmt.Errorf("groups.%s.schedule: invalid entry %q", groupName, entry)
	}
	dayPart, timePart := "", parts[0]
	if len(parts) == 2 {
		dayPart, timePart = parts[0], parts[1]
	}
	if dayPart != "" {
		spec := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(dayPart), "weekdays", "mon-fri"), "weekend", "sat,sun")
		for _, tok := range strings.Split(spec, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				return fmt.Errorf("groups.%s.schedule: empty day token in %q", groupName, entry)
			}
			if d1, d2, hasRange := strings.Cut(tok, "-"); hasRange {
				_, ok1 := dayNamesMap[d1]
				_, ok2 := dayNamesMap[d2]
				if !ok1 || !ok2 {
					return fmt.Errorf("groups.%s.schedule: invalid day range %q in %q", groupName, tok, entry)
				}
			} else if _, ok := dayNamesMap[tok]; !ok {
				return fmt.Errorf("groups.%s.schedule: unknown day %q in %q", groupName, tok, entry)
			}
		}
	}
	startStr, endStr, ok := strings.Cut(timePart, "-")
	if !ok || startStr == "" {
		return fmt.Errorf("groups.%s.schedule: invalid time range %q in %q (expected HH:MM-HH:MM)", groupName, timePart, entry)
	}
	if _, _, ok1 := parseHHMM(startStr); !ok1 {
		return fmt.Errorf("groups.%s.schedule: invalid start time in %q", groupName, entry)
	}
	if _, _, ok2 := parseHHMM(endStr); !ok2 {
		return fmt.Errorf("groups.%s.schedule: invalid end time in %q", groupName, entry)
	}
	return nil
}

func validateBudgetValue(groupName, key, val string) error {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fmt.Errorf("groups.%s.budget.%s cannot be empty", groupName, key)
	}
	upper := strings.ToUpper(trimmed)
	switch {
	case upper == "ALLOW", upper == "BLOCK", upper == "FREE", upper == "LOG", upper == "UNLIMITED", upper == "UNTRIGGER":
		return nil
	case strings.HasPrefix(upper, "UNTRIGGER "):
		if d, err := time.ParseDuration(strings.TrimSpace(trimmed[len("UNTRIGGER "):])); err != nil || d <= 0 {
			return fmt.Errorf("groups.%s.budget.%s: invalid UNTRIGGER duration %q", groupName, key, val)
		}
		return nil
	default:
		if d, err := time.ParseDuration(trimmed); err != nil || d < 0 {
			return fmt.Errorf("groups.%s.budget.%s: invalid budget %q (expected duration, ALLOW, BLOCK, FREE, LOG, UNLIMITED, or UNTRIGGER)", groupName, key, val)
		}
		return nil
	}
}

func validateRRMap(field string, source map[string]any) error {
	for rawKey, rawVal := range source {
		keys := splitDomainPolicyKeys(rawKey)
		if len(keys) == 0 {
			return fmt.Errorf("%s: empty domain key", field)
		}
		for _, tok := range keys {
			if isRegexKey(tok) {
				if _, err := compileDomainRegex(tok); err != nil {
					return fmt.Errorf("%s: %w", field, err)
				}
				continue
			}
			clean := lowerTrimDot(tok)
			if !isValidNonIPHostname(clean, dns.TypePTR) {
				return fmt.Errorf("%s: invalid domain key %q in %q (use /.../ for regex matching)", field, tok, rawKey)
			}
		}
		switch val := rawVal.(type) {
		case string:
			s := strings.TrimSpace(val)
			if s == "" {
				return fmt.Errorf("%s[%q]: target cannot be empty", field, rawKey)
			}
			if _, err := netip.ParseAddr(s); err != nil {
				cname := lowerTrimDot(s)
				if !isValidNonIPHostname(cname, dns.TypeA) {
					return fmt.Errorf("%s[%q]: invalid IP or CNAME target %q", field, rawKey, val)
				}
			}
		case []any:
			if len(val) == 0 {
				return fmt.Errorf("%s[%q]: IP list cannot be empty", field, rawKey)
			}
			for _, item := range val {
				str, ok := item.(string)
				if !ok {
					return fmt.Errorf("%s[%q]: list elements must be IP strings", field, rawKey)
				}
				if _, err := netip.ParseAddr(strings.TrimSpace(str)); err != nil {
					return fmt.Errorf("%s[%q]: invalid IP %q in list (lists only support A/AAAA IPs, not CNAMEs)", field, rawKey, str)
				}
			}
		default:
			return fmt.Errorf("%s[%q]: value must be a string (IP/CNAME) or list of IP strings", field, rawKey)
		}
	}
	return nil
}

func validateRtypeKey(field, raw string, allowEmpty bool) error {
	count := 0
	for _, typeName := range strings.Split(raw, ",") {
		typeName = strings.TrimSpace(typeName)
		if typeName == "" {
			continue
		}
		if _, ok := dns.StringToType[strings.ToUpper(typeName)]; !ok {
			return fmt.Errorf("%s: unknown DNS RR type %q", field, typeName)
		}
		count++
	}
	if !allowEmpty && count == 0 {
		return fmt.Errorf("%s: empty DNS RR type key", field)
	}
	return nil
}

func validateDomainPolicyKey(field, raw string, allowEmpty bool) error {
	tokens := splitDomainPolicyKeys(raw)
	if !allowEmpty && len(tokens) == 0 {
		return fmt.Errorf("%s: empty domain key", field)
	}
	for _, tok := range tokens {
		if isRegexKey(tok) {
			if _, err := compileDomainRegex(tok); err != nil {
				return fmt.Errorf("%s: %w", field, err)
			}
			continue
		}
		clean := lowerTrimDot(tok)
		if clean == "" {
			return fmt.Errorf("%s: empty domain token in %q", field, raw)
		}
		if strings.IndexByte(tok, '/') >= 0 && !hasSuffixFold(clean, ".arpa") {
			if _, err := ParsePrefixUnmapped(tok); err != nil {
				return fmt.Errorf("%s: invalid CIDR prefix %q: %w", field, tok, err)
			}
			continue
		}
		if looksLikeIPLiteral(clean) {
			if _, err := netip.ParseAddr(clean); err == nil {
				continue
			}
		}
		if strings.Contains(clean, "*") || !isValidQNAME(clean, dns.TypePTR) {
			return fmt.Errorf("%s: invalid domain, IP, CIDR, or regex %q", field, tok)
		}
	}
	return nil
}

func validateDomainRouteLine(field, raw string) error {
	hasDom := false
	for _, dom := range strings.Split(raw, ",") {
		dom = strings.TrimSpace(dom)
		if dom == "" {
			continue
		}
		clean := lowerTrimDot(dom)
		if !isValidNonIPHostname(clean, dns.TypePTR) {
			return fmt.Errorf("%s: invalid domain %q", field, dom)
		}
		hasDom = true
	}
	if !hasDom {
		return fmt.Errorf("%s: empty domain key %q", field, raw)
	}
	return nil
}

func readOptionalValidationFile(field, filePath string) ([]string, error) {
	if strings.TrimSpace(filePath) == "" {
		return nil, fmt.Errorf("%s contains an empty file path", field)
	}
	lines, err := readConfigListFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("%s (%s): %w", field, filePath, err)
	}
	return lines, nil
}

func validatePolicyMaps(inlineField string, inline map[string]string, filesField string, files map[string]string, keyCheck func(field, raw string, allowEmpty bool) error) error {
	for rawKey, act := range inline {
		if err := validatePolicyActionStr(inlineField+"["+rawKey+"]", act); err != nil {
			return err
		}
		if err := keyCheck(inlineField, rawKey, false); err != nil {
			return err
		}
	}
	for filePath, act := range files {
		lines, err := readOptionalValidationFile(filesField, filePath)
		if err != nil {
			return err
		}
		if err := validatePolicyActionStr(filesField+"["+filePath+"]", act); err != nil {
			return err
		}
		fileCtx := filesField + " (" + filePath + ")"
		for _, line := range lines {
			if err := keyCheck(fileCtx, line, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCategoryRuleList(field string, list []string) error {
	for _, raw := range list {
		d := lowerTrimDot(strings.TrimSpace(raw))
		if d == "" {
			return fmt.Errorf("%s contains an empty entry", field)
		}
		if isWildcard(d) {
			if strings.IndexByte(d, '/') >= 0 {
				return fmt.Errorf("%s: invalid wildcard entry %q", field, raw)
			}
			continue
		}
		if strings.IndexByte(d, '/') >= 0 && !hasSuffixFold(d, ".arpa") {
			if _, err := ParsePrefixUnmapped(d); err != nil {
				return fmt.Errorf("%s: invalid CIDR prefix %q: %w", field, raw, err)
			}
			continue
		}
		if looksLikeIPLiteral(d) {
			if _, err := netip.ParseAddr(d); err == nil {
				continue
			}
		}
		if !isValidQNAME(d, dns.TypePTR) {
			return fmt.Errorf("%s: invalid domain, IP, CIDR, or glob %q", field, raw)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Master Configuration Validation
// ---------------------------------------------------------------------------

func validateConfig() error {
	for _, l := range [...]struct {
		name  string
		addrs []string
	}{
		{"server.listen_udp", cfg.Server.ListenUDP},
		{"server.listen_tcp", cfg.Server.ListenTCP},
		{"server.listen_dot", cfg.Server.ListenDoT},
		{"server.listen_doh", cfg.Server.ListenDoH},
		{"server.listen_doq", cfg.Server.ListenDoQ},
		{"webui.listen_http", cfg.WebUI.ListenHTTP},
		{"webui.listen_https", cfg.WebUI.ListenHTTPS},
	} {
		if err := validateListenAddrs(l.name, l.addrs); err != nil {
			return err
		}
	}
	if cfg.WebUI.Listen != "" {
		if err := validateListenAddrs("webui.listen", []string{cfg.WebUI.Listen}); err != nil {
			return err
		}
	}

	var err error
	if cfg.Server.SupportIPVersion, err = normEnum("server.support_ip_version", cfg.Server.SupportIPVersion, "both", "both", "ipv4", "ipv6"); err != nil {
		return err
	}

	blkAct := strings.ToUpper(strings.TrimSpace(cfg.Server.BlockAction))
	switch blkAct {
	case "", "NULL":
		cfg.Server.BlockAction = "NULL"
	case "DROP", "LOG", "IP":
		cfg.Server.BlockAction = blkAct
	default:
		if _, ok := dns.StringToRcode[blkAct]; !ok {
			return fmt.Errorf("server.block_action %q must be 'NULL', 'DROP', 'LOG', 'IP', or a valid DNS RCODE", cfg.Server.BlockAction)
		}
		cfg.Server.BlockAction = blkAct
	}

	for _, ipStr := range cfg.Server.BlockIPs {
		if _, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err != nil {
			return fmt.Errorf("server.block_ips: invalid IP address %q: %w", ipStr, err)
		}
	}

	if cfg.Server.UDPWorkers < 0 || cfg.Server.MemoryLimitMB < 0 || cfg.Server.MaxTCPConnections < 0 ||
		cfg.Server.UpstreamStaggerMs < 0 || cfg.Server.UpstreamTimeoutMs < 0 || cfg.Server.SyntheticTTL < 0 {
		return fmt.Errorf("server worker, memory, connection, timeout, and TTL settings must not be negative")
	}

	if (cfg.Server.TLSCert != "") != (cfg.Server.TLSKey != "") {
		return fmt.Errorf("server.tls_cert and server.tls_key must both be set or both be empty")
	}
	if (cfg.Server.ECHConfigList != "") != (cfg.Server.ECHKey != "") {
		return fmt.Errorf("server.ech_config_list and server.ech_key must both be set or both be empty")
	}

	for _, p := range [...]struct {
		name string
		list []string
	}{
		{"server.acl.allow", cfg.Server.ACL.Allow},
		{"server.acl.deny", cfg.Server.ACL.Deny},
		{"server.trusted_proxies", cfg.Server.TrustedProxies},
		{"server.rate_limit.exempt", cfg.Server.RateLimit.Exempt},
		{"server.exfiltration.exempt", cfg.Server.Exfiltration.Exempt},
		{"webui.acl.allow", cfg.WebUI.ACL.Allow},
		{"webui.acl.deny", cfg.WebUI.ACL.Deny},
	} {
		if err := validatePrefixEntries(p.name, p.list); err != nil {
			return err
		}
	}

	if cfg.Server.RateLimit.QPS < 0 || cfg.Server.RateLimit.Burst < 0 || cfg.Server.RateLimit.MaxTrackedIPs < 0 ||
		cfg.Server.RateLimit.PenaltyBox.StrikeThreshold < 0 || cfg.Server.RateLimit.PenaltyBox.BanDurationMin < 0 {
		return fmt.Errorf("server.rate_limit settings must not be negative")
	}
	if err := validateMaskBounds("server.rate_limit.ipv4_prefix_length", cfg.Server.RateLimit.IPv4PrefixLength, 32); err != nil {
		return err
	}
	if err := validateMaskBounds("server.rate_limit.ipv6_prefix_length", cfg.Server.RateLimit.IPv6PrefixLength, 128); err != nil {
		return err
	}
	if cfg.Server.RateLimit.Enabled && cfg.Server.RateLimit.MaxTrackedIPs == 0 {
		cfg.Server.RateLimit.MaxTrackedIPs = 1000
	}

	if cfg.Server.Exfiltration.MinThresholdBPS < 0 || cfg.Server.Exfiltration.AnomalyMultiplier < 0 ||
		cfg.Server.Exfiltration.MaxTrackedIPs < 0 || cfg.Server.Exfiltration.PenaltyBox.StrikeThreshold < 0 ||
		cfg.Server.Exfiltration.PenaltyBox.BanDurationMin < 0 {
		return fmt.Errorf("server.exfiltration settings must not be negative")
	}
	if err := validateMaskBounds("server.exfiltration.ipv4_prefix_length", cfg.Server.Exfiltration.IPv4PrefixLength, 32); err != nil {
		return err
	}
	if err := validateMaskBounds("server.exfiltration.ipv6_prefix_length", cfg.Server.Exfiltration.IPv6PrefixLength, 128); err != nil {
		return err
	}

	if cfg.Server.UpstreamSelection, err = normEnum("server.upstream_selection", cfg.Server.UpstreamSelection, "stagger", "stagger", "round-robin", "random", "fastest", "secure"); err != nil {
		return err
	}
	if cfg.Server.UseUpstreamECH, err = normEnum("server.use_upstream_ech", cfg.Server.UseUpstreamECH, "disable", "disable", "try", "strict"); err != nil {
		return err
	}
	if cfg.Server.HostnameECH, err = normEnum("server.hostname_ech", cfg.Server.HostnameECH, "strict", "strict", "loose", "apex", "any"); err != nil {
		return err
	}
	if cfg.Server.DDR.HostnameSource, err = normEnum("server.ddr.hostname_source", cfg.Server.DDR.HostnameSource, "strict", "strict", "tls", "both"); err != nil {
		return err
	}

	for _, h := range cfg.Server.DDR.Hostnames {
		clean := lowerTrimDot(strings.TrimSpace(h))
		if !isValidNonIPHostname(clean, dns.TypeA) {
			return fmt.Errorf("server.ddr.hostnames: invalid resolver hostname %q", h)
		}
	}
	for _, s := range cfg.Server.DDR.IPv4 {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err != nil || !a.Unmap().Is4() {
			return fmt.Errorf("server.ddr.ipv4: invalid IPv4 address %q", s)
		}
	}
	for _, s := range cfg.Server.DDR.IPv6 {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err != nil || !a.Is6() || a.Is4In6() {
			return fmt.Errorf("server.ddr.ipv6: invalid IPv6 address %q", s)
		}
	}

	cfg.Server.UserAgent = cmp.Or(cfg.Server.UserAgent, "sdproxy/1.0")
	if cfg.Server.MaxSecureUpstreams < 0 {
		return fmt.Errorf("server.max_secure_upstreams must not be negative")
	}
	cfg.Server.MaxSecureUpstreams = cmp.Or(cfg.Server.MaxSecureUpstreams, 5)
	if cfg.Server.DoH3FallbackThreshold < 0 {
		return fmt.Errorf("server.doh3_fallback_threshold must not be negative")
	}
	if err := validateOptionalDuration("server.policy_poll_interval", cfg.Server.PolicyPollInterval, true); err != nil {
		return err
	}
	for _, bs := range cfg.Server.BootstrapServers {
		if err := validateUpstreamURLSyntax("server.bootstrap_servers", bs, true); err != nil {
			return err
		}
	}

	if cfg.Server.ForSale, err = validateOptionalFeatureAction("server.for_sale", cfg.Server.ForSale, true); err != nil {
		return err
	}
	if cfg.Server.Parked, err = validateOptionalFeatureAction("server.parked", cfg.Server.Parked, true); err != nil {
		return err
	}
	if cfg.Server.RFCCompliance.Action, err = validateOptionalFeatureAction("server.rfc_compliance.action", cfg.Server.RFCCompliance.Action, false); err != nil {
		return err
	}
	if len(cfg.Server.RFCCompliance.Checks) > 0 {
		normChecks := make([]string, 0, len(cfg.Server.RFCCompliance.Checks))
		for _, raw := range cfg.Server.RFCCompliance.Checks {
			for _, tok := range strings.Split(raw, ",") {
				c := strings.ToUpper(strings.TrimSpace(tok))
				if c == "" {
					continue
				}
				switch c {
				case "NS", "MX", "SRV", "SOA", "PTR", "CNAME", "ALL", "*":
					normChecks = append(normChecks, c)
				default:
					return fmt.Errorf("server.rfc_compliance.checks: unknown check %q (valid: NS, MX, SRV, SOA, PTR, CNAME, ALL)", tok)
				}
			}
		}
		cfg.Server.RFCCompliance.Checks = normChecks
	}
	if cfg.Server.IDNHomograph.Action, err = validateOptionalFeatureAction("server.idn_homograph.action", cfg.Server.IDNHomograph.Action, true); err != nil {
		return err
	}

	if cfg.Server.DGA.Threshold < 0 || cfg.Server.DGA.Threshold > 100 {
		return fmt.Errorf("server.dga.threshold (%.1f) must be between 0.0 and 100.0", cfg.Server.DGA.Threshold)
	}
	if err := validateToggleSecurityAction("server.dga.action", cfg.Server.DGA.Enabled, &cfg.Server.DGA.Action, "BLOCK"); err != nil {
		return err
	}
	if err := validateToggleSecurityAction("server.exfiltration.action", cfg.Server.Exfiltration.Enabled, &cfg.Server.Exfiltration.Action, "LOG"); err != nil {
		return err
	}
	if cfg.Server.Exfiltration.Enabled {
		if cfg.Server.Exfiltration.MinThresholdBPS <= 0 {
			cfg.Server.Exfiltration.MinThresholdBPS = 1500
		}
		if cfg.Server.Exfiltration.AnomalyMultiplier <= 0 {
			cfg.Server.Exfiltration.AnomalyMultiplier = 3.0
		}
		if cfg.Server.Exfiltration.MaxTrackedIPs <= 0 {
			cfg.Server.Exfiltration.MaxTrackedIPs = 50000
		}
		if cfg.Server.Exfiltration.PenaltyBox.Enabled {
			cfg.Server.Exfiltration.PenaltyBox.StrikeThreshold = cmp.Or(cfg.Server.Exfiltration.PenaltyBox.StrikeThreshold, 3)
			cfg.Server.Exfiltration.PenaltyBox.BanDurationMin = cmp.Or(cfg.Server.Exfiltration.PenaltyBox.BanDurationMin, 15)
		}
	}

	foldSubdomainLimitAliases(&cfg)

	if cfg.Server.SubdomainLimit.Threshold < 0 || cfg.Server.SubdomainLimit.WindowMinutes < 0 || cfg.Server.SubdomainLimit.MaxTrackedApexes < 0 {
		return fmt.Errorf("server.subdomain_limit numeric settings must not be negative")
	}
	if err := validateToggleSecurityAction("server.subdomain_limit.action", cfg.Server.SubdomainLimit.Enabled, &cfg.Server.SubdomainLimit.Action, "BLOCK"); err != nil {
		return err
	}
	if cfg.Server.SubdomainLimit.Enabled {
		cfg.Server.SubdomainLimit.Threshold = cmp.Or(cfg.Server.SubdomainLimit.Threshold, 100)
		cfg.Server.SubdomainLimit.WindowMinutes = cmp.Or(cfg.Server.SubdomainLimit.WindowMinutes, 60)
		cfg.Server.SubdomainLimit.MaxTrackedApexes = cmp.Or(cfg.Server.SubdomainLimit.MaxTrackedApexes, 10000)
	}

	if cfg.Server.ECS.Action, err = normEnum("server.ecs.action", cfg.Server.ECS.Action, "remove", "remove", "add", "pass"); err != nil {
		return err
	}
	if err := validateMaskBounds("server.ecs.ipv4_mask", cfg.Server.ECS.IPv4Mask, 32); err != nil {
		return err
	}
	if err := validateMaskBounds("server.ecs.ipv6_mask", cfg.Server.ECS.IPv6Mask, 128); err != nil {
		return err
	}
	cfg.Server.ECS.IPv4Mask = cmp.Or(cfg.Server.ECS.IPv4Mask, 24)
	cfg.Server.ECS.IPv6Mask = cmp.Or(cfg.Server.ECS.IPv6Mask, 56)

	if cfg.Server.QnameMinLabels < 0 || cfg.Server.QnameMaxLabels < 0 {
		return fmt.Errorf("server.qname_min_labels and server.qname_max_labels must not be negative")
	}
	cfg.Server.QnameMinLabels = min(cmp.Or(cfg.Server.QnameMinLabels, 1), 126)
	cfg.Server.QnameMaxLabels = min(cmp.Or(cfg.Server.QnameMaxLabels, 20), 127)
	if cfg.Server.QnameMinLabels >= cfg.Server.QnameMaxLabels {
		cfg.Server.QnameMaxLabels = cfg.Server.QnameMinLabels + 1
	}

	if cfg.Cache.Enabled {
		cfg.Cache.Size = cmp.Or(cfg.Cache.Size, 5000)
		if cfg.Cache.Size < 1 {
			return fmt.Errorf("cache.size must be >= 1 when cache is enabled")
		}
	} else if cfg.Cache.Size < 0 {
		return fmt.Errorf("cache.size must not be negative")
	}

	if cfg.Cache.MinTTL < 0 || cfg.Cache.MaxTTL < 0 || cfg.Cache.NegativeTTL < 0 ||
		cfg.Cache.RcodeTTL < 0 || cfg.Cache.RcodeMinTTL < 0 || cfg.Cache.RcodeMaxTTL < 0 ||
		cfg.Cache.StaleTTL < 0 || cfg.Cache.PrefetchBefore < 0 ||
		cfg.Cache.PrefetchMinHits < 0 || cfg.Cache.SweepIntervalS < 0 {
		return fmt.Errorf("cache TTL, prefetch, and sweep settings must not be negative")
	}
	if cfg.Cache.MaxTTL > 0 && cfg.Cache.MinTTL > cfg.Cache.MaxTTL {
		return fmt.Errorf("cache.min_ttl (%d) cannot exceed cache.max_ttl (%d)", cfg.Cache.MinTTL, cfg.Cache.MaxTTL)
	}
	if cfg.Cache.RcodeMaxTTL > 0 && cfg.Cache.RcodeMinTTL > cfg.Cache.RcodeMaxTTL {
		return fmt.Errorf("cache.rcode_min_ttl (%d) cannot exceed cache.rcode_max_ttl (%d)", cfg.Cache.RcodeMinTTL, cfg.Cache.RcodeMaxTTL)
	}

	if cfg.Cache.Persist {
		cfg.Cache.PersistFile = cmp.Or(cfg.Cache.PersistFile, "/var/lib/sdproxy/dns_cache.bin")
		cfg.Cache.PersistSaveInterval = cmp.Or(cfg.Cache.PersistSaveInterval, "5m")
		if err := validateOptionalDuration("cache.persist_save_interval", cfg.Cache.PersistSaveInterval, true); err != nil {
			return err
		}
	}

	if cfg.Identity.PollInterval < 0 {
		return fmt.Errorf("identity.poll_interval (%d) must not be negative", cfg.Identity.PollInterval)
	}
	if err := validateOptionalDuration("identity.asn_poll_interval", cfg.Identity.ASNPollInterval, true); err != nil {
		return err
	}

	if cfg.Cache.CacheLocalIdentity && !quietInit {
		st := cmp.Or(cfg.Server.SyntheticTTL, 60)
		if pi := cfg.Identity.PollInterval; pi > 0 && st > pi {
			log.Printf("[WARN] cache_local_identity: synthetic_ttl (%ds) > identity.poll_interval (%ds) — stale local addresses may be served; lower synthetic_ttl or raise poll_interval\n", st, pi)
		}
	}

	if cfg.Cache.AnswerSort, err = normEnum("cache.answer_sort", cfg.Cache.AnswerSort, "none", "none", "round-robin", "random", "ip-sort", "proximity"); err != nil {
		return err
	}

	if cfg.Parental.ForcedTTL < 0 || cfg.Parental.BlockTTL < 0 || cfg.Parental.TickerInterval < 0 ||
		cfg.Parental.ParentConsolidationThreshold < 0 || cfg.Parental.ConsolidationHomogeneityPct < 0 || cfg.Parental.ConsolidationHomogeneityPct > 100 {
		return fmt.Errorf("parental TTL, ticker, and consolidation bounds are out of valid range")
	}
	if err := validateOptionalDuration("parental.default_idle_pause", cfg.Parental.DefaultIdlePause, false); err != nil {
		return err
	}
	if err := validateOptionalDuration("parental.default_session_window", cfg.Parental.DefaultSessionWindow, false); err != nil {
		return err
	}

	if len(cfg.Parental.Categories) > 0 {
		normCats := make(map[string]CategoryConfig, len(cfg.Parental.Categories))
		for k, cat := range cfg.Parental.Categories {
			kLower := strings.ToLower(strings.TrimSpace(k))
			if kLower == "" {
				return fmt.Errorf("parental.categories cannot contain an empty category name")
			}
			if _, dup := normCats[kLower]; dup {
				return fmt.Errorf("parental.categories contains duplicate category name %q", kLower)
			}
			catPrefix := "parental.categories." + kLower
			if err := validateOptionalDuration(catPrefix+".idle_pause", cat.IdlePause, false); err != nil {
				return err
			}
			if err := validateOptionalDuration(catPrefix+".session_window", cat.SessionWindow, false); err != nil {
				return err
			}
			for _, src := range cat.ListURLs {
				s := strings.TrimSpace(src)
				if s == "" {
					return fmt.Errorf("%s.source contains an empty entry", catPrefix)
				}
				if isSourceURL(s) {
					if err := validateRemoteHTTPURL(catPrefix+".source", s); err != nil {
						return err
					}
				}
			}
			if err := validateCategoryRuleList(catPrefix+".add", cat.Add); err != nil {
				return err
			}
			if err := validateCategoryRuleList(catPrefix+".remove", cat.Remove); err != nil {
				return err
			}
			normCats[kLower] = cat
		}
		cfg.Parental.Categories = normCats
	}

	normUpstreams := make(map[string]UpstreamGroupConfig, len(cfg.Upstreams))
	for k, u := range cfg.Upstreams {
		kLower := strings.ToLower(strings.TrimSpace(k))
		if kLower == "" {
			return fmt.Errorf("upstreams cannot contain an empty group name")
		}
		if _, dup := normUpstreams[kLower]; dup {
			return fmt.Errorf("upstreams contains duplicate group name %q", kLower)
		}
		prefix := "upstreams." + kLower
		if u.Strategy, err = normEnum(prefix+".strategy", u.Strategy, "", "stagger", "round-robin", "random", "fastest", "secure"); err != nil {
			return err
		}
		if u.Preference, err = normEnum(prefix+".preference", u.Preference, "", "fastest", "ordered", "consolidate"); err != nil {
			return err
		}
		if u.Mode, err = normEnum(prefix+".mode", u.Mode, "", "loose", "strict"); err != nil {
			return err
		}
		if u.ECS.Action, err = normEnum(prefix+".ecs.action", u.ECS.Action, "", "remove", "add", "pass"); err != nil {
			return err
		}
		if err := validateMaskBounds(prefix+".ecs.ipv4_mask", u.ECS.IPv4Mask, 32); err != nil {
			return err
		}
		if err := validateMaskBounds(prefix+".ecs.ipv6_mask", u.ECS.IPv6Mask, 128); err != nil {
			return err
		}
		if u.DoH3FallbackThreshold != nil && *u.DoH3FallbackThreshold < 0 {
			return fmt.Errorf("%s.doh3_fallback_threshold must not be negative", prefix)
		}
		for _, srv := range u.Servers {
			if err := validateUpstreamURLSyntax(prefix, srv, false); err != nil {
				return err
			}
		}
		normUpstreams[kLower] = u
	}
	cfg.Upstreams = normUpstreams

	checkUpstreamRef := func(field, upName string) error {
		if upName == "" || (len(cfg.Upstreams) == 0 && upName == "default") {
			return nil
		}
		if _, exists := cfg.Upstreams[upName]; !exists {
			return fmt.Errorf("%s references unknown upstream group %q", field, upName)
		}
		return nil
	}

	normGroups := make(map[string]GroupConfig, len(cfg.Groups))
	for k, g := range cfg.Groups {
		kLower := strings.ToLower(strings.TrimSpace(k))
		if kLower == "" {
			return fmt.Errorf("groups cannot contain an empty group name")
		}
		if _, dup := normGroups[kLower]; dup {
			return fmt.Errorf("groups contains duplicate group name %q", kLower)
		}
		prefix := "groups." + kLower
		if g.BlockTTL < 0 {
			return fmt.Errorf("%s.block_ttl must not be negative", prefix)
		}
		if g.BudgetTracking, err = normEnum(prefix+".budget_tracking", g.BudgetTracking, "", "group", "device"); err != nil {
			return err
		}
		if g.Upstream != "" {
			g.Upstream = strings.ToLower(strings.TrimSpace(g.Upstream))
			if err := checkUpstreamRef(prefix+".upstream", g.Upstream); err != nil {
				return err
			}
		}
		for _, sched := range g.Schedule {
			if err := validateScheduleSpec(kLower, sched); err != nil {
				return err
			}
		}
		if len(g.Budget) > 0 {
			normBudget := make(map[string]string, len(g.Budget))
			for bk, bv := range g.Budget {
				bkLower := strings.ToLower(strings.TrimSpace(bk))
				if bkLower != "total" {
					if _, catOK := cfg.Parental.Categories[bkLower]; !catOK {
						return fmt.Errorf("%s.budget references unknown parental category %q", prefix, bkLower)
					}
				}
				if err := validateBudgetValue(kLower, bkLower, bv); err != nil {
					return err
				}
				normBudget[bkLower] = bv
			}
			g.Budget = normBudget
		}
		normGroups[kLower] = g
	}
	cfg.Groups = normGroups

	for _, u := range cfg.Upstreams {
		if cmp.Or(u.Strategy, cfg.Server.UpstreamSelection) == "secure" && u.Preference == "consolidate" {
			if !cfg.Server.FlattenCNAME {
				cfg.Server.FlattenCNAME = true
				autoEnabledFlattenCNAME = true
			}
			break
		}
	}

	validateRouteKeyLine := func(ctxName, rawLine string) error {
		hasKey := false
		for _, tok := range strings.Split(rawLine, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if classifyRouteKey(tok) == rkInvalid {
				return fmt.Errorf("%s: invalid route key %q", ctxName, tok)
			}
			hasKey = true
		}
		if !hasKey {
			return fmt.Errorf("%s: empty route key %q", ctxName, rawLine)
		}
		return nil
	}

	normRouteMap := func(field string, src map[string]RouteConfig) (map[string]RouteConfig, error) {
		out := make(map[string]RouteConfig, len(src))
		for k, r := range src {
			if field == "routes" {
				if err := validateRouteKeyLine(field, k); err != nil {
					return nil, err
				}
			} else {
				lines, fErr := readOptionalValidationFile(field, k)
				if fErr != nil {
					return nil, fErr
				}
				fileCtx := field + " (" + k + ")"
				for _, line := range lines {
					if err := validateRouteKeyLine(fileCtx, line); err != nil {
						return nil, err
					}
				}
			}
			if r.Rcode != "" {
				if err := validatePolicyActionStr(field+"["+k+"].rcode", r.Rcode); err != nil {
					return nil, err
				}
			}
			if r.ClientName != "" {
				r.ClientName = strings.TrimSpace(r.ClientName)
				if !isValidClientNameRouteKey(r.ClientName) {
					return nil, fmt.Errorf("%s[%q].client_name %q is not a valid hostname", field, k, r.ClientName)
				}
			}
			if r.Group != "" {
				r.Group = strings.ToLower(strings.TrimSpace(r.Group))
				if _, ok := cfg.Groups[r.Group]; !ok {
					return nil, fmt.Errorf("%s[%q].group references unknown group %q", field, k, r.Group)
				}
			}
			if r.Upstream != "" {
				r.Upstream = strings.ToLower(strings.TrimSpace(r.Upstream))
				if err := checkUpstreamRef(field+"["+k+"].upstream", r.Upstream); err != nil {
					return nil, err
				}
			}
			out[k] = r
		}
		return out, nil
	}

	if cfg.Routes, err = normRouteMap("routes", cfg.Routes); err != nil {
		return err
	}
	if cfg.RoutesFiles, err = normRouteMap("routes_files", cfg.RoutesFiles); err != nil {
		return err
	}

	normDomainRouteMap := func(field string, src map[string]DomainRouteConfig) (map[string]DomainRouteConfig, error) {
		out := make(map[string]DomainRouteConfig, len(src))
		for k, dr := range src {
			if field == "domain_routes" {
				if err := validateDomainRouteLine(field, k); err != nil {
					return nil, err
				}
			} else {
				lines, fErr := readOptionalValidationFile(field, k)
				if fErr != nil {
					return nil, fErr
				}
				fileCtx := field + " (" + k + ")"
				for _, line := range lines {
					if err := validateDomainRouteLine(fileCtx, line); err != nil {
						return nil, err
					}
				}
			}
			dr.Upstream = strings.ToLower(strings.TrimSpace(dr.Upstream))
			if dr.Upstream == "" {
				return nil, fmt.Errorf("%s[%q]: upstream cannot be empty", field, k)
			}
			if err := checkUpstreamRef(field+"["+k+"].upstream", dr.Upstream); err != nil {
				return nil, err
			}
			out[k] = dr
		}
		return out, nil
	}

	if cfg.DomainRoutes, err = normDomainRouteMap("domain_routes", cfg.DomainRoutes); err != nil {
		return err
	}
	if cfg.DomainRoutesFiles, err = normDomainRouteMap("domain_routes_files", cfg.DomainRoutesFiles); err != nil {
		return err
	}

	if err := validateRRMap("rrs", cfg.RRs); err != nil {
		return err
	}
	for grpName, grpCfg := range cfg.Groups {
		if err := validateRRMap("groups."+grpName+".rrs", grpCfg.RRs); err != nil {
			return err
		}
	}

	if err := validatePolicyMaps("rtype_policy", cfg.RtypePolicy, "rtype_policy_files", cfg.RtypePolicyFiles, validateRtypeKey); err != nil {
		return err
	}
	if err := validatePolicyMaps("domain_policy", cfg.DomainPolicy, "domain_policy_files", cfg.DomainPolicyFiles, validateDomainPolicyKey); err != nil {
		return err
	}
	for urlStr, act := range cfg.DomainPolicyURLs {
		if err := validateRemoteHTTPURL("domain_policy_urls", urlStr); err != nil {
			return err
		}
		if err := validatePolicyActionStr("domain_policy_urls["+urlStr+"]", act); err != nil {
			return err
		}
	}

	if cfg.WebUI.Enabled && cfg.WebUI.Password == "" {
		return fmt.Errorf("webui.password must not be empty when webui.enabled is true")
	}
	if err := validateOptionalDuration("webui.history_save_interval", cfg.WebUI.HistorySaveInterval, true); err != nil {
		return err
	}
	if cfg.WebUI.LoginRatelimit.MaxAttempts < 0 || cfg.WebUI.LoginRatelimit.LockoutMinutes < 0 ||
		cfg.WebUI.StatsRefreshSec < 0 || cfg.WebUI.StatsTopN < 0 || cfg.WebUI.HistoryRetentionHours < 0 {
		return fmt.Errorf("webui numeric settings must not be negative")
	}
	if cfg.WebUI.LoginRatelimit.Enabled {
		cfg.WebUI.LoginRatelimit.MaxAttempts = cmp.Or(cfg.WebUI.LoginRatelimit.MaxAttempts, 5)
		cfg.WebUI.LoginRatelimit.LockoutMinutes = cmp.Or(cfg.WebUI.LoginRatelimit.LockoutMinutes, 15)
	}

	return nil
}
