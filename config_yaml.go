/*
File:    config_yaml.go
Version: 1.6.0
Last Updated: 03-Dec-2026 11:06 CET
Description:
  YAML AST transformation engine powering `--update-config` (`-U`),
  `--full-clean-config` (`-F`), and `--clean-config` (`-C`).
  Handles reference-comment preservation, legacy alias normalization,
  default-value pruning, and canonical section/key ordering.

Changes:
  1.6.0 - [FIX/OPTIMIZE] Preserved user-defined entries in `routes`,
          `routes_files`, `groups`, `upstreams`, and budget-referenced
          `parental.categories` during `CleanConfigYAML` (preventing `--clean-config`
          from pruning default-valued entries and breaking `validateConfig` or
          route precedence), fixed `renameOrDropAliasKey` when the canonical key
          is empty, and preserved user key ordering on `groups.*.budget` (`total`
          first) and `groups.*.rrs`.
  1.5.0 - [FIX/OPTIMIZE] Replaced `clearIntDefault`, `clearFloatDefault`, and
          `clearStrDefault` with generic `clearDefault[T]`, preserved inherited
          global ECS masks on non-`"remove"` upstream groups, merged `exempt`
          sequences in AST `subdomain_*` alias folding, and rewrote YAML spacing
          formatters on byte slices.
  1.4.0 - [OPTIMIZE/DEDUP] Unified YAML key extraction via `yamlMapKeys` and
          eliminated duplicate ordering pass in `mergeYAMLMappingNodes`.
  1.3.0 - [OPTIMIZE/DEDUP] Extracted `encodeYAMLNode`, unified comment
          stripping and alias normalization, and compressed `CleanConfigYAML`.
  1.2.0 - [FIX] Preserved explicit `rate_limit.max_tracked_ips: 100000` and
          normalized non-default enum values in `CleanConfigYAML`.
  1.1.0 - [FIX] Dropped empty `webui.listen: ""` scalars and normalized
          non-default `upstreams` enum fields in `CleanConfigYAML`.
  1.0.0 - [REFACTOR] Extracted `UpdateConfigYAML`, `FullCleanConfigYAML`,
          `CleanConfigYAML`, and YAML AST helpers from `config.go`.
*/

package main

import (
	"bytes"
	"cmp"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

var userDefinedMapPaths = map[string]bool{
	"upstreams":           true,
	"routes":              true,
	"routes_files":        true,
	"domain_routes":       true,
	"domain_routes_files": true,
	"rtype_policy":        true,
	"rtype_policy_files":  true,
	"domain_policy":       true,
	"domain_policy_files": true,
	"domain_policy_urls":  true,
	"rrs":                 true,
	"groups":              true,
	"parental.categories": true,
}

var preserveEmptyEntryPaths = map[string]bool{
	"upstreams":           true,
	"routes":              true,
	"routes_files":        true,
	"groups":              true,
	"parental.categories": true,
}

var schemaWildcardPrefixes = [...]string{
	"upstreams.", "routes.", "routes_files.", "domain_routes.",
	"domain_routes_files.", "groups.", "parental.categories.",
}

var canonicalSubKeyOrder = map[string][]string{
	"upstreams.*": {
		"strategy", "preference", "mode", "ignore_qname_labels",
		"dns_0x20", "dns_cookies", "require_dnssec_ad", "doh3_fallback_threshold", "ecs", "servers",
	},
	"upstreams.*.ecs":       {"action", "ipv4_mask", "ipv6_mask"},
	"routes.*":              {"rcode", "upstream", "client_name", "bypass_local", "bypass_global", "group", "force", "force-and"},
	"routes_files.*":        {"rcode", "upstream", "client_name", "bypass_local", "bypass_global", "group", "force", "force-and"},
	"domain_routes.*":       {"upstream", "bypass_local"},
	"domain_routes_files.*": {"upstream", "bypass_local"},
	"groups.*":              {"upstream", "bypass_local", "schedule", "block_ttl", "budget_tracking", "rrs", "budget"},
	"parental.categories.*": {"source", "idle_pause", "session_window", "add", "remove"},
}

func encodeYAMLNode(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	_ = enc.Close()
	return buf.Bytes(), nil
}

func yamlMapKeys(m *yaml.Node) []string {
	if m == nil || m.Kind != yaml.MappingNode || len(m.Content) < 2 {
		return nil
	}
	out := make([]string, 0, len(m.Content)/2)
	for i := 0; i+1 < len(m.Content); i += 2 {
		out = append(out, m.Content[i].Value)
	}
	return out
}

func buildMergedReferenceYAMLDoc(userYAMLBytes []byte) (*yaml.Node, error) {
	var refDoc yaml.Node
	if err := yaml.Unmarshal([]byte(FullReferenceConfigYAML), &refDoc); err != nil {
		return nil, fmt.Errorf("parse reference config: %w", err)
	}

	var userDoc yaml.Node
	if err := yaml.Unmarshal(sanitizeYAMLRegexEscapes(userYAMLBytes), &userDoc); err != nil {
		return nil, fmt.Errorf("parse user config: %w", err)
	}

	if len(refDoc.Content) == 0 || refDoc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("reference config is not a YAML mapping document")
	}

	refRoot := refDoc.Content[0]

	var userRoot *yaml.Node
	if len(userDoc.Content) > 0 && userDoc.Content[0].Kind == yaml.MappingNode {
		userRoot = userDoc.Content[0]
		stripAllYAMLComments(userRoot)
		normalizeUserConfigAliases(userRoot)
	} else {
		userRoot = &yaml.Node{Kind: yaml.MappingNode}
	}

	clearUnsetUserDefinedMaps(refRoot, userRoot)
	mergeYAMLMappingNodes(refRoot, userRoot, "")
	return &refDoc, nil
}

func UpdateConfigYAML(userYAMLBytes []byte) ([]byte, error) {
	refDoc, err := buildMergedReferenceYAMLDoc(userYAMLBytes)
	if err != nil {
		return nil, err
	}
	encoded, err := encodeYAMLNode(refDoc)
	if err != nil {
		return nil, err
	}
	return formatUpdatedYAMLSpacing(encoded), nil
}

func FullCleanConfigYAML(userYAMLBytes []byte) ([]byte, error) {
	refDoc, err := buildMergedReferenceYAMLDoc(userYAMLBytes)
	if err != nil {
		return nil, err
	}
	stripAllYAMLComments(refDoc)
	encoded, err := encodeYAMLNode(refDoc)
	if err != nil {
		return nil, err
	}
	return formatCleanYAMLTopLevelSpacing(encoded), nil
}

func stripAllYAMLComments(n *yaml.Node) {
	if n == nil {
		return
	}
	n.HeadComment, n.LineComment, n.FootComment = "", "", ""
	for _, child := range n.Content {
		stripAllYAMLComments(child)
	}
}

func clearUnsetUserDefinedMaps(refRoot, userRoot *yaml.Node) {
	if refRoot == nil || refRoot.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(refRoot.Content); i += 2 {
		rKey, rVal := refRoot.Content[i], refRoot.Content[i+1]

		if userDefinedMapPaths[rKey.Value] {
			if findYAMLMapKeyIndex(userRoot, rKey.Value) < 0 {
				if rKey.Value == "upstreams" && rVal.Kind == yaml.MappingNode {
					if defIdx := findYAMLMapKeyIndex(rVal, "default"); defIdx >= 0 {
						rVal.Content = []*yaml.Node{rVal.Content[defIdx], rVal.Content[defIdx+1]}
						continue
					}
				}
				rVal.Content = nil
				rVal.Style = yaml.FlowStyle
			}
			continue
		}

		if rKey.Value == "parental" && rVal.Kind == yaml.MappingNode {
			if catIdx := findYAMLMapKeyIndex(rVal, "categories"); catIdx >= 0 {
				userHasCats := false
				if uParIdx := findYAMLMapKeyIndex(userRoot, "parental"); uParIdx >= 0 {
					userHasCats = findYAMLMapKeyIndex(userRoot.Content[uParIdx+1], "categories") >= 0
				}
				if !userHasCats {
					catVal := rVal.Content[catIdx+1]
					catVal.Content = nil
					catVal.Style = yaml.FlowStyle
				}
			}
		}
	}
}

var yamlSectionBannerPrefix = []byte("# =====")

func formatUpdatedYAMLSpacing(raw []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(raw) + 64)

	var prevTrim []byte
	lastOutBlank := true
	first := true

	for rest := raw; len(rest) > 0; {
		line, next := splitLine(rest)
		wasFinalNoNL := next == nil && (len(raw) == 0 || raw[len(raw)-1] != '\n')
		rest = next
		if len(line) == 0 && len(rest) == 0 && !wasFinalNoNL {
			break
		}

		trimmed := bytes.TrimSpace(line)
		if !first && bytes.HasPrefix(trimmed, yamlSectionBannerPrefix) &&
			len(prevTrim) > 0 && !bytes.HasPrefix(prevTrim, yamlSectionBannerPrefix) && !lastOutBlank {
			out.WriteByte('\n')
		}
		out.Write(line)
		out.WriteByte('\n')

		prevTrim = trimmed
		lastOutBlank = len(trimmed) == 0
		first = false
	}
	if out.Len() == 0 {
		out.WriteByte('\n')
	}
	return out.Bytes()
}

func fillMissingYAMLMappingKeys(targetMap, aliasMap *yaml.Node) {
	if targetMap == nil || aliasMap == nil || targetMap.Kind != yaml.MappingNode || aliasMap.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(aliasMap.Content); i += 2 {
		ak, av := aliasMap.Content[i], aliasMap.Content[i+1]
		existingIdx := findYAMLMapKeyIndex(targetMap, ak.Value)
		if existingIdx < 0 {
			targetMap.Content = append(targetMap.Content, cloneYAMLNode(ak), cloneYAMLNode(av))
			continue
		}
		if ak.Value == "exempt" {
			tv := targetMap.Content[existingIdx+1]
			if tv.Kind == yaml.SequenceNode && av.Kind == yaml.SequenceNode {
				seen := make(map[string]struct{}, len(tv.Content)+len(av.Content))
				for _, item := range tv.Content {
					if item.Kind == yaml.ScalarNode {
						seen[lowerTrimDot(strings.TrimSpace(item.Value))] = struct{}{}
					}
				}
				for _, item := range av.Content {
					if item.Kind == yaml.ScalarNode {
						k := lowerTrimDot(strings.TrimSpace(item.Value))
						if k == "" {
							continue
						}
						if _, dup := seen[k]; !dup {
							seen[k] = struct{}{}
							tv.Content = append(tv.Content, cloneYAMLNode(item))
						}
					}
				}
			}
		}
	}
}

func renameOrDropAliasKey(m *yaml.Node, idx int, canonicalKey string) int {
	canonIdx := findYAMLMapKeyIndex(m, canonicalKey)
	if canonIdx < 0 {
		m.Content[idx].Value = canonicalKey
		return idx + 2
	}
	if isEmptyYAMLNode(m.Content[canonIdx+1]) && !isEmptyYAMLNode(m.Content[idx+1]) {
		m.Content[canonIdx+1] = cloneYAMLNode(m.Content[idx+1])
	}
	m.Content = append(m.Content[:idx], m.Content[idx+2:]...)
	return idx
}

func wrapScalarActionNode(m *yaml.Node, key string) {
	if idx := findYAMLMapKeyIndex(m, key); idx >= 0 && m.Content[idx+1].Kind == yaml.ScalarNode {
		m.Content[idx+1] = &yaml.Node{
			Kind: yaml.MappingNode,
			Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "action"},
				cloneYAMLNode(m.Content[idx+1]),
			},
		}
	}
}

func normalizeUserConfigAliases(root *yaml.Node) {
	if root == nil || root.Kind != yaml.MappingNode {
		return
	}

	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode, vNode := root.Content[i], root.Content[i+1]
		if vNode.Kind != yaml.MappingNode {
			continue
		}

		switch kNode.Value {
		case "server":
			for j := 0; j+1 < len(vNode.Content); {
				sk, sv := vNode.Content[j], vNode.Content[j+1]
				if sk.Value == "subdomain_limiter" || sk.Value == "subnet_limiter" || sk.Value == "subnet_limit" {
					if canonicalIdx := findYAMLMapKeyIndex(vNode, "subdomain_limit"); canonicalIdx < 0 {
						sk.Value = "subdomain_limit"
						j += 2
					} else {
						fillMissingYAMLMappingKeys(vNode.Content[canonicalIdx+1], sv)
						vNode.Content = append(vNode.Content[:j], vNode.Content[j+2:]...)
					}
					continue
				}
				j += 2
			}
			wrapScalarActionNode(vNode, "rfc_compliance")
			wrapScalarActionNode(vNode, "idn_homograph")

		case "webui":
			if listenIdx := findYAMLMapKeyIndex(vNode, "listen"); listenIdx >= 0 {
				listenVal := vNode.Content[listenIdx+1]
				lhIdx := findYAMLMapKeyIndex(vNode, "listen_http")
				if listenVal.Kind == yaml.ScalarNode && strings.TrimSpace(listenVal.Value) != "" &&
					(lhIdx < 0 || len(vNode.Content[lhIdx+1].Content) == 0) {
					seqNode := &yaml.Node{
						Kind:    yaml.SequenceNode,
						Style:   yaml.FlowStyle,
						Content: []*yaml.Node{cloneYAMLNode(listenVal)},
					}
					if lhIdx < 0 {
						vNode.Content[listenIdx].Value = "listen_http"
						vNode.Content[listenIdx+1] = seqNode
					} else {
						vNode.Content[lhIdx+1] = seqNode
						vNode.Content = append(vNode.Content[:listenIdx], vNode.Content[listenIdx+2:]...)
					}
				} else {
					vNode.Content = append(vNode.Content[:listenIdx], vNode.Content[listenIdx+2:]...)
				}
			}

		case "parental":
			if dswIdx := findYAMLMapKeyIndex(vNode, "default_session_window"); dswIdx >= 0 {
				renameOrDropAliasKey(vNode, dswIdx, "default_idle_pause")
			}
			if catIdx := findYAMLMapKeyIndex(vNode, "categories"); catIdx >= 0 && vNode.Content[catIdx+1].Kind == yaml.MappingNode {
				catsNode := vNode.Content[catIdx+1]
				for c := 0; c+1 < len(catsNode.Content); c += 2 {
					catVal := catsNode.Content[c+1]
					if catVal.Kind != yaml.MappingNode {
						continue
					}
					for m := 0; m+1 < len(catVal.Content); {
						switch catVal.Content[m].Value {
						case "list_url", "list_urls":
							m = renameOrDropAliasKey(catVal, m, "source")
						case "session_window":
							m = renameOrDropAliasKey(catVal, m, "idle_pause")
						default:
							m += 2
						}
					}
				}
			}
		}
	}
}

func findYAMLMapKeyIndex(m *yaml.Node, key string) int {
	if m == nil || m.Kind != yaml.MappingNode {
		return -1
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i
		}
	}
	return -1
}

func canonicalSchemaPath(path string) string {
	for _, prefix := range schemaWildcardPrefixes {
		if strings.HasPrefix(path, prefix) {
			rest := path[len(prefix):]
			if dot := strings.IndexByte(rest, '.'); dot >= 0 {
				return prefix + "*" + rest[dot:]
			}
			return prefix + "*"
		}
	}
	return path
}

func reorderMappingByKeyList(m *yaml.Node, order []string) {
	if m == nil || m.Kind != yaml.MappingNode || len(m.Content) <= 2 || len(order) == 0 {
		return
	}

	used := make([]bool, len(m.Content)/2)
	reordered := make([]*yaml.Node, 0, len(m.Content))

	for _, wantKey := range order {
		for idx := 0; idx+1 < len(m.Content); idx += 2 {
			pairIdx := idx / 2
			if !used[pairIdx] && m.Content[idx].Value == wantKey {
				used[pairIdx] = true
				reordered = append(reordered, m.Content[idx], m.Content[idx+1])
				break
			}
		}
	}
	for idx := 0; idx+1 < len(m.Content); idx += 2 {
		if !used[idx/2] {
			reordered = append(reordered, m.Content[idx], m.Content[idx+1])
		}
	}
	m.Content = reordered
}

func copyYAMLComments(dst, src *yaml.Node, includeFoot bool) {
	if src.HeadComment != "" {
		dst.HeadComment = src.HeadComment
	}
	if src.LineComment != "" {
		dst.LineComment = src.LineComment
	}
	if includeFoot && src.FootComment != "" {
		dst.FootComment = src.FootComment
	}
}

func copyMappingChildComments(uMap, rMap *yaml.Node) {
	for c := 0; c+1 < len(uMap.Content); c += 2 {
		ck, cv := uMap.Content[c], uMap.Content[c+1]
		rSubIdx := findYAMLMapKeyIndex(rMap, ck.Value)
		if rSubIdx < 0 {
			continue
		}
		copyYAMLComments(ck, rMap.Content[rSubIdx], false)
		rv := rMap.Content[rSubIdx+1]
		if rv.Kind == yaml.MappingNode && cv.Kind == yaml.MappingNode {
			copyMappingChildComments(cv, rv)
		} else if rv.LineComment != "" {
			cv.LineComment = rv.LineComment
		}
	}
}

func joinYAMLPath(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + "." + key
}

func mergeYAMLMappingNodes(refMap, userMap *yaml.Node, path string) {
	if refMap == nil || userMap == nil || refMap.Kind != yaml.MappingNode || userMap.Kind != yaml.MappingNode {
		return
	}

	if userDefinedMapPaths[path] {
		if len(userMap.Content) == 0 {
			refMap.Content = nil
			refMap.Style = yaml.FlowStyle
			return
		}

		refOrder := yamlMapKeys(refMap)
		newContent := make([]*yaml.Node, 0, len(userMap.Content))

		for j := 0; j+1 < len(userMap.Content); j += 2 {
			uKey := cloneYAMLNode(userMap.Content[j])
			uVal := cloneYAMLNode(userMap.Content[j+1])
			subPath := joinYAMLPath(path, uKey.Value)

			if uVal.Kind == yaml.MappingNode {
				if order, ok := canonicalSubKeyOrder[canonicalSchemaPath(subPath)]; ok {
					reorderMappingByKeyList(uVal, order)
				}
				if path == "upstreams" {
					if ecsIdx := findYAMLMapKeyIndex(uVal, "ecs"); ecsIdx >= 0 && uVal.Content[ecsIdx+1].Kind == yaml.MappingNode {
						reorderMappingByKeyList(uVal.Content[ecsIdx+1], canonicalSubKeyOrder["upstreams.*.ecs"])
					}
				} else if path == "groups" {
					if bIdx := findYAMLMapKeyIndex(uVal, "budget"); bIdx >= 0 && uVal.Content[bIdx+1].Kind == yaml.MappingNode {
						reorderMappingByKeyList(uVal.Content[bIdx+1], []string{"total"})
					}
				}
			}

			if refIdx := findYAMLMapKeyIndex(refMap, uKey.Value); refIdx >= 0 {
				rKey, rVal := refMap.Content[refIdx], refMap.Content[refIdx+1]
				copyYAMLComments(uKey, rKey, false)
				if rVal.Kind == yaml.MappingNode && uVal.Kind == yaml.MappingNode {
					copyMappingChildComments(uVal, rVal)
				} else if rVal.LineComment != "" {
					uVal.LineComment = rVal.LineComment
				}
			}

			newContent = append(newContent, uKey, uVal)
		}

		refMap.Style = 0
		refMap.Content = newContent
		reorderMappingByKeyList(refMap, refOrder)
		return
	}

	for j := 0; j+1 < len(userMap.Content); j += 2 {
		uKey, uVal := userMap.Content[j], userMap.Content[j+1]
		subPath := joinYAMLPath(path, uKey.Value)

		if refIdx := findYAMLMapKeyIndex(refMap, uKey.Value); refIdx >= 0 {
			rVal := refMap.Content[refIdx+1]
			if rVal.Kind == yaml.MappingNode && uVal.Kind == yaml.MappingNode {
				mergeYAMLMappingNodes(rVal, uVal, subPath)
			} else {
				replacement := cloneYAMLNode(uVal)
				copyYAMLComments(replacement, rVal, true)
				if rVal.Kind == yaml.SequenceNode && replacement.Kind == yaml.SequenceNode && rVal.Style == yaml.FlowStyle {
					replacement.Style = yaml.FlowStyle
				}
				refMap.Content[refIdx+1] = replacement
			}
		} else {
			refMap.Content = append(refMap.Content, cloneYAMLNode(uKey), cloneYAMLNode(uVal))
		}
	}
}

func cloneYAMLNode(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	cp := *n
	if len(n.Content) > 0 {
		cp.Content = make([]*yaml.Node, len(n.Content))
		for i, child := range n.Content {
			cp.Content[i] = cloneYAMLNode(child)
		}
	}
	return &cp
}

var defaultRFCChecks = [5]string{"NS", "MX", "SRV", "SOA", "CNAME"}

func isDefaultRFCChecks(checks []string) bool {
	if len(checks) != len(defaultRFCChecks) {
		return false
	}
	for i, want := range defaultRFCChecks {
		if !strings.EqualFold(strings.TrimSpace(checks[i]), want) {
			return false
		}
	}
	return true
}

func clearDefault[T comparable](p *T, def T) {
	if *p == def {
		var zero T
		*p = zero
	}
}

func clearBoolPtrIf(p **bool, def bool) {
	if *p != nil && **p == def {
		*p = nil
	}
}

func cleanEnumLower(raw, def string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == def {
		return ""
	}
	return v
}

func cleanEnumUpper(raw, def string) string {
	v := strings.ToUpper(strings.TrimSpace(raw))
	if v == def {
		return ""
	}
	return v
}

func isDisabledToggle(raw string) bool {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "DISABLE", "DISABLED", "OFF", "FALSE", "NONE":
		return true
	}
	return false
}

func cleanOptionalToggle(raw string) string {
	if isDisabledToggle(raw) {
		return ""
	}
	return strings.ToUpper(strings.TrimSpace(raw))
}

func cleanPenaltyBox(pb *PenaltyBoxConfig, defStrike, defBan int) {
	if !pb.Enabled {
		*pb = PenaltyBoxConfig{}
		return
	}
	clearDefault(&pb.StrikeThreshold, defStrike)
	clearDefault(&pb.BanDurationMin, defBan)
}

func CleanConfigYAML(c Config, userYAMLBytes ...[]byte) ([]byte, error) {
	effectiveGlobalStrategy := cmp.Or(strings.ToLower(strings.TrimSpace(c.Server.UpstreamSelection)), "stagger")
	effectiveGlobalECSAction := cmp.Or(strings.ToLower(strings.TrimSpace(c.Server.ECS.Action)), "remove")
	effectiveGlobalECSV4Mask := c.Server.ECS.IPv4Mask
	if effectiveGlobalECSV4Mask <= 0 || effectiveGlobalECSV4Mask > 32 {
		effectiveGlobalECSV4Mask = 24
	}
	effectiveGlobalECSV6Mask := c.Server.ECS.IPv6Mask
	if effectiveGlobalECSV6Mask <= 0 || effectiveGlobalECSV6Mask > 128 {
		effectiveGlobalECSV6Mask = 56
	}

	// ── SERVER ────────────────────────────────────────────────────────────
	clearDefault(&c.Server.UDPWorkers, 10)
	clearDefault(&c.Server.MaxTCPConnections, 250)
	c.Server.SupportIPVersion = cleanEnumLower(c.Server.SupportIPVersion, "both")
	c.Server.BlockAction = cleanEnumUpper(c.Server.BlockAction, "NULL")
	if c.Server.BlockAction != "IP" {
		c.Server.BlockIPs = nil
	}
	c.Server.ForSale = cleanOptionalToggle(c.Server.ForSale)
	c.Server.Parked = cleanOptionalToggle(c.Server.Parked)

	if isDisabledToggle(c.Server.RFCCompliance.Action) {
		c.Server.RFCCompliance = RFCComplianceConfig{}
	} else {
		c.Server.RFCCompliance.Action = strings.ToUpper(strings.TrimSpace(c.Server.RFCCompliance.Action))
		if isDefaultRFCChecks(c.Server.RFCCompliance.Checks) {
			c.Server.RFCCompliance.Checks = nil
		}
	}
	if isDisabledToggle(c.Server.IDNHomograph.Action) {
		c.Server.IDNHomograph = IDNHomographConfig{}
	} else {
		c.Server.IDNHomograph.Action = strings.ToUpper(strings.TrimSpace(c.Server.IDNHomograph.Action))
		clearBoolPtrIf(&c.Server.IDNHomograph.MixedScript, true)
		clearBoolPtrIf(&c.Server.IDNHomograph.ASCIILookalikes, true)
	}
	clearBoolPtrIf(&c.Server.SearchDomainLeakPrevention, true)
	c.Server.UpstreamSelection = cleanEnumLower(c.Server.UpstreamSelection, "stagger")
	clearDefault(&c.Server.MaxSecureUpstreams, 5)
	clearDefault(&c.Server.SyntheticTTL, 60)
	c.Server.UseUpstreamECH = cleanEnumLower(c.Server.UseUpstreamECH, "disable")
	c.Server.HostnameECH = cleanEnumLower(c.Server.HostnameECH, "strict")
	c.Server.DoH3FallbackThreshold = max(c.Server.DoH3FallbackThreshold, 0)
	clearDefault(&c.Server.UserAgent, "sdproxy/1.0")
	clearDefault(&c.Server.PolicyPollInterval, "6h")
	if len(c.DomainPolicyURLs) == 0 {
		c.Server.PolicyCacheDir, c.Server.PolicyPollInterval = "", ""
	}
	clearDefault(&c.Server.QnameMinLabels, 1)
	clearDefault(&c.Server.QnameMaxLabels, 20)

	c.Server.ECS.Action = cleanEnumLower(c.Server.ECS.Action, "remove")
	if c.Server.ECS.Action == "" {
		c.Server.ECS = ECSConfig{}
	} else {
		clearDefault(&c.Server.ECS.IPv4Mask, 24)
		clearDefault(&c.Server.ECS.IPv6Mask, 56)
	}

	if !c.Server.DDR.Enabled {
		c.Server.DDR = Config{}.Server.DDR
	} else {
		c.Server.DDR.HostnameSource = cleanEnumLower(c.Server.DDR.HostnameSource, "strict")
	}

	if !c.Server.RateLimit.Enabled {
		c.Server.RateLimit = Config{}.Server.RateLimit
	} else {
		clearDefault(&c.Server.RateLimit.QPS, 20.0)
		clearDefault(&c.Server.RateLimit.Burst, 100.0)
		clearDefault(&c.Server.RateLimit.IPv4PrefixLength, 32)
		clearDefault(&c.Server.RateLimit.IPv6PrefixLength, 128)
		clearDefault(&c.Server.RateLimit.MaxTrackedIPs, 1000)
		cleanPenaltyBox(&c.Server.RateLimit.PenaltyBox, 100, 15)
	}

	if !c.Server.DGA.Enabled {
		c.Server.DGA = Config{}.Server.DGA
	} else {
		clearDefault(&c.Server.DGA.Threshold, 80.0)
		c.Server.DGA.Action = cleanEnumUpper(c.Server.DGA.Action, "BLOCK")
	}

	if !c.Server.Exfiltration.Enabled {
		c.Server.Exfiltration = Config{}.Server.Exfiltration
	} else {
		clearDefault(&c.Server.Exfiltration.MinThresholdBPS, 1500.0)
		clearDefault(&c.Server.Exfiltration.AnomalyMultiplier, 3.0)
		c.Server.Exfiltration.Action = cleanEnumUpper(c.Server.Exfiltration.Action, "LOG")
		clearDefault(&c.Server.Exfiltration.MaxTrackedIPs, 50000)
		clearDefault(&c.Server.Exfiltration.IPv4PrefixLength, 32)
		clearDefault(&c.Server.Exfiltration.IPv6PrefixLength, 128)
		cleanPenaltyBox(&c.Server.Exfiltration.PenaltyBox, 3, 15)
	}

	foldSubdomainLimitAliases(&c)
	if !c.Server.SubdomainLimit.Enabled {
		c.Server.SubdomainLimit = SubdomainLimitConfig{}
	} else {
		clearDefault(&c.Server.SubdomainLimit.Threshold, 100)
		clearDefault(&c.Server.SubdomainLimit.WindowMinutes, 60)
		c.Server.SubdomainLimit.Action = cleanEnumUpper(c.Server.SubdomainLimit.Action, "BLOCK")
		clearDefault(&c.Server.SubdomainLimit.MaxTrackedApexes, 10000)
	}

	// ── LOGGING ───────────────────────────────────────────────────────────
	clearBoolPtrIf(&c.Logging.Simple, true)
	clearBoolPtrIf(&c.Logging.LogQueries, true)
	clearBoolPtrIf(&c.Logging.LogParental, false)
	clearBoolPtrIf(&c.Logging.LogIdentity, false)
	clearBoolPtrIf(&c.Logging.LogCaching, false)
	clearBoolPtrIf(&c.Logging.LogDDR, false)
	clearBoolPtrIf(&c.Logging.LogTLS, false)
	clearBoolPtrIf(&c.Logging.LogSystem, true)
	clearBoolPtrIf(&c.Logging.LogWebUI, true)
	clearBoolPtrIf(&c.Logging.LogRouting, false)

	// ── CACHE ─────────────────────────────────────────────────────────────
	if !c.Cache.Enabled {
		c.Cache = Config{}.Cache
	} else {
		clearDefault(&c.Cache.Size, 5000)
		if !c.Cache.Persist {
			c.Cache.PersistFile, c.Cache.PersistSaveInterval = "", ""
		} else {
			clearDefault(&c.Cache.PersistFile, "/var/lib/sdproxy/dns_cache.bin")
			clearDefault(&c.Cache.PersistSaveInterval, "5m")
		}
		clearDefault(&c.Cache.SweepIntervalS, 60)
		c.Cache.AnswerSort = cleanEnumLower(c.Cache.AnswerSort, "none")
	}

	// ── IDENTITY ──────────────────────────────────────────────────────────
	if len(c.Identity.IPInfoASN) == 0 {
		c.Identity.ASNCacheDir, c.Identity.ASNPollInterval = "", ""
		c.Identity.ASNFastStart = false
	} else {
		clearDefault(&c.Identity.ASNPollInterval, "6h")
	}
	if len(c.Identity.HostsFiles) == 0 && len(c.Identity.DnsmasqLeases) == 0 &&
		len(c.Identity.IscLeases) == 0 && len(c.Identity.KeaLeases) == 0 && len(c.Identity.OdhcpdLeases) == 0 {
		c.Identity.PollInterval = 0
	}

	// ── UPSTREAMS ─────────────────────────────────────────────────────────
	if len(c.Upstreams) > 0 {
		cleanUpstreams := make(map[string]UpstreamGroupConfig, len(c.Upstreams))
		for k, u := range c.Upstreams {
			u.Strategy = cleanEnumLower(u.Strategy, effectiveGlobalStrategy)
			u.Preference = cleanEnumLower(u.Preference, "fastest")
			u.Mode = cleanEnumLower(u.Mode, "loose")
			clearBoolPtrIf(&u.DNS0x20, c.Server.DNS0x20)
			clearBoolPtrIf(&u.DNSCookies, c.Server.DNSCookies)
			clearBoolPtrIf(&u.RequireDNSSECAD, c.Server.RequireDNSSECAD)
			if u.DoH3FallbackThreshold != nil && *u.DoH3FallbackThreshold == c.Server.DoH3FallbackThreshold {
				u.DoH3FallbackThreshold = nil
			}

			u.ECS.Action = strings.ToLower(strings.TrimSpace(u.ECS.Action))
			effGroupECSAction := cmp.Or(u.ECS.Action, effectiveGlobalECSAction)
			if u.ECS.Action == effectiveGlobalECSAction {
				u.ECS.Action = ""
			}
			if effGroupECSAction == "remove" {
				u.ECS.IPv4Mask, u.ECS.IPv6Mask = 0, 0
			} else {
				baseV4, baseV6 := effectiveGlobalECSV4Mask, effectiveGlobalECSV6Mask
				if effectiveGlobalECSAction == "remove" {
					if u.ECS.IPv4Mask == 0 && baseV4 != 24 {
						u.ECS.IPv4Mask = baseV4
					}
					if u.ECS.IPv6Mask == 0 && baseV6 != 56 {
						u.ECS.IPv6Mask = baseV6
					}
					baseV4, baseV6 = 24, 56
				}
				clearDefault(&u.ECS.IPv4Mask, baseV4)
				clearDefault(&u.ECS.IPv6Mask, baseV6)
			}
			cleanUpstreams[k] = u
		}
		c.Upstreams = cleanUpstreams
	}

	// ── GROUPS & PARENTAL ─────────────────────────────────────────────────
	if len(c.Groups) == 0 {
		c.Parental = ParentalConfig{}
	} else {
		effParentalBlockTTL := c.Parental.BlockTTL
		if effParentalBlockTTL <= 0 {
			effParentalBlockTTL = 20
		}

		referencedCats := make(map[string]bool)
		cleanGroups := make(map[string]GroupConfig, len(c.Groups))
		for k, g := range c.Groups {
			g.BudgetTracking = cleanEnumLower(g.BudgetTracking, "group")
			clearDefault(&g.BlockTTL, effParentalBlockTTL)
			for bk := range g.Budget {
				if bkLower := strings.ToLower(strings.TrimSpace(bk)); bkLower != "" && bkLower != "total" {
					referencedCats[bkLower] = true
				}
			}
			cleanGroups[k] = g
		}
		c.Groups = cleanGroups

		c.Parental.DefaultIdlePause = strings.TrimSpace(cmp.Or(c.Parental.DefaultIdlePause, c.Parental.DefaultSessionWindow))
		c.Parental.DefaultSessionWindow = ""
		effDefaultIdle := cmp.Or(c.Parental.DefaultIdlePause, "2m")

		clearDefault(&c.Parental.ForcedTTL, 60)
		clearDefault(&c.Parental.BlockTTL, 20)
		clearDefault(&c.Parental.TickerInterval, 10)
		clearDefault(&c.Parental.DefaultIdlePause, "2m")
		clearDefault(&c.Parental.SnapshotDir, "/tmp/sdproxy")
		clearBoolPtrIf(&c.Parental.Consolidation, true)
		clearBoolPtrIf(&c.Parental.SynthesiseParents, false)
		clearBoolPtrIf(&c.Parental.RemoveRedundantSubdomains, true)
		clearBoolPtrIf(&c.Parental.StripServiceLabels, false)
		clearDefault(&c.Parental.ParentConsolidationThreshold, 10)
		clearDefault(&c.Parental.ConsolidationHomogeneityPct, 90)

		if len(c.Parental.Categories) > 0 {
			cleanCats := make(map[string]CategoryConfig, len(c.Parental.Categories))
			for k, cat := range c.Parental.Categories {
				cat.IdlePause = strings.TrimSpace(cmp.Or(cat.IdlePause, cat.SessionWindow))
				cat.SessionWindow = ""
				clearDefault(&cat.IdlePause, effDefaultIdle)
				kLower := strings.ToLower(strings.TrimSpace(k))
				if referencedCats[kLower] || len(cat.ListURLs) > 0 || len(cat.Add) > 0 || len(cat.Remove) > 0 || cat.IdlePause != "" {
					cleanCats[k] = cat
				}
			}
			c.Parental.Categories = cleanCats
		}
	}

	// ── WEBUI ─────────────────────────────────────────────────────────────
	if !c.WebUI.Enabled {
		c.WebUI = WebUIConfig{}
	} else {
		if len(c.WebUI.ListenHTTP) == 0 && c.WebUI.Listen != "" {
			c.WebUI.ListenHTTP = []string{c.WebUI.Listen}
		}
		c.WebUI.Listen = ""
		if len(c.WebUI.ListenHTTP) == 1 && c.WebUI.ListenHTTP[0] == "127.0.0.1:8080" && len(c.WebUI.ListenHTTPS) == 0 {
			c.WebUI.ListenHTTP = nil
		}
		if !c.WebUI.LoginRatelimit.Enabled {
			c.WebUI.LoginRatelimit.MaxAttempts, c.WebUI.LoginRatelimit.LockoutMinutes = 0, 0
		} else {
			clearDefault(&c.WebUI.LoginRatelimit.MaxAttempts, 5)
			clearDefault(&c.WebUI.LoginRatelimit.LockoutMinutes, 15)
		}
		clearDefault(&c.WebUI.StatsRefreshSec, 30)
		clearDefault(&c.WebUI.StatsTopN, 10)
		clearDefault(&c.WebUI.HistoryRetentionHours, 24)
		clearDefault(&c.WebUI.HistorySaveInterval, "5m")
	}

	rawBytes, err := yaml.Marshal(&c)
	if err != nil {
		return nil, err
	}

	var cleanDoc yaml.Node
	if err := yaml.Unmarshal(rawBytes, &cleanDoc); err != nil {
		return nil, err
	}
	stripAllYAMLComments(&cleanDoc)

	var refDoc yaml.Node
	_ = yaml.Unmarshal([]byte(FullReferenceConfigYAML), &refDoc)

	var userDoc yaml.Node
	if len(userYAMLBytes) > 0 && len(userYAMLBytes[0]) > 0 {
		_ = yaml.Unmarshal(sanitizeYAMLRegexEscapes(userYAMLBytes[0]), &userDoc)
		if len(userDoc.Content) > 0 && userDoc.Content[0].Kind == yaml.MappingNode {
			normalizeUserConfigAliases(userDoc.Content[0])
		}
	}

	if len(cleanDoc.Content) > 0 && cleanDoc.Content[0].Kind == yaml.MappingNode {
		var refRoot, userRoot *yaml.Node
		if len(refDoc.Content) > 0 && refDoc.Content[0].Kind == yaml.MappingNode {
			refRoot = refDoc.Content[0]
		}
		if len(userDoc.Content) > 0 && userDoc.Content[0].Kind == yaml.MappingNode {
			userRoot = userDoc.Content[0]
		}
		pruneAndOrderYAMLMapping(cleanDoc.Content[0], refRoot, userRoot, "")
	}

	encoded, err := encodeYAMLNode(&cleanDoc)
	if err != nil {
		return nil, err
	}
	return formatCleanYAMLTopLevelSpacing(encoded), nil
}

func formatCleanYAMLTopLevelSpacing(raw []byte) []byte {
	trimmedRaw := bytes.TrimSpace(raw)
	if len(trimmedRaw) == 0 {
		return []byte("\n")
	}

	var out bytes.Buffer
	out.Grow(len(trimmedRaw) + 64)
	first := true

	for rest := trimmedRaw; len(rest) > 0; {
		line, next := splitLine(rest)
		rest = next
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if !first && line[0] != ' ' && line[0] != '\t' && line[0] != '-' {
			out.WriteByte('\n')
		}
		out.Write(line)
		out.WriteByte('\n')
		first = false
	}
	return out.Bytes()
}

func pruneAndOrderYAMLMapping(node, refMap, userMap *yaml.Node, path string) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}

	keepEmptyChildren := preserveEmptyEntryPaths[path]
	kept := make([]*yaml.Node, 0, len(node.Content))
	for i := 0; i+1 < len(node.Content); i += 2 {
		kNode, vNode := node.Content[i], node.Content[i+1]
		subPath := joinYAMLPath(path, kNode.Value)

		var refSub, userSub *yaml.Node
		if idx := findYAMLMapKeyIndex(refMap, kNode.Value); idx >= 0 {
			refSub = refMap.Content[idx+1]
		}
		if idx := findYAMLMapKeyIndex(userMap, kNode.Value); idx >= 0 {
			userSub = userMap.Content[idx+1]
		}

		if vNode.Kind == yaml.MappingNode {
			pruneAndOrderYAMLMapping(vNode, refSub, userSub, subPath)
		}
		if !isEmptyYAMLNode(vNode) {
			kept = append(kept, kNode, vNode)
		} else if keepEmptyChildren && (vNode.Kind == yaml.MappingNode || vNode.Kind == yaml.SequenceNode) {
			vNode.Style = yaml.FlowStyle
			kept = append(kept, kNode, vNode)
		}
	}
	node.Content = kept

	if len(node.Content) <= 2 {
		return
	}

	schemaPath := canonicalSchemaPath(path)
	if order, ok := canonicalSubKeyOrder[schemaPath]; ok {
		reorderMappingByKeyList(node, order)
		return
	}
	if schemaPath == "groups.*.budget" {
		reorderMappingByKeyList(node, append([]string{"total"}, yamlMapKeys(userMap)...))
		return
	}
	if schemaPath == "groups.*.rrs" {
		reorderMappingByKeyList(node, yamlMapKeys(userMap))
		return
	}
	if userDefinedMapPaths[path] {
		var order []string
		if path == "upstreams" {
			order = append(order, "default")
		}
		order = append(order, yamlMapKeys(userMap)...)
		order = append(order, yamlMapKeys(refMap)...)
		reorderMappingByKeyList(node, order)
		return
	}
	if refMap != nil {
		reorderMappingByKeyList(node, yamlMapKeys(refMap))
	}
}

func isEmptyYAMLNode(n *yaml.Node) bool {
	if n == nil {
		return true
	}
	switch n.Kind {
	case yaml.MappingNode, yaml.SequenceNode:
		return len(n.Content) == 0
	case yaml.ScalarNode:
		return n.Tag == "!!null" || (n.Value == "" && n.Tag != "!!str")
	}
	return false
}
