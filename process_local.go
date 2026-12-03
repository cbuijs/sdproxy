/*
File:    process_local.go
Version: 1.21.0
Last Updated: 02-Dec-2026 16:25 CET
Description:
  Intercepts queries for locally known hosts or DHCP leases and serves local
  A, AAAA, PTR, and NODATA responses without upstream forwarding.

Changes:
  1.21.0 - [OPTIMIZE/FIX] Converted 15-parameter `handleLocalIdentity` into
           `(qc *queryCtx) serveFromLocal()`, passed `qc.clientAddr, qc.group`
           to `enforceUDPDefenses`, reused `staticIPv4Zero`/`staticIPv6Zero` on
           unspecified hosts-file sinkholes without heap slice allocations, and
           unified `NODATA`, `A`/`AAAA`, and `PTR` logging with parental/alias
           annotations and untrigger expiry scheduling.
  1.20.0 - [SECURITY/PERF] Closed NULL-IP sinkhole leak on `AAAA`/non-address
           queries when `spoofedAlias != ""`, avoided `msgPool` allocations when
           no family-matching address exists, and used `fullMsgRcode`.
  1.19.0 - [OPTIMIZE/DEDUP] Merged duplicate local-identity `NODATA` builders
           and unified wire-TTL/cache/UDP-defense dispatch into `sendLocalResp`.
  1.18.0 - [FIX] Switched local-identity caching to `CacheSetLocal`.
  1.17.0 - [FIX] Applied `applyRcodeOnlyWireTTL` on positive local responses.
  1.16.0 - [FEAT] Applied `applyRcodeOnlyWireTTL` on local identity `NODATA`.
  1.15.0 - [FIX] Added `IncrReturnCode` calls on local `NODATA` and `PTR`.
  1.14.0 - [SECURITY/FIX] Enforced `enforceUDPDefenses` and `originalQNameTrimmed`.
  1.13.0 - [FEAT] Added `protoEndpoint` and Simple Logging Mode support.
  1.12.0 - [SECURITY/FIX] Resolved `msgPool` leak when `spoofedAlias` is non-empty.
*/

package main

import (
	"log"
	"net"
	"net/netip"
	"slices"

	"github.com/miekg/dns"
)

func (qc *queryCtx) serveFromLocal() bool {
	if qc.route.bypassLocal {
		return false
	}

	newLocalReply := func() *dns.Msg {
		resp := msgPool.Get().(*dns.Msg)
		*resp = dns.Msg{}
		resp.SetReply(qc.r)
		resp.Authoritative = true
		return resp
	}

	finishLocal := func(resp *dns.Msg, isNullBlock, isNODATA, capTTL bool, match string) bool {
		if isNullBlock {
			IncrPolicyBlock()
			RecordBlockEvent(qc.clientIP, qc.originalQNameTrimmed, "Local Hosts (NULL-IP)")
		}
		applyRcodeOnlyWireTTL(resp)
		if cacheLocalIdentity {
			CacheSetLocal(qc.cacheKey, resp)
		}
		if capTTL && qc.parentalForcedTTL > 0 {
			CapResponseTTL(resp, qc.parentalForcedTTL)
		}
		IncrReturnCode(fullMsgRcode(resp), isNullBlock && !isNODATA)
		enforceUDPDefenses(qc.r, resp, qc.protocol, qc.clientAddr, qc.group)
		_ = qc.w.WriteMsg(resp)
		msgPool.Put(resp)

		if logQueries {
			rcStr := "NOERROR"
			switch {
			case isNODATA:
				rcStr = "NOERROR (NODATA)"
			case isNullBlock:
				rcStr = "NOERROR (NULL-IP)"
			}
			if logSimple {
				if qc.parentalReason == "ACTIVATING_UNTRIGGER" {
					qc.scheduleUntriggerExpiry()
				}
				polStr := "Local Identity"
				if isNullBlock {
					polStr = "Local Identity Block"
				}
				logQuerySimple(qc.protoEndpoint, qc.clientIP, qc.originalQName, qc.qtypeStr(), rcStr, polStr, false)
			} else {
				status := "LOCAL"
				if isNullBlock {
					status = "LOCAL BLOCK"
				}
				if match != "" && match != qc.qNameTrimmed {
					status += " (matched " + match + ")"
				}
				status = qc.annotateAlias(qc.annotateParental(status))
				log.Printf("[DNS] [%s] %s -> %s %s | ROUTE: %s (%s) | %s | %s",
					qc.protocol, qc.clientID, qc.originalQName, qc.qtypeStr(),
					qc.route.routeName, qc.route.routeOriginType, status, rcStr)
			}
		}
		return true
	}

	serveNODATA := func(match string, isNullBlock bool) bool {
		resp := newLocalReply()
		SetNegativeSOA(resp, qc.q.Name, syntheticTTL)
		return finishLocal(resp, isNullBlock, true, false, match)
	}

	switch qc.q.Qtype {
	case dns.TypeA, dns.TypeAAAA:
		addrs, match := LookupIPsByNameLower(qc.qNameTrimmed)
		if len(addrs) == 0 {
			return false
		}

		wantV4 := qc.q.Qtype == dns.TypeA
		matchCount := 0
		hasUnspec := false
		for _, addr := range addrs {
			if addr.IsUnspecified() {
				hasUnspec = true
			}
			if (wantV4 && addr.Is4()) || (!wantV4 && addr.Is6() && !addr.Is4In6()) {
				matchCount++
			}
		}

		if matchCount == 0 {
			if qc.spoofedAlias != "" && !hasUnspec {
				return false
			}
			return serveNODATA(match, hasUnspec)
		}

		resp := newLocalReply()
		resp.Answer = make([]dns.RR, 0, matchCount)
		isNullIP := false

		for _, addr := range addrs {
			if wantV4 && addr.Is4() {
				var ip net.IP
				if addr.IsUnspecified() {
					isNullIP = true
					ip = staticIPv4Zero
				} else {
					ip = addr.AsSlice()
				}
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: qc.q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: syntheticTTL},
					A:   ip,
				})
			} else if !wantV4 && addr.Is6() && !addr.Is4In6() {
				var ip net.IP
				if addr.IsUnspecified() {
					isNullIP = true
					ip = staticIPv6Zero
				} else {
					ip = addr.AsSlice()
				}
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: qc.q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: syntheticTTL},
					AAAA: ip,
				})
			}
		}

		return finishLocal(resp, isNullIP, false, true, match)

	case dns.TypePTR:
		names := LookupNamesByARPA(qc.qNameTrimmed)
		if len(names) == 0 {
			return false
		}
		resp := newLocalReply()
		resp.Answer = make([]dns.RR, len(names))
		for i, name := range names {
			resp.Answer[i] = &dns.PTR{
				Hdr: dns.RR_Header{Name: qc.q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: syntheticTTL},
				Ptr: dns.Fqdn(name),
			}
		}
		return finishLocal(resp, false, false, true, "")

	default:
		addrs, match := LookupIPsByNameLower(qc.qNameTrimmed)
		if len(addrs) == 0 {
			return false
		}
		hasUnspec := slices.ContainsFunc(addrs, netip.Addr.IsUnspecified)
		if qc.spoofedAlias != "" && !hasUnspec {
			return false
		}
		return serveNODATA(match, hasUnspec)
	}
}
