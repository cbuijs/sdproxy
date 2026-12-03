/*
File:    transform.go
Version: 1.22.0
Last Updated: 03-Dec-2026 08:49 CET
Description:
  Outbound response mutation functions for sdproxy (`transformResponse`,
  `flattenCNAME`, and `applyAnswerSort`).

Changes:
  1.22.0 - [FIX/PERF] Precomputed $O(N)$ IP and proximity sort keys on the stack
           in `applyAnswerSort` (eliminating $O(N \log N)$ reference-IP scans
           and fixing a mixed-family `::ffff:` strict-weak-ordering violation),
           and counted terminal records before allocating `finals` in
           `flattenCNAME` so alias-only responses incur zero heap allocations.
  1.21.0 - [PERF/CLEANUP] Guarded nil RRs in `filterRRs` and `applyAnswerSort`,
           and unified `A`/`AAAA` proximity comparator branches via `rrAnswerIP`.
  1.20.0 - [OPTIMIZE/DEDUP] Deduplicated `minimizeAnswer` section filtering via
           `filterRRs`, wired `rrAnswerIP` into `"ip-sort"`, and simplified
           32-bit and 128-bit proximity comparators with `cmp.Compare`.
  1.19.0 - [REFACTOR/PERF] Switched `flattenCNAME` to `walkBailiwickChain`.
  1.18.0 - [FIX] Normalized `*dns.AAAA` addresses with `.Unmap()` in `applyAnswerSort`.
  1.17.0 - [FIX] Normalized IPv4-mapped IPv6 addresses in `minProximityV6`.
  1.16.0 - [FEAT] Added `"proximity"` sorting to `applyAnswerSort`.
  1.15.0 - [SECURITY/FIX] Extended `flattenCNAME` to recognize RFC 6672 `DNAME`.
  1.14.0 - [SECURITY/FIX] Cleared `out.Ns` in `flattenCNAME`.
  1.13.0 - [SECURITY/FIX] Cleared `out.AuthenticatedData = false` in `flattenCNAME`.
*/

package main

import (
	"cmp"
	"encoding/binary"
	"math/bits"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

func filterRRs(rrs []dns.RR, keep func(dns.RR) bool) []dns.RR {
	needFilter := false
	for _, rr := range rrs {
		if rr == nil || !keep(rr) {
			needFilter = true
			break
		}
	}
	if !needFilter {
		return rrs
	}
	kept := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		if rr != nil && keep(rr) {
			kept = append(kept, rr)
		}
	}
	return kept
}

func transformResponse(msg *dns.Msg, qtype uint16, doBit, inPlace bool) *dns.Msg {
	if msg == nil || (!cfg.Server.FlattenCNAME && !cfg.Server.MinimizeAnswer) {
		return msg
	}
	out := msg
	if !inPlace {
		out = msg.Copy()
	}

	if cfg.Server.FlattenCNAME && !doBit && (qtype == dns.TypeA || qtype == dns.TypeAAAA) {
		flattenCNAME(out, qtype)
	}

	if cfg.Server.MinimizeAnswer {
		out.Ns = filterRRs(out.Ns, func(rr dns.RR) bool {
			rt := rr.Header().Rrtype
			return rt == dns.TypeSOA || (doBit && (rt == dns.TypeNSEC || rt == dns.TypeNSEC3 || rt == dns.TypeRRSIG))
		})
		out.Extra = filterRRs(out.Extra, func(rr dns.RR) bool {
			return rr.Header().Rrtype == dns.TypeOPT
		})
	}
	return out
}

func flattenCNAME(out *dns.Msg, qtype uint16) {
	if len(out.Answer) < 2 {
		return
	}

	queryName := ""
	if len(out.Question) > 0 {
		queryName = out.Question[0].Name
	} else {
		for _, rr := range out.Answer {
			if c, ok := rr.(*dns.CNAME); ok {
				queryName = c.Hdr.Name
				break
			}
		}
	}
	if queryName == "" {
		return
	}

	var chainStack [64]string
	chainNames, minTTL, exceeded := walkBailiwickChain(out.Answer, queryName, 16, &chainStack)
	if exceeded || len(chainNames) < 2 {
		return
	}

	matchCount := 0
	for _, rr := range out.Answer {
		if rr == nil || rr.Header().Rrtype != qtype {
			continue
		}
		if isValidBailiwickName(chainNames, strings.ToLower(rr.Header().Name)) {
			minTTL = min(minTTL, rr.Header().Ttl)
			matchCount++
		}
	}
	if matchCount == 0 {
		return
	}

	finals := make([]dns.RR, 0, matchCount)
	for _, rr := range out.Answer {
		switch r := rr.(type) {
		case *dns.A:
			if qtype == dns.TypeA && isValidBailiwickName(chainNames, strings.ToLower(r.Hdr.Name)) {
				cp := *r
				cp.Hdr.Name = queryName
				cp.Hdr.Ttl = minTTL
				finals = append(finals, &cp)
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA && isValidBailiwickName(chainNames, strings.ToLower(r.Hdr.Name)) {
				cp := *r
				cp.Hdr.Name = queryName
				cp.Hdr.Ttl = minTTL
				finals = append(finals, &cp)
			}
		}
	}

	out.AuthenticatedData = false
	out.Answer = finals
	out.Ns = nil
}

// ---------------------------------------------------------------------------
// Address-Space Proximity & Answer Sorting (32-bit IPv4 & 128-bit IPv6)
// ---------------------------------------------------------------------------

func absDiff32(a, b uint32) uint32 {
	if a >= b {
		return a - b
	}
	return b - a
}

func absDiff128(a, b [2]uint64) [2]uint64 {
	if a[0] > b[0] || (a[0] == b[0] && a[1] >= b[1]) {
		lo, borrow := bits.Sub64(a[1], b[1], 0)
		hi, _ := bits.Sub64(a[0], b[0], borrow)
		return [2]uint64{hi, lo}
	}
	lo, borrow := bits.Sub64(b[1], a[1], 0)
	hi, _ := bits.Sub64(b[0], a[0], borrow)
	return [2]uint64{hi, lo}
}

func cmpU128(a, b [2]uint64) int {
	if c := cmp.Compare(a[0], b[0]); c != 0 {
		return c
	}
	return cmp.Compare(a[1], b[1])
}

func minProximityV4(ip netip.Addr, localV4 uint32, hasLocalV4 bool) (uint32, uint32) {
	b := ip.As4()
	val := binary.BigEndian.Uint32(b[:])
	minDist := ^uint32(0)
	if hasLocalV4 {
		minDist = absDiff32(val, localV4)
	}
	for _, ref := range proximityRefV4 {
		minDist = min(minDist, absDiff32(val, ref))
	}
	return minDist, val
}

func minProximityV6(ip netip.Addr, localV6 [2]uint64, hasLocalV6 bool) ([2]uint64, [2]uint64) {
	b := ip.As16()
	val := [2]uint64{
		binary.BigEndian.Uint64(b[0:8]),
		binary.BigEndian.Uint64(b[8:16]),
	}
	minDist := [2]uint64{^uint64(0), ^uint64(0)}
	if hasLocalV6 {
		minDist = absDiff128(val, localV6)
	}
	for _, ref := range proximityRefV6 {
		if d := absDiff128(val, ref); cmpU128(d, minDist) < 0 {
			minDist = d
		}
	}
	return minDist, val
}

func applyAnswerSort(msg *dns.Msg, method string, localAddrs ...netip.Addr) bool {
	if msg == nil || method == "" || method == "none" || len(msg.Answer) < 2 {
		return false
	}

	var (
		hasLocalV4 bool
		localV4    uint32
		hasLocalV6 bool
		localV6    [2]uint64
	)
	if method == "proximity" && len(localAddrs) > 0 && localAddrs[0].IsValid() {
		if la := localAddrs[0].Unmap(); !la.IsUnspecified() {
			if la.Is4() {
				b := la.As4()
				localV4, hasLocalV4 = binary.BigEndian.Uint32(b[:]), true
			} else if la.Is6() {
				b := la.As16()
				localV6 = [2]uint64{binary.BigEndian.Uint64(b[0:8]), binary.BigEndian.Uint64(b[8:16])}
				hasLocalV6 = true
			}
		}
	}

	var aIdxBuf, aaaaIdxBuf [16]int
	aIdx, aaaaIdx := aIdxBuf[:0], aaaaIdxBuf[:0]

	for i, rr := range msg.Answer {
		if rr == nil {
			continue
		}
		switch rr.Header().Rrtype {
		case dns.TypeA:
			aIdx = append(aIdx, i)
		case dns.TypeAAAA:
			aaaaIdx = append(aaaaIdx, i)
		}
	}

	type keyedRR struct {
		rr   dns.RR
		dist [2]uint64
		val  [2]uint64
		rank uint8 // 0 = valid IPv4, 1 = valid IPv6, 2 = invalid
	}

	changed := false

	processGroup := func(idx []int) {
		n := len(idx)
		if n < 2 {
			return
		}

		if method == "round-robin" || method == "random" {
			var workBuf [16]dns.RR
			work := workBuf[:0]
			if n <= len(workBuf) {
				work = workBuf[:n]
			} else {
				work = make([]dns.RR, n)
			}
			for i, pos := range idx {
				work[i] = msg.Answer[pos]
			}
			if method == "round-robin" {
				first := work[0]
				copy(work, work[1:])
				work[n-1] = first
			} else {
				rand.Shuffle(n, func(i, j int) {
					work[i], work[j] = work[j], work[i]
				})
			}
			for i, pos := range idx {
				if msg.Answer[pos] != work[i] {
					changed = true
					msg.Answer[pos] = work[i]
				}
			}
			return
		}

		var keyedBuf [16]keyedRR
		var items []keyedRR
		if n <= len(keyedBuf) {
			items = keyedBuf[:n]
		} else {
			items = make([]keyedRR, n)
		}

		isProx := method == "proximity"
		for i, pos := range idx {
			rr := msg.Answer[pos]
			ip, ok := rrAnswerIP(rr)
			switch {
			case !ok || !ip.IsValid():
				items[i] = keyedRR{rr: rr, rank: 2}
			case ip.Is4():
				if isProx {
					d, v := minProximityV4(ip, localV4, hasLocalV4)
					items[i] = keyedRR{rr: rr, dist: [2]uint64{0, uint64(d)}, val: [2]uint64{0, uint64(v)}, rank: 0}
				} else {
					b := ip.As4()
					items[i] = keyedRR{rr: rr, val: [2]uint64{0, uint64(binary.BigEndian.Uint32(b[:]))}, rank: 0}
				}
			default:
				if isProx {
					d, v := minProximityV6(ip, localV6, hasLocalV6)
					items[i] = keyedRR{rr: rr, dist: d, val: v, rank: 1}
				} else {
					b := ip.As16()
					items[i] = keyedRR{
						rr:   rr,
						val:  [2]uint64{binary.BigEndian.Uint64(b[0:8]), binary.BigEndian.Uint64(b[8:16])},
						rank: 1,
					}
				}
			}
		}

		slices.SortStableFunc(items, func(a, b keyedRR) int {
			if c := cmp.Compare(a.rank, b.rank); c != 0 {
				return c
			}
			if isProx {
				if c := cmpU128(a.dist, b.dist); c != 0 {
					return c
				}
			}
			return cmpU128(a.val, b.val)
		})

		for i, pos := range idx {
			if msg.Answer[pos] != items[i].rr {
				changed = true
				msg.Answer[pos] = items[i].rr
			}
		}
	}

	processGroup(aIdx)
	processGroup(aaaaIdx)
	return changed
}
