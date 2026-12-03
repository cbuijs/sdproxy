/*
File:    upstream_race.go
Version: 2.74.0
Last Updated: 03-Dec-2026 10:41 CET
Description:
  Advanced routing and parallel execution strategies for sdproxy upstream groups.
  Implements `stagger`, `round-robin`, `random`, `fastest`, and `secure` strategies.

Changes:
  2.74.0 - [FIX/PERF] Failed over across upstream peers in `executeRace` when a
           peer returns `SERVFAIL`, `REFUSED`, `FORMERR`, or `NOTIMP` (retaining
           the first upstream error reply as fallback if all peers fail while
           preventing fast `SERVFAIL`/`REFUSED` servers from hijacking `fastest`
           EMA rankings), guarded multi-hop `bootstrapResolve` CNAME walks
           against cross-packet cycles, and replaced `clientIDPool` in
           `canonicalizeRR` / `extractAnswerFingerprint` with stack builders.
  2.73.0 - [SECURITY/PERF] Kept `exchangeSecure` collecting a clean fallback
           when `globalBlockAction == BlockActionLog`, deduplicated `consolidate`
           IPs prior to `dns.Copy`, collapsed `canonicalizeRR`, and enforced
           bailiwick + non-unspecified checks in `bootstrapResolve`.
  2.72.0 - [SECURITY/OPTIMIZE] Evaluated `fullMsgRcode` across `exchangeSecure`,
           `extractAnswerFingerprint`, and `bootstrapResolve`.
  2.71.0 - [OPTIMIZE/DEDUP] Unified RTT/health outcome recording and merged
           `exchangeRoundRobin` and `exchangeRandom` into `exchangeRotated`.
  2.70.0 - [CRITICAL/CONCURRENCY] Removed premature `majority` early-exit in
           `exchangeSecure`, added `maybeProbeUnhealthy`, and bypassed
           `consolidate` RR-rewriting when `DO=1` or `RequireDNSSECAD` is active.
  2.69.0 - [SECURITY/FIX] Collapsed terminal `A`/`AAAA` records onto `qName`
           with `minAliasTTL` clamping in `consolidate` mode.
  2.68.0 - [SECURITY/FIX] Filtered non-matching record types in `consolidate`.
  2.67.0 - [REFACTOR/CLEANUP] Switched `buildMsgBailiwickChain` to `walkBailiwickChain`.
  2.66.0 - [PERF] Zero-reflection `canonicalizeRR` and `extractAnswerFingerprint`.
  2.65.0 - [SECURITY/FIX] Rejected NULL-IP responses in `pickFallback`.
*/

package main

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	recoveryProbeCooldownNano = int64(10 * time.Second)
	fastestUnprobedRTT        = int64(50 * time.Millisecond)
)

func wrapRaceErr(prefix string, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", prefix, err)
	}
	return errors.New(prefix)
}

func classifyRaceReply(msg *dns.Msg, err error) (usable, hardFail, isServfail bool) {
	if err != nil || msg == nil {
		return false, err != nil && !errors.Is(err, context.Canceled), false
	}
	switch fullMsgRcode(msg) {
	case dns.RcodeServerFailure:
		return false, false, true
	case dns.RcodeRefused, dns.RcodeFormatError, dns.RcodeNotImplemented:
		return false, true, false
	default:
		return true, false, false
	}
}

func (g *UpstreamGroup) maybeProbeUnhealthy(req *dns.Msg, clientName string, clientAddr netip.Addr) {
	if req == nil || len(req.Question) == 0 {
		return
	}
	nowNano := time.Now().UnixNano()
	for _, up := range g.Servers {
		if up == nil || up.isHealthy() || !up.claimRecoveryProbe(nowNano, recoveryProbeCooldownNano) {
			continue
		}
		probeReq := req.Copy()
		go func(u *Upstream) {
			pCtx, pCancel := context.WithTimeout(WithBypassUpstreamThrottle(context.Background()), 3*time.Second)
			defer pCancel()
			start := time.Now()
			resp, _, err := u.Exchange(pCtx, probeReq, "health-probe", clientName, clientAddr)
			rtt := time.Since(start).Nanoseconds()
			usable, hardFail, isServfail := classifyRaceReply(resp, err)
			switch {
			case usable:
				u.recordSuccess()
				u.updateRTT(rtt)
			case hardFail || isServfail:
				u.recordFailure()
				u.penalizeRTT()
			}
		}(up)
	}
}

func (g *UpstreamGroup) Exchange(ctx context.Context, req *dns.Msg, clientID, clientName string, clientAddr netip.Addr) (*dns.Msg, string, error) {
	if len(g.Servers) == 0 {
		return nil, "", errors.New("no upstreams configured")
	}

	if len(g.Servers) == 1 {
		up := g.Servers[0]
		start := time.Now()
		resp, addr, err := up.Exchange(ctx, req, clientID, clientName, clientAddr)
		rtt := time.Since(start).Nanoseconds()
		usable, hardFail, _ := classifyRaceReply(resp, err)
		switch {
		case usable:
			up.recordSuccess()
			up.updateRTT(rtt)
			return resp, addr, nil
		case hardFail:
			up.recordFailure()
			up.penalizeRTT()
		}
		if err == nil && resp != nil {
			return resp, addr, nil
		}
		return nil, addr, wrapRaceErr("upstream exchange failed", err)
	}

	switch g.Strategy {
	case "round-robin":
		return g.exchangeRotated(ctx, req, clientID, clientName, clientAddr, int(g.rrCount.Add(1)%uint64(len(g.Servers))))
	case "random":
		return g.exchangeRotated(ctx, req, clientID, clientName, clientAddr, rand.IntN(len(g.Servers)))
	case "fastest":
		return g.exchangeFastest(ctx, req, clientID, clientName, clientAddr)
	case "secure":
		return g.exchangeSecure(ctx, req, clientID, clientName, clientAddr)
	default:
		return g.executeRace(ctx, req, clientID, clientName, clientAddr, g.Servers)
	}
}

// ---------------------------------------------------------------------------
// Unified Staggered Racing Engine
// ---------------------------------------------------------------------------

func (g *UpstreamGroup) executeRace(ctx context.Context, req *dns.Msg, clientID, clientName string, clientAddr netip.Addr, ordered []*Upstream) (*dns.Msg, string, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		fallbackMsg  *dns.Msg
		fallbackAddr string
		sfBuf        [8]*Upstream
		sfPeers      = sfBuf[:0]
	)

	handleOutcome := func(up *Upstream, msg *dns.Msg, addr string, err error, rtt int64) bool {
		usable, hardFail, isServfail := classifyRaceReply(msg, err)
		if usable {
			for _, sfUp := range sfPeers {
				sfUp.recordFailure()
				sfUp.penalizeRTT()
			}
			up.recordSuccess()
			up.updateRTT(rtt)
			return true
		}
		if hardFail {
			up.recordFailure()
			up.penalizeRTT()
		} else if isServfail {
			sfPeers = append(sfPeers, up)
		}
		if err == nil && msg != nil && fallbackMsg == nil {
			fallbackMsg, fallbackAddr = msg, addr
		}
		return false
	}

	if upstreamStagger <= 0 {
		var lastErr error
		var lastAddr string
		perTryTimeout := 3500 * time.Millisecond
		if upstreamTimeout > 0 && upstreamTimeout < perTryTimeout {
			perTryTimeout = upstreamTimeout
		}

		for i, up := range ordered {
			if raceCtx.Err() != nil {
				break
			}
			tryCtx := raceCtx
			var tryCancel context.CancelFunc
			if i < len(ordered)-1 {
				tryCtx, tryCancel = context.WithTimeout(raceCtx, perTryTimeout)
			}
			start := time.Now()
			resp, addr, err := up.Exchange(tryCtx, req, clientID, clientName, clientAddr)
			if tryCancel != nil {
				tryCancel()
			}
			if handleOutcome(up, resp, addr, err, time.Since(start).Nanoseconds()) {
				return resp, addr, nil
			}
			lastErr, lastAddr = err, addr
		}
		if fallbackMsg != nil {
			return fallbackMsg, fallbackAddr, nil
		}
		return nil, lastAddr, wrapRaceErr("exchange failed", lastErr)
	}

	n := len(ordered)
	type raceResult struct {
		msg  *dns.Msg
		addr string
		up   *Upstream
		err  error
		rtt  int64
	}

	ch := make(chan raceResult, n)
	launched, consumed := 0, 0

	for i, up := range ordered {
		if i > 0 && ordered[i-1].isHealthy() {
			t := time.NewTimer(upstreamStagger)
			select {
			case r := <-ch:
				t.Stop()
				consumed++
				if handleOutcome(r.up, r.msg, r.addr, r.err, r.rtt) {
					return r.msg, r.addr, nil
				}
			case <-t.C:
			case <-raceCtx.Done():
				t.Stop()
			}
		}
		if raceCtx.Err() != nil {
			break
		}
		launched++
		go func(u *Upstream) {
			start := time.Now()
			msg, addr, err := u.Exchange(raceCtx, req, clientID, clientName, clientAddr)
			ch <- raceResult{msg, addr, u, err, time.Since(start).Nanoseconds()}
		}(up)
	}

	var lastErr error
	var lastAddr string
	for consumed < launched {
		r := <-ch
		consumed++
		if handleOutcome(r.up, r.msg, r.addr, r.err, r.rtt) {
			return r.msg, r.addr, nil
		}
		lastErr, lastAddr = r.err, r.addr
	}

	if fallbackMsg != nil {
		return fallbackMsg, fallbackAddr, nil
	}
	return nil, lastAddr, wrapRaceErr("staggered exchange failed", lastErr)
}

// ---------------------------------------------------------------------------
// Algorithms
// ---------------------------------------------------------------------------

func (g *UpstreamGroup) exchangeRotated(ctx context.Context, req *dns.Msg, clientID, clientName string, clientAddr netip.Addr, startIdx int) (*dns.Msg, string, error) {
	n := len(g.Servers)
	var ordBuf [8]*Upstream
	ordered := ordBuf[:0]
	if n > len(ordBuf) {
		ordered = make([]*Upstream, 0, n)
	}
	for i := range n {
		ordered = append(ordered, g.Servers[(startIdx+i)%n])
	}
	return g.executeRace(ctx, req, clientID, clientName, clientAddr, ordered)
}

func (g *UpstreamGroup) exchangeFastest(ctx context.Context, req *dns.Msg, clientID, clientName string, clientAddr netip.Addr) (*dns.Msg, string, error) {
	n := len(g.Servers)
	type ranked struct {
		up     *Upstream
		rtt    int64
		rawRTT int64
		unfit  int
	}

	var ranksBuf [8]ranked
	ranks := ranksBuf[:0]
	if n > len(ranksBuf) {
		ranks = make([]ranked, 0, n)
	}
	for _, up := range g.Servers {
		raw := up.emaRTT.Load()
		eff := raw
		if eff <= 0 {
			eff = fastestUnprobedRTT
		}
		unfit := 0
		if !up.isHealthy() {
			unfit = 1
		}
		ranks = append(ranks, ranked{up: up, rtt: eff, rawRTT: raw, unfit: unfit})
	}

	slices.SortFunc(ranks, func(a, b ranked) int {
		if c := cmp.Compare(a.unfit, b.unfit); c != 0 {
			return c
		}
		return cmp.Compare(a.rtt, b.rtt)
	})

	isRandom := false
	if n > 1 && rand.Float32() < 0.05 {
		rIdx := 1 + rand.IntN(n-1)
		chosen := ranks[rIdx]
		copy(ranks[1:rIdx+1], ranks[0:rIdx])
		ranks[0] = chosen
		isRandom = true
	}

	if logStrategy {
		qName := req.Question[0].Name
		qType := qtypeName(req.Question[0].Qtype)
		reason := "ema-based"
		if isRandom {
			reason = "epsilon-greedy random"
		}
		for i, r := range ranks {
			mark := " "
			if i == 0 {
				mark = "*"
			}
			state := ""
			if r.rawRTT <= 0 {
				state = " unprobed"
			}
			if r.unfit != 0 {
				state += " UNHEALTHY"
			}
			log.Printf("[STRATEGY] [%s] %s %s | fastest (%s) | POOL MEMBER: %s %s (EMA: %dms%s)",
				clientID, qName, qType, reason, mark, getUpstreamURL(r.up, clientName), r.rawRTT/1000000, state)
		}
	}

	var ordBuf [8]*Upstream
	ordered := ordBuf[:0]
	if n > len(ordBuf) {
		ordered = make([]*Upstream, 0, n)
	}
	for _, r := range ranks {
		ordered = append(ordered, r.up)
	}
	return g.executeRace(ctx, req, clientID, clientName, clientAddr, ordered)
}

func synthesizeConsensusBlock(req *dns.Msg, consensusAddr string, fallbackMsg *dns.Msg, fallbackAddr string) (*dns.Msg, string, error) {
	switch globalBlockAction {
	case BlockActionDrop:
		return nil, consensusAddr, ErrSilentDrop
	case BlockActionLog:
		if fallbackMsg != nil {
			return fallbackMsg, "consensus-log(" + fallbackAddr + ")", nil
		}
		return nil, consensusAddr, errors.New("consensus validation failed (no valid upstream responses)")
	default:
		pooled := generateBlockMsg(req, syntheticTTL)
		msg := pooled.Copy()
		msgPool.Put(pooled)
		return msg, consensusAddr, nil
	}
}

func selectSecureFanout(servers []*Upstream, maxSecure int) []*Upstream {
	if len(servers) <= maxSecure {
		return servers
	}
	out := make([]*Upstream, 0, maxSecure)
	for _, wantHealthy := range [2]bool{true, false} {
		for _, up := range servers {
			if len(out) == maxSecure {
				return out
			}
			if up.isHealthy() == wantHealthy {
				out = append(out, up)
			}
		}
	}
	return out
}

func buildMsgBailiwickChain(msg *dns.Msg, buf *[64]string) []string {
	if msg == nil || len(msg.Question) == 0 {
		return nil
	}
	validNames, _, exceeded := walkBailiwickChain(msg.Answer, msg.Question[0].Name, 16, buf)
	if exceeded {
		return nil
	}
	for _, rr := range msg.Answer {
		if rr == nil || !isValidBailiwickName(validNames, strings.ToLower(rr.Header().Name)) {
			return nil
		}
	}
	return validNames
}

func (g *UpstreamGroup) exchangeSecure(ctx context.Context, req *dns.Msg, clientID, clientName string, clientAddr netip.Addr) (*dns.Msg, string, error) {
	maxSecure := g.MaxSecureUpstreams
	if maxSecure <= 0 {
		maxSecure = 5
	}
	if g.Mode == "loose" {
		g.maybeProbeUnhealthy(req, clientName, clientAddr)
	}

	servers := selectSecureFanout(g.Servers, maxSecure)
	n := len(servers)

	timeout := 2500 * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		if t := time.Until(dl); t > 0 && t < timeout {
			timeout = t
		}
	}
	raceCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var healthyBuf [16]bool
	healthyFlags := healthyBuf[:0]
	if n > len(healthyBuf) {
		healthyFlags = make([]bool, 0, n)
	}
	expectedHealthy := 0
	for _, up := range servers {
		h := up.isHealthy()
		healthyFlags = append(healthyFlags, h)
		if h {
			expectedHealthy++
		}
	}
	expectedHealthy = max(expectedHealthy, 1)

	type raceResult struct {
		msg        *dns.Msg
		addr       string
		up         *Upstream
		err        error
		rtt        int64
		wasHealthy bool
	}

	ch := make(chan raceResult, n)
	for idx, up := range servers {
		go func(u *Upstream, h bool) {
			start := time.Now()
			msg, addr, err := u.Exchange(raceCtx, req, clientID, clientName, clientAddr)
			ch <- raceResult{msg, addr, u, err, time.Since(start).Nanoseconds(), h}
		}(up, healthyFlags[idx])
	}

	var resultsBuf, evalBuf [8]raceResult
	results, evalResults := resultsBuf[:0], evalBuf[:0]
	var baseRcode int
	var baseHasAnswers, baseSet bool
	var baseFingerprint string

	consensusAddr := "consensus(" + g.Name + ")"
	qNameLog := req.Question[0].Name
	logFail := func(detail string, args ...any) bool {
		if logSystem {
			log.Printf("[SECURITY] [%s] Consensus validation failed for %s: "+detail, append([]any{clientID, qNameLog}, args...)...)
		}
		return false
	}

	pickFallback := func() (*dns.Msg, string) {
		if globalBlockAction != BlockActionLog {
			return nil, ""
		}
		if len(evalResults) > 0 {
			return evalResults[0].msg, evalResults[0].addr
		}
		for _, r := range results {
			if r.err != nil || r.msg == nil || r.msg.Truncated {
				continue
			}
			rc := fullMsgRcode(r.msg)
			if (rc == dns.RcodeSuccess || rc == dns.RcodeNameError) && !hasNullIPAnswer(r.msg) {
				var chainBuf [64]string
				if len(r.msg.Answer) == 0 || buildMsgBailiwickChain(r.msg, &chainBuf) != nil {
					return r.msg, r.addr
				}
			}
		}
		return nil, ""
	}

	evaluateResult := func(r raceResult) bool {
		hasNullIP := false
		var rc int
		if r.msg != nil {
			rc = fullMsgRcode(r.msg)
			var chainBuf [64]string
			if len(r.msg.Answer) > 0 && buildMsgBailiwickChain(r.msg, &chainBuf) == nil {
				return logFail("out-of-bailiwick record from %s", r.addr)
			}
			hasNullIP = hasNullIPAnswer(r.msg)
		}

		if g.Mode == "strict" {
			switch {
			case r.err != nil || r.msg == nil:
				return logFail("strict mode requires 100%% participation, upstream %s failed (%v)", r.addr, r.err)
			case r.msg.Truncated:
				return logFail("strict mode rejected truncated (TC=1) response from %s", r.addr)
			case rc != dns.RcodeSuccess && rc != dns.RcodeNameError:
				return logFail("strict mode rejected RCODE %s from %s", RcodeStr(rc), r.addr)
			case hasNullIP:
				return logFail("NULL-IP detected from %s", r.addr)
			}
			fp := extractAnswerFingerprint(r.msg)
			if !baseSet {
				baseRcode, baseHasAnswers, baseFingerprint, baseSet = rc, len(r.msg.Answer) > 0, fp, true
			} else if rc != baseRcode || (len(r.msg.Answer) > 0) != baseHasAnswers || fp != baseFingerprint {
				return logFail("strict mode mismatch from %s", r.addr)
			}
			evalResults = append(evalResults, r)
			return true
		}

		if r.err == nil && r.msg != nil && !r.msg.Truncated && (rc == dns.RcodeSuccess || rc == dns.RcodeNameError) {
			if hasNullIP {
				return logFail("NULL-IP detected from %s", r.addr)
			}
			if !baseSet {
				baseRcode, baseHasAnswers, baseSet = rc, len(r.msg.Answer) > 0, true
			} else if rc != baseRcode || (baseRcode == dns.RcodeSuccess && (len(r.msg.Answer) > 0) != baseHasAnswers) {
				return logFail("RCODE or answer-presence mismatch from %s", r.addr)
			}
			evalResults = append(evalResults, r)
		}
		return true
	}

	healthyReceived := 0
	consensusFailed := false

	absorb := func(r raceResult) bool {
		results = append(results, r)
		if r.wasHealthy {
			healthyReceived++
		}
		usable, hardFail, _ := classifyRaceReply(r.msg, r.err)
		switch {
		case usable:
			r.up.recordSuccess()
			r.up.updateRTT(r.rtt)
		case hardFail:
			r.up.recordFailure()
			r.up.penalizeRTT()
		}
		if consensusFailed {
			return false
		}
		if !evaluateResult(r) {
			consensusFailed = true
			return false
		}
		return true
	}

	abortConsensus := func() (*dns.Msg, string, error) {
		cancel()
		fbMsg, fbAddr := pickFallback()
		return synthesizeConsensusBlock(req, consensusAddr, fbMsg, fbAddr)
	}

	for i := 0; i < n; i++ {
		if !absorb(<-ch) {
			if globalBlockAction != BlockActionLog {
				return abortConsensus()
			}
			if fbMsg, _ := pickFallback(); fbMsg != nil {
				return abortConsensus()
			}
			continue
		}

		if g.Mode == "loose" && healthyReceived >= expectedHealthy && len(evalResults) > 0 {
			if i < n-1 {
				grace := time.NewTimer(2 * time.Millisecond)
			drainLoop:
				for i < n-1 {
					select {
					case extra := <-ch:
						i++
						if !absorb(extra) && globalBlockAction != BlockActionLog {
							grace.Stop()
							return abortConsensus()
						}
					case <-grace.C:
						break drainLoop
					}
				}
				grace.Stop()
			}
			cancel()
			break
		}
	}

	if consensusFailed {
		return abortConsensus()
	}
	if len(evalResults) == 0 {
		logFail("no valid responses eligible for consensus (mode: %s)", g.Mode)
		return abortConsensus()
	}
	if g.Mode == "strict" && len(evalResults) != n {
		logFail("strict mode requires all %d upstreams to agree, only %d succeeded", n, len(evalResults))
		return abortConsensus()
	}

	var finalMsg *dns.Msg
	var finalAddr string
	var winningUpstream *Upstream

	reqDO := g.RequireDNSSECAD
	if !reqDO {
		if opt := req.IsEdns0(); opt != nil && opt.Do() {
			reqDO = true
		}
	}

	qtype := req.Question[0].Qtype
	if g.Preference == "consolidate" && !reqDO && len(evalResults) > 1 && (qtype == dns.TypeA || qtype == dns.TypeAAAA) {
		qName := qNameLog
		if len(evalResults[0].msg.Question) > 0 {
			qName = evalResults[0].msg.Question[0].Name
		}

		var seenIPsBuf [16]netip.Addr
		seenIPs := seenIPsBuf[:0]
		var uniqueTerminals []dns.RR

		for _, r := range evalResults {
			var chainStack [64]string
			chainNames, minAliasTTL, exceeded := walkBailiwickChain(r.msg.Answer, qName, 16, &chainStack)
			if exceeded {
				continue
			}
			for _, rr := range r.msg.Answer {
				if rr == nil || rr.Header().Rrtype != qtype || !isValidBailiwickName(chainNames, strings.ToLower(rr.Header().Name)) {
					continue
				}
				addr, ok := rrAnswerIP(rr)
				if !ok {
					continue
				}
				effTTL := rr.Header().Ttl
				if minAliasTTL != ^uint32(0) && minAliasTTL > 0 && effTTL > minAliasTTL {
					effTTL = minAliasTTL
				}
				if idx := slices.Index(seenIPs, addr); idx >= 0 {
					uniqueTerminals[idx].Header().Ttl = min(uniqueTerminals[idx].Header().Ttl, effTTL)
					continue
				}
				cp := dns.Copy(rr)
				cp.Header().Name = qName
				cp.Header().Ttl = effTTL
				seenIPs = append(seenIPs, addr)
				uniqueTerminals = append(uniqueTerminals, cp)
			}
		}

		if len(uniqueTerminals) > 0 {
			baseMsg := evalResults[0].msg.Copy()
			baseMsg.AuthenticatedData = false
			baseMsg.Answer = uniqueTerminals
			baseMsg.Ns = nil
			finalMsg = baseMsg
		} else {
			finalMsg = evalResults[0].msg
		}
		finalAddr, winningUpstream = "consolidate("+g.Name+")", evalResults[0].up
	} else {
		winningResult := &evalResults[0]
		if g.Preference == "ordered" {
			targetUpstream := g.Servers[0]
			for i := range evalResults {
				if evalResults[i].up == targetUpstream {
					winningResult = &evalResults[i]
					break
				}
			}
		}
		finalMsg, finalAddr, winningUpstream = winningResult.msg, winningResult.addr, winningResult.up
	}

	if logStrategy && finalMsg != nil {
		qType := qtypeName(qtype)
		for _, r := range results {
			mark := " "
			if r.up == winningUpstream && (g.Preference == "consolidate" || r.addr == finalAddr) {
				mark = "*"
			}
			status := "error/timeout"
			if r.err == nil && r.msg != nil {
				status = RcodeStr(fullMsgRcode(r.msg))
			}
			log.Printf("[STRATEGY] [%s] %s %s | secure | POOL MEMBER: %s %s (%dms, %s)",
				clientID, qNameLog, qType, mark, getUpstreamURL(r.up, clientName), r.rtt/1000000, status)
		}
	}

	return finalMsg, finalAddr, nil
}

func appendU16(sb *strings.Builder, v uint16) {
	var numBuf [8]byte
	sb.Write(strconv.AppendUint(numBuf[:0], uint64(v), 10))
}

func canonicalizeRR(rr dns.RR) string {
	if rr == nil {
		return ""
	}
	hdr := rr.Header()
	owner := strings.ToLower(dns.Fqdn(hdr.Name))

	var sb strings.Builder
	sb.Grow(len(owner) + 48)
	sb.WriteString(owner)
	sb.WriteByte(':')
	appendU16(&sb, hdr.Class)
	sb.WriteByte(':')
	appendU16(&sb, hdr.Rrtype)
	sb.WriteByte(':')

	if addr, ok := rrAnswerIP(rr); ok {
		sb.WriteString(addr.String())
		return sb.String()
	}

	switch r := rr.(type) {
	case *dns.CNAME, *dns.NS, *dns.PTR, *dns.DNAME:
		sb.WriteString(strings.ToLower(dns.Fqdn(rrTargetDomain(rr))))
	case *dns.MX:
		appendU16(&sb, r.Preference)
		sb.WriteByte(':')
		sb.WriteString(strings.ToLower(dns.Fqdn(r.Mx)))
	case *dns.SRV:
		appendU16(&sb, r.Priority)
		sb.WriteByte(':')
		appendU16(&sb, r.Weight)
		sb.WriteByte(':')
		appendU16(&sb, r.Port)
		sb.WriteByte(':')
		sb.WriteString(strings.ToLower(dns.Fqdn(r.Target)))
	case *dns.SOA:
		sb.WriteString(strings.ToLower(dns.Fqdn(r.Ns)))
		sb.WriteByte(':')
		sb.WriteString(strings.ToLower(dns.Fqdn(r.Mbox)))
	case *dns.TXT:
		for i, s := range r.Txt {
			if i > 0 {
				sb.WriteByte(0)
			}
			sb.WriteString(s)
		}
	case *dns.CAA:
		appendU16(&sb, uint16(r.Flag))
		sb.WriteByte(':')
		sb.WriteString(strings.ToLower(r.Tag))
		sb.WriteByte(':')
		sb.WriteString(r.Value)
	case *dns.NAPTR:
		appendU16(&sb, r.Order)
		sb.WriteByte(':')
		appendU16(&sb, r.Preference)
		sb.WriteByte(':')
		sb.WriteString(strings.ToLower(r.Flags))
		sb.WriteByte(':')
		sb.WriteString(strings.ToLower(r.Service))
		sb.WriteByte(':')
		sb.WriteString(r.Regexp)
		sb.WriteByte(':')
		sb.WriteString(strings.ToLower(dns.Fqdn(r.Replacement)))
	case *dns.SVCB:
		appendSVCBBody(&sb, r.Priority, r.Target, r.Value)
	case *dns.HTTPS:
		appendSVCBBody(&sb, r.Priority, r.Target, r.Value)
	default:
		cp := dns.Copy(rr)
		cp.Header().Name = owner
		cp.Header().Ttl = 0
		var buf [4096]byte
		if off, err := dns.PackRR(cp, buf[:], 0, nil, false); err == nil && off > 0 {
			sb.WriteString(hex.EncodeToString(buf[:off]))
			return sb.String()
		}
		sb.WriteString(cp.String())
	}
	return sb.String()
}

func appendSVCBBody(sb *strings.Builder, prio uint16, target string, values []dns.SVCBKeyValue) {
	var pBuf [16]string
	params := pBuf[:0]
	for _, kv := range values {
		params = append(params, kv.Key().String()+"="+kv.String())
	}
	sort.Strings(params)
	appendU16(sb, prio)
	sb.WriteByte(':')
	sb.WriteString(strings.ToLower(dns.Fqdn(target)))
	sb.WriteByte(':')
	for i, p := range params {
		if i > 0 {
			sb.WriteByte(';')
		}
		sb.WriteString(p)
	}
}

func extractAnswerFingerprint(msg *dns.Msg) string {
	if msg == nil {
		return ""
	}

	var itemsBuf [16]string
	items := itemsBuf[:0]
	hasRRSIG := false

	for _, rr := range msg.Answer {
		if rr == nil {
			continue
		}
		rt := rr.Header().Rrtype
		if rt == dns.TypeOPT {
			continue
		}
		if rt == dns.TypeRRSIG {
			hasRRSIG = true
			if sig, ok := rr.(*dns.RRSIG); ok {
				items = append(items, "SIG:"+strings.ToLower(dns.Fqdn(sig.Hdr.Name))+":"+
					itoa64(int64(sig.TypeCovered))+":"+itoa64(int64(sig.Algorithm)))
			}
			continue
		}
		items = append(items, canonicalizeRR(rr))
	}

	if len(msg.Answer) == 0 {
		for _, rr := range msg.Ns {
			switch r := rr.(type) {
			case *dns.SOA:
				items = append(items, "NS_SOA:"+strings.ToLower(dns.Fqdn(r.Hdr.Name))+":"+strings.ToLower(dns.Fqdn(r.Ns)))
			case *dns.RRSIG:
				hasRRSIG = true
			}
		}
	}

	sort.Strings(items)
	items = slices.Compact(items)

	secPrefix := "U|"
	switch {
	case msg.AuthenticatedData && hasRRSIG:
		secPrefix = "AD+SIG|"
	case msg.AuthenticatedData:
		secPrefix = "AD|"
	case hasRRSIG:
		secPrefix = "SIG|"
	}

	var sb strings.Builder
	sb.Grow(len(items)*32 + 16)
	sb.WriteString(secPrefix)
	appendU16(&sb, uint16(fullMsgRcode(msg)))
	sb.WriteByte('|')
	for i, it := range items {
		if i > 0 {
			sb.WriteByte('|')
		}
		sb.WriteString(it)
	}
	return sb.String()
}

func bootstrapResolve(host string, servers []*Upstream) []string {
	seen := make(map[string]struct{})
	var ips []string

	for _, qtype := range [2]uint16{dns.TypeA, dns.TypeAAAA} {
		if (ipVersionSupport == "ipv4" && qtype == dns.TypeAAAA) || (ipVersionSupport == "ipv6" && qtype == dns.TypeA) {
			continue
		}

		for _, u := range servers {
			if u == nil {
				continue
			}

			curFqdn := strings.ToLower(dns.Fqdn(host))
			var visited [5]string
			visited[0] = curFqdn
			visitedLen := 1
			harvested := false

			for range 4 {
				m := newProbeQuery(curFqdn, qtype)
				ctx, cancel := context.WithTimeout(WithBypassUpstreamThrottle(context.Background()), 3*time.Second)
				resp, _, err := u.Exchange(ctx, m, "bootstrap", "bootstrap", netip.Addr{})
				cancel()
				if err != nil || resp == nil || fullMsgRcode(resp) != dns.RcodeSuccess {
					break
				}

				var chainBuf [64]string
				validChain, _, exceeded := walkBailiwickChain(resp.Answer, curFqdn, 8, &chainBuf)
				if exceeded {
					break
				}

				for _, rr := range resp.Answer {
					if rr == nil || !isValidBailiwickName(validChain, strings.ToLower(dns.Fqdn(rr.Header().Name))) {
						continue
					}
					if addr, ok := rrAnswerIP(rr); ok && addr.IsValid() && !addr.IsUnspecified() && addrMatchesIPVersion(addr) {
						canon := addr.String()
						harvested = true
						if _, dup := seen[canon]; !dup {
							seen[canon] = struct{}{}
							ips = append(ips, canon)
						}
					}
				}

				if harvested || len(validChain) < 2 {
					break
				}
				nextFqdn := strings.ToLower(dns.Fqdn(validChain[len(validChain)-1]))
				nextClean := strings.TrimSuffix(nextFqdn, ".")
				if nextClean == "" || !isValidQNAME(nextClean, qtype) || slices.Contains(visited[:visitedLen], nextFqdn) {
					break
				}
				if visitedLen < len(visited) {
					visited[visitedLen] = nextFqdn
					visitedLen++
				}
				curFqdn = nextFqdn
			}

			if harvested {
				break
			}
		}
	}
	return ips
}
