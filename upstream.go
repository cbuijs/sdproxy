/*
File:    upstream.go
Version: 2.66.0 (Split)
Last Updated: 08-Dec-2026 13:41 CET
Description:
  Core data structures, contexts, 0x20/cookie/DNSSEC response verification,
  RTT/health tracking, RFC 9250 DoQ wire framing, EDNS0/ECS forwarding builders,
  and idle connection sweeping for upstreams.

Changes:
  2.66.0 - [FIX] Guarded `doqWriteRead` frame allocation when `2 + len(packed)`
           exceeds `largeBufPool` (65536B) on 65535-byte DNS wire payloads.
  2.65.0 - [CLEANUP/PERF] Removed dead `recordOutcome` and `revertUnverifiedNo0RTT`
           methods, collapsed redundant `no0RTT`/`no0RTTVerified` flags into a
           single atomic CAS `lockNo0RTT()`, and coalesced RFC 9250 DoQ write
           framing and pooled response buffers inside `doqWriteRead`.
  2.64.0 - [SECURITY/FIX] Enforced RFC 7873 §5.2.3 server-cookie presence on
           `BADCOOKIE` replies in `validateUpstreamResponse`, added context-scoped
           `withNo0RTT` for race-free QUIC 0-RTT retry isolation, and added
           `sanitizeClientNameToken` / `substituteClientName` so untrusted DHCP
           hostnames or empty client names never inject malformed labels or URL
           components into `{client-name}` upstream templates.
  2.63.0 - [SECURITY/FIX] Extended `hasAnyRRSIG` to inspect `msg.Extra` in
           addition to `Answer` and `Ns`, and guarded nil RRs.
  2.62.0 - [FIX/OPTIMIZE] Added `doqWriteRead`, moved `recordOutcome`,
           `updateRTT`, and `penalizeRTT` onto `*Upstream`, added `newProbeQuery`
           and `isECHActive`, and checked `fullMsgRcode`.
  2.61.0 - [OPTIMIZE/PERF] Wired `startTicker` in `InitUpstreamSweeper` and
           replaced per-call map allocation in `parseHostPort`.
  2.60.0 - [OPTIMIZE/DEDUP] Extracted `ensureEDNS0Opt`, `appendECSSubnet`, and
           `(u *Upstream) cloneTLSConfig`.
  2.59.0 - [CONCURRENCY/FIX] Added `lastProbeNano` / `claimRecoveryProbe`, capped
           `consFails`, and swept idle connections on `globalBootstrapServers`.
  2.58.0 - [SECURITY/FIX] Added `no0RTTVerified` latch and `lockNo0RTT`.
  2.57.0 - [FEAT/FIX] Unified `no0RTT` across QUIC upstream protocols via `dialQUIC`.
*/

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"golang.org/x/sync/singleflight"
)

const (
	streamTimeout   = 5 * time.Second
	streamIdleMax   = 30 * time.Second
	doqIdleMax      = 25 * time.Second
	healthThreshold = int32(3)
)

var (
	upstreamStagger time.Duration
	upstreamTimeout time.Duration
)

type no0RTTCtxKey struct{}

func withNo0RTT(ctx context.Context) context.Context {
	return context.WithValue(ctx, no0RTTCtxKey{}, true)
}

func isNo0RTTCtx(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(no0RTTCtxKey{}).(bool)
	return v
}

func sanitizeClientNameToken(raw string) string {
	if raw == "" {
		return "unknown"
	}
	var buf [63]byte
	w := 0
	for i := 0; i < len(raw) && w < len(buf); i++ {
		c := raw[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			buf[w] = c
			w++
		case c >= 'A' && c <= 'Z':
			buf[w] = c + 32
			w++
		case (c == '-' || c == '_') && w > 0 && buf[w-1] != '-':
			buf[w] = '-'
			w++
		}
	}
	for w > 0 && buf[w-1] == '-' {
		w--
	}
	if w == 0 {
		return "unknown"
	}
	return string(buf[:w])
}

func substituteClientName(tmpl, clientName string) string {
	if !strings.Contains(tmpl, "{client-name}") {
		return tmpl
	}
	return strings.ReplaceAll(tmpl, "{client-name}", sanitizeClientNameToken(clientName))
}

type streamConnEntry struct {
	conn   *dns.Conn
	idleAt time.Time
}

type doqConnEntry struct {
	conn     *quic.Conn
	dialAddr string
	idleAt   time.Time
}

type UpstreamGroup struct {
	Name                  string
	Strategy              string
	Preference            string
	Mode                  string
	IgnoreQnameLabels     bool
	DNS0x20               bool
	DNSCookies            bool
	RequireDNSSECAD       bool
	DoH3FallbackThreshold int
	ECSAction             string
	ECSV4Mask             int
	ECSV6Mask             int
	HasClientName         bool
	MaxSecureUpstreams    int
	Servers               []*Upstream
	rrCount               atomic.Uint64
}

type Upstream struct {
	Proto                 string
	RawURL                string
	BootstrapIPs          []string
	hasClientNameTemplate bool

	DNS0x20               bool
	DNSCookies            bool
	RequireDNSSECAD       bool
	DoH3FallbackThreshold int32

	clientCookieHex string
	serverCookieHex atomic.Value

	ECSAction string
	ECSV4Mask int
	ECSV6Mask int

	useGET bool

	echDomain     string
	ECHConfigList []byte

	dialHost  string
	dialAddrs []string

	udpClient *dns.Client

	streamConns map[string][]*streamConnEntry
	streamMu    sync.Mutex

	baseTLSConf      *tls.Config
	baseTLSConfNoECH *tls.Config

	h2Client      *http.Client
	h2ClientNoECH *http.Client

	h3Client      *http.Client
	h3ClientNoECH *http.Client

	h3Upgraded   atomic.Bool
	dohAvailable atomic.Bool
	dohSticky    atomic.Bool
	h3Cooldown   atomic.Int64
	h3Fails      atomic.Int32

	echCooldown atomic.Int64
	echFails    atomic.Int32

	doqConns     map[string]*doqConnEntry
	doqMu        sync.Mutex
	doqDialGroup singleflight.Group

	consFails     atomic.Int32
	lastProbeNano atomic.Int64
	emaRTT        atomic.Int64

	no0RTT atomic.Bool
}

func (u *Upstream) recordSuccess() { u.consFails.Store(0) }

func (u *Upstream) recordFailure() {
	if u.consFails.Add(1) > 1000 {
		u.consFails.Store(1000)
	}
}

func (u *Upstream) isHealthy() bool { return u.consFails.Load() < healthThreshold }

func (u *Upstream) updateRTT(rtt int64) {
	if cur := u.emaRTT.Load(); cur == 0 {
		u.emaRTT.Store(rtt)
	} else {
		u.emaRTT.Store((cur*7 + rtt*3) / 10)
	}
}

func (u *Upstream) penalizeRTT() {
	cur := u.emaRTT.Load()
	if cur == 0 {
		cur = 500 * 1000000
	}
	next := cur * 2
	if next < 0 || next > 60*1000000000 {
		next = 60 * 1000000000
	}
	u.emaRTT.Store(next)
}

func (u *Upstream) claimRecoveryProbe(nowNano, cooldownNano int64) bool {
	last := u.lastProbeNano.Load()
	return nowNano-last >= cooldownNano && u.lastProbeNano.CompareAndSwap(last, nowNano)
}

func (u *Upstream) isECHActive() bool {
	return len(u.ECHConfigList) > 0 && (cfg.Server.UseUpstreamECH != "try" || time.Now().UnixNano() >= u.echCooldown.Load())
}

func (u *Upstream) lockNo0RTT() bool {
	return u != nil && u.no0RTT.CompareAndSwap(false, true)
}

func (u *Upstream) cloneTLSConfig(fallbackNoECH bool, defaultALPN, host string) *tls.Config {
	var tlsConf *tls.Config
	switch {
	case fallbackNoECH && u.baseTLSConfNoECH != nil:
		tlsConf = u.baseTLSConfNoECH.Clone()
	case u.baseTLSConf != nil:
		tlsConf = u.baseTLSConf.Clone()
	default:
		tlsConf = getHardenedTLSConfig()
		if defaultALPN != "" {
			tlsConf.NextProtos = []string{defaultALPN}
		}
	}
	if host != "" {
		tlsConf.ServerName = host
	}
	return tlsConf
}

func (u *Upstream) dialQUIC(ctx context.Context, targetAddr string, tlsCfg *tls.Config, qCfg *quic.Config) (*quic.Conn, error) {
	var cfgCopy quic.Config
	if qCfg != nil {
		cfgCopy = *qCfg
	}
	if isNo0RTTCtx(ctx) || (u != nil && u.no0RTT.Load()) {
		cfgCopy.Allow0RTT = false
		return quic.DialAddr(ctx, targetAddr, tlsCfg, &cfgCopy)
	}
	cfgCopy.Allow0RTT = true
	return quic.DialAddrEarly(ctx, targetAddr, tlsCfg, &cfgCopy)
}

func getSizedBuf(n int) (*[]byte, bool) {
	if n <= 4096 {
		return smallBufPool.Get().(*[]byte), true
	}
	return largeBufPool.Get().(*[]byte), false
}

func putSizedBuf(p *[]byte, small bool) {
	if small {
		smallBufPool.Put(p)
	} else {
		largeBufPool.Put(p)
	}
}

func doqWriteRead(streamCtx context.Context, conn *quic.Conn, packed []byte) (*dns.Msg, error) {
	if len(packed) > 65535 {
		return nil, fmt.Errorf("doq query too large for RFC 9250 length prefix: %d bytes", len(packed))
	}
	stream, err := conn.OpenStreamSync(streamCtx)
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	defer stream.CancelRead(0)

	stopCancel := context.AfterFunc(streamCtx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		_ = stream.SetDeadline(time.Now())
	})
	defer stopCancel()

	deadline, ok := streamCtx.Deadline()
	if !ok {
		deadline = time.Now().Add(streamTimeout)
	}
	_ = stream.SetDeadline(deadline)

	need := 2 + len(packed)
	if need <= 65536 {
		wBufPtr, wSmall := getSizedBuf(need)
		frame := (*wBufPtr)[:need]
		binary.BigEndian.PutUint16(frame[:2], uint16(len(packed)))
		copy(frame[2:], packed)
		_, err = stream.Write(frame)
		putSizedBuf(wBufPtr, wSmall)
	} else {
		frame := make([]byte, need)
		binary.BigEndian.PutUint16(frame[:2], uint16(len(packed)))
		copy(frame[2:], packed)
		_, err = stream.Write(frame)
	}
	if err != nil {
		return nil, fmt.Errorf("write frame: %w", err)
	}
	if err := stream.Close(); err != nil {
		return nil, fmt.Errorf("close write stream: %w", err)
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("read length: %w", err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < minDNSHeaderBytes {
		return nil, fmt.Errorf("doq: short response (%d bytes)", respLen)
	}

	rBufPtr, rSmall := getSizedBuf(respLen)
	respBuf := (*rBufPtr)[:respLen]
	if _, err := io.ReadFull(stream, respBuf); err != nil {
		putSizedBuf(rBufPtr, rSmall)
		return nil, fmt.Errorf("read payload: %w", err)
	}
	resp := new(dns.Msg)
	err = resp.Unpack(respBuf)
	putSizedBuf(rBufPtr, rSmall)
	if err != nil {
		return nil, fmt.Errorf("unpack response: %w", err)
	}
	return resp, nil
}

func newUpstreamCtx() (context.Context, context.CancelFunc) {
	timeout := upstreamTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return context.WithTimeout(context.Background(), timeout)
}

func newProbeQuery(fqdn string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(fqdn, qtype)
	m.RecursionDesired = true
	ensureEDNS0Opt(m, 4096)
	return m
}

func randomizeCase0x20(s string) string {
	hasAlpha := false
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasAlpha = true
			break
		}
	}
	if !hasAlpha {
		return s
	}

	b := []byte(s)
	r := rand.Uint64()
	bitIdx := 0
	for i, c := range b {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			if bitIdx == 64 {
				r = rand.Uint64()
				bitIdx = 0
			}
			if (r>>bitIdx)&1 == 1 {
				b[i] = c &^ 0x20
			} else {
				b[i] = c | 0x20
			}
			bitIdx++
		}
	}
	return string(b)
}

func hasAnyRRSIG(msg *dns.Msg) bool {
	if msg == nil {
		return false
	}
	for _, section := range [3][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if rr != nil && rr.Header().Rrtype == dns.TypeRRSIG {
				return true
			}
		}
	}
	return false
}

func stripEDNS0Cookie(msg *dns.Msg) {
	if msg == nil {
		return
	}
	if opt := msg.IsEdns0(); opt != nil && len(opt.Option) > 0 {
		opt.Option = slices.DeleteFunc(opt.Option, func(o dns.EDNS0) bool {
			_, isCookie := o.(*dns.EDNS0_COOKIE)
			return isCookie
		})
	}
}

func isValidHexString(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if parseHexNibble(s[i]) > 15 {
			return false
		}
	}
	return true
}

func (u *Upstream) validateUpstreamResponse(fwd, resp *dns.Msg, checkID, check0x20, checkCookie bool) error {
	if resp == nil {
		return fmt.Errorf("nil upstream response")
	}
	if !resp.Response {
		return fmt.Errorf("upstream packet has QR=0 (query flag instead of response)")
	}
	if resp.Opcode != fwd.Opcode {
		return fmt.Errorf("upstream opcode mismatch: got %d, want %d", resp.Opcode, fwd.Opcode)
	}
	if checkID && resp.Id != fwd.Id {
		return fmt.Errorf("upstream txid mismatch: got %d, want %d", resp.Id, fwd.Id)
	}
	if len(fwd.Question) == 1 {
		if len(resp.Question) != 1 {
			return fmt.Errorf("upstream question count mismatch: got %d, want 1", len(resp.Question))
		}
		fq, rq := fwd.Question[0], resp.Question[0]
		if rq.Qtype != fq.Qtype || rq.Qclass != fq.Qclass {
			return fmt.Errorf("upstream qtype/qclass mismatch: got %d/%d, want %d/%d", rq.Qtype, rq.Qclass, fq.Qtype, fq.Qclass)
		}
		if check0x20 {
			if rq.Name != fq.Name {
				return fmt.Errorf("upstream 0x20 qname case mismatch: got %q, want %q", rq.Name, fq.Name)
			}
		} else if !strings.EqualFold(rq.Name, fq.Name) {
			return fmt.Errorf("upstream qname mismatch: got %q, want %q", rq.Name, fq.Name)
		}
	}

	effRcode := fullMsgRcode(resp)

	if checkCookie && u != nil && u.DNSCookies && u.clientCookieHex != "" {
		var gotCookie string
		if opt := resp.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if c, ok := o.(*dns.EDNS0_COOKIE); ok {
					gotCookie = strings.ToLower(c.Cookie)
					break
				}
			}
		}

		prevSrv, _ := u.serverCookieHex.Load().(string)
		if gotCookie != "" {
			if !strings.HasPrefix(gotCookie, u.clientCookieHex) {
				return fmt.Errorf("upstream DNS cookie client-prefix mismatch")
			}
			if (len(gotCookie) != 16 && (len(gotCookie) < 32 || len(gotCookie) > 80)) || !isValidHexString(gotCookie) {
				return fmt.Errorf("upstream DNS cookie malformed length or hex (%d chars)", len(gotCookie))
			}
			if effRcode == dns.RcodeBadCookie && len(gotCookie) < 32 {
				return fmt.Errorf("upstream BADCOOKIE missing server cookie")
			}
			if len(gotCookie) >= 32 {
				u.serverCookieHex.Store(gotCookie)
			}
		} else if effRcode == dns.RcodeBadCookie {
			return fmt.Errorf("upstream returned BADCOOKIE without EDNS0 cookie option")
		} else if prevSrv != "" && !resp.Truncated {
			return fmt.Errorf("upstream omitted expected RFC 7873 DNS cookie")
		}
	}

	if u != nil && u.RequireDNSSECAD && !fwd.CheckingDisabled && !resp.Truncated {
		if (effRcode == dns.RcodeSuccess || effRcode == dns.RcodeNameError) && !resp.AuthenticatedData && !hasAnyRRSIG(resp) {
			return fmt.Errorf("upstream response failed require_dnssec_ad check (AD=0 and no RRSIG present)")
		}
	}
	return nil
}

func ensureEDNS0Opt(msg *dns.Msg, udpSize uint16) *dns.OPT {
	if opt := msg.IsEdns0(); opt != nil {
		return opt
	}
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: dns.ClassINET}}
	opt.SetUDPSize(udpSize)
	msg.Extra = append(msg.Extra, opt)
	return opt
}

func appendECSSubnet(opt *dns.OPT, addr netip.Addr, bits int, scope uint8) {
	addr = addr.Unmap()
	var family uint16 = 1
	maxBits := 32
	if addr.Is6() {
		family, maxBits = 2, 128
	} else if !addr.Is4() {
		return
	}
	bits = min(max(bits, 0), maxBits)
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return
	}
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        family,
		SourceNetmask: uint8(bits),
		SourceScope:   scope,
		Address:       prefix.Masked().Addr().AsSlice(),
	})
}

func injectPassedECS(req *dns.Msg, ecsAddr netip.Addr, ecsPrefix netip.Prefix) {
	if req == nil || !ecsAddr.IsValid() {
		return
	}
	unmapped := ecsAddr.Unmap()
	bits := 128
	if unmapped.Is4() {
		bits = 32
	}
	if ecsPrefix.IsValid() && ecsPrefix.Addr().Is4() == unmapped.Is4() {
		bits = ecsPrefix.Bits()
	}
	appendECSSubnet(ensureEDNS0Opt(req, 4096), unmapped, bits, 255)
}

func prepareForwardQuery(req *dns.Msg, encrypted bool, u *Upstream, clientAddr netip.Addr) *dns.Msg {
	var txid uint16
	if u == nil || u.Proto == "udp" || u.Proto == "tcp" || u.Proto == "dot" {
		txid = dns.Id()
	}

	fwd := &dns.Msg{
		MsgHdr: dns.MsgHdr{
			Id:               txid,
			RecursionDesired: req.RecursionDesired,
			CheckingDisabled: req.CheckingDisabled,
		},
		Question: slices.Clone(req.Question),
	}

	if !encrypted && u != nil && u.DNS0x20 && len(fwd.Question) > 0 {
		fwd.Question[0].Name = randomizeCase0x20(fwd.Question[0].Name)
	}

	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: dns.ClassINET}}
	opt.SetUDPSize(4096)

	var clientECS *dns.EDNS0_SUBNET
	if clientOpt := req.IsEdns0(); clientOpt != nil {
		if clientOpt.Do() {
			opt.SetDo()
		}
		for _, o := range clientOpt.Option {
			if ecs, ok := o.(*dns.EDNS0_SUBNET); ok {
				clientECS = ecs
				break
			}
		}
	}
	if u != nil && u.RequireDNSSECAD {
		opt.SetDo()
	}

	if !encrypted && u != nil && u.DNSCookies && u.Proto == "udp" && u.clientCookieHex != "" {
		cookieVal := u.clientCookieHex
		if srvCookie, ok := u.serverCookieHex.Load().(string); ok && len(srvCookie) >= 32 {
			cookieVal = srvCookie
		}
		opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{
			Code:   dns.EDNS0COOKIE,
			Cookie: cookieVal,
		})
	}

	action := "remove"
	if u != nil && u.ECSAction != "" {
		action = u.ECSAction
	}

	if action == "pass" && clientECS != nil && (isTrustedProxy(clientAddr) || clientECS.SourceScope == 255) {
		if addr, ok := netip.AddrFromSlice(clientECS.Address); ok {
			appendECSSubnet(opt, addr, int(clientECS.SourceNetmask), 0)
		}
	} else if action == "add" && clientAddr.IsValid() && u != nil {
		mask := u.ECSV6Mask
		if clientAddr.Is4() {
			mask = u.ECSV4Mask
		}
		appendECSSubnet(opt, clientAddr, mask, 0)
	}

	fwd.Extra = []dns.RR{opt}
	if !encrypted {
		return fwd
	}

	padLen := (128 - ((fwd.Len() + 4) % 128)) % 128
	opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, padLen)})
	return fwd
}

func formatUpstreamLog(proto, displayURL, dialAddr string) string {
	displayURL = strings.TrimPrefix(displayURL, "https://")
	if dialAddr == "" || displayURL == dialAddr {
		return proto + "://" + displayURL
	}
	if displayURL+":53" == dialAddr || displayURL+":853" == dialAddr || displayURL+":443" == dialAddr {
		return proto + "://" + dialAddr
	}
	return fmt.Sprintf("%s://%s (%s)", proto, displayURL, dialAddr)
}

func getUpstreamURL(up *Upstream, clientName string) string {
	url := up.RawURL
	if up.hasClientNameTemplate {
		url = substituteClientName(url, clientName)
	}
	url = strings.TrimPrefix(url, "https://")

	proto := up.Proto
	if proto == "doh" && cfg.Server.UpgradeDoH3 && up.h3Upgraded.Load() && !up.dohSticky.Load() {
		proto = "doh3"
	} else if proto == "doh3" && up.dohSticky.Load() {
		proto = "doh"
	}
	if up.isECHActive() {
		proto += "+ECH"
	}
	return proto + "://" + url
}

func defaultPortForProto(proto string) string {
	switch proto {
	case "udp", "tcp":
		return "53"
	case "dot", "doq":
		return "853"
	case "doh", "doh3":
		return "443"
	default:
		return ""
	}
}

func parseHostPort(rawURL, proto string) (host, port string) {
	clean := rawURL
	if idx := strings.Index(clean, "://"); idx >= 0 {
		clean = clean[idx+3:]
	}
	clean, _, _ = strings.Cut(clean, "/")

	h, p, err := net.SplitHostPort(clean)
	if err != nil {
		return clean, defaultPortForProto(proto)
	}
	return h, p
}

func InitUpstreamSweeper() {
	startTicker(30*time.Second, SweepUpstreamConns)
}

func (u *Upstream) sweepIdleConns(now time.Time, connsToClose *[]*dns.Conn, doqToClose *[]*doqConnEntry) {
	if u == nil {
		return
	}
	u.streamMu.Lock()
	for addr, conns := range u.streamConns {
		active := conns[:0]
		for _, entry := range conns {
			if now.Sub(entry.idleAt) > streamIdleMax {
				*connsToClose = append(*connsToClose, entry.conn)
			} else {
				active = append(active, entry)
			}
		}
		clear(conns[len(active):])
		if len(active) == 0 {
			delete(u.streamConns, addr)
		} else {
			u.streamConns[addr] = active
		}
	}
	u.streamMu.Unlock()

	u.doqMu.Lock()
	for key, entry := range u.doqConns {
		if now.Sub(entry.idleAt) > doqIdleMax {
			*doqToClose = append(*doqToClose, entry)
			delete(u.doqConns, key)
		}
	}
	u.doqMu.Unlock()

	for _, cl := range [4]*http.Client{u.h2Client, u.h2ClientNoECH, u.h3Client, u.h3ClientNoECH} {
		if cl != nil {
			cl.CloseIdleConnections()
		}
	}
}

func SweepUpstreamConns() {
	var connsToClose []*dns.Conn
	var doqToClose []*doqConnEntry
	now := time.Now()

	for _, group := range routeUpstreams {
		for _, u := range group.Servers {
			u.sweepIdleConns(now, &connsToClose, &doqToClose)
		}
	}
	for _, u := range globalBootstrapServers {
		u.sweepIdleConns(now, &connsToClose, &doqToClose)
	}

	for _, c := range connsToClose {
		_ = c.Close()
	}
	for _, entry := range doqToClose {
		_ = entry.conn.CloseWithError(0, "idle sweeper")
	}
}
