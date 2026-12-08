/*
File:    idn_homograph.go
Version: 1.15.0
Last Updated: 03-Dec-2026 10:57 CET
Description:
  IDN Homograph, Punycode/ACE, Mixed-Script, and Confusable Skeleton detection
  engine for sdproxy.

Changes:
  1.15.0 - [SECURITY/FIX] Fixed `appendConfusableSkeleton` folding `'i'` to `'l'`
           prior to `cl -> d` (which corrupted `"ci"` brands like `cisco.com` and
           `citibank.com` into `"dsco"` and `"dtlbank"`, causing false positives
           on `dsco.com` / `dtibank.com`), and fixed `AnalyzeIDNHomograph`
           setting `scanEnd = 0` on direct 2-label domains under `wildcardTLDs`
           (e.g., `paypa1.uk`, `xn--pypal-4ve.uk`, `g00gle.au`).
  1.14.0 - [PERF/DEDUP] Eliminated two `"." + eTLD` heap string allocations per
           query via `hasDotSuffix`, skipped per-label Punycode and `>= 0x80`
           byte scans when `!isIDN`, unified ASCII skeleton folding via
           `appendASCIISkeletonByte`, and deduplicated `confusableRuneMap`.
  1.13.0 - [PERF/CLEANUP] Stack-backed `appendConfusableSkeleton`, normalized
           `AnalyzeIDNHomograph` via `lowerTrimDot`, and removed unreachable
           post-loop duplicate SLD skeleton checks.
  1.12.0 - [OPTIMIZE/DEDUP] Wired `inDomainSet` in `isIDNExempt`, `boolOr` in
           `InitIDNHomograph`, and `slices.Contains` in `isAllowedSLD`.
  1.11.0 - [OPTIMIZE/DEDUP] Unified `InitIDNHomograph`, `applyIDNHomographVerdict`,
           and `enforceIDNHomographCheck` onto shared `queryCtx` helpers.
  1.10.0 - [SECURITY/FIX] Closed forged-ASCII Punycode bypass via `decodeStrictPunycode`
           and validated Punycode/mixed-script across all labels.
  1.9.0  - [SECURITY/FIX] Removed blanket `isCanonicalApex` exemption on non-SLD labels.
  1.8.1  - [FIX] Restored rune literal `'ģ'` and exempted canonical brand SLDs.
  1.8.0  - [SECURITY/FIX] Tightened non-SLD subdomain label checks.
  1.7.0  - [SECURITY/FIX] Tracked canonical and unhyphenated SLD variants in `allowedSLDs`.
*/

package main

import (
	"cmp"
	"log"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

type scriptMask uint16

const (
	scriptNone       scriptMask = 0
	scriptLatin      scriptMask = 1 << 0
	scriptCyrillic   scriptMask = 1 << 1
	scriptGreek      scriptMask = 1 << 2
	scriptArabic     scriptMask = 1 << 3
	scriptHebrew     scriptMask = 1 << 4
	scriptHan        scriptMask = 1 << 5
	scriptHiragana   scriptMask = 1 << 6
	scriptKatakana   scriptMask = 1 << 7
	scriptHangul     scriptMask = 1 << 8
	scriptDevanagari scriptMask = 1 << 9
	scriptThai       scriptMask = 1 << 10
	scriptArmenian   scriptMask = 1 << 11
	scriptGeorgian   scriptMask = 1 << 12
	scriptOther      scriptMask = 1 << 15

	scriptJapaneseMask = scriptHan | scriptHiragana | scriptKatakana
	scriptKoreanMask   = scriptHan | scriptHangul
)

type protectedBrand struct {
	canonicalSLD    string
	unhyphenatedSLD string
	canonicalDomain string
	allowedSLDs     []string
}

func (b protectedBrand) isAllowedSLD(s string) bool {
	return s == b.canonicalSLD || s == b.unhyphenatedSLD || slices.Contains(b.allowedSLDs, s)
}

var (
	idnAction          string
	idnActionCode      int
	idnBlockAll        bool
	idnMixedScript     bool
	idnASCIILookalikes bool

	idnProtectedSkeletons = make(map[string]protectedBrand)
	idnProtectedDomains   = make(map[string]bool)
	idnProtectedSLDs      = make(map[string]string)
	idnExemptDomains      = make(map[string]bool)
)

var wildcardRegistrySLDs = map[string]struct{}{
	"ac": {}, "alt": {}, "asn": {}, "co": {}, "com": {}, "edu": {},
	"geek": {}, "gen": {}, "gov": {}, "govt": {}, "id": {}, "kiwi": {},
	"ltd": {}, "maori": {}, "me": {}, "mil": {}, "mod": {}, "net": {},
	"nhs": {}, "nic": {}, "org": {}, "parliament": {}, "plc": {},
	"police": {}, "sch": {}, "school": {},
}

var defaultProtectedDomains = []string{
	"abnamro.nl", "adyen.com", "americanexpress.com", "asn.nl", "bankofamerica.com",
	"barclays.co.uk", "barclays.com", "bnpparibas.com", "bunq.com", "capitalone.com",
	"chase.com", "citibank.com", "citi.com", "commerzbank.de", "credit-agricole.fr",
	"deutsche-bank.de", "discover.com", "fidelity.com", "hsbc.co.uk", "hsbc.com",
	"ing.com", "ing.nl", "intesa.it", "jpmorgan.com", "klarna.com",
	"knab.nl", "lloydsbank.com", "mastercard.com", "monzo.com", "morganstanley.com",
	"n26.com", "natwest.com", "paypal.com", "rabobank.nl", "revolut.com",
	"royalbank.com", "santander.com", "schwab.com", "snsbank.nl", "societegenerale.fr",
	"sparkasse.de", "stripe.com", "triodos.nl", "ubs.com", "unicredit.eu",
	"vanguard.com", "venmo.com", "visa.com", "wellsfargo.com", "wise.com",
	"binance.com", "bitfinex.com", "bitstamp.net", "blockchain.com", "bybit.com",
	"coinbase.com", "coingecko.com", "coinmarketcap.com", "crypto.com", "etherscan.io",
	"gemini.com", "kraken.com", "kucoin.com", "ledger.com", "metamask.io",
	"okx.com", "opensea.io", "phantom.app", "trezor.io", "trustwallet.com", "uniswap.org",
	"1password.com", "auth0.com", "bitwarden.com", "box.com", "cisco.com",
	"crowdstrike.com", "dashlane.com", "digitalocean.com", "discord.com", "docusign.com",
	"duo.com", "fortinet.com", "gitlab.com", "gmx.com", "gmx.de",
	"godaddy.com", "hetzner.com", "keepersecurity.com", "lastpass.com", "linode.com",
	"mailchimp.com", "namecheap.com", "nordpass.com", "nordvpn.com", "notion.so",
	"okta.com", "onedrive.com", "outlook.com", "ovh.com", "paloaltonetworks.com",
	"postnl.nl", "proton.me", "protonmail.com", "sendgrid.com", "shopify.com",
	"signal.org", "snowflake.com", "squarespace.com", "teamviewer.com", "twilio.com",
	"vercel.com", "vultr.com", "web.de", "webflow.com", "zendesk.com", "zoho.com",
	"belastingdienst.nl", "digid.nl", "gov.uk", "irs.gov", "mijnoverheid.nl",
	"overheid.nl", "rijksoverheid.nl", "usps.com",
}

// Lowercase confusables plus uppercase Greek forms whose visual glyph differs from lowercase.
// Dotted/short-stem 'i' lookalikes map to 'i' initially so 'cl' -> 'd' only folds tall-stem 'l'/'1'.
var confusableRuneMap = map[rune]string{
	'а': "a", 'ă': "a", 'ä': "a", 'á': "a", 'à': "a", 'â': "a", 'ã': "a", 'å': "a",
	'ā': "a", 'ą': "a", 'ɑ': "a", 'α': "a", 'ạ': "a", 'ả': "a", 'ấ': "a", 'ầ': "a",
	'ẩ': "a", 'ẫ': "a", 'ậ': "a", 'ắ': "a", 'ằ': "a", 'ẳ': "a", 'ẵ': "a", 'ặ': "a",
	'б': "b", 'в': "b", 'β': "b", 'ь': "b", 'ъ': "b", 'ɓ': "b", 'ß': "ss",
	'с': "c", 'ϲ': "c", 'ç': "c", 'ć': "c", 'č': "c", 'ĉ': "c", 'ċ': "c",
	'ԁ': "d", 'ď': "d", 'đ': "d", 'ð': "d", 'ḍ': "d",
	'е': "e", 'ё': "e", 'є': "e", 'ҽ': "e", 'é': "e", 'è': "e", 'ê': "e", 'ë': "e",
	'ē': "e", 'ĕ': "e", 'ė': "e", 'ę': "e", 'ě': "e", 'ε': "e", 'ẹ': "e", 'ẻ': "e",
	'ẽ': "e", 'ế': "e", 'ề': "e", 'ể': "e", 'ễ': "e", 'ệ': "e",
	'ғ': "f", 'ƒ': "f",
	'ɡ': "g", 'ǵ': "g", 'ğ': "g", 'ġ': "g", 'ģ': "g", 'ĝ': "g",
	'һ': "h", 'н': "h", 'Η': "h", 'ĥ': "h", 'ħ': "h",
	'і': "i", 'ї': "i", 'ι': "i", 'í': "i", 'ì': "i", 'î': "i",
	'ï': "i", 'ī': "i", 'ĭ': "i", 'į': "i", 'ı': "i", 'İ': "i", 'ị': "i", 'ỉ': "i", 'ĩ': "i",
	'ӏ': "l", 'Ӏ': "l",
	'ј': "j", 'ĵ': "j",
	'к': "k", 'κ': "k", 'ķ': "k", 'ĸ': "k", 'ќ': "k",
	'ⅼ': "l", 'ĺ': "l", 'ļ': "l", 'ľ': "l", 'ł': "l",
	'м': "m", 'μ': "m",
	'п': "n", 'η': "n", 'Ν': "n", 'ń': "n", 'ņ': "n", 'ň': "n", 'ñ': "n",
	'о': "o", 'ӧ': "o", 'ө': "o", 'ο': "o", 'Ω': "o", 'ó': "o", 'ò': "o", 'ô': "o",
	'ö': "o", 'õ': "o", 'ø': "o", 'ō': "o", 'ŏ': "o", 'ő': "o", 'ọ': "o", 'ỏ': "o",
	'ố': "o", 'ồ': "o", 'ổ': "o", 'ỗ': "o", 'ộ': "o", 'ớ': "o", 'ờ': "o", 'ở': "o",
	'ỡ': "o", 'ợ': "o", 'ơ': "o",
	'р': "p", 'ρ': "p",
	'ԛ': "q",
	'ŕ': "r", 'ŗ': "r", 'ř': "r", 'г': "r",
	'ѕ': "s", 'ś': "s", 'ŝ': "s", 'ş': "s", 'š': "s", 'ș': "s",
	'т': "t", 'τ': "t", 'ţ': "t", 'ť': "t", 'ŧ': "t", 'ț': "t",
	'υ': "u", 'ц': "u", 'ú': "u", 'ù': "u", 'û': "u", 'ü': "u", 'ũ': "u", 'ū': "u",
	'ŭ': "u", 'ů': "u", 'ű': "u", 'ų': "u", 'ụ': "u", 'ủ': "u", 'ứ': "u", 'ừ': "u",
	'ử': "u", 'ữ': "u", 'ự': "u", 'ư': "u",
	'ѵ': "v", 'ν': "v",
	'ԝ': "w", 'ω': "w", 'ŵ': "w", 'ш': "w", 'щ': "w",
	'х': "x", 'χ': "x",
	'у': "y", 'ү': "y", 'Υ': "y", 'γ': "y", 'ý': "y", 'ÿ': "y", 'ŷ': "y",
	'ź': "z", 'ż': "z", 'ž': "z", 'ζ': "z",
}

func decodeStrictPunycode(label string) (string, bool) {
	if len(label) <= 4 || !strings.HasPrefix(label, "xn--") {
		return "", false
	}
	uLabel, err := idna.ToUnicode(label)
	if err != nil || uLabel == "" || uLabel == label {
		return "", false
	}
	hasNonASCII := false
	for i := 0; i < len(uLabel); i++ {
		if uLabel[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return "", false
	}
	decoded := strings.ToLower(uLabel)
	reEnc, err := idna.ToASCII(decoded)
	if err != nil || !strings.EqualFold(reEnc, label) {
		return "", false
	}
	return decoded, true
}

func InitIDNHomograph() {
	var ok bool
	ok, idnAction, idnActionCode = parseFeatureAction(cfg.Server.IDNHomograph.Action, "IDN-HOMOGRAPH", "server.idn_homograph.action", true)
	if !ok {
		hasIDNHomograph = false
		return
	}

	idnBlockAll = cfg.Server.IDNHomograph.BlockAllIDN
	idnMixedScript = boolOr(cfg.Server.IDNHomograph.MixedScript, true)
	idnASCIILookalikes = boolOr(cfg.Server.IDNHomograph.ASCIILookalikes, true)

	buildProtectedBrandTables(cfg.Server.IDNHomograph.Protect, cfg.Server.IDNHomograph.Exempt)
	hasIDNHomograph = true

	if logSystem {
		log.Printf("[IDN-HOMOGRAPH] Active (Action: %s, BlockAllIDN: %v, MixedScript: %v, ASCIILookalikes: %v, ProtectedSkeletons: %d, UserProtected: %d, Exempt: %d)",
			idnAction, idnBlockAll, idnMixedScript, idnASCIILookalikes,
			len(idnProtectedSkeletons), len(cfg.Server.IDNHomograph.Protect), len(idnExemptDomains))
	}
}

func runeScript(r rune) scriptMask {
	if r <= 0x7F {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return scriptLatin
		}
		return scriptNone
	}
	switch {
	case unicode.Is(unicode.Latin, r):
		return scriptLatin
	case unicode.Is(unicode.Cyrillic, r):
		return scriptCyrillic
	case unicode.Is(unicode.Greek, r):
		return scriptGreek
	case unicode.Is(unicode.Arabic, r):
		return scriptArabic
	case unicode.Is(unicode.Hebrew, r):
		return scriptHebrew
	case unicode.Is(unicode.Han, r):
		return scriptHan
	case unicode.Is(unicode.Hiragana, r):
		return scriptHiragana
	case unicode.Is(unicode.Katakana, r):
		return scriptKatakana
	case unicode.Is(unicode.Hangul, r):
		return scriptHangul
	case unicode.Is(unicode.Devanagari, r):
		return scriptDevanagari
	case unicode.Is(unicode.Thai, r):
		return scriptThai
	case unicode.Is(unicode.Armenian, r):
		return scriptArmenian
	case unicode.Is(unicode.Georgian, r):
		return scriptGeorgian
	case unicode.Is(unicode.Mn, r), unicode.Is(unicode.Mc, r), unicode.Is(unicode.Me, r):
		return scriptOther
	default:
		if unicode.IsLetter(r) {
			return scriptOther
		}
		return scriptNone
	}
}

func isMixedScriptMask(m scriptMask) bool {
	if m == scriptNone {
		return false
	}
	if m&scriptOther != 0 {
		return true
	}
	return !(m&(m-1) == 0 || m&^scriptJapaneseMask == 0 || m&^scriptKoreanMask == 0)
}

// appendASCIISkeletonPreByte normalizes ASCII characters while keeping 'i' distinct
// from tall-stem 'l'/'1' until 'cl' -> 'd' digraph folding has run.
func appendASCIISkeletonPreByte(dst []byte, b byte) []byte {
	if b == '-' {
		return dst
	}
	if b >= 'A' && b <= 'Z' {
		b += 32
	}
	switch b {
	case '0':
		return append(dst, 'o')
	case '1':
		return append(dst, 'l')
	default:
		return append(dst, b)
	}
}

func appendConfusableSkeleton(dst []byte, label string) []byte {
	start := len(dst)
	for i := 0; i < len(label); {
		b := label[i]
		if b < 0x80 {
			i++
			dst = appendASCIISkeletonPreByte(dst, b)
			continue
		}

		r, width := utf8.DecodeRuneInString(label[i:])
		i += width
		if r >= 0xFF01 && r <= 0xFF5E {
			dst = appendASCIISkeletonPreByte(dst, byte(r-0xFEE0))
			continue
		}
		if mapped, ok := confusableRuneMap[r]; ok {
			dst = append(dst, mapped...)
			continue
		}
		lr := unicode.ToLower(r)
		if lr < 0x80 {
			dst = appendASCIISkeletonPreByte(dst, byte(lr))
			continue
		}
		if mapped, ok := confusableRuneMap[lr]; ok {
			dst = append(dst, mapped...)
			continue
		}
		dst = utf8.AppendRune(dst, lr)
	}

	w := start
	for i := start; i < len(dst); i++ {
		if i+1 < len(dst) {
			switch {
			case dst[i] == 'r' && dst[i+1] == 'n':
				dst[w] = 'm'
				w++
				i++
				continue
			case dst[i] == 'v' && dst[i+1] == 'v':
				dst[w] = 'w'
				w++
				i++
				continue
			case dst[i] == 'c' && dst[i+1] == 'l':
				dst[w] = 'd'
				w++
				i++
				continue
			}
		}
		if dst[i] == 'i' {
			dst[w] = 'l'
		} else {
			dst[w] = dst[i]
		}
		w++
	}
	return dst[:w]
}

func computeConfusableSkeleton(label string) string {
	if label == "" {
		return ""
	}
	var buf [256]byte
	return string(appendConfusableSkeleton(buf[:0], label))
}

func registerProtectedDomain(raw string, skeletons map[string]protectedBrand, domains map[string]bool, slds map[string]string) {
	for _, part := range strings.Split(raw, ",") {
		clean := strings.TrimPrefix(lowerTrimDot(strings.TrimSpace(part)), "*.")
		if clean == "" {
			continue
		}

		apex, eTLD := extractETLDPlusOne(clean)
		apex = cmp.Or(apex, clean)

		sld := apex
		if eTLD != "" && hasDotSuffix(apex, eTLD) {
			sld = apex[:len(apex)-len(eTLD)-1]
		} else if dot := strings.IndexByte(apex, '.'); dot > 0 {
			sld = apex[:dot]
		}

		if strings.HasPrefix(sld, "xn--") {
			if dec, ok := decodeStrictPunycode(sld); ok {
				sld = dec
			}
		}
		if len(sld) < 4 {
			continue
		}

		domains[clean] = true
		domains[apex] = true
		if _, exists := slds[sld]; !exists {
			slds[sld] = apex
		}

		unhyphenated := strings.ReplaceAll(sld, "-", "")
		skel := computeConfusableSkeleton(sld)
		if skel == "" {
			continue
		}
		if existing, exists := skeletons[skel]; !exists {
			allowed := []string{sld}
			if unhyphenated != sld {
				allowed = append(allowed, unhyphenated)
			}
			skeletons[skel] = protectedBrand{
				canonicalSLD:    sld,
				unhyphenatedSLD: unhyphenated,
				canonicalDomain: apex,
				allowedSLDs:     allowed,
			}
		} else {
			if !existing.isAllowedSLD(sld) {
				existing.allowedSLDs = append(existing.allowedSLDs, sld)
			}
			if unhyphenated != sld && !existing.isAllowedSLD(unhyphenated) {
				existing.allowedSLDs = append(existing.allowedSLDs, unhyphenated)
			}
			if strings.Contains(existing.canonicalSLD, "-") && !strings.Contains(sld, "-") {
				existing.canonicalSLD = sld
				existing.unhyphenatedSLD = unhyphenated
				existing.canonicalDomain = apex
			}
			skeletons[skel] = existing
		}
	}
}

func buildProtectedBrandTables(userDomains, exemptList []string) {
	skeletons := make(map[string]protectedBrand, 512)
	domains := make(map[string]bool, 512)
	slds := make(map[string]string, 512)
	exempt := make(map[string]bool, len(exemptList))

	for _, ex := range exemptList {
		for _, tok := range strings.Split(ex, ",") {
			if c := strings.TrimPrefix(lowerTrimDot(strings.TrimSpace(tok)), "*."); c != "" {
				exempt[c] = true
			}
		}
	}

	for _, d := range userDomains {
		registerProtectedDomain(d, skeletons, domains, slds)
	}
	for d := range vendorMap {
		registerProtectedDomain(d, skeletons, domains, slds)
	}
	for _, d := range dgaSafeDomains {
		registerProtectedDomain(d, skeletons, domains, slds)
	}
	for _, d := range defaultProtectedDomains {
		registerProtectedDomain(d, skeletons, domains, slds)
	}

	idnProtectedSkeletons = skeletons
	idnProtectedDomains = domains
	idnProtectedSLDs = slds
	idnExemptDomains = exempt
}

func isIDNExempt(qname string) bool {
	return inDomainSet(qname, idnExemptDomains)
}

func hasIDNOrNonASCII(qname string) (hasPunycode, hasNonASCII bool) {
	n := len(qname)
	labelStart := true
	for i := 0; i < n; i++ {
		c := qname[i]
		if c >= 0x80 {
			hasNonASCII = true
		}
		if labelStart {
			if i+4 <= n && c == 'x' && qname[i+1] == 'n' && qname[i+2] == '-' && qname[i+3] == '-' {
				hasPunycode = true
			}
			labelStart = false
		}
		if c == '.' {
			labelStart = true
		}
	}
	return
}

func AnalyzeIDNHomograph(qname string) (bool, string) {
	if !hasIDNHomograph {
		return false, ""
	}
	qname = lowerTrimDot(qname)
	if qname == "" ||
		strings.HasSuffix(qname, ".arpa") || strings.HasSuffix(qname, ".local") || strings.HasSuffix(qname, ".localhost") ||
		(ddrHostnames != nil && ddrHostnames[qname]) || isIDNExempt(qname) {
		return false, ""
	}

	hasPunycode, hasNonASCII := hasIDNOrNonASCII(qname)
	isIDN := hasPunycode || hasNonASCII
	if !isIDN && !idnASCIILookalikes {
		return false, ""
	}
	if isIDN && idnBlockAll {
		if hasPunycode {
			return true, "IDN Blocked (Punycode/ACE: " + qname + ")"
		}
		return true, "IDN Blocked (Non-ASCII: " + qname + ")"
	}

	apex, eTLD := extractETLDPlusOne(qname)
	scanEnd := len(qname)
	if eTLD != "" && hasDotSuffix(qname, eTLD) {
		scanEnd = len(qname) - len(eTLD) - 1
	} else if apex == eTLD {
		scanEnd = 0
		if dot := strings.IndexByte(qname, '.'); dot > 0 && strings.IndexByte(qname[dot+1:], '.') < 0 {
			if _, isKnown := knownETLDs[qname]; !isKnown {
				if _, isRegSLD := wildcardRegistrySLDs[qname[:dot]]; !isRegSLD {
					scanEnd = dot
				}
			}
		}
	}

	var skelBuf [256]byte

	for pos := 0; pos < len(qname); {
		var label string
		var nextPos int
		if dot := strings.IndexByte(qname[pos:], '.'); dot >= 0 {
			label = qname[pos : pos+dot]
			nextPos = pos + dot + 1
		} else {
			label = qname[pos:]
			nextPos = len(qname)
		}

		inETLD := pos >= scanEnd
		isSLD := !inETLD && (pos+len(label) == scanEnd)
		pos = nextPos
		if label == "" {
			continue
		}

		var isLabelACE, hasLabelNonASCII bool
		if isIDN {
			isLabelACE = len(label) >= 4 && strings.HasPrefix(label, "xn--")
			if hasNonASCII {
				for i := 0; i < len(label); i++ {
					if label[i] >= 0x80 {
						hasLabelNonASCII = true
						break
					}
				}
			}
		}

		if isLabelACE || hasLabelNonASCII {
			var decoded string
			if isLabelACE {
				if len(label) == 4 {
					return true, "IDN Malformed Empty Punycode (" + label + ")"
				}
				uLabel, ok := decodeStrictPunycode(label)
				if !ok {
					return true, "IDN Malformed Punycode (" + label + ")"
				}
				decoded = uLabel
			} else {
				decoded = strings.ToLower(label)
			}

			var mask scriptMask
			for _, r := range decoded {
				mask |= runeScript(r)
			}
			if idnMixedScript && isMixedScriptMask(mask) {
				return true, "IDN Mixed-Script Attack (" + label + " -> " + decoded + ")"
			}
			if !inETLD {
				skel := appendConfusableSkeleton(skelBuf[:0], decoded)
				if brand, ok := idnProtectedSkeletons[string(skel)]; ok && !brand.isAllowedSLD(decoded) {
					return true, "IDN Homograph Impersonation (" + label + " [" + decoded + "] impersonates " + brand.canonicalDomain + ")"
				}
			}
		} else if !inETLD && idnASCIILookalikes && len(label) >= 4 {
			if isSLD && (idnProtectedSLDs[label] != "" || idnProtectedDomains[apex] || idnProtectedDomains[qname]) {
				continue
			}
			skel := appendConfusableSkeleton(skelBuf[:0], label)
			if brand, ok := idnProtectedSkeletons[string(skel)]; ok && !brand.isAllowedSLD(label) {
				return true, "Homograph Lookalike Impersonation (" + label + " in " + qname + " impersonates " + brand.canonicalDomain + ")"
			}
		}
	}

	return false, ""
}

func (qc *queryCtx) applyIDNHomographVerdict(reason string, cacheHit bool) bool {
	return qc.applyFeatureVerdict(
		idnAction,
		idnActionCode,
		reason,
		"IDN HOMOGRAPH (LOG ONLY): "+reason,
		"IDN HOMOGRAPH DETECTION (LOG ONLY) ("+reason+")",
		"IDN HOMOGRAPH BLOCK",
		"IDN HOMOGRAPH DROP",
		reason,
		cacheHit,
		true,
	)
}

func (qc *queryCtx) enforceIDNHomographCheck() bool {
	if !hasIDNHomograph || qc.bypassPolicies || qc.bypassGlobal {
		return false
	}
	return qc.checkBothQNames(func(cand string) bool {
		violated, reason := AnalyzeIDNHomograph(cand)
		return violated && qc.applyIDNHomographVerdict(reason, false)
	})
}
