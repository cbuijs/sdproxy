/*
File:    dga.go
Version: 1.17.0
Last Updated: 02-Dec-2026 15:52 CET
Description:
  Zero-allocation Logistic Regression classifier for Domain Generation
  Algorithm (DGA) detection.

Changes:
  1.17.0 - [PERF/CLEANUP] Folded `trailingDigits` computation into the single
           forward character scan (eliminating the second reverse pass),
           simplified `getLog2` bounds check, and streamlined `isVerifiedAWSDNS`
           with `strings.CutPrefix`.
  1.16.0 - [PERF] Shrunk stack frequency table to `[256]uint16` and indexed
           distinct bytes so Shannon entropy iterates only over observed chars.
  1.15.0 - [OPTIMIZE/CLEANUP] Delegated `isDGASafeDomain` to shared `inDomainSet`
           and removed unused `consonants` counter.
  1.14.0 - [SECURITY/FIX] Replaced substring bypass with strict `isVerifiedAWSDNS`
           and indexed `dgaSafeDomains` in O(1) map.
  1.13.0 - [UPDATE] Added messengers and LinkedIn to safe domains.
  1.12.0 - [SECURITY/FIX] Tuned regression weights for dictionary DGAs.
  1.11.0 - [PERF] Added boundary check on safe domain matching.
  1.10.0 - [PERF] Precomputed `log2Table` lookup array for Shannon entropy.
  1.9.0  - [PERF] Simplified Shannon entropy formulation.
  1.8.0  - [SECURITY/FIX] Closed ML inference evasion vector.
*/

package main

import (
	"math"
	"strings"
)

var dgaSafeDomains = []string{
	"amazonaws.com", "cloudfront.net",
	"apple.com", "icloud.com", "mac.com", "mzstatic.com",
	"akamai.net", "akamaiedge.net", "akamaized.net", "cdn77.org",
	"cloudflare.com", "cloudflare.net", "edgekey.net", "fastly.net",
	"github.com", "githubusercontent.com",
	"adguard-dns.com", "cloudflare-dns.com", "dns.google", "dns.quad9.net", "nextdns.io", "opendns.com",
	"googleapis.com", "googlevideo.com", "gstatic.com",
	"arpa", "local",
	"deezer.com", "dzcdn.net", "fbcdn.net", "licdn.com", "linkedin.com",
	"netflix.com", "nflxext.com", "nflxvideo.net", "scdn.co", "spotify.com", "yahoo.com", "yimg.com",
	"azure.com", "azureedge.net", "microsoft.com", "office.com", "office365.com",
	"skype.com", "trafficmanager.net", "windows.com", "windows.net", "windowsupdate.com",
	"signal.org", "whatsapp.com", "whatsapp.net",
}

var (
	dgaSafeDomainMap map[string]bool
	log2Table        [257]float64
)

func init() {
	for i := 1; i <= 256; i++ {
		log2Table[i] = math.Log2(float64(i))
	}
	dgaSafeDomainMap = make(map[string]bool, len(dgaSafeDomains))
	for _, d := range dgaSafeDomains {
		dgaSafeDomainMap[d] = true
	}
}

func getLog2(n int) float64 {
	if n <= 0 {
		return 0.0
	}
	if n <= 256 {
		return log2Table[n]
	}
	return math.Log2(float64(n))
}

func isVerifiedAWSDNS(fd string) bool {
	var rest string
	switch {
	case strings.HasSuffix(fd, ".org"), strings.HasSuffix(fd, ".com"), strings.HasSuffix(fd, ".net"):
		rest = fd[:len(fd)-4]
	case strings.HasSuffix(fd, ".co.uk"):
		rest = fd[:len(fd)-6]
	default:
		return false
	}

	sld, prefix := rest, ""
	if dot := strings.LastIndexByte(rest, '.'); dot >= 0 {
		prefix, sld = rest[:dot], rest[dot+1:]
	}
	sldNum, ok := strings.CutPrefix(sld, "awsdns-")
	if !ok || len(sldNum) == 0 || len(sldNum) > 4 || !isAllDigits(sldNum) {
		return false
	}
	if prefix == "" {
		return true
	}
	nsNum, ok := strings.CutPrefix(prefix, "ns-")
	return ok && len(nsNum) > 0 && len(nsNum) <= 6 && isAllDigits(nsNum)
}

func isDGASafeDomain(fd string) bool {
	return inDomainSet(fd, dgaSafeDomainMap)
}

func AnalyzeDGA(fullDomain, domainCore string) float64 {
	length := len(domainCore)
	if length < 6 || length > 65535 {
		return 0.0
	}

	if fd := lowerTrimDot(fullDomain); fd != "" {
		if isDGASafeDomain(fd) || isVerifiedAWSDNS(fd) {
			return 0.0
		}
	}

	var freqs [256]uint16
	var seenChars [256]byte
	var uniqueCount, vowels, digits, trailingDigits, maxConsonants, currConsonants, effectiveLength int

	for i := 0; i < length; i++ {
		c := domainCore[i]
		if c == '.' {
			continue
		}
		effectiveLength++
		if freqs[c] == 0 {
			seenChars[uniqueCount] = c
			uniqueCount++
		}
		freqs[c]++

		switch {
		case c >= '0' && c <= '9':
			digits++
			trailingDigits++
			currConsonants = 0
		case c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' || c == 'y':
			vowels++
			trailingDigits = 0
			currConsonants = 0
		case c >= 'a' && c <= 'z':
			trailingDigits = 0
			currConsonants++
			maxConsonants = max(maxConsonants, currConsonants)
		default:
			trailingDigits = 0
			currConsonants = 0
		}
	}

	if effectiveLength == 0 {
		return 0.0
	}

	var sumFLogF float64
	for i := 0; i < uniqueCount; i++ {
		f := int(freqs[seenChars[i]])
		sumFLogF += float64(f) * getLog2(f)
	}
	fLength := float64(effectiveLength)
	entropy := max(getLog2(effectiveLength)-(sumFLogF/fLength), 0)

	z := -8.0 +
		entropy*1.2 +
		fLength*0.02 +
		math.Abs(float64(vowels)/fLength-0.3)*4.0 +
		(float64(digits)/fLength)*8.5 +
		(float64(uniqueCount)/fLength)*3.0
	if maxConsonants > 4 {
		z += float64(maxConsonants-4) * 2.0
	}
	if trailingDigits > 3 {
		z += float64(trailingDigits-3) * 1.5
	}

	return (1.0 / (1.0 + math.Exp(-z))) * 100.0
}
