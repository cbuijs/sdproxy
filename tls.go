/*
File:    tls.go
Version: 1.16.0
Last Updated: 03-Dec-2026 09:36 CET
Description:
  Hardened TLS configuration, ephemeral ECDSA P-256 certificate generation,
  and ECHConfigList / HPKE key parsing for sdproxy.

Changes:
  1.16.0 - [PERF/DEDUP] Right-sized outbound `LRUClientSessionCache` from 1024
           to 64 entries per client and omitted unused `ClientSessionCache`
           allocation on server listener `setupTLS()`, and wired zero-alloc
           `isValidNonIPHostname` in certificate SAN harvesting.
  1.15.0 - [FIX/PERF] Hoisted `hardenedCipherSuites` and `hardenedCurves` to
           package scope, validated `tlsAuthorizedNames` with `isValidQNAME`,
           and built ephemeral `tls.Certificate` structs without PEM round-trips.
  1.14.0 - [OPTIMIZE/CLEANUP] Extracted `parseECHPrivateKey` and streamlined SAN
           harvesting in `setupTLS`.
  1.13.0 - [FIX] Enabled startup TLS and ECH logs when `logSystem` or `logTLS`
           is active.
  1.12.0 - [SECURITY/FIX] Preserved raw 32-byte X25519 ECH seeds containing
           whitespace-like bytes.
  1.11.0 - [LOGGING] Bound initialization diagnostics to `logTLS`.
  1.10.0 - [FEAT] Exported non-wildcard domains from leaf certificate into
           `tlsAuthorizedNames` for DDR SVCB auto-population.
*/

package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

var (
	hardenedCipherSuites = []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	}
	hardenedCurves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	defaultALPNs   = []string{"h2", "http/1.1", "dot", "doq"}
)

func getHardenedTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: tls.NewLRUClientSessionCache(64),
		CipherSuites:       hardenedCipherSuites,
		CurvePreferences:   hardenedCurves,
	}
}

func extractECHConfigs(echConfigList []byte) ([][]byte, error) {
	if len(echConfigList) < 2 {
		return nil, errors.New("ECHConfigList too short")
	}
	payload := echConfigList[2:]
	if int(binary.BigEndian.Uint16(echConfigList[0:2])) != len(payload) {
		payload = echConfigList
	}

	var configs [][]byte
	for len(payload) > 0 {
		if len(payload) < 4 {
			return nil, errors.New("malformed ECHConfig (truncated header)")
		}
		totalLen := 4 + int(binary.BigEndian.Uint16(payload[2:4]))
		if len(payload) < totalLen {
			return nil, errors.New("malformed ECHConfig (truncated payload)")
		}
		configs = append(configs, payload[:totalLen])
		payload = payload[totalLen:]
	}
	return configs, nil
}

func parseECHPrivateKey(keyBytes []byte) ([]byte, error) {
	if block, _ := pem.Decode(keyBytes); block != nil {
		privKeyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse ECH PKCS8 private key: %w", err)
		}
		switch pk := privKeyAny.(type) {
		case []byte:
			return pk, nil
		case *ecdh.PrivateKey:
			return pk.Bytes(), nil
		default:
			return nil, fmt.Errorf("unsupported ECH private key type %T", privKeyAny)
		}
	}

	raw := keyBytes
	if len(raw) == 33 && raw[32] == '\n' {
		raw = raw[:32]
	} else if len(raw) == 34 && raw[32] == '\r' && raw[33] == '\n' {
		raw = raw[:32]
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("ECH key file must be either PEM-encoded PKCS8 or a strictly 32-byte raw X25519 seed (got %d bytes)", len(keyBytes))
	}
	return raw, nil
}

func setupTLS() *tls.Config {
	tlsAuthorizedNames = nil

	var (
		cert tls.Certificate
		err  error
	)
	if cfg.Server.TLSCert != "" && cfg.Server.TLSKey != "" {
		cert, err = tls.LoadX509KeyPair(cfg.Server.TLSCert, cfg.Server.TLSKey)
		if err != nil {
			log.Fatalf("[FATAL] TLS: cannot load cert/key: %v", err)
		}
		if logTLS || logSystem {
			log.Printf("[TLS] Loaded certificate from %s", cfg.Server.TLSCert)
		}

		leaf := cert.Leaf
		if leaf == nil && len(cert.Certificate) > 0 {
			leaf, _ = x509.ParseCertificate(cert.Certificate[0])
		}
		if leaf != nil {
			var covered []string
			addCovered := func(s string) {
				if s != "" && !slices.Contains(covered, s) {
					covered = append(covered, s)
				}
			}
			addDNSName := func(n string) {
				n = strings.TrimSpace(n)
				if n == "" {
					return
				}
				addCovered(n)
				clean := lowerTrimDot(n)
				if isValidNonIPHostname(clean, dns.TypeA) && !slices.Contains(tlsAuthorizedNames, clean) {
					tlsAuthorizedNames = append(tlsAuthorizedNames, clean)
				}
			}
			if leaf.Subject.CommonName != "" {
				addDNSName(leaf.Subject.CommonName)
			}
			for _, n := range leaf.DNSNames {
				addDNSName(n)
			}
			for _, ip := range leaf.IPAddresses {
				addCovered(ip.String())
			}
			if logTLS || logSystem {
				if len(covered) > 0 {
					log.Printf("[TLS] Certificate covers domains/IPs: %s", strings.Join(covered, ", "))
				} else {
					log.Printf("[TLS] WARNING: Certificate has no explicit Subject CommonName or SANs")
				}
			}
		}
	} else {
		if logTLS || logSystem {
			log.Println("[TLS] No cert/key configured — generating ephemeral self-signed certificate.")
		}
		cert, err = generateSelfSignedCert()
		if err != nil {
			log.Fatalf("[FATAL] TLS: cannot generate self-signed cert: %v", err)
		}
	}

	base := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CipherSuites:     hardenedCipherSuites,
		CurvePreferences: hardenedCurves,
		Certificates:     []tls.Certificate{cert},
		NextProtos:       defaultALPNs,
	}

	var echConfigBytes []byte
	if cfg.Server.ECHConfigList != "" {
		echConfigBytes, err = os.ReadFile(cfg.Server.ECHConfigList)
		if err != nil {
			log.Fatalf("[FATAL] TLS: cannot read ECH config list file %s: %v", cfg.Server.ECHConfigList, err)
		}
	}

	if cfg.Server.ECHKey != "" {
		if len(echConfigBytes) == 0 {
			log.Fatalf("[FATAL] TLS: ech_config_list must be provided if ech_key is set")
		}
		keyBytes, err := os.ReadFile(cfg.Server.ECHKey)
		if err != nil {
			log.Fatalf("[FATAL] TLS: cannot read ECH key file %s: %v", cfg.Server.ECHKey, err)
		}
		echPrivBytes, err := parseECHPrivateKey(keyBytes)
		if err != nil {
			log.Fatalf("[FATAL] TLS: %v", err)
		}
		configs, err := extractECHConfigs(echConfigBytes)
		if err != nil || len(configs) == 0 {
			log.Fatalf("[FATAL] TLS: Failed to extract ECH configs from list: %v", err)
		}
		base.EncryptedClientHelloKeys = make([]tls.EncryptedClientHelloKey, len(configs))
		for i, cfgBytes := range configs {
			base.EncryptedClientHelloKeys[i] = tls.EncryptedClientHelloKey{
				Config:     cfgBytes,
				PrivateKey: echPrivBytes,
			}
		}
		if logTLS || logSystem {
			log.Printf("[TLS] ECH (Encrypted Client Hello) keys enabled and loaded natively (Config: %s, Key: %s, Parsed %d config(s)).",
				cfg.Server.ECHConfigList, cfg.Server.ECHKey, len(configs))
		}
	} else if len(echConfigBytes) > 0 {
		log.Fatalf("[FATAL] TLS: ech_key must be provided if ech_config_list is set")
	}

	return base
}

func generateSelfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "sdproxy"},
		DNSNames:              []string{"localhost", "sdproxy"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}

func extractPort(addr string, defaultPort uint16) uint16 {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return defaultPort
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return defaultPort
	}
	return uint16(p)
}
