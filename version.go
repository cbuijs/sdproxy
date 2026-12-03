/*
File:    version.go
Version: 1.745.0
Last Updated: 03-Dec-2026 11:06 CET
Description:
  Global version, build time, and build number constants for sdproxy.

Changes:
  1.745.0 - [SECURITY/FIX] Phase 5 Audit: Validated domain/CIDR/URL/file syntax
            across `rrs`, `domain_policy`, `domain_routes`, `*_files`, and
            `parental.categories` in `config_validate.go`, and preserved
            default-valued user entries and key ordering in `CleanConfigYAML` /
            `UpdateConfigYAML`.
  1.744.0 - [SECURITY/FIX] Phase 4 Audit: Restored IPv6 global-unicast and
            public-IP client visibility in `getKnownClients()`, fixed `'ci'` ->
            `'d'` confusable skeleton false positives and 2-label wildcard TLD
            blind spots in `idn_homograph.go`, and tightened `parseRouteKey`.
  1.743.0 - [SECURITY/FIX] Phase 3 Audit: Isolated DoT stream pool keys by
            `tlsHost`, handled RFC 8470 HTTP `425 Too Early` and race-free
            `withNo0RTT` QUIC retries, enforced DDR/bootstrap RCODE failover,
            and added `SERVFAIL`/`REFUSED` peer failover in `executeRace`.
  1.742.0 - [SECURITY/FIX] Phase 2 Audit: Non-mutating `cloneWithoutRRSIG` in
            `CacheSet`, fixed 12-bit `fullMsgRcode` RFC 7873 `BADCOOKIE` handling
            and server-cookie verification, added context-scoped `withNo0RTT`,
            and hardened `{client-name}` substitution and dynamic dial hosts.
  1.741.0 - [FIX/SECURITY] Phase 1 Audit: Initialized `syntheticTTL` and
            upstream timing globals before `LoadCache()`, aborted circular
            `rrs:` CNAME alias loops with `SERVFAIL`, preserved `origNs` SOA
            TTLs in `spoofResponseWriter.WriteMsg`, and stripped `Extra` RRSIGs.
  1.740.1 - [FIX] Scoped `cc:` country-code route parsing in `routes.go` to
            single-colon tokens (`strings.IndexByte(key[3:], ':') < 0`).
  1.740.0 - [CONSOLIDATE/PERF] Phase 6D-2 WebUI HTML Pages & Components.
  1.739.0 - [CONSOLIDATE/SECURITY] Phase 6D-1 WebUI Server, State, API & Log Streamer.
  1.738.0 - [CONSOLIDATE/FIX] Phase 6C-2 Statistics, Hourly Ring, Last-Seen & Top-N.
  1.737.0 - [CONSOLIDATE/SECURITY] Phase 6C-1 Server Listeners, Transport Handlers & TLS.
*/

package main

var (
	BuildVersion string = "v1.745.0"
	BuildTime    string = "03-Dec-2026 11:06 CET"
	BuildNumber  string = "817"
)
