/*
File:    version.go
Version: 1.747.0
Last Updated: 08-Dec-2026 13:41 CET
Description:
  Global version, build time, and build number constants for sdproxy.

Changes:
  1.747.0 - [SECURITY/PERF] Audit Phase 2: Pooled inbound DoQ buffers,
            coalesced RFC 9250 DoQ response framing, enforced DoH3
            `MaxHeaderBytes: 8192`, guarded 65535B DoQ outbound frame sizing,
            deduplicated `localAddrIP`, clamped WebUI override durations, and
            hardened `web/static/script.js` toast/log-colorizer/rules/cache sort.
  1.746.0 - [SECURITY/FIX] Audit Phase 1: Skipped `runPostFilters` on cached
            local/synthetic replies (`process_cachehit.go`), fixed midnight-
            spanning weekday schedules (`parental_sched.go`), removed premature
            negative caching on passive NS/SOA in `parked.go`, removed dead
            upstream methods, unified `no0RTT` CAS latch, and coalesced DoQ
            framing in `upstream.go`/`upstream_net.go`.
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
*/

package main

var (
	BuildVersion string = "v1.747.0"
	BuildTime    string = "08-Dec-2026 13:41 CET"
	BuildNumber  string = "819"
)
