//go:build !linux

/*
File:    server_udp_stub.go
Version: 1.7.0
Last Updated: 02-Dec-2026 07:48 CET
Description:
  Non-Linux bounded UDP listener pool.

Changes:
  1.7.0 - [FIX/PERF] Replaced async `udpQueue` worker handoff with synchronous
          non-blocking `udpSem` concurrency gating inside `miekg/dns`'s per-
          packet goroutine (eliminating a double-goroutine context switch per
          packet and fixing `srv.Shutdown()` closing the UDP socket before
          queued `ProcessDNS` responses completed).
  1.6.0 - [OPTIMIZE/DEDUP] Replaced manual shutdown-watcher goroutine with
          shared `closeOnShutdown` (`server_init.go` 1.34.0).
  1.5.0 - [FIX] Incremented `thr.droppedQueries` when `udpQueue` is full.
  1.4.0 - [SECURITY/FIX] Wrapped non-Linux UDP listeners in `superviseListener`
          and tied server teardown to `shutdownCh`.
  1.3.0 - [SECURITY/FIX] Switched peer address extraction to `remoteIPFromAddr`.
  1.2.0 - [LOGGING] Attached binding events to `logSystem`.
*/

package main

import (
	"fmt"
	"log"

	"github.com/miekg/dns"
)

var udpSem chan struct{}

func startUDPServers(addrs []string, workers int) {
	if len(addrs) == 0 {
		return
	}
	if workers <= 0 {
		workers = 10
	}

	udpSem = make(chan struct{}, workers*10)
	if logSystem {
		log.Printf("[LISTEN] UDP Concurrency Cap: %d slots (non-Linux)", cap(udpSem))
	}

	for _, addr := range addrs {
		go superviseListener("UDP", addr, func(attempt int) error {
			server := &dns.Server{Addr: addr, Net: "udp", Handler: dns.HandlerFunc(handleUDP)}
			if logSystem {
				log.Printf("[LISTEN] UDP on %s", addr)
			}
			defer closeOnShutdown(func() { _ = server.Shutdown() })()

			if err := server.ListenAndServe(); err != nil {
				if attempt == 0 {
					log.Fatalf("[FATAL] UDP failed on %s: %v", addr, err)
				}
				return fmt.Errorf("rebind: %w", err)
			}
			return nil
		})
	}
}

func handleUDP(w dns.ResponseWriter, r *dns.Msg) {
	select {
	case udpSem <- struct{}{}:
		defer func() { <-udpSem }()
		ProcessDNS(w, r, remoteIPFromAddr(w.RemoteAddr()), "UDP", "", "")
	default:
		thr.droppedQueries.Add(1)
	}
}
