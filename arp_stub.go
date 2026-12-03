//go:build !linux

/*
File:    arp_stub.go
Version: 1.2.0
Last Updated: 30-Nov-2026 13:21 CET
Description:
  Non-Linux no-op stubs for ARP resolution.

Changes:
  1.2.0 - [CLEANUP] Standardized file header format and trimmed verbose comments.
  1.1.0 - [FIX] Exported `arpSnap` dummy pointer for `webui_api.go` compatibility.
  1.0.0 - Initial non-Linux stub.
*/

package main

import "sync/atomic"

var arpSnap atomic.Pointer[map[string]string]

func init() {
	m := make(map[string]string)
	arpSnap.Store(&m)
}

func InitARP()                 {}
func LookupMAC(_ string) string { return "" }
