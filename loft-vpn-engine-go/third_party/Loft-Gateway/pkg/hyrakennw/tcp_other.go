//go:build !linux

package hyrakennw

import "net"

func webSocketPoolTarget(string, uint64) int32 { return wsTargetStreams }

func ApplyUDP(net.Conn, string, uint64) error { return nil }

// The portable record limiter still enforces nominal budgets. Native TCP
// Brutal/pacing selection is a Linux capability, never inferred on other OSes.
func ApplyTCP(c net.Conn, mode string, mbps uint64) error { return nil }
