//go:build with_gvisor

package vpn

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	tun "github.com/sagernet/sing-tun"
	nw "loft.local/hyrakennw"
	"net.aptist.loft/loft-vpn-engine-go/internal/networkprivacy"
	"net.aptist.loft/loft-vpn-engine-go/internal/testsupport/nwfixture"
)

const nwBondOptions = "&elastic_mux=1&connections=3&multipath=1"

func nwUDPRoundTrip(test testing.TB, mode string) (*session, func([]byte)) {
	test.Helper()
	options := "&elastic_mux=1&connections=1"
	if mode == "bond" {
		mode, options = "direct", nwBondOptions
	}
	cfg, server := nwfixture.New(test, mode, options)
	policy, err := networkprivacy.ParsePolicy(testNetworkPolicyJSON)
	if err != nil {
		test.Fatal(err)
	}
	created, app := packetRigNodeWithPolicy(test, policy, cfg)
	target := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), Port: 7}
	packet, err := gonet.DialUDP(app, nil, &target, ipv4.ProtocolNumber)
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { _ = packet.Close() })
	var remote *nw.Stream
	data := make([]byte, maxUDPPayload)
	source := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 7}
	return created, func(payload []byte) {
		deadline := time.Now().Add(5 * time.Second)
		_ = packet.SetDeadline(deadline)
		if written, err := packet.Write(payload); err != nil || written != len(payload) {
			test.Fatalf("TUN write: %d %v", written, err)
		}
		if remote == nil {
			ctx, cancel := context.WithDeadline(test.Context(), deadline)
			defer cancel()
			remote, err = server.Accept(ctx)
			if err != nil {
				test.Fatal(err)
			}
			test.Cleanup(func() { _ = remote.Close() })
		}
		_ = remote.SetDeadline(deadline)
		count, destination, err := remote.ReadPacketFrom(data)
		if err != nil || destination.String() != "192.0.2.1:7" || !bytes.Equal(data[:count], payload) {
			test.Fatalf("peer read: %d %v", count, err)
		}
		if written, err := remote.WritePacketTo(data[:count], source); err != nil || written != count {
			test.Fatalf("peer write: %d %v", written, err)
		}
		clear(data[:count])
		count, err = packet.Read(data)
		if err != nil || !bytes.Equal(data[:count], payload) {
			test.Fatalf("TUN read: %d %v", count, err)
		}
	}
}

func BenchmarkNWFramedUDP(bench *testing.B) {
	created, roundTrip := nwUDPRoundTrip(bench, "direct")
	warm := created.budget.Used()
	payload := bytes.Repeat([]byte{0x53}, 512)
	roundTrip(payload)
	bench.ReportAllocs()
	for bench.Loop() {
		roundTrip(payload)
	}
	bench.ReportMetric(float64(created.budget.Used()-warm), "reserved-B/flow")
	if err := created.stop(); err != nil || created.budget.Used() != 0 {
		bench.Fatal("joined stop retained owners", err)
	}
}

func TestActualNWUDPBufferAdmission(t *testing.T) {
	for _, mode := range []string{"direct", "wss", "h2", "h3", "native", "bond"} {
		t.Run(mode, func(t *testing.T) {
			created, roundTrip := nwUDPRoundTrip(t, mode)
			warm := created.budget.Used()
			limit, readBytes, extra := nw.MaxPacket, 16<<10, 0
			if mode == "native" {
				limit, readBytes, extra = nw.MaxNativePacket, 64<<10, 1152<<10
			} else if mode == "bond" {
				extra = 1 << 20
			}
			roundTrip(nil)
			roundTrip(bytes.Repeat([]byte{0x53}, limit))
			want := int64((64 << 10) + readBytes + 512 + 4096 + (64 << 10) + extra)
			used := created.budget.Used() - warm
			if used != want || created.udpDownstreamSize < limit || created.udpDownstreamSize > readBytes {
				t.Errorf("read buffer %d, active reservation %d; want %d..%d and %d", created.udpDownstreamSize, used, limit, readBytes, want)
			}
			if err := created.stop(); err != nil || created.budget.Used() != 0 {
				t.Fatal("joined stop retained owners", err)
			}
		})
	}
}
