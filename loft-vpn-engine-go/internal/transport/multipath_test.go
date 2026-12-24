package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	nw "loft.local/hyrakennw"
	x "loft.local/hyrakenx"
	"net.aptist.loft/loft-vpn-engine-go/internal/networkprivacy"
	"net.aptist.loft/loft-vpn-engine-go/internal/nodeconfig"
	"net.aptist.loft/loft-vpn-engine-go/internal/testsupport"
	"net.aptist.loft/loft-vpn-engine-go/internal/testsupport/nwfixture"
)

const bondOptions = "&elastic_mux=1&connections=3&multipath=1"

func bondXNode(test *testing.T) (*nodeconfig.Config, <-chan net.Conn) {
	test.Helper()
	identity := testsupport.Certificates(test)
	seed := bytes.Repeat([]byte{0x49}, 32)
	listener, err := x.ListenMultipath("127.0.0.1:0", identity.ServerTLS, seed)
	if err != nil {
		test.Fatal(err)
	}
	ctx, cancel := context.WithCancel(test.Context())
	published := make(chan net.Conn, 4)
	var workers sync.WaitGroup
	workers.Go(func() {
		for {
			peer, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			workers.Go(func() {
				defer peer.Close()
				peer.ServeStreams(ctx, func(conn net.Conn, network, target string) {
					if target != nwDestination {
						_ = conn.Close()
						return
					}
					if network == "udp" {
						defer conn.Close()
						echoPacket(ctx, x.NewStreamPacketConn(conn, M.ParseSocksaddr(target)))
						return
					}
					select {
					case published <- conn:
					case <-ctx.Done():
						_ = conn.Close()
					}
				})
			})
		}
	})
	test.Cleanup(func() { cancel(); _ = listener.Close(); workers.Wait() })
	return &nodeconfig.Config{Protocol: "hyrakenx", Address: listener.Addr().String(), TLS: identity.ClientTLS, Seed: seed, Multipath: true}, published
}

func TestMultipathProtectedCohort(t *testing.T) {
	for _, mode := range []string{"x", "direct", "wss", "h2", "h3", "dual"} {
		t.Run(mode, func(t *testing.T) {
			var cfg *nodeconfig.Config
			var server *nw.Server
			var published <-chan net.Conn
			if mode == "x" {
				cfg, published = bondXNode(t)
			} else {
				cfg, server = nwfixture.New(t, mode, bondOptions)
			}
			policy, budget := &nwPolicy{}, &testNWBudget{}
			client, err := NewClientWithOptions(t.Context(), cfg, policy, ClientOptions{Budget: budget})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			if err := client.Ready(ctx); err != nil {
				t.Fatal(err, errors.Unwrap(err))
			}
			if stats := client.Stats(); !stats.Ready || stats.PhysicalOpen != 3 || stats.PhysicalPeak != 3 || stats.ProtectedSockets != 3 && mode != "dual" {
				t.Fatalf("wrong authenticated cohort: %+v", stats)
			}
			if (mode == "h3" || mode == "x") && policy.datagrams.Load() != 3 || mode == "dual" && (policy.streams.Load() != 3 || policy.datagrams.Load() != 1) {
				t.Fatalf("unexpected paths: TCP=%d UDP=%d", policy.streams.Load(), policy.datagrams.Load())
			}
			budget.mu.Lock()
			warm := budget.bytes
			budget.mu.Unlock()
			remaining := int(networkprivacy.DynamicBudgetBytes) - warm
			if warm == 0 || !budget.ReservePacket(remaining) {
				t.Fatal("missing cohort reservations")
			}
			if conn, err := client.DialTCP(ctx, nwDestination); conn != nil || err == nil || err.Error() != "loft.vpn.byte_limit" {
				t.Fatal("unfunded bond admitted", err)
			}
			budget.ReleasePacket(remaining)
			for range 2 {
				conn, err := client.DialTCP(ctx, nwDestination)
				if err != nil {
					t.Fatal(err, errors.Unwrap(err))
				}
				var peer net.Conn
				if server == nil {
					select {
					case peer = <-published:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
				} else {
					stream, err := server.Accept(ctx)
					if err != nil || stream.Target() != nwDestination || stream.Network() != "tcp" {
						t.Fatal("wrong bonded OPEN", err)
					}
					peer = stream
				}
				defer peer.Close()
				deadline, _ := ctx.Deadline()
				_ = peer.SetDeadline(deadline)
				_ = conn.SetDeadline(deadline)
				body := bytes.Repeat([]byte("protected-bond"), 2345)
				for _, pair := range [][2]net.Conn{{conn, peer}, {peer, conn}} {
					if _, err := pair[0].Write(body); err != nil {
						t.Fatal(err)
					}
					if err := pair[0].(interface{ CloseWrite() error }).CloseWrite(); err != nil {
						t.Fatal(err)
					}
					if got, err := io.ReadAll(pair[1]); err != nil || !bytes.Equal(got, body) {
						t.Fatalf("bonded FIN: %d %v", len(got), err)
					}
				}
				_ = conn.Close()
				_ = peer.Close()
			}
			if client.Stats().PhysicalPeak != 3 {
				t.Fatal("multiplexed flow created extra sockets")
			}
			packet, err := client.DialPacket(ctx, nwDestination)
			if err != nil {
				t.Fatal(err)
			}
			deadline, _ := ctx.Deadline()
			_ = packet.SetDeadline(deadline)
			var remote *nw.Stream
			minimum, maximum := 1, x.MaxDatagramPayload
			if server != nil {
				minimum, maximum = 0, nw.MaxPacket
				remote, err = server.Accept(ctx)
				if err != nil || remote.Network() != "udp" || remote.Target() != nwDestination {
					t.Fatal("wrong bonded packet OPEN", err)
				}
				defer remote.Close()
				_ = remote.SetDeadline(deadline)
			}
			destination := M.ParseSocksaddr(nwDestination)
			if _, err := packet.WriteTo(make([]byte, maximum+1), destination); err == nil {
				t.Fatal("oversize UDP accepted")
			}
			for _, size := range []int{minimum, maximum} {
				body := bytes.Repeat([]byte{0x61}, size)
				if count, err := packet.WriteTo(body, destination); err != nil || count != size {
					t.Fatal("packet send failed", err)
				}
				data := make([]byte, maximum)
				if remote != nil {
					count, addr, err := remote.ReadPacketFrom(data)
					if err != nil || addr.String() != nwDestination || !bytes.Equal(data[:count], body) {
						t.Fatal("wrong UDP destination or packet", err)
					}
					if _, err := remote.WritePacketTo(data[:count], &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}); err != nil {
						t.Fatal(err)
					}
					clear(data)
				}
				if count, addr, err := packet.ReadFrom(data); err != nil || addr.String() != nwDestination || !bytes.Equal(data[:count], body) {
					t.Fatal("UDP reply lost", err)
				}
			}
			if err := client.Close(); err != nil || client.Stats().PhysicalOpen != 0 || budget.bytes != 0 || client.PrivacyReady() {
				t.Fatalf("cohort retained after joined close: %+v, %d", client.Stats(), budget.bytes)
			}
		})
	}
}

type heldThirdSocket struct {
	nwPolicy
	entered chan struct{}
	release chan struct{}
}

func (policy *heldThirdSocket) Protect(fd int) error {
	if policy.count.Load() == 2 {
		close(policy.entered)
		<-policy.release
		return net.ErrClosed
	}
	return policy.nwPolicy.Protect(fd)
}

func TestMultipathStopJoinsPartialPreparation(t *testing.T) {
	for _, mode := range []string{"x", "direct", "h3"} {
		t.Run(mode, func(t *testing.T) {
			var cfg *nodeconfig.Config
			if mode == "x" {
				cfg, _ = bondXNode(t)
			} else {
				cfg, _ = nwfixture.New(t, mode, bondOptions)
			}
			policy := &heldThirdSocket{entered: make(chan struct{}), release: make(chan struct{})}
			unblock := sync.OnceFunc(func() { close(policy.release) })
			budget := &testNWBudget{}
			client, err := NewClientWithOptions(t.Context(), cfg, policy, ClientOptions{Budget: budget})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			defer unblock()
			ready, closed := make(chan error, 1), make(chan error, 1)
			go func() { ready <- client.Ready(t.Context()) }()
			select {
			case <-policy.entered:
			case <-time.After(4 * time.Second):
				t.Fatal("third socket not protected")
			}
			if stats := client.Stats(); stats.Ready || stats.PhysicalOpen != 3 || stats.ProtectedSockets != 2 {
				t.Fatalf("partial preparation incorrectly published: %+v", stats)
			}
			go func() { closed <- client.Close() }()
			select {
			case <-closed:
				t.Fatal("close returned with protection callback pending")
			case <-time.After(25 * time.Millisecond):
			}
			unblock()
			if <-ready == nil || <-closed != nil || client.Stats().PhysicalOpen != 0 || budget.bytes != 0 || client.PrivacyReady() {
				t.Fatal("released partial cohort incorrectly")
			}
		})
	}
}
