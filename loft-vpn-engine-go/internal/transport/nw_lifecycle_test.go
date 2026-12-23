package transport

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"net.aptist.loft/loft-vpn-engine-go/internal/networkprivacy"
	"net.aptist.loft/loft-vpn-engine-go/internal/testsupport/nwfixture"
)

type nwPolicy struct {
	recoveryPolicy
	datagrams, streams atomic.Int32
}

func (policy *nwPolicy) Protect(fd int) error {
	kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil {
		return err
	}
	if _, err := syscall.Getpeername(fd); err == nil {
		return errors.New("socket connected before protection")
	}
	switch kind {
	case syscall.SOCK_STREAM:
		policy.streams.Add(1)
	case syscall.SOCK_DGRAM:
		policy.datagrams.Add(1)
	default:
		return errors.New("unexpected socket type")
	}
	return policy.observedPolicy.Protect(fd)
}

func TestNWStrictH3AndExplicitDual(t *testing.T) {
	for _, dual := range []bool{false, true} {
		cfg, server := nwfixture.New(t, "dual", "")
		cfg.NW.HTTP2.EdgeHTTP2HTTP3 = dual
		policy := &nwPolicy{}
		client, err := NewClient(t.Context(), cfg, policy)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
		err = client.Ready(ctx)
		cancel()
		if dual && (err != nil || !client.PrivacyReady() || policy.streams.Load() != 1) {
			t.Fatalf("explicit fallback: %v (%T), streams=%d", err, errors.Unwrap(err), policy.streams.Load())
		}
		if !dual && (err == nil || !NodeTemporarilyUnreachable(err) || client.PrivacyReady() || policy.streams.Load() != 0) {
			t.Fatalf("strict H3: %v, streams=%d", err, policy.streams.Load())
		}
		if policy.datagrams.Load() != 1 || client.Stats().PhysicalPeak != 1 {
			t.Fatalf("unexpected edge ownership: %+v", client.Stats())
		}
		if dual {
			business, stop := context.WithTimeout(t.Context(), 2*time.Second)
			defer stop()
			conn, err := client.DialTCP(business, nwDestination)
			if err != nil || policy.datagrams.Load() != 1 || policy.streams.Load() != 2 {
				t.Fatalf("authenticated fallback not retained: %v, UDP=%d TCP=%d", err, policy.datagrams.Load(), policy.streams.Load())
			}
			defer conn.Close()
			peer, err := server.Accept(business)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
		}
		assertNWClosed(t, client)
	}
}

func TestNWElasticSingleCarrierAndNativeUDP(t *testing.T) {
	cfg, server := nwfixture.New(t, "native", "&elastic_mux=1&connections=1")
	policy := &nwPolicy{}
	client, err := NewClient(t.Context(), cfg, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := client.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		conn, err := client.DialTCP(ctx, nwDestination)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		peer, err := server.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
	}
	if policy.streams.Load() != 1 || client.Stats().PhysicalOpen != 1 {
		t.Fatal("elastic streams did not reuse authenticated carrier")
	}
	udp, err := client.DialPacket(ctx, nwDestination)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if policy.datagrams.Load() != 1 || client.Stats().PhysicalOpen != 2 {
		t.Fatal("native UDP did not acquire separate protected owner")
	}
	assertNWClosed(t, client)
}

func assertNWClosed(t *testing.T, client *Client) {
	t.Helper()
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if client.nwClient != nil {
		t.Fatal("retained private client after join")
	}
	if stats := client.Stats(); stats.PhysicalOpen != 0 || stats.Ready || client.nwOwners != 0 || client.nwBytes != 0 || client.nwCarriers != 0 {
		t.Fatalf("retained owners %+v, owners %d bytes %d", stats, client.nwOwners, client.nwBytes)
	}
}

func TestNWRejectsBadProofBeforeReady(t *testing.T) {
	for _, trial := range []struct{ mode, negative string }{{"direct", "seed"}, {"wss", "trust"}, {"h2", "trust"}, {"h3", "trust"}, {"h3", "host"}, {"h3", "protection"}, {"direct", "protection"}} {
		t.Run(trial.mode+"/"+trial.negative, func(t *testing.T) {
			cfg, _ := nwfixture.New(t, trial.mode, "")
			policy := &nwPolicy{}
			policy.addresses = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}
			_, port, _ := net.SplitHostPort(cfg.Address)
			cfg.Address = net.JoinHostPort("node.invalid", port)
			if trial.mode == "h3" {
				cfg.NW.HTTP2.EdgeHTTP2HTTP3 = true
			}
			switch trial.negative {
			case "trust":
				cfg.NW.WebSocket.RootCAs = x509.NewCertPool()
				cfg.NW.HTTP2.RootCAs = x509.NewCertPool()
			case "seed":
				cfg.Seed[0] ^= 1
			case "host":
				cfg.NW.HTTP2.H2Host = "wrong.invalid"
			case "protection":
				policy.reject = true
			}
			client, err := NewClient(t.Context(), cfg, policy)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			err = client.Ready(ctx)
			if err == nil || client.PrivacyReady() || NodeTemporarilyUnreachable(err) || policy.count.Load() != 1 || trial.mode == "h3" && policy.streams.Load() != 0 {
				t.Fatalf("negative proof retried or authorized: %v, attempts=%d", err, policy.count.Load())
			}
			assertNWClosed(t, client)
		})
	}
}

func TestNWCandidateShareAndLoss(t *testing.T) {
	for _, mode := range []string{"direct", "wss", "h2", "h3"} {
		t.Run(mode, func(t *testing.T) {
			cfg, server := nwfixture.New(t, mode, "&elastic_mux=1")
			_, port, _ := net.SplitHostPort(cfg.Address)
			cfg.Address = net.JoinHostPort("node.invalid", port)
			policy := &nwPolicy{}
			policy.addresses = []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}
			blackhole := net.JoinHostPort("127.0.0.2", port)
			if mode == "h3" {
				socket, err := net.ListenPacket("udp4", blackhole)
				if err != nil {
					t.Fatal(err)
				}
				defer socket.Close()
			} else {
				listener, err := net.Listen("tcp4", blackhole)
				if err != nil {
					t.Fatal(err)
				}
				var workers sync.WaitGroup
				t.Cleanup(func() { _ = listener.Close(); workers.Wait() })
				workers.Go(func() {
					socket, err := listener.Accept()
					if err == nil {
						<-t.Context().Done()
						_ = socket.Close()
					}
				})
			}
			client, err := NewClient(t.Context(), cfg, policy)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if err := client.Ready(ctx); err != nil || !client.PrivacyReady() || client.Stats().PhysicalPeak != 1 || policy.count.Load() != 2 {
				t.Fatalf("recovery failed: %v, attempts %d, %+v", err, policy.count.Load(), client.Stats())
			}
			if client.PrivacyDetails().NodeResolverCalls != 1 {
				t.Fatal("node resolved more than once")
			}
			if err := server.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-client.Lost():
			case <-time.After(2 * time.Second):
				t.Fatal("carrier death did not revoke proof")
			}
			if client.PrivacyReady() || client.LossCode() != "loft.vpn.protocol_connection_lost" {
				t.Fatal("loss not fenced")
			}
			if _, err := client.DialTCP(t.Context(), nwDestination); err == nil {
				t.Fatal("lost generation opened flow")
			}
			assertNWClosed(t, client)
		})
	}
}

func TestNWStopDuringProtectedConstruction(t *testing.T) {
	for _, mode := range []string{"h3", "direct"} {
		t.Run(mode, func(t *testing.T) {
			cfg, _ := nwfixture.New(t, mode, "")
			policy := &heldProtector{entered: make(chan struct{}), release: make(chan struct{})}
			policy.hold.Store(true)
			client, err := NewClient(t.Context(), cfg, policy)
			if err != nil {
				t.Fatal(err)
			}
			ready := make(chan error, 1)
			go func() { ready <- client.Ready(t.Context()) }()
			select {
			case <-policy.entered:
			case <-time.After(time.Second):
				close(policy.release)
				t.Fatal("socket protection not reached")
			}
			released := make(chan struct{}, 2)
			for range 2 {
				go func() { _ = client.Close(); released <- struct{}{} }()
			}
			select {
			case <-released:
				close(policy.release)
				t.Fatal("released before platform callback returned")
			case <-time.After(25 * time.Millisecond):
			}
			close(policy.release)
			for range 2 {
				select {
				case <-released:
				case <-time.After(2 * time.Second):
					t.Fatal("close did not join")
				}
			}
			if <-ready == nil {
				t.Fatal("late authentication succeeded")
			}
			assertNWClosed(t, client)
		})
	}
}

type testNWBudget struct {
	mu    sync.Mutex
	bytes int
}

func (budget *testNWBudget) ReservePacket(size int) bool {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if int64(budget.bytes+size) > networkprivacy.DynamicBudgetBytes {
		return false
	}
	budget.bytes += size
	return true
}
func (budget *testNWBudget) ReleasePacket(size int) {
	budget.mu.Lock()
	budget.bytes -= size
	budget.mu.Unlock()
}

func TestNWConcurrentAdmissionAndBudget(t *testing.T) {
	for _, mode := range []string{"direct", "wss", "h2", "h3"} {
		t.Run(mode, func(t *testing.T) {
			cfg, server := nwfixture.New(t, mode, "&connections=8")
			policy := &nwPolicy{}
			budget := &testNWBudget{}
			client, err := NewClientWithOptions(t.Context(), cfg, policy, ClientOptions{Budget: budget})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			if err := client.Ready(ctx); err != nil {
				t.Fatal(err)
			}
			count, per := 7, nwCarrierBytes
			if cfg.NW.HTTP2.HTTP2CDNMode {
				count, per = 4, nwSplitBytes
			}
			const flowBytes = (96 + 64 + 4) << 10
			if !budget.ReservePacket(count * flowBytes) {
				t.Fatal("endpoint buffer admission")
			}
			var workers sync.WaitGroup
			for range count {
				workers.Go(func() {
					_, err := client.DialTCP(ctx, nwDestination)
					if err != nil {
						t.Error(err)
					}
				})
			}
			workers.Wait()
			if t.Failed() {
				return
			}
			for range count {
				peer, err := server.Accept(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer peer.Close()
			}
			if _, err := client.DialTCP(ctx, nwDestination); err == nil {
				t.Fatal("physical/byte admission exceeded")
			}
			if stats := client.Stats(); stats.PhysicalPeak != count+1 || stats.PhysicalOpen != count+1 || policy.count.Load() != int32(count+1) || budget.bytes != per*(count+1)+count*flowBytes {
				t.Fatalf("carrier capacity/charges: %+v bytes %d", stats, budget.bytes)
			}
			assertNWClosed(t, client)
			budget.ReleasePacket(count * flowBytes)
			if budget.bytes != 0 {
				t.Fatal("lease retained after closure")
			}
		})
	}
}
