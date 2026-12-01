package transport

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net.aptist.loft/loft-vpn-engine-go/internal/testsupport"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

type recoveryPolicy struct {
	observedPolicy
	addresses []netip.Addr
}

func (p *recoveryPolicy) Resolve(ctx context.Context, _ string) ([]netip.Addr, error) {
	return p.addresses, ctx.Err()
}

func TestXReadyTriesHealthyResolvedAddressAfterBlackholedFirstCandidate(t *testing.T) {
	cfg := fixtureNode(t, "hyrakenx", "", false)
	_, port, _ := net.SplitHostPort(cfg.Address)
	blackhole, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.2", port))
	if err != nil {
		t.Fatal(err)
	}
	defer testsupport.Close(t, blackhole)
	cfg.Address = net.JoinHostPort("synthetic-recovery.invalid", port)
	policy := &recoveryPolicy{addresses: []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}}
	client, err := NewClient(context.Background(), cfg, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer testsupport.Close(t, client)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := client.Ready(ctx); err != nil {
		t.Fatalf("healthy secondary node address was starved by the first candidate: %v", err)
	}
	if stats := client.Stats(); !stats.Ready || stats.PhysicalPeak != 1 || stats.PhysicalOpen != 1 || policy.count.Load() != 2 {
		t.Fatalf("candidate retry violated single protected socket ownership: %+v", stats)
	}
	if err := client.Close(); err != nil || client.Stats().PhysicalOpen != 0 {
		t.Fatal("retry did not join and release all physical sockets")
	}
}

func TestCandidateDeadlineSharesTimeAndJoinsBeforeTheNextProtectedDial(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer testsupport.Close(t, listener)
	accepted := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
		close(accepted)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	calls, owned := 0, 0
	start := time.Now()
	conn, err := tryNodeAddresses(ctx, []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}, 8*time.Second, func(attempt context.Context, ip netip.Addr) (net.Conn, error) {
		calls++
		if owned != 0 {
			t.Fatal("next candidate overlapped the prior socket owner")
		}
		owned++
		defer func() { owned-- }()
		if calls == 1 {
			<-attempt.Done()
			return nil, attempt.Err()
		}
		return (&net.Dialer{}).DialContext(attempt, "tcp4", listener.Addr().String())
	})
	if err != nil || conn == nil || calls != 2 || owned != 0 {
		t.Fatalf("secondary address did not retain its deadline/ownership opportunity: calls=%d owners=%d error=%v", calls, owned, err)
	}
	_ = conn.Close()
	<-accepted
	if elapsed := time.Since(start); elapsed >= 400*time.Millisecond {
		t.Fatalf("first candidate consumed the entire deadline: %s", elapsed)
	}
}

func TestCandidateCancellationNeverStartsAnotherDialAndTerminalFailuresDoNotRetry(t *testing.T) {
	addresses := []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	_, err := tryNodeAddresses(ctx, addresses, 8*time.Second, func(attempt context.Context, _ netip.Addr) (net.Conn, error) {
		calls++
		cancel()
		<-attempt.Done()
		return nil, attempt.Err()
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal("cancelled reconnect started another physical owner")
	}
	for _, terminal := range []error{fail("node_authentication_failed", errors.New("authentication rejected")), x509.UnknownAuthorityError{}, fail("socket_protect_failed", context.DeadlineExceeded), fail("socket_control_failed", syscall.ECONNREFUSED)} {
		calls = 0
		_, err := tryNodeAddresses(context.Background(), addresses, 8*time.Second, func(context.Context, netip.Addr) (net.Conn, error) { calls++; return nil, terminal })
		if err == nil || calls != 1 || NodeTemporarilyUnreachable(err) {
			t.Fatalf("terminal authentication/certificate/protection failure retried: calls=%d error=%v", calls, err)
		}
	}
	for _, temporary := range []error{syscall.ECONNRESET, syscall.EPIPE, syscall.ETIMEDOUT} {
		if !NodeTemporarilyUnreachable(temporary) {
			t.Fatal("abrupt weak-network transport failure became a terminal authentication verdict")
		}
	}
}
