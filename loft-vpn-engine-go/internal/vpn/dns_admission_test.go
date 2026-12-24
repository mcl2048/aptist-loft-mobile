//go:build with_gvisor

package vpn

import (
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/dns/dnsmessage"
	"net.aptist.loft/loft-vpn-engine-go/internal/networkprivacy"
	"net.aptist.loft/loft-vpn-engine-go/internal/testsupport/nwfixture"
)

func dnsAdmissionFixture(test testing.TB) (*session, []byte, M.Socksaddr, M.Socksaddr) {
	test.Helper()
	cfg, _ := nwfixture.New(test, "direct", "")
	policy, err := networkprivacy.ParsePolicy(testNetworkPolicyJSON)
	if err != nil {
		test.Fatal(err)
	}
	created, _ := packetRigNodeWithPolicy(test, policy, cfg)
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("app.invalid."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query, err := (&dnsmessage.Message{Questions: []dnsmessage.Question{question}}).Pack()
	if err != nil {
		test.Fatal(err)
	}
	return created, query, M.ParseSocksaddr("198.18.0.1:10000"), M.ParseSocksaddr("198.18.0.2:53")
}

type heldDNSReply struct {
	entered chan struct{}
	release chan struct{}
}

func (writer *heldDNSReply) WritePacket(packet *buf.Buffer, destination M.Socksaddr) error {
	close(writer.entered)
	<-writer.release
	packet.Release()
	return nil
}

func TestDNSReplyOwnsOnlyItsExchangeDeadline(t *testing.T) {
	created, query, source, target := dnsAdmissionFixture(t)
	writer := &heldDNSReply{entered: make(chan struct{}), release: make(chan struct{})}
	defer close(writer.release)
	start := time.Now()
	created.NewDNSPacket(query, source, target, writer)
	select {
	case <-writer.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("DNS response never reached the writer")
	}
	created.mu.Lock()
	flow := created.flows[flowKey{255, source.AddrPort(), target.AddrPort()}]
	created.mu.Unlock()
	if flow == nil || !flow.claimed || flow.timer != nil {
		t.Fatal("DNS should retain a claimed flow without a pending-claim timer")
	}
	deadline, ok := flow.ctx.Deadline()
	if !ok || deadline.Before(start.Add(8*time.Second)) || deadline.After(time.Now().Add(8*time.Second)) {
		t.Fatal("DNS lost its eight-second exchange deadline")
	}
}

func BenchmarkDNSAdmission(bench *testing.B) {
	created, query, source, target := dnsAdmissionFixture(bench)
	bench.ReportAllocs()
	for bench.Loop() {
		created.NewDNSPacket(query, source, target, discardWriter{})
		created.waitForwarding()
	}
	var facts Snapshot
	created.facts(&facts)
	if facts.DNSSyntheticCount != int64(bench.N) {
		bench.Fatal("expected a confirmed answer for every query")
	}
}
