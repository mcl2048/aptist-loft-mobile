package transport

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	nw "loft.local/hyrakennw"
	"net.aptist.loft/loft-vpn-engine-go/internal/testsupport/nwfixture"
)

const nwDestination = "application.invalid:443"

func TestNWCarriers(t *testing.T) {
	for _, mode := range []string{"direct", "wss", "h2", "h3", "h3-ech", "native"} {
		t.Run(mode, func(t *testing.T) {
			cfg, server := nwfixture.New(t, mode, "")
			policy := &observedPolicy{}
			client, err := NewClient(context.Background(), cfg, policy)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			if err := client.Ready(ctx); err != nil {
				t.Fatal(err)
			}
			if stats := client.Stats(); !stats.Ready || stats.PhysicalOpen != 1 || policy.count.Load() != 1 {
				t.Fatalf("invalid ready: %+v", stats)
			}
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
			if peer.Target() != nwDestination || peer.Network() != "tcp" {
				t.Fatal("wrong business OPEN")
			}
			deadline, _ := ctx.Deadline()
			_ = conn.SetDeadline(deadline)
			_ = peer.SetDeadline(deadline)
			payload := bytes.Repeat([]byte("body"), 513)
			if _, err := conn.Write(payload); err != nil {
				t.Fatal(err)
			}
			if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if data, err := io.ReadAll(peer); err != nil || !bytes.Equal(data, payload) {
				t.Fatalf("received %d before FIN: %v", len(data), err)
			}
			if _, err := peer.Write(payload); err != nil {
				t.Fatal(err)
			}
			if err := peer.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if data, err := io.ReadAll(conn); err != nil || !bytes.Equal(data, payload) {
				t.Fatalf("received %d after FIN: %v", len(data), err)
			}
			_ = conn.Close()
			_ = peer.Close()
			packet, err := client.DialPacket(ctx, nwDestination)
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			_ = packet.SetDeadline(deadline)
			limit := nw.MaxPacket
			if mode == "native" {
				limit = nw.MaxNativePacket
			}
			destination := M.ParseSocksaddr(nwDestination)
			if _, err := packet.WriteTo(make([]byte, limit+1), destination); err == nil {
				t.Fatal("oversize admitted")
			}
			var remote *nw.Stream
			for _, size := range []int{0, limit} {
				body := bytes.Repeat([]byte{77}, size)
				if count, err := packet.WriteTo(body, destination); err != nil || count != size {
					t.Fatalf("write %d: %v", count, err)
				}
				if remote == nil {
					remote, err = server.Accept(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer remote.Close()
					_ = remote.SetDeadline(deadline)
				}
				buf := make([]byte, limit)
				count, addr, err := remote.ReadPacketFrom(buf)
				if err != nil || count != size || addr.String() != nwDestination || !bytes.Equal(buf[:count], body) {
					t.Fatalf("request %d: %v", count, err)
				}
				if _, err := remote.WritePacketTo(buf[:count], &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}); err != nil {
					t.Fatal(err)
				}
				clear(buf)
				if size == nw.MaxPacket {
					if count, _, err := packet.ReadFrom(buf[:size-1]); err != io.ErrShortBuffer || count != 0 {
						t.Fatalf("short buffer consumed reply: %d %v", count, err)
					}
				}
				count, addr, err = packet.ReadFrom(buf)
				if err != nil || count != size || addr.String() != nwDestination || !bytes.Equal(buf[:count], body) {
					t.Fatalf("reply %d: %v", count, err)
				}
			}
			if err := client.Close(); err != nil || client.Stats().PhysicalOpen != 0 || client.Stats().Ready || policy.count.Load() != 3 {
				t.Fatalf("closure: %+v (%v)", client.Stats(), err)
			}
		})
	}
}
