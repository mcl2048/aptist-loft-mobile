//go:build with_gvisor

package vpn

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	x "loft.local/hyrakenx"
	"net.aptist.loft/loft-vpn-engine-go/internal/nodeconfig"
	"net.aptist.loft/loft-vpn-engine-go/internal/testsupport"
	"net.aptist.loft/loft-vpn-engine-go/internal/testsupport/nwfixture"
)

func fixtureTarget(target string) (string, error) {
	_, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort("127.0.0.1", port), nil
}

func relayFixtureTCP(stream, remote net.Conn) {
	results := make(chan error, 2)
	copySide := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok {
				err = half.CloseWrite()
			}
		}
		results <- err
	}
	go copySide(remote, stream)
	go copySide(stream, remote)
	if err := <-results; err != nil {
		_ = stream.Close()
		_ = remote.Close()
	}
	if err := <-results; err != nil {
		_ = stream.Close()
		_ = remote.Close()
	}
}

func privacyXNode(t *testing.T, multipath bool, admit func(string, string) bool) *nodeconfig.Config {
	t.Helper()
	identity := testsupport.Certificates(t)
	seed := []byte("0123456789abcdef0123456789abcdef")
	listen, paths := x.Listen, 1
	if multipath {
		listen, paths = x.ListenMultipath, x.MultipathPaths
	}
	listener, err := listen("127.0.0.1:0", identity.ServerTLS.Clone(), seed)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	t.Cleanup(func() { cancel(); _ = listener.Close(); workers.Wait() })
	workers.Go(func() {
		for range paths {
			peer, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			workers.Go(func() {
				defer peer.Close()
				peer.ServeStreams(ctx, func(stream net.Conn, network, target string) {
					workers.Go(func() {
						servePrivacyX(stream, network, target, admit)
					})
				})
			})
		}
	})
	return &nodeconfig.Config{Protocol: "hyrakenx", Address: listener.Addr().String(), Seed: seed, TLS: identity.ClientTLS.Clone(), Pin: identity.Pin, Mode: "flash", Scenario: "bulk", Multipath: multipath}
}

func servePrivacyX(stream net.Conn, network, target string, admit func(string, string) bool) {
	defer func() { _ = stream.Close() }()
	if !admit(network, target) {
		return
	}
	address, err := fixtureTarget(target)
	if err != nil {
		return
	}
	remote, err := net.DialTimeout(network, address, time.Second)
	if err != nil {
		return
	}
	defer func() { _ = remote.Close() }()
	if network == "tcp" {
		relayFixtureTCP(stream, remote)
		return
	}
	packet := x.NewStreamPacketConn(stream, M.ParseSocksaddr(target))
	data := make([]byte, 1024)
	for {
		n, replyTarget, err := packet.ReadFrom(data)
		if err != nil {
			return
		}
		if _, err := remote.Write(data[:n]); err != nil {
			return
		}
		n, err = remote.Read(data)
		if err != nil {
			return
		}
		if _, err := packet.WriteTo(data[:n], replyTarget); err != nil {
			return
		}
	}
}

type privacySocksRouter struct{ admit func(string, string) bool }

func privacyNWNode(t *testing.T, mode string, admit func(string, string) bool) *nodeconfig.Config {
	t.Helper()
	mode, bonded := strings.CutPrefix(mode, "bond-")
	options := ""
	if bonded {
		options = nwBondOptions
	}
	cfg, server := nwfixture.New(t, mode, options)
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	t.Cleanup(func() { cancel(); _ = server.Close(); workers.Wait() })
	workers.Go(func() {
		for {
			stream, err := server.Accept(ctx)
			if err != nil {
				return
			}
			workers.Go(func() {
				defer stream.Close()
				network, target := stream.Network(), stream.Target()
				if !admit(network, target) {
					return
				}
				address, err := fixtureTarget(target)
				if err != nil {
					return
				}
				remote, err := net.DialTimeout(network, address, time.Second)
				if err != nil {
					return
				}
				defer remote.Close()
				if network == "tcp" {
					relayFixtureTCP(stream, remote)
					return
				}
				data := make([]byte, 65507)
				for {
					count, destination, err := stream.ReadPacketFrom(data)
					if err != nil || destination.String() != target {
						return
					}
					_ = remote.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err := remote.Write(data[:count]); err != nil {
						return
					}
					count, err = remote.Read(data)
					if err != nil {
						return
					}
					if _, err := stream.WritePacketTo(data[:count], remote.RemoteAddr()); err != nil {
						return
					}
				}
			})
		}
	})
	return cfg
}

func (h privacySocksRouter) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() { _ = conn.Close() }()
	if !h.admit("tcp", destination.String()) {
		return
	}
	address, err := fixtureTarget(destination.String())
	if err != nil {
		return
	}
	remote, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		return
	}
	defer func() { _ = remote.Close() }()
	if N.ReportConnHandshakeSuccess(conn, remote) != nil {
		return
	}
	relayFixtureTCP(conn, remote)
}

func (h privacySocksRouter) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() { _ = conn.Close() }()
	var remote net.Conn
	var current M.Socksaddr
	defer func() {
		if remote != nil {
			_ = remote.Close()
		}
	}()
	reply := func(payload []byte, target M.Socksaddr) bool {
		if remote == nil {
			if !h.admit("udp", target.String()) {
				return false
			}
			address, err := fixtureTarget(target.String())
			if err != nil {
				return false
			}
			remote, err = net.DialTimeout("udp", address, time.Second)
			if err != nil {
				return false
			}
			current = target
		}
		if current.String() != target.String() {
			return false
		}
		_ = remote.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := remote.Write(payload); err != nil {
			return false
		}
		data := make([]byte, 65507)
		n, err := remote.Read(data)
		if err != nil {
			return false
		}
		response := buf.NewSize(3 + M.MaxSocksaddrLength + n)
		response.Resize(3+M.MaxSocksaddrLength, 0)
		_, _ = response.Write(data[:n])
		return conn.WritePacket(response, target) == nil
	}
	if cached, ok := conn.(interface{ ReadCachedPacket() *N.PacketBuffer }); ok {
		first := cached.ReadCachedPacket()
		if first != nil && first.Buffer != nil {
			ok := reply(first.Buffer.Bytes(), first.Destination)
			first.Buffer.Release()
			N.PutPacketBuffer(first)
			if !ok {
				return
			}
		}
	}
	buffer := buf.NewSize(65507)
	defer buffer.Release()
	for {
		buffer.Reset()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		target, err := conn.ReadPacket(buffer)
		if err != nil {
			return
		}
		if !reply(buffer.Bytes(), target) {
			return
		}
	}
}

func privacySocksNode(t *testing.T, admit func(string, string) bool) *nodeconfig.Config {
	address := testsupport.SocksServerWithHandler(t, "synthetic-user", "synthetic-password", privacySocksRouter{admit})
	return &nodeconfig.Config{Protocol: "socks5", Address: address, Username: "synthetic-user", Password: "synthetic-password"}
}
