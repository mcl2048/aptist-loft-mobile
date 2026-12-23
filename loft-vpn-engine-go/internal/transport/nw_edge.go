package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"loft.local/ghostx-core/transport/beastprofile"
	nw "loft.local/hyrakennw"
)

type nwEdgePacket struct {
	fixedPacket
	written atomic.Bool
	replied atomic.Bool
}

func (packet *nwEdgePacket) WriteTo(data []byte, address net.Addr) (int, error) {
	count, err := packet.fixedPacket.WriteTo(data, address)
	if err == nil && count == len(data) {
		packet.written.Store(true)
	}
	return count, err
}

func (packet *nwEdgePacket) ReadFrom(buffer []byte) (int, net.Addr, error) {
	count, addr, err := packet.fixedPacket.ReadFrom(buffer)
	if err == nil {
		packet.replied.Store(true)
	}
	return count, addr, err
}

type nwEdge struct {
	*http3.ClientConn
	close func() error
}

func (edge *nwEdge) Reusable() bool { return edge.CanTakeNewRequest() }
func (edge *nwEdge) Close() error   { return edge.close() }

func newNWEdge(options nw.ClientConfig) func(context.Context, net.Conn, *tls.Config) (nw.EdgeHTTP3Conn, error) {
	rate, profile := beastprofile.HyrakenNWEdgeProfile(nw.NominalBytesPerSecond("beast", options.BandwidthMbps), options.Mode == "flash")
	return func(ctx context.Context, socket net.Conn, config *tls.Config) (nw.EdgeHTTP3Conn, error) {
		peer, ok := socket.RemoteAddr().(*net.UDPAddr)
		if !ok || config == nil || config.InsecureSkipVerify {
			_ = socket.Close()
			return nil, fail("invalid_physical_endpoint", nil)
		}
		packet := &nwEdgePacket{fixedPacket: fixedPacket{Conn: socket, target: peer}}
		carrier := &quic.Transport{Conn: packet}
		setup := &quic.Config{
			HandshakeIdleTimeout:           3 * time.Second,
			MaxIdleTimeout:                 60 * time.Second,
			MaxIncomingStreams:             -1,
			MaxIncomingUniStreams:          16,
			InitialPacketSize:              1200,
			DisablePathMTUDiscovery:        true,
			InitialStreamReceiveWindow:     nw.MobileSplitStream,
			MaxStreamReceiveWindow:         nw.MobileSplitStream,
			InitialConnectionReceiveWindow: nw.MobileSplitWindow,
			MaxConnectionReceiveWindow:     nw.MobileSplitWindow,
		}
		connection, err := carrier.Dial(ctx, peer, config, setup)
		if err != nil {
			_ = packet.Close()
			_ = carrier.Close()
			switch err.(type) {
			case *quic.IdleTimeoutError, *quic.HandshakeTimeoutError:
				if ctx.Err() == nil && packet.written.Load() && !packet.replied.Load() {
					return nil, nw.MobileEdgeBlocked()
				}
			}
			return nil, err
		}
		connection.SetCongestionControl(beastprofile.NewWithProfile(rate, connection.InitialPacketSize(), profile, false, nil))
		client := (&http3.Transport{MaxResponseHeaderBytes: 8 << 10, DisableCompression: true}).NewClientConn(connection)
		return &nwEdge{ClientConn: client, close: sync.OnceValue(func() error {
			_ = packet.SetWriteDeadline(time.Now().Add(time.Second))
			return errors.Join(client.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), ""), packet.Close(), carrier.Close())
		})}, nil
	}
}
