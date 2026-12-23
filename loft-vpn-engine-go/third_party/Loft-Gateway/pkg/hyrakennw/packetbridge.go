package hyrakennw

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

// BridgePacketConn is private authenticated-loopback packet IPC, not a public
// N(W) wire format. Every packet carries its destination/reply source. Domains
// remain text so GhostX never resolves a business target outside the gateway.
type BridgePacketConn struct {
	net.Conn
	readMu, writeMu sync.Mutex
	pending         *nativePacket
}

func NewBridgePacketConn(c net.Conn) *BridgePacketConn { return &BridgePacketConn{Conn: c} }
func (c *BridgePacketConn) Read(p []byte) (int, error) { n, _, err := c.ReadFrom(p); return n, err }
func (c *BridgePacketConn) Write([]byte) (int, error) {
	return 0, errors.New("N(W): packet bridge requires an address")
}
func (c *BridgePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.pending == nil {
		var header [4]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			return 0, nil, err
		}
		addressSize, size := int(binary.BigEndian.Uint16(header[:2])), int(binary.BigEndian.Uint16(header[2:]))
		if addressSize == 0 || addressSize > 512 || size > MaxNativePacket {
			return 0, nil, errors.New("N(W): invalid packet IPC geometry")
		}
		name := make([]byte, addressSize)
		if _, err := io.ReadFull(c.Conn, name); err != nil {
			return 0, nil, err
		}
		addr := address(name)
		if _, err := packetAddress(addr); err != nil {
			return 0, nil, err
		}
		packet := make([]byte, size)
		if _, err := io.ReadFull(c.Conn, packet); err != nil {
			return 0, nil, err
		}
		c.pending = &nativePacket{packet, addr}
	}
	if len(p) < len(c.pending.data) {
		return 0, c.pending.addr, io.ErrShortBuffer
	}
	n := copy(p, c.pending.data)
	addr := c.pending.addr
	c.pending = nil
	return n, addr, nil
}
func (c *BridgePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	name, err := packetAddress(addr)
	if err != nil {
		return 0, err
	}
	if len(name) > 512 || len(p) > MaxNativePacket {
		return 0, errors.New("N(W): packet IPC exceeds limit")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var header [4]byte
	binary.BigEndian.PutUint16(header[:2], uint16(len(name)))
	binary.BigEndian.PutUint16(header[2:], uint16(len(p)))
	for _, part := range [][]byte{header[:], []byte(name), p} {
		if err := writeFull(c.Conn, part); err != nil {
			c.Conn.Close()
			return 0, err
		}
	}
	return len(p), nil
}
func (*BridgePacketConn) ReaderMTU() int { return MaxNativePacket }
func (*BridgePacketConn) WriterMTU() int { return MaxNativePacket }
