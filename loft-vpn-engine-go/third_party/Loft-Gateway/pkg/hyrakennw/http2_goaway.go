package hyrakennw

import (
	"crypto/tls"
	"encoding/binary"
)

// Go 1.27 ClientConn.Err can remain nil during graceful GOAWAY, and zero
// Available also means temporary concurrency pressure. Observe only the nine
// plaintext frame-header bytes after verified TLS; the standard HTTP/2 reader
// still validates every frame. No DATA is retained, copied or modified.
type h2TLSFrameConn struct {
	*tls.Conn
	carrier   *h2Conn
	header    [9]byte
	used      int
	remaining int
}

func (conn *h2TLSFrameConn) Read(data []byte) (int, error) {
	count, err := conn.Conn.Read(data)
	bytes := data[:count]
	for len(bytes) != 0 {
		if conn.remaining != 0 {
			skipped := min(conn.remaining, len(bytes))
			conn.remaining -= skipped
			bytes = bytes[skipped:]
			continue
		}
		copied := copy(conn.header[conn.used:], bytes)
		conn.used += copied
		bytes = bytes[copied:]
		if conn.used != len(conn.header) {
			continue
		}
		conn.remaining = int(conn.header[0])<<16 | int(conn.header[1])<<8 | int(conn.header[2])
		if conn.header[3] == 7 && conn.remaining >= 8 && binary.BigEndian.Uint32(conn.header[5:])&0x7fffffff == 0 {
			conn.carrier.goAway.Store(true)
		}
		if conn.header[3] == 6 && conn.header[4]&1 != 0 && conn.remaining == 8 && binary.BigEndian.Uint32(conn.header[5:])&0x7fffffff == 0 {
			conn.carrier.pingACKs.Add(1)
		}
		conn.used = 0
	}
	return count, err
}

func (conn *h2Conn) canReuseHTTP2() bool {
	if conn.edge != nil {
		return conn.edge.Reusable()
	}
	return !conn.goAway.Load() && (conn.owner == nil || conn.owner.Err() == nil)
}
