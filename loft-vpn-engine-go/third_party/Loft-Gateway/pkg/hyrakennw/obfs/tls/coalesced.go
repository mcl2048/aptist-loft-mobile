package obfstls

import (
	"encoding/binary"
	"io"
	"net"
)

// Preserve the original five-byte envelope and 16 KiB boundary while avoiding
// a NODELAY header-only write and a fresh allocation for every bulk record.
// Each connection's single transport writer owns its reusable buffer.
func writeTLSBlock(conn net.Conn, storage *[]byte, p []byte) (int, error) {
	size := 5 + len(p)
	if cap(*storage) < size {
		*storage = make([]byte, size)
	}
	wire := (*storage)[:size]
	wire[0], wire[1], wire[2] = 0x17, 3, 3
	binary.BigEndian.PutUint16(wire[3:5], uint16(len(p)))
	copy(wire[5:], p)
	total := 0
	for total < len(wire) {
		n, err := conn.Write(wire[total:])
		if n < 0 || n > len(wire)-total {
			return max(0, total-5), io.ErrShortWrite
		}
		total += n
		if err != nil {
			return max(0, total-5), err
		}
		if n == 0 {
			return max(0, total-5), io.ErrShortWrite
		}
	}
	return len(p), nil
}
