package hyrakennw

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"
)

// Classification happens in net/http's per-connection reader, never Accept.
// Slow TLS peers therefore retain the original bounded connection permit
// without blocking new plaintext Tunnel connections. This wrapper deliberately
// supports HTTP/1.1 only; net/http does not expose Request.TLS through it.
type websocketOriginConn struct {
	net.Conn
	ctx    context.Context
	config *tls.Config
	once   sync.Once
	stream net.Conn
	err    error
}

func (c *websocketOriginConn) initialize() {
	reader := bufio.NewReaderSize(c.Conn, 4096)
	first, err := reader.Peek(1)
	if err != nil {
		c.err = err
		return
	}
	plain := &prefixConn{Conn: c.Conn, reader: reader}
	if first[0] != 22 {
		// Keep the existing plaintext HTTP header/body budget. The server's
		// eight-second clock is reserved for the added direct TLS handshake.
		c.err = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		c.stream = plain
		return
	}
	secure := tls.Server(plain, c.config)
	if c.err = secure.HandshakeContext(c.ctx); c.err != nil {
		return
	}
	c.stream = secure
}

func (c *websocketOriginConn) Read(p []byte) (int, error) {
	c.once.Do(c.initialize)
	if c.err != nil {
		return 0, c.err
	}
	return c.stream.Read(p)
}

func (c *websocketOriginConn) Write(p []byte) (int, error) {
	c.once.Do(c.initialize)
	if c.err != nil {
		return 0, c.err
	}
	return c.stream.Write(p)
}
