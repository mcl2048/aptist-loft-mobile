package hyrakennw

import (
	"errors"
	"net"
)

const websocketUpgradeHeaderLimit = 64 << 10

var errWebSocketUpgradeHeaderLimit = errors.New("N(W): WebSocket response headers exceed resource limit")

// Gorilla calls http.ReadResponse directly, so net/http.Transport's response
// header ceiling does not apply. This single-reader wrapper bounds the status
// line and headers only; coalesced WS bytes and all later messages stay intact.
type websocketUpgradeConn struct {
	net.Conn
	remaining, lineBytes int
	last                 byte
	complete             bool
}

func (c *websocketUpgradeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.complete {
		return c.Conn.Read(p)
	}
	if c.remaining == 0 {
		return 0, errWebSocketUpgradeHeaderLimit
	}
	n, err := c.Conn.Read(p[:min(len(p), c.remaining)])
	for _, b := range p[:n] {
		c.remaining--
		if b == '\n' {
			// Match net/http's CRLF and tolerated LF line endings, including a
			// blank line split over socket reads. A status line is not blank.
			if c.lineBytes == 0 || c.lineBytes == 1 && c.last == '\r' {
				c.complete = true
				break
			}
			c.lineBytes = 0
		} else {
			c.lineBytes++
		}
		c.last = b
	}
	return n, err
}
