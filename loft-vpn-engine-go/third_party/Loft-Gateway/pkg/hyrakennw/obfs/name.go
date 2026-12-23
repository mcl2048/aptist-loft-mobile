package obfs

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
)

// Validation consumes only the first existing shell envelope, then presents
// exactly those bytes to the copied decoder. It adds no TLS/certificate layer.
type namedConn struct {
	net.Conn
	mode, expected string
	once           sync.Once
	err            error
	prefix         []byte
	buffered       *bufio.Reader
}

func (c *namedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.once.Do(func() {
		if c.mode == "http" {
			c.buffered = bufio.NewReaderSize(c.Conn, 8192)
			c.prefix, c.err = checkHTTPName(c.buffered, c.expected)
		} else {
			c.prefix, c.err = checkTLSName(c.Conn, c.expected)
		}
	})
	if c.err != nil {
		return 0, c.err
	}
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		if len(c.prefix) == 0 {
			c.prefix = nil
		}
		return n, nil
	}
	// Prefetched HTTP body bytes still belong to the original decoder.
	if c.buffered != nil {
		return c.buffered.Read(p)
	}
	return c.Conn.Read(p)
}

func equalName(actual, expected string) bool {
	if host, port, err := net.SplitHostPort(actual); err == nil {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
		actual = host
	}
	actual, expected = strings.Trim(actual, "[]"), strings.Trim(expected, "[]")
	return equalServerName(actual, expected)
}

// Unlike HTTP Host, a TLS SNI hostname has no port or bracketed authority.
func equalServerName(actual, expected string) bool {
	if ip := net.ParseIP(actual); ip != nil {
		return ip.Equal(net.ParseIP(expected))
	}
	return strings.EqualFold(strings.TrimSuffix(actual, "."), strings.TrimSuffix(expected, "."))
}

func checkHTTPName(r *bufio.Reader, expected string) ([]byte, error) {
	var captured []byte
	for len(captured) < 8192 {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return nil, err
		}
		if len(captured)+len(line) > 8192 {
			return nil, errors.New("N(W): OpenSnell HTTP header exceeds limit")
		}
		captured = append(captured, line...)
		if bytes.HasSuffix(captured, []byte("\r\n\r\n")) {
			request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(captured)))
			if err != nil {
				return nil, err
			}
			// ReadRequest gives absolute-form URI authority precedence over Host.
			// Validate the actual header independently, then any URI authority, so
			// a transit rewrite cannot hide a mismatched Host behind the URL.
			firstLine := bytes.IndexByte(captured, '\n')
			headers, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(captured[firstLine+1:]))).ReadMIMEHeader()
			if err != nil {
				return nil, err
			}
			hosts := headers.Values("Host")
			if len(hosts) != 1 || !equalName(hosts[0], expected) || request.URL.IsAbs() && !equalName(request.URL.Host, expected) {
				return nil, errors.New("N(W): OpenSnell Host mismatch")
			}
			return captured, nil
		}
	}
	return nil, errors.New("N(W): OpenSnell HTTP header exceeds limit")
}

func checkTLSName(r io.Reader, expected string) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(head[3:]))
	if head[0] != 22 || head[1] != 3 || size < 42 || size > (16<<10)+512 {
		return nil, errors.New("N(W): invalid OpenSnell ClientHello")
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	if body[0] != 1 || int(body[1])<<16|int(body[2])<<8|int(body[3]) != len(body)-4 {
		return nil, errors.New("N(W): invalid OpenSnell hello length")
	}
	position := 38
	position += 1 + int(body[position])
	if position+2 > len(body) {
		return nil, io.ErrUnexpectedEOF
	}
	position += 2 + int(binary.BigEndian.Uint16(body[position:]))
	if position >= len(body) {
		return nil, io.ErrUnexpectedEOF
	}
	position += 1 + int(body[position])
	if position+2 > len(body) {
		return nil, io.ErrUnexpectedEOF
	}
	extensions := int(binary.BigEndian.Uint16(body[position:]))
	position += 2
	if extensions != len(body)-position {
		return nil, errors.New("N(W): invalid OpenSnell extensions")
	}
	name := ""
	seenName := false
	for position < len(body) {
		if position+4 > len(body) {
			return nil, io.ErrUnexpectedEOF
		}
		kind, length := binary.BigEndian.Uint16(body[position:]), int(binary.BigEndian.Uint16(body[position+2:]))
		position += 4
		if length > len(body)-position {
			return nil, io.ErrUnexpectedEOF
		}
		ext := body[position : position+length]
		position += length
		if kind == 0 {
			if seenName || len(ext) <= 5 || ext[2] != 0 || int(binary.BigEndian.Uint16(ext)) != len(ext)-2 || int(binary.BigEndian.Uint16(ext[3:])) != len(ext)-5 {
				return nil, errors.New("N(W): invalid OpenSnell SNI")
			}
			seenName = true
			name = string(ext[5:])
		}
	}
	if name == "" || !equalServerName(name, expected) {
		return nil, errors.New("N(W): OpenSnell SNI mismatch")
	}
	return append(head[:], body...), nil
}
