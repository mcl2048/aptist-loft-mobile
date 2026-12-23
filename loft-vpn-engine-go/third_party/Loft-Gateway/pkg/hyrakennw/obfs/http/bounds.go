package obfshttp

import (
	"errors"
	"io"
)

const maxShellHeader = 16 << 10
const maxShellBody = 64 << 10

// net/http's standalone parsers have no server MaxHeaderBytes setting. Bound
// only the original HTTP shell header, then transparently pass its body and
// subsequent encrypted records without changing a byte of the wire format.
type headerReader struct {
	reader           io.Reader
	remaining, state int
	done             bool
}

func newHeaderReader(r io.Reader) io.Reader {
	return &headerReader{reader: r, remaining: maxShellHeader}
}
func (r *headerReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.done {
		return r.reader.Read(p)
	}
	if r.remaining == 0 {
		return 0, errors.New("obfs: HTTP shell header exceeds limit")
	}
	p = p[:min(len(p), r.remaining)]
	n, err := r.reader.Read(p)
	const ending = "\r\n\r\n"
	for _, c := range p[:n] {
		if r.done {
			break
		}
		r.remaining--
		if c == ending[r.state] {
			r.state++
		} else if c == '\r' {
			r.state = 1
		} else {
			r.state = 0
		}
		if r.state == len(ending) {
			r.done = true
		}
	}
	return n, err
}
