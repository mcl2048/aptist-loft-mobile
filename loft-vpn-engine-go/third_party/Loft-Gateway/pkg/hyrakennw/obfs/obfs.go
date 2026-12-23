package obfs

import (
	"fmt"
	obfshttp "loft.local/hyrakennw/obfs/http"
	obfstls "loft.local/hyrakennw/obfs/tls"
	"net"
)

func NewClient(c net.Conn, server, port, mode string) (net.Conn, error) {
	switch mode {
	case "", "none", "off":
		return c, nil
	case "http":
		return obfshttp.NewHTTPObfsClient(c, server, port), nil
	case "tls":
		return obfstls.NewTLSObfsClient(c, server), nil
	default:
		return nil, fmt.Errorf("hyrakennw: invalid obfs mode %q", mode)
	}
}
func NewServer(c net.Conn, mode string, serverName ...string) (net.Conn, error) {
	if len(serverName) > 0 && serverName[0] != "" && (mode == "http" || mode == "tls") {
		c = &namedConn{Conn: c, mode: mode, expected: serverName[0]}
	}
	switch mode {
	case "", "none", "off":
		return c, nil
	case "http":
		return obfshttp.NewHTTPObfsServer(c), nil
	case "tls":
		return obfstls.NewTLSObfsServer(c), nil
	default:
		return nil, fmt.Errorf("hyrakennw: invalid obfs mode %q", mode)
	}
}
