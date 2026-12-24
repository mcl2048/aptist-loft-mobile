package nwfixture

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/sagernet/quic-go/http3"
	"loft.local/hydra"
	nw "loft.local/hyrakennw"
	"net.aptist.loft/loft-vpn-engine-go/internal/nodeconfig"
)

const nwHost = "edge.invalid"

func staticECH(t testing.TB) (string, tls.EncryptedClientHelloKey) {
	t.Helper()
	const publicName = "public.invalid"
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	contents := append([]byte{7, 0, 32, 0, 32}, key.PublicKey().Bytes()...)
	contents = append(contents, 0, 4, 0, 1, 0, 1, 0, byte(len(publicName)))
	contents = append(contents, publicName...)
	contents = append(contents, 0, 0)
	config := binary.BigEndian.AppendUint16([]byte{0xfe, 0x0d}, uint16(len(contents)))
	config = append(config, contents...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(config)))
	encoded := base64.StdEncoding.EncodeToString(append(list, config...))
	return url.QueryEscape(encoded), tls.EncryptedClientHelloKey{Config: config, PrivateKey: key.Bytes()}
}

func New(t testing.TB, mode, options string) (*nodeconfig.Config, *nw.Server) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	address := listener.Addr().String()
	var keys []tls.EncryptedClientHelloKey
	if mode == "h3-ech" {
		config, key := staticECH(t)
		keys = []tls.EncryptedClientHelloKey{key}
		options += "&ech=1&ech_config=" + config
		mode = "h3"
	}
	switch mode {
	case "wss":
		options += "&websocket_cdn_mode=1&ws_host=" + nwHost
	case "h2", "h3", "dual":
		options += "&http2_cdn_mode=1&h2_host=" + nwHost
	case "native":
		options += "&udp_transport=native"
	}
	if mode == "h3" || mode == "dual" {
		options += "&edge_http3=1"
	}
	if mode == "dual" {
		options += "&edge_http2_http3=1"
	}
	seed := strings.Repeat("synthetic-", 4)
	cfg, err := nodeconfig.Parse("hyraken-nw://" + seed + "@" + address + "?sni=inner.invalid" + options)
	if err != nil {
		t.Fatal(err)
	}
	origin := cfg.NW.HTTP2
	origin.EdgeHTTP3, origin.EdgeHTTP2HTTP3 = false, false
	server, err := nw.NewServer(context.Background(), nw.ServerConfig{Seed: seed, ServerName: cfg.NW.ServerName, ObfsMode: cfg.NW.ObfsMode, HTTP2: origin, WebSocket: cfg.NW.WebSocket, Hydra: &hydra.Config{}, Multipath: cfg.Multipath})
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	workers.Go(func() { _ = server.Serve(listener) })
	t.Cleanup(func() { _ = server.Close(); workers.Wait() })
	cert, err := nw.HTTP2OriginCertificate(seed, nwHost)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	trust := x509.NewCertPool()
	trust.AddCert(leaf)
	cfg.NW.HTTP2.RootCAs, cfg.NW.WebSocket.RootCAs = trust, trust
	if mode == "h3" || mode == "native" || mode == "dual" {
		socket, err := net.ListenPacket("udp4", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		if mode == "native" {
			workers.Go(func() { _ = server.ServeNative(socket) })
		}
		if mode == "h3" {
			originHTTP := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{ServerName: nwHost, RootCAs: trust, MinVersion: tls.VersionTLS13}}
			proxy := &httputil.ReverseProxy{Transport: originHTTP, FlushInterval: -1, ErrorLog: log.New(io.Discard, "", 0), Rewrite: func(req *httputil.ProxyRequest) {
				req.Out.URL.Host = address
				req.Out.URL.Scheme = "https"
				req.Out.Host = req.In.Host
			}}
			edgeTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, EncryptedClientHelloKeys: keys}
			edge := &http3.Server{TLSConfig: edgeTLS, Handler: http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
				if req.Host != nwHost || len(keys) != 0 && !req.TLS.ECHAccepted {
					http.Error(writer, "wrong host", http.StatusMisdirectedRequest)
					return
				}
				proxy.ServeHTTP(writer, req)
			})}
			workers.Go(func() { _ = edge.Serve(socket) })
			t.Cleanup(func() { _ = edge.Close(); originHTTP.CloseIdleConnections() })
		}
	}
	return cfg, server
}
