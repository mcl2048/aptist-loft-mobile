// Command android_fixture serves synthetic N(W) peers for an isolated emulator.
// Only the emulator-facing manifest uses its host alias; all sockets stay local.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/quic-go/http3"
	"loft.local/hydra"
	nw "loft.local/hyrakennw"
	"net.aptist.loft/loft-vpn-engine-go/internal/nodeconfig"
	"net.aptist.loft/loft-vpn-engine-go/internal/transport"
)

const (
	emulator   = "10.0.2.2"
	loopback   = "127.0.0.1"
	inner      = "inner.invalid"
	edge       = "edge.invalid"
	targetHost = "loft-fixture.invalid"
	target     = targetHost + ":80"
)

type mode struct {
	Name string `json:"name"`
	URI  string `json:"uri"`
}

type manifest struct {
	Schema         int    `json:"schema"`
	Modes          []mode `json:"modes"`
	CertificatePEM string `json:"certificatePem"`
	TargetHost     string `json:"targetHost"`
	TargetPort     int    `json:"targetPort"`
}

type fixture struct {
	workers sync.WaitGroup
	servers []*nw.Server
	proxy   *http.Transport
	quic    *http3.Server
	udp     net.PacketConn
	stop    context.CancelFunc
}

func (runner *fixture) close() {
	runner.stop()
	for _, server := range runner.servers {
		_ = server.Close()
	}
	if runner.quic != nil {
		_ = runner.quic.Close()
		_ = runner.udp.Close()
		runner.proxy.CloseIdleConnections()
	}
	runner.workers.Wait()
}

// Only the authenticated OPEN proves Fake-IP restoration. Never echo the
// caller's HTTP Host, resolve a business name, or forward arbitrary requests.
func answer(stream *nw.Stream) {
	defer stream.Close()
	if stream.Network() != "tcp" || stream.Target() != target {
		return
	}
	_ = stream.SetDeadline(time.Now().Add(8 * time.Second))
	request, err := http.ReadRequest(bufio.NewReader(io.LimitReader(stream, 8192)))
	if err != nil || request.Method != http.MethodGet || request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
		return
	}
	body := stream.Target()
	if _, err := fmt.Fprintf(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body); err != nil {
		return
	}
	if stream.CloseWrite() == nil {
		_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.CopyN(io.Discard, stream, 1)
	}
}

func (runner *fixture) serve(ctx context.Context, listener net.Listener, server *nw.Server) {
	runner.servers = append(runner.servers, server)
	runner.workers.Go(func() {
		_ = server.Serve(listener)
		runner.stop()
	})
	for range 4 {
		runner.workers.Go(func() {
			for {
				stream, err := server.Accept(ctx)
				if err != nil {
					runner.stop()
					return
				}
				answer(stream)
			}
		})
	}
}

// Terminate real HTTP/3 on UDP and verify the fixed local HTTP/2 origin on TCP.
func (runner *fixture) serveH3(address string, cert tls.Certificate, trust *x509.CertPool) error {
	socket, err := net.ListenPacket("udp4", address)
	if err != nil {
		return err
	}
	runner.udp = socket
	runner.proxy = &http.Transport{
		ForceAttemptHTTP2: true, MaxConnsPerHost: 8, IdleConnTimeout: 45 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{ServerName: edge, RootCAs: trust, MinVersion: tls.VersionTLS13},
	}
	forward := &httputil.ReverseProxy{
		Transport: runner.proxy, FlushInterval: -1, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(request *httputil.ProxyRequest) {
			request.Out.URL.Scheme, request.Out.URL.Host, request.Out.Host = "https", address, edge
		},
		ModifyResponse: func(response *http.Response) error {
			if response.ProtoMajor != 2 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				return errors.New("unverified origin")
			}
			return nil
		},
	}
	runner.quic = &http3.Server{
		TLSConfig:      &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		MaxHeaderBytes: 8192, IdleTimeout: 60 * time.Second,
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.ProtoMajor != 3 || request.Host != edge || request.TLS == nil || request.TLS.ServerName != edge {
				writer.WriteHeader(http.StatusMisdirectedRequest)
				return
			}
			forward.ServeHTTP(writer, request)
		}),
	}
	runner.workers.Go(func() {
		_ = runner.quic.Serve(socket)
		runner.stop()
	})
	return nil
}

type localPolicy struct{}

func (localPolicy) Protect(fd int) error {
	if fd < 0 {
		return net.ErrClosed
	}
	return nil
}

func (localPolicy) Resolve(context.Context, string) ([]netip.Addr, error) {
	return nil, errors.New("resolution forbidden")
}

func probe(parent context.Context, entry mode, trust *x509.CertPool) bool {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	config, err := nodeconfig.Parse(entry.URI)
	if err != nil {
		return false
	}
	defer clear(config.Seed)
	host, port, err := net.SplitHostPort(config.Address)
	if err != nil || host != emulator {
		return false
	}
	config.Address = net.JoinHostPort(loopback, port)
	config.NW.WebSocket.RootCAs, config.NW.HTTP2.RootCAs = trust, trust
	client, err := transport.NewClient(ctx, config, localPolicy{})
	if err != nil {
		return false
	}
	defer client.Close()
	if client.Ready(ctx) != nil || !client.PrivacyReady() {
		return false
	}
	stream, err := client.DialTCP(ctx, target)
	if err != nil {
		return false
	}
	defer stream.Close()
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	if _, err := io.WriteString(stream, "GET / HTTP/1.1\r\nHost: independent-header.invalid\r\nConnection: close\r\n\r\n"); err != nil {
		return false
	}
	response, err := http.ReadResponse(bufio.NewReader(io.LimitReader(stream, 4096)), nil)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return err == nil && response.StatusCode == http.StatusOK && string(body) == target && client.PrivacyDetails().NodeResolverCalls == 0
}

func fixtureDirectory() (*os.Root, error) {
	project, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	for {
		if _, err := os.Stat(filepath.Join(project, "loft-vpn-engine-go", "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(project)
		if parent == project {
			return nil, errors.New("run inside LOFT-mobile")
		}
		project = parent
	}
	directory := project
	for _, component := range []string{"tmp", "loftmobile-1223-01", "android-fixture"} {
		directory = filepath.Join(directory, component)
		if err := os.Mkdir(directory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if info, err := os.Lstat(directory); err != nil || !info.IsDir() {
			return nil, errors.New("invalid output directory")
		}
	}
	return os.OpenRoot(directory)
}

// Link a complete file without replacing another owner's output. Keep the
// descriptor open until cleanup so a replacement cannot reuse its inode.
func publish(directory *os.Root, name string, data []byte) (func(), error) {
	temporary := fmt.Sprintf(".%s-%d", name, os.Getpid())
	file, err := directory.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	defer directory.Remove(temporary)
	info, err := file.Stat()
	if err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	if err == nil {
		err = directory.Link(temporary, name)
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() {
		if current, err := directory.Lstat(name); err == nil && os.SameFile(info, current) {
			_ = directory.Remove(name)
		}
		_ = file.Close()
	}, nil
}

// A matching public certificate may already have been staged by the emulator
// owner. Borrow that file without taking ownership or changing its contents.
func publishCertificate(directory *os.Root, data []byte) (func(), error) {
	const name = "certificate.pem"
	cleanup, err := publish(directory, name, data)
	if errors.Is(err, os.ErrExist) {
		info, statErr := directory.Lstat(name)
		if statErr == nil && info.Mode().IsRegular() && info.Size() == int64(len(data)) {
			if existing, readErr := directory.ReadFile(name); readErr == nil && bytes.Equal(existing, data) {
				return func() {}, nil
			}
		}
	}
	return cleanup, err
}

func launch(parent context.Context) error {
	directory, err := fixtureDirectory()
	if err != nil {
		return err
	}
	defer directory.Close()
	dir, err := directory.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	if _, err := directory.Lstat("fixtures.json"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("manifest already exists")
	}
	ctx, stop := context.WithCancel(parent)
	runner := fixture{stop: stop}
	defer runner.close()
	// Public, deterministic test material, never a credential for a real node.
	material := sha256.Sum256([]byte("public Android loopback fixture for loftmobile-1223-01"))
	seed := hex.EncodeToString(material[:])
	cert, err := nw.HTTP2OriginCertificate(seed, edge)
	if err != nil {
		return err
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM(public) {
		return errors.New("certificate")
	}
	document := manifest{Schema: 1, CertificatePEM: string(public), TargetHost: targetHost, TargetPort: 80}
	for _, name := range []string{"direct", "wss", "h2", "h3"} {
		listener, err := net.Listen("tcp4", loopback+":0")
		if err != nil {
			return err
		}
		address := listener.Addr().String()
		port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
		options := "?sni=" + inner
		switch name {
		case "wss":
			options += "&websocket_cdn_mode=1&ws_host=" + edge + "&ws_server_name=" + edge
		case "h2", "h3":
			options += "&http2_cdn_mode=1&h2_host=" + edge + "&h2_server_name=" + edge
			if name == "h3" {
				options += "&edge_http3=1"
			}
		}
		entry := mode{Name: name, URI: "hyraken-nw://" + seed + "@" + net.JoinHostPort(emulator, port) + options}
		config, err := nodeconfig.Parse(entry.URI)
		if err != nil {
			_ = listener.Close()
			return err
		}
		origin := config.NW.HTTP2
		origin.EdgeHTTP3 = false
		server, err := nw.NewServer(context.Background(), nw.ServerConfig{
			Seed: seed, ServerName: inner, ObfsMode: config.NW.ObfsMode,
			WebSocket: config.NW.WebSocket, HTTP2: origin, Hydra: &hydra.Config{},
		})
		if err != nil {
			_ = listener.Close()
			return err
		}
		runner.serve(ctx, listener, server)
		if name == "h3" {
			if err := runner.serveH3(address, cert, trust); err != nil {
				return err
			}
		}
		if !probe(ctx, entry, trust) {
			fmt.Println("probe failed", name)
			return errors.New("probe")
		}
		fmt.Println("probe HTTP 200 target verified", name, port)
		document.Modes = append(document.Modes, entry)
	}
	data, err := json.Marshal(document)
	if err != nil {
		return err
	}
	removeCertificate, err := publishCertificate(directory, public)
	if err != nil {
		return err
	}
	defer removeCertificate()
	if err := ctx.Err(); err != nil {
		return err
	}
	removeManifest, err := publish(directory, "fixtures.json", data)
	if err != nil {
		return err
	}
	defer removeManifest()
	fmt.Println("ready")
	<-ctx.Done()
	if parent.Err() == nil {
		return errors.New("listener closed")
	}
	return nil
}

func main() {
	log.SetOutput(io.Discard)
	signals, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signals, 30*time.Minute)
	defer cancel()
	if err := launch(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "fixture stopped before completion")
		os.Exit(1)
	}
	fmt.Println("stopped and joined")
}
