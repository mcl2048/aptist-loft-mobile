package hyrakennw

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DefaultHTTP2Path = "/api/v1/stream"
	h2ChunkSize      = 64 << 10
	h2ContentType    = "application/octet-stream"
	h2TokenSeconds   = 60
)

type HTTP2Options struct {
	HTTP2CDNMode   bool           `json:"http2_cdn_mode,omitempty"`
	EdgeHTTP3      bool           `json:"edge_http3,omitempty"`
	EdgeHTTP2HTTP3 bool           `json:"edge_http2_http3,omitempty"`
	H2Path         string         `json:"h2_path,omitempty"`
	H2Host         string         `json:"h2_host,omitempty"`
	H2ServerName   string         `json:"h2_server_name,omitempty"`
	AllowInsecure  bool           `json:"allow_insecure,omitempty"`
	RootCAs        *x509.CertPool `json:"-"`
	fallback       http.Handler
}

func NormalizeHTTP2(options *HTTP2Options, fallbackHost string) error {
	if !options.HTTP2CDNMode {
		if options.EdgeHTTP3 || options.EdgeHTTP2HTTP3 {
			return errors.New("N(W): edge HTTP/3 requires HTTP/2 CDN mode")
		}
		*options = HTTP2Options{}
		return nil
	}
	if options.EdgeHTTP2HTTP3 && !options.EdgeHTTP3 {
		return errors.New("N(W): dual edge HTTP/2 and HTTP/3 requires edge HTTP/3")
	}
	options.H2Path = cmp.Or(options.H2Path, DefaultHTTP2Path)
	if len(options.H2Path) > 256 || !strings.HasPrefix(options.H2Path, "/") || !utf8.ValidString(options.H2Path) {
		return errors.New("N(W): invalid HTTP/2 path")
	}
	for _, char := range options.H2Path {
		if char <= 32 || char == 127 || strings.ContainsRune("?#\\", char) {
			return errors.New("N(W): invalid HTTP/2 path")
		}
	}
	options.H2Host = cmp.Or(options.H2Host, options.H2ServerName, fallbackHost)
	options.H2ServerName = cmp.Or(options.H2ServerName, options.H2Host)
	if !validName(options.H2Host) || !validName(options.H2ServerName) {
		return errors.New("N(W): invalid HTTP/2 Host or TLS Server Name")
	}
	return nil
}

func HTTP2OriginCertificate(seed, name string) (tls.Certificate, error) {
	if !validName(name) || len(seed) < 32 || len(seed) > 256 {
		return tls.Certificate{}, errors.New("N(W): invalid HTTP/2 origin parameters")
	}
	// Direct CDN origin ClientHello supports P-256 but can omit Ed25519.
	// Reject the negligible out-of-range HMAC outputs with a bounded,
	// domain-separated counter; the standard parser owns scalar validation.
	var key *ecdsa.PrivateKey
	for counter := byte(0); counter < 8; counter++ {
		material := authMAC([]byte(seed), "origin-ecdsa-p256", "h2", name, []byte{counter})
		var err error
		key, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), material[:])
		clear(material[:])
		if err == nil {
			break
		}
	}
	if key == nil {
		return tls.Certificate{}, errors.New("N(W): HTTP/2 origin key derivation exhausted")
	}
	serial := authMAC([]byte(seed), "origin-serial", "h2", name)
	template := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serial[:16]),
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2120, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(name); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), h2OriginSigner{key: key})
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

type h2OriginSigner struct{ key *ecdsa.PrivateKey }

func (signer h2OriginSigner) Public() crypto.PublicKey { return signer.key.Public() }

func (signer h2OriginSigner) Sign(_ io.Reader, digest []byte, options crypto.SignerOpts) ([]byte, error) {
	// Go's RFC 6979 signer keeps the complete self-signed certificate stable.
	// A deterministic Reader is insufficient: Go 1.26+ normally ignores it.
	// Do not embed PrivateKey: its promoted MessageSigner could bypass this
	// method. The TLS CertificateVerify still uses the ordinary private key.
	return signer.key.Sign(nil, digest, options)
}

func HTTP2OriginCertificatePEM(seed, name string) ([]byte, error) {
	cert, err := HTTP2OriginCertificate(seed, name)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), nil
}

func h2Settings() *http.HTTP2Config {
	stream, connection := SplitReceiveWindows()
	return &http.HTTP2Config{
		MaxConcurrentStreams:          2*protocolResources.physical + 8,
		StrictMaxConcurrentRequests:   true,
		MaxReadFrameSize:              16 << 10,
		MaxReceiveBufferPerStream:     stream,
		MaxReceiveBufferPerConnection: connection,
		WriteByteTimeout:              10 * time.Second,
		SendPingTimeout:               15 * time.Second,
		PingTimeout:                   10 * time.Second,
	}
}

func h2OriginSettings() *http.HTTP2Config {
	settings := h2Settings()
	settings.SendPingTimeout, settings.PingTimeout = 0, 0 // The client owns edge health; no second origin scheduler.
	settings.MaxReceiveBufferPerStream, settings.MaxReceiveBufferPerConnection = http2ProfileOriginWindows()
	return settings
}

type h2ID [16]byte

func h2Authorization(seed, method, path string, id h2ID, sequence uint64, now int64) string {
	var token [64]byte
	copy(token[:16], id[:])
	binary.BigEndian.PutUint64(token[16:24], sequence)
	binary.BigEndian.PutUint64(token[24:32], uint64(now))
	mac := authMAC([]byte(seed), "h2-request", method, path, token[:32])
	copy(token[32:], mac[:])
	return "Bearer " + base64.RawURLEncoding.EncodeToString(token[:])
}

func verifyH2Authorization(seed string, req *http.Request, now int64) (h2ID, uint64, bool) {
	var id h2ID
	value, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !ok || len(req.Header.Values("Authorization")) != 1 || len(value) != base64.RawURLEncoding.EncodedLen(64) {
		return id, 0, false
	}
	token, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(token) != 64 {
		return id, 0, false
	}
	stamp := int64(binary.BigEndian.Uint64(token[24:32]))
	mac := authMAC([]byte(seed), "h2-request", req.Method, req.URL.Path, token[:32])
	if stamp < now-h2TokenSeconds || stamp > now+h2TokenSeconds || !hmac.Equal(mac[:], token[32:]) {
		return id, 0, false
	}
	copy(id[:], token[:16])
	return id, binary.BigEndian.Uint64(token[16:24]), true
}
