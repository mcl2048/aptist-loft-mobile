// Package hyrakenpro implements an independent hybrid-authenticated TLS 1.3
// multiplexed tunnel over raw TCP or bidirectional gRPC over HTTP/2.
package hyrakenpro

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"loft.local/hydra"
	"loft.local/trafficprofile"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	TransportAuto         = "auto"
	TransportTCP          = "tcp"
	TransportGRPC         = "grpc"
	SuiteAuto             = "auto"
	SuiteAES256GCM        = "aes-256-gcm"
	SuiteChaCha20Poly1305 = "chacha20-poly1305"
	SuiteAsconAEAD128     = "ascon-aead128"
	// SuiteRoccaS prefers Rocca-S and authenticates a ChaCha fallback capability.
	SuiteRoccaS  = "rocca-s"
	rawALPN      = "hyraken-pro/1"
	maxStreams   = 64
	maxSessions  = 8
	maxTarget    = 1024
	maxPacket    = 65507
	maxFrameData = 16384
)

// ClientConfig describes a verified TLS endpoint; URL must use https.
type ClientConfig struct {
	HydraObserver                           func(int, int) `json:"-"`
	URL, Seed, Transport, Suite, Congestion string
	PacketEncoding                          string
	TLSConfig                               *tls.Config
	CertificatePin                          string
	DialContext                             func(context.Context, string, string) (net.Conn, error)
	Profile                                 *trafficprofile.Profile
	Connections                             int
	ElasticMux                              bool
	Hydra                                   *hydra.Config
	// HydraScope only affects local sending shapes; record keys stay unchanged.
	HydraScope string `json:"hydra_scope,omitempty"`
	hydraSeed  [32]byte
	owner      context.Context
}

// ServerConfig never grants target-dialing authority; accepted streams belong to the router.
type ServerConfig struct {
	Seed, Path, Transport, Suite, Congestion string
	PacketEncoding                           string
	Profile                                  *trafficprofile.Profile
	Fallback                                 http.Handler
	Hydra                                    *hydra.Config
	// HydraScope only affects local sending shapes; record keys stay unchanged.
	HydraScope string `json:"hydra_scope,omitempty"`
	hydraSeed  [32]byte
}

// HydraScopeForLabel preserves existing tag bytes in an opaque local sender
// scope. It changes shaping context only, never authentication or record keys.
func HydraScopeForLabel(label string) string {
	h := sha256.New()
	writeField(h, []byte("hyraken-pro/local-label/v2"))
	writeField(h, []byte(label))
	return hex.EncodeToString(h.Sum(nil))
}

// HydraScope is local sender context and never enters authentication or wire.
func validateHydraScope(scope string) error {
	if len(scope) > 256 || !utf8.ValidString(scope) {
		return errors.New("hyrakenpro: invalid local Hydra scope")
	}
	for _, r := range scope {
		if unicode.IsControl(r) {
			return errors.New("hyrakenpro: invalid local Hydra scope")
		}
	}
	return nil
}

func validateSeed(s string) error {
	if len(s) < 32 || len(s) > 256 || strings.TrimSpace(s) != s {
		return errors.New("hyrakenpro: seed must contain 32..256 bytes")
	}
	return nil
}
func normalizeModes(transport, suite, congestion *string) error {
	if *transport == "" {
		*transport = TransportAuto
	}
	if *transport != TransportAuto && *transport != TransportTCP && *transport != TransportGRPC {
		return errors.New("hyrakenpro: invalid transport")
	}
	if *suite == "" {
		*suite = SuiteAuto
	}
	// Requested policy survives normalization. Availability is negotiated before
	// newCiphers; the raw Rocca factory still refuses unsupported AES-NI builds.
	switch *suite {
	case SuiteAuto, SuiteAES256GCM, SuiteChaCha20Poly1305, SuiteRoccaS, SuiteAsconAEAD128:
	default:
		return errors.New("hyrakenpro: invalid suite")
	}
	if *congestion == "" {
		*congestion = "beast"
	}
	if *congestion != "beast" && *congestion != "bbr" {
		return errors.New("hyrakenpro: invalid congestion")
	}
	return nil
}
func normalizeHydra(p *hydra.Config) (*hydra.Config, error) {
	if p == nil {
		return nil, nil
	}
	v, e := hydra.Normalize(*p)
	if e != nil {
		return nil, e
	}
	return &v, nil
}
func normalizePacketEncoding(s *string) error {
	if *s == "none" {
		*s = ""
	}
	if *s != "" && *s != "xudp" {
		return errors.New("hyrakenpro: unsupported packet encoding")
	}
	return nil
}
func validPath(s string) bool {
	return len(s) > 0 && len(s) <= 1024 && s[0] == '/' && !strings.ContainsAny(s, "?#\r\n\x00")
}
func normalizeClientConfig(c ClientConfig) (ClientConfig, *url.URL, error) {
	c.hydraSeed = [32]byte{}
	if e := validateHydraScope(c.HydraScope); e != nil {
		return c, nil, e
	}
	if e := normalizePacketEncoding(&c.PacketEncoding); e != nil {
		return c, nil, e
	}
	if e := validateSeed(c.Seed); e != nil {
		return c, nil, e
	}
	u, e := url.Parse(c.URL)
	if e != nil {
		return c, nil, e
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || !validPath(u.Path) {
		return c, nil, errors.New("hyrakenpro: absolute HTTPS endpoint with path required")
	}
	if e = normalizeModes(&c.Transport, &c.Suite, &c.Congestion); e != nil {
		return c, nil, e
	}
	if c.Connections < 0 || c.Connections > maxSessions {
		return c, nil, errors.New("hyrakenpro: connections must be 1..8")
	}
	if c.Connections == 0 {
		c.Connections = 4
	}
	if c.TLSConfig != nil {
		if c.TLSConfig.InsecureSkipVerify {
			return c, nil, errors.New("hyrakenpro: TLS verification required")
		}
		c.TLSConfig = c.TLSConfig.Clone()
		if c.TLSConfig.MaxVersion != 0 && c.TLSConfig.MaxVersion < tls.VersionTLS13 {
			return c, nil, errors.New("hyrakenpro: TLS 1.3 required")
		}
	}
	if c.TLSConfig == nil {
		c.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	}
	if c.TLSConfig.ClientSessionCache == nil {
		c.TLSConfig.ClientSessionCache = tls.NewLRUClientSessionCache(32)
	}
	if c.CertificatePin != "" {
		p, e := base64.StdEncoding.Strict().DecodeString(c.CertificatePin)
		if e != nil || len(p) != 32 {
			return c, nil, errors.New("hyrakenpro: invalid SPKI SHA256 pin")
		}
	}
	c.Profile, e = NormalizeChameleonProfile(c.Profile)
	if e != nil {
		return c, nil, e
	}
	c.Hydra, e = normalizeHydra(c.Hydra)
	if e == nil && c.Hydra != nil && c.Hydra.Enabled {
		scope := c.HydraScope
		if scope == "" {
			scope = u.String()
		}
		// This seed belongs only to local shaping, outside the record key KDF.
		c.hydraSeed = domainMAC([]byte(c.Seed), "hydra-node/v2", "", u.Path, []byte(scope))
	}
	return c, u, e
}
func normalizeServerConfig(c ServerConfig) (ServerConfig, error) {
	c.hydraSeed = [32]byte{}
	if e := validateHydraScope(c.HydraScope); e != nil {
		return c, e
	}
	if e := normalizePacketEncoding(&c.PacketEncoding); e != nil {
		return c, e
	}
	if e := validateSeed(c.Seed); e != nil {
		return c, e
	}
	if !validPath(c.Path) {
		return c, errors.New("hyrakenpro: invalid path")
	}
	if e := normalizeModes(&c.Transport, &c.Suite, &c.Congestion); e != nil {
		return c, e
	}
	var e error
	c.Profile, e = NormalizeChameleonProfile(c.Profile)
	if e != nil {
		return c, e
	}
	c.Hydra, e = normalizeHydra(c.Hydra)
	if e == nil && c.Hydra != nil && c.Hydra.Enabled {
		scope := c.HydraScope
		if scope == "" {
			scope = c.Path
		}
		// This seed belongs only to local shaping, outside the record key KDF.
		c.hydraSeed = domainMAC([]byte(c.Seed), "hydra-node/v2", "", c.Path, []byte(scope))
	}
	return c, e
}
func clientALPN(transport string) []string {
	switch transport {
	case TransportTCP:
		return []string{rawALPN}
	case TransportGRPC:
		return []string{"h2"}
	default:
		return []string{"h2", rawALPN}
	}
}
