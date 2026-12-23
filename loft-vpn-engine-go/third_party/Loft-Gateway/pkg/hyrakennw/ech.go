package hyrakennw

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// MaxECHConfigList bounds DNS, IPC and administrator-supplied public configs.
// ECH private keys remain at the CDN, never at the client or origin.
const MaxECHConfigList = 16 << 10

// ECHConfigTarget selects a read-only operation on the authenticated parent
// bridge. The route supplies the name; this is never a public destination.
const ECHConfigTarget = "ech-config.hyraken-nw.invalid:1"

// ECHOptions protects client-to-CDN TLS. Config is a canonical base64
// ECHConfigList; an empty value uses the parent's configured DNS policy.
type ECHOptions struct {
	Enabled       bool
	Config        string
	ResolveConfig func(context.Context, string) ([]byte, time.Duration, error)
}

// ParseECHConfigList validates the bounded serialized list. crypto/tls owns
// HPKE support, config contents and ECH acceptance; this validates framing.
func ParseECHConfigList(value string) ([]byte, error) {
	if len(value) > base64.StdEncoding.EncodedLen(MaxECHConfigList) || strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("N(W): invalid ECH config encoding or size")
	}
	data, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || base64.StdEncoding.EncodeToString(data) != value {
		return nil, errors.New("N(W): invalid ECH config encoding")
	}
	if err := ValidateECHConfigList(data); err != nil {
		return nil, err
	}
	return data, nil
}

// ValidateECHConfigList rejects empty, oversized and truncated DNS/IPC data.
func ValidateECHConfigList(data []byte) error {
	if len(data) < 6 || len(data) > MaxECHConfigList || int(binary.BigEndian.Uint16(data)) != len(data)-2 {
		return errors.New("N(W): invalid ECH config list")
	}
	supported := false
	for rest := data[2:]; len(rest) != 0; {
		if len(rest) < 4 {
			return errors.New("N(W): truncated ECH config")
		}
		size := int(binary.BigEndian.Uint16(rest[2:]))
		if size == 0 || size > len(rest)-4 {
			return errors.New("N(W): truncated ECH config contents")
		}
		supported = supported || binary.BigEndian.Uint16(rest) == 0xfe0d
		rest = rest[4+size:]
	}
	if !supported {
		return errors.New("N(W): no supported ECH config")
	}
	return nil
}

// ValidateECHOptions is shared by control-plane and transport readers.
func ValidateECHOptions(enabled bool, config string, cdn bool, name string) error {
	if !enabled {
		if config != "" {
			return errors.New("N(W): ECH config requires ECH")
		}
		return nil
	}
	if !cdn || !validName(name) || net.ParseIP(name) != nil {
		return errors.New("N(W): ECH requires a CDN carrier and a DNS TLS server name")
	}
	if config != "" {
		_, err := ParseECHConfigList(config)
		return err
	}
	return nil
}

type echClient struct {
	name    string
	resolve func(context.Context, string) ([]byte, time.Duration, error)
	gate    chan struct{}
	mu      sync.Mutex
	data    []byte
	expires time.Time
	static  bool
	version uint64
}

func newECHClient(options ECHOptions, cdn bool, name string) (*echClient, error) {
	if err := ValidateECHOptions(options.Enabled, options.Config, cdn, name); err != nil {
		return nil, err
	}
	if !options.Enabled {
		return nil, nil
	}
	state := &echClient{name: name, resolve: options.ResolveConfig, gate: make(chan struct{}, 1)}
	if options.Config != "" {
		data, err := ParseECHConfigList(options.Config)
		if err != nil {
			return nil, err
		}
		state.data, state.static = data, true
	} else if options.ResolveConfig == nil {
		return nil, errors.New("N(W): automatic ECH requires managed DNS")
	}
	return state, nil
}

func (state *echClient) cached() []byte {
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.data) != 0 && (state.static || time.Now().Before(state.expires)) {
		return slices.Clone(state.data)
	}
	return nil
}

func (state *echClient) config(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if data := state.cached(); data != nil {
		return data, nil
	}
	// One lookup per immutable client. Waiters keep their own deadline;
	// canceled lookups cannot poison another caller or spawn background work.
	select {
	case state.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-state.gate }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if data := state.cached(); data != nil {
		return data, nil
	}
	state.mu.Lock()
	version := state.version
	state.mu.Unlock()
	data, ttl, err := state.resolve(ctx, state.name)
	if err != nil {
		return nil, fmt.Errorf("N(W): managed ECH lookup: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateECHConfigList(data); err != nil {
		return nil, err
	}
	state.mu.Lock()
	// A concurrent handshake can install authenticated retry configs while
	// DNS is in flight. Its newer evidence must not be overwritten by that read.
	if state.version != version && (state.static || time.Now().Before(state.expires)) {
		data = slices.Clone(state.data)
		state.mu.Unlock()
		return data, nil
	}
	state.data = slices.Clone(data)
	state.expires = time.Now().Add(max(0, min(ttl, time.Hour)))
	state.version++
	state.mu.Unlock()
	return slices.Clone(data), nil
}

func (client *Client) configureECH(ctx context.Context, config *tls.Config) error {
	if client.ech == nil {
		return nil
	}
	data, err := client.ech.config(ctx)
	if err != nil {
		return err
	}
	config.MinVersion, config.EncryptedClientHelloConfigList = tls.VersionTLS13, data
	verify := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if !state.ECHAccepted {
			return errors.New("N(W): ECH was not accepted")
		}
		if verify != nil {
			return verify(state)
		}
		return nil
	}
	// Leave RejectionVerify nil: crypto/tls must authenticate the provider's
	// public-name certificate, even with allow_insecure enabled.
	return nil
}

func (client *Client) retryECH(ctx context.Context, err error) bool {
	if client.ech == nil || ctx.Err() != nil || client.ctx.Err() != nil {
		return false
	}
	// Joined certificate, policy or cancellation errors cannot authorize a
	// retry. Only a single-chain authenticated TLS ECH rejection qualifies.
	for err != nil {
		if rejected, ok := err.(*tls.ECHRejectionError); ok {
			if ValidateECHConfigList(rejected.RetryConfigList) != nil {
				return false
			}
			client.ech.mu.Lock()
			client.ech.data = slices.Clone(rejected.RetryConfigList)
			client.ech.version++
			// Provider-authenticated retry configs have no DNS TTL. Automatic
			// clients cache them briefly; explicit configs remain client-scoped.
			client.ech.expires = time.Now().Add(time.Minute)
			client.ech.mu.Unlock()
			return true
		}
		wrapped, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = wrapped.Unwrap()
	}
	return false
}

// ReadECHConfig consumes one finite parent reply; no query name is sent.
func ReadECHConfig(conn net.Conn) ([]byte, time.Duration, error) {
	var header [6]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, 0, err
	}
	size := int(binary.BigEndian.Uint16(header[:2]))
	if size < 6 || size > MaxECHConfigList {
		return nil, 0, errors.New("N(W): invalid ECH bridge response size")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(conn, data); err != nil {
		return nil, 0, err
	}
	if err := ValidateECHConfigList(data); err != nil {
		return nil, 0, err
	}
	return data, time.Duration(binary.BigEndian.Uint32(header[2:])) * time.Second, nil
}
