package hyrakennw

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"loft.local/hydra"
	"loft.local/trafficprofile"
)

func waitProfile(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// NominalBytesPerSecond is the paired per-node application budget. Zero selects
// a bounded 384 decimal Mbps target, not a measurement of available capacity.
func NominalBytesPerSecond(mode string, mbps uint64) uint64 {
	if mbps == 0 {
		mbps = 384
	}
	bps := mbps * 125000
	if mode == "flash" || mode == "" {
		bps = bps * 85 / 100
	}
	return bps
}
func NormalizeProfile(p *trafficprofile.Profile) (*trafficprofile.Profile, error) {
	return trafficprofile.Normalize(p)
}
func validName(name string) bool {
	if name == "" || len(name) > 253 || !utf8.ValidString(name) || strings.ContainsAny(name, " /\\?#@%[]\r\n\x00") {
		return false
	}
	if net.ParseIP(name) != nil {
		return true
	}
	for _, part := range strings.Split(name, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, r := range part {
			if r != '-' && !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') {
				return false
			}
		}
	}
	return true
}
func normalizeCommon(seed string, shell, name, mode *string, bandwidth uint64, profile **trafficprofile.Profile, policy **hydra.Config) error {
	if len(seed) < 32 || len(seed) > 256 || !utf8.ValidString(seed) || strings.TrimSpace(seed) != seed {
		return errors.New("N(W): auth seed must contain 32..256 bytes")
	}
	for _, r := range seed {
		if unicode.IsControl(r) {
			return errors.New("N(W): invalid auth seed")
		}
	}
	if *shell == "" {
		*shell = "tls"
	}
	if *shell != "none" && *shell != "http" && *shell != "tls" {
		return errors.New("N(W): unsupported OpenSnell shell")
	}
	if *name == "" {
		*name = "gateway.local"
	}
	if !validName(*name) {
		return errors.New("N(W): invalid shell Host/SNI")
	}
	if *mode == "" {
		*mode = "flash"
	}
	if *mode != "flash" && *mode != "beast" || bandwidth > 100000 {
		return errors.New("N(W): invalid mode or bandwidth")
	}
	p, err := NormalizeProfile(*profile)
	if err != nil {
		return err
	}
	*profile = p
	if *policy != nil {
		p, err := hydra.Normalize(**policy)
		if err != nil {
			return err
		}
		*policy = &p
	}
	return nil
}
