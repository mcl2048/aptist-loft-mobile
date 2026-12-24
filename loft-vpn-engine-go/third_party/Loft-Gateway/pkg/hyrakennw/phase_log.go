package hyrakennw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

const phaseLogPath = ""

var phaseLogMu sync.Mutex

type phaseDetails struct {
	Carrier, IPC, Peer string
	Sequence           uint64
	Bytes              int
	TLSResumed         bool
	PingACKs           uint64
	UDP                *EdgeUDPStats
	QUIC               *EdgeQUICStats
	POST               *edgePOSTStats
	Quality            *edgeQualityStats
	Bond               *bondPhaseDetails
}

type bondPhaseDetails struct {
	ID         string                      `json:"id,omitempty"`
	Window     int                         `json:"window,omitempty"`
	Recovered  uint64                      `json:"recovered,omitempty"`
	Reinjected uint64                      `json:"reinjected,omitempty"`
	Paths      *[bondPaths]bondPhasePath   `json:"paths,omitempty"`
	Setup      *[bondPaths]bondSetupTiming `json:"setup,omitempty"`
}

// Each timestamp is relative to the start of the same logical bond dial.
type bondSetupTiming struct {
	CarrierReadyMS int64 `json:"carrier_ready_ms,omitempty"`
	OpenMS         int64 `json:"open_ms,omitempty"`
	AttachMS       int64 `json:"attach_ms,omitempty"`
}

type bondPhasePath struct {
	RTTMS    int64  `json:"rtt_ms"`
	Sent     uint64 `json:"sent"`
	Received uint64 `json:"received"`
	Receipts uint64 `json:"receipts"`
}

func phaseAddress(address net.Addr) string {
	if address == nil || phaseLogPath == "" {
		return ""
	}
	return phaseIdentity(address.String())
}

func phaseIdentity(identity string) string {
	if phaseLogPath == "" {
		return ""
	}
	hash := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(hash[:])
}

// RecordHTTP2Endpoint links the authenticated parent IPC socket to its actual
// WAN peer without logging addresses, names, credentials or provider prose.
func RecordHTTP2Endpoint(scope string, ipc, peer net.Addr, started time.Time, err error) {
	if phaseLogPath == "" {
		return
	}
	logPhase(scope, "parent_tcp_dial", started, err, 0, phaseDetails{IPC: phaseAddress(ipc), Peer: phaseAddress(peer)})
}

func phaseLogFile() string {
	prefix := os.Getenv("LOFT_HYRAKEN_NW_PHASE_LOG")
	if prefix == "" {
		return ""
	}
	// Each managed generation owns its own file and byte ceiling, including
	// overlapping generations during a configuration update.
	return prefix + "." + strconv.Itoa(os.Getpid()) + ".jsonl"
}

// Explicit local diagnostics contain only stages, elapsed time and error
// classes. They never include credentials, payloads or provider error text.
// The opt-in file is private and bounded; logging cannot fail a business flow.
func logPhase(scope, stage string, started time.Time, err error, status int, details ...phaseDetails) {
	if phaseLogPath == "" {
		return
	}
	kind := "none"
	if err != nil {
		switch {
		case errors.Is(err, ErrMultipathBusy):
			kind = "busy"
		case errors.Is(err, context.DeadlineExceeded):
			kind = "deadline"
		case errors.Is(err, context.Canceled):
			kind = "canceled"
		case errors.Is(err, io.EOF):
			kind = "eof"
		default:
			var network net.Error
			if errors.As(err, &network) && network.Timeout() {
				kind = "timeout"
			} else {
				kind = "error"
			}
		}
	}
	scopeHash := sha256.Sum256([]byte(scope))
	event := struct {
		Time       string            `json:"time"`
		Scope      string            `json:"scope"`
		Stage      string            `json:"stage"`
		ElapsedMS  int64             `json:"elapsed_ms"`
		ErrorKind  string            `json:"error_kind"`
		ErrorType  string            `json:"error_type,omitempty"`
		HTTPStatus int               `json:"http_status,omitempty"`
		Carrier    string            `json:"carrier,omitempty"`
		IPC        string            `json:"ipc,omitempty"`
		Peer       string            `json:"peer,omitempty"`
		Sequence   uint64            `json:"sequence,omitempty"`
		Bytes      int               `json:"bytes,omitempty"`
		TLSResumed bool              `json:"tls_resumed,omitempty"`
		PingACKs   uint64            `json:"ping_acks,omitempty"`
		UDP        *EdgeUDPStats     `json:"edge_udp,omitempty"`
		QUIC       *EdgeQUICStats    `json:"edge_quic,omitempty"`
		POST       *edgePOSTStats    `json:"edge_post,omitempty"`
		Quality    *edgeQualityStats `json:"edge_quality,omitempty"`
		Bond       *bondPhaseDetails `json:"bond,omitempty"`
	}{Time: time.Now().UTC().Format(time.RFC3339Nano), Scope: hex.EncodeToString(scopeHash[:]), Stage: stage,
		ElapsedMS: time.Since(started).Milliseconds(), ErrorKind: kind, HTTPStatus: status}
	if len(details) != 0 {
		d := details[0]
		event.Carrier = d.Carrier
		event.IPC = d.IPC
		event.Peer = d.Peer
		event.Sequence = d.Sequence
		event.Bytes = d.Bytes
		event.TLSResumed = d.TLSResumed
		event.PingACKs = d.PingACKs
		event.UDP = d.UDP
		event.QUIC = d.QUIC
		event.POST = d.POST
		event.Quality = d.Quality
		event.Bond = d.Bond
	}
	if err != nil {
		event.ErrorType = fmt.Sprintf("%T", err)
	}
	data, _ := json.Marshal(event)
	data = append(data, '\n')
	phaseLogMu.Lock()
	defer phaseLogMu.Unlock()
	if info, err := os.Lstat(phaseLogPath); err == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0) {
		return
	}
	file, err := os.OpenFile(phaseLogPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err == nil && info.Mode().IsRegular() && info.Size()+int64(len(data)) <= 64<<10 {
		_, _ = file.Write(data)
	}
}
