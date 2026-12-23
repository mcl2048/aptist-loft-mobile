package hyrakennw

import (
	"net"
	"time"
)

// EdgeUDPStats describes the parent's admitted socket, not inferred WAN loss.
// Buffers are the values read back from the kernel; unsupported counters stay
// explicitly unavailable. No payload, credential or provider text is retained.
type EdgeUDPStats struct {
	ReceivedBytes, SentBytes, DroppedPackets uint64
	ReadBlockedNS, WriteBlockedNS            uint64
	ReadBufferBytes, WriteBufferBytes        int
	ReadBufferSet, WriteBufferSet            bool
	DropCounterSupported                     bool
}

// EdgeQUICStats is a typed, optional snapshot from the H3 owner. Loss counts
// refer to this client's outgoing packets; they cannot measure edge download
// loss or establish the cause of a slow application response.
type EdgeQUICStats struct {
	RTTMS               int64              `json:"rtt_ms"`
	RTTDeviationMS      int64              `json:"rtt_deviation_ms"`
	SentBytes           uint64             `json:"sent_bytes"`
	ReceivedBytes       uint64             `json:"received_bytes"`
	SentPackets         uint64             `json:"sent_packets"`
	ReceivedPackets     uint64             `json:"received_packets"`
	OutgoingLostPackets uint64             `json:"outgoing_lost_packets"`
	ReceiveWindows      EdgeReceiveWindows `json:"receive_windows"`
}

// POST times are cumulative from the request start. QueueEpochMS is the age
// of the oldest busy FIFO epoch, not an exact per-byte enqueue timestamp.
type edgePOSTStats struct {
	Protocol       string `json:"protocol"`
	QueueEpochMS   int64  `json:"queue_epoch_ms"`
	BacklogBytes   int    `json:"backlog_bytes"`
	RequestWriteMS int64  `json:"request_write_ms"`
	HeadersMS      int64  `json:"headers_ms"`
	ConfirmationMS int64  `json:"confirmation_ms"`
	Confirmed      bool   `json:"confirmed"`
}

type edgeQualityStats struct {
	Protocol       string `json:"protocol"`
	Endpoint       string `json:"endpoint"`
	TargetID       uint64 `json:"target_id"`
	Parallel       int    `json:"parallel"`
	Bytes          uint64 `json:"bytes"`
	SampleMS       int64  `json:"sample_ms"`
	BytesPerSecond uint64 `json:"bytes_per_second"`
	Degraded       bool   `json:"degraded"`
}

// RecordEdgeUDPObservation links parent-side UDP resource evidence to the same
// private, bounded phase log as the child. Socket owners bound call frequency.
func RecordEdgeUDPObservation(scope string, ipc, peer net.Addr, started time.Time, stats EdgeUDPStats) {
	if phaseLogPath == "" {
		return
	}
	logPhase(scope, "edge_udp", started, nil, 0, phaseDetails{
		IPC: phaseAddress(ipc), Peer: phaseAddress(peer), UDP: &stats,
	})
}
