package hyrakennw

import "time"

// The caller removes measured baseline RTT, keeping request-write backpressure
// as a lower bound. Only a batch that fills the current limit estimates speed;
// short control batches can spend most of their time awaiting confirmation.
// Target one second of observed work, grow by at most 2x, and keep the unchanged
// 4..64-KiB entity ceiling.
// This only packetizes the FIFO's original bytes; failed POSTs are never retried.
func h2ConfirmedChunkLimit(current, count int, elapsed time.Duration) int {
	if count < current {
		return current
	}
	target := h2ChunkSize
	if elapsed > 0 {
		target = int(min(int64(h2ChunkSize), int64(count)*int64(time.Second)/int64(elapsed)))
	}
	target = min(target, 2*current)
	target = max(4<<10, target/(4<<10)*(4<<10))
	return min(h2ChunkSize, target)
}
