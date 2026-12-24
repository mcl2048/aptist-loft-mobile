package hyrakennw

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type eraseFirstSymbol struct {
	net.Conn
	erased *atomic.Bool
}

func (path eraseFirstSymbol) Write(packet []byte) (int, error) {
	if len(packet) >= bondHeaderSize && packet[8] < 2 && path.erased.CompareAndSwap(false, true) {
		return len(packet), nil
	}
	return path.Conn.Write(packet)
}

func TestMobileBondIdleAndRepair(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	sender, receiver := newBondConn(ctx, nil), newBondConn(ctx, nil)
	defer func() { cancel(); _ = sender.Close(); _ = receiver.Close() }()
	var erased atomic.Bool
	for index := range bondPaths {
		left, right := net.Pipe()
		if err := sender.addPath(index, eraseFirstSymbol{Conn: left, erased: &erased}); err != nil {
			t.Fatal(err)
		}
		if err := receiver.addPath(index, right); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(350 * time.Millisecond)
	deadline := time.Now().Add(3 * time.Second)
	_ = sender.SetDeadline(deadline)
	_ = receiver.SetDeadline(deadline)
	payload := bytes.Repeat([]byte("fragment"), 999)
	if _, err := sender.Write(payload); err != nil {
		t.Fatal(err)
	}
	result := make([]byte, len(payload))
	if _, err := io.ReadFull(receiver, result); err != nil || !bytes.Equal(result, payload) || !erased.Load() || receiver.recovered.Load() != 1 {
		t.Fatalf("repair did not restore the erased fragment: %v, recovered %d", err, receiver.recovered.Load())
	}
	if sender.window != 8 || receiver.window != 8 {
		t.Fatal("mobile bond did not start with bounded eight-block credit")
	}
}
