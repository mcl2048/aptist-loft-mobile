//go:build linux

package hyrakennw

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

var beastFallback sync.Once

// Probe the same immutable socket policy on one owned, unconnected TCP FD.
// A verified CUBIC fallback benefits from smaller WS failure domains; measured
// BBR/Brutal selection retains the existing four-stream target. Probe failure
// is conservative, and never changes a system-wide default or creates traffic.
// The real WAN socket is still independently configured/verified by its owner.
func webSocketPoolTarget(mode string, mbps uint64) int32 {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return wsTargetStreams
	}
	// Closing this owned descriptor is final; retrying close could hit a reused FD.
	defer func() { _ = unix.Close(fd) }()
	if err := applySocket(fd, mode, mbps); err != nil {
		return wsTargetStreams
	}
	sender, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	if err == nil && sender == "cubic" {
		return 2
	}
	return wsTargetStreams
}

// ApplyUDP touches only this owned socket. UDP/inner QUIC loss recovery stays
// with the application; the outer native relay adds bounded nominal pacing and
// receive headroom, never a second congestion window or a system-wide sysctl.
func ApplyUDP(c net.Conn, mode string, mbps uint64) error {
	if c == nil {
		return errors.New("N(W): missing native socket")
	}
	if mode != "flash" && mode != "beast" || mbps > 100000 {
		return errors.New("N(W): invalid native profile")
	}
	socket, ok := c.(syscall.Conn)
	if !ok {
		return nil
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		for _, option := range []int{unix.SO_RCVBUF, unix.SO_SNDBUF} {
			if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, option, min(1<<20, protocolResources.receive)); e != nil {
				optionErr = e
				return
			}
		}
		optionErr = unix.SetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_MAX_PACING_RATE, NominalBytesPerSecond(mode, mbps))
	})
	if err != nil {
		return err
	}
	return optionErr
}

// ApplyTCP must run before wrappers hide the actual socket. A managed IPC
// wrapper has no FD: its parent already executes this same immutable policy.
// Kernel cwnd, recovery, MSS, receive autotuning and retransmissions keep their
// sole kernel owner. No system-wide congestion algorithm or qdisc is changed.
func ApplyTCP(c net.Conn, mode string, mbps uint64) error {
	if c == nil {
		return errors.New("N(W): missing TCP connection")
	}
	if mode == "" {
		mode = "flash"
	}
	if mode != "flash" && mode != "beast" || mbps > 100000 {
		return errors.New("N(W): invalid TCP profile")
	}
	socket, ok := c.(syscall.Conn)
	if !ok {
		return nil
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var optionErr error
	err = raw.Control(func(fd uintptr) { optionErr = applySocket(int(fd), mode, mbps) })
	if err != nil {
		return err
	}
	return optionErr
}
func selectSender(fd int, name string) error {
	current, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	if err != nil {
		return err
	}
	if current != name {
		if err := unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, name); err != nil {
			return err
		}
	}
	actual, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	if err != nil {
		return err
	}
	if actual != name {
		return errors.New("N(W): TCP sender verification failed")
	}
	return nil
}
func applySocket(fd int, mode string, mbps uint64) error {
	bps := NominalBytesPerSecond(mode, mbps)
	brutal := false
	if mode == "beast" {
		if selectSender(fd, "brutal") == nil {
			var params [20]byte
			binary.LittleEndian.PutUint64(params[:8], bps)
			binary.LittleEndian.PutUint32(params[8:12], 25)
			brutal = unix.SetsockoptString(fd, unix.IPPROTO_TCP, 23301, string(params[:])) == nil
		}
	}
	if !brutal {
		if err := selectSender(fd, "bbr"); err != nil {
			if err := selectSender(fd, "cubic"); err != nil {
				return fmt.Errorf("N(W): TCP fallback: %w", err)
			}
		}
		if mode == "beast" {
			beastFallback.Do(func() {
				log.Print("[Hyraken N(W)] TCP Brutal unavailable; using verified kernel BBR/CUBIC with bounded Beast pacing")
			})
		}
	}
	// Beast reserves retransmission headroom; Flash retains ordinary TCP loss
	// recovery and its exact 85% nominal application budget.
	ceiling := bps
	if mode == "beast" {
		ceiling = bps * 5 / 2
	}
	if err := unix.SetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_MAX_PACING_RATE, ceiling); err != nil {
		return fmt.Errorf("N(W): TCP pacing: %w", err)
	}
	for _, o := range []struct{ level, name, value int }{
		{unix.IPPROTO_TCP, unix.TCP_NODELAY, 1}, {unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 45000}, {unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 256 << 10},
		{unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1}, {unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, 30}, {unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, 10}, {unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 3},
	} {
		if err := unix.SetsockoptInt(fd, o.level, o.name, o.value); err != nil {
			return fmt.Errorf("N(W): TCP option %d: %w", o.name, err)
		}
	}
	return nil
}
