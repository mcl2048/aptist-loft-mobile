package upstream

import "net"

type packetFrameWriter interface{ WritePacketFrame([]byte) (int, error) }
type Snell struct{ net.Conn }
