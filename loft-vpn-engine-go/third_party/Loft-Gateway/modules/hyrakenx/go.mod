module loft.local/hyrakenx

go 1.26.0

toolchain go1.27.5

require (
	github.com/sagernet/quic-go v0.61.0-sing-box-mod.7
	golang.org/x/crypto v0.60.0
	golang.org/x/sys v0.50.0
	loft.local/hydra v0.0.0
)

require (
	github.com/gorilla/websocket v1.5.4-0.20240701034025-d67f41855da4 // indirect
	github.com/sagernet/sing v0.7.14 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/time v0.5.0 // indirect
	loft.local/trafficprofile v0.0.0 // indirect
)

require (
	github.com/andybalholm/brotli v1.2.7 // indirect
	github.com/klauspost/compress v1.20.2 // indirect
	github.com/metacubex/utls v1.8.7 // indirect
	golang.org/x/exp v0.0.0-20240904232852-e7e105dedf7e // indirect
	golang.org/x/net v0.64.0 // indirect
	loft.local/hyrakennw v0.0.0
)

replace github.com/sagernet/quic-go => ../../pkg/hyrakenquic

replace loft.local/hydra => ../firewall/hydra

replace loft.local/hyrakennw => ../../pkg/hyrakennw

replace loft.local/trafficprofile => ../../pkg/trafficprofile
