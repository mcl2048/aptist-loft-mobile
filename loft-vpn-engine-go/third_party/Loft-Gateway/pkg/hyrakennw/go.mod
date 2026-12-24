module loft.local/hyrakennw

go 1.26.0

toolchain go1.27.5

require (
	github.com/gorilla/websocket v1.5.4-0.20240701034025-d67f41855da4
	github.com/sagernet/smux v1.5.50-sing-box-mod.1
	golang.org/x/crypto v0.60.0
	golang.org/x/sync v0.25.0
	golang.org/x/time v0.5.0
	loft.local/hydra v0.0.0
	loft.local/trafficprofile v0.0.0
)

require golang.org/x/net v0.63.0 // indirect

require (
	github.com/sagernet/sing v0.7.14 // indirect
	golang.org/x/sys v0.50.0
)

replace loft.local/hydra => ../../modules/firewall/hydra

replace loft.local/trafficprofile => ../trafficprofile
