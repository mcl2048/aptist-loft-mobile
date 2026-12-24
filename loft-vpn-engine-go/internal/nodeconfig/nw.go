package nodeconfig

import (
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	nw "loft.local/hyrakennw"
	"loft.local/trafficprofile"
)

func parseNW(cfg *Config, endpoint *url.URL, query url.Values) (*Config, error) {
	if !utf8.Valid(cfg.Seed) || strings.IndexFunc(string(cfg.Seed), unicode.IsControl) >= 0 {
		return nil, errInvalidNode
	}
	enabled := func(key string) bool { return query.Get(key) == "1" }
	ws, h2 := enabled("websocket_cdn_mode"), enabled("http2_cdn_mode")
	h3, dual := enabled("edge_http3"), enabled("edge_http2_http3")
	ech := enabled("ech")
	if ws && h2 || query.Has("edge_http2_http3") && (!dual || !h3) || enabled("allow_insecure") ||
		ech != query.Has("ech_config") || ech && query.Get("ech_config") == "" {
		return nil, errInvalidNode
	}
	for key, values := range query {
		value := values[0]
		if !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return nil, errInvalidNode
		}
		if !ws && strings.HasPrefix(key, "ws_") ||
			!h2 && (strings.HasPrefix(key, "h2_") || strings.HasPrefix(key, "edge_")) ||
			!h2 && !ws && (key == "ech" || key == "allow_insecure") {
			return nil, errInvalidNode
		}
		switch key {
		case "elastic_mux", "multipath", "websocket_cdn_mode", "http2_cdn_mode", "edge_http3", "edge_http2_http3", "ech", "allow_insecure":
			if !oneOf(value, "0", "1") {
				return nil, errInvalidNode
			}
		case "ws_path", "h2_path", "ws_host", "h2_host", "ws_server_name", "h2_server_name", "ech_config":
		case "sni", "mode", "engine", "obfs", "connections", "bandwidth_mbps", "traffic_profile", "udp_transport":
			if value == "" {
				return nil, errInvalidNode
			}
		default:
			return nil, errInvalidNode
		}
	}
	get := func(key, fallback string) string { return defaultValue(query.Get(key), fallback) }
	count, countErr := strconv.ParseUint(get("connections", "4"), 10, 8)
	bandwidth, rateErr := strconv.ParseUint(get("bandwidth_mbps", "0"), 10, 32)
	host := strings.ToLower(endpoint.Hostname())
	options := nw.ClientConfig{
		Server:        cfg.Address,
		ServerName:    get("sni", host),
		ObfsMode:      get("obfs", "tls"),
		Mode:          get("mode", "flash"),
		BandwidthMbps: bandwidth,
		Connections:   int(count),
		ElasticMux:    enabled("elastic_mux"),
		Multipath:     cfg.Multipath,
		UDPTransport:  get("udp_transport", "tcp"),
		WebSocket: nw.WebSocketOptions{
			WebSocketCDNMode: ws, WSPath: query.Get("ws_path"),
			WSHost: query.Get("ws_host"), WSServerName: query.Get("ws_server_name"),
		},
		HTTP2: nw.HTTP2Options{
			HTTP2CDNMode: h2, EdgeHTTP3: h3, EdgeHTTP2HTTP3: dual,
			H2Path: query.Get("h2_path"), H2Host: query.Get("h2_host"), H2ServerName: query.Get("h2_server_name"),
		},
		ECH: nw.ECHOptions{Enabled: ech, Config: query.Get("ech_config")},
	}
	if countErr != nil || count < 1 || count > 8 || rateErr != nil || bandwidth > 100000 ||
		options.Multipath && (!options.ElasticMux || count < nw.MultipathPaths || options.UDPTransport != "tcp") ||
		!validHost(options.ServerName) || !oneOf(options.Mode, "flash", "beast") ||
		!oneOf(options.ObfsMode, "tls", "http", "none") || !oneOf(get("engine", "ghostx"), "ghostx", "naive") ||
		!oneOf(options.UDPTransport, "tcp", "native") || (ws || h2) && options.UDPTransport != "tcp" {
		return nil, errInvalidNode
	}
	if nw.NormalizeWebSocket(&options.WebSocket, host) != nil || nw.NormalizeHTTP2(&options.HTTP2, host) != nil {
		return nil, errInvalidNode
	}
	name, authority := options.WebSocket.WSServerName, options.WebSocket.WSHost
	if h2 {
		name, authority = options.HTTP2.H2ServerName, options.HTTP2.H2Host
	}
	if (ws || h2) && (!validHost(name) || !validHost(authority)) || nw.ValidateECHOptions(ech, options.ECH.Config, ws || h2, name) != nil {
		return nil, errInvalidNode
	}
	if profile := get("traffic_profile", "auto"); profile != "auto" {
		if !oneOf(profile, "gaming", "streaming", "web_browsing", "wechat_voice") {
			return nil, errInvalidNode
		}
		options.Profile = &trafficprofile.Profile{Version: 1, Timing: &trafficprofile.Timing{Enabled: true, Imprint: profile, MaxDelayUS: 2000, Padding: true}}
	}
	cfg.NW = options
	cfg.Connections = options.Connections
	return cfg, nil
}
