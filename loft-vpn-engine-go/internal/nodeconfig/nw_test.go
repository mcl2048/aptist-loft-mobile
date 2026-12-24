package nodeconfig

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNWExporterOptions(t *testing.T) {
	prefix := "hyraken-nw://" + strings.Repeat("a", 32) + "@node.invalid:443?"
	base := "sni=inner.invalid&obfs=tls&mode=flash&bandwidth_mbps=0&connections=4&elastic_mux=0&engine=naive&udp_transport=tcp&traffic_profile=auto"
	for _, options := range []string{
		"",
		base,
		base + "&websocket_cdn_mode=1&ws_host=edge.invalid&ws_path=%2Fsocket&ws_server_name=outer.invalid",
		base + "&http2_cdn_mode=1&h2_host=edge.invalid",
		base + "&http2_cdn_mode=1&edge_http3=1",
		base + "&http2_cdn_mode=1&edge_http3=1&edge_http2_http3=1",
		"udp_transport=native",
		"multipath=1&elastic_mux=1",
		"websocket_cdn_mode=1&ech=1&ech_config=AAX%2BDQABAA%3D%3D",
	} {
		parsed, err := Parse(prefix + options)
		if err != nil || parsed.Protocol != "hyraken-nw" || parsed.Connections != 4 {
			t.Fatalf("exporter rejected: %v", err)
		}
		if encoded, _ := json.Marshal(parsed); string(encoded) != "{}" {
			t.Fatal("node credentials exposed")
		}
	}
	for _, options := range []string{
		"obfs=x",
		"mode=x",
		"engine=x",
		"connections=9",
		"connections=0",
		"bandwidth_mbps=100001",
		"elastic_mux=true",
		"multipath=1",
		"multipath=0&elastic_mux=1",
		"multipath=%31&elastic_mux=1",
		"multipath=1&elastic_mux=1&connections=2",
		"multipath=1&elastic_mux=1&udp_transport=native",
		"multipath=1&elastic_mux=1&fec=1",
		"udp_transport=udp",
		"traffic_profile=unknown",
		"http2_cdn_mode=1&websocket_cdn_mode=1",
		"edge_http3=1",
		"http2_cdn_mode=1&edge_http2_http3=1",
		"ws_host=unowned.invalid",
		"allow_insecure=1",
		"websocket_cdn_mode=1&ech=1",
		"ech_config=x",
		"http2_cdn_mode=1&ech=1&ech_config=YWJj",
		"udp_transport=native&http2_cdn_mode=1",
		"http2_cdn_mode=1&h2_path=%2F%3F",
		"http2_cdn_mode=1&h2_host=bad%2Fhost",
		"unsupported=1",
		"engine=naive&engine=ghostx",
	} {
		if _, err := Parse(prefix + options); err == nil || strings.Contains(err.Error(), "node.invalid") {
			t.Errorf("invalid option admitted: %s", options)
		}
	}
}
