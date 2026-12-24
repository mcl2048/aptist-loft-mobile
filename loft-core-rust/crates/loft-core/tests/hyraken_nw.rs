pub mod support;

use base64::{Engine, engine::general_purpose::STANDARD};
use loft_core::{CoreError, CoreState, NetworkPrivacyPolicy};
use zeroize::Zeroizing;

const DEFAULTS: &str = "sni=host.example&obfs=tls&mode=flash&bandwidth_mbps=0&connections=4&elastic_mux=0&engine=ghostx&udp_transport=tcp&traffic_profile=auto";

fn link(suffix: &str) -> String {
    format!("hyraken-nw://{}@Host.Example:443{suffix}", "s".repeat(32))
}

fn canonical(input: String, expected: String) {
    let mut core = CoreState::new();
    let node = core.import_node(input).unwrap();
    assert_eq!(
        core.import_node(expected.clone()),
        Err(CoreError::DuplicateNode)
    );
    let ticket = core.begin_vpn(node.id, core.snapshot().generation).unwrap();
    assert!(ticket.take_raw_node().is_err());
    support::freeze(&ticket, vec![]);
    let actual = Zeroizing::new(ticket.take_raw_node().unwrap());
    assert!(actual.as_str() == expected);
    assert!(matches!(
        ticket.take_raw_node(),
        Err(CoreError::TicketExpired)
    ));
}

#[test]
fn multipath_requires_elastic_framed_udp_and_at_least_three_connections() {
    let root = link("").replace("Host.Example", "host.example");
    let defaults = DEFAULTS.replace("elastic_mux=0", "elastic_mux=1");
    canonical(
        link("?multipath=1&elastic_mux=1"),
        format!("{root}?{defaults}&multipath=1"),
    );
    for connections in 3..=8 {
        let base = defaults.replace("connections=4", &format!("connections={connections}"));
        canonical(
            link(&format!(
                "?multipath=1&elastic_mux=1&connections={connections}"
            )),
            format!("{root}?{base}&multipath=1"),
        );
    }
    for suffix in [
        "",
        "&elastic_mux=0",
        "&elastic_mux=1&connections=1",
        "&elastic_mux=1&connections=2",
        "&elastic_mux=1&connections=9",
        "&elastic_mux=1&udp_transport=native",
        "&elastic_mux=1&udp_transport=native&websocket_cdn_mode=1",
    ] {
        assert_eq!(
            CoreState::new().import_node(link(&format!("?multipath=1{suffix}"))),
            Err(CoreError::InvalidOption)
        );
    }
}

#[test]
fn sparse_and_escaped_links_normalize_before_one_use_delivery() {
    let root = link("").replace("Host.Example", "host.example");
    for (input, suffix) in [
        ("#Direct", ""),
        (
            "?websocket_cdn_mode=1&ws_server_name=Edge.Example#WSS",
            "&websocket_cdn_mode=1&ws_path=%2Fhyraken.nw%2Fws&ws_host=edge.example&ws_server_name=edge.example",
        ),
        (
            "?http2_cdn_mode=1&h2_host=Edge.Example&edge_http3=1&edge_http2_http3=1",
            "&edge_http3=1&edge_http2_http3=1&http2_cdn_mode=1&h2_path=%2Fapi%2Fv1%2Fstream&h2_host=edge.example&h2_server_name=edge.example",
        ),
    ] {
        canonical(link(input), format!("{root}?{DEFAULTS}{suffix}"));
    }
    let seed = format!("{}%20%40%3A%2B%2F", "界".repeat(10));
    let encoded = seed.replace('界', "%E7%95%8C");
    canonical(
        format!("hyraken-nw://{seed}@[2001:0db8::1]:10995?udp_transport=native"),
        format!(
            "hyraken-nw://{encoded}@[2001:db8::1]:10995?{}",
            DEFAULTS
                .replace("host.example", "2001%3Adb8%3A%3A1")
                .replace("tcp", "native")
        ),
    );
}

#[test]
fn summaries_are_redacted_and_report_transport_specific_udp_limits() {
    let mut core = CoreState::new();
    for index in 0..50 {
        core.import_node(format!("socks5://row{index}.example"))
            .unwrap();
    }
    let seed = "s".repeat(32);
    let direct = core
        .import_node(link(&format!("?udp_transport=native#{seed}")))
        .unwrap();
    let cdn = core
        .import_node(link(
            "?http2_cdn_mode=1&h2_path=%2Fprivate&h2_host=hidden.example#東京",
        ))
        .unwrap();
    assert_eq!(direct.label, "Hyraken N(W)");
    assert_eq!(cdn.label, "東京");
    assert_eq!((direct.udp_min, direct.udp_max), (0, 65_507));
    assert_eq!((cdn.udp_min, cdn.udp_max), (0, 16_000));
    assert!(direct.credential_material_present && cdn.credential_material_present);
    let snapshot = core.snapshot();
    assert_eq!(snapshot.nodes.len(), 50);
    let page = core.node_page(50, snapshot.generation).unwrap();
    assert_eq!(page.nodes, [direct, cdn]);
    let metadata = format!("{snapshot:?}{page:?}");
    for private in [seed.as_str(), "hyraken-nw://", "private", "hidden.example"] {
        assert!(!metadata.contains(private));
    }
}

#[test]
fn invalid_authorities_seeds_escapes_and_query_keys_fail_atomically() {
    let mut core = CoreState::new();
    let before = core.snapshot();
    for authority in [
        "host.example",
        "[host.example]:443",
        "::1:443",
        "host.example:0",
        "host.example:65536",
        "host.example:443/",
        "user@host.example:443",
    ] {
        assert!(
            core.import_node(link("").replace("Host.Example:443", authority))
                .is_err()
        );
    }
    for seed in [
        "a".repeat(31),
        "界".repeat(86),
        format!("%20{}", "s".repeat(32)),
        format!("{}%C2%A0", "s".repeat(32)),
        format!("{}%00", "s".repeat(32)),
        format!("{}:pass", "s".repeat(32)),
    ] {
        assert!(
            core.import_node(link("").replace(&"s".repeat(32), &seed))
                .is_err()
        );
    }
    for suffix in [
        "?mode=%GG",
        "#%",
        "?obfs=tls&",
        "?sni=host.example%FF%",
        "?sni=host.example#%FF",
    ] {
        assert_eq!(core.import_node(link(suffix)), Err(CoreError::InvalidUri));
    }
    for key in [
        "lukdhjkzp",
        "nlawjvg",
        "l%75kdhjkzp",
        "udp_before_ws",
        "isolation",
        "obfs_mode",
        "client_secret",
        "Mode",
    ] {
        assert_eq!(
            core.import_node(link(&format!("?{key}=1"))),
            Err(CoreError::UnknownParameter)
        );
    }
    assert_eq!(
        core.import_node(link("?mode=flash&m%6Fde=flash")),
        Err(CoreError::DuplicateParameter)
    );
    assert_eq!(core.snapshot(), before);
    core.import_node(link("").replace(&"s".repeat(32), &"界".repeat(85)))
        .unwrap();
}

#[test]
fn invalid_options_never_downgrade_or_silently_discard_inactive_fields() {
    let mut core = CoreState::new();
    let before = core.snapshot();
    for query in [
        "obfs=quic",
        "mode=slow",
        "bandwidth_mbps=100001",
        "connections=0",
        "connections=9",
        "connections=%2B2",
        "elastic_mux=true",
        "engine=other",
        "udp_transport=udp",
        "traffic_profile=fast",
        "websocket_cdn_mode=true",
        "http2_cdn_mode=2",
        "websocket_cdn_mode=1&http2_cdn_mode=1",
        "websocket_cdn_mode=1&udp_transport=native",
        "http2_cdn_mode=1&udp_transport=native",
        "edge_http3=1",
        "http2_cdn_mode=1&edge_http2_http3=1",
        "http2_cdn_mode=1&edge_http3=1&edge_http2_http3=0",
        "ws_path=%2F",
        "h2_host=other.example",
        "websocket_cdn_mode=1&h2_server_name=other.example",
        "http2_cdn_mode=1&h2_path=relative",
        "websocket_cdn_mode=1&ws_path=%2Fbad+path",
        "http2_cdn_mode=1&h2_path=%2F%3F",
        "http2_cdn_mode=1&h2_path=%2F%23",
        "http2_cdn_mode=1&h2_path=%2F%5C",
        "websocket_cdn_mode=1&allow_insecure=1",
        "http2_cdn_mode=1&ech=1",
        "ech=1",
        "ech_config=AAAA",
    ] {
        assert_eq!(
            core.import_node(link(&format!("?{query}"))),
            Err(CoreError::InvalidOption),
            "{query}"
        );
    }
    for query in [
        "sni=bad%40host",
        "websocket_cdn_mode=1&ws_server_name=host.example%3A443",
        "http2_cdn_mode=1&h2_host=host.example%0D%0A",
    ] {
        assert_eq!(
            core.import_node(link(&format!("?{query}"))),
            Err(CoreError::InvalidEndpoint)
        );
    }
    let path = "界".repeat(85);
    assert_eq!(
        core.import_node(link(&format!("?http2_cdn_mode=1&h2_path=/{path}x"))),
        Err(CoreError::InvalidOption)
    );
    assert_eq!(core.snapshot(), before);
    core.import_node(link(&format!("?http2_cdn_mode=1&h2_path=/{path}")))
        .unwrap();
}

#[test]
fn carrier_path_controls_fail_without_consuming_node_ids() {
    for carrier in [
        "websocket_cdn_mode=1&ws_path",
        "http2_cdn_mode=1&h2_path",
        "http2_cdn_mode=1&edge_http3=1&h2_path",
    ] {
        let mut core = CoreState::new();
        let before = core.snapshot();
        for control in ["\u{80}", "\u{85}", "\u{9f}"] {
            assert_eq!(
                core.import_node(link(&format!("?{carrier}=/a{control}b"))),
                Err(CoreError::InvalidUri)
            );
        }
        for encoded in ["%00", "%1F", "%7F", "%C2%85", "%C2%80", "%C2%9F"] {
            assert_eq!(
                core.import_node(link(&format!("?{carrier}=/a{encoded}b"))),
                Err(CoreError::InvalidOption),
                "{carrier}: {encoded}"
            );
        }
        assert_eq!(core.snapshot(), before);
        let node = core
            .import_node(link(&format!("?{carrier}=/東京/caf%C3%A9")))
            .unwrap();
        assert_eq!(node.id, "node-0000000000000001");
    }
}

fn ech_list(length: usize) -> String {
    let mut list = Vec::new();
    list.extend_from_slice(&((length - 2) as u16).to_be_bytes());
    list.extend_from_slice(&[0xfe, 0x0d]);
    list.extend_from_slice(&((length - 6) as u16).to_be_bytes());
    list.resize(length, 0xfb);
    STANDARD
        .encode(list)
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

#[test]
fn static_ech_requires_a_dns_outer_name_and_a_bounded_strict_list() {
    let mut core = CoreState::new();
    let prefix = "?http2_cdn_mode=1&ech=1&ech_config=";
    let valid = ech_list(7);
    for malformed in [
        String::new(),
        valid.replace("%3D", ""),
        valid.replace("%2B", "+"),
        STANDARD.encode([0, 5, 0, 1, 0, 1, 0]),
        STANDARD.encode([0, 6, 0xfe, 0x0d, 0, 1, 0]),
        STANDARD.encode([0, 5, 0xfe, 0x0d, 0, 2, 0]),
        STANDARD.encode([0, 4, 0xfe, 0x0d, 0, 0]),
        STANDARD.encode([0, 6, 0xfe, 0x0d, 0, 1, 0, 1]),
        ech_list(16_385),
    ] {
        assert_eq!(
            core.import_node(link(&format!("{prefix}{malformed}"))),
            Err(CoreError::InvalidOption)
        );
    }
    assert_eq!(
        core.import_node(link(&format!("{prefix}{valid}&h2_server_name=192.0.2.1"))),
        Err(CoreError::InvalidOption)
    );
    assert_eq!(core.snapshot().node_count, 0);
    core.import_node(link(&format!("{prefix}{}", ech_list(16_384))))
        .unwrap();
}

#[test]
fn hydra_draft_is_preserved_when_nw_cannot_prove_its_scope() {
    let mut core = CoreState::new();
    let mut policy = NetworkPrivacyPolicy::default();
    policy.hydra.enabled = true;
    core.set_network_privacy_policy(policy, 0).unwrap();
    let node = core.import_node(link("")).unwrap();
    let before = core.snapshot();
    assert!(matches!(
        core.begin_vpn(node.id.clone(), before.generation),
        Err(CoreError::UnsupportedNetworkPrivacyPolicy)
    ));
    assert_eq!(core.snapshot(), before);
    core.set_network_privacy_policy(NetworkPrivacyPolicy::default(), before.generation)
        .unwrap();
    assert!(core.begin_vpn(node.id, core.snapshot().generation).is_ok());
}
