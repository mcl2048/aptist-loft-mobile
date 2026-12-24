use super::{
    CoreError, ParseBudget, Query, append_query, normalize_host, option_bool, option_number,
    parse_query, text,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::net::IpAddr;
use zeroize::Zeroizing;

const MAX_ECH_BYTES: usize = 16 * 1024;
const FIELDS: &[&str] = &[
    "sni",
    "obfs",
    "mode",
    "bandwidth_mbps",
    "connections",
    "elastic_mux",
    "engine",
    "udp_transport",
    "traffic_profile",
    "multipath",
    "websocket_cdn_mode",
    "ws_path",
    "ws_host",
    "ws_server_name",
    "http2_cdn_mode",
    "h2_path",
    "h2_host",
    "h2_server_name",
    "edge_http3",
    "edge_http2_http3",
    "allow_insecure",
    "ech",
    "ech_config",
];

#[derive(PartialEq, Eq)]
pub(super) struct Options {
    pub(super) canonical_query: Zeroizing<String>,
    pub(super) native_udp: bool,
}

pub(super) fn parse(
    raw: Option<&str>,
    endpoint: &str,
    budget: &mut ParseBudget,
) -> Result<Options, CoreError> {
    let query = parse_query(raw, FIELDS, budget)?;
    let sni = normalize_host(text(&query, "sni", endpoint)?)?;
    let obfs = text(&query, "obfs", "tls")?;
    let mode = text(&query, "mode", "flash")?;
    let bandwidth = option_number(&query, "bandwidth_mbps", 0, 0, 100_000)?;
    let connections = option_number(&query, "connections", 4, 1, 8)?;
    let elastic = option_bool(&query, "elastic_mux", false)?;
    let engine = text(&query, "engine", "ghostx")?;
    let udp = text(&query, "udp_transport", "tcp")?;
    let profile = text(&query, "traffic_profile", "auto")?;
    let multipath = query.contains_key("multipath");
    if !matches!(obfs, "none" | "http" | "tls")
        || !matches!(mode, "flash" | "beast")
        || !matches!(engine, "ghostx" | "naive")
        || !matches!(udp, "tcp" | "native")
        || (multipath && (!elastic || connections < 3 || udp != "tcp"))
        || !matches!(
            profile,
            "auto" | "gaming" | "streaming" | "web_browsing" | "wechat_voice"
        )
    {
        return Err(CoreError::InvalidOption);
    }

    let mut canonical_query = Zeroizing::new(String::new());
    for (key, value) in [
        ("sni", sni.as_str()),
        ("obfs", obfs),
        ("mode", mode),
        ("bandwidth_mbps", &bandwidth.to_string()),
        ("connections", &connections.to_string()),
        ("elastic_mux", if elastic { "1" } else { "0" }),
        ("engine", engine),
        ("udp_transport", udp),
        ("traffic_profile", profile),
    ] {
        append_query(&mut canonical_query, key, value.as_bytes())?;
    }
    if multipath {
        append_query(&mut canonical_query, "multipath", b"1")?;
    }
    let native_udp = udp == "native";
    append_carrier(&mut canonical_query, &query, endpoint, native_udp, budget)?;
    Ok(Options {
        canonical_query,
        native_udp,
    })
}

fn append_carrier(
    output: &mut String,
    query: &Query,
    endpoint: &str,
    native_udp: bool,
    budget: &mut ParseBudget,
) -> Result<(), CoreError> {
    let ws = option_bool(query, "websocket_cdn_mode", false)?;
    let h2 = option_bool(query, "http2_cdn_mode", false)?;
    let h3 = option_bool(query, "edge_http3", false)?;
    let dual = option_bool(query, "edge_http2_http3", false)?;
    let ech = option_bool(query, "ech", false)?;
    if (ws && h2)
        || ((ws || h2) && native_udp)
        || (!ws && query.keys().any(|key| key.starts_with("ws_")))
        || (!h2
            && query
                .keys()
                .any(|key| key.starts_with("h2_") || key.starts_with("edge_")))
        || (query.contains_key("edge_http2_http3") && !(dual && h3))
        || option_bool(query, "allow_insecure", false)?
        || (!ech && query.contains_key("ech_config"))
    {
        return Err(CoreError::InvalidOption);
    }
    let (flag, path_key, host_key, name_key, default_path) = if ws {
        (
            "websocket_cdn_mode",
            "ws_path",
            "ws_host",
            "ws_server_name",
            "/hyraken.nw/ws",
        )
    } else if h2 {
        (
            "http2_cdn_mode",
            "h2_path",
            "h2_host",
            "h2_server_name",
            "/api/v1/stream",
        )
    } else if query.contains_key("ech") || query.contains_key("allow_insecure") {
        return Err(CoreError::InvalidOption);
    } else {
        return Ok(());
    };

    let path = text(query, path_key, default_path)?;
    let path = if path.is_empty() { default_path } else { path };
    if !path.starts_with('/')
        || path.len() > 256
        || path
            .chars()
            .any(|character| character.is_control() || " ?#\\".contains(character))
    {
        return Err(CoreError::InvalidOption);
    }
    let name = text(query, name_key, "")?;
    let host = text(query, host_key, "")?;
    let host = normalize_host(
        [host, name]
            .into_iter()
            .find(|value| !value.is_empty())
            .unwrap_or(endpoint),
    )?;
    let name = normalize_host(if name.is_empty() { &host } else { name })?;

    if h3 {
        append_query(output, "edge_http3", b"1")?;
    }
    if dual {
        append_query(output, "edge_http2_http3", b"1")?;
    }
    if ech {
        if name.parse::<IpAddr>().is_ok() {
            return Err(CoreError::InvalidOption);
        }
        let config = text(query, "ech_config", "")?;
        validate_ech_list(config, budget)?;
        append_query(output, "ech", b"1")?;
        append_query(output, "ech_config", config.as_bytes())?;
    }
    append_query(output, flag, b"1")?;
    append_query(output, path_key, path.as_bytes())?;
    append_query(output, host_key, host.as_bytes())?;
    append_query(output, name_key, name.as_bytes())
}

fn validate_ech_list(encoded: &str, budget: &mut ParseBudget) -> Result<(), CoreError> {
    if encoded.len() > MAX_ECH_BYTES.div_ceil(3) * 4 {
        return Err(CoreError::InvalidOption);
    }
    let data = Zeroizing::new(
        STANDARD
            .decode(encoded)
            .map_err(|_| CoreError::InvalidOption)?,
    );
    budget.charge(data.len())?;
    if data.len() < 7
        || data.len() > MAX_ECH_BYTES
        || usize::from(u16::from_be_bytes([data[0], data[1]])) != data.len() - 2
    {
        return Err(CoreError::InvalidOption);
    }
    let mut entries = &data[2..];
    let mut supported = false;
    while !entries.is_empty() {
        let [major, minor, high, low, contents @ ..] = entries else {
            return Err(CoreError::InvalidOption);
        };
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        if length == 0 {
            return Err(CoreError::InvalidOption);
        }
        entries = contents.get(length..).ok_or(CoreError::InvalidOption)?;
        supported |= [*major, *minor] == [0xfe, 0x0d];
    }
    if !supported {
        return Err(CoreError::InvalidOption);
    }
    Ok(())
}
