//! Owner-scoped mobile Assistant and Ping. Credentials remain behind the private service port.
use crate::{CoreError, CoreState, HubError, HubRequest, PrivateRecord};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

const CONFIG_LIMIT: usize = 65536;
const TEXT_LIMIT: usize = 2 * 1024 * 1024;
const FILE_LIMIT: usize = 32 * 1024 * 1024;
const REPLY_LIMIT: usize = 48 * 1024 * 1024;
const SSE_EVENT_LIMIT: usize = 8 * 1024 * 1024;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |v| v.as_secs())
}
fn invalid() -> HubError {
    HubError::InvalidResponse
}
fn scalar(v: &Value, key: &str) -> Result<String, HubError> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(invalid)
}
fn query(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
fn cut(s: &str, size: usize) -> &str {
    let mut end = s.len().min(size);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Service-only request. Android binds every request to the current VPN Network.
pub struct WorkspaceRequest {
    pub request_id: u64,
    pub url: String,
    pub method: String,
    pub bearer: Option<String>,
    pub body: Vec<u8>,
    pub content_type: String,
    pub stream: bool,
    pub max_response_bytes: u32,
    pub certificate_pin: Option<String>,
    pub trust_unverified_certificate: bool,
}
impl From<HubRequest> for WorkspaceRequest {
    fn from(r: HubRequest) -> Self {
        Self {
            request_id: r.request_id,
            url: r.url,
            method: r.method,
            bearer: r.bearer,
            body: r.body,
            content_type: "application/json".into(),
            stream: false,
            max_response_bytes: r.max_response_bytes,
            certificate_pin: r.certificate_pin,
            trust_unverified_certificate: r.trust_unverified_certificate,
        }
    }
}
pub struct WorkspaceStep {
    pub request: Option<WorkspaceRequest>,
    pub data: Vec<u8>,
}
impl WorkspaceStep {
    fn local(v: Value) -> Self {
        Self {
            request: None,
            data: serde_json::to_vec(&v).unwrap_or_default(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Cache {
    scope: String,
    fetched: u64,
    config: Value,
}
impl Drop for Cache {
    fn drop(&mut self) {
        wipe_value(&mut self.config);
    }
}
fn wipe_value(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe_value),
        Value::Object(o) => o.values_mut().for_each(wipe_value),
        _ => {}
    }
}
struct Message {
    id: u64,
    role: &'static str,
    text: Zeroizing<String>,
    complete: bool,
    image: Option<Vec<u8>>,
}
impl Drop for Message {
    fn drop(&mut self) {
        if let Some(b) = &mut self.image {
            b.zeroize();
        }
    }
}
enum Kind {
    Config,
    Ping {
        first_partner: Option<i64>,
        generation: u64,
    },
    Chat {
        response: u64,
        format: String,
    },
    Image {
        response: u64,
    },
}
struct Pending {
    id: u64,
    scope: String,
    kind: Kind,
    buffer: Zeroizing<Vec<u8>>,
    line: Zeroizing<Vec<u8>>,
    event: Zeroizing<String>,
    terminal: bool,
    chat_stop: bool,
    sse: bool,
    received: usize,
}
#[derive(Default)]
pub(crate) struct State {
    cache: Option<Cache>,
    scope: Option<String>,
    messages: Vec<Message>,
    sequence: u64,
    pending: Option<Pending>,
}
impl State {
    pub(crate) fn restore(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() > CONFIG_LIMIT {
            return Err(CoreError::StorageRecoveryRequired);
        }
        let cache: Cache =
            serde_json::from_slice(bytes).map_err(|_| CoreError::StorageRecoveryRequired)?;
        validate_config(&cache.config).map_err(|_| CoreError::StorageRecoveryRequired)?;
        if cache.scope.len() != 64 {
            return Err(CoreError::StorageRecoveryRequired);
        }
        Ok(Self {
            scope: Some(cache.scope.clone()),
            cache: Some(cache),
            ..Self::default()
        })
    }
    pub(crate) fn clear(&mut self) {
        self.pending = None;
        self.cache = None;
        self.messages.clear();
        self.scope = None;
    }
    fn bind(&mut self, scope: &str) {
        if self.scope.as_deref() != Some(scope) {
            self.clear();
            self.scope = Some(scope.into());
        }
    }
    fn status(&self) -> Value {
        json!({"kind":"status","configured":self.cache.is_some(),"provider":self.cache.as_ref().and_then(|c|c.config.pointer("/provider/id")),"model":self.cache.as_ref().and_then(|c|c.config.pointer("/provider/model")),"refresh_due":self.cache.as_ref().is_none_or(|c|now().saturating_sub(c.fetched)>=3600),"messages":self.messages.iter().map(|m|json!({"id":m.id,"role":m.role,"bytes":m.text.len(),"complete":m.complete,"image":m.image.is_some()})).collect::<Vec<_>>()})
    }
    fn next(&mut self) -> u64 {
        self.sequence = self.sequence.saturating_add(1);
        self.sequence
    }
    fn append(&mut self, role: &'static str, text: String) -> u64 {
        while self.messages.len() >= 32 {
            self.messages.remove(0);
        }
        let id = self.next();
        self.messages.push(Message {
            id,
            role,
            text: Zeroizing::new(text),
            complete: role == "user",
            image: None,
        });
        id
    }
    fn total_text(&self) -> usize {
        self.messages.iter().map(|m| m.text.len()).sum()
    }
}

fn https_request(url: &str) -> bool {
    let base = url.split('?').next().unwrap_or_default();
    https(base)
        && !url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        && !url.contains('#')
}
fn https(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    url.len() <= 2048
        && !url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        && !url.contains(['#', '?'])
        && crate::origin::parse_endpoint(authority, Some(443)).is_ok()
}
fn validate_config(v: &Value) -> Result<(), HubError> {
    if v["protocol"] != 1 || !v["provider"].is_object() {
        return Err(invalid());
    }
    let p = &v["provider"];
    // The site's canonical home URL can differ from a configured Tunnel/API
    // transport alias. It is an identity label, never a fetch destination.
    let issuer = scalar(v, "issuer")?;
    let identity_label = issuer
        .strip_prefix("http://")
        .map(|tail| format!("https://{tail}"))
        .unwrap_or_else(|| issuer.clone());
    if !https(&identity_label) {
        return Err(invalid());
    }
    if !https(&scalar(p, "base_url")?)
        || !https(&scalar(p, "endpoint")?)
        || scalar(p, "api_key")?.is_empty()
        || scalar(p, "api_key")?.len() > 4096
        || scalar(p, "model")?.len() > 256
        || !matches!(p["format"].as_str(), Some("responses" | "chat"))
    {
        return Err(invalid());
    }
    if scalar(p, "api_key")?.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err(invalid());
    }
    let base = scalar(p, "base_url")?;
    let endpoint = scalar(p, "endpoint")?;
    if endpoint
        != format!(
            "{}/{}",
            base.trim_end_matches('/'),
            if p["format"] == "responses" {
                "responses"
            } else {
                "chat/completions"
            }
        )
        || scalar(p, "model")?.is_empty()
        || p["system_prompt"].as_str().is_none_or(|s| s.len() > 32768)
        || p["max_output_tokens"]
            .as_u64()
            .is_none_or(|n| n == 0 || n > 131072)
        || v["revision"]
            .as_str()
            .is_none_or(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
        || v["user_id"].as_u64().is_none_or(|n| n == 0)
    {
        return Err(invalid());
    }
    Ok(())
}
struct SecretValue(Value);
impl std::ops::Deref for SecretValue {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}
impl Drop for SecretValue {
    fn drop(&mut self) {
        wipe_value(&mut self.0);
    }
}
fn boundary() -> Result<String, HubError> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| HubError::StateUnavailable)?;
    Ok(format!(
        "loft-{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}
fn multipart(
    fields: &[(&str, String)],
    file: Option<(&str, &str, &str, &[u8])>,
    boundary: &str,
) -> Result<Vec<u8>, HubError> {
    let mut out = Vec::new();
    for (name, value) in fields {
        out.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    if let Some((field, name, mime, bytes)) = file {
        if name.is_empty()
            || name.len() > 180
            || name.chars().any(|c| c.is_control() || "\"\\/".contains(c))
            || mime.len() > 127
            || !mime.contains('/')
            || !mime
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/!#$&^_.+-".contains(&b))
        {
            return Err(HubError::InvalidInput);
        }
        if !matches!(field, "file" | "image") {
            return Err(HubError::InvalidInput);
        }
        out.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{name}\"\r\nContent-Type: {mime}\r\n\r\n").as_bytes());
        out.extend_from_slice(bytes);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok(out)
}

impl CoreState {
    pub fn workspace_begin(
        &mut self,
        input: &[u8],
        attachment: &[u8],
    ) -> Result<WorkspaceStep, HubError> {
        if input.len() > 32768 || attachment.len() > FILE_LIMIT {
            return Err(HubError::TooLarge);
        }
        let v: Value = serde_json::from_slice(input).map_err(|_| HubError::InvalidInput)?;
        let command = scalar(&v, "action").map_err(|_| HubError::InvalidInput)?;
        let scope = self.wp_scope_identity().ok_or(HubError::NotSignedIn)?;
        let changed = self.workspace.scope.as_deref() != Some(&scope);
        self.workspace.bind(&scope);
        if changed {
            self.commit_private(PrivateRecord::AssistantConfig, None)
                .map_err(|_| HubError::StateUnavailable)?;
        }
        if command == "status" {
            return Ok(WorkspaceStep::local(self.workspace.status()));
        }
        if command == "clear" {
            self.workspace.messages.clear();
            return Ok(WorkspaceStep::local(self.workspace.status()));
        }
        if command == "read" {
            let id = v["id"].as_u64().ok_or(HubError::InvalidInput)?;
            let offset = v["offset"].as_u64().unwrap_or(0) as usize;
            let m = self
                .workspace
                .messages
                .iter()
                .find(|m| m.id == id)
                .ok_or(HubError::NotFound)?;
            if offset > m.text.len() || !m.text.is_char_boundary(offset) {
                return Err(HubError::InvalidInput);
            }
            let text = cut(&m.text[offset..], 12000);
            return Ok(WorkspaceStep::local(
                json!({"kind":"text","id":id,"offset":offset,"text":text,"next_offset":if offset+text.len()<m.text.len(){Some(offset+text.len())}else{None},"complete":m.complete}),
            ));
        }
        if command == "image" {
            let id = v["id"].as_u64().ok_or(HubError::InvalidInput)?;
            let offset = v["offset"].as_u64().unwrap_or(0) as usize;
            let bytes = self
                .workspace
                .messages
                .iter()
                .find(|m| m.id == id)
                .and_then(|m| m.image.as_ref())
                .ok_or(HubError::NotFound)?;
            if offset >= bytes.len() {
                return Err(HubError::InvalidInput);
            }
            let end = (offset + 24576).min(bytes.len());
            return Ok(WorkspaceStep::local(
                json!({"kind":"image","id":id,"data":B64.encode(&bytes[offset..end]),"offset":offset,"total":bytes.len(),"next_offset":if end<bytes.len(){Some(end)}else{None}}),
            ));
        }
        if self.workspace.pending.is_some() {
            return Err(HubError::Busy);
        }
        let (mut request, kind) = if command == "refresh" {
            (
                self.wp_mobile_request("/loft-mobile/v1/assistant/config", "GET", vec![], 65536)?
                    .into(),
                Kind::Config,
            )
        } else if command.starts_with("ping_") {
            let mut content_type = "application/json".to_owned();
            let (suffix, method, body) = match command.as_str() {
                "ping_contacts" => (
                    format!(
                        "/loft-mobile/v1/ping/contacts?limit=20&before_id={}",
                        v["before_id"].as_u64().unwrap_or(i64::MAX as u64)
                    ),
                    "GET",
                    vec![],
                ),
                "ping_search" => (
                    format!(
                        "/loft-mobile/v1/ping/search?term={}",
                        query(v["term"].as_str().unwrap_or_default())
                    ),
                    "GET",
                    vec![],
                ),
                "ping_messages" => (
                    format!(
                        "/loft-mobile/v1/ping/messages?partner_id={}&limit=10&before_id={}",
                        v["partner_id"].as_i64().ok_or(HubError::InvalidInput)?,
                        v["before_id"].as_u64().unwrap_or(i64::MAX as u64)
                    ),
                    "GET",
                    vec![],
                ),
                "ping_attachment" => (
                    format!(
                        "/loft-mobile/v1/ping/attachment?id={}&offset={}",
                        v["id"].as_u64().ok_or(HubError::InvalidInput)?,
                        v["offset"].as_u64().unwrap_or(0)
                    ),
                    "GET",
                    vec![],
                ),
                "ping_send" => {
                    let recipient = v["recipient_id"].as_i64().ok_or(HubError::InvalidInput)?;
                    let text = v["message"].as_str().unwrap_or_default();
                    let rid = scalar(&v, "request_id")?;
                    if text.len() > 262144
                        || rid.len() != 36
                        || !rid.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
                        || attachment.len() > 16 * 1024 * 1024
                    {
                        return Err(HubError::InvalidInput);
                    }
                    let body = if attachment.is_empty() {
                        serde_json::to_vec(
                            &json!({"recipient_id":recipient,"message":text,"request_id":rid}),
                        )
                        .map_err(|_| invalid())?
                    } else {
                        let boundary = boundary()?;
                        content_type = format!("multipart/form-data; boundary={boundary}");
                        multipart(
                            &[
                                ("recipient_id", recipient.to_string()),
                                ("message", text.into()),
                                ("request_id", rid),
                            ],
                            Some((
                                "file",
                                v["name"].as_str().unwrap_or("attachment"),
                                v["mime"].as_str().unwrap_or("application/octet-stream"),
                                attachment,
                            )),
                            &boundary,
                        )?
                    };
                    ("/loft-mobile/v1/ping/send".into(), "POST", body)
                }
                _ => return Err(HubError::InvalidInput),
            };
            let mut r: WorkspaceRequest = self
                .wp_mobile_request(&suffix, method, body, 4194304)?
                .into();
            r.content_type = content_type;
            let first_partner = if command == "ping_messages" && v.get("before_id").is_none() {
                v["partner_id"].as_i64()
            } else {
                None
            };
            (
                r,
                Kind::Ping {
                    first_partner,
                    generation: self.wp_account.generation(),
                },
            )
        } else if command == "chat" || command == "edit_image" {
            let c = self.workspace.cache.as_ref().ok_or(HubError::NoServer)?;
            let provider = SecretValue(c.config["provider"].clone());
            let text = v["text"].as_str().unwrap_or_default();
            if (text.trim().is_empty() && attachment.is_empty())
                || text.len() > 32768
                || self.workspace.total_text() + text.len() > TEXT_LIMIT
            {
                return Err(HubError::TooLarge);
            }
            let format = scalar(&provider, "format")?;
            let name = v["name"].as_str().unwrap_or("attachment.pdf");
            let mime = v["mime"].as_str().unwrap_or("application/octet-stream");
            if !attachment.is_empty()
                && !matches!(
                    mime,
                    "image/png" | "image/jpeg" | "image/webp" | "application/pdf"
                )
            {
                return Err(HubError::InvalidInput);
            }
            if attachment.len()
                > if mime == "application/pdf" {
                    FILE_LIMIT
                } else {
                    20 * 1024 * 1024
                }
            {
                return Err(HubError::TooLarge);
            }
            let capability = if mime == "application/pdf" {
                "pdf_input"
            } else {
                "image_input"
            };
            if !attachment.is_empty() && provider["capabilities"][capability] != true {
                return Err(HubError::IncompatibleServer);
            }
            let mut content_type = "application/json".to_owned();
            let (url, body, kind) = if command == "edit_image" {
                if attachment.is_empty()
                    || !mime.starts_with("image/")
                    || provider["capabilities"]["image_edit"] != true
                {
                    return Err(HubError::IncompatibleServer);
                }
                let boundary = boundary()?;
                let model = scalar(&provider, "image_model")?;
                let bytes = multipart(
                    &[("model", model), ("prompt", text.into())],
                    Some(("image", name, mime, attachment)),
                    &boundary,
                )?;
                content_type = format!("multipart/form-data; boundary={boundary}");
                self.workspace.append("user", text.into());
                let response = self.workspace.append("assistant", String::new());
                (
                    format!(
                        "{}/images/edits",
                        scalar(&provider, "base_url")?.trim_end_matches('/')
                    ),
                    bytes,
                    Kind::Image { response },
                )
            } else {
                let mut messages = vec![
                    json!({"role":if format=="responses"{"developer"}else{"system"},"content":provider["system_prompt"].as_str().unwrap_or("You are a helpful assistant.")}),
                ];
                for m in &self.workspace.messages {
                    if m.image.is_none() && !m.text.is_empty() {
                        messages.push(json!({"role":m.role,"content":m.text.as_str()}));
                    }
                }
                let content = if attachment.is_empty() {
                    Value::String(text.into())
                } else {
                    // Encode once into its final allocation, then MOVE it through
                    // the JSON tree. json! with owned intermediate Values clones
                    // a large PDF/image string at each nesting level.
                    let mut data =
                        String::with_capacity(attachment.len().div_ceil(3) * 4 + mime.len() + 16);
                    data.push_str(&format!("data:{mime};base64,"));
                    B64.encode_string(attachment, &mut data);
                    let mut media = if format == "responses" {
                        if mime == "application/pdf" {
                            json!({"type":"input_file","filename":name})
                        } else {
                            json!({"type":"input_image"})
                        }
                    } else if mime == "application/pdf" {
                        json!({"type":"file","file":{"filename":name}})
                    } else {
                        json!({"type":"image_url","image_url":{}})
                    };
                    if format == "responses" {
                        media[if mime == "application/pdf" {
                            "file_data"
                        } else {
                            "image_url"
                        }] = Value::String(data);
                    } else if mime == "application/pdf" {
                        media["file"]["file_data"] = Value::String(data);
                    } else {
                        media["image_url"]["url"] = Value::String(data);
                    }
                    Value::Array(vec![
                        json!({"type":if format == "responses" {"input_text"} else {"text"},"text":text}),
                        media,
                    ])
                };
                let mut user_message = json!({"role":"user"});
                user_message["content"] = content;
                messages.push(user_message);
                let mut body = json!({"model":provider["model"],"stream":provider["capabilities"]["stream"]==true});
                if format == "responses" {
                    body["input"] = Value::Array(messages);
                    body["max_output_tokens"] = provider["max_output_tokens"].clone();
                    body["store"] = Value::Bool(false);
                } else {
                    body["messages"] = Value::Array(messages);
                    body["max_tokens"] = provider["max_output_tokens"].clone();
                }
                let mut encoded = Vec::with_capacity(
                    attachment.len().div_ceil(3) * 4
                        + self.workspace.total_text()
                        + text.len()
                        + provider["system_prompt"].as_str().map_or(0, str::len)
                        + 2048,
                );
                serde_json::to_writer(&mut encoded, &body).map_err(|_| invalid())?;
                self.workspace.append("user", text.into());
                let response = self.workspace.append("assistant", String::new());
                (
                    scalar(&provider, "endpoint")?,
                    encoded,
                    Kind::Chat { response, format },
                )
            };
            let id = (1u64 << 62) | self.workspace.next();
            let stream =
                matches!(kind, Kind::Chat { .. }) && provider["capabilities"]["stream"] == true;
            (
                WorkspaceRequest {
                    request_id: id,
                    url,
                    method: "POST".into(),
                    bearer: Some(scalar(&provider, "api_key")?),
                    body,
                    content_type,
                    stream,
                    max_response_bytes: REPLY_LIMIT as u32,
                    certificate_pin: None,
                    trust_unverified_certificate: false,
                },
                kind,
            )
        } else {
            return Err(HubError::InvalidInput);
        };
        if !https_request(&request.url) {
            request.body.zeroize();
            return Err(HubError::InvalidInput);
        }
        let id = request.request_id;
        self.workspace.pending = Some(Pending {
            id,
            scope,
            kind,
            buffer: Zeroizing::new(vec![]),
            line: Zeroizing::new(vec![]),
            event: Zeroizing::new(String::new()),
            terminal: false,
            chat_stop: false,
            sse: false,
            received: 0,
        });
        Ok(WorkspaceStep {
            request: Some(request),
            data: serde_json::to_vec(&self.workspace.status()).unwrap_or_default(),
        })
    }

    pub fn workspace_feed(
        &mut self,
        id: u64,
        status: u32,
        media: &str,
        bytes: &[u8],
        eof: bool,
    ) -> Result<WorkspaceStep, HubError> {
        let current = self
            .workspace
            .pending
            .as_ref()
            .ok_or(HubError::StaleRequest)?;
        if current.id != id || self.wp_scope_identity().as_deref() != Some(&current.scope) {
            return Err(HubError::StaleRequest);
        }
        let mut p = self
            .workspace
            .pending
            .take()
            .ok_or(HubError::StaleRequest)?;
        if !(200..300).contains(&status) {
            if matches!(p.kind, Kind::Config | Kind::Ping { .. }) {
                let _ = self.wp_mobile_admit(&p.scope, status, None);
                if status == 401 || (status == 403 && matches!(p.kind, Kind::Config)) {
                    self.workspace.clear();
                    self.commit_private(PrivateRecord::AssistantConfig, None)
                        .map_err(|_| HubError::StateUnavailable)?;
                }
            }
            return Err(match status {
                401 | 403 => HubError::AccessDenied,
                400 | 409 | 422 => HubError::InvalidInput,
                404 | 410 => HubError::NotFound,
                413 => HubError::TooLarge,
                415 => HubError::IncompatibleServer,
                429 => HubError::RateLimited,
                _ => HubError::NetworkUnavailable,
            });
        }
        p.received = p.received.saturating_add(bytes.len());
        let limit = match p.kind {
            Kind::Config => CONFIG_LIMIT,
            Kind::Ping { .. } => 4 * 1024 * 1024,
            _ => REPLY_LIMIT,
        };
        if p.received > limit {
            return Err(HubError::TooLarge);
        }
        p.sse = media
            .split(';')
            .next()
            .is_some_and(|m| m.trim() == "text/event-stream");
        let mut delta = String::new();
        if p.sse {
            if !matches!(p.kind, Kind::Chat { .. }) {
                return Err(invalid());
            }
            for byte in bytes {
                p.line.push(*byte);
                if p.line.len() > SSE_EVENT_LIMIT {
                    return Err(HubError::TooLarge);
                }
                if *byte == b'\n' {
                    let line = std::str::from_utf8(&p.line)
                        .map_err(|_| invalid())?
                        .trim_end_matches(['\r', '\n']);
                    if line.is_empty() {
                        if !p.event.is_empty() {
                            self.workspace.event(&mut p, &mut delta)?;
                        }
                    } else if let Some(data) = line.strip_prefix("data:") {
                        if !p.event.is_empty() {
                            p.event.push('\n');
                        }
                        p.event.push_str(data.trim_start());
                        if p.event.len() > SSE_EVENT_LIMIT {
                            return Err(HubError::TooLarge);
                        }
                    }
                    p.line.clear();
                }
            }
            if eof && !p.event.is_empty() {
                self.workspace.event(&mut p, &mut delta)?;
            }
        } else {
            if matches!(p.kind, Kind::Chat { .. })
                && p.buffer.len().saturating_add(bytes.len()) > 8 * 1024 * 1024
            {
                return Err(HubError::TooLarge);
            }
            p.buffer.extend_from_slice(bytes);
        }
        if !eof {
            let data = json!({"kind":"progress","id":match p.kind{Kind::Chat{response,..}|Kind::Image{response}=>response,_=>0},"delta":cut(&delta,12000),"refresh":delta.len()>12000,"terminal":p.terminal});
            self.workspace.pending = Some(p);
            return Ok(WorkspaceStep::local(data));
        }
        match p.kind {
            Kind::Config => {
                let config: Value = serde_json::from_slice(&p.buffer).map_err(|_| invalid())?;
                validate_config(&config)?;
                let (_base, uid) = self
                    .wp_mobile_config_identity()
                    .ok_or(HubError::NotSignedIn)?;
                if self.workspace.cache.as_ref().is_some_and(|previous| previous.config["issuer"].as_str().map(|s|s.trim_end_matches('/')) != config["issuer"].as_str().map(|s|s.trim_end_matches('/')))
                    || uid.as_deref().is_some_and(|uid| config["user_id"].as_u64().map(|n| n.to_string()).as_deref() != Some(uid))
                    // Old enrolled profiles did not save a numeric UID. Their
                    // existing same-site authenticated bearer attests it once;
                    // subsequent config reads must preserve that attestation.
                    || (uid.is_none() && self.workspace.cache.as_ref().is_some_and(|previous| previous.config["user_id"] != config["user_id"]))
                {
                    return Err(invalid());
                }
                self.wp_mobile_admit(&p.scope, status, config["session_expires_at"].as_u64())?;
                let cache = Cache {
                    scope: p.scope,
                    fetched: now(),
                    config,
                };
                let encoded = Zeroizing::new(serde_json::to_vec(&cache).map_err(|_| invalid())?);
                if encoded.len() > CONFIG_LIMIT {
                    return Err(HubError::TooLarge);
                }
                self.commit_private(PrivateRecord::AssistantConfig, Some(&encoded))
                    .map_err(|_| HubError::StateUnavailable)?;
                self.workspace.cache = Some(cache);
                Ok(WorkspaceStep::local(self.workspace.status()))
            }
            Kind::Ping {
                first_partner,
                generation,
            } => {
                if self.wp_account.generation() != generation {
                    return Err(HubError::StaleRequest);
                }
                let value: Value = serde_json::from_slice(&p.buffer).map_err(|_| invalid())?;
                if value["protocol"] != 1
                    || value.get("success").is_some_and(|flag| flag != true)
                    || !value["error"].is_null()
                {
                    return Err(invalid());
                }
                self.wp_mobile_admit(&p.scope, status, value["session_expires_at"].as_u64())?;
                if status == 200
                    && media
                        .split(';')
                        .next()
                        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
                    && let Some(partner) = first_partner
                    && let Some(owner) = self
                        .wp_mobile_config_identity()
                        .and_then(|(_, id)| id?.parse::<i64>().ok())
                {
                    self.refresh_message_scope();
                    if !self.wp_session_active() {
                        return Err(HubError::SessionExpired);
                    }
                    self.messages.observe_ping(partner, owner, &value["data"])?;
                }
                Ok(WorkspaceStep::local(json!({"kind":"ping","value":value})))
            }
            Kind::Chat {
                response,
                ref format,
            } => {
                if !p.sse {
                    let value: Value = serde_json::from_slice(&p.buffer).map_err(|_| invalid())?;
                    let text = if format == "chat" {
                        value
                            .pointer("/choices/0/message/content")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    } else {
                        response_text(&value)
                    }
                    .ok_or_else(invalid)?;
                    self.workspace.add_text(response, &text)?;
                    p.terminal = if format == "chat" {
                        value
                            .pointer("/choices/0/finish_reason")
                            .and_then(Value::as_str)
                            == Some("stop")
                    } else {
                        value["status"] == "completed"
                    };
                }
                let message = self
                    .workspace
                    .messages
                    .iter_mut()
                    .find(|m| m.id == response)
                    .ok_or_else(invalid)?;
                message.complete = p.terminal;
                Ok(WorkspaceStep::local(
                    json!({"kind":"complete","id":response,"complete":p.terminal,"bytes":message.text.len(),"problem":if p.terminal{Value::Null}else{Value::String("incomplete_response".into())}}),
                ))
            }
            Kind::Image { response } => {
                // Borrow ordinary base64 directly from the zeroizing response buffer.
                // A Value tree would duplicate a potentially 40 MiB image string.
                #[derive(Deserialize)]
                struct ImageData<'a> {
                    #[serde(borrow)]
                    b64_json: std::borrow::Cow<'a, str>,
                }
                #[derive(Deserialize)]
                struct ImageReply<'a> {
                    #[serde(borrow)]
                    data: Vec<ImageData<'a>>,
                }
                let value: ImageReply<'_> =
                    serde_json::from_slice(&p.buffer).map_err(|_| invalid())?;
                let encoded = &value.data.first().ok_or_else(invalid)?.b64_json;
                if encoded.len() > FILE_LIMIT.div_ceil(3) * 4 {
                    return Err(HubError::TooLarge);
                }
                let bytes = B64.decode(encoded.as_bytes()).map_err(|_| invalid())?;
                if bytes.is_empty()
                    || self
                        .workspace
                        .messages
                        .iter()
                        .filter_map(|m| m.image.as_ref())
                        .map(Vec::len)
                        .sum::<usize>()
                        + bytes.len()
                        > FILE_LIMIT
                {
                    return Err(HubError::TooLarge);
                }
                let m = self
                    .workspace
                    .messages
                    .iter_mut()
                    .find(|m| m.id == response)
                    .ok_or_else(invalid)?;
                m.image = Some(bytes);
                m.complete = true;
                m.text.push_str("Image");
                Ok(WorkspaceStep::local(
                    json!({"kind":"complete","id":response,"complete":true,"image":true}),
                ))
            }
        }
    }
    pub fn workspace_cancel(&mut self) {
        self.workspace.pending = None;
    }
}
fn response_text(v: &Value) -> Option<String> {
    let mut text = String::new();
    for output in v["output"].as_array()? {
        if let Some(content) = output["content"].as_array() {
            for part in content {
                if part["type"] == "output_text" {
                    text.push_str(part["text"].as_str()?);
                }
            }
        }
    }
    Some(text)
}
impl State {
    fn add_text(&mut self, id: u64, text: &str) -> Result<(), HubError> {
        if self.total_text() + text.len() > TEXT_LIMIT {
            return Err(HubError::TooLarge);
        }
        self.messages
            .iter_mut()
            .find(|m| m.id == id)
            .ok_or_else(invalid)?
            .text
            .push_str(text);
        Ok(())
    }
    fn event(&mut self, p: &mut Pending, delta: &mut String) -> Result<(), HubError> {
        let event = std::mem::take(&mut *p.event);
        if event == "[DONE]" {
            if matches!(&p.kind,Kind::Chat{format,..} if format=="chat") {
                p.terminal = p.chat_stop;
            }
            return Ok(());
        }
        if p.terminal {
            return Err(invalid());
        }
        let v: Value = serde_json::from_str(&event).map_err(|_| invalid())?;
        let Kind::Chat {
            response,
            ref format,
        } = p.kind
        else {
            return Err(invalid());
        };
        let text = if format == "responses" {
            match v["type"].as_str() {
                Some("response.output_text.delta") => v["delta"].as_str(),
                Some("response.completed") => {
                    if v.pointer("/response/status")
                        .is_some_and(|status| status != "completed")
                    {
                        return Err(invalid());
                    }
                    if let Some(full) = response_text(&v["response"]).filter(|s| !s.is_empty()) {
                        let current = self
                            .messages
                            .iter()
                            .find(|m| m.id == response)
                            .ok_or_else(invalid)?;
                        let remainder = full
                            .strip_prefix(current.text.as_str())
                            .ok_or_else(invalid)?
                            .to_owned();
                        self.add_text(response, &remainder)?;
                        delta.push_str(&remainder);
                    }
                    p.terminal = true;
                    None
                }
                Some("response.failed" | "response.incomplete" | "error") => {
                    return Err(HubError::InvalidResponse);
                }
                _ => None,
            }
        } else {
            if v.pointer("/choices/0/finish_reason")
                .and_then(Value::as_str)
                == Some("stop")
            {
                p.chat_stop = true;
            }
            v.pointer("/choices/0/delta/content")
                .and_then(Value::as_str)
        };
        if let Some(text) = text {
            self.add_text(response, text)?;
            delta.push_str(text);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pending(format: &str, id: u64) -> Pending {
        Pending {
            id: 1,
            scope: "a".repeat(64),
            kind: Kind::Chat {
                response: id,
                format: format.into(),
            },
            buffer: Zeroizing::new(vec![]),
            line: Zeroizing::new(vec![]),
            event: Zeroizing::new(String::new()),
            terminal: false,
            chat_stop: false,
            sse: true,
            received: 0,
        }
    }
    #[test]
    fn responses_terminal_and_unicode_long_text_are_preserved() {
        let mut s = State::default();
        let id = s.append("assistant", String::new());
        let mut p = pending("responses", id);
        let mut delta = String::new();
        for _ in 0..100 {
            *p.event = serde_json::to_string(
                &json!({"type":"response.output_text.delta","delta":"中文 🐱 long answer\n"}),
            )
            .unwrap();
            s.event(&mut p, &mut delta).unwrap();
        }
        assert!(!p.terminal);
        *p.event = "{\"type\":\"response.completed\"}".into();
        s.event(&mut p, &mut delta).unwrap();
        assert!(p.terminal);
        assert_eq!(
            s.messages[0].text.as_str(),
            "中文 🐱 long answer\n".repeat(100)
        );
    }
    #[test]
    fn chat_done_without_finish_is_not_success() {
        let mut s = State::default();
        let id = s.append("assistant", String::new());
        let mut p = pending("chat", id);
        let mut d = String::new();
        *p.event = "[DONE]".into();
        s.event(&mut p, &mut d).unwrap();
        assert!(!p.terminal);
        *p.event = "{\"choices\":[{\"finish_reason\":\"stop\",\"delta\":{}}]}".into();
        s.event(&mut p, &mut d).unwrap();
        *p.event = "[DONE]".into();
        s.event(&mut p, &mut d).unwrap();
        assert!(p.terminal);
    }
    #[test]
    fn account_switch_erases_provider_and_conversation() {
        let mut s = State::default();
        s.bind("first");
        s.append("user", "private text".into());
        s.bind("other");
        assert!(s.messages.is_empty());
        assert!(s.cache.is_none());
    }
    #[test]
    fn multipart_preserves_file_bytes_and_rejects_header_injection() {
        let b = multipart(
            &[("message", "你好".into())],
            Some(("file", "image.png", "image/png", b"\0\r\nraw")),
            "fixture",
        )
        .unwrap();
        assert!(b.windows(6).any(|w| w == b"\0\r\nraw"));
        assert!(multipart(&[], Some(("file", "a\r\nX: bad", "image/png", b"x")), "b").is_err());
    }
}
