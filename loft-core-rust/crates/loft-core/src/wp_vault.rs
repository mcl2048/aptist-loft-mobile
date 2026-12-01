//! Bounded, read-only WordPress My Vault projection. Source records stay authoritative.
use crate::{HubAction, HubError};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write;
use zeroize::Zeroizing;

const PREFIX: &str = "/?rest_route=/loft-io/v1/vault";
const PAGE_SIZE: usize = 20;
const CHUNK_BYTES: u64 = 32 * 1024;
const MAX_RECORD_BYTES: u64 = 32 * 1024 * 1024;
const RESPONSE_LIMIT: u32 = 64 * 1024;
const WRITE_LIMIT: usize = 32 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct WpVaultSummary {
    pub id: String,
    pub title: String,
    #[serde(rename = "type")]
    pub item_type: String,
    pub updated_at: String,
    pub has_totp: bool,
    pub archived: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct WpVaultPage {
    pub revision: String,
    pub items: Vec<WpVaultSummary>,
    pub total: u64,
    pub cursor: Option<String>,
}

/// Exact source JSON bytes, including unknown fields. Offsets are bytes, not characters.
/// Consumers must concatenate before decoding UTF-8 because a slice may split a code point.
#[derive(PartialEq, Eq)]
pub struct WpVaultChunk {
    pub id: Option<String>,
    pub revision: String,
    pub offset: u64,
    pub total_bytes: u64,
    pub data: Vec<u8>,
    pub next_offset: Option<u64>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct WpVaultSaved {
    pub operation_id: String,
    pub id: String,
    pub revision: String,
    pub applied: bool,
}

#[derive(Default)]
pub(crate) struct State {
    page: Option<WpVaultPage>,
    transfer: Option<Transfer>,
    admitted_update: Option<UpdateAdmission>,
}

#[derive(Clone, PartialEq, Eq)]
struct UpdateAdmission {
    operation_id: String,
    id: Option<String>,
    revision: String,
    digest: [u8; 32],
}

struct Transfer {
    id: Option<String>,
    revision: String,
    next_offset: Option<u64>,
    total_bytes: u64,
}

pub(crate) struct Operation {
    lease: Zeroizing<String>,
    query: Query,
    body: Zeroizing<Vec<u8>>,
}

enum Query {
    Access(bool),
    Update(UpdateAdmission),
    Page {
        cursor: Option<String>,
        revision: Option<String>,
    },
    Chunk {
        id: Option<String>,
        revision: String,
        offset: u64,
        total_bytes: Option<u64>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessInput {
    lease: ZeroizingLease,
    write_enabled: bool,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct ZeroizingLease(String);

impl Drop for ZeroizingLease {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateInput<'a> {
    lease: ZeroizingLease,
    operation_id: String,
    revision: String,
    id: Option<String>,
    #[serde(borrow)]
    changes: Vec<Change<'a>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Change<'a> {
    path: String,
    #[serde(borrow)]
    value: &'a RawValue,
}

#[derive(Serialize)]
struct UpdateBody<'a> {
    operation_id: &'a str,
    revision: &'a str,
    id: Option<&'a str>,
    changes: &'a [Change<'a>],
}

#[derive(Deserialize)]
struct AccessReply {
    schema_version: u32,
    write_enabled: bool,
    session_expires_at: Option<u64>,
}

#[derive(Deserialize)]
struct SavedReply {
    schema_version: u32,
    #[serde(flatten)]
    saved: WpVaultSaved,
    session_expires_at: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    lease: String,
    cursor: Option<String>,
    id: Option<String>,
    offset: Option<u64>,
}

impl Drop for Input {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.lease.zeroize();
    }
}

#[derive(Deserialize)]
struct PageReply {
    schema_version: u32,
    revision: String,
    items: Vec<WpVaultSummary>,
    total: u64,
    next_cursor: Option<String>,
    session_expires_at: Option<u64>,
}

#[derive(Deserialize)]
struct ChunkReply {
    schema_version: u32,
    id: Option<String>,
    revision: String,
    offset: u64,
    total_bytes: u64,
    data: String,
    next_offset: Option<u64>,
    session_expires_at: Option<u64>,
}

impl Drop for ChunkReply {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.data.zeroize();
    }
}

pub(crate) enum Receipt {
    Page(WpVaultPage),
    Chunk(WpVaultChunk),
    Access(bool),
    Saved(WpVaultSaved),
}

impl Operation {
    pub(crate) fn lease(&self) -> &str {
        &self.lease
    }

    pub(crate) fn url_suffix(&self) -> String {
        match &self.query {
            Query::Access(_) => format!("{PREFIX}/access"),
            Query::Update(_) => format!("{PREFIX}/update"),
            Query::Page { cursor, .. } => {
                let mut url = format!("{PREFIX}/list&limit={PAGE_SIZE}");
                if let Some(cursor) = cursor {
                    url.push_str("&cursor=");
                    url.push_str(&query_value(cursor));
                }
                url
            }
            Query::Chunk {
                id,
                revision,
                offset,
                ..
            } => {
                let endpoint = if id.is_some() { "item" } else { "metadata" };
                let mut url = format!(
                    "{PREFIX}/{endpoint}&revision={revision}&offset={offset}&limit={CHUNK_BYTES}"
                );
                if let Some(id) = id {
                    url.push_str("&id=");
                    url.push_str(&query_value(id));
                }
                url
            }
        }
    }

    pub(crate) fn response_limit(&self) -> u32 {
        if self.method() == "POST" {
            16 * 1024
        } else {
            RESPONSE_LIMIT
        }
    }

    pub(crate) fn method(&self) -> &'static str {
        if matches!(self.query, Query::Access(_) | Query::Update(_)) {
            "POST"
        } else {
            "GET"
        }
    }

    pub(crate) fn take_body(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.body)
    }

    pub(crate) fn if_match(&self) -> Option<String> {
        match &self.query {
            Query::Update(update) => Some(update.revision.clone()),
            _ => None,
        }
    }

    pub(crate) fn access_enabled(&self) -> Option<bool> {
        match self.query {
            Query::Access(enabled) => Some(enabled),
            _ => None,
        }
    }

    pub(crate) fn is_update(&self) -> bool {
        matches!(self.query, Query::Update(_))
    }
}

impl State {
    pub(crate) fn operation(
        &self,
        action: HubAction,
        input: Option<&str>,
    ) -> Result<Operation, HubError> {
        if action == HubAction::WpVaultAccess {
            let access: AccessInput = serde_json::from_str(
                input
                    .filter(|raw| raw.len() <= 4096)
                    .ok_or(HubError::InvalidInput)?,
            )
            .map_err(|_| HubError::InvalidInput)?;
            if !valid_text(&access.lease.0, 128, false) {
                return Err(HubError::InvalidInput);
            }
            return Ok(Operation {
                lease: Zeroizing::new(access.lease.0.clone()),
                query: Query::Access(access.write_enabled),
                body: Zeroizing::new(
                    serde_json::to_vec(&serde_json::json!({"write_enabled":access.write_enabled}))
                        .map_err(|_| HubError::InvalidInput)?,
                ),
            });
        }
        if action == HubAction::WpVaultUpdate {
            return self.update_operation(input);
        }
        let input: Input = serde_json::from_str(
            input
                .filter(|input| input.len() <= 4096)
                .ok_or(HubError::InvalidInput)?,
        )
        .map_err(|_| HubError::InvalidInput)?;
        if !valid_text(&input.lease, 128, false) {
            return Err(HubError::InvalidInput);
        }
        let query = match action {
            HubAction::WpVaultList if input.id.is_none() && input.offset.is_none() => {
                let revision = match &input.cursor {
                    None => None,
                    Some(cursor) => {
                        let page = self.page.as_ref().ok_or(HubError::StaleRequest)?;
                        if page.cursor.as_ref() != Some(cursor) {
                            return Err(HubError::InvalidInput);
                        }
                        Some(page.revision.clone())
                    }
                };
                Query::Page {
                    cursor: input.cursor.clone(),
                    revision,
                }
            }
            HubAction::WpVaultItem | HubAction::WpVaultMetadata if input.cursor.is_none() => {
                let page = self.page.as_ref().ok_or(HubError::StaleRequest)?;
                let id = match action {
                    HubAction::WpVaultItem => Some(
                        page.items
                            .iter()
                            .find(|item| Some(&item.id) == input.id.as_ref())
                            .ok_or(HubError::InvalidInput)?
                            .id
                            .clone(),
                    ),
                    _ if input.id.is_none() => None,
                    _ => return Err(HubError::InvalidInput),
                };
                let offset = input.offset.ok_or(HubError::InvalidInput)?;
                let total_bytes = if offset == 0 {
                    None
                } else {
                    let transfer = self
                        .transfer
                        .as_ref()
                        .filter(|transfer| {
                            transfer.id == id
                                && transfer.revision == page.revision
                                && transfer.next_offset == Some(offset)
                        })
                        .ok_or(HubError::StaleRequest)?;
                    Some(transfer.total_bytes)
                };
                Query::Chunk {
                    id,
                    revision: page.revision.clone(),
                    offset,
                    total_bytes,
                }
            }
            _ => return Err(HubError::InvalidInput),
        };
        Ok(Operation {
            lease: Zeroizing::new(input.lease.clone()),
            query,
            body: Zeroizing::new(Vec::new()),
        })
    }

    fn update_operation(&self, raw: Option<&str>) -> Result<Operation, HubError> {
        let raw = raw.ok_or(HubError::InvalidInput)?;
        // The private Android owner injects the page lease after admitting the public body.
        // Its bounded envelope is additional to the exact HTTP write limit below.
        if raw.len() > WRITE_LIMIT + 1024 {
            return Err(HubError::TooLarge);
        }
        let input: UpdateInput<'_> =
            serde_json::from_str(raw).map_err(|_| HubError::InvalidInput)?;
        if !valid_text(&input.lease.0, 128, false)
            || !valid_hex(&input.operation_id, 32)
            || !valid_revision(&input.revision)
            || input.id.as_deref().is_some_and(|id| !valid_record_id(id))
            || input.changes.is_empty()
            || input.changes.len() > 64
        {
            return Err(HubError::InvalidInput);
        }
        validate_changes(&input.changes, input.id.is_none())?;
        let body = Zeroizing::new(
            serde_json::to_vec(&UpdateBody {
                operation_id: &input.operation_id,
                revision: &input.revision,
                id: input.id.as_deref(),
                changes: &input.changes,
            })
            .map_err(|_| HubError::InvalidInput)?,
        );
        if body.len() > WRITE_LIMIT {
            return Err(HubError::TooLarge);
        }
        let admission = UpdateAdmission {
            operation_id: input.operation_id,
            id: input.id,
            revision: input.revision,
            digest: Sha256::digest(body.as_slice()).into(),
        };
        let exact_retry = self.admitted_update.as_ref() == Some(&admission);
        let same_operation = self
            .admitted_update
            .as_ref()
            .is_some_and(|prior| prior.operation_id == admission.operation_id);
        if same_operation && !exact_retry {
            return Err(HubError::InvalidInput);
        }
        if !exact_retry
            && self.page.as_ref().is_none_or(|page| {
                page.revision != admission.revision
                    || admission
                        .id
                        .as_ref()
                        .is_some_and(|id| !page.items.iter().any(|item| &item.id == id))
            })
        {
            return Err(HubError::StaleRequest);
        }
        Ok(Operation {
            lease: Zeroizing::new(input.lease.0.clone()),
            query: Query::Update(admission),
            body,
        })
    }

    pub(crate) fn admit(&mut self, operation: &Operation) {
        if let Query::Update(update) = &operation.query {
            self.admitted_update = Some(update.clone());
        }
    }

    pub(crate) fn finish(
        &mut self,
        operation: Operation,
        body: &[u8],
    ) -> Result<(Receipt, Option<u64>), HubError> {
        if body.len() > RESPONSE_LIMIT as usize {
            return Err(HubError::TooLarge);
        }
        match operation.query {
            Query::Access(enabled) => {
                let reply: AccessReply =
                    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                if reply.schema_version != 1 || reply.write_enabled != enabled {
                    return Err(HubError::InvalidResponse);
                }
                Ok((Receipt::Access(enabled), reply.session_expires_at))
            }
            Query::Update(update) => {
                let reply: SavedReply =
                    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                if reply.schema_version != 1
                    || !reply.saved.applied
                    || reply.saved.operation_id != update.operation_id
                    || !valid_revision(&reply.saved.revision)
                    || !valid_record_id(&reply.saved.id)
                    || update.id.as_ref().is_some_and(|id| &reply.saved.id != id)
                {
                    return Err(HubError::InvalidResponse);
                }
                self.page = None;
                self.transfer = None;
                Ok((Receipt::Saved(reply.saved), reply.session_expires_at))
            }
            Query::Page { revision, cursor } => {
                let reply: PageReply =
                    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                if reply.schema_version != 1
                    || !valid_revision(&reply.revision)
                    || revision
                        .as_ref()
                        .is_some_and(|expected| expected != &reply.revision)
                    || reply.items.len() > PAGE_SIZE
                    || reply.total < reply.items.len() as u64
                    || reply.next_cursor.as_ref().is_some_and(|next| {
                        !valid_text(next, 2048, false)
                            || cursor.as_ref() == Some(next)
                            || reply.items.len() != PAGE_SIZE
                    })
                {
                    return Err(HubError::InvalidResponse);
                }
                let mut ids = BTreeSet::new();
                for item in &reply.items {
                    if !valid_text(&item.id, 512, false)
                        || !valid_text(&item.title, 1024, true)
                        || !valid_text(&item.item_type, 128, true)
                        || !valid_text(&item.updated_at, 128, true)
                        || !ids.insert(&item.id)
                    {
                        return Err(HubError::InvalidResponse);
                    }
                }
                let page = WpVaultPage {
                    revision: reply.revision,
                    items: reply.items,
                    total: reply.total,
                    cursor: reply.next_cursor,
                };
                self.transfer = None;
                self.page = Some(WpVaultPage {
                    revision: page.revision.clone(),
                    items: page.items.clone(),
                    total: page.total,
                    cursor: page.cursor.clone(),
                });
                Ok((Receipt::Page(page), reply.session_expires_at))
            }
            Query::Chunk {
                id,
                revision,
                offset,
                total_bytes,
            } => {
                let reply: ChunkReply =
                    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                if reply.schema_version != 1
                    || reply.id != id
                    || reply.revision != revision
                    || reply.offset != offset
                    || reply.total_bytes == 0
                    || reply.total_bytes > MAX_RECORD_BYTES
                    || total_bytes.is_some_and(|expected| expected != reply.total_bytes)
                    || offset >= reply.total_bytes
                    || offset % CHUNK_BYTES != 0
                    || reply.data.len() > CHUNK_BYTES.div_ceil(3) as usize * 4
                    || self
                        .page
                        .as_ref()
                        .is_none_or(|page| page.revision != revision)
                {
                    return Err(HubError::InvalidResponse);
                }
                let mut data = Zeroizing::new(
                    STANDARD
                        .decode(&reply.data)
                        .map_err(|_| HubError::InvalidResponse)?,
                );
                let expected_length = CHUNK_BYTES.min(reply.total_bytes - offset);
                let end = offset + data.len() as u64;
                let expected_next = (end < reply.total_bytes).then_some(end);
                if data.len() as u64 != expected_length || reply.next_offset != expected_next {
                    return Err(HubError::InvalidResponse);
                }
                self.transfer = Some(Transfer {
                    id: id.clone(),
                    revision: revision.clone(),
                    next_offset: expected_next,
                    total_bytes: reply.total_bytes,
                });
                Ok((
                    Receipt::Chunk(WpVaultChunk {
                        id,
                        revision,
                        offset,
                        total_bytes: reply.total_bytes,
                        data: std::mem::take(&mut data),
                        next_offset: expected_next,
                    }),
                    reply.session_expires_at,
                ))
            }
        }
    }
}

fn valid_text(value: &str, max_bytes: usize, allow_empty: bool) -> bool {
    (allow_empty || !value.is_empty())
        && value.len() <= max_bytes
        && !value.chars().any(char::is_control)
}

fn valid_revision(value: &str) -> bool {
    valid_hex(value, 64)
}

fn valid_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_record_id(value: &str) -> bool {
    value.strip_prefix("record:").is_some_and(|index| {
        !index.is_empty()
            && index.len() <= 20
            && index.bytes().all(|byte| byte.is_ascii_digit())
            && (index == "0" || !index.starts_with('0'))
    })
}

fn pointer_parts(path: &str) -> Result<Vec<String>, HubError> {
    if path.len() > 2048 || !path.starts_with('/') {
        return Err(HubError::InvalidInput);
    }
    path[1..]
        .split('/')
        .map(|part| {
            if part.is_empty() {
                return Err(HubError::InvalidInput);
            }
            let mut decoded = String::new();
            let mut chars = part.chars();
            while let Some(character) = chars.next() {
                decoded.push(if character == '~' {
                    match chars.next() {
                        Some('0') => '~',
                        Some('1') => '/',
                        _ => return Err(HubError::InvalidInput),
                    }
                } else {
                    character
                });
            }
            if decoded.chars().any(char::is_control) {
                return Err(HubError::InvalidInput);
            }
            Ok(decoded)
        })
        .collect()
}

fn validate_changes(changes: &[Change<'_>], create: bool) -> Result<(), HubError> {
    let mut paths = Vec::<Vec<String>>::new();
    let mut label = false;
    for change in changes {
        let parts = pointer_parts(&change.path)?;
        if parts.len() > 64 {
            return Err(HubError::InvalidInput);
        }
        let root = parts[0].as_str();
        let value: serde_json::Value =
            serde_json::from_str(change.value.get()).map_err(|_| HubError::InvalidInput)?;
        let scalar = !value.is_array() && !value.is_object();
        let allowed = match (root, parts.len()) {
            (
                "label" | "title" | "name" | "type" | "username" | "password" | "url" | "totp"
                | "notes" | "ps_note" | "color" | "folder_id",
                1,
            ) => value.is_string(),
            ("is_archived" | "is_void", 1) => value.is_boolean(),
            ("tags" | "folder_ids", 1) => value
                .as_array()
                .is_some_and(|items| items.iter().all(serde_json::Value::is_string)),
            ("profile" | "card", 2..) => scalar,
            ("custom_fields", 2) if parts[1] == "-" => value.is_object(),
            ("custom_fields", 3..) => parts[1].bytes().all(|byte| byte.is_ascii_digit()) && scalar,
            _ => false,
        };
        if !allowed {
            return Err(HubError::InvalidInput);
        }
        if root == "label" && parts.len() == 1 {
            label = value.as_str().is_some_and(|text| !text.trim().is_empty());
        }
        for previous in &paths {
            let append = parts == ["custom_fields", "-"] && previous == &parts;
            if !append && (previous.starts_with(&parts) || parts.starts_with(previous)) {
                return Err(HubError::InvalidInput);
            }
        }
        paths.push(parts);
    }
    if create && !label {
        return Err(HubError::InvalidInput);
    }
    Ok(())
}

fn query_value(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

#[cfg(test)]
mod tests;
