//! Bounded, read-only WordPress My Vault projection. Source records stay authoritative.
use crate::{HubAction, HubError};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt::Write;
use zeroize::Zeroizing;

const PREFIX: &str = "/?rest_route=/loft-io/v1/vault";
const PAGE_SIZE: usize = 20;
const CHUNK_BYTES: u64 = 32 * 1024;
const MAX_RECORD_BYTES: u64 = 32 * 1024 * 1024;
const RESPONSE_LIMIT: u32 = 64 * 1024;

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

#[derive(Default)]
pub(crate) struct State {
    page: Option<WpVaultPage>,
    transfer: Option<Transfer>,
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
}

enum Query {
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
}

impl Operation {
    pub(crate) fn lease(&self) -> &str {
        &self.lease
    }

    pub(crate) fn url_suffix(&self) -> String {
        match &self.query {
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
        RESPONSE_LIMIT
    }
}

impl State {
    pub(crate) fn operation(
        &self,
        action: HubAction,
        input: Option<&str>,
    ) -> Result<Operation, HubError> {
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
        })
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
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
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
