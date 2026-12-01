//! Bounded, read-only WordPress My Vault projection. Source records stay authoritative.
use crate::{HubAction, HubError};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write;
use zeroize::Zeroizing;

const PREFIX: &str = "/?rest_route=/loft-io/v1/vault";
const PAGE_SIZE: usize = 20;
const CHUNK_BYTES: u64 = 32 * 1024;
const MAX_RECORD_BYTES: u64 = 32 * 1024 * 1024;
const RESPONSE_LIMIT: u32 = 64 * 1024;
const WRITE_LIMIT: usize = 32 * 1024;
const WINDOW_PAGES: usize = 10;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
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
    pub folder: String,
    pub offset: u64,
    pub previous_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct WpVaultFolder {
    pub key: String,
    pub source_id: Option<String>,
    pub name: String,
    pub color: Option<String>,
    pub filterable: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct WpVaultFolderPage {
    pub revision: String,
    pub folders: Vec<WpVaultFolder>,
    pub total: u64,
    pub offset: u64,
    pub previous_cursor: Option<String>,
    pub cursor: Option<String>,
    pub id: Option<String>,
    pub unfiled: bool,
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
    records: Option<RecordWindow>,
    directory: Option<FolderWindow>,
    item_folders: Option<FolderIndex>,
    selected: Option<(String, String)>,
    transfer: Option<Transfer>,
    admitted_update: Option<UpdateAdmission>,
}

struct RecordWindow {
    revision: String,
    folder: String,
    total: u64,
    pages: VecDeque<PageIndex>,
}

struct PageIndex {
    offset: u64,
    ids: Vec<String>,
    previous: Option<String>,
    next: Option<String>,
}

struct FolderIndex {
    revision: String,
    id: Option<String>,
    unfiled: bool,
    total: u64,
    offset: u64,
    count: u64,
    previous: Option<String>,
    next: Option<String>,
}

struct FolderWindow {
    revision: String,
    total: u64,
    pages: VecDeque<FolderIndex>,
}

#[derive(Clone, Copy)]
enum Direction {
    First,
    Next,
    Previous,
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
        folder: String,
        expected_offset: u64,
        direction: Direction,
    },
    Folders {
        cursor: Option<String>,
        revision: Option<String>,
        id: Option<String>,
        expected_offset: u64,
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
    folder: Option<String>,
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
    status: Option<String>,
    next_cursor: Option<String>,
    session_expires_at: Option<u64>,
    #[serde(default = "all_folder")]
    folder: String,
    offset: Option<u64>,
    previous_cursor: Option<String>,
}

#[derive(Deserialize)]
struct FolderReply {
    schema_version: u32,
    revision: String,
    folders: Vec<WpVaultFolder>,
    total: u64,
    offset: u64,
    previous_cursor: Option<String>,
    next_cursor: Option<String>,
    id: Option<String>,
    #[serde(default)]
    unfiled: bool,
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
    Folders(WpVaultFolderPage),
}

impl Operation {
    pub(crate) fn lease(&self) -> &str {
        &self.lease
    }

    pub(crate) fn url_suffix(&self) -> String {
        match &self.query {
            Query::Access(_) => format!("{PREFIX}/access"),
            Query::Update(_) => format!("{PREFIX}/update"),
            Query::Page {
                cursor,
                revision,
                folder,
                ..
            } => {
                let mut url = format!(
                    "{PREFIX}/list&limit={PAGE_SIZE}&folder={}&status={}",
                    query_value(folder),
                    archive_status(folder),
                );
                if let Some(revision) = revision {
                    url.push_str("&revision=");
                    url.push_str(revision);
                }
                if let Some(cursor) = cursor {
                    url.push_str("&cursor=");
                    url.push_str(&query_value(cursor));
                }
                url
            }
            Query::Folders {
                cursor,
                revision,
                id,
                ..
            } => {
                let endpoint = if id.is_some() {
                    "item-folders"
                } else {
                    "folders"
                };
                let mut url = format!("{PREFIX}/{endpoint}&limit={PAGE_SIZE}");
                if let Some(revision) = revision {
                    url.push_str("&revision=");
                    url.push_str(revision);
                }
                if let Some(id) = id {
                    url.push_str("&id=");
                    url.push_str(&query_value(id));
                }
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
            HubAction::WpVaultFolders | HubAction::WpVaultItemFolders
                if input.offset.is_none() && input.folder.is_none() =>
            {
                let id = if action == HubAction::WpVaultItemFolders {
                    let id = input.id.as_ref().ok_or(HubError::InvalidInput)?;
                    if !self.admitted_id(id) {
                        return Err(HubError::InvalidInput);
                    }
                    Some(id.clone())
                } else if input.id.is_none() {
                    None
                } else {
                    return Err(HubError::InvalidInput);
                };
                let (revision, expected_offset) = match &input.cursor {
                    None => (
                        id.as_ref()
                            .map(|_| self.revision().map(str::to_string))
                            .transpose()?,
                        0,
                    ),
                    Some(cursor) if id.is_some() => {
                        let index = self
                            .item_folders
                            .as_ref()
                            .filter(|index| index.id == id)
                            .ok_or(HubError::StaleRequest)?;
                        (Some(index.revision.clone()), index.cursor_offset(cursor)?)
                    }
                    Some(cursor) => {
                        let window = self.directory.as_ref().ok_or(HubError::StaleRequest)?;
                        let first = window.pages.front().ok_or(HubError::StaleRequest)?;
                        let last = window.pages.back().ok_or(HubError::StaleRequest)?;
                        let offset = if last.next.as_ref() == Some(cursor) {
                            last.offset + last.count
                        } else if first.previous.as_ref() == Some(cursor) {
                            first
                                .offset
                                .checked_sub(PAGE_SIZE as u64)
                                .ok_or(HubError::InvalidInput)?
                        } else {
                            return Err(HubError::InvalidInput);
                        };
                        (Some(window.revision.clone()), offset)
                    }
                };
                Query::Folders {
                    cursor: input.cursor.clone(),
                    revision,
                    id,
                    expected_offset,
                }
            }
            HubAction::WpVaultList if input.id.is_none() && input.offset.is_none() => {
                let folder = input.folder.as_deref().unwrap_or("all");
                if !valid_filter(folder) {
                    return Err(HubError::InvalidInput);
                }
                let (revision, expected_offset, direction) = match &input.cursor {
                    None => {
                        let revision = self.directory.as_ref().map(|index| index.revision.clone());
                        if folder != "all" && revision.is_none() {
                            return Err(HubError::StaleRequest);
                        }
                        (revision, 0, Direction::First)
                    }
                    Some(cursor) => {
                        let window = self
                            .records
                            .as_ref()
                            .filter(|window| window.folder == folder)
                            .ok_or(HubError::StaleRequest)?;
                        let first = window.pages.front().ok_or(HubError::StaleRequest)?;
                        let last = window.pages.back().ok_or(HubError::StaleRequest)?;
                        if last.next.as_ref() == Some(cursor) {
                            (
                                Some(window.revision.clone()),
                                last.offset + last.ids.len() as u64,
                                Direction::Next,
                            )
                        } else if first.previous.as_ref() == Some(cursor) {
                            (
                                Some(window.revision.clone()),
                                first
                                    .offset
                                    .checked_sub(PAGE_SIZE as u64)
                                    .ok_or(HubError::InvalidInput)?,
                                Direction::Previous,
                            )
                        } else {
                            return Err(HubError::InvalidInput);
                        }
                    }
                };
                Query::Page {
                    cursor: input.cursor.clone(),
                    revision,
                    folder: folder.into(),
                    expected_offset,
                    direction,
                }
            }
            HubAction::WpVaultItem | HubAction::WpVaultMetadata
                if input.cursor.is_none() && input.folder.is_none() =>
            {
                let revision = self.revision()?.to_string();
                let id = match action {
                    HubAction::WpVaultItem => {
                        let id = input
                            .id
                            .as_ref()
                            .filter(|id| self.admitted_id(id))
                            .ok_or(HubError::InvalidInput)?;
                        Some(id.clone())
                    }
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
                                && transfer.revision == revision
                                && transfer.next_offset == Some(offset)
                        })
                        .ok_or(HubError::StaleRequest)?;
                    Some(transfer.total_bytes)
                };
                Query::Chunk {
                    id,
                    revision,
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

    fn clear_source(&mut self) {
        self.records = None;
        self.directory = None;
        self.item_folders = None;
        self.selected = None;
        self.transfer = None;
        self.admitted_update = None;
    }

    pub(crate) fn revision(&self) -> Result<&str, HubError> {
        self.records
            .as_ref()
            .map(|window| window.revision.as_str())
            .or_else(|| self.directory.as_ref().map(|index| index.revision.as_str()))
            .ok_or(HubError::StaleRequest)
    }

    pub(crate) fn admitted_id(&self, id: &str) -> bool {
        self.records.as_ref().is_some_and(|window| {
            window
                .pages
                .iter()
                .any(|page| page.ids.iter().any(|entry| entry == id))
                || self.selected.as_ref().is_some_and(|(selected, revision)| {
                    selected == id && revision == &window.revision
                })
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
            && (self
                .revision()
                .map_or(true, |revision| revision != admission.revision)
                || admission
                    .id
                    .as_ref()
                    .is_some_and(|id| !self.admitted_id(id)))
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
        if matches!(
            &operation.query,
            Query::Folders {
                id: None,
                cursor: None,
                ..
            }
        ) {
            self.clear_source();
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
                // An exact user-requested retry can still recover a lost save receipt.
                let admitted = self.admitted_update.take();
                self.clear_source();
                self.admitted_update = admitted;
                Ok((Receipt::Saved(reply.saved), reply.session_expires_at))
            }
            Query::Page {
                revision,
                cursor,
                folder,
                expected_offset,
                direction,
            } => {
                let reply: PageReply =
                    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                let offset = reply.offset.unwrap_or(expected_offset);
                validate_page(
                    reply.schema_version,
                    &reply.revision,
                    revision.as_deref(),
                    reply.items.len(),
                    reply.total,
                    offset,
                    expected_offset,
                    reply.previous_cursor.as_deref(),
                    reply.next_cursor.as_deref(),
                    cursor.as_deref(),
                )?;
                if reply.folder != folder
                    || reply.status.as_deref() != Some(archive_status(&folder))
                {
                    return Err(HubError::InvalidResponse);
                }
                let mut ids = BTreeSet::new();
                for item in &reply.items {
                    if !valid_text(&item.id, 512, false)
                        || !valid_text(&item.title, 1024, true)
                        || !valid_text(&item.item_type, 128, true)
                        || !valid_text(&item.updated_at, 128, true)
                        || item.archived != (folder == "archived")
                        || !ids.insert(item.id.clone())
                    {
                        return Err(HubError::InvalidResponse);
                    }
                }
                if !matches!(direction, Direction::First) {
                    let window = self.records.as_ref().ok_or(HubError::StaleRequest)?;
                    if window.revision != reply.revision
                        || window.folder != folder
                        || window.total != reply.total
                        || window
                            .pages
                            .iter()
                            .flat_map(|page| &page.ids)
                            .any(|id| ids.contains(id))
                    {
                        return Err(HubError::InvalidResponse);
                    }
                }
                let index = PageIndex {
                    offset,
                    ids: reply.items.iter().map(|item| item.id.clone()).collect(),
                    previous: reply.previous_cursor.clone(),
                    next: reply.next_cursor.clone(),
                };
                if matches!(direction, Direction::First) {
                    self.selected = None;
                    self.transfer = None;
                    self.item_folders = None;
                    self.admitted_update = None;
                    self.records = Some(RecordWindow {
                        revision: reply.revision.clone(),
                        folder: folder.clone(),
                        total: reply.total,
                        pages: VecDeque::from([index]),
                    });
                } else {
                    let window = self.records.as_mut().ok_or(HubError::StaleRequest)?;
                    if matches!(direction, Direction::Next) {
                        window.pages.push_back(index);
                        if window.pages.len() > WINDOW_PAGES {
                            window.pages.pop_front();
                        }
                    } else {
                        window.pages.push_front(index);
                        if window.pages.len() > WINDOW_PAGES {
                            window.pages.pop_back();
                        }
                    }
                }
                Ok((
                    Receipt::Page(WpVaultPage {
                        revision: reply.revision,
                        items: reply.items,
                        total: reply.total,
                        cursor: reply.next_cursor,
                        folder,
                        offset,
                        previous_cursor: reply.previous_cursor,
                    }),
                    reply.session_expires_at,
                ))
            }
            Query::Folders {
                revision,
                cursor,
                id,
                expected_offset,
            } => {
                let reply: FolderReply =
                    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                validate_page(
                    reply.schema_version,
                    &reply.revision,
                    revision.as_deref(),
                    reply.folders.len(),
                    reply.total,
                    reply.offset,
                    expected_offset,
                    reply.previous_cursor.as_deref(),
                    reply.next_cursor.as_deref(),
                    cursor.as_deref(),
                )?;
                if reply.id != id || (id.is_none() && reply.unfiled) {
                    return Err(HubError::InvalidResponse);
                }
                let mut keys = BTreeSet::new();
                for folder in &reply.folders {
                    if !valid_folder_key(&folder.key)
                        || !valid_text(&folder.name, 1024, true)
                        || folder
                            .source_id
                            .as_ref()
                            .is_some_and(|id| !valid_text(id, 512, true))
                        || folder
                            .color
                            .as_ref()
                            .is_some_and(|color| !valid_text(color, 128, true))
                        || (folder.filterable
                            && folder.source_id.as_ref().is_none_or(String::is_empty))
                        || !keys.insert(&folder.key)
                    {
                        return Err(HubError::InvalidResponse);
                    }
                }
                let index = FolderIndex {
                    revision: reply.revision.clone(),
                    id: id.clone(),
                    total: reply.total,
                    unfiled: reply.unfiled,
                    offset: reply.offset,
                    count: reply.folders.len() as u64,
                    previous: reply.previous_cursor.clone(),
                    next: reply.next_cursor.clone(),
                };
                if id.is_some() {
                    if self.revision()? != reply.revision
                        || !self.admitted_id(id.as_deref().ok_or(HubError::InvalidResponse)?)
                    {
                        return Err(HubError::StaleRequest);
                    }
                    if cursor.is_some()
                        && self.item_folders.as_ref().is_some_and(|prior| {
                            prior.total != reply.total || prior.unfiled != reply.unfiled
                        })
                    {
                        return Err(HubError::InvalidResponse);
                    }
                    self.item_folders = Some(index);
                } else {
                    if cursor.is_none() {
                        self.clear_source();
                        self.directory = Some(FolderWindow {
                            revision: reply.revision.clone(),
                            total: reply.total,
                            pages: VecDeque::from([index]),
                        });
                    } else {
                        let window = self.directory.as_mut().ok_or(HubError::StaleRequest)?;
                        if window.total != reply.total {
                            return Err(HubError::InvalidResponse);
                        }
                        let first = window.pages.front().ok_or(HubError::StaleRequest)?;
                        let last = window.pages.back().ok_or(HubError::StaleRequest)?;
                        if reply.offset == last.offset + last.count {
                            window.pages.push_back(index);
                            if window.pages.len() > WINDOW_PAGES {
                                window.pages.pop_front();
                            }
                        } else if reply.offset + reply.folders.len() as u64 == first.offset {
                            window.pages.push_front(index);
                            if window.pages.len() > WINDOW_PAGES {
                                window.pages.pop_back();
                            }
                        } else {
                            return Err(HubError::InvalidResponse);
                        }
                    }
                }
                Ok((
                    Receipt::Folders(WpVaultFolderPage {
                        revision: reply.revision,
                        folders: reply.folders,
                        total: reply.total,
                        offset: reply.offset,
                        previous_cursor: reply.previous_cursor,
                        cursor: reply.next_cursor,
                        id,
                        unfiled: reply.unfiled,
                    }),
                    reply.session_expires_at,
                ))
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
                    || self.revision().map_or(true, |current| current != revision)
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
                if offset == 0
                    && let Some(id) = &id
                {
                    self.selected = Some((id.clone(), revision.clone()));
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

impl FolderIndex {
    fn cursor_offset(&self, cursor: &str) -> Result<u64, HubError> {
        if self.next.as_deref() == Some(cursor) {
            Ok(self.offset + self.count)
        } else if self.previous.as_deref() == Some(cursor) {
            self.offset
                .checked_sub(PAGE_SIZE as u64)
                .ok_or(HubError::InvalidInput)
        } else {
            Err(HubError::InvalidInput)
        }
    }
}

fn all_folder() -> String {
    "all".into()
}

fn valid_folder_key(value: &str) -> bool {
    value.strip_prefix("folder:").is_some_and(valid_position)
}

fn valid_filter(value: &str) -> bool {
    matches!(value, "all" | "unfiled" | "archived") || valid_folder_key(value)
}

fn archive_status(folder: &str) -> &'static str {
    if folder == "archived" {
        "archived"
    } else {
        "active"
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_page(
    schema: u32,
    revision: &str,
    expected_revision: Option<&str>,
    count: usize,
    total: u64,
    offset: u64,
    expected_offset: u64,
    previous: Option<&str>,
    next: Option<&str>,
    request_cursor: Option<&str>,
) -> Result<(), HubError> {
    if schema != 1
        || !valid_revision(revision)
        || expected_revision.is_some_and(|expected| expected != revision)
        || count > PAGE_SIZE
        || offset != expected_offset
        || !offset.is_multiple_of(PAGE_SIZE as u64)
        || offset
            .checked_add(count as u64)
            .is_none_or(|end| end > total)
        || (count == 0 && total != 0)
        || next.is_some_and(|cursor| {
            !valid_text(cursor, 2048, false) || Some(cursor) == request_cursor || count != PAGE_SIZE
        })
        || previous.is_some_and(|cursor| {
            !valid_text(cursor, 2048, false) || Some(cursor) == request_cursor || offset == 0
        })
        || (next.is_some() && next == previous)
    {
        return Err(HubError::InvalidResponse);
    }
    Ok(())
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
    value.strip_prefix("record:").is_some_and(valid_position)
}

fn valid_position(index: &str) -> bool {
    !index.is_empty()
        && index.len() <= 20
        && index.bytes().all(|byte| byte.is_ascii_digit())
        && (index == "0" || !index.starts_with('0'))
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
