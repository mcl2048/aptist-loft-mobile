//! Transactional, source-authoritative WordPress offline snapshot contracts.
use crate::{CoreError, WpVaultFolder, WpVaultSummary};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const WP_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
pub const WP_SNAPSHOT_ITEM_BYTES: u64 = 32 * 1024 * 1024;
pub const WP_SNAPSHOT_RECORDS: u64 = 100_000;
pub const WP_SNAPSHOT_CHUNK: usize = 32 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WpVaultCacheStatus {
    pub available: bool,
    pub revision: Option<String>,
    pub synced_at: u64,
    pub record_count: u64,
    pub total_bytes: u64,
    pub syncing: bool,
    pub downloaded_bytes: u64,
    pub offline: bool,
}

pub struct WpVaultTotp {
    pub code: Vec<u8>,
    pub period: u32,
    pub remaining_seconds: u32,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WpSnapshotHead {
    pub scope: String,
    pub revision: String,
    pub total_bytes: u64,
    pub synced_at: u64,
    pub records: u64,
    pub folders: u64,
}

#[derive(Serialize, Deserialize)]
pub struct WpSnapshotRecord {
    pub position: u64,
    pub start: u64,
    pub end: u64,
    pub summary: WpVaultSummary,
    pub folder_ids: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub struct WpSnapshotFolder {
    pub position: u64,
    pub folder: WpVaultFolder,
}

/// The existing encrypted store supplies these operations on its sole connection.
/// Incomplete generations are never returned by reads; a failed replacement keeps the prior one.
pub trait WpSnapshotStore {
    fn wp_snapshot_head(&self, scope: &str) -> Result<Option<WpSnapshotHead>, CoreError>;
    fn wp_snapshot_begin(&mut self, head: &WpSnapshotHead) -> Result<(), CoreError>;
    fn wp_snapshot_append(
        &mut self,
        scope: &str,
        revision: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<(), CoreError>;
    fn wp_snapshot_read(
        &self,
        scope: &str,
        staging: bool,
        offset: u64,
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError>;
    fn wp_snapshot_record(
        &mut self,
        scope: &str,
        record: &WpSnapshotRecord,
    ) -> Result<(), CoreError>;
    fn wp_snapshot_folder(
        &mut self,
        scope: &str,
        folder: &WpSnapshotFolder,
    ) -> Result<(), CoreError>;
    fn wp_snapshot_index_begin(&mut self) -> Result<(), CoreError>;
    fn wp_snapshot_index_abort(&mut self);
    fn wp_snapshot_publish(
        &mut self,
        head: &WpSnapshotHead,
        metadata: &[u8],
    ) -> Result<(), CoreError>;
    fn wp_snapshot_clear(&mut self) -> Result<(), CoreError>;
    fn wp_snapshot_list(
        &self,
        scope: &str,
        folder: &str,
        archived: bool,
        offset: u64,
    ) -> Result<(Vec<WpVaultSummary>, u64), CoreError>;
    fn wp_snapshot_folders(
        &self,
        scope: &str,
        id: Option<&str>,
        offset: u64,
    ) -> Result<(Vec<WpVaultFolder>, u64, bool), CoreError>;
    fn wp_snapshot_item(
        &self,
        scope: &str,
        id: Option<&str>,
        offset: u64,
        limit: usize,
    ) -> Result<(Zeroizing<Vec<u8>>, u64), CoreError>;
}

use crate::{HubError, VaultAlgorithm};
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}
pub(crate) fn storage(_: CoreError) -> HubError {
    HubError::StateUnavailable
}

/// A bounded forward scanner over encrypted source chunks. At most one source record is decoded.
struct Scanner<'a> {
    store: &'a mut dyn WpSnapshotStore,
    scope: &'a str,
    buffer: Zeroizing<Vec<u8>>,
    position: u64,
    cursor: usize,
    total: u64,
}
impl Scanner<'_> {
    fn peek(&mut self) -> Result<Option<u8>, HubError> {
        if self.position >= self.total {
            return Ok(None);
        }
        if self.cursor == self.buffer.len() {
            self.buffer = self
                .store
                .wp_snapshot_read(self.scope, true, self.position, WP_SNAPSHOT_CHUNK)
                .map_err(storage)?;
            self.cursor = 0;
            if self.buffer.is_empty() {
                return Err(HubError::InvalidResponse);
            }
        }
        Ok(Some(self.buffer[self.cursor]))
    }
    fn byte(&mut self) -> Result<u8, HubError> {
        let byte = self.peek()?.ok_or(HubError::InvalidResponse)?;
        self.cursor += 1;
        self.position += 1;
        Ok(byte)
    }
    fn space(&mut self) -> Result<(), HubError> {
        while self.peek()?.is_some_and(|b| b" \t\r\n".contains(&b)) {
            self.byte()?;
        }
        Ok(())
    }
    fn expect(&mut self, byte: u8) -> Result<(), HubError> {
        self.space()?;
        if self.byte()? != byte {
            return Err(HubError::InvalidResponse);
        }
        Ok(())
    }
    fn value(&mut self) -> Result<(u64, u64, Zeroizing<Vec<u8>>), HubError> {
        self.space()?;
        let start = self.position;
        let mut raw = Zeroizing::new(Vec::new());
        let mut depth = 0u32;
        let mut string = false;
        let mut escape = false;
        let mut string_value = false;
        while let Some(byte) = self.peek()? {
            if raw.is_empty() {
                string_value = byte == b'"';
            }
            if !string
                && depth == 0
                && !raw.is_empty()
                && matches!(byte, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                break;
            }
            let byte = self.byte()?;
            raw.push(byte);
            if raw.len() as u64 > WP_SNAPSHOT_ITEM_BYTES {
                return Err(HubError::TooLarge);
            }
            if string {
                if escape {
                    escape = false;
                } else if byte == b'\\' {
                    escape = true;
                } else if byte == b'"' {
                    string = false;
                }
            } else {
                match byte {
                    b'"' => string = true,
                    b'{' | b'[' => {
                        depth += 1;
                        if depth > 512 {
                            return Err(HubError::TooLarge);
                        }
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1).ok_or(HubError::InvalidResponse)?;
                    }
                    _ => {}
                }
            }
            if !string
                && depth == 0
                && ((string_value && raw.len() > 1) || matches!(byte, b'}' | b']'))
            {
                break;
            }
        }
        if raw.is_empty() || string || depth != 0 {
            return Err(HubError::InvalidResponse);
        }
        // Validate literals, escape sequences and punctuation without rewriting their bytes.
        serde_json::from_slice::<&serde_json::value::RawValue>(&raw)
            .map_err(|_| HubError::InvalidResponse)?;
        Ok((start, self.position, raw))
    }
}

pub(crate) fn index_snapshot(
    store: &mut dyn WpSnapshotStore,
    head: &mut WpSnapshotHead,
) -> Result<(), HubError> {
    store.wp_snapshot_index_begin().map_err(storage)?;
    let result = index_snapshot_inner(store, head);
    if result.is_err() {
        store.wp_snapshot_index_abort();
    }
    result
}
// Validate duplicate member names before Value's normal map projection can replace them.
struct UniqueJson;
impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UniqueJson;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("unambiguous JSON")
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut array: A,
            ) -> Result<UniqueJson, A::Error> {
                while array.next_element::<UniqueJson>()?.is_some() {}
                Ok(UniqueJson)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<UniqueJson, A::Error> {
                let mut names = BTreeSet::new();
                while let Some(name) = map.next_key::<String>()? {
                    if !names.insert(name) {
                        return Err(serde::de::Error::custom("duplicate member"));
                    }
                    map.next_value::<UniqueJson>()?;
                }
                Ok(UniqueJson)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}
fn snapshot_value(raw: &[u8]) -> Result<serde_json::Value, HubError> {
    let mut validation = serde_json::Deserializer::from_slice(raw);
    validation.disable_recursion_limit();
    UniqueJson::deserialize(&mut validation).map_err(|_| HubError::InvalidResponse)?;
    validation.end().map_err(|_| HubError::InvalidResponse)?;
    let mut parser = serde_json::Deserializer::from_slice(raw);
    parser.disable_recursion_limit();
    let value =
        serde_json::Value::deserialize(&mut parser).map_err(|_| HubError::InvalidResponse)?;
    parser.end().map_err(|_| HubError::InvalidResponse)?;
    Ok(value)
}
fn index_snapshot_inner(
    store: &mut dyn WpSnapshotStore,
    head: &mut WpSnapshotHead,
) -> Result<(), HubError> {
    let mut scan = Scanner {
        store,
        scope: &head.scope,
        buffer: Zeroizing::new(Vec::new()),
        position: 0,
        cursor: 0,
        total: head.total_bytes,
    };
    scan.space()?;
    if scan.peek()? == Some(b'[') {
        let (_, _, raw) = scan.value()?;
        snapshot_value(&raw)?;
        scan.space()?;
        if scan.position != head.total_bytes {
            return Err(HubError::InvalidResponse);
        }
        head.synced_at = now();
        return scan.store.wp_snapshot_publish(head, &raw).map_err(storage);
    }
    scan.expect(b'{')?;
    let mut keys = BTreeSet::new();
    let mut metadata = Zeroizing::new(Vec::from(&b"{"[..]));
    let mut first_meta = true;
    loop {
        scan.space()?;
        if scan.peek()? == Some(b'}') {
            scan.byte()?;
            break;
        }
        let (_, _, key_raw) = scan.value()?;
        let key: String =
            serde_json::from_slice(&key_raw).map_err(|_| HubError::InvalidResponse)?;
        if !keys.insert(key.clone()) || keys.len() > 100_000 {
            return Err(HubError::InvalidResponse);
        }
        scan.expect(b':')?;
        if key == "items" || key == "folders" {
            scan.space()?;
            let open = scan.byte()?;
            let close = match open {
                b'[' => b']',
                b'{' => b'}',
                _ => return Err(HubError::InvalidResponse),
            };
            let is_folders = key == "folders";
            if is_folders {
                if !first_meta {
                    metadata.push(b',');
                }
                first_meta = false;
                metadata.extend_from_slice(&key_raw);
                metadata.extend_from_slice(&[b':', open]);
            }
            let mut collection_keys = BTreeSet::new();
            let mut first = true;
            loop {
                scan.space()?;
                if scan.peek()? == Some(close) {
                    scan.byte()?;
                    if is_folders {
                        metadata.push(close);
                    }
                    break;
                }
                if is_folders && !first {
                    metadata.push(b',');
                }
                first = false;
                if open == b'{' {
                    let (_, _, entry_key) = scan.value()?;
                    let entry: String = serde_json::from_slice(&entry_key)
                        .map_err(|_| HubError::InvalidResponse)?;
                    if !collection_keys.insert(entry) {
                        return Err(HubError::InvalidResponse);
                    }
                    scan.expect(b':')?;
                    if is_folders {
                        metadata.extend_from_slice(&entry_key);
                        metadata.push(b':');
                    }
                }
                let (start, end, raw) = scan.value()?;
                let value = snapshot_value(&raw)?;
                if is_folders {
                    if head.folders >= WP_SNAPSHOT_RECORDS {
                        return Err(HubError::TooLarge);
                    }
                    scan.store
                        .wp_snapshot_folder(
                            scan.scope,
                            &WpSnapshotFolder {
                                position: head.folders,
                                folder: folder_index(head.folders, &value),
                            },
                        )
                        .map_err(storage)?;
                    head.folders += 1;
                    metadata.extend_from_slice(&raw);
                } else {
                    if head.records >= WP_SNAPSHOT_RECORDS {
                        return Err(HubError::TooLarge);
                    }
                    scan.store
                        .wp_snapshot_record(
                            scan.scope,
                            &record_index(head.records, start, end, &value),
                        )
                        .map_err(storage)?;
                    head.records += 1;
                }
                if metadata.len() as u64 > WP_SNAPSHOT_ITEM_BYTES {
                    return Err(HubError::TooLarge);
                }
                scan.space()?;
                match scan.peek()? {
                    Some(b',') => {
                        scan.byte()?;
                        scan.space()?;
                        if matches!(scan.peek()?, Some(b'}' | b']')) {
                            return Err(HubError::InvalidResponse);
                        }
                    }
                    Some(byte) if byte == close => {}
                    _ => return Err(HubError::InvalidResponse),
                }
            }
        } else {
            if !first_meta {
                metadata.push(b',');
            }
            first_meta = false;
            metadata.extend_from_slice(&key_raw);
            metadata.push(b':');
            let (_, _, raw) = scan.value()?;
            snapshot_value(&raw)?;
            metadata.extend_from_slice(&raw);
        }
        if metadata.len() as u64 > WP_SNAPSHOT_ITEM_BYTES {
            return Err(HubError::TooLarge);
        }
        scan.space()?;
        match scan.peek()? {
            Some(b',') => {
                scan.byte()?;
                scan.space()?;
                if matches!(scan.peek()?, Some(b'}' | b']')) {
                    return Err(HubError::InvalidResponse);
                }
            }
            Some(b'}') => {}
            _ => return Err(HubError::InvalidResponse),
        }
    }
    scan.space()?;
    if scan.position != head.total_bytes {
        return Err(HubError::InvalidResponse);
    }
    metadata.push(b'}');
    head.synced_at = now();
    scan.store
        .wp_snapshot_publish(head, &metadata)
        .map_err(storage)
}

fn scalar(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::Bool(value) => {
            if *value {
                "1".into()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}
fn text(value: &serde_json::Value, max: usize) -> String {
    let mut text = scalar(value).replace(char::is_control, " ");
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}
fn truth(value: &serde_json::Value) -> bool {
    !matches!(
        value,
        serde_json::Value::Null | serde_json::Value::Bool(false)
    ) && value.as_str().is_none_or(|v| !matches!(v, "" | "0"))
        && value.as_f64() != Some(0.0)
        && value.as_array().is_none_or(|v| !v.is_empty())
        && value.as_object().is_none_or(|v| !v.is_empty())
}
fn record_index(
    position: u64,
    start: u64,
    end: u64,
    value: &serde_json::Value,
) -> WpSnapshotRecord {
    let title = ["label", "title", "name", "username", "url"]
        .iter()
        .map(|key| text(&value[*key], 1024).trim().to_string())
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    let mut folder_ids = BTreeSet::new();
    if let Some(ids) = value["folder_ids"].as_array() {
        for id in ids {
            if let Some(id) = folder_id(id) {
                folder_ids.insert(id);
            }
        }
    }
    if let Some(id) = folder_id(&value["folder_id"]) {
        folder_ids.insert(id);
    }
    WpSnapshotRecord {
        position,
        start,
        end,
        summary: WpVaultSummary {
            id: format!("record:{position}"),
            title,
            item_type: if value["type"].is_null() {
                if value.is_object() || value.is_array() {
                    "password".into()
                } else {
                    "unknown".into()
                }
            } else {
                text(&value["type"], 128)
            },
            updated_at: text(&value["updated"], 128),
            has_totp: ["totp", "totp_secret", "otp_secret", "otp"]
                .iter()
                .any(|key| truth(&value[*key])),
            archived: truth(&value["is_archived"]),
        },
        folder_ids: folder_ids.into_iter().collect(),
    }
}
fn folder_id(value: &serde_json::Value) -> Option<String> {
    let id = scalar(value);
    (!id.is_empty() && id.len() <= 512 && !id.chars().any(char::is_control)).then_some(id)
}
fn folder_index(position: u64, value: &serde_json::Value) -> WpVaultFolder {
    let source_id = folder_id(&value["id"]);
    let name = ["name", "label", "title"]
        .iter()
        .map(|key| text(&value[*key], 1024))
        .find(|v| !v.trim().is_empty())
        .unwrap_or_default();
    let color = value["color"]
        .as_str()
        .filter(|v| {
            v.len() == 7 && v.starts_with('#') && v[1..].bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map(str::to_ascii_lowercase);
    WpVaultFolder {
        key: format!("folder:{position}"),
        filterable: source_id.is_some(),
        source_id,
        name,
        color,
    }
}

/// Accept the PHP Base32 field as well as ordinary otpauth URI/object forms.
pub(crate) fn totp(specification: &[u8], unix_seconds: u64) -> Result<WpVaultTotp, HubError> {
    if specification.is_empty() || specification.len() > 4096 {
        return Err(HubError::InvalidInput);
    }
    let value: serde_json::Value =
        serde_json::from_slice(specification).map_err(|_| HubError::InvalidInput)?;
    let mut digits = 6u32;
    let mut period = 30u32;
    let mut algorithm = VaultAlgorithm::Sha1;
    let secret = if let Some(raw) = value.as_str() {
        raw.to_string()
    } else {
        let object = value.as_object().ok_or(HubError::InvalidInput)?;
        digits = match object.get("digits") {
            None => 6,
            Some(v) => u32::try_from(v.as_u64().ok_or(HubError::InvalidInput)?)
                .map_err(|_| HubError::InvalidInput)?,
        };
        period = match object.get("period") {
            None => 30,
            Some(v) => u32::try_from(v.as_u64().ok_or(HubError::InvalidInput)?)
                .map_err(|_| HubError::InvalidInput)?,
        };
        let algorithm_name = match object.get("algorithm") {
            None => "SHA1",
            Some(v) => v.as_str().ok_or(HubError::InvalidInput)?,
        };
        algorithm = match algorithm_name
            .to_ascii_uppercase()
            .replace('-', "")
            .as_str()
        {
            "SHA1" => VaultAlgorithm::Sha1,
            "SHA256" => VaultAlgorithm::Sha256,
            "SHA512" => VaultAlgorithm::Sha512,
            _ => return Err(HubError::InvalidInput),
        };
        value["secret"]
            .as_str()
            .ok_or(HubError::InvalidInput)?
            .to_string()
    };
    let mut secret = Zeroizing::new(secret);
    if secret.starts_with("otpauth://") {
        let draft =
            crate::vault::parse_uri(secret.as_bytes()).map_err(|_| HubError::InvalidInput)?;
        algorithm = draft.algorithm.ok_or(HubError::InvalidInput)?;
        digits = draft.digits.ok_or(HubError::InvalidInput)?;
        period = draft.period.ok_or(HubError::InvalidInput)?;
        secret = Zeroizing::new(
            String::from_utf8(draft.secret.ok_or(HubError::InvalidInput)?)
                .map_err(|_| HubError::InvalidInput)?,
        );
    }
    if !matches!(digits, 6 | 8) || !(15..=120).contains(&period) {
        return Err(HubError::InvalidInput);
    }
    let normalized = Zeroizing::new(
        secret
            .chars()
            .filter(|c| !c.is_whitespace())
            .flat_map(char::to_uppercase)
            .collect::<String>(),
    );
    let key =
        crate::vault::decode_secret(normalized.as_bytes()).map_err(|_| HubError::InvalidInput)?;
    Ok(WpVaultTotp {
        code: crate::vault::generate_code(
            &key,
            algorithm,
            digits,
            unix_seconds / u64::from(period),
        ),
        period,
        remaining_seconds: period - (unix_seconds % u64::from(period)) as u32,
    })
}

use crate::{
    CoreState, HubReceipt, HubRequest, ProtectionScope, WpVaultChunk, WpVaultFolderPage,
    WpVaultPage,
};

pub(crate) struct Sync {
    head: WpSnapshotHead,
    downloaded: u64,
}
pub(crate) struct SyncOperation {
    lease: Zeroizing<String>,
    scope: String,
    phase: SyncPhase,
}
enum SyncPhase {
    Manifest,
    Chunk { revision: String, offset: u64 },
    Verify { revision: String, total: u64 },
}
impl SyncOperation {
    pub(crate) fn suffix(&self) -> String {
        match &self.phase {
            SyncPhase::Manifest => "/?rest_route=/loft-io/v1/vault/folders&limit=1".into(),
            SyncPhase::Chunk { revision, offset } => format!(
                "/?rest_route=/loft-io/v1/vault/snapshot&revision={revision}&offset={offset}&limit={WP_SNAPSHOT_CHUNK}"
            ),
            SyncPhase::Verify { revision, .. } => format!(
                "/?rest_route=/loft-io/v1/vault/snapshot&revision={revision}&offset=0&limit=1"
            ),
        }
    }
}
#[derive(Deserialize)]
struct SyncReply {
    revision: String,
    offset: u64,
    total_bytes: u64,
    data: String,
    next_offset: Option<u64>,
    session_expires_at: Option<u64>,
}
impl Drop for SyncReply {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.data.zeroize();
    }
}
#[derive(Deserialize)]
struct ManifestReply {
    revision: String,
    session_expires_at: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalInput {
    action: String,
    id: Option<String>,
    revision: Option<String>,
    folder: Option<String>,
    status: Option<String>,
    offset: Option<u64>,
    specification: Option<Box<serde_json::value::RawValue>>,
    unix_seconds: Option<u64>,
}
impl CoreState {
    pub(crate) fn wp_sync_begin(&mut self, input: Option<&str>) -> Result<SyncOperation, HubError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            lease: String,
        }
        let input: Input = serde_json::from_str(
            input
                .filter(|s| s.len() <= 4096)
                .ok_or(HubError::InvalidInput)?,
        )
        .map_err(|_| HubError::InvalidInput)?;
        self.protection_require(ProtectionScope::Vault, &input.lease)
            .map_err(|_| HubError::AccessDenied)?;
        let scope = self.wp_scope_identity().ok_or(HubError::NotSignedIn)?;
        if self
            .local_store
            .as_ref()
            .and_then(|store| store.wp_snapshot_store())
            .is_none()
        {
            return Err(HubError::StateUnavailable);
        }
        self.wp_account.sync = None;
        Ok(SyncOperation {
            lease: Zeroizing::new(input.lease),
            scope,
            phase: SyncPhase::Manifest,
        })
    }
    pub(crate) fn wp_sync_finish(
        &mut self,
        operation: SyncOperation,
        status: u32,
        is_json: bool,
        body: &[u8],
    ) -> Result<(Option<HubRequest>, WpVaultCacheStatus), HubError> {
        let result = self.wp_sync_finish_inner(operation, status, is_json, body);
        if result.is_err() {
            self.wp_account.sync = None;
            if let Ok(store) = self.snapshot_store_mut() {
                store.wp_snapshot_index_abort();
            }
        }
        result
    }
    fn wp_sync_finish_inner(
        &mut self,
        operation: SyncOperation,
        status: u32,
        is_json: bool,
        body: &[u8],
    ) -> Result<(Option<HubRequest>, WpVaultCacheStatus), HubError> {
        self.protection_require(ProtectionScope::Vault, &operation.lease)
            .map_err(|_| HubError::AccessDenied)?;
        if self.wp_scope_identity().as_ref() != Some(&operation.scope) {
            return Err(HubError::StaleRequest);
        }
        if status != 200 || !is_json || body.len() > 64 * 1024 {
            self.wp_account.sync = None;
            return Err(match status {
                409 => HubError::StaleRequest,
                403 => HubError::AccessDenied,
                413 => HubError::TooLarge,
                429 => HubError::RateLimited,
                _ => HubError::NetworkUnavailable,
            });
        }
        let phase = match operation.phase {
            SyncPhase::Manifest => {
                let reply: ManifestReply =
                    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                if !valid_revision(&reply.revision) {
                    return Err(HubError::InvalidResponse);
                }
                self.wp_mobile_admit(&operation.scope, status, reply.session_expires_at)?;
                SyncPhase::Chunk {
                    revision: reply.revision,
                    offset: 0,
                }
            }
            SyncPhase::Chunk { revision, offset } => {
                use base64::{Engine, engine::general_purpose::STANDARD};
                let reply: SyncReply =
                    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                if reply.revision != revision
                    || reply.offset != offset
                    || reply.total_bytes == 0
                    || offset >= reply.total_bytes
                    || reply.total_bytes > WP_SNAPSHOT_BYTES
                    || reply.data.len() > WP_SNAPSHOT_CHUNK.div_ceil(3) * 4
                {
                    return Err(HubError::InvalidResponse);
                }
                let raw = Zeroizing::new(
                    STANDARD
                        .decode(reply.data.as_bytes())
                        .map_err(|_| HubError::InvalidResponse)?,
                );
                let expected = (reply.total_bytes - offset).min(WP_SNAPSHOT_CHUNK as u64);
                if raw.len() as u64 != expected
                    || reply.next_offset
                        != (offset + expected < reply.total_bytes).then_some(offset + expected)
                {
                    return Err(HubError::InvalidResponse);
                }
                self.wp_mobile_admit(&operation.scope, status, reply.session_expires_at)?;
                if offset == 0 {
                    let head = WpSnapshotHead {
                        scope: operation.scope.clone(),
                        revision: revision.clone(),
                        total_bytes: reply.total_bytes,
                        synced_at: 0,
                        records: 0,
                        folders: 0,
                    };
                    self.snapshot_store_mut()?
                        .wp_snapshot_begin(&head)
                        .map_err(storage)?;
                    self.wp_account.sync = Some(Sync {
                        head,
                        downloaded: 0,
                    });
                }
                let sync = self
                    .wp_account
                    .sync
                    .as_ref()
                    .filter(|sync| {
                        sync.head.revision == revision
                            && sync.head.scope == operation.scope
                            && sync.head.total_bytes == reply.total_bytes
                            && sync.downloaded == offset
                    })
                    .ok_or(HubError::StaleRequest)?;
                let total = sync.head.total_bytes;
                self.snapshot_store_mut()?
                    .wp_snapshot_append(&operation.scope, &revision, offset, &raw)
                    .map_err(storage)?;
                self.wp_account
                    .sync
                    .as_mut()
                    .ok_or(HubError::StaleRequest)?
                    .downloaded += raw.len() as u64;
                if let Some(offset) = reply.next_offset {
                    SyncPhase::Chunk { revision, offset }
                } else {
                    SyncPhase::Verify { revision, total }
                }
            }
            SyncPhase::Verify { revision, total } => {
                let reply: SyncReply =
                    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                if reply.revision != revision || reply.offset != 0 || reply.total_bytes != total {
                    return Err(HubError::StaleRequest);
                }
                use base64::{Engine, engine::general_purpose::STANDARD};
                let byte = Zeroizing::new(
                    STANDARD
                        .decode(reply.data.as_bytes())
                        .map_err(|_| HubError::InvalidResponse)?,
                );
                if byte.len() != 1
                    || reply.next_offset != (total > 1).then_some(1)
                    || byte.as_slice()
                        != self
                            .snapshot_store()?
                            .wp_snapshot_read(&operation.scope, true, 0, 1)
                            .map_err(storage)?
                            .as_slice()
                {
                    return Err(HubError::InvalidResponse);
                }
                self.wp_mobile_admit(&operation.scope, status, reply.session_expires_at)?;
                let mut sync = self.wp_account.sync.take().ok_or(HubError::StaleRequest)?;
                if sync.downloaded != total {
                    return Err(HubError::InvalidResponse);
                }
                index_snapshot(self.snapshot_store_mut()?, &mut sync.head)?;
                return Ok((None, self.wp_cache_status()?));
            }
        };
        let next = SyncOperation {
            phase,
            lease: operation.lease,
            scope: operation.scope,
        };
        let request = self.wp_sync_next(next)?;
        Ok((Some(request), self.wp_cache_status()?))
    }
    pub(crate) fn snapshot_store(&self) -> Result<&dyn WpSnapshotStore, HubError> {
        self.local_store
            .as_ref()
            .and_then(|store| store.wp_snapshot_store())
            .ok_or(HubError::StateUnavailable)
    }
    pub(crate) fn snapshot_store_mut(&mut self) -> Result<&mut dyn WpSnapshotStore, HubError> {
        self.local_store
            .as_mut()
            .and_then(|store| store.wp_snapshot_store_mut())
            .ok_or(HubError::StateUnavailable)
    }
    fn wp_cache_status(&self) -> Result<WpVaultCacheStatus, HubError> {
        let scope = self.wp_scope_identity().ok_or(HubError::NotSignedIn)?;
        let head = self
            .snapshot_store()?
            .wp_snapshot_head(&scope)
            .map_err(storage)?;
        let sync = self.wp_account.sync.as_ref();
        Ok(WpVaultCacheStatus {
            available: head.is_some(),
            revision: head.as_ref().map(|h| h.revision.clone()),
            synced_at: head.as_ref().map_or(0, |h| h.synced_at),
            record_count: head.as_ref().map_or(0, |h| h.records),
            total_bytes: head.as_ref().map_or(0, |h| h.total_bytes),
            syncing: sync.is_some(),
            downloaded_bytes: sync.map_or(0, |s| s.downloaded),
            offline: !self.wp_session_active(),
        })
    }
    pub fn wp_vault_local(&mut self, lease: &str, input: &str) -> Result<HubReceipt, HubError> {
        self.protection_require(ProtectionScope::Vault, lease)
            .map_err(|_| HubError::AccessDenied)?;
        if input.len() > 8192 {
            return Err(HubError::TooLarge);
        }
        let input: LocalInput = serde_json::from_str(input).map_err(|_| HubError::InvalidInput)?;
        let scope = self.wp_scope_identity().ok_or(HubError::NotSignedIn)?;
        if input
            .id
            .as_deref()
            .is_some_and(|id| !canonical_position(id, "record:"))
        {
            return Err(HubError::InvalidInput);
        }
        let mut receipt = HubReceipt {
            snapshot: self.hub_snapshot(),
            next_request: None,
            browser_url: None,
            page: None,
            message: None,
            file: None,
            vault_page: None,
            vault_chunk: None,
            vault_saved: None,
            vault_folders: None,
            vault_cache: Some(self.wp_cache_status()?),
            vault_totp: None,
            mail_body: None,
        };
        if input.action == "status" {
            return Ok(receipt);
        }
        if input.action == "totp" {
            let id = input.id.as_deref().ok_or(HubError::InvalidInput)?;
            let revision = input.revision.as_deref().ok_or(HubError::InvalidInput)?;
            let time = input.unix_seconds.ok_or(HubError::InvalidInput)?;
            let specification = if let Some(raw) = input.specification {
                let online = self
                    .wp_account
                    .vault
                    .revision()
                    .is_ok_and(|current| current == revision)
                    && self.wp_account.vault.admitted_id(id);
                if !online {
                    self.snapshot_store()?
                        .wp_snapshot_head(&scope)
                        .map_err(storage)?
                        .filter(|head| head.revision == revision)
                        .ok_or(HubError::StaleRequest)?;
                    // The protected UI already holds the original admitted document. Check
                    // cached record identity without decoding a large note on each tick.
                    self.snapshot_store()?
                        .wp_snapshot_item(&scope, Some(id), 0, 1)
                        .map_err(storage)?;
                }
                Zeroizing::new(raw.get().as_bytes().to_vec())
            } else {
                let head = self
                    .snapshot_store()?
                    .wp_snapshot_head(&scope)
                    .map_err(storage)?
                    .filter(|head| head.revision == revision)
                    .ok_or(HubError::StaleRequest)?;
                let (raw, _) = self
                    .snapshot_store()?
                    .wp_snapshot_item(&scope, Some(id), 0, WP_SNAPSHOT_ITEM_BYTES as usize)
                    .map_err(storage)?;
                let value: serde_json::Value = snapshot_value(&raw)?;
                let spec = ["totp", "totp_secret", "otp_secret", "otp"]
                    .iter()
                    .find_map(|key| value.get(*key).filter(|v| !v.is_null()))
                    .ok_or(HubError::NotFound)?;
                let _ = head;
                Zeroizing::new(serde_json::to_vec(spec).map_err(|_| HubError::InvalidResponse)?)
            };
            receipt.vault_totp = Some(totp(&specification, time)?);
            return Ok(receipt);
        }
        let head = self
            .snapshot_store()?
            .wp_snapshot_head(&scope)
            .map_err(storage)?
            .ok_or(HubError::NotFound)?;
        if input
            .revision
            .as_ref()
            .is_some_and(|revision| revision != &head.revision)
        {
            return Err(HubError::StaleRequest);
        }
        let offset = input.offset.unwrap_or(0);
        match input.action.as_str() {
            "list" => {
                if !offset.is_multiple_of(20) {
                    return Err(HubError::InvalidInput);
                }
                let folder = input.folder.unwrap_or_else(|| "all".into());
                if !valid_folder(&folder) {
                    return Err(HubError::InvalidInput);
                }
                let archived = match input.status.as_deref().unwrap_or("active") {
                    "active" => false,
                    "archived" => true,
                    _ => return Err(HubError::InvalidInput),
                };
                let (items, total) = self
                    .snapshot_store()?
                    .wp_snapshot_list(&scope, &folder, archived, offset)
                    .map_err(storage)?;
                if offset > 0 && offset >= total {
                    return Err(HubError::NotFound);
                }
                receipt.vault_page = Some(WpVaultPage {
                    revision: head.revision,
                    items,
                    total,
                    cursor: (offset + 20 < total).then(|| format!("offline:{}", offset + 20)),
                    folder,
                    offset,
                    previous_cursor: offset.checked_sub(20).map(|n| format!("offline:{n}")),
                });
            }
            "folders" => {
                if !offset.is_multiple_of(20) {
                    return Err(HubError::InvalidInput);
                }
                let (folders, total, unfiled) = self
                    .snapshot_store()?
                    .wp_snapshot_folders(&scope, input.id.as_deref(), offset)
                    .map_err(storage)?;
                if offset > 0 && offset >= total {
                    return Err(HubError::NotFound);
                }
                receipt.vault_folders = Some(WpVaultFolderPage {
                    revision: head.revision,
                    folders,
                    total,
                    offset,
                    previous_cursor: offset.checked_sub(20).map(|n| format!("offline:{n}")),
                    cursor: (offset + 20 < total).then(|| format!("offline:{}", offset + 20)),
                    id: input.id,
                    unfiled,
                });
            }
            "item" | "metadata" => {
                if !offset.is_multiple_of(WP_SNAPSHOT_CHUNK as u64) {
                    return Err(HubError::InvalidInput);
                }
                let id = if input.action == "item" {
                    Some(input.id.ok_or(HubError::InvalidInput)?)
                } else {
                    None
                };
                let (mut data, total) = self
                    .snapshot_store()?
                    .wp_snapshot_item(&scope, id.as_deref(), offset, WP_SNAPSHOT_CHUNK)
                    .map_err(storage)?;
                let next =
                    (offset + (data.len() as u64) < total).then_some(offset + data.len() as u64);
                receipt.vault_chunk = Some(WpVaultChunk {
                    id,
                    revision: head.revision,
                    offset,
                    total_bytes: total,
                    data: std::mem::take(&mut data),
                    next_offset: next,
                });
            }
            _ => return Err(HubError::InvalidInput),
        }
        Ok(receipt)
    }
}
fn valid_revision(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn canonical_position(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|n| {
        n.parse::<u64>()
            .is_ok_and(|position| position < WP_SNAPSHOT_RECORDS && n == position.to_string())
    })
}
fn valid_folder(value: &str) -> bool {
    matches!(value, "all" | "unfiled") || canonical_position(value, "folder:")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn imported_password_totp_uses_rfc6238_vectors_and_validity_windows() {
        let key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for (time, expected) in [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ] {
            let specification = serde_json::to_vec(
                &serde_json::json!({"secret":key,"algorithm":"SHA1","digits":8,"period":30}),
            )
            .unwrap();
            let code = totp(&specification, time).unwrap();
            assert_eq!(code.code, expected.as_bytes());
            assert_eq!(code.remaining_seconds, 30 - (time % 30) as u32);
        }
        let uri = format!(
            "\"otpauth://totp/Example:fixture?secret={key}&issuer=Example&algorithm=SHA1&digits=8&period=30\""
        );
        assert_eq!(totp(uri.as_bytes(), 59).unwrap().code, b"94287082");
        let plain = serde_json::to_vec("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(totp(&plain, 0).unwrap().code.len(), 6);
    }
    #[test]
    fn sha256_and_sha512_match_rfc6238() {
        use data_encoding::BASE32_NOPAD;
        for (algorithm, secret, expected) in [
            ("SHA256", "12345678901234567890123456789012", "46119246"),
            (
                "SHA512",
                "1234567890123456789012345678901234567890123456789012345678901234",
                "90693936",
            ),
        ] {
            let specification=serde_json::to_vec(&serde_json::json!({"secret":BASE32_NOPAD.encode(secret.as_bytes()),"algorithm":algorithm,"digits":8,"period":30})).unwrap();
            assert_eq!(totp(&specification, 59).unwrap().code, expected.as_bytes());
        }
    }
    #[test]
    fn invalid_totp_parameters_never_fabricate_a_code() {
        for raw in [
            br#""not base32!""#.as_slice(),
            br#"{"secret":"JBSWY3DPEHPK3PXP","digits":7}"#,
            br#"{"secret":"JBSWY3DPEHPK3PXP","period":0}"#,
            br#"{"secret":"JBSWY3DPEHPK3PXP","algorithm":"MD5"}"#,
            br#"{"secret":true}"#,
            br#"{"secret":"JBSWY3DPEHPK3PXP","digits":4294967302}"#,
            br#"{"secret":"JBSWY3DPEHPK3PXP","period":4294967326}"#,
            br#"{"secret":"JBSWY3DPEHPK3PXP","period":"30"}"#,
            br#"{"secret":"JBSWY3DPEHPK3PXP","algorithm":false}"#,
        ] {
            assert!(totp(raw, 59).is_err());
        }
    }
}
