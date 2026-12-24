//! Generated-binding field definitions for the service-private Hub port.
use crate::AppCore;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HubAction {
    Discover,
    SignIn,
    Complete,
    Cancel,
    Logout,
    Session,
    MailInbox,
    MailTrash,
    MailMessage,
    MailContent,
    MailAttachment,
    WpSignIn,
    WpLogout,
    WpVaultList,
    WpVaultItem,
    WpVaultMetadata,
    WpMailInbox,
    WpMailTrash,
    WpMailMessage,
    WpVaultAccess,
    WpVaultUpdate,
    WpVaultFolders,
    WpVaultItemFolders,
    WpVaultSync,
    MailBody,
}

impl From<HubAction> for loft_core::HubAction {
    fn from(value: HubAction) -> Self {
        match value {
            HubAction::Discover => Self::Discover,
            HubAction::SignIn => Self::SignIn,
            HubAction::Complete => Self::Complete,
            HubAction::Cancel => Self::Cancel,
            HubAction::Logout => Self::Logout,
            HubAction::Session => Self::Session,
            HubAction::MailInbox => Self::MailInbox,
            HubAction::MailTrash => Self::MailTrash,
            HubAction::MailMessage => Self::MailMessage,
            HubAction::MailContent => Self::MailContent,
            HubAction::MailAttachment => Self::MailAttachment,
            HubAction::WpSignIn => Self::WpSignIn,
            HubAction::WpLogout => Self::WpLogout,
            HubAction::WpVaultList => Self::WpVaultList,
            HubAction::WpVaultItem => Self::WpVaultItem,
            HubAction::WpVaultMetadata => Self::WpVaultMetadata,
            HubAction::WpMailInbox => Self::WpMailInbox,
            HubAction::WpMailTrash => Self::WpMailTrash,
            HubAction::WpMailMessage => Self::WpMailMessage,
            HubAction::WpVaultAccess => Self::WpVaultAccess,
            HubAction::WpVaultUpdate => Self::WpVaultUpdate,
            HubAction::WpVaultFolders => Self::WpVaultFolders,
            HubAction::WpVaultItemFolders => Self::WpVaultItemFolders,
            HubAction::WpVaultSync => Self::WpVaultSync,
            HubAction::MailBody => Self::MailBody,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error)]
pub enum HubError {
    NoServer,
    IncompatibleServer,
    Busy,
    StaleRequest,
    InvalidInput,
    InvalidResponse,
    NetworkUnavailable,
    NotSignedIn,
    MailConsentRequired,
    NoTransaction,
    TransactionExpired,
    SessionExpired,
    AccessDenied,
    RateLimited,
    NotFound,
    TooLarge,
    StateUnavailable,
    WpMfa,
    WpMfaInvalid,
}

impl From<loft_core::HubError> for HubError {
    fn from(value: loft_core::HubError) -> Self {
        match value {
            loft_core::HubError::NoServer => Self::NoServer,
            loft_core::HubError::IncompatibleServer => Self::IncompatibleServer,
            loft_core::HubError::Busy => Self::Busy,
            loft_core::HubError::StaleRequest => Self::StaleRequest,
            loft_core::HubError::InvalidInput => Self::InvalidInput,
            loft_core::HubError::InvalidResponse => Self::InvalidResponse,
            loft_core::HubError::NetworkUnavailable => Self::NetworkUnavailable,
            loft_core::HubError::NotSignedIn => Self::NotSignedIn,
            loft_core::HubError::MailConsentRequired => Self::MailConsentRequired,
            loft_core::HubError::NoTransaction => Self::NoTransaction,
            loft_core::HubError::TransactionExpired => Self::TransactionExpired,
            loft_core::HubError::SessionExpired => Self::SessionExpired,
            loft_core::HubError::AccessDenied => Self::AccessDenied,
            loft_core::HubError::RateLimited => Self::RateLimited,
            loft_core::HubError::NotFound => Self::NotFound,
            loft_core::HubError::TooLarge => Self::TooLarge,
            loft_core::HubError::StateUnavailable => Self::StateUnavailable,
            loft_core::HubError::WpMfa => Self::WpMfa,
            loft_core::HubError::WpMfaInvalid => Self::WpMfaInvalid,
        }
    }
}

impl fmt::Display for HubError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for HubError {}

#[derive(uniffi::Record)]
pub struct HubRequest {
    pub request_id: u64,
    pub generation: u64,
    pub url: String,
    pub method: String,
    pub bearer: Option<String>,
    pub body: Vec<u8>,
    pub max_response_bytes: u32,
    pub if_none_match: Option<String>,
    pub if_match: Option<String>,
    pub requested_capabilities: Option<String>,
    pub certificate_pin: Option<String>,
    pub trust_unverified_certificate: bool,
}

impl From<loft_core::HubRequest> for HubRequest {
    fn from(value: loft_core::HubRequest) -> Self {
        Self {
            request_id: value.request_id,
            generation: value.generation,
            url: value.url,
            method: value.method,
            bearer: value.bearer,
            body: value.body,
            max_response_bytes: value.max_response_bytes,
            if_none_match: value.if_none_match,
            if_match: value.if_match,
            requested_capabilities: value.requested_capabilities,
            certificate_pin: value.certificate_pin,
            trust_unverified_certificate: value.trust_unverified_certificate,
        }
    }
}

#[derive(uniffi::Record)]
pub struct HubSnapshot {
    pub generation: u64,
    pub origin: Option<String>,
    pub issuer: Option<String>,
    pub mail_supported: bool,
    pub notes_discovery_required: bool,
    pub transaction_pending: bool,
    pub session: Option<HubSession>,
    pub wp_account: Option<WpAccount>,
    pub message_indicators: Vec<MessageIndicator>,
}

impl From<loft_core::HubSnapshot> for HubSnapshot {
    fn from(value: loft_core::HubSnapshot) -> Self {
        Self {
            generation: value.generation,
            origin: value.origin,
            issuer: value.issuer,
            mail_supported: value.mail_supported,
            notes_discovery_required: value.notes_discovery_required,
            transaction_pending: value.transaction_pending,
            session: value.session.map(Into::into),
            wp_account: value.wp_account.map(Into::into),
            message_indicators: value
                .message_indicators
                .into_iter()
                .map(Into::into)
                .collect(),
        }
    }
}

#[derive(uniffi::Record)]
pub struct WpAccount {
    pub base_url: String,
    pub trust_unverified_certificate: bool,
    pub username: Option<String>,
    pub generation: u64,
    pub expires_in_seconds: u32,
    pub vault_write_enabled: bool,
}
impl From<loft_core::WpAccount> for WpAccount {
    fn from(value: loft_core::WpAccount) -> Self {
        Self {
            base_url: value.base_url,
            trust_unverified_certificate: value.trust_unverified_certificate,
            vault_write_enabled: value.vault_write_enabled,
            username: value.username,
            generation: value.generation,
            expires_in_seconds: value.expires_in_seconds,
        }
    }
}

#[derive(uniffi::Record)]
pub struct HubSession {
    pub subject: String,
    pub email: Option<String>,
    pub mail_access: bool,
    pub mail_available: bool,
    pub expires_in_seconds: u32,
    pub durable: bool,
}

impl From<loft_core::HubSession> for HubSession {
    fn from(value: loft_core::HubSession) -> Self {
        Self {
            subject: value.subject,
            email: value.email,
            mail_access: value.mail_access,
            mail_available: value.mail_available,
            expires_in_seconds: value.expires_in_seconds,
            durable: value.durable,
        }
    }
}

#[derive(uniffi::Record)]
pub struct HubReceipt {
    pub snapshot: HubSnapshot,
    pub next_request: Option<HubRequest>,
    pub browser_url: Option<String>,
    pub page: Option<HubMailPage>,
    pub message: Option<HubMailMessage>,
    pub file: Option<Vec<u8>>,
    pub vault_page: Option<WpVaultPage>,
    pub vault_chunk: Option<WpVaultChunk>,
    pub vault_saved: Option<WpVaultSaved>,
    pub vault_folders: Option<WpVaultFolderPage>,
    pub vault_cache: Option<WpVaultCacheStatus>,
    pub vault_totp: Option<WpVaultTotp>,
    pub mail_body: Option<MailBodyDescriptor>,
}

impl From<loft_core::HubReceipt> for HubReceipt {
    fn from(value: loft_core::HubReceipt) -> Self {
        Self {
            snapshot: value.snapshot.into(),
            next_request: value.next_request.map(Into::into),
            browser_url: value.browser_url,
            page: value.page.map(Into::into),
            message: value.message.map(Into::into),
            file: value.file,
            vault_page: value.vault_page.map(Into::into),
            vault_chunk: value.vault_chunk.map(Into::into),
            vault_saved: value.vault_saved.map(Into::into),
            vault_folders: value.vault_folders.map(Into::into),
            vault_cache: value.vault_cache.map(Into::into),
            vault_totp: value.vault_totp.map(Into::into),
            mail_body: value.mail_body.map(Into::into),
        }
    }
}

#[derive(uniffi::Record)]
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
impl From<loft_core::WpVaultCacheStatus> for WpVaultCacheStatus {
    fn from(value: loft_core::WpVaultCacheStatus) -> Self {
        Self {
            available: value.available,
            revision: value.revision,
            synced_at: value.synced_at,
            record_count: value.record_count,
            total_bytes: value.total_bytes,
            syncing: value.syncing,
            downloaded_bytes: value.downloaded_bytes,
            offline: value.offline,
        }
    }
}
#[derive(uniffi::Record)]
pub struct WpVaultTotp {
    pub code: Vec<u8>,
    pub period: u32,
    pub remaining_seconds: u32,
}
impl From<loft_core::WpVaultTotp> for WpVaultTotp {
    fn from(value: loft_core::WpVaultTotp) -> Self {
        Self {
            code: value.code,
            period: value.period,
            remaining_seconds: value.remaining_seconds,
        }
    }
}

#[derive(uniffi::Record)]
pub struct WpVaultSaved {
    pub operation_id: String,
    pub id: String,
    pub revision: String,
    pub applied: bool,
}

impl From<loft_core::WpVaultSaved> for WpVaultSaved {
    fn from(value: loft_core::WpVaultSaved) -> Self {
        Self {
            operation_id: value.operation_id,
            id: value.id,
            revision: value.revision,
            applied: value.applied,
        }
    }
}

#[derive(uniffi::Record)]
pub struct WpVaultSummary {
    pub id: String,
    pub title: String,
    pub item_type: String,
    pub updated_at: String,
    pub has_totp: bool,
    pub archived: bool,
}

impl From<loft_core::WpVaultSummary> for WpVaultSummary {
    fn from(value: loft_core::WpVaultSummary) -> Self {
        Self {
            id: value.id,
            title: value.title,
            item_type: value.item_type,
            updated_at: value.updated_at,
            has_totp: value.has_totp,
            archived: value.archived,
        }
    }
}

#[derive(uniffi::Record)]
pub struct WpVaultPage {
    pub revision: String,
    pub items: Vec<WpVaultSummary>,
    pub total: u64,
    pub cursor: Option<String>,
    pub folder: String,
    pub offset: u64,
    pub previous_cursor: Option<String>,
}

impl From<loft_core::WpVaultPage> for WpVaultPage {
    fn from(value: loft_core::WpVaultPage) -> Self {
        Self {
            revision: value.revision,
            items: value.items.into_iter().map(Into::into).collect(),
            total: value.total,
            cursor: value.cursor,
            folder: value.folder,
            offset: value.offset,
            previous_cursor: value.previous_cursor,
        }
    }
}

#[derive(uniffi::Record)]
pub struct WpVaultFolder {
    pub key: String,
    pub source_id: Option<String>,
    pub name: String,
    pub color: Option<String>,
    pub filterable: bool,
}

impl From<loft_core::WpVaultFolder> for WpVaultFolder {
    fn from(value: loft_core::WpVaultFolder) -> Self {
        Self {
            key: value.key,
            source_id: value.source_id,
            name: value.name,
            color: value.color,
            filterable: value.filterable,
        }
    }
}

#[derive(uniffi::Record)]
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

impl From<loft_core::WpVaultFolderPage> for WpVaultFolderPage {
    fn from(value: loft_core::WpVaultFolderPage) -> Self {
        Self {
            revision: value.revision,
            folders: value.folders.into_iter().map(Into::into).collect(),
            total: value.total,
            offset: value.offset,
            previous_cursor: value.previous_cursor,
            cursor: value.cursor,
            id: value.id,
            unfiled: value.unfiled,
        }
    }
}

#[derive(uniffi::Record)]
pub struct WpVaultChunk {
    pub id: Option<String>,
    pub revision: String,
    pub offset: u64,
    pub total_bytes: u64,
    pub data: Vec<u8>,
    pub next_offset: Option<u64>,
}

impl From<loft_core::WpVaultChunk> for WpVaultChunk {
    fn from(value: loft_core::WpVaultChunk) -> Self {
        Self {
            id: value.id,
            revision: value.revision,
            offset: value.offset,
            total_bytes: value.total_bytes,
            data: value.data,
            next_offset: value.next_offset,
        }
    }
}

#[derive(uniffi::Record)]
pub struct HubMailPage {
    pub folder: String,
    pub messages: Vec<HubMailSummary>,
    pub cursor: Option<String>,
}

impl From<loft_core::HubMailPage> for HubMailPage {
    fn from(value: loft_core::HubMailPage) -> Self {
        Self {
            folder: value.folder,
            messages: value.messages.into_iter().map(Into::into).collect(),
            cursor: value.cursor,
        }
    }
}

#[derive(uniffi::Record)]
pub struct HubMailSummary {
    pub id: String,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub received_at: String,
    pub read: bool,
    pub folder: String,
    pub attachment_count: u32,
    pub size: u32,
}

impl From<loft_core::HubMailSummary> for HubMailSummary {
    fn from(value: loft_core::HubMailSummary) -> Self {
        Self {
            id: value.id,
            from: value.from,
            to: value.to,
            subject: value.subject,
            received_at: value.received_at,
            read: value.read,
            folder: value.folder,
            attachment_count: value.attachment_count,
            size: value.size,
        }
    }
}

#[derive(uniffi::Record)]
pub struct HubMailMessage {
    pub summary: HubMailSummary,
    pub text: String,
    pub html: Option<String>,
    pub truncated: bool,
    pub attachments: Vec<HubMailAttachment>,
}

impl From<loft_core::HubMailMessage> for HubMailMessage {
    fn from(value: loft_core::HubMailMessage) -> Self {
        Self {
            summary: value.summary.into(),
            text: value.text,
            html: value.html,
            truncated: value.truncated,
            attachments: value.attachments.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(uniffi::Record)]
pub struct HubMailAttachment {
    pub id: String,
    pub filename: String,
    pub mime: String,
    pub size: u32,
}

impl From<loft_core::HubMailAttachment> for HubMailAttachment {
    fn from(value: loft_core::HubMailAttachment) -> Self {
        Self {
            id: value.id,
            filename: value.filename,
            mime: value.mime,
            size: value.size,
        }
    }
}

#[uniffi::export]
impl AppCore {
    pub fn wp_vault_local(&self, lease: String, input: String) -> Result<HubReceipt, HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state
            .wp_vault_local(
                &zeroize::Zeroizing::new(lease),
                &zeroize::Zeroizing::new(input),
            )?
            .into())
    }

    pub fn wp_vault_read_only(&self, lease: String) -> Result<(), HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state.wp_vault_read_only(&zeroize::Zeroizing::new(lease))?)
    }

    pub fn hub_begin(
        &self,
        action: HubAction,
        input: Option<String>,
        mail_access: bool,
    ) -> Result<HubRequest, HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state.hub_begin(action.into(), input, mail_access)?.into())
    }

    pub fn hub_finish(
        &self,
        request_id: u64,
        status: u32,
        media_type: Option<String>,
        body: Vec<u8>,
    ) -> Result<HubReceipt, HubError> {
        // The HTTP executor submits only bounded receipts. This lock is never held during I/O.
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state
            .hub_finish(request_id, status, media_type.as_deref(), body)?
            .into())
    }

    pub fn mail_body_chunk(
        &self,
        message_id: String,
        revision: String,
        offset: u32,
        instance_id: u64,
    ) -> Result<MailBodyChunk, HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state
            .mail_body_chunk(&message_id, &revision, offset, instance_id)?
            .into())
    }

    pub fn clear_mail_body(
        &self,
        message_id: String,
        revision: String,
        instance_id: u64,
    ) -> Result<(), HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state.clear_mail_body(&message_id, &revision, instance_id)?)
    }

    pub fn acknowledge_messages(
        &self,
        module_id: String,
        revision: u64,
    ) -> Result<HubSnapshot, HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state.acknowledge_messages(&module_id, revision)?.into())
    }

    pub fn hub_snapshot(&self) -> Result<HubSnapshot, HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state.hub_snapshot().into())
    }

    pub fn hub_abandon(&self, request_id: u64) -> Result<(), HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        state.hub_abandon(request_id);
        Ok(())
    }

    pub fn hub_clear(&self) -> Result<HubSnapshot, HubError> {
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state.hub_clear()?.into())
    }
}

#[derive(uniffi::Record)]
pub struct MessageIndicator {
    pub module_id: String,
    pub scope_id: String,
    pub revision: u64,
    pub pending_count: u32,
    pub new_count: u32,
}

impl From<loft_core::MessageIndicator> for MessageIndicator {
    fn from(value: loft_core::MessageIndicator) -> Self {
        Self {
            module_id: value.module_id,
            scope_id: value.scope_id,
            revision: value.revision,
            pending_count: value.pending_count,
            new_count: value.new_count,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MailBodyKind {
    Text,
    Html,
}

#[derive(uniffi::Record)]
pub struct MailBodyDescriptor {
    pub message_id: String,
    pub revision: String,
    pub kind: MailBodyKind,
    pub total_bytes: u32,
    pub source_truncated: bool,
    pub instance_id: u64,
}

impl From<loft_core::MailBodyDescriptor> for MailBodyDescriptor {
    fn from(value: loft_core::MailBodyDescriptor) -> Self {
        Self {
            message_id: value.message_id,
            revision: value.revision,
            kind: match value.kind {
                loft_core::MailBodyKind::Html => MailBodyKind::Html,
                loft_core::MailBodyKind::Text => MailBodyKind::Text,
            },
            total_bytes: value.total_bytes,
            source_truncated: value.source_truncated,
            instance_id: value.instance_id,
        }
    }
}

#[derive(uniffi::Record)]
pub struct MailBodyChunk {
    pub message_id: String,
    pub revision: String,
    pub offset: u32,
    pub total_bytes: u32,
    pub data: Vec<u8>,
    pub next_offset: Option<u32>,
    pub instance_id: u64,
}

impl From<loft_core::MailBodyChunk> for MailBodyChunk {
    fn from(value: loft_core::MailBodyChunk) -> Self {
        Self {
            message_id: value.message_id,
            revision: value.revision,
            offset: value.offset,
            total_bytes: value.total_bytes,
            data: value.data,
            next_offset: value.next_offset,
            instance_id: value.instance_id,
        }
    }
}
