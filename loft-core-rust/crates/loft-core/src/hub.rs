//! Service-private Hub requests and redacted account receipts.
use crate::{CoreError, CoreState, PrivateRecord, normalize_server_origin};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub(crate) mod mail;

const DISCOVERY: &str = "/.well-known/loft-app";
const TRANSACTIONS: &str = "/v1/auth/portal/transactions";
const MAX_AUTH_BYTES: u32 = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubSnapshot {
    pub generation: u64,
    pub origin: Option<String>,
    pub issuer: Option<String>,
    pub mail_supported: bool,
    pub notes_discovery_required: bool,
    pub transaction_pending: bool,
    pub session: Option<HubSession>,
    pub wp_account: Option<crate::WpAccount>,
    pub message_indicators: Vec<crate::MessageIndicator>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubSession {
    pub subject: String,
    pub email: Option<String>,
    pub mail_access: bool,
    pub durable: bool,
    pub mail_available: bool,
    pub expires_in_seconds: u32,
}

pub struct HubReceipt {
    pub snapshot: HubSnapshot,
    pub next_request: Option<HubRequest>,
    pub browser_url: Option<String>,
    pub page: Option<HubMailPage>,
    pub message: Option<HubMailMessage>,
    pub file: Option<Vec<u8>>,
    pub vault_page: Option<crate::WpVaultPage>,
    pub vault_chunk: Option<crate::WpVaultChunk>,
    pub vault_saved: Option<crate::WpVaultSaved>,
    pub vault_folders: Option<crate::WpVaultFolderPage>,
    pub vault_cache: Option<crate::WpVaultCacheStatus>,
    pub vault_totp: Option<crate::WpVaultTotp>,
    pub mail_body: Option<crate::MailBodyDescriptor>,
}

pub struct HubMailPage {
    pub folder: String,
    pub messages: Vec<HubMailSummary>,
    pub cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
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

pub struct HubMailMessage {
    pub summary: HubMailSummary,
    pub text: String,
    pub html: Option<String>,
    pub truncated: bool,
    pub attachments: Vec<HubMailAttachment>,
}

#[derive(Deserialize)]
pub struct HubMailAttachment {
    pub id: String,
    pub filename: String,
    pub mime: String,
    pub size: u32,
}

impl CoreState {
    pub(crate) fn refresh_message_scope(&mut self) {
        self.hub.expire(Instant::now());
        self.wp_account.expire();
        let scope = if self.wp_session_active() {
            if self
                .hub
                .active
                .as_ref()
                .is_some_and(|request| matches!(request.operation, Operation::Mail(_)))
            {
                self.hub.active = None;
            }
            if let Some(session) = self.hub.session.as_mut() {
                session.mail_state = mail::State::default();
            }
            self.wp_scope_identity().map(|owner| {
                Sha256::new()
                    .chain_update(b"loft.wordpress.messages.v1")
                    .chain_update(owner)
                    .chain_update(self.wp_account.generation().to_be_bytes())
                    .finalize()
                    .into()
            })
        } else {
            self.hub
                .session
                .as_ref()
                .filter(|session| session.mail && session.deadline.is_some())
                .and_then(|session| {
                    let origin = self.local.server_candidate.as_deref()?;
                    let profile = self.hub.profile.as_ref()?;
                    let mut digest = Sha256::new()
                        .chain_update(b"loft.hub.messages.v1")
                        .chain_update(self.hub.generation.to_be_bytes());
                    for field in [origin, profile.issuer.as_str(), session.subject.as_str()] {
                        digest.update((field.len() as u64).to_be_bytes());
                        digest.update(field.as_bytes());
                    }
                    Some(digest.finalize().into())
                })
        };
        self.messages.bind(scope);
    }

    pub fn hub_snapshot(&mut self) -> HubSnapshot {
        self.refresh_message_scope();
        let mut snapshot = self.hub.snapshot(self.local.server_candidate.as_deref());
        snapshot.wp_account = self.wp_account.account();
        snapshot.message_indicators = self.messages.indicators();
        snapshot
    }

    pub fn hub_begin(
        &mut self,
        action: HubAction,
        input: Option<String>,
        mail_access: bool,
    ) -> Result<HubRequest, HubError> {
        let input = input.map(Zeroizing::new);
        let request =
            self.begin_hub_action(action, input.as_deref().map(String::as_str), mail_access)?;
        self.refresh_message_scope();
        if matches!(
            action,
            HubAction::MailInbox
                | HubAction::MailTrash
                | HubAction::MailMessage
                | HubAction::MailBody
                | HubAction::WpMailInbox
                | HubAction::WpMailTrash
                | HubAction::WpMailMessage
        ) {
            self.messages.body = None;
        }
        Ok(request)
    }

    fn begin_hub_action(
        &mut self,
        action: HubAction,
        input: Option<&str>,
        mail_access: bool,
    ) -> Result<HubRequest, HubError> {
        self.wp_account.expire();
        if self.wp_account.handles(action) {
            return self.wp_begin(action, input);
        }
        if action == HubAction::Logout && self.hub.durable_session().is_some() {
            self.commit_private(PrivateRecord::Hub, None)
                .map_err(hub_storage_error)?;
        }
        let origin = self
            .local
            .server_candidate
            .as_deref()
            .ok_or(HubError::NoServer)?;
        self.hub.begin(origin, action, input, mail_access)
    }

    pub fn hub_finish(
        &mut self,
        request_id: u64,
        status: u32,
        media_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<HubReceipt, HubError> {
        self.refresh_message_scope();
        let scope = self.messages.scope;
        let result = self.finish_hub_action(request_id, status, media_type, body);
        self.refresh_message_scope();
        let mut receipt = result?;
        if (receipt.message.is_some()
            || receipt.mail_body.is_some()
            || receipt.page.is_some()
            || receipt.file.is_some())
            && (scope.is_none() || self.messages.scope != scope)
        {
            return Err(HubError::StaleRequest);
        }
        receipt.snapshot.message_indicators = self.messages.indicators();
        Ok(receipt)
    }

    fn finish_hub_action(
        &mut self,
        request_id: u64,
        status: u32,
        media_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<HubReceipt, HubError> {
        if Self::is_wp_request(request_id) {
            return self.wp_finish(request_id, status, media_type, &Zeroizing::new(body));
        }
        let before = self.hub.persisted(self.local.server_candidate.as_deref())?;
        let result = self.hub.finish(
            self.local.server_candidate.as_deref(),
            request_id,
            status,
            media_type,
            Zeroizing::new(body),
            &mut self.messages,
        );
        let after = self.hub.persisted(self.local.server_candidate.as_deref())?;
        if before != after
            && let Err(error) =
                self.commit_private(PrivateRecord::Hub, after.as_deref().map(Vec::as_slice))
        {
            self.hub.clear_scope();
            if let Some(previous) = before {
                self.hub
                    .restored(self.local.server_candidate.as_deref(), &previous)
                    .map_err(hub_storage_error)?;
            }
            return Err(hub_storage_error(error));
        }
        result.map(|mut receipt| {
            receipt.snapshot.wp_account = self.wp_account.account();
            receipt
        })
    }

    pub fn hub_abandon(&mut self, request_id: u64) {
        if Self::is_wp_request(request_id) {
            self.wp_account.abandon(request_id);
            return;
        }
        if self
            .hub
            .active
            .as_ref()
            .is_some_and(|request| request.id == request_id)
        {
            self.hub.active = None;
        }
    }

    pub fn hub_clear(&mut self) -> Result<HubSnapshot, HubError> {
        self.commit_private(PrivateRecord::Hub, None)
            .map_err(hub_storage_error)?;
        self.hub.clear_scope();
        Ok(self.hub_snapshot())
    }
}

#[derive(Default)]
pub(crate) struct HubState {
    generation: u64,
    request_id: u64,
    profile: Option<Profile>,
    transaction: Option<Transaction>,
    session: Option<Session>,
    active: Option<InFlight>,
}

#[derive(PartialEq, Eq)]
struct Profile {
    issuer: String,
    mail: bool,
    notes_sync: bool,
    notes_reset: bool,
    notes_negotiated: bool,
}

struct Transaction {
    id: String,
    proof: Zeroizing<String>,
    mail: bool,
    deadline: Instant,
}

struct Session {
    bearer: Zeroizing<String>,
    subject: String,
    email: Option<String>,
    mail: bool,
    deadline: Option<Instant>,
    expires_at: u64,
    durable: bool,
    mail_state: mail::State,
}

struct InFlight {
    id: u64,
    started: Instant,
    operation: Operation,
    limit: u32,
}

enum Operation {
    Discover,
    DiscoverV1(Profile),
    SignIn {
        proof: Zeroizing<String>,
        mail: bool,
    },
    Complete,
    Cancel,
    Logout,
    Session,
    Mail(mail::Operation),
}

impl HubState {
    pub(crate) fn change_candidate(&mut self) {
        self.profile = None;
        self.clear_scope();
    }

    fn durable_session(&self) -> Option<&Session> {
        self.session.as_ref().filter(|session| session.durable)
    }

    pub(crate) fn scope_generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn notes_reset_supported(&self) -> bool {
        self.profile
            .as_ref()
            .is_some_and(|profile| profile.notes_reset)
    }

    pub(crate) fn signed_in(&self) -> bool {
        self.session.as_ref().is_some_and(|session| {
            session.durable
                || session
                    .deadline
                    .is_some_and(|deadline| deadline > Instant::now())
        })
    }

    pub(crate) fn scope_for_notes(&self, origin: &str) -> Result<(String, &str), HubError> {
        let profile = self.profile.as_ref().ok_or(HubError::NotSignedIn)?;
        if !profile.notes_sync {
            return Err(HubError::AccessDenied);
        }
        self.session_scope(origin, profile)
    }

    pub(crate) fn scope_for_vault(&self, origin: &str) -> Result<(String, String), HubError> {
        let profile = self.profile.as_ref().ok_or(HubError::NotSignedIn)?;
        let (scope, bearer) = self.session_scope(origin, profile)?;
        Ok((scope, bearer.to_owned()))
    }

    fn session_scope(&self, origin: &str, profile: &Profile) -> Result<(String, &str), HubError> {
        let session = self.durable_session().ok_or(HubError::NotSignedIn)?;
        let incarnation = serde_json::to_vec(&[origin, &profile.issuer, &session.subject])
            .map_err(|_| HubError::StateUnavailable)?;
        let scope = URL_SAFE_NO_PAD.encode(Sha256::digest(incarnation));
        Ok((scope, &session.bearer))
    }

    pub(crate) fn restored(&mut self, origin: Option<&str>, raw: &[u8]) -> Result<(), CoreError> {
        let stored: StoredSession =
            serde_json::from_slice(raw).map_err(|_| CoreError::StorageRecoveryRequired)?;
        let source = stored.issuer.strip_suffix("/api/idp");
        if origin != Some(stored.origin.as_str())
            || !source.is_some_and(|source| {
                normalize_server_origin(source).is_ok_and(|value| source == value)
            })
            || !safe_identity(&stored.subject)
            || stored
                .email
                .as_ref()
                .is_some_and(|email| !safe_identity(email))
            || !token(&stored.bearer)
        {
            return Err(CoreError::StorageRecoveryRequired);
        }
        let remaining = stored.expires_at.saturating_sub(unix_now());
        let deadline = (stored.mail && (1..=300).contains(&remaining))
            .then(|| Instant::now() + Duration::from_secs(remaining));
        self.profile = Some(Profile {
            issuer: stored.issuer,
            mail: stored.mail_supported,
            notes_sync: stored.notes_sync,
            notes_reset: stored.notes_reset,
            notes_negotiated: stored.notes_negotiated,
        });
        self.session = Some(Session {
            bearer: stored.bearer,
            subject: stored.subject,
            email: stored.email,
            mail: stored.mail,
            deadline,
            expires_at: stored.expires_at,
            durable: true,
            mail_state: mail::State::default(),
        });
        Ok(())
    }

    fn persisted(&self, origin: Option<&str>) -> Result<Option<Zeroizing<Vec<u8>>>, HubError> {
        let Some(session) = self.durable_session() else {
            return Ok(None);
        };
        let origin = origin.ok_or(HubError::StateUnavailable)?;
        let profile = self.profile.as_ref().ok_or(HubError::StateUnavailable)?;
        let record = StoredSession {
            origin: origin.into(),
            issuer: profile.issuer.clone(),
            subject: session.subject.clone(),
            email: session.email.clone(),
            mail: session.mail,
            mail_supported: profile.mail,
            notes_sync: profile.notes_sync,
            notes_reset: profile.notes_reset,
            notes_negotiated: profile.notes_negotiated,
            expires_at: session.expires_at,
            bearer: session.bearer.clone(),
        };
        let data = serde_json::to_vec(&record).map_err(|_| HubError::StateUnavailable)?;
        Ok(Some(Zeroizing::new(data)))
    }

    fn advance(&mut self) {
        // Even at exhaustion, local cleanup must continue to fence the current request.
        self.generation = self.generation.saturating_add(1);
        self.active = None;
    }

    fn clear_scope(&mut self) {
        self.advance();
        self.transaction = None;
        self.session = None;
    }

    fn expire(&mut self, now: Instant) {
        if self
            .session
            .as_ref()
            .and_then(|session| session.deadline)
            .is_some_and(|deadline| deadline <= now)
        {
            if let Some(session) = self.session.as_mut().filter(|session| session.durable) {
                session.deadline = None;
                session.mail_state = mail::State::default();
            } else {
                self.session = None;
            }
            self.generation = self.generation.saturating_add(1);
            if self
                .active
                .as_ref()
                .is_some_and(|request| matches!(request.operation, Operation::Mail(_)))
            {
                self.active = None;
            }
        }
        if self
            .transaction
            .as_ref()
            .is_some_and(|transaction| transaction.deadline <= now)
        {
            self.transaction = None;
            self.generation = self.generation.saturating_add(1);
            if self
                .active
                .as_ref()
                .is_some_and(|request| matches!(request.operation, Operation::Complete))
            {
                self.active = None;
            }
        }
    }

    fn snapshot(&self, origin: Option<&str>) -> HubSnapshot {
        HubSnapshot {
            generation: self.generation,
            origin: origin.map(str::to_owned),
            issuer: self.profile.as_ref().map(|profile| profile.issuer.clone()),
            mail_supported: self.profile.as_ref().is_some_and(|profile| profile.mail),
            notes_discovery_required: self.durable_session().is_some()
                && self
                    .profile
                    .as_ref()
                    .is_some_and(|profile| !profile.notes_negotiated),
            transaction_pending: self.transaction.is_some(),
            wp_account: None,
            message_indicators: Vec::new(),
            session: self.session.as_ref().map(|session| HubSession {
                subject: session.subject.clone(),
                email: session.email.clone(),
                mail_access: session.mail,
                durable: session.durable,
                mail_available: session.mail && session.deadline.is_some(),
                expires_in_seconds: session.deadline.map_or(0, |deadline| {
                    deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .div_ceil(1000) as u32
                }),
            }),
        }
    }

    fn begin(
        &mut self,
        origin: &str,
        action: HubAction,
        input: Option<&str>,
        mail_access: bool,
    ) -> Result<HubRequest, HubError> {
        let started = Instant::now();
        let transaction_was_live = self.transaction.is_some();
        let session_was_live = self.session.is_some();
        self.expire(started);
        if self.generation == u64::MAX {
            return Err(HubError::StateUnavailable);
        }
        if self.active.is_some() && !matches!(action, HubAction::Cancel | HubAction::Logout) {
            return Err(HubError::Busy);
        }
        if input.is_some()
            && !matches!(
                action,
                HubAction::MailInbox
                    | HubAction::MailTrash
                    | HubAction::MailMessage
                    | HubAction::MailBody
                    | HubAction::MailContent
                    | HubAction::MailAttachment
            )
        {
            return Err(HubError::InvalidInput);
        }
        let id = self
            .request_id
            .checked_add(1)
            .ok_or(HubError::StateUnavailable)?;
        let mut request = HubRequest {
            request_id: id,
            generation: self.generation,
            url: origin.to_owned(),
            method: "GET".into(),
            bearer: None,
            body: Vec::new(),
            max_response_bytes: MAX_AUTH_BYTES,
            if_none_match: None,
            if_match: None,
            requested_capabilities: None,
            certificate_pin: None,
            trust_unverified_certificate: false,
        };
        let operation = match action {
            HubAction::WpSignIn
            | HubAction::WpLogout
            | HubAction::WpVaultList
            | HubAction::WpVaultItem
            | HubAction::WpVaultMetadata
            | HubAction::WpMailInbox
            | HubAction::WpMailTrash
            | HubAction::WpMailMessage
            | HubAction::WpVaultAccess
            | HubAction::WpVaultUpdate
            | HubAction::WpVaultFolders
            | HubAction::WpVaultItemFolders
            | HubAction::WpVaultSync => return Err(HubError::InvalidInput),
            HubAction::Discover => {
                request.url.push_str(DISCOVERY);
                request.requested_capabilities = Some("notes-sync/2".into());
                Operation::Discover
            }
            HubAction::SignIn => {
                let profile = self.profile.as_ref().ok_or(HubError::IncompatibleServer)?;
                if mail_access && !profile.mail {
                    return Err(HubError::MailConsentRequired);
                }
                if self.transaction.is_some() {
                    return Err(HubError::Busy);
                }
                let mut random = Zeroizing::new([0; 32]);
                rustls::crypto::ring::default_provider()
                    .secure_random
                    .fill(random.as_mut())
                    .map_err(|_| HubError::StateUnavailable)?;
                let proof = Zeroizing::new(URL_SAFE_NO_PAD.encode(random.as_ref()));
                let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(proof.as_bytes()));
                request.url.push_str(TRANSACTIONS);
                request.post(&StartBody {
                    proof_challenge: &challenge,
                    mail_read: mail_access,
                    durable: true,
                })?;
                if mail_access {
                    request.bearer = self
                        .durable_session()
                        .map(|session| session.bearer.to_string());
                }
                Operation::SignIn {
                    proof,
                    mail: mail_access,
                }
            }
            HubAction::Complete | HubAction::Cancel => {
                let transaction = self.transaction.as_ref().ok_or(if transaction_was_live {
                    HubError::TransactionExpired
                } else {
                    HubError::NoTransaction
                })?;
                let suffix = if action == HubAction::Complete {
                    "complete"
                } else {
                    "cancel"
                };
                request
                    .url
                    .push_str(&format!("{TRANSACTIONS}/{}/{suffix}", transaction.id));
                request.post(&ProofBody {
                    proof: &transaction.proof,
                })?;
                if action == HubAction::Complete {
                    Operation::Complete
                } else {
                    self.advance();
                    self.transaction = None;
                    Operation::Cancel
                }
            }
            HubAction::Logout => {
                let session = self.session.as_ref().ok_or(if session_was_live {
                    HubError::SessionExpired
                } else {
                    HubError::NotSignedIn
                })?;
                request.url.push_str("/v1/logout");
                request.method = "POST".into();
                request.bearer = Some(session.bearer.to_string());
                self.clear_scope();
                Operation::Logout
            }
            HubAction::Session => {
                let session = self.session.as_ref().ok_or(HubError::NotSignedIn)?;
                request.url.push_str("/v1/session");
                request.bearer = Some(session.bearer.to_string());
                Operation::Session
            }
            action => {
                let session = self.session.as_mut().ok_or(if session_was_live {
                    HubError::SessionExpired
                } else {
                    HubError::NotSignedIn
                })?;
                if !session.mail || session.deadline.is_none() {
                    return Err(HubError::MailConsentRequired);
                }
                let operation = session.mail_state.operation(action, input)?;
                request.url.push_str(&operation.path());
                request.max_response_bytes = operation.limit();
                request.bearer = Some(session.bearer.to_string());
                Operation::Mail(operation)
            }
        };
        request.generation = self.generation;
        self.request_id = id;
        self.active = Some(InFlight {
            id,
            started,
            operation,
            limit: request.max_response_bytes,
        });
        Ok(request)
    }

    fn finish(
        &mut self,
        origin: Option<&str>,
        id: u64,
        status: u32,
        media_type: Option<&str>,
        mut body: Zeroizing<Vec<u8>>,
        messages: &mut crate::messages::State,
    ) -> Result<HubReceipt, HubError> {
        let now = Instant::now();
        self.expire(now);
        let active = self
            .active
            .take_if(|request| request.id == id)
            .ok_or(HubError::StaleRequest)?;
        if body.len() > active.limit as usize {
            return Err(HubError::TooLarge);
        }
        if !(200..300).contains(&status) {
            return Err(self.reject(&active.operation, status, &body));
        }
        let mut browser_url = None;
        let mut next_request = None;
        let mut page = None;
        let mut message = None;
        let mut mail_body = None;
        let mut file = None;
        match active.operation {
            Operation::Discover | Operation::DiscoverV1(_) if status == 200 => {
                let descriptor: Descriptor =
                    read_json(media_type, &body).map_err(|_| HubError::IncompatibleServer)?;
                let profile = descriptor.profile()?;
                if let Operation::DiscoverV1(expected) = active.operation {
                    if profile.issuer != expected.issuer
                        || profile.mail != expected.mail
                        || profile.notes_reset
                    {
                        return Err(HubError::IncompatibleServer);
                    }
                    self.accept_profile(profile);
                } else if !profile.notes_sync {
                    let origin = origin.ok_or(HubError::StaleRequest)?;
                    let id = self
                        .request_id
                        .checked_add(1)
                        .ok_or(HubError::StateUnavailable)?;
                    self.request_id = id;
                    next_request = Some(HubRequest {
                        request_id: id,
                        generation: self.generation,
                        url: format!("{origin}{DISCOVERY}"),
                        method: "GET".into(),
                        bearer: None,
                        body: Vec::new(),
                        max_response_bytes: MAX_AUTH_BYTES,
                        if_none_match: None,
                        if_match: None,
                        requested_capabilities: Some("notes-sync/1".into()),
                        certificate_pin: None,
                        trust_unverified_certificate: false,
                    });
                    self.active = Some(InFlight {
                        id,
                        started: now,
                        operation: Operation::DiscoverV1(profile),
                        limit: MAX_AUTH_BYTES,
                    });
                } else {
                    self.accept_profile(profile);
                }
            }
            Operation::SignIn { proof, mail } if status == 201 => {
                let started: Started = read_json(media_type, &body)?;
                let profile = self.profile.as_ref().ok_or(HubError::StaleRequest)?;
                if !token(&started.transaction_id)
                    || !authorize_url(&profile.issuer, &started.authorization_url)
                {
                    return Err(HubError::InvalidResponse);
                }
                self.transaction = Some(Transaction {
                    id: started.transaction_id,
                    proof,
                    mail,
                    deadline: deadline(
                        active.started,
                        now,
                        started.expires_at,
                        started.expires_in,
                    )?,
                });
                browser_url = Some(started.authorization_url);
            }
            Operation::Complete if status == 202 => {
                let pending: Pending = read_json(media_type, &body)?;
                if pending.status != "pending" {
                    return Err(HubError::InvalidResponse);
                }
            }
            Operation::Complete if status == 200 => {
                let complete: Completed = read_json(media_type, &body)?;
                let profile = self.profile.as_ref().ok_or(HubError::StaleRequest)?;
                let transaction = self
                    .transaction
                    .as_ref()
                    .ok_or(HubError::TransactionExpired)?;
                if complete.status != "complete"
                    || complete.issuer != profile.issuer
                    || complete.mail_read != transaction.mail
                    || !token(&complete.session_token)
                    || self.durable_session().is_some_and(|current| {
                        transaction.mail && current.subject != complete.subject
                    })
                    || !safe_identity(&complete.subject)
                    || complete
                        .email
                        .as_ref()
                        .is_some_and(|email| !safe_identity(email))
                {
                    return Err(HubError::InvalidResponse);
                }
                let session = Session {
                    bearer: complete.session_token,
                    subject: complete.subject,
                    email: complete.email,
                    mail: complete.mail_read,
                    deadline: grant_deadline(
                        active.started,
                        now,
                        complete.expires_at,
                        complete.expires_in,
                        complete.durable,
                    )?,
                    expires_at: complete.expires_at,
                    durable: complete.durable,
                    mail_state: mail::State::default(),
                };
                self.clear_scope();
                self.session = Some(session);
            }
            Operation::Session if status == 200 => {
                let checked: CheckedSession = read_json(media_type, &body)?;
                let current = self.session.as_mut().ok_or(HubError::SessionExpired)?;
                let profile = self.profile.as_ref().ok_or(HubError::StaleRequest)?;
                if checked.issuer != profile.issuer
                    || checked.subject != current.subject
                    || checked.durable != current.durable
                    || checked
                        .email
                        .as_ref()
                        .is_some_and(|email| !safe_identity(email))
                {
                    return Err(HubError::InvalidResponse);
                }
                let next = grant_deadline(
                    active.started,
                    now,
                    checked.expires_at,
                    checked.expires_in,
                    checked.durable,
                )?;
                if current.expires_at != checked.expires_at || current.mail != checked.mail_read {
                    current.mail_state = mail::State::default();
                    self.generation = self.generation.saturating_add(1);
                }
                current.email = checked.email;
                current.mail = checked.mail_read;
                current.expires_at = checked.expires_at;
                current.deadline = next;
            }
            Operation::Cancel | Operation::Logout if status == 204 && body.is_empty() => {}
            Operation::Mail(operation) if status == 200 => {
                let session = self.session.as_mut().ok_or(HubError::SessionExpired)?;
                match operation {
                    mail::Operation::Page { folder, cursor } => {
                        let admitted = session
                            .mail_state
                            .finish_page(folder, read_json(media_type, &body)?)?;
                        if matches!(folder, mail::Folder::Inbox) && cursor.is_none() {
                            messages.observe_mail(&admitted, false)?;
                        }
                        page = Some(admitted);
                    }
                    mail::Operation::Body { id } => {
                        let response: mail::FullBody = read_json(media_type, &body)?;
                        mail_body = Some(messages.publish(response.admit(id)?)?);
                    }
                    mail::Operation::Message { id } => {
                        message = Some(
                            session
                                .mail_state
                                .finish_message(id, read_json(media_type, &body)?)?,
                        );
                    }
                    mail::Operation::Content { .. } if media_is(media_type, "text/plain") => {
                        let text =
                            std::str::from_utf8(&body).map_err(|_| HubError::InvalidResponse)?;
                        if text.contains('\0') {
                            return Err(HubError::InvalidResponse);
                        }
                        file = Some(std::mem::take(&mut *body));
                    }
                    mail::Operation::Attachment { size, .. }
                        if media_is(media_type, "application/octet-stream")
                            && body.len() == size as usize =>
                    {
                        file = Some(std::mem::take(&mut *body));
                    }
                    _ => return Err(HubError::InvalidResponse),
                }
            }
            _ => return Err(HubError::InvalidResponse),
        }
        Ok(HubReceipt {
            snapshot: self.snapshot(origin),
            next_request,
            browser_url,
            page,
            message,
            file,
            vault_page: None,
            vault_chunk: None,
            vault_saved: None,
            vault_folders: None,
            vault_cache: None,
            vault_totp: None,
            mail_body,
        })
    }

    fn accept_profile(&mut self, profile: Profile) {
        if let Some(current) = self.profile.as_ref() {
            if current.issuer != profile.issuer || current.mail != profile.mail {
                self.clear_scope();
            } else if current.notes_sync != profile.notes_sync
                || current.notes_reset != profile.notes_reset
            {
                self.advance();
            }
        }
        self.profile = Some(profile);
    }

    fn reject(&mut self, operation: &Operation, status: u32, body: &[u8]) -> HubError {
        let wire = serde_json::from_slice::<Rejected>(body)
            .ok()
            .map(|response| response.error);
        let code = wire.as_deref();
        match (operation, status, code) {
            (Operation::Discover | Operation::DiscoverV1(_), 404, _) => {
                HubError::IncompatibleServer
            }
            (Operation::Complete, _, Some("transaction_expired" | "access_denied")) => {
                self.advance();
                self.transaction = None;
                if code == Some("transaction_expired") {
                    HubError::TransactionExpired
                } else {
                    HubError::AccessDenied
                }
            }
            (Operation::Mail(_) | Operation::Session, 401, Some("session_expired")) => {
                self.clear_scope();
                HubError::SessionExpired
            }
            (Operation::SignIn { mail: true, .. }, 401, Some("session_expired")) => {
                self.clear_scope();
                HubError::SessionExpired
            }
            (Operation::Mail(_), 403, Some("mail_consent_required" | "insufficient_scope")) => {
                if let Some(session) = self.session.as_mut().filter(|session| session.durable) {
                    session.deadline = None;
                    session.expires_at = 0;
                    session.mail_state = mail::State::default();
                    self.generation = self.generation.saturating_add(1);
                } else if let Some(session) = self.session.as_mut() {
                    session.mail = false;
                    session.mail_state = mail::State::default();
                    self.generation = self.generation.saturating_add(1);
                }
                HubError::MailConsentRequired
            }
            (Operation::Logout, 401, Some("session_expired")) => HubError::SessionExpired,
            (_, 403, _) => HubError::AccessDenied,
            (_, 404, _) => HubError::NotFound,
            (_, 410, Some("transaction_expired")) => HubError::TransactionExpired,
            (_, 413, _) => HubError::TooLarge,
            (_, 429, _) => HubError::RateLimited,
            (_, 500..=599, _) => HubError::NetworkUnavailable,
            _ => HubError::InvalidResponse,
        }
    }
}

impl HubRequest {
    fn post(&mut self, body: &impl Serialize) -> Result<(), HubError> {
        self.method = "POST".into();
        self.body = serde_json::to_vec(body).map_err(|_| HubError::StateUnavailable)?;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Descriptor {
    version: u32,
    product: String,
    auth_mode: String,
    issuer: String,
    modules: Vec<String>,
}

impl Descriptor {
    fn profile(self) -> Result<Profile, HubError> {
        let origin = self
            .issuer
            .strip_suffix("/api/idp")
            .ok_or(HubError::IncompatibleServer)?;
        if self.version != 1
            || self.product != "loft"
            || self.auth_mode != "portal_bff"
            || !normalize_server_origin(origin).is_ok_and(|normalized| normalized == origin)
            || self.modules.len() > 3
            || !self
                .modules
                .iter()
                .all(|module| matches!(module.as_str(), "mail" | "notes_sync" | "notes_reset"))
            || self
                .modules
                .iter()
                .enumerate()
                .any(|(index, module)| self.modules[..index].contains(module))
            || (self.modules.iter().any(|module| module == "notes_reset")
                && !self.modules.iter().any(|module| module == "notes_sync"))
        {
            return Err(HubError::IncompatibleServer);
        }
        Ok(Profile {
            issuer: self.issuer,
            mail: self.modules.iter().any(|module| module == "mail"),
            notes_sync: self.modules.iter().any(|module| module == "notes_sync"),
            notes_reset: self.modules.iter().any(|module| module == "notes_reset"),
            notes_negotiated: true,
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StartBody<'a> {
    proof_challenge: &'a str,
    mail_read: bool,
    durable: bool,
}

#[derive(Serialize)]
struct ProofBody<'a> {
    proof: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Started {
    transaction_id: String,
    authorization_url: String,
    expires_at: u64,
    expires_in: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    status: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Completed {
    status: String,
    #[serde(deserialize_with = "secret")]
    session_token: Zeroizing<String>,
    issuer: String,
    subject: String,
    email: Option<String>,
    #[serde(rename = "name")]
    _name: Option<String>,
    mail_read: bool,
    expires_at: u64,
    expires_in: u32,
    #[serde(default)]
    durable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CheckedSession {
    issuer: String,
    subject: String,
    email: Option<String>,
    mail_read: bool,
    expires_at: u64,
    expires_in: u32,
    #[serde(default)]
    durable: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredSession {
    origin: String,
    issuer: String,
    subject: String,
    email: Option<String>,
    mail: bool,
    expires_at: u64,
    #[serde(default = "legacy_mail_supported")]
    mail_supported: bool,
    #[serde(default)]
    notes_sync: bool,
    #[serde(default)]
    notes_reset: bool,
    #[serde(default)]
    notes_negotiated: bool,
    #[serde(serialize_with = "serialize_secret", deserialize_with = "secret")]
    bearer: Zeroizing<String>,
}

fn legacy_mail_supported() -> bool {
    true
}

fn serialize_secret<S: serde::Serializer>(value: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hub_storage_error(_: CoreError) -> HubError {
    HubError::StateUnavailable
}

fn grant_deadline(
    started: Instant,
    now: Instant,
    epoch: u64,
    seconds: u32,
    durable: bool,
) -> Result<Option<Instant>, HubError> {
    if durable && epoch == 0 && seconds == 0 {
        return Ok(None);
    }
    deadline(started, now, epoch, seconds).map(Some)
}

#[derive(Deserialize)]
struct Rejected {
    error: String,
}

pub(crate) fn secret<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(decoder).map(Zeroizing::new)
}

fn safe_identity(value: &str) -> bool {
    !value.is_empty() && value.len() <= 320 && !value.chars().any(char::is_control)
}

fn authorize_url(issuer: &str, target: &str) -> bool {
    target.len() <= 4096
        && target
            .strip_prefix(issuer)
            .and_then(|suffix| suffix.strip_prefix("/authorize?"))
            .is_some_and(|query| !query.is_empty())
        && target
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b"#\\\"<>".contains(&byte))
}

fn deadline(started: Instant, now: Instant, epoch: u64, seconds: u32) -> Result<Instant, HubError> {
    if epoch == 0 || !(1..=300).contains(&seconds) {
        return Err(HubError::InvalidResponse);
    }
    let deadline = started + Duration::from_secs(u64::from(seconds));
    if deadline <= now {
        return Err(HubError::TransactionExpired);
    }
    Ok(deadline)
}

fn token(value: &str) -> bool {
    if value.len() != 43 {
        return false;
    }
    let mut decoded = Zeroizing::new([0; 32]);
    URL_SAFE_NO_PAD
        .decode_slice(value, decoded.as_mut())
        .is_ok_and(|length| length == 32)
}

fn media_is(value: Option<&str>, wanted: &str) -> bool {
    value
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(wanted))
}

fn read_json<T: DeserializeOwned>(media_type: Option<&str>, body: &[u8]) -> Result<T, HubError> {
    if !media_is(media_type, "application/json") {
        return Err(HubError::InvalidResponse);
    }
    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)
}
