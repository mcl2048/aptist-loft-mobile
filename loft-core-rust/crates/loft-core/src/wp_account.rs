//! Direct WordPress IDP account, independent of the Portal Hub account.
use crate::{
    CoreError, CoreState, HubAction, HubError, HubReceipt, HubRequest, PrivateRecord,
    ProtectionScope, normalize_server_origin, wp_mail, wp_vault,
};
use serde::{Deserialize, Serialize};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const REQUEST_SCOPE: u64 = 1 << 63;
const MAX_REPLY: u32 = 16 * 1024;
const MAX_SESSION_SECONDS: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WpAccount {
    pub base_url: String,
    pub trust_unverified_certificate: bool,
    pub username: Option<String>,
    pub generation: u64,
    pub expires_in_seconds: u32,
    pub vault_write_enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginInput {
    base_url: String,
    #[serde(default)]
    trust_unverified_certificate: bool,
    token: String,
    username: String,
    password: String,
    mfa_code: Option<String>,
}
impl Drop for LoginInput {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.token.zeroize();
        self.password.zeroize();
        self.mfa_code.zeroize();
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    base_url: String,
    // Keep the narrower certificate exception for accounts enrolled in 0.1.9.
    certificate_pin: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    trust_unverified_certificate: bool,
    session: Option<Session>,
    #[serde(default)]
    owner: Option<Owner>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    username: String,
    user_id: String,
    issuer_id: String,
    scope: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Session {
    username: String,
    bearer: String,
    expires_at: u64,
    #[serde(default)]
    vault_write_enabled: bool,
}
impl Drop for Session {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bearer.zeroize();
    }
}

#[derive(Deserialize)]
struct LoginReply {
    success: bool,
    access_token: String,
    expires_at: u64,
    user: LoginUser,
    #[serde(default)]
    issuer_id: Option<String>,
}
#[derive(Deserialize)]
struct LoginUser {
    username: String,
    #[serde(default)]
    uid: Option<String>,
}

enum Operation {
    Login(Profile),
    Logout,
    Mail(wp_mail::Operation),
    Vault(wp_vault::Operation),
    Sync(crate::wp_snapshot::SyncOperation),
}

#[derive(Default)]
pub(crate) struct State {
    profile: Option<Profile>,
    generation: u64,
    sequence: u64,
    pending: Option<(u64, Instant, Operation)>,
    mail: wp_mail::State,
    pub(crate) vault: wp_vault::State,
    pub(crate) sync: Option<crate::wp_snapshot::Sync>,
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn base_url(raw: &str) -> Result<String, HubError> {
    if raw.len() > 1024 || raw.chars().any(char::is_control) {
        return Err(HubError::InvalidInput);
    }
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix("https://").unwrap_or(trimmed);
    let (authority, path) = stripped.split_once('/').unwrap_or((stripped, ""));
    let origin = normalize_server_origin(authority).map_err(|_| HubError::InvalidInput)?;
    let path = path.trim_end_matches('/');
    if path.is_empty() {
        return Ok(origin);
    }
    if !path.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.~-".contains(&c))
    }) {
        return Err(HubError::InvalidInput);
    }
    Ok(format!("{origin}/{path}"))
}

fn pin(raw: Option<&str>) -> Result<Option<String>, HubError> {
    let Some(raw) = raw.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > 95 {
        return Err(HubError::InvalidInput);
    }
    let raw = raw.replace(':', "");
    if raw.len() != 64 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(HubError::InvalidInput);
    }
    Ok(Some(raw.to_ascii_lowercase()))
}

fn token_valid(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && value.bytes().all(|b| b.is_ascii_graphic())
}

fn owner_scope(base: &str, uid: &str, issuer: &str, bearer: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for part in [base, uid, issuer, bearer] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    format!("{:x}", hash.finalize())
}
fn owner_valid(owner: &Owner, profile: &Profile) -> bool {
    username_valid(&owner.username)
        && username_valid(&owner.user_id)
        && username_valid(&owner.issuer_id)
        && owner.scope.len() == 64
        && owner
            .scope
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && profile.session.as_ref().is_none_or(|session| {
            session.username == owner.username
                && owner.scope
                    == owner_scope(
                        &profile.base_url,
                        &owner.user_id,
                        &owner.issuer_id,
                        &session.bearer,
                    )
        })
}
fn username_valid(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

impl State {
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn session_active(&self) -> bool {
        self.profile
            .as_ref()
            .and_then(|profile| profile.session.as_ref())
            .is_some_and(|session| session.expires_at > unix_time())
    }
    pub(crate) fn restore(data: &[u8]) -> Result<Self, CoreError> {
        let mut profile: Profile =
            serde_json::from_slice(data).map_err(|_| CoreError::StorageRecoveryRequired)?;
        if base_url(&profile.base_url).ok().as_ref() != Some(&profile.base_url)
            || pin(profile.certificate_pin.as_deref()).ok().as_ref()
                != Some(&profile.certificate_pin)
            || (profile.trust_unverified_certificate && profile.certificate_pin.is_some())
            || profile
                .owner
                .as_ref()
                .is_some_and(|owner| !owner_valid(owner, &profile))
            || profile.session.as_ref().is_some_and(|session| {
                !username_valid(&session.username)
                    || !token_valid(&session.bearer, 1024)
                    || session.expires_at > unix_time().saturating_add(MAX_SESSION_SECONDS + 60)
            })
        {
            return Err(CoreError::StorageRecoveryRequired);
        }
        // Profiles enrolled before schema 5 retain their bearer and migrate locally.
        if profile.owner.is_none()
            && let Some(session) = profile.session.as_ref()
        {
            profile.owner = Some(Owner {
                username: session.username.clone(),
                user_id: session.username.clone(),
                issuer_id: "legacy".into(),
                scope: owner_scope(
                    &profile.base_url,
                    &session.username,
                    "legacy",
                    &session.bearer,
                ),
            });
        }
        let mut state = Self {
            profile: Some(profile),
            ..Self::default()
        };
        state.expire();
        Ok(state)
    }

    pub(crate) fn account(&self) -> Option<WpAccount> {
        let profile = self.profile.as_ref()?;
        let session = profile.session.as_ref();
        Some(WpAccount {
            base_url: profile.base_url.clone(),
            trust_unverified_certificate: profile.trust_unverified_certificate,
            username: session
                .map(|session| session.username.clone())
                .or_else(|| profile.owner.as_ref().map(|owner| owner.username.clone())),
            generation: self.generation,
            vault_write_enabled: session.is_some_and(|session| session.vault_write_enabled),
            expires_in_seconds: session.map_or(0, |session| {
                session.expires_at.saturating_sub(unix_time()) as u32
            }),
        })
    }

    fn publish(&mut self, profile: Profile) {
        self.profile = Some(profile);
        self.mail = wp_mail::State::default();
        self.sync = None;
        self.vault = wp_vault::State::default();
        self.generation = self.generation.saturating_add(1);
    }

    pub(crate) fn expire(&mut self) {
        if let Some(profile) = self.profile.as_mut()
            && profile
                .session
                .as_ref()
                .is_some_and(|session| session.expires_at <= unix_time())
        {
            profile.session = None;
            self.mail = wp_mail::State::default();
            self.vault = wp_vault::State::default();
            self.pending = None;
            self.sync = None;
            self.generation = self.generation.saturating_add(1);
        }
    }

    pub(crate) fn handles(&self, action: HubAction) -> bool {
        matches!(
            action,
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
                | HubAction::WpVaultSync
        ) || (self
            .profile
            .as_ref()
            .and_then(|p| p.session.as_ref())
            .is_some()
            && matches!(
                action,
                HubAction::MailInbox
                    | HubAction::MailTrash
                    | HubAction::MailMessage
                    | HubAction::MailBody
                    | HubAction::MailContent
                    | HubAction::MailAttachment
            ))
    }

    pub(crate) fn abandon(&mut self, id: u64) {
        if self
            .pending
            .as_ref()
            .is_some_and(|(current, _, _)| *current == id)
        {
            if self
                .pending
                .as_ref()
                .is_some_and(|(_, _, operation)| matches!(operation, Operation::Sync(_)))
            {
                self.sync = None;
            }
            self.pending = None;
        }
    }
}

impl CoreState {
    pub(crate) fn wp_session_active(&self) -> bool {
        self.wp_account.session_active()
    }

    pub(crate) fn wp_sync_next(
        &mut self,
        operation: crate::wp_snapshot::SyncOperation,
    ) -> Result<HubRequest, HubError> {
        let request = self.wp_mobile_request(&operation.suffix(), "GET", Vec::new(), 64 * 1024)?;
        self.wp_account.pending = Some((
            request.request_id,
            Instant::now(),
            Operation::Sync(operation),
        ));
        Ok(request)
    }
    fn store_wp_profile(&mut self, profile: Profile) -> Result<(), HubError> {
        let data =
            Zeroizing::new(serde_json::to_vec(&profile).map_err(|_| HubError::InvalidResponse)?);
        if self
            .wp_account
            .profile
            .as_ref()
            .and_then(|profile| profile.owner.as_ref())
            .map(|owner| &owner.scope)
            != profile.owner.as_ref().map(|owner| &owner.scope)
        {
            // Fence memory first, including late Assistant/Ping callbacks. A failed disk clear
            // must never leave this process presenting the prior owner's protected cache.
            self.workspace.clear();
            self.wp_account.sync = None;
            self.wp_account.profile = Some(profile.clone());
            self.commit_private(PrivateRecord::AssistantConfig, None)
                .map_err(|_| HubError::StateUnavailable)?;
            self.clear_wp_snapshot()?;
        }
        self.commit_private(PrivateRecord::WordPress, Some(data.as_slice()))
            .map_err(|_| HubError::StateUnavailable)?;
        self.wp_account.publish(profile);
        self.refresh_message_scope();
        Ok(())
    }

    pub(crate) fn wp_begin(
        &mut self,
        action: HubAction,
        input: Option<&str>,
    ) -> Result<HubRequest, HubError> {
        // Read-only is a local safety decision even while a previous network operation drains.
        if action == HubAction::WpVaultAccess {
            let operation = self.wp_account.vault.operation(action, input)?;
            if operation.access_enabled() == Some(false) {
                self.wp_vault_read_only(operation.lease())?;
            }
        }
        if self.wp_account.pending.is_some() {
            return Err(HubError::Busy);
        }
        self.wp_account.sequence = self
            .wp_account
            .sequence
            .checked_add(1)
            .filter(|seq| *seq < REQUEST_SCOPE)
            .ok_or(HubError::StateUnavailable)?;
        let request_id = self.wp_account.sequence | REQUEST_SCOPE;
        let mut request = HubRequest {
            request_id,
            generation: self.wp_account.generation,
            url: String::new(),
            method: "POST".into(),
            bearer: None,
            body: vec![],
            max_response_bytes: MAX_REPLY,
            if_none_match: None,
            if_match: None,
            requested_capabilities: None,
            certificate_pin: None,
            trust_unverified_certificate: false,
        };

        let operation = if action == HubAction::WpSignIn {
            let input = input
                .filter(|raw| raw.len() <= 4096)
                .ok_or(HubError::InvalidInput)?;
            let login: LoginInput =
                serde_json::from_str(input).map_err(|_| HubError::InvalidInput)?;
            if !token_valid(&login.token, 1024)
                || !username_valid(&login.username)
                || login.password.is_empty()
                || login.password.len() > 1024
                || login.mfa_code.as_ref().is_some_and(|value| {
                    value.is_empty() || value.len() > 256 || value.chars().any(char::is_control)
                })
            {
                return Err(HubError::InvalidInput);
            }
            let profile = Profile {
                base_url: base_url(&login.base_url)?,
                certificate_pin: None,
                trust_unverified_certificate: login.trust_unverified_certificate,
                session: None,
                owner: None,
            };
            request.url = format!("{}/?loft_api_route=idp", profile.base_url);
            request.bearer = Some(login.token.clone());
            request.trust_unverified_certificate = profile.trust_unverified_certificate;
            #[derive(Serialize)]
            struct Credentials<'a> {
                mode: &'static str,
                mobile_session: bool,
                username: &'a str,
                password: &'a str,
                #[serde(skip_serializing_if = "Option::is_none")]
                mfa_code: Option<&'a str>,
            }
            request.body = serde_json::to_vec(&Credentials {
                mode: "credentials",
                mobile_session: true,
                username: &login.username,
                password: &login.password,
                mfa_code: login.mfa_code.as_deref(),
            })
            .map_err(|_| HubError::InvalidInput)?;
            Operation::Login(profile)
        } else {
            let profile = self
                .wp_account
                .profile
                .as_ref()
                .cloned()
                .ok_or(HubError::NotSignedIn)?;
            let session = profile.session.as_ref().ok_or(HubError::NotSignedIn)?;
            request.certificate_pin = profile.certificate_pin.clone();
            request.trust_unverified_certificate = profile.trust_unverified_certificate;
            request.bearer = Some(session.bearer.clone());
            if action == HubAction::WpLogout {
                request.url = format!(
                    "{}/?rest_route=/loft-io/v1/mailbox/logout",
                    profile.base_url
                );
                let mut signed_out = profile.clone();
                signed_out.session = None;
                signed_out.owner = None;
                self.store_wp_profile(signed_out)?;
                Operation::Logout
            } else if action == HubAction::WpVaultSync {
                let sync = self.wp_sync_begin(input)?;
                request.url = format!("{}{}", profile.base_url, sync.suffix());
                request.method = "GET".into();
                request.max_response_bytes = 64 * 1024;
                Operation::Sync(sync)
            } else if matches!(
                action,
                HubAction::WpVaultList
                    | HubAction::WpVaultItem
                    | HubAction::WpVaultMetadata
                    | HubAction::WpVaultAccess
                    | HubAction::WpVaultUpdate
                    | HubAction::WpVaultFolders
                    | HubAction::WpVaultItemFolders
            ) {
                let mut vault = self.wp_account.vault.operation(action, input)?;
                self.protection_require(ProtectionScope::Vault, vault.lease())
                    .map_err(|_| HubError::AccessDenied)?;
                if vault.is_update() && !session.vault_write_enabled {
                    return Err(HubError::AccessDenied);
                }
                request.method = vault.method().into();
                request.url = format!(
                    "{}/{}",
                    profile.base_url,
                    vault.url_suffix().trim_start_matches('/')
                );
                request.max_response_bytes = vault.response_limit();
                request.if_match = vault.if_match();
                request.body = vault.take_body();
                self.wp_account.vault.admit(&vault);
                Operation::Vault(vault)
            } else {
                let mail_action = match action {
                    HubAction::WpMailInbox => HubAction::MailInbox,
                    HubAction::WpMailTrash => HubAction::MailTrash,
                    HubAction::WpMailMessage => HubAction::MailMessage,
                    action => action,
                };
                let mail = self.wp_account.mail.operation(mail_action, input)?;
                request.method = "GET".into();
                request.url = format!(
                    "{}/{}",
                    profile.base_url,
                    mail.url_suffix().trim_start_matches('/')
                );
                request.max_response_bytes = mail.response_limit();
                Operation::Mail(mail)
            }
        };
        self.wp_account.pending = Some((request_id, Instant::now(), operation));
        Ok(request)
    }

    pub(crate) fn wp_finish(
        &mut self,
        id: u64,
        status: u32,
        media_type: Option<&str>,
        body: &[u8],
    ) -> Result<HubReceipt, HubError> {
        if self
            .wp_account
            .pending
            .as_ref()
            .is_none_or(|(active, _, _)| *active != id)
        {
            return Err(HubError::StaleRequest);
        }
        let (_, started, operation) = self
            .wp_account
            .pending
            .take()
            .ok_or(HubError::StaleRequest)?;
        if started.elapsed().as_secs() > 30 {
            if matches!(&operation, Operation::Sync(_)) {
                self.wp_account.sync = None;
            }
            return Err(HubError::StaleRequest);
        }
        if matches!(
            &operation,
            Operation::Mail(_) | Operation::Vault(_) | Operation::Sync(_)
        ) && status == 401
        {
            if let Some(mut profile) = self.wp_account.profile.clone() {
                profile.session = None;
                profile.owner = None;
                self.store_wp_profile(profile)?;
            }
            return Err(HubError::SessionExpired);
        }
        let is_json = media_type
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| {
                let value = value.trim();
                value.eq_ignore_ascii_case("application/json")
                    || value.eq_ignore_ascii_case("application/problem+json")
            });
        let mut page = None;
        let mut message = None;
        let mut mail_body = None;
        let mut vault_page = None;
        let mut vault_chunk = None;
        let mut vault_saved = None;
        let mut vault_folders = None;
        let mut vault_cache = None;
        let mut next_request = None;
        match operation {
            Operation::Logout if matches!(status, 200 | 401) => {}
            Operation::Login(_) if status != 200 => {
                let error = is_json
                    .then(|| serde_json::from_slice::<serde_json::Value>(body).ok())
                    .flatten();
                return Err(
                    match (
                        status,
                        error.as_ref().and_then(|value| {
                            value["error"].as_str().or_else(|| value["code"].as_str())
                        }),
                    ) {
                        (400 | 401 | 403 | 422, Some("mfa_required" | "pvs_required")) => {
                            HubError::WpMfa
                        }
                        (400 | 401 | 403 | 422, Some("invalid_mfa" | "pvs_invalid")) => {
                            HubError::WpMfaInvalid
                        }
                        (401 | 403, _) => HubError::AccessDenied,
                        (429, _) => HubError::RateLimited,
                        (404, _) => HubError::IncompatibleServer,
                        _ => HubError::InvalidResponse,
                    },
                );
            }
            Operation::Login(mut profile) if is_json && body.len() <= MAX_REPLY as usize => {
                let login: LoginReply =
                    serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                let now = unix_time();
                if !login.success
                    || !username_valid(&login.user.username)
                    || !token_valid(&login.access_token, 1024)
                    || login.expires_at <= now
                    || login.expires_at > now.saturating_add(MAX_SESSION_SECONDS + 60)
                {
                    return Err(HubError::InvalidResponse);
                }
                let user_id = login
                    .user
                    .uid
                    .clone()
                    .unwrap_or_else(|| login.user.username.clone());
                let issuer_id = login.issuer_id.clone().unwrap_or_else(|| "legacy".into());
                if !username_valid(&user_id) || !username_valid(&issuer_id) {
                    return Err(HubError::InvalidResponse);
                }
                let scope =
                    owner_scope(&profile.base_url, &user_id, &issuer_id, &login.access_token);
                profile.owner = Some(Owner {
                    username: login.user.username.clone(),
                    user_id,
                    issuer_id,
                    scope,
                });
                profile.session = Some(Session {
                    username: login.user.username,
                    bearer: login.access_token,
                    expires_at: login.expires_at,
                    vault_write_enabled: false,
                });
                self.store_wp_profile(profile)?;
            }
            Operation::Mail(mail) => {
                if body.len() > mail.response_limit() as usize {
                    return Err(HubError::TooLarge);
                }
                if status != 200 || !is_json {
                    return Err(match status {
                        403 => HubError::AccessDenied,
                        404 => HubError::NotFound,
                        429 => HubError::RateLimited,
                        _ => HubError::InvalidResponse,
                    });
                }
                let first_inbox = mail.first_inbox();
                let (receipt, renewal) = self.wp_account.mail.finish(mail, body)?;
                if let Some(expiry) = renewal {
                    self.renew_wp_session(expiry)?;
                }
                match receipt {
                    wp_mail::Receipt::Page(value) => {
                        if first_inbox {
                            self.messages.observe_mail(&value, true)?;
                        }
                        page = Some(value);
                    }
                    wp_mail::Receipt::Message(value, body) => {
                        mail_body = Some(self.messages.publish(body)?);
                        message = Some(*value);
                    }
                }
            }
            Operation::Sync(sync) => {
                let (next, status) = self.wp_sync_finish(sync, status, is_json, body)?;
                next_request = next;
                vault_cache = Some(status);
            }
            Operation::Vault(vault) => {
                self.protection_require(ProtectionScope::Vault, vault.lease())
                    .map_err(|_| HubError::AccessDenied)?;
                if vault.is_update()
                    && !self
                        .wp_account
                        .profile
                        .as_ref()
                        .and_then(|profile| profile.session.as_ref())
                        .is_some_and(|session| session.vault_write_enabled)
                {
                    return Err(HubError::AccessDenied);
                }
                if status != 200 || !is_json || body.len() > vault.response_limit() as usize {
                    if status == 409 {
                        self.wp_account.vault = wp_vault::State::default();
                    }
                    if status == 403 && vault.is_update() {
                        self.set_wp_vault_write_enabled(false)?;
                    }
                    return Err(match status {
                        403 => HubError::AccessDenied,
                        404 => HubError::NotFound,
                        409 => HubError::StaleRequest,
                        413 => HubError::TooLarge,
                        429 => HubError::RateLimited,
                        503 => HubError::NetworkUnavailable,
                        _ => HubError::InvalidResponse,
                    });
                }
                let (receipt, renewal) = self.wp_account.vault.finish(vault, body)?;
                if let Some(expiry) = renewal {
                    self.renew_wp_session(expiry)?;
                }
                match receipt {
                    wp_vault::Receipt::Page(value) => vault_page = Some(value),
                    wp_vault::Receipt::Chunk(value) => vault_chunk = Some(value),
                    wp_vault::Receipt::Access(enabled) => {
                        self.set_wp_vault_write_enabled(enabled)?
                    }
                    wp_vault::Receipt::Saved(value) => vault_saved = Some(value),
                    wp_vault::Receipt::Folders(value) => vault_folders = Some(value),
                }
            }
            _ => return Err(HubError::InvalidResponse),
        }
        Ok(HubReceipt {
            snapshot: self.hub_snapshot(),
            next_request,
            browser_url: None,
            page,
            message,
            file: None,
            vault_page,
            vault_chunk,
            vault_saved,
            vault_folders,
            vault_cache,
            vault_totp: None,
            mail_body,
        })
    }

    pub(crate) fn wp_mobile_config_identity(&self) -> Option<(String, Option<String>)> {
        let profile = self.wp_account.profile.as_ref()?;
        let owner = profile.owner.as_ref()?;
        let legacy = owner.issuer_id == "legacy" && owner.user_id == owner.username;
        Some((
            profile.base_url.clone(),
            (!legacy).then(|| owner.user_id.clone()),
        ))
    }

    pub fn wp_scope_identity(&self) -> Option<String> {
        self.wp_account
            .profile
            .as_ref()?
            .owner
            .as_ref()
            .map(|owner| owner.scope.clone())
    }

    pub fn wp_mobile_request(
        &mut self,
        suffix: &str,
        method: &str,
        body: Vec<u8>,
        max_response_bytes: u32,
    ) -> Result<HubRequest, HubError> {
        self.wp_account.expire();
        if !suffix.starts_with('/')
            || suffix.starts_with("//")
            || suffix.contains(['#', '\\', '\r', '\n'])
            || !matches!(method, "GET" | "POST")
            || body.len() > 18 * 1024 * 1024
            || max_response_bytes > 4 * 1024 * 1024
        {
            return Err(HubError::InvalidInput);
        }
        let profile = self
            .wp_account
            .profile
            .as_ref()
            .ok_or(HubError::NotSignedIn)?;
        let session = profile.session.as_ref().ok_or(HubError::SessionExpired)?;
        self.wp_account.sequence = self
            .wp_account
            .sequence
            .checked_add(1)
            .filter(|sequence| *sequence < REQUEST_SCOPE)
            .ok_or(HubError::StateUnavailable)?;
        let suffix = if suffix.starts_with("/?rest_route=") {
            suffix.to_string()
        } else if suffix.starts_with("/loft-mobile/v1/") {
            match suffix.split_once('?') {
                Some((path, query)) => format!("/?rest_route={path}&{query}"),
                None => format!("/?rest_route={suffix}"),
            }
        } else {
            return Err(HubError::InvalidInput);
        };
        Ok(HubRequest {
            request_id: self.wp_account.sequence | REQUEST_SCOPE,
            generation: self.wp_account.generation,
            url: format!("{}{}", profile.base_url, suffix),
            method: method.into(),
            bearer: Some(session.bearer.clone()),
            body,
            max_response_bytes,
            if_none_match: None,
            if_match: None,
            requested_capabilities: None,
            certificate_pin: profile.certificate_pin.clone(),
            trust_unverified_certificate: profile.trust_unverified_certificate,
        })
    }

    pub fn wp_mobile_admit(
        &mut self,
        scope: &str,
        status: u32,
        renewal: Option<u64>,
    ) -> Result<(), HubError> {
        if self.wp_scope_identity().as_deref() != Some(scope) {
            return Err(HubError::StaleRequest);
        }
        if status == 401 {
            if let Some(mut profile) = self.wp_account.profile.clone() {
                profile.session = None;
                profile.owner = None;
                self.store_wp_profile(profile)?;
            }
            return Err(HubError::SessionExpired);
        }
        self.wp_account.expire();
        if self
            .wp_account
            .profile
            .as_ref()
            .and_then(|profile| profile.session.as_ref())
            .is_none()
        {
            return Err(HubError::SessionExpired);
        }
        if let Some(expiry) = renewal {
            self.renew_wp_session(expiry)?;
        }
        Ok(())
    }

    fn clear_wp_snapshot(&mut self) -> Result<(), HubError> {
        if let Some(store) = self
            .local_store
            .as_mut()
            .and_then(|store| store.wp_snapshot_store_mut())
        {
            store
                .wp_snapshot_clear()
                .map_err(crate::wp_snapshot::storage)?;
        }
        self.wp_account.sync = None;
        Ok(())
    }

    pub(crate) fn is_wp_request(id: u64) -> bool {
        id & REQUEST_SCOPE != 0
    }

    pub fn wp_vault_read_only(&mut self, lease: &str) -> Result<(), HubError> {
        self.protection_require(ProtectionScope::Vault, lease)
            .map_err(|_| HubError::AccessDenied)?;
        // A grant receipt already in flight must not re-enable writes after this local decision.
        self.wp_account.pending = None;
        self.set_wp_vault_write_enabled(false)
    }

    fn set_wp_vault_write_enabled(&mut self, enabled: bool) -> Result<(), HubError> {
        let mut profile = self
            .wp_account
            .profile
            .clone()
            .ok_or(HubError::NotSignedIn)?;
        let session = profile.session.as_mut().ok_or(HubError::NotSignedIn)?;
        if session.vault_write_enabled == enabled {
            return Ok(());
        }
        session.vault_write_enabled = enabled;
        let data =
            Zeroizing::new(serde_json::to_vec(&profile).map_err(|_| HubError::InvalidResponse)?);
        if self
            .commit_private(PrivateRecord::WordPress, Some(data.as_slice()))
            .is_err()
        {
            // Failure to record a local revocation must never leave live write authority.
            if !enabled {
                self.wp_account.profile = Some(profile);
            }
            self.local_storage_failed = true;
            return Err(HubError::StateUnavailable);
        }
        self.wp_account.profile = Some(profile);
        Ok(())
    }

    pub(crate) fn renew_wp_session(&mut self, expiry: u64) -> Result<(), HubError> {
        if expiry > unix_time().saturating_add(MAX_SESSION_SECONDS + 60) {
            return Err(HubError::InvalidResponse);
        }
        let Some(mut profile) = self.wp_account.profile.clone() else {
            return Err(HubError::StaleRequest);
        };
        let session = profile.session.as_mut().ok_or(HubError::SessionExpired)?;
        if expiry <= session.expires_at {
            return Ok(());
        }
        session.expires_at = expiry;
        let data =
            Zeroizing::new(serde_json::to_vec(&profile).map_err(|_| HubError::InvalidResponse)?);
        self.commit_private(PrivateRecord::WordPress, Some(data.as_slice()))
            .map_err(|_| HubError::StateUnavailable)?;
        // Renewal extends the same account and keeps its current mailbox page.
        self.wp_account.profile = Some(profile);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_urls_are_relative_to_a_canonical_https_installation() {
        assert_eq!(
            base_url("https://Example.ORG:443/network/site/").unwrap(),
            "https://example.org/network/site"
        );
        for url in [
            "http://example.org",
            "https://other@site",
            "https://site/?x=y",
            "https://site/../admin",
            "https://site/%2e",
            "https://site/other//site",
            "https://site/#anchor",
        ] {
            assert!(base_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn certificate_exception_uses_only_an_exact_sha256_pin() {
        assert_eq!(
            pin(Some(&format!("{}AA", "AA:".repeat(31)))).unwrap(),
            Some("aa".repeat(32))
        );
        assert!(pin(Some("allow-all")).is_err());
        assert_eq!(pin(None).unwrap(), None);
    }
}

#[cfg(test)]
mod mobile_request_tests {
    use super::*;
    #[test]
    fn only_locally_migrated_legacy_owner_lacks_an_attested_numeric_id() {
        let mut core = CoreState::new();
        let session = Session {
            username: "legacy-reader".into(),
            bearer: "synthetic-migration-bearer".into(),
            expires_at: unix_time() + 3600,
            vault_write_enabled: false,
        };
        let profile = Profile {
            base_url: "https://legacy.example".into(),
            certificate_pin: None,
            trust_unverified_certificate: false,
            session: Some(session),
            owner: None,
        };
        core.wp_account = State::restore(&serde_json::to_vec(&profile).unwrap()).unwrap();
        let scope = core.wp_scope_identity();
        assert_eq!(
            core.wp_mobile_config_identity(),
            Some(("https://legacy.example".into(), None))
        );
        let owner = core
            .wp_account
            .profile
            .as_mut()
            .unwrap()
            .owner
            .as_mut()
            .unwrap();
        owner.user_id = "123".into();
        assert_eq!(
            core.wp_mobile_config_identity(),
            Some(("https://legacy.example".into(), Some("123".into())))
        );
        let owner = core
            .wp_account
            .profile
            .as_mut()
            .unwrap()
            .owner
            .as_mut()
            .unwrap();
        owner.user_id = owner.username.clone();
        owner.issuer_id = "new-issuer".into();
        assert_eq!(
            core.wp_mobile_config_identity(),
            Some((
                "https://legacy.example".into(),
                Some("legacy-reader".into())
            ))
        );
        assert_eq!(core.wp_scope_identity(), scope);
    }
    #[test]
    fn independent_mobile_requests_keep_plain_permalink_query_and_private_certificate_scope() {
        let mut core = CoreState::new();
        core.wp_account.profile = Some(Profile {
            base_url: "https://wp.example/site".into(),
            certificate_pin: None,
            trust_unverified_certificate: true,
            session: Some(Session {
                username: "fixture".into(),
                bearer: "synthetic-mobile-session".into(),
                expires_at: unix_time() + 3600,
                vault_write_enabled: false,
            }),
            owner: None,
        });
        let request = core
            .wp_mobile_request(
                "/loft-mobile/v1/ping/thread?user_id=17&before=93",
                "GET",
                vec![],
                524288,
            )
            .unwrap();
        assert_eq!(
            request.url,
            "https://wp.example/site/?rest_route=/loft-mobile/v1/ping/thread&user_id=17&before=93"
        );
        assert!(request.trust_unverified_certificate);
        assert_eq!(request.bearer.as_deref(), Some("synthetic-mobile-session"));
        let request = core
            .wp_mobile_request(
                "/?rest_route=/loft-io/v1/vault/snapshot&revision=abc&offset=0&limit=1",
                "GET",
                vec![],
                65536,
            )
            .unwrap();
        assert_eq!(
            request.url,
            "https://wp.example/site/?rest_route=/loft-io/v1/vault/snapshot&revision=abc&offset=0&limit=1"
        );
        assert!(
            core.wp_mobile_request("//evil.example/path", "GET", vec![], 32)
                .is_err()
        );
        assert!(
            core.wp_mobile_request(
                "/loft-mobile/v1/ping/send",
                "POST",
                vec![0; 18 * 1024 * 1024 + 1],
                32
            )
            .is_err()
        );
    }
}
