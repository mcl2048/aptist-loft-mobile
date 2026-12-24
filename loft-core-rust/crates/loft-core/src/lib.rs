#![forbid(unsafe_code)]

#[cfg(test)]
extern crate self as loft_core;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
pub mod test_support;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;
mod certificates;
mod hub;
mod import;
mod messages;
mod notes;
mod origin;
mod persistence;
mod privacy;
mod protection;
mod vault;
mod vpn;
mod workspace;
mod wp_account;
pub use workspace::{WorkspaceRequest, WorkspaceStep};
pub use wp_account::WpAccount;
pub(crate) mod wp_mail;
pub(crate) mod wp_snapshot;
pub(crate) mod wp_vault;
pub use hub::{
    HubAction, HubError, HubMailAttachment, HubMailMessage, HubMailPage, HubMailSummary,
    HubReceipt, HubRequest, HubSession, HubSnapshot,
};
pub use import::{MAX_NODE_INPUT_BYTES, MAX_NODE_LABEL_BYTES};
pub use messages::{MailBodyChunk, MailBodyDescriptor, MailBodyKind, MessageIndicator};
pub use notes::{
    NOTES_IMAGE_LIMIT, NoteDetail, NoteSummary, NoteTag, NotesDraft, NotesPage, NotesSyncReceipt,
    NotesSyncStatus, NotesSyncStep,
};
pub use origin::{MAX_SERVER_INPUT_BYTES, normalize_server_origin};
pub use persistence::{
    LoadedLocalConfig, LocalConfigEdit, LocalConfigStore, LocalSettings, PrivateRecord,
};
pub use privacy::{
    AppliedNetworkPrivacy, DnsMode, DnsPrivacyLimits, EffectivePackageUid, HydraConfig, HydraScope,
    LeakProtectionMode, NetworkPrivacyEnforcement, NetworkPrivacyPolicy, NetworkPrivacyReceipt,
    NetworkScopeIdentity,
};
pub use protection::{
    PROTECTION_IMAGE_LIMIT, ProtectionAccess, ProtectionScope, ProtectionStatus, SecureError,
};
pub use vault::{
    VAULT_IMAGE_LIMIT, VaultAlgorithm, VaultDraft, VaultEntry, VaultError, VaultKind, VaultPage,
    VaultReveal, VaultSyncReceipt, VaultSyncStep,
};
pub use vpn::{
    AppliedRouting, Ipv6Policy, RoutingMode, VpnBlockedReceipt, VpnFailure, VpnReadyReceipt,
    VpnStartTicket, VpnStoppedReceipt,
};
pub use wp_snapshot::{
    WP_SNAPSHOT_BYTES, WP_SNAPSHOT_CHUNK, WP_SNAPSHOT_ITEM_BYTES, WP_SNAPSHOT_RECORDS,
    WpSnapshotFolder, WpSnapshotHead, WpSnapshotRecord, WpSnapshotStore, WpVaultCacheStatus,
    WpVaultTotp,
};
pub use wp_vault::{
    WpVaultChunk, WpVaultFolder, WpVaultFolderPage, WpVaultPage, WpVaultSaved, WpVaultSummary,
};

pub const MAX_NODES: usize = 200;
pub const MAX_SNAPSHOT_NODES: usize = 50;
pub const MAX_RETAINED_NODE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ROUTING_PACKAGES: usize = 100;
pub const MAX_ROUTING_BYTES: usize = 4096;
pub const MAX_PACKAGE_NAME_BYTES: usize = 255;
const MAX_NODE_ID_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreError {
    InputTooLarge,
    InvalidUri,
    UnsupportedProtocol,
    MissingField,
    DuplicateParameter,
    UnknownParameter,
    InvalidEndpoint,
    InvalidCredential,
    InvalidCertificate,
    InvalidOption,
    DuplicateNode,
    NodeCapacityReached,
    NodeNotFound,
    InvalidServerAddress,
    EmptyRoutingSelection,
    InvalidPackageName,
    RoutingSelectionTooLarge,
    GenerationExhausted,
    DataPlaneUnavailable,
    StateUnavailable,
    StaleGeneration,
    ConnectionBusy,
    NodeInUse,
    TicketExpired,
    InvalidEngineReceipt,
    InvalidRoutingReceipt,
    EngineStopIncomplete,
    InvalidNodePage,
    InvalidNetworkPrivacyPolicy,
    InvalidNetworkPrivacyReceipt,
    UnsupportedNetworkPrivacyPolicy,
    StorageUnavailable,
    StorageRecoveryRequired,
}

impl fmt::Display for CoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for CoreError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolKind {
    Socks5,
    HyrakenX,
    HyrakenPro,
    HyrakenNw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Stopping,
    Blocked,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSummary {
    pub id: String,
    pub label: String,
    pub protocol: ProtocolKind,
    pub endpoint: String,
    pub udp_min: u32,
    pub udp_max: u32,
    pub credential_material_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodePage {
    pub schema_version: u32,
    pub generation: u64,
    pub offset: u32,
    pub node_count: u32,
    pub nodes: Vec<NodeSummary>,
    pub next_offset: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreSnapshot {
    pub schema_version: u32,
    pub core_version: String,
    pub nodes: Vec<NodeSummary>,
    pub node_count: u32,
    pub server_address: Option<String>,
    pub server_verified: bool,
    pub routing_enabled: bool,
    pub selected_apps: Vec<String>,
    pub connection_state: ConnectionState,
    pub generation: u64,
    pub connection_attempt_id: u64,
    pub active_node_id: Option<String>,
    pub applied_routing: Option<AppliedRouting>,
    pub vpn_failure: Option<VpnFailure>,
    pub network_privacy_policy: NetworkPrivacyPolicy,
    pub network_privacy_policy_epoch: u64,
    pub applied_network_privacy: Option<AppliedNetworkPrivacy>,
    pub network_privacy_enforcement: NetworkPrivacyEnforcement,
    pub routing_mode: RoutingMode,
    pub selected_node: Option<NodeSummary>,
}

struct NodeEntry {
    id: u64,
    summary: NodeSummary,
    config: import::NodeConfig,
    charge: usize,
}

/// A synchronous business-state owner. Configuration can be committed through its local repository port.
pub struct CoreState {
    nodes: Vec<NodeEntry>,
    selected_node: Option<u64>,
    retained_node_bytes: usize,
    next_node_id: u64,
    local: LocalSettings,
    local_store: Option<Box<dyn LocalConfigStore>>,
    local_storage_failed: bool,
    generation: u64,
    vpn: vpn::VpnLifecycle,
    hub: hub::HubState,
    messages: messages::State,
    wp_account: wp_account::State,
    workspace: workspace::State,
    protection: protection::Protection,
    notes: notes::NotesState,
    notes_sync: notes::NotesSync,
    vault: vault::VaultState,
    vault_sync: vault::SyncState,
    stop_signal: Arc<AtomicBool>,
}

impl fmt::Debug for CoreState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("CoreState")
            .field(&self.snapshot())
            .finish()
    }
}

impl Default for CoreState {
    fn default() -> Self {
        Self::new()
    }
}
impl CoreState {
    pub fn new() -> Self {
        Self::with_stop_signal(Arc::new(AtomicBool::new(false)))
    }

    pub fn with_stop_signal(stop_signal: Arc<AtomicBool>) -> Self {
        Self {
            nodes: Vec::new(),
            selected_node: None,
            retained_node_bytes: 0,
            next_node_id: 1,
            local: LocalSettings::default(),
            local_store: None,
            local_storage_failed: false,
            generation: 0,
            vpn: vpn::VpnLifecycle::default(),
            hub: hub::HubState::default(),
            messages: messages::State::default(),
            wp_account: wp_account::State::default(),
            workspace: workspace::State::default(),
            protection: protection::Protection::default(),
            notes: notes::NotesState::default(),
            notes_sync: notes::NotesSync::default(),
            vault: vault::VaultState::default(),
            vault_sync: vault::SyncState::default(),
            stop_signal,
        }
    }

    pub fn snapshot(&self) -> CoreSnapshot {
        let connection_state = if self.stop_signal.load(Ordering::Acquire)
            && self.vpn.state != ConnectionState::Disconnected
        {
            ConnectionState::Stopping
        } else {
            self.vpn.state
        };
        CoreSnapshot {
            schema_version: 3,
            core_version: concat!(env!("CARGO_PKG_VERSION"), "-LYNX").into(),
            nodes: self
                .nodes
                .iter()
                .take(MAX_SNAPSHOT_NODES)
                .map(|node| node.summary.clone())
                .collect(),
            node_count: self.nodes.len() as u32,
            server_address: self.local.server_candidate.clone(),
            server_verified: false,
            routing_enabled: self.local.routing_mode() != RoutingMode::Full,
            routing_mode: self.local.routing_mode(),
            selected_apps: self.local.routing_packages().to_vec(),
            selected_node: self
                .selected_node
                .and_then(|id| self.nodes.iter().find(|node| node.id == id))
                .map(|node| node.summary.clone()),
            connection_state,
            generation: self.generation,
            connection_attempt_id: self.vpn.current_attempt_id,
            active_node_id: if self.vpn.applied.is_some() {
                self.vpn.target.clone()
            } else {
                None
            },
            applied_routing: self.vpn.applied.clone(),
            vpn_failure: self.vpn.failure,
            network_privacy_policy: self.local.network_privacy_policy.clone(),
            network_privacy_policy_epoch: self.local.network_privacy_policy_epoch,
            applied_network_privacy: self.vpn.applied_network_privacy.clone(),
            network_privacy_enforcement: match (connection_state, &self.vpn.applied_network_privacy)
            {
                (ConnectionState::Connected, Some(_)) => NetworkPrivacyEnforcement::Active,
                (ConnectionState::Blocked, Some(_)) => NetworkPrivacyEnforcement::Blocked,
                _ => NetworkPrivacyEnforcement::Inactive,
            },
        }
    }

    pub fn set_network_privacy_policy(
        &mut self,
        policy: NetworkPrivacyPolicy,
        expected_generation: u64,
    ) -> Result<(), CoreError> {
        self.require_local_config()?;
        if expected_generation != self.generation {
            return Err(CoreError::StaleGeneration);
        }
        let policy = policy.normalized()?;
        if policy == self.local.network_privacy_policy {
            return Ok(());
        }
        let generation = self.next_generation()?;
        let epoch = self
            .local
            .network_privacy_policy_epoch
            .checked_add(1)
            .ok_or(CoreError::GenerationExhausted)?;
        let settings = LocalSettings {
            network_privacy_policy: policy,
            network_privacy_policy_epoch: epoch,
            ..self.local.clone()
        };
        self.commit_local_settings(generation, settings)
    }

    /// Reads one metadata page at the caller's generation without reconciling or mutating state.
    /// Offsets are fixed page starts; only offset zero is valid for an empty directory.
    pub fn node_page(&self, offset: u32, expected_generation: u64) -> Result<NodePage, CoreError> {
        if expected_generation != self.generation {
            return Err(CoreError::StaleGeneration);
        }
        let start = usize::try_from(offset).map_err(|_| CoreError::InvalidNodePage)?;
        if !start.is_multiple_of(MAX_SNAPSHOT_NODES) || (start != 0 && start >= self.nodes.len()) {
            return Err(CoreError::InvalidNodePage);
        }
        let nodes: Vec<_> = self
            .nodes
            .iter()
            .skip(start)
            .take(MAX_SNAPSHOT_NODES)
            .map(|node| node.summary.clone())
            .collect();
        let end = start + nodes.len();
        Ok(NodePage {
            schema_version: 1,
            generation: self.generation,
            offset,
            node_count: self.nodes.len() as u32,
            nodes,
            next_offset: (end < self.nodes.len()).then_some(end as u32),
        })
    }

    /// Parses and commits one complete configuration. Every failure leaves state and generation unchanged.
    pub fn import_node(&mut self, raw: String) -> Result<NodeSummary, CoreError> {
        let raw = Zeroizing::new(raw);
        self.require_local_config()?;
        let candidate = import::parse_node(&raw, Some(x509_parser::time::ASN1Time::now()))?;
        let (charge, retained) = self.admit_node(&candidate)?;
        let generation = self.next_generation()?;
        let id = self.next_node_id;
        let next_id = id.checked_add(1).ok_or(CoreError::GenerationExhausted)?;
        let summary = candidate.summary(format!("node-{id:016x}"));
        self.commit_local(generation, LocalConfigEdit::ImportNode { id, uri: &raw })?;
        self.nodes.push(NodeEntry {
            id,
            summary: summary.clone(),
            config: candidate.config,
            charge,
        });
        self.retained_node_bytes = retained;
        self.next_node_id = next_id;
        self.generation = generation;
        Ok(summary)
    }

    fn admit_node(&self, candidate: &import::NodeCandidate) -> Result<(usize, usize), CoreError> {
        if self
            .nodes
            .iter()
            .any(|node| node.config == candidate.config)
        {
            return Err(CoreError::DuplicateNode);
        }
        let charge = candidate.retained_charge();
        let retained = self
            .retained_node_bytes
            .checked_add(charge)
            .ok_or(CoreError::NodeCapacityReached)?;
        if self.nodes.len() == MAX_NODES || retained > MAX_RETAINED_NODE_BYTES {
            return Err(CoreError::NodeCapacityReached);
        }
        Ok((charge, retained))
    }

    pub fn select_node(&mut self, node_id: String) -> Result<(), CoreError> {
        self.require_local_config()?;
        validate_node_id(&node_id)?;
        let id = self
            .nodes
            .iter()
            .find(|node| node.summary.id == node_id)
            .ok_or(CoreError::NodeNotFound)?
            .id;
        if self.selected_node != Some(id) {
            let generation = self.next_generation()?;
            self.commit_local(generation, LocalConfigEdit::SelectNode { id })?;
            self.selected_node = Some(id);
            self.generation = generation;
        }
        Ok(())
    }

    pub fn remove_node(&mut self, id: String) -> Result<(), CoreError> {
        self.require_local_config()?;
        validate_node_id(&id)?;
        if self.vpn.state != ConnectionState::Disconnected && self.vpn.target.as_ref() == Some(&id)
        {
            return Err(CoreError::NodeInUse);
        }
        let position = self
            .nodes
            .iter()
            .position(|node| node.summary.id == id)
            .ok_or(CoreError::NodeNotFound)?;
        let generation = self.next_generation()?;
        let retained = self
            .retained_node_bytes
            .checked_sub(self.nodes[position].charge)
            .ok_or(CoreError::StateUnavailable)?;
        self.commit_local(
            generation,
            LocalConfigEdit::RemoveNode {
                id: self.nodes[position].id,
            },
        )?;
        let removed = self.nodes.remove(position);
        if self.selected_node == Some(removed.id) {
            self.selected_node = None;
        }
        self.retained_node_bytes = retained;
        self.generation = generation;
        Ok(())
    }

    /// Stages an origin and fences any prior Hub operation after committing the new candidate.
    pub fn stage_server(&mut self, raw: String) -> Result<String, CoreError> {
        let raw = Zeroizing::new(raw);
        self.require_local_config()?;
        let origin = normalize_server_origin(&raw)?;
        if self.local.server_candidate.as_ref() == Some(&origin) {
            return Ok(origin);
        }
        let generation = self.next_generation()?;
        self.commit_local_settings(
            generation,
            LocalSettings {
                server_candidate: Some(origin.clone()),
                ..self.local.clone()
            },
        )?;
        self.hub.change_candidate();
        self.refresh_message_scope();
        Ok(origin)
    }

    pub fn reset_server(&mut self) -> Result<(), CoreError> {
        self.require_local_config()?;
        if self.local.server_candidate.is_none() {
            return Ok(());
        }
        let generation = self.next_generation()?;
        self.commit_local_settings(
            generation,
            LocalSettings {
                server_candidate: None,
                ..self.local.clone()
            },
        )?;
        self.hub.change_candidate();
        self.refresh_message_scope();
        Ok(())
    }

    /// Stores a validated draft. It does not establish a TUN or apply an Android allowlist.
    pub fn set_app_routing(
        &mut self,
        enabled: bool,
        packages: Vec<String>,
    ) -> Result<(), CoreError> {
        self.require_local_config()?;
        let selected_apps = normalize_packages(packages)?;
        if enabled && selected_apps.is_empty() {
            return Err(CoreError::EmptyRoutingSelection);
        }
        if self.local.excluded_apps.is_none()
            && self.local.routing_enabled == enabled
            && self.local.selected_apps == selected_apps
        {
            return Ok(());
        }
        let generation = self.next_generation()?;
        self.commit_local_settings(
            generation,
            LocalSettings {
                routing_enabled: enabled,
                excluded_apps: None,
                selected_apps,
                ..self.local.clone()
            },
        )
    }

    pub fn set_excluded_apps(
        &mut self,
        enabled: bool,
        packages: Vec<String>,
    ) -> Result<(), CoreError> {
        self.require_local_config()?;
        let excluded_apps = enabled.then_some(normalize_packages(packages)?);
        if self.local.excluded_apps == excluded_apps
            && !self.local.routing_enabled
            && self.local.selected_apps.is_empty()
        {
            return Ok(());
        }
        self.commit_local_settings(
            self.next_generation()?,
            LocalSettings {
                routing_enabled: false,
                selected_apps: Vec::new(),
                excluded_apps,
                ..self.local.clone()
            },
        )
    }

    pub fn connect(&mut self, id: String) -> Result<(), CoreError> {
        validate_node_id(&id)?;
        if !self.nodes.iter().any(|node| node.summary.id == id) {
            return Err(CoreError::NodeNotFound);
        }
        Err(CoreError::DataPlaneUnavailable)
    }

    /// There are no owned TUNs, connections or background tasks at this framework boundary.
    pub fn stop(&mut self) -> Result<(), CoreError> {
        self.begin_vpn_stop()?;
        Ok(())
    }

    fn next_generation(&self) -> Result<u64, CoreError> {
        self.generation
            .checked_add(1)
            .ok_or(CoreError::GenerationExhausted)
    }
}

fn normalize_packages(packages: Vec<String>) -> Result<Vec<String>, CoreError> {
    if packages.len() > MAX_ROUTING_PACKAGES {
        return Err(CoreError::RoutingSelectionTooLarge);
    }
    let mut bytes = 0usize;
    let mut selected = BTreeSet::new();
    for package in packages {
        validate_package_name(&package)?;
        bytes = bytes
            .checked_add(package.len())
            .ok_or(CoreError::RoutingSelectionTooLarge)?;
        if bytes > MAX_ROUTING_BYTES {
            return Err(CoreError::RoutingSelectionTooLarge);
        }
        selected.insert(package);
    }
    Ok(selected.into_iter().collect())
}

fn validate_node_id(id: &str) -> Result<(), CoreError> {
    if id.len() > MAX_NODE_ID_BYTES {
        return Err(CoreError::InputTooLarge);
    }
    Ok(())
}

fn validate_package_name(package: &str) -> Result<(), CoreError> {
    if package.is_empty() || package.len() > MAX_PACKAGE_NAME_BYTES || !package.is_ascii() {
        return Err(CoreError::InvalidPackageName);
    }
    let mut segment_count = 0;
    for segment in package.split('.') {
        if segment.is_empty()
            || !segment.as_bytes()[0].is_ascii_alphabetic()
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(CoreError::InvalidPackageName);
        }
        segment_count += 1;
    }
    if segment_count < 2 {
        return Err(CoreError::InvalidPackageName);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_epoch_exhaustion_denies_a_change_without_reusing_scope() {
        let mut core = CoreState::new();
        core.local.network_privacy_policy_epoch = u64::MAX;
        let before = core.snapshot();
        let policy = NetworkPrivacyPolicy {
            webrtc_policy: LeakProtectionMode::Block,
            ..Default::default()
        };
        assert_eq!(
            core.set_network_privacy_policy(policy, before.generation),
            Err(CoreError::GenerationExhausted)
        );
        assert_eq!(core.snapshot(), before);
    }

    #[test]
    fn privacy_epoch_max_serializes_as_an_exact_unsigned_decimal_string() {
        let mut core = CoreState::new();
        core.local.network_privacy_policy_epoch = u64::MAX;
        let node = core.import_node("socks5://proxy.example".into()).unwrap();
        let ticket = core.begin_vpn(node.id, core.snapshot().generation).unwrap();
        crate::test_support::freeze(&ticket, vec![]);
        let json: serde_json::Value =
            serde_json::from_str(&ticket.canonical_network_policy().unwrap()).unwrap();
        assert_eq!(json["policy_epoch"], "18446744073709551615");
        assert_eq!(ticket.network_policy_epoch(), u64::MAX);
    }

    // Catches generation wraparound admitting a new profile, route or node under a reused generation.
    #[test]
    fn generation_exhaustion_rejects_mutation_without_wrapping() {
        let mut core = CoreState::new();
        core.generation = u64::MAX;
        assert_eq!(
            core.stage_server("cloud.example".into()),
            Err(CoreError::GenerationExhausted)
        );
        assert_eq!(
            core.set_app_routing(true, vec!["net.aptist.loft".into()]),
            Err(CoreError::GenerationExhausted)
        );
        assert_eq!(
            core.import_node("socks5://proxy.example".into()),
            Err(CoreError::GenerationExhausted)
        );
        assert_eq!(core.snapshot().generation, u64::MAX);
        assert_eq!(core.snapshot().node_count, 0);
    }
}
