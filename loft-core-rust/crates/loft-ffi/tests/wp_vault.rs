use base64::{Engine, engine::general_purpose::STANDARD};
use loft_ffi::{AppCore, HubAction, HubError, ProtectionScope};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn sign_in(core: &AppCore, username: &str) {
    let request = core.hub_begin(HubAction::WpSignIn, Some(json!({
        "base_url":"https://wordpress.example/site", "token":"fixture-idp-app",
        "username":username,"password":"fixture-only-password", "trust_unverified_certificate":true
    }).to_string()), false).unwrap();
    core.hub_finish(
        request.request_id,
        200,
        Some("application/json".into()),
        serde_json::to_vec(&json!({
            "success":true,"access_token":format!("fixture-owner-{username}"),
            "expires_at":now()+60,"user":{"username":username}
        }))
        .unwrap(),
    )
    .unwrap();
}
fn core() -> (tempfile::TempDir, std::sync::Arc<AppCore>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("my-vault.db");
    let core = AppCore::open_persistent(path.to_str().unwrap().into(), vec![76; 32], true).unwrap();
    sign_in(&core, "first");
    (dir, core)
}
fn input(lease: &str, extra: Value) -> Option<String> {
    let mut input = json!({"lease":lease});
    input
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    Some(input.to_string())
}
fn page() -> Vec<u8> {
    serde_json::to_vec(&json!({
    "schema_version":1,"revision":"a".repeat(64),"items":[{"id":"record:0","title":"Fixture credential","type":"login","updated_at":"2026-12-01","has_totp":true,"archived":false}],"total":10001,"next_cursor":null,"session_expires_at":now()+3600,"status":"active"
})).unwrap()
}
fn list(core: &AppCore, lease: &str) {
    let request = core
        .hub_begin(HubAction::WpVaultList, input(lease, json!({})), false)
        .unwrap();
    assert_eq!(request.bearer.as_deref(), Some("fixture-owner-first"));
    assert!(request.trust_unverified_certificate);
    assert!(!request.url.contains(lease));
    assert!(request.body.is_empty());
    assert_eq!(request.max_response_bytes, 65536);
    let receipt = core
        .hub_finish(
            request.request_id,
            200,
            Some("application/json".into()),
            page(),
        )
        .unwrap();
    assert_eq!(receipt.vault_page.unwrap().total, 10001);
    assert!(receipt.snapshot.wp_account.unwrap().expires_in_seconds > 3500);
    assert!(receipt.page.is_none());
}

#[test]
fn private_lease_required_before_send_and_after_receipt_and_account_reset() {
    let (_dir, core) = core();
    assert!(matches!(
        core.hub_begin(HubAction::WpVaultList, input("forged", json!({})), false),
        Err(HubError::AccessDenied)
    ));
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    list(&core, &lease);
    let request = core
        .hub_begin(
            HubAction::WpVaultItem,
            input(&lease, json!({"id":"record:0","offset":0})),
            false,
        )
        .unwrap();
    core.protection_end(lease.clone()).unwrap();
    let raw=br#"{"id":"original-id","notes":"fixture-only","unknown":{"keep":true},"totp":{"secret":"JBSWY3DPEHPK3PXP"}}"#;
    let response=serde_json::to_vec(&json!({"schema_version":1,"id":"record:0","revision":"a".repeat(64),"offset":0,"total_bytes":raw.len(),"data":STANDARD.encode(raw),"next_offset":null})).unwrap();
    assert!(matches!(
        core.hub_finish(
            request.request_id,
            200,
            Some("application/json".into()),
            response.clone()
        ),
        Err(HubError::AccessDenied)
    ));
    let second_lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    let request = core
        .hub_begin(
            HubAction::WpVaultItem,
            input(&second_lease, json!({"id":"record:0","offset":0})),
            false,
        )
        .unwrap();
    let receipt = core
        .hub_finish(
            request.request_id,
            200,
            Some("application/json".into()),
            response,
        )
        .unwrap();
    assert_eq!(receipt.vault_chunk.unwrap().data, raw);
    // A source account transition invalidates all remembered item references.
    sign_in(&core, "second");
    assert!(matches!(
        core.hub_begin(
            HubAction::WpVaultItem,
            input(&second_lease, json!({"id":"record:0","offset":0})),
            false
        ),
        Err(HubError::StaleRequest)
    ));
    // This read-only module has never imported anything into the local TOTP store.
    assert!(core.vault_list(false, 0, None).unwrap().entries.is_empty());
}

#[test]
fn changed_source_expired_bearer_and_late_receipts_never_cross_accounts() {
    let (_dir, core) = core();
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    list(&core, &lease);
    let old = core
        .hub_begin(
            HubAction::WpVaultItem,
            input(&lease, json!({"id":"record:0","offset":0})),
            false,
        )
        .unwrap();
    core.hub_abandon(old.request_id).unwrap();
    let fresh = core
        .hub_begin(HubAction::WpVaultList, input(&lease, json!({})), false)
        .unwrap();
    assert!(matches!(
        core.hub_finish(old.request_id, 200, Some("application/json".into()), page()),
        Err(HubError::StaleRequest)
    ));
    assert!(matches!(
        core.hub_finish(
            fresh.request_id,
            409,
            Some("application/json".into()),
            br#"{"code":"vault_changed"}"#.to_vec()
        ),
        Err(HubError::StaleRequest)
    ));
    assert!(matches!(
        core.hub_begin(
            HubAction::WpVaultItem,
            input(&lease, json!({"id":"record:0","offset":0})),
            false
        ),
        Err(HubError::StaleRequest)
    ));
    list(&core, &lease);
    let expired = core
        .hub_begin(HubAction::WpVaultList, input(&lease, json!({})), false)
        .unwrap();
    assert!(matches!(
        core.hub_finish(
            expired.request_id,
            401,
            Some("application/json".into()),
            br#"{"code":"session_expired"}"#.to_vec()
        ),
        Err(HubError::SessionExpired)
    ));
    assert!(
        core.hub_snapshot()
            .unwrap()
            .wp_account
            .unwrap()
            .username
            .is_none()
    );
    for action in [
        HubAction::WpVaultList,
        HubAction::WpMailInbox,
        HubAction::WpMailTrash,
        HubAction::WpMailMessage,
    ] {
        assert!(matches!(
            core.hub_begin(action, None, false),
            Err(HubError::NotSignedIn)
        ));
    }
}

#[test]
fn wp_mail_source_is_explicit_before_enrollment_and_after_logout() {
    let (_dir, core) = core();
    let mail = core.hub_begin(HubAction::WpMailInbox, None, false).unwrap();
    assert!(mail.url.contains("/loft-io/v1/mailbox/list"));
    assert_eq!(mail.bearer.as_deref(), Some("fixture-owner-first"));
    core.hub_abandon(mail.request_id).unwrap();
    let logout = core.hub_begin(HubAction::WpLogout, None, false).unwrap();
    core.hub_abandon(logout.request_id).unwrap();
    core.stage_server("https://portal-hub.example".into())
        .unwrap();
    assert!(matches!(
        core.hub_begin(HubAction::WpMailInbox, None, false),
        Err(HubError::NotSignedIn)
    ));
    let never = AppCore::new();
    assert!(matches!(
        never.hub_begin(HubAction::WpMailInbox, None, false),
        Err(HubError::NotSignedIn)
    ));
}

fn grant(core: &AppCore, lease: &str, enabled: bool) {
    let request = core
        .hub_begin(
            HubAction::WpVaultAccess,
            input(lease, json!({"write_enabled":enabled})),
            false,
        )
        .unwrap();
    assert_eq!(request.method, "POST");
    assert!(request.url.ends_with("/vault/access"));
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        json!({"write_enabled":enabled})
    );
    core.hub_finish(
        request.request_id,
        200,
        Some("application/json".into()),
        serde_json::to_vec(
            &json!({"schema_version":1,"write_enabled":enabled,"session_expires_at":now()+3600}),
        )
        .unwrap(),
    )
    .unwrap();
}
fn save_input(lease: &str, operation: &str, id: Option<&str>) -> Option<String> {
    input(
        lease,
        json!({"operation_id":operation.repeat(32),"revision":"a".repeat(64),"id":id,"changes":[{"path":"/label","value":"Explicit fixture save"},{"path":"/notes","value":"fixture-only save"}]}),
    )
}
fn save_response(operation: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"schema_version":1,"operation_id":operation.repeat(32),"id":"record:0","revision":"b".repeat(64),"applied":true,"session_expires_at":now()+3600})).unwrap()
}

#[test]
fn grant_default_is_readonly_and_encrypted_flag_restores_only_for_same_session() {
    let (dir, core) = core();
    let generation = core.hub_snapshot().unwrap().wp_account.unwrap().generation;
    assert!(
        !core
            .hub_snapshot()
            .unwrap()
            .wp_account
            .unwrap()
            .vault_write_enabled
    );
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    list(&core, &lease);
    assert!(matches!(
        core.hub_begin(
            HubAction::WpVaultUpdate,
            save_input(&lease, "1", Some("record:0")),
            false
        ),
        Err(HubError::AccessDenied)
    ));
    grant(&core, &lease, true);
    let snapshot = core.hub_snapshot().unwrap().wp_account.unwrap();
    assert!(snapshot.vault_write_enabled);
    assert_eq!(snapshot.generation, generation);
    drop(core);
    let path = dir.path().join("my-vault.db");
    let core =
        AppCore::open_persistent(path.to_str().unwrap().into(), vec![76; 32], false).unwrap();
    assert!(
        core.hub_snapshot()
            .unwrap()
            .wp_account
            .unwrap()
            .vault_write_enabled
    );
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    core.wp_vault_read_only(lease).unwrap();
    assert!(
        !core
            .hub_snapshot()
            .unwrap()
            .wp_account
            .unwrap()
            .vault_write_enabled
    );
    drop(core);
    let core =
        AppCore::open_persistent(path.to_str().unwrap().into(), vec![76; 32], false).unwrap();
    assert!(
        !core
            .hub_snapshot()
            .unwrap()
            .wp_account
            .unwrap()
            .vault_write_enabled
    );
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    grant(&core, &lease, true);
    sign_in(&core, "second");
    assert!(
        !core
            .hub_snapshot()
            .unwrap()
            .wp_account
            .unwrap()
            .vault_write_enabled
    );
}

#[test]
fn readonly_locally_fences_late_grant_and_late_update_even_before_network_revocation() {
    let (_dir, core) = core();
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    let pending_grant = core
        .hub_begin(
            HubAction::WpVaultAccess,
            input(&lease, json!({"write_enabled":true})),
            false,
        )
        .unwrap();
    core.wp_vault_read_only(lease.clone()).unwrap();
    assert!(matches!(
        core.hub_finish(
            pending_grant.request_id,
            200,
            Some("application/json".into()),
            br#"{"schema_version":1,"write_enabled":true}"#.to_vec()
        ),
        Err(HubError::StaleRequest)
    ));
    assert!(
        !core
            .hub_snapshot()
            .unwrap()
            .wp_account
            .unwrap()
            .vault_write_enabled
    );
    grant(&core, &lease, true);
    list(&core, &lease);
    let update = core
        .hub_begin(
            HubAction::WpVaultUpdate,
            save_input(&lease, "1", Some("record:0")),
            false,
        )
        .unwrap();
    let revoke = core
        .hub_begin(
            HubAction::WpVaultAccess,
            input(&lease, json!({"write_enabled":false})),
            false,
        )
        .unwrap();
    assert!(
        !core
            .hub_snapshot()
            .unwrap()
            .wp_account
            .unwrap()
            .vault_write_enabled
    );
    assert!(matches!(
        core.hub_finish(
            update.request_id,
            200,
            Some("application/json".into()),
            save_response("1")
        ),
        Err(HubError::StaleRequest)
    ));
    core.hub_abandon(revoke.request_id).unwrap();
    assert!(
        !core
            .hub_snapshot()
            .unwrap()
            .wp_account
            .unwrap()
            .vault_write_enabled
    );
    assert!(matches!(
        core.hub_begin(
            HubAction::WpVaultUpdate,
            save_input(&lease, "1", Some("record:0")),
            false
        ),
        Err(HubError::AccessDenied)
    ));
}

#[test]
fn explicit_save_if_match_exact_ack_replay_and_source_conflict_preserve_owner() {
    let (_dir, core) = core();
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    grant(&core, &lease, true);
    list(&core, &lease);
    let update = core
        .hub_begin(
            HubAction::WpVaultUpdate,
            save_input(&lease, "1", Some("record:0")),
            false,
        )
        .unwrap();
    assert_eq!(update.if_match, Some("a".repeat(64)));
    assert_eq!(update.method, "POST");
    assert!(update.url.ends_with("/vault/update"));
    assert!(!String::from_utf8(update.body).unwrap().contains("lease"));
    let saved = core
        .hub_finish(
            update.request_id,
            200,
            Some("application/json".into()),
            save_response("1"),
        )
        .unwrap()
        .vault_saved
        .unwrap();
    assert_eq!(saved.operation_id, "1".repeat(32));
    assert_eq!(saved.id, "record:0");
    assert!(saved.applied);
    assert!(matches!(
        core.hub_begin(
            HubAction::WpVaultItem,
            input(&lease, json!({"id":"record:0","offset":0})),
            false
        ),
        Err(HubError::StaleRequest)
    ));
    let retry = core
        .hub_begin(
            HubAction::WpVaultUpdate,
            save_input(&lease, "1", Some("record:0")),
            false,
        )
        .unwrap();
    core.hub_finish(
        retry.request_id,
        200,
        Some("application/json".into()),
        save_response("1"),
    )
    .unwrap();
    list(&core, &lease);
    let update = core
        .hub_begin(
            HubAction::WpVaultUpdate,
            save_input(&lease, "2", Some("record:0")),
            false,
        )
        .unwrap();
    assert!(matches!(
        core.hub_finish(
            update.request_id,
            409,
            Some("application/json".into()),
            br#"{"code":"vault_changed"}"#.to_vec()
        ),
        Err(HubError::StaleRequest)
    ));
    let account = core.hub_snapshot().unwrap().wp_account.unwrap();
    assert_eq!(account.username.as_deref(), Some("first"));
    assert!(account.vault_write_enabled);
    assert!(matches!(
        core.hub_begin(
            HubAction::WpVaultUpdate,
            save_input(&lease, "2", Some("record:0")),
            false
        ),
        Err(HubError::StaleRequest)
    ));
}

#[test]
fn server_write_denial_revokes_grant_while_closed_lease_and_bad_ack_do_not_save() {
    let (_dir, core) = core();
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    grant(&core, &lease, true);
    list(&core, &lease);
    let update = core
        .hub_begin(
            HubAction::WpVaultUpdate,
            save_input(&lease, "1", Some("record:0")),
            false,
        )
        .unwrap();
    assert!(matches!(
        core.hub_finish(
            update.request_id,
            403,
            Some("application/json".into()),
            br#"{"code":"readonly"}"#.to_vec()
        ),
        Err(HubError::AccessDenied)
    ));
    let account = core.hub_snapshot().unwrap().wp_account.unwrap();
    assert!(!account.vault_write_enabled);
    assert_eq!(account.username.as_deref(), Some("first"));
    grant(&core, &lease, true);
    let update = core
        .hub_begin(
            HubAction::WpVaultUpdate,
            save_input(&lease, "2", Some("record:0")),
            false,
        )
        .unwrap();
    assert!(matches!(
        core.hub_finish(
            update.request_id,
            200,
            Some("application/json".into()),
            save_response("3")
        ),
        Err(HubError::InvalidResponse)
    ));
    let update = core
        .hub_begin(
            HubAction::WpVaultUpdate,
            save_input(&lease, "2", Some("record:0")),
            false,
        )
        .unwrap();
    core.protection_end(lease).unwrap();
    assert!(matches!(
        core.hub_finish(
            update.request_id,
            200,
            Some("application/json".into()),
            save_response("2")
        ),
        Err(HubError::AccessDenied)
    ));
}

fn directory_response() -> Vec<u8> {
    serde_json::to_vec(&json!({"schema_version":1,"revision":"a".repeat(64),"folders":[{"key":"folder:0","source_id":"source-folder","name":"Real named folder 日本語","color":"#aabbcc","filterable":true}],"total":1,"offset":0,"previous_cursor":null,"next_cursor":null})).unwrap()
}

#[test]
fn folder_directory_and_item_names_require_exact_lease_and_fence_old_ids_on_refresh() {
    let (_dir, core) = core();
    assert!(matches!(
        core.hub_begin(HubAction::WpVaultFolders, input("forged", json!({})), false),
        Err(HubError::AccessDenied)
    ));
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    list(&core, &lease);
    let request = core
        .hub_begin(HubAction::WpVaultFolders, input(&lease, json!({})), false)
        .unwrap();
    assert!(request.url.ends_with("/vault/folders&limit=20"));
    let folders = core
        .hub_finish(
            request.request_id,
            200,
            Some("application/json".into()),
            directory_response(),
        )
        .unwrap()
        .vault_folders
        .unwrap();
    assert_eq!(folders.folders[0].name, "Real named folder 日本語");
    assert_eq!(folders.id, None);
    assert!(matches!(
        core.hub_begin(
            HubAction::WpVaultItem,
            input(&lease, json!({"id":"record:0","offset":0})),
            false
        ),
        Err(HubError::InvalidInput)
    ));
    let request = core
        .hub_begin(
            HubAction::WpVaultList,
            input(&lease, json!({"folder":"folder:0"})),
            false,
        )
        .unwrap();
    assert!(
        request
            .url
            .contains("folder=folder%3A0&status=active&revision=")
    );
    let mut value: Value = serde_json::from_slice(&page()).unwrap();
    value["folder"] = json!("folder:0");
    core.hub_finish(
        request.request_id,
        200,
        Some("application/json".into()),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    let request = core
        .hub_begin(
            HubAction::WpVaultItemFolders,
            input(&lease, json!({"id":"record:0"})),
            false,
        )
        .unwrap();
    assert!(request.url.contains("/item-folders&limit=20&revision="));
    core.protection_end(lease.clone()).unwrap();
    let mut response: Value = serde_json::from_slice(&directory_response()).unwrap();
    response["id"] = json!("record:0");
    response["unfiled"] = json!(false);
    assert!(matches!(
        core.hub_finish(
            request.request_id,
            200,
            Some("application/json".into()),
            serde_json::to_vec(&response).unwrap()
        ),
        Err(HubError::AccessDenied)
    ));
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    let request = core
        .hub_begin(
            HubAction::WpVaultItemFolders,
            input(&lease, json!({"id":"record:0"})),
            false,
        )
        .unwrap();
    let named = core
        .hub_finish(
            request.request_id,
            200,
            Some("application/json".into()),
            serde_json::to_vec(&response).unwrap(),
        )
        .unwrap()
        .vault_folders
        .unwrap();
    assert_eq!(named.id.as_deref(), Some("record:0"));
    assert_eq!(named.folders[0].name, "Real named folder 日本語");
    assert!(
        core.hub_begin(
            HubAction::WpVaultItem,
            input(&lease, json!({"id":"record:0","offset":0})),
            false
        )
        .is_ok()
    );
}
