use base64::{Engine, engine::general_purpose::STANDARD};
use loft_ffi::{AppCore, HubAction, HubError, ProtectionScope};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn login(core: &AppCore, name: &str, expires: u64) {
    let input = json!({"base_url":"https://offline.example/site","token":"synthetic-offline-issuer","username":name,"password":"fixture-only-password"});
    let request = core
        .hub_begin(HubAction::WpSignIn, Some(input.to_string()), false)
        .unwrap();
    core.hub_finish(request.request_id,200,Some("application/json".into()),serde_json::to_vec(&json!({"success":true,"access_token":format!("fixture-session-{name}"),"expires_at":expires,"issuer_id":"45","user":{"uid":"123","username":name}})).unwrap()).unwrap();
}
fn fixture() -> (tempfile::TempDir, Arc<AppCore>, String) {
    let dir = tempfile::tempdir().unwrap();
    let core = AppCore::open_persistent(
        dir.path().join("offline.db").to_str().unwrap().into(),
        vec![81; 32],
        true,
    )
    .unwrap();
    login(&core, "owner", now() + 3600);
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    (dir, core, lease)
}
fn source() -> Vec<u8> {
    format!(r##"{{"items":[{{"id":"original-one","label":"Unicode fixture 文","password":"synthetic-secret-only","notes":"{}","totp":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","folder_ids":["work"],"unknown":{{"empty":{{}},"integer":123456789012345678901234567890}}}},{{"id":"original-archived","label":"Archived","is_archived":true,"folder_id":"work"}},{{"id":"unfiled","label":"Unfiled"}}],"folders":[{{"id":"work","name":"实际文件夹","color":"#aabbcc","unknown":{{}}}}],"future_root":{{"keep":true}}}}"##,"文".repeat(15000)).into_bytes()
}
fn try_sync(
    core: &AppCore,
    lease: &str,
    raw: &[u8],
    revision: &str,
) -> Result<loft_ffi::HubReceipt, HubError> {
    let mut request = core.hub_begin(
        HubAction::WpVaultSync,
        Some(json!({"lease":lease}).to_string()),
        false,
    )?;
    let response =
        serde_json::to_vec(&json!({"revision":revision,"session_expires_at":now()+3600})).unwrap();
    let mut receipt = core.hub_finish(
        request.request_id,
        200,
        Some("application/json".into()),
        response,
    )?;
    loop {
        request = receipt.next_request.unwrap();
        let offset = request
            .url
            .split("offset=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        let limit = request
            .url
            .split("limit=")
            .nth(1)
            .unwrap()
            .parse::<usize>()
            .unwrap();
        let end = (offset + limit).min(raw.len());
        let response = json!({"revision":revision,"offset":offset,"total_bytes":raw.len(),"data":STANDARD.encode(&raw[offset..end]),"next_offset":(end<raw.len()).then_some(end),"session_expires_at":now()+3600});
        receipt = core.hub_finish(
            request.request_id,
            200,
            Some("application/json".into()),
            serde_json::to_vec(&response).unwrap(),
        )?;
        if receipt.next_request.is_none() {
            return Ok(receipt);
        }
    }
}
fn sync(core: &AppCore, lease: &str, raw: &[u8], revision: &str) -> loft_ffi::HubReceipt {
    try_sync(core, lease, raw, revision).unwrap()
}
fn local(core: &AppCore, lease: &str, input: Value) -> loft_ffi::HubReceipt {
    core.wp_vault_local(lease.into(), input.to_string())
        .unwrap()
}
#[test]
fn complete_snapshot_is_encrypted_durable_and_preserves_every_record_field() {
    let (dir, core, lease) = fixture();
    let raw = source();
    let revision = "a".repeat(64);
    let result = sync(&core, &lease, &raw, &revision);
    let status = result.vault_cache.unwrap();
    assert!(status.available);
    assert_eq!(status.record_count, 3);
    let active = local(
        &core,
        &lease,
        json!({"action":"list","folder":"all","status":"active"}),
    )
    .vault_page
    .unwrap();
    assert_eq!(active.total, 2);
    assert!(active.items.iter().all(|r| !r.archived));
    let archived = local(
        &core,
        &lease,
        json!({"action":"list","folder":"all","status":"archived"}),
    )
    .vault_page
    .unwrap();
    assert_eq!(archived.total, 1);
    let folders = local(&core, &lease, json!({"action":"folders"}))
        .vault_folders
        .unwrap();
    assert_eq!(folders.folders[0].name, "实际文件夹");
    let filed = local(&core, &lease, json!({"action":"list","folder":"folder:0"}))
        .vault_page
        .unwrap();
    assert_eq!(filed.total, 1);
    let unfiled = local(&core, &lease, json!({"action":"list","folder":"unfiled"}))
        .vault_page
        .unwrap();
    assert_eq!(unfiled.total, 1);
    let mut bytes = Vec::new();
    let mut offset = 0;
    loop {
        let chunk = local(
            &core,
            &lease,
            json!({"action":"item","id":"record:0","revision":revision,"offset":offset}),
        )
        .vault_chunk
        .unwrap();
        bytes.extend_from_slice(&chunk.data);
        if let Some(next) = chunk.next_offset {
            offset = next;
        } else {
            break;
        }
    }
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["notes"].as_str().unwrap().chars().count(), 15000);
    assert!(
        String::from_utf8(bytes)
            .unwrap()
            .contains("123456789012345678901234567890")
    );
    let metadata = local(&core, &lease, json!({"action":"metadata"}))
        .vault_chunk
        .unwrap();
    let value: Value = serde_json::from_slice(&metadata.data).unwrap();
    assert_eq!(value["future_root"]["keep"], true);
    assert!(value.get("items").is_none());
    let totp = local(
        &core,
        &lease,
        json!({"action":"totp","id":"record:0","revision":revision,"unix_seconds":59}),
    )
    .vault_totp
    .unwrap();
    assert_eq!(totp.code, b"287082");
    let small=local(&core,&lease,json!({"action":"totp","id":"record:0","revision":revision,"unix_seconds":59,"specification":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"})).vault_totp.unwrap();
    assert_eq!(small.code, b"287082");
    drop(core);
    let path = dir.path().join("offline.db");
    let disk = std::fs::read(&path).unwrap();
    assert!(
        !disk
            .windows(b"synthetic-secret-only".len())
            .any(|window| window == b"synthetic-secret-only")
    );
    let core =
        AppCore::open_persistent(path.to_str().unwrap().into(), vec![81; 32], false).unwrap();
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    assert_eq!(
        local(&core, &lease, json!({"action":"status"}))
            .vault_cache
            .unwrap()
            .record_count,
        3
    );
}
#[test]
fn interrupted_and_malformed_replacement_leave_old_complete_cache_atomic() {
    let (_dir, core, lease) = fixture();
    let raw = source();
    sync(&core, &lease, &raw, &"a".repeat(64));
    let request = core
        .hub_begin(
            HubAction::WpVaultSync,
            Some(json!({"lease":lease}).to_string()),
            false,
        )
        .unwrap();
    let next = core
        .hub_finish(
            request.request_id,
            200,
            Some("application/json".into()),
            serde_json::to_vec(&json!({"revision":"b".repeat(64)})).unwrap(),
        )
        .unwrap()
        .next_request
        .unwrap();
    core.hub_abandon(next.request_id).unwrap();
    assert_eq!(
        local(&core, &lease, json!({"action":"status"}))
            .vault_cache
            .unwrap()
            .revision,
        Some("a".repeat(64))
    );
    let invalid = br#"{"items":[{"label":"unfinished"}],"folders":null}"#;
    let result = try_sync(&core, &lease, invalid, &"b".repeat(64));
    assert!(result.is_err());
    assert_eq!(
        local(&core, &lease, json!({"action":"status"}))
            .vault_cache
            .unwrap()
            .revision,
        Some("a".repeat(64))
    );
}
#[test]
fn page_lease_logout_known_revocation_and_new_bearer_fence_offline_secrets() {
    let (_dir, core, lease) = fixture();
    sync(&core, &lease, &source(), &"a".repeat(64));
    core.protection_end(lease.clone()).unwrap();
    assert!(matches!(
        core.wp_vault_local(lease, json!({"action":"list"}).to_string()),
        Err(HubError::AccessDenied)
    ));
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    let logout = core.hub_begin(HubAction::WpLogout, None, false).unwrap();
    core.hub_abandon(logout.request_id).unwrap();
    assert!(matches!(
        core.wp_vault_local(lease.clone(), json!({"action":"status"}).to_string()),
        Err(HubError::NotSignedIn)
    ));
    login(&core, "other", now() + 3600);
    assert!(
        !local(&core, &lease, json!({"action":"status"}))
            .vault_cache
            .unwrap()
            .available
    );
}

fn change_profile(path: &std::path::Path, change: impl FnOnce(&mut Value)) {
    use loft_core::{LocalConfigStore, PrivateRecord};
    let mut store = loft_storage::SqlCipherStore::open(path, &[81; 32], false).unwrap();
    let data = store
        .load_private(PrivateRecord::WordPress)
        .unwrap()
        .unwrap();
    let mut profile: Value = serde_json::from_slice(&data).unwrap();
    change(&mut profile);
    store
        .commit_private(
            PrivateRecord::WordPress,
            Some(&serde_json::to_vec(&profile).unwrap()),
        )
        .unwrap();
}
#[test]
fn natural_expiry_reopens_encrypted_cache_but_server_revocation_clears_it_durably() {
    let (dir, core, lease) = fixture();
    sync(&core, &lease, &source(), &"a".repeat(64));
    drop(core);
    let path = dir.path().join("offline.db");
    change_profile(&path, |profile| {
        profile["session"]["expires_at"] = json!(now() - 1)
    });
    let core =
        AppCore::open_persistent(path.to_str().unwrap().into(), vec![81; 32], false).unwrap();
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    let status = local(&core, &lease, json!({"action":"status"}))
        .vault_cache
        .unwrap();
    assert!(status.available && status.offline);
    assert_eq!(
        local(&core, &lease, json!({"action":"list"}))
            .vault_page
            .unwrap()
            .total,
        2
    );
    assert!(matches!(
        core.hub_begin(
            HubAction::WpVaultSync,
            Some(json!({"lease":lease}).to_string()),
            false
        ),
        Err(HubError::NotSignedIn)
    ));
    login(&core, "owner", now() + 3600);
    let request = core
        .hub_begin(
            HubAction::WpVaultList,
            Some(json!({"lease":lease,"folder":"all"}).to_string()),
            false,
        )
        .unwrap();
    assert!(matches!(
        core.hub_finish(
            request.request_id,
            401,
            Some("application/json".into()),
            b"{}".to_vec()
        ),
        Err(HubError::SessionExpired)
    ));
    drop(core);
    let core =
        AppCore::open_persistent(path.to_str().unwrap().into(), vec![81; 32], false).unwrap();
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    assert!(matches!(
        core.wp_vault_local(lease, json!({"action":"status"}).to_string()),
        Err(HubError::NotSignedIn)
    ));
}
#[test]
fn old_session_profiles_migrate_without_forcing_login_and_corrupted_owner_fails_closed() {
    let (dir, core, _lease) = fixture();
    drop(core);
    let path = dir.path().join("offline.db");
    change_profile(&path, |profile| {
        profile.as_object_mut().unwrap().remove("owner");
    });
    let core =
        AppCore::open_persistent(path.to_str().unwrap().into(), vec![81; 32], false).unwrap();
    let lease = core
        .protection_begin(ProtectionScope::Vault, now())
        .unwrap()
        .challenge;
    assert!(
        !local(&core, &lease, json!({"action":"status"}))
            .vault_cache
            .unwrap()
            .offline
    );
    login(&core, "owner", now() + 3600);
    drop(core);
    change_profile(&path, |profile| {
        profile["owner"]["user_id"] = json!("another-owner")
    });
    assert!(matches!(
        AppCore::open_persistent(path.to_str().unwrap().into(), vec![81; 32], false),
        Err(loft_ffi::CoreError::StorageRecoveryRequired)
    ));
}
#[test]
fn invalid_snapshot_grammar_and_replayed_offsets_never_replace_complete_data() {
    let (_dir, core, lease) = fixture();
    sync(&core, &lease, &source(), &"a".repeat(64));
    for source in [
        br#"{"items":[],"folders":[],}"#.as_slice(),
        br#"{"items":[{},],"folders":[]}"#,
        br#"{"items":[],"folders":[{},]}"#,
    ] {
        assert!(try_sync(&core, &lease, source, &"b".repeat(64)).is_err());
        let cache = local(&core, &lease, json!({"action":"status"}))
            .vault_cache
            .unwrap();
        assert_eq!(cache.revision, Some("a".repeat(64)));
        assert!(!cache.syncing);
    }
    for input in [
        json!({"action":"list","offset":20}),
        json!({"action":"item","id":"record:00"}),
        json!({"action":"folders","id":"record:-1"}),
        json!({"action":"list","folder":"folder:00"}),
    ] {
        assert!(
            core.wp_vault_local(lease.clone(), input.to_string())
                .is_err()
        );
    }
}

#[test]
fn legacy_object_collections_and_deep_unknown_fields_remain_readable() {
    let (_dir, core, lease) = fixture();
    let deep = format!("{}0{}", "[".repeat(200), "]".repeat(200));
    let raw = format!(
        r#"{{"items":{{"uuid-one":{{"username":"Legacy title","folder_ids":[17],"unknown":{deep}}}}},"folders":{{"row":{{"id":17,"label":"Legacy folder"}}}},"empty":{{}}}}"#
    );
    sync(&core, &lease, raw.as_bytes(), &"a".repeat(64));
    let list = local(&core, &lease, json!({"action":"list","folder":"folder:0"}))
        .vault_page
        .unwrap();
    assert_eq!(list.total, 1);
    assert_eq!(list.items[0].title, "Legacy title");
    let folder = local(&core, &lease, json!({"action":"folders"}))
        .vault_folders
        .unwrap();
    assert_eq!(folder.folders[0].source_id.as_deref(), Some("17"));
    assert_eq!(folder.folders[0].name, "Legacy folder");
    let item = local(&core, &lease, json!({"action":"item","id":"record:0"}))
        .vault_chunk
        .unwrap();
    assert!(String::from_utf8(item.data).unwrap().contains(&deep));
    let metadata = local(&core, &lease, json!({"action":"metadata"}))
        .vault_chunk
        .unwrap();
    assert!(
        String::from_utf8(metadata.data)
            .unwrap()
            .contains("\"folders\":{\"row\"")
    );
    let ambiguous = br#"{"items":[{"password":"first","password":"second"}],"folders":[]}"#;
    assert!(try_sync(&core, &lease, ambiguous, &"b".repeat(64)).is_err());
    assert_eq!(
        local(&core, &lease, json!({"action":"status"}))
            .vault_cache
            .unwrap()
            .revision,
        Some("a".repeat(64))
    );
}
