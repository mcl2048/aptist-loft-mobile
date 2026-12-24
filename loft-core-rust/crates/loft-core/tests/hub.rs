use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use loft_core::{CoreState, HubAction, HubError};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://hub.example";
const ISSUER: &str = "https://portal.example/api/idp";

fn discovery() -> Vec<u8> {
    json!({"version": 1, "product": "loft", "authMode": "portal_bff",
        "issuer": ISSUER, "modules": ["mail"]})
    .to_string()
    .into_bytes()
}

fn json_reply(
    core: &mut CoreState,
    request_id: u64,
    status: u32,
    body: Value,
) -> Result<loft_core::HubReceipt, HubError> {
    core.hub_finish(
        request_id,
        status,
        Some("application/json; charset=utf-8"),
        body.to_string().into_bytes(),
    )
}

fn incoming(id: &str, minute: u32) -> Value {
    json!({"id":id.repeat(64),"from":"sender@example.test","to":"member@example.test","subject":"Subject",
        "receivedAt":format!("2026-11-26T12:{minute:02}:00.000Z"),"read":false,"folder":"inbox","attachmentCount":0,"size":120})
}

#[test]
fn cancelled_navigation_revokes_the_previous_detail_body_admission() {
    let mut core = CoreState::new();
    sign_in_for_mail(&mut core);
    let id = "a".repeat(64);
    let request = core
        .hub_begin(HubAction::MailMessage, Some(id.clone()), false)
        .unwrap();
    let mut row = incoming("a", 10);
    row["text"] = json!("preview");
    row["truncated"] = json!(true);
    row["attachments"] = json!([]);
    json_reply(&mut core, request.request_id, 200, json!({"message":row})).unwrap();
    let request = core.hub_begin(HubAction::MailInbox, None, false).unwrap();
    core.hub_abandon(request.request_id);
    assert_eq!(
        core.hub_begin(HubAction::MailBody, Some(id), false).err(),
        Some(HubError::InvalidInput)
    );
}

#[test]
fn identical_body_refetch_rejects_late_reads_and_cleanup() {
    let mut core = CoreState::new();
    sign_in_for_mail(&mut core);
    let id = "a".repeat(64);
    let request = core
        .hub_begin(HubAction::MailMessage, Some(id.clone()), false)
        .unwrap();
    let mut row = incoming("a", 10);
    row["text"] = json!("preview");
    row["truncated"] = json!(true);
    row["attachments"] = json!([]);
    json_reply(&mut core, request.request_id, 200, json!({"message":row})).unwrap();
    let fetch = |core: &mut CoreState| {
        let request = core
            .hub_begin(HubAction::MailBody, Some(id.clone()), false)
            .unwrap();
        let response =
            json!({"schemaVersion":1,"messageId":id,"text":"same","html":null,"truncated":false});
        json_reply(core, request.request_id, 200, response)
            .unwrap()
            .mail_body
            .unwrap()
    };
    let previous = fetch(&mut core);
    let current = fetch(&mut core);
    assert_eq!(previous.revision, current.revision);
    assert_eq!(current.revision, format!("{:x}", Sha256::digest(b"same")));
    assert!(previous.instance_id > 0 && current.instance_id > previous.instance_id);
    for stale in [0, previous.instance_id] {
        assert_eq!(
            core.clear_mail_body(&id, &previous.revision, stale),
            Err(HubError::StaleRequest)
        );
        assert_eq!(
            core.mail_body_chunk(&id, &previous.revision, 0, stale)
                .err(),
            Some(HubError::StaleRequest)
        );
    }
    let read =
        |core: &mut CoreState| core.mail_body_chunk(&id, &current.revision, 0, current.instance_id);
    let chunk = read(&mut core).unwrap();
    assert_eq!(chunk.data, b"same");
    assert_eq!(chunk.instance_id, current.instance_id);
    let refresh = core.hub_begin(HubAction::Session, None, false).unwrap();
    assert_eq!(
        json_reply(
            &mut core,
            refresh.request_id,
            401,
            json!({"error":"session_expired"})
        )
        .err(),
        Some(HubError::SessionExpired)
    );
    assert_eq!(read(&mut core).err(), Some(HubError::StaleRequest));
    assert_eq!(
        core.clear_mail_body(&id, &current.revision, current.instance_id),
        Err(HubError::StaleRequest)
    );
}

#[test]
fn complete_body_is_detail_scoped_bounded_chunked_and_revocable() {
    let mut core = CoreState::new();
    sign_in_for_mail(&mut core);
    let id = "a".repeat(64);
    let body = |core: &mut CoreState| core.hub_begin(HubAction::MailBody, Some(id.clone()), false);
    assert_eq!(body(&mut core).err(), Some(HubError::InvalidInput));
    let request = core
        .hub_begin(HubAction::MailMessage, Some(id.clone()), false)
        .unwrap();
    let mut row = incoming("a", 10);
    row["text"] = json!("preview");
    row["truncated"] = json!(true);
    row["attachments"] = json!([]);
    json_reply(&mut core, request.request_id, 200, json!({"message":row})).unwrap();
    let request = body(&mut core).unwrap();
    assert!(request.url.ends_with(&format!("/{id}/body")));
    assert_eq!(request.max_response_bytes, 5 * 1024 * 1024);
    let html = "<table><tr><td>甲🚀</td></tr></table>".repeat(2200);
    let response =
        json!({"schemaVersion":1,"messageId":id,"text":"test","html":html,"truncated":false});
    let descriptor = json_reply(&mut core, request.request_id, 200, response.clone())
        .unwrap()
        .mail_body
        .unwrap();
    assert_eq!(descriptor.kind, loft_core::MailBodyKind::Html);
    assert!(!descriptor.source_truncated);
    let mut data = Vec::new();
    let mut offset = Some(0);
    while let Some(start) = offset {
        let chunk = core
            .mail_body_chunk(&id, &descriptor.revision, start, descriptor.instance_id)
            .unwrap();
        assert_eq!(chunk.instance_id, descriptor.instance_id);
        assert!(chunk.data.len() <= 32768);
        data.extend(chunk.data);
        offset = chunk.next_offset;
    }
    assert_eq!(data, html.as_bytes());
    assert_eq!(
        core.mail_body_chunk(
            &id,
            &descriptor.revision,
            descriptor.total_bytes,
            descriptor.instance_id
        )
        .err(),
        Some(HubError::InvalidInput)
    );
    assert_eq!(
        core.clear_mail_body(&id, "old", descriptor.instance_id),
        Err(HubError::StaleRequest)
    );
    core.mail_body_chunk(&id, &descriptor.revision, 0, descriptor.instance_id)
        .unwrap();
    core.clear_mail_body(&id, &descriptor.revision, descriptor.instance_id)
        .unwrap();
    assert_eq!(
        core.mail_body_chunk(&id, &descriptor.revision, 0, descriptor.instance_id)
            .err(),
        Some(HubError::StaleRequest)
    );
    for (field, value, expected) in [
        (
            "messageId",
            json!("b".repeat(64)),
            HubError::InvalidResponse,
        ),
        ("truncated", json!(true), HubError::InvalidResponse),
        (
            "text",
            json!("z".repeat(2 * 1024 * 1024)),
            HubError::TooLarge,
        ),
    ] {
        let request = body(&mut core).unwrap();
        let mut invalid = response.clone();
        invalid[field] = value;
        assert_eq!(
            json_reply(&mut core, request.request_id, 200, invalid).err(),
            Some(expected)
        );
    }
    let request = body(&mut core).unwrap();
    core.hub_abandon(request.request_id);
    assert_eq!(
        json_reply(&mut core, request.request_id, 200, response.clone()).err(),
        Some(HubError::StaleRequest)
    );
    let request = body(&mut core).unwrap();
    let next = json_reply(&mut core, request.request_id, 200, response)
        .unwrap()
        .mail_body
        .unwrap();
    assert!(next.instance_id > descriptor.instance_id);
    core.hub_begin(HubAction::Logout, None, false).unwrap();
    assert_eq!(
        core.mail_body_chunk(&id, &next.revision, 0, next.instance_id)
            .err(),
        Some(HubError::StaleRequest)
    );
}

#[test]
fn revoked_mail_grant_withdraws_discoveries_and_rejects_previous_revision() {
    let mut core = CoreState::new();
    sign_in_for_mail(&mut core);
    for rows in [vec![], vec![incoming("b", 10)]] {
        let request = core.hub_begin(HubAction::MailInbox, None, false).unwrap();
        json_reply(&mut core, request.request_id, 200, json!({"messages":rows})).unwrap();
    }
    let indicator = core.hub_snapshot().message_indicators.remove(0);
    let request = core.hub_begin(HubAction::MailInbox, None, false).unwrap();
    assert_eq!(
        json_reply(
            &mut core,
            request.request_id,
            403,
            json!({"error":"mail_consent_required"})
        )
        .err(),
        Some(HubError::MailConsentRequired)
    );
    assert!(core.hub_snapshot().message_indicators.is_empty());
    assert_eq!(
        core.acknowledge_messages("mail", indicator.revision).err(),
        Some(HubError::StaleRequest)
    );
}

#[test]
fn inbox_indications_ignore_baseline_replays_history_and_stale_acks() {
    let mut core = CoreState::new();
    sign_in_for_mail(&mut core);
    let cursor = URL_SAFE_NO_PAD.encode([5; 32]);
    let mut observe = |page, rows: Vec<Value>| {
        let request = core.hub_begin(HubAction::MailInbox, page, false).unwrap();
        json_reply(
            &mut core,
            request.request_id,
            200,
            json!({"messages":rows,"cursor":cursor}),
        )
        .unwrap()
        .snapshot
        .message_indicators
    };
    assert!(observe(None, vec![incoming("a", 5)]).is_empty());
    assert!(observe(Some(cursor.clone()), vec![incoming("b", 55)]).is_empty());
    assert!(observe(None, vec![incoming("a", 5), incoming("c", 2)]).is_empty());
    let first = observe(None, vec![incoming("d", 8)]).remove(0);
    assert_eq!((first.pending_count, first.new_count), (1, 1));
    assert_eq!(observe(None, vec![incoming("d", 8)])[0].new_count, 0);
    let next = observe(None, vec![incoming("e", 9)]).remove(0);
    assert_eq!(next.pending_count, 2);
    assert_eq!(
        core.acknowledge_messages("mail", first.revision).err(),
        Some(HubError::StaleRequest)
    );
    assert!(
        core.acknowledge_messages("mail", next.revision)
            .unwrap()
            .message_indicators
            .is_empty()
    );
}

fn prepare(core: &mut CoreState) {
    core.stage_server(ORIGIN.into()).unwrap();
    let request = core.hub_begin(HubAction::Discover, None, false).unwrap();
    assert_eq!(request.url, format!("{ORIGIN}/.well-known/loft-app"));
    assert_eq!(request.method, "GET");
    assert!(request.bearer.is_none() && request.body.is_empty());
    finish_discovery(core, request.request_id);
}

fn finish_discovery(core: &mut CoreState, id: u64) {
    let receipt = core
        .hub_finish(id, 200, Some("application/json"), discovery())
        .unwrap();
    if let Some(next) = receipt.next_request {
        assert_eq!(next.requested_capabilities.as_deref(), Some("notes-sync/1"));
        core.hub_finish(next.request_id, 200, Some("application/json"), discovery())
            .unwrap();
    }
}

fn start(core: &mut CoreState, mail_read: bool) -> Value {
    let had_session = core.hub_snapshot().session.is_some();
    let request = core.hub_begin(HubAction::SignIn, None, mail_read).unwrap();
    assert_eq!(request.url, format!("{ORIGIN}/v1/auth/portal/transactions"));
    assert_eq!(request.method, "POST");
    assert!(request.bearer.is_none());
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body["mailRead"], mail_read);
    let url = format!("{ISSUER}/authorize?response_type=code&state=fixture");
    let receipt = json_reply(
        core,
        request.request_id,
        201,
        json!({
            "transactionId": URL_SAFE_NO_PAD.encode([1; 32]),
            "authorizationUrl": url,
            "expiresAt": 1_800_000_120u64,
            "expiresIn": 120
        }),
    )
    .unwrap();
    assert_eq!(receipt.browser_url.as_deref(), Some(url.as_str()));
    assert!(receipt.snapshot.transaction_pending);
    assert_eq!(receipt.snapshot.session.is_some(), had_session);
    body
}

fn completion(mail_read: bool, issuer: &str, expires_in: u32) -> Value {
    json!({
        "status": "complete", "sessionToken": URL_SAFE_NO_PAD.encode([2; 32]),
        "issuer": issuer, "subject": "person-fixture", "email": "member@example.test",
        "mailRead": mail_read, "expiresAt": 1_800_000_100u64, "expiresIn": expires_in
    })
}

#[test]
fn explicit_login_uses_independent_proof_and_redacted_receipts() {
    let mut core = CoreState::new();
    assert_eq!(
        core.hub_begin(HubAction::Discover, None, false).err(),
        Some(HubError::NoServer)
    );
    prepare(&mut core);
    let sign_in = start(&mut core, true);
    let first = core.hub_begin(HubAction::Complete, None, false).unwrap();
    assert!(first.url.ends_with("/complete") && first.bearer.is_none());
    let proof: Value = serde_json::from_slice(&first.body).unwrap();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(proof["proof"].as_str().unwrap()));
    assert_eq!(sign_in["proofChallenge"], challenge);
    let receipt = json_reply(
        &mut core,
        first.request_id,
        202,
        json!({"status": "pending"}),
    )
    .unwrap();
    assert!(receipt.snapshot.transaction_pending && receipt.snapshot.session.is_none());
    let second = core.hub_begin(HubAction::Complete, None, false).unwrap();
    assert_eq!(first.body, second.body);
    let receipt = json_reply(
        &mut core,
        second.request_id,
        200,
        completion(true, ISSUER, 95),
    )
    .unwrap();
    assert!(!receipt.snapshot.transaction_pending && receipt.browser_url.is_none());
    let session = receipt.snapshot.session.unwrap();
    assert_eq!(session.subject, "person-fixture");
    assert_eq!(session.email.as_deref(), Some("member@example.test"));
    assert!(session.mail_access && session.expires_in_seconds <= 95);
    assert!(!format!("{:?}", core.hub_snapshot()).contains(&URL_SAFE_NO_PAD.encode([2; 32])));
}

#[test]
fn candidate_changes_invalidate_receipts_even_after_returning_to_old_origin() {
    let mut core = CoreState::new();
    prepare(&mut core);
    let discover = core.hub_begin(HubAction::Discover, None, false).unwrap();
    core.stage_server("different.example".into()).unwrap();
    core.stage_server(ORIGIN.into()).unwrap();
    let fresh = core.hub_begin(HubAction::Discover, None, false).unwrap();
    assert_ne!(fresh.request_id, discover.request_id);
    assert_ne!(fresh.generation, discover.generation);
    assert_eq!(
        core.hub_finish(
            discover.request_id,
            200,
            Some("application/json"),
            discovery()
        )
        .err(),
        Some(HubError::StaleRequest)
    );
    assert!(core.hub_snapshot().issuer.is_none());
    finish_discovery(&mut core, fresh.request_id);
    assert_eq!(core.hub_snapshot().issuer.as_deref(), Some(ISSUER));
}

#[test]
fn mail_scope_is_explicit_and_a_late_mail_result_cannot_survive_logout() {
    let mut core = CoreState::new();
    prepare(&mut core);
    start(&mut core, false);
    let complete = core.hub_begin(HubAction::Complete, None, false).unwrap();
    json_reply(
        &mut core,
        complete.request_id,
        200,
        completion(false, ISSUER, 100),
    )
    .unwrap();
    assert_eq!(
        core.hub_begin(HubAction::MailInbox, None, false).err(),
        Some(HubError::MailConsentRequired)
    );

    start(&mut core, true);
    let complete = core.hub_begin(HubAction::Complete, None, false).unwrap();
    json_reply(
        &mut core,
        complete.request_id,
        200,
        completion(true, ISSUER, 100),
    )
    .unwrap();
    let mail = core.hub_begin(HubAction::MailInbox, None, false).unwrap();
    assert!(mail.url.ends_with("/v1/mail/messages?folder=inbox"));
    assert!(mail.bearer.is_some());
    let logout = core.hub_begin(HubAction::Logout, None, false).unwrap();
    assert_eq!(logout.bearer.as_deref(), mail.bearer.as_deref());
    assert!(core.hub_snapshot().session.is_none());
    assert_eq!(
        json_reply(&mut core, mail.request_id, 200, json!({"messages": []})).err(),
        Some(HubError::StaleRequest)
    );
    core.hub_finish(logout.request_id, 204, None, vec![])
        .unwrap();
    assert_eq!(
        core.hub_begin(HubAction::MailInbox, None, false).err(),
        Some(HubError::NotSignedIn)
    );
}

fn sign_in_for_mail(core: &mut CoreState) {
    prepare(core);
    start(core, true);
    let request = core.hub_begin(HubAction::Complete, None, false).unwrap();
    json_reply(core, request.request_id, 200, completion(true, ISSUER, 100)).unwrap();
}

#[test]
fn hub_browser_target_and_completed_issuer_must_match_discovery() {
    let mut core = CoreState::new();
    prepare(&mut core);
    let request = core.hub_begin(HubAction::SignIn, None, false).unwrap();
    let invalid_target = json!({
        "transactionId": URL_SAFE_NO_PAD.encode([1; 32]),
        "authorizationUrl": format!("{ISSUER}/authorize/alternate?response_type=code"),
        "expiresAt": 1_800_000_120u64,
        "expiresIn": 120
    });
    assert_eq!(
        json_reply(&mut core, request.request_id, 201, invalid_target).err(),
        Some(HubError::InvalidResponse)
    );
    assert!(!core.hub_snapshot().transaction_pending);
    start(&mut core, false);
    let request = core.hub_begin(HubAction::Complete, None, false).unwrap();
    assert_eq!(
        json_reply(
            &mut core,
            request.request_id,
            200,
            completion(false, "https://other.example/api/idp", 95)
        )
        .err(),
        Some(HubError::InvalidResponse)
    );
    assert!(core.hub_snapshot().session.is_none());
}

#[test]
fn inbox_cursor_and_attachment_are_bound_to_confirmed_folder_detail_and_size() {
    let mut core = CoreState::new();
    sign_in_for_mail(&mut core);
    let message_id = "a".repeat(64);
    let row = json!({
        "id": message_id, "from": "sender@example.test", "to":"member@example.test",
        "subject":"Subject", "receivedAt":"2026-11-26T12:00:00.000Z", "read":false,
        "folder":"inbox", "attachmentCount":1, "size":150
    });
    let cursor = URL_SAFE_NO_PAD.encode([3; 32]);
    let page_request = core.hub_begin(HubAction::MailInbox, None, false).unwrap();
    let page = json_reply(
        &mut core,
        page_request.request_id,
        200,
        json!({"messages": [row.clone()], "cursor":cursor}),
    )
    .unwrap()
    .page
    .unwrap();
    assert_eq!(page.messages.len(), 1);
    assert!(!page.messages[0].read);
    assert_eq!(page.cursor.as_deref(), Some(cursor.as_str()));
    assert_eq!(
        core.hub_begin(HubAction::MailTrash, Some(cursor.clone()), false)
            .err(),
        Some(HubError::InvalidInput)
    );
    let next = core
        .hub_begin(HubAction::MailInbox, Some(cursor.clone()), false)
        .unwrap();
    assert!(next.url.ends_with(&format!("folder=inbox&cursor={cursor}")));
    core.hub_abandon(next.request_id);

    let file = format!("{message_id}:0");
    assert_eq!(
        core.hub_begin(HubAction::MailAttachment, Some(file.clone()), false)
            .err(),
        Some(HubError::InvalidInput)
    );
    let message_request = core
        .hub_begin(HubAction::MailMessage, Some(message_id), false)
        .unwrap();
    let mut detail = row;
    detail["text"] = json!("你".repeat(7000));
    detail["truncated"] = json!(false);
    detail["attachments"] =
        json!([{"id":"0", "filename":"../report.txt", "mime":"text/plain", "size":3}]);
    let message = json_reply(
        &mut core,
        message_request.request_id,
        200,
        json!({"message":detail}),
    )
    .unwrap()
    .message
    .unwrap();
    assert!(!message.summary.read);
    assert!(message.truncated);
    assert_eq!(message.text.len(), 16_383);
    assert_eq!(message.attachments[0].filename, ".._report.txt");
    let attachment = core
        .hub_begin(HubAction::MailAttachment, Some(file.clone()), false)
        .unwrap();
    assert!(attachment.url.ends_with("/attachments/0"));
    assert_eq!(
        core.hub_finish(
            attachment.request_id,
            200,
            Some("application/octet-stream"),
            b"AB".to_vec()
        )
        .err(),
        Some(HubError::InvalidResponse)
    );
    let retry = core
        .hub_begin(HubAction::MailAttachment, Some(file), false)
        .unwrap();
    let receipt = core
        .hub_finish(
            retry.request_id,
            200,
            Some("application/octet-stream"),
            b"ABC".to_vec(),
        )
        .unwrap();
    assert_eq!(receipt.file.unwrap(), b"ABC");
}

#[test]
fn explicit_upstream_session_rejection_clears_mail_scope_and_cached_cursor() {
    let mut core = CoreState::new();
    sign_in_for_mail(&mut core);
    let generation = core.hub_snapshot().generation;
    let mail = core.hub_begin(HubAction::MailInbox, None, false).unwrap();
    assert_eq!(
        json_reply(
            &mut core,
            mail.request_id,
            401,
            json!({"error":"session_expired"})
        )
        .err(),
        Some(HubError::SessionExpired)
    );
    let snapshot = core.hub_snapshot();
    assert!(snapshot.generation > generation && snapshot.session.is_none());
}

#[test]
fn durable_identity_without_a_portal_grant_stays_signed_in_and_can_logout() {
    let mut core = CoreState::new();
    prepare(&mut core);
    start(&mut core, false);
    let request = core.hub_begin(HubAction::Complete, None, false).unwrap();
    let mut identity = completion(false, ISSUER, 0);
    identity["durable"] = json!(true);
    identity["expiresAt"] = json!(0);
    let receipt = json_reply(&mut core, request.request_id, 200, identity).unwrap();
    assert_eq!(receipt.snapshot.session.unwrap().expires_in_seconds, 0);
    assert_eq!(
        core.hub_begin(HubAction::MailInbox, None, false).err(),
        Some(HubError::MailConsentRequired)
    );
    let logout = core.hub_begin(HubAction::Logout, None, false).unwrap();
    assert!(logout.bearer.is_some());
    assert!(core.hub_snapshot().session.is_none());
}

#[test]
fn encrypted_vault_can_restore_to_a_second_owner_and_never_publishes_plaintext() {
    const SECRET: &[u8] = b"synthetic password for encrypted sync";
    const PASSPHRASE: &[u8] = b"fixture phrase of sufficient length";
    fn sign_in(core: &mut CoreState) {
        prepare(core);
        start(core, false);
        let request = core.hub_begin(HubAction::Complete, None, false).unwrap();
        let mut identity = completion(false, ISSUER, 0);
        identity["durable"] = json!(true);
        identity["expiresAt"] = json!(0);
        json_reply(core, request.request_id, 200, identity).unwrap();
    }
    let mut first = CoreState::new();
    sign_in(&mut first);
    let entry = first
        .vault_save(loft_core::VaultDraft {
            id: None,
            kind: loft_core::VaultKind::Password,
            label: "Fixture".into(),
            account: "".into(),
            issuer: "".into(),
            secret: Some(SECRET.to_vec()),
            algorithm: None,
            digits: None,
            period: None,
        })
        .unwrap();
    let get = first.vault_sync_begin(PASSPHRASE.to_vec()).unwrap();
    assert_eq!(get.method, "GET");
    assert!(get.url.starts_with(&format!("{ORIGIN}/v1/vault/")));
    assert!(get.bearer.is_some());
    let put = first
        .vault_sync_finish(
            get.request_id,
            404,
            Some("application/json"),
            br#"{"error":"not_found"}"#.to_vec(),
        )
        .unwrap()
        .next_request
        .unwrap();
    assert_eq!(put.method, "PUT");
    assert_eq!(put.url, get.url);
    assert!(!put.body.windows(SECRET.len()).any(|bytes| bytes == SECRET));
    assert!(
        !put.body
            .windows(PASSPHRASE.len())
            .any(|bytes| bytes == PASSPHRASE)
    );
    let uploaded: Value = serde_json::from_slice(&put.body).unwrap();
    assert_eq!(uploaded["baseRevision"], 0);
    first
        .vault_sync_finish(
            put.request_id,
            200,
            Some("application/json"),
            br#"{"revision":1}"#.to_vec(),
        )
        .unwrap();
    let mut second = CoreState::new();
    sign_in(&mut second);
    let revision = json!({"revision":1,"ciphertext": uploaded["ciphertext"]})
        .to_string()
        .into_bytes();
    let wrong = second
        .vault_sync_begin(b"a different fixture passphrase".to_vec())
        .unwrap();
    assert_eq!(
        second
            .vault_sync_finish(
                wrong.request_id,
                200,
                Some("application/json"),
                revision.clone()
            )
            .err(),
        Some(loft_core::VaultError::AuthenticationFailed)
    );
    assert!(
        second
            .vault_list(false, 0, None)
            .unwrap()
            .entries
            .is_empty()
    );
    let get = second.vault_sync_begin(PASSPHRASE.to_vec()).unwrap();
    let sync = second
        .vault_sync_finish(get.request_id, 200, Some("application/json"), revision)
        .unwrap();
    assert!(sync.next_request.is_none());
    assert_eq!(second.vault_reveal(&entry.id, 0).unwrap().value, SECRET);
}

#[test]
fn unrelated_server_error_keeps_durable_account_and_logout_fences_pending_kdf() {
    use loft_core::{VaultError, VaultSyncReceipt};

    let mut core = CoreState::new();
    prepare(&mut core);
    start(&mut core, false);
    let request = core.hub_begin(HubAction::Complete, None, false).unwrap();
    let mut identity = completion(false, ISSUER, 0);
    identity["durable"] = json!(true);
    identity["expiresAt"] = json!(0);
    json_reply(&mut core, request.request_id, 200, identity).unwrap();

    let renew = core.hub_begin(HubAction::SignIn, None, true).unwrap();
    assert!(renew.bearer.is_some());
    json_reply(
        &mut core,
        renew.request_id,
        201,
        json!({
            "transactionId": URL_SAFE_NO_PAD.encode([3; 32]),
            "authorizationUrl": format!("{ISSUER}/authorize?state=fixture"),
            "expiresAt": 1_800_000_120u64,
            "expiresIn": 120
        }),
    )
    .unwrap();
    let cancel = core.hub_begin(HubAction::Cancel, None, false).unwrap();
    core.hub_abandon(cancel.request_id);
    assert!(core.hub_snapshot().session.is_some());
    assert!(!core.hub_snapshot().transaction_pending);

    let session = core.hub_begin(HubAction::Session, None, false).unwrap();
    assert_eq!(
        json_reply(
            &mut core,
            session.request_id,
            401,
            json!({"error":"not_for_this_client"})
        )
        .err(),
        Some(HubError::InvalidResponse)
    );
    assert!(core.hub_snapshot().session.is_some());

    let get = core
        .vault_sync_begin(b"synthetic sufficient passphrase".to_vec())
        .unwrap();
    let receipt = core
        .vault_sync_accept(
            get.request_id,
            404,
            Some("application/json"),
            br#"{"error":"not_found"}"#.to_vec(),
        )
        .unwrap();
    let VaultSyncReceipt::Compute(work) = receipt else {
        panic!("expected detached KDF work")
    };
    let logout = core.hub_begin(HubAction::Logout, None, false).unwrap();
    core.hub_abandon(logout.request_id);
    let result = work.compute();
    assert_eq!(
        core.vault_sync_commit(result).err(),
        Some(VaultError::StaleGeneration)
    );
    assert!(core.hub_snapshot().session.is_none());
}

#[test]
fn vault_revision_conflict_refetches_once_in_the_same_recovery_session() {
    let mut core = CoreState::new();
    prepare(&mut core);
    start(&mut core, false);
    let request = core.hub_begin(HubAction::Complete, None, false).unwrap();
    let mut identity = completion(false, ISSUER, 0);
    identity["durable"] = json!(true);
    identity["expiresAt"] = json!(0);
    json_reply(&mut core, request.request_id, 200, identity).unwrap();
    core.vault_save(loft_core::VaultDraft {
        id: None,
        kind: loft_core::VaultKind::Password,
        label: "Fixture".into(),
        account: String::new(),
        issuer: String::new(),
        secret: Some(b"secret data".to_vec()),
        algorithm: None,
        digits: None,
        period: None,
    })
    .unwrap();
    let first = core
        .vault_sync_begin(b"recovery fixture passphrase".to_vec())
        .unwrap();
    let response = br#"{"error":"not_found"}"#.to_vec();
    let put = core
        .vault_sync_finish(
            first.request_id,
            404,
            Some("application/json"),
            response.clone(),
        )
        .unwrap()
        .next_request
        .unwrap();
    let retry = core
        .vault_sync_finish(
            put.request_id,
            409,
            Some("application/json"),
            br#"{"error":"conflict"}"#.to_vec(),
        )
        .unwrap()
        .next_request
        .unwrap();
    assert_eq!(retry.method, "GET");
    assert_ne!(retry.request_id, first.request_id);
    let put = core
        .vault_sync_finish(retry.request_id, 404, Some("application/json"), response)
        .unwrap()
        .next_request
        .unwrap();
    assert_eq!(
        core.vault_sync_finish(
            put.request_id,
            409,
            Some("application/json"),
            br#"{"error":"conflict"}"#.to_vec()
        )
        .err(),
        Some(loft_core::VaultError::Conflict)
    );
    assert_eq!(core.vault_list(false, 0, None).unwrap().entries.len(), 1);
}
