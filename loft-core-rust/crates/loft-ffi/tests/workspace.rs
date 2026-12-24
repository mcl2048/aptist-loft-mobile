use loft_core::{LocalConfigStore, PrivateRecord};
use loft_ffi::{AppCore, HubAction, HubError, WorkspaceStep};
use loft_storage::SqlCipherStore;
use serde_json::{Value, json};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const SITE: &str = "https://wp.fixture.invalid/site";
const PROVIDER: &str = "https://provider.fixture.invalid:8443/compat/v1";
const FIXTURE_KEY: &str = "synthetic-workspace-provider-access";
const DB_KEY: [u8; 32] = [94; 32];
const WP_BEARER: &str = "synthetic-workspace-idp-session";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn open(path: &Path, create: bool) -> std::sync::Arc<AppCore> {
    AppCore::open_persistent(path.to_str().unwrap().into(), DB_KEY.to_vec(), create).unwrap()
}

fn login(core: &AppCore, username: &str, user_id: u64, issuer: &str) {
    let request = core.hub_begin(
        HubAction::WpSignIn,
        Some(json!({"base_url":SITE,"token":"synthetic-workspace-idp-issuer","username":username,"password":"synthetic-workspace-login"}).to_string()),
        false,
    ).unwrap();
    core.hub_finish(
        request.request_id,
        200,
        Some("application/json".into()),
        serde_json::to_vec(&json!({"success":true,"access_token":WP_BEARER,"expires_at":now()+3600,"issuer_id":issuer,"user":{"uid":user_id.to_string(),"username":username}})).unwrap(),
    ).unwrap();
}

fn fixture() -> (tempfile::TempDir, std::sync::Arc<AppCore>) {
    let directory = tempfile::tempdir().unwrap();
    let core = open(&directory.path().join("workspace.db"), true);
    login(&core, "first-owner", 123, "45");
    (directory, core)
}

#[test]
fn ping_rejected_payload_cannot_create_a_discovery() {
    let (_dir, core) = fixture();
    let query = json!({"action":"ping_messages","partner_id":42});
    let baseline = begin(&core, query.clone()).request.unwrap();
    feed_json(
        &core,
        baseline.request_id,
        200,
        &json!({"protocol":1,"data":[]}),
    )
    .unwrap();
    let request = begin(&core, query).request.unwrap();
    let reply = json!({"protocol":1,"success":false,"error":"denied","data":[{"sender":42,"recipient_id":123,"is_mine":false,"date":1790000100,"id":44}]});
    assert!(feed_json(&core, request.request_id, 200, &reply).is_err());
    assert!(core.hub_snapshot().unwrap().message_indicators.is_empty());
}

#[test]
fn ping_first_page_discovery_requires_real_owner_partner_and_incoming_rows() {
    let (_dir, core) = fixture();
    let page = |partner, history, rows: Value| {
        let mut query = json!({"action":"ping_messages","partner_id":partner});
        if history {
            query["before_id"] = json!(123);
        }
        let request = begin(&core, query).request.unwrap();
        feed_json(
            &core,
            request.request_id,
            200,
            &json!({"protocol":1,"data":rows}),
        )
        .unwrap();
        core.hub_snapshot().unwrap().message_indicators
    };
    let row = |id, sender, recipient, mine| json!({"id":id,"sender":sender,"recipient_id":recipient,"is_mine":mine,"date":1790000000+id});
    assert!(page(42, false, json!([row(20, 42, 123, false)])).is_empty());
    assert!(page(42, true, json!([row(30, 42, 123, false)])).is_empty());
    assert!(page(42, false, json!([row(31, 123, 42, true)])).is_empty());
    assert!(page(42, false, json!([row(32, 42, 124, false)])).is_empty());
    assert!(page(43, false, json!([row(33, 43, 123, false)])).is_empty());
    let indication = page(42, false, json!([row(35, 42, 123, false)])).remove(0);
    assert_eq!(indication.module_id, "ping");
    assert_eq!(indication.pending_count, 1);
    assert_eq!(
        page(42, false, json!([row(35, 42, 123, false)]))[0].new_count,
        0
    );
    assert!(
        core.acknowledge_messages("ping".into(), indication.revision)
            .unwrap()
            .message_indicators
            .is_empty()
    );
    assert_eq!(
        page(42, false, json!([row(37, 42, 123, false)]))[0].new_count,
        1
    );
    login(&core, "next-owner", 22, "45");
    assert!(core.hub_snapshot().unwrap().message_indicators.is_empty());
}

#[test]
fn wordpress_projects_only_admitted_original_bytes_and_source_truncation() {
    let (_dir, core) = fixture();
    let request = core.hub_begin(HubAction::WpMailInbox, None, false).unwrap();
    let finish = |id, value: Value| {
        core.hub_finish(
            id,
            200,
            Some("application/json".into()),
            value.to_string().into_bytes(),
        )
        .unwrap()
    };
    let page=finish(request.request_id,json!({"data":[{"uid":"mail1","account_id":"cloud","subject":"proposal","from":"sender","date":123,"flags":"unseen"}]})).page.unwrap();
    let id = page.messages[0].id.clone();
    let mut previous = 0;
    for truncated in [false, true] {
        let request = core
            .hub_begin(HubAction::WpMailMessage, Some(id.clone()), false)
            .unwrap();
        let text = "abcdef甲".repeat(5500);
        let receipt = finish(
            request.request_id,
            json!({"body_html":"","body_text":text,"truncated":truncated}),
        );
        assert!(receipt.message.unwrap().truncated);
        let descriptor = receipt.mail_body.unwrap();
        assert!(descriptor.instance_id > previous);
        assert!(matches!(
            core.clear_mail_body(id.clone(), descriptor.revision.clone(), previous),
            Err(HubError::StaleRequest)
        ));
        assert!(matches!(
            core.mail_body_chunk(id.clone(), descriptor.revision.clone(), 0, previous),
            Err(HubError::StaleRequest)
        ));
        previous = descriptor.instance_id;
        assert_eq!(descriptor.source_truncated, truncated);
        assert_eq!(descriptor.total_bytes as usize, text.len());
        let chunk = core
            .mail_body_chunk(
                id.clone(),
                descriptor.revision.clone(),
                0,
                descriptor.instance_id,
            )
            .unwrap();
        assert_eq!(chunk.instance_id, descriptor.instance_id);
        assert_eq!(chunk.data, &text.as_bytes()[..32768]);
        core.clear_mail_body(id.clone(), descriptor.revision, descriptor.instance_id)
            .unwrap();
    }
}

fn config() -> Value {
    json!({
        "protocol": 1,
        "issuer": format!("{SITE}/"),
        "user_id": 123,
        "revision": "a".repeat(64),
        "refresh_after": 3600,
        "session_expires_at": now()+3600,
        "provider": {
            "id":"custom",
            "base_url":PROVIDER,
            "endpoint":format!("{PROVIDER}/responses"),
            "format":"responses",
            "api_key":FIXTURE_KEY,
            "model":"fixture-chat",
            "image_model":"fixture-edit",
            "system_prompt":"Preserve Unicode 原样.",
            "max_output_tokens":4096,
            "temperature":0.7,
            "capabilities":{"stream":true,"image_input":true,"pdf_input":true,"image_edit":true}
        },
        "limits":{"image_bytes":20971520,"pdf_bytes":33554432},
        "models":[{"id":"fixture-chat","label":"Fixture chat"}]
    })
}

fn begin(core: &AppCore, input: Value) -> WorkspaceStep {
    core.workspace_begin(input.to_string(), vec![]).unwrap()
}

fn value(step: WorkspaceStep) -> Value {
    assert!(step.request.is_none());
    serde_json::from_slice(&step.data).unwrap()
}

fn feed_json(
    core: &AppCore,
    id: u64,
    status: u32,
    body: &Value,
) -> Result<WorkspaceStep, HubError> {
    core.workspace_feed(
        id,
        status,
        "application/json".into(),
        serde_json::to_vec(body).unwrap(),
        true,
    )
}

fn install(core: &AppCore) {
    let request = begin(core, json!({"action":"refresh"})).request.unwrap();
    let result = value(feed_json(core, request.request_id, 200, &config()).unwrap());
    assert_eq!(result["configured"], true);
}

fn force_expiry(path: &Path) {
    let mut store = SqlCipherStore::open(path, &DB_KEY, false).unwrap();
    let bytes = store
        .load_private(PrivateRecord::WordPress)
        .unwrap()
        .unwrap();
    let mut profile: Value = serde_json::from_slice(&bytes).unwrap();
    profile["session"]["expires_at"] = json!(now() - 1);
    store
        .commit_private(
            PrivateRecord::WordPress,
            Some(&serde_json::to_vec(&profile).unwrap()),
        )
        .unwrap();
}

#[test]
fn configure_through_plain_permalinks_and_reject_the_wrong_owner_or_origin() {
    let (_directory, core) = fixture();
    install(&core);
    for (field, replacement) in [
        ("user_id", json!(124)),
        ("issuer", json!("https://other.fixture.invalid/site/")),
    ] {
        let request = begin(&core, json!({"action":"refresh"})).request.unwrap();
        assert_eq!(
            request.url,
            format!("{SITE}/?rest_route=/loft-mobile/v1/assistant/config")
        );
        assert_eq!(request.method, "GET");
        assert_eq!(request.bearer.as_deref(), Some(WP_BEARER));
        let mut wrong = config();
        wrong[field] = replacement;
        assert!(matches!(
            feed_json(&core, request.request_id, 200, &wrong),
            Err(HubError::InvalidResponse)
        ));
        assert_eq!(
            value(begin(&core, json!({"action":"status"})))["configured"],
            true
        );
    }
    let request = begin(&core, json!({"action":"refresh"})).request.unwrap();
    let mut wrong = config();
    wrong["provider"]["endpoint"] = json!("https://other.fixture.invalid/compat/v1/responses");
    assert!(matches!(
        feed_json(&core, request.request_id, 200, &wrong),
        Err(HubError::InvalidResponse)
    ));
    install(&core);
}

#[test]
fn encrypted_cache_reopens_offline_after_wp_expiry_and_is_fenced_by_new_issuer() {
    let (directory, core) = fixture();
    install(&core);
    let refresh = begin(&core, json!({"action":"refresh"})).request.unwrap();
    assert!(matches!(
        feed_json(&core, refresh.request_id, 503, &Value::Null),
        Err(HubError::NetworkUnavailable)
    ));
    assert_eq!(
        value(begin(&core, json!({"action":"status"})))["configured"],
        true
    );
    drop(core);

    let path = directory.path().join("workspace.db");
    for file in std::fs::read_dir(directory.path()).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap();
        assert!(
            !bytes
                .windows(FIXTURE_KEY.len())
                .any(|window| window == FIXTURE_KEY.as_bytes())
        );
    }
    force_expiry(&path);
    let core = open(&path, false);
    let public = begin(&core, json!({"action":"status"}));
    assert!(!String::from_utf8_lossy(&public.data).contains(FIXTURE_KEY));
    assert_eq!(value(public)["configured"], true);
    assert!(matches!(
        core.workspace_begin(json!({"action":"refresh"}).to_string(), vec![]),
        Err(HubError::SessionExpired) | Err(HubError::NotSignedIn)
    ));

    let chat = begin(
        &core,
        json!({"action":"chat","text":"Read my saved provider"}),
    );
    assert!(!String::from_utf8_lossy(&chat.data).contains(FIXTURE_KEY));
    let request = chat.request.unwrap();
    assert_eq!(request.url, format!("{PROVIDER}/responses"));
    assert_eq!(request.bearer.as_deref(), Some(FIXTURE_KEY));
    assert!(request.stream);
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body["store"], false);
    assert_eq!(body["input"][0]["content"], "Preserve Unicode 原样.");
    core.workspace_cancel().unwrap();
    login(&core, "first-owner", 123, "46");
    assert_eq!(
        value(begin(&core, json!({"action":"status"})))["configured"],
        false
    );
    drop(core);
    let core = open(&path, false);
    assert_eq!(
        value(begin(&core, json!({"action":"status"})))["configured"],
        false
    );
}

#[test]
fn provider_authentication_failure_keeps_wp_session_and_explicit_wp_denial_clears_cache() {
    let (directory, core) = fixture();
    install(&core);
    let chat = begin(&core, json!({"action":"chat","text":"Fixture"}))
        .request
        .unwrap();
    assert!(matches!(
        feed_json(&core, chat.request_id, 401, &Value::Null),
        Err(HubError::AccessDenied)
    ));
    let ping = begin(&core, json!({"action":"ping_contacts"}))
        .request
        .unwrap();
    assert_eq!(ping.bearer.as_deref(), Some(WP_BEARER));
    assert!(
        feed_json(
            &core,
            ping.request_id,
            200,
            &json!({"protocol":1,"data":[],"session_expires_at":now()+3600})
        )
        .is_ok()
    );

    let denied_ping = begin(&core, json!({"action":"ping_search","term":"fixture"}))
        .request
        .unwrap();
    assert!(matches!(
        feed_json(&core, denied_ping.request_id, 403, &Value::Null),
        Err(HubError::AccessDenied)
    ));
    assert_eq!(
        value(begin(&core, json!({"action":"status"})))["configured"],
        true
    );
    let refresh = begin(&core, json!({"action":"refresh"})).request.unwrap();
    assert!(matches!(
        feed_json(&core, refresh.request_id, 403, &Value::Null),
        Err(HubError::AccessDenied)
    ));
    assert_eq!(
        value(begin(&core, json!({"action":"status"})))["configured"],
        false
    );
    drop(core);
    let core = open(&directory.path().join("workspace.db"), false);
    assert_eq!(
        value(begin(&core, json!({"action":"status"})))["configured"],
        false
    );
}

#[test]
fn stale_stream_receipt_cannot_discard_new_request_and_unicode_transcript_spans_pages() {
    let (_directory, core) = fixture();
    install(&core);
    let abandoned = begin(&core, json!({"action":"chat","text":"Pending"}))
        .request
        .unwrap();
    core.workspace_cancel().unwrap();
    let current = begin(&core, json!({"action":"chat","text":"Long fixture"}))
        .request
        .unwrap();
    let mime = "text/event-stream; charset=utf-8";
    assert!(matches!(
        core.workspace_feed(abandoned.request_id, 200, mime.into(), vec![], false),
        Err(HubError::StaleRequest)
    ));

    let paragraph = "分片 Unicode 🐆
"
    .repeat(220);
    let mut stream = Vec::new();
    for _ in 0..15 {
        let event = json!({"type":"response.output_text.delta","delta":paragraph});
        stream.extend_from_slice(format!("data: {event}\r\n\r\n").as_bytes());
    }
    stream.extend_from_slice(b"data: {\"type\":\"response.completed\"}\r\n\r\n");
    for chunk in stream.chunks(313) {
        let step = core
            .workspace_feed(current.request_id, 200, mime.into(), chunk.to_vec(), false)
            .unwrap();
        assert_eq!(value(step)["kind"], "progress");
    }
    let done = value(
        core.workspace_feed(current.request_id, 200, mime.into(), vec![], true)
            .unwrap(),
    );
    assert_eq!(done["complete"], true);
    let id = done["id"].as_u64().unwrap();
    let mut restored = String::new();
    let mut offset = 0;
    loop {
        let part = value(begin(
            &core,
            json!({"action":"read","id":id,"offset":offset}),
        ));
        assert_eq!(part["offset"], offset);
        let text = part["text"].as_str().unwrap();
        assert!(text.len() <= 12000);
        restored.push_str(text);
        let Some(next) = part["next_offset"].as_u64() else {
            break;
        };
        assert!(next > offset);
        offset = next;
    }
    assert_eq!(restored, paragraph.repeat(15));
    assert!(restored.len() > 12000);
}

#[test]
fn ping_uses_separate_encoded_paging_parameters_and_preserves_attachment_bytes() {
    let (_directory, core) = fixture();
    let commands = [
        (
            json!({"action":"ping_contacts","before_id":900}),
            "contacts&limit=20&before_id=900",
        ),
        (
            json!({"action":"ping_search","term":"A&B? 中文"}),
            "search&term=A%26B%3F%20%E4%B8%AD%E6%96%87",
        ),
        (
            json!({"action":"ping_messages","partner_id":-101,"before_id":300}),
            "messages&partner_id=-101&limit=10&before_id=300",
        ),
        (
            json!({"action":"ping_attachment","id":200,"offset":65536}),
            "attachment&id=200&offset=65536",
        ),
    ];
    for (input, query) in commands {
        let request = begin(&core, input).request.unwrap();
        assert_eq!(
            request.url,
            format!("{SITE}/?rest_route=/loft-mobile/v1/ping/{query}")
        );
        assert_eq!(request.bearer.as_deref(), Some(WP_BEARER));
        core.workspace_cancel().unwrap();
    }

    let content = b"fixture\x00\r\nfile";
    let input = json!({"action":"ping_send","recipient_id":12,"message":"原样","request_id":"2b4cd413-d4b4-4370-b718-b2d548f92f6a","name":"fixture.csv","mime":"text/csv"});
    let request = core
        .workspace_begin(input.to_string(), content.to_vec())
        .unwrap()
        .request
        .unwrap();
    assert_eq!(
        request.url,
        format!("{SITE}/?rest_route=/loft-mobile/v1/ping/send")
    );
    assert_eq!(request.method, "POST");
    let boundary = request
        .content_type
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap();
    assert!(!boundary.is_empty());
    assert!(
        request
            .body
            .starts_with(format!("--{boundary}\r\n").as_bytes())
    );
    assert!(
        request
            .body
            .ends_with(format!("--{boundary}--\r\n").as_bytes())
    );
    assert!(
        request
            .body
            .windows(content.len())
            .any(|window| window == content)
    );
    let body = String::from_utf8_lossy(&request.body);
    assert!(body.contains("filename=\"fixture.csv\""));
    assert!(body.contains("Content-Type: text/csv"));
    assert!(body.contains("2b4cd413-d4b4-4370-b718-b2d548f92f6a"));

    let receipt = feed_json(
        &core,
        request.request_id,
        200,
        &json!({"protocol":1,"id":99,"session_expires_at":now()+3600}),
    )
    .unwrap();
    assert_eq!(value(receipt)["value"]["id"], 99);
    let mut bad = input.clone();
    bad["name"] = json!("bad\r\nname.txt");
    assert!(matches!(
        core.workspace_begin(bad.to_string(), content.to_vec()),
        Err(HubError::InvalidInput)
    ));
    assert!(matches!(
        core.workspace_begin(input.to_string(), vec![0; 16 * 1024 * 1024 + 1]),
        Err(HubError::InvalidInput) | Err(HubError::TooLarge)
    ));
}

#[test]
fn input_transfer_and_stream_limits_leave_the_core_available() {
    let (_directory, core) = fixture();
    assert!(matches!(
        core.workspace_begin("a".repeat(32769), vec![]),
        Err(HubError::TooLarge)
    ));
    let refresh = begin(&core, json!({"action":"refresh"})).request.unwrap();
    assert!(matches!(
        core.workspace_feed(
            refresh.request_id,
            200,
            "application/json".into(),
            vec![0; 65537],
            true
        ),
        Err(HubError::TooLarge)
    ));
    install(&core);
    let chat = begin(&core, json!({"action":"chat","text":"Fixture"}))
        .request
        .unwrap();
    assert!(matches!(
        core.workspace_feed(
            chat.request_id,
            200,
            "text/event-stream".into(),
            vec![b'x'; 8 * 1024 * 1024 + 1],
            false
        ),
        Err(HubError::TooLarge)
    ));
    let next = begin(&core, json!({"action":"chat","text":"Next"}))
        .request
        .unwrap();
    assert_ne!(chat.request_id, next.request_id);
}

#[test]
fn attachment_only_pdf_uses_the_provider_file_payload_without_a_required_prompt() {
    let (_directory, core) = fixture();
    install(&core);
    let pdf = b"%PDF-1.7 fixture";
    let command = json!({"action":"chat","text":"","mime":"application/pdf","name":"document.pdf"});
    let request = core
        .workspace_begin(command.to_string(), pdf.to_vec())
        .unwrap()
        .request
        .unwrap();
    assert_eq!(request.url, format!("{PROVIDER}/responses"));
    assert_eq!(request.content_type, "application/json");
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    let file = body["input"].as_array().unwrap().last().unwrap()["content"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["type"] == "input_file")
        .unwrap();
    assert_eq!(file["filename"], "document.pdf");
    assert_eq!(
        file["file_data"],
        "data:application/pdf;base64,JVBERi0xLjcgZml4dHVyZQ=="
    );
}

#[test]
fn malformed_unicode_in_stream_json_retires_only_the_bad_request() {
    let (_directory, core) = fixture();
    install(&core);
    let start = || {
        begin(&core, json!({"action":"chat","text":"Unicode"}))
            .request
            .unwrap()
            .request_id
    };
    let feed = |request_id, bytes: &[u8], eof| {
        core.workspace_feed(
            request_id,
            200,
            "text/event-stream".into(),
            bytes.to_vec(),
            eof,
        )
    };
    let request = start();
    let prefix = br#"data: {"type":"response.output_text.delta","delta":"\uD83D"#;
    feed(request, prefix, false).unwrap();
    assert!(matches!(
        feed(request, b"\"}\n\n", false),
        Err(HubError::InvalidResponse)
    ));
    let retry = start();
    assert!(matches!(
        feed(request, b"", true),
        Err(HubError::StaleRequest)
    ));
    feed(retry, prefix, false).unwrap();
    let progress = value(feed(retry, b"\\uDE03\"}\n\n", false).unwrap());
    assert_eq!(progress["delta"], "😃");
    let terminal = b"data: {\"type\":\"response.completed\"}\n\n";
    assert_eq!(
        value(feed(retry, terminal, true).unwrap())["complete"],
        true
    );
}

#[test]
fn responses_final_event_preserves_a_complete_answer_larger_than_half_megabyte() {
    let (_directory, core) = fixture();
    install(&core);
    let request = begin(&core, json!({"action":"chat","text":"A full long answer"}))
        .request
        .unwrap();
    let text = "篇".repeat(200_000);
    let event = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        json!({"type":"response.completed","response":{"status":"completed","output":[{"content":[{"type":"output_text","text":text}]}]}})
    );
    for chunk in event.as_bytes().chunks(8192) {
        core.workspace_feed(
            request.request_id,
            200,
            "text/event-stream".into(),
            chunk.to_vec(),
            false,
        )
        .unwrap();
    }
    let done = value(
        core.workspace_feed(
            request.request_id,
            200,
            "text/event-stream".into(),
            vec![],
            true,
        )
        .unwrap(),
    );
    assert_eq!(done["complete"], true);
    let id = done["id"].as_u64().unwrap();
    let mut offset = 0;
    let mut restored = String::new();
    loop {
        let part = value(begin(
            &core,
            json!({"action":"read","id":id,"offset":offset}),
        ));
        restored.push_str(part["text"].as_str().unwrap());
        match part["next_offset"].as_u64() {
            Some(next) => offset = next,
            None => break,
        }
    }
    assert_eq!(restored, text);
}

#[test]
fn legacy_enrolled_bearer_imports_config_without_relogin_and_pins_the_attested_uid() {
    let (directory, core) = fixture();
    let path = directory.path().join("workspace.db");
    drop(core);
    let mut store = SqlCipherStore::open(&path, &DB_KEY, false).unwrap();
    let bytes = store
        .load_private(PrivateRecord::WordPress)
        .unwrap()
        .unwrap();
    let mut profile: Value = serde_json::from_slice(&bytes).unwrap();
    profile.as_object_mut().unwrap().remove("owner");
    store
        .commit_private(
            PrivateRecord::WordPress,
            Some(&serde_json::to_vec(&profile).unwrap()),
        )
        .unwrap();
    drop(store);
    let core = open(&path, false);
    install(&core);
    let request = begin(&core, json!({"action":"refresh"})).request.unwrap();
    let mut changed = config();
    changed["user_id"] = json!(124);
    assert!(matches!(
        feed_json(&core, request.request_id, 200, &changed),
        Err(HubError::InvalidResponse)
    ));
    assert_eq!(
        value(begin(&core, json!({"action":"status"})))["configured"],
        true
    );
    drop(core);
    let restored = open(&path, false);
    let provider = begin(
        &restored,
        json!({"action":"chat","text":"Existing login remains valid"}),
    )
    .request
    .unwrap();
    assert_eq!(provider.bearer.as_deref(), Some(FIXTURE_KEY));
}

#[test]
fn tunnel_transport_alias_accepts_and_pins_the_authenticated_canonical_site_issuer() {
    let (_directory, core) = fixture();
    let request = begin(&core, json!({"action":"refresh"})).request.unwrap();
    let mut canonical = config();
    canonical["issuer"] = json!("https://canonical.vpn.internal/wordpress/");
    let configured = value(feed_json(&core, request.request_id, 200, &canonical).unwrap());
    assert_eq!(configured["configured"], true);
    let request = begin(&core, json!({"action":"refresh"})).request.unwrap();
    let changed = config();
    assert!(matches!(
        feed_json(&core, request.request_id, 200, &changed),
        Err(HubError::InvalidResponse)
    ));
    let provider=begin(&core,json!({"action":"chat","text":"The Tunnel hostname stays separate from the site's canonical issuer"})).request.unwrap();
    assert_eq!(provider.url, format!("{PROVIDER}/responses"));
}

#[test]
fn large_image_and_pdf_bytes_survive_both_provider_payload_formats() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let file: Vec<u8> = (0u8..=255).cycle().take(3 * 1024 * 1024).collect();
    for format in ["responses", "chat"] {
        for mime in ["image/png", "application/pdf"] {
            let (_directory, core) = fixture();
            let request = begin(&core, json!({"action":"refresh"})).request.unwrap();
            let mut document = config();
            document["provider"]["format"] = json!(format);
            document["provider"]["endpoint"] = json!(format!(
                "{PROVIDER}/{}",
                if format == "responses" {
                    "responses"
                } else {
                    "chat/completions"
                }
            ));
            feed_json(&core, request.request_id, 200, &document).unwrap();
            let request=core.workspace_begin(json!({"action":"chat","text":"Preserve binary input","mime":mime,"name":"input.fixture"}).to_string(),file.clone()).unwrap().request.unwrap();
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let content = if format == "responses" {
                &body["input"].as_array().unwrap().last().unwrap()["content"]
            } else {
                &body["messages"].as_array().unwrap().last().unwrap()["content"]
            };
            let media = &content[1];
            let data = match (format, mime) {
                ("responses", "application/pdf") => &media["file_data"],
                ("responses", _) => &media["image_url"],
                (_, "application/pdf") => &media["file"]["file_data"],
                _ => &media["image_url"]["url"],
            }
            .as_str()
            .unwrap();
            let prefix = format!("data:{mime};base64,");
            let actual = STANDARD
                .decode(data.strip_prefix(&prefix).unwrap())
                .unwrap();
            assert_eq!(actual, file);
            assert_eq!(content[0]["text"], "Preserve binary input");
        }
    }
}

#[test]
fn image_edit_uses_its_own_multipart_field_and_returns_every_generated_byte() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let (_directory, core) = fixture();
    install(&core);
    let png=STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNQaPj/HwAFAgKfdqhGyQAAAABJRU5ErkJggg==").unwrap();
    let request=core.workspace_begin(json!({"action":"edit_image","text":"Make the fixture blue","name":"fixture.png","mime":"image/png"}).to_string(),png.clone()).unwrap().request.unwrap();
    assert_eq!(request.url, format!("{PROVIDER}/images/edits"));
    assert!(
        request
            .content_type
            .starts_with("multipart/form-data; boundary=loft-")
    );
    assert!(
        request
            .body
            .windows(b"name=\"image\"; filename=\"fixture.png\"".len())
            .any(|bytes| bytes == b"name=\"image\"; filename=\"fixture.png\"")
    );
    assert!(request.body.windows(png.len()).any(|bytes| bytes == png));
    let done = value(
        feed_json(
            &core,
            request.request_id,
            200,
            &json!({"data":[{"b64_json":STANDARD.encode(&png)}]}),
        )
        .unwrap(),
    );
    assert_eq!(done["complete"], true);
    assert_eq!(done["image"], true);
    let chunk = value(begin(
        &core,
        json!({"action":"image","id":done["id"],"offset":0}),
    ));
    assert_eq!(
        STANDARD.decode(chunk["data"].as_str().unwrap()).unwrap(),
        png
    );
    assert_eq!(chunk["total"], png.len());
    assert!(chunk["next_offset"].is_null());
}
