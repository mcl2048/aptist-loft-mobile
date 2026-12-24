use super::{Receipt, State};
use crate::{HubAction, HubError};
use serde_json::json;

fn page(next: Option<u32>) -> Vec<u8> {
    serde_json::to_vec(&json!({"data":[{
        "id":"7", "uid":"<id+a@example.invalid>", "account_id":"cloud",
        "subject":"New message", "from":"Test sender", "date":-12345,
        "flags":"unseen", "type":"cloud", "snippet":"", "tag":""
    }], "next_page":next, "session_expires_at":1796038000}))
    .unwrap()
}

#[test]
fn rejected_wordpress_payload_cannot_publish_a_page_or_body() {
    let mut state = State::default();
    let operation = state.operation(HubAction::MailInbox, None).unwrap();
    let denied = br#"{"data":[],"success":false,"error":"denied"}"#;
    assert!(matches!(
        state.finish(operation, denied),
        Err(HubError::InvalidResponse)
    ));
    let operation = state.operation(HubAction::MailInbox, None).unwrap();
    let (Receipt::Page(first), _) = state.finish(operation, &page(None)).unwrap() else {
        panic!()
    };
    let operation = state
        .operation(HubAction::MailMessage, Some(&first.messages[0].id))
        .unwrap();
    let denied = br#"{"body_text":"old","body_html":"","success":false}"#;
    assert!(matches!(
        state.finish(operation, denied),
        Err(HubError::InvalidResponse)
    ));
}

#[test]
fn binds_pages_and_messages_to_reported_ids_and_preserves_source_flags() {
    let mut state = State::default();
    assert!(matches!(
        state.operation(HubAction::MailMessage, Some("7")),
        Err(HubError::InvalidInput)
    ));
    let operation = state.operation(HubAction::MailInbox, None).unwrap();
    assert!(operation.url_suffix().ends_with("&box=inbox&page=1"));
    let (Receipt::Page(first), Some(1796038000)) = state.finish(operation, &page(Some(2))).unwrap()
    else {
        panic!()
    };
    assert_eq!(first.cursor.as_deref(), Some("2"));
    let summary = &first.messages[0];
    assert!(!summary.read);
    assert_eq!(summary.received_at, "-12345");
    assert!(matches!(
        state.operation(HubAction::MailTrash, Some("2")),
        Err(HubError::InvalidInput)
    ));
    let operation = state
        .operation(HubAction::MailMessage, Some(&summary.id))
        .unwrap();
    assert!(
        operation
            .url_suffix()
            .ends_with("&id=%3Cid%2Ba%40example.invalid%3E&account_id=cloud")
    );
    let body = br#"{"body":"plain","body_html":"<p><b>Bold</b></p>","body_text":"plain","session_expires_at":1796039000}"#;
    let (Receipt::Message(message, _), Some(1796039000)) = state.finish(operation, body).unwrap()
    else {
        panic!()
    };
    assert_eq!(message.summary.id, summary.id);
    assert_eq!(message.html.as_deref(), Some("<p><b>Bold</b></p>"));
    assert_eq!(message.text, "plain");
    let operation = state.operation(HubAction::MailInbox, Some("2")).unwrap();
    assert!(matches!(
        state.finish(operation, &page(Some(4))),
        Err(HubError::InvalidResponse)
    ));
}

#[test]
fn body_preview_preserves_utf8_and_declares_representation_limit() {
    let mut state = State::default();
    let operation = state.operation(HubAction::MailInbox, None).unwrap();
    let (Receipt::Page(first), _) = state.finish(operation, &page(None)).unwrap() else {
        panic!()
    };
    let operation = state
        .operation(HubAction::MailMessage, Some(&first.messages[0].id))
        .unwrap();
    let body = serde_json::to_vec(
        &json!({"body_text":"你".repeat(8000), "body_html":"<p>".to_owned() + &"甲".repeat(8000)}),
    )
    .unwrap();
    let (Receipt::Message(message, _), None) = state.finish(operation, &body).unwrap() else {
        panic!()
    };
    assert!(message.truncated);
    assert!(message.text.len() <= 16 * 1024);
    assert!(message.html.is_none());
}
