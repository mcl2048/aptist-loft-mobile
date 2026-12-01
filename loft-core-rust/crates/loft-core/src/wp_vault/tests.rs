use super::*;
use serde_json::json;

fn revision() -> String {
    "a".repeat(64)
}
fn input(extra: serde_json::Value) -> String {
    let mut value = json!({"lease":"synthetic-page-lease"});
    value
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    value.to_string()
}
fn row(id: &str) -> serde_json::Value {
    json!({"id":id,"title":"Synthetic login","type":"login","updated_at":"2026-12-01", "has_totp":true,"archived":false})
}
fn page(items: Vec<serde_json::Value>, next: Option<&str>) -> Vec<u8> {
    let total = if items.is_empty() { 0 } else { 10001 };
    serde_json::to_vec(&json!({"schema_version":1,"revision":revision(),"items":items,"total":total,"next_cursor":next,"status":"active"})).unwrap()
}
fn accept_page(state: &mut State, rows: Vec<serde_json::Value>, next: Option<&str>) -> WpVaultPage {
    let op = state
        .operation(HubAction::WpVaultList, Some(&input(json!({}))))
        .unwrap();
    let (Receipt::Page(page), _) = state.finish(op, &page(rows, next)).unwrap() else {
        panic!()
    };
    page
}
fn chunk_reply(
    id: Option<&str>,
    offset: u64,
    total: u64,
    data: &[u8],
    next: Option<u64>,
) -> Vec<u8> {
    serde_json::to_vec(&json!({"schema_version":1,"id":id,"revision":revision(), "offset":offset,"total_bytes":total,"data":STANDARD.encode(data),"next_offset":next})).unwrap()
}

#[test]
fn list_keeps_revision_and_owner_bound_cursor() {
    let mut state = State::default();
    let rows = (0..20).map(|id| row(&format!("entry-{id}"))).collect();
    let current = accept_page(&mut state, rows, Some("owner-signed-cursor"));
    assert_eq!(current.total, 10001);
    assert_eq!(current.revision, revision());
    assert!(
        state
            .operation(
                HubAction::WpVaultList,
                Some(&input(json!({"cursor":"forged"})))
            )
            .is_err()
    );
    let operation = state
        .operation(
            HubAction::WpVaultList,
            Some(&input(json!({"cursor":current.cursor}))),
        )
        .unwrap();
    assert!(
        operation
            .url_suffix()
            .contains("cursor=owner-signed-cursor")
    );
    let mut stale: serde_json::Value =
        serde_json::from_slice(&page(vec![row("last")], None)).unwrap();
    stale["revision"] = json!("b".repeat(64));
    assert!(
        state
            .finish(operation, &serde_json::to_vec(&stale).unwrap())
            .is_err()
    );
    // A rejected receipt never replaces the last validated page.
    assert!(
        state
            .operation(
                HubAction::WpVaultItem,
                Some(&input(json!({"id":"entry-0","offset":0})))
            )
            .is_ok()
    );
}

#[test]
fn item_chunks_preserve_all_fields_unknown_json_and_split_unicode() {
    let mut state = State::default();
    accept_page(&mut state, vec![row("item/日本&=1")], None);
    let raw = json!({"id":"item/日本&=1","login":{"username":"fixture-user","password":"fixture-only"},"card":{"number":"synthetic-card"},"identity":{"company":"Example"},"totp":{"secret":"JBSWY3DPEHPK3PXP","period":30},"custom":[{"name":"unknown","future":{"exact":[true,null,17]}}],"notes":"文".repeat(23000)}).to_string().into_bytes();
    let mut all = Vec::new();
    let mut offset = 0;
    loop {
        let operation = state
            .operation(
                HubAction::WpVaultItem,
                Some(&input(json!({"id":"item/日本&=1","offset":offset}))),
            )
            .unwrap();
        assert!(
            operation
                .url_suffix()
                .contains("id=item%2F%E6%97%A5%E6%9C%AC%26%3D1")
        );
        assert!(!operation.url_suffix().contains("lease"));
        let end = (offset as usize + CHUNK_BYTES as usize).min(raw.len());
        let next = (end < raw.len()).then_some(end as u64);
        let (Receipt::Chunk(chunk), _) = state
            .finish(
                operation,
                &chunk_reply(
                    Some("item/日本&=1"),
                    offset,
                    raw.len() as u64,
                    &raw[offset as usize..end],
                    next,
                ),
            )
            .unwrap()
        else {
            panic!()
        };
        all.extend_from_slice(&chunk.data);
        match chunk.next_offset {
            Some(next) => offset = next,
            None => break,
        }
    }
    assert_eq!(all, raw);
    let decoded: serde_json::Value = serde_json::from_slice(&all).unwrap();
    assert_eq!(decoded["custom"][0]["future"]["exact"][2], 17);
    assert_eq!(decoded["notes"].as_str().unwrap().chars().count(), 23000);
}

#[test]
fn offset_revision_size_and_identity_cannot_change_mid_record() {
    let mut state = State::default();
    accept_page(&mut state, vec![row("one"), row("two")], None);
    let at = |id: &str, offset: u64| input(json!({"id":id,"offset":offset}));
    assert!(
        state
            .operation(HubAction::WpVaultItem, Some(&at("missing", 0)))
            .is_err()
    );
    assert!(
        state
            .operation(HubAction::WpVaultItem, Some(&at("one", CHUNK_BYTES)))
            .is_err()
    );
    let operation = state
        .operation(HubAction::WpVaultItem, Some(&at("one", 0)))
        .unwrap();
    state
        .finish(
            operation,
            &chunk_reply(
                Some("one"),
                0,
                CHUNK_BYTES + 1,
                &vec![0; CHUNK_BYTES as usize],
                Some(CHUNK_BYTES),
            ),
        )
        .unwrap();
    assert!(
        state
            .operation(HubAction::WpVaultItem, Some(&at("two", CHUNK_BYTES)))
            .is_err()
    );
    let operation = state
        .operation(HubAction::WpVaultItem, Some(&at("one", CHUNK_BYTES)))
        .unwrap();
    assert!(
        state
            .finish(
                operation,
                &chunk_reply(Some("one"), CHUNK_BYTES, CHUNK_BYTES + 2, b"xy", None)
            )
            .is_err()
    );
    let operation = state
        .operation(HubAction::WpVaultItem, Some(&at("one", CHUNK_BYTES)))
        .unwrap();
    assert!(
        state
            .finish(
                operation,
                &chunk_reply(Some("two"), CHUNK_BYTES, CHUNK_BYTES + 1, b"x", None)
            )
            .is_err()
    );
    accept_page(&mut state, vec![row("one")], None);
    assert!(
        state
            .operation(HubAction::WpVaultItem, Some(&at("one", CHUNK_BYTES)))
            .is_err()
    );
    let operation = state
        .operation(HubAction::WpVaultItem, Some(&at("one", 0)))
        .unwrap();
    assert!(
        state
            .finish(
                operation,
                &chunk_reply(Some("one"), 0, MAX_RECORD_BYTES + 1, b"x", Some(1))
            )
            .is_err()
    );
}

#[test]
fn metadata_is_independent_and_retains_folders_and_unknown_fields() {
    let mut state = State::default();
    accept_page(&mut state, vec![], None);
    let operation = state
        .operation(
            HubAction::WpVaultMetadata,
            Some(&input(json!({"offset":0}))),
        )
        .unwrap();
    assert!(operation.url_suffix().contains("/metadata&revision="));
    let raw = br#"{"folders":[{"id":"folder","name":"Example"}],"future":{"value":false}}"#;
    let (Receipt::Chunk(chunk), _) = state
        .finish(
            operation,
            &chunk_reply(None, 0, raw.len() as u64, raw, None),
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(chunk.data, raw);
    assert_eq!(chunk.id, None);
}

#[test]
fn malformed_lists_duplicate_ids_trailing_data_and_oversize_chunks_fail_atomically() {
    let mut state = State::default();
    let operation = state
        .operation(HubAction::WpVaultList, Some(&input(json!({}))))
        .unwrap();
    assert!(
        state
            .finish(operation, &page(vec![row("same"), row("same")], None))
            .is_err()
    );
    let operation = state
        .operation(HubAction::WpVaultList, Some(&input(json!({}))))
        .unwrap();
    let mut trailing = page(vec![row("one")], None);
    trailing.extend_from_slice(b"x");
    assert!(state.finish(operation, &trailing).is_err());
    assert!(
        state
            .operation(
                HubAction::WpVaultItem,
                Some(&input(json!({"id":"one","offset":0})))
            )
            .is_err()
    );
    let operation = state
        .operation(HubAction::WpVaultList, Some(&input(json!({}))))
        .unwrap();
    assert!(
        state
            .finish(
                operation,
                &page((0..21).map(|id| row(&id.to_string())).collect(), None)
            )
            .is_err()
    );
    assert!(
        state
            .operation(
                HubAction::WpVaultList,
                Some(r#"{"lease":"x","write":true}"#)
            )
            .is_err()
    );
}

#[test]
fn access_is_an_explicit_post_without_granting_a_read_request() {
    let state = State::default();
    let operation = state
        .operation(
            HubAction::WpVaultAccess,
            Some(&input(json!({"write_enabled":true}))),
        )
        .unwrap();
    assert!(operation.url_suffix().ends_with("/access"));
}

fn write_input(extra: serde_json::Value) -> String {
    let mut value = json!({"operation_id":"1".repeat(32),"revision":revision(),"id":"record:0", "changes":[{"path":"/notes","value":"fixture-only"}]});
    value
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    input(value)
}
fn write_state() -> State {
    let mut state = State::default();
    accept_page(&mut state, vec![row("record:0")], None);
    state
}

#[test]
fn patch_preserves_raw_big_numbers_objects_and_bound_revision_if_match() {
    let mut state = write_state();
    let raw = format!(
        r#"{{"lease":"synthetic-page-lease","operation_id":"{}","revision":"{}","id":"record:0","changes":[{{"path":"/profile/number","value":1234567890123456789012345678901234567890}},{{"path":"/custom_fields/-","value":{{"empty":{{}},"array":[],"raw":1e999}}}},{{"path":"/custom_fields/-","value":{{"name":"second"}}}}]}}"#,
        "1".repeat(32),
        revision()
    );
    let mut operation = state
        .operation(HubAction::WpVaultUpdate, Some(&raw))
        .unwrap();
    assert_eq!(operation.method(), "POST");
    assert_eq!(operation.if_match(), Some(revision()));
    let body = String::from_utf8(operation.take_body()).unwrap();
    assert!(body.contains("1234567890123456789012345678901234567890"));
    assert!(body.contains(r#""empty":{},"array":[],"raw":1e999"#));
    assert!(!body.contains("lease"));
    state.admit(&operation);
    assert!(
        state
            .operation(HubAction::WpVaultUpdate, Some(&raw))
            .is_ok()
    );
    let changed = raw.replace("second", "changed");
    assert!(matches!(
        state.operation(HubAction::WpVaultUpdate, Some(&changed)),
        Err(HubError::InvalidInput)
    ));
}

#[test]
fn rejects_destructive_overlapping_duplicate_and_oversize_patch_inputs() {
    let state = write_state();
    for changes in [
        json!([{"path":"/id","value":"forged"}]),
        json!([{"path":"","value":{}}]),
        json!([{"path":"/updated","value":999}]),
        json!([{"path":"/profile","value":{}}]),
        json!([{"path":"/notes","value":true}]),
        json!([{"path":"/is_archived","value":"true"}]),
        json!([{"path":"/tags","value":[2]}]),
        json!([{"path":"/card/number","value":"one"},{"path":"/card/number","value":"two"}]),
        json!([{"path":"/profile/contact","value":"one"},{"path":"/profile/contact/name","value":"two"}]),
        json!([{"path":"/notes~2invalid","value":"two"}]),
    ] {
        assert!(
            state
                .operation(
                    HubAction::WpVaultUpdate,
                    Some(&write_input(json!({"changes":changes})))
                )
                .is_err()
        );
    }
    assert!(matches!(
        state.operation(
            HubAction::WpVaultUpdate,
            Some(&write_input(
                json!({"changes":[{"path":"/notes","value":"x".repeat(32768)}]})
            ))
        ),
        Err(HubError::TooLarge)
    ));
    assert!(
        state
            .operation(
                HubAction::WpVaultUpdate,
                Some(&write_input(json!({"operation_id":"not-hex"})))
            )
            .is_err()
    );
    assert!(
        state
            .operation(
                HubAction::WpVaultUpdate,
                Some(&write_input(json!({"revision":"b".repeat(64)})))
            )
            .is_err()
    );
    assert!(
        state
            .operation(
                HubAction::WpVaultUpdate,
                Some(&write_input(json!({"id":"record:1"})))
            )
            .is_err()
    );
    assert!(
        state
            .operation(
                HubAction::WpVaultUpdate,
                Some(&write_input(json!({"id":null})))
            )
            .is_err()
    );
    assert!(
        state
            .operation(
                HubAction::WpVaultUpdate,
                Some(&write_input(
                    json!({"id":null,"changes":[{"path":"/label","value":"New record"}]})
                ))
            )
            .is_ok()
    );
}

#[test]
fn successful_ack_is_exact_bound_and_retry_is_explicit_without_trusting_old_page() {
    let mut state = write_state();
    let raw = write_input(json!({}));
    let operation = state
        .operation(HubAction::WpVaultUpdate, Some(&raw))
        .unwrap();
    state.admit(&operation);
    let reply = json!({"schema_version":1,"operation_id":"1".repeat(32),"id":"record:0","revision":"b".repeat(64),"applied":true});
    let (Receipt::Saved(saved), _) = state
        .finish(operation, &serde_json::to_vec(&reply).unwrap())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(saved.id, "record:0");
    assert!(
        state
            .operation(
                HubAction::WpVaultItem,
                Some(&input(json!({"id":"record:0","offset":0})))
            )
            .is_err()
    );
    // Only the exact admitted write can be replayed until a fresh source page is read.
    assert!(
        state
            .operation(HubAction::WpVaultUpdate, Some(&raw))
            .is_ok()
    );
    assert!(
        state
            .operation(
                HubAction::WpVaultUpdate,
                Some(&write_input(json!({"operation_id":"2".repeat(32)})))
            )
            .is_err()
    );
    let operation = state
        .operation(HubAction::WpVaultUpdate, Some(&raw))
        .unwrap();
    let mut bad = reply;
    bad["operation_id"] = json!("2".repeat(32));
    assert!(
        state
            .finish(operation, &serde_json::to_vec(&bad).unwrap())
            .is_err()
    );
    let operation = state
        .operation(
            HubAction::WpVaultAccess,
            Some(&input(json!({"write_enabled":true}))),
        )
        .unwrap();
    assert!(
        state
            .finish(operation, br#"{"schema_version":1,"write_enabled":false}"#)
            .is_err()
    );
}

#[test]
fn private_lease_overhead_does_not_reduce_exact_http_patch_limit() {
    let state = write_state();
    let raw = write_input(json!({"changes":[{"path":"/notes","value":""}]}));
    let mut operation = state
        .operation(HubAction::WpVaultUpdate, Some(&raw))
        .unwrap();
    let empty_body_length = operation.take_body().len();
    let full = write_input(
        json!({"changes":[{"path":"/notes","value":"x".repeat(WRITE_LIMIT-empty_body_length)}]}),
    );
    assert!(full.len() > WRITE_LIMIT);
    let mut operation = state
        .operation(HubAction::WpVaultUpdate, Some(&full))
        .unwrap();
    assert_eq!(operation.take_body().len(), WRITE_LIMIT);
    let oversized = write_input(
        json!({"changes":[{"path":"/notes","value":"x".repeat(WRITE_LIMIT-empty_body_length+1)}]}),
    );
    assert!(matches!(
        state.operation(HubAction::WpVaultUpdate, Some(&oversized)),
        Err(HubError::TooLarge)
    ));
}

fn record_page(offset: u64, total: u64, folder: &str) -> Vec<u8> {
    let length = PAGE_SIZE.min((total - offset) as usize);
    let items = (offset..offset + length as u64)
        .map(|id| {
            let mut value = row(&format!("record:{id}"));
            value["archived"] = json!(folder == "archived");
            value
        })
        .collect::<Vec<_>>();
    serde_json::to_vec(&json!({"schema_version":1,"revision":revision(),"items":items,"total":total,"folder":folder,"status":archive_status(folder),"offset":offset,
        "previous_cursor":offset.checked_sub(20).map(|previous|format!("records:previous:{previous}")),"next_cursor":(offset+(length as u64)<total).then(||format!("records:{}",offset+length as u64))})).unwrap()
}
fn directory_page(offset: u64, total: u64, id: Option<&str>) -> Vec<u8> {
    let length = PAGE_SIZE.min((total - offset) as usize);
    serde_json::to_vec(&json!({"schema_version":1,"revision":revision(),"folders":(offset..offset+length as u64).map(|n|json!({"key":format!("folder:{n}"),"source_id":format!("source:{n}"),"name":format!("Real folder 日本語 {n}"),"color":"#aabbcc","filterable":true})).collect::<Vec<_>>(),"total":total,"id":id,"unfiled":false,"offset":offset,
        "previous_cursor":offset.checked_sub(20).map(|previous|format!("folders:{previous}")),"next_cursor":(offset+(length as u64)<total).then(||format!("folders:{}",offset+length as u64))})).unwrap()
}
fn load_records(
    state: &mut State,
    offset: u64,
    total: u64,
    folder: &str,
    direction: &str,
) -> WpVaultPage {
    let extra = match direction {
        "first" => json!({"folder":folder}),
        "previous" => json!({"folder":folder,"cursor":format!("records:previous:{offset}")}),
        _ => json!({"folder":folder,"cursor":format!("records:{offset}")}),
    };
    let operation = state
        .operation(HubAction::WpVaultList, Some(&input(extra)))
        .unwrap();
    let (Receipt::Page(page), _) = state
        .finish(operation, &record_page(offset, total, folder))
        .unwrap()
    else {
        panic!()
    };
    page
}
fn load_directory(state: &mut State, offset: u64, total: u64) -> WpVaultFolderPage {
    let extra = if offset == 0 && state.directory.is_none() {
        json!({})
    } else {
        json!({"cursor":format!("folders:{offset}")})
    };
    let operation = state
        .operation(HubAction::WpVaultFolders, Some(&input(extra)))
        .unwrap();
    state.admit(&operation);
    let (Receipt::Folders(page), _) = state
        .finish(operation, &directory_page(offset, total, None))
        .unwrap()
    else {
        panic!()
    };
    page
}

#[test]
fn record_window_scrolls_all_10001_entries_both_directions_with_at_most_200_ids() {
    let mut state = State::default();
    let total = 10001;
    let mut page = load_records(&mut state, 0, total, "all", "first");
    let operation = state
        .operation(
            HubAction::WpVaultItem,
            Some(&input(json!({"id":"record:0","offset":0}))),
        )
        .unwrap();
    state
        .finish(operation, &chunk_reply(Some("record:0"), 0, 2, b"{}", None))
        .unwrap();
    let mut seen = page.items.len();
    while page.cursor.is_some() {
        let next = page.offset + page.items.len() as u64;
        page = load_records(&mut state, next, total, "all", "next");
        seen += page.items.len();
        let window = state.records.as_ref().unwrap();
        assert!(window.pages.len() <= 10);
        assert!(
            window
                .pages
                .iter()
                .map(|page| page.ids.len())
                .sum::<usize>()
                <= 200
        );
    }
    assert_eq!(seen, 10001);
    assert!(state.admitted_id("record:0")); // the selected detail remains pinned
    assert!(!state.admitted_id("record:1")); // unloaded records are not admitted
    let first = state
        .records
        .as_ref()
        .unwrap()
        .pages
        .front()
        .unwrap()
        .offset;
    assert!(first > 0);
    load_records(&mut state, first - 20, total, "all", "previous");
    assert!(state.admitted_id(&format!("record:{}", first - 20)));
    assert!(!state.admitted_id("record:10000"));
    // Older retained and selected rows may still be edited at this source revision.
    assert!(
        state
            .operation(
                HubAction::WpVaultUpdate,
                Some(&write_input(json!({"id":"record:0"})))
            )
            .is_ok()
    );
    assert!(
        state
            .operation(
                HubAction::WpVaultUpdate,
                Some(&write_input(json!({"id":format!("record:{}",first-20)})))
            )
            .is_ok()
    );
    assert!(
        state
            .operation(
                HubAction::WpVaultUpdate,
                Some(&write_input(json!({"id":"record:1"})))
            )
            .is_err()
    );
}

#[test]
fn real_folder_directory_and_filtered_records_are_revision_bound_and_bounded() {
    let mut state = State::default();
    assert!(
        state
            .operation(
                HubAction::WpVaultList,
                Some(&input(json!({"folder":"folder:1"})))
            )
            .is_err()
    );
    let mut folder = load_directory(&mut state, 0, 589);
    assert_eq!(folder.folders[0].name, "Real folder 日本語 0");
    assert_eq!(folder.id, None);
    while folder.cursor.is_some() {
        folder = load_directory(&mut state, folder.offset + folder.folders.len() as u64, 589);
        assert!(state.directory.as_ref().unwrap().pages.len() <= 10);
    }
    let offset = state
        .directory
        .as_ref()
        .unwrap()
        .pages
        .front()
        .unwrap()
        .offset;
    folder = load_directory(&mut state, offset - 20, 589);
    assert_eq!(folder.offset, offset - 20);
    let operation = state
        .operation(
            HubAction::WpVaultList,
            Some(&input(json!({"folder":"folder:0"}))),
        )
        .unwrap();
    assert!(operation.url_suffix().contains("folder=folder%3A0"));
    assert!(
        operation
            .url_suffix()
            .contains(&format!("revision={}", revision()))
    );
    let (Receipt::Page(_), _) = state
        .finish(operation, &record_page(0, 61, "folder:0"))
        .unwrap()
    else {
        panic!()
    };
    load_records(&mut state, 20, 61, "folder:0", "next");
    assert!(state.admitted_id("record:0"));
    assert!(state.admitted_id("record:20"));
    assert!(
        state
            .operation(
                HubAction::WpVaultList,
                Some(&input(json!({"folder":"folder:1","cursor":"records:40"})))
            )
            .is_err()
    );
    load_records(&mut state, 0, 5, "unfiled", "first");
    assert!(!state.admitted_id("record:20"));
    assert!(state.selected.is_none());
}

#[test]
fn archive_rejects_mixed_rows_unscoped_replies_and_cursors_from_active_views() {
    let mut state = State::default();
    load_directory(&mut state, 0, 1);
    let active = load_records(&mut state, 0, 61, "all", "first");
    assert!(active.items.iter().all(|item| !item.archived));
    assert!(matches!(
        state.operation(
            HubAction::WpVaultList,
            Some(&input(json!({"folder":"archived","cursor":active.cursor}))),
        ),
        Err(HubError::StaleRequest)
    ));

    let archive_input = input(json!({"folder":"archived"}));
    let request = state
        .operation(HubAction::WpVaultList, Some(&archive_input))
        .unwrap();
    assert!(
        request
            .url_suffix()
            .contains("folder=archived&status=archived&revision=")
    );
    let mut reply: serde_json::Value =
        serde_json::from_slice(&record_page(0, 21, "archived")).unwrap();
    reply["items"][0]["archived"] = json!(false);
    assert!(matches!(
        state.finish(request, &serde_json::to_vec(&reply).unwrap()),
        Err(HubError::InvalidResponse)
    ));
    let request = state
        .operation(HubAction::WpVaultList, Some(&archive_input))
        .unwrap();
    reply["items"][0]["archived"] = json!(true);
    reply.as_object_mut().unwrap().remove("status");
    assert!(matches!(
        state.finish(request, &serde_json::to_vec(&reply).unwrap()),
        Err(HubError::InvalidResponse)
    ));

    let archive = load_records(&mut state, 0, 221, "archived", "first");
    assert_eq!(archive.total, 221);
    assert!(archive.items.iter().all(|item| item.archived));
    assert!(matches!(
        state.operation(
            HubAction::WpVaultList,
            Some(&input(json!({"folder":"all","cursor":archive.cursor}))),
        ),
        Err(HubError::StaleRequest)
    ));
    for offset in (20..220).step_by(20) {
        load_records(&mut state, offset, 221, "archived", "next");
    }
    assert_eq!(
        load_records(&mut state, 220, 221, "archived", "next")
            .items
            .len(),
        1
    );
    assert_eq!(
        load_records(&mut state, 20, 221, "archived", "previous").offset,
        20
    );
}

#[test]
fn item_folder_names_do_not_invalidate_record_and_refresh_or_save_clears_old_locators() {
    let mut state = State::default();
    load_directory(&mut state, 0, 589);
    load_records(&mut state, 0, 61, "all", "first");
    let operation = state
        .operation(
            HubAction::WpVaultItem,
            Some(&input(json!({"id":"record:0","offset":0}))),
        )
        .unwrap();
    state
        .finish(operation, &chunk_reply(Some("record:0"), 0, 2, b"{}", None))
        .unwrap();
    let mut offset = 0;
    loop {
        let extra = if offset == 0 {
            json!({"id":"record:0"})
        } else {
            json!({"id":"record:0","cursor":format!("folders:{offset}")})
        };
        let operation = state
            .operation(HubAction::WpVaultItemFolders, Some(&input(extra)))
            .unwrap();
        assert!(
            operation
                .url_suffix()
                .contains("/item-folders&limit=20&revision=")
        );
        let (Receipt::Folders(page), _) = state
            .finish(operation, &directory_page(offset, 41, Some("record:0")))
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(page.id.as_deref(), Some("record:0"));
        assert!(state.admitted_id("record:0"));
        assert!(state.selected.is_some());
        if page.cursor.is_none() {
            break;
        }
        offset += 20;
    }
    let op = state
        .operation(HubAction::WpVaultFolders, Some(&input(json!({}))))
        .unwrap();
    state.admit(&op); // full refresh fences old locators before a new network reply
    assert!(state.records.is_none() && state.selected.is_none() && state.item_folders.is_none());
    assert!(
        state
            .operation(
                HubAction::WpVaultItem,
                Some(&input(json!({"id":"record:0","offset":0})))
            )
            .is_err()
    );
    state.finish(op, &directory_page(0, 1, None)).unwrap();
    load_records(&mut state, 0, 1, "all", "first");
    let op = state
        .operation(HubAction::WpVaultUpdate, Some(&write_input(json!({}))))
        .unwrap();
    state.admit(&op);
    state.finish(op,&serde_json::to_vec(&json!({"schema_version":1,"operation_id":"1".repeat(32),"id":"record:0","revision":"b".repeat(64),"applied":true})).unwrap()).unwrap();
    assert!(state.directory.is_none() && state.records.is_none() && state.selected.is_none());
    assert!(
        state
            .operation(
                HubAction::WpVaultList,
                Some(&input(json!({"folder":"folder:0"})))
            )
            .is_err()
    );
}

#[test]
fn cursor_echo_offset_duplicate_id_and_folder_revision_fail_without_mutating_window() {
    let mut state = State::default();
    load_directory(&mut state, 0, 43);
    load_records(&mut state, 0, 61, "folder:0", "first");
    let operation = state
        .operation(
            HubAction::WpVaultList,
            Some(&input(json!({"folder":"folder:0","cursor":"records:20"}))),
        )
        .unwrap();
    let mut bad: serde_json::Value =
        serde_json::from_slice(&record_page(20, 61, "folder:0")).unwrap();
    bad["offset"] = json!(40);
    assert!(
        state
            .finish(operation, &serde_json::to_vec(&bad).unwrap())
            .is_err()
    );
    let operation = state
        .operation(
            HubAction::WpVaultList,
            Some(&input(json!({"folder":"folder:0","cursor":"records:20"}))),
        )
        .unwrap();
    let mut bad: serde_json::Value =
        serde_json::from_slice(&record_page(20, 61, "folder:0")).unwrap();
    bad["items"][0]["id"] = json!("record:0");
    assert!(
        state
            .finish(operation, &serde_json::to_vec(&bad).unwrap())
            .is_err()
    );
    assert!(state.admitted_id("record:0") && !state.admitted_id("record:20"));
    let operation = state
        .operation(
            HubAction::WpVaultFolders,
            Some(&input(json!({"cursor":"folders:20"}))),
        )
        .unwrap();
    let mut bad: serde_json::Value = serde_json::from_slice(&directory_page(20, 43, None)).unwrap();
    bad["revision"] = json!("b".repeat(64));
    assert!(
        state
            .finish(operation, &serde_json::to_vec(&bad).unwrap())
            .is_err()
    );
    assert_eq!(
        state
            .directory
            .as_ref()
            .unwrap()
            .pages
            .front()
            .unwrap()
            .offset,
        0
    );
}
