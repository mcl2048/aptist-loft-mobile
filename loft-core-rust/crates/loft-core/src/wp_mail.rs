use crate::hub::mail::clean_text;
use crate::{HubAction, HubError, HubMailMessage, HubMailPage, HubMailSummary};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write;
use zeroize::Zeroizing;

const PAGE_SIZE: usize = 20;
const PREVIEW_BYTES: usize = 16 * 1024;
const LIST: &str = "/?rest_route=/loft-io/v1/mailbox/list";
const MESSAGE: &str = "/?rest_route=/loft-io/v1/mailbox/message";

#[derive(Default)]
pub(crate) struct State {
    page: Option<PageIndex>,
}

struct PageIndex {
    folder: &'static str,
    next_page: Option<u32>,
    rows: Vec<Row>,
}

pub(crate) struct Operation(Query);

enum Query {
    Page {
        folder: &'static str,
        page: u32,
    },
    Message {
        key: String,
        id: String,
        account_id: String,
    },
}

impl Operation {
    pub(crate) fn first_inbox(&self) -> bool {
        matches!(
            self.0,
            Query::Page {
                folder: "inbox",
                page: 1
            }
        )
    }

    pub(crate) fn url_suffix(&self) -> String {
        match &self.0 {
            Query::Page { folder, page } => format!("{LIST}&box={folder}&page={page}"),
            Query::Message { id, account_id, .. } => format!(
                "{MESSAGE}&id={}&account_id={}",
                query_value(id),
                query_value(account_id)
            ),
        }
    }

    pub(crate) fn response_limit(&self) -> u32 {
        match &self.0 {
            Query::Page { .. } => 320 * 1024,
            Query::Message { .. } => crate::messages::JSON_LIMIT,
        }
    }
}

pub(crate) enum Receipt {
    Page(HubMailPage),
    Message(Box<HubMailMessage>, crate::messages::Body),
}

#[derive(Deserialize)]
struct Page {
    success: Option<bool>,
    #[serde(rename = "error")]
    _error: Option<()>,
    data: Vec<Row>,
    next_page: Option<u32>,
    session_expires_at: Option<u64>,
}

#[derive(Deserialize)]
struct Row {
    uid: String,
    account_id: String,
    subject: String,
    from: String,
    date: i64,
    flags: String,
    #[serde(skip)]
    key: String,
}

impl Row {
    fn validate(&mut self) -> Result<(), HubError> {
        if !valid_identifier(&self.uid, 512)
            || !matches!(self.account_id.as_str(), "cloud" | "local")
        {
            return Err(HubError::InvalidResponse);
        }
        let mut hash = Sha256::new();
        hash.update(self.account_id.as_bytes());
        hash.update([0]);
        hash.update(self.uid.as_bytes());
        self.key = format!("{:x}", hash.finalize());
        self.from = clean_text(&self.from, 256, false);
        self.subject = clean_text(&self.subject, 512, false);
        Ok(())
    }

    fn summary(&self, folder: &str) -> HubMailSummary {
        HubMailSummary {
            id: self.key.clone(),
            from: self.from.clone(),
            to: String::new(),
            subject: self.subject.clone(),
            received_at: self.date.to_string(),
            read: self.flags == "read",
            folder: folder.into(),
            attachment_count: 0,
            size: 0,
        }
    }
}

#[derive(Deserialize)]
struct Message {
    success: Option<bool>,
    #[serde(rename = "error")]
    _error: Option<()>,
    #[serde(deserialize_with = "crate::hub::secret")]
    body_text: Zeroizing<String>,
    #[serde(deserialize_with = "crate::hub::secret")]
    body_html: Zeroizing<String>,
    #[serde(default)]
    truncated: bool,
    session_expires_at: Option<u64>,
}

impl State {
    pub(crate) fn operation(
        &self,
        action: HubAction,
        input: Option<&str>,
    ) -> Result<Operation, HubError> {
        let folder = match action {
            HubAction::MailInbox => "inbox",
            HubAction::MailTrash => "trash",
            HubAction::MailMessage => {
                let row = self
                    .page
                    .as_ref()
                    .and_then(|page| page.rows.iter().find(|row| Some(row.key.as_str()) == input))
                    .ok_or(HubError::InvalidInput)?;
                return Ok(Operation(Query::Message {
                    key: row.key.clone(),
                    id: row.uid.clone(),
                    account_id: row.account_id.clone(),
                }));
            }
            _ => return Err(HubError::InvalidInput),
        };
        let page = match input {
            None => 1,
            Some(cursor) => self
                .page
                .as_ref()
                .filter(|index| index.folder == folder)
                .and_then(|index| index.next_page)
                .filter(|page| page.to_string() == cursor)
                .ok_or(HubError::InvalidInput)?,
        };
        Ok(Operation(Query::Page { folder, page }))
    }

    pub(crate) fn finish(
        &mut self,
        operation: Operation,
        body: &[u8],
    ) -> Result<(Receipt, Option<u64>), HubError> {
        match operation.0 {
            Query::Page { folder, page } => {
                let Page {
                    success,
                    mut data,
                    next_page,
                    session_expires_at,
                    ..
                } = serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                if success == Some(false)
                    || data.len() > PAGE_SIZE
                    || next_page.is_some_and(|next| Some(next) != page.checked_add(1))
                {
                    return Err(HubError::InvalidResponse);
                }
                let mut keys = BTreeSet::new();
                for row in &mut data {
                    row.validate()?;
                    if !keys.insert(row.key.clone()) {
                        return Err(HubError::InvalidResponse);
                    }
                }
                let messages = data.iter().map(|row| row.summary(folder)).collect();
                self.page = Some(PageIndex {
                    folder,
                    next_page,
                    rows: data,
                });
                Ok((
                    Receipt::Page(HubMailPage {
                        folder: folder.into(),
                        messages,
                        cursor: next_page.map(|next| next.to_string()),
                    }),
                    session_expires_at,
                ))
            }
            Query::Message { key, .. } => {
                let summary = self
                    .page
                    .as_ref()
                    .and_then(|page| {
                        page.rows
                            .iter()
                            .find(|row| row.key == key)
                            .map(|row| row.summary(page.folder))
                    })
                    .ok_or(HubError::StaleRequest)?;
                let Message {
                    success,
                    body_text,
                    body_html,
                    truncated: source_truncated,
                    session_expires_at,
                    ..
                } = serde_json::from_slice(body).map_err(|_| HubError::InvalidResponse)?;
                if success == Some(false) {
                    return Err(HubError::InvalidResponse);
                }
                let text = clean_text(&body_text, PREVIEW_BYTES, true);
                let truncated = source_truncated
                    || body_text.len() > PREVIEW_BYTES
                    || body_html.len() > PREVIEW_BYTES;
                let html = (!body_html.is_empty() && body_html.len() <= PREVIEW_BYTES)
                    .then(|| body_html.to_string());
                let body = crate::messages::Body::new(key, body_text, body_html, source_truncated)?;
                Ok((
                    Receipt::Message(
                        Box::new(HubMailMessage {
                            summary,
                            text,
                            html,
                            truncated,
                            attachments: Vec::new(),
                        }),
                        body,
                    ),
                    session_expires_at,
                ))
            }
        }
    }
}

fn valid_identifier(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.chars().all(|character| !character.is_control())
}

fn query_value(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

#[cfg(test)]
mod tests;
