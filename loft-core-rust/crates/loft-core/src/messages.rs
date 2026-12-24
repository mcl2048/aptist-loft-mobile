use crate::{CoreState, HubError, HubMailPage, HubSnapshot};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

pub(crate) const JSON_LIMIT: u32 = 5 * 1024 * 1024;
const BODY_LIMIT: usize = 2 * 1024 * 1024;
const CHUNK: usize = 32 * 1024;
const IDS_PER_MODULE: usize = 64;
const PARTNERS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailBodyKind {
    Text,
    Html,
}

#[derive(Clone)]
pub struct MailBodyDescriptor {
    pub message_id: String,
    pub revision: String,
    pub kind: MailBodyKind,
    pub total_bytes: u32,
    pub source_truncated: bool,
    pub instance_id: u64,
}

pub struct MailBodyChunk {
    pub message_id: String,
    pub revision: String,
    pub offset: u32,
    pub total_bytes: u32,
    pub data: Vec<u8>,
    pub next_offset: Option<u32>,
    pub instance_id: u64,
}

pub(crate) struct Body {
    descriptor: MailBodyDescriptor,
    data: Zeroizing<String>,
}

impl Body {
    pub(crate) fn new(
        message_id: String,
        text: Zeroizing<String>,
        html: Zeroizing<String>,
        source_truncated: bool,
    ) -> Result<Self, HubError> {
        if text.len().saturating_add(html.len()) > BODY_LIMIT {
            return Err(HubError::TooLarge);
        }
        if text.contains('\0') || html.contains('\0') {
            return Err(HubError::InvalidResponse);
        }
        let (kind, data) = if html.is_empty() {
            (MailBodyKind::Text, text)
        } else {
            (MailBodyKind::Html, html)
        };
        Ok(Self {
            descriptor: MailBodyDescriptor {
                message_id,
                revision: format!("{:x}", Sha256::digest(data.as_bytes())),
                kind,
                total_bytes: data.len() as u32,
                source_truncated,
                instance_id: 0,
            },
            data,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageIndicator {
    pub module_id: String,
    pub scope_id: String,
    pub revision: u64,
    pub pending_count: u32,
    pub new_count: u32,
}

type Order = (u64, u64);

struct Observation {
    key: [u8; 32],
    order: Order,
    incoming: bool,
}

#[derive(Default)]
struct Ledger {
    seen: VecDeque<[u8; 32]>,
    watermarks: VecDeque<(i64, Order)>,
    indicator: Option<MessageIndicator>,
}

impl Ledger {
    fn observe(
        &mut self,
        module: &str,
        scope: &[u8; 32],
        partner: i64,
        rows: Vec<Observation>,
    ) -> Result<(), HubError> {
        let position = self.watermarks.iter().position(|(id, _)| *id == partner);
        let previous = position.map(|index| self.watermarks[index].1);
        let mut newest = previous.unwrap_or_default();
        let mut count = 0;
        for row in &rows {
            newest = newest.max(row.order);
            if row.incoming
                && previous.is_some_and(|last| row.order > last)
                && !self.seen.contains(&row.key)
            {
                count += 1;
            }
        }
        if count > 0 {
            let mut nonce = [0; 8];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| HubError::StateUnavailable)?;
            let revision = u64::from_be_bytes(nonce) & i64::MAX as u64;
            if revision == 0
                || self
                    .indicator
                    .as_ref()
                    .is_some_and(|current| current.revision == revision)
            {
                return Err(HubError::StateUnavailable);
            }
            let pending = self
                .indicator
                .as_ref()
                .map_or(0, |current| current.pending_count);
            self.indicator = Some(MessageIndicator {
                module_id: module.into(),
                scope_id: format!(
                    "{:x}",
                    Sha256::new()
                        .chain_update(scope)
                        .chain_update(module)
                        .finalize()
                ),
                revision,
                pending_count: (pending + count).min(99),
                new_count: count,
            });
        } else if let Some(current) = self.indicator.as_mut() {
            current.new_count = 0;
        }
        if let Some(index) = position {
            self.watermarks.remove(index);
        }
        if self.watermarks.len() == PARTNERS {
            self.watermarks.pop_front();
        }
        self.watermarks.push_back((partner, newest));
        for row in rows {
            if !self.seen.contains(&row.key) {
                if self.seen.len() == IDS_PER_MODULE {
                    self.seen.pop_front();
                }
                self.seen.push_back(row.key);
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct State {
    pub(crate) scope: Option<[u8; 32]>,
    pub(crate) body: Option<Body>,
    mail: Ledger,
    ping: Ledger,
}

impl State {
    pub(crate) fn bind(&mut self, scope: Option<[u8; 32]>) {
        if self.scope != scope {
            *self = Self {
                scope,
                ..Self::default()
            };
        }
    }

    pub(crate) fn publish(&mut self, body: Body) -> Result<MailBodyDescriptor, HubError> {
        static LAST_BODY_INSTANCE: AtomicU64 = AtomicU64::new(0);
        self.publish_with_counter(body, &LAST_BODY_INSTANCE)
    }

    fn publish_with_counter(
        &mut self,
        mut body: Body,
        counter: &AtomicU64,
    ) -> Result<MailBodyDescriptor, HubError> {
        self.scope.ok_or(HubError::StaleRequest)?;
        let previous = counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                last.checked_add(1)
            })
            .map_err(|_| HubError::StateUnavailable)?;
        body.descriptor.instance_id = previous + 1;
        let descriptor = body.descriptor.clone();
        self.body = Some(body);
        Ok(descriptor)
    }

    fn body(&self, id: &str, revision: &str, instance_id: u64) -> Result<&Body, HubError> {
        self.body
            .as_ref()
            .filter(|body| {
                body.descriptor.instance_id == instance_id
                    && body.descriptor.message_id == id
                    && body.descriptor.revision == revision
            })
            .ok_or(HubError::StaleRequest)
    }

    pub(crate) fn indicators(&self) -> Vec<MessageIndicator> {
        self.mail
            .indicator
            .iter()
            .chain(&self.ping.indicator)
            .cloned()
            .collect()
    }

    pub(crate) fn observe_mail(
        &mut self,
        page: &HubMailPage,
        wordpress: bool,
    ) -> Result<(), HubError> {
        let mut rows = Vec::with_capacity(page.messages.len());
        for row in &page.messages {
            let stamp = if wordpress {
                row.received_at.parse::<u64>().ok().filter(|date| *date > 0)
            } else {
                utc_stamp(&row.received_at)
            };
            let Some(stamp) = stamp else {
                return Ok(());
            };
            rows.push(Observation {
                key: Sha256::digest(row.id.as_bytes()).into(),
                order: (stamp, 0),
                incoming: true,
            });
        }
        self.mail.observe(
            "mail",
            self.scope.as_ref().ok_or(HubError::StaleRequest)?,
            0,
            rows,
        )
    }

    pub(crate) fn observe_ping(
        &mut self,
        partner: i64,
        owner: i64,
        data: &Value,
    ) -> Result<(), HubError> {
        let Some(values) = data.as_array().filter(|values| values.len() <= 10) else {
            return Ok(());
        };
        if owner <= 0 || partner == 0 || partner == owner {
            return Ok(());
        }
        let mut rows = Vec::with_capacity(values.len());
        for row in values {
            let (Some(id), Some(date), Some(mine), Some(sender), Some(recipient)) = (
                row["id"].as_u64(),
                row["date"].as_u64(),
                row["is_mine"].as_bool(),
                row["sender"].as_i64(),
                row["recipient_id"].as_i64(),
            ) else {
                return Ok(());
            };
            let peers = if mine {
                (owner, partner)
            } else {
                (partner, owner)
            };
            if id == 0
                || date == 0
                || (sender, recipient) != peers
                || rows.iter().any(|item: &Observation| item.order.1 == id)
            {
                return Ok(());
            }
            rows.push(Observation {
                key: Sha256::digest(id.to_be_bytes()).into(),
                order: (date, id),
                incoming: !mine,
            });
        }
        self.ping.observe(
            "ping",
            self.scope.as_ref().ok_or(HubError::StaleRequest)?,
            partner,
            rows,
        )
    }
}

fn utc_stamp(value: &str) -> Option<u64> {
    let shape = b"0000-00-00T00:00:00.000Z";
    if value.len() != shape.len()
        || !value.bytes().zip(shape).all(|(byte, expected)| {
            if *expected == b'0' {
                byte.is_ascii_digit()
            } else {
                byte == *expected
            }
        })
    {
        return None;
    }
    let year = value[..4].parse::<u32>().ok()?;
    let month = value[5..7].parse::<u32>().ok()?;
    let day = value[8..10].parse::<u32>().ok()?;
    let max_day = match month {
        2 if year.is_multiple_of(400) || (year.is_multiple_of(4) && !year.is_multiple_of(100)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if day == 0
        || day > max_day
        || &value[11..13] > "23"
        || &value[14..16] > "59"
        || &value[17..19] > "59"
    {
        return None;
    }
    Some(
        value
            .bytes()
            .filter(u8::is_ascii_digit)
            .fold(0, |stamp, byte| stamp * 10 + u64::from(byte - b'0')),
    )
}

impl CoreState {
    pub fn mail_body_chunk(
        &mut self,
        message_id: &str,
        revision: &str,
        offset: u32,
        instance_id: u64,
    ) -> Result<MailBodyChunk, HubError> {
        self.refresh_message_scope();
        let body = self.messages.body(message_id, revision, instance_id)?;
        let start = offset as usize;
        let bytes = body.data.as_bytes();
        if start != 0 && start >= bytes.len() {
            return Err(HubError::InvalidInput);
        }
        let end = (start + CHUNK).min(bytes.len());
        Ok(MailBodyChunk {
            message_id: message_id.into(),
            revision: revision.into(),
            offset,
            total_bytes: body.descriptor.total_bytes,
            data: bytes[start..end].to_vec(),
            next_offset: (end < bytes.len()).then_some(end as u32),
            instance_id: body.descriptor.instance_id,
        })
    }

    pub fn clear_mail_body(
        &mut self,
        message_id: &str,
        revision: &str,
        instance_id: u64,
    ) -> Result<(), HubError> {
        self.refresh_message_scope();
        self.messages.body(message_id, revision, instance_id)?;
        self.messages.body = None;
        Ok(())
    }

    pub fn acknowledge_messages(
        &mut self,
        module_id: &str,
        revision: u64,
    ) -> Result<HubSnapshot, HubError> {
        self.refresh_message_scope();
        let ledger = match module_id {
            "mail" => &mut self.messages.mail,
            "ping" => &mut self.messages.ping,
            _ => return Err(HubError::InvalidInput),
        };
        ledger
            .indicator
            .take_if(|item| item.revision == revision)
            .ok_or(HubError::StaleRequest)?;
        Ok(self.hub_snapshot())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_body() -> Body {
        Body::new(
            "same".into(),
            Zeroizing::new("same".into()),
            Zeroizing::default(),
            false,
        )
        .unwrap()
    }

    #[test]
    fn body_instances_survive_scope_changes_and_core_recreation() {
        let mut state = State::default();
        state.bind(Some([1; 32]));
        let original = state.publish(sample_body()).unwrap();
        state.bind(None);
        assert!(state.body.is_none());
        state.bind(Some([2; 32]));
        let replacement = state.publish(sample_body()).unwrap();
        assert!(replacement.instance_id > original.instance_id);
        assert_eq!(
            state
                .body("same", &original.revision, original.instance_id)
                .err(),
            Some(HubError::StaleRequest)
        );
        let mut reopened = State::default();
        reopened.bind(Some([2; 32]));
        assert!(reopened.publish(sample_body()).unwrap().instance_id > replacement.instance_id);
    }

    #[test]
    fn body_instance_exhaustion_never_wraps_or_installs_a_successor() {
        let counter = AtomicU64::new(u64::MAX - 1);
        let mut state = State::default();
        assert_eq!(
            state.publish_with_counter(sample_body(), &counter).err(),
            Some(HubError::StaleRequest)
        );
        state.bind(Some([1; 32]));
        let last = state.publish_with_counter(sample_body(), &counter).unwrap();
        assert_eq!(last.instance_id, u64::MAX);
        state.bind(Some([2; 32]));
        assert_eq!(
            state.publish_with_counter(sample_body(), &counter).err(),
            Some(HubError::StateUnavailable)
        );
        assert!(state.body.is_none());
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn discovery_caps_partners_ids_and_counts_and_rebaselines_after_eviction() {
        let mut state = State::default();
        state.bind(Some([9; 32]));
        let page = |partner, id| json!([{"sender":partner,"recipient_id":1,"is_mine":false,"id":id,"date":1790000000+id}]);
        for partner in 2..=100i64 {
            state
                .observe_ping(partner, 1, &page(partner, partner))
                .unwrap();
        }
        state.observe_ping(2, 1, &page(2, 150)).unwrap();
        assert!(state.indicators().is_empty());
        for id in 151..=300 {
            state.observe_ping(2, 1, &page(2, id)).unwrap();
        }
        assert_eq!(state.indicators()[0].pending_count, 99);
        assert_eq!(state.ping.seen.len(), IDS_PER_MODULE);
        assert_eq!(state.ping.watermarks.len(), PARTNERS);
        state.bind(None);
        assert!(state.indicators().is_empty());
        assert!(state.ping.seen.is_empty());
    }
}
