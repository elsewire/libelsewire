//! Secret Chats have their own pins, history, outbox and inbox cursor. Only
//! the opaque account snapshot includes private keys and pending ciphertext.
mod crypto;
mod direct;
pub(crate) mod voice;

use crate::{Account, Client, Error, Op, Reply, wire};
use crypto::{Card, Device};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use uuid::Uuid;
use wire::secret_request::Action;

#[derive(Clone, Default, Deserialize, Serialize)]
pub(crate) struct State {
    enabled: bool,
    device: Option<Device>,
    lookups: BTreeSet<u64>,
    peers: Vec<Card>,
    messages: Vec<Message>,
    cursor: u64,
    // Rebuild from committed history. Never trust a second persisted copy.
    #[serde(skip)]
    seen: HashSet<(u64, Uuid)>,
    #[serde(skip)]
    missing: bool,
}

#[derive(Clone, Deserialize, Serialize)]
struct Message {
    peer: u64,
    request_id: String,
    outgoing: bool,
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<Vec<u8>>,
}

// Project borrowed plaintext once. The public view must never serialize
// private keys, mailbox fields or pending envelopes from the snapshot.
#[derive(Default, Serialize)]
pub(crate) struct View<'a> {
    enabled: bool,
    card: String,
    peers: Vec<u64>,
    messages: Vec<MessageView<'a>>,
}

#[derive(Serialize)]
struct MessageView<'a> {
    peer: u64,
    request_id: &'a str,
    outgoing: bool,
    text: &'a str,
    status: &'static str,
}

fn valid_text(text: &str) -> bool {
    text.len() <= 4096 && !text.trim().is_empty() && !text.contains('\0')
}

fn valid_request(id: Uuid) -> bool {
    id.get_version() == Some(uuid::Version::Random) && id.get_variant() == uuid::Variant::RFC4122
}

impl Message {
    fn restored_id(&self) -> Option<Uuid> {
        let id = Uuid::try_parse_ascii(self.request_id.as_bytes()).ok()?;
        if !valid_request(id)
            || id.hyphenated().encode_lower(&mut Uuid::encode_buffer()) != self.request_id.as_str()
            || !valid_text(&self.text)
            || self
                .pending
                .as_ref()
                .is_some_and(|bytes| !self.outgoing || bytes.len() != self.text.len() + 48)
        {
            return None;
        }
        Some(id)
    }
}

impl State {
    // Only snapshots written before version 3 may omit the entire section.
    pub(crate) fn legacy() -> Self {
        Self {
            missing: true,
            ..Self::default()
        }
    }

    pub fn record_lookup(&mut self, peer: u64) {
        // Cloud message history may include an unverified historical username.
        self.lookups.insert(peer);
    }

    fn peer(&self, id: u64) -> Option<&Card> {
        self.peers.iter().find(|p| p.id == id)
    }

    fn receive(&mut self, instance: &str, envelope: wire::SecretEnvelope) -> Option<()> {
        let sender = envelope.sender.filter(|s| s.instance == instance)?;
        let peer = self.peer(sender.id)?;
        if peer.mailbox != envelope.sender_mailbox.as_slice() {
            return None;
        }
        let id = Uuid::from_slice(&envelope.request_id).ok()?;
        let key = (peer.id, id);
        if !valid_request(id) || self.seen.contains(&key) {
            return None;
        }
        let text = self.device.as_ref()?.open(peer, id, &envelope.ciphertext)?;
        // A forged envelope must not consume the real sender's replay key.
        self.seen.insert(key);
        self.messages.push(Message {
            peer: sender.id,
            outgoing: false,
            request_id: id.to_string(),
            text,
            pending: None,
        });
        Some(())
    }
}

impl Account {
    pub fn restore_secret_state(&mut self) -> bool {
        let state = &self.secret;
        if state.missing && self.version >= 3
            || state.enabled && (self.version < 3 || self.token.len() != 32)
        {
            return false;
        }
        let Some(device) = &state.device else {
            return state.messages.is_empty() && state.peers.is_empty() && state.cursor == 0;
        };
        if self.version != 3
            || self.token.len() != 32
            || !device.valid_for(self)
            || state.cursor > i64::MAX as u64
            || state.peers.is_empty() && state.cursor != 0
        {
            return false;
        }
        let mut ids = HashSet::new();
        let mut keys = HashSet::new();
        let mut mailboxes = HashSet::new();
        for pin in &state.peers {
            if pin.id == 0
                || pin.id > i64::MAX as u64
                || device.card.overlaps(pin)
                || !state.lookups.contains(&pin.id)
                || !ids.insert(pin.id)
                || !keys.insert(pin.public)
                || !mailboxes.insert(pin.mailbox)
                || !pin.valid_for(self)
            {
                return false;
            }
        }
        let known: HashSet<_> = self
            .peers
            .iter()
            .filter(|p| p.instance == self.me.instance)
            .map(|p| p.id)
            .collect();
        if !ids.is_subset(&known) {
            return false;
        }
        let mut seen = HashSet::with_capacity(state.messages.len());
        for message in &state.messages {
            let Some(id) = message.restored_id() else {
                return false;
            };
            // Retries identify outgoing messages across all recipients by UUID.
            let sender = if message.outgoing {
                self.me.id
            } else {
                message.peer
            };
            if !ids.contains(&message.peer) || !seen.insert((sender, id)) {
                return false;
            }
        }
        self.secret.seen = seen;
        true
    }

    fn secret_session(&self) -> Result<(), Error> {
        if self.token.len() == 32 && self.expires_at_ms > crate::auth::now_ms()? {
            Ok(())
        } else {
            Err(Error::Unauthenticated)
        }
    }

    pub fn secret_view(&self) -> View<'_> {
        // The adapter commits an explicit expire after session loss. Never
        // expose history while restoring a snapshot past its local deadline.
        if self.secret_session().is_err() {
            return View::default();
        }
        let state = &self.secret;
        View {
            enabled: state.enabled,
            card: state
                .device
                .as_ref()
                .map(|d| d.card.encode())
                .unwrap_or_default(),
            peers: state.peers.iter().map(|p| p.id).collect(),
            messages: state
                .messages
                .iter()
                .map(|m| MessageView {
                    peer: m.peer,
                    request_id: &m.request_id,
                    outgoing: m.outgoing,
                    text: &m.text,
                    status: if m.pending.is_some() {
                        "pending"
                    } else {
                        "accepted"
                    },
                })
                .collect(),
        }
    }

    pub fn prefer_secret(&mut self, enabled: bool) -> Result<(), Error> {
        self.secret_session()?;
        // A pre-Secret Chats client would silently drop the keys and preference.
        self.version = 3;
        self.secret.enabled = enabled;
        Ok(())
    }

    pub fn init_secret(&mut self) -> Result<(), Error> {
        self.secret_session()?;
        self.version = 3;
        if self.secret.device.is_none() {
            self.secret.device = Some(Device::generate(self));
        }
        Ok(())
    }

    pub fn pair_secret(&mut self, peer: u64, input: &str) -> Result<(), Error> {
        self.secret_session()?;
        let device = self.secret.device.as_ref().ok_or(Error::InvalidRequest)?;
        if !self.secret.lookups.contains(&peer)
            || peer == 0
            || peer > i64::MAX as u64
            || !self
                .peers
                .iter()
                .any(|p| p.id == peer && p.instance == self.me.instance)
        {
            return Err(Error::InvalidRequest);
        }
        let card = Card::parse(self, peer, input).ok_or(Error::InvalidRequest)?;
        if device.card.overlaps(&card) {
            return Err(Error::InvalidRequest);
        }
        if self.secret.peers.contains(&card) {
            return Ok(());
        }
        if self.secret.peers.iter().any(|pin| pin.overlaps(&card)) {
            return Err(Error::Conflict);
        }
        self.secret.peers.push(card);
        // Messages from this sender could have arrived before we paired.
        // Re-read the inbox, retaining authenticated request IDs in history.
        self.secret.cursor = 0;
        Ok(())
    }

    pub fn queue_secret(&mut self, peer: u64, text: String) -> Result<String, Error> {
        self.secret_session()?;
        let device = self.secret.device.as_ref().ok_or(Error::InvalidRequest)?;
        let pin = self.secret.peer(peer).ok_or(Error::InvalidRequest)?;
        let id = Uuid::new_v4();
        let ciphertext = device.seal(pin, id, &text)?;
        self.secret.messages.push(Message {
            peer,
            outgoing: true,
            request_id: id.to_string(),
            text,
            pending: Some(ciphertext),
        });
        Ok(id.to_string())
    }
}

fn request(action: Action) -> Op {
    Op::Secret(wire::SecretRequest {
        actor_mailbox: vec![],
        action: Some(action),
    })
}

impl Client<'_> {
    pub fn send_secret(&mut self, request_id: &str) -> Result<(), Error> {
        let a = self.active()?;
        a.secret_session()?;
        let index = a
            .secret
            .messages
            .iter()
            .position(|m| m.outgoing && m.request_id == request_id)
            .ok_or(Error::NotFound)?;
        let message = &a.secret.messages[index];
        let Some(ciphertext) = &message.pending else {
            return Ok(());
        };
        let peer = a.secret.peer(message.peer).ok_or(Error::InvalidState)?;
        let send = wire::SecretSend {
            recipient: Some(wire::AccountId {
                instance: a.me.instance.clone(),
                id: peer.id,
            }),
            recipient_mailbox: peer.mailbox.to_vec(),
            request_id: Uuid::parse_str(request_id)
                .map_err(|_| Error::InvalidState)?
                .into_bytes()
                .to_vec(),
            ciphertext: ciphertext.clone(),
        };
        let reply = self.transmit(request(Action::Send(send)))?;
        if reply != Reply::Secret(wire::SecretResult::default()) {
            return Err(Error::InvalidResponse);
        }
        self.active()?.secret.messages[index].pending = None;
        Ok(())
    }

    pub fn poll_secret(&mut self) -> Result<(), Error> {
        let a = self.active()?;
        a.secret_session()?;
        if a.secret.peers.is_empty() {
            self.output.unchanged = true;
            return Ok(());
        }
        let after = a.secret.cursor;
        let Reply::Secret(page) = self.rpc(request(Action::Poll(wire::SecretPoll { after })))?
        else {
            return Err(Error::InvalidResponse);
        };
        if page.envelopes.len() > 50 || page.envelopes.is_empty() && page.more {
            return Err(Error::InvalidResponse);
        }
        // Validate the entire cursor sequence before mutating local state.
        let mut cursor = after;
        for envelope in &page.envelopes {
            if envelope.id <= cursor || envelope.id > i64::MAX as u64 {
                return Err(Error::InvalidResponse);
            }
            cursor = envelope.id;
        }
        self.output.more = page.more;
        self.output.unchanged = page.envelopes.is_empty();
        let a = self.active()?;
        for envelope in page.envelopes {
            // Invalid or unpaired envelopes cannot block later valid messages.
            let _ = a.secret.receive(&a.me.instance, envelope);
        }
        a.secret.cursor = cursor;
        Ok(())
    }
}
