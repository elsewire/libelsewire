use crate::{Error, media::Attachment};
use elsewire_protocol as wire;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Account {
    pub version: u8,
    pub origin: String,
    pub token: Vec<u8>,
    pub expires_at_ms: i64,
    pub me: Profile,
    pub peers: Vec<Profile>,
    pub messages: Vec<Message>,
    pub cursor: u64,
    pub receipts: Vec<u64>,
    #[serde(default)]
    pub security: crate::security::Log,
    #[serde(default = "crate::secret_chat::State::legacy")]
    pub secret: crate::secret_chat::State,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Profile {
    pub id: u64,
    pub instance: String,
    pub username: String,
    pub display_name: String,
    pub bio: String,
}

impl Profile {
    pub fn parse(profile: Option<wire::Profile>) -> Result<Self, Error> {
        let p = profile.ok_or(Error::InvalidResponse)?;
        let account = p.account.ok_or(Error::InvalidResponse)?;
        if account.id == 0
            || account.id > i64::MAX as u64
            || account.instance.is_empty()
            || p.username.is_empty()
        {
            return Err(Error::InvalidResponse);
        }
        Ok(Self {
            id: account.id,
            instance: account.instance,
            username: p.username,
            display_name: p.display_name,
            bio: p.bio,
        })
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Message {
    pub id: u64,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_tag: String,
    pub sender: u64,
    pub recipient: u64,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<Attachment>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub attachment_path: String,
    pub accepted_at_ms: i64,
    pub status: Status,
}

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    Pending,
    Failed,
    Accepted,
    Delivered,
}

impl Account {
    pub fn new(origin: &str, me: Profile) -> Self {
        Self {
            version: 2,
            origin: origin.into(),
            token: vec![],
            expires_at_ms: 0,
            me,
            peers: vec![],
            messages: vec![],
            cursor: 0,
            receipts: vec![],
            security: Default::default(),
            secret: Default::default(),
        }
    }

    pub fn upsert(&mut self, peer: Profile) {
        if let Some(old) = self.peers.iter_mut().find(|p| p.id == peer.id) {
            *old = peer;
        } else {
            self.peers.push(peer);
        }
    }

    pub fn merge(&mut self, value: wire::Message) -> Result<(), Error> {
        let local_id = |party: Option<wire::AccountId>| {
            party
                .filter(|p| p.id > 0 && p.id <= i64::MAX as u64 && p.instance == self.me.instance)
                .map(|p| p.id)
                .ok_or(Error::InvalidResponse)
        };
        let sender = local_id(value.sender)?;
        let recipient = local_id(value.recipient)?;
        let id = value.message_id;
        let request_id = Uuid::from_slice(&value.request_id)
            .map_err(|_| Error::InvalidResponse)?
            .to_string();
        let incoming = recipient == self.me.id;
        let (peer, username) = if incoming {
            (sender, value.sender_username)
        } else {
            (recipient, value.recipient_username)
        };
        let attachment = value.attachment.map(Attachment::try_from).transpose()?;
        if id == 0
            || id > i64::MAX as u64
            || sender == recipient
            || !incoming && sender != self.me.id
            || value.text.trim().is_empty() && attachment.is_none()
            || value.text.contains('\0')
            || value.text.len() > 4096
            || username.is_empty()
            || value.accepted_at_ms <= 0
        {
            return Err(Error::InvalidResponse);
        }
        let status = if value.delivered {
            Status::Delivered
        } else {
            Status::Accepted
        };
        let matches_key = |m: &Message| m.sender == sender && m.request_id == request_id;
        let by_id = self.messages.iter().position(|m| m.id == id);
        let by_key = self.messages.iter().position(matches_key);
        if by_id.is_some() && by_id != by_key {
            return Err(Error::InvalidResponse);
        }
        if let Some(index) = by_key {
            let old = &mut self.messages[index];
            if old.recipient != recipient
                || old.text != value.text
                || old.attachment != attachment
                || old.id != 0 && (old.id != id || old.accepted_at_ms != value.accepted_at_ms)
            {
                return Err(Error::InvalidResponse);
            }
            old.id = id;
            old.attachment_path.clear();
            old.accepted_at_ms = value.accepted_at_ms;
            if old.status != Status::Delivered {
                old.status = status;
            }
        } else {
            self.messages.push(Message {
                id,
                request_id,
                client_tag: String::new(),
                sender,
                recipient,
                text: value.text,
                attachment,
                attachment_path: String::new(),
                accepted_at_ms: value.accepted_at_ms,
                status,
            });
        }
        if incoming && !value.delivered && !self.receipts.contains(&id) {
            self.receipts.push(id);
        }
        // A message contains a historical username. Keep any explicitly resolved profile.
        if !self.peers.iter().any(|p| p.id == peer) {
            self.peers.push(Profile {
                id: peer,
                instance: self.me.instance.clone(),
                display_name: username.clone(),
                username,
                bio: String::new(),
            });
        }
        Ok(())
    }
}
