//! Elsewire's synchronous client boundary. Persist each returned state atomically,
//! before passing it to another operation. Never log inputs or outputs.

mod auth;
mod bridge;
mod community;
mod keyfile;
mod media;
mod model;
mod secret_chat;
pub use secret_chat::voice::voice;
mod security;
mod transport;

use elsewire_protocol::{self as wire, request::Op, response::Result as Reply};
use model::{Account, Message, Profile, Status};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
pub use transport::{Http, Transport};
use uuid::Uuid;

/// Error codes are allowlisted to keep server-provided diagnostics out of the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Error {
    InvalidServer,
    InvalidState,
    InvalidResponse,
    InvalidRequest,
    UnsupportedVersion,
    Unauthenticated,
    Forbidden,
    InvalidCredentials,
    InvalidCode,
    UsernameTaken,
    AccountExists,
    NotFound,
    Conflict,
    RateLimited,
    Unavailable,
    Network,
    FileError,
    FileTooLarge,
    QuotaExceeded,
    Internal,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Command {
    View,
    Code {
        email: String,
    },
    Signup {
        email: String,
        password: String,
        code: String,
        username: String,
        display_name: String,
    },
    Login {
        email: String,
        password: String,
    },
    Logout,
    Expire,
    Me,
    Update {
        username: String,
        display_name: String,
        bio: String,
    },
    Lookup {
        username: String,
    },
    Queue {
        peer: u64,
        #[serde(default)]
        text: String,
        #[serde(default)]
        attachment: Option<media::Staged>,
        #[serde(default)]
        client_tag: String,
    },
    Download {
        message_id: u64,
        path: String,
    },
    Retry {
        request_id: String,
    },
    Sync,
    Poll,
    SecretInit,
    SecretPair {
        peer: u64,
        card: String,
    },
    SecretPreference {
        enabled: bool,
    },
    SecretQueue {
        peer: u64,
        text: String,
    },
    SecretRetry {
        request_id: String,
    },
    SecretPoll,
}

#[derive(Default)]
struct Output {
    found: Option<Profile>,
    request_id: String,
    more: bool,
    unchanged: bool,
    retry_after_seconds: u32,
}

struct Client<'a> {
    transport: &'a dyn Transport,
    cancelled: &'a mut dyn FnMut() -> bool,
    account: Option<Account>,
    output: Output,
}

impl Client<'_> {
    fn rpc(&mut self, op: Op) -> Result<Reply, Error> {
        let public = matches!(op, Op::RequestCode(_) | Op::Signup(_) | Op::Login(_));
        self.exchange(op, public)
    }

    fn exchange(&mut self, op: Op, public: bool) -> Result<Reply, Error> {
        // Logout runs on the same worker. Stop between chunks and before replaying a lost reply.
        if (self.cancelled)() {
            return Err(Error::Unauthenticated);
        }
        let token = if public {
            Vec::new()
        } else {
            self.account
                .as_ref()
                .filter(|a| a.token.len() == 32)
                .ok_or(Error::Unauthenticated)?
                .token
                .clone()
        };
        let request = wire::Request {
            version: 1,
            token,
            op: Some(op),
        };
        let result = self
            .transport
            .exchange(&request)?
            .result
            .ok_or(Error::InvalidResponse)?;
        if let Reply::Error(failure) = result {
            self.output.retry_after_seconds = failure.retry_after_seconds;
            return Err(serde_json::from_value(Value::String(failure.code))
                .unwrap_or(Error::InvalidResponse));
        }
        Ok(result)
    }

    fn auth(&mut self, op: Op) -> Result<(), Error> {
        let Reply::Session(session) = self.rpc(op)? else {
            return Err(Error::InvalidResponse);
        };
        self.install_session(session, None)
    }

    fn install_session(
        &mut self,
        session: wire::Session,
        instance: Option<&str>,
    ) -> Result<(), Error> {
        let me = Profile::parse(session.profile)?;
        if let Some(instance) = instance {
            if instance != me.instance || session.expires_at_ms <= auth::now_ms()? {
                return Err(Error::InvalidResponse);
            }
            if self
                .account
                .as_ref()
                .is_some_and(|a| a.me.id != me.id || a.me.instance != me.instance)
            {
                return Err(Error::Conflict);
            }
            security::validate_device(session.device.as_ref().ok_or(Error::InvalidResponse)?)?;
        }
        if session.token.len() != 32 || session.expires_at_ms <= 0 {
            return Err(Error::InvalidResponse);
        }
        // Keep a pending send across reauthentication, never across account changes.
        if self
            .account
            .as_ref()
            .is_none_or(|a| a.me.id != me.id || a.me.instance != me.instance)
        {
            self.account = Some(Account::new(self.transport.origin(), me.clone()));
        }
        let account = self.active()?;
        let device = session.device.map(|d| d.id).unwrap_or_default();
        if account.security.device != device {
            account.security = security::Log {
                device,
                ..Default::default()
            };
        }
        account.me = me;
        account.expires_at_ms = session.expires_at_ms;
        if account.token != session.token {
            account.secret = Default::default();
        }
        account.token = session.token;
        Ok(())
    }

    fn active(&mut self) -> Result<&mut Account, Error> {
        self.account.as_mut().ok_or(Error::Unauthenticated)
    }

    fn run(&mut self, command: Command) -> Result<(), Error> {
        match command {
            Command::View => Ok(()),
            Command::Code { email } => {
                expect_ok(self.rpc(Op::RequestCode(wire::RequestCode { email }))?)
            }
            Command::Signup {
                email,
                password,
                code,
                username,
                display_name,
            } => self.auth(Op::Signup(wire::Signup {
                email,
                password,
                code,
                username,
                display_name,
            })),
            Command::Login { email, password } => {
                self.auth(Op::Login(wire::Login { email, password }))
            }
            Command::Expire => {
                // A server-rejected token cannot recover the session. Keep just the
                // unsent outbox and its peer IDs for a fresh login on this instance.
                let account = self.active()?;
                account.secret = Default::default();
                account.token.clear();
                account.expires_at_ms = 0;
                account.cursor = 0;
                account.receipts.clear();
                account
                    .messages
                    .retain(|message| message.status == Status::Pending);
                account
                    .peers
                    .retain(|peer| account.messages.iter().any(|m| m.recipient == peer.id));
                if account.messages.is_empty() {
                    self.account = None;
                }
                Ok(())
            }
            Command::Logout => {
                let result = self.rpc(Op::Logout(wire::Empty {}));
                self.account = None;
                expect_ok(result?)
            }
            Command::Me => self.refresh(Op::Me(wire::Empty {})),
            Command::Update {
                username,
                display_name,
                bio,
            } => self.refresh(Op::UpdateProfile(wire::UpdateProfile {
                username,
                display_name,
                bio,
            })),
            Command::Lookup { username } => {
                let Reply::Profile(profile) = self.rpc(Op::Lookup(wire::Lookup {
                    username: username.clone(),
                }))?
                else {
                    return Err(Error::InvalidResponse);
                };
                let peer = Profile::parse(Some(profile))?;
                let account = self.active()?;
                if peer.instance != account.me.instance
                    || !peer.username.eq_ignore_ascii_case(
                        username.trim().strip_prefix('@').unwrap_or(username.trim()),
                    )
                {
                    return Err(Error::InvalidResponse);
                }
                if peer.id != account.me.id {
                    account.upsert(peer.clone());
                    account.secret.record_lookup(peer.id);
                }
                self.output.found = Some(peer);
                Ok(())
            }
            Command::Queue {
                peer,
                text,
                attachment,
                client_tag,
            } => {
                let account = self.account.as_mut().ok_or(Error::Unauthenticated)?;
                if !account.peers.iter().any(|p| p.id == peer)
                    || text.trim().is_empty() && attachment.is_none()
                    || text.contains('\0')
                    || text.len() > 4096
                {
                    return Err(Error::InvalidRequest);
                }
                let (attachment, attachment_path) = match attachment {
                    Some(staged) => {
                        let (metadata, path) = staged.inspect(self.cancelled)?;
                        (Some(metadata), path)
                    }
                    None => (None, String::new()),
                };
                // A stock client may replay a saved send after a process restart.
                // Keep its local random ID separate from the 128-bit protocol key.
                if !client_tag.is_empty() {
                    if client_tag
                        .parse::<i64>()
                        .ok()
                        .is_none_or(|v| v == 0 || v.to_string() != client_tag)
                    {
                        return Err(Error::InvalidRequest);
                    }
                    if let Some(previous) = account
                        .messages
                        .iter()
                        .find(|m| m.sender == account.me.id && m.client_tag == client_tag)
                    {
                        if previous.recipient != peer
                            || previous.text != text
                            || previous.attachment != attachment
                        {
                            return Err(Error::Conflict);
                        }
                        self.output.request_id = previous.request_id.clone();
                        return Ok(());
                    }
                }
                let request_id = Uuid::new_v4().to_string();
                account.messages.push(Message {
                    id: 0,
                    request_id: request_id.clone(),
                    client_tag,
                    sender: account.me.id,
                    recipient: peer,
                    text,
                    attachment,
                    attachment_path,
                    status: Status::Pending,
                    accepted_at_ms: 0,
                });
                self.output.request_id = request_id;
                Ok(())
            }
            Command::Download { message_id, path } => self.download(message_id, path.as_ref()),
            Command::Retry { request_id } => self.send(request_id),
            Command::Sync => self.sync(false),
            Command::Poll => self.sync(true),
            Command::SecretInit => self.active()?.init_secret(),
            Command::SecretPair { peer, card } => self.active()?.pair_secret(peer, &card),
            Command::SecretPreference { enabled } => self.active()?.prefer_secret(enabled),
            Command::SecretQueue { peer, text } => {
                self.output.request_id = self.active()?.queue_secret(peer, text)?;
                Ok(())
            }
            Command::SecretRetry { request_id } => self.send_secret(&request_id),
            Command::SecretPoll => self.poll_secret(),
        }
    }

    fn refresh(&mut self, op: Op) -> Result<(), Error> {
        let Reply::Profile(profile) = self.rpc(op)? else {
            return Err(Error::InvalidResponse);
        };
        let me = Profile::parse(Some(profile))?;
        let account = self.active()?;
        if me.id != account.me.id || me.instance != account.me.instance {
            return Err(Error::InvalidResponse);
        }
        account.me = me;
        Ok(())
    }

    fn transmit(&mut self, op: Op) -> Result<Reply, Error> {
        // Text sends and upload chunks have stable replay keys.
        let mut result = self.rpc(op.clone());
        if result == Err(Error::Network) {
            let jitter = u64::from(Uuid::new_v4().as_bytes()[0]);
            std::thread::sleep(std::time::Duration::from_millis(150 + jitter));
            result = self.rpc(op);
        }
        result
    }

    fn send(&mut self, request_id: String) -> Result<(), Error> {
        let account = self.active()?;
        let index = account
            .messages
            .iter()
            .position(|m| m.sender == account.me.id && m.request_id == request_id)
            .ok_or(Error::NotFound)?;
        let message = &account.messages[index];
        if message.id != 0 {
            return Ok(());
        }
        let key = Uuid::parse_str(&request_id).map_err(|_| Error::InvalidState)?;
        let send = wire::Send {
            recipient: Some(wire::AccountId {
                instance: account.me.instance.clone(),
                id: message.recipient,
            }),
            text: message.text.clone(),
            request_id: key.as_bytes().to_vec(),
        };
        let result = if let Some(attachment) = message.attachment.clone() {
            if message.attachment_path.is_empty() {
                return Err(Error::FileError);
            }
            let path = message.attachment_path.clone();
            self.upload(send, attachment, &path)
        } else {
            self.transmit(Op::Send(send))
        };
        let account = self.active()?;
        match result {
            Ok(Reply::Accepted(ack)) => {
                if ack.sender.as_ref().map(|s| s.id) != Some(account.me.id)
                    || ack.request_id != key.as_bytes()
                {
                    return Err(Error::InvalidResponse);
                }
                account.merge(ack)
            }
            Ok(_) => Err(Error::InvalidResponse),
            Err(error) => {
                if matches!(
                    error,
                    Error::InvalidRequest
                        | Error::Conflict
                        | Error::NotFound
                        | Error::FileError
                        | Error::QuotaExceeded
                        | Error::FileTooLarge
                ) {
                    account.messages[index].status = Status::Failed;
                    account.messages[index].attachment_path.clear();
                }
                Err(error)
            }
        }
    }

    fn sync(&mut self, compact: bool) -> Result<(), Error> {
        let pending = !self.active()?.receipts.is_empty();
        // Only acknowledge events from the caller's last committed snapshot.
        while let Some(&message_id) = self.active()?.receipts.last() {
            expect_ok(self.rpc(Op::Delivered(wire::Delivered { message_id }))?)?;
            self.active()?.receipts.pop();
        }
        let after = self.active()?.cursor;
        let Reply::Batch(batch) = self.rpc(Op::CatchUp(wire::CatchUp { after, limit: 32 }))? else {
            return Err(Error::InvalidResponse);
        };
        if batch.events.len() > 32 || batch.events.is_empty() && batch.more {
            return Err(Error::InvalidResponse);
        }
        if batch.events.is_empty() {
            // Even an empty catch-up can follow a persisted delivery receipt.
            // Only suppress the snapshot if nothing at all was mutated.
            self.output.unchanged = compact && !pending;
            return Ok(());
        }
        let mut next = self.active()?.clone();
        for event in batch.events {
            // Event IDs may have gaps from other inboxes and rolled-back inserts.
            if event.cursor <= next.cursor || event.cursor > i64::MAX as u64 {
                return Err(Error::InvalidResponse);
            }
            next.merge(event.message.ok_or(Error::InvalidResponse)?)?;
            next.cursor = event.cursor;
        }
        self.output.more = batch.more || !next.receipts.is_empty();
        self.account = Some(next);
        Ok(())
    }

    fn finish(self, result: Result<(), Error>) -> Value {
        if self.output.unchanged && result.is_ok() {
            return json!({"error":"", "unchanged":true});
        }
        let a = self.account.as_ref();
        json!({
            "error": result.err().map(|e|json!(e)).unwrap_or(json!("")),
            "state": a.and_then(|a|serde_json::to_string(a).ok()).unwrap_or_default(),
            "secret":a.map_or_else(secret_chat::View::default, Account::secret_view),
            "me":a.map(|a| &a.me),
            "peers":a.map_or(&[][..],|a|&a.peers),
            "messages":a.map_or(&[][..],|a|&a.messages),
            "expires_at_ms":a.map_or(0,|a|a.expires_at_ms),
            "found": self.output.found,
            "request_id":self.output.request_id,
            "more":self.output.more,
            "retry_after_seconds":self.output.retry_after_seconds,
        })
    }
}

fn expect_ok(reply: Reply) -> Result<(), Error> {
    match reply {
        Reply::Ok(_) => Ok(()),
        _ => Err(Error::InvalidResponse),
    }
}

/// Execute one command on a caller-selected transport, returning an updated
/// snapshot. Preserve the old snapshot on errors that omit the state field.
/// An empty `poll` or `secret_poll` may return only success and `unchanged: true`. Keep the last
/// committed snapshot in that case. `sync` always returns a full snapshot.
/// Room operations never return a snapshot. Keep their results in memory only.
pub fn execute(transport: &dyn Transport, state: &str, command: Value) -> Value {
    execute_until(transport, state, command, &mut || false)
}

fn execute_until(
    transport: &dyn Transport,
    state: &str,
    command: Value,
    cancelled: &mut dyn FnMut() -> bool,
) -> Value {
    execute_with_key(transport, state, command, None, cancelled)
}

/// Use a portable key on the calling thread. Keep the passphrase outside JSON.
/// Supply an empty file for generation, and an exact exported file for signing.
pub fn execute_key(
    transport: &dyn Transport,
    state: &str,
    command: Value,
    passphrase: &[u8],
    file: &[u8],
) -> Value {
    execute_with_key(
        transport,
        state,
        command,
        Some((passphrase, file)),
        &mut || false,
    )
}

fn execute_with_key(
    transport: &dyn Transport,
    state: &str,
    command: Value,
    key: Option<(&[u8], &[u8])>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Value {
    auth::invalidate(
        transport.origin(),
        command["op"].as_str().unwrap_or_default(),
    );
    let account = if state.is_empty() {
        None
    } else {
        match serde_json::from_str::<Account>(state) {
            Ok(mut a) if matches!(a.version, 1..=3) && a.origin == transport.origin() => {
                if !a.restore_secret_state() {
                    return json!({"error":Error::InvalidState});
                }
                // Older clients must not replay attachment messages as plain text.
                a.version = a.version.max(2);
                Some(a)
            }
            _ => return json!({"error":Error::InvalidState}),
        }
    };
    let mut client = Client {
        transport,
        cancelled,
        account,
        output: Output::default(),
    };
    if key.is_some() || auth::handles(&command) {
        return client.authenticate(&command, key);
    }
    if command["op"]
        .as_str()
        .is_some_and(|op| op.starts_with("room_"))
    {
        return client.community(&command);
    }
    let result = serde_json::from_value(command)
        .map_err(|_| Error::InvalidRequest)
        .and_then(|op| client.run(op));
    client.finish(result)
}
