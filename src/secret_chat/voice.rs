//! Foreground voice for one pinned Secret Chat on a dedicated worker.
mod media;
mod signal;

use super::{Account, Card, Device, Error, Op, Reply, Uuid, wire};
use crate::{Http, Transport, auth::now_ms};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use media::{Media, PCM};
use serde_json::{Value, json};
use signal::{Identity, Incoming, Keys};
use std::cell::RefCell;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

// A stalled relay must release the foreground worker promptly for teardown.
const HTTP_TIMEOUT: Duration = Duration::from_secs(1);
const RETRY: Duration = Duration::from_secs(1);
const LIVENESS: Duration = Duration::from_secs(12);
const MAX_CALL: Duration = Duration::from_secs(30 * 60);

thread_local! {
    static SESSION: RefCell<Option<Session<Http>>> = const { RefCell::new(None) };
}

/// Run a standalone voice command on the same thread for the lifetime of the
/// conversation. Close on leaving the chat, changing login or changing consent.
pub fn voice(command: Value) -> Value {
    SESSION.with_borrow_mut(|slot| {
        dispatch(slot, &command).unwrap_or_else(|error| {
            *slot = None;
            json!({"error":error})
        })
    })
}

fn dispatch(slot: &mut Option<Session<Http>>, cmd: &Value) -> Result<Value, Error> {
    if cmd["op"] != "voice" {
        return Err(Error::InvalidRequest);
    }
    let action = cmd["action"].as_str().ok_or(Error::InvalidRequest)?;
    match action {
        "open" => {
            if slot.is_some() {
                return Err(Error::Conflict);
            }
            let server = cmd["server"].as_str().ok_or(Error::InvalidServer)?;
            let session = Session::open(Http::with_timeout(server, HTTP_TIMEOUT)?, cmd)?;
            *slot = Some(session);
            Ok(json!({"phase":"idle","route":"relay"}))
        }
        "close" => {
            if let Some(mut session) = slot.take() {
                session.hangup();
            }
            Ok(json!({"phase":"closed","route":"relay"}))
        }
        _ => slot
            .as_mut()
            .ok_or(Error::InvalidState)?
            .command(action, cmd),
    }
}

struct Session<T> {
    transport: T,
    token: Zeroizing<Vec<u8>>,
    expires: i64,
    identity: Identity,
    call: Option<Call>,
    last_relay: Instant,
    retry_relay: Option<(Instant, Error)>,
}

struct Call {
    id: Uuid,
    stage: Stage,
    deadline: Instant,
    retry: Option<(Vec<u8>, Instant)>,
}

enum Stage {
    Dialing(Box<signal::Outgoing>),
    Ringing(Box<Incoming>),
    Connected(Box<Media>),
}

impl Call {
    fn connected(id: Uuid, keys: Keys, lab: bool) -> Self {
        Self {
            id,
            stage: Stage::Connected(Box::new(Media::new(keys, lab))),
            deadline: Instant::now() + MAX_CALL,
            retry: None,
        }
    }

    fn media(&mut self) -> Option<&mut Media> {
        match &mut self.stage {
            Stage::Connected(media) => Some(media),
            _ => None,
        }
    }

    fn expired(&self) -> bool {
        Instant::now() >= self.deadline
            || match &self.stage {
                Stage::Connected(media) => {
                    media.heard.unwrap_or(self.deadline - MAX_CALL).elapsed() >= LIVENESS
                }
                _ => false,
            }
    }
}

impl<T: Transport> Session<T> {
    fn open(transport: T, cmd: &Value) -> Result<Self, Error> {
        let state = cmd["state"].as_str().ok_or(Error::InvalidState)?;
        let mut a: Account = serde_json::from_str(state).map_err(|_| Error::InvalidState)?;
        if a.version != 3 || a.origin != transport.origin() || !a.restore_secret_state() {
            return Err(Error::InvalidState);
        }
        a.secret_session()?;
        let peer = cmd["peer"].as_u64().ok_or(Error::InvalidRequest)?;
        let peer = a.secret.peer(peer).ok_or(Error::InvalidRequest)?.clone();
        let device = a.secret.device.ok_or(Error::InvalidState)?;
        let contact = cmd["contact"] == true;
        Ok(Self {
            transport,
            token: Zeroizing::new(a.token),
            expires: a.expires_at_ms,
            identity: Identity {
                device,
                peer,
                contact,
            },
            call: None,
            last_relay: Instant::now(),
            retry_relay: None,
        })
    }

    fn lab(&self) -> bool {
        self.transport.origin().starts_with("http://")
    }

    fn command(&mut self, action: &str, cmd: &Value) -> Result<Value, Error> {
        let now = now_ms()?;
        if now >= self.expires {
            return Err(Error::Unauthenticated);
        }
        if self.call.as_ref().is_some_and(Call::expired) || action == "hangup" {
            self.hangup();
        } else {
            match action {
                "dial" if self.call.is_none() => {
                    let id = Uuid::new_v4();
                    let (handshake, packet) = self.identity.offer(id, now)?;
                    self.call = Some(Call {
                        id,
                        stage: Stage::Dialing(Box::new(handshake)),
                        deadline: Instant::now() + Duration::from_millis(signal::RING_MS as u64),
                        retry: Some((packet.clone(), Instant::now())),
                    });
                    self.relay(packet, false)?;
                }
                "answer" => {
                    let Some(Call {
                        id,
                        stage: Stage::Ringing(incoming),
                        ..
                    }) = self.call.take()
                    else {
                        return Err(Error::InvalidRequest);
                    };
                    let (keys, packet) = self.identity.answer(id, *incoming)?;
                    let mut call = Call::connected(id, keys, self.lab());
                    call.retry = Some((packet.clone(), Instant::now()));
                    self.call = Some(call);
                    self.relay(packet, false)?;
                }
                "tick" => self.tick(cmd.get("pcm"))?,
                _ => return Err(Error::InvalidRequest),
            }
        }
        if now_ms()? >= self.expires {
            return Err(Error::Unauthenticated);
        }
        if self.call.as_ref().is_some_and(Call::expired) {
            self.hangup();
        }
        Ok(self.view())
    }

    fn view(&mut self) -> Value {
        let phase = match self.call.as_mut().map(|c| &mut c.stage) {
            None => "idle",
            Some(Stage::Dialing(_)) => "dialing",
            Some(Stage::Ringing(_)) => "ringing",
            Some(Stage::Connected(media)) => {
                let route = if media.direct() { "direct" } else { "relay" };
                let mut view = json!({"phase":"connected","route":route});
                if let Some(mut pcm) = media.playback.pop_front() {
                    view["pcm"] = Value::String(std::mem::take(&mut *pcm));
                }
                return view;
            }
        };
        json!({"phase":phase,"route":"relay"})
    }

    fn hangup(&mut self) {
        if let Some(id) = self.call.take().map(|call| call.id)
            && now_ms().is_ok_and(|now| now < self.expires)
            && let Ok(packet) = self.identity.end(id)
        {
            // Always drop keys and close UDP locally, even if the peer vanished.
            let _ = self.exchange(packet, false);
        }
    }

    fn tick(&mut self, input: Option<&Value>) -> Result<(), Error> {
        let mut pcm = Zeroizing::new(Vec::new());
        if let Some(input) = input {
            let text = input.as_str().ok_or(Error::InvalidRequest)?;
            if text.len() != PCM.div_ceil(3) * 4
                || self.call.as_mut().and_then(Call::media).is_none()
            {
                return Err(Error::InvalidRequest);
            }
            B64.decode_vec(text, &mut pcm)
                .map_err(|_| Error::InvalidRequest)?;
            if pcm.len() != PCM {
                return Err(Error::InvalidRequest);
            }
        }
        // Keep processing a verified direct path during a brief outage, but
        // never turn a failed relay check into 25 connection attempts a second.
        if let Some((retry_at, error)) = self.retry_relay {
            if self.last_relay.elapsed() >= LIVENESS {
                return Err(error);
            }
            if Instant::now() < retry_at {
                if let Some(media) = self.call.as_mut().and_then(Call::media) {
                    media.poll_direct()?;
                    if media.direct() {
                        media.send(&pcm)?;
                    }
                }
                return Ok(());
            }
        }
        let Some(call) = &mut self.call else {
            return self.relay(Vec::new(), false);
        };
        if call.media().is_some_and(|media| media.heard.is_some()) {
            call.retry = None;
        }
        if let Some((packet, sent)) = &mut call.retry
            && sent.elapsed() >= RETRY
        {
            *sent = Instant::now();
            let packet = packet.clone();
            return self.relay(packet, false);
        }
        if let Some(media) = call.media() {
            media.poll_direct()?;
            if let Some(packet) = media.send(&pcm)? {
                return self.relay(packet, true);
            }
            if self.last_relay.elapsed() < RETRY {
                return Ok(());
            }
        }
        self.relay(Vec::new(), false)
    }

    fn exchange(&self, packet: Vec<u8>, media: bool) -> Result<Vec<wire::VoicePacket>, Error> {
        let destination = if packet.is_empty() {
            Vec::new()
        } else {
            self.identity.peer.mailbox.to_vec()
        };
        let result = self
            .transport
            .exchange(&wire::Request {
                version: 1,
                token: self.token.to_vec(),
                op: Some(Op::Voice(wire::VoiceRequest {
                    destination,
                    packet,
                    media,
                })),
            })?
            .result;
        match result {
            Some(Reply::Voice(result)) if result.packets.len() <= 16 => Ok(result.packets),
            Some(Reply::Error(failure)) => Err(serde_json::from_value(Value::String(failure.code))
                .unwrap_or(Error::InvalidResponse)),
            _ => Err(Error::InvalidResponse),
        }
    }

    fn relay(&mut self, packet: Vec<u8>, media: bool) -> Result<(), Error> {
        let packets = match self.exchange(packet, media) {
            Ok(packets) => packets,
            Err(error @ (Error::Network | Error::Unavailable))
                if self.last_relay.elapsed() < LIVENESS =>
            {
                self.retry_relay = Some((Instant::now() + RETRY, error));
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        self.last_relay = Instant::now();
        self.retry_relay = None;
        let now = now_ms()?;
        if now >= self.expires {
            return Err(Error::Unauthenticated);
        }
        if self.call.as_ref().is_some_and(Call::expired) {
            return Ok(());
        }
        for packet in packets {
            if packet.source != self.identity.peer.mailbox
                || !(1..=1400).contains(&packet.packet.len())
            {
                continue;
            }
            if packet.media {
                if let Some(media) = self.call.as_mut().and_then(Call::media) {
                    media.receive(false, &packet.packet)?;
                }
            } else {
                self.control(&packet.packet, now);
            }
        }
        Ok(())
    }

    fn control(&mut self, packet: &[u8], now: i64) {
        let Some((id, data)) = self.identity.open(packet) else {
            return;
        };
        if self.identity.ended(id, &data) {
            if self.call.as_ref().is_some_and(|c| c.id == id) {
                self.call = None;
            }
        } else if self.call.is_none() {
            if let Some(incoming) = self.identity.incoming(id, &data, now) {
                self.call = Some(Call {
                    id,
                    deadline: Instant::now() + Duration::from_millis(incoming.remaining_ms),
                    stage: Stage::Ringing(Box::new(incoming)),
                    retry: None,
                });
            }
        } else if let Some(call) = &mut self.call
            && call.id == id
            && let Stage::Dialing(outgoing) = &mut call.stage
            && let Some(keys) = self.identity.finish(outgoing, &data)
        {
            self.call = Some(Call::connected(id, keys, self.lab()));
        }
    }
}

#[cfg(test)]
mod tests;
