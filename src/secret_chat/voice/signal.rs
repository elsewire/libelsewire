//! HPKE binds the sender and recipient cards and the UUID prefix. The Noise
//! transcript binds that same UUID, the fresh offer PSK and each contact bit.
use super::{B64, Card, Device, Engine, Error, Uuid, Zeroizing};
use crate::secret_chat::valid_request;
use ring::rand::{SecureRandom, SystemRandom};
use snow::{Builder, HandshakeState, StatelessTransportState};
use std::{collections::HashMap, sync::Mutex, time::Instant};

const PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
const OFFER: u8 = 1;
const ANSWER: u8 = 2;
const END: u8 = 3;
const KEY: usize = 32;
// NNpsk0 sends one ephemeral, two encrypted payload bytes and a tag per flight.
const FLIGHT: usize = 32 + 2 + 16;
pub(super) const RING_MS: i64 = 30_000;

pub(super) struct Identity {
    pub device: Device,
    pub peer: Card,
    pub contact: bool,
}

pub(super) struct Outgoing(Option<HandshakeState>);

pub(super) struct Incoming {
    handshake: HandshakeState,
    contact: bool,
    pub remaining_ms: u64,
}

pub(super) struct Keys {
    pub noise: StatelessTransportState,
    pub mutual: bool,
}

fn builder<'a>(id: &'a Uuid, psk: &'a [u8; KEY]) -> Option<Builder<'a>> {
    Builder::new(PATTERN.parse().ok()?)
        .prologue(id.as_bytes())
        .ok()?
        .psk(0, psk)
        .ok()
}

fn write(handshake: &mut HandshakeState, role: u8, contact: bool) -> Result<[u8; FLIGHT], Error> {
    let mut flight = [0; FLIGHT];
    if handshake
        .write_message(&[role, contact.into()], &mut flight)
        .ok()
        != Some(FLIGHT)
    {
        return Err(Error::Internal);
    }
    Ok(flight)
}

fn read(handshake: &mut HandshakeState, flight: &[u8], role: u8) -> Option<bool> {
    if flight.len() != FLIGHT {
        return None;
    }
    let mut payload = [0; 2];
    let n = handshake.read_message(flight, &mut payload).ok()?;
    (n == 2 && payload[0] == role && payload[1] <= 1).then_some(payload[1] == 1)
}

impl Identity {
    fn seal(&self, id: Uuid, data: &[u8]) -> Result<Vec<u8>, Error> {
        let text = Zeroizing::new(B64.encode(data));
        let mut packet = id.as_bytes().to_vec();
        packet.extend(self.device.seal_voice(&self.peer, id, &text)?);
        Ok(packet)
    }

    pub fn offer(&self, id: Uuid, now: i64) -> Result<(Outgoing, Vec<u8>), Error> {
        let mut data = Zeroizing::new([0; 1 + 8 + KEY + FLIGHT]);
        data[0] = OFFER;
        data[1..9].copy_from_slice(&now.to_be_bytes());
        let (key, message) = data[9..]
            .split_first_chunk_mut::<KEY>()
            .ok_or(Error::Internal)?;
        SystemRandom::new().fill(key).map_err(|_| Error::Internal)?;
        let handshake = builder(&id, key).ok_or(Error::Internal)?;
        let mut handshake = handshake.build_initiator().map_err(|_| Error::Internal)?;
        message.copy_from_slice(&write(&mut handshake, OFFER, self.contact)?);
        Ok((Outgoing(Some(handshake)), self.seal(id, &*data)?))
    }

    pub fn answer(&self, id: Uuid, mut call: Incoming) -> Result<(Keys, Vec<u8>), Error> {
        let mut data = [ANSWER; 1 + FLIGHT];
        data[1..].copy_from_slice(&write(&mut call.handshake, ANSWER, self.contact)?);
        let keys = Keys {
            noise: call
                .handshake
                .into_stateless_transport_mode()
                .map_err(|_| Error::Internal)?,
            mutual: self.contact && call.contact,
        };
        Ok((keys, self.seal(id, &data)?))
    }

    pub fn end(&self, id: Uuid) -> Result<Vec<u8>, Error> {
        self.seal(id, &[END])
    }

    pub fn open(&self, packet: &[u8]) -> Option<(Uuid, Zeroizing<Vec<u8>>)> {
        let (prefix, body) = packet.split_at_checked(16)?;
        let id = Uuid::from_slice(prefix).ok()?;
        if !valid_request(id) {
            return None;
        }
        let text = Zeroizing::new(self.device.open_voice(&self.peer, id, body)?);
        let data = Zeroizing::new(B64.decode(&*text).ok()?);
        Some((id, data))
    }

    pub fn incoming(&self, id: Uuid, data: &[u8], now: i64) -> Option<Incoming> {
        let [OFFER, rest @ ..] = data else {
            return None;
        };
        let (timestamp, rest) = rest.split_first_chunk::<8>()?;
        let age = now.checked_sub(i64::from_be_bytes(*timestamp))?;
        if !(-5_000..RING_MS).contains(&age) {
            return None;
        }
        let (key, flight) = rest.split_first_chunk::<KEY>()?;
        let mut handshake = builder(&id, key)?.build_responder().ok()?;
        let contact = read(&mut handshake, flight, OFFER)?;
        self.remember(id).then_some(Incoming {
            handshake,
            contact,
            remaining_ms: (RING_MS - age.max(0)) as u64,
        })
    }

    pub fn finish(&self, call: &mut Outgoing, data: &[u8]) -> Option<Keys> {
        let [ANSWER, flight @ ..] = data else {
            return None;
        };
        let contact = read(call.0.as_mut()?, flight, ANSWER)?;
        Some(Keys {
            noise: call.0.take()?.into_stateless_transport_mode().ok()?,
            mutual: self.contact && contact,
        })
    }

    pub fn ended(&self, id: Uuid, data: &[u8]) -> bool {
        if data != [END] {
            return false;
        }
        // Cancellation can arrive before an earlier retry of its offer.
        self.remember(id);
        true
    }

    fn remember(&self, id: Uuid) -> bool {
        // Survive worker restarts and contact changes, without keeping any keys.
        // Fail closed on saturation instead of evicting still-fresh offers.
        type ReplayKey = ([u8; 32], [u8; 32], Uuid);
        static RECENT: Mutex<Option<HashMap<ReplayKey, Instant>>> = Mutex::new(None);
        let Ok(mut guard) = RECENT.lock() else {
            return false;
        };
        let recent = guard.get_or_insert_with(HashMap::new);
        recent.retain(|_, t| t.elapsed().as_secs() < 60);
        let key = (self.device.card.mailbox, self.peer.mailbox, id);
        recent.len() < 1024 && recent.insert(key, Instant::now()).is_none()
    }
}
