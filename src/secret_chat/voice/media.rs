//! One outbound Noise counter across all paths. The path is authenticated as
//! additional data so relay traffic cannot be replayed as a successful probe.
use super::{B64, Engine, Error, Zeroizing, signal::Keys};
use crate::secret_chat::direct::Direct;
use snow::StatelessTransportState;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub(super) const PCM: usize = 640;
const DATA: u8 = 0;
const PING: u8 = 1;
const PONG: u8 = 2;
const PROBE_INTERVAL: Duration = Duration::from_millis(500);
const PROOF_TTL: Duration = Duration::from_secs(2);

pub(super) struct Media {
    noise: StatelessTransportState,
    next: u64,
    // Strictly ordered per authenticated path. A delayed relay poll can
    // complete after a newer probe. Do not lose that poll's candidate.
    received: [Option<u64>; 2],
    played: Option<u64>,
    socket: Option<Direct>,
    challenge: Option<(u64, Instant)>,
    proof: Option<Instant>,
    pub playback: VecDeque<Zeroizing<String>>,
    pub heard: Option<Instant>,
}

impl Media {
    pub fn new(keys: Keys, lab: bool) -> Self {
        Self {
            noise: keys.noise,
            next: 0,
            received: [None; 2],
            played: None,
            socket: if keys.mutual { Direct::bind(lab) } else { None },
            challenge: None,
            proof: None,
            heard: None,
            playback: VecDeque::new(),
        }
    }

    pub fn direct(&self) -> bool {
        self.proof.is_some_and(|t| t.elapsed() < PROOF_TTL)
    }

    fn encrypt(&mut self, direct: bool, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let n = self.next;
        self.next = n.checked_add(1).ok_or(Error::Internal)?;
        let mut bytes = vec![0; 8 + plaintext.len() + 16];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        self.noise
            .write_message_with_additional_data(n, &[direct.into()], plaintext, &mut bytes[8..])
            .map_err(|_| Error::Internal)?;
        Ok(bytes)
    }

    fn send_direct(&mut self, data: &[u8]) -> Result<bool, Error> {
        let packet = self.encrypt(true, data)?;
        Ok(self.socket.as_ref().is_some_and(|s| s.send(&packet)))
    }

    // Audio stays on the relay until a matching *direct* pong, even when
    // only one UDP direction is usable. Candidates only travel via relay.
    pub fn send(&mut self, pcm: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let mut data = Zeroizing::new(Vec::with_capacity(1 + PCM + 6));
        data.push(DATA);
        data.extend_from_slice(pcm);
        if self.direct() {
            if self.send_direct(&data)? {
                return Ok(None);
            }
            self.proof = None;
        }
        if let Some(socket) = self.socket.as_ref() {
            data.extend(socket.candidate());
        }
        self.encrypt(false, &data).map(Some)
    }

    pub fn poll_direct(&mut self) -> Result<(), Error> {
        if self.socket.is_none() {
            return Ok(());
        }
        let mut buf = [0; 1401];
        for _ in 0..16 {
            let Some(n) = self.socket.as_ref().and_then(|s| s.receive(&mut buf)) else {
                break;
            };
            self.receive(true, &buf[..n])?;
        }
        if self
            .challenge
            .is_none_or(|(_, t)| t.elapsed() >= PROBE_INTERVAL)
        {
            let seq = self.next;
            if self.send_direct(&[PING])? {
                self.challenge = Some((seq, Instant::now()));
            }
        }
        Ok(())
    }

    pub fn receive(&mut self, direct: bool, bytes: &[u8]) -> Result<(), Error> {
        if !(8 + 1 + 16..=8 + 1 + PCM + 6 + 16).contains(&bytes.len()) {
            return Ok(());
        }
        let (header, body) = bytes.split_first_chunk::<8>().unwrap();
        let n = u64::from_be_bytes(*header);
        let last = &mut self.received[usize::from(direct)];
        if last.is_some_and(|prev| n <= prev) {
            return Ok(());
        }
        let mut plain = Zeroizing::new([0; 1 + PCM + 6]);
        let Ok(len) =
            self.noise
                .read_message_with_additional_data(n, &[direct.into()], body, &mut *plain)
        else {
            return Ok(());
        };
        *last = Some(n);
        match &plain[..len] {
            [PING] if direct => {
                let mut pong = [PONG; 9];
                pong[1..].copy_from_slice(header);
                self.send_direct(&pong)?;
            }
            [PONG, echo @ ..] if direct => {
                if self
                    .challenge
                    .is_some_and(|(seq, t)| echo == seq.to_be_bytes() && t.elapsed() < PROOF_TTL)
                {
                    self.proof = Some(Instant::now());
                }
            }
            [DATA, payload @ ..] => {
                let pcm = match payload.len() {
                    0 | PCM => payload,
                    size if !direct && (size == 6 || size == PCM + 6) => {
                        let (pcm, candidate) = payload.split_at(size - 6);
                        if let Some(socket) = self.socket.as_mut() {
                            socket.set_peer(candidate);
                        }
                        pcm
                    }
                    _ => return Ok(()),
                };
                self.heard = Some(Instant::now());
                if !pcm.is_empty() && self.played.is_none_or(|prev| n > prev) {
                    self.played = Some(n);
                    // Absorb short bursts without accumulating delay on a slow relay.
                    if self.playback.len() == 4 {
                        self.playback.pop_front();
                    }
                    self.playback.push_back(Zeroizing::new(B64.encode(pcm)));
                }
            }
            _ => {}
        }
        Ok(())
    }
}
