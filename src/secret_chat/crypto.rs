//! An authenticated card identifies a single login. Direction and both cards
//! are authenticated for each message independently of server-assigned IDs.
use super::valid_text;
use crate::{Account, Error};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use curve25519_dalek::{montgomery::MontgomeryPoint, traits::IsIdentity};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable,
    aead::{AeadTag, ChaCha20Poly1305},
    inout::InOutBuf,
    kdf::HkdfSha256,
    kem::X25519HkdfSha256 as Suite,
    single_shot_open_inout_detached, single_shot_seal_inout_detached,
};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

const PREFIX: &str = "ewsc1.";
const INFO: &[u8] = b"elsewire/secret-chat/v1";
const VOICE_INFO: &[u8] = b"elsewire/voice/v1";
type Tag = AeadTag<ChaCha20Poly1305>;
type Private = <Suite as Kem>::PrivateKey;
type Public = <Suite as Kem>::PublicKey;
type Encapped = <Suite as Kem>::EncappedKey;

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub(super) struct Card {
    origin: String,
    instance: String,
    pub id: u64,
    pub mailbox: [u8; 32],
    pub(super) public: [u8; 32],
}

fn mailbox(token: &[u8]) -> [u8; 32] {
    let mut hash = Context::new(&SHA256);
    hash.update(b"elsewire/secret-mailbox/v1\0");
    hash.update(token);
    let mut id = [0; 32];
    id.copy_from_slice(hash.finish().as_ref());
    id
}

// Every public key produced by this suite has a canonical Montgomery
// encoding and lifts to a non-identity point in the prime-order subgroup.
fn valid_key(key: &[u8; 32]) -> bool {
    MontgomeryPoint(*key).to_edwards(0).is_some_and(|p| {
        !p.is_identity() && p.is_torsion_free() && p.to_montgomery().to_bytes() == *key
    })
}

impl Card {
    fn new(a: &Account, id: u64, mailbox: [u8; 32], public: [u8; 32]) -> Self {
        Self {
            origin: a.origin.clone(),
            instance: a.me.instance.clone(),
            id,
            mailbox,
            public,
        }
    }

    fn len(&self) -> usize {
        // Two length prefixes, one account ID, mailbox and public key.
        3 * 8 + self.origin.len() + self.instance.len() + 2 * 32
    }

    fn append(&self, out: &mut Vec<u8>) {
        for field in [&self.origin, &self.instance] {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field.as_bytes());
        }
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.mailbox);
        out.extend_from_slice(&self.public);
    }

    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(self.len());
        self.append(&mut bytes);
        format!("{PREFIX}{}", B64.encode(bytes))
    }

    pub fn parse(a: &Account, id: u64, input: &str) -> Option<Self> {
        // Only the two fixed-width fields come from the peer. Reconstruct the
        // entire card from the expected origin, instance and lookup result.
        let mut card = Self::new(a, id, [0; 32], [0; 32]);
        let encoded = input.strip_prefix(PREFIX)?;
        if encoded.len() != base64::encoded_len(card.len(), false)? {
            return None;
        }
        let bytes = B64.decode(encoded).ok()?;
        let (header, public) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
        card.public.copy_from_slice(public);
        card.mailbox.copy_from_slice(header.last_chunk::<32>()?);
        (card.encode() == input && card.valid_for(a)).then_some(card)
    }

    pub(super) fn valid_for(&self, a: &Account) -> bool {
        self.origin == a.origin
            && self.instance == a.me.instance
            && self.mailbox != [0; 32]
            && valid_key(&self.public)
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.id == other.id || self.mailbox == other.mailbox || self.public == other.public
    }

    fn aad(&self, recipient: &Card, id: Uuid) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.len() + recipient.len() + 16);
        self.append(&mut bytes);
        recipient.append(&mut bytes);
        bytes.extend_from_slice(id.as_bytes());
        bytes
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Device {
    pub card: Card,
    // Keep the key allocation stable across moves of the account. Each clone
    // owns a separate allocation that is wiped when its lifetime ends.
    private: Box<Zeroizing<[u8; 32]>>,
}

impl Device {
    pub fn generate(a: &Account) -> Self {
        let (sk, pk) = Suite::gen_keypair();
        let mut private = Box::new(Zeroizing::new([0; 32]));
        sk.write_exact(private.as_mut_slice());
        Self {
            card: Card::new(a, a.me.id, mailbox(&a.token), pk.to_bytes().into()),
            private,
        }
    }

    pub fn valid_for(&self, a: &Account) -> bool {
        // X25519 deserialization silently clamps. Check the five fixed bits
        // before import so aliases fail without serializing the secret again.
        self.private[0] & 7 == 0
            && self.private[31] & 0xc0 == 0x40
            && Private::from_bytes(self.private.as_slice()).is_ok_and(|sk| {
                self.card
                    == Card::new(
                        a,
                        a.me.id,
                        mailbox(&a.token),
                        Suite::sk_to_pk(&sk).to_bytes().into(),
                    )
            })
    }

    pub fn seal(&self, peer: &Card, id: Uuid, text: &str) -> Result<Vec<u8>, Error> {
        self.seal_with_info(peer, id, text, INFO)
    }

    pub fn seal_voice(&self, peer: &Card, id: Uuid, text: &str) -> Result<Vec<u8>, Error> {
        self.seal_with_info(peer, id, text, VOICE_INFO)
    }

    fn seal_with_info(
        &self,
        peer: &Card,
        id: Uuid,
        text: &str,
        info: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if !valid_text(text) {
            return Err(Error::InvalidRequest);
        }
        let private =
            Private::from_bytes(self.private.as_slice()).map_err(|_| Error::InvalidState)?;
        let public = Public::from_bytes(&self.card.public).map_err(|_| Error::InvalidState)?;
        let recipient = Public::from_bytes(&peer.public).map_err(|_| Error::InvalidState)?;
        // Detached HPKE leaves the output buffer unspecified on failure.
        // Own and scrub that buffer until the whole operation succeeds.
        let mut bytes = Zeroizing::new(vec![0; Encapped::size() + text.len() + Tag::size()]);
        let (header, rest) = bytes.split_at_mut(Encapped::size());
        let (body, footer) = rest.split_at_mut(text.len());
        let (enc, tag) = single_shot_seal_inout_detached::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeS::Auth((private, public)),
            &recipient,
            info,
            InOutBuf::new(text.as_bytes(), body).map_err(|_| Error::InvalidState)?,
            &self.card.aad(peer, id),
        )
        .map_err(|_| Error::InvalidState)?;
        enc.write_exact(header);
        tag.write_exact(footer);
        Ok(std::mem::take(&mut *bytes))
    }

    pub fn open(&self, peer: &Card, id: Uuid, ciphertext: &[u8]) -> Option<String> {
        self.open_with_info(peer, id, ciphertext, INFO)
    }

    pub fn open_voice(&self, peer: &Card, id: Uuid, ciphertext: &[u8]) -> Option<String> {
        self.open_with_info(peer, id, ciphertext, VOICE_INFO)
    }

    fn open_with_info(
        &self,
        peer: &Card,
        id: Uuid,
        ciphertext: &[u8],
        info: &[u8],
    ) -> Option<String> {
        let overhead = Encapped::size() + Tag::size();
        if !(1..=4096).contains(&ciphertext.len().checked_sub(overhead)?) {
            return None;
        }
        let (enc, sealed) = ciphertext.split_at(Encapped::size());
        let (body, tag) = sealed.split_at(sealed.len() - Tag::size());
        let sender = Public::from_bytes(&peer.public).ok()?;
        let private = Private::from_bytes(self.private.as_slice()).ok()?;
        let mut plaintext = Zeroizing::new(vec![0; body.len()]);
        single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeR::Auth(sender),
            &private,
            &Encapped::from_bytes(enc).ok()?,
            info,
            InOutBuf::new(body, &mut plaintext).ok()?,
            &peer.aad(&self.card, id),
            &Tag::from_bytes(tag).ok()?,
        )
        .ok()?;
        let text = std::str::from_utf8(&plaintext).ok()?;
        valid_text(text).then(|| text.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;
    use hpke::single_shot_seal;

    fn account(id: u8) -> Account {
        let me = Profile {
            id: u64::from(id),
            instance: "example.test".into(),
            username: format!("user{id}"),
            display_name: String::new(),
            bio: String::new(),
        };
        let mut a = Account::new("https://chat.example.test", me);
        a.token = vec![id; 32];
        a
    }

    fn device(id: u8) -> Device {
        Device::generate(&account(id))
    }

    #[test]
    fn opens_v060_envelope_and_preserves_snapshot_encoding() {
        // Synthetic v0.6.0 sender and envelope. Derive only the test recipient
        // so the fixture requires no saved private key.
        let a = account(2);
        let sender = Card::parse(&a, 1, "ewsc1.AAAAAAAAABlodHRwczovL2NoYXQuZXhhbXBsZS50ZXN0AAAAAAAAAAxleGFtcGxlLnRlc3QAAAAAAAAAAWURY-eofCyLpm6tFAs1lvUJDNhmuDDM377O-bAGZCuqmjWqEEAVVNBQDrYa5TZGVdFNG5uc7QjqLsP20cR8gXA").unwrap();
        let ciphertext = B64
            .decode("xv6irFy2GQoYp9YMGlj9ETmxaNz2uIqVok6dUdqSPCwdnRb-ZP5c8-EGPrR4IsOtjsTInQ")
            .unwrap();
        let id = Uuid::from_u128(0x00000000000040008000000000000001);
        let (sk, pk) = Suite::derive_keypair(&[2; 32]);
        let card = Card::new(&a, 2, mailbox(&a.token), pk.to_bytes().into());
        let snapshot = serde_json::json!({"card": card, "private": sk.to_bytes().as_slice()});
        let b: Device = serde_json::from_value(snapshot.clone()).unwrap();
        assert!(b.valid_for(&a));
        assert_eq!(b.open(&sender, id, &ciphertext).as_deref(), Some("test"));
        assert_eq!(serde_json::to_value(&b).unwrap(), snapshot);
        for (byte, mask) in [(0, 1), (0, 2), (0, 4), (31, 64), (31, 128), (12, 1)] {
            let mut changed = b.clone();
            changed.private[byte] ^= mask;
            assert!(!changed.valid_for(&a));
        }
    }

    #[test]
    fn chat_and_voice_bind_distinct_contexts_and_request_ids() {
        let a = device(1);
        let b = device(2);
        let id = Uuid::new_v4();
        let other_id = Uuid::new_v4();
        let text = "same payload";
        let chat = a.seal(&b.card, id, text).unwrap();
        let voice = a.seal_voice(&b.card, id, text).unwrap();
        assert_eq!(b.open_voice(&a.card, id, &voice).as_deref(), Some(text));
        assert!(b.open_voice(&a.card, id, &chat).is_none());
        assert!(b.open(&a.card, id, &voice).is_none());
        assert!(b.open_voice(&a.card, other_id, &voice).is_none());
        assert!(b.open(&a.card, other_id, &chat).is_none());
        for pos in [0, 32, voice.len() - 1] {
            let mut mutated = voice.clone();
            mutated[pos] ^= 1;
            assert!(b.open_voice(&a.card, id, &mutated).is_none());
        }
    }

    #[test]
    fn rejects_invalid_lengths_and_authenticated_nonmessages() {
        let a = device(1);
        let b = device(2);
        let id = Uuid::new_v4();
        for n in [0, 31, 32, 47, 48, 4096 + 49] {
            assert!(b.open(&a.card, id, &vec![0; n]).is_none());
        }
        for text in ["", " ", "a\0b", &"a".repeat(4097)] {
            assert!(matches!(
                a.seal(&b.card, id, text),
                Err(Error::InvalidRequest)
            ));
        }
        for payload in [&[0xff][..], b" ", b"a\0b"] {
            let sender = OpModeS::Auth((
                Private::from_bytes(a.private.as_slice()).unwrap(),
                Public::from_bytes(&a.card.public).unwrap(),
            ));
            let (enc, sealed) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Suite>(
                &sender,
                &Public::from_bytes(&b.card.public).unwrap(),
                INFO,
                payload,
                &a.card.aad(&b.card, id),
            )
            .unwrap();
            let mut bytes = enc.to_bytes().to_vec();
            bytes.extend_from_slice(&sealed);
            assert!(b.open(&a.card, id, &bytes).is_none());
        }
    }

    #[test]
    fn mailbox_matches_core_and_envelopes_use_fresh_encapsulation() {
        let hash = mailbox(&[0; 32]);
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "f979fdbbcd30b4a362aeae7df8e0d937b9c46f971fee86cc7148c6225195aa36"
        );

        let a = device(1);
        let b = device(2);
        let id = Uuid::new_v4();
        for text in ["x", &"🌻".repeat(1024)] {
            let ciphertext = a.seal(&b.card, id, text).unwrap();
            let another = a.seal(&b.card, id, text).unwrap();
            assert_ne!(ciphertext[..32], another[..32]);
            assert_eq!(b.open(&a.card, id, &ciphertext).as_deref(), Some(text));
            let mut invalid = ciphertext;
            invalid[..32].fill(0);
            assert!(b.open(&a.card, id, &invalid).is_none());
        }
    }

    #[test]
    fn both_cards_are_authenticated_and_base_mode_is_rejected() {
        let a = device(1);
        let b = device(2);
        let id = Uuid::new_v4();
        let ciphertext = a.seal(&b.card, id, "test").unwrap();
        assert_eq!(b.open(&a.card, id, &ciphertext).as_deref(), Some("test"));
        let mutations: [fn(&mut Card); 5] = [
            |c| c.id += 20,
            |c| c.mailbox[0] ^= 1,
            |c| c.origin.push('x'),
            |c| c.instance.push('x'),
            |c| c.public = device(3).card.public,
        ];
        for mutate in mutations {
            let mut sender = a.card.clone();
            mutate(&mut sender);
            assert!(b.open(&sender, id, &ciphertext).is_none());
            let mut recipient = b.clone();
            mutate(&mut recipient.card);
            assert!(recipient.open(&a.card, id, &ciphertext).is_none());
        }
        let (enc, sealed) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeS::Base,
            &Public::from_bytes(&b.card.public).unwrap(),
            INFO,
            b"forged",
            &a.card.aad(&b.card, id),
        )
        .unwrap();
        let mut forged = enc.to_bytes().to_vec();
        forged.extend_from_slice(&sealed);
        assert!(b.open(&a.card, id, &forged).is_none());
    }
}
