//! An authenticated card identifies a single login. Direction and both cards
//! are authenticated for each message independently of server-assigned IDs.
use crate::{Account, Error};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use curve25519_dalek::{montgomery::MontgomeryPoint, traits::IsIdentity};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::X25519HkdfSha256 as Suite, single_shot_open, single_shot_seal,
};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

const PREFIX: &str = "ewsc1.";
const INFO: &[u8] = b"elsewire/secret-chat/v1";
type Private = <Suite as Kem>::PrivateKey;
type Public = <Suite as Kem>::PublicKey;
type Encapped = <Suite as Kem>::EncappedKey;

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub(super) struct Card {
    origin: String,
    instance: String,
    pub id: u64,
    pub mailbox: [u8; 32],
    public: [u8; 32],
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
        (card.encode() == input && card.mailbox != [0; 32] && valid_key(&card.public))
            .then_some(card)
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
    private: [u8; 32],
}

impl Drop for Device {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

impl Device {
    pub fn generate(a: &Account) -> Self {
        let (sk, pk) = Suite::gen_keypair();
        Self {
            card: Card::new(a, a.me.id, mailbox(&a.token), pk.to_bytes().into()),
            private: sk.to_bytes().into(),
        }
    }

    pub fn valid_for(&self, a: &Account) -> bool {
        Private::from_bytes(&self.private).is_ok_and(|sk| {
            sk.to_bytes().as_slice() == self.private
                && self.card
                    == Card::new(
                        a,
                        a.me.id,
                        mailbox(&a.token),
                        Suite::sk_to_pk(&sk).to_bytes().into(),
                    )
        })
    }

    pub fn seal(&self, peer: &Card, id: Uuid, text: &str) -> Result<Vec<u8>, Error> {
        let private = Private::from_bytes(&self.private).map_err(|_| Error::InvalidState)?;
        let public = Public::from_bytes(&self.card.public).map_err(|_| Error::InvalidState)?;
        let recipient = Public::from_bytes(&peer.public).map_err(|_| Error::InvalidState)?;
        let (enc, sealed) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeS::Auth((private, public)),
            &recipient,
            INFO,
            text.as_bytes(),
            &self.card.aad(peer, id),
        )
        .map_err(|_| Error::InvalidState)?;
        let mut bytes = Vec::with_capacity(32 + sealed.len());
        bytes.extend_from_slice(&enc.to_bytes());
        bytes.extend_from_slice(&sealed);
        Ok(bytes)
    }

    pub fn open(&self, peer: &Card, id: Uuid, ciphertext: &[u8]) -> Option<String> {
        // Encapsulated X25519 key, UTF-8 bytes and the 16-byte AEAD tag.
        if !(49..=4096 + 48).contains(&ciphertext.len()) {
            return None;
        }
        let (enc, sealed) = ciphertext.split_first_chunk::<32>()?;
        let sender = Public::from_bytes(&peer.public).ok()?;
        let private = Private::from_bytes(&self.private).ok()?;
        let plaintext = single_shot_open::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeR::Auth(sender),
            &private,
            &Encapped::from_bytes(enc).ok()?,
            INFO,
            sealed,
            &peer.aad(&self.card, id),
        )
        .ok()?;
        String::from_utf8(plaintext).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;

    fn device(id: u8) -> Device {
        let me = Profile {
            id: u64::from(id),
            instance: "example.test".into(),
            username: format!("user{id}"),
            display_name: String::new(),
            bio: String::new(),
        };
        let mut a = Account::new("https://chat.example.test", me);
        a.token = vec![id; 32];
        Device::generate(&a)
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
