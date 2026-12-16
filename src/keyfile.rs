//! Portable account key v1. Neither the file nor its passphrase selects a server.
use crate::Error;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use std::sync::Mutex;
use zeroize::Zeroizing;

pub const SIZE: usize = 82;
const HEADER: usize = 34;
const MAGIC: &[u8; 6] = b"EWKEY\x01";
const MEMORY_KIB: usize = 65536;
const UNLOCK: Error = Error::InvalidCredentials;

fn cipher(
    passphrase: &[u8],
    header: &[u8],
    origin: &str,
    instance: &str,
) -> Result<(LessSafeKey, Nonce, Aad<Vec<u8>>), Error> {
    if !(1..=1024).contains(&passphrase.len()) || std::str::from_utf8(passphrase).is_err() {
        return Err(Error::InvalidRequest);
    }
    let mut aad = header.to_vec();
    for field in [origin, instance] {
        let size = u32::try_from(field.len()).map_err(|_| Error::InvalidRequest)?;
        aad.extend_from_slice(&size.to_be_bytes());
        aad.extend_from_slice(field.as_bytes());
    }
    let params = Params::new(MEMORY_KIB as u32, 3, 4, Some(32)).map_err(|_| Error::Internal)?;
    let kdf = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    // Bound the total workspace across Android account workers.
    static KDF: Mutex<()> = Mutex::new(());
    let _guard = KDF.lock().map_err(|_| Error::Internal)?;
    let mut memory = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(MEMORY_KIB)
        .map_err(|_| Error::Unavailable)?;
    memory.resize(MEMORY_KIB, Block::default());
    let mut key = Zeroizing::new([0u8; 32]);
    kdf.hash_password_into_with_memory(passphrase, &header[6..22], &mut *key, &mut memory[..])
        .map_err(|_| Error::Internal)?;
    let key = UnboundKey::new(&AES_256_GCM, &*key).map_err(|_| Error::Internal)?;
    let nonce = Nonce::try_assume_unique_for_key(&header[22..]).map_err(|_| Error::Internal)?;
    Ok((LessSafeKey::new(key), nonce, Aad::from(aad)))
}

pub fn generate(
    passphrase: &[u8],
    origin: &str,
    instance: &str,
) -> Result<([u8; SIZE], Vec<u8>), Error> {
    let rng = SystemRandom::new();
    let mut file = [0; SIZE];
    file[..6].copy_from_slice(MAGIC);
    rng.fill(&mut file[6..HEADER])
        .map_err(|_| Error::Internal)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill(&mut *seed).map_err(|_| Error::Internal)?;
    let public = Ed25519KeyPair::from_seed_unchecked(&*seed)
        .map_err(|_| Error::Internal)?
        .public_key()
        .as_ref()
        .to_vec();
    let (cipher, nonce, aad) = cipher(passphrase, &file[..HEADER], origin, instance)?;
    let tag = cipher
        .seal_in_place_separate_tag(nonce, aad, &mut *seed)
        .map_err(|_| Error::Internal)?;
    file[HEADER..HEADER + 32].copy_from_slice(&*seed);
    file[HEADER + 32..].copy_from_slice(tag.as_ref());
    Ok((file, public))
}

pub fn unlock(
    passphrase: &[u8],
    file: &[u8],
    origin: &str,
    instance: &str,
) -> Result<Ed25519KeyPair, Error> {
    if file.len() != SIZE || !file.starts_with(MAGIC) {
        return Err(UNLOCK);
    }
    let (cipher, nonce, aad) = cipher(passphrase, &file[..HEADER], origin, instance)?;
    let mut sealed = Zeroizing::new(file[HEADER..].to_vec());
    let seed = cipher
        .open_in_place(nonce, aad, &mut sealed)
        .map_err(|_| UNLOCK)?;
    Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| UNLOCK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD as B64};

    const ORIGIN: &str = "https://chat.example.test";
    const INSTANCE: &str = "example.test";
    const PASSWORD: &[u8] = " blå 🦀 ".as_bytes();

    // Independent Python cryptography fixture. Salt = 0..16, nonce = 16..28,
    // Ed25519 seed = 0..32 (all ranges exclude the upper bound).
    #[test]
    fn portable_v1_fixture_authenticates_context_and_exact_passphrase_bytes() {
        let mut file=B64.decode("RVdLRVkBAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGymfaQMmFXfE2MdFTNKyG8PhJL98knZmOCF0TJJ72Zpe7VWeygFU5IFCzeEIdjEA0Q==").unwrap();
        let signer = unlock(PASSWORD, &file, ORIGIN, INSTANCE).unwrap();
        assert_eq!(
            B64.encode(signer.public_key()),
            "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
        );
        assert!(unlock(&PASSWORD[1..], &file, ORIGIN, INSTANCE).is_err());
        assert!(unlock(PASSWORD, &file, "https://chat.example.test:8443", INSTANCE).is_err());
        assert!(unlock(PASSWORD, &file, ORIGIN, "another.test").is_err());
        file[SIZE - 1] ^= 1;
        assert!(unlock(PASSWORD, &file, ORIGIN, INSTANCE).is_err());
    }

    #[test]
    fn malformed_files_and_invalid_passwords_fail_closed() {
        let mut file = [0; SIZE + 1];
        file[..6].copy_from_slice(MAGIC);
        for len in [0, SIZE - 1, SIZE + 1] {
            assert!(unlock(PASSWORD, &file[..len], ORIGIN, INSTANCE).is_err());
        }
        file[5] = 2;
        assert!(unlock(PASSWORD, &file[..SIZE], ORIGIN, INSTANCE).is_err());
        for pass in [&[][..], &[0xff], &[65; 1025]] {
            assert!(generate(pass, ORIGIN, INSTANCE).is_err());
        }
    }
}
