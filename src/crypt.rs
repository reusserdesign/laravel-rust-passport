//! The encryption league/oauth2-server gives Laravel Passport's authorization codes and refresh
//! tokens: defuse/php-encryption's `Crypto::encryptWithPassword`, with the application's key as
//! the password. Codes and refresh tokens are JSON payloads encrypted this way, so tokens move
//! between a PHP application and this one.
//!
//! The format, version 2: lowercase hex of the version header `DE F5 02 00`, a 32-byte salt, a
//! 16-byte IV, the AES-256-CTR ciphertext, and an HMAC-SHA256 of everything before it. The keys
//! come from the password by SHA-256, then PBKDF2-SHA256 with 100,000 iterations, then HKDF.

use aes::Aes256;
use ctr::cipher::{KeyIvInit as _, StreamCipher as _};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

type HmacSha256 = Hmac<Sha256>;
type Aes256Ctr = ctr::Ctr128BE<Aes256>;

const VERSION: [u8; 4] = [0xDE, 0xF5, 0x02, 0x00];
const SALT_SIZE: usize = 32;
const IV_SIZE: usize = 16;
const MAC_SIZE: usize = 32;
const PBKDF2_ITERATIONS: u32 = 100_000;
const ENCRYPTION_INFO: &[u8] = b"DefusePHP|V2|KeyForEncryption";
const AUTHENTICATION_INFO: &[u8] = b"DefusePHP|V2|KeyForAuthentication";

/// `plaintext` encrypted with `password`, as `Crypto::encryptWithPassword` does.
pub(crate) fn encrypt(plaintext: &[u8], password: &[u8]) -> String {
    let mut salt = [0; SALT_SIZE];
    let mut iv = [0; IV_SIZE];
    getrandom_fill(&mut salt);
    getrandom_fill(&mut iv);
    encrypt_with(plaintext, password, salt, iv)
}

fn encrypt_with(plaintext: &[u8], password: &[u8], salt: [u8; SALT_SIZE], iv: [u8; IV_SIZE]) -> String {
    let (encryption_key, authentication_key) = derive_keys(password, &salt);
    let mut body = plaintext.to_vec();
    Aes256Ctr::new(&encryption_key.into(), &iv.into()).apply_keystream(&mut body);

    let mut message = Vec::with_capacity(VERSION.len() + SALT_SIZE + IV_SIZE + body.len() + MAC_SIZE);
    message.extend_from_slice(&VERSION);
    message.extend_from_slice(&salt);
    message.extend_from_slice(&iv);
    message.extend_from_slice(&body);
    let mac = hmac(&authentication_key, &[&message]);
    message.extend_from_slice(&mac);
    hex(&message)
}

/// The plaintext of `ciphertext`, if `password` encrypted it, as `Crypto::decryptWithPassword`
/// reads it.
pub(crate) fn decrypt(ciphertext: &str, password: &[u8]) -> Option<Vec<u8>> {
    let message = unhex(ciphertext)?;
    if message.len() < VERSION.len() + SALT_SIZE + IV_SIZE + MAC_SIZE || message[..4] != VERSION {
        return None;
    }
    let (signed, mac) = message.split_at(message.len() - MAC_SIZE);
    let salt: [u8; SALT_SIZE] = signed[4..4 + SALT_SIZE].try_into().ok()?;
    let iv: [u8; IV_SIZE] = signed[4 + SALT_SIZE..4 + SALT_SIZE + IV_SIZE].try_into().ok()?;
    let (encryption_key, authentication_key) = derive_keys(password, &salt);
    if !bool::from(hmac(&authentication_key, &[signed]).ct_eq(mac)) {
        return None;
    }
    let mut body = signed[4 + SALT_SIZE + IV_SIZE..].to_vec();
    Aes256Ctr::new(&encryption_key.into(), &iv.into()).apply_keystream(&mut body);
    Some(body)
}

/// The encryption and authentication keys for `salt`.
fn derive_keys(password: &[u8], salt: &[u8; SALT_SIZE]) -> ([u8; 32], [u8; 32]) {
    let prehash = Sha256::digest(password);
    let prekey = pbkdf2(&prehash, salt);
    (
        hkdf(&prekey, salt, ENCRYPTION_INFO),
        hkdf(&prekey, salt, AUTHENTICATION_INFO),
    )
}

/// PBKDF2-HMAC-SHA256 for one 32-byte block.
fn pbkdf2(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let keyed = HmacSha256::new_from_slice(password).expect("HMAC takes keys of any length");
    let mut block = keyed.clone();
    block.update(salt);
    block.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = block.finalize().into_bytes().into();
    let mut out = u;
    for _ in 1..PBKDF2_ITERATIONS {
        let mut next = keyed.clone();
        next.update(&u);
        u = next.finalize().into_bytes().into();
        for (out, u) in out.iter_mut().zip(u) {
            *out ^= u;
        }
    }
    out
}

/// HKDF-SHA256 (RFC 5869) for one 32-byte block.
fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac(salt, &[ikm]);
    hmac(&prk, &[info, &[1]])
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes keys of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn getrandom_fill(buffer: &mut [u8]) {
    getrandom::fill(buffer).expect("the operating system couldn't provide random bytes");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made by defuse/php-encryption 2.4's `Crypto::encryptWithPassword`, with 32 bytes of 7s as
    /// the password.
    const PHP_CIPHERTEXT: &str = include_str!("../tests/fixtures/defuse-vector.txt");

    #[test]
    fn reads_what_php_encrypted() {
        let mut lines = PHP_CIPHERTEXT.lines();
        let plaintext = lines.next().unwrap();
        let ciphertext = lines.next().unwrap();

        assert_eq!(decrypt(ciphertext, &[7; 32]).unwrap(), plaintext.as_bytes());
        assert!(decrypt(ciphertext, &[8; 32]).is_none(), "another key fails");
        let mut tampered = ciphertext.to_owned();
        tampered.replace_range(200..201, if &ciphertext[200..201] == "0" { "1" } else { "0" });
        assert!(decrypt(&tampered, &[7; 32]).is_none(), "a changed byte fails");
    }

    #[test]
    fn round_trips() {
        let ciphertext = encrypt(b"hello", &[7; 32]);
        assert!(ciphertext.starts_with("def50200"));
        assert_eq!(decrypt(&ciphertext, &[7; 32]).unwrap(), b"hello");
        assert_ne!(encrypt(b"hello", &[7; 32]), ciphertext, "each has its own salt and IV");
    }
}
