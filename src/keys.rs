//! The RSA key pair that signs access tokens (RS256 JWTs), and the JSON Web Key Set that lets
//! other applications check them.

use std::path::Path;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey, PublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::PassportConfig;

/// The key files `passport:keys` writes, under `storage`. Laravel Passport uses the same names,
/// so an application moving from PHP keeps its keys, and with them every grant.
pub(crate) const PRIVATE_KEY_FILE: &str = "oauth-private.key";
pub(crate) const PUBLIC_KEY_FILE: &str = "oauth-public.key";

/// How far a resource server's clock may drift from ours, in seconds.
const LEEWAY: i64 = 30;

/// The signing keys.
#[derive(Clone, Debug)]
pub struct Keys {
    private: Option<PrivateKey>,
    public: PublicKey,
    kid: String,
}

impl Keys {
    /// The keys from the config, then from the key files. In the `testing` environment, without
    /// either, a key made once per process, so tests and CI need no key files.
    pub(crate) fn load(config: &PassportConfig, storage: &Path, testing: bool) -> laravel::Result<Self> {
        let private = match &config.private_key {
            Some(pem) => Some(pem.clone()),
            None => std::fs::read_to_string(storage.join(PRIVATE_KEY_FILE)).ok(),
        };
        let public = match &config.public_key {
            Some(pem) => Some(pem.clone()),
            None if config.private_key.is_some() => None,
            None => std::fs::read_to_string(storage.join(PUBLIC_KEY_FILE)).ok(),
        };

        match (private, public) {
            (Some(private), public) => Self::from_pem(&private, public.as_deref()),
            (None, Some(public)) => Self::verifying_only(&public),
            (None, None) if testing => Ok(test_keys().clone()),
            (None, None) => Err(laravel::Error::msg(
                "Passport has no signing key. Run `laravel passport:keys`, or set PASSPORT_PRIVATE_KEY.",
            )),
        }
    }

    /// Keys from a PEM private key, PKCS#8 or PKCS#1, and optionally its public key.
    ///
    /// # Errors
    ///
    /// Fails when a key isn't a readable RSA key, or the public key isn't the private key's.
    pub fn from_pem(private: &str, public: Option<&str>) -> laravel::Result<Self> {
        let private = PrivateKey::from_pkcs8_pem(private)
            .or_else(|_| PrivateKey::from_pkcs1_pem(private))
            .map_err(|_| laravel::Error::msg("Passport's private key isn't a readable RSA key."))?;
        let derived = private.to_public_key();
        if let Some(public) = public
            && read_public(public)? != derived
        {
            return Err(laravel::Error::msg(
                "Passport's public key doesn't match its private key.",
            ));
        }
        Ok(Self::new(Some(private), derived))
    }

    fn verifying_only(public: &str) -> laravel::Result<Self> {
        Ok(Self::new(None, read_public(public)?))
    }

    fn new(private: Option<PrivateKey>, public: PublicKey) -> Self {
        let mut material = unsigned(&public.n().to_be_bytes());
        material.extend(unsigned(&public.e().to_be_bytes()));
        let kid = URL_SAFE_NO_PAD.encode(&Sha256::digest(&material)[..16]);
        Self { private, public, kid }
    }

    /// A new 3072-bit key pair.
    #[must_use]
    pub fn generate() -> Self {
        let private = <PrivateKey as rsa::Generate>::generate();
        let public = private.to_public_key();
        Self::new(Some(private), public)
    }

    /// The private and public keys as PEM, PKCS#8.
    ///
    /// # Errors
    ///
    /// Fails for keys that can only verify.
    pub fn to_pem(&self) -> laravel::Result<(String, String)> {
        let private = self
            .private
            .as_ref()
            .ok_or_else(|| laravel::Error::msg("These keys have no private key."))?;
        let private = private
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|error| laravel::Error::msg(error.to_string()))?;
        let public = self
            .public
            .to_public_key_pem(LineEnding::LF)
            .map_err(|error| laravel::Error::msg(error.to_string()))?;
        Ok((private.to_string(), public))
    }

    /// The key's ID, the `kid` of the tokens it signs.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Sign `claims` as an RS256 JWT.
    pub(crate) fn sign(&self, claims: &Value) -> laravel::Result<String> {
        self.sign_with_header(&serde_json::Map::new(), claims)
    }

    /// Sign `claims` as an RS256 JWT whose header has `header`'s fields over `typ: JWT` and this
    /// key's `kid`, such as a different `kid` or a `typ` of `logout+jwt`. `alg` is always `RS256`.
    /// For packages that issue tokens of their own with Passport's key, such as OpenID Connect's
    /// ID tokens.
    ///
    /// # Errors
    ///
    /// Fails for keys that can only verify.
    pub fn sign_with_header(&self, header: &serde_json::Map<String, Value>, claims: &Value) -> laravel::Result<String> {
        let private = self
            .private
            .as_ref()
            .ok_or_else(|| laravel::Error::msg("Passport has only a public key, so it can't sign tokens."))?;
        let mut fields = serde_json::Map::new();
        fields.insert("typ".to_owned(), json!("JWT"));
        fields.insert("alg".to_owned(), json!("RS256"));
        fields.insert("kid".to_owned(), json!(self.kid));
        fields.extend(header.clone());
        fields.insert("alg".to_owned(), json!("RS256"));
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fields)?),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?)
        );
        let signature = private
            .pkcs1v15_sign::<Sha256>(input.as_bytes())
            .map_err(|error| laravel::Error::msg(error.to_string()))?;
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }

    /// The claims of a JWT these keys signed, if its signature is good and it's current at `now`
    /// (seconds since the epoch).
    pub(crate) fn verify(&self, token: &str, now: i64) -> Option<Value> {
        let claims = self.verify_signature(token)?;
        // lcobucci/jwt, which Laravel Passport signs with, writes times with microseconds.
        #[allow(clippy::cast_possible_truncation)]
        let time = |name: &str| {
            let value = claims.get(name)?;
            value
                .as_i64()
                .or_else(|| value.as_f64().map(|seconds| seconds.floor() as i64))
        };
        if time("exp").is_none_or(|exp| now >= exp + LEEWAY) || time("nbf").is_some_and(|nbf| now + LEEWAY < nbf) {
            return None;
        }
        Some(claims)
    }

    /// The claims of an RS256 JWT these keys signed, if its signature is good, whatever its
    /// times say. For tokens whose expiry doesn't matter to the check, such as an ID token a
    /// client presents as a hint when its user logs out.
    #[must_use]
    pub fn verify_signature(&self, token: &str) -> Option<Value> {
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        let header: Value = decode(header)?;
        if header.get("alg").and_then(Value::as_str) != Some("RS256") {
            return None;
        }
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        let input = &token[..token.rfind('.')?];
        self.public
            .pkcs1v15_verify::<Sha256>(input.as_bytes(), &signature)
            .ok()?;
        decode(payload).filter(Value::is_object)
    }

    /// The public key as a JSON Web Key Set, for `/.well-known/jwks.json`.
    #[must_use]
    pub fn jwks(&self) -> Value {
        json!({
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": self.kid,
                "n": URL_SAFE_NO_PAD.encode(unsigned(&self.public.n().to_be_bytes())),
                "e": URL_SAFE_NO_PAD.encode(unsigned(&self.public.e().to_be_bytes())),
            }]
        })
    }
}

fn read_public(pem: &str) -> laravel::Result<PublicKey> {
    PublicKey::from_public_key_pem(pem)
        .or_else(|_| PublicKey::from_pkcs1_pem(pem))
        .map_err(|_| laravel::Error::msg("Passport's public key isn't a readable RSA key."))
}

fn decode(segment: &str) -> Option<Value> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).ok()?).ok()
}

/// A big-endian integer without its leading zero bytes, as JSON Web Keys write them.
fn unsigned(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    bytes[start..].to_vec()
}

fn test_keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(Keys::generate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_verify_until_they_expire() {
        let keys = test_keys();
        let token = keys.sign(&json!({ "sub": "1", "exp": 1_000 })).unwrap();

        assert_eq!(keys.verify(&token, 900).unwrap()["sub"], "1");
        assert!(keys.verify(&token, 1_000 + LEEWAY).is_none());
    }

    #[test]
    fn tampered_tokens_fail() {
        let keys = test_keys();
        let token = keys.sign(&json!({ "sub": "1", "exp": 1_000 })).unwrap();
        let (input, signature) = token.rsplit_once('.').unwrap();
        let (header, _) = input.split_once('.').unwrap();
        let forged = format!(
            "{header}.{}.{signature}",
            URL_SAFE_NO_PAD.encode(br#"{"sub":"2","exp":1000}"#)
        );

        assert!(keys.verify(&forged, 900).is_none());
    }

    #[test]
    fn unsigned_tokens_fail() {
        let keys = test_keys();
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        let claims = URL_SAFE_NO_PAD.encode(br#"{"sub":"1","exp":1000}"#);

        assert!(keys.verify(&format!("{header}.{claims}."), 900).is_none());
    }

    #[test]
    fn headers_can_change_but_the_algorithm_cannot() {
        let keys = test_keys();
        let mut header = serde_json::Map::new();
        header.insert("kid".to_owned(), json!("other"));
        header.insert("typ".to_owned(), json!("logout+jwt"));
        header.insert("alg".to_owned(), json!("none"));
        let token = keys.sign_with_header(&header, &json!({ "sub": "1" })).unwrap();
        let header = decode(token.split('.').next().unwrap()).unwrap();

        assert_eq!(header, json!({ "typ": "logout+jwt", "alg": "RS256", "kid": "other" }));
        assert_eq!(keys.verify_signature(&token).unwrap()["sub"], "1");
    }

    #[test]
    fn signatures_check_without_times() {
        let keys = test_keys();
        let token = keys.sign(&json!({ "sub": "1", "exp": 1_000 })).unwrap();

        assert!(keys.verify(&token, 5_000).is_none());
        assert_eq!(keys.verify_signature(&token).unwrap()["sub"], "1");
        assert!(keys.verify_signature(&format!("{token}x")).is_none());
    }

    #[test]
    fn keys_round_trip_through_pem() {
        let keys = test_keys();
        let (private, public) = keys.to_pem().unwrap();
        let loaded = Keys::from_pem(&private, Some(&public)).unwrap();

        assert_eq!(loaded.kid(), keys.kid());
        assert!(Keys::from_pem(&private, Some(&Keys::generate().to_pem().unwrap().1)).is_err());
    }
}
