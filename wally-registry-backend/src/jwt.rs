//! Verifies the short-lived tokens of the `jwt` auth mode: compact JWS
//! tokens signed with ES256 by a token issuer the registry trusts, such as
//! a token service that mints them for the machines and CI jobs it trusts.
//!
//! The registry holds only the issuer's public keys, so it keeps no secret
//! of its own, and a token is useless after it expires.

use std::time::{SystemTime, UNIX_EPOCH};

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The scope that lets a token read: fetch package contents, metadata and
/// search results.
pub const READ_SCOPE: &str = "wally:read";

/// The scope that lets a token publish.
pub const PUBLISH_SCOPE: &str = "wally:publish";

const MAX_TOKEN_LENGTH: usize = 8 * 1024;
const LEEWAY_SECONDS: i64 = 30;

/// The DER prefix of a P-256 SubjectPublicKeyInfo, up to the uncompressed
/// point: SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING }.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

fn default_max_lifetime() -> i64 {
    3600
}

/// Configuration of the `jwt` auth mode.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct JwtAuth {
    /// The `iss` every token must carry.
    pub issuer: String,

    /// The `aud` every token must carry, by convention the registry's API URL.
    pub audience: String,

    /// The issuer's P-256 public keys, each a base64 DER SubjectPublicKeyInfo
    /// or the same in a PEM block. A token signed by any of them is accepted,
    /// so a new key can be added before the old one is removed.
    pub keys: Vec<String>,

    /// The longest a token may live from `iat` to `exp`, in seconds.
    #[serde(default = "default_max_lifetime")]
    pub max_lifetime: i64,
}

/// Why a token was refused. The message never contains the token.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    BadSignature,
    WrongIssuer,
    WrongAudience,
    Expired,
    NotYetValid,
    TooLongLived,
    MissingScope(&'static str),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Malformed => write!(formatter, "the registry token is malformed"),
            Refusal::BadSignature => write!(formatter, "the registry token's signature is invalid"),
            Refusal::WrongIssuer => write!(formatter, "the registry token has the wrong issuer"),
            Refusal::WrongAudience => {
                write!(formatter, "the registry token is for another registry")
            }
            Refusal::Expired => write!(formatter, "the registry token has expired"),
            Refusal::NotYetValid => write!(formatter, "the registry token is not valid yet"),
            Refusal::TooLongLived => write!(formatter, "the registry token lives too long"),
            Refusal::MissingScope(scope) => {
                write!(formatter, "the registry token lacks the {} scope", scope)
            }
        }
    }
}

/// What a verified token says about its holder.
#[derive(Debug)]
pub struct Verified {
    pub subject: String,
    pub scopes: Vec<String>,
}

impl Verified {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|granted| granted == scope)
    }
}

/// Parses a configured key into the uncompressed P-256 point ring verifies
/// with.
pub fn parse_key(key: &str) -> anyhow::Result<Vec<u8>> {
    let body: String = key
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>()
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    let der = base64::decode_config(&body, base64::STANDARD)
        .map_err(|_| anyhow::format_err!("a jwt key is not base64"))?;
    if der.len() != P256_SPKI_PREFIX.len() + 65 || der[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX
    {
        anyhow::bail!("a jwt key is not a P-256 public key");
    }
    Ok(der[P256_SPKI_PREFIX.len()..].to_vec())
}

fn decode_part(part: &str) -> Result<Vec<u8>, Refusal> {
    base64::decode_config(part, base64::URL_SAFE_NO_PAD).map_err(|_| Refusal::Malformed)
}

fn json_part(part: &str) -> Result<serde_json::Map<String, Value>, Refusal> {
    match serde_json::from_slice(&decode_part(part)?) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(Refusal::Malformed),
    }
}

fn integer(claims: &serde_json::Map<String, Value>, name: &str) -> Result<Option<i64>, Refusal> {
    match claims.get(name) {
        None => Ok(None),
        Some(value) => value.as_i64().map(Some).ok_or(Refusal::Malformed),
    }
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

impl JwtAuth {
    /// Checks every configured key, so a bad configuration fails at startup.
    pub fn check(&self) -> anyhow::Result<()> {
        if self.keys.is_empty() {
            anyhow::bail!("the jwt auth mode needs at least one key");
        }
        for key in &self.keys {
            parse_key(key)?;
        }
        Ok(())
    }

    /// Verifies a token's signature and claims and that it holds `scope`.
    pub fn verify(&self, token: &str, scope: &'static str, now: i64) -> Result<Verified, Refusal> {
        if token.len() > MAX_TOKEN_LENGTH {
            return Err(Refusal::Malformed);
        }
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Refusal::Malformed);
        };

        let header_fields = json_part(header)?;
        if header_fields.get("alg").and_then(Value::as_str) != Some("ES256")
            || header_fields.contains_key("crit")
        {
            return Err(Refusal::Malformed);
        }
        if let Some(kind) = header_fields.get("typ")
            && kind.as_str() != Some("JWT")
        {
            return Err(Refusal::Malformed);
        }

        let signature = decode_part(signature)?;
        if signature.len() != 64 {
            return Err(Refusal::BadSignature);
        }
        let signed = format!("{}.{}", header, payload);
        let verified = self.keys.iter().any(|key| {
            parse_key(key).is_ok_and(|point| {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                    .verify(signed.as_bytes(), &signature)
                    .is_ok()
            })
        });
        if !verified {
            return Err(Refusal::BadSignature);
        }

        let claims = json_part(payload)?;
        if claims.get("iss").and_then(Value::as_str) != Some(self.issuer.as_str()) {
            return Err(Refusal::WrongIssuer);
        }
        let audience_matches = match claims.get("aud") {
            Some(Value::String(audience)) => audience == &self.audience,
            Some(Value::Array(audiences)) => audiences
                .iter()
                .any(|audience| audience.as_str() == Some(self.audience.as_str())),
            _ => false,
        };
        if !audience_matches {
            return Err(Refusal::WrongAudience);
        }
        let expires = integer(&claims, "exp")?.ok_or(Refusal::Malformed)?;
        let issued = integer(&claims, "iat")?.ok_or(Refusal::Malformed)?;
        if expires + LEEWAY_SECONDS < now {
            return Err(Refusal::Expired);
        }
        if issued - LEEWAY_SECONDS > now {
            return Err(Refusal::NotYetValid);
        }
        if let Some(not_before) = integer(&claims, "nbf")?
            && not_before - LEEWAY_SECONDS > now
        {
            return Err(Refusal::NotYetValid);
        }
        if expires - issued > self.max_lifetime {
            return Err(Refusal::TooLongLived);
        }
        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|subject| !subject.is_empty())
            .ok_or(Refusal::Malformed)?
            .to_owned();
        let scopes: Vec<String> = claims
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .split(' ')
            .filter(|scope| !scope.is_empty())
            .map(str::to_owned)
            .collect();
        let verified = Verified { subject, scopes };
        if !verified.has_scope(scope) {
            return Err(Refusal::MissingScope(scope));
        }
        Ok(verified)
    }
}

/// Mints tokens like a trusted issuer would, for tests.
#[cfg(test)]
pub mod testing {
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::json;

    use super::*;

    pub const ISSUER: &str = "https://issuer.example";
    pub const AUDIENCE: &str = "https://registry.example";

    pub struct Issuer {
        key: EcdsaKeyPair,
        rng: SystemRandom,
    }

    impl Issuer {
        pub fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            let key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            Self { key, rng }
        }

        /// The base64 DER SubjectPublicKeyInfo a registry is configured with.
        pub fn public_key(&self) -> String {
            let mut der = P256_SPKI_PREFIX.to_vec();
            der.extend_from_slice(self.key.public_key().as_ref());
            base64::encode(der)
        }

        pub fn auth(&self) -> JwtAuth {
            JwtAuth {
                issuer: ISSUER.to_owned(),
                audience: AUDIENCE.to_owned(),
                keys: vec![self.public_key()],
                max_lifetime: default_max_lifetime(),
            }
        }

        pub fn sign_parts(&self, header: &Value, claims: &Value) -> String {
            let encode =
                |value: &Value| base64::encode_config(value.to_string(), base64::URL_SAFE_NO_PAD);
            let signed = format!("{}.{}", encode(header), encode(claims));
            let signature = self.key.sign(&self.rng, signed.as_bytes()).unwrap();
            format!(
                "{}.{}",
                signed,
                base64::encode_config(signature.as_ref(), base64::URL_SAFE_NO_PAD)
            )
        }

        pub fn sign(&self, claims: &Value) -> String {
            self.sign_parts(&json!({"alg": "ES256", "typ": "JWT"}), claims)
        }

        /// A token issued now that lives 15 minutes.
        pub fn token(&self, scope: &str) -> String {
            let now = now();
            self.sign(&claims(scope, now, now + 900))
        }
    }

    pub fn claims(scope: &str, issued: i64, expires: i64) -> Value {
        json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "ci:example/kit@refs/tags/hud@1.0.0",
            "scope": scope,
            "iat": issued,
            "nbf": issued,
            "exp": expires,
            "jti": "abcdefghijklmnopqrstuv",
        })
    }
}

#[cfg(test)]
mod test {
    use serde_json::json;

    use super::testing::*;
    use super::*;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn a_token_from_the_issuer_verifies() {
        let issuer = Issuer::new();
        let token = issuer.sign(&claims("wally:read wally:publish", NOW, NOW + 900));
        let verified = issuer.auth().verify(&token, READ_SCOPE, NOW).unwrap();
        assert_eq!(verified.subject, "ci:example/kit@refs/tags/hud@1.0.0");
        assert!(verified.has_scope(PUBLISH_SCOPE));
        assert!(issuer.auth().verify(&token, PUBLISH_SCOPE, NOW).is_ok());
    }

    #[test]
    fn a_read_token_cannot_publish() {
        let issuer = Issuer::new();
        let token = issuer.sign(&claims("wally:read", NOW, NOW + 900));
        assert_eq!(
            issuer
                .auth()
                .verify(&token, PUBLISH_SCOPE, NOW)
                .unwrap_err(),
            Refusal::MissingScope(PUBLISH_SCOPE)
        );
        let lookalike = issuer.sign(&claims("wally:read wally:publisher", NOW, NOW + 900));
        assert_eq!(
            issuer
                .auth()
                .verify(&lookalike, PUBLISH_SCOPE, NOW)
                .unwrap_err(),
            Refusal::MissingScope(PUBLISH_SCOPE)
        );
    }

    #[test]
    fn expired_and_future_tokens_are_refused() {
        let issuer = Issuer::new();
        let auth = issuer.auth();
        let expired = issuer.sign(&claims("wally:read", NOW - 1000, NOW - 100));
        assert_eq!(
            auth.verify(&expired, READ_SCOPE, NOW).unwrap_err(),
            Refusal::Expired
        );
        // Within the 30-second leeway.
        let just_expired = issuer.sign(&claims("wally:read", NOW - 900, NOW - 10));
        assert!(auth.verify(&just_expired, READ_SCOPE, NOW).is_ok());
        let future = issuer.sign(&claims("wally:read", NOW + 300, NOW + 1200));
        assert_eq!(
            auth.verify(&future, READ_SCOPE, NOW).unwrap_err(),
            Refusal::NotYetValid
        );
        let long = issuer.sign(&claims("wally:read", NOW, NOW + 3601));
        assert_eq!(
            auth.verify(&long, READ_SCOPE, NOW).unwrap_err(),
            Refusal::TooLongLived
        );
    }

    #[test]
    fn another_key_issuer_or_audience_is_refused() {
        let issuer = Issuer::new();
        let stranger = Issuer::new();
        let auth = issuer.auth();
        let forged = stranger.sign(&claims("wally:read", NOW, NOW + 900));
        assert_eq!(
            auth.verify(&forged, READ_SCOPE, NOW).unwrap_err(),
            Refusal::BadSignature
        );

        let mut other_issuer = claims("wally:read", NOW, NOW + 900);
        other_issuer["iss"] = json!("https://elsewhere.example");
        assert_eq!(
            auth.verify(&issuer.sign(&other_issuer), READ_SCOPE, NOW)
                .unwrap_err(),
            Refusal::WrongIssuer
        );

        let mut other_audience = claims("wally:read", NOW, NOW + 900);
        other_audience["aud"] = json!(["https://other-registry.example"]);
        assert_eq!(
            auth.verify(&issuer.sign(&other_audience), READ_SCOPE, NOW)
                .unwrap_err(),
            Refusal::WrongAudience
        );

        let mut listed = claims("wally:read", NOW, NOW + 900);
        listed["aud"] = json!(["https://other.example", AUDIENCE]);
        assert!(auth.verify(&issuer.sign(&listed), READ_SCOPE, NOW).is_ok());
    }

    #[test]
    fn rotation_accepts_either_configured_key() {
        let old = Issuer::new();
        let new = Issuer::new();
        let mut auth = old.auth();
        auth.keys.push(new.public_key());
        for issuer in [&old, &new] {
            let token = issuer.sign(&claims("wally:read", NOW, NOW + 900));
            assert!(auth.verify(&token, READ_SCOPE, NOW).is_ok());
        }
    }

    #[test]
    fn only_es256_is_accepted() {
        let issuer = Issuer::new();
        let auth = issuer.auth();
        let body = claims("wally:read", NOW, NOW + 900);
        for header in [
            json!({"alg": "none", "typ": "JWT"}),
            json!({"alg": "HS256"}),
            json!({"alg": "ES256", "crit": ["exp"]}),
            json!({"alg": "ES256", "typ": "at+jwt"}),
        ] {
            assert_eq!(
                auth.verify(&issuer.sign_parts(&header, &body), READ_SCOPE, NOW)
                    .unwrap_err(),
                Refusal::Malformed,
                "{}",
                header
            );
        }
        let token = issuer.sign(&body);
        let unsigned = format!("{}.", token.rsplit_once('.').unwrap().0);
        assert!(auth.verify(&unsigned, READ_SCOPE, NOW).is_err());
        assert!(auth.verify("not a token", READ_SCOPE, NOW).is_err());
        assert!(auth.verify("", READ_SCOPE, NOW).is_err());
    }

    #[test]
    fn keys_are_checked_at_startup() {
        let issuer = Issuer::new();
        assert!(issuer.auth().check().is_ok());
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            issuer.public_key()
        );
        assert!(parse_key(&pem).is_ok());
        let mut empty = issuer.auth();
        empty.keys.clear();
        assert!(empty.check().is_err());
        let mut garbage = issuer.auth();
        garbage.keys = vec!["bm90IGEga2V5".to_owned()];
        assert!(garbage.check().is_err());
    }
}
