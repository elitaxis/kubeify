//! Password hashing (argon2id) and the password policy.
//!
//! - **Hashing**: argon2id v1.3 with configurable memory/time/lanes
//!   (default 19 MiB, 2 passes, 1 lane: the OWASP baseline), a random
//!   128-bit salt, stored as a PHC string. An optional instance-wide pepper
//!   (`auth.password_pepper_file`) is passed as argon2's secret input.
//!   Hashing runs on the blocking pool behind a semaphore, so a burst of
//!   sign-ins cannot exhaust memory. Hashes made with weaker parameters are
//!   upgraded on the next successful sign-in.
//! - **Timing**: verifying a sign-in for an unknown account still runs one
//!   argon2 verification (against a dummy hash), so response time does not
//!   reveal whether an account exists.
//! - **Policy**: 12–256 characters, not a common password or a common word
//!   padded with digits/symbols, not the account's email or its local part,
//!   not one repeated character. Length matters more than composition rules
//!   (NIST SP 800-63B), so there are none.

use std::sync::Arc;

use argon2::password_hash::{PasswordHash, SaltString};
use argon2::{Algorithm, Argon2, Params, PasswordHasher as _, PasswordVerifier as _, Version};
use kubeify_core::{Error as CoreError, FieldError, SecretBytes, SecretString};
use tokio::sync::{OnceCell, Semaphore};

use crate::config::AuthConfig;

/// Minimum length in characters.
pub const MIN_LEN: usize = 12;
/// Maximum length in characters.
pub const MAX_LEN: usize = 256;

/// Concurrent hash computations.
const MAX_CONCURRENT: usize = 4;

/// argon2id hasher with the instance's parameters and pepper.
#[derive(Clone)]
pub struct PasswordHasher {
    params: Params,
    pepper: Option<SecretBytes>,
    permits: Arc<Semaphore>,
    dummy: Arc<OnceCell<String>>,
}

impl std::fmt::Debug for PasswordHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHasher")
            .field("m_cost", &self.params.m_cost())
            .field("t_cost", &self.params.t_cost())
            .field("p_cost", &self.params.p_cost())
            .field("pepper", &self.pepper.is_some())
            .finish()
    }
}

/// Result of a verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// The password matched.
    pub ok: bool,
    /// The stored hash uses outdated parameters (re-hash and store).
    pub needs_rehash: bool,
}

fn internal(msg: impl std::fmt::Display) -> CoreError {
    CoreError::internal(std::io::Error::other(msg.to_string()))
}

impl PasswordHasher {
    /// A hasher from configuration (parameters are validated by config
    /// loading; invalid ones fall back to the defaults).
    #[must_use]
    pub fn new(cfg: &AuthConfig) -> Self {
        let params = Params::new(
            cfg.argon2_memory_kib,
            cfg.argon2_iterations,
            cfg.argon2_parallelism,
            None,
        )
        .unwrap_or_default();
        Self {
            params,
            pepper: cfg.password_pepper.clone(),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT)),
            dummy: Arc::new(OnceCell::new()),
        }
    }

    fn argon(params: Params, pepper: Option<&SecretBytes>) -> Result<Argon2<'_>, CoreError> {
        match pepper {
            Some(p) => {
                Argon2::new_with_secret(p.expose(), Algorithm::Argon2id, Version::V0x13, params)
                    .map_err(internal)
            }
            None => Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params)),
        }
    }

    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> Result<T, CoreError> + Send + 'static,
    ) -> Result<T, CoreError> {
        let _permit = self.permits.acquire().await.map_err(internal)?;
        tokio::task::spawn_blocking(f).await.map_err(internal)?
    }

    /// Hashes a password (PHC string).
    pub async fn hash(&self, password: &SecretString) -> Result<String, CoreError> {
        let params = self.params.clone();
        let pepper = self.pepper.clone();
        let password = password.clone();
        self.blocking(move || {
            let salt_bytes = super::tokens::random::<16>()?;
            let salt = SaltString::encode_b64(salt_bytes.as_ref()).map_err(internal)?;
            let argon = Self::argon(params, pepper.as_ref())?;
            argon
                .hash_password(password.expose().as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(internal)
        })
        .await
    }

    async fn dummy_hash(&self) -> Result<String, CoreError> {
        self.dummy
            .get_or_try_init(|| async {
                self.hash(&SecretString::new("kubeify-dummy-password-for-timing"))
                    .await
            })
            .await
            .cloned()
    }

    /// Verifies `password` against `hash`. With no hash (unknown account or
    /// no password) a dummy hash is verified so timing matches, and the
    /// result is a failure.
    pub async fn verify(
        &self,
        password: &SecretString,
        hash: Option<&str>,
    ) -> Result<Verified, CoreError> {
        let (stored, real) = match hash {
            Some(h) => (h.to_owned(), true),
            None => (self.dummy_hash().await?, false),
        };
        let params = self.params.clone();
        let pepper = self.pepper.clone();
        let password = password.clone();
        self.blocking(move || {
            let Ok(parsed) = PasswordHash::new(&stored) else {
                return Ok(Verified {
                    ok: false,
                    needs_rehash: false,
                });
            };
            let argon = Self::argon(params.clone(), pepper.as_ref())?;
            let ok = argon
                .verify_password(password.expose().as_bytes(), &parsed)
                .is_ok()
                && real;
            let needs_rehash = ok
                && (parsed.algorithm.as_str() != "argon2id"
                    || Params::try_from(&parsed).is_ok_and(|p| {
                        p.m_cost() < params.m_cost()
                            || p.t_cost() < params.t_cost()
                            || p.p_cost() != params.p_cost()
                    }));
            Ok(Verified { ok, needs_rehash })
        })
        .await
    }
}

/// Common passwords (lowercase) of at least [`MIN_LEN`] characters.
const COMMON: &[&str] = &[
    "123456789012",
    "1234567890123",
    "12345678901234",
    "123456789012345",
    "1234567890qwerty",
    "1q2w3e4r5t6y",
    "1q2w3e4r5t6y7u",
    "1qaz2wsx3edc",
    "1qaz2wsx3edc4rfv",
    "qwertyuiop12",
    "qwertyuiop123",
    "qwertyuiopasdf",
    "qwertyuiopasdfghjkl",
    "qwerty123456",
    "qwertyqwerty",
    "asdfghjkl123",
    "asdfasdfasdf",
    "zxcvbnm12345",
    "abc123abc123",
    "abcdefghijkl",
    "abcdefg12345",
    "aaaaaaaaaaaa",
    "password1234",
    "password12345",
    "password123456",
    "passwordpassword",
    "password1password1",
    "p@ssw0rd1234",
    "p@ssword1234",
    "passw0rd1234",
    "iloveyou1234",
    "iloveyouiloveyou",
    "letmein12345",
    "letmeinletmein",
    "welcome12345",
    "welcome123456",
    "welcomewelcome",
    "administrator",
    "administrator1",
    "administrator123",
    "admin1234567",
    "adminadminadmin",
    "changeme1234",
    "changemechangeme",
    "trustno1trustno1",
    "football1234",
    "baseball1234",
    "sunshine1234",
    "princess1234",
    "superman1234",
    "starwars1234",
    "whatever1234",
    "monkey123456",
    "dragon123456",
    "master123456",
    "michael12345",
    "shadow123456",
    "computer1234",
    "internet1234",
    "qazwsxedcrfv",
    "correcthorsebatterystaple",
    "thequickbrownfox",
    "kubeify12345",
    "kubeifykubeify",
    "kubernetes123",
    "docker123456",
];

/// Common base words: a password that is only one of these (repeated or
/// padded with digits and symbols) is rejected.
const COMMON_WORDS: &[&str] = &[
    "password",
    "passw0rd",
    "p@ssw0rd",
    "p@ssword",
    "qwerty",
    "qwertyuiop",
    "asdf",
    "asdfgh",
    "asdfghjkl",
    "zxcvbn",
    "zxcvbnm",
    "letmein",
    "welcome",
    "admin",
    "administrator",
    "root",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "sunshine",
    "princess",
    "superman",
    "master",
    "shadow",
    "login",
    "secret",
    "changeme",
    "trustno1",
    "abc",
    "abcdef",
    "abcdefgh",
    "kubeify",
    "kubernetes",
    "docker",
    "test",
    "testing",
    "user",
    "guest",
    "default",
    "hello",
    "computer",
    "internet",
    "starwars",
    "whatever",
    "qazwsx",
    "freedom",
    "summer",
    "winter",
    "spring",
    "autumn",
];

/// Checks a new password against the policy. `email` is the account's
/// address.
pub fn check_policy(password: &str, email: &str) -> Result<(), FieldError> {
    let fail = |code: &str, message: &str| FieldError {
        field: "password".to_owned(),
        code: code.to_owned(),
        message: message.to_owned(),
    };
    let len = password.chars().count();
    if len < MIN_LEN {
        return Err(fail(
            "password_too_short",
            "use at least 12 characters (a few unrelated words work well)",
        ));
    }
    if len > MAX_LEN {
        return Err(fail("password_too_long", "use at most 256 characters"));
    }
    let lower = password.to_lowercase();
    if COMMON.contains(&lower.as_str()) {
        return Err(fail(
            "password_too_common",
            "this password is too common; choose another",
        ));
    }
    let core = lower.trim_matches(|c: char| !c.is_alphabetic());
    let mut stripped = core.to_owned();
    // A common word repeated ("adminadmin...") or padded ("password!!2024").
    for w in COMMON_WORDS {
        stripped = stripped.replace(w, "");
    }
    let leftover_alpha = stripped.chars().filter(|c| c.is_alphabetic()).count();
    if core.is_empty() || leftover_alpha == 0 {
        return Err(fail(
            "password_too_common",
            "this password is too easy to guess; choose another",
        ));
    }
    let mut chars = lower.chars();
    if let Some(first) = chars.next()
        && chars.all(|c| c == first)
    {
        return Err(fail(
            "password_too_common",
            "this password is too easy to guess; choose another",
        ));
    }
    let email = email.trim().to_lowercase();
    let local = email.split('@').next().unwrap_or_default();
    if lower == email || (local.chars().count() >= 4 && lower.contains(local)) {
        return Err(fail(
            "password_contains_email",
            "the password must not contain your email address",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> PasswordHasher {
        let cfg = AuthConfig {
            argon2_memory_kib: 8192,
            argon2_iterations: 1,
            ..AuthConfig::default()
        };
        PasswordHasher::new(&cfg)
    }

    #[tokio::test]
    async fn hash_and_verify() {
        let h = fast();
        let pw = SecretString::new("correct horse battery");
        let hash = h.hash(&pw).await.unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=8192,t=1,p=1$"));
        assert!(!hash.contains("correct"));
        let v = h.verify(&pw, Some(&hash)).await.unwrap();
        assert!(v.ok && !v.needs_rehash);
        assert!(
            !h.verify(&SecretString::new("wrong horse battery"), Some(&hash))
                .await
                .unwrap()
                .ok
        );
        // Unknown account: always false (but a hash is still verified).
        assert!(!h.verify(&pw, None).await.unwrap().ok);
        // Garbage in the database never matches.
        assert!(!h.verify(&pw, Some("not-a-hash")).await.unwrap().ok);
        // Stronger configured parameters ask for a re-hash.
        let stronger = PasswordHasher::new(&AuthConfig {
            argon2_memory_kib: 8192,
            argon2_iterations: 2,
            ..AuthConfig::default()
        });
        assert!(
            stronger
                .verify(&pw, Some(&hash))
                .await
                .unwrap()
                .needs_rehash
        );
    }

    #[tokio::test]
    async fn pepper_is_required_to_verify() {
        let peppered = PasswordHasher::new(&AuthConfig {
            argon2_memory_kib: 8192,
            argon2_iterations: 1,
            password_pepper: Some(SecretBytes::new(vec![7; 32])),
            ..AuthConfig::default()
        });
        let pw = SecretString::new("correct horse battery");
        let hash = peppered.hash(&pw).await.unwrap();
        assert!(peppered.verify(&pw, Some(&hash)).await.unwrap().ok);
        assert!(!fast().verify(&pw, Some(&hash)).await.unwrap().ok);
    }

    #[test]
    fn policy() {
        let email = "ada.lovelace@example.com";
        for ok in [
            "correct horse battery",
            "Tr0ub4dor&3-extended",
            "my cat likes tuna sandwiches",
        ] {
            assert!(check_policy(ok, email).is_ok(), "{ok}");
        }
        for (bad, code) in [
            ("short", "password_too_short"),
            ("password1234", "password_too_common"),
            ("Password!!2024", "password_too_common"),
            ("adminadminadmin", "password_too_common"),
            ("123456789012345", "password_too_common"),
            ("zzzzzzzzzzzzzz", "password_too_common"),
            ("ada.lovelace@example.com", "password_contains_email"),
            ("xx-ada.lovelace-2024", "password_contains_email"),
        ] {
            assert_eq!(check_policy(bad, email).unwrap_err().code, code, "{bad}");
        }
        assert_eq!(
            check_policy(&"a".repeat(300), email).unwrap_err().code,
            "password_too_long"
        );
    }
}
