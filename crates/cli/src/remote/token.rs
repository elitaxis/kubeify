//! An API token (`kbt_...`): zeroed on drop, never shown. `Debug` and
//! `Display` print only that it is redacted; the value leaves this type
//! only as the `Authorization` header and into the 0600 config file.

use zeroize::Zeroizing;

/// What every token looks like in output.
pub const REDACTED: &str = "kbt_[redacted]";

/// An API token.
#[derive(Clone)]
pub struct ApiToken(Zeroizing<String>);

impl ApiToken {
    /// Checks the shape (`kbt_` and printable ASCII, no spaces).
    ///
    /// # Errors
    /// A message (without the value) when it does not look like a token.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if !s.starts_with("kbt_") {
            return Err(
                "an API token starts with kbt_ (create one in the dashboard: Account, API tokens)"
                    .to_owned(),
            );
        }
        if s.len() < 12 || s.len() > 512 || !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("that is not a valid API token".to_owned());
        }
        Ok(Self(Zeroizing::new(s.to_owned())))
    }

    /// The value, for the `Authorization` header and the config file
    /// only. Never print or log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The non-secret prefix the dashboard shows (`kbt_` + 8 characters).
    #[must_use]
    pub fn prefix(&self) -> String {
        self.0.chars().take(12).collect()
    }
}

impl std::fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

impl std::fmt::Display for ApiToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Removes any token-looking word from text shown to the user (server
/// messages, transport errors), in case one echoes it.
#[must_use]
pub fn scrub(text: &str, token: Option<&ApiToken>) -> String {
    let mut out = text.to_owned();
    if let Some(t) = token
        && !t.expose().is_empty()
    {
        out = out.replace(t.expose(), REDACTED);
    }
    // Anything else shaped like a token.
    let mut result = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(i) = rest.find("kbt_") {
        result.push_str(&rest[..i]);
        let tail = &rest[i..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')'))
            .unwrap_or(tail.len());
        result.push_str(REDACTED);
        rest = &tail[end..];
    }
    result.push_str(rest);
    result
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const T: &str = "kbt_abcdefgh_0123456789secret";

    #[test]
    fn never_shows_the_value() {
        let t = ApiToken::parse(T).unwrap();
        assert_eq!(format!("{t:?}"), REDACTED);
        assert_eq!(format!("{t}"), REDACTED);
        assert_eq!(format!("{:?}", Some(&t)), format!("Some({REDACTED})"));
        assert_eq!(t.prefix(), "kbt_abcdefgh");
        assert_eq!(t.expose(), T);
    }

    #[test]
    fn rejects_non_tokens_without_echoing_them() {
        let e = ApiToken::parse("hunter2-password").unwrap_err();
        assert!(!e.contains("hunter2"));
        assert!(ApiToken::parse("kbt_ with space").is_err());
        assert!(ApiToken::parse("kbt_x").is_err());
    }

    #[test]
    fn scrubs_tokens_from_messages() {
        let t = ApiToken::parse(T).unwrap();
        let s = scrub(&format!("bad header Bearer {T} (x)"), Some(&t));
        assert!(!s.contains("secret"), "{s}");
        let s = scrub("token kbt_other_value, rest", None);
        assert_eq!(s, format!("token {REDACTED}, rest"));
    }
}
