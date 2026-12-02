//! Who may create an account (spec §2: public registration is disabled by
//! default).
//!
//! The authentication layer calls [`RegistrationPolicy::check`] on every
//! sign-up (password, OAuth/OIDC first login) and on invite acceptance by
//! someone without an account.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Registration mode (instance setting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    /// No new accounts at all (the default). Existing users can still
    /// accept invites.
    #[default]
    Disabled,
    /// New accounts only through a valid invite.
    InviteOnly,
    /// Anyone with an email address in one of the listed domains (and
    /// anyone holding a valid invite).
    EmailDomain,
    /// Anyone.
    Open,
}

impl RegistrationMode {
    /// Every mode.
    pub const ALL: &'static [Self] = &[
        Self::Disabled,
        Self::InviteOnly,
        Self::EmailDomain,
        Self::Open,
    ];

    /// Database / wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::InviteOnly => "invite_only",
            Self::EmailDomain => "email_domain",
            Self::Open => "open",
        }
    }
}

impl fmt::Display for RegistrationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Unknown registration mode string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown registration mode '{0}'")]
pub struct UnknownRegistrationMode(pub String);

impl FromStr for RegistrationMode {
    type Err = UnknownRegistrationMode;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|m| m.as_str() == s)
            .ok_or_else(|| UnknownRegistrationMode(s.to_owned()))
    }
}

/// The effective registration policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RegistrationPolicy {
    /// Mode.
    pub mode: RegistrationMode,
    /// Allowed email domains (lowercase, for [`RegistrationMode::EmailDomain`]).
    pub domains: Vec<String>,
}

/// Why a sign-up was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationDenied {
    /// Registration is disabled.
    #[error("registration is disabled on this Kubeify instance")]
    Disabled,
    /// An invite is required.
    #[error("registration requires an invite")]
    InviteRequired,
    /// The email domain is not allowed.
    #[error("registration is restricted to specific email domains")]
    DomainNotAllowed,
}

impl RegistrationPolicy {
    /// May someone with `email` create an account? `has_valid_invite` is
    /// whether they present a valid, unexpired invite for that email.
    pub fn check(&self, email: &str, has_valid_invite: bool) -> Result<(), RegistrationDenied> {
        match self.mode {
            RegistrationMode::Open => Ok(()),
            RegistrationMode::Disabled => Err(RegistrationDenied::Disabled),
            RegistrationMode::InviteOnly if has_valid_invite => Ok(()),
            RegistrationMode::InviteOnly => Err(RegistrationDenied::InviteRequired),
            RegistrationMode::EmailDomain => {
                let domain = email
                    .rsplit_once('@')
                    .map(|(_, d)| d.trim().to_ascii_lowercase());
                let allowed = domain.is_some_and(|d| self.domains.contains(&d));
                if allowed || has_valid_invite {
                    Ok(())
                } else {
                    Err(RegistrationDenied::DomainNotAllowed)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_disabled() {
        let p = RegistrationPolicy::default();
        assert_eq!(p.mode, RegistrationMode::Disabled);
        assert_eq!(p.check("a@b.c", true), Err(RegistrationDenied::Disabled));
    }

    #[test]
    fn modes() {
        let policy = |mode| RegistrationPolicy {
            mode,
            domains: vec!["example.com".into()],
        };
        let open = policy(RegistrationMode::Open);
        assert!(open.check("x@y.z", false).is_ok());
        let inv = policy(RegistrationMode::InviteOnly);
        assert!(inv.check("x@y.z", true).is_ok());
        assert_eq!(
            inv.check("x@y.z", false),
            Err(RegistrationDenied::InviteRequired)
        );
        let dom = policy(RegistrationMode::EmailDomain);
        assert!(dom.check("x@Example.COM", false).is_ok());
        assert!(dom.check("x@evil.com", true).is_ok());
        assert_eq!(
            dom.check("x@example.com.evil.com", false),
            Err(RegistrationDenied::DomainNotAllowed)
        );
        assert_eq!(
            dom.check("no-at-sign", false),
            Err(RegistrationDenied::DomainNotAllowed)
        );
        for m in RegistrationMode::ALL {
            assert_eq!(m.as_str().parse::<RegistrationMode>().unwrap(), *m);
        }
    }
}
