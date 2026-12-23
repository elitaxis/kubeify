//! Who may create an account (spec §2: public registration is disabled by
//! default).
//!
//! The authentication layer calls [`RegistrationPolicy::check`] on every
//! sign-up (password, OAuth/OIDC first login) and on invite acceptance by
//! someone without an account.
//!
//! Public registration and invites are separate (spec §2): the mode only
//! governs sign-up **without** an invite. A valid, pending invite always
//! allows creating an account for the invited email address, in every
//! mode, because an org admin deliberately asked that person to join.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Registration mode (instance setting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    /// New accounts only through a valid invite (the default). Older
    /// releases also stored `invite_only`, which behaved the same; it still
    /// reads as this mode.
    #[default]
    #[serde(alias = "invite_only")]
    Disabled,
    /// Anyone with an email address in one of the listed domains (and
    /// anyone holding a valid invite).
    EmailDomain,
    /// Anyone.
    Open,
}

impl RegistrationMode {
    /// Every mode.
    pub const ALL: &'static [Self] = &[Self::Disabled, Self::EmailDomain, Self::Open];

    /// Database / wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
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
        if s == "invite_only" {
            return Ok(Self::Disabled);
        }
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
    /// An invite is required.
    #[error("You need an invitation to create an account.")]
    InviteRequired,
    /// The email domain is not allowed.
    #[error("Use an email address from an allowed domain to sign up.")]
    DomainNotAllowed,
}

impl RegistrationPolicy {
    /// May someone with `email` create an account? `has_valid_invite` is
    /// whether they present a valid, pending invite addressed to that
    /// email, which allows it in every mode.
    pub fn check(&self, email: &str, has_valid_invite: bool) -> Result<(), RegistrationDenied> {
        if has_valid_invite {
            return Ok(());
        }
        match self.mode {
            RegistrationMode::Open => Ok(()),
            RegistrationMode::Disabled => Err(RegistrationDenied::InviteRequired),
            RegistrationMode::EmailDomain => {
                let domain = email
                    .rsplit_once('@')
                    .map(|(_, d)| d.trim().to_ascii_lowercase());
                let allowed = domain.is_some_and(|d| self.domains.contains(&d));
                if allowed {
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
    fn default_is_disabled_but_invites_still_work() {
        let p = RegistrationPolicy::default();
        assert_eq!(p.mode, RegistrationMode::Disabled);
        assert_eq!(
            p.check("a@b.c", false),
            Err(RegistrationDenied::InviteRequired)
        );
        // A valid invite allows an account for the invited address.
        assert_eq!(p.check("a@b.c", true), Ok(()));
    }

    #[test]
    fn a_valid_invite_allows_sign_up_in_every_mode() {
        for mode in RegistrationMode::ALL {
            let p = RegistrationPolicy {
                mode: *mode,
                domains: vec!["example.com".into()],
            };
            assert_eq!(p.check("x@elsewhere.org", true), Ok(()), "{mode}");
        }
    }

    #[test]
    fn modes() {
        let policy = |mode| RegistrationPolicy {
            mode,
            domains: vec!["example.com".into()],
        };
        let open = policy(RegistrationMode::Open);
        assert!(open.check("x@y.z", false).is_ok());
        let inv = policy(RegistrationMode::Disabled);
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

    #[test]
    fn the_old_invite_only_value_still_reads() {
        assert_eq!("invite_only".parse(), Ok(RegistrationMode::Disabled));
        assert_eq!(
            serde_json::from_str::<RegistrationMode>("\"invite_only\"").unwrap(),
            RegistrationMode::Disabled
        );
    }
}
