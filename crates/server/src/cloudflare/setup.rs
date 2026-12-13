//! "Connect Cloudflare": links that open Cloudflare's "create API token"
//! form with Kubeify's permissions filled in, and the permission list.
//!
//! Cloudflare documents template URLs for user tokens
//! (`dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=...&accountId=*&zoneId=all&name=...`)
//! and account tokens (`dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys=...&name=...`),
//! with short permission keys (`zone`, `dns`, `ssl_and_certificates`,
//! `zone_settings`, ...). Config Rules is `config_settings`: Cloudflare
//! doesn't document it, but both forms fill it in (checked by hand on
//! 2026-12-13; the account form names keys it doesn't know, the user form
//! drops them silently, so a wrong key would go unnoticed there).

use serde::Serialize;
use utoipa::ToSchema;

use super::check::{ALL, Capability};

/// Cloudflare's dashboard.
const DASH: &str = "https://dash.cloudflare.com";
/// Name the form is filled with.
pub const TOKEN_NAME: &str = "Kubeify";

/// A permission the token needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = CloudflarePermission)]
pub struct Permission {
    /// As Cloudflare's form names it (`Zone → DNS → Edit`).
    pub label: String,
    /// Capabilities it gives (empty: needed to list zones).
    pub capabilities: Vec<Capability>,
    /// Whether the links fill it in (otherwise add it by hand).
    pub prefilled: bool,
}

/// How to create a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = CloudflareTokenTemplate)]
pub struct TokenTemplate {
    /// Opens the "create user API token" form, pre-filled (all zones of
    /// all accounts; narrow it there if you like).
    pub user_token_url: String,
    /// Opens the "create account API token" form, pre-filled (account
    /// tokens outlive the person who created them).
    pub account_token_url: String,
    /// Every permission, in the form's terms.
    pub permissions: Vec<Permission>,
}

/// `(short key, type)` pairs the links fill in.
const KEYS: [(&str, &str); 5] = [
    ("zone", "read"),
    ("dns", "edit"),
    ("ssl_and_certificates", "edit"),
    ("zone_settings", "edit"),
    ("config_settings", "edit"),
];

fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn keys_param() -> String {
    let items: Vec<String> = KEYS
        .iter()
        .map(|(k, t)| format!("{{\"key\":\"{k}\",\"type\":\"{t}\"}}"))
        .collect();
    encode(&format!("[{}]", items.join(",")))
}

/// The links and the permission list.
#[must_use]
pub fn template() -> TokenTemplate {
    let keys = keys_param();
    let name = encode(TOKEN_NAME);
    let mut permissions = vec![Permission {
        label: "Zone → Zone → Read".into(),
        capabilities: Vec::new(),
        prefilled: true,
    }];
    let mut push = |label: &str, cap: Capability| {
        if let Some(p) = permissions.iter_mut().find(|p| p.label == label) {
            p.capabilities.push(cap);
        } else {
            permissions.push(Permission {
                label: label.to_owned(),
                capabilities: vec![cap],
                prefilled: true,
            });
        }
    };
    for cap in ALL {
        push(cap.permission(), cap);
    }
    TokenTemplate {
        user_token_url: format!(
            "{DASH}/profile/api-tokens?permissionGroupKeys={keys}&accountId=%2A&zoneId=all&name={name}"
        ),
        account_token_url: format!(
            "{DASH}/?to=/:account/api-tokens&permissionGroupKeys={keys}&name={name}"
        ),
        permissions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_match_cloudflares_documented_form() {
        let t = template();
        // Same shape as Cloudflare's documented DNS example:
        // ?permissionGroupKeys=%5B%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=%2A&zoneId=all&name=...
        assert!(t.user_token_url.starts_with(
            "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22edit%22%7D"
        ), "{}", t.user_token_url);
        assert!(
            t.user_token_url
                .ends_with("&accountId=%2A&zoneId=all&name=Kubeify")
        );
        assert!(t.account_token_url.starts_with(
            "https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys="
        ));
        // Config Rules → Edit (`config_settings`) is filled in too.
        let config = "%7B%22key%22%3A%22config_settings%22%2C%22type%22%3A%22edit%22%7D%5D&";
        assert!(t.user_token_url.contains(config), "{}", t.user_token_url);
        assert!(
            t.account_token_url.contains(config),
            "{}",
            t.account_token_url
        );
        assert!(t.permissions.iter().all(|p| p.prefilled));
        let ssl = t
            .permissions
            .iter()
            .find(|p| p.label.contains("SSL and Certificates"))
            .unwrap();
        assert_eq!(
            ssl.capabilities,
            vec![Capability::SslCertificates, Capability::CustomHostnames]
        );
        assert_eq!(t.permissions.len(), 5);
    }
}
