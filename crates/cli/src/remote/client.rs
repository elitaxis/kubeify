//! The Kubeify API over HTTPS with an API token. TLS is verified against
//! the public roots, or only against `--ca-file` / `KUBEIFY_CA_FILE` for
//! an install with a private CA. Redirects are not followed (the token is
//! never sent anywhere else). Problems (`application/problem+json`) map to
//! [`RemoteError`]s with the class as the exit code; the token never
//! appears in them.

use std::time::Duration;

use serde_json::Value;

use super::config::Profile;
use super::token::{ApiToken, scrub};
use super::{ExitCode, RemoteError, Result};

/// An API client.
#[derive(Debug)]
pub struct Client {
    agent: ureq::Agent,
    /// Base URL (no trailing `/`).
    pub base: String,
    token: ApiToken,
}

/// What an API call answered.
#[derive(Debug)]
pub struct Answer {
    /// HTTP status.
    pub status: u16,
    /// The JSON body (`Null` when empty or not JSON).
    pub body: Value,
}

fn user_agent() -> String {
    format!("kubeify-cli/{}", crate::VERSION)
}

impl Client {
    /// A client for `profile` (which must have a token).
    ///
    /// # Errors
    /// No token, or an unreadable CA file.
    pub fn new(profile: &Profile) -> Result<Self> {
        let token = profile.token.clone().ok_or_else(|| {
            RemoteError::new(
                ExitCode::Auth,
                format!(
                    "no API token for {}: run `kubeify login`, or set {}",
                    profile.url,
                    super::config::ENV_TOKEN
                ),
            )
        })?;
        let mut cfg = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .user_agent(user_agent())
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(Duration::from_secs(600)));
        if let Some(ca) = &profile.ca_file {
            let pem = std::fs::read(ca)
                .map_err(|e| RemoteError::usage(format!("the CA file {}: {e}", ca.display())))?;
            let certs: Vec<ureq::tls::Certificate<'static>> = ureq::tls::parse_pem(&pem)
                .filter_map(|i| match i {
                    Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                    _ => None,
                })
                .collect();
            if certs.is_empty() {
                return Err(RemoteError::usage(format!(
                    "the CA file {} holds no PEM certificate",
                    ca.display()
                )));
            }
            let tls = ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::new_with_certs(&certs))
                .build();
            cfg = cfg.tls_config(tls);
        }
        Ok(Self {
            agent: cfg.build().into(),
            base: profile.url.clone(),
            token,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn transport(&self, e: &ureq::Error) -> RemoteError {
        let what = match e {
            ureq::Error::HostNotFound => "host not found".to_owned(),
            ureq::Error::ConnectionFailed => "connection refused or failed".to_owned(),
            ureq::Error::Timeout(_) => "timed out".to_owned(),
            other => other.to_string(),
        };
        RemoteError::new(
            ExitCode::Network,
            scrub(
                &format!("cannot reach the control plane at {}: {what}", self.base),
                Some(&self.token),
            ),
        )
    }

    fn answer(&self, r: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Answer> {
        let mut r = r.map_err(|e| self.transport(&e))?;
        let status = r.status().as_u16();
        let text = r
            .body_mut()
            .with_config()
            .limit(16 * 1024 * 1024)
            .read_to_string()
            .map_err(|e| self.transport(&e))?;
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok(Answer { status, body })
    }

    /// `GET path`.
    ///
    /// # Errors
    /// Transport failures (the status is the caller's to judge).
    pub fn get(&self, path: &str) -> Result<Answer> {
        let r = self
            .agent
            .get(&self.url(path))
            .header("Authorization", &format!("Bearer {}", self.token.expose()))
            .header("Accept", "application/json")
            .call();
        self.answer(r)
    }

    /// `POST path` with a JSON body.
    ///
    /// # Errors
    /// Transport failures.
    pub fn post(&self, path: &str, body: &Value) -> Result<Answer> {
        let r = self
            .agent
            .post(&self.url(path))
            .header("Authorization", &format!("Bearer {}", self.token.expose()))
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .send(body.to_string());
        self.answer(r)
    }

    /// `POST path` streaming `file` as the body.
    ///
    /// # Errors
    /// Transport failures.
    pub fn upload(&self, path: &str, file: &std::fs::File, content_type: &str) -> Result<Answer> {
        let r = self
            .agent
            .post(&self.url(path))
            .header("Authorization", &format!("Bearer {}", self.token.expose()))
            .header("Accept", "application/json")
            .header("Content-Type", content_type)
            .send(file);
        self.answer(r)
    }

    /// `Ok(body)` for a 2xx answer, else the problem as a [`RemoteError`].
    ///
    /// # Errors
    /// The problem.
    pub fn expect(&self, a: Answer) -> Result<Value> {
        if (200..300).contains(&a.status) {
            return Ok(a.body);
        }
        Err(problem(a.status, &a.body, Some(&self.token)))
    }
}

/// A problem answer as an error: 401/403 are authentication failures,
/// everything else a refusal. The message is the problem's detail, its
/// `reason`, and its field errors.
#[must_use]
pub fn problem(status: u16, body: &Value, token: Option<&ApiToken>) -> RemoteError {
    let detail = body["detail"]
        .as_str()
        .or_else(|| body["title"].as_str())
        .unwrap_or("no details");
    let mut msg = format!("the control plane answered {status}: {detail}");
    if let Some(r) = body["reason"].as_str() {
        msg.push_str(&format!(" [{r}]"));
    }
    for e in body["errors"].as_array().into_iter().flatten().take(5) {
        msg.push_str(&format!(
            "\n  {} ({}): {}",
            e["field"].as_str().unwrap_or(""),
            e["code"].as_str().unwrap_or(""),
            e["message"].as_str().unwrap_or("")
        ));
    }
    let exit = match status {
        401 => {
            msg.push_str("\nthe token is invalid, expired or revoked: run `kubeify login` again or check KUBEIFY_TOKEN");
            ExitCode::Auth
        }
        403 if body["reason"].as_str().is_none_or(|r| {
            !matches!(
                r,
                "source_not_allowed" | "policy_violation" | "quota_exceeded" | "cross_origin"
            )
        }) =>
        {
            ExitCode::Auth
        }
        _ => ExitCode::Refused,
    };
    RemoteError::new(exit, scrub(&msg, token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn maps_problems_to_exit_codes() {
        let p = problem(
            401,
            &json!({"detail": "invalid token", "reason": "invalid_token"}),
            None,
        );
        assert_eq!(p.exit, ExitCode::Auth);
        let p = problem(403, &json!({"detail": "missing deploy:create"}), None);
        assert_eq!(p.exit, ExitCode::Auth);
        let p = problem(
            403,
            &json!({"detail": "no", "reason": "source_not_allowed"}),
            None,
        );
        assert_eq!(p.exit, ExitCode::Refused);
        let p = problem(413, &json!({"detail": "too big"}), None);
        assert_eq!(p.exit, ExitCode::Refused);
        let p = problem(
            422,
            &json!({"detail": "bad", "errors": [{"field": "body", "code": "context_path_invalid", "message": "../x"}]}),
            None,
        );
        assert!(p.message.contains("context_path_invalid"), "{p}");
    }

    #[test]
    fn problems_never_echo_the_token() {
        let t = ApiToken::parse("kbt_abcdefgh_topsecret1").unwrap();
        let p = problem(
            400,
            &json!({"detail": "Bearer kbt_abcdefgh_topsecret1 is odd"}),
            Some(&t),
        );
        assert!(!p.message.contains("topsecret"), "{p}");
    }

    #[test]
    fn a_profile_without_a_token_is_an_auth_error() {
        let p = Profile {
            url: "https://k.example.com".into(),
            token: None,
            ca_file: None,
            source: "none",
        };
        assert_eq!(Client::new(&p).unwrap_err().exit, ExitCode::Auth);
    }

    #[test]
    fn unreachable_servers_are_network_errors() {
        let p = Profile {
            url: "http://127.0.0.1:9".into(),
            token: Some(ApiToken::parse("kbt_abcdefgh_topsecret1").unwrap()),
            ca_file: None,
            source: "test",
        };
        let c = Client::new(&p).unwrap();
        let e = c.get("/api/v1/me").unwrap_err();
        assert_eq!(e.exit, ExitCode::Network);
        assert!(!e.message.contains("topsecret"));
        assert!(!format!("{c:?}").contains("topsecret"));
    }
}
