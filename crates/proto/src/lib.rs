//! Kubeify gRPC protocol definitions.
//!
//! Generated from `proto/` at build time without a system `protoc` (see
//! `build.rs`). The wire contract and its compatibility rules are documented
//! in `proto/kubeify/agent/v1/agent.proto`.
//!
//! - [`agent::v1::enrollment_server`] / [`agent::v1::enrollment_client`]:
//!   one-time join (token + CSR -> certificate chain + CA bundle).
//! - [`agent::v1::agent_control_server`] / [`agent::v1::agent_control_client`]:
//!   the long-lived agent-initiated bidirectional [`agent::v1::Envelope`]
//!   stream.

/// `kubeify.agent.*` packages.
pub mod agent {
    /// `kubeify.agent.v1`.
    #[allow(
        missing_docs,
        missing_debug_implementations,
        unreachable_pub,
        clippy::all,
        clippy::pedantic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic
    )]
    pub mod v1 {
        tonic::include_proto!("kubeify.agent.v1");
    }
}

/// Encoded `FileDescriptorSet` of all Kubeify protos (for gRPC reflection).
pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("kubeify_descriptor");

/// Protocol revision implemented by this build (`Hello.protocol_version`).
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum compressed dependency snapshot per repository and architecture.
pub const RUNNER_CACHE_LIMIT: usize = 64 * 1024 * 1024;
/// Keep bulk data well under the session message limits.
pub const RUNNER_CACHE_CHUNK: usize = 256 * 1024;

// Even a debug dump of an enclosing Command or Envelope must omit the
// single-use registration, which includes the runner's credentials.
impl std::fmt::Debug for agent::v1::GithubRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GithubRunner")
            .field("runner_name", &self.runner_name)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::agent::v1::{Command, Envelope, Progress, command, envelope::Payload};

    #[test]
    fn envelope_roundtrip() {
        let env = Envelope {
            message_id: "m1".into(),
            request_id: "r1".into(),
            sent_at: None,
            payload: Some(Payload::Command(Command {
                timeout: None,
                idempotency_key: "k".into(),
                kind: Some(command::Kind::Ping(super::agent::v1::Ping {})),
            })),
        };
        let bytes = env.encode_to_vec();
        let back = Envelope::decode(bytes.as_slice()).unwrap();
        assert_eq!(back, env);

        let progress = Envelope {
            payload: Some(Payload::Progress(Progress {
                percent: Some(42),
                message: "halfway".into(),
                write_started: false,
            })),
            ..Default::default()
        };
        let back = Envelope::decode(progress.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back, progress);
    }

    #[test]
    fn descriptor_set_is_embedded() {
        assert!(!super::FILE_DESCRIPTOR_SET.is_empty());
    }
}
