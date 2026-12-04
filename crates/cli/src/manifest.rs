//! The signed release manifest (`manifest.json` + `manifest.json.minisig`).
//!
//! The types and the verification live in `kubeify-release` (shared with
//! `kubeify-server` and `kubeify-agent`, Phase 8); this module re-exports
//! them so CLI code keeps using `crate::manifest`.

pub use kubeify_release::manifest::*;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use semver::Version;
    use time::OffsetDateTime;

    pub(crate) const D1: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    pub(crate) const D2: &str =
        "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    pub(crate) fn sample(version: &str) -> Manifest {
        let version: Version = version.parse().unwrap();
        let img = |repo: &str, digest: &str| ImageRef {
            repository: repo.into(),
            tag: version.to_string(),
            digest: digest.into(),
        };
        Manifest {
            schema: SCHEMA_VERSION,
            channel: Channel::for_version(&version),
            min_compatible_version: "0.1.0".parse().unwrap(),
            released_at: OffsetDateTime::from_unix_timestamp(1_780_000_000).unwrap(),
            git_commit: "abc".into(),
            binaries: BTreeMap::from([(
                "kubeify".into(),
                BTreeMap::from([(
                    "x86_64-unknown-linux-musl".into(),
                    Artifact {
                        url: "https://example.com/kubeify".into(),
                        sha256: "a".repeat(64),
                        size: 1,
                    },
                )]),
            )]),
            images: BTreeMap::from([
                (
                    IMAGE_SERVER.into(),
                    img("ghcr.io/elitaxis/kubeify-server", D1),
                ),
                (IMAGE_WEB.into(), img("ghcr.io/elitaxis/kubeify-web", D2)),
            ]),
            dependencies: BTreeMap::from([
                (DEP_POSTGRES.into(), img("docker.io/library/postgres", D1)),
                (DEP_TRAEFIK.into(), img("docker.io/library/traefik", D2)),
            ]),
            migrations: Vec::new(),
            release_notes_url: None,
            version,
        }
    }

    pub(crate) struct TestKey {
        pub(crate) pk: minisign::PublicKey,
        sk: minisign::SecretKey,
    }

    impl TestKey {
        pub(crate) fn new() -> Self {
            let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
            Self {
                pk: kp.pk,
                sk: kp.sk,
            }
        }

        pub(crate) fn verifier(&self) -> minisign_verify::PublicKey {
            minisign_verify::PublicKey::from_base64(&self.pk.to_base64()).unwrap()
        }

        pub(crate) fn sign(&self, bytes: &[u8], comment: &str) -> String {
            minisign::sign(Some(&self.pk), &self.sk, bytes, Some(comment), None)
                .unwrap()
                .into_string()
        }

        pub(crate) fn sign_manifest(&self, m: &Manifest) -> (Vec<u8>, String) {
            let bytes = serde_json::to_vec_pretty(m).unwrap();
            let sig = self.sign(&bytes, &Manifest::trusted_comment(&m.version, m.channel));
            (bytes, sig)
        }
    }
}
