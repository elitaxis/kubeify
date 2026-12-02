//! `cargo xtask keygen`: minisign key pairs for development mirrors or the
//! real release key. The official `minisign -G` works just as well.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::{Context, XError, XResult, workspace_root};

/// Writes `minisign.key` (0600) and `minisign.pub` into `out`.
pub(crate) fn keygen(out: &Path, unencrypted: bool) -> XResult<()> {
    fs::create_dir_all(out).ctx(out.display())?;
    let out = out.canonicalize().ctx(out.display())?;
    let root = workspace_root().canonicalize().ctx("workspace root")?;
    if out.starts_with(&root) && !out.starts_with(root.join("target")) {
        return Err(XError(format!(
            "refusing to write a secret key inside the repository ({}); choose a directory \
             outside it (or under target/ for throwaway dev keys)",
            out.display()
        )));
    }
    let key_path = out.join("minisign.key");
    if key_path.exists() {
        return Err(XError(format!(
            "{} already exists; not overwriting",
            key_path.display()
        )));
    }
    let kp = if unencrypted {
        minisign::KeyPair::generate_unencrypted_keypair()
    } else {
        let password = std::env::var("MINISIGN_PASSWORD")
            .ok()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                XError(
                    "set MINISIGN_PASSWORD to encrypt the new secret key (or pass --unencrypted)"
                        .into(),
                )
            })?;
        minisign::KeyPair::generate_encrypted_keypair(Some(password))
    }
    .ctx("key generation failed")?;
    let sk = kp
        .sk
        .to_box(Some("Kubeify release signing key"))
        .ctx("encode secret key")?;
    let pk = kp.pk.to_box().ctx("encode public key")?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_path)
        .ctx(key_path.display())?;
    f.write_all(sk.into_string().as_bytes())
        .ctx(key_path.display())?;
    let pub_path = out.join("minisign.pub");
    fs::write(&pub_path, pk.into_string()).ctx(pub_path.display())?;
    eprintln!(
        "wrote {} (secret, keep private) and {}",
        key_path.display(),
        pub_path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn refuses_repo_paths_and_overwrites() {
        assert!(keygen(&workspace_root().join("deploy/release"), true).is_err());
        let dir = tempfile::tempdir().unwrap();
        keygen(dir.path(), true).unwrap();
        let text = fs::read_to_string(dir.path().join("minisign.pub")).unwrap();
        assert!(minisign_verify::PublicKey::decode(&text).is_ok());
        assert!(keygen(dir.path(), true).is_err());
    }
}
