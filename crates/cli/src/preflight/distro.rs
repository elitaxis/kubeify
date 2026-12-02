//! Linux distribution detection (`/etc/os-release`) and the support matrix.
//!
//! Supported (automatic prerequisite installs): Ubuntu 22.04/24.04, Debian
//! 12/13, Rocky Linux 9/10, AlmaLinux 9/10. Anything else gets a warning and
//! manual instructions; Kubeify still installs when Docker is already there.

use std::collections::BTreeMap;

use serde::Serialize;

/// Package manager family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    /// Debian/Ubuntu (`apt-get`).
    Apt,
    /// Rocky/Alma (`dnf`).
    Dnf,
}

/// Parsed `/etc/os-release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OsRelease {
    /// `ID` (lowercase), e.g. `ubuntu`.
    pub id: String,
    /// `ID_LIKE` entries.
    pub id_like: Vec<String>,
    /// `VERSION_ID`, e.g. `24.04`, `12`, `9.6`.
    pub version_id: String,
    /// `VERSION_CODENAME`, e.g. `noble` (Debian family only).
    pub codename: Option<String>,
    /// `PRETTY_NAME`.
    pub pretty_name: String,
}

/// Parses `os-release` contents (shell-style `KEY=value`, optionally quoted).
#[must_use]
pub fn parse_os_release(text: &str) -> Option<OsRelease> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(v);
        map.insert(k.trim().to_owned(), v.replace("\\\"", "\""));
    }
    let id = map.get("ID")?.to_ascii_lowercase();
    let version_id = map.get("VERSION_ID").cloned().unwrap_or_default();
    Some(OsRelease {
        pretty_name: map
            .get("PRETTY_NAME")
            .cloned()
            .unwrap_or_else(|| format!("{id} {version_id}")),
        id_like: map
            .get("ID_LIKE")
            .map(|s| s.split_whitespace().map(str::to_ascii_lowercase).collect())
            .unwrap_or_default(),
        codename: map
            .get("VERSION_CODENAME")
            .filter(|s| !s.is_empty())
            .cloned(),
        id,
        version_id,
    })
}

/// A supported distribution release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Supported {
    /// `ubuntu`, `debian`, `rocky`, `almalinux`.
    pub id: &'static str,
    /// Version as matched (`24.04`, `12`, `9`).
    pub version: &'static str,
    /// Package manager.
    pub family: Family,
    /// Docker repository codename (apt) — `None` for dnf.
    pub codename: Option<&'static str>,
    /// Major version (dnf repository path).
    pub major: &'static str,
}

/// The support matrix.
pub const SUPPORTED: &[Supported] = &[
    Supported {
        id: "ubuntu",
        version: "22.04",
        family: Family::Apt,
        codename: Some("jammy"),
        major: "22",
    },
    Supported {
        id: "ubuntu",
        version: "24.04",
        family: Family::Apt,
        codename: Some("noble"),
        major: "24",
    },
    Supported {
        id: "debian",
        version: "12",
        family: Family::Apt,
        codename: Some("bookworm"),
        major: "12",
    },
    Supported {
        id: "debian",
        version: "13",
        family: Family::Apt,
        codename: Some("trixie"),
        major: "13",
    },
    Supported {
        id: "rocky",
        version: "9",
        family: Family::Dnf,
        codename: None,
        major: "9",
    },
    Supported {
        id: "rocky",
        version: "10",
        family: Family::Dnf,
        codename: None,
        major: "10",
    },
    Supported {
        id: "almalinux",
        version: "9",
        family: Family::Dnf,
        codename: None,
        major: "9",
    },
    Supported {
        id: "almalinux",
        version: "10",
        family: Family::Dnf,
        codename: None,
        major: "10",
    },
];

/// Human summary of the matrix.
pub const SUPPORT_SUMMARY: &str = "Ubuntu 22.04/24.04, Debian 12/13, Rocky/AlmaLinux 9/10";

/// Matches an `os-release` against the support matrix. Ubuntu matches the
/// exact release; Debian, Rocky and Alma match the major version.
#[must_use]
pub fn supported(os: &OsRelease) -> Option<&'static Supported> {
    let major = os.version_id.split('.').next().unwrap_or_default();
    SUPPORTED.iter().find(|s| {
        s.id == os.id
            && match s.family {
                Family::Apt if s.id == "ubuntu" => os.version_id == s.version,
                _ => major == s.version,
            }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(text: &str) -> OsRelease {
        parse_os_release(text).unwrap()
    }

    #[test]
    fn parses_real_files() {
        let deb = os(r#"PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13 (trixie)"
VERSION_CODENAME=trixie
ID=debian
"#);
        assert_eq!(deb.id, "debian");
        assert_eq!(deb.codename.as_deref(), Some("trixie"));
        assert_eq!(supported(&deb).unwrap().family, Family::Apt);

        let rocky = os(r#"NAME="Rocky Linux"
VERSION="9.6 (Blue Onyx)"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.6"
PRETTY_NAME="Rocky Linux 9.6 (Blue Onyx)"
"#);
        assert_eq!(rocky.id_like, ["rhel", "centos", "fedora"]);
        let s = supported(&rocky).unwrap();
        assert_eq!((s.family, s.major), (Family::Dnf, "9"));

        let alma = os("ID=\"almalinux\"\nVERSION_ID=\"10.0\"\n");
        assert_eq!(supported(&alma).unwrap().major, "10");
    }

    #[test]
    fn unsupported_releases() {
        for text in [
            "ID=ubuntu\nVERSION_ID=\"20.04\"\n",
            "ID=ubuntu\nVERSION_ID=\"24.10\"\n",
            "ID=debian\nVERSION_ID=\"11\"\n",
            "ID=fedora\nVERSION_ID=42\n",
            "ID=rocky\nVERSION_ID=\"8.10\"\n",
            "ID=arch\n",
        ] {
            assert!(supported(&os(text)).is_none(), "{text}");
        }
        assert!(parse_os_release("NAME=x\n").is_none(), "ID is required");
    }
}
