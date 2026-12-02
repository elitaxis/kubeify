//! Just enough OpenPGP to pin a package repository's signing key: decode an
//! ASCII-armored public key block, require exactly one primary key, and
//! compute its v4 fingerprint (RFC 4880 §12.2: SHA-1 over `0x99`, a two-byte
//! length and the public-key packet body).
//!
//! The installer downloads Docker's repository key over HTTPS and refuses to
//! write it unless the fingerprint matches the one published in Docker's
//! documentation (pinned in [`crate::prereq`]). The download must be exactly
//! one armored block (nothing but whitespace around it), and what is written
//! to disk is a fresh armoring of the verified packets ([`verified_key`]),
//! never the downloaded text, so nothing unverified can ride along into the
//! package manager's keyring. Signature verification of the repository
//! metadata itself stays with apt/dnf.

use base64::Engine as _;
use sha1::{Digest, Sha1};

/// Why a key block was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PgpError {
    /// Not an ASCII-armored public key block.
    #[error("not an ASCII-armored OpenPGP public key block")]
    NotArmored,
    /// Something other than whitespace before or after the block (for
    /// example a second key block).
    #[error("unexpected content outside the key block (only one armored block is accepted)")]
    TrailingData,
    /// The base64 body is invalid.
    #[error("the key block is not valid base64")]
    BadBase64,
    /// Malformed packet stream.
    #[error("malformed OpenPGP packet: {0}")]
    Malformed(&'static str),
    /// Zero or several primary keys (a second key would be trusted too).
    #[error("expected exactly one primary key, found {0}")]
    KeyCount(usize),
    /// Only v4 keys are supported.
    #[error("unsupported key version {0} (only v4 keys are supported)")]
    Version(u8),
    /// The fingerprint differs from the pinned one.
    #[error("key fingerprint {found} does not match the pinned fingerprint {expected}")]
    Mismatch {
        /// Fingerprint of the downloaded key.
        found: String,
        /// Pinned fingerprint.
        expected: String,
    },
}

const PUBLIC_KEY_TAG: u8 = 6;
const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const END: &str = "-----END PGP PUBLIC KEY BLOCK-----";

/// Decodes an ASCII-armored block into its binary packet stream. The text
/// must contain exactly one block and nothing but whitespace around it.
pub fn dearmor(text: &str) -> Result<Vec<u8>, PgpError> {
    let mut lines = text.lines().map(str::trim_end);
    // Only blank lines may precede the block.
    loop {
        match lines.next() {
            None => return Err(PgpError::NotArmored),
            Some(l) if l.trim().is_empty() => {}
            Some(l) if l == BEGIN => break,
            Some(_) => {
                return Err(if text.contains(BEGIN) {
                    PgpError::TrailingData
                } else {
                    PgpError::NotArmored
                });
            }
        }
    }
    // Optional armor headers ("Key: value") end at the first blank line.
    let mut body = String::new();
    let mut in_headers = true;
    let mut ended = false;
    for line in lines.by_ref() {
        if line == END {
            ended = true;
            break;
        }
        if in_headers {
            if line.is_empty() {
                in_headers = false;
                continue;
            }
            if line.contains(": ") {
                continue;
            }
            in_headers = false;
        }
        if line.starts_with('=') && line.len() == 5 {
            // CRC-24 checksum line; integrity comes from the fingerprint.
            continue;
        }
        body.push_str(line.trim());
    }
    if !ended {
        return Err(PgpError::NotArmored);
    }
    // Nothing may follow the block: a second block (or anything else) would
    // otherwise reach the keyring unverified.
    if lines.any(|l| !l.trim().is_empty()) {
        return Err(PgpError::TrailingData);
    }
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|_| PgpError::BadBase64)
}

/// One packet: tag and body.
fn packets(mut data: &[u8]) -> Result<Vec<(u8, &[u8])>, PgpError> {
    let mut out = Vec::new();
    while let Some((&first, rest)) = data.split_first() {
        if first & 0x80 == 0 {
            return Err(PgpError::Malformed("packet header bit not set"));
        }
        let (tag, len, rest) = if first & 0x40 != 0 {
            let tag = first & 0x3f;
            let (&o1, rest) = rest
                .split_first()
                .ok_or(PgpError::Malformed("truncated length"))?;
            match o1 {
                0..=191 => (tag, usize::from(o1), rest),
                192..=223 => {
                    let (&o2, rest) = rest
                        .split_first()
                        .ok_or(PgpError::Malformed("truncated length"))?;
                    (
                        tag,
                        ((usize::from(o1) - 192) << 8) + usize::from(o2) + 192,
                        rest,
                    )
                }
                255 => {
                    let (b, rest) = take(rest, 4)?;
                    (tag, be_len(b), rest)
                }
                _ => return Err(PgpError::Malformed("partial body lengths")),
            }
        } else {
            let tag = (first >> 2) & 0x0f;
            let (b, rest) = match first & 0x03 {
                0 => take(rest, 1)?,
                1 => take(rest, 2)?,
                2 => take(rest, 4)?,
                _ => return Err(PgpError::Malformed("indeterminate length")),
            };
            (tag, be_len(b), rest)
        };
        let (body, rest) = take(rest, len)?;
        out.push((tag, body));
        data = rest;
    }
    Ok(out)
}

fn take(data: &[u8], n: usize) -> Result<(&[u8], &[u8]), PgpError> {
    if data.len() < n {
        return Err(PgpError::Malformed("truncated packet"));
    }
    Ok(data.split_at(n))
}

fn be_len(b: &[u8]) -> usize {
    b.iter().fold(0usize, |acc, &x| (acc << 8) | usize::from(x))
}

/// The v4 fingerprint (40 uppercase hex digits) of the single primary key in
/// an armored block.
pub fn primary_fingerprint(armored: &str) -> Result<String, PgpError> {
    let data = dearmor(armored)?;
    let pkts = packets(&data)?;
    let primaries: Vec<&[u8]> = pkts
        .iter()
        .filter(|(tag, _)| *tag == PUBLIC_KEY_TAG)
        .map(|(_, body)| *body)
        .collect();
    let [body] = primaries.as_slice() else {
        return Err(PgpError::KeyCount(primaries.len()));
    };
    match body.first() {
        Some(4) => {}
        Some(v) => return Err(PgpError::Version(*v)),
        None => return Err(PgpError::Malformed("empty key packet")),
    }
    let len = u16::try_from(body.len()).map_err(|_| PgpError::Malformed("key too large"))?;
    let mut h = Sha1::new();
    h.update([0x99]);
    h.update(len.to_be_bytes());
    h.update(body);
    Ok(hex::encode_upper(h.finalize()))
}

/// Normalizes a fingerprint for comparison (drops spaces, uppercases).
#[must_use]
pub fn normalize(fp: &str) -> String {
    fp.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Formats a fingerprint the way GnuPG prints it (groups of four).
#[must_use]
pub fn display(fp: &str) -> String {
    let n = normalize(fp);
    let groups: Vec<&str> = n
        .as_bytes()
        .chunks(4)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect();
    let half = groups.len() / 2;
    if groups.len() == 10 {
        format!("{}  {}", groups[..half].join(" "), groups[half..].join(" "))
    } else {
        groups.join(" ")
    }
}

/// Checks that `armored` holds exactly one primary key with fingerprint
/// `expected`.
pub fn verify(armored: &str, expected: &str) -> Result<(), PgpError> {
    let found = primary_fingerprint(armored)?;
    if found == normalize(expected) {
        Ok(())
    } else {
        Err(PgpError::Mismatch {
            found: display(&found),
            expected: display(expected),
        })
    }
}

/// [`verify`], then returns the key to write to disk: the verified packet
/// stream armored afresh (no armor headers, nothing outside the block).
pub fn verified_key(armored: &str, expected: &str) -> Result<String, PgpError> {
    verify(armored, expected)?;
    Ok(armor(&dearmor(armored)?))
}

/// CRC-24 of RFC 4880 §6.1 (the armor checksum).
fn crc24(data: &[u8]) -> u32 {
    const INIT: u32 = 0x00B7_04CE;
    const POLY: u32 = 0x0186_4CFB;
    let mut crc = INIT;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= POLY;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// ASCII-armors a public key packet stream (64-character lines, CRC-24).
#[must_use]
pub fn armor(data: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD;
    let body = b64.encode(data);
    let mut out = String::with_capacity(body.len() + body.len() / 64 + 100);
    out.push_str(BEGIN);
    out.push_str("\n\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    let crc = crc24(data).to_be_bytes();
    out.push('=');
    out.push_str(&b64.encode(&crc[1..]));
    out.push('\n');
    out.push_str(END);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEBIAN: &str = include_str!("testdata/docker-debian.asc");
    const RHEL: &str = include_str!("testdata/docker-rhel.asc");

    #[test]
    fn docker_repository_keys_have_the_documented_fingerprints() {
        assert_eq!(
            primary_fingerprint(DEBIAN).unwrap(),
            "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
        );
        assert_eq!(
            primary_fingerprint(RHEL).unwrap(),
            "060A61C51B558A7F742B77AAC52FEB6B621E9F35"
        );
        verify(DEBIAN, "9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88").unwrap();
    }

    #[test]
    fn wrong_key_is_rejected() {
        let err = verify(RHEL, "9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88").unwrap_err();
        assert!(matches!(err, PgpError::Mismatch { .. }), "{err}");
    }

    #[test]
    fn an_appended_second_key_is_rejected() {
        let a = dearmor(DEBIAN).unwrap();
        let b = dearmor(RHEL).unwrap();
        let both = [a, b].concat();
        let armored = format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{}\n-----END PGP PUBLIC KEY BLOCK-----\n",
            base64::engine::general_purpose::STANDARD.encode(both)
        );
        assert_eq!(
            primary_fingerprint(&armored).unwrap_err(),
            PgpError::KeyCount(2)
        );
    }

    #[test]
    fn an_appended_second_armored_block_is_rejected() {
        // A second block after the pinned one used to be ignored by the
        // check but written to the keyring (and trusted by apt).
        let two = format!("{DEBIAN}\n{RHEL}");
        let pinned = "9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88";
        assert_eq!(verify(&two, pinned).unwrap_err(), PgpError::TrailingData);
        assert_eq!(
            verified_key(&two, pinned).unwrap_err(),
            PgpError::TrailingData
        );
        // Any other trailing or leading content too.
        assert_eq!(
            verify(&format!("{DEBIAN}\nsomething else\n"), pinned).unwrap_err(),
            PgpError::TrailingData
        );
        assert_eq!(
            verify(&format!("junk\n{DEBIAN}"), pinned).unwrap_err(),
            PgpError::TrailingData
        );
        // Surrounding whitespace is fine.
        verify(&format!("\n  \n{DEBIAN}\n\n  \n"), pinned).unwrap();
    }

    #[test]
    fn only_the_verified_packets_are_written_back() {
        let pinned = "9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88";
        let out = verified_key(&format!("\n{DEBIAN}\n"), pinned).unwrap();
        assert!(out.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"));
        assert!(out.ends_with("-----END PGP PUBLIC KEY BLOCK-----\n"));
        assert_eq!(out.matches("-----BEGIN").count(), 1);
        assert_eq!(dearmor(&out).unwrap(), dearmor(DEBIAN).unwrap());
        assert_eq!(
            primary_fingerprint(&out).unwrap(),
            "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
        );
        // The checksum line is the one GnuPG would compute.
        let crc_line = out.lines().rev().nth(1).unwrap();
        let original_crc = DEBIAN.lines().find(|l| l.starts_with('=') && l.len() == 5);
        if let Some(c) = original_crc {
            assert_eq!(crc_line, c.trim_end());
        }
        assert!(out.lines().all(|l| l.len() <= 64));
    }

    #[test]
    fn crc24_matches_the_rfc_check_value() {
        // CRC-24/OPENPGP check value for "123456789".
        assert_eq!(crc24(b"123456789"), 0x0021_CF02);
    }

    #[test]
    fn garbage_is_rejected() {
        assert_eq!(
            primary_fingerprint("hello").unwrap_err(),
            PgpError::NotArmored
        );
        let bad =
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!!\n-----END PGP PUBLIC KEY BLOCK-----";
        assert_eq!(primary_fingerprint(bad).unwrap_err(), PgpError::BadBase64);
        let truncated = DEBIAN.replace("-----END PGP PUBLIC KEY BLOCK-----", "");
        assert_eq!(
            primary_fingerprint(&truncated).unwrap_err(),
            PgpError::NotArmored
        );
    }

    #[test]
    fn display_groups_like_gnupg() {
        assert_eq!(
            display("9dc858229fc7dd38854ae2d88d81803c0ebfcd88"),
            "9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88"
        );
    }
}
