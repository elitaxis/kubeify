//! Paths inside a volume (file browser).
//!
//! The API accepts paths relative to the volume root (a leading `/` is
//! tolerated and means the root). [`normalize_path`] refuses anything that
//! could leave the root by name (`..`), control characters and NUL; the
//! agent additionally resolves paths only inside a helper container that
//! mounts nothing but the volume (symlinks cannot reach the host).

/// Longest accepted path.
pub const MAX_PATH_BYTES: usize = 4096;
/// Deepest accepted path.
pub const MAX_COMPONENTS: usize = 64;
/// Longest component.
pub const MAX_NAME_BYTES: usize = 255;

/// Normalizes a volume path: `""` is the root; otherwise components joined
/// by `/`, without empty, `.` or `..` components.
pub fn normalize_path(input: &str) -> Result<String, &'static str> {
    if input.len() > MAX_PATH_BYTES {
        return Err("the path is too long (at most 4096 bytes)");
    }
    if input.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("the path must not contain control characters");
    }
    if input.contains('\\') {
        return Err("use '/' to separate path components");
    }
    let mut parts = Vec::new();
    for part in input.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err("the path must not contain '..'"),
            p if p.len() > MAX_NAME_BYTES => return Err("a path component is too long"),
            p => parts.push(p),
        }
    }
    if parts.len() > MAX_COMPONENTS {
        return Err("the path is too deep");
    }
    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_is_refused() {
        for bad in [
            "..",
            "../etc/passwd",
            "a/../../b",
            "a/..",
            "/..",
            "a\0b",
            "a\nb",
            "a\\..\\b",
        ] {
            assert!(normalize_path(bad).is_err(), "{bad:?}");
        }
        assert!(normalize_path(&"a/".repeat(65)).is_err());
        assert!(normalize_path(&"x".repeat(256)).is_err());
        assert!(normalize_path(&"x".repeat(5000)).is_err());
    }

    #[test]
    fn paths_normalize() {
        assert_eq!(normalize_path("").unwrap(), "");
        assert_eq!(normalize_path("/").unwrap(), "");
        assert_eq!(normalize_path("/data//x/./y/").unwrap(), "data/x/y");
        assert_eq!(normalize_path("a..b/.hidden").unwrap(), "a..b/.hidden");
    }
}
