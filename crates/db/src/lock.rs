//! Postgres advisory lock keys.
//!
//! Kubeify uses the two-`int4` form of advisory locks
//! (`pg_advisory_lock(namespace, id)`) with a fixed namespace so its locks
//! never collide with other applications sharing the database.

/// Namespace for every Kubeify advisory lock (`"KBFY"` as big-endian bytes).
pub const NAMESPACE: i32 = i32::from_be_bytes(*b"KBFY");

/// A Kubeify advisory lock key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LockKey {
    /// First key (always [`NAMESPACE`] for Kubeify locks).
    pub namespace: i32,
    /// Second key.
    pub id: i32,
}

impl LockKey {
    /// Lock serializing schema migrations across instances.
    pub const MIGRATIONS: Self = Self::named("kubeify.migrations");

    /// Lock letting one instance at a time rebuild invalid or missing
    /// concurrent indexes after startup.
    pub const INDEX_REPAIR: Self = Self::named("kubeify.index_repair");

    /// Fences the Cloudflare writers (managed DNS reconciler, customer
    /// domains sync job: shared) against the ownership reset (exclusive),
    /// Sol H10.
    pub const CLOUDFLARE_WRITERS: Self = Self::named("kubeify.cloudflare_writers");

    /// Derives a stable key from a name with 32-bit FNV-1a. Stable across
    /// builds and platforms (unlike `std` hashers), so every instance and
    /// version agrees on the key.
    #[must_use]
    pub const fn named(name: &str) -> Self {
        let bytes = name.as_bytes();
        let mut hash: u32 = 0x811c_9dc5;
        let mut i = 0;
        while i < bytes.len() {
            hash ^= bytes[i] as u32;
            hash = hash.wrapping_mul(0x0100_0193);
            i += 1;
        }
        Self {
            namespace: NAMESPACE,
            id: i32::from_ne_bytes(hash.to_ne_bytes()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_keys_are_stable_and_distinct() {
        // Pinned values: changing the hash would break rolling updates.
        assert_eq!(
            LockKey::named("").id,
            i32::from_ne_bytes(0x811c_9dc5_u32.to_ne_bytes())
        );
        assert_eq!(
            LockKey::named("a").id,
            i32::from_ne_bytes(0xe40c_292c_u32.to_ne_bytes())
        );
        assert_ne!(LockKey::named("scheduler"), LockKey::named("reconciler"));
        assert_eq!(LockKey::MIGRATIONS.namespace, NAMESPACE);
    }
}
