//! What a backup of each source runs: dump and restore commands per
//! database engine, volume archives, and the throwaway restore-test
//! container with its readiness and verification commands.
//!
//! Commands run with `sh -c` inside the database container, so `$VAR`
//! references expand from the container's own environment: credentials
//! never appear in an argument the control plane builds. Restore tests run
//! a fresh container with generated credentials and no network.
//!
//! | engine | dump | restore (live) | consistency |
//! |---|---|---|---|
//! | PostgreSQL | `pg_dump -Fc` | `pg_restore --clean --if-exists --no-owner --no-acl` | one snapshot (repeatable read) |
//! | MySQL/MariaDB | `mysqldump --single-transaction` | `mysql` | one InnoDB snapshot |
//! | MongoDB | `mongodump --archive --gzip --db <db>` | `mongorestore --drop`, namespace mapped | point in time per collection (no oplog on standalone) |
//! | Redis/Valkey | `redis-cli --rdb -` (replication snapshot) | stop, seed RDB + AOF base, start | fork snapshot |
//! | volume | `tar` from a read-only helper | stop, empty, extract, start | crash-consistent |

use std::collections::HashMap;

use kubeify_core::ops::database::Engine;
use kubeify_proto::agent::v1 as pb;

/// Artifact name of a database dump.
pub const DATABASE_ARTIFACT: &str = "database.dump";
/// Artifact name of a volume archive.
pub const VOLUME_ARTIFACT: &str = "volume.tar";
/// Content type of a volume archive.
pub const TAR: &str = "application/x-tar";

fn sh(script: &str) -> Vec<String> {
    vec!["sh".into(), "-c".into(), script.into()]
}

/// Writes the MongoDB password into a private config file (`$d/c.yaml`)
/// instead of an argument (see `kubeify_core::ops::database`).
const MONGO_CONFIG: &str = r#"umask 077 && d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && printf "password: '%s'\n" "$(printf '%s' "$MONGO_INITDB_ROOT_PASSWORD" | sed "s/'/''/g")" > "$d/c.yaml""#;

const REDIS_CLI: &str = r#"cli=$(command -v valkey-cli || command -v redis-cli)"#;

/// Content type of an engine's dump.
#[must_use]
pub const fn content_type(engine: Engine) -> &'static str {
    match engine {
        Engine::Postgres => "application/vnd.postgresql.custom",
        Engine::Mysql | Engine::Mariadb => "application/sql",
        Engine::Mongodb => "application/gzip",
        Engine::Redis | Engine::Valkey => "application/x-redis-rdb",
    }
}

/// The dump command (stdout = the dump).
#[must_use]
pub fn dump(engine: Engine) -> Vec<String> {
    match engine {
        Engine::Postgres => sh(r#"exec pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB""#),
        Engine::Mysql => sh(
            r#"MYSQL_PWD="$MYSQL_PASSWORD" exec mysqldump --single-transaction --no-tablespaces -u "$MYSQL_USER" "$MYSQL_DATABASE""#,
        ),
        Engine::Mariadb => sh(
            r#"MYSQL_PWD="$MARIADB_PASSWORD" exec mariadb-dump --single-transaction --no-tablespaces -u "$MARIADB_USER" "$MARIADB_DATABASE""#,
        ),
        Engine::Mongodb => sh(&format!(
            r#"{MONGO_CONFIG} && mongodump --quiet --config "$d/c.yaml" --archive --gzip -u "$MONGO_INITDB_ROOT_USERNAME" --authenticationDatabase admin --db "$MONGO_INITDB_DATABASE""#
        )),
        // `--rdb -` streams the replication snapshot; redis-cli cannot
        // truncate the 40-byte end-of-transfer mark off a pipe, so `head`
        // drops it. pipefail keeps a failed transfer a failed dump.
        Engine::Redis | Engine::Valkey => sh(&format!(
            r#"set -o pipefail; {REDIS_CLI} && REDISCLI_AUTH="$REDIS_PASSWORD" "$cli" --rdb - 2>/dev/null | head -c -40"#
        )),
    }
}

/// How a dump is restored into a running database (`None`: through the
/// data volume, see [`redis_restore_script`]).
#[must_use]
pub fn restore(engine: Engine) -> Option<Vec<String>> {
    match engine {
        Engine::Postgres => Some(sh(
            r#"exec pg_restore --clean --if-exists --no-owner --no-acl -U "$POSTGRES_USER" -d "$POSTGRES_DB""#,
        )),
        Engine::Mysql => Some(sh(
            r#"MYSQL_PWD="$MYSQL_PASSWORD" exec mysql -u "$MYSQL_USER" "$MYSQL_DATABASE""#,
        )),
        Engine::Mariadb => Some(sh(
            r#"MYSQL_PWD="$MARIADB_PASSWORD" exec mariadb -u "$MARIADB_USER" "$MARIADB_DATABASE""#,
        )),
        // The dump holds one database; it is restored into the target's
        // database (`KUBEIFY_SOURCE_DB` is the dumped database's name).
        Engine::Mongodb => Some(sh(&format!(
            r#"{MONGO_CONFIG} && mongorestore --quiet --config "$d/c.yaml" --archive --gzip --drop -u "$MONGO_INITDB_ROOT_USERNAME" --authenticationDatabase admin --nsInclude "$KUBEIFY_SOURCE_DB.*" --nsFrom "$KUBEIFY_SOURCE_DB.*" --nsTo "$MONGO_INITDB_DATABASE.*""#
        ))),
        Engine::Redis | Engine::Valkey => None,
    }
}

/// Restoring a Redis/Valkey RDB into its (stopped) data volume: the RDB
/// becomes the base of a fresh append-only file (the engine runs with
/// `--appendonly yes`, which ignores a plain `dump.rdb` when no AOF
/// exists) and `dump.rdb`; ownership follows the volume root.
pub const REDIS_RESTORE_SCRIPT: &str = r#"set -e; cd /v; owner=$(stat -c %u:%g .)
rm -rf .kubeify-restore; mkdir .kubeify-restore
cat > .kubeify-restore/appendonly.aof.1.base.rdb
printf 'file appendonly.aof.1.base.rdb seq 1 type b\n' > .kubeify-restore/appendonly.aof.manifest
cp .kubeify-restore/appendonly.aof.1.base.rdb .kubeify-restore/dump.rdb
rm -rf appendonlydir appendonly.aof dump.rdb
mv .kubeify-restore/dump.rdb dump.rdb
mv .kubeify-restore appendonlydir
chown -R "$owner" appendonlydir dump.rdb
chmod 0700 appendonlydir; chmod 0600 appendonlydir/* dump.rdb"#;

/// Extra environment of the restore exec.
#[must_use]
pub fn restore_env(engine: Engine, source_database: &str) -> Vec<String> {
    match engine {
        Engine::Mongodb => vec![format!("KUBEIFY_SOURCE_DB={source_database}")],
        _ => Vec::new(),
    }
}

/// A generated password for throwaway containers.
fn scratch_password() -> String {
    crate::ops::databases::random_secret(24)
}

/// The throwaway restore-test container of a database dump. `image` is
/// the engine image the database runs; `source_database` the dumped
/// database's name.
#[must_use]
pub fn scratch(
    engine: Engine,
    image: &str,
    source_database: &str,
    name: &str,
    helper_image: &str,
    labels: HashMap<String, String>,
) -> pb::BackupScratchTarget {
    let pw = scratch_password();
    let db = if source_database.is_empty() {
        "restore_test".to_owned()
    } else {
        source_database.to_owned()
    };
    let env = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<HashMap<_, _>>()
    };
    let mut t = pb::BackupScratchTarget {
        name: name.to_owned(),
        image: image.to_owned(),
        helper_image: helper_image.to_owned(),
        data_path: engine_data_path(engine).to_owned(),
        timeout_seconds: 600,
        labels,
        ..Default::default()
    };
    match engine {
        Engine::Postgres => {
            t.env = env(&[
                ("POSTGRES_USER", "restore"),
                ("POSTGRES_PASSWORD", &pw),
                ("POSTGRES_DB", &db),
            ]);
            // PID 1 is `postgres` once the entrypoint's initialization ended.
            t.ready = sh(
                r#"[ "$(cat /proc/1/comm)" = postgres ] && pg_isready -q -h 127.0.0.1 -U "$POSTGRES_USER""#,
            );
            t.restore = restore(engine).unwrap_or_default();
            t.verify = sh(
                r#"psql -X -q -t -A -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT 'select_1=' || 1" -c "SELECT 'tables=' || count(*) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema')""#,
            );
        }
        Engine::Mysql | Engine::Mariadb => {
            let (p, client, server) = if engine == Engine::Mysql {
                ("MYSQL", "mysql", "mysqld")
            } else {
                ("MARIADB", "mariadb", "mariadbd")
            };
            t.env = env(&[
                (&format!("{p}_USER"), "restore"),
                (&format!("{p}_PASSWORD"), &pw),
                (&format!("{p}_DATABASE"), &db),
                (&format!("{p}_RANDOM_ROOT_PASSWORD"), "yes"),
            ]);
            t.ready = sh(&format!(
                r#"[ "$(cat /proc/1/comm)" = {server} ] && MYSQL_PWD="${p}_PASSWORD" {client} -h 127.0.0.1 -u "${p}_USER" -e "SELECT 1" "${p}_DATABASE" >/dev/null"#
            ));
            t.restore = restore(engine).unwrap_or_default();
            t.verify = sh(&format!(
                r#"MYSQL_PWD="${p}_PASSWORD" {client} -N -B -u "${p}_USER" "${p}_DATABASE" -e "SELECT CONCAT('select_1=', 1); SELECT CONCAT('tables=', count(*)) FROM information_schema.tables WHERE table_schema = DATABASE()""#
            ));
        }
        Engine::Mongodb => {
            t.env = env(&[
                ("MONGO_INITDB_ROOT_USERNAME", "restore"),
                ("MONGO_INITDB_ROOT_PASSWORD", &pw),
                ("MONGO_INITDB_DATABASE", &db),
                ("KUBEIFY_SOURCE_DB", &db),
            ]);
            t.ready = sh(
                r#"[ "$(cat /proc/1/comm)" = mongod ] && mongosh --quiet --norc --eval 'db.adminCommand("ping").ok' >/dev/null"#,
            );
            t.restore = restore(engine).unwrap_or_default();
            // The throwaway password is random and dies with the container;
            // it is read from the environment inside mongosh, never put on a
            // command line (visible in the process list).
            t.verify = sh(
                r#"mongosh --quiet --norc --eval 'const a = db.getSiblingDB("admin"); a.auth(process.env.MONGO_INITDB_ROOT_USERNAME, process.env.MONGO_INITDB_ROOT_PASSWORD); const d = db.getSiblingDB(process.env.MONGO_INITDB_DATABASE); print("select_1=" + a.runCommand({ ping: 1 }).ok); print("collections=" + d.getCollectionNames().length)'"#,
            );
        }
        Engine::Redis | Engine::Valkey => {
            // The RDB is seeded before the server starts; no AOF, no
            // password (the container has no network).
            let server = if engine == Engine::Valkey {
                "valkey-server"
            } else {
                "redis-server"
            };
            t.command = vec![
                server.into(),
                "--appendonly".into(),
                "no".into(),
                "--dir".into(),
                "/data".into(),
            ];
            t.data_file = "dump.rdb".into();
            t.ready = sh(&format!(r#"{REDIS_CLI} && [ "$("$cli" ping)" = PONG ]"#));
            t.verify = sh(&format!(
                r#"{REDIS_CLI} && echo "ping=$("$cli" ping)" && echo "keys=$("$cli" dbsize)""#
            ));
        }
    }
    t
}

/// Throwaway restore test of a volume archive: extract into a fresh
/// volume through a helper and count the entries.
#[must_use]
pub fn volume_scratch(
    name: &str,
    helper_image: &str,
    labels: HashMap<String, String>,
) -> pb::BackupScratchTarget {
    pb::BackupScratchTarget {
        name: name.to_owned(),
        image: helper_image.to_owned(),
        helper_image: helper_image.to_owned(),
        command: vec!["sleep".into(), "3600".into()],
        data_path: "/v".into(),
        restore: sh("tar -xf - -C /v"),
        verify: sh(
            "echo \"entries=$(find /v -mindepth 1 | wc -l)\"; echo \"bytes=$(du -sk /v | cut -f1)k\"",
        ),
        timeout_seconds: 600,
        labels,
        ..Default::default()
    }
}

const fn engine_data_path(engine: Engine) -> &'static str {
    engine.data_path()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_stay_in_the_environment() {
        for e in Engine::ALL {
            let d = dump(e);
            assert_eq!(d[0], "sh");
            for script in std::iter::once(&d[2]).chain(restore(e).iter().map(|r| &r[2])) {
                assert!(!script.contains(" -p "), "{script}");
                assert!(!script.contains("--password"), "{script}");
            }
        }
        assert!(restore(Engine::Redis).is_none());
        assert_eq!(
            restore_env(Engine::Mongodb, "shop"),
            vec!["KUBEIFY_SOURCE_DB=shop".to_owned()]
        );
    }

    #[test]
    fn scratch_targets() {
        for e in Engine::ALL {
            let t = scratch(e, "img", "shop", "n", "bb", HashMap::new());
            assert!(!t.ready.is_empty() && !t.verify.is_empty());
            assert_eq!(t.data_path, e.data_path());
            match e {
                Engine::Redis | Engine::Valkey => {
                    assert_eq!(t.data_file, "dump.rdb");
                    assert!(t.restore.is_empty());
                }
                _ => {
                    assert!(t.data_file.is_empty());
                    assert!(!t.restore.is_empty());
                }
            }
        }
        let t = scratch(Engine::Postgres, "img", "", "n", "bb", HashMap::new());
        assert_eq!(t.env["POSTGRES_DB"], "restore_test");
        // No password on any scratch command line (ready/restore/verify).
        for e in Engine::ALL {
            let t = scratch(e, "img", "shop", "n", "bb", HashMap::new());
            for script in [&t.ready, &t.restore, &t.verify]
                .into_iter()
                .filter_map(|c| c.get(2))
            {
                assert!(!script.contains(" -p "), "{e:?}: {script}");
                assert!(!script.contains("--password"), "{e:?}: {script}");
            }
        }
    }
}
