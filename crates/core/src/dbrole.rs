//! The control plane's least-privilege database role.
//!
//! `kubeify-server` needs to own its database (its migrations create and
//! alter tables), nothing more: no superuser, no `CREATEROLE`, no
//! `CREATEDB`. The bundled Postgres's bootstrap account (`POSTGRES_USER`)
//! is a superuser, so the installer creates [`SERVER_ROLE`], hands it the
//! database and every object in it ([`take_ownership_sql`]), and gives the
//! server only that role's password. The superuser stays for the
//! installer's own work (this setup, `kubeify restore`).
//!
//! Pure SQL text, no I/O. Idempotent: running it again (every install,
//! upgrade or repair) re-asserts the attributes and moves objects created
//! by anyone else (an older release's migrations, a restore) back.

/// The role `kubeify-server` logs in as on the bundled Postgres.
pub const SERVER_ROLE: &str = "kubeify_server";

fn is_plain_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && s.len() <= 63
}

/// SQL that creates `role` (if missing) as a login role without superuser,
/// role-creation, database-creation, replication or RLS-bypass rights,
/// then makes it the owner of database `db`, of every non-system schema,
/// and of every table, view, sequence, routine and type in them. Run it as
/// a superuser connected to `db`. It sets no password.
///
/// # Panics
///
/// If `role` or `db` is not a plain lowercase SQL identifier (they are
/// constants of the caller, never user input).
#[must_use]
pub fn take_ownership_sql(role: &str, db: &str) -> String {
    assert!(
        is_plain_ident(role) && is_plain_ident(db),
        "role and database names must be plain identifiers"
    );
    format!(
        r#"DO $kubeify$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
        CREATE ROLE {role} LOGIN;
    END IF;
END
$kubeify$;
ALTER ROLE {role} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
ALTER DATABASE {db} OWNER TO {role};
{}"#,
        hand_over_block(&format!("'{role}'"))
    )
}

/// The custom setting [`hand_over_to_setting_sql`] reads the role name
/// from (`PGOPTIONS='-c kubeify.owner=<role>'`).
pub const OWNER_SETTING: &str = "kubeify.owner";

/// SQL that makes the role named by the session setting [`OWNER_SETTING`]
/// the owner of every non-system schema and object of the current
/// database (as [`take_ownership_sql`] does for the control plane). A
/// one-click PostgreSQL's restore runs it as the superuser after
/// `pg_restore`, so the app user owns what the restore created.
#[must_use]
pub fn hand_over_to_setting_sql() -> String {
    hand_over_block(&format!("current_setting('{OWNER_SETTING}')"))
}

/// A `DO` block giving every non-system schema, table, view, sequence,
/// routine and type to the role named by the SQL expression `role`.
fn hand_over_block(role: &str) -> String {
    format!(
        r#"DO $kubeify$
DECLARE
    owner_name text := {role};
    owner_oid oid;
    r record;
BEGIN
    owner_oid := owner_name::regrole::oid;
    FOR r IN
        SELECT n.nspname
        FROM pg_namespace n
        WHERE n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
          AND n.nspowner <> owner_oid
    LOOP
        EXECUTE format('ALTER SCHEMA %I OWNER TO %I', r.nspname, owner_name);
    END LOOP;
    -- Tables, views, materialized views, foreign tables and the sequences
    -- no table owns (owned sequences and indexes follow their table).
    FOR r IN
        SELECT c.oid::regclass AS obj, c.relkind
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
          AND c.relowner <> owner_oid
          AND NOT (c.relkind = 'S' AND EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')))
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO %I',
            CASE r.relkind
                WHEN 'S' THEN 'SEQUENCE'
                WHEN 'v' THEN 'VIEW'
                WHEN 'm' THEN 'MATERIALIZED VIEW'
                WHEN 'f' THEN 'FOREIGN TABLE'
                ELSE 'TABLE'
            END,
            r.obj, owner_name);
    END LOOP;
    FOR r IN
        SELECT p.oid::regprocedure AS obj
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
          AND p.proowner <> owner_oid
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
    LOOP
        EXECUTE format('ALTER ROUTINE %s OWNER TO %I', r.obj, owner_name);
    END LOOP;
    -- Enums, domains, ranges and standalone composite types (a table's row
    -- type and array types follow their owner).
    FOR r IN
        SELECT t.oid::regtype AS obj, t.typtype
        FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname NOT LIKE 'pg\_%' AND n.nspname <> 'information_schema'
          AND t.typowner <> owner_oid
          AND (t.typtype IN ('e', 'd', 'r')
               OR (t.typtype = 'c' AND EXISTS (
                   SELECT 1 FROM pg_class c WHERE c.oid = t.typrelid AND c.relkind = 'c')))
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e')
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO %I',
            CASE r.typtype WHEN 'd' THEN 'DOMAIN' ELSE 'TYPE' END, r.obj, owner_name);
    END LOOP;
END
$kubeify$;
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_names_the_role_and_database() {
        let sql = take_ownership_sql(SERVER_ROLE, "kubeify");
        assert!(sql.contains("CREATE ROLE kubeify_server LOGIN"));
        assert!(sql.contains("NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"));
        assert!(sql.contains("ALTER DATABASE kubeify OWNER TO kubeify_server"));
        assert!(!sql.contains("PASSWORD"));
        assert!(sql.contains("owner_name text := 'kubeify_server'"));
        let restore = hand_over_to_setting_sql();
        assert!(restore.contains("current_setting('kubeify.owner')"));
        assert!(!restore.contains('"'), "fits a single-quoted heredoc");
    }

    #[test]
    #[should_panic(expected = "plain identifiers")]
    fn refuses_odd_identifiers() {
        let _ = take_ownership_sql("x; DROP TABLE y", "kubeify");
    }
}
