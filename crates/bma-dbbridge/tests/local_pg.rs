//! `105/07` on Postgres: a loopback database works through the helper only with both halves,
//! the sealed `allow_private` and the person's local mark; without either it is refused with
//! `X_HOST_PRIVATE_ADDRESS` before any socket is opened. Unix sockets: the checks of
//! `bma_dbbridge::socket` (a symlink, a symlink swapped in, a symlinked directory: refused), a
//! real Postgres socket when `BMA_TEST_PG_SOCKET` names one, and the honest refusal while
//! `bma-exec` dials TCP only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod db_support;

use bma_capability::Cancel;
use db_support::sql::{self, Login, admin};
use db_support::{as_probe, db_probe, host, mark, scope, sealed_flag};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_needs_the_sealed_flag_and_the_local_mark() {
    let Some(mut pg) = admin::pg().await else {
        return;
    };
    let role = sql::unique("bma_local");
    pg.exec(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD '{}'",
        sql::PASSWORD
    ))
    .await;
    let login = Login {
        host: "127.0.0.1",
        port: pg.port,
        database: &pg.database,
        user: &role,
    };
    let call = sql::request(
        "postgres",
        "read",
        &login,
        "SELECT 1 AS one",
        json!([]),
        json!({}),
    );
    for (marked, sealed) in [(false, true), (true, false), (false, false), (true, true)] {
        let host = host();
        if marked {
            mark(&host);
        }
        let call = sealed_flag(call.clone(), &login, sealed);
        let id: bma_types::ConnectionId = sql::CONNECTION.parse().unwrap();
        let executor = bma_capability::Host::executor(&*host, id);
        let mut fresh = call.clone();
        fresh["id"] = json!(sql::ulid());
        let result = sql::run(&executor, &fresh).await;
        let probe = db_probe(&scope(&host), &as_probe(call, "postgres"), Cancel::never()).await;
        if marked && sealed {
            assert_eq!(sql::code(&result), None, "{result:?}");
            let probe = probe.unwrap();
            assert_eq!(probe["tls"], "optional");
            assert!(
                probe["server_version"]
                    .as_str()
                    .unwrap()
                    .starts_with(char::is_numeric)
            );
        } else {
            assert_eq!(
                sql::code(&result),
                Some("X_HOST_PRIVATE_ADDRESS"),
                "{marked} {sealed}"
            );
            let refused = probe.unwrap_err();
            assert_eq!(
                refused.code.as_str(),
                "X_HOST_PRIVATE_ADDRESS",
                "{marked} {sealed}"
            );
        }
    }
    pg.exec(&format!("DROP ROLE {role}")).await;
}

#[cfg(target_os = "linux")]
mod sockets {
    use std::os::unix::net::UnixListener;

    use bma_dbbridge::socket;
    use bma_types::Code;

    fn listening() -> (tempfile::TempDir, std::path::PathBuf, UnixListener) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join(".s.PGSQL.5432");
        let listener = UnixListener::bind(&path).unwrap();
        (dir, path, listener)
    }

    #[test]
    fn a_checked_socket_opens_and_names_its_server() {
        let (_dir, path, _listener) = listening();
        let opened = socket::open(&path).unwrap();
        // This process answers, and owns the file.
        let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&path).unwrap());
        assert_eq!(opened.server_uid, me);
    }

    #[test]
    fn a_symlink_to_another_socket_is_refused() {
        let (dir, real, _listener) = listening();
        let link = real.with_file_name(".s.PGSQL.5433");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let refused = socket::open(&link).unwrap_err();
        assert_eq!(refused.code, Code::HelperPathRefused);
        // A directory reached through a symlink is refused too.
        let alias = dir.path().canonicalize().unwrap().join("alias");
        std::os::unix::fs::symlink(real.parent().unwrap(), &alias).unwrap();
        let refused = socket::open(&alias.join(".s.PGSQL.5432")).unwrap_err();
        assert_eq!(refused.code, Code::HelperPathRefused);
    }

    #[test]
    fn a_symlink_swapped_in_for_the_socket_is_refused() {
        let (_dir, path, listener) = listening();
        assert!(socket::open(&path).is_ok());
        let (_other_dir, other, _other) = listening();
        drop(listener);
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert_eq!(
            socket::open(&path).unwrap_err().code,
            Code::HelperPathRefused
        );
    }

    #[test]
    fn a_regular_file_or_nothing_is_not_a_socket() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().canonicalize().unwrap().join(".s.PGSQL.5432");
        assert_eq!(
            socket::open(&file).unwrap_err().code,
            Code::HelperPathRefused
        );
        std::fs::write(&file, b"").unwrap();
        assert_eq!(
            socket::open(&file).unwrap_err().code,
            Code::HelperPathRefused
        );
    }

    /// A real Postgres socket (`BMA_TEST_PG_SOCKET`, owned by the server's user): it opens, the
    /// server answers the TLS question, and the probe refuses honestly while `bma-exec` dials
    /// TCP only.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_real_postgres_socket() {
        use std::io::{Read, Write};
        let Ok(path) = std::env::var("BMA_TEST_PG_SOCKET") else {
            eprintln!("skipped: BMA_TEST_PG_SOCKET is not set");
            return;
        };
        let path = std::path::PathBuf::from(path);
        let mut opened = socket::open(&path).unwrap();
        opened
            .stream
            .write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])
            .unwrap();
        let mut answer = [0u8; 1];
        opened.stream.read_exact(&mut answer).unwrap();
        assert!(matches!(answer[0], b'S' | b'N'));

        // The vault's binding cannot hold a `unix:` host yet (it is refused when sealed), so the
        // item is sealed for loopback and the row names the socket: the checks here run first.
        let login = super::Login {
            host: "127.0.0.1",
            port: 5432,
            database: "postgres",
            user: "postgres",
        };
        let mut call = super::sql::request(
            "postgres",
            "read",
            &login,
            "SELECT 1",
            super::json!([]),
            super::json!({}),
        );
        call["connection"]["hosts"] = super::json!([format!("unix:{}", path.display())]);
        let host = super::host();
        let unmarked = super::db_probe(
            &super::scope(&host),
            &super::as_probe(call.clone(), "postgres"),
            super::Cancel::never(),
        )
        .await;
        assert_eq!(unmarked.unwrap_err().code, Code::HostPrivateAddress);
        super::mark(&host);
        let marked = super::db_probe(
            &super::scope(&host),
            &super::as_probe(call, "postgres"),
            super::Cancel::never(),
        )
        .await;
        assert_eq!(marked.unwrap_err().code, Code::HelperUnsupported);
    }
}
