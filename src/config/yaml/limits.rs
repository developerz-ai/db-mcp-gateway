//! Zero and blank values that parse cleanly but mean nothing (or something
//! dangerous) at runtime. Rejected at boot with the field named.

use std::io::Read as _;

use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;

use crate::config::schema::{CA_MAX_BYTES, Constraints, Database, Grant, Server, Subject, Tls};
use crate::config::shown::{Name, path_name};
use crate::exec::PoolSizing;

use super::ConfigFileError;
use super::faults::{Faults, Place};

/// Blank server name and host, port 0, TLS and pool settings that disagree.
pub(super) fn validate_server_values(server: &Server) -> Result<(), ConfigFileError> {
    if server.name.trim().is_empty() {
        return Err(invalid("server `name` must be non-blank"));
    }
    if server.host.trim().is_empty() {
        return Err(invalid(format!(
            "server {} has a blank `host`",
            Name(&server.name)
        )));
    }
    if server.port == 0 {
        return Err(invalid(format!(
            "server {} has `port: 0`, which is not a connectable port",
            Name(&server.name)
        )));
    }
    validate_target_tls(server)?;
    if server.pool.is_some_and(|pool| pool.min_exceeds_max()) {
        return Err(invalid(format!(
            "server {} has `pool.min_connections` above `pool.max_connections`",
            Name(&server.name)
        )));
    }
    Ok(())
}

/// A blank name, and the pool sizing exec will open with (database → server →
/// default merged), so a min from one level above a max from another fails
/// boot too.
pub(super) fn validate_database_values(
    server: &Server,
    db: &Database,
) -> Result<(), ConfigFileError> {
    if db.name.trim().is_empty() {
        return Err(invalid(format!(
            "server {} has a database with a blank `name`",
            Name(&server.name)
        )));
    }
    // A server pool that is wrong by itself is the server's failure alone.
    if server.pool.is_some_and(|pool| pool.min_exceeds_max()) {
        return Ok(());
    }
    PoolSizing::resolve(server, db).map(|_| ()).map_err(|err| {
        invalid(format!(
            "database {} in server {}: merged {err}",
            Name(&db.name),
            Name(&server.name)
        ))
    })
}

/// `tls_ca_file` only means something under `tls: verify_full`, and an
/// unreadable bundle would fail every connect instead of boot.
fn validate_target_tls(server: &Server) -> Result<(), ConfigFileError> {
    let Some(ca_file) = &server.tls_ca_file else {
        return Ok(());
    };
    if server.tls != Tls::VerifyFull {
        return Err(invalid(format!(
            "server {} sets `tls_ca_file` without `tls: verify_full`",
            Name(&server.name)
        )));
    }
    std::fs::metadata(ca_file).map_err(|source| {
        invalid(format!(
            "server {} `tls_ca_file` {} is not readable: {source}",
            Name(&server.name),
            path_name(ca_file)
        ))
    })?;
    Ok(())
}

/// A `tls_ca_file` that is there but vouches for no server: one this user
/// cannot read, such as a directory, or one without a certificate. Of one that
/// is larger than any bundle, only so much is read.
pub(super) fn deprecate_unusable_ca(server: &Server, place: Place, faults: &mut Faults) {
    let unusable = server.tls_ca_file.as_deref().and_then(|ca_file| {
        // The kind first: opening a pipe would wait.
        let found = std::fs::metadata(ca_file).ok()?;
        if !found.is_file() {
            return Some((ca_file, "cannot be read (not a regular file)".to_string()));
        }
        let mut pem = Vec::new();
        let read = std::fs::File::open(ca_file)
            .and_then(|file| file.take(CA_MAX_BYTES + 1).read_to_end(&mut pem));
        match read {
            Err(error) => return Some((ca_file, format!("cannot be read ({error})"))),
            Ok(bytes) if bytes as u64 > CA_MAX_BYTES => {
                return Some((ca_file, "is larger than 1 MiB".to_string()));
            }
            Ok(_) => {}
        }
        // One is enough: MongoDB's driver passes over those it cannot use.
        let certificates = CertificateDer::pem_slice_iter(&pem).flatten();
        let (usable, _) = RootCertStore::empty().add_parsable_certificates(certificates);
        (usable == 0).then(|| (ca_file, "holds no usable PEM certificate".to_string()))
    });
    if let Some((ca_file, what)) = unusable {
        faults.deprecate(
            place,
            "tls_ca_file",
            format!(
                "server {} `tls_ca_file` {} {what}",
                Name(&server.name),
                path_name(ca_file)
            ),
        );
    }
}

/// `row_limit: 0` returns nothing; `statement_timeout_ms: 0` is "no timeout"
/// to Postgres. Neither is what an operator writing a constraint means.
pub(super) fn validate_constraint_values(
    subject: &Subject,
    grant: &Grant,
) -> Result<(), ConfigFileError> {
    let Constraints {
        row_limit,
        statement_timeout_ms,
        ..
    } = &grant.constraints;
    for (field, value) in [
        ("row_limit", row_limit),
        ("statement_timeout_ms", statement_timeout_ms),
    ] {
        if *value == Some(0) {
            return Err(invalid(format!(
                "permission {subject} grant on {}/{} has `{field}: 0`; \
                 omit the constraint or set a positive value",
                Name(&grant.server),
                Name(&grant.database)
            )));
        }
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> ConfigFileError {
    ConfigFileError::Invalid(message.into())
}
