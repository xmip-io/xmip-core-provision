//! A host's own certificate under an authority kept in a folder: what a web
//! host serving HTTPS on this machine presents to a browser (ADR-0009,
//! amendment 2026-10-21) — the System Tests' tester acting in the web GUI
//! with an operator certificate the same authority signed.
//!
//! The authority is kept, or made where none is kept, as the cluster's own
//! is, and signed anew as the name asked where it names another
//! ([`Issuer::named_or_made`]); the host's certificate is issued anew at
//! each call, for server authentication alone ([`Purpose::Receive`]: what a
//! browser checks a server for), its subject the name the browser reaches it
//! by — an IP address written as one, which is what a browser checks
//! `https://127.0.0.1` against. A host on loopback is named by every name of
//! loopback as well ([`LOOPBACK`]), so `https://localhost` reaches the same
//! host as `https://127.0.0.1`; any other host by its own name alone.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::issuer::CERTIFICATE;
use crate::{Issuer, KeyPair, ProvisionError, Purpose, Result, lifetime_seconds};

/// How long an authority made here is valid: a year. The assistant's draft
/// of 2026-10-21, for the owner to strike.
pub const AUTHORITY_LIFETIME: Duration = Duration::from_hours(365 * 24);

/// How long a host's certificate is valid: thirty days, issued anew each
/// time the host starts. The assistant's draft of 2026-10-21, for the owner
/// to strike.
pub const HOST_LIFETIME: Duration = Duration::from_hours(30 * 24);

/// The file a host's certificate chain is written to, leaf first.
pub const CERTIFICATE_FILE: &str = "host.pem";

/// The file its private key is written to beside it.
pub const KEY_FILE: &str = "host.key";

/// The names a browser reaches a host on loopback by: the name, IPv4's
/// address and IPv6's. A host's certificate names all three where the host
/// is any of them (the owner, 2026-12-08: a browser at
/// `https://localhost:5087` was refused a certificate naming 127.0.0.1).
pub const LOOPBACK: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// Where [`issue_into`] wrote a host's certificate, its key, and the anchor
/// a client of the host trusts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Issued {
    /// The chain, [`CERTIFICATE_FILE`], leaf first.
    pub certificate: PathBuf,
    /// The key, [`KEY_FILE`], a private file.
    pub key: PathBuf,
    /// The authority's certificate, `authority.pem` where it is kept.
    pub anchor: PathBuf,
}

/// The authority kept in `authority` — made and kept there, called `name`,
/// where none is, and signed anew as `name` for the key kept where it names
/// another ([`Issuer::named_or_made`]) — and a fresh key and certificate for
/// the host `host` under it, valid from `now`, written into `folder` as
/// [`KEY_FILE`] and [`CERTIFICATE_FILE`], each a private file in place of
/// what was there. Its subject is `host`, and its alternative names `host`
/// and, where `host` is on loopback, every name of [`LOOPBACK`].
///
/// # Errors
///
/// Where the authority cannot be read or made, `host` is empty, or a file
/// cannot be written; each in words.
pub fn issue_into(
    authority: &Path,
    name: &str,
    host: &str,
    folder: &Path,
    now: i64,
) -> Result<Issued> {
    if host.trim().is_empty() {
        return Err(ProvisionError::new(
            "a host's certificate names the host a browser reaches it by",
        ));
    }
    let authorized =
        Issuer::named_or_made(authority, name, now, lifetime_seconds(AUTHORITY_LIFETIME))?;
    let written = Issued {
        certificate: folder.join(CERTIFICATE_FILE),
        key: folder.join(KEY_FILE),
        anchor: authority.join(CERTIFICATE),
    };
    let names = named(host);
    let fresh = Fresh {
        subject: host,
        names: &names,
        purpose: Purpose::Receive,
        lifetime: HOST_LIFETIME,
    };
    fresh.issued_into(&authorized, now, &written)?;
    Ok(written)
}

/// The alternative names of the host `host`: `host` first, and, where it is
/// on loopback — `localhost` in any case, or a loopback address — the rest
/// of [`LOOPBACK`], each once.
fn named(host: &str) -> Vec<String> {
    let on_loopback = host.eq_ignore_ascii_case(LOOPBACK[0])
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    let mut names = vec![host.to_string()];
    if on_loopback {
        let others = LOOPBACK
            .iter()
            .filter(|name| !name.eq_ignore_ascii_case(host));
        names.extend(others.map(|name| (*name).to_string()));
    }
    names
}

/// The cluster's authority kept in `place`, made there named `name` and
/// valid from `now` for [`AUTHORITY_LIFETIME`] where none is kept.
///
/// # Errors
///
/// Where it cannot be read or made, in words.
pub fn authority(place: &Path, name: &str, now: i64) -> Result<Issuer> {
    Issuer::kept_or_made(place, name, now, lifetime_seconds(AUTHORITY_LIFETIME))
}

/// A fresh key and the certificate an authority issues for it: what a host
/// and a node are given alike.
pub(crate) struct Fresh<'a> {
    pub subject: &'a str,
    pub names: &'a [String],
    pub purpose: Purpose,
    pub lifetime: Duration,
}

impl Fresh<'_> {
    /// A fresh key, and its certificate under `authorized` from `now`,
    /// written as `written` names them, each a private file in place of
    /// what was there.
    pub(crate) fn issued_into(
        &self,
        authorized: &Issuer,
        now: i64,
        written: &Issued,
    ) -> Result<()> {
        let fresh = KeyPair::generate()?;
        let chain = authorized.issue(
            &fresh.public_key_info(),
            self.subject,
            self.names,
            self.purpose,
            now,
            now.saturating_add(lifetime_seconds(self.lifetime)),
        )?;
        let failed = |path: &Path, failure: std::io::Error| {
            ProvisionError::new(format!("writing {}: {failure}", path.display()))
        };
        secret::private_file::replace(&written.key, fresh.pem().as_bytes())
            .map_err(|failure| failed(&written.key, failure))?;
        secret::private_file::replace(&written.certificate, chain.as_bytes())
            .map_err(|failure| failed(&written.certificate, failure))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::pem;
    use tls::certificate::Certificate;

    #[test]
    fn a_host_is_issued_under_the_authority_kept_and_one_is_made_where_none_is() {
        let base = file::temporary::Folder::new("provision-host");
        let authority = base.join("authority");
        let first = issue_into(
            &authority,
            "test authority",
            "127.0.0.1",
            &base,
            1_800_000_000,
        )
        .expect("the first issue should succeed");
        let anchor = std::fs::read_to_string(&first.anchor).expect("the anchor should read");
        let again = issue_into(
            &authority,
            "test authority",
            "127.0.0.1",
            &base,
            1_800_000_000,
        )
        .expect("the second issue should succeed");
        assert_eq!(
            std::fs::read_to_string(&again.anchor).expect("the anchor should be kept"),
            anchor
        );

        let chain = std::fs::read_to_string(&again.certificate).expect("the chain should read");
        assert!(chain.ends_with(&anchor), "the leaf, then the authority");
        let leaf = pem::decode("CERTIFICATE", &chain)
            .expect("the chain should be PEM")
            .remove(0);
        assert!(crate::serves(&leaf, Purpose::Receive).expect("the leaf's usage should read"));
        assert!(!crate::serves(&leaf, Purpose::Operator).expect("the leaf's usage should read"));
        let ip = [0x87, 0x04, 127, 0, 0, 1];
        assert!(
            leaf.windows(ip.len()).any(|at| at == ip),
            "an iPAddress name"
        );
        let key = std::fs::read_to_string(&again.key).expect("the key should read");
        let public = KeyPair::from_pem(&key)
            .expect("the key should be a key pair")
            .public_key_info();
        assert!(leaf.windows(public.len()).any(|at| at == public.as_slice()));

        let refused =
            issue_into(&authority, "x", " ", &base, 0).expect_err("a blank host should be refused");
        assert!(refused.message.contains("host"), "{refused}");
    }

    #[test]
    fn a_host_is_issued_under_the_name_asked_though_the_authority_kept_named_another() {
        // Found 2026-12-08: the System Tests' authority kept since
        // 2026-10-30 named itself by a word retired on 2026-11-23, and every
        // host issued under it said so to the browser.
        let base = file::temporary::Folder::new("provision-host-renamed");
        let authority = base.join("authority");
        Issuer::kept_or_made(&authority, "a retired name", 1_800_000_000, 3600)
            .expect("the authority should be kept or made");
        let asked = "Xmip System Tests authority";
        let issued = issue_into(&authority, asked, "127.0.0.1", &base, 1_800_000_000)
            .expect("the certificate should issue");

        let anchor = std::fs::read_to_string(&issued.anchor).expect("the anchor should read");
        let parsed = Certificate::first(&anchor).expect("the anchor should parse");
        assert_eq!(
            parsed
                .common_name()
                .expect("the anchor should be named")
                .as_deref(),
            Some(asked)
        );
        let chain = std::fs::read_to_string(&issued.certificate).expect("the chain should read");
        let leaf = Certificate::read(
            &pem::decode("CERTIFICATE", &chain).expect("the chain should be PEM")[0],
        )
        .expect("the leaf should read");
        assert!(
            leaf.signed_by(&parsed)
                .expect("the signature should verify"),
            "it verifies"
        );
    }

    /// The leaf `issue_into` wrote for `host`, DER.
    fn leaf_for(host: &str) -> Vec<u8> {
        let base = file::temporary::Folder::new("provision-host-names");
        let issued = issue_into(
            &base.join("authority"),
            "test authority",
            host,
            &base,
            1_800_000_000,
        )
        .expect("the certificate should issue");
        let chain = std::fs::read_to_string(&issued.certificate).expect("the chain should read");
        pem::decode("CERTIFICATE", &chain)
            .expect("the chain should be PEM")
            .remove(0)
    }

    #[test]
    fn a_host_on_loopback_is_named_localhost_and_both_loopback_addresses() {
        // The owner, 2026-12-08: a browser at https://localhost:5087 was
        // refused a certificate naming 127.0.0.1 alone.
        let four = [0x87, 0x04, 127, 0, 0, 1];
        let six = [[0x87, 0x10].as_slice(), &[0; 15], &[1]].concat();
        for host in ["127.0.0.1", "localhost", "::1"] {
            let leaf = leaf_for(host);
            let read = Certificate::read(&leaf).expect("the leaf should read");
            assert_eq!(
                read.names().expect("the names should read"),
                ["localhost"],
                "{host}"
            );
            assert!(
                leaf.windows(four.len()).any(|at| at == four),
                "{host}: 127.0.0.1"
            );
            assert!(
                leaf.windows(six.len()).any(|at| at == six.as_slice()),
                "{host}: ::1"
            );
        }
    }

    #[test]
    fn a_host_elsewhere_is_named_by_its_own_name_alone() {
        let leaf = leaf_for("operations.example");
        let read = Certificate::read(&leaf).expect("the leaf should read");
        assert_eq!(
            read.names().expect("the names should read"),
            ["operations.example"]
        );
        assert_eq!(named("operations.example"), ["operations.example"]);
        assert_eq!(named("192.0.2.7"), ["192.0.2.7"]);
        assert_eq!(named("LocalHost"), ["LocalHost", "127.0.0.1", "::1"]);
    }
}
