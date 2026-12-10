//! An authority's key and certificate, and what it signs: a certificate for
//! a key and a purpose, or for a request its purpose admits. Written once,
//! so the cluster's authority (`internal-ca`) and every surface that signs a
//! person's request (ADR-0034, amendment 2026-10-15) sign the same way.

use std::io::ErrorKind;
use std::path::Path;

use secret::private_file;

use crate::crl::Reason;
use crate::error::failed;
use crate::register::{Record, Register};
use codec::pem;
use tls::certificate::Certificate;

use crate::{Draft, KeyPair, ProvisionError, Purpose, Result, Usage, csr};

/// The file an authority's key is kept in, inside its place.
pub const KEY: &str = "authority.key";
/// The file its certificate is kept in: the anchor its cluster trusts.
pub const CERTIFICATE: &str = "authority.pem";

/// An authority: what it signs with and what it signs as.
pub struct Issuer {
    /// Its certificate's subject, `Name` DER: what it signs as.
    name: Vec<u8>,
    key: KeyPair,
    certificate: String,
    /// Its register, where it is kept in a folder: every certificate it
    /// signs is recorded there.
    register: Option<Register>,
    /// The address it publishes its list and certificate at, which a leaf
    /// it signs names.
    published: Option<String>,
}

impl core::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Issuer(private key not shown)")
    }
}

impl Issuer {
    /// The authority whose certificate is `certificate`, PEM, and whose key
    /// is `key`.
    ///
    /// # Errors
    ///
    /// Where the PEM holds no certificate.
    pub fn new(certificate: String, key: KeyPair) -> Result<Self> {
        let blocks = pem::decode("CERTIFICATE", &certificate)?;
        let first = blocks
            .first()
            .ok_or_else(|| ProvisionError::new("the authority's PEM holds no CERTIFICATE"))?;
        Ok(Self {
            name: Certificate::read(first)?.subject,
            key,
            certificate,
            register: None,
            published: None,
        })
    }

    /// The authority kept in `place`: [`KEY`] and [`CERTIFICATE`]. Nothing
    /// is made where nothing is kept.
    ///
    /// # Errors
    ///
    /// Where either file cannot be read, or they do not hold an authority.
    pub fn kept(place: &Path) -> Result<Self> {
        let read = |file: &str| {
            let path = place.join(file);
            std::fs::read_to_string(&path).map_err(|failure| {
                ProvisionError::new(format!(
                    "no authority is kept at {}: {failure}",
                    path.display()
                ))
            })
        };
        let key = zeroize::Zeroizing::new(read(KEY)?);
        let mut kept = Self::new(read(CERTIFICATE)?, KeyPair::from_pem(&key)?)?;
        let register = Register::at(place);
        kept.published = register.published()?;
        kept.register = Some(register);
        Ok(kept)
    }

    /// A new authority called `name`, a fresh key and its certificate
    /// signed by itself, valid from `now` for `lifetime` seconds.
    ///
    /// # Errors
    ///
    /// Where a key cannot be made or the certificate signed.
    pub fn made(name: &str, now: i64, lifetime: i64) -> Result<Self> {
        let key = KeyPair::generate()?;
        Self::new(self_signed(name, &key, now, lifetime)?, key)
    }

    /// The authority kept in `place`, under whatever name it was made with,
    /// or a new one called `name` made and kept there where it keeps none:
    /// the cluster's own (`internal-ca`) and the one this machine signs a
    /// node's slice and certificate with (`host::authority`) alike; a web
    /// host's is [`Self::named_or_made`]'s.
    ///
    /// Both files are private files (`secret::private_file`) in a private
    /// directory, and several makers may race for one place: two clusters'
    /// first runs, or a run and a web host starting together. The key is
    /// written first and never over one, so exactly one maker's key is kept
    /// and every other reads it. Then whoever holds that key makes sure the
    /// certificate beside it is for it: one that is, is kept; none is signed
    /// from the key and written never over one, a maker that lost that write
    /// reading the winner's; one for another key, which a crash under the
    /// earlier order left, is replaced. Nobody waits for anybody, since every
    /// maker can sign for the kept key. What every maker returns is read
    /// back from the place, never its own in memory, so all of them hold the
    /// same pair. What a crash left between writing a file and naming it is
    /// swept first (`private_file::sweep`); a write another maker's sweep
    /// took is tried again.
    ///
    /// # Errors
    ///
    /// Where the files cannot be read or written, or do not hold an
    /// authority.
    pub fn kept_or_made(place: &Path, name: &str, now: i64, lifetime: i64) -> Result<Self> {
        Self::kept_in(place, name, false, (now, lifetime))
    }

    /// [`Self::kept_or_made`], and a certificate kept that names another
    /// authority is signed anew as `name` for the key kept and written in
    /// its place, so an authority is never kept under a name its caller no
    /// longer asks for: a web host's on this machine (`host::issue_into`),
    /// whose caller states the name. Found 2026-12-08: the System Tests'
    /// authority made on 2026-10-30 still named itself, to every browser, by
    /// the word the System Tests retired (ADR-0028, amendment 2026-11-23).
    /// A cluster's own authority is kept
    /// under whatever name it was made with ([`Self::kept_or_made`]), since
    /// every certificate it signed names it.
    ///
    /// # Errors
    ///
    /// As [`Self::kept_or_made`].
    pub fn named_or_made(place: &Path, name: &str, now: i64, lifetime: i64) -> Result<Self> {
        Self::kept_in(place, name, true, (now, lifetime))
    }

    /// The authority kept in `place`, made named `name` where none is, and
    /// signed anew as `name` where `named` and it names another.
    fn kept_in(place: &Path, name: &str, named: bool, valid: (i64, i64)) -> Result<Self> {
        private_file::sweep(place).map_err(|failure| {
            ProvisionError::new(format!("sweeping {}: {failure}", place.display()))
        })?;
        private_file::directory(place).map_err(|failure| failed(place, &failure))?;
        let key = key_kept(place)?;
        let asked = named.then_some(name);
        certificate_kept(place, (name, asked), &key, valid)?;
        Self::kept(place)
    }

    /// Its certificate, PEM: the anchor what it signs reaches.
    #[must_use]
    pub fn certificate(&self) -> &str {
        &self.certificate
    }

    /// Its key, to be kept.
    #[must_use]
    pub const fn key(&self) -> &KeyPair {
        &self.key
    }

    /// Its register, where it is kept in a folder.
    #[must_use]
    pub const fn register(&self) -> Option<&Register> {
        self.register.as_ref()
    }

    /// The register of an authority kept in a folder, or a refusal saying
    /// it is held in memory alone.
    fn kept_register(&self) -> Result<&Register> {
        self.register
            .as_ref()
            .ok_or_else(|| ProvisionError::new("an authority held in memory keeps no register"))
    }

    /// Revoke the certificate it signed whose serial is `serial` for
    /// `reason` at `now`, its list made again at once
    /// (`Register::revoke`).
    ///
    /// # Errors
    ///
    /// Where it keeps no register, signed no such certificate, or revoked
    /// it already; each in words.
    pub fn revoke(&self, serial: &str, reason: Reason, now: i64) -> Result<Record> {
        self.kept_register()?
            .revoke((&self.name, &self.key), serial, reason, now)
    }

    /// The revocation list it publishes now, DER (`Register::list`).
    ///
    /// # Errors
    ///
    /// Where it keeps no register, or the list cannot be made.
    pub fn revocation_list(&self, now: i64) -> Result<Vec<u8>> {
        self.kept_register()?.list((&self.name, &self.key), now)
    }

    /// A certificate for `public_key_info`, `subject` its common name and
    /// `names` its DNS names, for `purpose`, from `not_before` to
    /// `not_after`, as a chain: the leaf, then the authority.
    ///
    /// # Errors
    ///
    /// Where signing fails.
    pub fn issue(
        &self,
        public_key_info: &[u8],
        subject: &str,
        names: &[String],
        purpose: Purpose,
        not_before: i64,
        not_after: i64,
    ) -> Result<String> {
        let der = Draft {
            subject,
            names,
            public_key_info,
            not_before,
            not_after,
            usage: Usage::Leaf(purpose),
        }
        .sign_published(&self.name, &self.key, self.published.as_deref())?;
        if let Some(register) = &self.register {
            register.record(&der)?;
        }
        let mut chain = pem::encode("CERTIFICATE", &der);
        chain.push_str(&self.certificate);
        Ok(chain)
    }

    /// A certificate for what the request `der` asks, once its signature
    /// verifies and `purpose` admits it (`Purpose::admit`): its subject the
    /// person an operator's request names, else its first DNS name. What
    /// the certificate may do is the purpose's, never the request's.
    ///
    /// # Errors
    ///
    /// Where the request does not read or verify, asks for more than the
    /// purpose allows, or signing fails; each in words.
    pub fn sign(
        &self,
        der: &[u8],
        purpose: Purpose,
        not_before: i64,
        not_after: i64,
    ) -> Result<String> {
        let requested = csr::read(der)?;
        purpose.admit(&requested)?;
        let subject = if purpose.names_hosts() {
            requested.names.first().map(String::as_str)
        } else {
            requested.subject.first().map(|(_, person)| person.as_str())
        }
        .ok_or_else(|| ProvisionError::new("the request names no subject"))?;
        self.issue(
            &requested.public_key_info,
            subject,
            &requested.names,
            purpose,
            not_before,
            not_after,
        )
    }
}

/// How many times a maker writes a file of the place again, where another
/// maker's sweep took the write or another's file landed first.
const TRIES: usize = 5;

/// The certificate of an authority called `name` whose key is `key`,
/// signed by itself, valid from `now` for `lifetime` seconds; PEM.
fn self_signed(name: &str, key: &KeyPair, now: i64, lifetime: i64) -> Result<String> {
    let der = Draft {
        subject: name,
        names: &[],
        public_key_info: &key.public_key_info(),
        not_before: now,
        not_after: now.saturating_add(lifetime),
        usage: Usage::Authority,
    }
    .sign(name, key)?;
    Ok(pem::encode("CERTIFICATE", &der))
}

/// The key kept in `place`: read where one is, else a fresh one written
/// never over one, and read where another maker's landed first.
fn key_kept(place: &Path) -> Result<KeyPair> {
    let path = place.join(KEY);
    let mut last = None;
    for _ in 0..TRIES {
        match std::fs::read_to_string(&path) {
            Ok(text) => return KeyPair::from_pem(&zeroize::Zeroizing::new(text)),
            Err(failure) if failure.kind() != ErrorKind::NotFound => {
                return Err(failed(&path, &failure));
            }
            Err(_) => {}
        }
        let fresh = KeyPair::generate()?;
        match private_file::create(&path, fresh.pem().as_bytes()) {
            Ok(()) => return Ok(fresh),
            Err(failure) => last = Some(failure),
        }
    }
    Err(last.map_or_else(
        || ProvisionError::new(format!("{}: not kept", path.display())),
        |failure| failed(&path, &failure),
    ))
}

/// The certificate kept in `place` made one for `key`: kept where it is,
/// signed as `name` and written never over one where none is, and written
/// in place of one for another key, or of one naming another authority
/// than `asked` where a name is asked.
fn certificate_kept(
    place: &Path,
    (name, asked): (&str, Option<&str>),
    key: &KeyPair,
    (now, lifetime): (i64, i64),
) -> Result<()> {
    let path = place.join(CERTIFICATE);
    let public = key.public_key_info();
    let mut last = None;
    for _ in 0..TRIES {
        let other = match std::fs::read_to_string(&path) {
            Ok(text) if for_key(&text, &public) && asked.is_none_or(|it| names(&text, it)) => {
                return Ok(());
            }
            Ok(_) => true,
            Err(failure) if failure.kind() == ErrorKind::NotFound => false,
            Err(failure) => return Err(failed(&path, &failure)),
        };
        let signed = self_signed(name, key, now, lifetime)?;
        let written = if other {
            private_file::replace(&path, signed.as_bytes())
        } else {
            private_file::create(&path, signed.as_bytes())
        };
        match written {
            Ok(()) => return Ok(()),
            Err(failure) => last = Some(failure),
        }
    }
    Err(last.map_or_else(
        || ProvisionError::new(format!("{}: not kept", path.display())),
        |failure| failed(&path, &failure),
    ))
}

/// Whether the first certificate of `text`, PEM, is for the key whose
/// public key information is `public`; one that does not read is not.
fn for_key(text: &str, public: &[u8]) -> bool {
    pem::decode("CERTIFICATE", text)
        .ok()
        .and_then(|blocks| blocks.into_iter().next())
        .and_then(|der| Certificate::read(&der).ok())
        .is_some_and(|parsed| parsed.public_key_info == public)
}

/// Whether the first certificate of `text`, PEM, names the authority
/// `name`, its subject's common name; one that does not read names none.
fn names(text: &str, name: &str) -> bool {
    Certificate::first(text)
        .and_then(|parsed| parsed.common_name())
        .is_ok_and(|named| named.as_deref() == Some(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::{extension, name, oid, sequence};
    use crate::operator;
    use asn1::{INTEGER, SEQUENCE, SET, tlv};
    use file::temporary::Folder;
    use tls::certificate::oid::{
        BASIC_CONSTRAINTS, CLIENT_AUTH, COMMON_NAME, EXTENSION_REQUEST, SERVER_AUTH,
        SUBJECT_ALT_NAME,
    };
    use tls::certificate::text_attributes;

    fn authority() -> Issuer {
        let key = KeyPair::generate().expect("a key pair should generate");
        let der = Draft {
            subject: "test cluster authority",
            names: &[],
            public_key_info: &key.public_key_info(),
            not_before: 1_800_000_000,
            not_after: 1_900_000_000,
            usage: Usage::Authority,
        }
        .sign("test cluster authority", &key)
        .expect("the draft should sign");
        Issuer::new(pem::encode("CERTIFICATE", &der), key)
            .expect("the authority should make an issuer")
    }

    fn der_of(text: &str) -> Vec<u8> {
        pem::decode(operator::REQUEST_LABEL, text)
            .expect("the text should be PEM")
            .remove(0)
    }

    fn leaf(chain: &str) -> Vec<u8> {
        pem::decode("CERTIFICATE", chain)
            .expect("the text should be PEM")
            .remove(0)
    }

    fn signs(issuer: &Issuer, der: &[u8], purpose: Purpose) -> Result<String> {
        issuer.sign(der, purpose, 1_800_000_000, 1_800_086_400)
    }

    #[test]
    fn an_operator_request_is_signed_for_client_authentication_alone_naming_the_person() {
        let issuer = authority();
        let request = operator::request("alice@example.org").expect("the request should be made");
        let chain = signs(&issuer, &der_of(&request.request), Purpose::Operator)
            .expect("the request should be signed");
        let leaf = leaf(&chain);

        assert!(chain.ends_with(issuer.certificate()));
        assert!(crate::serves(&leaf, Purpose::Operator).expect("the leaf should read"));
        assert!(!crate::serves(&leaf, Purpose::Receive).expect("the leaf should read"));
        assert!(!crate::serves(&leaf, Purpose::Node).expect("the leaf should read"));
        assert_eq!(
            text_attributes(
                &Certificate::read(&leaf)
                    .expect("the leaf should read")
                    .subject
            )
            .expect("the subject should read"),
            [(COMMON_NAME.to_vec(), "alice@example.org".to_string())]
        );
        let alternative = oid(SUBJECT_ALT_NAME);
        assert!(!leaf.windows(alternative.len()).any(|at| at == alternative));
        assert_eq!(
            crate::validity(&leaf).expect("the validity should read").1,
            1_800_086_400
        );
        assert!(KeyPair::from_pem(&request.key).is_ok());
    }

    #[test]
    fn a_request_asking_more_than_an_operator_may_is_refused_in_words() {
        let issuer = authority();
        let key = KeyPair::generate().expect("a key pair should generate");
        let pki = key.public_key_info();
        let signed = |information: Vec<u8>| {
            let signature = key.sign(&information).expect("the information should sign");
            csr::assemble(&information, &signature)
        };

        let both = [SERVER_AUTH, CLIENT_AUTH];
        let server = signed(csr::information("bob", &pki, &[], &both));
        let refused = signs(&issuer, &server, Purpose::Operator)
            .expect_err("a server request should be refused");
        assert!(refused.message.contains("extended key usage"), "{refused}");

        let host = signed(csr::information("bob", &pki, &["h.example".into()], &[]));
        let refused =
            signs(&issuer, &host, Purpose::Operator).expect_err("a host request should be refused");
        assert!(refused.message.contains("alternative names"), "{refused}");

        let asked = extension(
            BASIC_CONSTRAINTS,
            true,
            &sequence(&[&tlv(asn1::BOOLEAN, &[0xff])]),
        );
        let attribute = sequence(&[&oid(EXTENSION_REQUEST), &tlv(SET, &tlv(SEQUENCE, &asked))]);
        let information = sequence(&[
            &tlv(INTEGER, &[0]),
            &name("bob"),
            &pki,
            &tlv(asn1::context(0, true), &attribute),
        ]);
        let refused = signs(&issuer, &signed(information), Purpose::Operator)
            .expect_err("an authority request should be refused");
        assert!(refused.message.contains("authority"), "{refused}");

        let comma = signed(csr::information("a,b", &pki, &[], &[]));
        let refused = signs(&issuer, &comma, Purpose::Operator)
            .expect_err("a comma in the name should be refused");
        assert!(refused.message.contains(','), "{refused}");
    }

    #[test]
    fn a_request_whose_signature_does_not_verify_or_is_for_another_purpose_is_refused() {
        let issuer = authority();
        let request = operator::request("carol").expect("the request should be made");
        let mut der = der_of(&request.request);
        let last = der.len() - 1;
        der[last] ^= 0x01;
        let refused = signs(&issuer, &der, Purpose::Operator)
            .expect_err("a tampered request should be refused");
        assert!(refused.message.contains("does not verify"), "{refused}");

        let operator = der_of(&request.request);
        let refused = signs(&issuer, &operator, Purpose::Node)
            .expect_err("a request without names should be refused");
        assert!(refused.message.contains("no DNS name"), "{refused}");
        let node = csr::write(
            &KeyPair::generate().expect("a key pair should generate"),
            &["n.example".into()],
        )
        .expect("the request should write");
        assert!(signs(&issuer, &node, Purpose::Node).is_ok());
        assert!(signs(&issuer, &node, Purpose::Operator).is_err());
    }

    #[test]
    fn an_authority_not_kept_is_refused_and_one_kept_is_read() {
        let folder = Folder::new("provision-issuer");
        let place = folder.join("authority");
        let refused = Issuer::kept(&place).expect_err("an empty place should hold no authority");
        assert!(
            refused.message.contains("no authority is kept"),
            "{refused}"
        );
        let issuer = authority();
        std::fs::create_dir_all(&place).expect("the place should be made");
        std::fs::write(place.join(KEY), issuer.key().pem().as_bytes())
            .expect("the key should write");
        std::fs::write(place.join(CERTIFICATE), issuer.certificate())
            .expect("the certificate should write");
        let kept = Issuer::kept(&place).expect("the authority should be kept");
        assert_eq!(kept.certificate(), issuer.certificate());
    }

    /// Whether the certificate kept in `place` is for the key kept beside it.
    fn matching(place: &Path) -> bool {
        let key = std::fs::read_to_string(place.join(KEY)).expect("the key should read");
        let public = KeyPair::from_pem(&key)
            .expect("the key should be a key pair")
            .public_key_info();
        let text =
            std::fs::read_to_string(place.join(CERTIFICATE)).expect("the certificate should read");
        let der = pem::decode("CERTIFICATE", &text)
            .expect("the text should be PEM")
            .remove(0);
        der.windows(public.len())
            .any(|window| window == public.as_slice())
    }

    #[test]
    fn an_authority_is_made_and_kept_privately_and_read_back_as_it_was() {
        let folder = Folder::new("provision-kept");
        let place = folder.join("authority");
        let made = Issuer::kept_or_made(&place, "cluster", 1_800_000_000, 3600)
            .expect("the authority should be made");
        let again = Issuer::kept_or_made(&place, "cluster", 1_800_000_000, 3600)
            .expect("the authority should read again");
        assert_eq!(made.certificate(), again.certificate());
        assert!(matching(&place));
        cfg_select! {
            unix => {{
                use std::os::unix::fs::MetadataExt;
                let bits = |path: &Path| std::fs::metadata(path).expect("the metadata should read").mode() & 0o777;
                assert_eq!(bits(&place.join(KEY)), 0o600);
                assert_eq!(bits(&place), 0o700);
            }}
            windows => {
                let described = |path: &Path| private_file::described(path).expect("the protection should be described");
                let owner = |directory| private_file::owner_only(directory).expect("the owner-only protection should be described");
                assert_eq!(described(&place.join(KEY)), owner(false));
                assert_eq!(described(&place), owner(true));
            }
        }
    }

    #[test]
    fn a_crash_between_the_certificate_and_the_key_leaves_a_matching_pair_next_time() {
        let folder = Folder::new("provision-crash");
        let place = folder.join("authority");
        let other = Issuer::made("before the crash", 1_800_000_000, 3600)
            .expect("the authority should be made");
        private_file::replace(&place.join(CERTIFICATE), other.certificate().as_bytes())
            .expect("the certificate a crash left should write");
        let made = Issuer::kept_or_made(&place, "cluster", 1_800_000_000, 3600)
            .expect("the authority should be made");
        assert_ne!(made.certificate(), other.certificate());
        assert!(matching(&place), "the certificate is for the key beside it");
    }

    #[test]
    fn a_key_kept_with_no_certificate_is_given_one_for_it() {
        let folder = Folder::new("provision-lone-key");
        let place = folder.join("authority");
        let key = KeyPair::generate().expect("a key pair should generate");
        private_file::create(&place.join(KEY), key.pem().as_bytes())
            .expect("the lone key should write");
        let kept = Issuer::kept_or_made(&place, "cluster", 1_800_000_000, 3600)
            .expect("the authority should be kept");
        assert_eq!(kept.key().public_key_info(), key.public_key_info());
        assert!(matching(&place), "the certificate is for the key kept");
    }

    #[test]
    fn an_authority_kept_under_another_name_is_signed_anew_where_its_name_is_asked() {
        let folder = Folder::new("provision-renamed");
        let place = folder.join("authority");
        let retired = Issuer::kept_or_made(&place, "a retired name", 1_800_000_000, 3600)
            .expect("the authority should be made");
        let key = std::fs::read_to_string(place.join(KEY)).expect("the key should read");
        let common = |issuer: &Issuer| {
            Certificate::first(issuer.certificate())
                .and_then(|parsed| parsed.common_name())
                .expect("the name should read")
        };

        // Kept as it is where no name is asked, as a cluster's own is.
        let kept = Issuer::kept_or_made(&place, "another", 1_800_000_000, 3600)
            .expect("the authority should be kept");
        assert_eq!(kept.certificate(), retired.certificate());

        // Signed anew as the name asked, for the key kept, and kept after.
        let named = "Xmip System Tests authority";
        let renamed = Issuer::named_or_made(&place, named, 1_800_000_000, 3600)
            .expect("the authority should be named or made");
        assert_eq!(common(&renamed).as_deref(), Some(named));
        assert_ne!(renamed.certificate(), retired.certificate());
        assert_eq!(
            std::fs::read_to_string(place.join(KEY)).expect("the key should be kept"),
            key
        );
        assert!(matching(&place), "the certificate is for the key beside it");
        let again = Issuer::named_or_made(&place, named, 1_800_000_100, 3600)
            .expect("the authority should be named again");
        assert_eq!(again.certificate(), renamed.certificate());
    }

    #[test]
    fn makers_racing_for_one_place_all_hold_the_pair_kept_and_everything_issued_verifies() {
        const MAKERS: usize = 8;
        let folder = Folder::new("provision-race");
        let place = folder.join("authority");
        let barrier = std::sync::Barrier::new(MAKERS);
        let (start, at) = (&barrier, place.as_path());
        let made: Vec<Issuer> = std::thread::scope(|scope| {
            #[expect(
                clippy::needless_collect,
                reason = "every maker is spawned before any is joined: joined as each is \
                          spawned, the first would wait at the barrier for makers never spawned"
            )]
            let racing: Vec<_> = (0..MAKERS)
                .map(|_| {
                    scope.spawn(move || {
                        start.wait();
                        Issuer::kept_or_made(at, "cluster", 1_800_000_000, 3600)
                    })
                })
                .collect();
            racing
                .into_iter()
                .map(|maker| {
                    maker
                        .join()
                        .expect("the maker should not panic")
                        .expect("the authority should be kept or made")
                })
                .collect()
        });
        let anchor =
            std::fs::read_to_string(place.join(CERTIFICATE)).expect("the anchor should read");
        assert!(matching(&place), "the certificate is for the key beside it");
        let parsed = Certificate::first(&anchor).expect("the anchor should parse");
        for issuer in &made {
            assert_eq!(issuer.certificate(), anchor, "each holds the pair on disk");
            let leaf_key = KeyPair::generate().expect("a key pair should generate");
            let chain = issuer
                .issue(
                    &leaf_key.public_key_info(),
                    "node",
                    &["node".to_string()],
                    Purpose::Node,
                    1_800_000_000,
                    1_800_003_600,
                )
                .expect("the leaf should issue");
            let issued = Certificate::read(&leaf(&chain)).expect("the leaf should parse");
            assert!(
                issued
                    .signed_by(&parsed)
                    .expect("the signature should verify"),
                "it verifies"
            );
        }
    }
}
