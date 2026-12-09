//! The authority kept in a folder as an operator meets it (ADR-0034,
//! amendment 2026-10-22): what it signs is in its register and names where
//! its list is published; a revocation is listed at once, signed by it; a
//! backup is the same authority; and a node's certificate carried across an
//! air gap is requested, signed and imported, each step refusing in words
//! the file it should not take.

use codec::pem;
use help::{Place, kept, leaf_of};
use tls::certificate::Certificate;
use xmip_core_provision::carried::{self, NEXT_KEY_FILE, REQUEST_FILE};
use xmip_core_provision::crl::{self, Reason};
use xmip_core_provision::renewal::{self, Standing};
use xmip_core_provision::{Issuer, KeyPair, node};

const NOW: i64 = 1_800_000_000;

/// What the tests share, under the tests' rules: a helper's panic is the
/// failure of the test that called it.
#[cfg(test)]
mod help {
    use std::path::{Path, PathBuf};

    use file::temporary::Folder;
    use xmip_core_provision::{Issuer, KeyPair, Purpose};

    use super::NOW;

    /// A place of its own, not made yet, in a folder removed on drop.
    pub(super) struct Place(
        pub(super) PathBuf,
        #[expect(dead_code, reason = "held for its drop, which removes the folder")] Folder,
    );

    impl Place {
        pub(super) fn new(test: &str) -> Self {
            let folder = Folder::new(&format!("provision-{test}"));
            Self(folder.join("place"), folder)
        }
    }

    /// The authority kept in `place`, made there first if none is.
    pub(super) fn kept(place: &Path) -> Issuer {
        Issuer::kept_or_made(place, "test cluster authority", NOW - 60, 10 * 365 * 86_400)
            .expect("the authority should be kept or made")
    }

    /// A node's chain for `name`, signed by `issuer` for 90 days from now.
    pub(super) fn leaf_of(issuer: &Issuer, name: &str) -> String {
        let key = KeyPair::generate().expect("a key pair should generate");
        issuer
            .issue(
                &key.public_key_info(),
                name,
                &[name.to_string()],
                Purpose::Node,
                NOW,
                NOW + 90 * 86_400,
            )
            .expect("the certificate should issue")
    }
}

#[test]
fn what_an_authority_signs_is_registered_and_names_where_its_list_is() {
    let place = Place::new("register");
    let issuer = kept(&place.0);
    issuer
        .register()
        .expect("the authority should be kept in a folder")
        .publish("http://ca.example:8080/")
        .expect("the register should publish");
    let issuer = Issuer::kept(&place.0).expect("the authority should read again");
    let chain = leaf_of(&issuer, "r1.example");
    let leaf = Certificate::first(&chain).expect("the leaf should read");
    let text = String::from_utf8_lossy(
        &pem::decode("CERTIFICATE", &chain).expect("the chain should be PEM")[0],
    )
    .into_owned();
    assert!(
        text.contains("http://ca.example:8080/crl"),
        "a distribution point"
    );
    assert!(
        text.contains("http://ca.example:8080/authority.cer"),
        "the issuer"
    );
    let id = renewal::identifier(&leaf).expect("the leaf should have a renewal identifier");
    let (authority, serial) = renewal::halves(&id).expect("the identifier should halve");
    assert_eq!(serial, leaf.serial);
    assert_eq!(authority.len(), 20);

    let records = issuer
        .register()
        .expect("the authority should keep a register")
        .records()
        .expect("the records should read");
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.serial, leaf.serial_hex());
    assert_eq!(
        (record.purpose, record.subject.as_str()),
        ("node", "r1.example")
    );
    assert_eq!(record.renewal_id, id);
    assert_eq!(record.renew_at, NOW + 60 * 86_400);
    assert!(record.revoked.is_none());

    let refused = issuer
        .register()
        .expect("the authority should keep a register")
        .publish("https://ca.example")
        .expect_err("an https address should be refused");
    assert!(refused.message.contains("plain HTTP"), "{refused}");
}

#[test]
fn the_register_gives_back_each_certificate_as_it_was_signed_and_none_it_did_not_sign() {
    let place = Place::new("issued");
    let issuer = kept(&place.0);
    let chain = leaf_of(&issuer, "r2.example");
    let signed = pem::decode("CERTIFICATE", &chain).expect("the chain should be PEM")[0].clone();
    let serial = Certificate::read(&signed)
        .expect("the certificate should read")
        .serial_hex();
    let register = issuer
        .register()
        .expect("the authority should be kept in a folder");
    assert_eq!(
        register
            .issued(&serial)
            .expect("the issued certificate should be kept"),
        signed,
        "byte for byte"
    );
    assert_eq!(
        register
            .issued(&serial.to_ascii_lowercase())
            .expect("a lowercase serial should be found"),
        signed
    );
    let other = leaf_of(&kept(&Place::new("issued-other").0), "r2.example");
    let other = Certificate::first(&other)
        .expect("the leaf should read")
        .serial_hex();
    assert!(register.issued(&other).is_err(), "another authority's");
    assert!(register.issued("not hex").is_err(), "no serial");
}

#[test]
fn a_revocation_is_listed_at_once_signed_by_the_authority_and_never_twice() {
    let place = Place::new("revoke");
    let issuer = kept(&place.0);
    let chain = leaf_of(&issuer, "r2.example");
    let serial = Certificate::first(&chain)
        .expect("the leaf should read")
        .serial_hex();
    let revoked = issuer
        .revoke(&serial.to_ascii_lowercase(), Reason::KeyCompromise, NOW + 5)
        .expect("the certificate should revoke");
    assert_eq!(
        revoked
            .revoked
            .expect("the record should be revoked")
            .reason,
        Reason::KeyCompromise
    );

    let listed = crl::read(
        &issuer
            .revocation_list(NOW + 6)
            .expect("the revocation list should be made"),
    )
    .expect("the revocation list should read");
    let authority = Certificate::first(issuer.certificate()).expect("the authority should read");
    assert!(
        listed
            .signed_by(&authority)
            .expect("the signature should check")
    );
    let named = listed
        .names(
            &Certificate::first(&chain)
                .expect("the leaf should read")
                .serial,
        )
        .expect("the serial should be named");
    assert_eq!((named.at, named.reason), (NOW + 5, Reason::KeyCompromise));

    let twice = issuer
        .revoke(&serial, Reason::Superseded, NOW + 7)
        .expect_err("a second revocation should be refused");
    assert!(twice.message.contains("revoked already"), "{twice}");
    let none = issuer
        .revoke("ABCDEF", Reason::Superseded, NOW)
        .expect_err("an unknown serial should be refused");
    assert!(none.message.contains("signed no certificate"), "{none}");
    let later = crl::read(
        &issuer
            .revocation_list(NOW + 2 * 86_400)
            .expect("the revocation list should be made again"),
    )
    .expect("the revocation list should read");
    assert!(
        later.number > listed.number,
        "a list made again is numbered past the last"
    );
}

#[test]
fn a_backup_is_the_same_authority_and_is_made_into_an_empty_folder_alone() {
    let (place, copy) = (Place::new("kept"), Place::new("backup"));
    let issuer = kept(&place.0);
    let chain = leaf_of(&issuer, "r3.example");
    let register = issuer
        .register()
        .expect("the authority should keep a register");
    let copied = register
        .back_up(&copy.0)
        .expect("the register should back up");
    assert!(copied.iter().any(|path| path.ends_with("authority.key")));

    let restored = Issuer::kept(&copy.0).expect("the copy should be an authority");
    assert_eq!(restored.certificate(), issuer.certificate());
    let serial = Certificate::first(&chain)
        .expect("the leaf should read")
        .serial_hex();
    assert!(
        restored
            .register()
            .expect("the authority should keep a register")
            .find(&serial)
            .is_ok()
    );
    let refused = register
        .back_up(&copy.0)
        .expect_err("a copy into a full folder should be refused");
    assert!(refused.message.contains("empty folder"), "{refused}");
}

#[test]
fn a_node_certificate_carried_across_an_air_gap_is_requested_signed_and_imported() {
    let (authority, machine) = (Place::new("gap-authority"), Place::new("gap-node"));
    let issuer = kept(&authority.0);
    let names = ["r4.example".to_string(), "c1.example".to_string()];
    let asked = carried::request_into("r4", &names, &machine.0).expect("the request should write");
    assert_eq!(asked.names, ["r4", "r4.example", "c1.example"]);
    let again = carried::request_into("r4", &names, &machine.0)
        .expect_err("a second request while one waits should be refused");
    assert!(again.message.contains("a request is waiting"), "{again}");

    let request = std::fs::read_to_string(&asked.request).expect("the request should read");
    let other = ["r5.example".to_string()];
    let refused = carried::sign(&authority.0, &request, &other, NOW)
        .expect_err("other names should be refused");
    assert!(refused.message.contains("the signer expects"), "{refused}");
    let mut tampered = pem::decode("CERTIFICATE REQUEST", &request)
        .expect("the request should be PEM")
        .remove(0);
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let tampered = pem::encode("CERTIFICATE REQUEST", &tampered);
    let refused = carried::sign(&authority.0, &tampered, &[], NOW)
        .expect_err("a tampered request should be refused");
    assert!(refused.message.contains("does not verify"), "{refused}");

    let signed = carried::sign(&authority.0, &request, &asked.names, NOW)
        .expect("the request should be signed");
    assert_eq!(signed.not_after - NOW, 90 * 86_400);
    let register = issuer
        .register()
        .expect("the authority should keep a register");
    assert!(
        register.find(&signed.serial).is_ok(),
        "the signing is registered"
    );

    let foreign = leaf_of(&issuer, "r4");
    let refused = carried::import(&foreign, &machine.0, NOW)
        .expect_err("a chain for another key should be refused");
    assert!(refused.message.contains("another key"), "{refused}");
    let refused = carried::import(&signed.chain, &machine.0, NOW + 91 * 86_400)
        .expect_err("an expired chain should be refused");
    assert!(refused.message.contains("not now"), "{refused}");

    let imported =
        carried::import(&signed.chain, &machine.0, NOW + 1).expect("the chain should import");
    assert!(imported.anchor_taken, "the node held no anchor yet");
    assert_eq!(imported.serial, signed.serial);
    assert!(!machine.0.join(REQUEST_FILE).exists() && !machine.0.join(NEXT_KEY_FILE).exists());
    let key = std::fs::read_to_string(&imported.key).expect("the key should read");
    let public = KeyPair::from_pem(&key)
        .expect("the key should be a key pair")
        .public_key_info();
    let held = std::fs::read_to_string(&imported.certificate).expect("the chain should read");
    assert_eq!(
        Certificate::first(&held)
            .expect("the leaf should read")
            .public_key_info,
        public
    );
    assert_eq!(
        std::fs::read_to_string(&imported.anchors).expect("the anchors should read"),
        issuer.certificate()
    );

    let standing = Standing::of(&held, imported.renew_at).expect("the standing should read");
    assert_eq!((standing.due, standing.word()), (true, "renewal due"));
    assert_eq!(
        Standing::of(&held, NOW + 1)
            .expect("the standing should read")
            .word(),
        "current"
    );

    // A renewal: the node holds its anchor now, and a chain from another
    // authority does not reach it.
    let stranger = Place::new("gap-stranger");
    let _ = kept(&stranger.0);
    let renewal =
        carried::request_into("r4", &names, &machine.0).expect("the renewal request should write");
    let request = std::fs::read_to_string(&renewal.request).expect("the request should read");
    let elsewhere =
        carried::sign(&stranger.0, &request, &[], NOW).expect("the request should be signed");
    let refused = carried::import(&elsewhere.chain, &machine.0, NOW + 1)
        .expect_err("a chain from another authority should be refused");
    assert!(
        refused.message.contains("does not reach the anchors"),
        "{refused}"
    );
    let renewed =
        carried::sign(&authority.0, &request, &[], NOW + 2).expect("the request should be signed");
    let imported = carried::import(&renewed.chain, &machine.0, NOW + 3)
        .expect("the renewed chain should import");
    assert!(!imported.anchor_taken);
    let unsigned = carried::sign(&machine.0, &request, &[], NOW)
        .expect_err("a place without an authority should be refused");
    assert!(
        unsigned.message.contains("no authority is kept"),
        "{unsigned}"
    );
}

#[test]
fn a_node_issued_on_the_operators_machine_is_registered_too() {
    let (authority, folder) = (Place::new("issued"), Place::new("issued-node"));
    let issued = node::issue_into(&authority.0, "test", "r6", &[], &folder.0, NOW)
        .expect("the certificate should issue");
    let chain = std::fs::read_to_string(issued.certificate).expect("the chain should read");
    let serial = Certificate::first(&chain)
        .expect("the leaf should read")
        .serial_hex();
    let kept = Issuer::kept(&authority.0).expect("the authority should be kept");
    assert_eq!(
        kept.register()
            .expect("the authority should keep a register")
            .find(&serial)
            .expect("the certificate should be found")
            .subject,
        "r6"
    );
}
