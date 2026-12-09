//! The pieces of X.509 (RFC 5280) and PKCS #10 (RFC 2986) a certificate and
//! a request are both made of, written once: an object identifier, a name, a
//! time, a public key, an extension. Each is read back by the estate's one
//! certificate reader, `xmip-core-library-tls`'s `certificate`, which also
//! holds the object identifiers both sides name (`certificate::oid`).

use asn1::{
    BIT_STRING, BOOLEAN, OBJECT_IDENTIFIER, OCTET_STRING, SEQUENCE, SET, UTC_TIME, UTF8_STRING,
    object_identifier, tlv,
};
use codec::civil::CivilTime;
use std::io::Write as _;
use tls::certificate::oid::{COMMON_NAME, EC_PUBLIC_KEY, ECDSA_SHA256, P256};

use crate::{ProvisionError, Result};

/// An `OBJECT IDENTIFIER`, whole.
#[must_use]
pub(crate) fn oid(arcs: &[u32]) -> Vec<u8> {
    tlv(OBJECT_IDENTIFIER, &object_identifier(arcs))
}

/// A `SEQUENCE` of `parts`, each already whole.
#[must_use]
pub(crate) fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    tlv(SEQUENCE, &parts.concat())
}

/// The element at the head of `bytes`, read: the element whole (tag, length
/// and contents), as a signature covers it, then its contents and what
/// follows it.
///
/// # Errors
///
/// Where `bytes` does not begin with an element.
pub(crate) fn element(bytes: &[u8]) -> Result<(&[u8], &[u8], &[u8])> {
    let (_, contents, after) = asn1::read(bytes)?;
    bytes
        .split_at_checked(bytes.len().saturating_sub(after.len()))
        .map(|(whole, after)| (whole, contents, after))
        .ok_or_else(|| ProvisionError::new("an element runs past the bytes that hold it"))
}

/// A `BIT STRING` of whole bytes.
#[must_use]
pub(crate) fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut contents = Vec::with_capacity(bytes.len().saturating_add(1));
    contents.push(0);
    contents.extend_from_slice(bytes);
    tlv(BIT_STRING, &contents)
}

/// The signature algorithm every signature here is: ECDSA with SHA-256,
/// which takes no parameters.
#[must_use]
pub(crate) fn ecdsa_sha256() -> Vec<u8> {
    sequence(&[&oid(ECDSA_SHA256)])
}

/// A name of one common name, which is all a node's certificate needs: the
/// names it is checked by are its alternative names.
#[must_use]
pub(crate) fn name(common_name: &str) -> Vec<u8> {
    let attribute = sequence(&[&oid(COMMON_NAME), &tlv(UTF8_STRING, common_name.as_bytes())]);
    sequence(&[&tlv(SET, &attribute)])
}

/// A P-256 public point as `SubjectPublicKeyInfo`.
#[must_use]
pub(crate) fn public_key_info(point: &[u8]) -> Vec<u8> {
    let algorithm = sequence(&[&oid(EC_PUBLIC_KEY), &oid(P256)]);
    sequence(&[&algorithm, &bit_string(point)])
}

/// The identifier of the key `info` holds, as a subject key identifier
/// names a key and an authority key identifier names its issuer's: the
/// leftmost 160 bits of SHA-256 over the key's bits (RFC 7093 section 2,
/// method 1), where SHA-1 was RFC 5280's.
///
/// # Errors
///
/// Where `info` is not a P-256 key.
pub fn key_identifier(info: &[u8]) -> Result<[u8; 20]> {
    let point = tls::certificate::point_of(info)?;
    let mut identifier = [0; 20];
    identifier.copy_from_slice(&codec::digest::sha256(&point)[..20]);
    Ok(identifier)
}

/// The alternative names `names` are: an IP address an `iPAddress`, its
/// four or sixteen octets (RFC 5280 section 4.2.1.6) — what a browser
/// checks a host reached at `127.0.0.1` against, and never a `dNSName` —
/// and every other name a `dNSName`.
#[must_use]
pub(crate) fn alternative_names(names: &[String]) -> Vec<u8> {
    let entries: Vec<u8> = names
        .iter()
        .flat_map(|name| match name.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(address)) => tlv(asn1::context(7, false), &address.octets()),
            Ok(std::net::IpAddr::V6(address)) => tlv(asn1::context(7, false), &address.octets()),
            Err(_) => tlv(asn1::context(2, false), name.as_bytes()),
        })
        .collect();
    tlv(SEQUENCE, &entries)
}

/// One extension: its identifier, critical or not, and its value's DER.
#[must_use]
pub(crate) fn extension(arcs: &[u32], critical: bool, value: &[u8]) -> Vec<u8> {
    // `BOOLEAN TRUE` whole, or nothing: `FALSE` is the default DER leaves out.
    let flag: &[u8] = if critical { &[BOOLEAN, 1, 0xff] } else { &[] };
    sequence(&[&oid(arcs), flag, &tlv(OCTET_STRING, value)])
}

/// `unix` as X.509 writes a time: `UTCTime` through 2049, `GeneralizedTime`
/// from 2050 (RFC 5280 section 4.1.2.5).
///
/// # Errors
///
/// Where `unix` is before the epoch, past what the system's clock counts, or
/// past 9999, which a four-digit `GeneralizedTime` year cannot write.
pub(crate) fn time(unix: i64) -> Result<Vec<u8>> {
    let Ok(seconds) = u64::try_from(unix) else {
        return Err(ProvisionError::new("a certificate time before 1970"));
    };
    let at = std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(seconds))
        .map(CivilTime::from_system_time)
        .ok_or_else(|| ProvisionError::new("a certificate time past what this clock counts"))?;
    if at.year > 9999 {
        return Err(ProvisionError::new(
            "a certificate time past 9999, which X.509 cannot write",
        ));
    }
    let (tag, year, width) = if at.year < 2050 {
        (UTC_TIME, at.year % 100, 2)
    } else {
        (asn1::GENERALIZED_TIME, at.year, 4)
    };
    // Written on the stack: a year of four digits at most, and the month,
    // day, hour, minute, second and `Z` eleven bytes more.
    let mut text = [0_u8; 15];
    let mut cursor = text.as_mut_slice();
    write!(
        cursor,
        "{year:0width$}{:02}{:02}{:02}{:02}{:02}Z",
        at.month, at.day, at.hour, at.minute, at.second
    )
    .map_err(|failure| ProvisionError::new(format!("writing a certificate time: {failure}")))?;
    let unwritten = cursor.len();
    let (written, _) = text.split_at(text.len().saturating_sub(unwritten));
    Ok(tlv(tag, written))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tls::certificate;

    #[test]
    fn a_time_is_utc_time_before_2050_and_generalized_from_it() {
        for unix in [0, 1_791_849_600, 2_524_608_000, 4_102_444_800] {
            let written = time(unix).expect("the time should write");
            let (tag, contents, _) =
                asn1::read(&written).expect("the written DER should read back");
            assert_eq!(
                certificate::time(tag, contents).expect("the time should read"),
                unix
            );
        }
        assert_eq!(
            time(2_524_608_000).expect("a time in 2050 should write")[0],
            asn1::GENERALIZED_TIME
        );
        assert!(time(-1).is_err());
        // 10000-01-01T00:00:00Z: a fifth digit no certificate time has.
        assert!(time(253_402_300_800).is_err());
        assert!(time(253_402_300_799).is_ok(), "the last second of 9999");
    }

    #[test]
    fn alternative_names_are_read_back_and_a_foreign_key_is_refused() {
        let names = vec!["a.example".to_string(), "b.example".to_string()];
        assert_eq!(
            certificate::dns_names(&alternative_names(&names))
                .expect("the written DER should read back"),
            names
        );
        let foreign = sequence(&[&sequence(&[&oid(&[1, 2, 840, 113_549, 1, 1, 1])])]);
        assert!(key_identifier(&foreign).is_err());
    }

    #[test]
    fn an_ip_address_is_written_as_an_ip_address_and_never_as_a_dns_name() {
        let names = [
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "h.example".to_string(),
        ];
        let written = alternative_names(&names);
        let (contents, _) =
            asn1::expect(&written, SEQUENCE).expect("the names should be a sequence");
        let entries = asn1::read_all(contents).expect("the names should read");
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        assert_eq!(
            entries,
            [
                (asn1::context(7, false), &[127, 0, 0, 1][..]),
                (asn1::context(7, false), &loopback[..]),
                (asn1::context(2, false), &b"h.example"[..]),
            ]
        );
        assert_eq!(
            certificate::dns_names(&written).expect("the written DER should read back"),
            ["h.example"]
        );
    }

    #[test]
    fn a_name_is_read_back_as_its_attributes() {
        let read = certificate::text_attributes(&name("alice@example.org"))
            .expect("the written DER should read back");
        assert_eq!(
            read,
            [(COMMON_NAME.to_vec(), "alice@example.org".to_string())]
        );
        assert!(certificate::text_attributes(&[0x02, 0x01, 0x00]).is_err());
    }
}
