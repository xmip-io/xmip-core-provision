//! Why a certificate could not be obtained, read or written.

/// Why provisioning failed, in words a log line and an operator read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisionError {
    /// What was wrong.
    pub message: String,
}

impl ProvisionError {
    /// A failure saying `message`.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl core::fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message)
    }
}

impl core::error::Error for ProvisionError {}

/// What reading or writing the file at `path` met, the path named: the one
/// sentence a file's failure is told in here.
pub(crate) fn failed(path: &std::path::Path, failure: &std::io::Error) -> ProvisionError {
    ProvisionError::new(format!("{}: {failure}", path.display()))
}

/// What writing the file at `path` met, the path named.
pub(crate) fn writing(path: &std::path::Path, failure: &std::io::Error) -> ProvisionError {
    ProvisionError::new(format!("writing {}: {failure}", path.display()))
}

/// DER that is not what X.509 or PKCS #10 says.
impl From<asn1::Asn1Error> for ProvisionError {
    fn from(error: asn1::Asn1Error) -> Self {
        Self::new(format!("the DER: {}", error.message))
    }
}

/// A certificate that does not read (`xmip-core-library-tls`).
impl From<tls::TlsError> for ProvisionError {
    fn from(error: tls::TlsError) -> Self {
        Self::new(error.message)
    }
}

/// Base64 or PEM that is not what it claims.
impl From<codec::CodecError> for ProvisionError {
    fn from(error: codec::CodecError) -> Self {
        Self::new(error.message)
    }
}

/// A JWS or a JWK that is not what it claims (`xmip-core-library-jose`), as
/// ACME's requests carry them.
impl From<jose::JoseError> for ProvisionError {
    fn from(error: jose::JoseError) -> Self {
        Self::new(error.message)
    }
}
