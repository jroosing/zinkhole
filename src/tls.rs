//! TLS for connections zinkhole makes (DNS over HTTPS and QUIC, lists, sync):
//! rustls with the aws-lc-rs provider, which prefers a post-quantum key
//! exchange (X25519MLKEM768) over X25519, its safe default versions, and
//! Mozilla's root certificates compiled in, so no system certificate store is
//! needed.

use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};

/// The root certificates of the public web.
#[must_use]
pub fn public_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// TLS could not be set up.
#[derive(Debug, thiserror::Error)]
#[error("cannot set up TLS: {0}")]
pub struct TlsError(#[from] rustls::Error);

/// A client config that trusts `roots`.
///
/// # Errors
///
/// The provider does not support the default protocol versions.
pub fn client_config(roots: RootCertStore) -> Result<ClientConfig, TlsError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_post_quantum_key_exchange_comes_first() {
        let config = client_config(public_roots()).unwrap();
        let groups: Vec<String> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| format!("{:?}", group.name()))
            .collect();
        assert_eq!(
            groups.first().map(String::as_str),
            Some("X25519MLKEM768"),
            "{groups:?}"
        );
    }
}
