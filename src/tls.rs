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

/// A client config that trusts `roots`.
#[must_use]
pub fn client_config(roots: RootCertStore) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    match ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions() {
        Ok(builder) => builder.with_root_certificates(roots).with_no_client_auth(),
        // The provider supports the default versions; should that ever
        // change, trust nothing rather than fail.
        Err(_) => ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_post_quantum_key_exchange_comes_first() {
        let config = client_config(public_roots());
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
