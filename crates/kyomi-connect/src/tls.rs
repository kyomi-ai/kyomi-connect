/// Select the aws-lc-rs provider (with post-quantum key exchange) before any TLS
/// client is created, so every Rustls config in the process uses it.
pub(crate) fn install_crypto_provider() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Rustls crypto provider must be installed once at startup");
}

#[cfg(test)]
#[path = "tls_tests.rs"]
mod tests;
