//! The rustls crypto provider used by every TLS connection in Tripvex.

/// The ring crypto provider.
///
/// rustls 0.23.49 deprecated `ring::default_provider` because ring has no
/// post-quantum key exchange. Switching to aws-lc-rs would add it, but that
/// needs cmake and nasm and has not been tried on the musl, i686 and
/// Windows 7 targets, so ring stays for now. Keep this the only place that
/// names the provider, so changing it later is a one-line edit.
#[allow(deprecated)]
pub fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Installs [`provider`] as the process default. Does nothing if a default
/// is already installed.
pub fn install_default_provider() {
    let _ = provider().install_default();
}

/// A client config builder on [`provider`] with rustls' safe default
/// protocol versions. Use this rather than `ClientConfig::builder()`, which
/// rustls deprecated because it relies on a process-wide default.
pub fn client_config_builder(
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider()))
        .with_safe_default_protocol_versions()
}
