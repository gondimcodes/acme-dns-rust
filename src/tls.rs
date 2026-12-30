// src/tls.rs
//
// Provedor criptográfico TLS 1.3 Pós-Quântico (NIST FIPS 203 ML-KEM)
// baseado em `aws-lc-rs` para proteção contra ataques "Harvest Now, Decrypt Later".

/// Constrói o `CryptoProvider` do `rustls` com `aws-lc-rs` priorizando
/// troca de chaves híbrida pós-quântica:
/// 1. `X25519MLKEM768` (prioritário)
/// 2. `SECP256R1MLKEM768` (fallback híbrido PQC)
/// 3. Grupos clássicos (`X25519`, `SECP256R1`, `SECP384R1`) para retrocompatibilidade.
pub fn build_pqc_crypto_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    provider
}

/// Instala o provedor PQC como padrão do processo (`rustls::crypto::CryptoProvider`).
/// Idempotente caso já esteja instalado no mesmo processo (ex.: testes).
pub fn install_pqc_crypto_provider() -> Result<Vec<String>, &'static str> {
    let provider = build_pqc_crypto_provider();
    let names: Vec<String> = provider
        .kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect();

    if rustls::crypto::CryptoProvider::get_default().is_none() {
        provider
            .install_default()
            .map_err(|_| "failed to install default PQC CryptoProvider (aws-lc-rs)")?;
    }

    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pqc_crypto_provider_prioritizes_mlkem768() {
        let provider = build_pqc_crypto_provider();
        assert!(!provider.kx_groups.is_empty());
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::secp256r1MLKEM768)
        );
    }

    #[test]
    fn test_aws_lc_default_provider_prefers_mlkem768_for_acme() {
        let acme_provider = rustls::crypto::aws_lc_rs::default_provider();
        assert!(!acme_provider.kx_groups.is_empty());
        assert_eq!(
            acme_provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn test_acme_default_cert_type_is_ecdsa_p384() {
        assert_eq!(
            rustls_acme::CertType::default().key_type,
            rustls_acme::KeyType::EcdsaP384
        );
    }
}
