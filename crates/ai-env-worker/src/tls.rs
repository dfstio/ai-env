//! The key exchange of the relay's links, as rustls providers on aws-lc-rs for the relay's two faces and the worker's
//! endpoint. A hybrid group joins ML-KEM with an elliptic curve: a recorded connection stays secret while either of the two holds. Only the key
//! exchange is hybrid; certificates and signatures are classical.
use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

/// The hybrid groups, the preferred one first.
pub static RELAY_KX: &[&dyn SupportedKxGroup] = &[kx_group::SECP384R1MLKEM1024, kx_group::X25519MLKEM768];

/// aws-lc-rs' default provider with [`RELAY_KX`], then X25519 and P-384 for a client that offers neither of the two. As
/// a server, rustls takes one of the two from every client that offers one, wherever the client's list has it, and when
/// the client offers both, the one its list has first; a client that sent no key share for it is asked for one (a
/// HelloRetryRequest). A client that offers none of the four is refused.
pub fn transition_provider() -> CryptoProvider {
    let mut provider = CryptoProvider { kx_groups: RELAY_KX.to_vec(), ..default_provider() };
    provider.kx_groups.extend([kx_group::X25519, kx_group::SECP384R1]);
    provider
}

/// [`RELAY_KX`] alone under TLS_AES_256_GCM_SHA384 alone: a client that offers neither group, or not that suite, is
/// refused.
pub fn relay_provider() -> CryptoProvider {
    CryptoProvider { cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384], kx_groups: RELAY_KX.to_vec(), ..default_provider() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{CipherSuite, NamedGroup};

    /// Each provider's groups in their order, and its suites: the default's, or AES-256-GCM's alone.
    #[test]
    fn each_provider_has_its_groups_and_suites() {
        const HYBRID: [NamedGroup; 2] = [NamedGroup::secp384r1MLKEM1024, NamedGroup::X25519MLKEM768];
        let groups = |list: &[&dyn SupportedKxGroup]| list.iter().map(|g| g.name()).collect::<Vec<_>>();
        let suites = |p: &CryptoProvider| p.cipher_suites.iter().map(|s| s.suite()).collect::<Vec<_>>();
        assert_eq!(groups(RELAY_KX), HYBRID);
        let transition = transition_provider();
        assert_eq!(groups(&transition.kx_groups), [HYBRID[0], HYBRID[1], NamedGroup::X25519, NamedGroup::secp384r1]);
        assert_eq!(suites(&transition), suites(&default_provider()));
        let relay = relay_provider();
        assert_eq!(groups(&relay.kx_groups), HYBRID);
        assert_eq!(suites(&relay), [CipherSuite::TLS13_AES_256_GCM_SHA384]);
    }
}
