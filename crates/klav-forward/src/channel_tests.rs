//! The pinned channel against the cases ADR 0036 §6 must refuse, over real
//! TCP connections: a wrong proxy key, a right key with a wrong signature
//! (either side), TLS 1.2 (either side) and a client without a key. The
//! positive case and most negatives go through the production
//! constructors ([`server_config`], [`client_config`]). Then the key
//! exchange between builds of different ages (ADR 0057 §1, layer 02).
//!
//! In TLS 1.3 the client's handshake ends before the server checks the
//! client's key: a refused client key shows on the server's `accept` and
//! on the first round trip, which every case runs.

use std::sync::Arc;

use klav_core::crypto::channel::TlsSigner;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::sandbox::proxy_pin;
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::ServerName;
use rustls::{HandshakeKind, NamedGroup};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::channel::{
    AnyChannelKey, ChannelDialError, ChannelDialErrorKind, ChannelKxPolicy, KeysByName,
    PinnedProxy, certified_with, client_config, client_config_with_policy, connect_tcp,
    dial_channel, is_hybrid, negotiated_kx_group, peer_key, server_config, server_config_by_name,
    server_config_with_policy,
};
use super::forward::{
    DIAL_RETRY_NEXT, LEGACY_SERVER_NAME, Refusal, UNREACHABLE_NEXT, server_name_for,
};

/// What each end saw: the server's peer key, or that it failed; and
/// whether the client's round trip worked.
struct Outcome {
    server: Result<Option<[u8; 32]>, String>,
    client_round_trip: bool,
}

async fn run(server: Arc<rustls::ServerConfig>, client: Arc<rustls::ClientConfig>) -> Outcome {
    run_named(
        server,
        client,
        ServerName::try_from("proxy.invalid").expect("name"),
    )
    .await
}

/// [`run`], with the client sending `name` (SNI).
async fn run_named(
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
    name: ServerName<'static>,
) -> Outcome {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = TlsAcceptor::from(server)
            .accept(tcp)
            .await
            .map_err(|e| e.to_string())?;
        let key = peer_key(tls.get_ref().1);
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        tls.write_all(b"pong").await.map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())?;
        Ok::<_, String>(key)
    });
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let client_round_trip = async {
        let mut tls = TlsConnector::from(client).connect(name, tcp).await.ok()?;
        tls.write_all(b"ping").await.ok()?;
        tls.flush().await.ok()?;
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.ok()?;
        (&buf == b"pong").then_some(())
    }
    .await
    .is_some();
    let server = serve.await.expect("server task");
    Outcome {
        server,
        client_round_trip,
    }
}

fn proxy() -> (IdentityKeyPair, [u8; 32]) {
    let identity = IdentityKeyPair::generate();
    let pin = proxy_pin(identity.public());
    (identity, pin)
}

fn assert_refused(outcome: &Outcome, what: &str) {
    assert!(outcome.server.is_err(), "{what}: the server accepted");
    assert!(!outcome.client_round_trip, "{what}: the round trip worked");
}

#[tokio::test]
async fn the_pinned_proxy_and_a_channel_key_talk_and_the_proxy_sees_the_key() {
    let (identity, pin) = proxy();
    let channel = TlsSigner::channel_key();
    let digest = channel.spki_sha256();
    let outcome = run(
        server_config(TlsSigner::server(&identity)).expect("server"),
        Arc::new(client_config(channel, pin).expect("client")),
    )
    .await;
    assert!(outcome.client_round_trip);
    assert_eq!(outcome.server, Ok(Some(digest)));
}

#[tokio::test]
async fn a_proxy_with_another_key_is_refused() {
    let (_, pin) = proxy();
    let (other, _) = proxy();
    let outcome = run(
        server_config(TlsSigner::server(&other)).expect("server"),
        Arc::new(client_config(TlsSigner::channel_key(), pin).expect("client")),
    )
    .await;
    assert_refused(&outcome, "wrong proxy key");
}

#[tokio::test]
async fn a_proxy_showing_the_pinned_key_without_holding_it_is_refused() {
    let (identity, pin) = proxy();
    let (impostor, _) = proxy();
    // The pinned SPKI, signed with another key.
    let key = certified_with(
        TlsSigner::server(&identity).spki(),
        TlsSigner::server(&impostor),
    );
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_client_cert_verifier(Arc::new(any_channel_key(&provider)))
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(key),
        ));
    let outcome = run(
        Arc::new(server),
        Arc::new(client_config(TlsSigner::channel_key(), pin).expect("client")),
    )
    .await;
    assert_refused(&outcome, "right proxy key, wrong signature");
}

#[tokio::test]
async fn a_client_showing_a_key_it_does_not_hold_is_refused() {
    let (identity, pin) = proxy();
    let shown = TlsSigner::channel_key();
    let key = certified_with(shown.spki(), TlsSigner::channel_key());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned(&provider, pin)))
        .with_client_cert_resolver(Arc::new(
            rustls::client::AlwaysResolvesClientRawPublicKeys::new(key),
        ));
    let outcome = run(
        server_config(TlsSigner::server(&identity)).expect("server"),
        Arc::new(client),
    )
    .await;
    assert_refused(&outcome, "right client key, wrong signature");
}

#[tokio::test]
async fn a_client_without_a_key_is_refused() {
    let (identity, pin) = proxy();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned(&provider, pin)))
        .with_no_client_auth();
    let outcome = run(
        server_config(TlsSigner::server(&identity)).expect("server"),
        Arc::new(client),
    )
    .await;
    assert_refused(&outcome, "no client key");
}

#[tokio::test]
async fn tls_1_2_is_refused_on_either_side() {
    let (identity, pin) = proxy();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // A client that only speaks TLS 1.2, against the proxy.
    let client = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinned(&provider, pin)))
        .with_no_client_auth();
    let outcome = run(
        server_config(TlsSigner::server(&identity)).expect("server"),
        Arc::new(client),
    )
    .await;
    assert_refused(&outcome, "TLS 1.2 client");

    // A proxy that only speaks TLS 1.2 (with the pinned key in a
    // certificate's place), against the forwarder.
    let key = certified_with(
        TlsSigner::server(&identity).spki(),
        TlsSigner::server(&identity),
    );
    let server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(key),
        ));
    let outcome = run(
        Arc::new(server),
        Arc::new(client_config(TlsSigner::channel_key(), pin).expect("client")),
    )
    .await;
    assert_refused(&outcome, "TLS 1.2 proxy");
}

#[tokio::test]
async fn a_real_channel_negotiates_the_hybrid_post_quantum_group() {
    let (identity, pin) = proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = server_config(TlsSigner::server(&identity)).expect("server");
    let serve = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = TlsAcceptor::from(server)
            .accept(tcp)
            .await
            .expect("server handshake");
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name())
    });
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let tls = TlsConnector::from(Arc::new(
        client_config(TlsSigner::channel_key(), pin).expect("client"),
    ))
    .connect(ServerName::try_from("proxy.invalid").expect("name"), tcp)
    .await
    .expect("client handshake");
    let client_group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|group| group.name());
    assert_eq!(client_group, Some(rustls::NamedGroup::X25519MLKEM768));
    assert_eq!(serve.await.expect("server task"), client_group);
}

/// Which key-exchange groups a peer offers, by the build it runs.
#[derive(Clone, Copy, Debug)]
enum Build {
    /// This workspace, with a [`ChannelKxPolicy`], through the production
    /// constructors.
    Now(ChannelKxPolicy),
    /// Every `klav-forward` and `klav-proxy` released before ADR 0057
    /// layer 01: rustls 0.23.46 with aws-lc-rs and without
    /// `prefer-post-quantum`, whose default puts X25519 first and the
    /// hybrid group last.
    BeforeLayer01,
    /// A TLS stack with no ML-KEM at all: X25519 only.
    ClassicalOnly,
}

impl Build {
    /// The provider of a build that is not this workspace's.
    fn provider(self) -> Arc<rustls::crypto::CryptoProvider> {
        let kx_groups: Vec<&'static dyn SupportedKxGroup> = match self {
            Self::Now(_) => unreachable!("built by the production constructors"),
            Self::BeforeLayer01 => vec![
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
                kx_group::X25519MLKEM768,
            ],
            Self::ClassicalOnly => vec![kx_group::X25519],
        };
        Arc::new(rustls::crypto::CryptoProvider {
            kx_groups,
            ..rustls::crypto::aws_lc_rs::default_provider()
        })
    }

    /// The proxy's side, with `identity`.
    fn server(self, identity: &IdentityKeyPair) -> Arc<rustls::ServerConfig> {
        let signer = TlsSigner::server(identity);
        let provider = match self {
            Self::Now(kx) => return server_config_with_policy(signer, kx).expect("server"),
            old => old.provider(),
        };
        let key = certified_with(signer.spki(), signer);
        Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("versions")
                .with_client_cert_verifier(Arc::new(any_channel_key(&provider)))
                .with_cert_resolver(Arc::new(
                    rustls::server::AlwaysResolvesServerRawPublicKeys::new(key),
                )),
        )
    }

    /// The forwarder's side, pinned to `pin`, with a fresh channel key.
    fn client(self, pin: [u8; 32]) -> Arc<rustls::ClientConfig> {
        let signer = TlsSigner::channel_key();
        let provider = match self {
            Self::Now(kx) => {
                return Arc::new(client_config_with_policy(signer, pin, kx).expect("client"));
            }
            old => old.provider(),
        };
        let key = certified_with(signer.spki(), signer);
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(pinned(&provider, pin)))
                .with_client_cert_resolver(Arc::new(
                    rustls::client::AlwaysResolvesClientRawPublicKeys::new(key),
                )),
        )
    }
}

/// What a handshake between two builds agreed on.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Kx {
    /// Both ends finished, saw `group`, and a round trip worked;
    /// `retried` when the proxy had to ask for another key share
    /// (HelloRetryRequest).
    Agreed { group: NamedGroup, retried: bool },
    /// Neither end has a connection.
    Refused,
}

async fn negotiate(server: Arc<rustls::ServerConfig>, client: Arc<rustls::ClientConfig>) -> Kx {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = TlsAcceptor::from(server).accept(tcp).await.ok()?;
        let group = negotiated_kx_group(tls.get_ref().1);
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.ok()?;
        tls.write_all(b"pong").await.ok()?;
        tls.flush().await.ok()?;
        group
    });
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let client = async {
        let mut tls = TlsConnector::from(client)
            .connect(ServerName::try_from("proxy.invalid").expect("name"), tcp)
            .await
            .ok()?;
        let conn = tls.get_ref().1;
        let group = negotiated_kx_group(conn)?;
        let retried = conn.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest);
        tls.write_all(b"ping").await.ok()?;
        tls.flush().await.ok()?;
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.ok()?;
        (&buf == b"pong").then_some((group, retried))
    }
    .await;
    match (serve.await.expect("server task"), client) {
        (Some(seen), Some((group, retried))) => {
            assert_eq!(seen, group, "both ends see the same group");
            Kx::Agreed { group, retried }
        }
        (None, None) => Kx::Refused,
        (server, client) => panic!("one end connected alone: {server:?} / {client:?}"),
    }
}

/// ADR 0057 §1, layer 02: every pair of builds during the compatibility
/// window, over real TCP. Preferring keeps older peers working (with
/// classical X25519 when the forwarder asks for it first); requiring the
/// hybrid group on either end refuses a peer without it, and reaches a
/// build from before layer 01 through a HelloRetryRequest, because rustls
/// 0.23.46 already listed `X25519MLKEM768` last.
#[tokio::test]
async fn builds_of_every_age_negotiate_the_hybrid_group_or_fail_closed() {
    use Build::{BeforeLayer01, ClassicalOnly, Now};
    use ChannelKxPolicy::{PreferHybrid, RequireHybrid};
    let hybrid = |retried| Kx::Agreed {
        group: NamedGroup::X25519MLKEM768,
        retried,
    };
    let classical = Kx::Agreed {
        group: NamedGroup::X25519,
        retried: false,
    };
    // (forwarder, proxy, what they agree on)
    let cases = [
        (Now(PreferHybrid), Now(PreferHybrid), hybrid(false)),
        (ClassicalOnly, Now(PreferHybrid), classical.clone()),
        (Now(PreferHybrid), ClassicalOnly, classical.clone()),
        (ClassicalOnly, Now(RequireHybrid), Kx::Refused),
        (Now(RequireHybrid), ClassicalOnly, Kx::Refused),
        (Now(RequireHybrid), Now(RequireHybrid), hybrid(false)),
        (Now(RequireHybrid), Now(PreferHybrid), hybrid(false)),
        (Now(PreferHybrid), Now(RequireHybrid), hybrid(false)),
        // The forwarder's order decides: an older forwarder asks for
        // X25519 first, and a preferring proxy grants it.
        (BeforeLayer01, Now(PreferHybrid), classical.clone()),
        (BeforeLayer01, Now(RequireHybrid), hybrid(true)),
        (Now(PreferHybrid), BeforeLayer01, hybrid(false)),
        (Now(RequireHybrid), BeforeLayer01, hybrid(false)),
    ];
    for (forwarder, at_proxy, expected) in cases {
        let (identity, pin) = proxy();
        let got = negotiate(at_proxy.server(&identity), forwarder.client(pin)).await;
        assert_eq!(got, expected, "forwarder {forwarder:?}, proxy {at_proxy:?}");
    }
}

#[test]
fn the_default_policy_prefers_and_only_the_hybrid_group_is_hybrid() {
    assert_eq!(ChannelKxPolicy::default(), ChannelKxPolicy::PreferHybrid);
    assert!(is_hybrid(NamedGroup::X25519MLKEM768));
    for group in [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
        NamedGroup::MLKEM768,
        NamedGroup::secp256r1MLKEM768,
    ] {
        assert!(!is_hybrid(group), "{group:?}");
    }
}

#[test]
fn each_config_takes_only_its_own_side_of_key() {
    let (identity, pin) = proxy();
    assert!(server_config(TlsSigner::channel_key()).is_err());
    assert!(client_config(TlsSigner::server(&identity), pin).is_err());
    for kx in [
        ChannelKxPolicy::PreferHybrid,
        ChannelKxPolicy::RequireHybrid,
    ] {
        assert!(server_config_with_policy(TlsSigner::channel_key(), kx).is_err());
        assert!(client_config_with_policy(TlsSigner::server(&identity), pin, kx).is_err());
    }
}

fn any_channel_key(provider: &rustls::crypto::CryptoProvider) -> AnyChannelKey {
    AnyChannelKey::with_algorithms(provider.signature_verification_algorithms)
}

fn pinned(provider: &rustls::crypto::CryptoProvider, pin: [u8; 32]) -> PinnedProxy {
    PinnedProxy::with_algorithms(pin, provider.signature_verification_algorithms)
}

/// ADR 0051 §3.4: the forwarder sends the URL's host as SNI; an IP literal
/// sends none; a host that is not a name falls back to the old fixed one.
#[test]
fn the_server_name_is_the_urls_host() {
    let dns = |s: &str| ServerName::try_from(s.to_owned()).expect("name");
    for (address, expected) in [
        (
            "a0123abcd.proxy.klav.dev:443",
            dns("a0123abcd.proxy.klav.dev"),
        ),
        (
            "A0123ABCD.Proxy.Klav.Dev:443",
            dns("a0123abcd.proxy.klav.dev"),
        ),
        ("proxy.example.com:8443", dns("proxy.example.com")),
        ("127.0.0.1:4443", dns("127.0.0.1")),
        ("[::1]:4443", dns("::1")),
        ("[2001:db8::7]:443", dns("2001:db8::7")),
        ("under_score!:443", dns(LEGACY_SERVER_NAME)),
        (":443", dns(LEGACY_SERVER_NAME)),
        ("no-port", dns(LEGACY_SERVER_NAME)),
        ("[::1", dns(LEGACY_SERVER_NAME)),
    ] {
        assert_eq!(server_name_for(address), expected, "{address}");
    }
    assert!(matches!(
        server_name_for("[::1]:4443"),
        ServerName::IpAddress(_)
    ));
    assert!(matches!(
        server_name_for("10.0.0.7:443"),
        ServerName::IpAddress(_)
    ));
}

/// A hosted proxy (keys by name): the account's name gets the account's
/// key; the fixed name of an older forwarder, another account's name and
/// no name at all get nothing, and the handshake fails closed.
#[tokio::test]
async fn keys_by_name_serve_only_the_named_account() {
    let (a, pin_a) = proxy();
    let (b, pin_b) = proxy();
    let keys = Arc::new(KeysByName::default());
    keys.insert("a0a.proxy.klav.dev", TlsSigner::server(&a))
        .expect("insert");
    keys.insert("A0B.proxy.klav.dev", TlsSigner::server(&b))
        .expect("insert");
    assert!(keys.contains("a0b.PROXY.klav.dev"));
    assert!(
        keys.insert("a0c.proxy.klav.dev", TlsSigner::channel_key())
            .is_err()
    );
    let server = server_config_by_name(Arc::clone(&keys)).expect("server");
    let client = |pin| Arc::new(client_config(TlsSigner::channel_key(), pin).expect("client"));
    let name = |s: &str| server_name_for(&format!("{s}:443"));

    let ok = run_named(
        Arc::clone(&server),
        client(pin_a),
        name("a0a.proxy.klav.dev"),
    )
    .await;
    assert!(ok.server.is_ok() && ok.client_round_trip, "account A");
    let ok = run_named(
        Arc::clone(&server),
        client(pin_b),
        name("a0b.proxy.klav.dev"),
    )
    .await;
    assert!(ok.server.is_ok() && ok.client_round_trip, "account B");

    // A's pin with B's name: B's key is presented, and the pin refuses it.
    let crossed = run_named(
        Arc::clone(&server),
        client(pin_a),
        name("a0b.proxy.klav.dev"),
    )
    .await;
    assert_refused(&crossed, "A's pin at B's name");
    // An older forwarder: the fixed name matches no account.
    let legacy = run_named(
        Arc::clone(&server),
        client(pin_a),
        ServerName::try_from(LEGACY_SERVER_NAME).expect("name"),
    )
    .await;
    assert_refused(&legacy, "the fixed name");
    // An IP literal sends no SNI at all.
    let none = run_named(Arc::clone(&server), client(pin_a), name("127.0.0.1")).await;
    assert_refused(&none, "no SNI");
    // A removed account is gone at once.
    keys.remove("a0a.proxy.klav.dev");
    let removed = run_named(server, client(pin_a), name("a0a.proxy.klav.dev")).await;
    assert_refused(&removed, "a removed account");
}

/// A self-hosted proxy ignores SNI: the new forwarder (the URL's host) and
/// an older one (the fixed name) both reach it.
#[tokio::test]
async fn a_self_hosted_proxy_ignores_the_server_name() {
    let (identity, pin) = proxy();
    for name in [
        server_name_for("proxy.example.com:443"),
        server_name_for("127.0.0.1:443"),
        ServerName::try_from(LEGACY_SERVER_NAME).expect("name"),
    ] {
        let server = server_config(TlsSigner::server(&identity)).expect("server");
        let client = Arc::new(client_config(TlsSigner::channel_key(), pin).expect("client"));
        let outcome = run_named(server, client, name.clone()).await;
        assert!(
            outcome.server.is_ok() && outcome.client_round_trip,
            "{name:?}"
        );
    }
}

/// Dials `address` pinned to `pin` and returns the dial failure. The pin
/// need not match anything: the failure is what is classified.
async fn dial_failure(address: &str, pin: [u8; 32], wait: std::time::Duration) -> ChannelDialError {
    let config = Arc::new(client_config(TlsSigner::channel_key(), pin).expect("client"));
    dial_channel(address, server_name_for(address), config, wait)
        .await
        .expect_err("the dial unexpectedly connected")
}

#[tokio::test]
async fn a_cut_handshake_recovers_before_sending_a_request() {
    let (identity, pin) = proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr").to_string();
    let server = server_config(TlsSigner::server(&identity)).expect("server");
    let serve = tokio::spawn(async move {
        drop(listener.accept().await.expect("first connection"));
        let (tcp, _) = listener.accept().await.expect("second connection");
        TlsAcceptor::from(server).accept(tcp).await.expect("TLS")
    });
    let config = Arc::new(client_config(TlsSigner::channel_key(), pin).expect("client"));
    let _channel = dial_channel(
        &address,
        server_name_for(&address),
        config,
        std::time::Duration::from_secs(2),
    )
    .await
    .expect("retry the cut handshake");
    serve.await.expect("server task");
}

#[tokio::test]
async fn repeated_handshake_failures_stop_after_three_dials_and_suggest_one_retry() {
    let (_, pin) = proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr").to_string();
    let mut connections = 0;
    let serve = async {
        loop {
            let (mut tcp, _) = listener.accept().await.expect("accept");
            tcp.read_u8().await.expect("start of ClientHello");
            connections += 1;
        }
    };
    let error = tokio::select! {
        _ = serve => unreachable!(),
        error = dial_failure(&address, pin, std::time::Duration::from_secs(2)) => error,
    };
    assert_eq!(connections, 3);
    assert_eq!(error.kind(), ChannelDialErrorKind::TlsHandshake);
    assert_eq!(
        Refusal::dial(&error, false).next.as_deref(),
        Some(DIAL_RETRY_NEXT)
    );
}

#[tokio::test]
async fn a_stalled_address_leaves_time_for_the_next_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let live = listener.local_addr().expect("addr");
    let dead = "192.0.2.1:443".parse().expect("dead");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(200);
    let mut attempted = Vec::new();
    let tcp = connect_tcp(vec![dead, live], deadline, |addr| {
        attempted.push(addr);
        async move {
            if addr == dead {
                std::future::pending().await
            } else {
                TcpStream::connect(addr).await
            }
        }
    })
    .await
    .expect("sibling connected");
    assert_eq!(attempted, [dead, live]);
    assert_eq!(tcp.peer_addr().expect("peer"), live);
}

/// DNS failure, TCP connect timeout, TCP refusal and TLS handshake timeout
/// are four different dial failures; no timeout is reported as a pin
/// mismatch. The TCP timeout uses the same staging helper as the real dial
/// with a connect future that never completes, so the test does not depend
/// on how one network routes a dead address.
#[tokio::test(flavor = "multi_thread")]
async fn dial_failures_name_their_stage_and_never_confuse_timeout_with_the_pin() {
    let (_, pin) = proxy();
    let wait = std::time::Duration::from_millis(200);

    let dns = dial_failure("no-such-klav-host.invalid:443", pin, wait).await;
    assert_eq!(dns.kind(), ChannelDialErrorKind::DnsResolution);

    let started = tokio::time::Instant::now();
    let timeout = connect_tcp(
        vec!["127.0.0.1:443".parse().expect("addr")],
        started + wait,
        |_| std::future::pending(),
    )
    .await
    .expect_err("a connect that never completes");
    let tcp_timeout = ChannelDialError::tcp(started, &timeout);
    assert_eq!(tcp_timeout.kind(), ChannelDialErrorKind::TcpConnectTimeout);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let refused_addr = listener.local_addr().expect("addr").to_string();
    drop(listener);
    let refused = dial_failure(&refused_addr, pin, wait).await;
    assert_eq!(refused.kind(), ChannelDialErrorKind::TcpConnect);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let silent_addr = listener.local_addr().expect("addr").to_string();
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = listener.accept().await {
            // TCP is connected and stays open; no TLS byte ever comes back.
            held.push(tcp);
        }
    });
    let tls_timeout = dial_failure(&silent_addr, pin, wait).await;
    silent.abort();
    assert_eq!(
        tls_timeout.kind(),
        ChannelDialErrorKind::TlsHandshakeTimeout
    );

    let errors = [dns, tcp_timeout, refused, tls_timeout];
    let kinds: std::collections::BTreeSet<_> = errors.iter().map(|e| e.kind()).collect();
    assert_eq!(kinds.len(), errors.len());
    for error in errors {
        assert_ne!(error.kind(), ChannelDialErrorKind::TlsPinMismatch);
        assert_eq!(
            Refusal::dial(&error, false).next.as_deref(),
            Some(DIAL_RETRY_NEXT)
        );
        let line = error.log_line();
        assert!(line.contains(error.kind().as_str()), "{line}");
        assert!(line.contains("elapsed_ms="), "{line}");
    }

    // Klav Cloud's wording does not borrow the self-hosted proxy's sleeping
    // host explanation, and a timeout never says the key was rejected.
    let hosted = Refusal::dial(&tcp_timeout, true);
    assert_eq!(hosted.next.as_deref(), Some(DIAL_RETRY_NEXT));
    assert!(DIAL_RETRY_NEXT.contains("No request was sent"));
    assert!(DIAL_RETRY_NEXT.contains("retry once"));
    assert_eq!(
        Refusal::unreachable().next.as_deref(),
        Some(UNREACHABLE_NEXT)
    );
    assert!(!hosted.message.contains("asleep"), "{}", hosted.message);
    assert!(
        !hosted.message.contains("not the key") && !hosted.message.contains("pin mismatch"),
        "{}",
        hosted.message
    );
}

/// TLS verification rejecting the peer's key is the one dial failure
/// reported as a pin/key mismatch, with its own code.
#[tokio::test(flavor = "multi_thread")]
async fn only_tls_rejecting_the_peer_key_is_a_pin_mismatch() {
    let (_, pinned) = proxy();
    let (other, _) = proxy();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = server_config(TlsSigner::server(&other)).expect("server");
    let acceptor = TlsAcceptor::from(server);
    let address = addr.to_string();
    let serve = async {
        let (tcp, _) = listener.accept().await.expect("first dial");
        let _ = acceptor.accept(tcp).await;
        listener.accept().await.expect("second dial")
    };
    let error = tokio::select! {
        biased;
        _ = serve => panic!("a pin mismatch must not open another connection"),
        error = dial_failure(&address, pinned, std::time::Duration::from_secs(2)) => error,
    };
    assert_eq!(error.kind(), ChannelDialErrorKind::TlsPinMismatch);
    assert_eq!(error.kind().refusal_code(), "klav_channel_pin_mismatch");

    let refusal = Refusal::dial(&error, false);
    assert_eq!(refusal.error, "klav_channel_pin_mismatch");
    assert_eq!(refusal.next.as_deref(), Some(UNREACHABLE_NEXT));
    assert!(!refusal.retryable());
    assert!(refusal.message.contains("verification rejected its key"));
    assert!(!refusal.message.contains("did not finish in time"));
}
