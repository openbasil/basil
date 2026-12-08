// SPDX-FileCopyrightText: 2026 OpenBasil Contributors
//
// SPDX-License-Identifier: Apache-2.0

//! External `spiffe-rustls` mTLS consumer interop test (basil-dk5.13).
//!
//! Proves the STANDARD SPIFFE-aware rustls integration crate (`spiffe-rustls`,
//! same upstream repo as rust-spiffe) builds working `rustls::ClientConfig` /
//! `rustls::ServerConfig` UNMODIFIED on top of a `spiffe::X509Source` whose
//! material is provided by a live Basil Workload API unix socket, no
//! Basil-specific TLS adapter, no vendored spiffe-rustls / rust-spiffe logic.
//!
//! What this exercises end to end:
//!   1. Build BOTH a server and a client `rustls` config with spiffe-rustls'
//!      `mtls_server` / `mtls_client` builders, fed by a Basil-backed
//!      `X509Source`.
//!   2. Run a REAL loopback mTLS handshake over `tokio-rustls` and verify it
//!      succeeds when both ends authorize the peer's exact Basil-issued SPIFFE
//!      ID.
//!   3. Verify SPIFFE-ID authorization FAILS (handshake errors) when an end
//!      authorizes only a wrong/unauthorized peer ID.
//!   4. Verify an ALPN config suitable for gRPC/HTTP2 (`h2`) negotiates over the
//!      handshake.
//!   5. Verify the live material watcher: a config built from the SAME live
//!      `X509Source` observes the CURRENT Basil material on a fresh handshake,
//!      and the source exposes its rotation channel (`updated()`) that
//!      spiffe-rustls' internal `MaterialWatcher` subscribes to: i.e. new
//!      handshakes pick up rotated Basil material with NO Basil-specific adapter.
//!
//! spiffe-rustls 0.8 hardening this test now also covers implicitly: the 0.8
//! verifier rejects peer leaves missing `digitalSignature` `KeyUsage`
//! (`Error::InvalidLeaf`), so every successful handshake here re-proves
//! Basil-issued leaves carry it (asserted structurally by
//! `spiffe_x509_svid_e2e`); and 0.8 verifies key/leaf alignment at
//! material-build time, so the `build()` calls below would fail fast on
//! mismatched Basil material instead of erroring mid-handshake.
//!
//! Live test: it reuses the shared boot harness (`tests/common/mod.rs`), which
//! shells out to `scripts/prefill-test-store.sh` (boots a dev `bao`, writes
//! fixtures + a sealed `AppRole` bundle) and runs `target/debug/basil run`
//! on a temp socket. The Workload API is served on the same socket as the broker.
//!
//! GATING: if `bao` is not on PATH this prints an EXPLICIT skip line and returns
//! (acceptance forbids a silent `#[ignore]` skip). When `bao` is present it runs
//! for real and MUST pass.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::allow_attributes
)]

use std::sync::Arc;

use basil_tests::{Engine, TRUST_DOMAIN, alloc_addr, boot_basil_with_svid_ttl, on_path};
use rustls::pki_types::ServerName;
use spiffe::{X509Source, X509SourceBuilder, X509SourceUpdates};
use spiffe_rustls::{TlsStatus, authorizer, mtls_client, mtls_server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Expected outcome of one loopback mTLS case.
///
/// SPIFFE-ID authorization runs after cryptographic verification, on whichever
/// end holds the rejecting authorizer: when the SERVER rejects the client's
/// SPIFFE ID, the server's `accept()` errors and alerts the peer; when the
/// CLIENT rejects the server's SPIFFE ID, the client's `connect()` errors. So
/// the negative variants name the side that must observe the failure (matching
/// the directionality of the upstream spiffe-rustls integration test).
enum Expect {
    /// Handshake completes on both ends.
    Success,
    /// Handshake completes and the negotiated ALPN equals this protocol.
    SuccessAlpn(&'static [u8]),
    /// The client side of the handshake errors (it denied the server's ID).
    ClientFails,
    /// The server side of `accept()` errors (it denied the client's ID).
    ServerFails,
}

/// One loopback mTLS case: the two ends' exact-match allow-lists, optional ALPN,
/// and the expected outcome.
struct Case<'a> {
    name: &'a str,
    server_allows: &'a [&'a str],
    client_allows: &'a [&'a str],
    alpn: Option<&'static [u8]>,
    expect: Expect,
}

/// Build a Basil-backed `X509Source` over the harness Workload API endpoint.
/// This is the EXACT public path a real `spiffe-rustls` consumer uses; we pass
/// the endpoint explicitly (equivalent to `X509Source::new()` after setting
/// `SPIFFE_ENDPOINT_SOCKET`), avoiding the forbidden `unsafe` env `set_var`.
async fn basil_x509_source(endpoint: &str) -> X509Source {
    X509SourceBuilder::new()
        .endpoint(endpoint)
        .build()
        .await
        .expect("X509Source builds against Basil Workload API")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spiffe_rustls_mtls_interops_with_basil_x509_source() {
    if !on_path("bao") {
        eprintln!("SKIP: bao not found on PATH; spiffe-rustls mTLS interop needs a live engine");
        return;
    }

    // Unique 127.0.0.1 port per test BINARY (cargo runs binaries concurrently):
    // drawn from `basil_tests::alloc_addr()`, which keys a disjoint port window per
    // binary so no two dev servers ever collide.
    let harness =
        boot_basil_with_svid_ttl("spiffe-rustls-interop", Engine::OpenBao, &alloc_addr(), 4);
    let endpoint = harness.endpoint();

    // The single Basil workload identity both ends present. We learn the exact
    // issued (templated) SPIFFE ID at runtime to drive the exact-match
    // authorizers; the wrong-ID case uses a deliberately-unauthorized ID.
    let source = basil_x509_source(&endpoint).await;
    let svid = source
        .svid()
        .expect("X509Source observes an initial Basil SVID");
    let issued_id = svid.spiffe_id().to_string();
    assert_eq!(
        svid.spiffe_id().trust_domain_name(),
        TRUST_DOMAIN,
        "Basil SVID is in the configured trust domain (got {issued_id})"
    );
    assert!(
        issued_id.starts_with("spiffe://example.org/"),
        "Basil-issued SPIFFE ID is in example.org (got {issued_id})"
    );
    eprintln!("INTEROP(spiffe-rustls): Basil-issued X.509-SVID id = {issued_id}");

    // A SPIFFE ID that Basil does NOT issue here, used to prove authorization
    // (not just authentication) is enforced by the spiffe-rustls verifier.
    let wrong_id = "spiffe://example.org/definitely-not-this-workload";
    assert_ne!(
        issued_id, wrong_id,
        "the negative-case ID must differ from the real Basil identity"
    );

    // ---- 1) Positive: both ends authorize the exact Basil SPIFFE ID ---------
    handshake_case(
        &source,
        &Case {
            name: "exact-id authorize on both ends succeeds",
            server_allows: &[&issued_id],
            client_allows: &[&issued_id],
            alpn: None,
            expect: Expect::Success,
        },
    )
    .await;

    // ---- 2) ALPN for gRPC/HTTP2 (h2) negotiates -----------------------------
    handshake_case(
        &source,
        &Case {
            name: "h2 ALPN suitable for gRPC negotiates",
            server_allows: &[&issued_id],
            client_allows: &[&issued_id],
            alpn: Some(b"h2"),
            expect: Expect::SuccessAlpn(b"h2"),
        },
    )
    .await;

    // ---- 3) Negative: server authorizes only a wrong client ID => accept fails
    handshake_case(
        &source,
        &Case {
            name: "server authorizes only a wrong client id => server accept fails",
            server_allows: &[wrong_id],
            client_allows: &[&issued_id],
            alpn: None,
            expect: Expect::ServerFails,
        },
    )
    .await;

    // ---- 4) Negative: client authorizes only a wrong server ID => connect fails
    handshake_case(
        &source,
        &Case {
            name: "client authorizes only a wrong server id => client connect fails",
            server_allows: &[&issued_id],
            client_allows: &[wrong_id],
            alpn: None,
            expect: Expect::ClientFails,
        },
    )
    .await;

    // ---- 5) Live material watcher --------------------------------------------
    assert_live_material_watcher(&source, &issued_id).await;

    source.shutdown().await;
    // harness Drop tears down the agent + dev server + temp dir.
    drop(harness);
}

async fn assert_live_material_watcher(source: &X509Source, issued_id: &str) {
    // Build configs ONCE from the live source, then wait for Basil to reissue a
    // short-TTL X.509-SVID on the Workload API stream. spiffe-rustls' internal
    // MaterialWatcher must update those already-built configs so the next
    // handshake presents the new leaf without any config rebuild.
    let watcher_case = Case {
        name: "already-built configs pick up rotated Basil X.509-SVID material",
        server_allows: &[issued_id],
        client_allows: &[issued_id],
        alpn: None,
        expect: Expect::Success,
    };
    let initial_leaf = source_leaf_der(source);
    let mut updates = source.updated();
    let pair = tls_pair(source, &watcher_case);
    let first = run_handshake(&pair, &watcher_case)
        .await
        .expect("initial watcher handshake succeeds");
    // The 4 s test SVID may already have rotated between reading the source
    // and this handshake; both ends must still agree on one leaf.
    assert_eq!(
        first.client_observed_server_leaf, first.server_observed_client_leaf,
        "both ends saw the same Basil leaf before rotation"
    );
    let initial_leaf = if first.client_observed_server_leaf == initial_leaf {
        initial_leaf
    } else {
        first.client_observed_server_leaf
    };

    wait_for_rotated_leaf(source, &mut updates, &initial_leaf).await;
    let second = wait_for_rotated_handshake(&pair, &watcher_case, &initial_leaf).await;
    assert_eq!(
        second.client_observed_server_leaf, second.server_observed_client_leaf,
        "both ends saw the same rotated Basil leaf without rebuilding config"
    );
}

async fn handshake_case(source: &X509Source, case: &Case<'_>) {
    eprintln!("INTEROP(spiffe-rustls): case '{}'", case.name);
    let pair = tls_pair(source, case);
    let _ = run_handshake(&pair, case).await;
}

/// Both ends of one case, with the status handle spiffe-rustls gives for each.
struct TlsPair {
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    server_status: TlsStatus,
    client_status: TlsStatus,
}

impl TlsPair {
    /// Wait until both configs have applied the source's current revision, and
    /// return that revision.
    ///
    /// spiffe-rustls 0.11 refuses a handshake on purpose while an accepted
    /// source revision is not yet converted to TLS material, and the harness
    /// rotates its 4 s SVID throughout the test.
    async fn settled_revision(&self) -> u64 {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let server = self.server_status.current();
            let client = self.client_status.current();
            if server.available
                && client.available
                && server.source_revision == client.source_revision
            {
                return server.source_revision;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "spiffe-rustls did not apply the Basil source revision: \
                 server {server:?}, client {client:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

fn tls_pair(source: &X509Source, case: &Case<'_>) -> TlsPair {
    // spiffe-rustls builds standard rustls configs from a (cloneable, Arc-backed)
    // X509Source; both ends share the SAME live Basil source.
    let server_auth = authorizer::exact(case.server_allows.iter().copied())
        .expect("server allow-list parses as SPIFFE IDs");
    let client_auth = authorizer::exact(case.client_allows.iter().copied())
        .expect("client allow-list parses as SPIFFE IDs");

    let mut server_builder = mtls_server(source.clone()).authorize(server_auth);
    // spiffe-rustls 0.8 disables TLS session resumption by default on both
    // builders (a resumed session could outlive SVID expiry / rotation). Keep
    // the explicit disable anyway: the rotation-watcher case REQUIRES full
    // handshakes to observe the rotated leaf, so pin the invariant here rather
    // than depend on the upstream default (this also exercises
    // `with_config_customizer` as a real consumer would).
    let mut client_builder = mtls_client(source.clone())
        .authorize(client_auth)
        .with_config_customizer(|cfg| {
            cfg.resumption = rustls::client::Resumption::disabled();
        });
    if let Some(proto) = case.alpn {
        server_builder = server_builder.with_alpn_protocols([proto]);
        client_builder = client_builder.with_alpn_protocols([proto]);
    }
    let (server_cfg, server_status) = server_builder
        .build_with_status()
        .expect("spiffe-rustls ServerConfig builds");
    let (client_cfg, client_status) = client_builder
        .build_with_status()
        .expect("spiffe-rustls ClientConfig builds");

    TlsPair {
        acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
        connector: TlsConnector::from(Arc::new(client_cfg)),
        server_status,
        client_status,
    }
}

struct HandshakeSuccess {
    client_observed_server_leaf: Vec<u8>,
    server_observed_client_leaf: Vec<u8>,
}

/// What each end of one loopback handshake observed.
struct Attempt {
    /// `connect()` result: the server leaf and negotiated ALPN the client saw.
    client: Result<(Vec<u8>, Option<Vec<u8>>), String>,
    /// Whether the one-byte echo round-tripped after a successful connect.
    echo: Result<(), String>,
    /// `accept()` result: the negotiated ALPN and client leaf the server saw.
    server: Result<(Option<Vec<u8>>, Vec<u8>), String>,
}

/// Run one handshake and evaluate it against the case.
///
/// An attempt counts only when the source revision was applied on both ends
/// before it and is unchanged and still applied after it. An attempt that a
/// rotation overlapped proves nothing in either direction and is repeated, so
/// a failure with no rotation in flight still fails the test.
async fn run_handshake(pair: &TlsPair, case: &Case<'_>) -> Option<HandshakeSuccess> {
    const MAX_ATTEMPTS: usize = 8;
    for _ in 0..MAX_ATTEMPTS {
        let before = pair.settled_revision().await;
        let attempt = handshake_once(pair).await;
        let server = pair.server_status.current();
        let client = pair.client_status.current();
        let undisturbed = server.available
            && client.available
            && server.source_revision == before
            && client.source_revision == before;
        if undisturbed {
            return evaluate(case, attempt);
        }
        eprintln!(
            "INTEROP(spiffe-rustls): case '{}' overlapped a rotation; repeating",
            case.name
        );
    }
    panic!(
        "{}: every one of {MAX_ATTEMPTS} handshakes overlapped a rotation",
        case.name
    );
}

async fn handshake_once(pair: &TlsPair) -> Attempt {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local addr");

    // Server task: accept one connection, complete the TLS handshake, echo a byte.
    let acceptor = pair.acceptor.clone();
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let mut tls = acceptor.accept(tcp).await?;
        // Capture the negotiated ALPN before any I/O races teardown.
        let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        let peer_leaf = peer_leaf_der(
            tls.get_ref()
                .1
                .peer_certificates()
                .expect("client certificate chain"),
        );
        let mut buf = [0u8; 1];
        let _ = tls.read_exact(&mut buf).await;
        let _ = tls.write_all(&buf).await;
        let _ = tls.shutdown().await;
        Ok::<(Option<Vec<u8>>, Vec<u8>), std::io::Error>((alpn, peer_leaf))
    });

    // Client side: connect + TLS connect. For outbound TLS, spiffe-rustls keys
    // peer identity off the URI SAN, so any ServerName works against loopback.
    let server_name = ServerName::try_from("basil.example").expect("server name");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let (client, echo) = match pair.connector.connect(server_name, tcp).await {
        Ok(mut tls) => {
            let leaf = peer_leaf_der(
                tls.get_ref()
                    .1
                    .peer_certificates()
                    .expect("server certificate chain"),
            );
            let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
            let echo = async {
                tls.write_all(b"x").await?;
                let mut buf = [0u8; 1];
                tls.read_exact(&mut buf).await?;
                if &buf == b"x" {
                    Ok(())
                } else {
                    Err(std::io::Error::other("echoed byte differs"))
                }
            }
            .await
            .map_err(|e| e.to_string());
            let _ = tls.shutdown().await;
            (Ok((leaf, alpn)), echo)
        }
        Err(e) => (Err(e.to_string()), Err("no connection".to_owned())),
    };
    // Always drain the server task so it doesn't outlive the attempt.
    let server = server_task
        .await
        .expect("server task join")
        .map_err(|e| e.to_string());
    Attempt {
        client,
        echo,
        server,
    }
}

fn evaluate(case: &Case<'_>, attempt: Attempt) -> Option<HandshakeSuccess> {
    let name = case.name;
    let expected_alpn = match &case.expect {
        Expect::Success => None,
        Expect::SuccessAlpn(expected) => Some(*expected),
        Expect::ClientFails => {
            // The client rejected the server's SPIFFE ID: connect() must error.
            // The server's accept may have errored too (broken pipe / alert).
            assert!(
                attempt.client.is_err(),
                "{name}: expected the client handshake to FAIL"
            );
            return None;
        }
        Expect::ServerFails => {
            // The server rejected the client's SPIFFE ID: accept() must error.
            assert!(
                attempt.server.is_err(),
                "{name}: expected the server accept to FAIL"
            );
            return None;
        }
    };
    let (client_peer_leaf, client_alpn) = attempt
        .client
        .unwrap_or_else(|e| panic!("{name}: client handshake: {e}"));
    attempt
        .echo
        .unwrap_or_else(|e| panic!("{name}: echoed byte round-trips: {e}"));
    let (server_alpn, server_peer_leaf) = attempt
        .server
        .unwrap_or_else(|e| panic!("{name}: server accept: {e}"));
    if let Some(expected) = expected_alpn {
        assert_eq!(
            client_alpn.as_deref(),
            Some(expected),
            "{name}: client negotiated the requested ALPN"
        );
        assert_eq!(
            server_alpn.as_deref(),
            Some(expected),
            "{name}: server negotiated the requested ALPN"
        );
    }
    Some(HandshakeSuccess {
        client_observed_server_leaf: client_peer_leaf,
        server_observed_client_leaf: server_peer_leaf,
    })
}

fn source_leaf_der(source: &X509Source) -> Vec<u8> {
    source
        .svid()
        .expect("X509Source has a Basil SVID")
        .leaf()
        .as_bytes()
        .to_vec()
}

fn peer_leaf_der(certs: &[rustls::pki_types::CertificateDer<'_>]) -> Vec<u8> {
    certs
        .first()
        .expect("peer certificate leaf")
        .as_ref()
        .to_vec()
}

async fn wait_for_rotated_leaf(
    source: &X509Source,
    updates: &mut X509SourceUpdates,
    initial_leaf: &[u8],
) {
    let deadline = std::time::Duration::from_secs(12);
    tokio::time::timeout(deadline, async {
        loop {
            updates
                .changed()
                .await
                .expect("X509Source update channel stays open");
            if source_leaf_der(source) != initial_leaf {
                return;
            }
        }
    })
    .await
    .expect("Basil reissued an X.509-SVID before the rotation deadline");
}

async fn wait_for_rotated_handshake(
    pair: &TlsPair,
    case: &Case<'_>,
    initial_leaf: &[u8],
) -> HandshakeSuccess {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let handshake = run_handshake(pair, case)
            .await
            .expect("post-rotation watcher handshake succeeds");
        // The SVID keeps rotating, so any leaf newer than the initial one
        // proves the already-built configs follow the source.
        if handshake.client_observed_server_leaf != initial_leaf
            && handshake.server_observed_client_leaf != initial_leaf
        {
            return handshake;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "spiffe-rustls configs did not present a rotated Basil leaf before the deadline"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}
