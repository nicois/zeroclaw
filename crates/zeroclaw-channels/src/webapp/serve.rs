//! Listener for the webapp channel: a plain-or-TLS accept loop serving the
//! axum router, shaped after the gateway's loop but without its admission
//! machinery. Stops on the channel's cancellation token.
//!
//! Let's Encrypt certificates are replaced every ~60 days: before each
//! accept, if more than [`CERT_RECHECK_INTERVAL`] passed since the last
//! check, the cert file's mtime is compared and the acceptor rebuilt on
//! change. A failed rebuild keeps the old acceptor and logs WARN.

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use axum::Router;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// How often to re-stat the certificate files for changes.
const CERT_RECHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Back off after a failed `accept()` instead of hot-spinning.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// A client that has not finished the TLS handshake by then is dropped, so
/// half-open connections cannot pile up.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Grace period for in-flight connections after cancellation; SSE streams
/// end on the same token, so this only bounds straggler requests.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(5);

/// The certificate and key a TLS listener serves with.
pub struct TlsCertPaths {
    pub cert_path: String,
    pub key_path: String,
}

struct TlsState {
    paths: TlsCertPaths,
    acceptor: tokio_rustls::TlsAcceptor,
    last_check: Instant,
    last_mtime: Option<SystemTime>,
}

/// Serve `app` on `listener` until `cancel` fires. With `tls` set, every
/// connection is wrapped in TLS first; handshake failures are logged at
/// DEBUG and the connection dropped.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    tls: Option<TlsCertPaths>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut tls_state = match tls {
        Some(paths) => {
            let acceptor = build_acceptor(&paths)?;
            let last_mtime = file_mtime(&paths.cert_path).ok();
            Some(TlsState {
                paths,
                acceptor,
                last_check: Instant::now(),
                last_mtime,
            })
        }
        None => None,
    };

    let mut app = app.into_make_service_with_connect_info::<SocketAddr>();
    loop {
        if let Some(state) = tls_state.as_mut()
            && state.last_check.elapsed() >= CERT_RECHECK_INTERVAL
        {
            state.last_check = Instant::now();
            reload_certificate(state);
        }

        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            accepted = listener.accept() => {
                let (tcp_stream, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        ::zeroclaw_log::record!(
                            DEBUG,
                            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                                .with_attrs(::serde_json::json!({"error": format!("{err}")})),
                            "webapp: accept() failed; backing off and continuing"
                        );
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                // Infallible in practice; a refusal just drops the connection.
                let svc = match tower::MakeService::<
                    SocketAddr,
                    hyper::Request<hyper::body::Incoming>,
                >::make_service(&mut app, remote_addr)
                .await
                {
                    Ok(svc) => svc,
                    Err(_) => continue,
                };
                let tls_acceptor = tls_state.as_ref().map(|state| state.acceptor.clone());
                spawn_connection(svc, tcp_stream, remote_addr, tls_acceptor, cancel.clone());
            }
        }
    }

    Ok(())
}

fn build_acceptor(paths: &TlsCertPaths) -> Result<tokio_rustls::TlsAcceptor> {
    zeroclaw_tls::build_tls_acceptor(&zeroclaw_tls::ServerConfigParams {
        cert_path: paths.cert_path.clone(),
        key_path: paths.key_path.clone(),
        client_auth: None,
    })
    .context("failed to build webapp TLS acceptor")
}

/// Re-stat the cert file; rebuild the acceptor when its mtime changed.
/// Any failure keeps the previous acceptor.
fn reload_certificate(state: &mut TlsState) {
    let Ok(mtime) = file_mtime(&state.paths.cert_path) else {
        return; // unreadable cert path: keep serving with what we have
    };
    if state.last_mtime == Some(mtime) {
        return;
    }
    match build_acceptor(&state.paths) {
        Ok(acceptor) => {
            state.acceptor = acceptor;
            state.last_mtime = Some(mtime);
            ::zeroclaw_log::record!(
                INFO,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note),
                "webapp: TLS certificate changed on disk; acceptor rebuilt"
            );
        }
        Err(err) => {
            ::zeroclaw_log::record!(
                WARN,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({"error": zeroclaw_runtime::security::scrub(&format!("{err:#}"))})),
                "webapp: TLS certificate reload failed; keeping the previous acceptor"
            );
        }
    }
}

fn file_mtime(path: &str) -> Result<SystemTime> {
    Ok(std::fs::metadata(path)
        .with_context(|| format!("stat {}", path))?
        .modified()?)
}

/// One request through the per-connection service: tower 0.5's `call` takes
/// `&mut self`, hence the owned, mutable parameter (same shape the gateway's
/// `serve_while_current` uses).
async fn call_webapp_service<S>(
    mut svc: S,
    req: hyper::Request<hyper::body::Incoming>,
) -> std::result::Result<axum::response::Response, std::convert::Infallible>
where
    S: tower::Service<
            hyper::Request<hyper::body::Incoming>,
            Response = axum::response::Response,
            Error = std::convert::Infallible,
        >,
{
    tower::Service::call(&mut svc, req).await
}

/// Serve one connection: optional TLS handshake, then the hyper auto
/// builder. Ends on connection close, or gracefully on cancellation.
fn spawn_connection<S>(
    svc: S,
    tcp_stream: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    cancel: CancellationToken,
) where
    S: tower::Service<
            hyper::Request<hyper::body::Incoming>,
            Response = axum::response::Response,
            Error = std::convert::Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    // Expanded once per IO type so the TLS and plain streams never have to
    // unify into one generic (same trick the gateway's loop uses).
    macro_rules! serve_until_closed {
        ($io:expr) => {{
            let hyper_svc = hyper::service::service_fn(move |req| {
                let svc = svc.clone();
                async move { call_webapp_service(svc, req).await }
            });
            let builder =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
            let connection = builder.serve_connection($io, hyper_svc);
            tokio::pin!(connection);
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    connection.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(SHUTDOWN_DRAIN, connection).await;
                }
                served = &mut connection => {
                    if let Err(err) = served {
                        ::zeroclaw_log::record!(
                            DEBUG,
                            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                                .with_attrs(::serde_json::json!({"error": format!("{err}")})),
                            "webapp: connection error"
                        );
                    }
                }
            }
        }};
    }

    match tls_acceptor {
        Some(acceptor) => {
            zeroclaw_spawn::spawn!(async move {
                let accepted =
                    tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp_stream)).await;
                let tls_stream = match accepted {
                    Ok(Ok(stream)) => stream,
                    // INFO, not DEBUG: behind a reverse proxy a failing
                    // handshake usually means the proxy's TLS settings are
                    // wrong, and that has to be visible in the journal.
                    Err(_) => {
                        ::zeroclaw_log::record!(
                            INFO,
                            ::zeroclaw_log::Event::new(
                                module_path!(),
                                ::zeroclaw_log::Action::Timeout
                            )
                            .with_attrs(::serde_json::json!({"client": remote_addr.to_string()})),
                            "webapp: TLS handshake timed out; dropping connection"
                        );
                        return;
                    }
                    Ok(Err(err)) => {
                        ::zeroclaw_log::record!(
                            INFO,
                            ::zeroclaw_log::Event::new(
                                module_path!(),
                                ::zeroclaw_log::Action::Reject
                            )
                            .with_attrs(::serde_json::json!({
                                "client": remote_addr.to_string(),
                                "error": format!("{err}"),
                            })),
                            "webapp: TLS handshake failed; dropping connection (plain HTTP sent to the TLS port, or the client does not trust the certificate?)"
                        );
                        return;
                    }
                };
                serve_until_closed!(hyper_util::rt::TokioIo::new(tls_stream));
            });
        }
        None => {
            zeroclaw_spawn::spawn!(async move {
                serve_until_closed!(hyper_util::rt::TokioIo::new(tcp_stream));
            });
        }
    }
}
