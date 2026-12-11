//! The `webapp` channel: a private chat PWA with Web Push, served by the
//! daemon itself on its own port. See `docs/webapp-channel-design.md` in the
//! ops repo for the full design; this module is its implementation.
//!
//! Layout (design §6.1):
//! - [`store`]: SQLite schema and every query (no SQL elsewhere)
//! - [`http`]: axum router, handlers, auth extractor, SSE
//! - [`serve`]: TLS/plain accept loop with certificate reload
//! - [`pairing`]: one-time codes, device tokens, rate limiting
//! - `static/`: the embedded PWA files

pub mod cli;
pub mod http;
pub mod pairing;
pub mod serve;
pub mod store;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use zeroclaw_api::channel::{Channel, ChannelMessage, SendMessage};
use zeroclaw_config::schema::WebAppConfig;

/// How often the retention sweep reruns after startup.
const RETENTION_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// Longest reaction emoji accepted (bytes, not chars).
const MAX_REACTION_BYTES: usize = 16;

// ── Embedded PWA assets ──────────────────────────────────────────

const INDEX_HTML: &str = include_str!("static/index.html");
const APP_JS: &str = include_str!("static/app.js");
const STYLE_CSS: &str = include_str!("static/style.css");
const SW_JS: &str = include_str!("static/sw.js");
const MANIFEST: &str = include_str!("static/manifest.webmanifest");
const ICON_PNG: &[u8] = include_bytes!("static/icon.png");

/// The fixed list of served file names: `app_dir` override can never be used
/// for directory traversal because nothing outside this list is looked up.
const STATIC_FILES: [&str; 6] = [
    "index.html",
    "app.js",
    "style.css",
    "sw.js",
    "manifest.webmanifest",
    "icon.png",
];

fn content_type(name: &str) -> &'static str {
    match name {
        "index.html" => "text/html; charset=utf-8",
        "app.js" | "sw.js" => "text/javascript",
        "style.css" => "text/css",
        "manifest.webmanifest" => "application/manifest+json",
        "icon.png" => "image/png",
        _ => "application/octet-stream",
    }
}

/// Serve one static PWA file: from `app_dir` when set, else the embedded
/// copy. `None` when the name is unknown or the override file is missing.
pub(crate) fn static_asset(app_dir: Option<&Path>, name: &str) -> Option<Response> {
    if !STATIC_FILES.contains(&name) {
        return None;
    }
    let body: Vec<u8> = match app_dir {
        Some(dir) => std::fs::read(dir.join(name)).ok()?,
        None => match name {
            "index.html" => INDEX_HTML.as_bytes().to_vec(),
            "app.js" => APP_JS.as_bytes().to_vec(),
            "style.css" => STYLE_CSS.as_bytes().to_vec(),
            "sw.js" => SW_JS.as_bytes().to_vec(),
            "manifest.webmanifest" => MANIFEST.as_bytes().to_vec(),
            "icon.png" => ICON_PNG.to_vec(),
            _ => return None,
        },
    };
    let mut builder =
        Response::builder().header(axum::http::header::CONTENT_TYPE, content_type(name));
    if name == "sw.js" {
        // Service workers must be allowed to control the whole origin, and
        // the browser must revalidate so updates ship.
        builder = builder
            .header("Service-Worker-Allowed", "/")
            .header(axum::http::header::CACHE_CONTROL, "no-cache");
    }
    Some(builder.body(Body::from(body)).ok()?)
}

// ── The channel ──────────────────────────────────────────────────

/// One `[channels.webapp.<alias>]` instance: its own listener, its own
/// SQLite store under `<data_dir>/channels/webapp/<alias>.db`.
pub struct WebAppChannel {
    alias: String,
    listen_addr: String,
    public_url: String,
    tls_cert_path: Option<String>,
    tls_key_path: Option<String>,
    app_dir: Option<PathBuf>,
    history_days: u32,
    data_dir: PathBuf,
    /// Resolves inbound external peers from canonical state at use time; no
    /// cache (AGENTS.md single-source-of-truth rule).
    peer_resolver: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Wakes in-process SSE streams on writes from this process.
    notify: Arc<Notify>,
    cancel: OnceLock<CancellationToken>,
}

impl WebAppChannel {
    pub fn new(
        alias: impl Into<String>,
        config: &WebAppConfig,
        data_dir: PathBuf,
        peer_resolver: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    ) -> Self {
        Self {
            alias: alias.into(),
            listen_addr: config.listen_addr.clone(),
            public_url: config.public_url.clone(),
            tls_cert_path: config.tls_cert_path.clone(),
            tls_key_path: config.tls_key_path.clone(),
            app_dir: config.app_dir.as_ref().map(PathBuf::from),
            history_days: config.history_days,
            data_dir,
            peer_resolver,
            notify: Arc::new(Notify::new()),
            cancel: OnceLock::new(),
        }
    }

    fn store_path(&self) -> PathBuf {
        store::Store::db_path(&self.data_dir, &self.alias)
    }

    /// Open this alias's store. Called per operation so `send()` works on a
    /// one-shot instance that never ran `listen()`; WAL plus `busy_timeout`
    /// makes concurrent handles safe.
    fn open_store(&self) -> Result<store::Store> {
        store::Store::open(&self.store_path())
    }

    /// Startup configuration validation (design §5). Returns the first
    /// problem found; callers log and propagate.
    pub(crate) fn validate(&self) -> Result<()> {
        // Unparseable addresses count as non-loopback, which only makes the
        // TLS requirement stricter.
        let loopback = self
            .listen_addr
            .parse::<SocketAddr>()
            .map(|addr| addr.ip().is_loopback())
            .unwrap_or(false);
        match (&self.tls_cert_path, &self.tls_key_path) {
            (Some(_), Some(_)) => {}
            (None, None) if loopback => {}
            (None, None) => bail!(
                "webapp.{alias}: TLS is required unless listen_addr is loopback",
                alias = self.alias
            ),
            _ => bail!(
                "webapp.{alias}: tls_cert_path and tls_key_path must be set together",
                alias = self.alias
            ),
        }
        let url = url::Url::parse(&self.public_url)
            .with_context(|| format!("webapp.{}: invalid public_url", self.alias))?;
        if !url.path().is_empty() && url.path() != "/" {
            bail!(
                "webapp.{alias}: public_url must not carry a path other than /",
                alias = self.alias
            );
        }
        if !loopback && url.scheme() != "https" {
            bail!(
                "webapp.{alias}: public_url must use https unless listen_addr is loopback",
                alias = self.alias
            );
        }
        Ok(())
    }

    /// The cancellation token handed out by the supervisor before `listen()`.
    fn cancel_token(&self) -> CancellationToken {
        self.cancel.get_or_init(CancellationToken::new).clone()
    }
}

#[async_trait]
impl Channel for WebAppChannel {
    fn name(&self) -> &str {
        "webapp"
    }

    async fn listen(&self, tx: tokio::sync::mpsc::Sender<ChannelMessage>) -> Result<()> {
        // Log-and-propagate: the supervisor turns a clean Err into a restart
        // backoff, which is exactly right for a misconfigured instance.
        self.validate().map_err(|err| {
            ::zeroclaw_log::record!(
                ERROR,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Fail)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({"error": format!("{err:#}")})),
                "webapp: configuration invalid; listener not started"
            );
            err
        })?;

        let mut store = self.open_store()?;
        if let Err(err) = store.retain(self.history_days) {
            ::zeroclaw_log::record!(
                WARN,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({"error": format!("{err:#}")})),
                "webapp: startup retention sweep failed; continuing"
            );
        }

        let listener = tokio::net::TcpListener::bind(&self.listen_addr)
            .await
            .with_context(|| format!("failed to bind webapp listen_addr {}", self.listen_addr))?;
        ::zeroclaw_log::record!(
            INFO,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Start),
            &format!(
                "webapp.{alias}: listening on {} (public_url {})",
                listener
                    .local_addr()
                    .map_or_else(|_| self.listen_addr.clone(), |addr| addr.to_string()),
                self.public_url,
                alias = self.alias
            )
        );

        let cancel = self.cancel_token();
        spawn_retention_sweep(
            self.data_dir.clone(),
            self.alias.clone(),
            self.history_days,
            cancel.clone(),
        );

        let tls = match (&self.tls_cert_path, &self.tls_key_path) {
            (Some(cert_path), Some(key_path)) => Some(serve::TlsCertPaths {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
            }),
            _ => None,
        };
        let state = http::AppState {
            alias: self.alias.clone(),
            store: Arc::new(tokio::sync::Mutex::new(store)),
            tx: Some(tx),
            peer_resolver: self.peer_resolver.clone(),
            public_url: self.public_url.clone(),
            app_dir: self.app_dir.clone(),
            notify: self.notify.clone(),
            connected: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            pair_limiter: Arc::new(pairing::PairRateLimiter::new()),
        };
        let router = http::build_router(state);
        serve::serve(listener, router, tls, cancel).await
    }

    /// Store the outbound message, wake open streams, then push (design
    /// §6.6). Works without `listen()` having run: the store opens on demand.
    async fn send(&self, message: &SendMessage) -> Result<()> {
        if !pairing::valid_handle(&message.recipient) {
            bail!(
                "webapp.{alias}: recipient '{recipient}' is not a valid user handle",
                alias = self.alias,
                recipient = message.recipient
            );
        }
        let id = {
            let mut store = self.open_store()?;
            store.insert_outbound_message(&message.recipient, &message.content, "[]")?
        };
        self.notify.notify_waiters();
        ::zeroclaw_log::record!(
            INFO,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Outbound)
                .with_attrs(::serde_json::json!({"message_id": id})),
            &format!(
                "webapp.{alias}: delivered outbound message {id}",
                alias = self.alias
            )
        );
        // Web Push lands in commit 2 (§6.8); until then the app learns about
        // the message through `/api/sync` when it is opened again.
        Ok(())
    }

    /// Set/clear the status emoji on an inbound message (design §6.7).
    /// Unknown message ids are not an error: the orchestrator races reactions
    /// against message creation.
    async fn add_reaction(&self, _channel_id: &str, message_id: &str, emoji: &str) -> Result<()> {
        self.apply_reaction(message_id, Some(emoji))
    }

    async fn remove_reaction(
        &self,
        _channel_id: &str,
        message_id: &str,
        _emoji: &str,
    ) -> Result<()> {
        self.apply_reaction(message_id, None)
    }

    async fn health_check(&self) -> bool {
        match self.open_store() {
            Ok(store) => store.ping(),
            Err(_) => false,
        }
    }

    fn is_direct_message(&self, _msg: &ChannelMessage) -> bool {
        true
    }

    fn self_handle(&self) -> Option<String> {
        // The colon guarantees this can never equal a user handle.
        Some(format!("webapp:{}", self.alias))
    }

    fn set_cancel_token(&self, token: CancellationToken) {
        let _ = self.cancel.set(token);
    }

    fn uses_cancel_token(&self) -> bool {
        true
    }
}

impl WebAppChannel {
    /// Shared body of `add_reaction`/`remove_reaction`: parse the id, apply,
    /// record the event, wake streams.
    fn apply_reaction(&self, message_id: &str, reaction: Option<&str>) -> Result<()> {
        let Ok(parsed) = message_id.parse::<i64>() else {
            ::zeroclaw_log::record!(
                DEBUG,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Skip)
                    .with_attrs(::serde_json::json!({"message_id": message_id})),
                "webapp: reaction addressed to a non-numeric message id; ignoring"
            );
            return Ok(());
        };
        if let Some(reaction) = reaction
            && reaction.len() > MAX_REACTION_BYTES
        {
            bail!(
                "webapp.{alias}: reaction exceeds {MAX_REACTION_BYTES} bytes",
                alias = self.alias
            );
        }
        let mut store = self.open_store()?;
        let existed = store.set_reaction(parsed, reaction)?;
        if !existed {
            ::zeroclaw_log::record!(
                DEBUG,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Skip)
                    .with_attrs(::serde_json::json!({"message_id": parsed})),
                "webapp: reaction target is not an inbound message; ignoring"
            );
            return Ok(());
        }
        self.notify.notify_waiters();
        Ok(())
    }
}

/// Daily retention sweep for a running listener: deletes old messages (and
/// orphaned files) every [`RETENTION_INTERVAL_SECS`] until cancelled. Uses
/// its own store handle — rows written by other processes are picked up
/// because the sweep reads committed state.
fn spawn_retention_sweep(
    data_dir: PathBuf,
    alias: String,
    history_days: u32,
    cancel: CancellationToken,
) {
    zeroclaw_spawn::spawn!(async move {
        let mut store = match store::Store::open(&store::Store::db_path(&data_dir, &alias)) {
            Ok(store) => store,
            Err(err) => {
                ::zeroclaw_log::record!(
                    WARN,
                    ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                        .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                        .with_attrs(::serde_json::json!({"error": format!("{err:#}")})),
                    "webapp: retention sweep could not open the store; disabled"
                );
                return;
            }
        };
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(std::time::Duration::from_secs(RETENTION_INTERVAL_SECS)) => {}
            }
            if let Err(err) = store.retain(history_days) {
                ::zeroclaw_log::record!(
                    WARN,
                    ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                        .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                        .with_attrs(::serde_json::json!({"error": format!("{err:#}")})),
                    "webapp: retention sweep failed; will retry next interval"
                );
            }
        }
    });
}

impl ::zeroclaw_api::attribution::Attributable for WebAppChannel {
    fn role(&self) -> ::zeroclaw_api::attribution::Role {
        ::zeroclaw_api::attribution::Role::Channel(::zeroclaw_api::attribution::ChannelKind::WebApp)
    }
    fn alias(&self) -> &str {
        &self.alias
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(listen_addr: &str, public_url: &str) -> WebAppConfig {
        WebAppConfig {
            enabled: true,
            listen_addr: listen_addr.to_string(),
            public_url: public_url.to_string(),
            ..Default::default()
        }
    }

    fn channel(listen_addr: &str, public_url: &str) -> WebAppChannel {
        WebAppChannel::new(
            "test",
            &config(listen_addr, public_url),
            PathBuf::from("/tmp/does-not-matter"),
            Arc::new(Vec::new),
        )
    }

    #[test]
    fn loopback_without_tls_is_valid() {
        let ch = channel("127.0.0.1:8095", "http://127.0.0.1:8095");
        assert!(ch.validate().is_ok());
    }

    #[test]
    fn non_loopback_without_tls_is_refused() {
        let ch = channel("10.0.0.5:8095", "https://chat.example.net:8095");
        let err = format!("{:#}", ch.validate().unwrap_err());
        assert!(
            err.contains("TLS is required unless listen_addr is loopback"),
            "{err}"
        );
    }

    #[test]
    fn half_set_tls_paths_are_refused() {
        let mut cfg = config("10.0.0.5:8095", "https://chat.example.net:8095");
        cfg.tls_cert_path = Some("/cert.pem".to_string());
        let ch = WebAppChannel::new("test", &cfg, PathBuf::from("/tmp"), Arc::new(Vec::new));
        let err = format!("{:#}", ch.validate().unwrap_err());
        assert!(err.contains("must be set together"), "{err}");
    }

    #[test]
    fn public_url_with_path_is_refused() {
        let ch = channel("127.0.0.1:8095", "http://127.0.0.1:8095/chat");
        let err = format!("{:#}", ch.validate().unwrap_err());
        assert!(err.contains("must not carry a path"), "{err}");
    }

    #[test]
    fn non_loopback_requires_https_public_url() {
        // TLS is configured, so the loopback/TLS rule passes; what remains
        // is the http:// public_url.
        let mut cfg = config("10.0.0.5:8095", "http://chat.example.net:8095");
        cfg.tls_cert_path = Some("/cert.pem".to_string());
        cfg.tls_key_path = Some("/key.pem".to_string());
        let ch = WebAppChannel::new("test", &cfg, PathBuf::from("/tmp"), Arc::new(Vec::new));
        let err = format!("{:#}", ch.validate().unwrap_err());
        assert!(err.contains("must use https"), "{err}");
    }

    #[test]
    fn static_names_are_fixed() {
        // app_dir cannot widen the served set: unknown names 404 even with
        // the override configured.
        assert!(static_asset(Some(Path::new("/nonexistent")), "../secret").is_none());
        assert!(static_asset(None, "nope").is_none());
    }

    #[test]
    fn embedded_assets_carry_their_content_types() {
        let res = static_asset(None, "manifest.webmanifest").expect("embedded");
        assert_eq!(
            res.headers()[axum::http::header::CONTENT_TYPE],
            "application/manifest+json"
        );
        let sw = static_asset(None, "sw.js").expect("embedded");
        assert_eq!(sw.headers()["Service-Worker-Allowed"], "/");
        assert_eq!(sw.headers()[axum::http::header::CACHE_CONTROL], "no-cache");
    }

    #[test]
    fn self_handle_cannot_collide_with_a_user_handle() {
        let ch = channel("127.0.0.1:8095", "http://127.0.0.1:8095");
        // User handles match ^[a-z0-9][a-z0-9_-]{0,31}$ — no colons.
        assert_eq!(ch.self_handle().as_deref(), Some("webapp:test"));
        assert!(ch.is_direct_message(&ChannelMessage::default()));
        assert_eq!(ch.name(), "webapp");
    }

    #[tokio::test]
    async fn reactions_apply_to_inbound_messages_only() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let ch = WebAppChannel::new(
            "test",
            &config("127.0.0.1:8095", "http://127.0.0.1:8095"),
            dir.path().to_path_buf(),
            Arc::new(Vec::new),
        );
        // The channel opens its store on demand under its data_dir; seed a
        // message through a second handle on the same database.
        let db_path = store::Store::db_path(dir.path(), "test");
        let (in_id, _) = {
            let mut s = store::Store::open(&db_path).expect("store opens");
            s.insert_inbound_message("alex", "hello", "cid-1", "[]")
                .expect("inbound")
        };

        // Unknown and non-numeric ids are not errors: the orchestrator races
        // reactions against message creation.
        ch.add_reaction("webapp.test", "999999", "👍")
            .await
            .expect("unknown id ok");
        ch.add_reaction("webapp.test", "not-a-number", "👍")
            .await
            .expect("non-numeric id ok");

        ch.add_reaction("webapp.test", &in_id.to_string(), "👍")
            .await
            .expect("apply");
        {
            let s = store::Store::open(&db_path).expect("reopen");
            let events = s.sync_events("alex", 0, 10).expect("sync");
            let reaction = events
                .iter()
                .find(|e| e.kind == "reaction")
                .expect("reaction event");
            assert_eq!(reaction.message_id, in_id);
        }

        // Clearing works too.
        ch.remove_reaction("webapp.test", &in_id.to_string(), "👍")
            .await
            .expect("remove");

        // Reactions are capped at MAX_REACTION_BYTES (16) bytes.
        let err = ch
            .add_reaction("webapp.test", &in_id.to_string(), "😀😀😀😀😀")
            .await
            .expect_err("oversized emoji refused");
        assert!(format!("{err:#}").contains("exceeds"), "{err}");
    }
}
