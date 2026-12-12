//! The `webapp` channel: a private chat PWA with Web Push, served by the
//! daemon itself on its own port. See `docs/webapp-channel-design.md` in the
//! ops repo for the full design; this module is its implementation.
//!
//! Layout (design §6.1):
//! - [`store`]: SQLite schema and every query (no SQL elsewhere)
//! - [`http`]: axum router, handlers, auth extractor, SSE
//! - [`serve`]: TLS/plain accept loop with certificate reload
//! - [`pairing`]: one-time codes, device tokens, rate limiting
//! - [`push`]: VAPID keys, RFC 8291 payload encryption, delivery
//! - `static/`: the embedded PWA files

pub mod cli;
pub mod http;
pub mod pairing;
pub mod push;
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
use uuid::Uuid;
use zeroclaw_api::channel::{Channel, ChannelMessage, SendMessage};
use zeroclaw_config::schema::WebAppConfig;

/// How often the retention sweep reruns after startup. Kept short on
/// purpose: windows can be as small as an hour, and a daily tick would
/// leave expired rows on screen for most of a day between restarts.
const RETENTION_INTERVAL_SECS: u64 = 5 * 60;

/// Per-request limits for Web Push delivery.
const PUSH_TIMEOUT_SECS: u64 = 15;
const PUSH_CONNECT_TIMEOUT_SECS: u64 = 5;

/// Longest reaction emoji accepted (bytes, not chars).
const MAX_REACTION_BYTES: usize = 16;

/// First 120 chars of `text`, cut on a char boundary, `…` if cut (design
/// §6.8 push payload).
fn preview_text(text: &str) -> String {
    let mut out = String::new();
    for (count, ch) in text.chars().enumerate() {
        if count == 120 {
            out.push('…');
            return out;
        }
        out.push(ch);
    }
    out
}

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
    builder.body(Body::from(body)).ok()
}

/// Generate the PWA manifest with the configured title. The manifest is
/// derived from config — `notification_title` is the single source for the
/// push-notification title and the PWA chrome — so it is templated here
/// rather than served from the embedded copy or an override dir. Field set
/// mirrors `static/manifest.webmanifest`.
pub(crate) fn manifest_response(title: &str) -> Response {
    let body = ::serde_json::json!({
        "name": title,
        "short_name": title,
        "start_url": ".",
        "scope": ".",
        "display": "standalone",
        "background_color": "#111418",
        "theme_color": "#111418",
        "icons": [
            {
                "src": "icon.png",
                "sizes": "256x256",
                "type": "image/png",
                "purpose": "any"
            }
        ],
    });
    Response::builder()
        .header(
            axum::http::header::CONTENT_TYPE,
            "application/manifest+json",
        )
        .body(Body::from(body.to_string()))
        .expect("manifest response builds")
}

/// Outbound media marker kinds the web app renders (design §6.6 step 2).
const OUTBOUND_MARKER_KINDS: &[&str] = &["IMAGE", "DOCUMENT", "AUDIO", "VOICE", "VIDEO"];

/// Why an outbound marker was not attached. Carries no target, so logging
/// one cannot leak a local path (same rule as `signal.rs`).
#[derive(Debug, Clone, Copy)]
enum MarkerRefusal {
    /// Trust-boundary refusal: the target was never read.
    Refused(&'static str),
    /// Allowed, but the file could not be copied.
    Failed(&'static str),
}

impl MarkerRefusal {
    fn outcome(self) -> &'static str {
        match self {
            Self::Refused(_) => "refused",
            Self::Failed(_) => "failed",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Refused(reason) | Self::Failed(reason) => reason,
        }
    }
}

/// Keep `[A-Za-z0-9._-]`, replace everything else with `_`, at most 80
/// characters (design §6.4). The caller prefixes a UUID, so even an
/// all-replaced name stays traversal-safe.
pub(crate) fn sanitize_file_name(name: &str) -> String {
    let sanitized: String = name
        .chars()
        .take(80)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "file".to_string()
    } else {
        sanitized
    }
}

/// Write `data` to `<workspace>/webapp_files/<uuid>-<sanitized name>` with
/// mode 0600 and return `(path, safe_name, size)`. The `files` row is
/// inserted by the caller: an HTTP handler must not hold the store lock
/// across the disk write.
pub(crate) fn write_workspace_file(
    workspace: &Path,
    name: &str,
    data: &[u8],
) -> Result<(PathBuf, String, i64)> {
    let safe = sanitize_file_name(name);
    let dir = workspace.join("webapp_files");
    std::fs::create_dir_all(&dir).context("failed to create webapp_files directory")?;
    let disk_id = Uuid::new_v4().to_string();
    let path = dir.join(format!("{disk_id}-{safe}"));
    std::fs::write(&path, data).context("failed to write webapp file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .context("failed to set webapp file mode")?;
    }
    let size = i64::try_from(data.len()).context("webapp file larger than i64")?;
    Ok((path, safe, size))
}

// ── The channel ──────────────────────────────────────────────────

/// What happened to one outbound message's push notifications.
#[derive(Default)]
struct PushTally {
    subscriptions: usize,
    /// Push service host per delivered notification.
    delivered: Vec<String>,
    app_open: usize,
    failed: usize,
    removed: usize,
}

/// One `[channels.webapp.<alias>]` instance: its own listener, its own
/// SQLite store under `<data_dir>/channels/webapp/<alias>.db`.
pub struct WebAppChannel {
    alias: String,
    listen_addr: String,
    public_url: String,
    tls_cert_path: Option<String>,
    tls_key_path: Option<String>,
    allow_plain_http: bool,
    app_dir: Option<PathBuf>,
    data_dir: PathBuf,
    /// Resolves inbound external peers from canonical state at use time; no
    /// cache (AGENTS.md single-source-of-truth rule).
    peer_resolver: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Wakes in-process SSE streams on writes from this process.
    notify: Arc<Notify>,
    /// Devices with an open `/api/stream` in this process; Web Push skips
    /// them (design §6.6 step 5). Shared with the router's AppState.
    connected: http::ConnectedDevices,
    notification_title: String,
    notification_preview: bool,
    /// Owning agent's workspace: uploads and outbound marker copies land in
    /// `<workspace>/webapp_files/`. Falls back to `data_dir` when unset.
    workspace: Option<PathBuf>,
    max_upload_bytes: u64,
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
            allow_plain_http: config.allow_plain_http,
            app_dir: config.app_dir.as_ref().map(PathBuf::from),
            data_dir,
            peer_resolver,
            notify: Arc::new(Notify::new()),
            connected: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            notification_title: config.notification_title.clone(),
            notification_preview: config.notification_preview,
            workspace: None,
            max_upload_bytes: config.max_upload_bytes,
            cancel: OnceLock::new(),
        }
    }

    /// Point the channel at its owning agent's workspace (design §6.4).
    pub fn with_workspace_dir(mut self, dir: PathBuf) -> Self {
        self.workspace = Some(dir);
        self
    }

    /// Where uploaded and marker-copied files live; `data_dir` doubles as
    /// the fallback for orphan channels, mirroring
    /// `Config::channel_workspace_dir`.
    fn effective_workspace(&self) -> PathBuf {
        self.workspace
            .clone()
            .unwrap_or_else(|| self.data_dir.clone())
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
            (None, None) if loopback || self.allow_plain_http => {}
            (None, None) => bail!(
                "webapp.{alias}: TLS is required unless listen_addr is loopback \
                 (or allow_plain_http is set, for a reverse proxy on a trusted network)",
                alias = self.alias
            ),
            _ => bail!(
                "webapp.{alias}: tls_cert_path and tls_key_path must be set together",
                alias = self.alias
            ),
        }
        let url = url::Url::parse(&self.public_url)
            .with_context(|| format!("webapp.{}: invalid public_url", self.alias))?;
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
        if let Err(err) = store.retain() {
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
        spawn_retention_sweep(self.data_dir.clone(), self.alias.clone(), cancel.clone());

        let tls = match (&self.tls_cert_path, &self.tls_key_path) {
            (Some(cert_path), Some(key_path)) => Some(serve::TlsCertPaths {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
            }),
            _ => None,
        };
        let state = http::AppState {
            alias: self.alias.clone(),
            title: self.notification_title.clone(),
            store: Arc::new(tokio::sync::Mutex::new(store)),
            tx: Some(tx),
            peer_resolver: self.peer_resolver.clone(),
            public_url: self.public_url.clone(),
            app_dir: self.app_dir.clone(),
            notify: self.notify.clone(),
            connected: Arc::clone(&self.connected),
            pair_limiter: Arc::new(pairing::PairRateLimiter::new()),
            workspace: self.effective_workspace(),
            max_upload_bytes: self.max_upload_bytes,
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
        let mut store = self.open_store()?;
        let (content, attachments) =
            self.prepare_outbound(&message.recipient, &mut store, &message.content);
        let id = store.insert_outbound_message(&message.recipient, &content, &attachments)?;
        self.notify.notify_waiters();
        ::zeroclaw_log::record!(
            INFO,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Outbound)
                .with_attrs(::serde_json::json!({"message_id": id})),
            &format!(
                "webapp.{alias}: outbound message {id} stored for '{recipient}'",
                alias = self.alias,
                recipient = message.recipient
            )
        );
        // Best effort: the message is stored already, so a push failure
        // never fails send() (design §6.6 step 6).
        self.push_to_subscribers(id, &message.recipient, &content)
            .await;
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

    /// The PWA renders reactions pushed over SSE (design §6.7), so the
    /// orchestrator's turn-progress reactions apply here. This override lives
    /// in its own commit because the `supports_status_reactions` trait method
    /// exists only on the local `status-reactions` branch (§10 step 4).
    fn supports_status_reactions(&self) -> bool {
        true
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
    /// Best-effort Web Push (design §6.6 step 5, §6.8): every subscription of
    /// the recipient except devices with an open stream in this process.
    /// Failures are logged (endpoint host only — the URL is a capability)
    /// and never propagate.
    async fn push_to_subscribers(&self, message_id: i64, user: &str, content: &str) {
        let (subs, vapid, seq) = {
            let mut store = match self.open_store() {
                Ok(store) => store,
                Err(err) => {
                    Self::log_push_failure("subscription lookup", &err.to_string());
                    return;
                }
            };
            let subs = match store.push_subscriptions_for_user(user) {
                Ok(subs) => subs,
                Err(err) => {
                    Self::log_push_failure("subscription lookup", &err.to_string());
                    return;
                }
            };
            if subs.is_empty() {
                self.log_push_summary(message_id, user, &PushTally::default());
                return;
            }
            let vapid = match push::vapid(&mut store) {
                Ok(vapid) => vapid,
                Err(err) => {
                    Self::log_push_failure("VAPID key", &err.to_string());
                    return;
                }
            };
            let seq = match store.latest_seq(user) {
                Ok(seq) => seq,
                Err(err) => {
                    Self::log_push_failure("event sequence", &err.to_string());
                    return;
                }
            };
            (subs, vapid, seq)
        };
        let connected = self
            .connected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        // Bounded: send() awaits this, and the reply is already stored.
        let client = zeroclaw_config::schema::build_runtime_proxy_client_with_timeouts(
            "channel.webapp",
            PUSH_TIMEOUT_SECS,
            PUSH_CONNECT_TIMEOUT_SECS,
        );
        let body = if self.notification_preview {
            preview_text(content)
        } else {
            "New message".to_string()
        };
        let payload = ::serde_json::json!({
            "title": self.notification_title,
            "body": body,
            "seq": seq,
            "tag": format!("webapp-{}", self.alias),
        });
        let mut tally = PushTally {
            subscriptions: subs.len(),
            ..PushTally::default()
        };
        for sub in &subs {
            if connected.contains_key(&sub.device_id) {
                tally.app_open += 1;
                continue;
            }
            // The endpoint URL is a capability: log its host only.
            let host = url::Url::parse(&sub.endpoint)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "?".to_string());
            let point: [u8; 65] = match sub.p256dh.as_slice().try_into() {
                Ok(point) => point,
                Err(_) => {
                    Self::log_push_failure(
                        "subscription key",
                        &format!("device {} p256dh is not 65 bytes", sub.device_id),
                    );
                    continue;
                }
            };
            let auth_secret: [u8; 16] = match sub.auth.as_slice().try_into() {
                Ok(auth_secret) => auth_secret,
                Err(_) => {
                    Self::log_push_failure(
                        "subscription key",
                        &format!("device {} auth is not 16 bytes", sub.device_id),
                    );
                    continue;
                }
            };
            let encrypted =
                match push::encrypt(&point, &auth_secret, payload.to_string().as_bytes()) {
                    Ok(encrypted) => encrypted,
                    Err(err) => {
                        Self::log_push_failure("encryption", &err.to_string());
                        continue;
                    }
                };
            let authorization = match push::jwt(&vapid.keypair, &sub.endpoint, &self.public_url) {
                Ok(token) => format!("vapid t={token}, k={}", vapid.public_key_b64),
                Err(err) => {
                    Self::log_push_failure("VAPID JWT", &err.to_string());
                    continue;
                }
            };
            match push::deliver(&client, &sub.endpoint, &encrypted, authorization).await {
                Ok(push::Delivery::Delivered) => tally.delivered.push(host),
                Ok(push::Delivery::Gone) => {
                    tally.removed += 1;
                    if let Ok(store) = self.open_store() {
                        let _ = store.delete_push_subscription(&sub.device_id);
                    }
                    ::zeroclaw_log::record!(
                        INFO,
                        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Skip)
                            .with_attrs(
                                ::serde_json::json!({"device_id": sub.device_id, "host": host})
                            ),
                        &format!(
                            "webapp.{alias}: removed gone push subscription of device {device}",
                            alias = self.alias,
                            device = sub.device_id
                        )
                    );
                }
                Ok(push::Delivery::Failed(reason)) => {
                    tally.failed += 1;
                    Self::log_push_failure("delivery", &format!("{reason} (host {host})"));
                }
                Err(err) => {
                    tally.failed += 1;
                    Self::log_push_failure("delivery", &format!("{err:#} (host {host})"));
                }
            }
        }
        self.log_push_summary(message_id, user, &tally);
    }

    /// One line per outbound message saying what happened to its
    /// notifications, so "why did my phone not buzz?" has an answer.
    fn log_push_summary(&self, message_id: i64, user: &str, tally: &PushTally) {
        let summary = if tally.subscriptions == 0 {
            "no device has enabled notifications".to_string()
        } else {
            format!(
                "{} subscription(s): {} delivered, {} skipped (app open), {} failed, {} removed (gone)",
                tally.subscriptions,
                tally.delivered.len(),
                tally.app_open,
                tally.failed,
                tally.removed
            )
        };
        ::zeroclaw_log::record!(
            INFO,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Send).with_attrs(
                ::serde_json::json!({
                    "message_id": message_id,
                    "user": user,
                    "subscriptions": tally.subscriptions,
                    "delivered_via": tally.delivered,
                    "app_open": tally.app_open,
                    "failed": tally.failed,
                    "removed": tally.removed,
                })
            ),
            &format!(
                "webapp.{alias}: push for message {message_id}: {summary}",
                alias = self.alias
            )
        );
    }

    fn log_push_failure(what: &str, detail: &str) {
        ::zeroclaw_log::record!(
            WARN,
            ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Fail)
                .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                .with_attrs(::serde_json::json!({"what": what, "detail": detail})),
            "webapp: push delivery failed"
        );
    }

    /// Split `[KIND:path]` markers out of outbound content, copy the
    /// referenced workspace files into `webapp_files/`, and return the
    /// cleaned text plus the attachments JSON for the message row.
    /// Unresolvable markers are removed and logged; their targets never
    /// reach the log.
    fn prepare_outbound(
        &self,
        user: &str,
        store: &mut store::Store,
        content: &str,
    ) -> (String, String) {
        let (cleaned, markers) =
            crate::util::parse_attachment_markers_of_kinds(content, OUTBOUND_MARKER_KINDS);
        if markers.is_empty() {
            return (cleaned, "[]".to_string());
        }
        let mut entries = Vec::with_capacity(markers.len());
        for (kind, target) in &markers {
            match self.marker_target_file(user, store, target) {
                Ok(entry) => entries.push(entry),
                Err(refusal) => {
                    ::zeroclaw_log::record!(
                        WARN,
                        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                            .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                            .with_attrs(::serde_json::json!({
                                "kind": kind,
                                "outcome": refusal.outcome(),
                                "reason": refusal.reason(),
                            })),
                        "webapp: dropping unresolved outbound attachment marker"
                    );
                }
            }
        }
        let json = serde_json::to_string(&entries).unwrap_or_else(|_| "[]".to_string());
        (cleaned, json)
    }

    /// Resolve one marker target into a stored webapp file: only regular
    /// files inside the workspace, copied under `webapp_files/`. Returns
    /// the attachments JSON entry for the message row.
    fn marker_target_file(
        &self,
        user: &str,
        store: &mut store::Store,
        target: &str,
    ) -> std::result::Result<serde_json::Value, MarkerRefusal> {
        let target = target.trim();
        if target.contains("://") || target.starts_with("data:") || target.starts_with("file:") {
            return Err(MarkerRefusal::Refused("scheme"));
        }
        let workspace = std::fs::canonicalize(self.effective_workspace())
            .map_err(|_| MarkerRefusal::Refused("no_workspace"))?;
        // `join` anchors a relative target in the workspace and keeps an
        // absolute one; canonicalizing resolves `..` and symlinks.
        let path = match std::fs::canonicalize(workspace.join(target)) {
            Ok(path) => path,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(MarkerRefusal::Failed("not_found"));
            }
            Err(_) => return Err(MarkerRefusal::Failed("read_error")),
        };
        if !path.starts_with(&workspace) {
            return Err(MarkerRefusal::Refused("outside_workspace"));
        }
        let metadata = std::fs::metadata(&path).map_err(|_| MarkerRefusal::Failed("read_error"))?;
        if !metadata.is_file() {
            return Err(MarkerRefusal::Failed("not_a_file"));
        }
        if metadata.len() > self.max_upload_bytes {
            return Err(MarkerRefusal::Failed("too_large"));
        }
        let data = std::fs::read(&path).map_err(|_| MarkerRefusal::Failed("read_error"))?;
        let original_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        let mime = mime_guess::from_path(&path)
            .first_raw()
            .unwrap_or("application/octet-stream")
            .to_string();
        let (stored_path, safe, size) = write_workspace_file(&workspace, original_name, &data)
            .map_err(|_| MarkerRefusal::Failed("store_failed"))?;
        let path_str = stored_path
            .to_str()
            .ok_or(MarkerRefusal::Failed("store_failed"))?;
        let file_id = store
            .insert_file(user, path_str, &safe, &mime, size)
            .map_err(|_| MarkerRefusal::Failed("store_failed"))?;
        Ok(serde_json::json!({
            "file_id": file_id,
            "name": safe,
            "mime": mime,
        }))
    }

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

/// Daily retention sweep for a running listener: deletes expired messages
/// (and orphaned files) every [`RETENTION_INTERVAL_SECS`] until cancelled.
/// Uses its own store handle — rows written by other processes are picked up
/// because the sweep reads committed state. The window is re-read from the
/// store each interval, so a change through the API applies without a
/// restart.
fn spawn_retention_sweep(data_dir: PathBuf, alias: String, cancel: CancellationToken) {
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
            if let Err(err) = store.retain() {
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
    use tempfile::TempDir;

    use super::*;

    fn config(listen_addr: &str, public_url: &str) -> WebAppConfig {
        WebAppConfig {
            enabled: true,
            listen_addr: listen_addr.to_string(),
            public_url: public_url.to_string(),
            // derive(Default) yields 0 here; serde supplies 25 MiB in prod.
            max_upload_bytes: 26_214_400,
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
    fn plain_http_on_a_lan_address_needs_the_explicit_opt_in() {
        // The public URL is the proxy's https address; the hop behind it is
        // plain HTTP only because the operator said so.
        let mut cfg = config("10.0.0.5:8095", "https://example.net/nick/");
        assert!(
            WebAppChannel::new("test", &cfg, PathBuf::from("/tmp"), Arc::new(Vec::new))
                .validate()
                .is_err()
        );
        cfg.allow_plain_http = true;
        assert!(
            WebAppChannel::new("test", &cfg, PathBuf::from("/tmp"), Arc::new(Vec::new))
                .validate()
                .is_ok()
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
    fn public_url_may_carry_a_reverse_proxy_prefix() {
        // A proxy serving the app under /nick/ strips the prefix before it
        // reaches the listener; the PWA uses relative URLs throughout.
        let ch = channel("127.0.0.1:8095", "http://127.0.0.1:8095/nick/");
        assert!(ch.validate().is_ok());
    }

    #[test]
    fn missing_public_url_is_refused() {
        // `public_url` defaults to empty so a half-written block cannot stop
        // the whole config from loading; the channel itself refuses to start.
        let ch = channel("127.0.0.1:8095", "");
        let err = format!("{:#}", ch.validate().unwrap_err());
        assert!(err.contains("invalid public_url"), "{err}");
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

    /// Outbound markers become stored attachments; anything unresolvable is
    /// stripped from the text (design §6.6 step 2, §9).
    #[tokio::test]
    async fn send_stores_marker_files_and_strips_markers() {
        let data = TempDir::new().expect("data dir");
        let ws = TempDir::new().expect("workspace dir");
        std::fs::write(ws.path().join("photo.png"), b"png-bytes").expect("seed file");

        let ch = WebAppChannel::new(
            "test",
            &config("127.0.0.1:0", "http://127.0.0.1"),
            data.path().to_path_buf(),
            Arc::new(Vec::new),
        )
        .with_workspace_dir(ws.path().to_path_buf());

        let content = format!(
            "see [IMAGE:{}] plus [IMAGE:/etc/passwd] and [DOCUMENT:https://evil.example/x]",
            ws.path().join("photo.png").display()
        );
        ch.send(&SendMessage::new(content, "nick"))
            .await
            .expect("send");

        let store = store::Store::open(&store::Store::db_path(data.path(), "test")).expect("store");
        let events = store.sync_events("nick", 0, 10).expect("sync");
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert!(event.body.contains("plus"), "text kept: {}", event.body);
        assert!(!event.body.contains("[IMAGE"), "markers stripped");
        assert!(!event.body.contains("[DOCUMENT"), "scheme markers stripped");

        let entries: Vec<serde_json::Value> =
            serde_json::from_str(&event.attachments).expect("attachments json");
        assert_eq!(entries.len(), 1, "only the workspace file was attached");
        assert_eq!(entries[0]["name"], "photo.png");

        // The copy under webapp_files/ carries the original bytes.
        let copied: Vec<_> = std::fs::read_dir(ws.path().join("webapp_files"))
            .expect("webapp_files dir")
            .map(|entry| entry.expect("directory entry"))
            .collect();
        assert_eq!(copied.len(), 1);
        assert_eq!(std::fs::read(copied[0].path()).expect("read"), b"png-bytes");
    }

    /// `send()` stores the message and attempts Web Push against a fake push
    /// service (design §9): an accepted push keeps the subscription, a 410
    /// removes it.
    #[tokio::test]
    async fn send_attempts_push_to_a_fake_push_service() {
        use axum::extract::State;
        use axum::routing::post;
        use ring::signature::KeyPair;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // A valid P-256 subscription key, so payload encryption succeeds.
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .expect("keygen");
        let keypair = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            doc.as_ref(),
            &rng,
        )
        .expect("parse");
        let ua_public: [u8; 65] = keypair.public_key().as_ref().try_into().expect("65 bytes");

        #[derive(Clone)]
        struct Capture {
            received: Arc<AtomicUsize>,
            encoding: Arc<std::sync::Mutex<String>>,
            gone: Arc<AtomicBool>,
        }

        async fn handler(
            State(capture): State<Capture>,
            headers: axum::http::HeaderMap,
        ) -> (axum::http::StatusCode, &'static str) {
            capture.received.fetch_add(1, Ordering::SeqCst);
            if let Some(value) = headers
                .get("content-encoding")
                .and_then(|v| v.to_str().ok())
            {
                *capture.encoding.lock().expect("encoding lock") = value.to_string();
            }
            if capture.gone.load(Ordering::SeqCst) {
                return (axum::http::StatusCode::GONE, "gone");
            }
            (axum::http::StatusCode::OK, "ok")
        }

        let capture = Capture {
            received: Arc::new(AtomicUsize::new(0)),
            encoding: Arc::new(std::sync::Mutex::new(String::new())),
            gone: Arc::new(AtomicBool::new(false)),
        };
        let app = axum::Router::new()
            .route("/push", post(handler))
            .with_state(capture.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        zeroclaw_spawn::spawn!(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    task_cancel.cancelled().await;
                })
                .await
                .ok();
        });

        let data = TempDir::new().expect("data dir");
        let store = store::Store::open(&store::Store::db_path(data.path(), "test")).expect("store");
        let device_id = store
            .create_device("nick", "test device", &[0u8; 32])
            .expect("device");
        store
            .replace_push_subscription(
                &device_id,
                &format!("http://{addr}/push"),
                &ua_public,
                &[9u8; 16],
            )
            .expect("subscription");

        let ch = WebAppChannel::new(
            "test",
            &config("127.0.0.1:0", "http://127.0.0.1"),
            data.path().to_path_buf(),
            Arc::new(Vec::new),
        );
        ch.send(&SendMessage::new("hello", "nick"))
            .await
            .expect("send");

        assert_eq!(
            capture.received.load(Ordering::SeqCst),
            1,
            "push attempted once"
        );
        assert_eq!(
            *capture.encoding.lock().expect("encoding lock"),
            "aes128gcm"
        );
        assert_eq!(
            store
                .push_subscriptions_for_user("nick")
                .expect("subs")
                .len(),
            1,
            "accepted push keeps the subscription"
        );

        // 410 Gone: the subscription is removed.
        capture.gone.store(true, Ordering::SeqCst);
        ch.send(&SendMessage::new("again", "nick"))
            .await
            .expect("send again");
        assert_eq!(capture.received.load(Ordering::SeqCst), 2);
        assert!(
            store
                .push_subscriptions_for_user("nick")
                .expect("subs")
                .is_empty(),
            "gone subscription deleted"
        );

        drop(cancel);
    }
}
