# Web App

The Web App channel runs its own small HTTPS server inside the ZeroClaw daemon
and serves an installable chat app (PWA) plus a JSON API on its own port.
Messages travel directly between your phone and the ZeroClaw host over TLS;
no third-party server stores them. When the app is closed, you get a Web Push
notification through the browser push service; by default the notification
carries no message text, only "New message", and the app fetches the text from
your host when you open it.

Use this channel when you want a private, self-hosted chat replacement that
does not depend on a messaging platform. It is completely separate from the
ZeroClaw gateway/dashboard: no admin functions are reachable through it.

## Who can talk to the agent

{{#peer-group webapp}}

A user is a handle matching `^[a-z0-9][a-z0-9_-]{0,31}$` (for example `alex`).
Handles are granted through `peer_groups`, like every other channel; removing
someone from the group blocks their new requests. An open stream can finish
its current batch of events before it checks access again.

## Prerequisites

- A ZeroClaw build with the `channel-webapp` feature enabled.
- For any address that is not loopback: a TLS certificate and key (for example
  Let's Encrypt via DNS-01), readable by the ZeroClaw user. Plain HTTP is
  allowed only on a loopback `listen_addr`, such as when a reverse proxy runs
  on the same host.
- Reachability: the phone must be able to reach the app, either directly at
  `listen_addr` (for example over WireGuard) or through a reverse proxy (see
  [Behind a reverse proxy](#behind-a-reverse-proxy)).

Certificates are reloaded automatically when their files change on disk, so
renewals copied to the host take effect without a restart.

## Configure the channel

{{#config-fields channels.webapp}}

{{#config-where channels webapp}}

Bind the channel to an agent via that agent's `channels` list, using the
composite key `webapp.<alias>` (for example `webapp.home`).

```toml
[channels.webapp.home]
enabled = true
listen_addr = "10.100.10.20:8095"
public_url = "https://chat.example.net:8095"
tls_cert_path = "/home/zeroclaw/.zeroclaw/tls/fullchain.pem"
tls_key_path = "/home/zeroclaw/.zeroclaw/tls/privkey.pem"

[peer_groups.webapp_home]
channel = "webapp.home"
external_peers = ["nick"]
```

## Behind a reverse proxy

The app uses only relative URLs, so a reverse proxy can serve it under a path
prefix, with `public_url` set to the full prefixed URL (for example
`https://example.net/nick/`). The proxy must strip the prefix before passing
requests on, and must not buffer the live-update stream. The channel sends
`X-Accel-Buffering: no` on that stream for nginx; other proxies need their
equivalent setting.

Keep the hop from the proxy to the channel on TLS: give the channel a
self-signed certificate and tell the proxy to trust exactly that certificate.
For example, on the ZeroClaw host:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -days 3650 -subj /CN=zeroclaw-webapp -addext subjectAltName=DNS:zeroclaw-webapp \
  -keyout privkey.pem -out fullchain.pem
```

Then copy `fullchain.pem` to the proxy, and in nginx:

```nginx
location /nick/ {
    proxy_pass https://10.100.10.20:8095/;   # trailing slash strips /nick/
    proxy_ssl_trusted_certificate /etc/nginx/zeroclaw-webapp-nick.pem;
    proxy_ssl_verify on;
    proxy_ssl_name zeroclaw-webapp;
    proxy_ssl_server_name on;
    proxy_http_version 1.1;
    proxy_read_timeout 1h;      # the live-update stream stays open
    client_max_body_size 25m;   # match max_upload_bytes
}
```

If the proxy reaches the ZeroClaw host over a network you trust, you can
skip TLS on that hop instead: leave the TLS paths unset, set
`allow_plain_http = true`, and use `proxy_pass http://...`. Messages and
device tokens then cross that network unencrypted, and a copied token works
through the proxy until the device is revoked.

nginx redirects `/nick` to `/nick/` itself. The app must be opened with the
trailing slash so its relative URLs resolve under the prefix.

Behind a proxy, every client appears to come from the proxy's address, so the
pairing rate limit (10 failed attempts per 10 minutes) applies to all clients
together rather than per client.

## Pair a device

Pairing uses one-time codes; there are no accounts or passwords.

```sh
zeroclaw channel webapp-pair --alias home --user nick
```

The command prints a link like `https://chat.example.net:8095/#pair=<CODE>`
plus the code itself, valid for 15 minutes and single use. Open the link on
the phone, give the device a name, and you are in. The code rides in the URL
fragment, so it never reaches server logs.

Manage devices with:

```sh
zeroclaw channel webapp-devices --alias home
zeroclaw channel webapp-devices --alias home --revoke <device_id>
```

## Notifications

- **Android (Chrome):** tap "Enable notifications" in the app menu; Chrome
  asks for permission and subscribes.
- **iOS (Safari, 16.4+):** Web Push only works once the app is installed to
  the Home Screen. Share → "Add to Home Screen", open it from there, then tap
  "Enable notifications".

Notifications go through the browser vendor's push service (Apple/Google/
Mozilla) but are end-to-end encrypted to your browser, and by default carry
no message text. Set `notification_preview = true` if you want the first 120
characters of a reply in the notification instead.

## Files and voice notes

The app can attach files and record voice notes. Uploads are saved in the
agent's workspace under `webapp_files/`, limited by `max_upload_bytes`.

- Voice notes and audio files are transcribed when `[media_pipeline]` and
  transcription are set up.
- Photos go to the vision model when `[multimodal]` names one.
- Anything else, such as a PDF, reaches the agent as a
  `[Document: name] <path>` line, so it can open the file with its file tools.

### Driving mode

The menu's driving mode suits hands-busy use: replies are spoken aloud and
kept terse, the talk button grows to a quarter of the screen, and recording
stops after a few seconds of silence. It needs a browser with the Web Speech
API; where speech recognition is unavailable, recording falls back to the
tap-to-talk recorder.

A reverse proxy needs its own upload limit raised to match: nginx's default
`client_max_body_size` is 1 MB.

## Privacy notes

- Messages travel over TLS between phone and host. Without a reverse proxy
  the host is the only party that sees them; with one, the proxy terminates
  TLS and sees them too, so run it somewhere you control.
- Push subscriptions are stored per device; revoking a device deletes its
  subscription.
- Message history lives in a SQLite file under the data directory
  (`channels/webapp/<alias>.db`). Each message is kept for a retention
  window (default 24 hours; 1 hour to 7 days, adjustable in the app menu)
  that starts when the message is first delivered to any device; messages
  no device has received yet are kept. Uploaded files are deleted with the
  messages that reference them.

## Not yet supported

- Agents cannot schedule cron announcements to web chat: the cron tool
  schema still rejects `webapp` as a delivery target until an ADR-016
  exception moves it. Schedule elsewhere for now.
