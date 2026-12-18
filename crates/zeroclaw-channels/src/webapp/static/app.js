// Chat PWA — plain vanilla JS, no dependencies, no build step.
//
// States: not-paired (pairing form) and chat (message list + composer).
// All user-facing text lives in STRINGS below so the app can be localised
// later. Message bodies are only ever inserted via textContent.
//
// Every URL is relative ("api/me", not "/api/me"), so the app works both at
// the root of its own host and under a reverse-proxy prefix such as /nick/.

(() => {
// Everything lives inside this function: a top-level `function postMessage`
// replaced window.postMessage, which browser extensions call.
"use strict";

const STRINGS = {
  appTitle: "Chat",
  pairHeading: "Pair this device",
  pairSub: "Run `zeroclaw channel webapp-pair` on the host to get a code.",
  codeLabel: "Pairing code",
  nameLabel: "Device name",
  pairButton: "Pair",
  pairingFailed: "That code is not valid (expired, used, or wrong).",
  rateLimited: "Too many attempts. Wait a few minutes and try again.",
  unexpectedError: "Something went wrong. Try again.",
  sendButton: "Send",
  messagePlaceholder: "Message",
  signOut: "Sign out this device",
  retry: "Retry",
  sending: "Sending…",
  tooLong: "Message is longer than the server allows. Shorten it and try again.",
  enableNotifications: "Enable notifications",
  notificationsBlocked: "Notifications are blocked. Enable them in the browser settings for this site.",
  addToHomeFirst: "Add to Home Screen first, then open the app again.",
  notificationFailed: "Could not enable notifications.",
  notificationsEnabled: "Notifications are on for this device.",
  statusHeading: "Status",
  statusSignedIn: "Signed in as",
  statusNotifications: "Notifications",
  statusLive: "Live updates",
  notifOn: "on",
  notifOff: "off",
  notifBlocked: "blocked in browser settings",
  notifUnsupported: "not supported here",
  liveConnected: "connected",
  liveReconnecting: "reconnecting…",
  liveStopped: "stopped",
  attach: "Attach files",
  recordVoice: "Record a voice message",
  stopRecording: "Stop recording",
  recordFailed: "Could not record. Check microphone access.",
  recordBusy: "Microphone is in use by another app or session. Close other recordings and retry.",
  recordInsecure: "Microphone needs a secure page. Open the https address of this chat and try again.",
  recordDenied: "Microphone access is blocked for this site. Allow microphone in the site settings (lock or tune icon in the address bar), then try again.",
  recordNoMic: "No microphone was found on this device.",
  recordPolicy: "This site server policy forbids the microphone (Permissions-Policy microphone=()). Allow microphone=(self) on the reverse proxy, then retry.",
  speakButton: "Speak this message",
  speakToggle: "Speak replies",
  stopSpeech: "Stop speaking",
  silenceLabel: "Stop recording after silence",
  drivingToggle: "Driving mode",
  driveTalk: "Tap to talk",
  driveListening: "Listening…",
  driveFallbackHint: "Speak, then tap again or stay quiet to send.",
  uploadFailed: "Upload failed. Try again.",
  uploadTooLarge: "That file is larger than the server allows.",
  messageTooLong: "Message is too long (16,000 characters max).",
  invalidRequest: "The server did not accept that message.",
  badFileId: "One of the attachments is no longer available.",
  serverUnavailable: "The server is not accepting messages right now. Try again shortly.",
  attachment: "Attachment",
  fileUnavailable: "File unavailable",
  retentionLabel: "Keep messages for",
  retentionPresets: ["1 hour", "6 hours", "24 hours", "3 days", "7 days"],
  retentionHoursUnit: "hours",
  clearHistory: "Clear history",
  clearHistoryConfirm: "Tap again to confirm",
  enableNotifications: "Enable notifications",
  notificationsBlocked: "Notifications are blocked. Enable them in the browser settings for this site.",
  addToHomeFirst: "Add to Home Screen first, then open the app again.",
  notificationFailed: "Could not enable notifications.",
  notificationsEnabled: "Notifications are on for this device.",
  statusNotifications: "Notifications",
  notifOn: "on",
  notifOff: "off",
  notifBlocked: "blocked in browser settings",
  notifUnsupported: "not supported here",
};

// Two instances mounted under different paths on one origin must not share
// a saved session, so the keys carry the mount path.
const NS = location.pathname.split("/").filter(Boolean).join(".") || "root";

// The server is the single source for the app title (`notification_title`
// config): boot fetches it from api/me and applies it to the tab title and
// header. STRINGS.appTitle is only the pre-fetch fallback.
let appTitle = null;
let titleEl = null;

function applyTitle(t) {
  if (!t) return;
  appTitle = t;
  document.title = t;
  if (titleEl) titleEl.textContent = t;
}

const KEYS = {
  token: `webapp.${NS}.token`,
  user: `webapp.${NS}.user`,
  deviceId: `webapp.${NS}.deviceId`,
  clearedAt: `webapp.${NS}.cleared_at`,
};

// ── session state ────────────────────────────────────────────────

let token = localStorage.getItem(KEYS.token);
let user = localStorage.getItem(KEYS.user);
let deviceId = localStorage.getItem(KEYS.deviceId);
/** Local-hide watermark (ms): messages with created_at <= this are hidden
 * on this device only. Survives reloads and sign-out; a fresh pairing
 * (new device id) starts clean. Null when nothing was cleared. */
let clearedAt = (() => {
  const stored = Number(localStorage.getItem(KEYS.clearedAt));
  return Number.isFinite(stored) && stored > 0 ? stored : null;
})();
let retentionHoursCache = null; // last window the server confirmed, across menu opens

function saveSession(data) {
  // A pairing that brings a different device id is a fresh pairing: start
  // clean. Sign-out alone keeps the watermark — it is a per-device history
  // preference, not session state.
  if (data.device_id !== deviceId) {
    clearedAt = null;
    localStorage.removeItem(KEYS.clearedAt);
  }
  token = data.token;
  user = data.user;
  deviceId = data.device_id;
  localStorage.setItem(KEYS.token, token);
  localStorage.setItem(KEYS.user, user);
  localStorage.setItem(KEYS.deviceId, deviceId);
}

function clearSession() {
  token = null;
  user = null;
  deviceId = null;
  localStorage.removeItem(KEYS.token);
  localStorage.removeItem(KEYS.user);
  localStorage.removeItem(KEYS.deviceId);
}

// ── API helper ───────────────────────────────────────────────────

async function api(path, options = {}) {
  const gen = sessionGeneration;
  const init = { method: options.method || "GET", headers: {} };
  if (token) init.headers["Authorization"] = "Bearer " + token;
  Object.assign(init.headers, options.headers || {});
  if (options.rawBody !== undefined) {
    // Uploads send the file bytes as-is; the caller sets Content-Type.
    init.body = options.rawBody;
  } else if (options.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(options.body);
  }
  const res = await fetch(path, init);
  if (res.status === 401) {
    // Token revoked or user removed from the allowlist: back to pairing.
    // A late 401 from an old session must not tear down a new one.
    if (gen === sessionGeneration) {
      clearSession();
      stopStream();
      cancelBlobRetries();
      renderPairing();
    }
    throw new Error("unauthorized");
  }
  return res;
}

// ── server error keys ────────────────────────────────────────────

// Failed responses carry {"error": "<key>"} (see http.rs). Keys the app
// understands map to specific STRINGS copy; unknown keys and unreadable
// bodies yield null so callers keep their generic fallback.
const ERROR_KEY_STRINGS = {
  too_large: "uploadTooLarge",
  message_too_long: "messageTooLong",
  invalid_request: "invalidRequest",
  bad_file_id: "badFileId",
  unavailable: "serverUnavailable",
};

/** Parse a failed response's JSON error body and return the STRINGS entry
 * for its key, or null when the body cannot be read or the key is unknown. */
async function serverErrorText(res) {
  let data = null;
  try {
    data = await res.json();
  } catch {
    return null;
  }
  const key = data && typeof data.error === "string" ? data.error : null;
  if (!key || !Object.hasOwn(ERROR_KEY_STRINGS, key)) return null;
  return STRINGS[ERROR_KEY_STRINGS[key]];
}

// ── DOM helpers ──────────────────────────────────────────────────

const app = document.getElementById("app");

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// ── pairing state ────────────────────────────────────────────────

function renderPairing() {
  app.replaceChildren();
  const wrap = el("div", "pair-wrap");
  const card = el("div", "pair-card");
  card.append(el("h1", null, STRINGS.pairHeading));
  card.append(el("p", "sub", STRINGS.pairSub));

  // A link like https://host/#pair=CODE prefills the code and never
  // reaches server logs (fragments stay client-side).
  let prefilled = "";
  if (location.hash.startsWith("#pair=")) {
    prefilled = decodeURIComponent(location.hash.slice(6)).trim().toUpperCase();
    history.replaceState(null, "", location.pathname + location.search);
  }

  const codeLabel = el("label", null, STRINGS.codeLabel);
  const codeInput = el("input", "code");
  codeInput.type = "text";
  codeInput.autocapitalize = "characters";
  codeInput.autocomplete = "one-time-code";
  codeInput.value = prefilled;
  codeLabel.append(codeInput);

  const nameLabel = el("label", null, STRINGS.nameLabel);
  const nameInput = el("input");
  nameInput.type = "text";
  nameInput.maxLength = 64;
  nameInput.value = (navigator.userAgent || "").slice(0, 64);
  nameLabel.append(nameInput);

  const button = el("button", "primary", STRINGS.pairButton);
  const error = el("div", "error");

  async function submit() {
    const code = codeInput.value.trim().toUpperCase();
    if (!code) return;
    button.disabled = true;
    error.textContent = "";
    try {
      const res = await fetch("api/pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: code, device_name: nameInput.value.trim() }),
      });
      if (res.ok) {
        saveSession(await res.json());
        startChat();
        return;
      }
      error.textContent =
        res.status === 429 ? STRINGS.rateLimited : STRINGS.pairingFailed;
    } catch {
      error.textContent = STRINGS.unexpectedError;
    } finally {
      button.disabled = false;
    }
  }

  button.addEventListener("click", submit);
  codeInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") submit();
  });

  card.append(codeLabel, nameLabel, button, error);
  wrap.append(card);
  app.append(wrap);
  codeInput.focus();
}

// ── chat state ───────────────────────────────────────────────────

/** message id -> {id, direction, body, reaction, created_at, ...} */
const messages = new Map();
/** message id -> the rendered row for that message, kept in step with
 * `messages` so a render only touches what changed. Cleared wherever
 * `messages` is cleared. */
const messageRows = new Map();
/** "sep-<local YYYY-MM-DD>" -> the rendered day-separator row for that
 * local day, kept in step with `messageRows` so renders create and drop
 * separators alongside message rows. Cleared wherever `messageRows` is
 * cleared. */
const daySepRows = new Map();
let latestSeq = 0;
let streamController = null;
let streamBackoffMs = 1000;
let streamStopped = true;
/** Bumped by every start/stop, so a loop left over from before a restart
 * notices and exits instead of running alongside the new one. */
let streamGeneration = 0;
/** Server-authoritative send limit from api/me; 0 until known. */
let maxTextChars = 0;

async function refreshLimit() {
  try {
    const res = await api("api/me");
    if (!res.ok) return;
    const data = await res.json();
    if (typeof data.max_text_chars === "number") maxTextChars = data.max_text_chars;
  } catch {
    // Unknown limit: the server check still applies.
  }
}
/** Bumped on sign-out and on every chat render, so work started by an
 * older session notices it is stale and exits instead of touching the
 * new session's list or token. */
let sessionGeneration = 0;
/** Set when the user sends: their own message should pull the view down
 * even if they were reading history. */
let stickToBottom = false;
/** When the stream last received anything (data or a ping). */
let streamLastActivity = 0;
/** "connected" | "reconnecting" | "stopped", shown in the menu. */
let streamState = "stopped";

/** The server pings every 25 s. A connection silent for longer than this is
 * presumed dead (common after a phone sleeps) and is reopened. */
const STREAM_SILENCE_MS = 60000;

function formatTime(ms) {
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

/** Local calendar-day key (YYYY-MM-DD) of a timestamp; rows on different
 * keys are separated by a day-separator row. */
function dayKey(ms) {
  const d = new Date(ms);
  const p = (n) => String(n).padStart(2, "0");
  return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate());
}

/** Separator label, e.g. "Tuesday, Dec 9, 2025". Locale formatting, so no
 * STRINGS entry is needed. */
function formatDay(ms) {
  return new Date(ms).toLocaleDateString([], { weekday: "long", year: "numeric", month: "short", day: "numeric" });
}

function applyEvent(event) {
  const m = event.message;
  if (!m || typeof m.id !== "number") return;
  const existing = messages.get(m.id);
  if (existing) {
    // Events for one message may repeat; the latest state wins.
    existing.body = m.body;
    existing.reaction = m.reaction;
    existing.direction = m.direction;
    if (Array.isArray(m.attachments)) existing.attachments = m.attachments;
  } else {
    messages.set(m.id, {
      id: m.id,
      direction: m.direction,
      body: m.body,
      reaction: m.reaction,
      created_at: m.created_at,
      attachments: Array.isArray(m.attachments) ? m.attachments : [],
    });
  }
  if (typeof event.seq === "number" && event.seq > latestSeq) latestSeq = event.seq;
}

// ── attachments ──────────────────────────────────────────────────

/** file_id -> Promise<blob URL>; repeated renders reuse one fetch. */
const blobUrls = new Map();

/** file_id -> pending retry timer; at most one automatic retry per id. */
const blobRetries = new Map();

/** file_id -> {name, mime} recorded at upload time, for optimistic rows. */
const uploadedFiles = new Map();

function uploadedFileMeta(fileId) {
  const meta = uploadedFiles.get(fileId);
  return {
    file_id: fileId,
    name: meta ? meta.name : STRINGS.attachment,
    mime: meta ? meta.mime : "",
  };
}

function fetchBlobUrl(fileId) {
  return api("api/files/" + encodeURIComponent(fileId))
    .then((res) => {
      if (!res.ok) throw new Error("file fetch failed");
      return res.blob();
    })
    .then((blob) => URL.createObjectURL(blob));
}

/** A transient failure (phone slept mid-fetch, Wi-Fi blip, retention
 * delete) must not poison the cache: give one delayed second chance so
 * recovery needs no reload. At most one pending timer per file id; a
 * failed retry stays evicted and is not rescheduled — later renders
 * retry naturally through blobUrlFor. */
function scheduleBlobRetry(fileId) {
  if (!token) return;
  if (blobRetries.has(fileId)) return;
  blobRetries.set(fileId, setTimeout(() => {
    blobRetries.delete(fileId);
    if (!token) return;
    // A render may have started a fresh fetch meanwhile; that promise
    // owns its own outcome.
    if (blobUrls.has(fileId)) return;
    fetchBlobUrl(fileId)
      .then((url) => {
        blobUrls.set(fileId, Promise.resolve(url));
        refreshAttachmentRows(fileId);
      })
      .catch(() => {});
  }, 5000));
}

function cancelBlobRetries() {
  for (const timer of blobRetries.values()) clearTimeout(timer);
  blobRetries.clear();
}

function blobUrlFor(fileId) {
  let pending = blobUrls.get(fileId);
  if (!pending) {
    pending = fetchBlobUrl(fileId).catch((err) => {
      // Evict before propagating so a later render refetches instead of
      // serving the failure forever, and queue one delayed retry.
      if (blobUrls.get(fileId) === pending) blobUrls.delete(fileId);
      scheduleBlobRetry(fileId);
      throw err;
    });
    blobUrls.set(fileId, pending);
  }
  return pending;
}

/** Force-redraw the attachment area of every rendered row showing this
 * file id. Bypasses the signature check on purpose: the message data did
 * not change, only the cached fetch result. */
function refreshAttachmentRows(fileId) {
  for (const m of messages.values()) {
    const atts = Array.isArray(m.attachments) ? m.attachments : [];
    if (!atts.some((a) => a.file_id === fileId)) continue;
    const e = messageRows.get(m.id);
    if (!e) continue;
    e.atts = redrawAttachments(e, atts);
    e.last.attKey = attachSignature(atts);
  }
}

/** One attachment: images inline, audio/video with controls, anything
 * else as a download link. All via blob: URLs fetched with the auth
 * header. */
function attachmentNode(att) {
  const wrap = el("div", "attachment");
  const mime = String(att.mime || "").split(";")[0].trim().toLowerCase();
  const name = att.name || STRINGS.attachment;
  let node;
  if (mime.startsWith("image/")) {
    node = el("img");
    node.alt = name;
  } else if (mime.startsWith("audio/")) {
    node = el("audio");
    node.controls = true;
  } else if (mime.startsWith("video/")) {
    node = el("video");
    node.controls = true;
    node.playsInline = true;
  } else {
    node = el("a", "download-link", name);
  }
  blobUrlFor(att.file_id)
    .then((url) => {
      if (node.tagName === "A") {
        node.href = url;
        node.download = name;
      } else {
        node.src = url;
      }
    })
    .catch(() => {
      wrap.replaceChildren(el("div", "meta", STRINGS.fileUnavailable));
    });
  wrap.append(node);
  return wrap;
}

function retryButton(m, list) {
  const retry = el("button", "retry-btn", STRINGS.retry);
  retry.addEventListener("click", () => {
    // Retry reuses the same client_msg_id: the server dedupes on it.
    const body = m.body;
    const fileIds = m.fileIds || [];
    const createdAt = m.created_at;
    messages.delete(m.id);
    void sendChatMessage(body, fileIds, m.clientMsgId, list, createdAt);
  });
  return retry;
}

/** True when a message belongs in the rendered list: everything created at
 * or before this device's clear watermark stays hidden. Edge rule (by
 * design): a message created before the clear but first delivered after it
 * (the device was offline) is hidden too — the clear hides "everything
 * older than the clear moment", however late it arrives. The server rows
 * are untouched; this is a local hide only. */
function isVisible(m) {
  return (
    clearedAt === null ||
    !(typeof m.created_at === "number" && m.created_at <= clearedAt)
  );
}

/** Server messages in id order (ids grow with time across both directions),
 * then messages not yet accepted by the server, in the order typed. The
 * local-hide watermark is applied here, before ordering, so the day
 * separators and the stick-to-bottom logic in renderMessages see exactly
 * the visible set. */
function orderedMessages() {
  const all = Array.from(messages.values()).filter(isVisible);
  const sent = all.filter((m) => typeof m.id === "number").sort((a, b) => a.id - b.id);
  const unsent = all.filter((m) => typeof m.id !== "number");
  return sent.concat(unsent);
}

/** Hide everything created at or before now, on this device only: write
 * the watermark, drop the already-loaded hidden rows from memory, and
 * re-render. Nothing is deleted server-side; the rows stay until the
 * server's retention prunes them. */
function clearLocalHistory(list) {
  clearedAt = Date.now();
  localStorage.setItem(KEYS.clearedAt, String(clearedAt));
  for (const [id, m] of Array.from(messages.entries())) {
    if (!isVisible(m)) messages.delete(id);
  }
  renderMessages(list);
}

// ── message formatting ───────────────────────────────────────────
// A small Markdown subset rendered into DOM nodes, never into HTML
// strings: text lands via textContent and hrefs via the property setter
// behind an allowlist, so a hostile body cannot inject markup.

const LINK_SCHEME = /^(https?:|mailto:)/i;
const INLINE_LINK = /^\[([^\]]*)\]\(([^)\s]+)\)/;
const BULLET = /^[-*]\s+(.*)$/;
const NUMBERED = /^\d+\.\s+(.*)$/;

/** Append `text` to `parent`, turning **bold**, *italic*, `code` and
 * [label](url) into elements. Everything else, stray HTML tags
 * included, stays literal. */
function appendInline(parent, text) {
  let buf = "";
  let i = 0;
  const flush = () => {
    if (buf) parent.append(buf);
    buf = "";
  };
  while (i < text.length) {
    const rest = text.slice(i);
    let end;
    if (rest.startsWith("**")) {
      end = text.indexOf("**", i + 2);
      if (end > i + 2) {
        flush();
        parent.append(el("strong", null, text.slice(i + 2, end)));
        i = end + 2;
        continue;
      }
    } else if (rest.startsWith("`")) {
      end = text.indexOf("`", i + 1);
      if (end > i) {
        flush();
        parent.append(el("code", null, text.slice(i + 1, end)));
        i = end + 1;
        continue;
      }
    } else if (rest.startsWith("*")) {
      end = text.indexOf("*", i + 1);
      if (end > i + 1) {
        flush();
        parent.append(el("em", null, text.slice(i + 1, end)));
        i = end + 1;
        continue;
      }
    } else if (rest.startsWith("[")) {
      const m = INLINE_LINK.exec(rest);
      if (m && LINK_SCHEME.test(m[2])) {
        flush();
        const a = el("a", null, m[1]);
        a.href = m[2];
        parent.append(a);
        i += m[0].length;
        continue;
      }
    }
    buf += text[i];
    i += 1;
  }
  flush();
}

/** Fill `bubble` with one message body: fenced code blocks and lists
 * become elements; other lines keep their newlines (the bubble is
 * pre-wrap) and pass through appendInline. */
function appendFormatted(bubble, body) {
  let para = [];
  let list = null;
  let fence = null;
  const flushPara = () => {
    if (!para.length) return;
    const span = el("span");
    appendInline(span, para.join("\n"));
    bubble.append(span);
    para = [];
  };
  const flushList = () => {
    if (!list) return;
    const wrap = el(list.tag);
    for (const item of list.items) {
      const li = el("li");
      appendInline(li, item);
      wrap.append(li);
    }
    bubble.append(wrap);
    list = null;
  };
  const flushFence = () => {
    if (fence === null) return;
    const pre = el("pre");
    pre.append(el("code", null, fence.join("\n")));
    bubble.append(pre);
    fence = null;
  };
  for (const line of String(body ?? "").split("\n")) {
    const trimmed = line.trim();
    if (fence !== null) {
      if (trimmed.startsWith("```")) flushFence();
      else fence.push(line);
      continue;
    }
    if (trimmed.startsWith("```")) {
      flushPara();
      flushList();
      fence = [];
      continue;
    }
    const bullet = BULLET.exec(line);
    const numbered = NUMBERED.exec(line);
    if (bullet || numbered) {
      flushPara();
      const tag = bullet ? "ul" : "ol";
      if (!list || list.tag !== tag) {
        flushList();
        list = { tag, items: [] };
      }
      list.items.push((bullet || numbered)[1]);
      continue;
    }
    flushList();
    para.push(line);
  }
  flushFence();
  flushList();
  flushPara();
}

// ── incremental message rendering ────────────────────────────────
// Rows live in `messageRows`, keyed by message id; day separators live in
// `daySepRows`, keyed by local date. A render creates rows for new
// messages, updates only the parts of an existing row whose state
// changed, and removes rows for dropped messages. Rebuilding everything on
// every SSE frame would stop audio mid-clip, refetch images and yank the
// scroll to the bottom.

/** Stable key for a message's attachment set; a change means the
 * attachment nodes must be rebuilt. */
function attachSignature(atts) {
  let sig = "";
  for (const a of atts) {
    sig += (a.file_id ?? "") + "\u0000" + (a.name ?? "") + "\u0000" + (a.mime ?? "") + "\u0001";
  }
  return sig;
}

/** True when the reader sits at (or within ~40px of) the bottom, i.e. wants
 * to follow new messages. Measured before a render mutates the list. */
function isNearBottom(list) {
  return list.scrollHeight - list.scrollTop - list.clientHeight <= 40;
}

/** Empty row skeleton; `syncMessage` fills it and updates the parts later. */
function createMessageRow() {
  const row = el("div", "msg");
  const bubble = el("div", "bubble");
  row.append(bubble);
  return { row, bubble, atts: [], last: null };
}

/** Separator row marking the start of a local calendar day. The label is
 * derived from the day key, which never changes for a given row. */
function createSepRow(label) {
  return { row: el("div", "day-sep", label) };
}

/** Redraw an existing row's body, keeping its attachment nodes. Body markup
 * sits before the attachments, so it is inserted ahead of the first one
 * (appended when there are none). */
function redrawBody(e, body) {
  const keep = new Set(e.atts);
  for (const child of Array.from(e.bubble.children)) {
    if (!keep.has(child)) child.remove();
  }
  const frag = document.createDocumentFragment();
  appendFormatted(frag, body);
  e.bubble.insertBefore(frag, e.atts[0] || null);
}

/** Redraw an existing row's attachment nodes; returns the new nodes so the
 * caller can store them on the entry. */
function redrawAttachments(e, atts) {
  for (const node of e.atts) node.remove();
  const nodes = [];
  for (const att of atts) {
    const node = attachmentNode(att);
    nodes.push(node);
    e.bubble.append(node);
  }
  return nodes;
}

/* ---- spoken replies (Web Speech API) ---- */
let driveMicStop = null;
function ttsAvailable() {
  return typeof window !== "undefined" && !!window.speechSynthesis &&
    typeof window.SpeechSynthesisUtterance === "function";
}

/** iOS-ish UAs: Safari infers the AVAudioSession category from API calls and
 * blesses speech synthesis only inside a real gesture. */
function iosLike() {
  return /iPad|iPhone|iPod/.test(navigator.userAgent) ||
    (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
}

let ttsBlessed = false;
/** Speak one silent utterance inside a tap so iOS lets later programmatic
 * speaks run; without it the first async speak of the page is denied. */
function ttsBless() {
  if (ttsBlessed || !ttsAvailable() || ttsSession) return;
  ttsBlessed = true;
  try {
    const u = new window.SpeechSynthesisUtterance(" ");
    u.volume = 0;
    window.speechSynthesis.speak(u);
  } catch { /* blessing is best-effort */ }
}
document.addEventListener("pointerdown", ttsBless, { capture: true });

/** Hint WebKit which audio session we want (iOS 17+); left alone otherwise. */
function setDriveAudioSession() {
  try {
    if (navigator.audioSession) {
      navigator.audioSession.type = drivingOn() ? "play-and-record" : "playback";
    }
  } catch { /* feature is best-effort */ }
}

/** Open and instantly release the mic in the tap that enabled driving mode:
 * permission lands and the session settles back to playback before any
 * auto-speak arrives, instead of clinging to play-and-record after recording. */
async function primeMicSession() {
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    for (const track of stream.getTracks()) track.stop();
  } catch { /* denied or busy: the recorder will ask again */ }
}

function drivingOn() {
  return localStorage.getItem("webapp.driving") === "on";
}

function ttsEnabled() {
  // Driving mode forces speech on regardless of the saved preference.
  return drivingOn() || localStorage.getItem("webapp.tts") === "on";
}

function applyDrivingClass() {
  document.body.classList.toggle("driving", drivingOn());
}

let wakeSentinel = null;
async function acquireWakeLock() {
  if (!navigator.wakeLock || wakeSentinel) return;
  try {
    wakeSentinel = await navigator.wakeLock.request("screen");
    wakeSentinel.addEventListener("release", () => {
      wakeSentinel = null;
    });
  } catch {
    wakeSentinel = null;
  }
}
function releaseWakeLock() {
  if (!wakeSentinel) return;
  const sentinel = wakeSentinel;
  wakeSentinel = null;
  void sentinel.release();
}
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && drivingOn()) void acquireWakeLock();
});

const ttsSpoken = new Set(); // message ids already queued for speech this session
const ttsQueue = [];
let ttsCurrentId = null;
let ttsBootstrapped = false;
const TTS_BACKOFF_CHARS = 20; // ≈ one second of speech before the pause point
let ttsSession = null; // {id, chunks, idx, sliceStart, absChar, paused, btn, stopBtn}

/** Prose of a rendered bubble, skipping fenced code blocks. */
function bubbleProse(bubble) {
  const clone = bubble.cloneNode(true);
  for (const node of Array.from(clone.querySelectorAll("pre"))) node.remove();
  return clone.textContent.replace(/\s+/g, " ").trim();
}

function ttsStopAll() {
  ttsQueue.length = 0;
  if (ttsSession) ttsStopSession();
  ttsCurrentId = null;
  if (ttsAvailable()) window.speechSynthesis.cancel();
  for (const btn of Array.from(document.querySelectorAll(".speak-btn"))) {
    btn.textContent = "\ud83d\udd0a";
  }
}

/** Split prose into sentence-sized chunks so pause can remember a place.
 * Sentence ends inside brackets or parentheses never split: a chunk always
 * keeps its bracket groups whole, so voices cannot stumble mid-group. */
function ttsSplit(text) {
  const chunks = [];
  let cur = "";
  let depth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    cur += ch;
    if (ch === "(" || ch === "[" || ch === "{") depth += 1;
    else if (ch === ")" || ch === "]" || ch === "}") depth = Math.max(0, depth - 1);
    else if (".!?".includes(ch) && depth === 0) {
      let j = i;
      while (j + 1 < text.length && ".!?".includes(text[j + 1])) {
        j += 1;
        cur += text[j];
      }
      const next = text[j + 1];
      if (next === undefined || /\s/.test(next)) {
        chunks.push(cur.trim());
        cur = "";
        i = j;
      }
    }
  }
  if (cur.trim()) chunks.push(cur.trim());
  return chunks.length ? chunks : [text];
}

function ttsSpeak(id, text, btn) {
  if (!ttsAvailable() || !text) return;
  window.speechSynthesis.cancel();
  ttsCurrentId = id;
  ttsSession = {
    id,
    chunks: ttsSplit(text),
    idx: 0,
    sliceStart: 0,
    absChar: 0,
    paused: false,
    btn,
    stopBtn: null,
  };
  if (btn) btn.textContent = "\u23f8";
  // iOS processes cancel() asynchronously; speaking in the same tick can
  // leave its queue stuck. Give it one beat on iOS-ish UAs.
  if (iosLike()) {
    const s = ttsSession;
    window.setTimeout(() => {
      if (ttsSession === s) ttsSpeakChunk();
    }, 120);
  } else {
    ttsSpeakChunk();
  }
}

function ttsSpeakChunk() {
  const s = ttsSession;
  if (!s) return;
  const piece = s.chunks[s.idx].slice(s.sliceStart);
  const utter = new window.SpeechSynthesisUtterance(piece);
  utter.onboundary = (event) => {
    if (typeof event.charIndex === "number") {
      s.absChar = s.sliceStart + event.charIndex;
    }
  };
  utter.onend = () => {
    if (!ttsSession || ttsSession !== s || s.paused) return;
    s.idx += 1;
    s.sliceStart = 0;
    s.absChar = 0;
    if (s.idx < s.chunks.length) {
      ttsSpeakChunk();
      return;
    }
    ttsEndSession();
  };
  window.speechSynthesis.speak(utter);
}

function ttsEndSession() {
  const s = ttsSession;
  ttsSession = null;
  ttsCurrentId = null;
  if (s && s.btn) s.btn.textContent = "\ud83d\udd0a";
  if (s && s.stopBtn) s.stopBtn.remove();
  ttsPump();
}

function ttsPauseSession() {
  const s = ttsSession;
  if (!s || s.paused) return;
  s.paused = true;
  window.speechSynthesis.cancel(); // the onend guard skips advancing
  if (s.btn) s.btn.textContent = "\u25b6";
}

function ttsResumeSession() {
  const s = ttsSession;
  if (!s || !s.paused) return;
  s.paused = false;
  // Land about a second before the pause point so nothing is missed.
  s.sliceStart = Math.max(0, s.absChar - TTS_BACKOFF_CHARS);
  if (s.btn) s.btn.textContent = "\u23f8";
  ttsSpeakChunk();
}

function ttsStopSession() {
  const s = ttsSession;
  if (!s) return;
  s.paused = false;
  window.speechSynthesis.cancel();
  ttsEndSession();
}

function ttsPump() {
  if (ttsCurrentId !== null) return;
  const id = ttsQueue.shift();
  if (id === undefined) return;
  const entry = messageRows.get(id);
  const before = ttsCurrentId;
  ttsSpeak(id, entry ? bubbleProse(entry.bubble) : "", null);
  if (ttsCurrentId === before) ttsPump(); // empty prose: move to the next
}

function speakButtonFor(e, m) {
  const active = ttsSession && ttsSession.id === m.id;
  const glyph = active ? (ttsSession.paused ? "\u25b6" : "\u23f8") : "\ud83d\udd0a";
  const btn = el("button", "meta speak-btn", glyph);
  btn.type = "button";
  btn.title = STRINGS.speakButton;
  btn.setAttribute("aria-label", STRINGS.speakButton);
  btn.addEventListener("click", () => {
    if (ttsSession && ttsSession.id === m.id) {
      if (ttsSession.paused) ttsResumeSession();
      else ttsPauseSession();
      return;
    }
    const text = bubbleProse(e.bubble);
    if (!text) return;
    ttsSpeak(m.id, text, btn);
    ensureStopBtn(e, m);
  });
  return btn;
}

/** A \u23f9 beside the speak button while a session runs, so stopping is one tap. */
function ensureStopBtn(e, m) {
  if (e.row.querySelector(".stop-btn")) return;
  const stop = el("button", "meta stop-btn", "\u23f9");
  stop.type = "button";
  stop.title = STRINGS.stopSpeech;
  stop.setAttribute("aria-label", STRINGS.stopSpeech);
  stop.addEventListener("click", () => {
    if (ttsSession && ttsSession.id === m.id) ttsStopSession();
  });
  e.row.append(stop);
  if (ttsSession && ttsSession.id === m.id) ttsSession.stopBtn = stop;
}

/** Queue newly completed assistant replies for speech. The first render
 * marks everything seen without queueing, so enabling mid-session never
 * reads the backlog aloud. */
function ttsMaybeSpeakNew(ordered) {
  if (!ttsAvailable() || !ttsEnabled()) return;
  if (!ttsBootstrapped) {
    ttsBootstrapped = true;
    for (const m of ordered) ttsSpoken.add(m.id);
    return;
  }
  for (const m of ordered) {
    if (m.direction === "in" || m.pending || m.failed || m.reaction) continue;
    if (typeof m.id !== "number" || ttsSpoken.has(m.id)) continue;
    ttsSpoken.add(m.id);
    ttsQueue.push(m.id);
  }
  ttsPump();
}

const SILENCE_RMS = 0.02;
const RECORD_MIN_MS = 800; // ignore the breath at the start of a take

function silenceTimeoutMs() {
  const secs = parseInt(localStorage.getItem("webapp.silence") || "3", 10);
  return (Number.isFinite(secs) ? secs : 3) * 1000;
}

/** Returns a cleanup fn; calls back into recorder.stop() once the mic stays
 * quiet past the configured timeout. Null when Web Audio is unavailable. */
function startSilenceWatch(recorder, stream) {
  const AC = window.AudioContext || window.webkitAudioContext;
  if (!AC) return null;
  let ctx;
  try {
    ctx = new AC();
    const source = ctx.createMediaStreamSource(stream);
    const analyser = ctx.createAnalyser();
    analyser.fftSize = 2048;
    source.connect(analyser);
    const buf = new Uint8Array(analyser.fftSize);
    const startedAt = Date.now();
    let quietSince = null;
    const timer = window.setInterval(() => {
      analyser.getByteTimeDomainData(buf);
      let sum = 0;
      for (let i = 0; i < buf.length; i += 1) {
        const v = (buf[i] - 128) / 128;
        sum += v * v;
      }
      const rms = Math.sqrt(sum / buf.length);
      const now = Date.now();
      if (now - startedAt < RECORD_MIN_MS) {
        quietSince = null;
        return;
      }
      if (rms < SILENCE_RMS) {
        if (quietSince === null) quietSince = now;
        else if (now - quietSince >= silenceTimeoutMs()) {
          cleanup();
          recorder.stop();
        }
      } else {
        quietSince = null;
      }
    }, 100);
    const cleanup = () => {
      window.clearInterval(timer);
      if (ctx.state !== "closed") void ctx.close();
    };
    if (ctx.state === "suspended") void ctx.resume();
    return cleanup;
  } catch {
    return null;
  }
}

/** Redraw the small tail under the bubble (time / "sending…", reaction,
 * retry button). These are cheap nodes, so rebuilding them together is
 * simpler than tracking each one. */
function redrawTail(e, m, list) {
  for (const child of Array.from(e.row.children)) {
    if (child !== e.bubble) child.remove();
  }
  if (m.pending) {
    e.row.append(el("div", "meta pending-mark", STRINGS.sending));
  } else {
    e.row.append(el("div", "meta", formatTime(m.created_at)));
    if (m.reaction) e.row.append(el("div", "reaction", m.reaction));
    if (m.failed) {
      if (m.failureReason) e.row.append(el("div", "meta", m.failureReason));
      e.row.append(retryButton(m, list));
    }
    if (ttsAvailable() && m.direction !== "in") {
      e.row.append(speakButtonFor(e, m));
    }
  }
}

/** Create-or-update one message's row. Only parts whose state changed are
 * touched, so an unrelated event never rebuilds a row's media. */
function syncMessage(e, m, list) {
  const direction = m.direction === "in" ? "in" : "out";
  const body = m.body ?? "";
  const atts = Array.isArray(m.attachments) ? m.attachments : [];
  const attKey = attachSignature(atts);
  const pending = !!m.pending;
  const failed = !!m.failed;
  const reaction = m.reaction || null;
  const createdAt = m.created_at;

  if (!e.last) {
    // First draw: build every part.
    e.row.className = "msg " + direction;
    appendFormatted(e.bubble, body);
    e.atts = redrawAttachments(e, atts);
    redrawTail(e, m, list);
    e.last = { direction, body, attKey, pending, failed, reaction, createdAt };
    return;
  }

  const last = e.last;
  if (last.direction !== direction) {
    e.row.className = "msg " + direction;
    last.direction = direction;
  }
  if (last.body !== body) {
    redrawBody(e, body);
    last.body = body;
  }
  if (last.attKey !== attKey) {
    e.atts = redrawAttachments(e, atts);
    last.attKey = attKey;
  }
  if (last.pending !== pending || last.failed !== failed ||
      last.reaction !== reaction || last.createdAt !== createdAt) {
    redrawTail(e, m, list);
    last.pending = pending;
    last.failed = failed;
    last.reaction = reaction;
    last.createdAt = createdAt;
  }
}

function renderMessages(list) {
  // Follow the conversation only when the reader is already at the bottom;
  // measured before any mutation so scrolling up is never interrupted.
  const stick = isNearBottom(list) || stickToBottom;

  const ordered = orderedMessages();

  // One day separator per run of same-local-day messages (including the
  // first row), keyed "sep-<YYYY-MM-DD>".
  const wantedSeps = new Set();
  let prevDay = null;
  for (const m of ordered) {
    const day = dayKey(m.created_at);
    if (day !== prevDay) wantedSeps.add("sep-" + day);
    prevDay = day;
  }

  // Remove rows whose message is gone.
  const wanted = new Set();
  for (const m of ordered) wanted.add(m.id);
  for (const key of Array.from(messageRows.keys())) {
    if (!wanted.has(key)) {
      messageRows.get(key).row.remove();
      messageRows.delete(key);
    }
  }
  for (const key of Array.from(daySepRows.keys())) {
    if (!wantedSeps.has(key)) {
      daySepRows.get(key).row.remove();
      daySepRows.delete(key);
    }
  }

  // Place rows in order, interleaving separators. The cursor walk with
  // insertBefore preserves the server-id order (unsent/pending last).
  let cursor = list.firstChild;
  const place = (node) => {
    if (cursor !== node) list.insertBefore(node, cursor);
    cursor = node.nextSibling;
  };
  prevDay = null;
  for (const m of ordered) {
    const day = dayKey(m.created_at);
    if (day !== prevDay) {
      const sepKey = "sep-" + day;
      let s = daySepRows.get(sepKey);
      if (!s) {
        s = createSepRow(formatDay(m.created_at));
        daySepRows.set(sepKey, s);
      }
      place(s.row);
    }
    prevDay = day;
    let e = messageRows.get(m.id);
    if (!e) {
      e = createMessageRow();
      messageRows.set(m.id, e);
    }
    syncMessage(e, m, list);
    place(e.row);
  }

  if (stick) list.scrollTop = list.scrollHeight;

  stickToBottom = false; // one-shot: a send pins the next frame only
  ttsMaybeSpeakNew(ordered);
}

async function syncAll(list, live) {
  // Page from the beginning until the server has nothing more.
  for (;;) {
    const res = await api("api/sync?after=" + latestSeq + "&limit=500");
    // A page that resolves after a sign-out belongs to the old peer: drop
    // it before it can write history or move the shared cursor.
    if (live && !live()) return;
    if (!res.ok) throw new Error("sync failed");
    const data = await res.json();
    // The session can also turn over while the body reads: check again
    // before any event touches the shared map or cursor.
    if (live && !live()) return;
    const events = data.events || [];
    for (const event of events) applyEvent(event);
    // Advance only through what was applied: `latest` is the user's highest
    // seq, and jumping to it would skip everything past the first page.
    if (events.length > 0 && events[events.length - 1].seq > latestSeq) {
      latestSeq = events[events.length - 1].seq;
    }
    if (events.length < 500) break;
  }
  renderMessages(list);
}

function stopStream() {
  streamStopped = true;
  streamGeneration++;
  streamState = "stopped";
  if (streamController) {
    streamController.abort();
    streamController = null;
  }
}

function startStream(list) {
  streamStopped = false;
  streamBackoffMs = 1000;
  const generation = ++streamGeneration;
  const current = () => !streamStopped && generation === streamGeneration;

  async function connect() {
    const gen = sessionGeneration;
    while (current()) {
      streamState = "reconnecting";
      streamController = new AbortController();
      try {
        const res = await fetch("api/stream?after=" + latestSeq, {
          headers: { Authorization: "Bearer " + token },
          signal: streamController.signal,
        });
        if (res.status === 401) {
          // A late 401 from an old session must not tear down a new one.
          if (gen === sessionGeneration) {
            clearSession();
            stopStream();
            cancelBlobRetries();
            renderPairing();
          }
          return;
        }
        if (!res.ok || !res.body) throw new Error("stream failed");
        streamBackoffMs = 1000; // a healthy connection resets the backoff
        streamState = "connected";
        streamLastActivity = Date.now();
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        const controller = streamController;
        let watchdog = setTimeout(() => controller.abort(), STREAM_SILENCE_MS);
        for (;;) {
          const { done, value } = await reader.read();
          clearTimeout(watchdog);
          if (done || !current()) break;
          streamLastActivity = Date.now();
          watchdog = setTimeout(() => controller.abort(), STREAM_SILENCE_MS);
          buffer += decoder.decode(value, { stream: true });
          let sep;
          while ((sep = buffer.indexOf("\n\n")) !== -1) {
            const block = buffer.slice(0, sep);
            buffer = buffer.slice(sep + 2);
            // SSE comments (": ping") keep the connection alive; ignore them.
            const dataLines = block
              .split("\n")
              .filter((line) => line.startsWith("data:"))
              .map((line) => line.slice(5).trim());
            if (dataLines.length === 0) continue;
            try {
              applyEvent(JSON.parse(dataLines.join("\n")));
              renderMessages(list);
            } catch {
              // Malformed frame: skip it; the next sync fixes any gap.
            }
          }
        }
      } catch (err) {
        // Aborted (reconnect/logout) or network error: retry with backoff.
        if (current()) console.warn("live updates: connection lost", err);
      }
      if (!current()) return;
      streamState = "reconnecting";
      await new Promise((resolve) => setTimeout(resolve, streamBackoffMs));
      streamBackoffMs = Math.min(streamBackoffMs * 2, 30000);
    }
  }

  connect();
}

/**
 * POST one message with its idempotency key and uploaded file ids.
 * Optimistic "sending" row first; on success swap in the server id, on
 * failure keep the row with a retry button that reuses the same
 * client_msg_id.
 */
async function sendChatMessage(text, fileIds, clientMsgId, list, createdAt) {
  const pendingId = "pending-" + clientMsgId;
  // A late reply or error from an old session must not touch this chat.
  const gen = sessionGeneration;
  messages.set(pendingId, {
    id: pendingId,
    direction: "in",
    body: text,
    reaction: null,
    created_at: createdAt || Date.now(),
    pending: true,
    failed: false,
    clientMsgId: clientMsgId,
    fileIds: fileIds,
    attachments: fileIds.map(uploadedFileMeta),
  });
  renderMessages(list);
  // Sending is an intent to watch the reply: land at the bottom even if the
  // reader was scrolled back through history while composing. From here on
  // isNearBottom is true, so streaming responses keep following naturally.
  list.scrollTop = list.scrollHeight;
  try {
    const res = await api("api/messages", {
      method: "POST",
      body: { client_msg_id: clientMsgId, text: text, file_ids: fileIds, drive_mode: drivingOn() },
    });
    if (res.ok) {
      const data = await res.json();
      if (gen !== sessionGeneration) return;
      messages.delete(pendingId);
      // Render now instead of waiting for the server echo; if the stream
      // already delivered it (with a reaction, say), keep that copy.
      if (!messages.has(data.id)) messages.set(data.id, {
        id: data.id,
        direction: "in",
        body: text,
        reaction: null,
        created_at: createdAt || Date.now(),
        attachments: fileIds.map(uploadedFileMeta),
      });
      renderMessages(list);
    } else {
      markFailed(pendingId, list, await serverErrorText(res));
    }
  } catch {
    markFailed(pendingId, list, null);
  }
}

function markFailed(pendingId, list, reason) {
  const pending = messages.get(pendingId);
  if (pending) {
    pending.pending = false;
    pending.failed = true;
    pending.failureReason = reason || null;
  }
  renderMessages(list);
}

function b64urlToBytes(s) {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

/** True when on iOS outside standalone mode, where Web Push cannot run. */
function iosNeedsHomeScreen() {
  const iOS = /iphone|ipad|ipod/i.test(navigator.userAgent);
  const standalone =
    navigator.standalone === true ||
    window.matchMedia("(display-mode: standalone)").matches;
  return iOS && !standalone;
}

/**
 * Subscribe with the app's VAPID key and store the subscription server-side.
 * The store upserts per device, so re-running this is safe. Shared by the
 * user-initiated flow and the silent boot re-sync so both use identical
 * options.
 */
async function pushSubscribeAndStore() {
  const registration = await navigator.serviceWorker.ready;
  const me = await (await api("api/me")).json();
  const subscription = await registration.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: b64urlToBytes(me.vapid_public_key),
  });
  const res = await api("api/push/subscription", {
    method: "POST",
    body: subscription.toJSON(),
  });
  if (!res.ok) throw new Error("subscription refused: HTTP " + res.status);
}

/**
 * iOS requires the app to be installed (standalone) for Web Push; elsewhere
 * ask for permission, subscribe, and store the subscription server-side.
 * Errors land in `errorTarget` (a detached node is fine: the caller keeps
 * its menu open while this runs).
 */
async function enableNotifications(errorTarget) {
  const fail = (text) => {
    if (errorTarget) errorTarget.textContent = text;
  };
  if (errorTarget) errorTarget.textContent = "";
  if (
    !("serviceWorker" in navigator) ||
    !("PushManager" in window) ||
    !("Notification" in window)
  ) {
    fail(STRINGS.notificationFailed);
    return;
  }
  if (iosNeedsHomeScreen()) {
    fail(STRINGS.addToHomeFirst);
    return;
  }
  const permission = await Notification.requestPermission();
  if (permission !== "granted") {
    fail(STRINGS.notificationsBlocked);
    return;
  }
  try {
    await pushSubscribeAndStore();
    return true;
  } catch (err) {
    console.warn("notifications:", err);
    fail(STRINGS.notificationFailed);
  }
  return false;
}

/** What the menu's status block shows for notifications. */
async function notificationStatus() {
  if (!("serviceWorker" in navigator) || !("PushManager" in window) ||
      typeof Notification === "undefined") {
    return STRINGS.notifUnsupported;
  }
  if (Notification.permission === "denied") return STRINGS.notifBlocked;
  try {
    const registration = await navigator.serviceWorker.ready;
    const sub = await registration.pushManager.getSubscription();
    return Notification.permission === "granted" && sub ? STRINGS.notifOn : STRINGS.notifOff;
  } catch {
    return STRINGS.notifOff;
  }
}

// Whether the last silent boot re-sync confirmed the server-side row. While
// false the menu keeps the enable button reachable even when a local
// subscription exists: that one may be dead (the push service can expire an
// endpoint and the server then drops the row, silently).
let pushHealOk = false;

// The open chat menu's notification UI ({ line, enable }), null when closed.
let notifMenu = null;

/**
 * Boot-time self-heal. The server deletes a stored subscription when the
 * push service answers 404/410 Gone, but the browser may still hand out the
 * dead object via getSubscription(). Re-running subscribe() with the same
 * options returns the live subscription or mints a new one (no prompt:
 * permission is already granted), and the idempotent POST refreshes the
 * server row. Silent on failure — the menu shows the enable button instead.
 */
async function healPushSubscription() {
  // Pairing screen has no session; an unauthenticated api/me would 401 and
  // rebuild the pairing form, wiping a half-typed code.
  if (!token) return false;
  pushHealOk = false;
  if (
    !("serviceWorker" in navigator) ||
    !("PushManager" in window) ||
    typeof Notification === "undefined"
  ) {
    return false;
  }
  if (Notification.permission !== "granted") return false;
  if (iosNeedsHomeScreen()) return false; // home-screen install needed first
  try {
    await pushSubscribeAndStore();
    pushHealOk = true;
    return true;
  } catch (err) {
    console.warn("push re-sync:", err);
    return false;
  }
}

/**
 * Refresh the open menu's status line and enable-button visibility. The
 * button appears whenever permission is missing, no local subscription
 * exists, or the silent re-sync has not confirmed the server row.
 */
async function syncNotifMenu() {
  if (!notifMenu) return;
  const { line, enable } = notifMenu;
  void notificationStatus().then((text) => {
    if (notifMenu) line.textContent = STRINGS.statusNotifications + ": " + text;
  });
  let subscribed = false;
  try {
    const registration = await navigator.serviceWorker.ready;
    subscribed = !!(await registration.pushManager.getSubscription());
  } catch {
    // No service worker ready yet: offer the button anyway.
  }
  const granted =
    typeof Notification !== "undefined" && Notification.permission === "granted";
  // Menu may have closed (or been reopened) while awaiting: only write if
  // this menu's button is still the live one. (.menu button sets
  // display:block, which would beat the hidden attribute.)
  if (notifMenu && notifMenu.enable === enable) {
    enable.style.display = granted && subscribed && pushHealOk ? "none" : "";
  }
}

function renderChat() {
  const session = ++sessionGeneration;
  const live = () => session === sessionGeneration;

  app.replaceChildren();
  const chat = el("div", "chat");

  // Header with a small menu (sign out this device).
  const header = el("div", "chat-header");
  titleEl = el("div", "title", appTitle || STRINGS.appTitle);
  header.append(titleEl);
  const menuBtn = el("button", "menu-btn", "⋯");
  header.append(menuBtn);
  chat.append(header);

  let menu = null;
  let menuDismiss = null; // tears down the outside-click/Escape listeners
  const closeMenu = () => {
    if (!menu) return;
    menu.remove();
    menu = null;
    notifMenu = null;
    if (menuDismiss) menuDismiss();
  };
  menuBtn.addEventListener("click", () => {
    if (menu) {
      menu.remove();
      menu = null;
      notifMenu = null;
      return;
    }
    menu = el("div", "menu");
    // Retention preset: how long the server keeps a message once some
    // device has received it. The control hides itself when the server
    // binary predates the endpoint (GET answers 404), so the rest of the
    // app keeps working against an older deployment.
    const retentionRow = el("div", "menu-retention");
    const retentionLabel = el("div", "retention-label", STRINGS.retentionLabel);
    const retentionSelect = el("select");
    [1, 6, 24, 72, 168].forEach((hours, index) => {
      const option = el("option", null, STRINGS.retentionPresets[index]);
      option.value = String(hours);
      retentionSelect.append(option);
    });
    retentionSelect.value = String(retentionHoursCache ?? 24); // cached window if known, documented default otherwise
    const retentionError = el("div", "retention-error");
    retentionError.hidden = true;
    retentionRow.append(retentionLabel, retentionSelect, retentionError);
    menu.append(retentionRow);
    // Last window the server confirmed; the select reverts to it when a
    // PUT fails.
    let serverHours = retentionHoursCache ?? 24;
    let retentionTouched = false; // a PUT has been issued for this menu instance
    void (async () => {
      let res;
      try {
        res = await api("api/retention");
      } catch {
        return; // offline, or the session ended while fetching
      }
      if (!menu || !menu.contains(retentionRow)) return; // closed meanwhile
      if (res.status === 404) {
        // Older server binary without the endpoint: hide the control.
        retentionRow.remove();
        return;
      }
      if (!res.ok) return;
      const data = await res.json().catch(() => null);
      const hours = data ? Number(data.hours) : NaN;
      if (!Number.isFinite(hours) || hours <= 0) return;
      if (retentionTouched) return; // a newer PUT supersedes this GET
      serverHours = hours;
      retentionHoursCache = hours;
      let matched = false;
      for (const option of retentionSelect.options) {
        if (Number(option.value) === hours) {
          option.selected = true;
          matched = true;
          break;
        }
      }
      if (!matched) {
        // A window outside the presets (set through the API): show it too.
        const option = el("option", null, hours + " " + STRINGS.retentionHoursUnit);
        option.value = String(hours);
        option.selected = true;
        retentionSelect.append(option);
      }
    })();
    retentionSelect.addEventListener("change", async () => {
      retentionTouched = true;
      const hours = Number(retentionSelect.value);
      retentionSelect.disabled = true;
      retentionError.hidden = true;
      try {
        const res = await api("api/retention", { method: "PUT", body: { hours } });
        if (!res.ok) throw new Error("retention update failed: HTTP " + res.status);
        serverHours = hours;
        retentionHoursCache = hours;
        menu.remove();
        menu = null;
      } catch {
        if (menu && menu.contains(retentionRow)) {
          retentionError.textContent = STRINGS.unexpectedError;
          retentionError.hidden = false;
        }
        retentionSelect.value = String(serverHours);
      } finally {
        retentionSelect.disabled = false;
      }
    });

    // Two-tap confirmation for a destructive local action: the first tap
    // arms the button, the second clears. Reopening the menu rearms fresh.
    const clearBtn = el("button", null, STRINGS.clearHistory);
    let clearArmed = false;
    clearBtn.addEventListener("click", () => {
      if (!clearArmed) {
        clearArmed = true;
        clearBtn.textContent = STRINGS.clearHistoryConfirm;
        return;
      }
      menu.remove();
      menu = null;
      clearLocalHistory(list);
    });
    menu.append(clearBtn);
    const notifError = el("div", "error");
    // Status block: who this device is, and whether notifications and live
    // updates work — the first thing to check when something seems off.
    const status = el("div", "status");
    const liveText = {
      connected: STRINGS.liveConnected,
      reconnecting: STRINGS.liveReconnecting,
      stopped: STRINGS.liveStopped,
    };
    const notifLine = el("div", null, STRINGS.statusNotifications + ": …");
    status.append(
      el("div", "status-heading", STRINGS.statusHeading),
      el("div", null, STRINGS.statusSignedIn + " " + (user || "?")),
      notifLine,
      el("div", null, STRINGS.statusLive + ": " + (liveText[streamState] || streamState))
    );
    menu.append(status);
    // The enable button always exists but is shown only when a re-subscribe
    // might help (syncNotifMenu): a local subscription alone is not proof
    // the server still holds it.
    const enable = el("button", null, STRINGS.enableNotifications);
    enable.style.display = "none";
    enable.addEventListener("click", async () => {
      enable.disabled = true;
      const ok = await enableNotifications(notifError);
      enable.disabled = false;
      if (ok) {
        pushHealOk = true; // just subscribed and stored
        enable.style.display = "none";
        notifError.className = "ok";
        notifError.textContent = STRINGS.notificationsEnabled;
        notifLine.textContent = STRINGS.statusNotifications + ": " + STRINGS.notifOn;
        closeMenu(); // success is recorded in the status line; reopen to see it
      }
    });
    menu.append(notifError);
    menu.insertBefore(enable, notifError);
    notifMenu = { line: notifLine, enable };
    void syncNotifMenu();
    if (ttsAvailable()) {
      const ttsRow = el("div", "menu-retention");
      const ttsLabel = el("div", "retention-label", STRINGS.speakToggle);
      const ttsCheck = document.createElement("input");
      ttsCheck.type = "checkbox";
      ttsCheck.checked = ttsEnabled();
      ttsCheck.addEventListener("change", () => {
        localStorage.setItem("webapp.tts", ttsCheck.checked ? "on" : "off");
        if (!ttsCheck.checked) ttsStopAll();
      });
      ttsRow.append(ttsLabel, ttsCheck);
      menu.append(ttsRow);
    }
    const silRow = el("div", "menu-retention");
    const silLabel = el("div", "retention-label", STRINGS.silenceLabel);
    const silSelect = el("select");
    [1, 3, 6].forEach((secs) => {
      const option = el("option", null, String(secs) + " s");
      option.value = String(secs);
      silSelect.append(option);
    });
    silSelect.value = localStorage.getItem("webapp.silence") || "3";
    silSelect.addEventListener("change", () => {
      localStorage.setItem("webapp.silence", silSelect.value);
    });
    silRow.append(silLabel, silSelect);
    menu.append(silRow);
    const driveRow = el("div", "menu-retention");
    const driveLabel = el("div", "retention-label", STRINGS.drivingToggle);
    const driveCheck = document.createElement("input");
    driveCheck.type = "checkbox";
    driveCheck.checked = drivingOn();
    driveCheck.addEventListener("change", () => {
      localStorage.setItem("webapp.driving", driveCheck.checked ? "on" : "off");
      applyDrivingClass();
      setDriveAudioSession();
      if (driveCheck.checked) {
        void acquireWakeLock();
        void primeMicSession();
      } else {
        releaseWakeLock();
        driveMicStop?.(); // never leave a recognition session holding the mic
      }
    });
    driveRow.append(driveLabel, driveCheck);
    menu.append(driveRow);
    const signOut = el("button", null, STRINGS.signOut);

    signOut.addEventListener("click", async () => {
      menu.remove();
      menu = null;
      sessionGeneration++;
      notifMenu = null;
      stopStream();
      try {
        await api("api/logout", { method: "POST" });
      } catch {
        // Even if the revoke call fails, local sign-out must succeed.
      }
      clearSession();
      messages.clear();
      messageRows.clear();
      daySepRows.clear();
      blobUrls.clear();
      cancelBlobRetries();
      uploadedFiles.clear();
      latestSeq = 0;
      renderPairing();
    });
    menu.append(signOut);
    chat.append(menu);
    // Conventional dismissal: pointerdown outside the menu (and outside the
    // toggle button) or Escape closes it; a detached menu (re-render) cleans up.
    const onPointerDown = (ev) => {
      if (!menu || !menu.isConnected) {
        closeMenu();
        return;
      }
      if (menu.contains(ev.target) || menuBtn.contains(ev.target)) return;
      closeMenu();
    };
    const onKeyDown = (ev) => {
      if (ev.key === "Escape") closeMenu();
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    menuDismiss = () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
      menuDismiss = null;
    };
  });

  const list = el("div", "messages");
  chat.append(list);

  // Composer: attach + voice buttons, textarea, send button (touch);
  // Enter sends on desktop.
  const composer = el("div", "composer");
  const input = el("textarea");
  input.placeholder = STRINGS.messagePlaceholder;
  input.rows = 1;
  const composerError = el("div", "error");
  const fileInput = el("input");
  fileInput.type = "file";
  fileInput.multiple = true;
  fileInput.accept = "image/*,audio/*,application/pdf";
  fileInput.className = "file-input";
  const attachBtn = el("button", "attach", "📎");
  attachBtn.title = STRINGS.attach;
  const recordBtn = el("button", "record", "🎤");
  recordBtn.title = STRINGS.recordVoice;
  const sendBtn = el("button", "send primary", STRINGS.sendButton);

  /** Upload the given files, then send text + their ids. On the first
   * upload failure nothing is sent and the text stays in the box. */
  async function sendSelection(files) {
    const text = input.value.trim();
    if (!files && !text) return;
    stickToBottom = true;
    if (maxTextChars > 0 && [...text].length > maxTextChars) {
      // The server rejects longer sends (limit served via api/me); keep the
      // draft so the user can edit it instead of bouncing a doomed retry.
      input.setCustomValidity(STRINGS.tooLong);
      input.reportValidity();
      window.setTimeout(() => input.setCustomValidity(""), 4000);
      return;
    }
    ttsStopAll(); // an actual send ends any speech in progress
    const fileIds = [];
    if (files && files.length) {
      let uploadReason = null;
      try {
        for (const file of files) {
          const res = await api("api/uploads", {
            method: "POST",
            headers: {
              "Content-Type": file.type || "application/octet-stream",
              "X-File-Name": encodeURIComponent(file.name || "file"),
            },
            rawBody: file,
          });
          if (!res.ok) {
            uploadReason = await serverErrorText(res);
            throw new Error("upload failed");
          }
          const data = await res.json();
          uploadedFiles.set(data.file_id, {
            name: file.name || STRINGS.attachment,
            mime: file.type || "",
          });
          fileIds.push(data.file_id);
        }
      } catch {
        composerError.textContent = uploadReason || STRINGS.uploadFailed;
        return;
      }
    }
    if (!text && fileIds.length === 0) return;
    input.value = "";
    input.style.height = "";
    composerError.textContent = "";
    void sendChatMessage(text, fileIds, crypto.randomUUID(), list);
  }

  function submit() {
    void sendSelection(null);
  }

  fileInput.addEventListener("change", () => {
    const files = Array.from(fileInput.files || []);
    fileInput.value = "";
    if (files.length) void sendSelection(files);
  });
  attachBtn.addEventListener("click", () => fileInput.click());

  // Voice: tap to start, tap again to stop; the clip uploads and sends
  // like any attachment. webm where supported, mp4 on iOS.
  let recorder = null;
  let chunks = [];

  function recorderType() {
    if (!window.MediaRecorder) return "";
    if (MediaRecorder.isTypeSupported("audio/webm")) return "audio/webm";
    if (MediaRecorder.isTypeSupported("audio/mp4")) return "audio/mp4";
    return "";
  }

  /** Why getUserMedia failed, in words the reader can act on. */
  function micFailureText(err) {
    if (!window.isSecureContext || !navigator.mediaDevices) {
      return STRINGS.recordInsecure;
    }
    if (document.featurePolicy && !document.featurePolicy.allowsFeature("microphone")) {
      return STRINGS.recordPolicy;
    }
    const name = err && err.name ? err.name : "";
    if (name === "NotAllowedError" || name === "PermissionDeniedError") {
      return STRINGS.recordDenied;
    }
    if (name === "NotFoundError" || name === "DevicesNotFoundError") {
      return STRINGS.recordNoMic;
    }
    if (name === "NotReadableError") {
      // held by another session (e.g. a leftover recognition) or an exclusive audio HAL
      return STRINGS.recordBusy;
    }
    return STRINGS.recordFailed + " (" + name + ")";
  }

  recordBtn.addEventListener("click", async () => {
    if (recorder) {
      recorder.stop();
      return;
    }
    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (err) {
      composerError.textContent = micFailureText(err);
      return;
    }
    const type = recorderType();
    try {
      recorder = type
        ? new MediaRecorder(stream, { mimeType: type })
        : new MediaRecorder(stream);
    } catch {
      stream.getTracks().forEach((track) => track.stop());
      recorder = null;
      composerError.textContent = STRINGS.recordFailed;
      return;
    }
    chunks = [];
    let silenceWatch = null;
    recorder.ondataavailable = (event) => {
      if (event.data && event.data.size) chunks.push(event.data);
    };
    recorder.onstop = () => {
      if (silenceWatch) silenceWatch();
      stream.getTracks().forEach((track) => track.stop());
      recordBtn.classList.remove("recording");
      recordBtn.textContent = "🎤";
      recordBtn.title = STRINGS.recordVoice;
      const blob = new Blob(chunks, {
        type: (recorder && recorder.mimeType) || "audio/webm",
      });
      chunks = [];
      recorder = null;
      if (!blob.size) return;
      const ext = blob.type.includes("mp4") ? "m4a" : "webm";
      void sendSelection([new File([blob], "voice-note." + ext, { type: blob.type })]);
    };
    recorder.start();
    ttsStopAll(); // the mic must never hear the reply
    recordBtn.classList.add("recording");
    recordBtn.textContent = "⏹";
    recordBtn.title = STRINGS.stopRecording;
    silenceWatch = startSilenceWatch(recorder, stream);
  });

  sendBtn.addEventListener("click", submit);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      submit();
    }
  });
  input.addEventListener("input", () => {
    input.style.height = "auto";
    input.style.height = Math.min(input.scrollHeight, 120) + "px";
  });

  composer.append(fileInput, attachBtn, recordBtn, input, sendBtn);
  const driveTranscript = el("div", "drive-transcript");
  driveTranscript.hidden = true;
  const driveBtn = el("button", "drive-btn", "🎙 " + STRINGS.driveTalk);
  driveBtn.type = "button";
  let driveRec = null;
  let srBroken = false;
  driveMicStop = () => {
    if (driveRec) {
      try { driveRec.abort(); } catch { /* already ended */ }
      driveRec = null;
    }
  };
  const driveNoSr = () => {
    if (recorder) {
      recorder.stop();
      driveTranscript.hidden = true;
    } else {
      driveTranscript.textContent = STRINGS.driveFallbackHint;
      driveTranscript.hidden = false;
      recordBtn.click();
    }
  };
  let driveFinal = "";
  const srCtor = window.SpeechRecognition || window.webkitSpeechRecognition;
  driveBtn.addEventListener("click", () => {
    if (!drivingOn()) return;
    ttsStopAll(); // the mic must never hear the reply
    if (srCtor && !srBroken) {
      if (driveRec) {
        driveRec.stop(); // onend finalizes and sends
        return;
      }
      driveFinal = "";
      driveTranscript.textContent = STRINGS.driveListening;
      driveTranscript.hidden = false;
      driveBtn.classList.add("drive-listening");
      driveRec = new srCtor();
      driveRec.lang = navigator.language || "en-US";
      driveRec.interimResults = true;
      driveRec.continuous = false; // the engine ends on silence; onend sends
      driveRec.onresult = (event) => {
        let interim = "";
        for (let i = event.resultIndex; i < event.results.length; i += 1) {
          const res = event.results[i];
          if (res.isFinal) driveFinal += res[0].transcript;
          else interim += res[0].transcript;
        }
        driveTranscript.textContent =
          (driveFinal + interim).trim() || STRINGS.driveListening;
      };
      const resetDrive = () => {
        driveRec = null;
        driveMicStop = null;
        driveTranscript.hidden = true;
        driveBtn.classList.remove("drive-listening");
      };
      driveRec.onerror = (event) => {
        const kind = event && event.error;
        if (kind === "service-not-allowed" || kind === "network" || kind === "not-allowed" ||
            kind === "language-not-supported") {
          srBroken = true; // no usable platform speech service: recorder from here on
        }
        resetDrive();
        if (srBroken) driveNoSr();
      };
      driveRec.onend = () => {
        resetDrive();
        const text = driveFinal.trim();
        if (!text) return;
        input.value = text;
        void sendSelection(null);
        input.value = "";
      };
      try {
        driveRec.start();
      } catch {
        resetDrive();
      }
      return;
    }
    // No SpeechRecognition here (or its service broke): drive the recorder instead.
    driveNoSr();
  });
  composer.append(driveTranscript, driveBtn);
  applyDrivingClass();
  if (drivingOn()) void acquireWakeLock();
  chat.append(composerError, composer);
  app.append(chat);

  void (async () => {
    try {
      await syncAll(list, live);
    } catch {
      // Offline at start: the stream reconnect will fill the gap.
    }
    startStream(list);
  })();

  chatList = list;
  chatInput = input;
}

/** The current chat's message list, for the visibility handler below. */
let chatList = null;

// ── soft-keyboard awareness ──────────────────────────────────────
// On iOS Safari (tab and standalone) and parts of Chrome Android the soft
// keyboard overlays the layout viewport instead of resizing it. The layout
// is a fixed 100%-height flex column, so the composer — Send button and
// newest bubble included — hides behind the keys. Measure the overlap from
// window.visualViewport and expose it as --keyboard-inset, extra bottom
// padding on .composer: the flex column shrinks the message list to match,
// so the conversation stays fully visible without any scrolling. Browsers
// without visualViewport keep today's behaviour (feature-detect below);
// desktop window resizes are filtered out by the focus gate.

const visualViewport = window.visualViewport || null;
/** Current composer textarea; null outside the chat screen. */
let chatInput = null;
/** Visual-viewport height last seen with no keyboard open, CSS px. */
let vvBaseHeight = 0;
/** The --keyboard-inset currently applied, CSS px. */
let kbInset = 0;

function setKbInset(px) {
  if (px === kbInset) return;
  // Growing the composer shrinks the message list, which must not break
  // the stick-to-bottom rule: remember whether the reader was at the
  // bottom, then re-pin once the new padding has taken effect (reading
  // scrollHeight forces the layout synchronously).
  const pinned = chatList ? isNearBottom(chatList) : false;
  kbInset = px;
  document.documentElement.style.setProperty("--keyboard-inset", px + "px");
  if (chatList && pinned) chatList.scrollTop = chatList.scrollHeight;
}

/** One idempotent pass over the viewport state: cheap enough to run from
 * every resize event and on composer focus, so events never pile up. */
function evalKeyboard() {
  if (!visualViewport) return;
  const h = visualViewport.height;
  // A focused composer signals a soft keyboard is (about to be) up. With
  // none focused, any height change is rotation or a desktop window
  // resize: track it as the new keyboard-free baseline instead.
  if (!chatInput || document.activeElement !== chatInput) {
    vvBaseHeight = h;
    setKbInset(0);
    return;
  }
  if (vvBaseHeight <= 0) vvBaseHeight = h;
  const overlap = vvBaseHeight - h;
  // Under the threshold it is not a keyboard (animation frames, small
  // resizes); cap the inset at what a keyboard can plausibly occupy.
  const px =
    overlap > 100
      ? Math.min(Math.round(overlap), Math.round(vvBaseHeight / 2))
      : 0;
  setKbInset(px);
}

if (visualViewport) {
  visualViewport.addEventListener("resize", evalKeyboard);
  visualViewport.addEventListener("scroll", evalKeyboard);
}
// Some Android builds report through window.resize instead of (or beside)
// visualViewport; both funnel into the same idempotent pass. Registered
// once for the page's lifetime, so startChat cycles never stack listeners.
window.addEventListener("resize", evalKeyboard);
// Delegated focus tracking: one listener forever, the old composer node is
// simply replaced between sessions.
document.addEventListener("focusin", (e) => {
  if (e.target === chatInput) evalKeyboard();
});
evalKeyboard(); // establish the keyboard-free baseline at load

// Coming back to the app (unlocking the phone, switching back): the stream
// may have died silently while hidden, so reopen it now rather than waiting
// for the watchdog. It resumes from the last seq, so nothing is missed.
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState !== "visible" || !token || !chatList) return;
  // A live stream pings every 25 s; quiet for longer means it likely died
  // while hidden (phones sleep). A healthy one is left alone.
  if (streamState === "connected" && Date.now() - streamLastActivity < 30000) return;
  stopStream();
  startStream(chatList);
});

function startChat() {
  messages.clear();
  messageRows.clear();
  daySepRows.clear();
  cancelBlobRetries();
  latestSeq = 0;
  renderChat();
  // Warm the retention cache so the menu never opens on a stale default.
  void api("api/retention")
    .then((res) => (res.ok ? res.json() : null))
    .then((data) => {
      const hours = data ? Number(data.hours) : NaN;
      if (Number.isFinite(hours) && hours > 0) retentionHoursCache = hours;
    })
    .catch(() => {});
  // The configured brand title arrives post-login: startChat is the shared
  // entry point for boot-with-token and for in-page pairing completion.
  void api("api/me")
    .then((r) => (r.ok ? r.json() : null))
    .then((d) => d && applyTitle(d.title))
    .catch(() => {});
  // Self-heal a stale push subscription; refresh the menu if it is open.
  void healPushSubscription().then(() => syncNotifMenu());
}

// ── boot ─────────────────────────────────────────────────────────

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("sw.js").catch(() => {});
  // Endpoint rotation or expiry can change the subscription outside any
  // user action: keep the menu honest and re-sync the server row.
  navigator.serviceWorker.ready
    .then((reg) => {
      reg.pushManager.addEventListener("pushchange", () => {
        void syncNotifMenu();
        void healPushSubscription().then(() => syncNotifMenu());
      });
    })
    .catch(() => {});
}

if (token) startChat();
else renderPairing();
})();
