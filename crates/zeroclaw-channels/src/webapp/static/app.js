// Chat PWA — plain vanilla JS, no dependencies, no build step.
//
// States: not-paired (pairing form) and chat (message list + composer).
// All user-facing text lives in STRINGS below so the app can be localised
// later. Message bodies are only ever inserted via textContent.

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
  enableNotifications: "Enable notifications",
  notificationsBlocked: "Notifications are blocked. Enable them in the browser settings for this site.",
  addToHomeFirst: "Add to Home Screen first, then open the app again.",
  notificationFailed: "Could not enable notifications.",

};

const KEYS = {
  token: "webapp.token",
  user: "webapp.user",
  deviceId: "webapp.device_id",
};

// ── session state ────────────────────────────────────────────────

let token = localStorage.getItem(KEYS.token);
let user = localStorage.getItem(KEYS.user);
let deviceId = localStorage.getItem(KEYS.deviceId);

function saveSession(data) {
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
  const init = { method: options.method || "GET", headers: {} };
  if (token) init.headers["Authorization"] = "Bearer " + token;
  if (options.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(options.body);
  }
  const res = await fetch(path, init);
  if (res.status === 401) {
    // Token revoked or user removed from the allowlist: back to pairing.
    clearSession();
    stopStream();
    renderPairing();
    throw new Error("unauthorized");
  }
  return res;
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
      const res = await fetch("/api/pair", {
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
let latestSeq = 0;
let streamController = null;
let streamBackoffMs = 1000;
let streamStopped = true;

function formatTime(ms) {
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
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
  } else {
    messages.set(m.id, {
      id: m.id,
      direction: m.direction,
      body: m.body,
      reaction: m.reaction,
      created_at: m.created_at,
    });
  }
  if (typeof event.seq === "number" && event.seq > latestSeq) latestSeq = event.seq;
}

function retryButton(m, list) {
  const retry = el("button", "retry-btn", STRINGS.retry);
  retry.addEventListener("click", () => {
    // Retry reuses the same client_msg_id: the server dedupes on it.
    const body = m.body;
    const createdAt = m.created_at;
    messages.delete(m.id);
    void postMessage(body, m.clientMsgId, list, createdAt);
  });
  return retry;
}

function renderMessages(list) {
  list.replaceChildren();
  for (const m of messages.values()) {
    const row = el("div", "msg " + (m.direction === "in" ? "in" : "out"));
    row.append(el("div", "bubble", m.body));
    if (m.pending) {
      row.append(el("div", "meta pending-mark", STRINGS.sending));
    } else {
      row.append(el("div", "meta", formatTime(m.created_at)));
      if (m.reaction) row.append(el("div", "reaction", m.reaction));
      if (m.failed) row.append(retryButton(m, list));
    }
    list.append(row);
  }
  list.scrollTop = list.scrollHeight;
}

async function syncAll(list) {
  // Page from the beginning until the server has nothing more.
  for (;;) {
    const res = await api("/api/sync?after=" + latestSeq + "&limit=500");
    if (!res.ok) throw new Error("sync failed");
    const data = await res.json();
    for (const event of data.events || []) applyEvent(event);
    if (typeof data.latest === "number" && data.latest > latestSeq) latestSeq = data.latest;
    if ((data.events || []).length < 500) break;
  }
  renderMessages(list);
}

function stopStream() {
  streamStopped = true;
  if (streamController) {
    streamController.abort();
    streamController = null;
  }
}

function startStream(list) {
  streamStopped = false;
  streamBackoffMs = 1000;

  async function connect() {
    while (!streamStopped) {
      streamController = new AbortController();
      try {
        const res = await fetch("/api/stream?after=" + latestSeq, {
          headers: { Authorization: "Bearer " + token },
          signal: streamController.signal,
        });
        if (res.status === 401) {
          clearSession();
          stopStream();
          renderPairing();
          return;
        }
        if (!res.ok || !res.body) throw new Error("stream failed");
        streamBackoffMs = 1000; // a healthy connection resets the backoff
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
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
      } catch {
        // Aborted (reconnect/logout) or network error: retry with backoff.
      }
      if (streamStopped) return;
      await new Promise((resolve) => setTimeout(resolve, streamBackoffMs));
      streamBackoffMs = Math.min(streamBackoffMs * 2, 30000);
    }
  }

  connect();
}

/**
 * POST one message with its idempotency key. Optimistic "sending" row first;
 * on success swap in the server id, on failure keep the row with a retry
 * button that reuses the same client_msg_id.
 */
async function postMessage(text, clientMsgId, list, createdAt) {
  const pendingId = "pending-" + clientMsgId;
  messages.set(pendingId, {
    id: pendingId,
    direction: "in",
    body: text,
    reaction: null,
    created_at: createdAt || Date.now(),
    pending: true,
    failed: false,
    clientMsgId: clientMsgId,
  });
  renderMessages(list);
  try {
    const res = await api("/api/messages", {
      method: "POST",
      body: { client_msg_id: clientMsgId, text: text },
    });
    if (res.ok) {
      const data = await res.json();
      messages.delete(pendingId);
      // Render now instead of waiting for the server echo through sync.
      messages.set(data.id, {
        id: data.id,
        direction: "in",
        body: text,
        reaction: null,
        created_at: createdAt || Date.now(),
      });
      renderMessages(list);
    } else {
      markFailed(pendingId);
    }
  } catch {
    markFailed(pendingId);
  }
}

function markFailed(pendingId) {
  const pending = messages.get(pendingId);
  if (pending) {
    pending.pending = false;
    pending.failed = true;
  }
}

function b64urlToBytes(s) {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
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
  if (
    !("serviceWorker" in navigator) ||
    !("PushManager" in window) ||
    !("Notification" in window)
  ) {
    fail(STRINGS.notificationFailed);
    return;
  }
  const iOS = /iphone|ipad|ipod/i.test(navigator.userAgent);
  const standalone =
    navigator.standalone === true ||
    window.matchMedia("(display-mode: standalone)").matches;
  if (iOS && !standalone) {
    fail(STRINGS.addToHomeFirst);
    return;
  }
  const permission = await Notification.requestPermission();
  if (permission !== "granted") {
    fail(STRINGS.notificationsBlocked);
    return;
  }
  try {
    const registration = await navigator.serviceWorker.ready;
    const me = await (await api("/api/me")).json();
    const subscription = await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: b64urlToBytes(me.vapid_public_key),
    });
    await api("/api/push/subscription", {
      method: "POST",
      body: subscription.toJSON(),
    });
  } catch {
    fail(STRINGS.notificationFailed);
  }
}

function renderChat() {

  app.replaceChildren();
  const chat = el("div", "chat");

  // Header with a small menu (sign out this device).
  const header = el("div", "chat-header");
  header.append(el("div", "title", STRINGS.appTitle));
  const menuBtn = el("button", "menu-btn", "⋯");
  header.append(menuBtn);
  chat.append(header);

  let menu = null;
  menuBtn.addEventListener("click", () => {
    if (menu) {
      menu.remove();
      menu = null;
      return;
    }
    menu = el("div", "menu");
    const notifError = el("div", "error");
    // Offer "Enable notifications" unless permission is granted and a
    // subscription already exists.
    void (async () => {
      let subscribed = false;
      try {
        const registration = await navigator.serviceWorker.ready;
        subscribed = !!(await registration.pushManager.getSubscription());
      } catch {
        // No service worker ready yet: offer the button anyway.
      }
      if (Notification.permission === "granted" && subscribed) return;
      if (!menu) return; // the menu was closed while checking
      const enable = el("button", null, STRINGS.enableNotifications);
      enable.addEventListener("click", () => {
        void enableNotifications(notifError);
      });
      menu.append(enable);
    })();
    menu.append(notifError);
    const signOut = el("button", null, STRINGS.signOut);

    signOut.addEventListener("click", async () => {
      menu.remove();
      menu = null;
      stopStream();
      try {
        await api("/api/logout", { method: "POST" });
      } catch {
        // Even if the revoke call fails, local sign-out must succeed.
      }
      clearSession();
      messages.clear();
      latestSeq = 0;
      renderPairing();
    });
    menu.append(signOut);
    chat.append(menu);
  });

  const list = el("div", "messages");
  chat.append(list);

  // Composer: textarea plus a send button (touch); Enter sends on desktop.
  const composer = el("div", "composer");
  const input = el("textarea");
  input.placeholder = STRINGS.messagePlaceholder;
  input.rows = 1;
  const sendBtn = el("button", "send primary", STRINGS.sendButton);

  function submit() {
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    input.style.height = "";
    void postMessage(text, crypto.randomUUID(), list);
  }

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

  composer.append(input, sendBtn);
  chat.append(composer);
  app.append(chat);

  void (async () => {
    try {
      await syncAll(list);
    } catch {
      // Offline at start: the stream reconnect will fill the gap.
    }
    startStream(list);
  })();

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && streamStopped && token) {
      startStream(list);
    }
  });
}

function startChat() {
  messages.clear();
  latestSeq = 0;
  renderChat();
}

// ── boot ─────────────────────────────────────────────────────────

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}

if (token) startChat();
else renderPairing();