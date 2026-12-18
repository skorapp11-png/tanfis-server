'use strict';

/**
 * تنفيس — matching & signalling server.
 *
 * WebSocket only. The server NEVER sees message text: it only matches a
 * user with a free listener and relays opaque WebRTC signalling payloads
 * verbatim, without reading or logging them. Queue and sessions live in
 * memory only and are wiped the moment a session ends.
 *
 * Run:  PORT=8080 node server.js
 * TLS:  set TLS_CERT + TLS_KEY for direct TLS, or run behind a reverse
 *       proxy (Caddy) that terminates TLS and forwards plain ws://.
 *       In production the client must always use wss://.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const WebSocket = require('ws');

const { RateLimiter } = require('./ratelimit');
const store = require('./store');

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------
const PORT = parseInt(process.env.PORT || '8080', 10);
const HOST = process.env.HOST || '0.0.0.0';
const TLS_CERT = process.env.TLS_CERT || '';
const TLS_KEY = process.env.TLS_KEY || '';
// Set TRUST_PROXY=1 when running behind Caddy/nginx so rate limits use the
// real client IP from X-Forwarded-For instead of the proxy's address.
const TRUST_PROXY = process.env.TRUST_PROXY === '1';

// Limits (per PROTOCOL.md + task spec).
const MAX_SIGNAL_PAYLOAD_BYTES = 64 * 1024; // signal payload ≤ 64KB
const MAX_MESSAGE_BYTES = 16 * 1024; // any other message ≤ 16KB
const MAX_WS_PAYLOAD = MAX_SIGNAL_PAYLOAD_BYTES + 2048; // frame cap incl. JSON overhead
const HELLO_PER_MIN_PER_IP = 10;
const SIGNAL_PER_MIN_PER_SESSION = 60;
const RATE_PER_MIN_PER_IP = 5;
const INVITE_FAIL_PER_15MIN_PER_IP = 5;
const HEARTBEAT_TIMEOUT_MS = 90 * 1000; // no heartbeat for 90s = offline
const RATING_WINDOW_MS = 10 * 60 * 1000; // rating allowed up to 10 min after a session ends
const MAX_CONNECTIONS = parseInt(process.env.MAX_CONNECTIONS || '500', 10);

// ---------------------------------------------------------------------------
// Logging — connection events only, random ids only.
// NEVER: message content, signal payloads, IPs, or identifying data.
// ---------------------------------------------------------------------------
function log(event, id) {
  const line = JSON.stringify({ t: new Date().toISOString(), event, id: id || undefined });
  console.log(line);
}

// ---------------------------------------------------------------------------
// Validation helpers — strict, reject anything malformed.
// ---------------------------------------------------------------------------
const LANGS = new Set(['ar', 'en', 'fr']);
const SESSION_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/; // 32 bytes base64url, no padding

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function isStr(v, max) {
  return typeof v === 'string' && v.length > 0 && v.length <= max;
}
function isOptStr(v, max) {
  return v === undefined || (typeof v === 'string' && v.length <= max);
}
function isOptLang(v) {
  return v === undefined || (typeof v === 'string' && LANGS.has(v));
}

// ---------------------------------------------------------------------------
// State (memory only)
// ---------------------------------------------------------------------------
const clients = new Map(); // ws -> client record
const queue = []; // waiting user clients, FIFO
const sessions = new Map(); // sessionId -> { id, user, listener, listenerId, createdAt }
const endedSessions = new Map(); // sessionId -> { listenerId, rated, endedAt } (rating window)

const helloLimiter = new RateLimiter();
const inviteFailLimiter = new RateLimiter();
const signalLimiter = new RateLimiter();
const rateLimiter = new RateLimiter();

function newId(bytes = 16) {
  return crypto.randomBytes(bytes).toString('base64url');
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function clientIp(req) {
  if (TRUST_PROXY) {
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.length > 0) {
      return fwd.split(',')[0].trim();
    }
  }
  return req.socket.remoteAddress || 'unknown';
}

function send(ws, obj) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(obj));
  }
}

/** Reject with a generic code only — no detail (per PROTOCOL.md). */
function reject(ws, code, wsCode) {
  try {
    send(ws, { type: 'error', code });
  } catch { /* ignore */ }
  try {
    ws.close(wsCode || 4400, code);
  } catch { /* ignore */ }
}

function queuePosition(client) {
  return queue.indexOf(client) + 1;
}

function estimateWaitSec(position) {
  const listenersOnline = [...clients.values()].filter(
    (c) => c.role === 'listener' && c.ready && !c.sessionId,
  ).length;
  const perUserSec = listenersOnline > 0 ? 120 : 300;
  return position * perUserSec;
}

function broadcastQueue() {
  for (const c of [...queue]) {
    const pos = queuePosition(c);
    send(c.ws, { type: 'queued', position: pos, estimatedWaitSec: estimateWaitSec(pos) });
  }
}

function freeListener(excludeListenerId) {
  for (const c of clients.values()) {
    if (c.role === 'listener' && c.ready && !c.sessionId) {
      if (excludeListenerId && c.listenerId === excludeListenerId) continue;
      return c;
    }
  }
  return null;
}

function tryMatch(excludeListenerId) {
  if (queue.length === 0) return;
  const listener = freeListener(excludeListenerId);
  if (!listener) return;
  const user = queue.shift();
  const sessionId = newId(16);
  const session = { id: sessionId, user, listener, listenerId: listener.listenerId, createdAt: Date.now() };
  sessions.set(sessionId, session);
  user.sessionId = sessionId;
  listener.sessionId = sessionId;
  send(user.ws, {
    type: 'matched',
    sessionId,
    peerRole: 'listener',
    peerLang: listener.convLang || listener.lang,
  });
  send(listener.ws, {
    type: 'matched',
    sessionId,
    peerRole: 'user',
    peerLang: user.convLang || user.lang,
  });
  log('matched', sessionId);
  broadcastQueue();
}

function destroySession(sessionId, reason, endedBy) {
  const s = sessions.get(sessionId);
  if (!s) return;
  sessions.delete(sessionId);
  // Keep a short-lived record so the user can rate afterwards. Memory only.
  endedSessions.set(sessionId, { listenerId: s.listenerId, rated: false, endedAt: Date.now() });
  if (s.user.sessionId === sessionId) s.user.sessionId = null;
  if (s.listener.sessionId === sessionId) s.listener.sessionId = null;
  log('session_ended', sessionId);
  return s;
}

function endSessionFor(session, reason, endedByClient) {
  const s = destroySession(session.id, reason);
  if (!s) return;
  const peer = endedByClient === s.user ? s.listener : s.user;
  send(peer.ws, { type: 'end', sessionId: session.id, reason: reason || 'ended' });
}

function removeFromQueue(client) {
  const i = queue.indexOf(client);
  if (i >= 0) queue.splice(i, 1);
}

// ---------------------------------------------------------------------------
// Message handlers
// ---------------------------------------------------------------------------
function handleHello(ws, client, msg, rawLen) {
  if (client.role) {
    reject(ws, 'already_hello', 4400);
    return;
  }
  if (!helloLimiter.allow(client.ip, HELLO_PER_MIN_PER_IP, 60 * 1000)) {
    log('rate_limited_hello', client.id);
    reject(ws, 'rate_limited', 4429);
    return;
  }
  if (!isPlainObject(msg) || (msg.role !== 'user' && msg.role !== 'listener')) {
    reject(ws, 'bad_hello', 4400);
    return;
  }
  if (!isStr(msg.lang, 8) || !LANGS.has(msg.lang)) {
    reject(ws, 'bad_hello', 4400);
    return;
  }
  if (!isOptStr(msg.mood, 32) || !isOptLang(msg.convLang)) {
    reject(ws, 'bad_hello', 4400);
    return;
  }
  // Store the validated language fields: tryMatch() reports them to the
  // peer as peerLang. (Previously they were never stored, so matched
  // always carried peerLang: null.)
  client.lang = msg.lang;
  client.convLang = msg.convLang || null;

  if (msg.role === 'listener') {
    // Invite token: server-side verification only, one-time use.
    if (!isStr(msg.inviteToken, 64) || !TOKEN_RE.test(msg.inviteToken)) {
      if (!inviteFailLimiter.allow(client.ip, INVITE_FAIL_PER_15MIN_PER_IP, 15 * 60 * 1000)) {
        log('rate_limited_invite', client.id);
        reject(ws, 'rate_limited', 4429);
        return;
      }
      log('invite_rejected', client.id);
      reject(ws, 'invalid_invite', 4401);
      return;
    }
    const res = store.verifyInvite(msg.inviteToken);
    if (!res.ok) {
      if (!inviteFailLimiter.allow(client.ip, INVITE_FAIL_PER_15MIN_PER_IP, 15 * 60 * 1000)) {
        log('rate_limited_invite', client.id);
        reject(ws, 'rate_limited', 4429);
        return;
      }
      log('invite_rejected', client.id);
      reject(ws, 'invalid_invite', 4401);
      return;
    }
    client.role = 'listener';
    client.listenerId = res.listenerId;
    client.ready = true;
    client.lastHeartbeat = Date.now();
    const r = store.getRating(res.listenerId);
    send(ws, { type: 'rating', percent: r.percent, sessions: r.sessions });
    log('listener_connected', client.id);
    tryMatch();
    return;
  }

  // role === 'user'
  client.role = 'user';
  client.ready = true;
  queue.push(client);
  log('user_queued', client.id);
  tryMatch();
  if (!client.sessionId) {
    const pos = queuePosition(client);
    send(ws, { type: 'queued', position: pos, estimatedWaitSec: estimateWaitSec(pos) });
  }
}

function handleSignal(ws, client, msg) {
  if (!client.role) { reject(ws, 'no_hello', 4400); return; }
  if (!isStr(msg.sessionId, 64) || !SESSION_ID_RE.test(msg.sessionId)) {
    reject(ws, 'bad_signal', 4400);
    return;
  }
  if (typeof msg.payload !== 'string' || Buffer.byteLength(msg.payload, 'utf8') > MAX_SIGNAL_PAYLOAD_BYTES) {
    reject(ws, 'payload_too_large', 4413);
    return;
  }
  const session = sessions.get(msg.sessionId);
  if (!session || (session.user !== client && session.listener !== client)) {
    reject(ws, 'bad_session', 4400);
    return;
  }
  if (!signalLimiter.allow(msg.sessionId, SIGNAL_PER_MIN_PER_SESSION, 60 * 1000)) {
    log('rate_limited_signal', msg.sessionId);
    reject(ws, 'rate_limited', 4429);
    return;
  }
  const peer = session.user === client ? session.listener : session.user;
  // Relay verbatim. The payload is never read, parsed, or logged.
  send(peer.ws, { type: 'signal', sessionId: msg.sessionId, payload: msg.payload });
}

function handleEnd(ws, client, msg) {
  if (!client.role) { reject(ws, 'no_hello', 4400); return; }
  if (!isStr(msg.sessionId, 64) || !SESSION_ID_RE.test(msg.sessionId)) {
    reject(ws, 'bad_end', 4400);
    return;
  }
  if (!isOptStr(msg.reason, 64)) { reject(ws, 'bad_end', 4400); return; }
  const session = sessions.get(msg.sessionId);
  if (!session || (session.user !== client && session.listener !== client)) {
    reject(ws, 'bad_session', 4400);
    return;
  }
  endSessionFor(session, msg.reason || 'ended', client);
  // A freed listener may serve the next waiting user.
  tryMatch();
}

function handleChange(ws, client, msg) {
  if (client.role !== 'user') { reject(ws, 'bad_change', 4400); return; }
  if (!isStr(msg.sessionId, 64) || !SESSION_ID_RE.test(msg.sessionId)) {
    reject(ws, 'bad_change', 4400);
    return;
  }
  const session = sessions.get(msg.sessionId);
  if (!session || session.user !== client) {
    reject(ws, 'bad_session', 4400);
    return;
  }
  const prevListenerId = session.listenerId;
  endSessionFor(session, 'changed', client);
  queue.push(client);
  log('user_requeued', client.id);
  // Re-match with a DIFFERENT listener.
  tryMatch(prevListenerId);
  if (!client.sessionId) {
    const pos = queuePosition(client);
    send(ws, { type: 'queued', position: pos, estimatedWaitSec: estimateWaitSec(pos) });
  }
}

function handleHeartbeat(ws, client) {
  if (client.role !== 'listener') { reject(ws, 'bad_heartbeat', 4400); return; }
  client.lastHeartbeat = Date.now();
}

function handleRate(ws, client, msg) {
  if (client.role !== 'user') { reject(ws, 'bad_rate', 4400); return; }
  if (!rateLimiter.allow(client.ip, RATE_PER_MIN_PER_IP, 60 * 1000)) {
    log('rate_limited_rate', client.id);
    reject(ws, 'rate_limited', 4429);
    return;
  }
  if (!isStr(msg.sessionId, 64) || !SESSION_ID_RE.test(msg.sessionId)) {
    reject(ws, 'bad_rate', 4400);
    return;
  }
  if (!Number.isInteger(msg.stars) || msg.stars < 1 || msg.stars > 5) {
    reject(ws, 'bad_rate', 4400);
    return;
  }
  const ended = endedSessions.get(msg.sessionId);
  if (!ended || ended.rated || Date.now() - ended.endedAt > RATING_WINDOW_MS) {
    reject(ws, 'bad_rate', 4400);
    return;
  }
  ended.rated = true;
  const rec = store.recordRating(ended.listenerId, msg.stars);
  log('rated', msg.sessionId);
  // Tell the listener their updated aggregate (visible to listener + admin only).
  for (const c of clients.values()) {
    if (c.role === 'listener' && c.listenerId === ended.listenerId) {
      const r = store.getRating(ended.listenerId);
      send(c.ws, { type: 'rating', percent: r.percent, sessions: r.sessions });
    }
  }
  send(ws, { type: 'rated', sessionId: msg.sessionId });
}

function handleMessage(ws, client, raw) {
  let msg;
  try {
    msg = JSON.parse(raw.toString('utf8'));
  } catch {
    reject(ws, 'bad_json', 4400);
    return;
  }
  if (!isPlainObject(msg) || typeof msg.type !== 'string') {
    reject(ws, 'bad_message', 4400);
    return;
  }
  // Size cap for non-signal messages (signal payloads have their own 64KB cap).
  if (msg.type !== 'signal' && raw.length > MAX_MESSAGE_BYTES) {
    reject(ws, 'message_too_large', 4413);
    return;
  }
  switch (msg.type) {
    case 'hello': handleHello(ws, client, msg, raw.length); break;
    case 'signal': handleSignal(ws, client, msg); break;
    case 'end': handleEnd(ws, client, msg); break;
    case 'change': handleChange(ws, client, msg); break;
    case 'heartbeat': handleHeartbeat(ws, client); break;
    case 'rate': handleRate(ws, client, msg); break;
    default: reject(ws, 'unknown_type', 4400);
  }
}

// ---------------------------------------------------------------------------
// Connection lifecycle
// ---------------------------------------------------------------------------
function onClose(ws, client) {
  clients.delete(ws);
  removeFromQueue(client);
  if (client.sessionId) {
    const session = sessions.get(client.sessionId);
    if (session) {
      const peer = session.user === client ? session.listener : session.user;
      destroySession(session.id, 'disconnect');
      send(peer.ws, { type: 'end', sessionId: session.id, reason: 'peer_disconnected' });
      if (peer.role === 'user') {
        queue.push(peer);
        log('user_requeued', peer.id);
      }
    }
  }
  if (client.role === 'listener') {
    log('listener_disconnected', client.id);
  } else if (client.role === 'user') {
    log('user_disconnected', client.id);
  } else {
    log('client_disconnected', client.id);
  }
  broadcastQueue();
  tryMatch();
}

// Heartbeat sweep: listeners silent for 90s are offline.
setInterval(() => {
  const now = Date.now();
  for (const [ws, c] of [...clients]) {
    if (c.role === 'listener' && c.ready && now - c.lastHeartbeat > HEARTBEAT_TIMEOUT_MS) {
      log('listener_heartbeat_timeout', c.id);
      try { ws.terminate(); } catch { /* ignore */ }
    }
  }
}, 10 * 1000);

// Periodic cleanup of stale ended-session rating records + limiter windows.
setInterval(() => {
  const now = Date.now();
  for (const [id, rec] of [...endedSessions]) {
    if (now - rec.endedAt > RATING_WINDOW_MS) endedSessions.delete(id);
  }
  helloLimiter.sweep();
  inviteFailLimiter.sweep();
  signalLimiter.sweep();
  rateLimiter.sweep();
}, 60 * 1000);

// ---------------------------------------------------------------------------
// Server bootstrap
// ---------------------------------------------------------------------------
let httpServer;
if (TLS_CERT && TLS_KEY) {
  httpServer = https.createServer({
    cert: fs.readFileSync(TLS_CERT),
    key: fs.readFileSync(TLS_KEY),
  });
  console.log('TLS enabled (direct)');
} else {
  httpServer = http.createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  console.log('Plain HTTP (run behind a TLS reverse proxy in production)');
}

const wss = new WebSocket.Server({ server: httpServer, maxPayload: MAX_WS_PAYLOAD });

wss.on('connection', (ws, req) => {
  if (clients.size >= MAX_CONNECTIONS) {
    try { ws.close(4429, 'rate_limited'); } catch { /* ignore */ }
    return;
  }
  const client = {
    id: newId(8),
    ip: clientIp(req),
    ws,
    role: null,
    lang: null,
    convLang: null,
    listenerId: null,
    sessionId: null,
    ready: false,
    lastHeartbeat: Date.now(),
  };
  clients.set(ws, client);
  log('connected', client.id);

  ws.on('message', (raw) => {
    try {
      handleMessage(ws, client, raw);
    } catch (err) {
      log('message_error', client.id);
      reject(ws, 'bad_message', 4400);
    }
  });
  ws.on('close', () => onClose(ws, client));
  ws.on('error', () => { /* close event follows */ });
});

httpServer.listen(PORT, HOST, () => {
  console.log(`venting-server listening on ${HOST}:${PORT}`);
});
