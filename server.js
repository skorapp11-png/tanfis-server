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
const TOKEN_RE = /^(?:[A-Za-z0-9_-]{43}|[A-Za-z0-9_-]{86})$/; // legacy 32 bytes (43 chars) or new 64 bytes (86 chars) base64url, no padding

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
const adminInviteLimiter = new RateLimiter();
const adminReadLimiter = new RateLimiter();
const adminMutateLimiter = new RateLimiter();
const ADMIN_INVITE_PER_MIN_PER_IP = 5;
const ADMIN_READ_PER_MIN_PER_IP = 30; // read endpoints (dashboard)
const ADMIN_MUTATE_PER_MIN_PER_IP = 10; // mutating admin actions
const MAX_ADMIN_BODY_BYTES = 4 * 1024; // POST /admin/* body cap
const DEVICE_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;

// ---------------------------------------------------------------------------
// Failed-admin-auth lockout (HTTP /admin/* endpoints only).
// In memory only, per client IP, never persisted, never logged with any
// attempted secret. Policy (PROTOCOL.md): 5 failed admin-secret
// verifications within 15 minutes -> the IP is LOCKED OUT for 15 minutes.
// The lockout is checked BEFORE verifying the secret, so a locked-out IP
// gets 429 even with the correct secret. A correct secret (while not
// locked out) resets that IP's failure count. This is a SEPARATE budget
// from the 5/min success rate limit on /admin/issue-invite.
// ---------------------------------------------------------------------------
const ADMIN_AUTH_FAIL_LIMIT = 5;
const ADMIN_AUTH_FAIL_WINDOW_MS = 15 * 60 * 1000;
const ADMIN_LOCKOUT_MS = 15 * 60 * 1000;
// ip -> { failures: [ms timestamps], lockedUntil: ms (0 = not locked) }
const adminAuthFailures = new Map();

function pruneAdminFailures(rec, now) {
  while (rec.failures.length > 0 && rec.failures[0] <= now - ADMIN_AUTH_FAIL_WINDOW_MS) {
    rec.failures.shift();
  }
}

function isAdminLockedOut(ip) {
  const rec = adminAuthFailures.get(ip);
  if (!rec) return false;
  const now = Date.now();
  if (rec.lockedUntil > now) return true;
  if (rec.lockedUntil !== 0) {
    // Lock expired: clear it (stale failures are pruned too).
    rec.lockedUntil = 0;
    pruneAdminFailures(rec, now);
    if (rec.failures.length === 0) adminAuthFailures.delete(ip);
  }
  return false;
}

function recordAdminAuthFailure(ip) {
  const now = Date.now();
  let rec = adminAuthFailures.get(ip);
  if (!rec) {
    rec = { failures: [], lockedUntil: 0 };
    adminAuthFailures.set(ip, rec);
  }
  pruneAdminFailures(rec, now);
  rec.failures.push(now);
  if (rec.failures.length >= ADMIN_AUTH_FAIL_LIMIT) {
    rec.lockedUntil = now + ADMIN_LOCKOUT_MS;
  }
}

function resetAdminAuthFailures(ip) {
  adminAuthFailures.delete(ip);
}

/** Drop stale lockout entries so the map does not grow forever. */
function sweepAdminAuthFailures() {
  const now = Date.now();
  for (const [ip, rec] of adminAuthFailures) {
    if (rec.lockedUntil !== 0 && rec.lockedUntil <= now) rec.lockedUntil = 0;
    pruneAdminFailures(rec, now);
    if (rec.failures.length === 0 && rec.lockedUntil === 0) adminAuthFailures.delete(ip);
  }
}

/**
 * Verify the owner/admin master secret.
 * Returns true ONLY when ADMIN_SECRET is set and non-empty AND the
 * supplied secret is a string AND it matches in constant time.
 * Missing/empty env var -> admin auth ALWAYS fails; there is no fallback
 * and no default secret. Different lengths -> false, never throws.
 */
function verifyAdmin(secret) {
  const expected = process.env.ADMIN_SECRET;
  if (typeof expected !== 'string' || expected.length === 0) return false;
  if (typeof secret !== 'string' || secret.length === 0) return false;
  const a = Buffer.from(secret, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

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
  // Aggregate stats: count the session, accumulate the user's wait.
  const waitSec = user.queuedAt ? (Date.now() - user.queuedAt) / 1000 : 0;
  try { store.recordMatch(waitSec); } catch { /* stats must never break matching */ }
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

/**
 * Remove a listener (admin demote): end their active session with
 * 'listener_removed', re-queue the user peer so they get a new listener,
 * then close the listener's WS with 4403 'demoted'. The listener is taken
 * out of matching FIRST so the re-queued user is never re-matched with
 * the listener being removed. Returns how many connections were closed.
 */
function demoteListenerClients(listenerId) {
  let n = 0;
  for (const c of [...clients.values()]) {
    if (c.role !== 'listener' || c.listenerId !== listenerId) continue;
    n++;
    c.ready = false;
    if (c.sessionId) {
      const session = sessions.get(c.sessionId);
      if (session) {
        const peer = session.user;
        destroySession(session.id, 'listener_removed');
        send(peer.ws, { type: 'end', sessionId: session.id, reason: 'listener_removed' });
        if (peer.role === 'user') {
          peer.queuedAt = Date.now();
          queue.push(peer);
          log('user_requeued', peer.id);
        }
      }
    }
    reject(c.ws, 'demoted', 4403);
  }
  if (n > 0) {
    broadcastQueue();
    tryMatch();
  }
  return n;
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
  client.mood = msg.mood || null;
  // Optional device id (v1.0 APK sends none — missing is allowed and
  // simply means a device ban cannot apply to this client).
  if (msg.deviceId !== undefined) {
    if (typeof msg.deviceId !== 'string' || !DEVICE_ID_RE.test(msg.deviceId)) {
      reject(ws, 'bad_hello', 4400);
      return;
    }
    client.deviceId = msg.deviceId;
  }

  if (msg.role === 'listener') {
    // Owner/admin path: a non-empty adminToken takes the admin path ONLY
    // (no fallback to the invite path, no invite is consumed).
    if (typeof msg.adminToken === 'string' && msg.adminToken.length > 0) {
      if (!verifyAdmin(msg.adminToken)) {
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
      client.admin = true;
      // Stable per-secret listener id, so the admin's rating aggregates
      // across sessions. The hash is irreversible; the secret itself is
      // never stored or logged.
      client.listenerId = 'admin-' + store.sha256Hex(msg.adminToken).slice(0, 24);
      client.ready = true;
      client.lastHeartbeat = Date.now();
      const r = store.getRating(client.listenerId);
      send(ws, { type: 'rating', percent: r.percent, sessions: r.sessions });
      log('listener_connected', client.id);
      tryMatch();
      return;
    }
    // Invite token: server-side verification only. A used, unexpired,
    // unrevoked invite re-verifies to the SAME listenerId (PROTOCOL.md:
    // the listener stays a listener across restarts); only invalid,
    // expired, revoked or demoted invites are refused.
    if (!isStr(msg.inviteToken, 128) || !TOKEN_RE.test(msg.inviteToken)) {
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
      // Demoted listeners get their own close code so the client can
      // show the demoted message (and clear the saved token) instead of
      // the generic invalid-invite one.
      if (res.reason === 'demoted') {
        reject(ws, 'demoted', 4403);
        return;
      }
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
  // Ban enforcement (users only): a banned deviceId, or a hello from a
  // banned IP, is refused. The IP block is a weak secondary signal
  // (shared/NAT IPs can collide) — the device ban is the primary one.
  // A client that sends no deviceId cannot be device-banned.
  if ((client.deviceId && store.isBannedDevice(client.deviceId)) || store.isBannedIp(client.ip)) {
    log('banned_hello', client.id);
    reject(ws, 'banned', 4403);
    return;
  }
  client.role = 'user';
  client.ready = true;
  client.queuedAt = Date.now();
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
  client.queuedAt = Date.now();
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
  try { store.recordRatingStars(msg.stars); } catch { /* stats must never break rating */ }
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
        peer.queuedAt = Date.now();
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
  adminInviteLimiter.sweep();
  adminReadLimiter.sweep();
  adminMutateLimiter.sweep();
  sweepAdminAuthFailures();
}, 60 * 1000);

// ---------------------------------------------------------------------------
// Admin dashboard data (POST /admin/dashboard).
// listeners = union of currently connected listeners (role listener, ready)
// and listenerIds known from the ratings store even when offline.
// The admin's own listenerId ('admin-' + hash prefix) is included when
// connected, and from ratings once rated. No secret or token is involved.
// ---------------------------------------------------------------------------
function buildDashboard() {
  const byId = new Map(); // listenerId -> { listenerId, online, inSession, sessions, percent }
  for (const c of clients.values()) {
    if (c.role === 'listener' && c.ready && c.listenerId) {
      const prev = byId.get(c.listenerId);
      const r = store.getRating(c.listenerId);
      byId.set(c.listenerId, {
        listenerId: c.listenerId,
        online: true,
        // Two connections sharing one listenerId: in session if either is.
        inSession: (prev && prev.inSession) || c.sessionId !== null,
        sessions: r.sessions,
        percent: r.percent,
      });
    }
  }
  const ratings = store.listRatings();
  for (const listenerId of Object.keys(ratings)) {
    if (!byId.has(listenerId)) {
      const r = store.getRating(listenerId);
      byId.set(listenerId, {
        listenerId,
        online: false,
        inSession: false,
        sessions: r.sessions,
        percent: r.percent,
      });
    }
  }
  const listenersOnline = [...clients.values()].filter(
    (c) => c.role === 'listener' && c.ready,
  ).length;
  const now = Date.now();
  const agg = store.getStats();
  const today = new Date().toISOString().slice(0, 10); // UTC day
  const leaderboard = Object.keys(store.listRatings())
    .map((id) => {
      const r = store.getRating(id);
      return { listenerId: id, sessions: r.sessions, percent: r.percent };
    })
    .filter((e) => e.sessions > 0)
    .sort((a, b) => (b.percent - a.percent) || (b.sessions - a.sessions));
  return {
    listeners: [...byId.values()],
    invites: store.listInvites().map((inv) => ({
      hashPrefix: inv.hash.slice(0, 12),
      expiresAt: inv.expiresAt,
      used: inv.used,
    })),
    sessions: [...sessions.values()].map((s) => ({
      sessionId: s.id,
      listenerId: s.listenerId,
      userDeviceId: s.user.deviceId || null,
      userLang: s.user.lang,
      mood: s.user.mood || null,
      convLang: s.user.convLang || null,
      startedAt: s.createdAt,
      durationSec: Math.floor((now - s.createdAt) / 1000),
    })),
    waiting: queue.map((c, i) => ({
      position: i + 1,
      deviceId: c.deviceId || null,
      lang: c.lang,
      convLang: c.convLang || null,
      mood: c.mood || null,
      waitSec: c.queuedAt ? Math.floor((now - c.queuedAt) / 1000) : 0,
    })),
    bans: store.listBans().map((b) => ({ deviceId: b.deviceId, bannedAt: b.bannedAt })),
    demoted: store.listDemoted().map((d) => ({ listenerId: d.listenerId, demotedAt: d.demotedAt })),
    stats: {
      waitingUsers: queue.length,
      activeSessions: sessions.size,
      listenersOnline,
      sessionsToday: agg.sessionsByDay[today] || 0,
      sessionsTotal: agg.totalSessions,
      avgWaitSec: agg.waitSamples > 0 ? Math.round((agg.totalWaitSec / agg.waitSamples) * 10) / 10 : 0,
      avgRatingPercent: agg.ratedSessions > 0
        ? Math.round((agg.totalStars / (agg.ratedSessions * 5)) * 100) : null,
      leaderboard,
    },
  };
}

// ---------------------------------------------------------------------------
// HTTP request handler — ONE function serves both the plain-HTTP and the
// TLS server. Routes: /health and POST /admin/issue-invite,
// POST /admin/dashboard, POST /admin/revoke-invite, POST /admin/demote-listener,
// POST /admin/ban-user, POST /admin/unban-user, POST /admin/end-session,
// POST /admin/broadcast. Everything else is 404. No secret or token is
// ever logged here.
// ---------------------------------------------------------------------------
function handleHttpRequest(req, res) {
  const pathname = (req.url || '/').split('?')[0];
  if (pathname === '/health') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }
  const ADMIN_PATHS = new Set([
    '/admin/issue-invite', '/admin/dashboard', '/admin/revoke-invite',
    '/admin/demote-listener', '/admin/ban-user', '/admin/unban-user',
    '/admin/end-session', '/admin/broadcast',
  ]);
  if (pathname.startsWith('/admin/')) {
    if (!ADMIN_PATHS.has(pathname)) {
      res.writeHead(404);
      res.end();
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(405, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'method_not_allowed' }));
      return;
    }
    let len = 0;
    let oversized = false;
    const chunks = [];
    req.on('data', (chunk) => {
      len += chunk.length;
      if (len > MAX_ADMIN_BODY_BYTES) { oversized = true; return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (oversized) {
        res.writeHead(413, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'body_too_large' }));
        return;
      }
      let body;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'bad_request' }));
        return;
      }
      if (!isPlainObject(body) || typeof body.adminSecret !== 'string'
        || body.adminSecret.length < 1 || body.adminSecret.length > 256) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'bad_request' }));
        return;
      }
      // /admin/revoke-invite only: hashPrefix must be 6..64 hex chars.
      if (pathname === '/admin/revoke-invite') {
        if (typeof body.hashPrefix !== 'string' || !/^[0-9a-fA-F]{6,64}$/.test(body.hashPrefix)) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'bad_request' }));
          return;
        }
      }
      // /admin/demote-listener only: listenerId must be a non-empty string.
      if (pathname === '/admin/demote-listener') {
        if (!isStr(body.listenerId, 128)) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'bad_request' }));
          return;
        }
      }
      // /admin/ban-user and /admin/unban-user only: deviceId 16..64 [A-Za-z0-9_-].
      if (pathname === '/admin/ban-user' || pathname === '/admin/unban-user') {
        if (typeof body.deviceId !== 'string' || !DEVICE_ID_RE.test(body.deviceId)) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'bad_request' }));
          return;
        }
      }
      // /admin/end-session only: sessionId must match the session id format.
      if (pathname === '/admin/end-session') {
        if (!isStr(body.sessionId, 64) || !SESSION_ID_RE.test(body.sessionId)) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'bad_request' }));
          return;
        }
      }
      // /admin/broadcast only: text must be 1..500 chars.
      if (pathname === '/admin/broadcast') {
        if (typeof body.text !== 'string' || body.text.length < 1 || body.text.length > 500) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'bad_request' }));
          return;
        }
      }
      const ip = clientIp(req);
      // Failed-auth lockout is checked BEFORE verifying the secret: a
      // locked-out IP gets 429 even with the correct secret.
      if (isAdminLockedOut(ip)) {
        res.writeHead(429, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'locked_out' }));
        return;
      }
      if (!verifyAdmin(body.adminSecret)) {
        // Event only — the attempted secret is NEVER logged.
        recordAdminAuthFailure(ip);
        log('admin_auth_failed');
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      // A correct secret resets this IP's failure count.
      resetAdminAuthFailures(ip);

      // Success rate limits (separate from the failure lockout):
      // reads 30/min, mutations 10/min per IP. /admin/issue-invite keeps
      // its own stricter 5/min budget (checked in its branch below).
      if (pathname !== '/admin/issue-invite') {
        const isRead = pathname === '/admin/dashboard';
        const limiter = isRead ? adminReadLimiter : adminMutateLimiter;
        const limit = isRead ? ADMIN_READ_PER_MIN_PER_IP : ADMIN_MUTATE_PER_MIN_PER_IP;
        const prefix = isRead ? 'admin-read:' : 'admin-mutate:';
        if (!limiter.allow(prefix + ip, limit, 60 * 1000)) {
          res.writeHead(429, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'rate_limited' }));
          return;
        }
      }

      if (pathname === '/admin/issue-invite') {
        // Success rate limit (5/min per IP) — separate from the lockout.
        if (!adminInviteLimiter.allow('admin-invite:' + ip, ADMIN_INVITE_PER_MIN_PER_IP, 60 * 1000)) {
          res.writeHead(429, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'rate_limited' }));
          return;
        }
        const { token, expiresAt } = store.issueInvite(7);
        log('admin_invite_issued');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ inviteUrl: `tanfis://invite?token=${token}`, expiresAt }));
        return;
      }
      if (pathname === '/admin/dashboard') {
        log('admin_dashboard_viewed');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(buildDashboard()));
        return;
      }
      if (pathname === '/admin/demote-listener') {
        const target = body.listenerId;
        const connected = [...clients.values()].some(
          (c) => c.role === 'listener' && c.listenerId === target,
        );
        const inRatings = Object.prototype.hasOwnProperty.call(store.listRatings(), target);
        const inInvites = store.listInvites().some((inv) => inv.listenerId === target);
        if (!connected && !inRatings && !inInvites) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'not_found' }));
          return;
        }
        // Expire the listener's invite(s) so the token cannot re-enter,
        // record the demotion, and drop any live connection (ending their
        // session and re-queuing the user peer for a new listener).
        store.expireInvitesForListener(target);
        store.demoteListener(target);
        demoteListenerClients(target);
        log('admin_demote', target);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, listenerId: target }));
        return;
      }
      if (pathname === '/admin/ban-user') {
        // IP currently associated with this device's live connection, if any.
        let deviceIp = null;
        for (const c of clients.values()) {
          if (c.deviceId === body.deviceId) { deviceIp = c.ip; break; }
        }
        store.banUser(body.deviceId, deviceIp);
        log('admin_ban'); // event only — no IP in the log line
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, deviceId: body.deviceId }));
        return;
      }
      if (pathname === '/admin/unban-user') {
        if (!store.unbanUser(body.deviceId)) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'not_found' }));
          return;
        }
        log('admin_unban');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (pathname === '/admin/end-session') {
        const s = sessions.get(body.sessionId);
        if (!s) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'not_found' }));
          return;
        }
        // Both sides get the end; NO auto re-queue — the user sees the end
        // screen and can rate (rating window applies normally) + start anew.
        send(s.user.ws, { type: 'end', sessionId: s.id, reason: 'ended_by_admin' });
        send(s.listener.ws, { type: 'end', sessionId: s.id, reason: 'ended_by_admin' });
        destroySession(s.id, 'ended_by_admin');
        log('admin_end_session', s.id);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (pathname === '/admin/broadcast') {
        // Notices go to READY listeners only — users never receive them.
        let delivered = 0;
        for (const c of clients.values()) {
          if (c.role === 'listener' && c.ready) {
            send(c.ws, { type: 'notice', text: body.text });
            delivered++;
          }
        }
        log('admin_broadcast', String(delivered)); // count only — never the text
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, delivered }));
        return;
      }
      // /admin/revoke-invite
      if (!store.revokeInvite(body.hashPrefix)) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'not_found' }));
        return;
      }
      // Prefix only — never a token.
      log('admin_invite_revoked', body.hashPrefix);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, hashPrefix: body.hashPrefix }));
    });
    req.on('error', () => {
      if (!res.writableEnded) {
        try { res.writeHead(400, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: 'bad_request' })); } catch { /* ignore */ }
      }
    });
    return;
  }
  res.writeHead(404);
  res.end();
}

// ---------------------------------------------------------------------------
// Server bootstrap
// ---------------------------------------------------------------------------
let httpServer;
if (TLS_CERT && TLS_KEY) {
  httpServer = https.createServer({
    cert: fs.readFileSync(TLS_CERT),
    key: fs.readFileSync(TLS_KEY),
  }, handleHttpRequest);
  console.log('TLS enabled (direct)');
} else {
  httpServer = http.createServer(handleHttpRequest);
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
    mood: null,
    deviceId: null,
    deviceIp: clientIp(req),
    queuedAt: null,
    admin: false,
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
