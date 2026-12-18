'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const INVITES_FILE = path.join(DATA_DIR, 'invites.json');
const RATINGS_FILE = path.join(DATA_DIR, 'ratings.json');
const BANS_FILE = path.join(DATA_DIR, 'bans.json');
const DEMOTED_FILE = path.join(DATA_DIR, 'demoted.json');
const STATS_FILE = path.join(DATA_DIR, 'stats.json');

function ensureDir() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

/** Atomic JSON write: temp file + rename, so a crash never leaves a half file. */
function writeJsonAtomic(file, obj) {
  ensureDir();
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function readJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}

// ---------------------------------------------------------------------------
// Invite tokens
// ---------------------------------------------------------------------------
// Stored form: { [sha256Hex]: { hash, expiresAt, used, usedAt, listenerId, createdAt } }
// The cleartext token is NEVER stored — only its SHA-256 hash.

function loadInvites() {
  return readJson(INVITES_FILE, {});
}

function saveInvites(invites) {
  writeJsonAtomic(INVITES_FILE, invites);
}

function sha256Hex(token) {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

/**
 * Issue a new invite token. Returns { token, hash, expiresAt }.
 * The token is shown exactly once (to the admin) and never stored.
 */
function issueInvite(days = 7) {
  const token = crypto.randomBytes(64).toString('base64url'); // 86 chars, 512-bit
  const hash = sha256Hex(token);
  const invites = loadInvites();
  const now = Date.now();
  invites[hash] = {
    hash,
    expiresAt: now + days * 24 * 60 * 60 * 1000,
    used: false,
    usedAt: null,
    listenerId: null,
    createdAt: now,
  };
  saveInvites(invites);
  return { token, hash, expiresAt: invites[hash].expiresAt };
}

/**
 * Verify a token server-side only.
 *
 * First successful use BINDS the invite to a fresh random listenerId
 * (used for rating aggregation). The invite is NOT consumed: the same
 * token re-verifies to the SAME listenerId until it expires, is revoked,
 * or its listener is demoted — that is what lets a listener close the
 * app and come back without pasting the link again (PROTOCOL.md).
 *
 * @returns {{ ok: true, listenerId: string, reused?: boolean }
 *          | { ok: false, reason: 'invalid'|'expired'|'demoted' }}
 */
function verifyInvite(token) {
  if (typeof token !== 'string') return { ok: false, reason: 'invalid' };
  const hash = sha256Hex(token);
  const invites = loadInvites();
  const rec = invites[hash];
  if (!rec) return { ok: false, reason: 'invalid' };
  // Demoted first (before expiry): a demoted listener's re-entry must
  // come back as 'demoted' (4403), not as a generic expired invite —
  // the client shows the demoted message and clears the saved token.
  // Belt-and-braces: demote also expires the invite (see below).
  if (rec.listenerId && isDemoted(rec.listenerId)) return { ok: false, reason: 'demoted' };
  // Expired (including revoked invites, whose expiresAt was set to now).
  // >= on purpose: a revoke/demote must block re-entry at once.
  if (Date.now() >= rec.expiresAt) return { ok: false, reason: 'expired' };
  if (rec.used) {
    // Re-entry with the same invite: same identity, so ratings keep
    // aggregating under one listenerId. The token itself is never stored.
    if (!rec.listenerId) return { ok: false, reason: 'invalid' };
    return { ok: true, listenerId: rec.listenerId, reused: true };
  }
  // First successful use: bind a fresh listenerId to this invite.
  rec.used = true;
  rec.usedAt = Date.now();
  rec.listenerId = crypto.randomBytes(16).toString('hex');
  saveInvites(invites);
  return { ok: true, listenerId: rec.listenerId };
}

function revokeInvite(hashPrefix) {
  const invites = loadInvites();
  const key = Object.keys(invites).find((h) => h.startsWith(hashPrefix));
  if (!key) return false;
  invites[key].expiresAt = Date.now(); // expire immediately
  saveInvites(invites);
  return true;
}

function listInvites() {
  return Object.values(loadInvites()).sort((a, b) => b.createdAt - a.createdAt);
}

/**
 * Expire ALL invites whose stored listenerId equals the target (i.e. the
 * used invite(s) that admitted this listener). Returns how many were expired.
 * A demoted listener's token is therefore rejected on re-entry — but note
 * honestly: a demoted listener CAN return if the admin issues them a
 * brand-new invite, which is an admin decision, not a bypass.
 */
function expireInvitesForListener(listenerId) {
  const invites = loadInvites();
  const now = Date.now();
  let n = 0;
  for (const rec of Object.values(invites)) {
    if (rec.listenerId === listenerId && now < rec.expiresAt) {
      rec.expiresAt = now;
      n++;
    }
  }
  if (n > 0) saveInvites(invites);
  return n;
}

// ---------------------------------------------------------------------------
// Bans — persisted: { [deviceId]: { deviceId, bannedAt, ip } }
// ip is the IP associated with the device's live session/queue entry at
// ban time, or null. The IP block is a WEAK secondary signal: shared/NAT
// IPs can cause collateral blocks. A ban is best-effort, not absolute:
// a banned user who reinstalls gets a new device ID and can return.
// ---------------------------------------------------------------------------

function loadBans() {
  return readJson(BANS_FILE, {});
}

function saveBans(bans) {
  writeJsonAtomic(BANS_FILE, bans);
}

function banUser(deviceId, ip) {
  const bans = loadBans();
  bans[deviceId] = { deviceId, bannedAt: Date.now(), ip: ip || null };
  saveBans(bans);
  return bans[deviceId];
}

function unbanUser(deviceId) {
  const bans = loadBans();
  if (!Object.prototype.hasOwnProperty.call(bans, deviceId)) return false;
  delete bans[deviceId];
  saveBans(bans);
  return true;
}

function isBannedDevice(deviceId) {
  if (typeof deviceId !== 'string') return false;
  return Object.prototype.hasOwnProperty.call(loadBans(), deviceId);
}

function isBannedIp(ip) {
  if (typeof ip !== 'string') return false;
  return Object.values(loadBans()).some((b) => b.ip !== null && b.ip === ip);
}

function listBans() {
  return Object.values(loadBans()).sort((a, b) => b.bannedAt - a.bannedAt);
}

// ---------------------------------------------------------------------------
// Demoted listeners — persisted set: { [listenerId]: { listenerId, demotedAt } }
// ---------------------------------------------------------------------------

function loadDemoted() {
  return readJson(DEMOTED_FILE, {});
}

function saveDemoted(demoted) {
  writeJsonAtomic(DEMOTED_FILE, demoted);
}

function demoteListener(listenerId) {
  const demoted = loadDemoted();
  demoted[listenerId] = { listenerId, demotedAt: Date.now() };
  saveDemoted(demoted);
  return demoted[listenerId];
}

function isDemoted(listenerId) {
  return Object.prototype.hasOwnProperty.call(loadDemoted(), listenerId);
}

function listDemoted() {
  return Object.values(loadDemoted()).sort((a, b) => b.demotedAt - a.demotedAt);
}

// ---------------------------------------------------------------------------
// Aggregate stats — persisted: { totalSessions, sessionsByDay: {YYYY-MM-DD: n},
// totalWaitSec, waitSamples, totalStars, ratedSessions }
// NOTE: on free Render the data dir is ephemeral, so these reset on
// restart/redeploy — same as invites and ratings.
// ---------------------------------------------------------------------------

function defaultStats() {
  return { totalSessions: 0, sessionsByDay: {}, totalWaitSec: 0, waitSamples: 0, totalStars: 0, ratedSessions: 0 };
}

function loadStats() {
  const s = readJson(STATS_FILE, null);
  if (!s || typeof s !== 'object') return defaultStats();
  return { ...defaultStats(), ...s, sessionsByDay: s.sessionsByDay || {} };
}

function saveStats(stats) {
  writeJsonAtomic(STATS_FILE, stats);
}

/** Called on every match: counts the session and accumulates the wait. */
function recordMatch(waitSec) {
  const stats = loadStats();
  stats.totalSessions += 1;
  const day = new Date().toISOString().slice(0, 10); // UTC day
  stats.sessionsByDay[day] = (stats.sessionsByDay[day] || 0) + 1;
  if (typeof waitSec === 'number' && Number.isFinite(waitSec) && waitSec >= 0) {
    stats.totalWaitSec += waitSec;
    stats.waitSamples += 1;
  }
  saveStats(stats);
  return stats;
}

/** Called on every successful (non-duplicate) rating. */
function recordRatingStars(stars) {
  const stats = loadStats();
  stats.totalStars += stars;
  stats.ratedSessions += 1;
  saveStats(stats);
  return stats;
}

function getStats() {
  return loadStats();
}

// ---------------------------------------------------------------------------
// Ratings — aggregates only: { [listenerId]: { sessions, stars } }
// No messages, no identities, no per-session records.
// ---------------------------------------------------------------------------

function loadRatings() {
  return readJson(RATINGS_FILE, {});
}

function saveRatings(ratings) {
  writeJsonAtomic(RATINGS_FILE, ratings);
}

function recordRating(listenerId, stars) {
  const ratings = loadRatings();
  const rec = ratings[listenerId] || { sessions: 0, stars: 0 };
  rec.sessions += 1;
  rec.stars += stars;
  ratings[listenerId] = rec;
  saveRatings(ratings);
  return rec;
}

function getRating(listenerId) {
  const rec = loadRatings()[listenerId];
  if (!rec || rec.sessions === 0) return { sessions: 0, percent: null };
  const percent = Math.round((rec.stars / (rec.sessions * 5)) * 100);
  return { sessions: rec.sessions, percent };
}

function listRatings() {
  return loadRatings();
}

module.exports = {
  DATA_DIR,
  issueInvite,
  verifyInvite,
  revokeInvite,
  listInvites,
  expireInvitesForListener,
  recordRating,
  getRating,
  listRatings,
  banUser,
  unbanUser,
  isBannedDevice,
  isBannedIp,
  listBans,
  demoteListener,
  isDemoted,
  listDemoted,
  recordMatch,
  recordRatingStars,
  getStats,
  sha256Hex,
};
