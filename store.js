'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const INVITES_FILE = path.join(DATA_DIR, 'invites.json');
const RATINGS_FILE = path.join(DATA_DIR, 'ratings.json');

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
  const token = crypto.randomBytes(32).toString('base64url'); // 43 chars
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
 * Verify a token server-side only. One-time use.
 * @returns {{ ok: true, listenerId: string } | { ok: false, reason: 'invalid'|'used'|'expired' }}
 */
function verifyInvite(token) {
  if (typeof token !== 'string') return { ok: false, reason: 'invalid' };
  const hash = sha256Hex(token);
  const invites = loadInvites();
  const rec = invites[hash];
  if (!rec) return { ok: false, reason: 'invalid' };
  if (rec.used) return { ok: false, reason: 'used' };
  if (Date.now() > rec.expiresAt) return { ok: false, reason: 'expired' };
  // Consume permanently on first successful use.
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
  recordRating,
  getRating,
  listRatings,
  sha256Hex,
};
