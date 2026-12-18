'use strict';

/**
 * Local integration tests for the venting server.
 *
 * Spawns the real server on a scratch port with a scratch data dir, then
 * drives it with real WebSocket clients and checks:
 *   1. listener with a valid invite is accepted
 *   2. user is matched with the listener
 *   3. opaque signal payloads relay verbatim both ways
 *   4. change-listener re-matches with a DIFFERENT listener
 *   5. end closes the session for both sides
 *   6. post-session star rating is recorded (aggregates only)
 *   7. forged invite is rejected
 *   8. reusing a consumed invite is ACCEPTED (same listenerId — the
 *      invite stays valid until expiry/revoke/demote, PROTOCOL.md)
 *   9. expired invite is rejected
 *  10. oversized signal payload (>64KB) is rejected
 *  11. hello flooding (11 hellos/min from one IP) is rate-limited
 *  12. admin hello with the correct ADMIN_SECRET is accepted
 *  13. admin hello with a wrong secret is rejected (4401)
 *  14. admin hello when ADMIN_SECRET is unset is rejected (4401)
 *  15. POST /admin/issue-invite (correct secret) returns 200 + a usable invite
 *  16. POST /admin/issue-invite (wrong secret) returns 401 with no token
 *  17. POST /admin/issue-invite rate-limited: 6 rapid calls -> at least one 429
 *  18. POST /admin/dashboard (correct secret) returns 200: admin listener
 *      online + in session, stats waitingUsers=1 / activeSessions=1, invites list
 *  19. POST /admin/dashboard (wrong secret) returns 401
 *  20. POST /admin/revoke-invite: revoke an issued invite -> 200, hello with
 *      it rejected 4401; unknown prefix -> 404; wrong secret -> 401; bad prefix -> 400
 *  21. Failed-admin-auth lockout: 5 wrong-secret dashboard attempts -> 401
 *      each; 6th attempt (even with the CORRECT secret) -> 429 locked_out
 *  22. Issue-invite brute force: 6 rapid wrong-secret attempts -> the 6th is 429
 *      (the lockout now applies before auth, closing the previous gap)
 *  23. POST /admin/demote-listener: listener demoted mid-session -> WS closes
 *      4403, user gets 'end' reason 'listener_removed' AND is re-matched with a
 *      different listener; hello with the demoted token -> 4403; unknown -> 404;
 *      wrong secret -> 401; missing listenerId -> 400
 *  24. POST /admin/ban-user + /admin/unban-user: banned deviceId hello -> 4403;
 *      after unban the same deviceId queues again; malformed deviceId -> 400;
 *      wrong secret -> 401; malformed deviceId in hello -> 4400
 *  25. POST /admin/end-session: both sides get 'end' reason 'ended_by_admin',
 *      neither is re-queued; unknown session -> 404; wrong secret -> 401
 *  26. POST /admin/broadcast: both online listeners get the notice exactly,
 *      the user gets nothing, delivered=2; empty/overlong text -> 400
 *  27. Dashboard extended fields: live session + waiting user, sessionsToday/
 *      sessionsTotal=1, avgWaitSec>0, avgRatingPercent null then 100 after a
 *      5-star rating, leaderboard with the listener
 *  28. Wrong secret -> 401 on every new endpoint (demote/ban/unban/end/broadcast),
 *      and the 6th attempt (correct secret) -> 429 locked_out
 *  29. Invite token length: a fresh invite issued via admin.js is 86 chars
 *      (64 random bytes, 512-bit) and works as a normal listener invite
 *  30. Invite token length: an invite issued via POST /admin/issue-invite
 *      is 86 chars and works as a normal listener invite
 *  31. Backward compat: a pre-seeded 32-byte invite (43 chars, hash-only
 *      record in the exact seeded format) is accepted; second hello with
 *      it is accepted too (re-entry, same listener)
 *  32. Wrong token lengths rejected with 4401: 42, 50 and 100 chars
 *  33. Store-level (no WS): verifyInvite returns the SAME listenerId on
 *      re-entry; demote and revoke block re-entry; expired is rejected
 *  34. Revoking a USED invite blocks re-entry (hello after revoke -> 4401)
 *
 * Run: npm test        (or: node test-client.js)
 * Exit code 0 = all tests passed, 1 = any failure.
 */

const { spawn, execFile } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const WebSocket = require('ws');

const PORT = 18080;
const PORT2 = 18081;
const PORT3 = 18082;
const PORT4 = 18083;
const PORT5 = 18084;
const PORT6 = 18085;
const PORT7 = 18086;
const PORT8 = 18087;
const PORT9 = 18088;
const PORT10 = 18089;
const PORT11 = 18090;
const PORT12 = 18091;
const PORT13 = 18092;
const PORT14 = 18093;
const URL = `ws://127.0.0.1:${PORT}`;
const URL2 = `ws://127.0.0.1:${PORT2}`;
const TIMEOUT = 5000;

const tmpDir = fs.mkdtempSync(path.join(__dirname, '.test-tmp-'));
const dataDir = path.join(tmpDir, 'data');

const results = [];
function report(name, ok, detail) {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
}

function waitFor(predicate, timeoutMs = TIMEOUT, label = 'condition') {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const timer = setInterval(() => {
      let v;
      try { v = predicate(); } catch { v = undefined; }
      if (v !== undefined && v !== null && v !== false) {
        clearInterval(timer);
        resolve(v);
      } else if (Date.now() - start > timeoutMs) {
        clearInterval(timer);
        reject(new Error(`timeout waiting for ${label}`));
      }
    }, 25);
  });
}

function waitOpen(ws) {
  return new Promise((resolve, reject) => {
    if (ws.readyState === WebSocket.OPEN) return resolve();
    ws.once('open', resolve);
    ws.once('error', reject);
    setTimeout(() => reject(new Error('connect timeout')), TIMEOUT);
  });
}

function waitClose(ws, timeoutMs = TIMEOUT) {
  return new Promise((resolve) => {
    if (ws.readyState === WebSocket.CLOSED) return resolve({ code: ws._closeCode });
    const t = setTimeout(() => resolve({ code: null, timeout: true }), timeoutMs);
    ws.once('close', (code) => { clearTimeout(t); resolve({ code }); });
  });
}

/** Collect incoming messages per client; wait for a message matching a predicate. */
function makeCollector(ws) {
  const msgs = [];
  const waiters = [];
  ws.on('message', (raw) => {
    let m;
    try { m = JSON.parse(raw.toString('utf8')); } catch { return; }
    msgs.push(m);
    for (let i = waiters.length - 1; i >= 0; i--) {
      if (waiters[i].pred(m)) {
        waiters[i].resolve(m);
        waiters.splice(i, 1);
      }
    }
  });
  return {
    msgs,
    waitFor(pred, timeoutMs = TIMEOUT) {
      const found = msgs.find(pred);
      if (found) return Promise.resolve(found);
      return new Promise((resolve, reject) => {
        const w = { pred, resolve };
        waiters.push(w);
        setTimeout(() => {
          const i = waiters.indexOf(w);
          if (i >= 0) waiters.splice(i, 1);
          reject(new Error('timeout waiting for message'));
        }, timeoutMs);
      });
    },
  };
}

function issueInvite(days = 7) {
  return new Promise((resolve, reject) => {
    execFile(
      process.execPath,
      ['admin.js', 'issue-invite', '--days', String(days)],
      { cwd: __dirname, env: { ...process.env, DATA_DIR: dataDir } },
      (err, stdout) => {
        if (err) return reject(err);
        const m = stdout.match(/INVITE_TOKEN=([A-Za-z0-9_-]+)/);
        if (!m) return reject(new Error(`no token in admin output: ${stdout}`));
        resolve(m[1]);
      },
    );
  });
}

// TEST-ONLY admin secret. Never a production value; production
// ADMIN_SECRET is set in the deployment environment (Render), never here.
const TEST_ADMIN_SECRET = 'test-admin-secret-9f2c41a7e0b6d5';

function startServer(port, dataDirPath, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, PORT: String(port), DATA_DIR: dataDirPath };
    for (const [k, v] of Object.entries(extraEnv)) {
      if (v === undefined) delete env[k];
      else env[k] = v;
    }
    const proc = spawn(process.execPath, ['server.js'], {
      cwd: __dirname,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    const onData = (d) => {
      out += d.toString();
      if (out.includes(`listening on`)) resolve(proc);
    };
    proc.stdout.on('data', onData);
    proc.stderr.on('data', onData);
    proc.on('error', reject);
    setTimeout(() => reject(new Error(`server did not start: ${out}`)), 10000);
  });
}

function stopServer(proc) {
  return new Promise((resolve) => {
    if (!proc || proc.exitCode !== null) return resolve();
    proc.once('exit', resolve);
    proc.kill('SIGTERM');
    setTimeout(() => { try { proc.kill('SIGKILL'); } catch {} resolve(); }, 3000);
  });
}

/** Plain node:http POST helper (no new dependencies). */
function postJson(port, pathStr, obj) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(obj);
    const req = http.request({
      host: '127.0.0.1', port, path: pathStr, method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function main() {
  // ---- 33. Store-level: re-entry keeps the SAME listenerId --------------
  // (no WebSocket here — this pins the identity rule the WS tests rely
  // on: first verify binds the id, later verifies return it unchanged;
  // demote and revoke both block re-entry; expired is rejected.)
  {
    const unitDir = path.join(tmpDir, 'store-unit');
    process.env.DATA_DIR = unitDir; // store.js reads DATA_DIR at require time
    const unitStore = require('./store');
    const t1 = unitStore.issueInvite(7);
    const v1 = unitStore.verifyInvite(t1.token);
    const v2 = unitStore.verifyInvite(t1.token);
    const sameId = v1.ok && v2.ok && v1.listenerId === v2.listenerId && v2.reused === true;
    const forgedUnit = unitStore.verifyInvite('A'.repeat(86));
    const t2 = unitStore.issueInvite(7);
    const v3 = unitStore.verifyInvite(t2.token);
    unitStore.demoteListener(v3.listenerId);
    unitStore.expireInvitesForListener(v3.listenerId);
    const vDemoted = unitStore.verifyInvite(t2.token);
    const t3 = unitStore.issueInvite(7);
    unitStore.verifyInvite(t3.token);
    const prefix3 = unitStore.sha256Hex(t3.token).slice(0, 12);
    unitStore.revokeInvite(prefix3);
    const vRevoked = unitStore.verifyInvite(t3.token);
    const t0 = unitStore.issueInvite(0);
    const vExpired = unitStore.verifyInvite(t0.token);
    report('33. store: re-entry returns the SAME listenerId; demote blocks re-entry (demoted); revoke blocks re-entry (expired); expired rejected; forged rejected',
      sameId && !forgedUnit.ok
      && v3.ok && !vDemoted.ok && vDemoted.reason === 'demoted'
      && !vRevoked.ok && !vExpired.ok,
      `sameId=${sameId} forgedOk=${forgedUnit.ok} demotedReason=${vDemoted.reason} revokedOk=${vRevoked.ok} expiredOk=${vExpired.ok}`);
  }

  const server = await startServer(PORT, dataDir);
  const clients = [];
  const track = (ws) => { clients.push(ws); return ws; };

  try {
    // ---- Setup: three invites (two valid, one expired) -------------------
    const tokenA = await issueInvite(7);
    const tokenB = await issueInvite(7);
    const tokenExpired = await issueInvite(0); // expires immediately

    // ---- 1. Listener with a valid invite is accepted ---------------------
    const listenerA = track(new WebSocket(URL));
    const colA = makeCollector(listenerA);
    await waitOpen(listenerA);
    listenerA.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: tokenA, lang: 'ar' }));
    const ratingMsg = await colA.waitFor((m) => m.type === 'rating');
    report('1. listener with valid invite accepted', true, `rating sessions=${ratingMsg.sessions}`);

    // ---- 2. User is matched with the listener -----------------------------
    const user = track(new WebSocket(URL));
    const colU = makeCollector(user);
    await waitOpen(user);
    user.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar', mood: 'sad', convLang: 'ar' }));
    const matchedU = await colU.waitFor((m) => m.type === 'matched');
    const matchedA = await colA.waitFor((m) => m.type === 'matched');
    const sessionId = matchedU.sessionId;
    const matchOk = matchedA.sessionId === sessionId
      && matchedU.peerRole === 'listener' && matchedA.peerRole === 'user';
    report('2. user matched with listener', matchOk, `sessionId=${sessionId.slice(0, 12)}…`);

    // ---- 3. Opaque signal payloads relay verbatim both ways ---------------
    const payload1 = JSON.stringify({ sdp: 'fake-offer', ice: ['a', 'b'], opaque: 'X'.repeat(100) });
    user.send(JSON.stringify({ type: 'signal', sessionId, payload: payload1 }));
    const sigA = await colA.waitFor((m) => m.type === 'signal');
    const payload2 = JSON.stringify({ sdp: 'fake-answer', opaque: 'Y'.repeat(50) });
    listenerA.send(JSON.stringify({ type: 'signal', sessionId, payload: payload2 }));
    const sigU = await colU.waitFor((m) => m.type === 'signal');
    report('3. signal payloads relay verbatim both ways',
      sigA.payload === payload1 && sigU.payload === payload2 && sigA.sessionId === sessionId);

    // ---- 4. Change listener re-matches with a DIFFERENT listener ----------
    const listenerB = track(new WebSocket(URL));
    const colB = makeCollector(listenerB);
    await waitOpen(listenerB);
    listenerB.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: tokenB, lang: 'ar' }));
    await colB.waitFor((m) => m.type === 'rating');
    user.send(JSON.stringify({ type: 'change', sessionId }));
    const endA = await colA.waitFor((m) => m.type === 'end');
    const matchedU2 = await colU.waitFor((m) => m.type === 'matched' && m.sessionId !== sessionId);
    const matchedB = await colB.waitFor((m) => m.type === 'matched');
    const sessionId2 = matchedU2.sessionId;
    const changeOk = endA.sessionId === sessionId && matchedB.sessionId === sessionId2
      && matchedU2.peerRole === 'listener';
    report('4. change re-matches with a different listener', changeOk, `new sessionId=${sessionId2.slice(0, 12)}…`);

    // ---- 5. End closes the session for both sides -------------------------
    user.send(JSON.stringify({ type: 'end', sessionId: sessionId2, reason: 'done' }));
    const endB = await colB.waitFor((m) => m.type === 'end' && m.sessionId === sessionId2);
    report('5. end closes session for both sides', endB.reason === 'done');

    // ---- 6. Post-session star rating is recorded (aggregates only) --------
    user.send(JSON.stringify({ type: 'rate', sessionId: sessionId2, stars: 5 }));
    await colU.waitFor((m) => m.type === 'rated');
    const ratings = await waitFor(() => {
      try {
        const r = JSON.parse(fs.readFileSync(path.join(dataDir, 'ratings.json'), 'utf8'));
        const ids = Object.keys(r);
        return ids.length === 1 && r[ids[0]].sessions === 1 && r[ids[0]].stars === 5 ? r : null;
      } catch { return null; }
    }, TIMEOUT, 'ratings file update');
    const ratingOk = !!ratings && Object.values(ratings)[0].sessions === 1;
    report('6. post-session star rating recorded (aggregates only)', ratingOk,
      `ratings.json: ${JSON.stringify(Object.values(ratings || {})[0] || {})}`);

    // ---- 7. Forged invite is rejected --------------------------------------
    const forged = track(new WebSocket(URL));
    await waitOpen(forged);
    forged.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: 'A'.repeat(43), lang: 'ar' }));
    const closedForged = await waitClose(forged);
    report('7. forged invite rejected', closedForged.code === 4401, `close code=${closedForged.code}`);

    // ---- 8. Reusing a consumed invite is ACCEPTED (same listener) -------
    // First use binds the listenerId; the same token re-verifies to the
    // same listener until it expires, is revoked, or is demoted
    // (PROTOCOL.md) — that is what lets a listener close the app and
    // come back without pasting the link again.
    const reuse = track(new WebSocket(URL));
    const colReuse = makeCollector(reuse);
    await waitOpen(reuse);
    reuse.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: tokenA, lang: 'ar' }));
    let reuseAccepted = false;
    try { await colReuse.waitFor((m) => m.type === 'rating'); reuseAccepted = true; } catch { reuseAccepted = false; }
    report('8. reused invite accepted (same listener, still in listening mode)', reuseAccepted,
      `accepted=${reuseAccepted}`);
    try { reuse.close(); } catch { /* ignore */ }

    // ---- 9. Expired invite is rejected -------------------------------------
    const expired = track(new WebSocket(URL));
    await waitOpen(expired);
    expired.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: tokenExpired, lang: 'ar' }));
    const closedExpired = await waitClose(expired);
    report('9. expired invite rejected', closedExpired.code === 4401, `close code=${closedExpired.code}`);

    // ---- 10. Oversized signal payload (>64KB) is rejected ------------------
    const tokenD = await issueInvite(7);
    const listenerD = track(new WebSocket(URL));
    const colD = makeCollector(listenerD);
    await waitOpen(listenerD);
    listenerD.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: tokenD, lang: 'ar' }));
    await colD.waitFor((m) => m.type === 'rating');
    const user2 = track(new WebSocket(URL));
    const colU2 = makeCollector(user2);
    await waitOpen(user2);
    user2.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'en' }));
    const m2 = await colU2.waitFor((m) => m.type === 'matched');
    const bigPayload = 'Z'.repeat(65 * 1024); // just over the 64KB app limit, under the WS frame cap
    user2.send(JSON.stringify({ type: 'signal', sessionId: m2.sessionId, payload: bigPayload }));
    const closedBig = await waitClose(user2);
    // App-level rejection: close 4413 (payload_too_large).
    const bigOk = closedBig.code === 4413;
    report('10. oversized signal payload (>64KB) rejected', bigOk, `close code=${closedBig.code}`);
    // The peer must NOT have received the oversized payload.
    const leaked = colD.msgs.some((m) => m.type === 'signal' && m.payload && m.payload.length > 64 * 1024);
    report('10b. oversized payload never reached the peer', !leaked);

    // ---- 11. Hello flooding is rate-limited (fresh server, fresh limits) ---
    await stopServer(server);
    const dataDir2 = path.join(tmpDir, 'data2');
    const server2 = await startServer(PORT2, dataDir2);
    try {
      const flood = [];
      let rejected = 0;
      let accepted = 0;
      for (let i = 0; i < 11; i++) {
        const ws = track(new WebSocket(URL2));
        flood.push(ws);
        await waitOpen(ws);
        ws.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar' }));
        const res = await Promise.race([
          waitClose(ws, 1500).then((c) => ({ closed: true, code: c.code })),
          new Promise((r) => setTimeout(() => r({ closed: false }), 300)),
        ]);
        if (res.closed) rejected++;
        else accepted++;
      }
      // 10 hellos/min allowed, the 11th must be rejected (4429).
      report('11. hello flooding rate-limited (11th hello rejected)', rejected >= 1 && accepted === 10,
        `accepted=${accepted} rejected=${rejected}`);
      flood.forEach((ws) => { try { ws.close(); } catch {} });
    } finally {
      await stopServer(server2);
    }

    // ---- 12-17. Owner/admin mode -------------------------------------------
    const dataDir3 = path.join(tmpDir, 'data3');
    const server3 = await startServer(PORT3, dataDir3, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    const adminClients = [];
    const trackAdmin = (ws) => { adminClients.push(ws); return ws; };
    try {
      // ---- 12. Admin hello with the correct secret is accepted --------------
      const adminL = trackAdmin(new WebSocket(`ws://127.0.0.1:${PORT3}`));
      const colAdmin = makeCollector(adminL);
      await waitOpen(adminL);
      adminL.send(JSON.stringify({ type: 'hello', role: 'listener', adminToken: TEST_ADMIN_SECRET, lang: 'ar' }));
      const adminRating = await colAdmin.waitFor((m) => m.type === 'rating');
      report('12. admin hello with correct secret accepted', adminRating.sessions === 0,
        `rating sessions=${adminRating.sessions}`);

      // ---- 13. Admin hello with a wrong secret is rejected ------------------
      const wrongAdmin = trackAdmin(new WebSocket(`ws://127.0.0.1:${PORT3}`));
      await waitOpen(wrongAdmin);
      wrongAdmin.send(JSON.stringify({ type: 'hello', role: 'listener', adminToken: 'test-admin-secret-WRONG', lang: 'ar' }));
      const closedWrong = await waitClose(wrongAdmin);
      report('13. admin hello with wrong secret rejected', closedWrong.code === 4401, `close code=${closedWrong.code}`);

      // ---- 14. Admin hello when ADMIN_SECRET is unset is rejected -----------
      // (fresh server on another port, started WITHOUT the env var at all)
      const dataDir4 = path.join(tmpDir, 'data4');
      const server4 = await startServer(PORT4, dataDir4, { ADMIN_SECRET: undefined });
      try {
        const noEnvAdmin = trackAdmin(new WebSocket(`ws://127.0.0.1:${PORT4}`));
        await waitOpen(noEnvAdmin);
        noEnvAdmin.send(JSON.stringify({ type: 'hello', role: 'listener', adminToken: TEST_ADMIN_SECRET, lang: 'ar' }));
        const closedNoEnv = await waitClose(noEnvAdmin);
        report('14. admin hello when ADMIN_SECRET is unset rejected', closedNoEnv.code === 4401, `close code=${closedNoEnv.code}`);
      } finally {
        await stopServer(server4);
      }

      // ---- 15. POST /admin/issue-invite (correct secret) -> 200 + usable invite
      const issueRes = await postJson(PORT3, '/admin/issue-invite', { adminSecret: TEST_ADMIN_SECRET });
      let issueOk = false;
      let inviteToken = null;
      if (issueRes.status === 200) {
        try {
          const parsed = JSON.parse(issueRes.body);
          // NOTE: this file shadows the global `URL` with a ws:// string
          // constant, so parse the token out of the invite URL by hand.
          const m = typeof parsed.inviteUrl === 'string'
            ? parsed.inviteUrl.match(/^tanfis:\/\/invite\?token=([A-Za-z0-9_-]+)$/) : null;
          inviteToken = m ? m[1] : null;
          issueOk = typeof parsed.inviteUrl === 'string'
            && parsed.inviteUrl.startsWith('tanfis://invite?token=')
            && typeof parsed.expiresAt === 'number'
            && typeof inviteToken === 'string' && inviteToken.length === 86;
        } catch { issueOk = false; }
      }
      let inviteWorks = false;
      if (inviteToken) {
        const invL = trackAdmin(new WebSocket(`ws://127.0.0.1:${PORT3}`));
        const colInv = makeCollector(invL);
        await waitOpen(invL);
        invL.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken, lang: 'ar' }));
        try { await colInv.waitFor((m) => m.type === 'rating'); inviteWorks = true; } catch { inviteWorks = false; }
      }
      report('15. POST /admin/issue-invite (correct secret) returns 200 + usable invite',
        issueRes.status === 200 && issueOk && inviteWorks,
        `status=${issueRes.status} inviteAccepted=${inviteWorks}`);

      // ---- 16. POST /admin/issue-invite (wrong secret) -> 401, no token -----
      const badRes = await postJson(PORT3, '/admin/issue-invite', { adminSecret: 'test-admin-secret-WRONG' });
      report('16. POST /admin/issue-invite (wrong secret) returns 401 with no token',
        badRes.status === 401 && !badRes.body.includes('tanfis://') && !badRes.body.includes('inviteUrl'),
        `status=${badRes.status} body=${badRes.body}`);

      // ---- 17. Issue-invite rate limit: 6 rapid calls -> at least one 429 ---
      // (test 15 already consumed 1 of the 5/min, so 4 more succeed, then 429s)
      const statuses = [];
      let count429 = 0;
      for (let i = 0; i < 6; i++) {
        const r = await postJson(PORT3, '/admin/issue-invite', { adminSecret: TEST_ADMIN_SECRET });
        statuses.push(r.status);
        if (r.status === 429) count429++;
      }
      report('17. issue-invite rate-limited (6 rapid calls, 5/min)', count429 >= 1,
        `statuses=[${statuses.join(',')}]`);
    } finally {
      adminClients.forEach((ws) => { try { ws.terminate(); } catch {} });
      await stopServer(server3);
    }

    // ---- 18-20. Admin dashboard + revoke (fresh server, fresh budgets) ----
    const dataDir5 = path.join(tmpDir, 'data5');
    const server5 = await startServer(PORT5, dataDir5, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    const dashClients = [];
    try {
      const expectedAdminId = 'admin-' + crypto.createHash('sha256').update(TEST_ADMIN_SECRET, 'utf8').digest('hex').slice(0, 24);

      // Issue one invite first so the dashboard has an invite to list.
      const issue5 = await postJson(PORT5, '/admin/issue-invite', { adminSecret: TEST_ADMIN_SECRET });
      let token5 = null;
      if (issue5.status === 200) {
        const m = JSON.parse(issue5.body).inviteUrl.match(/^tanfis:\/\/invite\?token=([A-Za-z0-9_-]+)$/);
        token5 = m ? m[1] : null;
      }
      const expectedPrefix = token5
        ? crypto.createHash('sha256').update(token5, 'utf8').digest('hex').slice(0, 12) : null;

      // Admin listener connects, then user1 matches with them, then user2 queues.
      const admin5 = dashClients[0] = new WebSocket(`ws://127.0.0.1:${PORT5}`);
      const colAdmin5 = makeCollector(admin5);
      await waitOpen(admin5);
      admin5.send(JSON.stringify({ type: 'hello', role: 'listener', adminToken: TEST_ADMIN_SECRET, lang: 'ar' }));
      await colAdmin5.waitFor((m) => m.type === 'rating');
      const user5a = dashClients[1] = new WebSocket(`ws://127.0.0.1:${PORT5}`);
      const colU5a = makeCollector(user5a);
      await waitOpen(user5a);
      user5a.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar' }));
      await colU5a.waitFor((m) => m.type === 'matched');
      await colAdmin5.waitFor((m) => m.type === 'matched');
      const user5b = dashClients[2] = new WebSocket(`ws://127.0.0.1:${PORT5}`);
      const colU5b = makeCollector(user5b);
      await waitOpen(user5b);
      user5b.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar' }));
      const queued5b = await colU5b.waitFor((m) => m.type === 'queued');

      // ---- 18. Dashboard (correct secret): listeners, invites, stats ------
      const dashRes = await postJson(PORT5, '/admin/dashboard', { adminSecret: TEST_ADMIN_SECRET });
      let dashOk = false;
      let dashDetail = `status=${dashRes.status}`;
      if (dashRes.status === 200) {
        try {
          const d = JSON.parse(dashRes.body);
          const adminEntry = Array.isArray(d.listeners)
            ? d.listeners.find((l) => l.listenerId === expectedAdminId) : undefined;
          const inviteEntry = Array.isArray(d.invites)
            ? d.invites.find((i) => i.hashPrefix === expectedPrefix) : undefined;
          dashOk = !!adminEntry && adminEntry.online === true && adminEntry.inSession === true
            && adminEntry.sessions === 0 && adminEntry.percent === null
            && !!inviteEntry && inviteEntry.used === false && typeof inviteEntry.expiresAt === 'number'
            && d.stats && d.stats.waitingUsers === 1 && d.stats.activeSessions === 1
            && d.stats.listenersOnline === 1 && queued5b.position === 1;
          dashDetail = `admin online=${adminEntry && adminEntry.online} inSession=${adminEntry && adminEntry.inSession} `
            + `stats=${JSON.stringify(d.stats)} invites=${(d.invites || []).length}`;
        } catch { dashOk = false; }
      }
      report('18. POST /admin/dashboard (correct secret) lists admin listener online+in session, stats waitingUsers=1/activeSessions=1, invites list',
        dashRes.status === 200 && dashOk, dashDetail);

      // ---- 19. Dashboard (wrong secret) -> 401 ------------------------------
      const dashBad = await postJson(PORT5, '/admin/dashboard', { adminSecret: 'test-admin-secret-WRONG' });
      report('19. POST /admin/dashboard (wrong secret) returns 401',
        dashBad.status === 401 && !dashBad.body.includes('listeners'),
        `status=${dashBad.status} body=${dashBad.body}`);

      // ---- 20. Revoke flow ---------------------------------------------------
      const issue20 = await postJson(PORT5, '/admin/issue-invite', { adminSecret: TEST_ADMIN_SECRET });
      let token20 = null;
      if (issue20.status === 200) {
        const m = JSON.parse(issue20.body).inviteUrl.match(/^tanfis:\/\/invite\?token=([A-Za-z0-9_-]+)$/);
        token20 = m ? m[1] : null;
      }
      const prefix20 = token20
        ? crypto.createHash('sha256').update(token20, 'utf8').digest('hex').slice(0, 12) : null;
      let revokeOk = false;
      let revokeDetail = `issueStatus=${issue20.status}`;
      if (token20) {
        const revRes = await postJson(PORT5, '/admin/revoke-invite', { adminSecret: TEST_ADMIN_SECRET, hashPrefix: prefix20 });
        let revBodyOk = false;
        try {
          const b = JSON.parse(revRes.body);
          revBodyOk = b.ok === true && b.hashPrefix === prefix20;
        } catch { revBodyOk = false; }
        // Hello with the revoked token must now be rejected (4401).
        const revL = dashClients[3] = new WebSocket(`ws://127.0.0.1:${PORT5}`);
        await waitOpen(revL);
        revL.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: token20, lang: 'ar' }));
        const closedRev = await waitClose(revL);
        // Unknown prefix -> 404; wrong secret -> 401; bad prefix -> 400.
        const rev404 = await postJson(PORT5, '/admin/revoke-invite', { adminSecret: TEST_ADMIN_SECRET, hashPrefix: 'deadbeef1234' });
        const rev401 = await postJson(PORT5, '/admin/revoke-invite', { adminSecret: 'test-admin-secret-WRONG', hashPrefix: prefix20 });
        const rev400 = await postJson(PORT5, '/admin/revoke-invite', { adminSecret: TEST_ADMIN_SECRET, hashPrefix: 'zz' });
        revokeOk = revRes.status === 200 && revBodyOk && closedRev.code === 4401
          && rev404.status === 404 && rev401.status === 401 && rev400.status === 400;
        revokeDetail = `revoke=${revRes.status} helloAfterRevoke=${closedRev.code} unknown=${rev404.status} wrongSecret=${rev401.status} badPrefix=${rev400.status}`;
      }
      report('20. POST /admin/revoke-invite revokes (200), hello with revoked token rejected 4401, unknown 404, wrong secret 401, bad prefix 400',
        revokeOk, revokeDetail);
    } finally {
      dashClients.forEach((ws) => { try { ws.terminate(); } catch {} });
      await stopServer(server5);
    }

    // ---- 21. Failed-admin-auth lockout (fresh server, fresh IP budget) ------
    const dataDir6 = path.join(tmpDir, 'data6');
    const server6 = await startServer(PORT6, dataDir6, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    try {
      const lockStatuses = [];
      for (let i = 0; i < 5; i++) {
        const r = await postJson(PORT6, '/admin/dashboard', { adminSecret: 'test-admin-secret-WRONG' });
        lockStatuses.push(r.status);
      }
      const sixth = await postJson(PORT6, '/admin/dashboard', { adminSecret: TEST_ADMIN_SECRET });
      report('21. failed-admin-auth lockout: 5 wrong-secret attempts -> 401 each; 6th (even correct secret) -> 429 locked_out',
        lockStatuses.every((s) => s === 401) && sixth.status === 429 && sixth.body.includes('locked_out'),
        `wrongStatuses=[${lockStatuses.join(',')}] sixth=${sixth.status} body=${sixth.body}`);
    } finally {
      await stopServer(server6);
    }

    // ---- 22. Issue-invite brute force now hits the lockout -------------------
    const dataDir7 = path.join(tmpDir, 'data7');
    const server7 = await startServer(PORT7, dataDir7, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    try {
      const bfStatuses = [];
      for (let i = 0; i < 6; i++) {
        const r = await postJson(PORT7, '/admin/issue-invite', { adminSecret: 'test-admin-secret-WRONG' });
        bfStatuses.push(r.status);
      }
      report('22. issue-invite brute force: 6 rapid wrong-secret attempts -> 5x401 then 429 (lockout applies before auth)',
        bfStatuses.slice(0, 5).every((s) => s === 401) && bfStatuses[5] === 429,
        `statuses=[${bfStatuses.join(',')}]`);
    } finally {
      await stopServer(server7);
    }

    // ---- 23. Demote mid-session (fresh server) --------------------------------
    const dataDir8 = path.join(tmpDir, 'data8');
    const server8 = await startServer(PORT8, dataDir8, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    const demoteClients = [];
    try {
      const token8a = await new Promise((resolve, reject) => {
        execFile(process.execPath, ['admin.js', 'issue-invite', '--days', '7'],
          { cwd: __dirname, env: { ...process.env, DATA_DIR: dataDir8 } },
          (err, stdout) => {
            if (err) return reject(err);
            const m = stdout.match(/INVITE_TOKEN=([A-Za-z0-9_-]+)/);
            m ? resolve(m[1]) : reject(new Error('no token'));
          });
      });
      const token8b = await new Promise((resolve, reject) => {
        execFile(process.execPath, ['admin.js', 'issue-invite', '--days', '7'],
          { cwd: __dirname, env: { ...process.env, DATA_DIR: dataDir8 } },
          (err, stdout) => {
            if (err) return reject(err);
            const m = stdout.match(/INVITE_TOKEN=([A-Za-z0-9_-]+)/);
            m ? resolve(m[1]) : reject(new Error('no token'));
          });
      });
      const listener8a = demoteClients[0] = new WebSocket(`ws://127.0.0.1:${PORT8}`);
      const col8a = makeCollector(listener8a);
      await waitOpen(listener8a);
      listener8a.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: token8a, lang: 'ar' }));
      await col8a.waitFor((m) => m.type === 'rating');
      const listener8b = demoteClients[1] = new WebSocket(`ws://127.0.0.1:${PORT8}`);
      const col8b = makeCollector(listener8b);
      await waitOpen(listener8b);
      listener8b.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: token8b, lang: 'ar' }));
      await col8b.waitFor((m) => m.type === 'rating');
      const user8 = demoteClients[2] = new WebSocket(`ws://127.0.0.1:${PORT8}`);
      const colU8 = makeCollector(user8);
      await waitOpen(user8);
      user8.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar' }));
      const matched8 = await colU8.waitFor((m) => m.type === 'matched');
      await col8a.waitFor((m) => m.type === 'matched');
      // Listener A's id comes from the dashboard (in-session entry).
      const dash8 = await postJson(PORT8, '/admin/dashboard', { adminSecret: TEST_ADMIN_SECRET });
      let listenerId8 = null;
      if (dash8.status === 200) {
        const d = JSON.parse(dash8.body);
        const e = (d.listeners || []).find((l) => l.inSession === true);
        listenerId8 = e ? e.listenerId : null;
      }
      let demoteOk = false;
      let demoteDetail = `listenerId=${listenerId8}`;
      if (listenerId8) {
        const demRes = await postJson(PORT8, '/admin/demote-listener', { adminSecret: TEST_ADMIN_SECRET, listenerId: listenerId8 });
        const closed8a = await waitClose(listener8a);
        const end8 = await colU8.waitFor((m) => m.type === 'end' && m.reason === 'listener_removed');
        const rematched8 = await colU8.waitFor((m) => m.type === 'matched' && m.sessionId !== matched8.sessionId);
        await col8b.waitFor((m) => m.type === 'matched' && m.sessionId === rematched8.sessionId);
        // Hello with the demoted listener's token -> 4403 (demoted, not
        // the generic 4401): the client shows the demoted message and
        // clears the saved token.
        const rejoin8 = demoteClients[3] = new WebSocket(`ws://127.0.0.1:${PORT8}`);
        await waitOpen(rejoin8);
        rejoin8.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: token8a, lang: 'ar' }));
        const closedRejoin = await waitClose(rejoin8);
        const dem404 = await postJson(PORT8, '/admin/demote-listener', { adminSecret: TEST_ADMIN_SECRET, listenerId: 'no-such-listener-id' });
        const dem401 = await postJson(PORT8, '/admin/demote-listener', { adminSecret: 'test-admin-secret-WRONG', listenerId: listenerId8 });
        const dem400 = await postJson(PORT8, '/admin/demote-listener', { adminSecret: TEST_ADMIN_SECRET });
        let demBodyOk = false;
        try { const b = JSON.parse(demRes.body); demBodyOk = b.ok === true && b.listenerId === listenerId8; } catch {}
        demoteOk = demRes.status === 200 && demBodyOk && closed8a.code === 4403
          && end8.sessionId === matched8.sessionId && !!rematched8
          && closedRejoin.code === 4403 && dem404.status === 404
          && dem401.status === 401 && dem400.status === 400;
        demoteDetail = `demote=${demRes.status} listenerClose=${closed8a.code} rematched=${rematched8.sessionId.slice(0, 8)}… rejoin=${closedRejoin.code} unknown=${dem404.status} wrongSecret=${dem401.status} badBody=${dem400.status}`;
      }
      report('23. demote mid-session: listener WS closes 4403, user gets end listener_removed + re-matched with a different listener; rejoin 4403 (demoted), unknown 404, wrong secret 401, bad body 400',
        demoteOk, demoteDetail);
    } finally {
      demoteClients.forEach((ws) => { try { ws.terminate(); } catch {} });
      await stopServer(server8);
    }

    // ---- 24. Ban / unban (fresh server) ---------------------------------------
    const dataDir9 = path.join(tmpDir, 'data9');
    const server9 = await startServer(PORT9, dataDir9, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    const banClients = [];
    try {
      const BAN_DEVICE = 'ban-test-device-01';
      const user9a = banClients[0] = new WebSocket(`ws://127.0.0.1:${PORT9}`);
      const col9a = makeCollector(user9a);
      await waitOpen(user9a);
      user9a.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar', deviceId: BAN_DEVICE }));
      await col9a.waitFor((m) => m.type === 'queued');
      const banRes = await postJson(PORT9, '/admin/ban-user', { adminSecret: TEST_ADMIN_SECRET, deviceId: BAN_DEVICE });
      const user9b = banClients[1] = new WebSocket(`ws://127.0.0.1:${PORT9}`);
      await waitOpen(user9b);
      user9b.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar', deviceId: BAN_DEVICE }));
      const closedBanned = await waitClose(user9b);
      const unbanRes = await postJson(PORT9, '/admin/unban-user', { adminSecret: TEST_ADMIN_SECRET, deviceId: BAN_DEVICE });
      const user9c = banClients[2] = new WebSocket(`ws://127.0.0.1:${PORT9}`);
      const col9c = makeCollector(user9c);
      await waitOpen(user9c);
      user9c.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar', deviceId: BAN_DEVICE }));
      const queued9c = await col9c.waitFor((m) => m.type === 'queued');
      const unban404 = await postJson(PORT9, '/admin/unban-user', { adminSecret: TEST_ADMIN_SECRET, deviceId: BAN_DEVICE });
      const ban400 = await postJson(PORT9, '/admin/ban-user', { adminSecret: TEST_ADMIN_SECRET, deviceId: 'short' });
      const ban401 = await postJson(PORT9, '/admin/ban-user', { adminSecret: 'test-admin-secret-WRONG', deviceId: BAN_DEVICE });
      // Malformed deviceId inside hello -> 4400 bad_hello.
      const badDev = banClients[3] = new WebSocket(`ws://127.0.0.1:${PORT9}`);
      await waitOpen(badDev);
      badDev.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar', deviceId: 'short' }));
      const closedBadDev = await waitClose(badDev);
      const banOk = banRes.status === 200 && closedBanned.code === 4403
        && unbanRes.status === 200 && !!queued9c && unban404.status === 404
        && ban400.status === 400 && ban401.status === 401 && closedBadDev.code === 4400;
      report('24. ban/unban: banned deviceId hello -> 4403; after unban it queues again; unban unknown 404, ban malformed 400, wrong secret 401, malformed deviceId in hello 4400',
        banOk, `ban=${banRes.status} bannedClose=${closedBanned.code} unban=${unbanRes.status} requeue=${!!queued9c} unbanUnknown=${unban404.status} ban400=${ban400.status} ban401=${ban401.status} helloBadDevice=${closedBadDev.code}`);
    } finally {
      banClients.forEach((ws) => { try { ws.terminate(); } catch {} });
      await stopServer(server9);
    }

    // ---- 25. Admin end-session (fresh server) ---------------------------------
    const dataDir10 = path.join(tmpDir, 'data10');
    const server10 = await startServer(PORT10, dataDir10, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    const endClients = [];
    try {
      const token10 = await new Promise((resolve, reject) => {
        execFile(process.execPath, ['admin.js', 'issue-invite', '--days', '7'],
          { cwd: __dirname, env: { ...process.env, DATA_DIR: dataDir10 } },
          (err, stdout) => {
            if (err) return reject(err);
            const m = stdout.match(/INVITE_TOKEN=([A-Za-z0-9_-]+)/);
            m ? resolve(m[1]) : reject(new Error('no token'));
          });
      });
      const listener10 = endClients[0] = new WebSocket(`ws://127.0.0.1:${PORT10}`);
      const col10 = makeCollector(listener10);
      await waitOpen(listener10);
      listener10.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: token10, lang: 'ar' }));
      await col10.waitFor((m) => m.type === 'rating');
      const user10 = endClients[1] = new WebSocket(`ws://127.0.0.1:${PORT10}`);
      const colU10 = makeCollector(user10);
      await waitOpen(user10);
      user10.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar' }));
      const matched10 = await colU10.waitFor((m) => m.type === 'matched');
      await col10.waitFor((m) => m.type === 'matched');
      const endRes = await postJson(PORT10, '/admin/end-session', { adminSecret: TEST_ADMIN_SECRET, sessionId: matched10.sessionId });
      const endU10 = await colU10.waitFor((m) => m.type === 'end' && m.reason === 'ended_by_admin');
      const endL10 = await col10.waitFor((m) => m.type === 'end' && m.reason === 'ended_by_admin');
      // Neither side is re-queued: no new 'matched' within 500ms.
      await new Promise((r) => setTimeout(r, 500));
      const rematched10 = colU10.msgs.some((m) => m.type === 'matched' && m.sessionId !== matched10.sessionId)
        || col10.msgs.some((m) => m.type === 'matched' && m.sessionId !== matched10.sessionId);
      const end404 = await postJson(PORT10, '/admin/end-session', { adminSecret: TEST_ADMIN_SECRET, sessionId: 'Z'.repeat(22) });
      const end401 = await postJson(PORT10, '/admin/end-session', { adminSecret: 'test-admin-secret-WRONG', sessionId: matched10.sessionId });
      const end400 = await postJson(PORT10, '/admin/end-session', { adminSecret: TEST_ADMIN_SECRET, sessionId: 'bad!' });
      const endOk = endRes.status === 200 && endU10.sessionId === matched10.sessionId
        && endL10.sessionId === matched10.sessionId && !rematched10
        && end404.status === 404 && end401.status === 401 && end400.status === 400;
      report('25. admin end-session: both sides get end ended_by_admin, neither re-queued; unknown 404, wrong secret 401, bad id 400',
        endOk, `end=${endRes.status} rematched=${rematched10} unknown=${end404.status} wrongSecret=${end401.status} badId=${end400.status}`);
    } finally {
      endClients.forEach((ws) => { try { ws.terminate(); } catch {} });
      await stopServer(server10);
    }

    // ---- 26. Broadcast (fresh server) -----------------------------------------
    const dataDir11 = path.join(tmpDir, 'data11');
    const server11 = await startServer(PORT11, dataDir11, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    const bcClients = [];
    try {
      const mkInvite11 = () => new Promise((resolve, reject) => {
        execFile(process.execPath, ['admin.js', 'issue-invite', '--days', '7'],
          { cwd: __dirname, env: { ...process.env, DATA_DIR: dataDir11 } },
          (err, stdout) => {
            if (err) return reject(err);
            const m = stdout.match(/INVITE_TOKEN=([A-Za-z0-9_-]+)/);
            m ? resolve(m[1]) : reject(new Error('no token'));
          });
      });
      const cols11 = [];
      for (let i = 0; i < 2; i++) {
        const tok = await mkInvite11();
        const ws = bcClients[i] = new WebSocket(`ws://127.0.0.1:${PORT11}`);
        cols11[i] = makeCollector(ws);
        await waitOpen(ws);
        ws.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: tok, lang: 'ar' }));
        await cols11[i].waitFor((m) => m.type === 'rating');
      }
      const user11 = bcClients[2] = new WebSocket(`ws://127.0.0.1:${PORT11}`);
      const colU11 = makeCollector(user11);
      await waitOpen(user11);
      user11.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar' }));
      await colU11.waitFor((m) => m.type === 'matched' || m.type === 'queued');
      const bcRes = await postJson(PORT11, '/admin/broadcast', { adminSecret: TEST_ADMIN_SECRET, text: 'hello listeners' });
      const n0 = await cols11[0].waitFor((m) => m.type === 'notice');
      const n1 = await cols11[1].waitFor((m) => m.type === 'notice');
      await new Promise((r) => setTimeout(r, 400));
      const userGotNotice = colU11.msgs.some((m) => m.type === 'notice');
      const bc400a = await postJson(PORT11, '/admin/broadcast', { adminSecret: TEST_ADMIN_SECRET, text: '' });
      const bc400b = await postJson(PORT11, '/admin/broadcast', { adminSecret: TEST_ADMIN_SECRET, text: 'x'.repeat(501) });
      const bc401 = await postJson(PORT11, '/admin/broadcast', { adminSecret: 'test-admin-secret-WRONG', text: 'hi' });
      let bcBodyOk = false;
      try { const b = JSON.parse(bcRes.body); bcBodyOk = b.ok === true && b.delivered === 2; } catch {}
      const bcOk = bcRes.status === 200 && bcBodyOk && n0.text === 'hello listeners'
        && n1.text === 'hello listeners' && !userGotNotice
        && bc400a.status === 400 && bc400b.status === 400 && bc401.status === 401;
      report('26. broadcast: both online listeners get the notice exactly, user gets nothing, delivered=2; empty/overlong text 400, wrong secret 401',
        bcOk, `broadcast=${bcRes.status} delivered=${bcBodyOk} userGotNotice=${userGotNotice} empty=${bc400a.status} long=${bc400b.status} wrongSecret=${bc401.status}`);
    } finally {
      bcClients.forEach((ws) => { try { ws.terminate(); } catch {} });
      await stopServer(server11);
    }

    // ---- 27. Dashboard extended fields (fresh server) -------------------------
    const dataDir12 = path.join(tmpDir, 'data12');
    const server12 = await startServer(PORT12, dataDir12, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    const dash12Clients = [];
    try {
      const user12a = dash12Clients[0] = new WebSocket(`ws://127.0.0.1:${PORT12}`);
      const col12a = makeCollector(user12a);
      await waitOpen(user12a);
      user12a.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar', mood: 'sad', deviceId: 'dash-device-00001a' }));
      await col12a.waitFor((m) => m.type === 'queued');
      await new Promise((r) => setTimeout(r, 1100)); // real wait to accumulate
      const token12 = await new Promise((resolve, reject) => {
        execFile(process.execPath, ['admin.js', 'issue-invite', '--days', '7'],
          { cwd: __dirname, env: { ...process.env, DATA_DIR: dataDir12 } },
          (err, stdout) => {
            if (err) return reject(err);
            const m = stdout.match(/INVITE_TOKEN=([A-Za-z0-9_-]+)/);
            m ? resolve(m[1]) : reject(new Error('no token'));
          });
      });
      const listener12 = dash12Clients[1] = new WebSocket(`ws://127.0.0.1:${PORT12}`);
      const col12 = makeCollector(listener12);
      await waitOpen(listener12);
      listener12.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: token12, lang: 'ar' }));
      await col12.waitFor((m) => m.type === 'rating');
      const matched12 = await col12a.waitFor((m) => m.type === 'matched');
      const user12b = dash12Clients[2] = new WebSocket(`ws://127.0.0.1:${PORT12}`);
      const col12b = makeCollector(user12b);
      await waitOpen(user12b);
      user12b.send(JSON.stringify({ type: 'hello', role: 'user', lang: 'ar' }));
      await col12b.waitFor((m) => m.type === 'queued');
      const dash12 = await postJson(PORT12, '/admin/dashboard', { adminSecret: TEST_ADMIN_SECRET });
      let extOk = false;
      let extDetail = `status=${dash12.status}`;
      let listenerId12 = null;
      if (dash12.status === 200) {
        try {
          const d = JSON.parse(dash12.body);
          const s = (d.sessions || [])[0];
          const w = (d.waiting || [])[0];
          listenerId12 = s ? s.listenerId : null;
          extOk = d.sessions.length === 1 && s.sessionId === matched12.sessionId
            && s.userDeviceId === 'dash-device-00001a' && s.userLang === 'ar' && s.mood === 'sad'
            && typeof s.startedAt === 'number' && typeof s.durationSec === 'number'
            && d.waiting.length === 1 && w.position === 1 && w.deviceId === null && w.lang === 'ar'
            && d.stats.sessionsToday === 1 && d.stats.sessionsTotal === 1
            && d.stats.avgWaitSec > 0 && d.stats.avgRatingPercent === null
            && Array.isArray(d.stats.leaderboard) && d.stats.leaderboard.length === 0
            && Array.isArray(d.bans) && d.bans.length === 0
            && Array.isArray(d.demoted) && d.demoted.length === 0;
          extDetail = `sessions=${(d.sessions || []).length} waiting=${(d.waiting || []).length} stats=${JSON.stringify(d.stats)}`;
        } catch { extOk = false; }
      }
      report('27a. dashboard extended: live session (deviceId/lang/mood) + waiting user, sessionsToday=1 sessionsTotal=1, avgWaitSec>0, avgRatingPercent null, empty leaderboard/bans/demoted',
        dash12.status === 200 && extOk, extDetail);
      // End + rate 5 stars, then the aggregates must show up.
      user12a.send(JSON.stringify({ type: 'end', sessionId: matched12.sessionId, reason: 'done' }));
      await col12.waitFor((m) => m.type === 'end');
      user12a.send(JSON.stringify({ type: 'rate', sessionId: matched12.sessionId, stars: 5 }));
      await col12a.waitFor((m) => m.type === 'rated');
      const dash12b = await postJson(PORT12, '/admin/dashboard', { adminSecret: TEST_ADMIN_SECRET });
      let extOk2 = false;
      let extDetail2 = `status=${dash12b.status}`;
      if (dash12b.status === 200) {
        try {
          const d = JSON.parse(dash12b.body);
          const lb = (d.stats.leaderboard || [])[0];
          // user12b matched the listener after the first session ended,
          // so totals are now 2 — but the rating aggregates are 100% / 1.
          extOk2 = d.stats.sessionsTotal === 2 && d.stats.sessionsToday === 2
            && d.stats.avgWaitSec > 0 && d.stats.avgRatingPercent === 100
            && !!lb && lb.listenerId === listenerId12 && lb.sessions === 1 && lb.percent === 100;
          extDetail2 = `stats=${JSON.stringify(d.stats)}`;
        } catch { extOk2 = false; }
      }
      report('27b. dashboard after a 5-star rating: avgRatingPercent=100, leaderboard lists the listener (sessions=1 percent=100)',
        dash12b.status === 200 && extOk2, extDetail2);
    } finally {
      dash12Clients.forEach((ws) => { try { ws.terminate(); } catch {} });
      await stopServer(server12);
    }

    // ---- 28. Wrong secret -> 401 on every new endpoint + lockout -------------
    const dataDir13 = path.join(tmpDir, 'data13');
    const server13 = await startServer(PORT13, dataDir13, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    try {
      const wrongCalls = [
        postJson(PORT13, '/admin/demote-listener', { adminSecret: 'test-admin-secret-WRONG', listenerId: 'x' }),
        postJson(PORT13, '/admin/ban-user', { adminSecret: 'test-admin-secret-WRONG', deviceId: 'ban-test-device-01' }),
        postJson(PORT13, '/admin/unban-user', { adminSecret: 'test-admin-secret-WRONG', deviceId: 'ban-test-device-01' }),
        postJson(PORT13, '/admin/end-session', { adminSecret: 'test-admin-secret-WRONG', sessionId: 'Z'.repeat(22) }),
        postJson(PORT13, '/admin/broadcast', { adminSecret: 'test-admin-secret-WRONG', text: 'hi' }),
      ];
      const wrongRes = [];
      for (const p of wrongCalls) wrongRes.push(await p);
      const sixth13 = await postJson(PORT13, '/admin/dashboard', { adminSecret: TEST_ADMIN_SECRET });
      const statuses28 = wrongRes.map((r) => r.status);
      report('28. wrong secret -> 401 on all 5 new endpoints; 6th attempt (correct secret) -> 429 locked_out',
        statuses28.every((s) => s === 401) && sixth13.status === 429 && sixth13.body.includes('locked_out'),
        `wrongStatuses=[${statuses28.join(',')}] sixth=${sixth13.status} body=${sixth13.body}`);
    } finally {
      await stopServer(server13);
    }

    // ---- 29-32. Invite token length: 64-byte tokens + legacy 32-byte compat --
    // Fresh server on PORT14. The legacy 32-byte invite is seeded into the
    // data dir BEFORE the server starts, in exactly the pre-seeded format
    // used in production (data/invites.json): { hash, expiresAt, used,
    // usedAt, listenerId, createdAt } keyed by the SHA-256 hash, cleartext
    // token never stored. The seeded hash below is a TEST-ONLY value.
    const dataDir14 = path.join(tmpDir, 'data14');
    fs.mkdirSync(dataDir14, { recursive: true });
    const legacyToken = crypto.randomBytes(32).toString('base64url'); // 43 chars
    const legacyHash = crypto.createHash('sha256').update(legacyToken, 'utf8').digest('hex');
    const now14 = Date.now();
    fs.writeFileSync(path.join(dataDir14, 'invites.json'), JSON.stringify({
      [legacyHash]: {
        hash: legacyHash,
        expiresAt: now14 + 7 * 24 * 60 * 60 * 1000,
        used: false,
        usedAt: null,
        listenerId: null,
        createdAt: now14,
      },
    }, null, 2));
    const server14 = await startServer(PORT14, dataDir14, { ADMIN_SECRET: TEST_ADMIN_SECRET });
    const tok14Clients = [];
    try {
      // ---- 29. Fresh invite via admin.js is 86 chars (64 bytes) and works --
      const token29 = await new Promise((resolve, reject) => {
        execFile(process.execPath, ['admin.js', 'issue-invite', '--days', '7'],
          { cwd: __dirname, env: { ...process.env, DATA_DIR: dataDir14 } },
          (err, stdout) => {
            if (err) return reject(err);
            const m = stdout.match(/INVITE_TOKEN=([A-Za-z0-9_-]+)/);
            m ? resolve(m[1]) : reject(new Error('no token'));
          });
      });
      let ok29 = false;
      if (token29.length === 86) {
        const l29 = tok14Clients[0] = new WebSocket(`ws://127.0.0.1:${PORT14}`);
        const col29 = makeCollector(l29);
        await waitOpen(l29);
        l29.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: token29, lang: 'ar' }));
        try { await col29.waitFor((m) => m.type === 'rating'); ok29 = true; } catch { ok29 = false; }
      }
      report('29. fresh invite via admin.js is 86 chars (64 random bytes, 512-bit) and works as a normal listener invite',
        token29.length === 86 && ok29, `tokenLength=${token29.length} accepted=${ok29}`);

      // ---- 30. Fresh invite via POST /admin/issue-invite is 86 chars + works
      const issue30 = await postJson(PORT14, '/admin/issue-invite', { adminSecret: TEST_ADMIN_SECRET });
      let token30 = null;
      let ok30 = false;
      if (issue30.status === 200) {
        try {
          const parsed = JSON.parse(issue30.body);
          const m = typeof parsed.inviteUrl === 'string'
            ? parsed.inviteUrl.match(/^tanfis:\/\/invite\?token=([A-Za-z0-9_-]+)$/) : null;
          token30 = m ? m[1] : null;
        } catch { token30 = null; }
      }
      if (token30 && token30.length === 86) {
        const l30 = tok14Clients[1] = new WebSocket(`ws://127.0.0.1:${PORT14}`);
        const col30 = makeCollector(l30);
        await waitOpen(l30);
        l30.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: token30, lang: 'ar' }));
        try { await col30.waitFor((m) => m.type === 'rating'); ok30 = true; } catch { ok30 = false; }
      }
      report('30. invite via POST /admin/issue-invite is 86 chars (64 random bytes) and works as a normal listener invite',
        issue30.status === 200 && token30 !== null && token30.length === 86 && ok30,
        `status=${issue30.status} tokenLength=${token30 ? token30.length : 'none'} accepted=${ok30}`);

      // ---- 31. Legacy 32-byte invite (43 chars) still accepted, re-entry --
      const l31 = tok14Clients[2] = new WebSocket(`ws://127.0.0.1:${PORT14}`);
      const col31 = makeCollector(l31);
      await waitOpen(l31);
      l31.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: legacyToken, lang: 'ar' }));
      let legacyAccepted = false;
      try { await col31.waitFor((m) => m.type === 'rating'); legacyAccepted = true; } catch { legacyAccepted = false; }
      const l31b = tok14Clients[3] = new WebSocket(`ws://127.0.0.1:${PORT14}`);
      const col31b = makeCollector(l31b);
      await waitOpen(l31b);
      l31b.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: legacyToken, lang: 'ar' }));
      let legacyReuseAccepted = false;
      try { await col31b.waitFor((m) => m.type === 'rating'); legacyReuseAccepted = true; } catch { legacyReuseAccepted = false; }
      report('31. legacy 32-byte invite (43 chars, pre-seeded hash) accepted; second hello with it accepted too (re-entry, same listener)',
        legacyToken.length === 43 && legacyAccepted && legacyReuseAccepted,
        `tokenLength=${legacyToken.length} accepted=${legacyAccepted} reuseAccepted=${legacyReuseAccepted}`);

      // ---- 32. Wrong token lengths rejected with 4401 ------------------------
      const wrongLens = [42, 50, 100];
      const wrongCodes = [];
      for (let i = 0; i < wrongLens.length; i++) {
        const ws = tok14Clients[4 + i] = new WebSocket(`ws://127.0.0.1:${PORT14}`);
        await waitOpen(ws);
        ws.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: 'C'.repeat(wrongLens[i]), lang: 'ar' }));
        const closed = await waitClose(ws);
        wrongCodes.push(closed.code);
      }
      report('32. wrong token lengths rejected with 4401 (42, 50 and 100 chars)',
        wrongCodes.every((c) => c === 4401), `close codes=[${wrongCodes.join(',')}]`);

      // ---- 34. Revoking a USED invite blocks re-entry ----------------------
      const token34 = await new Promise((resolve, reject) => {
        execFile(process.execPath, ['admin.js', 'issue-invite', '--days', '7'],
          { cwd: __dirname, env: { ...process.env, DATA_DIR: dataDir14 } },
          (err, stdout) => {
            if (err) return reject(err);
            const m = stdout.match(/INVITE_TOKEN=([A-Za-z0-9_-]+)/);
            m ? resolve(m[1]) : reject(new Error('no token'));
          });
      });
      const l34 = tok14Clients[7] = new WebSocket(`ws://127.0.0.1:${PORT14}`);
      const col34 = makeCollector(l34);
      await waitOpen(l34);
      l34.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: token34, lang: 'ar' }));
      let used34 = false;
      try { await col34.waitFor((m) => m.type === 'rating'); used34 = true; } catch { used34 = false; }
      try { l34.close(); } catch { /* ignore */ }
      const prefix34 = crypto.createHash('sha256').update(token34, 'utf8').digest('hex').slice(0, 12);
      const rev34 = await postJson(PORT14, '/admin/revoke-invite', { adminSecret: TEST_ADMIN_SECRET, hashPrefix: prefix34 });
      const l34b = tok14Clients[8] = new WebSocket(`ws://127.0.0.1:${PORT14}`);
      await waitOpen(l34b);
      l34b.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: token34, lang: 'ar' }));
      const closed34 = await waitClose(l34b);
      report('34. revoking a USED invite blocks re-entry (hello after revoke -> 4401)',
        used34 && rev34.status === 200 && closed34.code === 4401,
        `used=${used34} revoke=${rev34.status} rejoinClose=${closed34.code}`);
    } finally {
      tok14Clients.forEach((ws) => { try { ws.terminate(); } catch {} });
      await stopServer(server14);
    }
  } finally {
    clients.forEach((ws) => { try { ws.terminate(); } catch {} });
    await stopServer(server).catch(() => {});
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} tests passed`);
  if (failed.length > 0) {
    console.log('Failures: ' + failed.map((r) => r.name).join('; '));
    process.exitCode = 1;
  }
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
}

main().catch((err) => {
  console.error('TEST RUNNER ERROR:', err);
  process.exit(1);
});
