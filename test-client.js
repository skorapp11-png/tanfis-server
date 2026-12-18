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
 *   8. reusing a consumed invite is rejected
 *   9. expired invite is rejected
 *  10. oversized signal payload (>64KB) is rejected
 *  11. hello flooding (11 hellos/min from one IP) is rate-limited
 *
 * Run: npm test        (or: node test-client.js)
 * Exit code 0 = all tests passed, 1 = any failure.
 */

const { spawn, execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const WebSocket = require('ws');

const PORT = 18080;
const PORT2 = 18081;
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

function startServer(port, dataDirPath) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, ['server.js'], {
      cwd: __dirname,
      env: { ...process.env, PORT: String(port), DATA_DIR: dataDirPath },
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

async function main() {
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

    // ---- 8. Reusing a consumed invite is rejected --------------------------
    const reuse = track(new WebSocket(URL));
    await waitOpen(reuse);
    reuse.send(JSON.stringify({ type: 'hello', role: 'listener', inviteToken: tokenA, lang: 'ar' }));
    const closedReuse = await waitClose(reuse);
    report('8. reused (consumed) invite rejected', closedReuse.code === 4401, `close code=${closedReuse.code}`);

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
