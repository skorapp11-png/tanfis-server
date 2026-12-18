'use strict';

/**
 * Admin CLI — invite tokens and ratings. Run by Islam (admin) only.
 *
 *   node admin.js issue-invite [--days 7]   print a fresh invite token ONCE
 *   node admin.js list                      list invite hashes (no cleartext)
 *   node admin.js revoke <hash-prefix>      expire an invite immediately
 *   node admin.js stats                     totals + rating aggregates
 *
 * The cleartext token is shown exactly once, at issue time. Only its
 * SHA-256 hash is ever stored. Keep the token secret — anyone holding it
 * can join as a listener until it is used or expires.
 */

const store = require('./store');

function usage() {
  console.log(`Usage:
  node admin.js issue-invite [--days N]   Issue a new invite token (default 7 days)
  node admin.js list                      List invites (hash prefix, expiry, used)
  node admin.js revoke <hash-prefix>      Expire an invite immediately
  node admin.js stats                     Show totals and rating aggregates`);
  process.exit(1);
}

function parseDays(argv) {
  const i = argv.indexOf('--days');
  if (i === -1) return 7;
  const n = Number(argv[i + 1]);
  if (!Number.isFinite(n) || n < 0 || n > 365) {
    console.error('error: --days must be a number between 0 and 365');
    process.exit(1);
  }
  return n;
}

const [cmd, ...rest] = process.argv.slice(2);

if (cmd === 'issue-invite') {
  const days = parseDays(process.argv.slice(2));
  const { token, hash, expiresAt } = store.issueInvite(days);
  console.log('Invite issued. Share this token ONCE with the listener — it will never be shown again:');
  console.log(`INVITE_TOKEN=${token}`);
  console.log(`hash=${hash.slice(0, 16)}…  expires=${new Date(expiresAt).toISOString()} (${days} day(s))`);
} else if (cmd === 'list') {
  const invites = store.listInvites();
  if (invites.length === 0) {
    console.log('No invites issued yet.');
  } else {
    console.log('hash-prefix        expires_at                  used  listener_id');
    for (const inv of invites) {
      console.log(
        `${inv.hash.slice(0, 16)}  ${new Date(inv.expiresAt).toISOString()}  ${inv.used ? 'yes' : 'no '}  ${inv.listenerId || '-'}`,
      );
    }
  }
} else if (cmd === 'revoke') {
  const prefix = rest[0];
  if (!prefix || prefix.length < 6) {
    console.error('error: provide a hash prefix of at least 6 characters (see `list`)');
    process.exit(1);
  }
  if (store.revokeInvite(prefix)) {
    console.log(`Invite ${prefix}… revoked (expired immediately).`);
  } else {
    console.error(`error: no invite starts with ${prefix}`);
    process.exit(1);
  }
} else if (cmd === 'stats') {
  const invites = store.listInvites();
  const ratings = store.listRatings();
  const used = invites.filter((i) => i.used).length;
  const active = invites.filter((i) => !i.used && Date.now() < i.expiresAt).length;
  console.log(`invites: total=${invites.length} used=${used} active=${active}`);
  const ids = Object.keys(ratings);
  if (ids.length === 0) {
    console.log('ratings: none yet');
  } else {
    console.log('ratings (listener_id -> rated sessions, avg stars):');
    for (const id of ids) {
      const r = ratings[id];
      const avg = (r.stars / r.sessions).toFixed(2);
      console.log(`  ${id}: sessions=${r.sessions} avg=${avg}/5`);
    }
  }
} else {
  usage();
         }
