// LOCAL backend that speaks the subset of the Supabase HTTP API the app uses:
//   POST /rest/v1/rpc/:fn                 (PostgREST RPC)
//   POST /auth/v1/token?grant_type=password|refresh_token, GET|PUT /auth/v1/user, POST /auth/v1/logout
//   POST /auth/v1/recover + GET /auth/v1/verify (password reset; the "email" is printed to the log)
//   POST|PUT /storage/v1/object/:bucket/:path, DELETE /storage/v1/object/:bucket,
//   GET /storage/v1/object/public/:bucket/:path
// The SQL it executes is the same migrations that deploy to Supabase, so the
// booking guarantees are exercised for real. It is NOT a production server.
import http from 'node:http';
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, existsSync, rmSync, statSync } from 'node:fs';
import { join, dirname, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDb, migrate, callRpc, createUser, verifyUser, addMember } from './db.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const env = loadEnv(join(root, '.env.local'));
// Process env wins over .env.local, so a second, separate instance can run (e.g. a blank demo).
const PORT = Number(process.env.LOCAL_BACKEND_PORT || env.LOCAL_BACKEND_PORT || 54321);
const LOCAL_DIR = process.env.LOCAL_DATA_DIR ? join(root, process.env.LOCAL_DATA_DIR) : join(root, '.local');
const DATA_DIR = join(LOCAL_DIR, 'pgdata');
const STORAGE_DIR = join(LOCAL_DIR, 'storage');
const JWT_SECRET = env.LOCAL_JWT_SECRET || 'local-dev-secret-change-me';
const ACCESS_TTL = 3600;

function loadEnv(file) {
  if (!existsSync(file)) return {};
  return Object.fromEntries(readFileSync(file, 'utf8').split(/\r?\n/)
    .filter((l) => l && !l.startsWith('#') && l.includes('='))
    .map((l) => [l.slice(0, l.indexOf('=')).trim(), l.slice(l.indexOf('=') + 1).trim()]));
}

// ---- minimal HS256 JWT --------------------------------------------------
const b64u = (b) => Buffer.from(b).toString('base64url');
function signJwt(payload) {
  const h = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const p = b64u(JSON.stringify(payload));
  const s = createHmac('sha256', JWT_SECRET).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${s}`;
}
function verifyJwt(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const expected = createHmac('sha256', JWT_SECRET).update(`${parts[0]}.${parts[1]}`).digest();
  const got = Buffer.from(parts[2], 'base64url');
  if (got.length !== expected.length || !timingSafeEqual(got, expected)) return null;
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
  if (payload.exp && payload.exp < Date.now() / 1000) return null;
  return payload;
}

// ---- boot ---------------------------------------------------------------
mkdirSync(DATA_DIR, { recursive: true });
mkdirSync(STORAGE_DIR, { recursive: true });
const db = await createDb(DATA_DIR);
const applied = await migrate(db);
if (applied.length) console.log('migrations applied:', applied.join(', '));
if (env.LOCAL_OWNER_EMAIL && env.LOCAL_OWNER_PASSWORD) {
  const email = env.LOCAL_OWNER_EMAIL.toLowerCase().trim();
  // When the configured owner changes, the previous env-managed account loses access
  // (deleting the user cascades to its studio membership).
  await db.exec(`create table if not exists local_meta.env_owner (email text primary key)`);
  const prev = await db.query(`select email from local_meta.env_owner`);
  // Databases created before this table existed only ever had the default test owner.
  const olds = prev.rows.length ? prev.rows : [{ email: 'owner@studio.test' }];
  for (const { email: old } of olds) {
    if (old !== email) {
      await db.query(`delete from auth.users where email = $1`, [old]);
      console.log(`previous local owner removed: ${old}`);
    }
  }
  await db.query(`delete from local_meta.env_owner`);
  await db.query(`insert into local_meta.env_owner(email) values ($1)`, [email]);
  const uid = await createUser(db, email, env.LOCAL_OWNER_PASSWORD);
  await addMember(db, 'demo', uid);
  console.log(`local owner account ready: ${env.LOCAL_OWNER_EMAIL} (password in .env.local)`);
}
const refreshTokens = new Map(); // token -> user
const recoveryTokens = new Map(); // token -> { user, exp } (one-time, 1 hour)
const RECOVERY_TTL = 3600;

function session(user) {
  const now = Math.floor(Date.now() / 1000);
  const access = signJwt({ sub: user.id, email: user.email, role: 'authenticated', aud: 'authenticated', iat: now, exp: now + ACCESS_TTL });
  const refresh = randomBytes(24).toString('hex');
  refreshTokens.set(refresh, user);
  return {
    access_token: access, token_type: 'bearer', expires_in: ACCESS_TTL, expires_at: now + ACCESS_TTL,
    refresh_token: refresh,
    user: { id: user.id, aud: 'authenticated', role: 'authenticated', email: user.email,
            app_metadata: { provider: 'email' }, user_metadata: {}, created_at: new Date().toISOString() },
  };
}

function requester(req) {
  const auth = req.headers.authorization || '';
  const claims = verifyJwt(auth.replace(/^Bearer\s+/i, ''));
  return claims && claims.role === 'authenticated' ? { role: 'authenticated', claims } : { role: 'anon', claims: null };
}

async function readBody(req, limit = 10 * 1024 * 1024) {
  const chunks = []; let size = 0;
  for await (const c of req) { size += c.length; if (size > limit) throw Object.assign(new Error('payload too large'), { status: 413 }); chunks.push(c); }
  return Buffer.concat(chunks);
}

function send(res, status, body, headers = {}) {
  const isBuf = Buffer.isBuffer(body);
  res.writeHead(status, { 'content-type': isBuf ? headers['content-type'] || 'application/octet-stream' : 'application/json', ...headers });
  res.end(isBuf ? body : JSON.stringify(body));
}

function pgErrorStatus(code) {
  if (code === '28000') return 401;
  if (code === '42501') return 403;
  if (code === 'P0002') return 404;
  if (code === 'P0001' && false) return 409;
  return 400;
}

const MIME = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', avif: 'image/avif', svg: 'image/svg+xml' };
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function safeObjectPath(bucket, objectPath) {
  if (bucket !== 'gallery') throw Object.assign(new Error('bucket not found'), { status: 404 });
  const clean = normalize(objectPath).replace(/\\/g, '/');
  if (clean.startsWith('..') || clean.startsWith('/') || !/^[0-9a-f-]{36}\/[A-Za-z0-9._-]+$/.test(clean)) {
    throw Object.assign(new Error('invalid object path'), { status: 400 });
  }
  return { clean, file: join(STORAGE_DIR, bucket, clean), studioId: clean.split('/')[0] };
}

async function assertCanWrite(who, studioId) {
  if (who.role !== 'authenticated') throw Object.assign(new Error('unauthorized'), { status: 401 });
  if (!UUID_RE.test(studioId)) throw Object.assign(new Error('invalid path'), { status: 400 });
  const ok = await callRpc(db, who, 'can_manage_studio', { p_studio_id: studioId });
  if (!ok) throw Object.assign(new Error('new row violates row-level security policy'), { status: 403 });
}

const server = http.createServer(async (req, res) => {
  res.setHeader('access-control-allow-origin', req.headers.origin || '*');
  res.setHeader('access-control-allow-headers', 'authorization, apikey, content-type, x-client-info, x-upsert, cache-control, prefer, accept-profile, content-profile, x-supabase-api-version');
  res.setHeader('access-control-allow-methods', 'GET, POST, PUT, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return send(res, 204, {});
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const path = decodeURIComponent(url.pathname);
  try {
    // --- RPC ---------------------------------------------------------
    let m = path.match(/^\/rest\/v1\/rpc\/([a-z_][a-z0-9_]*)$/);
    if (m && req.method === 'POST') {
      const raw = (await readBody(req, 1024 * 1024)).toString() || '{}';
      const args = JSON.parse(raw);
      const result = await callRpc(db, requester(req), m[1], args);
      return send(res, 200, result);
    }
    // --- Auth --------------------------------------------------------
    if (path === '/auth/v1/token' && req.method === 'POST') {
      const body = JSON.parse((await readBody(req, 64 * 1024)).toString() || '{}');
      const grant = url.searchParams.get('grant_type');
      if (grant === 'password') {
        const user = await verifyUser(db, String(body.email || '').toLowerCase().trim(), String(body.password || ''));
        if (!user) return send(res, 400, { code: 400, error_code: 'invalid_credentials', msg: 'Invalid login credentials' });
        return send(res, 200, session(user));
      }
      if (grant === 'refresh_token') {
        const user = refreshTokens.get(body.refresh_token);
        if (!user) return send(res, 400, { code: 400, error_code: 'refresh_token_not_found', msg: 'Invalid Refresh Token' });
        refreshTokens.delete(body.refresh_token);
        return send(res, 200, session(user));
      }
      return send(res, 400, { code: 400, msg: 'unsupported grant_type' });
    }
    if (path === '/auth/v1/user' && req.method === 'GET') {
      const who = requester(req);
      if (who.role !== 'authenticated') return send(res, 401, { code: 401, error_code: 'bad_jwt', msg: 'invalid JWT' });
      return send(res, 200, { id: who.claims.sub, email: who.claims.email, aud: 'authenticated', role: 'authenticated', app_metadata: {}, user_metadata: {} });
    }
    if (path === '/auth/v1/user' && req.method === 'PUT') {
      const who = requester(req);
      if (who.role !== 'authenticated') return send(res, 401, { code: 401, error_code: 'bad_jwt', msg: 'invalid JWT' });
      const body = JSON.parse((await readBody(req, 64 * 1024)).toString() || '{}');
      if (typeof body.password === 'string') {
        if (body.password.length < 6) return send(res, 422, { code: 422, error_code: 'weak_password', msg: 'Password should be at least 6 characters.' });
        if (await verifyUser(db, who.claims.email, body.password)) {
          return send(res, 422, { code: 422, error_code: 'same_password', msg: 'New password should be different from the old password.' });
        }
        await db.query(`update auth.users set encrypted_password = extensions.crypt($2, extensions.gen_salt('bf')) where id = $1`, [who.claims.sub, body.password]);
        console.log(`password changed: ${who.claims.email}`);
      }
      return send(res, 200, { id: who.claims.sub, email: who.claims.email, aud: 'authenticated', role: 'authenticated', app_metadata: {}, user_metadata: {} });
    }
    if (path === '/auth/v1/recover' && req.method === 'POST') {
      const body = JSON.parse((await readBody(req, 64 * 1024)).toString() || '{}');
      const email = String(body.email || '').toLowerCase().trim();
      const r = await db.query(`select id, email from auth.users where email = $1`, [email]);
      // Same answer whether or not the address exists (no account enumeration).
      if (r.rows[0]) {
        const token = randomBytes(24).toString('hex');
        recoveryTokens.set(token, { user: r.rows[0], exp: Date.now() / 1000 + RECOVERY_TTL });
        const redirect = url.searchParams.get('redirect_to') || body.redirect_to || 'http://localhost:5173/admin';
        const link = `http://127.0.0.1:${PORT}/auth/v1/verify?token=${token}&type=recovery&redirect_to=${encodeURIComponent(redirect)}`;
        console.log(`[local mail] password reset for ${email}: ${link}`);
        writeFileSync(join(LOCAL_DIR, 'outbox.log'), `${new Date().toISOString()} ${email} ${link}\n`, { flag: 'a' });
      }
      return send(res, 200, {});
    }
    if (path === '/auth/v1/verify' && req.method === 'GET') {
      const redirect = url.searchParams.get('redirect_to') || 'http://localhost:5173/admin';
      const t = recoveryTokens.get(url.searchParams.get('token') || '');
      recoveryTokens.delete(url.searchParams.get('token') || '');
      const frag = !t || t.exp < Date.now() / 1000 || url.searchParams.get('type') !== 'recovery'
        ? 'error=access_denied&error_code=otp_expired&error_description=' + encodeURIComponent('Email link is invalid or has expired')
        : (() => { const s = session(t.user); return `access_token=${s.access_token}&expires_at=${s.expires_at}&expires_in=${s.expires_in}&refresh_token=${s.refresh_token}&token_type=bearer&type=recovery`; })();
      res.writeHead(303, { location: `${redirect}#${frag}` });
      return res.end();
    }
    if (path === '/auth/v1/logout' && req.method === 'POST') return send(res, 204, {});
    // --- Storage -----------------------------------------------------
    m = path.match(/^\/storage\/v1\/object\/public\/([a-z0-9-]+)\/(.+)$/);
    if (m && req.method === 'GET') {
      const { file } = safeObjectPath(m[1], m[2]);
      if (!existsSync(file) || !statSync(file).isFile()) return send(res, 404, { error: 'not_found', message: 'Object not found' });
      const ext = file.split('.').pop().toLowerCase();
      return send(res, 200, readFileSync(file), { 'content-type': MIME[ext] || 'application/octet-stream', 'cache-control': 'public, max-age=3600' });
    }
    m = path.match(/^\/storage\/v1\/object\/([a-z0-9-]+)\/(.+)$/);
    if (m && (req.method === 'POST' || req.method === 'PUT')) {
      const { clean, file, studioId } = safeObjectPath(m[1], m[2]);
      await assertCanWrite(requester(req), studioId);
      const type = (req.headers['content-type'] || '').split(';')[0];
      if (!['image/jpeg', 'image/png', 'image/webp', 'image/avif'].includes(type)) return send(res, 415, { error: 'invalid_mime_type', message: `mime type ${type} is not supported` });
      if (existsSync(file) && req.headers['x-upsert'] !== 'true') return send(res, 409, { error: 'Duplicate', message: 'The resource already exists' });
      const body = await readBody(req, 8 * 1024 * 1024);
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, body);
      return send(res, 200, { Key: `${m[1]}/${clean}`, Id: randomUUID() });
    }
    m = path.match(/^\/storage\/v1\/object\/([a-z0-9-]+)\/?$/);
    if (m && req.method === 'DELETE') {
      const body = JSON.parse((await readBody(req, 64 * 1024)).toString() || '{}');
      const removed = [];
      for (const p of body.prefixes || []) {
        const { clean, file, studioId } = safeObjectPath(m[1], p);
        await assertCanWrite(requester(req), studioId);
        if (existsSync(file)) { rmSync(file); removed.push({ name: clean }); }
      }
      return send(res, 200, removed);
    }
    return send(res, 404, { message: 'not found' });
  } catch (e) {
    const status = e.status || pgErrorStatus(e.code);
    if (status >= 500 || (!e.code && !e.status)) console.error(e);
    return send(res, status, { code: e.code || String(status), message: e.message, details: e.detail || null, hint: e.hint || null });
  }
});

server.listen(PORT, '127.0.0.1', () => console.log(`local backend on http://127.0.0.1:${PORT}`));
