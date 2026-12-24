const express = require('express');
const crypto = require('crypto');
const { promisify } = require('util');
const { Pool } = require('pg');
const { DATABASE_URL, ADMIN_PASSWORD, PORT = 3000 } = process.env;
if (!DATABASE_URL || !ADMIN_PASSWORD) throw new Error('Set DATABASE_URL and ADMIN_PASSWORD');

const db = new Pool({ connectionString: DATABASE_URL });
const app = express();
// Render sits behind a proxy; this makes req.ip the real client IP for rate limiting.
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }), express.static('public'));

const wrap = fn => (req, res) => fn(req, res).catch(err => {
  if (err.code === '23505') return res.status(409).json({ error: 'You already applied to this wing.' });
  console.error(err);
  res.status(500).json({ error: 'Server error. Try again.' });
});
const text = (v, max) => typeof v === 'string' ? v.trim().slice(0, max) : '';

// --- Password hashing (salted scrypt, built-in crypto, no new dependency) ---
const scryptAsync = promisify(crypto.scrypt);
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };
const KEY_LENGTH = 64;

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scryptAsync(password, salt, KEY_LENGTH, SCRYPT_PARAMS);
  return `scrypt:${SCRYPT_PARAMS.N}:${SCRYPT_PARAMS.r}:${SCRYPT_PARAMS.p}:${salt.toString('hex')}:${key.toString('hex')}`;
}

async function verifyPassword(password, stored) {
  const candidate = typeof password === 'string' ? password : '';
  try {
    if (typeof stored !== 'string' || !stored) {
      // No password set for this wing: burn the same scrypt time, then fail.
      await scryptAsync(candidate, Buffer.alloc(16), KEY_LENGTH, SCRYPT_PARAMS);
      return false;
    }
    const [scheme, nStr, rStr, pStr, saltHex, keyHex] = stored.split(':');
    if (scheme !== 'scrypt') return false;
    const N = Number(nStr), r = Number(rStr), p = Number(pStr);
    const salt = Buffer.from(saltHex || '', 'hex');
    const expected = Buffer.from(keyHex || '', 'hex');
    const paramsOk = Number.isInteger(N) && N >= 1024 && N <= 32768 && (N & (N - 1)) === 0
      && Number.isInteger(r) && r >= 1 && r <= 32
      && Number.isInteger(p) && p >= 1 && p <= 8;
    if (!paramsOk || !salt.length || !expected.length) return false;
    const actual = await scryptAsync(candidate, salt, expected.length, { N, r, p });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

// --- Owner password (ADMIN_PASSWORD, unchanged) ---
const hashBuf = s => crypto.createHash('sha256').update(String(s)).digest();
const isOwnerPassword = pw =>
  typeof pw === 'string' && pw.length > 0 && crypto.timingSafeEqual(hashBuf(pw), hashBuf(ADMIN_PASSWORD));

// --- Rate limiting wrong passwords (in-memory, per IP + scope) ---
// 10 failed attempts in 15 minutes per wing (or for the owner password)
// blocks further attempts from that IP for the rest of the window.
const MAX_FAILURES = 10;
const WINDOW_MS = 15 * 60 * 1000;
const failures = new Map();

function isRateLimited(req, scope) {
  const key = `${req.ip || 'unknown'}|${scope}`;
  const entry = failures.get(key);
  if (!entry) return false;
  if (Date.now() > entry.resetAt) { failures.delete(key); return false; }
  return entry.blockedUntil > Date.now();
}

function recordFailure(req, scope) {
  const key = `${req.ip || 'unknown'}|${scope}`;
  const now = Date.now();
  let entry = failures.get(key);
  if (!entry || now > entry.resetAt) {
    entry = { count: 0, resetAt: now + WINDOW_MS, blockedUntil: 0 };
  }
  entry.count += 1;
  if (entry.count >= MAX_FAILURES) entry.blockedUntil = entry.resetAt;
  failures.set(key, entry);
  if (failures.size > 1000) { // prune expired entries so the map cannot grow forever
    for (const [k, v] of failures) if (now > v.resetAt) failures.delete(k);
  }
}

function clearFailures(req, scope) {
  failures.delete(`${req.ip || 'unknown'}|${scope}`);
}

function rateLimited(res) {
  res.set('Retry-After', String(Math.ceil(WINDOW_MS / 1000)));
  return res.status(429).json({ error: 'Too many wrong password attempts. Try again later.' });
}

// Owner-only endpoints (create wing, reset a wing password).
function requireOwner(req, res) {
  if (isRateLimited(req, 'owner')) { rateLimited(res); return false; }
  if (isOwnerPassword(req.get('x-admin-password'))) {
    clearFailures(req, 'owner');
    return true;
  }
  recordFailure(req, 'owner');
  res.status(401).json({ error: 'Wrong password.' });
  return false;
}

// Wing-scoped endpoints. Allowed if the caller proves the owner password
// OR the target wing's own password. The wing password is accepted in
// `x-wing-password` (what the admin page sends) and, for direct API
// compatibility, in `x-admin-password`. Sends the error response itself
// and returns false when access is denied.
async function requireWingAccess(req, res, wingId) {
  wingId = Number(wingId) || 0;
  if (!wingId) {
    res.status(400).json({ error: 'Select a wing.' });
    return false;
  }
  const wingScope = `wing:${wingId}`;
  const ownerPassword = req.get('x-admin-password') || '';
  // The owner credential is checked before the wing lockout so the owner
  // can still open a wing whose wing password is temporarily rate-limited.
  // The owner lockout is checked before the password itself, so while it
  // is active every attempt gets the same 429 (no guessing oracle).
  if (ownerPassword) {
    if (isRateLimited(req, 'owner')) { rateLimited(res); return false; }
    if (isOwnerPassword(ownerPassword)) {
      clearFailures(req, 'owner');
      return true;
    }
  }
  if (isRateLimited(req, wingScope)) { rateLimited(res); return false; }

  const wingPassword = req.get('x-wing-password') || ownerPassword;
  const { rows } = await db.query('SELECT password_hash FROM wings WHERE id=$1', [wingId]);
  const stored = rows.length ? rows[0].password_hash : null;
  if (await verifyPassword(wingPassword, stored)) {
    clearFailures(req, wingScope);
    return true;
  }
  recordFailure(req, wingScope);
  if (ownerPassword) recordFailure(req, 'owner');
  res.status(401).json({ error: 'Wrong password.' });
  return false;
}

const requestedWingId = (req, ...sources) => {
  for (const source of sources) {
    const value = source ? Number(source.wingId ?? source.wing_id) : 0;
    if (value) return value;
  }
  return 0;
};

const passwordFromBody = b => {
  if (!b || typeof b !== 'object') return '';
  const value = b.password ?? b.newPassword ?? b.wingPassword;
  return typeof value === 'string' ? value : '';
};

// --- Public endpoints (no password hash is ever selected here) ---
app.get('/api/wings', wrap(async (req, res) =>
  res.json((await db.query('SELECT id, name FROM wings ORDER BY name')).rows)));

app.get('/api/wings/:id/questions', wrap(async (req, res) =>
  res.json((await db.query('SELECT id, body FROM questions WHERE wing_id=$1 ORDER BY id', [Number(req.params.id) || 0])).rows)));

// DIU student emails look like 251-25-417@diu.edu.bd or 251-35-417@diu.edu.bd:
// three digits, dash, two digits, dash, three digits, at diu.edu.bd.
// The digit groups are dynamic (intake/department/serial vary per student).
const DIU_EMAIL = /^\d{3}-\d{2}-\d{3}@diu\.edu\.bd$/i;

app.post('/api/apply', wrap(async (req, res) => {
  const b = req.body || {};
  const wing = Number(b.wingId) || 0;
  const name = text(b.name, 100), sid = text(b.studentId, 40), email = text(b.email, 120);
  if (email && !DIU_EMAIL.test(email))
    return res.status(400).json({ error: 'Enter your DIU email (e.g. 251-25-417@diu.edu.bd).' });
  const role = ['Deputy', 'Executive'].includes(b.role) ? b.role : null;
  const qs = (await db.query('SELECT id, body FROM questions WHERE wing_id=$1 ORDER BY id', [wing])).rows;
  const answers = qs.map(q => ({ question: q.body, answer: text(b.answers?.[q.id], 3000) }));
  if (!name || !sid || !email || !role || !qs.length || answers.some(a => !a.answer))
    return res.status(400).json({ error: 'Fill in every field.' });
  await db.query('INSERT INTO applications (wing_id,name,student_id,email,role,answers) VALUES ($1,$2,$3,$4,$5,$6)',
    [wing, name, sid, email, role, JSON.stringify(answers)]);
  res.json({ ok: true });
}));

// --- Owner-only: create wings and reset wing passwords ---
app.post('/api/admin/wings', wrap(async (req, res) => {
  if (!requireOwner(req, res)) return;
  const name = text(req.body?.name, 80);
  if (!name) return res.status(400).json({ error: 'Enter a wing name.' });
  const password = passwordFromBody(req.body);
  if (password && password.length < 8)
    return res.status(400).json({ error: 'Wing password must be at least 8 characters.' });
  const passwordHash = password ? await hashPassword(password) : null;
  const result = await db.query(
    'INSERT INTO wings (name, password_hash) VALUES ($1,$2) ON CONFLICT (name) DO NOTHING RETURNING id',
    [name, passwordHash]);
  if (!result.rows.length) return res.status(409).json({ error: 'A wing with that name already exists.' });
  res.json({ ok: true, id: result.rows[0].id });
}));

const resetWingPassword = wrap(async (req, res) => {
  if (!requireOwner(req, res)) return;
  const wingId = Number(req.params.id) || 0;
  const password = passwordFromBody(req.body);
  if (password.length < 8)
    return res.status(400).json({ error: 'Wing password must be at least 8 characters.' });
  const result = await db.query('UPDATE wings SET password_hash=$1 WHERE id=$2',
    [await hashPassword(password), wingId]);
  if (!result.rowCount) return res.status(404).json({ error: 'Wing not found.' });
  res.json({ ok: true });
});
app.post('/api/admin/wings/:id/password', resetWingPassword);
app.post('/api/admin/wings/:id/reset-password', resetWingPassword);

// Only the master admin may delete a wing, together with its questions
// and applications (in one transaction). Wing passwords are rejected.
app.delete('/api/admin/wings/:id', wrap(async (req, res) => {
  if (!requireOwner(req, res)) return;
  const wingId = Number(req.params.id) || 0;
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const found = await client.query('SELECT id FROM wings WHERE id=$1', [wingId]);
    if (!found.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Wing not found.' });
    }
    await client.query('DELETE FROM applications WHERE wing_id=$1', [wingId]);
    await client.query('DELETE FROM questions WHERE wing_id=$1', [wingId]);
    await client.query('DELETE FROM wings WHERE id=$1', [wingId]);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

// --- Wing-scoped: questions ---
app.post('/api/admin/questions', wrap(async (req, res) => {
  const wingId = requestedWingId(req, req.body);
  if (!(await requireWingAccess(req, res, wingId))) return;
  const wing = await db.query('SELECT id FROM wings WHERE id=$1', [wingId]);
  if (!wing.rows.length) return res.status(404).json({ error: 'Wing not found.' });
  const lines = text(req.body.body, 10000).split('\n').map(s => s.trim()).filter(Boolean);
  if (!lines.length) return res.status(400).json({ error: 'Enter at least one question.' });
  for (const line of lines)
    await db.query('INSERT INTO questions (wing_id, body) VALUES ($1,$2)', [wingId, line]);
  res.json({ ok: true });
}));

// A question can be deleted only through its own wing: the wing in the
// request (if given) must match the question's wing, and the caller must
// prove that wing's password (or the owner password via that same wing).
app.delete('/api/admin/questions/:id', wrap(async (req, res) => {
  const questionId = Number(req.params.id) || 0;
  const specifiedWingId = requestedWingId(req, req.query, req.body)
    || (Number(req.get('x-wing-id')) || 0);
  const found = await db.query('SELECT wing_id FROM questions WHERE id=$1', [questionId]);
  const questionWingId = found.rows.length ? found.rows[0].wing_id : 0;
  const wingId = specifiedWingId || questionWingId;
  if (!wingId) return res.status(404).json({ error: 'Question not found.' });
  if (!(await requireWingAccess(req, res, wingId))) return;
  if (!questionWingId) return res.status(404).json({ error: 'Question not found.' });
  if (specifiedWingId && specifiedWingId !== questionWingId)
    return res.status(403).json({ error: 'That question belongs to a different wing.' });
  await db.query('DELETE FROM questions WHERE id=$1 AND wing_id=$2', [questionId, questionWingId]);
  res.json({ ok: true });
}));

// --- Wing-scoped: applications (compact list, then detail on demand) ---
app.get('/api/admin/applications', wrap(async (req, res) => {
  const wingId = requestedWingId(req, req.query);
  if (!(await requireWingAccess(req, res, wingId))) return;
  res.json((await db.query(
    'SELECT id, student_id, email FROM applications WHERE wing_id=$1 ORDER BY created_at DESC',
    [wingId])).rows);
}));

app.get('/api/admin/applications/:id', wrap(async (req, res) => {
  const applicationId = Number(req.params.id) || 0;
  const specifiedWingId = requestedWingId(req, req.query);
  const found = await db.query('SELECT wing_id FROM applications WHERE id=$1', [applicationId]);
  const applicationWingId = found.rows.length ? found.rows[0].wing_id : 0;
  const wingId = specifiedWingId || applicationWingId;
  if (!wingId) return res.status(404).json({ error: 'Application not found.' });
  if (!(await requireWingAccess(req, res, wingId))) return;
  if (!applicationWingId) return res.status(404).json({ error: 'Application not found.' });
  if (specifiedWingId && specifiedWingId !== applicationWingId)
    return res.status(403).json({ error: 'That application belongs to a different wing.' });
  const result = await db.query(
    'SELECT id, wing_id, name, student_id, email, role, answers, created_at FROM applications WHERE id=$1 AND wing_id=$2',
    [applicationId, applicationWingId]);
  if (!result.rows.length) return res.status(404).json({ error: 'Application not found.' });
  res.json(result.rows[0]);
}));

// Only the master admin may remove an application, from any wing.
// Wing passwords are rejected here even for their own wing's application.
app.delete('/api/admin/applications/:id', wrap(async (req, res) => {
  if (!requireOwner(req, res)) return;
  const result = await db.query('DELETE FROM applications WHERE id=$1', [Number(req.params.id) || 0]);
  if (!result.rowCount) return res.status(404).json({ error: 'Application not found.' });
  res.json({ ok: true });
}));

// Non-destructive migration: existing tables/data are kept, the new
// password_hash column starts NULL (owner sets a password per wing).
db.query(`
CREATE TABLE IF NOT EXISTS wings (id SERIAL PRIMARY KEY, name TEXT UNIQUE NOT NULL);
ALTER TABLE wings ADD COLUMN IF NOT EXISTS password_hash TEXT;
CREATE TABLE IF NOT EXISTS questions (id SERIAL PRIMARY KEY, wing_id INT NOT NULL REFERENCES wings, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS applications (id SERIAL PRIMARY KEY, wing_id INT NOT NULL REFERENCES wings,
  name TEXT NOT NULL, student_id TEXT NOT NULL, email TEXT NOT NULL, role TEXT NOT NULL,
  answers JSONB NOT NULL, created_at TIMESTAMPTZ DEFAULT now(), UNIQUE (wing_id, student_id));
`).then(() => app.listen(PORT, () => console.log('Running on ' + PORT)))
  .catch(err => { console.error(err); process.exit(1); });
