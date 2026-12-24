const express = require('express');
const crypto = require('crypto');
const { Pool } = require('pg');
const { DATABASE_URL, ADMIN_PASSWORD, PORT = 3000 } = process.env;
if (!DATABASE_URL || !ADMIN_PASSWORD) throw new Error('Set DATABASE_URL and ADMIN_PASSWORD');

const db = new Pool({ connectionString: DATABASE_URL });
const app = express();
app.use(express.json({ limit: '100kb' }), express.static('public'));

const wrap = fn => (req, res) => fn(req, res).catch(err => {
  if (err.code === '23505') return res.status(409).json({ error: 'You already applied to this wing.' });
  console.error(err);
  res.status(500).json({ error: 'Server error. Try again.' });
});
const hash = s => crypto.createHash('sha256').update(s).digest();
const admin = (req, res, next) =>
  crypto.timingSafeEqual(hash(req.get('x-admin-password') || ''), hash(ADMIN_PASSWORD))
    ? next() : res.status(401).json({ error: 'Wrong password.' });
const text = (v, max) => typeof v === 'string' ? v.trim().slice(0, max) : '';

app.get('/api/wings', wrap(async (req, res) =>
  res.json((await db.query('SELECT * FROM wings ORDER BY name')).rows)));

app.get('/api/wings/:id/questions', wrap(async (req, res) =>
  res.json((await db.query('SELECT id, body FROM questions WHERE wing_id=$1 ORDER BY id', [Number(req.params.id) || 0])).rows)));

app.post('/api/apply', wrap(async (req, res) => {
  const b = req.body || {};
  const wing = Number(b.wingId) || 0;
  const name = text(b.name, 100), sid = text(b.studentId, 40), email = text(b.email, 120);
  const role = ['Deputy', 'Executive'].includes(b.role) ? b.role : null;
  const qs = (await db.query('SELECT id, body FROM questions WHERE wing_id=$1 ORDER BY id', [wing])).rows;
  const answers = qs.map(q => ({ question: q.body, answer: text(b.answers?.[q.id], 3000) }));
  if (!name || !sid || !email || !role || !qs.length || answers.some(a => !a.answer))
    return res.status(400).json({ error: 'Fill in every field.' });
  await db.query('INSERT INTO applications (wing_id,name,student_id,email,role,answers) VALUES ($1,$2,$3,$4,$5,$6)',
    [wing, name, sid, email, role, JSON.stringify(answers)]);
  res.json({ ok: true });
}));

app.post('/api/admin/wings', admin, wrap(async (req, res) => {
  await db.query('INSERT INTO wings (name) VALUES ($1) ON CONFLICT DO NOTHING', [text(req.body.name, 80) || null].map(v => v || 'Unnamed'));
  res.json({ ok: true });
}));
app.post('/api/admin/questions', admin, wrap(async (req, res) => {
  const lines = text(req.body.body, 10000).split('\n').map(s => s.trim()).filter(Boolean);
  for (const line of lines)
    await db.query('INSERT INTO questions (wing_id, body) VALUES ($1,$2)', [Number(req.body.wingId), line]);
  res.json({ ok: true });
}));
app.delete('/api/admin/questions/:id', admin, wrap(async (req, res) => {
  await db.query('DELETE FROM questions WHERE id=$1', [Number(req.params.id) || 0]);
  res.json({ ok: true });
}));
app.get('/api/admin/applications', admin, wrap(async (req, res) =>
  res.json((await db.query('SELECT * FROM applications WHERE wing_id=$1 ORDER BY created_at DESC', [Number(req.query.wingId) || 0])).rows)));

db.query(`
CREATE TABLE IF NOT EXISTS wings (id SERIAL PRIMARY KEY, name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS questions (id SERIAL PRIMARY KEY, wing_id INT NOT NULL REFERENCES wings, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS applications (id SERIAL PRIMARY KEY, wing_id INT NOT NULL REFERENCES wings,
  name TEXT NOT NULL, student_id TEXT NOT NULL, email TEXT NOT NULL, role TEXT NOT NULL,
  answers JSONB NOT NULL, created_at TIMESTAMPTZ DEFAULT now(), UNIQUE (wing_id, student_id));
`).then(() => app.listen(PORT, () => console.log('Running on ' + PORT)));
