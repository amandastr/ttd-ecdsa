import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import pg from 'pg';
import { readFileSync } from 'node:fs';

const pool = new pg.Pool(
  process.env.DATABASE_URL
    ? { connectionString: process.env.DATABASE_URL }
    : { host: process.env.PGHOST ?? 'localhost', port: Number(process.env.PGPORT ?? 5432), user: process.env.PGUSER ?? 'postgres',
        password: process.env.PGPASSWORD, database: process.env.PGDATABASE ?? 'ttd_ecdsa' }
);
await pool.query(readFileSync(new URL('./schema.sql', import.meta.url), 'utf8')); // pastikan tabel ada

const app = express();
app.use(cors());
app.use(express.json({ limit: '20kb' }));

const HEX64 = /^[0-9a-f]{64}$/;
const bad = (res, msg) => res.status(400).json({ error: msg });
const toEntry = (r) => ({ owner: r.owner, fp: r.fingerprint, jwk: r.jwk, pem: r.pem, at: r.published_at });

app.get('/api/keys', async (_req, res) => {
  const { rows } = await pool.query('SELECT fingerprint, owner, jwk, pem, published_at FROM public_keys ORDER BY published_at DESC');
  res.json(rows.map(toEntry));
});

app.post('/api/keys', async (req, res) => {
  const { fingerprint, owner, jwk, pem } = req.body ?? {};
  if (typeof owner !== 'string' || !owner.trim() || owner.length > 80) return bad(res, 'Nama pemilik tidak valid.');
  if (typeof fingerprint !== 'string' || !HEX64.test(fingerprint)) return bad(res, 'Sidik jari tidak valid.');
  if (!jwk || jwk.d !== undefined) return bad(res, 'Kunci privat ditolak. Hanya kunci publik yang boleh disimpan.');
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') return bad(res, 'JWK harus kunci publik EC P-256.');
  if (typeof pem !== 'string' || !pem.startsWith('-----BEGIN PUBLIC KEY-----')) return bad(res, 'PEM kunci publik tidak valid.');
  const clean = { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
  await pool.query(
    `INSERT INTO public_keys (fingerprint, owner, jwk, pem) VALUES ($1, $2, $3, $4)
     ON CONFLICT (fingerprint) DO UPDATE SET owner = EXCLUDED.owner, jwk = EXCLUDED.jwk, pem = EXCLUDED.pem, published_at = now()`,
    [fingerprint, owner.trim(), clean, pem]
  );
  res.status(201).json({ ok: true });
});

app.delete('/api/keys/:fp', async (req, res) => {
  if (!HEX64.test(req.params.fp)) return bad(res, 'Sidik jari tidak valid.');
  await pool.query('DELETE FROM public_keys WHERE fingerprint = $1', [req.params.fp]);
  res.json({ ok: true });
});

app.use((err, _req, res, _next) => { console.error(err); res.status(500).json({ error: 'Kesalahan server database.' }); });
const port = Number(process.env.PORT ?? 3001);
app.listen(port, () => console.log(`API berjalan di http://localhost:${port}`));
