import type { Entry } from '../types';

// Direktori kunci publik disimpan di PostgreSQL lewat API server/index.js. Hanya kunci publik yang dikirim.
const API = (import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/$/, '') ?? '/api';
export const dbEnabled = true;

async function call(path: string, init?: RequestInit): Promise<Response> {
  let r: Response;
  try { r = await fetch(`${API}${path}`, init); }
  catch { throw new Error('Server database tidak dapat dihubungi. Jalankan "npm run server" (atau "npm run dev:all").'); }
  if (!r.ok) {
    const body = (await r.json().catch(() => ({}))) as { error?: string };
    throw new Error(body.error ?? `Server menolak permintaan (${r.status}).`);
  }
  return r;
}
export async function fetchKeys(): Promise<Entry[]> { return (await (await call('/keys')).json()) as Entry[]; }
export async function saveKey(e: Entry): Promise<void> {
  if (e.jwk.d) throw new Error('Kunci privat tidak boleh disimpan ke database.');
  await call('/keys', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fingerprint: e.fp, owner: e.owner, jwk: e.jwk, pem: e.pem }) });
}
export async function deleteKey(fp: string): Promise<void> { await call(`/keys/${encodeURIComponent(fp)}`, { method: 'DELETE' }); }
