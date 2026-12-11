// Seluruh operasi kriptografi memakai Web Crypto API (crypto.subtle). Tidak ada matematika kurva eliptik
// manual dan tidak ada Math.random(). Nonce k dibangkitkan secara internal oleh crypto.subtle.sign().
const CURVE = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;
const N = BigInt('0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551'); // orde kurva P-256

const sb = (): SubtleCrypto => {
  if (!globalThis.crypto?.subtle) throw new Error('Web Crypto API tidak tersedia. Gunakan HTTPS atau localhost.');
  return globalThis.crypto.subtle;
};
const buf = (u: Uint8Array): ArrayBuffer => u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer;

// ---------- Encoding ----------
export const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export function fromHex(h: string): Uint8Array {
  const c = h.trim().replace(/^0x/i, '');
  if (c.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(c)) throw new Error('Format hex tidak valid.');
  return Uint8Array.from(c.match(/../g) ?? [], (x) => parseInt(x, 16));
}
export const toB64 = (b: Uint8Array): string => btoa(String.fromCharCode(...b));
export function fromB64(s: string): Uint8Array {
  let n = s.trim().replace(/-/g, '+').replace(/_/g, '/');
  while (n.length % 4) n += '=';
  return Uint8Array.from(atob(n), (c) => c.charCodeAt(0));
}
export function toPem(der: Uint8Array, label: 'PUBLIC KEY' | 'PRIVATE KEY'): string {
  return `-----BEGIN ${label}-----\n${(toB64(der).match(/.{1,64}/g) ?? []).join('\n')}\n-----END ${label}-----\n`;
}
export function fromPem(pem: string): { label: string; der: Uint8Array } {
  const m = pem.match(/-----BEGIN ([A-Z ]+)-----([\s\S]+?)-----END \1-----/);
  if (!m) throw new Error('Format PEM tidak valid.');
  return { label: m[1], der: fromB64(m[2].replace(/\s+/g, '')) };
}

// ---------- Hash SHA-256 ----------
export async function sha256(data: ArrayBuffer | Uint8Array): Promise<Uint8Array> {
  const input = data instanceof Uint8Array ? buf(data) : data;
  return new Uint8Array(await sb().digest('SHA-256', input));
}
export function bitDiff(aHex: string, bHex: string): number {
  let n = 0;
  for (let i = 0; i < Math.min(aHex.length, bHex.length); i++) {
    let x = parseInt(aHex[i], 16) ^ parseInt(bHex[i], 16);
    while (x) { n += x & 1; x >>= 1; }
  }
  return n;
}

// ---------- Kunci ----------
export interface PubInfo { key: CryptoKey; jwk: JsonWebKey; pem: string; x: string; y: string; fp: string }

async function describePublic(src: JsonWebKey): Promise<PubInfo> {
  const jwk: JsonWebKey = { kty: 'EC', crv: 'P-256', x: src.x, y: src.y };
  const key = await sb().importKey('jwk', jwk, CURVE, true, ['verify']); // menolak titik di luar kurva
  const spki = new Uint8Array(await sb().exportKey('spki', key));
  return { key, jwk, pem: toPem(spki, 'PUBLIC KEY'), x: toHex(fromB64(jwk.x!)), y: toHex(fromB64(jwk.y!)), fp: toHex(await sha256(spki)) };
}

export async function generateKeyPair() {
  const kp = await sb().generateKey(CURVE, true, ['sign', 'verify']); // extractable: true
  const j = await sb().exportKey('jwk', kp.privateKey);
  const der = new Uint8Array(await sb().exportKey('pkcs8', kp.privateKey));
  const privJwk: JsonWebKey = { kty: 'EC', crv: 'P-256', x: j.x, y: j.y, d: j.d };
  return { pub: await describePublic(j), privPem: toPem(der, 'PRIVATE KEY'), privJwk, dHex: toHex(fromB64(j.d!)) };
}

export async function loadPrivateKey(text: string): Promise<{ key: CryptoKey; pub: PubInfo }> {
  const t = text.trim();
  if (t.startsWith('-----')) {
    const { label, der } = fromPem(t);
    if (label !== 'PRIVATE KEY') throw new Error('Gunakan kunci privat PEM berformat PKCS#8 ("BEGIN PRIVATE KEY").');
    const key = await sb().importKey('pkcs8', buf(der), CURVE, true, ['sign']);
    return { key, pub: await describePublic(await sb().exportKey('jwk', key)) };
  }
  const o = JSON.parse(t) as JsonWebKey;
  if (!o.d) throw new Error('JWK ini bukan kunci privat (tidak ada parameter d).');
  const jwk: JsonWebKey = { kty: 'EC', crv: 'P-256', x: o.x, y: o.y, d: o.d };
  return { key: await sb().importKey('jwk', jwk, CURVE, false, ['sign']), pub: await describePublic(jwk) };
}

export async function loadPublicKey(text: string): Promise<PubInfo> {
  const t = text.trim();
  if (t.startsWith('-----')) {
    const { label, der } = fromPem(t);
    if (label !== 'PUBLIC KEY') throw new Error('Gunakan kunci publik PEM berformat SPKI ("BEGIN PUBLIC KEY").');
    const k = await sb().importKey('spki', buf(der), CURVE, true, ['verify']);
    return describePublic(await sb().exportKey('jwk', k));
  }
  let o = JSON.parse(t);
  o = o.jwk ?? o.publicKey?.jwk ?? o;
  if (typeof o === 'string') o = JSON.parse(o);
  if (o.d) throw new Error('Ini kunci privat. Masukkan kunci publik.');
  return describePublic(o as JsonWebKey);
}

// ---------- Signing & Verification ----------
export async function signData(priv: CryptoKey, data: ArrayBuffer): Promise<Uint8Array> {
  const raw = new Uint8Array(await sb().sign(SIGN, priv, data)); // format IEEE P1363: r || s
  if (raw.length !== 64) throw new Error('Panjang tanda tangan tidak sesuai (harus 64 byte).');
  return raw;
}
export async function verifyData(pub: CryptoKey, data: ArrayBuffer, raw: Uint8Array): Promise<boolean> {
  if (raw.length !== 64) return false;
  try { return await sb().verify(SIGN, pub, buf(raw), data); } catch { return false; }
}
export function sigParts(raw: Uint8Array) {
  const r = raw.slice(0, 32), s = raw.slice(32, 64);
  return { r: toHex(r), s: toHex(s), rBase64: toB64(r), sBase64: toB64(s), rawBase64: toB64(raw) };
}
export function inRange(rHex: string, sHex: string): boolean {
  const ok = (h: string) => { const v = BigInt('0x' + h); return v > 0n && v < N; };
  return ok(rHex) && ok(sHex);
}

// ---------- Berkas tanda tangan terpisah (detached) ----------
export interface SigFile {
  version: string; signerIdentity: string; documentName: string;
  algorithm: { hash: string; signature: string; curve: string };
  timestamp: string;
  signature: { r: string; s: string; rBase64: string; sBase64: string; rawBase64: string };
  publicKey: { pem: string; jwk: JsonWebKey };
}
export function buildSigFile(identity: string, docName: string, raw: Uint8Array, pub: PubInfo): SigFile {
  return {
    version: '1.0', signerIdentity: identity, documentName: docName,
    algorithm: { hash: 'SHA-256', signature: 'ECDSA', curve: 'P-256' },
    timestamp: new Date().toISOString(), signature: sigParts(raw),
    publicKey: { pem: pub.pem, jwk: pub.jwk }
  };
}
export function parseSigFile(text: string): { sf: SigFile; raw: Uint8Array } {
  let sf: SigFile;
  try { sf = JSON.parse(text) as SigFile; } catch { throw new Error('Berkas tanda tangan bukan JSON yang valid.'); }
  const a = sf?.algorithm, g = sf?.signature;
  if (!a || !g || a.hash !== 'SHA-256' || a.signature !== 'ECDSA' || a.curve !== 'P-256')
    throw new Error('Algoritma pada berkas tanda tangan harus SHA-256 / ECDSA / P-256.');
  const raw = fromHex(g.r + g.s);
  if (raw.length !== 64) throw new Error('Komponen r dan s masing-masing harus 32 byte.');
  if (g.rawBase64 && g.rawBase64 !== toB64(raw)) throw new Error('rawBase64 tidak konsisten dengan r dan s.');
  return { sf, raw };
}
