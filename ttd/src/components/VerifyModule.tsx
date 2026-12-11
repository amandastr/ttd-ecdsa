import { useState } from 'react';
import { bitDiff, inRange, loadPublicKey, parseSigFile, sha256, sigParts, toB64, toHex, verifyData } from '../utils/cryptoUtils';
import type { PubInfo, SigFile } from '../utils/cryptoUtils';
import type { Entry, Insp } from '../types';
import { Btn, Card, Err, Hint, Pick, Val } from './ui';

interface Props { dir: Entry[]; hist: Record<string, string>; inspect: (i: Insp) => void }
type Src = 'directory' | 'manual' | 'embedded';
interface Res { ok: boolean; hex: string; b64: string; ref?: string; sf: SigFile; pub: PubInfo; keyMismatch: boolean; nameMismatch: boolean }

function Cmp({ a, b }: { a: string; b: string }) {
  const bits = bitDiff(a, b);
  return (
    <div className="space-y-1 text-xs">
      <div><span className="text-slate-600">Hash saat ditandatangani</span><pre className="break-all whitespace-pre-wrap font-mono">{a}</pre></div>
      <div><span className="text-slate-600">Hash dokumen diterima</span>
        <pre className="break-all whitespace-pre-wrap font-mono">{[...b].map((c, i) => <span key={i} className={c !== a[i] ? 'bg-red-200 text-red-900' : ''}>{c}</span>)}</pre></div>
      <p className="font-semibold">{bits === 0 ? 'Kedua hash identik.' : `${bits} dari 256 bit berbeda (${((bits / 256) * 100).toFixed(1)}%). Ini efek avalanche.`}</p>
    </div>
  );
}

export default function VerifyModule({ dir, hist, inspect }: Props) {
  const [doc, setDoc] = useState<{ name: string; buf: ArrayBuffer } | null>(null);
  const [orig, setOrig] = useState<{ name: string; buf: ArrayBuffer } | null>(null);
  const [sig, setSig] = useState<{ name: string; sf: SigFile; raw: Uint8Array } | null>(null);
  const [src, setSrc] = useState<Src>('directory');
  const [sel, setSel] = useState('');
  const [manual, setManual] = useState('');
  const [res, setRes] = useState<Res | null>(null);
  const [err, setErr] = useState('');

  const read = async (f: File) => ({ name: f.name, buf: await f.arrayBuffer() });
  const pickDoc = async (f: File) => {
    const d = await read(f); setDoc(d); setRes(null);
    const h = await sha256(d.buf);
    inspect({ mode: 'verify', digest: { name: d.name, hex: toHex(h), b64: toB64(h) } });
  };
  const pickSig = async (f: File) => {
    try { setErr(''); setRes(null); setSig({ name: f.name, ...parseSigFile(await f.text()) }); } catch (e) { setSig(null); setErr((e as Error).message); }
  };

  const ready = doc && sig && (src === 'embedded' || (src === 'directory' ? sel : manual.trim()));
  const need = [!doc && 'dokumen', !sig && 'berkas tanda tangan', !(src === 'embedded' || (src === 'directory' ? sel : manual.trim())) && 'kunci publik'].filter(Boolean).join(', ');
  const run = async () => {
    if (!doc || !sig) return;
    try {
      setErr('');
      const text = src === 'directory' ? JSON.stringify(dir.find((d) => d.fp === sel)?.jwk) : src === 'manual' ? manual : JSON.stringify(sig.sf.publicKey.jwk);
      const pub = await loadPublicKey(text);
      const e = await sha256(doc.buf);                          // e' = SHA-256(dokumen diterima)
      const ok = await verifyData(pub.key, doc.buf, sig.raw);   // ECDSA Verification: valid jika v = r
      let embFp = '';
      try { embFp = (await loadPublicKey(JSON.stringify(sig.sf.publicKey.jwk))).fp; } catch { embFp = ''; }
      const ref = orig ? toHex(await sha256(orig.buf)) : hist[sig.sf.signature.rawBase64];
      const p = sigParts(sig.raw);
      setRes({ ok, hex: toHex(e), b64: toB64(e), ref, sf: sig.sf, pub, keyMismatch: !!embFp && embFp !== pub.fp, nameMismatch: sig.sf.documentName !== doc.name });
      inspect({ mode: 'verify', digest: { name: doc.name, hex: toHex(e), b64: toB64(e) }, sig: p, pub: { x: pub.x, y: pub.y, pem: pub.pem, fp: pub.fp }, ok, rangeOk: inRange(p.r, p.s) });
    } catch (x) { setErr((x as Error).message); }
  };

  return (
    <div className="space-y-6">
      <Card title="Berkas yang diterima">
        <Hint>Bob menerima dokumen dan berkas .sig, lalu memilih kunci publik Alice. Aplikasi menghitung ulang hash dan memeriksa tanda tangan.</Hint>
        <Pick label="1. Dokumen yang diterima" accept=".pdf,.docx,.png,.jpg,.jpeg,.txt" file={doc?.name} onFile={pickDoc} />
        <Pick label="2. Berkas tanda tangan (.sig / .json)" accept=".sig,.json" file={sig?.name} onFile={pickSig} />
        <Pick label="Opsional: dokumen asli untuk membandingkan hash" accept=".pdf,.docx,.png,.jpg,.jpeg,.txt" file={orig?.name} onFile={async (f) => setOrig(await read(f))} />
      </Card>
      <Card title="3. Kunci publik pengirim">
        <div className="flex flex-wrap gap-4 text-sm">
          {([['directory', 'Dari direktori'], ['manual', 'Unggah / tempel'], ['embedded', 'Kunci di berkas tanda tangan']] as [Src, string][]).map(([v, l]) => (
            <label key={v}><input type="radio" name="src" checked={src === v} onChange={() => setSrc(v)} /> {l}</label>
          ))}
        </div>
        {src === 'directory' && (
          <select value={sel} onChange={(e) => setSel(e.target.value)} className="w-full rounded-lg border border-slate-300 p-2 text-sm">
            <option value="">Pilih kunci publik…</option>
            {dir.map((d) => <option key={d.fp} value={d.fp}>{d.owner} ({d.fp.slice(0, 12)}…)</option>)}
          </select>
        )}
        {src === 'directory' && dir.length === 0 && <Hint>Direktori masih kosong. Publikasikan kunci di langkah 1, atau pilih Unggah / tempel.</Hint>}
        {src === 'manual' && (<>
          <Pick label="Unggah kunci publik (.pem / .json)" accept=".pem,.json" onFile={async (f) => setManual(await f.text())} />
          <textarea value={manual} onChange={(e) => setManual(e.target.value)} rows={5} placeholder="Atau tempel kunci publik PEM / JWK" className="w-full rounded-lg border border-slate-300 p-2 font-mono text-xs" />
        </>)}
        {src === 'embedded' && <p className="rounded bg-peach p-3 text-sm text-navy">Kunci ini dikirim bersama tanda tangan, jadi hanya membuktikan keutuhan dokumen. Identitas pengirim tetap perlu dicocokkan dengan kunci yang Anda percaya.</p>}
        <Btn onClick={run} disabled={!ready}>Verifikasi dokumen</Btn>
        {need && <p className="text-sm text-slate-600">Lengkapi dulu: {need}.</p>}
        <Err m={err} />
      </Card>

      {res && (
        <Card title="Hasil verifikasi">
          <div role="status" className={`animate-stamp flex items-center gap-3 rounded-2xl border-2 p-4 text-xl font-bold ${res.ok ? 'border-green-800 bg-green-50 text-green-900' : 'border-red-800 bg-red-50 text-red-900'}`}>
            <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" aria-hidden="true">{res.ok ? <path d="M4 12.5l5 5L20 6.5" /> : <path d="M6 6l12 12M18 6L6 18" />}</svg>
            {res.ok ? 'VALID: Dokumen Asli & Utuh' : 'TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu'}
          </div>
          {res.ok ? (
            <dl className="grid grid-cols-[8rem_1fr] gap-1 text-sm">
              <dt className="text-slate-600">Penandatangan</dt><dd>{res.sf.signerIdentity}</dd>
              <dt className="text-slate-600">Waktu</dt><dd>{res.sf.timestamp}</dd>
              <dt className="text-slate-600">Nama dokumen</dt><dd>{res.sf.documentName}{res.nameMismatch && ' (berbeda dengan nama berkas yang diunggah)'}</dd>
            </dl>
          ) : (
            <ul className="list-disc space-y-1 pl-5 text-sm">
              <li>Verifikasi ECDSA gagal: dokumen, tanda tangan, atau kunci publik tidak cocok.</li>
              {res.ref && res.ref !== res.hex && <li>Hash dokumen berbeda dari hash saat ditandatangani, sehingga isi dokumen berubah.</li>}
              {res.keyMismatch && <li>Kunci publik yang dipilih berbeda dari kunci yang tertanam di berkas tanda tangan.</li>}
            </ul>
          )}
          <Val group label="SHA-256 dihitung ulang (hex)" v={res.hex} />
          <Val label="SHA-256 dihitung ulang (Base64)" v={res.b64} />
          {res.ref ? <Cmp a={res.ref} b={res.hex} /> : <p className="text-sm text-slate-600">Unggah dokumen asli untuk melihat perbandingan hash.</p>}
        </Card>
      )}
    </div>
  );
}
