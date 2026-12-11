import { useState } from 'react';
import { generateKeyPair } from '../utils/cryptoUtils';
import { download } from '../utils/storage';
import type { Entry, Insp, SessionKey } from '../types';
import { Btn, Card, Err, Hint, Val } from './ui';

interface Props { dir: Entry[]; db: 'local' | 'online' | 'error'; onPublish: (e: Entry) => Promise<void>; onRemove: (fp: string) => Promise<void>; onKey: (k: SessionKey) => void; inspect: (i: Insp) => void; go?: () => void }

export default function KeyModule({ dir, db, onPublish, onRemove, onKey, inspect, go }: Props) {
  const [owner, setOwner] = useState('Alice');
  const [kp, setKp] = useState<Awaited<ReturnType<typeof generateKeyPair>> | null>(null);
  const [show, setShow] = useState(false);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const base = owner.trim().replace(/\W+/g, '_') || 'kunci';

  const gen = async () => {
    try {
      setErr(''); setMsg(''); setShow(false);
      const k = await generateKeyPair();
      setKp(k); onKey({ owner, pem: k.privPem });
      inspect({ mode: 'keygen', pub: { x: k.pub.x, y: k.pub.y, pem: k.pub.pem, fp: k.pub.fp, owner } });
    } catch (e) { setErr((e as Error).message); }
  };
  const publish = async () => {
    if (!kp) return;
    try {
      setErr('');
      await onPublish({ owner, fp: kp.pub.fp, jwk: kp.pub.jwk, pem: kp.pub.pem, at: new Date().toISOString() });
      setMsg(`Kunci publik ${owner} dipublikasikan ke direktori.`);
    } catch (e) { setErr((e as Error).message); }
  };
  const importDir = async (f: File) => {
    try {
      const list = JSON.parse(await f.text()) as Entry[];
      if (!Array.isArray(list) || list.some((x) => !x.fp || !x.jwk || !x.owner)) throw new Error('Format direktori tidak valid.');
      for (const x of list) await onPublish({ owner: x.owner, fp: x.fp, jwk: x.jwk, pem: x.pem, at: x.at });
      setMsg(`${list.length} kunci publik diimpor.`);
    } catch (e) { setErr((e as Error).message); }
  };
  const privJwk = kp ? JSON.stringify(kp.privJwk, null, 2) : '';

  return (
    <div className="space-y-6">
      <Card title="Bangkitkan pasangan kunci ECDSA P-256">
        <Hint>Langkah pertama: buat kunci atas nama pengirim (Alice). Kunci privat disimpan sendiri, kunci publik dibagikan lewat direktori.</Hint>
        <label className="block text-sm">Identitas pemilik kunci
          <input value={owner} onChange={(e) => setOwner(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-300 p-2" />
        </label>
        <Btn onClick={gen} disabled={!owner.trim()}>Bangkitkan pasangan kunci</Btn>
        <Err m={err} />
      </Card>

      {kp && (
        <>
          <Card title="Kunci privat (d)">
            <p className="rounded border-l-4 border-red-600 bg-red-50 p-3 text-sm text-red-900">
              Simpan berkas ini hanya di perangkat Anda. Siapa pun yang memegang kunci privat dapat menandatangani atas nama Anda. Kunci ini tidak dikirim ke server dan tidak disimpan di browser.
            </p>
            <Btn onClick={() => setShow(!show)} className="!bg-slate-700">{show ? 'Sembunyikan' : 'Tampilkan'} kunci privat</Btn>
            {show && <><Val label="d (hex)" v={kp.dHex} /><Val label="PEM (PKCS#8)" v={kp.privPem} /><Val label="JWK" v={privJwk} /></>}
            <div className="flex flex-wrap gap-2">
              <Btn onClick={() => download(`${base}-private.pem`, kp.privPem, 'application/x-pem-file')}>Unduh .pem</Btn>
              <Btn onClick={() => download(`${base}-private.json`, privJwk)}>Unduh .json (JWK)</Btn>
            </div>
          </Card>
          <Card title="Kunci publik Q(x, y)">
            <Val label="x (hex)" v={kp.pub.x} /><Val label="y (hex)" v={kp.pub.y} />
            <Val label="PEM (SPKI)" v={kp.pub.pem} /><Val label="JWK" v={JSON.stringify(kp.pub.jwk, null, 2)} />
            <div className="flex flex-wrap gap-2">
              <Btn onClick={() => download(`${base}-public.pem`, kp.pub.pem, 'application/x-pem-file')}>Unduh .pem</Btn>
              <Btn onClick={() => download(`${base}-public.json`, JSON.stringify(kp.pub.jwk, null, 2))}>Unduh .json</Btn>
              <Btn onClick={publish}>Publikasikan ke Direktori Kunci Publik</Btn>
            </div>
            {msg && <p role="status" className="text-sm font-semibold text-green-800">{msg}</p>}
            {msg.includes('dipublikasikan') && go && <Btn onClick={go} className="!bg-lemon !text-navy hover:!bg-yellow-300">Lanjut: tandatangani dokumen</Btn>}
          </Card>
        </>
      )}

      <Card title={`Direktori kunci publik (${dir.length})`}>
        <p className="text-sm text-slate-600">{db === 'online' ? 'Tersimpan di database PostgreSQL. Hanya kunci publik yang disimpan.' : db === 'error' ? 'Server database belum berjalan. Jalankan npm run dev:all. Yang tampil adalah salinan lokal.' : 'Mode lokal (localStorage). Isi berkas .env untuk memakai database.'}</p>
        {dir.length === 0 ? <p className="text-sm text-slate-600">Belum ada kunci. Bangkitkan kunci lalu publikasikan, atau impor direktori.</p> : (
          <ul className="divide-y text-sm">
            {dir.map((d) => (
              <li key={d.fp} className="flex items-center justify-between gap-2 py-2">
                <span><b>{d.owner}</b> <span className="font-mono text-xs text-slate-600">{d.fp.slice(0, 16)}…</span></span>
                <button className="text-red-700 underline" onClick={() => onRemove(d.fp).catch((e) => setErr((e as Error).message))}>Hapus</button>
              </li>
            ))}
          </ul>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Btn onClick={() => download('direktori-kunci-publik.json', JSON.stringify(dir, null, 2))} disabled={!dir.length}>Ekspor direktori</Btn>
          <label className="cursor-pointer rounded-full border-2 border-teal px-5 py-2 text-sm font-semibold text-royal">Impor direktori
            <input type="file" accept=".json" className="sr-only" onChange={(e) => e.target.files?.[0] && importDir(e.target.files[0])} />
          </label>
        </div>
      </Card>
    </div>
  );
}
