import { useEffect, useState } from 'react';
import { buildSigFile, loadPrivateKey, sha256, sigParts, signData, toB64, toHex } from '../utils/cryptoUtils';
import type { SigFile } from '../utils/cryptoUtils';
import { download } from '../utils/storage';
import type { Insp, SessionKey } from '../types';
import { Btn, Card, Err, Hint, Pick, Val } from './ui';

interface Props { sessionKey: SessionKey | null; addHist: (rawB64: string, hashHex: string) => void; inspect: (i: Insp) => void; go?: () => void }

export default function SignModule({ sessionKey, addHist, inspect, go }: Props) {
  const [doc, setDoc] = useState<{ name: string; buf: ArrayBuffer } | null>(null);
  const [keyText, setKeyText] = useState('');
  const [identity, setIdentity] = useState('');
  const [keyInfo, setKeyInfo] = useState('');
  const [out, setOut] = useState<SigFile | null>(null);
  const [err, setErr] = useState('');

  useEffect(() => {
    let live = true;
    if (!keyText.trim()) { setKeyInfo(''); return; }
    loadPrivateKey(keyText).then((k) => live && setKeyInfo(`Kunci terbaca. Sidik jari kunci publik: ${k.pub.fp.slice(0, 16)}…`))
      .catch((e) => live && setKeyInfo(`Kunci belum valid: ${(e as Error).message}`));
    return () => { live = false; };
  }, [keyText]);

  const pickDoc = async (f: File) => {
    const b = await f.arrayBuffer(); // biner murni
    setDoc({ name: f.name, buf: b }); setOut(null);
    const h = await sha256(b);
    inspect({ mode: 'sign', digest: { name: f.name, hex: toHex(h), b64: toB64(h) } });
  };

  const sign = async () => {
    if (!doc) return;
    try {
      setErr('');
      const { key, pub } = await loadPrivateKey(keyText);
      const h = await sha256(doc.buf);
      const raw = await signData(key, doc.buf); // ECDSA: (r, s) dengan nonce k acak dari Web Crypto
      const sf = buildSigFile(identity.trim(), doc.name, raw, pub);
      setOut(sf); addHist(sf.signature.rawBase64, toHex(h));
      inspect({ mode: 'sign', digest: { name: doc.name, hex: toHex(h), b64: toB64(h) }, sig: sigParts(raw), pub: { x: pub.x, y: pub.y, pem: pub.pem, fp: pub.fp, owner: identity } });
    } catch (e) { setErr((e as Error).message); }
  };
  const json = out ? JSON.stringify(out, null, 2) : '';
  const base = doc?.name.replace(/\.[^.]+$/, '') ?? 'dokumen';
  const need = [!doc && 'dokumen', !identity.trim() && 'identitas penandatangan', !keyText.trim() && 'kunci privat'].filter(Boolean).join(', ');

  return (
    <div className="space-y-6">
      <Card title="Dokumen yang ditandatangani">
        <Hint>Pilih dokumen, muat kunci privat Alice, lalu tandatangani. Hasilnya berkas .sig yang dikirim bersama dokumen.</Hint>
        <Pick label="Unggah dokumen (PDF, DOCX, PNG/JPG, TXT)" accept=".pdf,.docx,.png,.jpg,.jpeg,.txt" file={doc?.name} onFile={pickDoc} />
      </Card>
      <Card title="Kunci privat penandatangan">
        <label className="block text-sm">Identitas penandatangan
          <input value={identity} onChange={(e) => setIdentity(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-300 p-2" placeholder="Alice" />
        </label>
        <Pick label="Unggah kunci privat (.pem / .json)" accept=".pem,.json" onFile={async (f) => setKeyText(await f.text())} />
        <textarea value={keyText} onChange={(e) => setKeyText(e.target.value)} rows={5} placeholder="Atau tempel kunci privat PEM / JWK di sini"
          className="w-full rounded-lg border border-slate-300 p-2 font-mono text-xs" />
        {sessionKey && <Btn className="!bg-slate-700" onClick={() => { setKeyText(sessionKey.pem); setIdentity(sessionKey.owner); }}>Gunakan kunci {sessionKey.owner} dari Modul 1</Btn>}
        {keyInfo && <p className="text-sm text-slate-700">{keyInfo}</p>}
        <Btn onClick={sign} disabled={!doc || !keyText.trim() || !identity.trim()}>Hitung SHA-256 dan tandatangani</Btn>
        {need && <p className="text-sm text-slate-600">Lengkapi dulu: {need}.</p>}
        <Err m={err} />
      </Card>
      {out && (
        <Card title="Berkas tanda tangan (detached)">
          <p className="text-sm text-green-800">Dokumen ditandatangani oleh {out.signerIdentity} pada {out.timestamp}. Kirim dokumen asli bersama berkas ini.</p>
          <Val label="Isi berkas" v={json} />
          <div className="flex gap-2">
            <Btn onClick={() => download(`${base}.sig`, json, 'application/octet-stream')}>Unduh .sig</Btn>
            <Btn onClick={() => download(`${base}.sig.json`, json)}>Unduh .json</Btn>
            {go && <Btn onClick={go} className="!bg-lemon !text-navy hover:!bg-yellow-300">Lanjut: verifikasi</Btn>}
          </div>
        </Card>
      )}
    </div>
  );
}
