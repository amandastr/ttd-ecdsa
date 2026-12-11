import type { Insp } from '../types';
import { Val } from './ui';

const mode = { idle: 'Menunggu aktivitas', keygen: 'Pembangkitan kunci', sign: 'Penandatanganan', verify: 'Verifikasi' };

export default function InspectPanel({ i }: { i: Insp }) {
  return (
    <div className="space-y-5 rounded-2xl bg-powder p-5 text-navy [&>section]:border-t [&>section]:border-navy/15 [&>section]:pt-5">
      <div>
        <h2 className="text-xl font-bold text-navy">Panel inspeksi kriptografi</h2>
        <p className="text-sm text-navy/70">Aktivitas terakhir: {mode[i.mode]}</p>
        {i.ok !== undefined && <p className={`mt-2 inline-block rounded px-2 py-1 text-sm font-semibold ${i.ok ? 'bg-green-700 text-white' : 'bg-red-700 text-white'}`}>{i.ok ? 'v = r (valid)' : 'v ≠ r (tidak valid)'}</p>}
      </div>
      {i.digest && <section className="space-y-2"><h3 className="text-base font-bold text-navy">Message digest e (SHA-256, 256 bit)</h3>
        <p className="text-xs text-navy/70">{i.digest.name}</p><Val dark group label="Hex" v={i.digest.hex} /><Val dark label="Base64" v={i.digest.b64} /></section>}
      {i.sig && <section className="space-y-2"><h3 className="text-base font-bold text-navy">Tanda tangan (r, s)</h3>
        <p className="text-xs text-navy/70">Buffer IEEE P1363 64 byte: 32 byte pertama r, 32 byte kedua s. {i.rangeOk !== undefined && (i.rangeOk ? 'r dan s berada pada rentang 1..n−1.' : 'r atau s di luar rentang 1..n−1.')}</p>
        <div className="flex h-7 overflow-hidden rounded-sm font-mono text-[11px] leading-7"><div className="flex-1 bg-royal px-2 text-white">r: byte 0-31</div><div className="flex-1 bg-white px-2">s: byte 32-63</div></div>
        <Val dark group label="r (hex)" v={i.sig.r} /><Val dark group label="s (hex)" v={i.sig.s} />
        <Val dark label="r (Base64)" v={i.sig.rBase64} /><Val dark label="s (Base64)" v={i.sig.sBase64} /></section>}
      {i.pub && <section className="space-y-2"><h3 className="text-base font-bold text-navy">Kunci publik Q(x, y){i.pub.owner ? `: ${i.pub.owner}` : ''}</h3>
        <Val dark group label="x (hex)" v={i.pub.x} /><Val dark group label="y (hex)" v={i.pub.y} /><Val dark label="PEM" v={i.pub.pem} /></section>}
      <section className="space-y-2 text-sm">
        <h3 className="text-base font-bold text-navy">Alur matematis</h3>
        <p className="text-navy/70">Tidak ada enkripsi atau dekripsi. Hash asli tidak pernah dipulihkan dari tanda tangan.</p>
        <p className="font-semibold">Signing (Alice)</p>
        <pre className="whitespace-pre-wrap rounded bg-white p-2 font-mono text-xs">{`e = SHA-256(dokumen)
k = acak aman, 1 ≤ k ≤ n−1
r = x-koordinat dari k·G  mod n
s = k⁻¹ (e + d·r)  mod n
keluaran: (r, s)`}</pre>
        <p className="font-semibold">Verification (Bob)</p>
        <pre className="whitespace-pre-wrap rounded bg-white p-2 font-mono text-xs">{`e′ = SHA-256(dokumen diterima)
w  = s⁻¹ mod n
u1 = e′·w mod n,  u2 = r·w mod n
(x1, y1) = u1·G + u2·Q
v  = x1 mod n
sah jika v = r`}</pre>
        <p className="text-xs text-navy/70">Langkah ini dijalankan di dalam crypto.subtle.verify(), yang hanya mengembalikan true atau false.</p>
      </section>
    </div>
  );
}
