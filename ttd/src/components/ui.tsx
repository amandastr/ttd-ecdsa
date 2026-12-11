import { useState } from 'react';
import type { ButtonHTMLAttributes, ReactNode } from 'react';

export const Btn = ({ children, className = '', ...p }: ButtonHTMLAttributes<HTMLButtonElement>) => (
  <button {...p} className={`rounded-full bg-teal px-5 py-2 text-sm font-semibold text-white hover:bg-royal disabled:opacity-40 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-royal ${className}`}>{children}</button>
);
export const Card = ({ title, children }: { title: string; children: ReactNode }) => (
  <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6">
    <h2 className="text-xl font-bold text-navy">{title}</h2>{children}
  </section>
);
export const Hint = ({ children }: { children: ReactNode }) => <p className="rounded-xl bg-peach p-3 text-sm text-navy">{children}</p>;
export const Err = ({ m }: { m: string }) => m ? <p role="alert" className="rounded border border-red-300 bg-red-50 p-3 text-sm text-red-800">{m}</p> : null;

export function Val({ label, v, dark = false, group = false }: { label: string; v: string; dark?: boolean; group?: boolean }) {
  const [ok, setOk] = useState(false);
  const copy = async () => { await navigator.clipboard.writeText(v); setOk(true); setTimeout(() => setOk(false), 1200); };
  return (
    <div>
      <div className={`mb-1 flex justify-between text-xs ${dark ? 'text-navy/70' : 'text-navy'}`}>
        <span>{label}</span><button onClick={copy} className="underline">{ok ? 'Tersalin' : 'Salin'}</button>
      </div>
      <pre className={`whitespace-pre-wrap break-all rounded-lg p-2 font-mono text-xs ${dark ? 'bg-white text-slate-900' : 'bg-slate-100 text-slate-900'}`}>{group ? v.replace(/(.{8})/g, '$1 ').trim() : v}</pre>
    </div>
  );
}

export function Pick({ label, accept, file, onFile }: { label: string; accept: string; file?: string; onFile: (f: File) => void }) {
  return (
    <label className="block cursor-pointer rounded-xl border-2 border-dashed border-teal/50 p-3 text-sm hover:bg-peach/60">
      <span className="font-semibold text-navy">{label}</span>
      <span className="block text-slate-600">{file ?? 'Klik untuk memilih berkas'}</span>
      <input type="file" accept={accept} className="sr-only" onChange={(e) => e.target.files?.[0] && onFile(e.target.files[0])} />
    </label>
  );
}
