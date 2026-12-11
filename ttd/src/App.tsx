import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import KeyModule from './components/KeyModule';
import SignModule from './components/SignModule';
import VerifyModule from './components/VerifyModule';
import InspectPanel from './components/InspectPanel';
import { load, save } from './utils/storage';
import { dbEnabled, deleteKey, fetchKeys, saveKey } from './utils/keyApi';
import type { Entry, Insp, SessionKey } from './types';

type Tab = 'keys' | 'sign' | 'verify';
const pages: Record<Tab, { nav: string; title: string; sub: string; icon: ReactNode }> = {
  keys: { nav: 'Pasangan kunci', title: 'Pasangan Kunci', sub: 'Langkah 1: Alice membuat kunci ECDSA P-256 dan mempublikasikan kunci publiknya.',
    icon: <><circle cx="8" cy="12" r="4" /><path d="M12 12h9M18 12v3" /></> },
  sign: { nav: 'Tanda tangan', title: 'Penandatanganan Dokumen', sub: 'Langkah 2: Alice menghitung SHA-256 dokumen dan menandatanganinya dengan ECDSA.',
    icon: <path d="M4 20l4-1 11-11-3-3L5 16z" /> },
  verify: { nav: 'Verifikasi', title: 'Verifikasi Dokumen', sub: 'Langkah 3: Bob memeriksa keaslian dan keutuhan dokumen yang diterima.',
    icon: <><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" /><path d="M8.5 12l2.5 2.5 4.5-5" /></> }
};

const Icon = ({ children }: { children: ReactNode }) => (
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{children}</svg>
);

export default function App() {
  const [tab, setTab] = useState<Tab>('keys');
  const [insp, setInsp] = useState<Insp>({ mode: 'idle' });
  const [dir, setDirState] = useState<Entry[]>(() => load('ttd.dir.v1', []));
  const [hist, setHist] = useState<Record<string, string>>(() => load('ttd.hist.v1', {}));
  const [sk, setSk] = useState<SessionKey | null>(null); // hanya di memori, tidak pernah disimpan

  const [db, setDb] = useState<'local' | 'online' | 'error'>(dbEnabled ? 'online' : 'local');
  const setDir = (d: Entry[]) => { setDirState(d); save('ttd.dir.v1', d); };
  useEffect(() => {
    if (!dbEnabled) return;
    fetchKeys().then((l) => { setDir(l); setDb('online'); }).catch(() => setDb('error'));
  }, []);
  const publish = async (e: Entry) => { if (dbEnabled) await saveKey(e); setDir([...dir.filter((d) => d.fp !== e.fp), e]); };
  const remove = async (fp: string) => { if (dbEnabled) await deleteKey(fp); setDir(dir.filter((d) => d.fp !== fp)); };
  const addHist = (k: string, h: string) => { const n = { ...hist, [k]: h }; setHist(n); save('ttd.hist.v1', n); };
  const inspect = (i: Insp) => setInsp((p) => (p.mode === i.mode ? { ...p, ...i } : i));
  const pg = pages[tab];
  const keys = Object.keys(pages) as Tab[];

  return (
    <div className="min-h-screen p-3 md:p-8">
      <div className="mx-auto flex max-w-[88rem] overflow-hidden rounded-[2rem] bg-teal">
        <aside className="hidden w-60 shrink-0 flex-col py-6 pl-5 text-white md:flex">
          <div className="mb-8 flex items-center gap-3 pr-5">
            <span className="flex h-9 w-9 items-center justify-center rounded-full bg-lemon text-navy"><Icon><path d="M4 17c2-6 4-8 5-5s-1 6 1 6 3-4 5-4 2 3 4 3" /></Icon></span>
            <span className="text-lg font-bold leading-tight">TTD Digital</span>
          </div>
          <nav className="space-y-1" aria-label="Modul">
            {keys.map((k) => (
              <button key={k} onClick={() => setTab(k)} aria-current={tab === k}
                className={`flex w-full items-center gap-3 rounded-l-full py-3 pl-4 text-left text-sm font-semibold ${tab === k ? 'bg-white text-navy' : 'text-white hover:bg-white/15'}`}>
                <span className={tab === k ? 'text-teal' : 'text-lemon'}><Icon>{pages[k].icon}</Icon></span>{pages[k].nav}
              </button>
            ))}
          </nav>
          <div className="mr-5 mt-auto rounded-2xl bg-white/15 p-4 text-sm">
            <p className="font-bold">Kunci privat tetap di perangkat Anda</p>
            <p className="mt-1 text-white/90">Semua proses hash dan tanda tangan berjalan di browser. Tidak ada yang dikirim ke server.</p>
          </div>
        </aside>

        <div className="m-2 min-w-0 flex-1 rounded-[1.6rem] bg-white p-5 md:m-3 md:ml-0 md:p-8">
          <nav className="mb-5 flex gap-2 overflow-x-auto md:hidden" aria-label="Modul">
            {keys.map((k) => (
              <button key={k} onClick={() => setTab(k)} aria-current={tab === k}
                className={`whitespace-nowrap rounded-full px-4 py-2 text-sm font-semibold ${tab === k ? 'bg-teal text-white' : 'bg-powder text-navy'}`}>{pages[k].nav}</button>
            ))}
          </nav>
          <header className="mb-6 flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-5">
            <div>
              <h1 className="text-3xl font-bold text-navy">{pg.title}</h1>
              <p className="mt-1 max-w-xl text-sm text-slate-600">{pg.sub}</p>
            </div>
            <span className="rounded-full bg-powder px-4 py-2 text-sm font-semibold text-navy">{dir.length} kunci publik di direktori</span>
          </header>
          <div className="gap-6 xl:grid xl:grid-cols-[minmax(0,1fr)_22rem]">
            <main className="space-y-6">
              {tab === 'keys' && <KeyModule dir={dir} db={db} onPublish={publish} onRemove={remove} onKey={setSk} inspect={inspect} go={() => setTab('sign')} />}
              {tab === 'sign' && <SignModule sessionKey={sk} addHist={addHist} inspect={inspect} go={() => setTab('verify')} />}
              {tab === 'verify' && <VerifyModule dir={dir} hist={hist} inspect={inspect} />}
            </main>
            <aside className="mt-6 xl:mt-0"><div className="xl:sticky xl:top-4 xl:max-h-[calc(100vh-2rem)] xl:overflow-y-auto"><InspectPanel i={insp} /></div></aside>
          </div>
        </div>
      </div>
    </div>
  );
}
