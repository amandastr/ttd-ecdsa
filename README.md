# Aplikasi Web Tanda Tangan Digital Dokumen (SHA-256 + ECDSA P-256)

React + Vite + TypeScript + Tailwind. Semua operasi kriptografi memakai Web Crypto API (`crypto.subtle`) di browser.
Kunci privat tidak pernah dikirim ke server dan tidak disimpan di localStorage. Hanya direktori kunci publik yang disimpan.

## Arsitektur
- `src/utils/cryptoUtils.ts`: kunci P-256, konversi PEM/JWK/CryptoKey, SHA-256, signing, ekstraksi (r, s) dari buffer P1363 64 byte, verification, berkas tanda tangan.
- `src/components/`: `KeyModule` (Modul 1), `SignModule` (Modul 2), `VerifyModule` (Modul 3), `InspectPanel` (Modul 4, panel samping).
- Alur: dokumen -> ArrayBuffer -> SHA-256 (e) -> `subtle.sign` (nonce k dibangkitkan internal) -> (r, s). Verifikasi: hitung ulang e', lalu `subtle.verify` dengan Q, (r, s).

## Instalasi lokal
```bash
npm install
npm run dev      # http://localhost:5173
npm run build    # keluaran di dist/
```

## Deploy
- Vercel: impor repo, framework Vite, build `npm run build`, output `dist`.
- Netlify: impor repo (`netlify.toml` sudah ada).
Web Crypto membutuhkan HTTPS atau localhost.

## Tiga skenario pengujian (berkas di `samples/`)
1. Normal: Modul 1 bangkitkan kunci "Alice" dan publikasikan. Modul 2 tandatangani `samples/dokumen.txt`, unduh `.sig`. Modul 3 pilih `dokumen.txt`, `.sig`, dan kunci Alice dari direktori. Hasil: VALID.
2. Manipulasi: verifikasi `samples/dokumen-diubah.txt` (beda satu digit) dengan `.sig` yang sama. Unggah juga `dokumen.txt` pada kolom opsional untuk melihat perbandingan hash. Hasil: TIDAK VALID.
3. Pemalsuan: bangkitkan dan publikasikan kunci "Mallory", lalu verifikasi `dokumen.txt` dengan kunci Mallory. Atau pakai `.sig` dari dokumen lain. Hasil: TIDAK VALID.

## Database (PostgreSQL + pgAdmin)
Direktori kunci publik disimpan di tabel `public_keys`. Hanya kunci publik yang masuk database; kunci privat, dokumen, dan tanda tangan tidak pernah disimpan. Browser tidak bisa terhubung langsung ke PostgreSQL, jadi ada API kecil di `server/index.js` (Express + pg).
1. Di pgAdmin: klik kanan **Databases -> Create -> Database**, beri nama `ttd_ecdsa`.
2. Klik kanan `ttd_ecdsa` -> **Query Tool**, tempel isi `server/schema.sql`, lalu Execute (F5).
3. Salin `.env.example` menjadi `.env`, isi `PGPASSWORD` dengan password PostgreSQL Anda.
4. `npm install`, lalu `npm run dev:all` (menjalankan API di port 3001 dan aplikasi di port 5173).
5. Publikasikan kunci di aplikasi, lalu cek di pgAdmin: `ttd_ecdsa -> Schemas -> public -> Tables -> public_keys -> View/Edit Data -> All Rows`.
Untuk deploy, API dan database harus berada di server yang bisa diakses internet (misalnya Render/Railway dengan PostgreSQL), lalu isi `VITE_API_URL` di frontend dengan alamat API tersebut.
