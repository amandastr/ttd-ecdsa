# Kerangka Laporan Teknis (maks. 5 halaman)

1. Pendahuluan: tujuan, algoritma (SHA-256, ECDSA P-256), tautan repo, aplikasi, dan video demo.
2. Arsitektur sistem: diagram alur Alice (hash, sign, (r, s)) dan Bob (hash ulang e', verify dengan Q, v = r); struktur berkas tanda tangan; 4 modul; penyimpanan (direktori publik di localStorage, kunci privat hanya di sisi pengguna).
3. Pengujian (tempel tangkapan layar): skenario 1 valid; skenario 2 dokumen diubah (hash berbeda, tampilkan jumlah bit berbeda); skenario 3 kunci atau tanda tangan salah.
4. Analisis keamanan: (a) avalanche effect SHA-256, perubahan 1 karakter mengubah sekitar 50% bit digest; (b) keamanan kunci privat di client-side: tidak dikirim ke server, risiko XSS dan perangkat bersama, perlunya penyimpanan berkas aman; (c) peran nonce k: harus acak dan unik per tanda tangan, pemakaian ulang atau bias k membuka kunci privat (d = (s·k − e)·r⁻¹ mod n), sehingga memakai CSPRNG Web Crypto.
5. Kesimpulan dan keterbatasan: kunci publik di berkas tanda tangan hanya membuktikan integritas, bukan identitas; perlu direktori atau sertifikat tepercaya.
