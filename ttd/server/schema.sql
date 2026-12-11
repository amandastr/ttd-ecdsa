-- Jalankan di pgAdmin: klik kanan database ttd_ecdsa -> Query Tool -> tempel -> Execute (F5)
-- Tabel hanya menyimpan KUNCI PUBLIK. Kunci privat (parameter d) ditolak oleh constraint.
CREATE TABLE IF NOT EXISTS public_keys (
  fingerprint  TEXT PRIMARY KEY CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  owner        TEXT NOT NULL CHECK (char_length(owner) BETWEEN 1 AND 80),
  jwk          JSONB NOT NULL CHECK (NOT (jwk ? 'd') AND jwk->>'kty' = 'EC' AND jwk->>'crv' = 'P-256'),
  pem          TEXT NOT NULL CHECK (pem LIKE '-----BEGIN PUBLIC KEY-----%'),
  published_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
