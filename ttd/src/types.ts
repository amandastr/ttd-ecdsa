export interface Entry { owner: string; fp: string; jwk: JsonWebKey; pem: string; at: string }
export interface SessionKey { owner: string; pem: string }
export interface Insp {
  mode: 'idle' | 'keygen' | 'sign' | 'verify';
  digest?: { name: string; hex: string; b64: string };
  sig?: { r: string; s: string; rBase64: string; sBase64: string; rawBase64: string };
  pub?: { x: string; y: string; pem: string; fp: string; owner?: string };
  ok?: boolean;
  rangeOk?: boolean;
}
