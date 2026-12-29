// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Roberto Locatelli
// Independent verifier of omega-sigillo-strati vectors (SPEC.md v0.1.0): native seal, JWS General JSON, COSE_Sign.
// Written from SPEC.md, not from the Python code. Primitives: @noble/curves (Ed25519, strict RFC 8032: zip215 false),
// @noble/post-quantum (ML-DSA FIPS 204, SLH-DSA FIPS 205); SHA-512 from node:crypto.
// A stamped seal (SPEC 10): the seal inside is verified, the token is not read, and the answer is never OK.
// Usage: node verify.mjs vectors/oss-0.1.0.json [more files]      exit 0 = every expectation met, 1 = a mismatch
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';

const ALGS = { 1: ['ed25519', 32, 64], 2: ['ml-dsa-44', 1312, 2420], 3: ['ml-dsa-65', 1952, 3309], 5: ['slh-dsa-sha2-128s', 32, 7856] };
const PROFILES = { 1: ['base', [1, 2]], 2: ['medio', [1, 3]], 3: ['lungo', [1, 3, 5]] };
const PID = Object.fromEntries(Object.entries(PROFILES).map(([k, v]) => [v[0], Number(k)]));
const ID = Object.fromEntries(Object.entries(ALGS).map(([k, v]) => [v[0], Number(k)]));
const enc = new TextEncoder();
const cat = (...xs) => { const n = xs.reduce((a, x) => a + x.length, 0); const o = new Uint8Array(n); let p = 0; for (const x of xs) { o.set(x, p); p += x.length; } return o; };
const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const b64u = (s) => { if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('BAD_B64'); return Uint8Array.from(Buffer.from(s, 'base64url')); };
const sha512 = (b) => Uint8Array.from(createHash('sha512').update(b).digest());
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// canonical, not of small order, in the subgroup of order L (SPEC 6)
function subgroup(b) { try { const P = ed25519.Point.fromBytes(b, false); return !P.isSmallOrder() && P.isTorsionFree(); } catch { return false; } }

function prim(name, pk, msg, sig, ctx) {
  try {
    if (name === 'ed25519' && !subgroup(sig.subarray(0, 32))) return false;   // noble uses the cofactored equation (SPEC 7)
    if (name === 'ed25519') return ed25519.verify(sig, msg, pk, { zip215: false });
    const o = { context: ctx };
    if (name === 'ml-dsa-44') return ml_dsa44.verify(sig, msg, pk, o);
    if (name === 'ml-dsa-65') return ml_dsa65.verify(sig, msg, pk, o);
    if (name === 'slh-dsa-sha2-128s') return slh_dsa_sha2_128s.verify(sig, msg, pk, o);
  } catch { return false; }
  return false;
}

function loadPub(j) {
  const want = ['format', 'keys', 'profile', 'version'];
  if (JSON.stringify(Object.keys(j).sort()) !== JSON.stringify(want) || j.format !== 'oss-public-keys' || j.version !== '0.1.0') throw new Error('BAD_KEYS');
  const pid = PID[j.profile]; if (!pid) throw new Error('BAD_KEYS');
  const names = PROFILES[pid][1].map((a) => ALGS[a][0]);
  if (JSON.stringify(Object.keys(j.keys).sort()) !== JSON.stringify([...names].sort())) throw new Error('BAD_KEYS');
  const keys = {};
  for (const n of names) { keys[n] = b64u(j.keys[n]); if (keys[n].length !== ALGS[ID[n]][1]) throw new Error('BAD_KEYS'); }
  if (!subgroup(keys.ed25519)) throw new Error('BAD_KEYS');
  return { pid, keys };
}

function binding({ pid, keys }) {
  const ids = PROFILES[pid][1];
  const parts = [enc.encode('OSS-v1/bind'), Uint8Array.of(pid, ids.length)];
  for (const a of ids) { const pk = keys[ALGS[a][0]]; parts.push(Uint8Array.of(a, pk.length >> 8, pk.length & 255), pk); }
  return sha512(cat(...parts));
}

function verifyNative(data, seal, pub) {
  if (seal.length < 6) return 'TRUNCATED';
  if (seal[0] !== 0x4f || seal[1] !== 0x53 || seal[2] !== 0x53) return 'BAD_MAGIC';
  if (seal[3] !== 1) return 'BAD_VERSION';
  const pid = seal[4], n = seal[5];
  if (!PROFILES[pid]) return 'UNKNOWN_PROFILE';
  const want = PROFILES[pid][1];
  if (n !== want.length) return 'BAD_LAYER_COUNT';
  let p = 6; const layers = [];
  for (let i = 0; i < n; i++) {
    if (p + 3 > seal.length) return 'TRUNCATED';
    const a = seal[p], len = (seal[p + 1] << 8) | seal[p + 2];
    if (!ALGS[a]) return 'UNKNOWN_ALG';
    if (a !== want[i]) return 'LAYER_ORDER';
    if (len !== ALGS[a][2]) return 'BAD_SIG_LENGTH';
    if (p + 3 + len > seal.length) return 'TRUNCATED';
    layers.push([a, seal.subarray(p + 3, p + 3 + len)]); p += 3 + len;
  }
  if (p !== seal.length) return 'TRAILING_BYTES';
  if (pid !== pub.pid) return 'PROFILE_MISMATCH';
  const B = binding(pub);
  const ok = layers.map(([a, sig], i) => {
    const name = ALGS[a][0];
    const m = cat(enc.encode('OSS-v1/msg'), Uint8Array.of(0, pid, i, a), B, data);
    return prim(name, pub.keys[name], m, sig, enc.encode('OSS-v1/' + name));
  });
  return ok.every(Boolean) ? 'OK' : 'LAYER_INVALID';
}

function verifyStamped(data, blob, pub) {
  if (blob[0] !== 0x4f || blob[1] !== 0x53 || blob[2] !== 0x54 || blob[3] !== 1) return verifyNative(data, blob, pub);
  if (blob.length < 8) return 'TRUNCATED';
  const n = Buffer.from(blob.subarray(4, 8)).readUInt32BE();
  if (n < 1 || n > 1 << 20) return 'TIME_INVALID';
  const code = verifyNative(data, blob.subarray(8 + n), pub);
  return code === 'OK' ? 'TIME_NOT_CHECKED' : code;
}

const JOSE = { Ed25519: 'ed25519', 'ML-DSA-44': 'ml-dsa-44', 'ML-DSA-65': 'ml-dsa-65' };
function verifyJWS(data, text, pub) {
  const d = JSON.parse(text);
  if (d.payload === undefined || !Array.isArray(d.signatures)) return 'MALFORMED_JWS';
  if (!eq(b64u(d.payload), data)) return 'PAYLOAD_MISMATCH';
  const B = Buffer.from(binding(pub)).toString('base64url');
  const names = PROFILES[pub.pid][1].map((a) => ALGS[a][0]);
  const seen = {};
  for (const s of d.signatures) {
    const h = JSON.parse(Buffer.from(b64u(s.protected)).toString('utf8'));
    if (!Array.isArray(h.crit) || h.crit.some((c) => c !== 'oss') || !h.crit.includes('oss')) return 'UNKNOWN_CRITICAL';
    if (!h.oss || h.oss.bind !== B || h.oss.profile !== PROFILES[pub.pid][0] || h.oss.v !== '0.1.0') return 'BINDING_MISMATCH';
    const name = JOSE[h.alg];
    if (!name || !names.includes(name) || seen[name] !== undefined) return 'UNKNOWN_ALG';
    seen[name] = prim(name, pub.keys[name], enc.encode(`${s.protected}.${d.payload}`), b64u(s.signature), new Uint8Array(0));
  }
  if (Object.keys(seen).length !== names.length) return 'BAD_LAYER_COUNT';
  return Object.values(seen).every(Boolean) ? 'OK' : 'LAYER_INVALID';
}

// minimal CBOR (definite lengths; what COSE_Sign of SPEC §8.2 uses)
function cborDecode(b) {
  let p = 0;
  const item = () => {
    const ib = b[p++], mt = ib >> 5, ai = ib & 31; let n = ai;
    if (ai === 24) n = b[p++]; else if (ai === 25) { n = (b[p] << 8) | b[p + 1]; p += 2; } else if (ai === 26) { n = Buffer.from(b.subarray(p, p + 4)).readUInt32BE(); p += 4; } else if (ai > 26) throw new Error('UNSUPPORTED_CBOR');
    if (mt === 0) return n; if (mt === 1) return -1 - n;
    if (mt === 2) { const r = b.subarray(p, p + n); p += n; return { bstr: r }; }
    if (mt === 3) { const r = Buffer.from(b.subarray(p, p + n)).toString('utf8'); p += n; return r; }
    if (mt === 4) { const a = []; for (let i = 0; i < n; i++) a.push(item()); return a; }
    if (mt === 5) { const m = new Map(); for (let i = 0; i < n; i++) { const k = item(); if (m.has(k)) throw new Error('DUP'); m.set(k, item()); } return m; }
    if (mt === 6) return { tag: n, value: item() };
    throw new Error('UNSUPPORTED_CBOR');
  };
  const v = item(); if (p !== b.length) throw new Error('TRAILING'); return v;
}
const head = (mt, n) => n < 24 ? Uint8Array.of((mt << 5) | n) : n < 256 ? Uint8Array.of((mt << 5) | 24, n) : n < 65536 ? Uint8Array.of((mt << 5) | 25, n >> 8, n & 255) : Uint8Array.of((mt << 5) | 26, n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255);
const bstr = (x) => cat(head(2, x.length), x);
const COSE = { '-19': 'ed25519', '-48': 'ml-dsa-44', '-49': 'ml-dsa-65' };
function verifyCOSE(data, blob, pub) {
  let v = cborDecode(blob);
  if (v.tag !== undefined) { if (v.tag !== 98) return 'MALFORMED_COSE'; v = v.value; }
  const [bp, , payload, sigs] = v;
  if (!eq(payload.bstr, data)) return 'PAYLOAD_MISMATCH';
  const body = cborDecode(bp.bstr);
  const crit = body.get(2);
  if (!Array.isArray(crit) || crit.length !== 1 || crit[0] !== 'oss') return 'UNKNOWN_CRITICAL';
  const oss = body.get('oss');
  if (!oss || !eq(oss.get('bind').bstr, binding(pub)) || oss.get('profile') !== PROFILES[pub.pid][0] || oss.get('v') !== '0.1.0') return 'BINDING_MISMATCH';
  const names = PROFILES[pub.pid][1].map((a) => ALGS[a][0]);
  const seen = {};
  for (const [sp, , sig] of sigs) {
    const name = COSE[String(cborDecode(sp.bstr).get(1))];
    if (!name || !names.includes(name) || seen[name] !== undefined) return 'UNKNOWN_ALG';
    const ss = cat(Uint8Array.of(0x85), cat(head(3, 9), enc.encode('Signature')), bstr(bp.bstr), bstr(sp.bstr), bstr(new Uint8Array(0)), bstr(data));
    seen[name] = prim(name, pub.keys[name], ss, sig.bstr, new Uint8Array(0));
  }
  if (Object.keys(seen).length !== names.length) return 'BAD_LAYER_COUNT';
  return Object.values(seen).every(Boolean) ? 'OK' : 'LAYER_INVALID';
}

let bad = 0, n = 0;
const check = (what, got, want) => { n++; const ok = got === want; if (!ok) bad++; console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}: ${got}${ok ? '' : ' (expected ' + want + ')'}`); };
for (const file of process.argv.slice(2)) {
const V = JSON.parse(readFileSync(file, 'utf8'));
const data = hex(V.data_hex);
for (const [p, e] of Object.entries(V.profiles)) {
  const pub = loadPub(e.public_keys);
  check(`${p} binding`, Buffer.from(binding(pub)).toString('hex') === e.binding_hex ? 'OK' : 'MISMATCH', 'OK');
  check(`${p} native`, verifyNative(data, hex(e.native_hex), pub), 'OK');
  check(`${p} native, data changed (positive control)`, verifyNative(cat(data, Uint8Array.of(33)), hex(e.native_hex), pub), 'LAYER_INVALID');
  if (e.jws) {
    check(`${p} JWS`, verifyJWS(data, e.jws, pub), 'OK');
    check(`${p} COSE_Sign`, verifyCOSE(data, hex(e.cose_hex), pub), 'OK');
    check(`${p} COSE_Sign, data changed (positive control)`, verifyCOSE(cat(data, Uint8Array.of(33)), hex(e.cose_hex), pub), 'PAYLOAD_MISMATCH');
  }
}
for (const c of V.negative) {
  let got;
  const pk = (V.extra_public_keys || {})[c.keys] || V.profiles[c.keys].public_keys;
  try { got = verifyStamped(hex(c.data_hex), hex(c.seal_hex), loadPub(pk)); } catch (e) { got = e.message; }
  check(`negative: ${c.what}`, got, c.code);
}
}
if (!n) { console.error('usage: node verify.mjs <vectors.json> ...'); process.exit(2); }
console.log(`${n - bad}/${n} expectations met`);
process.exit(bad ? 1 : 0);
