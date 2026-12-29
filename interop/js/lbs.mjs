// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Roberto Locatelli
// Independent verifier of omega-sigillo-strati (SPEC.md v0.2.0): native and stamped seal, JWS General JSON, COSE_Sign.
// Written from SPEC.md, not from the Python code. Primitives: @noble/curves (Ed25519, strict RFC 8032: zip215 false),
// @noble/post-quantum (ML-DSA FIPS 204, SLH-DSA FIPS 205); SHA-512 from node:crypto.
// Every function takes the data (Uint8Array), the seal (Uint8Array) and the JSON text of the pinned public keys (string or
// Uint8Array), and returns the code of SPEC 5 to 10: "OK" or the reason. The token of a stamped seal is not read: never "OK".
import { createHash } from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';

const ALGS = { 1: ['ed25519', 32, 64], 2: ['ml-dsa-44', 1312, 2420], 3: ['ml-dsa-65', 1952, 3309], 5: ['slh-dsa-sha2-128s', 32, 7856] };
const PROFILES = { 1: ['base', [1, 2]], 2: ['medio', [1, 3]], 3: ['lungo', [1, 3, 5]] };
const PID = new Map(Object.entries(PROFILES).map(([k, v]) => [v[0], Number(k)]));
const JOSE = new Map([['Ed25519', 1], ['ML-DSA-44', 2], ['ML-DSA-65', 3]]);
const COSE = new Map([[-19n, 1], [-48n, 2], [-49n, 3]]);
const VERSION = '0.1.0';

class Refused extends Error { constructor(code) { super(code); this.code = code; } }
const refuse = (code) => { throw new Refused(code); };
const answer = (f) => { try { return f(); } catch (e) { if (e instanceof Refused) return e.code; throw e; } };   // any other error is not a verdict

const enc = new TextEncoder();
const latin1 = (b) => Buffer.from(b.buffer, b.byteOffset, b.length).toString('latin1');
const cat = (...xs) => { const o = new Uint8Array(xs.reduce((a, x) => a + x.length, 0)); let p = 0; for (const x of xs) { o.set(x, p); p += x.length; } return o; };
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const exactly = (m, names) => m instanceof Map && m.size === names.length && names.every((n) => m.has(n));
const utf8 = (b, code) => { try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b); } catch { return refuse(code); } };
function b64u(s, code) {   // canonical: encoding the bytes again gives the same text
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) refuse(code);
  const raw = Buffer.from(s, 'base64url');
  return raw.toString('base64url') === s ? Uint8Array.from(raw) : refuse(code);
}

// JSON (RFC 8259) into Map, Array, string, number, boolean, null. closed: SPEC 6; open: SPEC 1.1 rule 5
const NUMBER = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?/y;
const ESC = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
function json(text, code, closed) {
  let p = 0;
  const no = () => refuse(code);
  const ws = () => { while (p < text.length && ' \t\n\r'.includes(text[p])) p++; };
  const string = () => {
    let s = '';
    for (p++; ; p++) {
      const c = text[p];
      if (c === undefined || c < ' ') no();
      if (c === '"') { p++; break; }
      if (c !== '\\') { s += c; continue; }
      const e = text[++p];
      if (e === 'u') {
        const h = text.slice(p + 1, p + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(h)) no();
        s += String.fromCharCode(parseInt(h, 16)); p += 4;
      } else if (e !== undefined && Object.hasOwn(ESC, e)) s += ESC[e]; else no();
    }
    if (closed) for (const ch of s) {
      const u = ch.codePointAt(0);
      if ((u >= 0xd800 && u <= 0xdfff) || (u >= 0xfdd0 && u <= 0xfdef) || (u & 0xfffe) === 0xfffe) no();
    }
    return s;
  };
  const value = (depth) => {
    ws();
    const c = text[p];
    if (c === '{' || c === '[') {
      if (depth === 512) no();
      const end = c === '{' ? '}' : ']', out = c === '{' ? new Map() : [];
      p++; ws();
      if (text[p] === end) { p++; return out; }
      for (;;) {
        if (c === '{') {
          ws();
          if (text[p] !== '"') no();
          const k = string();
          if (closed && out.has(k)) no();
          ws();
          if (text[p++] !== ':') no();
          out.set(k, value(depth + 1));
        } else out.push(value(depth + 1));
        ws();
        const d = text[p++];
        if (d === end) return out;
        if (d !== ',') no();
      }
    }
    if (c === '"') return string();
    for (const [word, v] of [['true', true], ['false', false], ['null', null]]) if (text.startsWith(word, p)) { p += word.length; return v; }
    if (!closed) for (const word of ['NaN', 'Infinity', '-Infinity']) if (text.startsWith(word, p)) { p += word.length; return NaN; }
    NUMBER.lastIndex = p;
    const m = NUMBER.exec(text);
    if (!m) no();
    p = NUMBER.lastIndex;
    if (closed && (m[1] || m[2] ? !Number.isFinite(Number(m[0])) : m[0].replace('-', '').length > 4300)) no();
    return Number(m[0]);
  };
  const v = value(0);
  ws();
  return p === text.length ? v : no();
}
const closedJson = (x, code) => json(typeof x === 'string' ? x : utf8(x, code), code, true);

// SPEC 1.1: the content is a key or a certificate
const REFUSED_PEM = new Set(['CERTIFICATE', 'X509 CERTIFICATE', 'X509 CRL', 'CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST', 'TRUSTED CERTIFICATE']);
function der(b, i, end) {   // [tag, start, end of the value]; null when the element is not whole
  if (i + 2 > end) return null;
  let n = b[i + 1], v = i + 2;
  if (n >= 0x80) {
    const k = n & 0x7f;
    if (k < 1 || k > 4 || v + k > end) return null;
    for (n = 0; v < i + 2 + k; v++) n = n * 256 + b[v];
  }
  return v + n <= end ? [b[i], v, v + n] : null;
}
function derShape(b) {
  const top = der(b, 0, b.length);
  if (!top || top[0] !== 0x30) return false;
  const m = [];
  for (let i = top[1]; i < top[2] && m.length < 4; i = m.at(-1)[2]) { const e = der(b, i, top[2]); if (!e) return false; m.push(e); }
  const tags = m.map((e) => e[0]).join();
  if (tags === '2,2') return m[0][2] - m[0][1] >= 128;
  if (tags !== '48,3' && tags !== '48,48,3') return false;
  const [, from, to] = m.at(-2);
  return der(b, from, to)?.[0] === 6;
}
const W = ' \\t\\n\\r\\v\\f';
const SSH = new RegExp(`(?:^|[${W}])([a-z0-9][a-z0-9@.-]{2,63}) ([A-Za-z0-9+/]+={0,2})(?=[${W}]|$)`, 'g');
const ASIDE = new RegExp(`^[${W}]*(?:#|$)`);
function sshLine(line) {
  for (const [, kind, b64] of line.matchAll(SSH)) {
    const blob = Buffer.from(b64, 'base64');
    if (blob.length >= 4 + kind.length && blob.readUInt32BE() === kind.length && blob.toString('latin1', 4, 4 + kind.length) === kind) return true;
  }
  return false;
}
function contentRefused(data) {
  for (const [, label] of latin1(data.subarray(0, 65536)).matchAll(/-----BEGIN ([A-Z0-9 ]+)-----/g)) {
    const l = label.trim();
    if (REFUSED_PEM.has(l) || l.endsWith('PUBLIC KEY')) return true;
  }
  if (derShape(data)) return true;
  if (data.length > 1 << 20) return false;
  const lines = latin1(data).split(/\r\n|\r|\n/).filter((l) => !ASIDE.test(l));
  if (lines.length && lines.every(sshLine)) return true;
  const body = data[0] === 0xef && data[1] === 0xbb && data[2] === 0xbf ? data.subarray(3) : data;
  let d;
  try { d = json(utf8(body, 'NOT_JSON'), 'NOT_JSON', false); } catch (e) { if (e instanceof Refused) return false; throw e; }
  if (!(d instanceof Map)) return false;
  const keys = d.get('keys');
  return d.has('kty') || (Array.isArray(keys) && keys.some((k) => k instanceof Map && k.has('kty')))
    || ['oss-public-keys', 'oss-private-keys'].includes(d.get('format'));
}

// SPEC 6: decodes as RFC 8032 says, not of small order, in the subgroup of order L
function subgroup(b) { try { const P = ed25519.Point.fromBytes(b, false); return !P.isSmallOrder() && P.isTorsionFree(); } catch { return false; } }

function prim(alg, pk, msg, sig, ctx) {
  try {
    if (sig.length !== ALGS[alg][2]) return false;
    // noble uses the cofactored equation: with R in the subgroup too, the answer is the one of SPEC 7
    if (alg === 1) return subgroup(sig.subarray(0, 32)) && ed25519.verify(sig, msg, pk, { zip215: false }) === true;
    return { 2: ml_dsa44, 3: ml_dsa65, 5: slh_dsa_sha2_128s }[alg].verify(sig, msg, pk, { context: ctx }) === true;
  } catch { return false; }   // noble throws on bytes it cannot read: never "valid"
}
const everyLayer = (oks) => (oks.every(Boolean) ? 'OK' : 'LAYER_INVALID');

function loadPub(text) {
  const no = () => refuse('BAD_KEYS');
  const j = closedJson(text, 'BAD_KEYS');
  if (!exactly(j, ['format', 'version', 'profile', 'keys']) || j.get('format') !== 'oss-public-keys' || j.get('version') !== VERSION) no();
  const pid = PID.get(j.get('profile'));
  if (!pid) no();
  const [profile, layers] = PROFILES[pid];
  if (!exactly(j.get('keys'), layers.map((a) => ALGS[a][0]))) no();
  const keys = {}, bound = [enc.encode('OSS-v1/bind'), Uint8Array.of(pid, layers.length)];
  for (const a of layers) {
    const pk = keys[a] = b64u(j.get('keys').get(ALGS[a][0]), 'BAD_KEYS');
    if (pk.length !== ALGS[a][1] || (a === 1 && !subgroup(pk))) no();
    bound.push(Uint8Array.of(a, pk.length >> 8, pk.length & 255), pk);
  }
  return { pid, profile, layers, keys, B: Uint8Array.from(createHash('sha512').update(cat(...bound)).digest()) };
}
export const binding = (keysText) => loadPub(keysText).B;

export const verifyNative = (data, seal, keysText) => answer(() => {
  const pub = loadPub(keysText);
  if (seal.length < 6) return 'TRUNCATED';
  if (latin1(seal.subarray(0, 3)) !== 'OSS') return 'BAD_MAGIC';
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
  if (contentRefused(data)) return 'CONTENT_REFUSED';
  return everyLayer(layers.map(([a, sig], i) =>
    prim(a, pub.keys[a], cat(enc.encode('OSS-v1/msg'), Uint8Array.of(0, pid, i, a), pub.B, data), sig, enc.encode('OSS-v1/' + ALGS[a][0]))));
});

export function verifyStamped(data, blob, keysText) {
  if (latin1(blob.subarray(0, 4)) !== 'OST\x01') return verifyNative(data, blob, keysText);
  if (blob.length < 8) return 'TRUNCATED';
  const n = new DataView(blob.buffer, blob.byteOffset).getUint32(4);
  if (n < 1 || n > 1 << 20) return 'TIME_INVALID';
  const code = verifyNative(data, blob.subarray(8 + n), keysText);
  return code === 'OK' ? 'TIME_NOT_CHECKED' : code;
}

function containerKeys(keysText) {
  const pub = loadPub(keysText);
  return pub.layers.includes(5) ? refuse('NO_IANA_ID') : pub;   // SPEC 8: SLH-DSA has no assigned identifier
}

export const verifyJWS = (data, text, keysText) => answer(() => {
  const pub = containerKeys(keysText), bad = 'MALFORMED_JWS';
  const d = closedJson(text, bad);
  if (!(d instanceof Map) || !d.has('payload') || !d.has('signatures')) return bad;
  if (!eq(b64u(d.get('payload'), bad), data)) return 'PAYLOAD_MISMATCH';
  if (!Array.isArray(d.get('signatures'))) return bad;
  const seen = new Map();
  for (const s of d.get('signatures')) {
    if (!(s instanceof Map) || typeof s.get('protected') !== 'string' || typeof s.get('signature') !== 'string') return bad;
    const other = s.has('header') ? s.get('header') : new Map();
    if (!(other instanceof Map)) return bad;
    const h = closedJson(b64u(s.get('protected'), bad), bad), sig = b64u(s.get('signature'), bad);
    if (!(h instanceof Map) || [...other.keys()].some((k) => h.has(k))) return bad;
    const crit = h.get('crit'), oss = h.get('oss');
    if (!Array.isArray(crit) || !crit.length || !crit.every((c) => typeof c === 'string') || new Set(crit).size !== crit.length) return 'BINDING_MISSING';
    if (crit.some((c) => c !== 'oss')) return 'UNKNOWN_CRITICAL';
    if (!exactly(oss, ['bind', 'profile', 'v']) || oss.get('v') !== VERSION) return 'BINDING_MISSING';
    const bind = b64u(oss.get('bind'), 'BINDING_MISMATCH');
    if (oss.get('profile') !== pub.profile) return 'PROFILE_MISMATCH';
    if (!eq(bind, pub.B)) return 'BINDING_MISMATCH';
    const a = JOSE.get(h.get('alg'));
    if (!pub.layers.includes(a)) return 'UNKNOWN_ALG';
    if (seen.has(a)) return 'BAD_LAYER_COUNT';
    seen.set(a, [enc.encode(`${s.get('protected')}.${d.get('payload')}`), sig]);
  }
  return finish(pub, data, seen);
});

function finish(pub, data, seen) {
  if (seen.size !== pub.layers.length) return 'BAD_LAYER_COUNT';
  if (contentRefused(data)) return 'CONTENT_REFUSED';
  return everyLayer(pub.layers.map((a) => prim(a, pub.keys[a], ...seen.get(a), new Uint8Array(0))));
}

// CBOR as SPEC 8.2 reads it. Integers are BigInt, byte strings Uint8Array, maps Map, tags Tag
class Tag { constructor(tag, value) { this.tag = tag; this.value = value; } }
function cbor(b) {
  let p = 0;
  const no = () => refuse('MALFORMED_COSE');
  const item = (depth) => {
    if (depth < 0 || p >= b.length) no();
    const major = b[p] >> 5, info = b[p++] & 31;
    if (major === 7) return info === 20 ? false : info === 21 ? true : info === 22 ? null : refuse('UNSUPPORTED_CBOR');
    if (info > 27) refuse('UNSUPPORTED_CBOR');
    let n = BigInt(info);
    if (info > 23) {
      const k = 1 << (info - 24);
      if (p + k > b.length) no();
      n = 0n;
      for (let i = 0; i < k; i++) n = n * 256n + BigInt(b[p++]);
    }
    if (major === 0) return n;
    if (major === 1) return -1n - n;
    if (major === 2 || major === 3) {
      if (n > BigInt(b.length - p)) no();
      const raw = b.subarray(p, p += Number(n));
      return major === 2 ? raw : utf8(raw, 'MALFORMED_COSE');
    }
    if (major === 6) return new Tag(n, item(depth - 1));
    const out = major === 4 ? [] : new Map();
    for (let i = 0n; i < n; i++) {
      const k = item(depth - 1);
      if (major === 4) { out.push(k); continue; }
      if ((typeof k !== 'bigint' && typeof k !== 'string') || out.has(k)) no();
      out.set(k, item(depth - 1));
    }
    return out;
  };
  const v = item(16);
  return p === b.length ? v : no();
}
const head = (major, n) => Uint8Array.from(n < 24 ? [major << 5 | n] : n < 256 ? [major << 5 | 24, n] : n < 65536 ? [major << 5 | 25, n >> 8, n & 255]
  : n < 2 ** 32 ? [major << 5 | 26, n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255] : [major << 5 | 27, ...Buffer.from(BigInt(n).toString(16).padStart(16, '0'), 'hex')]);
const bstr = (x) => cat(head(2, x.length), x);
function headers(raw) {
  if (!(raw instanceof Uint8Array)) refuse('MALFORMED_COSE');
  const m = raw.length ? cbor(raw) : new Map();
  return m instanceof Map ? m : refuse('MALFORMED_COSE');
}
const clash = (m, unprotected) =>   // a label in both headers, or crit in the unprotected one
  unprotected.has(2n) || [...m.keys()].some((k) => unprotected.has(k));

export const verifyCOSE = (data, blob, keysText) => answer(() => {
  const pub = containerKeys(keysText), bad = 'MALFORMED_COSE';
  let v = cbor(blob);
  if (v instanceof Tag) { if (v.tag !== 98n) return bad; v = v.value; }
  if (!Array.isArray(v) || v.length !== 4) return bad;
  const [bodyRaw, unprotected, payload, sigs] = v;
  const body = headers(bodyRaw);
  if (!(unprotected instanceof Map) || !Array.isArray(sigs) || !(payload instanceof Uint8Array)) return bad;
  if (!eq(payload, data)) return 'PAYLOAD_MISMATCH';
  if (clash(body, unprotected)) return bad;
  const crit = body.get(2n), oss = body.get('oss');
  if (!Array.isArray(crit) || !crit.includes('oss')) return 'BINDING_MISSING';
  if (crit.length !== 1) return 'UNKNOWN_CRITICAL';
  if (!exactly(oss, ['bind', 'profile', 'v']) || oss.get('v') !== VERSION) return 'BINDING_MISSING';
  if (oss.get('profile') !== pub.profile) return 'PROFILE_MISMATCH';
  if (!(oss.get('bind') instanceof Uint8Array) || !eq(oss.get('bind'), pub.B)) return 'BINDING_MISMATCH';
  const seen = new Map();
  for (const s of sigs) {
    if (!Array.isArray(s) || s.length !== 3 || !(s[1] instanceof Map) || !(s[2] instanceof Uint8Array)) return bad;
    const sp = headers(s[0]);
    if (clash(sp, s[1])) return bad;
    if (sp.has(2n)) return 'UNKNOWN_CRITICAL';
    if (s[1].has(1n)) return 'BINDING_MISSING';
    const a = COSE.get(sp.get(1n));
    if (!pub.layers.includes(a)) return 'UNKNOWN_ALG';
    if (seen.has(a)) return 'BAD_LAYER_COUNT';
    seen.set(a, [cat(head(4, 5), head(3, 9), enc.encode('Signature'), bstr(bodyRaw), bstr(s[0]), bstr(new Uint8Array(0)), bstr(data)), s[2]]);
  }
  return finish(pub, data, seen);
});
