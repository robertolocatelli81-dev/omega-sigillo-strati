// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Roberto Locatelli
// Runs the verifier of lbs.mjs on the published vectors, or on cases given one per line.
// Usage: node verify.mjs vectors/oss-0.1.0.json [more files]      exit 0 = every expectation met, 1 = a mismatch
//        node verify.mjs --cases < cases.jsonl     one code per line, for tools/differential.py; a case is
//        {"form": "native"|"jws"|"cose", "data": hex, "seal": hex, "keys": hex of the public key file}
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { KEY_AS_ARGUMENT, privateKeyArgument } from './arguments.mjs';
import { binding, verifyCOSE, verifyJWS, verifyNative, verifyStamped } from './lbs.mjs';

const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const forms = { native: verifyStamped, jws: verifyJWS, cose: verifyCOSE };
const files = process.argv.slice(2);
if (privateKeyArgument(files, [])) { console.error(KEY_AS_ARGUMENT); process.exit(2); }
if (files[0] === '--cases') {
  for await (const line of createInterface({ input: process.stdin })) {
    const c = JSON.parse(line);
    console.log(forms[c.form](hex(c.data), hex(c.seal), hex(c.keys)));
  }
  process.exit(0);
}
let bad = 0, n = 0;
const check = (what, got, want) => { n++; const ok = got === want; if (!ok) bad++; console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}: ${got}${ok ? '' : ' (expected ' + want + ')'}`); };
for (const file of files) {
  const V = JSON.parse(readFileSync(file, 'utf8'));
  const data = hex(V.data_hex), changed = Uint8Array.of(...data, 33);
  for (const [p, e] of Object.entries(V.profiles)) {
    const pub = JSON.stringify(e.public_keys);
    check(`${p} binding`, Buffer.from(binding(pub)).toString('hex') === e.binding_hex ? 'OK' : 'MISMATCH', 'OK');
    check(`${p} native`, verifyNative(data, hex(e.native_hex), pub), 'OK');
    check(`${p} native, data changed (positive control)`, verifyNative(changed, hex(e.native_hex), pub), 'LAYER_INVALID');
    if (e.jws) {
      check(`${p} JWS`, verifyJWS(data, e.jws, pub), 'OK');
      check(`${p} COSE_Sign`, verifyCOSE(data, hex(e.cose_hex), pub), 'OK');
      check(`${p} COSE_Sign, data changed (positive control)`, verifyCOSE(changed, hex(e.cose_hex), pub), 'PAYLOAD_MISMATCH');
    }
  }
  for (const c of V.negative) {
    const pub = JSON.stringify((V.extra_public_keys || {})[c.keys] || V.profiles[c.keys].public_keys);
    check(`negative: ${c.what}`, forms[c.form || 'native'](hex(c.data_hex), hex(c.seal_hex), pub), c.code);
  }
}
if (!n) { console.error('usage: node verify.mjs <vectors.json> ...'); process.exit(2); }
console.log(`${n - bad}/${n} expectations met`);
process.exit(bad ? 1 : 0);
