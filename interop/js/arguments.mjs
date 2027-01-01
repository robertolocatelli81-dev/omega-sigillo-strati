// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Roberto Locatelli
// A private key on the command line by mistake: the rule of src/sigillo_strati/_nucleo/arguments.py, as verifiers/js/oeverify.mjs of
// omega-evidence 0.20.0 has it (same author). tests/test_key_argument.py compares the two on the same arguments.
import { lstatSync, statSync } from 'node:fs';

export const KEY_AS_ARGUMENT = "an argument has the form of a private key (a PEM, 43 or more hexadecimal or base64 digits, a list of 31 " +
  "or more bytes): it is not repeated here, and nothing was read or written; for a file with such a name write ./ before it";
const KEY = (() => {
  const ws = "\\t-\\r\\x1c-\\x20\\x85\\p{Z}", re = (s, f = "gu") => new RegExp(s, f);   // white space as Python's str.split has it
  return { gap: re(`(?<!\\\\)\\\\+[nrt]|[${ws}]`), space: re(`[${ws}]+`), pem: /-----BEGIN[^]*?(?:-----END[^-]*-----|$)/gu,
    bytes: re(`(?<![0-9A-Za-z])(?:0x)?[0-9A-Fa-f]{1,3}(?:[:,${ws}]+(?:0x)?[0-9A-Fa-f]{1,3}){30,}(?![0-9A-Za-z])`),
    hex: re(`(?<![^${ws}=:])[0-9A-Fa-f]+(?:[${ws}]+[0-9A-Fa-f]+)+(?![^${ws}=])`),
    run: /(?<![A-Za-z0-9+/=_.\-])[A-Za-z0-9+/=_\-]{43,}(?!\.?[A-Za-z0-9+/=_\-])/gu, name: re(`^([^${ws}=]+)=`, "u") };
})();
function keyTexts(arg) {   // what of an argument can be a key; nothing of a path that is there, nor of a new name in a folder that is
  const win = process.platform === "win32", found = [], is = (f) => { try { return f(); } catch { return false; } };
  for (let n = 0; n < 3; n++) {   // --option=NAME=VALUE
    const pipe = win && arg.replaceAll("/", "\\").toLowerCase().startsWith("\\\\.\\pipe\\");   // not looked at, since that takes one of its instances: a name in a folder that is there
    if (!pipe && is(() => lstatSync(arg))) return found;
    const i = pipe ? 9 : Math.max(arg.lastIndexOf("/"), win ? arg.lastIndexOf("\\") : -1, win ? arg.lastIndexOf(":") : -1) + 1;
    if (pipe || /[^/]/.test(arg.slice(0, i)) && is(() => statSync(arg.slice(0, i)).isDirectory())) {
      arg = arg.slice(i);
      if ((pipe ? /^[\p{L}\p{N}_.+~\\\-]*$/u : /^[\p{L}\p{N}_.+~\-]*$/u).test(arg)) return found;
    }
    const m = KEY.name.exec(arg);
    if (!m) break;
    found.push(m[1]); arg = arg.slice(m[0].length);
  }
  return [...found, arg];
}
export function privateKeyArgument(argv, publicOptions) {
  const size = (s) => [...s].length;   // characters, as Python counts them
  const isKey = (r) => r.toLowerCase() !== r && r.toUpperCase() !== r || /^S[A-Z2-7]{55}$/.test(r) || !r.includes("/") && /[0-9A-Fa-f]{43}/.test(r.replace(/[-_]/g, ""));
  const texts = argv.flatMap((a, i) => (publicOptions.includes(a.split("=", 1)[0]) || i && publicOptions.includes(argv[i - 1]) ? [] : keyTexts(a)));
  const line = texts.join(" "), all = (s, re) => s.match(re) ?? [];   // $(cat key.pem) without its quotes is many arguments
  const found = [...all(argv.join(" "), KEY.pem), ...all(line, KEY.bytes), ...all(line, KEY.hex).filter((g) => /[A-Fa-f]/.test(g))];
  for (const t of texts) {
    const w = t.split(KEY.space).filter(Boolean);
    if (w.length > 1 && w.slice(0, -1).every((x) => size(x) === size(w[0])) && size(w.at(-1)) <= size(w[0])) found.push(...all(w.join(""), KEY.run).filter(isKey));   // a PEM without its BEGIN line
    found.push(...all(t, KEY.run).filter(isKey));
  }
  return found.some((k) => size(k.replace(KEY.gap, "")) >= 43);
}
