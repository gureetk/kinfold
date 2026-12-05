// SPDX-License-Identifier: AGPL-3.0-or-later

// Holds qr.mjs to the matrices segno drew, as the server's own encoder is held to them
// (internal/qr/testdata): every version at every level with a fixed mask, module for module, and
// the version and mask chosen for data of several lengths, each mask scored rule by rule.
// Run: node qr_test.mjs (internal/webmap runs it when node is found).

import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import * as QR from './qr.mjs';

let failed = 0;
const check = (what, ok) => { if (!ok) { failed++; console.error('FAIL', what); } };

const f = JSON.parse(readFileSync(new URL('../../qr/testdata/segno.json', import.meta.url), 'utf8'));
const LEVELS = { L: QR.L, M: QR.M, Q: QR.Q, H: QR.H };
const rows = c => {
  const out = [];
  for (let y = 0; y < c.size; y++) {
    let s = '';
    for (let x = 0; x < c.size; x++) s += c.dark(x, y) ? '1' : '0';
    out.push(s);
  }
  return out;
};
const sha = r => createHash('sha256').update(r.join('\n')).digest('hex');

check('160 codes', f.all.length === 160);
for (const c of f.all) {
  const lv = LEVELS[c.level];
  const what = `version ${c.version}-${c.level}`;
  check(`${what} holds ${c.length} bytes`, QR.capacity(c.version, lv) === c.length);
  const data = new Uint8Array(c.length).map((_, i) => (31 * i + 7 * c.version + lv) % 256);
  const code = QR.encodeFrom(data, lv, c.version, c.mask);
  check(`${what} with mask ${c.mask}`, code.version === c.version && code.mask === c.mask && sha(rows(code)) === c.sha256);
}

for (const c of f.auto) {
  const lv = LEVELS[c.level];
  const what = `${c.length} bytes at ${c.level}`;
  const data = new Uint8Array(c.length).map((_, i) => (17 * i + 3) % 256);
  const u = QR.unmasked(data, lv, 1);
  for (let m = 0; m < 8; m++) {
    QR.applyMask(u, m);
    check(`${what}, mask ${m} scores`, JSON.stringify(QR.scores(u)) === JSON.stringify(c.scores[m]));
    QR.applyMask(u, m);
  }
  const code = QR.encode(data, lv);
  check(`${what}: version ${code.version} mask ${code.mask}`, code.version === c.version && code.mask === c.mask);
  check(`${what}: the modules`, sha(rows(code)) === c.sha256 && (!c.rows || JSON.stringify(rows(code)) === JSON.stringify(c.rows)));
}

// The byte-mode segment of "hello" at version 1-M, worked by hand, and a count in 16 bits from
// version 10 (internal/qr's TestDataCodewords).
const hexOf = a => Array.from(a, b => b.toString(16).padStart(2, '0')).join('');
check('hello', hexOf(QR.dataCodewords(new TextEncoder().encode('hello'), 1, QR.M)) === '40568656c6c6f0ec11ec11ec11ec11ec');
check('version 10', hexOf(QR.dataCodewords(new TextEncoder().encode('hi'), 10, QR.H).slice(0, 5)) === '4000268690');

// A link code of the longest kind the page shows fits, and too much data says so.
check('a link code fits', QR.encode(new TextEncoder().encode('KFL0' + 'A'.repeat(400)), QR.M).version <= 40);
let threw = false;
try { QR.encode(new Uint8Array(3000), QR.H); } catch { threw = true; }
check('too long', threw);

if (failed) {
  console.error(`${failed} failed`);
  process.exit(1);
}
console.log('qr.mjs: all passed');
