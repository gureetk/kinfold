// SPDX-License-Identifier: AGPL-3.0-or-later

// QR codes (ISO/IEC 18004) in byte mode, drawn in the page, so that a link code and its secret
// never leave the browser to be drawn (PROTOCOL.md §10.1). A line-for-line port of the server's
// own encoder (internal/qr), held by qr_test.mjs to the same matrices another implementation drew.

/** Error correction levels: L restores about 7% of a code, M 15%, Q 25% and H 30%. */
export const L = 0, M = 1, Q = 2, H = 3;

// What each level writes in the format information.
const FORMAT_LEVEL = [1, 0, 3, 2];

// For each level and version, the error correction codewords in each block and the number of
// blocks (ISO/IEC 18004, table 9). Index 0 is unused.
const ECC_PER_BLOCK = [
  [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
  [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
  [0, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
  [0, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
];
const BLOCKS = [
  [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
  [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
  [0, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
  [0, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
];

/** A QR code, size modules on a side; dark(x, y) says whether the module in column x of row y is dark. */
export class Code {
  constructor(version, level) {
    this.version = version;
    this.level = level;
    this.mask = 0;
    this.size = 17 + 4 * version;
    this.modules = new Uint8Array(this.size * this.size);
    this.fn = new Uint8Array(this.size * this.size); // function patterns, which the data and the mask leave alone
  }

  dark(x, y) { return this.modules[y * this.size + x] === 1; }

  setFn(x, y, dark) {
    this.modules[y * this.size + x] = dark ? 1 : 0;
    this.fn[y * this.size + x] = 1;
  }

  /** The code as an SVG element, dark on white whatever the page around it, with a quiet zone of four modules. */
  svg(document, label) {
    const ns = 'http://www.w3.org/2000/svg';
    const n = this.size + 8;
    const s = document.createElementNS(ns, 'svg');
    s.setAttribute('class', 'qr');
    s.setAttribute('viewBox', `0 0 ${n} ${n}`);
    s.setAttribute('shape-rendering', 'crispEdges');
    s.setAttribute('role', 'img');
    s.setAttribute('aria-label', label);
    const bg = document.createElementNS(ns, 'rect');
    bg.setAttribute('width', String(n));
    bg.setAttribute('height', String(n));
    bg.setAttribute('fill', '#fff');
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('fill', '#000');
    let d = '';
    for (let y = 0; y < this.size; y++) {
      for (let x = 0; x < this.size; x++) if (this.dark(x, y)) d += `M${x + 4} ${y + 4}h1v1h-1z`;
    }
    path.setAttribute('d', d);
    s.append(bg, path);
    return s;
  }
}

/** The smallest QR code that holds data (a Uint8Array) in byte mode at the level, with the mask the standard's penalty rules choose. */
export function encode(data, level) { return encodeFrom(data, level, 1, -1); }

/** encode from a version, and with a fixed mask unless mask is -1. */
export function encodeFrom(data, level, version, mask) {
  const c = unmasked(data, level, version);
  if (mask < 0) {
    // Each mask is judged with the format and version information still light (ISO/IEC
    // 18004:2015, 7.8): the lowest score wins, the first on a tie.
    let least = -1;
    for (let m = 0; m < 8; m++) {
      applyMask(c, m);
      const p = penalty(c);
      if (least < 0 || p < least) {
        least = p;
        mask = m;
      }
      applyMask(c, m); // a mask undoes itself
    }
  }
  c.mask = mask;
  applyMask(c, mask);
  drawFormat(c, mask, false);
  drawVersion(c, false);
  return c;
}

/** The smallest code from the version up that holds the data, function patterns drawn and codewords placed, not yet masked. */
export function unmasked(data, level, version) {
  while (version <= 40 && data.length > capacity(version, level)) version++;
  if (version > 40) throw new Error('too much data for a QR code at this level');
  const c = new Code(version, level);
  drawFunctionPatterns(c);
  placeData(c, interleave(dataCodewords(data, version, level), version, level));
  return c;
}

/** How many modules of a version hold codewords, remainder bits included. */
function rawDataModules(version) {
  let n = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const align = Math.floor(version / 7) + 2;
    n -= (25 * align - 10) * align - 55;
    if (version >= 7) n -= 36;
  }
  return n;
}

const dataLen = (version, level) => Math.floor(rawDataModules(version) / 8) - ECC_PER_BLOCK[level][version] * BLOCKS[level][version];
const countBits = version => (version <= 9 ? 8 : 16);

/** How many bytes a version holds at a level in byte mode. */
export function capacity(version, level) {
  return Math.floor((dataLen(version, level) * 8 - 4 - countBits(version)) / 8);
}

/** The byte-mode segment: mode 0100, the count, the bytes, the terminator, zeros to the byte, then 0xEC and 0x11 in turn. */
export function dataCodewords(data, version, level) {
  const bits = [];
  const put = (v, n) => { for (let i = n - 1; i >= 0; i--) bits.push((v >>> i) & 1); };
  put(0b0100, 4);
  put(data.length, countBits(version));
  for (const b of data) put(b, 8);
  const room = dataLen(version, level) * 8;
  put(0, Math.min(4, room - bits.length));
  put(0, (8 - (bits.length % 8)) % 8);
  const out = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let k = 0; k < 8; k++) b = (b << 1) | bits[i + k];
    out.push(b);
  }
  for (let pad = 0xEC; out.length < room / 8; pad ^= 0xEC ^ 0x11) out.push(pad);
  return out;
}

/** Splits the data into blocks, adds each block's Reed–Solomon codewords, and reads the blocks out a codeword at a time. */
function interleave(data, version, level) {
  const n = BLOCKS[level][version], eccLen = ECC_PER_BLOCK[level][version];
  const raw = Math.floor(rawDataModules(version) / 8);
  const short = n - (raw % n), shortLen = Math.floor(raw / n); // short blocks hold one data codeword fewer
  const divisor = rsDivisor(eccLen);
  const dataBlocks = [], eccBlocks = [];
  for (let i = 0, k = 0; i < n; i++) {
    const l = shortLen - eccLen + (i >= short ? 1 : 0);
    const block = data.slice(k, k + l);
    dataBlocks.push(block);
    eccBlocks.push(rsRemainder(block, divisor));
    k += l;
  }
  const out = [];
  for (let i = 0; i <= shortLen - eccLen; i++) for (const b of dataBlocks) if (i < b.length) out.push(b[i]);
  for (let i = 0; i < eccLen; i++) for (const b of eccBlocks) out.push(b[i]);
  return out;
}

/** Multiplies in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1. */
function gfMul(x, y) {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11D);
    z ^= ((y >>> i) & 1) * x;
  }
  return z & 0xFF;
}

/** The generator polynomial of degree n, highest power first, its leading 1 left out. */
function rsDivisor(n) {
  const d = new Array(n).fill(0);
  d[n - 1] = 1;
  let root = 1;
  for (let i = 0; i < n; i++) {
    for (let j = 0; j < n; j++) {
      d[j] = gfMul(d[j], root);
      if (j + 1 < n) d[j] ^= d[j + 1];
    }
    root = gfMul(root, 2);
  }
  return d;
}

/** The remainder of data, times x^len(divisor), divided by the generator. */
function rsRemainder(data, divisor) {
  const r = new Array(divisor.length).fill(0);
  for (const b of data) {
    const f = b ^ r[0];
    r.shift();
    r.push(0);
    for (let i = 0; i < r.length; i++) r[i] ^= gfMul(divisor[i], f);
  }
  return r;
}

/** The timing patterns, the finders with their separators, the alignment patterns, and the format and version information reserved, light. */
function drawFunctionPatterns(c) {
  for (let i = 0; i < c.size; i++) {
    c.setFn(6, i, i % 2 === 0);
    c.setFn(i, 6, i % 2 === 0);
  }
  for (const [ax, ay] of [[3, 3], [c.size - 4, 3], [3, c.size - 4]]) {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const x = ax + dx, y = ay + dy, d = Math.max(Math.abs(dx), Math.abs(dy));
        if (x >= 0 && y >= 0 && x < c.size && y < c.size) c.setFn(x, y, d !== 2 && d !== 4);
      }
    }
  }
  const pos = alignmentPositions(c.version);
  const last = pos.length - 1;
  for (let i = 0; i < pos.length; i++) {
    for (let j = 0; j < pos.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) continue; // the finders are there
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) c.setFn(pos[j] + dx, pos[i] + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
      }
    }
  }
  drawFormat(c, 0, true);
  drawVersion(c, true);
}

/** The rows, and the columns, that alignment patterns centre on. */
function alignmentPositions(version) {
  if (version === 1) return [];
  const n = Math.floor(version / 7) + 2;
  const step = Math.floor((version * 8 + n * 3 + 5) / (n * 4 - 4)) * 2;
  const pos = new Array(n).fill(0);
  pos[0] = 6;
  for (let i = n - 1, p = 17 + 4 * version - 7; i >= 1; i--, p -= step) pos[i] = p;
  return pos;
}

/** Writes the level and the mask, with their BCH code, in both places, and the module that is always dark; or leaves them light. */
function drawFormat(c, mask, reserve) {
  const data = (FORMAT_LEVEL[c.level] << 3) | mask;
  let r = data;
  for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
  const bits = ((data << 10) | r) ^ 0x5412;
  const bit = i => !reserve && ((bits >>> i) & 1) === 1;
  for (let i = 0; i <= 5; i++) c.setFn(8, i, bit(i));
  c.setFn(8, 7, bit(6));
  c.setFn(8, 8, bit(7));
  c.setFn(7, 8, bit(8));
  for (let i = 9; i < 15; i++) c.setFn(14 - i, 8, bit(i));
  for (let i = 0; i < 8; i++) c.setFn(c.size - 1 - i, 8, bit(i));
  for (let i = 8; i < 15; i++) c.setFn(8, c.size - 15 + i, bit(i));
  c.setFn(8, c.size - 8, !reserve);
}

/** Writes the version with its Golay code in both corners, from version 7; or leaves them light. */
function drawVersion(c, reserve) {
  if (c.version < 7) return;
  let r = c.version;
  for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1F25);
  const bits = (c.version << 12) | r;
  for (let i = 0; i < 18; i++) {
    const dark = !reserve && ((bits >>> i) & 1) === 1;
    const a = c.size - 11 + (i % 3), b = Math.floor(i / 3);
    c.setFn(a, b, dark);
    c.setFn(b, a, dark);
  }
}

/** Lays the codewords out in two-module columns from the bottom right, up and down in turn, skipping the function patterns. */
function placeData(c, codewords) {
  let i = 0;
  for (let right = c.size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < c.size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const y = ((right + 1) & 2) === 0 ? c.size - 1 - vert : vert;
        if (!c.fn[y * c.size + x] && i < codewords.length * 8) {
          c.modules[y * c.size + x] = (codewords[i >>> 3] >>> (7 - (i & 7))) & 1;
          i++;
        }
      }
    }
  }
}

/** Flips the data modules where the mask's condition holds. */
export function applyMask(c, mask) {
  for (let y = 0; y < c.size; y++) {
    for (let x = 0; x < c.size; x++) {
      let flip;
      switch (mask) {
        case 0: flip = (x + y) % 2 === 0; break;
        case 1: flip = y % 2 === 0; break;
        case 2: flip = x % 3 === 0; break;
        case 3: flip = (x + y) % 3 === 0; break;
        case 4: flip = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; break;
        case 5: flip = (x * y) % 2 + (x * y) % 3 === 0; break;
        case 6: flip = ((x * y) % 2 + (x * y) % 3) % 2 === 0; break;
        default: flip = ((x + y) % 2 + (x * y) % 3) % 2 === 0;
      }
      if (flip && !c.fn[y * c.size + x]) c.modules[y * c.size + x] ^= 1;
    }
  }
}

const penalty = c => scores(c).reduce((a, b) => a + b, 0);

/** The four rules' scores (ISO/IEC 18004:2015, 7.8.3), read as segno reads them. */
export function scores(c) {
  const s = [0, 0, 0, 0];
  const line = new Array(c.size);
  for (let i = 0; i < c.size; i++) {
    for (const across of [true, false]) {
      for (let j = 0; j < c.size; j++) line[j] = across ? c.dark(j, i) : c.dark(i, j);
      s[0] += runs(line);
      s[2] += finderLike(line);
    }
  }
  let dark = 0;
  for (let y = 0; y < c.size; y++) {
    for (let x = 0; x < c.size; x++) {
      const d = c.dark(x, y);
      if (d) dark++;
      if (x > 0 && y > 0 && d === c.dark(x - 1, y) && d === c.dark(x, y - 1) && d === c.dark(x - 1, y - 1)) s[1] += 3;
    }
  }
  const share = dark / (c.size * c.size);
  s[3] = 10 * Math.floor(Math.abs(share * 100 - 50) / 5);
  return s;
}

function runs(line) {
  let score = 0, run = 1;
  for (let j = 1; j <= line.length; j++) {
    if (j < line.length && line[j] === line[j - 1]) {
      run++;
      continue;
    }
    if (run >= 5) score += run - 2;
    run = 1;
  }
  return score;
}

const FINDER = [true, false, true, true, true, false, true];

function finderLike(line) {
  const light = part => part.every(d => !d);
  const n = line.length;
  let score = 0;
  for (let i = 0; i + 7 <= n; i++) {
    if (FINDER.every((d, k) => line[i + k] === d) && (light(line.slice(Math.max(i - 4, 0), i)) || light(line.slice(i + 7, Math.min(i + 11, n))))) {
      score += 40;
      i += 6;
    }
  }
  return score;
}
