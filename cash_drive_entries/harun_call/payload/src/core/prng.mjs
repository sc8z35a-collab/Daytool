// SPDX-License-Identifier: GPL-3.0-or-later
// Headless deterministic PRNG (xoshiro128**), FNV-1a 32-bit checksum, and CRC32.

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

export function crc32Bytes(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function fnv1a32(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i) & 0xff;
    h = Math.imul(h, 0x01000193) >>> 0;
    if (str.charCodeAt(i) > 0xff) {
      h ^= (str.charCodeAt(i) >>> 8) & 0xff;
      h = Math.imul(h, 0x01000193) >>> 0;
    }
  }
  return h >>> 0;
}

function rotl(x, k) {
  return ((x << k) | (x >>> (32 - k))) >>> 0;
}

function splitmix32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x9e3779b9) >>> 0;
    let t = a ^ (a >>> 16);
    t = Math.imul(t, 0x21f0aaad) >>> 0;
    t = t ^ (t >>> 15);
    t = Math.imul(t, 0x735a2d97) >>> 0;
    return (t ^ (t >>> 15)) >>> 0;
  };
}

/** Deterministic 128-bit xoshiro128** PRNG seeded from Cash Drive's 128-bit session seedHex. */
export class Xoshiro128StarStar {
  constructor(seedHex = "486172756e43616c6c32303236563031") {
    this.state = new Uint32Array(4);
    this.reseedHex(seedHex);
  }

  reseedHex(seedHex) {
    const clean = String(seedHex || "").replace(/[^0-9a-fA-F]/g, "").padEnd(32, "0");
    let anyNonZero = false;
    for (let i = 0; i < 4; i++) {
      const word = parseInt(clean.slice(i * 8, i * 8 + 8), 16) >>> 0;
      this.state[i] = word;
      if (word !== 0) anyNonZero = true;
    }
    if (!anyNonZero) {
      const sm = splitmix32(0x1a2b3c4d);
      for (let i = 0; i < 4; i++) this.state[i] = sm();
    }
  }

  nextU32() {
    const s = this.state;
    const result = Math.imul(rotl(Math.imul(s[1], 5) >>> 0, 7), 9) >>> 0;
    const t = (s[1] << 9) >>> 0;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotl(s[3], 11);
    return result >>> 0;
  }

  nextFloat() {
    return this.nextU32() / 4294967296;
  }

  nextRange(min, max) {
    return min + this.nextFloat() * (max - min);
  }

  pick(list) {
    if (!list || list.length === 0) return null;
    return list[this.nextU32() % list.length];
  }
}
