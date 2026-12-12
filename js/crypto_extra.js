// Pure-JS Zero-Dependency Crypto for NFC Tag Specs:
// - AES-128 ECB / CBC & RFC 4493 AES-CMAC (DESFire EV1/EV2/EV3 Auth & NTAG 424 DNA SUN Verify)
// - ECDSA secp128r1 Verification for NXP Originality Signature (0x3C READ_SIG)
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { parseHex, fmtHex, concatBytes, equalBytes } from './constants.js';

// =============================================================================
// 1. PURE-JS AES-128 (FIPS 197) + CBC + RFC 4493 AES-CMAC
// =============================================================================

const AES_SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]);

const AES_INV_SBOX = new Uint8Array(256);
for (let i = 0; i < 256; i++) AES_INV_SBOX[AES_SBOX[i]] = i;

const RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

function xtime(a) { return ((a << 1) ^ ((a & 0x80) ? 0x1B : 0)) & 0xFF; }
function gmul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    a = xtime(a);
    b >>= 1;
  }
  return p;
}

function aesExpandKey128(key) {
  if (key.length !== 16) throw new Error('AES-128 key must be 16 bytes');
  const w = new Uint8Array(176);
  w.set(key);
  for (let i = 16; i < 176; i += 4) {
    let t0 = w[i - 4], t1 = w[i - 3], t2 = w[i - 2], t3 = w[i - 1];
    if (i % 16 === 0) {
      const tmp = AES_SBOX[t0];
      t0 = AES_SBOX[t1] ^ RCON[(i / 16) - 1];
      t1 = AES_SBOX[t2];
      t2 = AES_SBOX[t3];
      t3 = tmp;
    }
    w[i] = w[i - 16] ^ t0;
    w[i + 1] = w[i - 15] ^ t1;
    w[i + 2] = w[i - 14] ^ t2;
    w[i + 3] = w[i - 13] ^ t3;
  }
  return w;
}

export function aes128EncryptBlock(block, key) {
  const rk = aesExpandKey128(key);
  const s = new Uint8Array(block);
  for (let i = 0; i < 16; i++) s[i] ^= rk[i];

  for (let r = 1; r <= 10; r++) {
    for (let i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
    // ShiftRows
    let t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
    // MixColumns (rounds 1..9)
    if (r < 10) {
      for (let c = 0; c < 16; c += 4) {
        const a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
        s[c] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
        s[c + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
        s[c + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
        s[c + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
      }
    }
    const off = r * 16;
    for (let i = 0; i < 16; i++) s[i] ^= rk[off + i];
  }
  return s;
}

export function aes128DecryptBlock(block, key) {
  const rk = aesExpandKey128(key);
  const s = new Uint8Array(block);
  for (let i = 0; i < 16; i++) s[i] ^= rk[160 + i];

  for (let r = 9; r >= 0; r--) {
    // InvShiftRows
    let t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
    for (let i = 0; i < 16; i++) s[i] = AES_INV_SBOX[s[i]];
    const off = r * 16;
    for (let i = 0; i < 16; i++) s[i] ^= rk[off + i];
    if (r > 0) {
      for (let c = 0; c < 16; c += 4) {
        const a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
        s[c] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        s[c + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        s[c + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
        s[c + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
      }
    }
  }
  return s;
}

export function aes128CbcEncrypt(data, key, iv = new Uint8Array(16)) {
  if (data.length % 16 !== 0) throw new Error('AES-CBC input must be a multiple of 16 bytes');
  const out = new Uint8Array(data.length);
  let prev = new Uint8Array(iv);
  for (let i = 0; i < data.length; i += 16) {
    const x = new Uint8Array(16);
    for (let j = 0; j < 16; j++) x[j] = data[i + j] ^ prev[j];
    const enc = aes128EncryptBlock(x, key);
    out.set(enc, i);
    prev = enc;
  }
  return out;
}

export function aes128CbcDecrypt(data, key, iv = new Uint8Array(16)) {
  if (data.length % 16 !== 0) throw new Error('AES-CBC input must be a multiple of 16 bytes');
  const out = new Uint8Array(data.length);
  let prev = new Uint8Array(iv);
  for (let i = 0; i < data.length; i += 16) {
    const blk = data.slice(i, i + 16);
    const dec = aes128DecryptBlock(blk, key);
    for (let j = 0; j < 16; j++) out[i + j] = dec[j] ^ prev[j];
    prev = blk;
  }
  return out;
}

function leftShift128(b) {
  const out = new Uint8Array(16);
  let carry = 0;
  for (let i = 15; i >= 0; i--) {
    out[i] = ((b[i] << 1) | carry) & 0xFF;
    carry = (b[i] & 0x80) ? 1 : 0;
  }
  return out;
}

export function aes128Cmac(key, msg) {
  const L = aes128EncryptBlock(new Uint8Array(16), key);
  const K1 = leftShift128(L);
  if (L[0] & 0x80) K1[15] ^= 0x87;
  const K2 = leftShift128(K1);
  if (K1[0] & 0x80) K2[15] ^= 0x87;

  const n = Math.max(1, Math.ceil(msg.length / 16));
  const complete = msg.length > 0 && msg.length % 16 === 0;
  const last = new Uint8Array(16);
  if (complete) {
    last.set(msg.slice((n - 1) * 16, n * 16));
    for (let i = 0; i < 16; i++) last[i] ^= K1[i];
  } else {
    const rem = msg.slice((n - 1) * 16);
    last.set(rem);
    last[rem.length] = 0x80;
    for (let i = 0; i < 16; i++) last[i] ^= K2[i];
  }

  let X = new Uint8Array(16);
  for (let i = 0; i < n - 1; i++) {
    const Y = new Uint8Array(16);
    for (let j = 0; j < 16; j++) Y[j] = X[j] ^ msg[i * 16 + j];
    X = aes128EncryptBlock(Y, key);
  }
  const Y = new Uint8Array(16);
  for (let j = 0; j < 16; j++) Y[j] = X[j] ^ last[j];
  return aes128EncryptBlock(Y, key);
}

// =============================================================================
// 2. ECDSA secp128r1 VERIFIER FOR NXP ORIGINALITY SIGNATURE (0x3C READ_SIG)
// =============================================================================

const P128 = 0xFFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFFn;
const A128 = 0xFFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFCn;
const N128 = 0xFFFFFFFE0000000075A30D1B9038A115n;
const GX128 = 0x161FF7528B899B2D0C28607CA52C5B86n;
const GY128 = 0xCF5AC8395BAFEB13C02DA292DDED7A83n;

// Published NXP AN11350 / AN12998 Originality Public Keys (secp128r1 32B & secp192r1 48B)
const P192 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFn;
const A192 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFCn;
const N192 = 0xFFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831n;
const GX192 = 0x188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012n;
const GY192 = 0x07192B95FFC8DA78631011ED6B24CDD573F977A11E794811n;

export const NXP_ORIGINALITY_KEYS = [
  {
    name: 'NXP NTAG21x / Ultralight EV1',
    curve: 'secp128r1',
    hex: '04494E1A386D3D3CFE3DC10E5DE68A499B1C202DB5B132393E89ED19FE5BE8BC61',
  },
  {
    name: 'NXP NTAG I2C Plus',
    curve: 'secp128r1',
    hex: '0490933BDCD6E99B4E255E3DA55389A827564E11718E017292FAF23226A96614B8',
  },
];

export const NXP_ORIGINALITY_KEYS_P192 = [
  {
    name: 'NXP NTAG 22x DNA (secp192r1)',
    curve: 'secp192r1',
    hex: '0485D5B9353B4FAA77581BA2AE96630C5876D6E8603308ABE9A81A0B506F52D02D04FEE6F2D365B3DEE7B9FAD9133E2976',
  },
];

function mod(a, m) { const r = a % m; return r >= 0n ? r : r + m; }
function modInv(a, m) {
  let t = 0n, newT = 1n, r = m, newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error('Not invertible');
  return t < 0n ? t + m : t;
}

function ecAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2) {
    if (mod(y1 + y2, P128) === 0n) return null;
    const lam = mod((3n * x1 * x1 + A128) * modInv(2n * y1, P128), P128);
    const x3 = mod(lam * lam - 2n * x1, P128);
    const y3 = mod(lam * (x1 - x3) - y1, P128);
    return [x3, y3];
  }
  const lam = mod((y2 - y1) * modInv(x2 - x1, P128), P128);
  const x3 = mod(lam * lam - x1 - x2, P128);
  const y3 = mod(lam * (x1 - x3) - y1, P128);
  return [x3, y3];
}

function ecMul(k, pt) {
  let res = null;
  let addend = pt;
  let n = mod(k, N128);
  while (n > 0n) {
    if (n & 1n) res = ecAdd(res, addend);
    addend = ecAdd(addend, addend);
    n >>= 1n;
  }
  return res;
}

function bytesToBigInt(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

/**
 * Verify a 32-byte NXP originality signature (r || s) over the tag's 7-byte UID on secp128r1.
 * Note: NXP signs the raw UID directly as the integer z (no SHA hash) per NXP AN11350.
 */
export function verifyEcdsaSecp128r1(msgBytes, sigBytes, pubKeyBytes) {
  if (sigBytes.length !== 32 || pubKeyBytes.length !== 33 || pubKeyBytes[0] !== 0x04) return false;
  const r = bytesToBigInt(sigBytes.slice(0, 16));
  const s = bytesToBigInt(sigBytes.slice(16, 32));
  if (r <= 0n || r >= N128 || s <= 0n || s >= N128) return false;
  const qx = bytesToBigInt(pubKeyBytes.slice(1, 17));
  const qy = bytesToBigInt(pubKeyBytes.slice(17, 33));
  const z = bytesToBigInt(msgBytes);
  const w = modInv(s, N128);
  const u1 = mod(z * w, N128);
  const u2 = mod(r * w, N128);
  const pt = ecAdd(ecMul(u1, [GX128, GY128]), ecMul(u2, [qx, qy]));
  if (!pt) return false;
  return mod(pt[0], N128) === r;
}

function ecAddCurve(p1, p2, P, A) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2) {
    if (mod(y1 + y2, P) === 0n) return null;
    const lam = mod((3n * x1 * x1 + A) * modInv(mod(2n * y1, P), P), P);
    const x3 = mod(lam * lam - 2n * x1, P);
    const y3 = mod(lam * (x1 - x3) - y1, P);
    return [x3, y3];
  }
  const lam = mod((y2 - y1) * modInv(mod(x2 - x1, P), P), P);
  const x3 = mod(lam * lam - x1 - x2, P);
  const y3 = mod(lam * (x1 - x3) - y1, P);
  return [x3, y3];
}

function ecMulCurve(k, pt, P, A, N) {
  let res = null;
  let addend = pt;
  let n = mod(k, N);
  while (n > 0n) {
    if (n & 1n) res = ecAddCurve(res, addend, P, A);
    addend = ecAddCurve(addend, addend, P, A);
    n >>= 1n;
  }
  return res;
}

/**
 * Verify a 48-byte NXP originality signature (r: 24B || s: 24B) over the tag's 7-byte UID on secp192r1 (NTAG 22x DNA).
 */
export function verifyEcdsaSecp192r1(msgBytes, sigBytes, pubKeyBytes) {
  if (sigBytes.length !== 48 || pubKeyBytes.length !== 49 || pubKeyBytes[0] !== 0x04) return false;
  const r = bytesToBigInt(sigBytes.slice(0, 24));
  const s = bytesToBigInt(sigBytes.slice(24, 48));
  if (r <= 0n || r >= N192 || s <= 0n || s >= N192) return false;
  const qx = bytesToBigInt(pubKeyBytes.slice(1, 25));
  const qy = bytesToBigInt(pubKeyBytes.slice(25, 49));
  const z = bytesToBigInt(msgBytes);
  const w = modInv(s, N192);
  const u1 = mod(z * w, N192);
  const u2 = mod(r * w, N192);
  const pt = ecAddCurve(
    ecMulCurve(u1, [GX192, GY192], P192, A192, N192),
    ecMulCurve(u2, [qx, qy], P192, A192, N192),
    P192,
    A192,
  );
  if (!pt) return false;
  return mod(pt[0], N192) === r;
}

export function verifyNxpOriginalitySignature(uidBytes, sigBytes) {
  if (!uidBytes || !sigBytes) {
    return { verified: false, keyName: null, curve: null };
  }
  if (sigBytes.length === 32) {
    for (const k of NXP_ORIGINALITY_KEYS) {
      if (verifyEcdsaSecp128r1(uidBytes, sigBytes, parseHex(k.hex))) {
        return { verified: true, keyName: k.name, curve: 'secp128r1' };
      }
    }
    return { verified: false, keyName: null, curve: 'secp128r1' };
  }
  if (sigBytes.length === 48) {
    for (const k of NXP_ORIGINALITY_KEYS_P192) {
      if (verifyEcdsaSecp192r1(uidBytes, sigBytes, parseHex(k.hex))) {
        return { verified: true, keyName: k.name, curve: 'secp192r1' };
      }
    }
    return { verified: false, keyName: null, curve: 'secp192r1' };
  }
  return { verified: false, keyName: null, curve: null };
}

// ============================================================================
// Pure-JS FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 (Synchronous, 100% Offline)
// ============================================================================

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Bytes(input) {
  const msg = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input || 0);
  const bitLen = msg.length * 8;
  const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(msg);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => odv.setUint32(i * 4, v, false));
  return out;
}

export function sha256Hex(input) {
  return Array.from(sha256Bytes(input), (b) => b.toString(16).padStart(2, '0')).join('');
}

// ============================================================================
// Pure-JS FIPS 180-4 SHA-1 (Required for ICAO Doc 9303 Part 11 BAC KDF)
// ============================================================================

export function sha1Bytes(input) {
  const msg = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input || 0);
  const bitLen = msg.length * 8;
  const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(msg);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);
  const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const temp = (rotl(a, 5) + f + e + k + w[i]) >>> 0;
      e = d; d = c; c = rotl(b, 30); b = a; a = temp;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((v, i) => odv.setUint32(i * 4, v, false));
  return out;
}

export function sha1Hex(input) {
  return Array.from(sha1Bytes(input), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hmacSha256(keyInput, msgInput) {
  let k = typeof keyInput === 'string' ? new TextEncoder().encode(keyInput) : new Uint8Array(keyInput || 0);
  const m = typeof msgInput === 'string' ? new TextEncoder().encode(msgInput) : new Uint8Array(msgInput || 0);
  if (k.length > 64) k = sha256Bytes(k);
  const oPad = new Uint8Array(64).fill(0x5c);
  const iPad = new Uint8Array(64).fill(0x36);
  for (let i = 0; i < k.length; i++) { oPad[i] ^= k[i]; iPad[i] ^= k[i]; }
  return sha256Bytes(concatBytes(oPad, sha256Bytes(concatBytes(iPad, m))));
}

// ============================================================================
// NXP AN10922 Section 2.2.1: AES-128 CMAC Key Diversification (32-Byte Padded)
// ============================================================================

export function deriveAn10922Aes128Key(masterKeyBytes, divInputBytes) {
  const mk = new Uint8Array(masterKeyBytes);
  if (mk.length !== 16) throw new Error('AN10922 AES-128 master key must be 16 bytes (32 hex chars)');
  const div = new Uint8Array(divInputBytes || 0);
  if (div.length < 1 || div.length > 31) throw new Error('AN10922 diversification input must be 1-31 bytes');

  // M = 0x01 || divInput (2-32 bytes); always padded to 32 bytes per AN10922 Table 3
  const m = new Uint8Array(32);
  m[0] = 0x01;
  m.set(div, 1);
  const complete = (1 + div.length) === 32;
  if (!complete) m[1 + div.length] = 0x80;

  // Derive CMAC subkeys K1, K2 from L = AES(mk, 0^16)
  const shift1 = (blk) => {
    const out = new Uint8Array(16);
    let carry = 0;
    for (let i = 15; i >= 0; i--) {
      out[i] = ((blk[i] << 1) | carry) & 0xFF;
      carry = (blk[i] & 0x80) ? 1 : 0;
    }
    if (blk[0] & 0x80) out[15] ^= 0x87;
    return out;
  };
  const L = aes128EncryptBlock(new Uint8Array(16), mk);
  const k1 = shift1(L);
  const k2 = shift1(k1);
  const sub = complete ? k1 : k2;

  const b1 = m.slice(0, 16);
  const b2 = m.slice(16, 32);
  for (let i = 0; i < 16; i++) b2[i] ^= sub[i];

  const c1 = aes128EncryptBlock(b1, mk);
  for (let i = 0; i < 16; i++) b2[i] ^= c1[i];
  return aes128EncryptBlock(b2, mk);
}

/**
 * Derive a 6-byte MIFARE Classic key offline using AN10922 AES-128 CMAC or HMAC-SHA256.
 */
export function deriveDiversifiedMifareKey({ method = 'an10922', masterKeyHex, uidHex, aidHex = '', systemIdHex = '', sector = 0 } = {}) {
  const uid = parseHex(uidHex);
  if (!uid.length) throw new Error('UID hex is required for key diversification');
  const aid = parseHex(aidHex);
  const sysId = parseHex(systemIdHex);

  if (method === 'an10922') {
    const mk = parseHex(masterKeyHex);
    const divInput = concatBytes(uid, aid, sysId);
    const key16 = deriveAn10922Aes128Key(mk, divInput);
    return {
      method: 'AN10922 AES-128 CMAC',
      divInputHex: fmtHex(divInput),
      key16Hex: fmtHex(key16).replace(/\s+/g, ''),
      mifare6Hex: fmtHex(key16.slice(0, 6)).replace(/\s+/g, ''),
    };
  }

  // HMAC-SHA256(masterKey, UID || SectorByte || AID || SystemID)
  const mk = parseHex(masterKeyHex);
  if (!mk.length) throw new Error('Master key hex is required');
  const divInput = concatBytes(uid, new Uint8Array([sector & 0xFF]), aid, sysId);
  const digest = hmacSha256(mk, divInput);
  return {
    method: 'HMAC-SHA256 (UID || Sector)',
    divInputHex: fmtHex(divInput),
    key16Hex: fmtHex(digest.slice(0, 16)).replace(/\s+/g, ''),
    mifare6Hex: fmtHex(digest.slice(0, 6)).replace(/\s+/g, ''),
  };
}

export { fmtHex, concatBytes, equalBytes };
