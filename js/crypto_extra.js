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

// Published NXP AN11350 Originality Public Keys (secp128r1 uncompressed 04 || X || Y)
export const NXP_ORIGINALITY_KEYS = [
  {
    name: 'NXP NTAG21x / Ultralight EV1',
    hex: '04494E1A386D3D3CFE3DC10E5DE68A499B1C202DB5B132393E89ED19FE5BE8BC61',
  },
  {
    name: 'NXP NTAG I2C Plus',
    hex: '0490933BDCD6E99B4E255E3DA55389A827564E11718E017292FAF23226A96614B8',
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

export function verifyNxpOriginalitySignature(uidBytes, sigBytes) {
  if (!uidBytes || !sigBytes || sigBytes.length !== 32) {
    return { verified: false, keyName: null };
  }
  for (const k of NXP_ORIGINALITY_KEYS) {
    if (verifyEcdsaSecp128r1(uidBytes, sigBytes, parseHex(k.hex))) {
      return { verified: true, keyName: k.name };
    }
  }
  return { verified: false, keyName: null };
}

export { fmtHex, concatBytes, equalBytes };
