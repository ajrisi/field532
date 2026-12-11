// =============================================================================
// Field532 Nintendo Amiibo Cryptography, Verification & Tag Re-Keying Engine
// 100% Pure-JS, Zero External Dependencies, Air-Gapped (No Embedded Keys)
// Supports NTAG215 Amiibo (532B / 540B / 572B) & Field532 Tag Objects
// Field532 | MIT License
// =============================================================================

import { fmtHex, fmtHexCompact, parseHex, concatBytes, equalBytes } from './constants.js';
import { aes128EncryptBlock, sha256Hex, hmacSha256 } from './crypto_extra.js';

// Standard NTAG215 Amiibo sizes & offsets
export const AMIIBO_TAG_SIZE = 540;          // 135 pages * 4 bytes
export const AMIIBO_TAG_SIZE_SHORT = 532;    // 133 pages (missing PWD/PACK)
export const AMIIBO_TAG_SIZE_EXTENDED = 572; // 540B + 32B NXP signature / padding
export const AMIIBO_KEY_BLOCK_SIZE = 80;     // unfixed-info.bin or locked-secret.bin
export const AMIIBO_KEY_RETAIL_SIZE = 160;   // key_retail.bin (unfixed + locked)

// Well-known Nintendo 3DS / Wii U / Switch Amiibo App IDs (4-byte big-endian)
export const AMIIBO_APP_NAMES = {
  '0014F000': 'Animal Crossing: Happy Home Designer',
  '00152600': 'Mario & Luigi: Paper Jam',
  '00188B00': 'Mario Sports Superstars',
  '10110E00': 'Super Smash Bros. for Wii U',
  '10144F00': 'Super Smash Bros. for 3DS',
  '1019C800': 'Splatoon',
  '101C9300': 'The Legend of Zelda: Twilight Princess HD',
  '101C9400': 'The Legend of Zelda: Breath of the Wild',
  '34F80200': 'Super Smash Bros. Ultimate',
  '35180100': 'Splatoon 2',
  '38640000': 'Splatoon 3',
  '38800000': 'The Legend of Zelda: Tears of the Kingdom',
  '00150200': 'Chibi-Robo! Zip Lash',
  '0016C100': 'Mini Mario & Friends: amiibo Challenge',
};

const AMIIBO_ENCRYPTED_OFFSET = 0x02C;
const AMIIBO_ENCRYPTED_LENGTH = 0x188;       // 0x02C..0x1B3 (392 bytes)
const AMIIBO_DATA_HMAC_OFFSET = 0x008;       // 0x008..0x027 (32 bytes)
const AMIIBO_TAG_HMAC_OFFSET = 0x1B4;        // 0x1B4..0x1D3 (32 bytes)
const AMIIBO_DATA_HMAC_MSG_START = 0x029;    // 0x029..0x207 (479 bytes)
const AMIIBO_DATA_HMAC_MSG_END = 0x208;
const AMIIBO_TAG_HMAC_MSG_START = 0x1D4;     // 0x1D4..0x207 (52 bytes)
const AMIIBO_TAG_HMAC_MSG_END = 0x208;

const DEFAULT_LOCK_STATIC = new Uint8Array([0x0F, 0xE0]);
const DEFAULT_CC = new Uint8Array([0xF1, 0x10, 0xFF, 0xEE]);
const DEFAULT_DYNAMIC_LOCK = new Uint8Array([0x01, 0x00, 0x0F, 0xBD]);
const DEFAULT_CFG0 = new Uint8Array([0x00, 0x00, 0x00, 0x04]);
const DEFAULT_CFG1 = new Uint8Array([0x5F, 0x00, 0x00, 0x00]);
const DEFAULT_PACK = new Uint8Array([0x80, 0x80, 0x00, 0x00]);

// =============================================================================
// 1. BYTE / INPUT HELPERS & AES-128-CTR (Built on Field532 aes128EncryptBlock)
// =============================================================================

function toBytes(input, label = 'input') {
  if (input instanceof Uint8Array) return input;
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (typeof input === 'string') return parseHex(input);
  if (Array.isArray(input)) return Uint8Array.from(input);
  throw new TypeError(`Unsupported ${label} type; expected Uint8Array, ArrayBuffer, or hex string`);
}

function decodeAsciiTrimmed(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0) break;
    if (b >= 0x20 && b <= 0x7E) out += String.fromCharCode(b);
  }
  return out.trim();
}

function isAllZero(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

function incrementCounter128(counter) {
  for (let i = 15; i >= 0; i--) {
    counter[i] = (counter[i] + 1) & 0xFF;
    if (counter[i] !== 0) break;
  }
}

/**
 * Pure-JS AES-128-CTR encryption/decryption (symmetric operation).
 * Uses big-endian 128-bit counter increment matching OpenSSL / amiitool.
 */
export function aes128CtrCrypt(data, key, iv) {
  const input = toBytes(data, 'data');
  const k = toBytes(key, 'key');
  const counter = new Uint8Array(toBytes(iv, 'iv'));
  if (k.length !== 16) throw new Error(`AES-128-CTR key must be 16 bytes (got ${k.length})`);
  if (counter.length !== 16) throw new Error(`AES-128-CTR IV must be 16 bytes (got ${counter.length})`);

  const out = new Uint8Array(input.length);
  for (let off = 0; off < input.length; off += 16) {
    const keystream = aes128EncryptBlock(counter, k);
    const chunkLen = Math.min(16, input.length - off);
    for (let i = 0; i < chunkLen; i++) {
      out[off + i] = input[off + i] ^ keystream[i];
    }
    incrementCounter128(counter);
  }
  return out;
}

// =============================================================================
// 2. UID, BCC, NTAG215 PASSWORD & FIELD532 TAG NORMALIZATION
// =============================================================================

/**
 * Compute ISO 14443A Cascade Tag BCC0 and BCC1 for a 7-byte UID.
 */
export function computeBcc(uid7) {
  const u = toBytes(uid7, 'uid7');
  if (u.length !== 7) throw new Error(`Expected 7-byte UID (got ${u.length})`);
  const bcc0 = (0x88 ^ u[0] ^ u[1] ^ u[2]) & 0xFF;
  const bcc1 = (u[3] ^ u[4] ^ u[5] ^ u[6]) & 0xFF;
  return { bcc0, bcc1 };
}

/**
 * Validate UID BCC0/BCC1 in an NTAG215 header (pages 0..2).
 */
export function validateNtag215Header(tagBytes) {
  const raw = toBytes(tagBytes, 'tagBytes');
  if (raw.length < 16) {
    return { valid: false, reason: 'Buffer shorter than 16-byte NTAG header' };
  }
  const uid7 = new Uint8Array([
    raw[0], raw[1], raw[2],
    raw[4], raw[5], raw[6], raw[7],
  ]);
  const { bcc0, bcc1 } = computeBcc(uid7);
  const bcc0Ok = raw[3] === bcc0;
  const bcc1Ok = raw[8] === bcc1;
  const isNxp = raw[0] === 0x04;
  const ccHex = fmtHexCompact(raw.subarray(12, 16));
  return {
    valid: bcc0Ok && bcc1Ok,
    uid7,
    uidHex: fmtHex(uid7),
    uidCompact: fmtHexCompact(uid7),
    isNxpManufacturer: isNxp,
    bcc0Ok,
    bcc1Ok,
    expectedBcc0: bcc0,
    actualBcc0: raw[3],
    expectedBcc1: bcc1,
    actualBcc1: raw[8],
    internalByte: raw[9],
    staticLockHex: fmtHexCompact(raw.subarray(10, 12)),
    ccHex,
    hasAmiiboCc: ccHex === 'F110FFEE',
  };
}

/**
 * Derive the standard Nintendo Amiibo NTAG215 4-byte PWD and 4-byte PACK page
 * from a 7-byte UID.
 */
export function deriveNtag215Password(uid7) {
  const u = toBytes(uid7, 'uid7');
  if (u.length !== 7) throw new Error(`Expected 7-byte UID (got ${u.length})`);
  const pwd = new Uint8Array([
    (0xAA ^ u[1] ^ u[3]) & 0xFF,
    (0x55 ^ u[2] ^ u[4]) & 0xFF,
    (0xAA ^ u[3] ^ u[5]) & 0xFF,
    (0x55 ^ u[4] ^ u[6]) & 0xFF,
  ]);
  const pack = new Uint8Array(DEFAULT_PACK);
  return {
    pwd,
    pwdHex: fmtHex(pwd),
    pwdCompact: fmtHexCompact(pwd),
    pack,
    packHex: fmtHex(pack),
    packCompact: fmtHexCompact(pack),
  };
}

/**
 * Extract a normalized 540-byte NTAG215 buffer (plus optional 32-byte trailing
 * signature/padding) from either raw bytes or a Field532 tag object (`tag.pages`).
 */
export function normalizeAmiiboInput(input) {
  let raw;
  let sourceMeta = null;

  if (input && typeof input === 'object' && !(input instanceof Uint8Array) && !(input instanceof ArrayBuffer) && !ArrayBuffer.isView(input) && !Array.isArray(input)) {
    const tagObj = input.tag_data && Array.isArray(input.tag_data.pages) ? input.tag_data : input;
    if (!Array.isArray(tagObj.pages) || tagObj.pages.length === 0) {
      throw new Error('Field532 tag object does not contain a pages array');
    }
    if (tagObj.chip === 'NTAG I2C Plus 2K' || tagObj.pages.length >= 512) {
      throw new Error('NTAG I2C Plus 2K (v3) Amiibo tags are not supported by NTAG215 retail crypto');
    }
    const maxPage = tagObj.pages.reduce((m, p) => Math.max(m, Number(p.page) || 0), 0);
    const totalPages = Math.max(135, maxPage + 1);
    raw = new Uint8Array(totalPages * 4);
    for (const p of tagObj.pages) {
      const idx = Number(p.page);
      if (!Number.isInteger(idx) || idx < 0) continue;
      const pb = p.bytes ? toBytes(p.bytes, `page ${idx}`) : parseHex(p.hex || '');
      if (pb.length >= 4) raw.set(pb.subarray(0, 4), idx * 4);
    }
    sourceMeta = {
      chip: tagObj.chip || 'NTAG215',
      header_layout: tagObj.header_layout || null,
      signatureHex: tagObj.signature || null,
    };
  } else {
    raw = toBytes(input, 'amiibo dump');
  }

  if (raw.length >= 2048) {
    throw new Error(`Input is ${raw.length} bytes (NTAG I2C Plus 2K / non-NTAG215); NTAG215 Amiibo crypto expects 532, 540, or 572 bytes`);
  }
  if (raw.length < AMIIBO_TAG_SIZE_SHORT) {
    throw new Error(`Amiibo dump too short (${raw.length} bytes; minimum 532 bytes)`);
  }

  const tag540 = new Uint8Array(AMIIBO_TAG_SIZE);
  tag540.set(raw.subarray(0, Math.min(raw.length, AMIIBO_TAG_SIZE)), 0);

  // If 532-byte dump (pages 0..132), populate derived PWD and PACK at pages 133..134
  if (raw.length === AMIIBO_TAG_SIZE_SHORT) {
    const uid7 = new Uint8Array([
      tag540[0], tag540[1], tag540[2],
      tag540[4], tag540[5], tag540[6], tag540[7],
    ]);
    const { pwd, pack } = deriveNtag215Password(uid7);
    tag540.set(pwd, 0x214);
    tag540.set(pack, 0x218);
  }

  const trailing = raw.length > AMIIBO_TAG_SIZE ? raw.slice(AMIIBO_TAG_SIZE) : null;
  const formatByte = tag540[0x5B]; // Page 22 byte 3

  if (formatByte === 0x03) {
    throw new Error('Amiibo v3 (Format 0x03 / NTAG I2C Plus 2K) is not supported by NTAG215 retail crypto');
  }

  return {
    tag540,
    trailing,
    originalLength: raw.length,
    formatByte,
    sourceMeta,
  };
}

// =============================================================================
// 3. RETAIL KEY PARSING & VALIDATION (User-Supplied, Never Embedded)
// =============================================================================

function parseMasterKeyBlock(block80, expectedRole) {
  const b = toBytes(block80, `${expectedRole} key`);
  if (b.length !== AMIIBO_KEY_BLOCK_SIZE) {
    throw new Error(`${expectedRole} key must be exactly ${AMIIBO_KEY_BLOCK_SIZE} bytes (got ${b.length})`);
  }
  const hmacKey = b.slice(0x00, 0x10);
  const typeString = b.slice(0x10, 0x1E);
  const rfu = b[0x1E];
  const magicBytesSize = b[0x1F];
  const magicBytes = b.slice(0x20, 0x30);
  const xorPad = b.slice(0x30, 0x50);

  if (magicBytesSize < 1 || magicBytesSize > 16) {
    throw new Error(`Invalid ${expectedRole} key: magicBytesSize=${magicBytesSize} (expected 1..16)`);
  }
  if (isAllZero(hmacKey) || isAllZero(xorPad)) {
    throw new Error(`Invalid ${expectedRole} key: hmacKey or xorPad is all zeros`);
  }

  const typeLabel = decodeAsciiTrimmed(typeString);
  return {
    role: expectedRole,
    raw: b.slice(),
    hmacKey,
    typeString,
    typeLabel,
    rfu,
    magicBytesSize,
    magicBytes,
    xorPad,
    sha256: sha256Hex(b),
  };
}

/**
 * Load user-supplied Amiibo retail keys from either:
 *   - a single 160-byte `key_retail.bin` (`unfixed-info` + `locked-secret`), OR
 *   - two 80-byte buffers (`unfixedInfo`, `lockedSecret`).
 * Automatically detects swapped order if `locked-secret` precedes `unfixed-info`.
 */
export function loadAmiiboKeys(keyInput, secondKeyInput = null) {
  let unfixedRaw;
  let lockedRaw;
  let swapped = false;

  if (secondKeyInput !== null && secondKeyInput !== undefined) {
    unfixedRaw = toBytes(keyInput, 'unfixed-info.bin');
    lockedRaw = toBytes(secondKeyInput, 'locked-secret.bin');
  } else if (keyInput && typeof keyInput === 'object' && !(keyInput instanceof Uint8Array) && !(keyInput instanceof ArrayBuffer) && !ArrayBuffer.isView(keyInput) && !Array.isArray(keyInput)) {
    if (keyInput.data && keyInput.tag && keyInput.data.hmacKey && keyInput.tag.hmacKey) {
      return keyInput; // Already parsed keyset
    }
    if (keyInput.keyRetail) {
      return loadAmiiboKeys(keyInput.keyRetail);
    }
    if (keyInput.unfixedInfo && keyInput.lockedSecret) {
      unfixedRaw = toBytes(keyInput.unfixedInfo, 'unfixedInfo');
      lockedRaw = toBytes(keyInput.lockedSecret, 'lockedSecret');
    } else {
      throw new Error('Expected 160B key_retail.bin or { unfixedInfo, lockedSecret }');
    }
  } else {
    const combined = toBytes(keyInput, 'key_retail.bin');
    if (combined.length !== AMIIBO_KEY_RETAIL_SIZE) {
      throw new Error(`Combined key_retail.bin must be ${AMIIBO_KEY_RETAIL_SIZE} bytes (got ${combined.length})`);
    }
    unfixedRaw = combined.slice(0, AMIIBO_KEY_BLOCK_SIZE);
    lockedRaw = combined.slice(AMIIBO_KEY_BLOCK_SIZE, AMIIBO_KEY_RETAIL_SIZE);
  }

  let data = parseMasterKeyBlock(unfixedRaw, 'data (unfixed-info)');
  let tag = parseMasterKeyBlock(lockedRaw, 'tag (locked-secret)');

  // Auto-correct if caller supplied locked-secret first and unfixed-info second
  if (data.typeLabel.toLowerCase().includes('locked') && tag.typeLabel.toLowerCase().includes('unfixed')) {
    data = parseMasterKeyBlock(lockedRaw, 'data (unfixed-info)');
    tag = parseMasterKeyBlock(unfixedRaw, 'tag (locked-secret)');
    swapped = true;
  }

  const combined160 = concatBytes(data.raw, tag.raw);
  const warnings = [];
  if (swapped) warnings.push('Input key halves were in locked-then-unfixed order and were normalized');
  if (!data.typeLabel.toLowerCase().includes('unfixed')) {
    warnings.push(`Unexpected data key typeString "${data.typeLabel}" (standard retail is "unfixed infos")`);
  }
  if (!tag.typeLabel.toLowerCase().includes('locked')) {
    warnings.push(`Unexpected tag key typeString "${tag.typeLabel}" (standard retail is "locked secret")`);
  }

  return {
    data,
    tag,
    swapped,
    warnings,
    fingerprintSha256: sha256Hex(combined160),
    unfixedSha256: data.sha256,
    lockedSha256: tag.sha256,
  };
}

// =============================================================================
// 4. NTAG215 <-> INTERNAL LAYOUT CONVERSION (amiitool-compatible 540B mapping)
// =============================================================================

/**
 * Convert a 540-byte NTAG215 dump into the 540-byte internal Amiibo layout
 * used for AES-128-CTR encryption and HMAC-SHA256 verification.
 */
export function ntagToInternal(tagBytes) {
  const tag = toBytes(tagBytes, 'tagBytes');
  if (tag.length < AMIIBO_TAG_SIZE) {
    throw new Error(`ntagToInternal requires at least ${AMIIBO_TAG_SIZE} bytes (got ${tag.length})`);
  }
  const intl = new Uint8Array(AMIIBO_TAG_SIZE);
  intl.set(tag.subarray(0x008, 0x010), 0x000); // 8B: BCC1, internal, static lock, CC
  intl.set(tag.subarray(0x080, 0x0A0), 0x008); // 32B: Data HMAC
  intl.set(tag.subarray(0x010, 0x034), 0x028); // 36B: 0xA5, writeCtr, unk + first encrypted block
  intl.set(tag.subarray(0x0A0, 0x208), 0x04C); // 360B: main encrypted payload (Mii + AppData)
  intl.set(tag.subarray(0x034, 0x054), 0x1B4); // 32B: Tag HMAC
  intl.set(tag.subarray(0x000, 0x008), 0x1D4); // 8B: UID0..2, BCC0, UID3..6
  intl.set(tag.subarray(0x054, 0x080), 0x1DC); // 44B: Amiibo ID (8B) + Page 23 (4B) + Keygen Salt (32B)
  intl.set(tag.subarray(0x208, 0x21C), 0x208); // 20B: Dynamic lock, CFG0, CFG1, PWD, PACK
  return intl;
}

/**
 * Convert a 540-byte internal Amiibo layout back into the 540-byte NTAG215 dump.
 */
export function internalToNtag(internalBytes) {
  const intl = toBytes(internalBytes, 'internalBytes');
  if (intl.length < AMIIBO_TAG_SIZE) {
    throw new Error(`internalToNtag requires at least ${AMIIBO_TAG_SIZE} bytes (got ${intl.length})`);
  }
  const tag = new Uint8Array(AMIIBO_TAG_SIZE);
  tag.set(intl.subarray(0x1D4, 0x1DC), 0x000); // 8B: UID0..2, BCC0, UID3..6
  tag.set(intl.subarray(0x000, 0x008), 0x008); // 8B: BCC1, internal, static lock, CC
  tag.set(intl.subarray(0x028, 0x04C), 0x010); // 36B: 0xA5, writeCtr, unk + first encrypted block
  tag.set(intl.subarray(0x1B4, 0x1D4), 0x034); // 32B: Tag HMAC
  tag.set(intl.subarray(0x1DC, 0x208), 0x054); // 44B: Amiibo ID + Page 23 + Keygen Salt
  tag.set(intl.subarray(0x008, 0x028), 0x080); // 32B: Data HMAC
  tag.set(intl.subarray(0x04C, 0x1B4), 0x0A0); // 360B: main encrypted payload
  tag.set(intl.subarray(0x208, 0x21C), 0x208); // 20B: Dynamic lock, CFG0, CFG1, PWD, PACK
  return tag;
}

// =============================================================================
// 5. AMIIBO KEY DERIVATION (nfc3d_keygen + HMAC-SHA256 DRBG)
// =============================================================================

/**
 * Extract the 64-byte base seed from an internal Amiibo buffer.
 */
export function extractBaseSeed(internalBytes) {
  const intl = toBytes(internalBytes, 'internalBytes');
  if (intl.length < AMIIBO_TAG_SIZE) {
    throw new Error(`extractBaseSeed requires ${AMIIBO_TAG_SIZE} bytes`);
  }
  const seed = new Uint8Array(64);
  seed.set(intl.subarray(0x029, 0x02B), 0x00); // 2B write counter
  // 0x02..0x0F remain zero
  seed.set(intl.subarray(0x1D4, 0x1DC), 0x10); // 8B UID+BCC0 (copy 1)
  seed.set(intl.subarray(0x1D4, 0x1DC), 0x18); // 8B UID+BCC0 (copy 2)
  seed.set(intl.subarray(0x1E8, 0x208), 0x20); // 32B keygen salt (NTAG pages 24..31)
  return seed;
}

/**
 * Prepare the 78-byte DRBG seed from a master key block and 64-byte base seed.
 */
export function prepareDrbgSeed(masterKey, baseSeed) {
  const prepared = new Uint8Array(78);
  let pos = 0;

  // 1. 14-byte typeString
  prepared.set(masterKey.typeString, pos);
  pos += 14;

  // 2. Leading bytes from baseSeed (16 - magicBytesSize)
  const leadingLen = 16 - masterKey.magicBytesSize;
  if (leadingLen > 0) {
    prepared.set(baseSeed.subarray(0, leadingLen), pos);
    pos += leadingLen;
  }

  // 3. magicBytes (magicBytesSize bytes)
  prepared.set(masterKey.magicBytes.subarray(0, masterKey.magicBytesSize), pos);
  pos += masterKey.magicBytesSize;

  // 4. Repeated UID block (16 bytes)
  prepared.set(baseSeed.subarray(0x10, 0x20), pos);
  pos += 16;

  // 5. Keygen salt XORed with 32-byte xorPad
  for (let i = 0; i < 32; i++) {
    prepared[pos + i] = baseSeed[0x20 + i] ^ masterKey.xorPad[i];
  }

  return prepared;
}

/**
 * Derive per-tag AES-128 key (16B), AES-CTR IV (16B), and HMAC-SHA256 key (16B)
 * using the Amiibo HMAC-SHA256 DRBG.
 */
export function deriveAmiiboSubkeys(masterKey, baseSeed) {
  const preparedSeed = prepareDrbgSeed(masterKey, baseSeed);

  const input0 = new Uint8Array(2 + preparedSeed.length);
  input0[0] = 0x00;
  input0[1] = 0x00;
  input0.set(preparedSeed, 2);

  const input1 = new Uint8Array(2 + preparedSeed.length);
  input1[0] = 0x00;
  input1[1] = 0x01;
  input1.set(preparedSeed, 2);

  const block0 = hmacSha256(masterKey.hmacKey, input0);
  const block1 = hmacSha256(masterKey.hmacKey, input1);

  return {
    aesKey: block0.slice(0, 16),
    aesIV: block0.slice(16, 32),
    hmacKey: block1.slice(0, 16),
  };
}

// =============================================================================
// 6. PLAINTEXT METADATA PARSING (Flag- & WriteCounter-Gated)
// =============================================================================

function decodeAmiiboDate(u16) {
  if (!u16) return null;
  const year = 2000 + ((u16 >>> 9) & 0x7F);
  const month = (u16 >>> 5) & 0x0F;
  const day = u16 & 0x1F;
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  const maxDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day > maxDay) return null;
  return `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
}

function decodeUtf16Be(bytes) {
  let out = '';
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    const code = (bytes[i] << 8) | bytes[i + 1];
    if (code === 0) break;
    // Skip unpaired UTF-16 surrogates from corrupt/uninitialized buffers
    if (code >= 0xD800 && code <= 0xDFFF) continue;
    out += String.fromCharCode(code);
  }
  return out;
}

function decodeUtf16Le(bytes) {
  let out = '';
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    const code = bytes[i] | (bytes[i + 1] << 8);
    if (code === 0) break;
    if (code >= 0xD800 && code <= 0xDFFF) continue;
    out += String.fromCharCode(code);
  }
  return out;
}

/**
 * Parse structured plaintext fields from a decrypted 540-byte internal Amiibo buffer.
 * Strictly gates owner/Mii fields on `isInitialized` (flags & 0x10, writeCounter > 0)
 * and game/app fields on `hasAppData` (flags & 0x20, writeCounter > 0) so factory-random
 * padding on unused Amiibos is never misinterpreted as nicknames, dates, or App IDs.
 */
export function parseDecryptedAmiibo(plainInternal) {
  const p = toBytes(plainInternal, 'plainInternal');
  if (p.length < AMIIBO_TAG_SIZE) {
    throw new Error(`parseDecryptedAmiibo requires ${AMIIBO_TAG_SIZE} bytes`);
  }
  const uid7 = new Uint8Array([p[0x1D4], p[0x1D5], p[0x1D6], p[0x1D8], p[0x1D9], p[0x1DA], p[0x1DB]]);
  const amiiboIdBytes = p.subarray(0x1DC, 0x1E4);
  const writeCounter = (p[0x029] << 8) | p[0x02A];
  const flags = p[0x02C];
  const hasEverBeenWritten = writeCounter > 0;
  // On factory-uninitialized tags (writeCounter === 0), flags may be 0x00 or random padding
  const isInitialized = hasEverBeenWritten && Boolean(flags & 0x10);
  const hasAppData = hasEverBeenWritten && Boolean(flags & 0x20);

  let usageState = 'factory_uninitialized';
  if (isInitialized && hasAppData) usageState = 'active_game_save';
  else if (hasAppData) usageState = 'app_data_no_owner';
  else if (isInitialized) usageState = 'registered_no_app_data';
  else if (hasEverBeenWritten) usageState = 'reset_uninitialized';

  const countryCode = isInitialized ? p[0x02D] : null;
  const setupDateRaw = (p[0x030] << 8) | p[0x031];
  const lastWriteDateRaw = (p[0x032] << 8) | p[0x033];
  const nickname = isInitialized ? decodeUtf16Be(p.subarray(0x038, 0x04C)) : '';
  const miiName = isInitialized ? decodeUtf16Le(p.subarray(0x066, 0x07A)) : '';
  const titleIdHex = hasAppData ? fmtHexCompact(p.subarray(0x0AC, 0x0B4)) : '';
  const appWriteCounter = hasAppData ? ((p[0x0B4] << 8) | p[0x0B5]) : 0;
  const appIdHex = hasAppData ? fmtHexCompact(p.subarray(0x0B6, 0x0BA)) : '';
  const appName = appIdHex ? (AMIIBO_APP_NAMES[appIdHex] || `Unknown App (0x${appIdHex})`) : '';
  const appData = p.slice(0x0DC, 0x1B4);
  const appDataBytesUsed = appData.reduce((acc, b) => acc + (b !== 0 ? 1 : 0), 0);
  const saltBytes = p.subarray(0x1E8, 0x208);

  return {
    uidHex: fmtHex(uid7),
    uidCompact: fmtHexCompact(uid7),
    amiiboIdHex: fmtHexCompact(amiiboIdBytes),
    formatByte: amiiboIdBytes[7],
    magicByte: p[0x028],
    writeCounter,
    flags,
    flagsHex: `0x${flags.toString(16).toUpperCase().padStart(2, '0')}`,
    isInitialized,
    hasAppData,
    usageState,
    countryCode,
    setupDate: isInitialized ? decodeAmiiboDate(setupDateRaw) : null,
    lastWriteDate: (isInitialized || hasAppData) ? decodeAmiiboDate(lastWriteDateRaw) : null,
    nickname,
    miiName,
    titleIdHex,
    appIdHex,
    appName,
    appWriteCounter,
    appDataNonZero: hasAppData && appDataBytesUsed > 0,
    appDataBytesUsed: hasAppData ? appDataBytesUsed : 0,
    keygenSaltZeroed: isAllZero(saltBytes),
    page23Hex: fmtHexCompact(p.subarray(0x1E4, 0x1E8)),
  };
}

// =============================================================================
// 7. DECRYPT, ENCRYPT, VERIFY & RE-KEY OPERATIONS
// =============================================================================

/**
 * Decrypt an NTAG215 Amiibo dump (raw bytes or Field532 tag object) using
 * user-supplied retail keys and verify both Tag HMAC and Data HMAC.
 */
export function decryptAmiibo(tagInput, keyInput, secondKeyInput = null) {
  const keys = loadAmiiboKeys(keyInput, secondKeyInput);
  const { tag540, trailing, originalLength, formatByte, sourceMeta } = normalizeAmiiboInput(tagInput);
  const header = validateNtag215Header(tag540);
  const intlEnc = ntagToInternal(tag540);
  const baseSeed = extractBaseSeed(intlEnc);

  const dataSubkeys = deriveAmiiboSubkeys(keys.data, baseSeed);
  const tagSubkeys = deriveAmiiboSubkeys(keys.tag, baseSeed);

  const plainInternal = intlEnc.slice();
  const decryptedRegion = aes128CtrCrypt(
    intlEnc.subarray(AMIIBO_ENCRYPTED_OFFSET, AMIIBO_ENCRYPTED_OFFSET + AMIIBO_ENCRYPTED_LENGTH),
    dataSubkeys.aesKey,
    dataSubkeys.aesIV,
  );
  plainInternal.set(decryptedRegion, AMIIBO_ENCRYPTED_OFFSET);

  const expectedTagHmac = hmacSha256(
    tagSubkeys.hmacKey,
    plainInternal.subarray(AMIIBO_TAG_HMAC_MSG_START, AMIIBO_TAG_HMAC_MSG_END),
  );
  const actualTagHmac = plainInternal.subarray(AMIIBO_TAG_HMAC_OFFSET, AMIIBO_TAG_HMAC_OFFSET + 32);
  const tagHmacValid = equalBytes(expectedTagHmac, actualTagHmac);

  const expectedDataHmac = hmacSha256(
    dataSubkeys.hmacKey,
    plainInternal.subarray(AMIIBO_DATA_HMAC_MSG_START, AMIIBO_DATA_HMAC_MSG_END),
  );
  const actualDataHmac = plainInternal.subarray(AMIIBO_DATA_HMAC_OFFSET, AMIIBO_DATA_HMAC_OFFSET + 32);
  const dataHmacValid = equalBytes(expectedDataHmac, actualDataHmac);

  const verified = tagHmacValid && dataHmacValid;
  const parsed = parseDecryptedAmiibo(plainInternal);
  const pwdInfo = deriveNtag215Password(header.uid7);
  const storedPwd = tag540.subarray(0x214, 0x218);
  const pwdPresent = !isAllZero(storedPwd);
  const pwdMatchesDerived = pwdPresent && equalBytes(storedPwd, pwdInfo.pwd);

  return {
    verified,
    tagHmacValid,
    dataHmacValid,
    plainInternal,
    plainNtag: internalToNtag(plainInternal),
    trailing,
    originalLength,
    formatByte,
    header,
    password: {
      ...pwdInfo,
      storedPwdHex: fmtHex(storedPwd),
      presentInDump: pwdPresent,
      matchesDerived: pwdMatchesDerived,
    },
    parsed,
    keyFingerprint: keys.fingerprintSha256,
    sourceMeta,
  };
}

/**
 * Encrypt a 540-byte plaintext internal Amiibo buffer into a ready-to-write
 * 540-byte (or 572-byte if `trailing` is supplied) NTAG215 Amiibo dump,
 * computing fresh Tag HMAC, Data HMAC, and NTAG215 PWD/PACK.
 */
export function encryptAmiibo(plainInternalBytes, keyInput, secondKeyInput = null, options = {}) {
  const keys = loadAmiiboKeys(keyInput, secondKeyInput);
  const plain = toBytes(plainInternalBytes, 'plainInternalBytes').slice();
  if (plain.length !== AMIIBO_TAG_SIZE) {
    throw new Error(`encryptAmiibo expects a ${AMIIBO_TAG_SIZE}-byte internal buffer (got ${plain.length})`);
  }

  const baseSeed = extractBaseSeed(plain);
  const dataSubkeys = deriveAmiiboSubkeys(keys.data, baseSeed);
  const tagSubkeys = deriveAmiiboSubkeys(keys.tag, baseSeed);

  // 1. Compute and write Tag HMAC over internal[0x1D4..0x207]
  const tagHmac = hmacSha256(
    tagSubkeys.hmacKey,
    plain.subarray(AMIIBO_TAG_HMAC_MSG_START, AMIIBO_TAG_HMAC_MSG_END),
  );
  plain.set(tagHmac, AMIIBO_TAG_HMAC_OFFSET);

  // 2. Compute and write Data HMAC over plaintext internal[0x029..0x207] (includes Tag HMAC)
  const dataHmac = hmacSha256(
    dataSubkeys.hmacKey,
    plain.subarray(AMIIBO_DATA_HMAC_MSG_START, AMIIBO_DATA_HMAC_MSG_END),
  );
  plain.set(dataHmac, AMIIBO_DATA_HMAC_OFFSET);

  // 3. Encrypt internal[0x02C..0x1B3] with AES-128-CTR
  const encryptedInternal = plain.slice();
  const cipherRegion = aes128CtrCrypt(
    plain.subarray(AMIIBO_ENCRYPTED_OFFSET, AMIIBO_ENCRYPTED_OFFSET + AMIIBO_ENCRYPTED_LENGTH),
    dataSubkeys.aesKey,
    dataSubkeys.aesIV,
  );
  encryptedInternal.set(cipherRegion, AMIIBO_ENCRYPTED_OFFSET);

  // 4. Convert back to NTAG215 page layout & apply NTAG215 PWD/PACK if requested
  const tag540 = internalToNtag(encryptedInternal);
  const uid7 = new Uint8Array([
    tag540[0], tag540[1], tag540[2],
    tag540[4], tag540[5], tag540[6], tag540[7],
  ]);
  const pwdInfo = deriveNtag215Password(uid7);

  if (options.updatePassword !== false) {
    tag540.set(pwdInfo.pwd, 0x214);
    tag540.set(pwdInfo.pack, 0x218);
  }
  if (options.ensureStandardLocks) {
    tag540.set(DEFAULT_LOCK_STATIC, 0x00A);
    tag540.set(DEFAULT_CC, 0x00C);
    tag540.set(DEFAULT_DYNAMIC_LOCK, 0x208);
    tag540.set(DEFAULT_CFG0, 0x20C);
    tag540.set(DEFAULT_CFG1, 0x210);
  }

  let output = tag540;
  if (options.trailing) {
    output = concatBytes(tag540, toBytes(options.trailing, 'trailing'));
  } else if (options.padTo572) {
    output = concatBytes(tag540, new Uint8Array(32));
  }

  return {
    tag540,
    output,
    encryptedInternal,
    tagHmacHex: fmtHexCompact(tagHmac),
    dataHmacHex: fmtHexCompact(dataHmac),
    password: pwdInfo,
  };
}

/**
 * Verify an NTAG215 Amiibo dump's cryptographic signatures (Tag HMAC + Data HMAC)
 * and header integrity without modifying the dump.
 */
export function verifyAmiibo(tagInput, keyInput, secondKeyInput = null) {
  const res = decryptAmiibo(tagInput, keyInput, secondKeyInput);
  return {
    verified: res.verified,
    tagHmacValid: res.tagHmacValid,
    dataHmacValid: res.dataHmacValid,
    headerValid: res.header.valid,
    uidHex: res.header.uidHex,
    amiiboIdHex: res.parsed.amiiboIdHex,
    writeCounter: res.parsed.writeCounter,
    usageState: res.parsed.usageState,
    nickname: res.parsed.nickname,
    miiName: res.parsed.miiName,
    appIdHex: res.parsed.appIdHex,
    appName: res.parsed.appName,
    passwordMatchesDerived: res.password.matchesDerived,
    derivedPasswordHex: res.password.pwdHex,
    keygenSaltZeroed: res.parsed.keygenSaltZeroed,
  };
}

/**
 * Generate a random 7-byte NXP UID (manufacturer byte 0x04).
 */
export function generateRandomNxpUid() {
  const uid = new Uint8Array(7);
  if (typeof globalThis !== 'undefined' && globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(uid);
  } else {
    for (let i = 0; i < 7; i++) uid[i] = Math.floor(Math.random() * 256);
  }
  uid[0] = 0x04;
  return uid;
}

/**
 * Re-key an NTAG215 Amiibo dump to a new 7-byte UID (e.g., for writing to a
 * blank NTAG215 card whose hardware UID is fixed):
 *   1. Decrypts the source Amiibo and verifies HMACs (unless `allowUnverified: true`).
 *   2. Replaces UID0..6 and recalculates BCC0 / BCC1.
 *   3. Optionally rotates the 32-byte keygen salt (`rotateSalt: true`).
 *   4. Re-encrypts with fresh Tag HMAC, Data HMAC, and derived NTAG215 PWD/PACK.
 */
export function rekeyAmiiboUid(tagInput, newUid7, keyInput, secondKeyInput = null, options = {}) {
  const dec = decryptAmiibo(tagInput, keyInput, secondKeyInput);
  if (!dec.verified && !options.allowUnverified) {
    throw new Error('Source Amiibo failed HMAC verification; pass { allowUnverified: true } to force re-keying');
  }

  const uid = newUid7 ? toBytes(newUid7, 'newUid7') : generateRandomNxpUid();
  if (uid.length !== 7) {
    throw new Error(`newUid7 must be 7 bytes (got ${uid.length})`);
  }
  const { bcc0, bcc1 } = computeBcc(uid);

  const plain = dec.plainInternal.slice();
  // Write UID0..2, BCC0, UID3..6 to internal[0x1D4..0x1DB]
  plain[0x1D4] = uid[0];
  plain[0x1D5] = uid[1];
  plain[0x1D6] = uid[2];
  plain[0x1D7] = bcc0;
  plain[0x1D8] = uid[3];
  plain[0x1D9] = uid[4];
  plain[0x1DA] = uid[5];
  plain[0x1DB] = uid[6];
  // Write BCC1 to internal[0x000]
  plain[0x000] = bcc1;

  if (options.rotateSalt) {
    const newSalt = new Uint8Array(32);
    if (typeof globalThis !== 'undefined' && globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
      globalThis.crypto.getRandomValues(newSalt);
    } else {
      for (let i = 0; i < 32; i++) newSalt[i] = Math.floor(Math.random() * 256);
    }
    plain.set(newSalt, 0x1E8);
  }

  const enc = encryptAmiibo(plain, keyInput, secondKeyInput, {
    updatePassword: options.updatePassword !== false,
    ensureStandardLocks: Boolean(options.ensureStandardLocks),
    trailing: options.preserveTrailing ? dec.trailing : null,
    padTo572: Boolean(options.padTo572),
  });

  return {
    ...enc,
    oldUidHex: dec.header.uidHex,
    newUidHex: fmtHex(uid),
    newUidCompact: fmtHexCompact(uid),
    bcc0,
    bcc1,
    sourceVerified: dec.verified,
  };
}

/**
 * Convert a 540-byte NTAG215 buffer into Field532 `pages` array format
 * (`[{ page, hex, region }]`) for direct integration with Field532 UI / writer.
 */
export function tagBytesToField532Pages(tagBytes) {
  const raw = toBytes(tagBytes, 'tagBytes');
  const pageCount = Math.floor(raw.length / 4);
  const pages = [];
  for (let p = 0; p < pageCount; p++) {
    const slice = raw.subarray(p * 4, p * 4 + 4);
    let region = 'user';
    if (p <= 1) region = 'uid';
    else if (p === 2) region = 'lock';
    else if (p === 3) region = 'cc';
    else if (p === 130) region = 'lock';
    else if (p >= 131) region = 'config';
    const ascii = Array.from(slice, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');
    pages.push({
      page: p,
      hex: fmtHex(slice),
      ascii,
      region,
    });
  }
  return pages;
}
