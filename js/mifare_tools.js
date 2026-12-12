// MIFARE Classic Power Tools: Sector Trailer C1/C2/C3 Calculator & Decoder, MAD1/MAD2 Parser, Block 0 Fingerprint, Key Dictionary Parser
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { parseHex, fmtHex, fmtHexCompact, concatBytes } from './constants.js';
import { getMifareTier4Keys, MIFARE_TIER4_KEY_COUNT } from './mifare_tier4.js';

// Human-readable access bit presets for data blocks (c1, c2, c3) per NXP MF1S50/MF1S70 Table 8
export const DATA_BLOCK_ACCESS_PRESETS = [
  { id: '000', bits: [0, 0, 0], label: 'Transport (Key A|B: R/W/Inc/Dec)' },
  { id: '010', bits: [0, 1, 0], label: 'Read-Only (Key A|B: Read only)' },
  { id: '100', bits: [1, 0, 0], label: 'Key A|B Read, Key B Write' },
  { id: '110', bits: [1, 1, 0], label: 'Value Purse (Key A: R/Dec, Key B: R/W/Inc/Dec)' },
  { id: '001', bits: [0, 0, 1], label: 'Value Decrement-Only (Key A|B: R/Dec)' },
  { id: '011', bits: [0, 1, 1], label: 'Key B Only (R/W)' },
  { id: '101', bits: [1, 0, 1], label: 'Key B Read-Only' },
  { id: '111', bits: [1, 1, 1], label: 'Locked (No Access)' },
];

// Human-readable access bit presets for sector trailer (block 3) per NXP MF1S50/MF1S70 Table 7
export const TRAILER_ACCESS_PRESETS = [
  { id: '001', bits: [0, 0, 1], label: 'Factory Transport (Key A writes Keys & Bits)' },
  { id: '011', bits: [0, 1, 1], label: 'Key B Admin (Key A reads Bits, Key B writes Keys & Bits)' },
  { id: '100', bits: [1, 0, 0], label: 'Key B Writes Keys Only (Access Bits Frozen)' },
  { id: '010', bits: [0, 1, 0], label: 'Frozen Keys & Bits (Read Bits via Key A|B)' },
  { id: '110', bits: [1, 1, 0], label: 'PERMANENTLY FROZEN (Key A|B Read Bits Only; All Writes Never)' },
];

/**
 * Encode 4 blocks' (c1, c2, c3) access bits into the 3-byte NXP MIFARE Classic access byte format
 * with exact inverted complement bits (prevents bricking a sector).
 * @param {Array<[number, number, number]>} blockBits - 4 entries [b0, b1, b2, trailer] of [c1, c2, c3]
 * @returns {Uint8Array} 3 bytes (Bytes 6, 7, 8 of sector trailer)
 */
export function encodeAccessBits(blockBits) {
  if (!Array.isArray(blockBits) || blockBits.length !== 4) {
    throw new Error('encodeAccessBits requires 4 [c1, c2, c3] tuples (blocks 0, 1, 2, trailer)');
  }
  const c1 = blockBits.map((b) => (b[0] ? 1 : 0));
  const c2 = blockBits.map((b) => (b[1] ? 1 : 0));
  const c3 = blockBits.map((b) => (b[2] ? 1 : 0));

  const pack4 = (arr, inv = false) => {
    let v = 0;
    for (let i = 0; i < 4; i++) {
      const bit = inv ? (arr[i] ^ 1) : arr[i];
      v |= (bit << i);
    }
    return v & 0x0F;
  };

  // Byte 6: (~C2_3..0 << 4) | (~C1_3..0)
  const b6 = (pack4(c2, true) << 4) | pack4(c1, true);
  // Byte 7: (C1_3..0 << 4) | (~C3_3..0)
  const b7 = (pack4(c1, false) << 4) | pack4(c3, true);
  // Byte 8: (C3_3..0 << 4) | (C2_3..0)
  const b8 = (pack4(c3, false) << 4) | pack4(c2, false);
  return new Uint8Array([b6, b7, b8]);
}

/**
 * Build a complete 16-byte MIFARE Classic Sector Trailer.
 */
export function buildSectorTrailer({
  keyAHex = 'FFFFFFFFFFFF',
  keyBHex = 'FFFFFFFFFFFF',
  b0 = [0, 0, 0],
  b1 = [0, 0, 0],
  b2 = [0, 0, 0],
  trailer = [0, 0, 1],
  gpb = 0x69,
} = {}) {
  const keyA = parseHex(keyAHex);
  const keyB = parseHex(keyBHex);
  if (keyA.length !== 6) throw new Error('Key A must be 6 bytes (12 hex chars)');
  if (keyB.length !== 6) throw new Error('Key B must be 6 bytes (12 hex chars)');
  const access = encodeAccessBits([b0, b1, b2, trailer]);
  return concatBytes(keyA, access, new Uint8Array([gpb & 0xFF]), keyB);
}

/**
 * Compute MAD CRC-8 (polynomial 0x1D, preset 0xC7) per NXP AN10787.
 */
export function computeMadCrc8(bytes) {
  let crc = 0xC7;
  for (const b of bytes) {
    crc ^= b;
    for (let i = 0; i < 8; i++) {
      crc = (crc & 0x80) ? (((crc << 1) ^ 0x1D) & 0xFF) : ((crc << 1) & 0xFF);
    }
  }
  return crc & 0xFF;
}

/**
 * Build Sector 0 MAD1 blocks (Block 1, Block 2) and Sector 0 / NDEF Sector trailers
 * per NXP AN10787 (MIFARE Classic as NFC Type MIFARE Classic Tag).
 */
export function buildMad1NdefLayout({ keyBHex = 'FFFFFFFFFFFF', ndefSectors = 15 } = {}) {
  // MAD1 covers sectors 1..15: 15 * 2 bytes = 30 bytes + 1 info byte + 1 CRC byte = 32 bytes (Blocks 1 & 2)
  const madBody = new Uint8Array(31);
  madBody[0] = 0x00; // Info byte (no publisher)
  for (let s = 1; s <= 15; s++) {
    const off = 1 + (s - 1) * 2;
    if (s <= ndefSectors) {
      // NFC Forum NDEF AID = 0x03E1 (stored LSB first: 0x03, 0xE1)
      madBody[off] = 0x03;
      madBody[off + 1] = 0xE1;
    } else {
      madBody[off] = 0x00;
      madBody[off + 1] = 0x00;
    }
  }
  const crc = computeMadCrc8(madBody);
  const full32 = concatBytes(new Uint8Array([crc]), madBody);
  const block1 = full32.slice(0, 16);
  const block2 = full32.slice(16, 32);

  // Sector 0 Trailer: Key A = A0A1A2A3A4A5 (MAD public read key), Access = 78 77 88 (Key A read, Key B write), GPB = C1 (MAD v1, multi-app)
  const keyB = parseHex(keyBHex);
  if (keyB.length !== 6) throw new Error('Key B must be 6 bytes (12 hex chars)');
  const sec0Trailer = concatBytes(parseHex('A0A1A2A3A4A5'), new Uint8Array([0x78, 0x77, 0x88, 0xC1]), keyB);

  // NDEF Sector Trailer (Sectors 1..15): Key A = D3F7D3F7D3F7 (NFC Forum public key), Access = 7F 07 88, GPB = 40
  const ndefTrailer = concatBytes(parseHex('D3F7D3F7D3F7'), new Uint8Array([0x7F, 0x07, 0x88, 0x40]), keyB);

  return {
    crc,
    block1,
    block2,
    sec0Trailer,
    ndefTrailer,
    block1Hex: fmtHex(block1),
    block2Hex: fmtHex(block2),
  };
}

/**
 * Parse a MIFARE Classic key dictionary file (.dic, .keys, Flipper mf_classic_dict.nfc).
 * Strips # comments and blank lines; returns deduplicated uppercase 12-hex-char keys.
 */
export function parseKeyDictionary(text) {
  return parseMultiKeyDictionary(text).keys6;
}

/**
 * Parse multi-width NFC key dictionaries (.dic, .keys, Flipper *_dict.nfc,
 * Metrodroid/Proxmark3 JSON key bundles, and binary .farebotkeys).
 * Categorizes deduplicated uppercase hex keys by width:
 * - passwords4: 4B / 8-hex  (NTAG21x, NTAG 223 DNA, ST25TN PWD)
 * - keys6:      6B / 12-hex (MIFARE Classic Key A/B)
 * - keys8:      8B / 16-hex (DES, PicoPass / iCLASS Kd/Kc)
 * - keys16:    16B / 32-hex (AES-128 & 2-Key 3DES: UL-C, UL-AES, NTAG 224/424, MIFARE Plus, DESFire)
 * - keys24:    24B / 48-hex (3-Key 3DES: DESFire, PIV)
 */
export function parseMultiKeyDictionary(input) {
  const buckets = {
    passwords4: [],
    keys6: [],
    keys8: [],
    keys16: [],
    keys24: [],
  };
  const seen = {
    8: new Set(),
    12: new Set(),
    16: new Set(),
    32: new Set(),
    48: new Set(),
  };
  const pushHex = (rawCand) => {
    const cleaned = String(rawCand || '').trim().replace(/^0x/i, '').replace(/[\s:\-]+/g, '').toUpperCase();
    if (!/^[0-9A-F]+$/.test(cleaned)) return;
    if (!seen[cleaned.length] || seen[cleaned.length].has(cleaned)) return;
    seen[cleaned.length].add(cleaned);
    if (cleaned.length === 8) buckets.passwords4.push(cleaned);
    else if (cleaned.length === 12) buckets.keys6.push(cleaned);
    else if (cleaned.length === 16) buckets.keys8.push(cleaned);
    else if (cleaned.length === 32) buckets.keys16.push(cleaned);
    else if (cleaned.length === 48) buckets.keys24.push(cleaned);
  };

  let rawBytes = null;
  let text = '';
  if (input instanceof Uint8Array) {
    rawBytes = input;
  } else if (input instanceof ArrayBuffer) {
    rawBytes = new Uint8Array(input);
  } else if (ArrayBuffer.isView(input) && input.buffer) {
    rawBytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  } else {
    text = String(input || '');
  }

  if (rawBytes) {
    let mostlyPrintable = rawBytes.length > 0;
    for (let i = 0; i < rawBytes.length; i++) {
      const b = rawBytes[i];
      if (!(b === 0x09 || b === 0x0A || b === 0x0D || (b >= 0x20 && b <= 0x7E))) {
        mostlyPrintable = false;
        break;
      }
    }
    if (mostlyPrintable) {
      text = new TextDecoder('utf-8', { fatal: false }).decode(rawBytes);
    } else if (rawBytes.length >= 6 && rawBytes.length % 6 === 0) {
      for (let off = 0; off < rawBytes.length; off += 6) {
        pushHex(fmtHexCompact(rawBytes.subarray(off, off + 6)));
      }
      return {
        ...buckets,
        total: buckets.keys6.length,
        format: 'farebot_binary_keys',
      };
    } else {
      return { ...buckets, total: 0, format: 'binary_unknown' };
    }
  }

  let format = 'text_lines';
  const trimmed = text.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const obj = JSON.parse(trimmed);
      const walkKeys = (node) => {
        if (!node) return;
        if (typeof node === 'string') {
          pushHex(node);
          return;
        }
        if (Array.isArray(node)) {
          for (const item of node) walkKeys(item);
          return;
        }
        if (typeof node === 'object') {
          for (const [k, v] of Object.entries(node)) {
            if (/^(key|keya|keyb|keys|sectorkeys|aes|des|2tdea|3tdea)$/i.test(k) || /^\d+$/.test(k)) {
              walkKeys(v);
            } else if (k === 'Applications' && v && typeof v === 'object') {
              for (const appVal of Object.values(v)) walkKeys(appVal);
            }
          }
        }
      };
      walkKeys(obj);
      format = 'json_keys';
    } catch {
      // If non-JSON (e.g. 6-byte binary farebotkeys starting with '{' read as UTF-8 text), check 6-byte ASCII length
      if (rawBytes && rawBytes.length >= 6 && rawBytes.length % 6 === 0) {
        for (let off = 0; off < rawBytes.length; off += 6) {
          pushHex(fmtHexCompact(rawBytes.subarray(off, off + 6)));
        }
        format = 'farebot_binary_keys';
      }
    }
  }

  if (format === 'text_lines') {
    for (const rawLine of text.split(/\r?\n/)) {
      const noHash = rawLine.split('#')[0].split('//')[0].trim();
      if (!noHash) continue;
      pushHex(noHash);
    }
    const prelimTotal = buckets.passwords4.length + buckets.keys6.length + buckets.keys8.length + buckets.keys16.length + buckets.keys24.length;
    if (prelimTotal === 0 && rawBytes && rawBytes.length >= 6 && rawBytes.length % 6 === 0 && !text.includes('\n')) {
      for (let off = 0; off < rawBytes.length; off += 6) {
        pushHex(fmtHexCompact(rawBytes.subarray(off, off + 6)));
      }
      format = 'farebot_binary_keys';
    }
  }

  const total = buckets.passwords4.length
    + buckets.keys6.length
    + buckets.keys8.length
    + buckets.keys16.length
    + buckets.keys24.length;

  return { ...buckets, total, format };
}

// Curated, MIT-clean, 100% offline MIFARE Classic public/default key presets (Tiers 1-3)
export const MIFARE_PUBLIC_KEY_LISTS = {
  tier1_official: {
    id: 'tier1_official',
    name: 'Tier 1: Official NXP & NFC Forum Standards (3 keys)',
    desc: 'Factory transport default (FFFFFFFFFFFF), MAD1/MAD2 public read key (A0A1A2A3A4A5), and NFC Forum NDEF key (D3F7D3F7D3F7).',
    keys: [
      { hex: 'FFFFFFFFFFFF', note: 'NXP factory transport default (Key A & B)' },
      { hex: 'A0A1A2A3A4A5', note: 'NXP MAD1 / MAD2 Sector 0 & 16 public Key A (AN10787)' },
      { hex: 'D3F7D3F7D3F7', note: 'NFC Forum public NDEF data sector Key A (AN1304)' },
    ],
  },
  tier2_factory: {
    id: 'tier2_factory',
    name: 'Tier 2: Factory, SDK & Pattern Defaults (18 keys)',
    desc: 'All-zeros, companion Key B, sequential bytes, repeated nibbles, and common microcontroller/SDK demo defaults.',
    keys: [
      { hex: '000000000000', note: 'All-zeros fallback / cleared default' },
      { hex: 'B0B1B2B3B4B5', note: 'NXP app-note companion default Key B' },
      { hex: 'A1A2A3A4A5A6', note: 'Sequential MAD-style alternate default' },
      { hex: 'B1B2B3B4B5B6', note: 'Sequential Key B alternate' },
      { hex: 'AABBCCDDEEFF', note: 'Common SDK / Arduino / libnfc demo key' },
      { hex: '010203040506', note: 'Sequential 01..06 demo/test key' },
      { hex: '123456789ABC', note: 'Sequential hex demo/test key' },
      { hex: '112233445566', note: 'Repeated-byte test/vendor default' },
      { hex: '001122334455', note: 'Sequential nibble test default' },
      { hex: 'F0E1D2C3B4A5', note: 'Reversed-nibble pattern default' },
      { hex: '48494A4B4C4D', note: 'ASCII HIJKLM test/vendor default' },
      { hex: '313233343536', note: 'ASCII 123456 pattern default' },
      { hex: '010101010101', note: 'Repeated 01 pattern' },
      { hex: 'AAAAAAAAAAAA', note: 'Repeated AA pattern' },
      { hex: 'BBBBBBBBBBBB', note: 'Repeated BB pattern' },
      { hex: 'CCCCCCCCCCCC', note: 'Repeated CC pattern' },
      { hex: 'DDDDDDDDDDDD', note: 'Repeated DD pattern' },
      { hex: 'EEEEEEEEEEEE', note: 'Repeated EE pattern' },
    ],
  },
  tier3_legacy: {
    id: 'tier3_legacy',
    name: 'Tier 3: Classic Legacy Public Defaults (12 keys)',
    desc: 'Long-standing public research defaults published in mfoc and standard key audit lists.',
    keys: [
      { hex: '4D3A99C351DD', note: 'Classic mfoc / std.keys public default' },
      { hex: '1A982C7E459A', note: 'Classic mfoc / std.keys public default' },
      { hex: '714C5C886E97', note: 'Classic mfoc / std.keys public default' },
      { hex: '587EE5F9350F', note: 'Classic mfoc / std.keys public default' },
      { hex: 'A0478CC39091', note: 'Classic mfoc / std.keys public default' },
      { hex: '533CB6C723F6', note: 'Classic mfoc / std.keys public default' },
      { hex: '8FD0A4F256E9', note: 'Classic mfoc / std.keys public default' },
      { hex: 'B5FF67CBA951', note: 'Common public dictionary legacy default' },
      { hex: '0000014B5C31', note: 'Common public legacy default' },
      { hex: 'B578F38A5C61', note: 'Common public legacy default' },
      { hex: '96A301BCE267', note: 'Common public legacy default' },
      { hex: 'FC00018778F7', note: 'Common public legacy default' },
    ],
  },
};

export function getBuiltInMifareKeyList(presetId = 'all_public') {
  const seen = new Set();
  const out = [];
  const addHex = (hex) => {
    if (hex && !seen.has(hex)) {
      seen.add(hex);
      out.push(hex);
    }
  };
  const addList = (list) => {
    for (const item of (list?.keys || [])) addHex(item.hex);
  };
  if (presetId === 'tier4_merged') {
    addList(MIFARE_PUBLIC_KEY_LISTS.tier1_official);
    addList(MIFARE_PUBLIC_KEY_LISTS.tier2_factory);
    addList(MIFARE_PUBLIC_KEY_LISTS.tier3_legacy);
    for (const k of getMifareTier4Keys()) addHex(k);
  } else if (presetId === 'all_public') {
    addList(MIFARE_PUBLIC_KEY_LISTS.tier1_official);
    addList(MIFARE_PUBLIC_KEY_LISTS.tier2_factory);
    addList(MIFARE_PUBLIC_KEY_LISTS.tier3_legacy);
  } else if (MIFARE_PUBLIC_KEY_LISTS[presetId]) {
    addList(MIFARE_PUBLIC_KEY_LISTS[presetId]);
  }
  return out;
}

export { MIFARE_TIER4_KEY_COUNT };

export const OTHER_CHIP_FACTORY_DEFAULTS = [
  { family: 'MIFARE Ultralight AES', keyType: '16B AES-128 (DataProt / UIDRetr)', defaults: '00000000000000000000000000000000', notes: '3-pass AES-128-CBC (IV=0) 0x1A <keyNo 0..2> + optional CMAC_PROT (CFG1 bit 5)' },
  { family: 'MIFARE Ultralight C', keyType: '16B 2-key 3DES', defaults: '49454D4B41455242214E4143554F5946', notes: 'ASCII BREAKMEIFYOUCAN! (NXP AN1303 byte order)' },
  { family: 'DESFire EV1/2/3 & NTAG 424 DNA', keyType: '16B AES / 8B DES', defaults: '00000000000000000000000000000000, 0000000000000000, FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF', notes: 'Factory PICC Master Key 0x00 is all zeros' },
  { family: 'NTAG 213 / 215 / 216', keyType: '4B PWD + 2B PACK', defaults: 'FFFFFFFF (factory), 00000000, 12345678, AABBCCDD, 50415353 (PASS)', notes: 'Common PACK: 0000 or 8080' },
  { family: 'MIFARE Plus (SL0/SL1/SL3)', keyType: '16B AES', defaults: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF, 00000000000000000000000000000000', notes: 'Factory transport keys prior to personalization' },
  { family: 'NIST PIV Smartcard', keyType: '24B 3DES Mgmt Key', defaults: '010203040506070801020304050607080102030405060708', notes: 'Factory default PIV Management Key (public CHUID needs no PIN)' },
];

export function formatKeyListAsDic(keys, title = 'Field532 MIFARE Classic Keys') {
  const lines = [
    `# ${title}`,
    `# Exported offline by Field532 (${keys.length} key(s))`,
    ...keys.map((k) => String(k).trim().toUpperCase()),
  ];
  return lines.join('\n') + '\n';
}

/**
 * Decode MIFARE Classic Sector Trailer Access Bits (bytes 6, 7, 8) per NXP MF1S50/MF1S70 Tables 7 & 8.
 */
export function decodeMifareAccessBits(b6, b7, b8) {
  const c1 = (b7 >> 4) & 0x0F;
  const c2 = b8 & 0x0F;
  const c3 = (b8 >> 4) & 0x0F;
  const c1n = b6 & 0x0F;
  const c2n = (b6 >> 4) & 0x0F;
  const c3n = b7 & 0x0F;
  const valid = ((c1 ^ c1n) === 0x0F) && ((c2 ^ c2n) === 0x0F) && ((c3 ^ c3n) === 0x0F);

  const dataPerm = {
    '000': 'Transport: Read/Write/Inc/Dec with Key A or B',
    '010': 'Read-only with Key A or B',
    '100': 'Read with Key A or B; Write with Key B only',
    '110': 'Value block: Read/Dec A|B; Write/Inc Key B only',
    '001': 'Value block: Read/Dec A|B; No Write/Inc',
    '011': 'Read/Write with Key B only',
    '101': 'Read with Key B only; No Write',
    '111': 'Locked: No Read/Write access',
  };
  const trailerPerm = {
    '000': 'Key A write: A | Access write: never | Key B read/write: A',
    '010': 'Key A write: never | Access write: never | Key B read: A',
    '100': 'Key A write: B | Access write: never | Key B write: B',
    '110': 'Key A/Access/Key B write: never (Locked)',
    '001': 'Transport default: Key A/Access/Key B write with Key A (Key B readable)',
    '011': 'Key A/Access/Key B write with Key B; Access read A|B (Key B hidden)',
    '101': 'Access write: B; Key A/B never writable (Key B hidden)',
    '111': 'Access read A|B; All writes locked (Key B hidden)',
  };

  const codes = [];
  const rows = [];
  for (let blk = 0; blk < 4; blk++) {
    const code = `${(c1 >> blk) & 1}${(c2 >> blk) & 1}${(c3 >> blk) & 1}`;
    codes.push(code);
    rows.push({
      bits: `C1..C3[${blk}]`,
      name: blk < 3 ? `Data Block ${blk}` : 'Sector Trailer',
      val: code,
      active: code !== '000' && code !== '001',
      meaning: blk < 3 ? (dataPerm[code] || code) : (trailerPerm[code] || code),
    });
  }

  const trailerCode = codes[3];
  const dataCodes = codes.slice(0, 3);
  const keyBReadable = valid && ['000', '010', '001'].includes(trailerCode);
  const isFactoryTransport = valid && b6 === 0xFF && b7 === 0x07 && b8 === 0x80;
  const canWriteDataWithA = valid && dataCodes.some((c) => c === '000');
  const canWriteDataWithB = valid && dataCodes.some((c) => ['000', '100', '110', '011'].includes(c));

  let summary = 'Custom Access Bits';
  if (!valid) summary = 'CORRUPT Access Bits (Sector Bricked)';
  else if (isFactoryTransport) summary = 'Factory Transport (Key A|B R/W)';
  else if (b6 === 0x78 && b7 === 0x77 && b8 === 0x88) summary = 'Key A Read / Key B Write (MAD Style)';
  else if (b6 === 0x7F && b7 === 0x07 && b8 === 0x88) summary = 'NFC Forum NDEF (Key A|B R/W, Key B Admin)';
  else if (dataCodes.every((c) => c === '010')) summary = 'Read-Only (Key A|B)';
  else if (dataCodes.every((c) => c === '100')) summary = 'Key A Read / Key B Write';
  else if (dataCodes.every((c) => c === '011')) summary = 'Key B Only (R/W)';
  else if (dataCodes.every((c) => c === '101')) summary = 'Key B Read-Only';
  else if (dataCodes.every((c) => c === '111')) summary = 'All Data Blocks Locked';
  else if (dataCodes.some((c) => c === '110' || c === '001')) summary = 'Value Purse Permissions';

  return {
    valid,
    codes,
    rows,
    keyBReadable,
    isFactoryTransport,
    canWriteDataWithA,
    canWriteDataWithB,
    summary,
  };
}

/**
 * NXP AN10787 MAD Function Cluster Code description.
 */
export function decodeMadFunctionCluster(code) {
  const c = code & 0xFF;
  if (c === 0x00) return 'Card Administration';
  if (c >= 0x01 && c <= 0x07) return 'Miscellaneous Applications';
  if (c >= 0x08 && c <= 0x0F) return 'Airlines / Transport';
  if (c >= 0x10 && c <= 0x1F) return 'Public Transport / Mobility';
  if (c >= 0x20 && c <= 0x27) return 'Financial / Payment';
  if (c >= 0x28 && c <= 0x2F) return 'Retail / Loyalty';
  if (c >= 0x30 && c <= 0x37) return 'Services';
  if (c >= 0x38 && c <= 0x3F) return 'Tourism / Hospitality';
  if (c >= 0x40 && c <= 0x47) return 'Parking / Toll / Road';
  if (c >= 0x48 && c <= 0x4F) return 'Public Administration';
  if (c >= 0x50 && c <= 0x57) return 'Access Control & Security';
  if (c >= 0x58 && c <= 0x5F) return 'Information Services';
  if (c >= 0x60 && c <= 0x67) return 'Health / Medical';
  if (c >= 0x70 && c <= 0x77) return 'Banking / Finance';
  if (c >= 0x80 && c <= 0x87) return 'Communications';
  if (c >= 0x90 && c <= 0x97) return 'Entertainment / TV / Media';
  if (c === 0xE1) return 'NFC Forum (NDEF)';
  if (c >= 0xF0) return 'Reserved / Proprietary';
  return 'Vendor / Proprietary Cluster';
}

/**
 * Parse MIFARE Classic Block 0 (Manufacturer Block) including UID, BCC check, SAK, ATQA, and silicon fingerprint.
 */
export function parseMifareBlock0(b16, anticol = {}) {
  if (!b16 || b16.length < 16) return null;
  const uidBytes = b16.slice(0, 4);
  const bcc = b16[4];
  const expectedBcc = (uidBytes[0] ^ uidBytes[1] ^ uidBytes[2] ^ uidBytes[3]) & 0xFF;
  const bccValid = bcc === expectedBcc;
  const sak = b16[5];
  const atqaLe = b16.slice(6, 8);
  const atqaBe = new Uint8Array([b16[7], b16[6]]);
  const manuf = b16.slice(8, 16);
  const manufHex = fmtHex(manuf);
  const manufAscii = Array.from(manuf, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');

  let siliconHint = 'Standard MIFARE Classic Silicon';
  if (manufAscii === 'bcdefghi') {
    siliconHint = 'Fudan Microelectronics FM11RF08 / Compatible ("bcdefghi")';
  } else if (manuf[0] === 0x01 && manuf[1] === 0x20) {
    siliconHint = 'NXP MIFARE Classic EV1 (Factory Wafer Metadata)';
  } else if (manuf.every((x) => x === 0x00)) {
    siliconHint = 'Zeroed Manufacturer Block (Possible Magic / Cloned Card)';
  } else if (manuf.every((x) => x === 0xFF)) {
    siliconHint = 'Blank 0xFF Manufacturer Block (Possible Magic / Compatible Card)';
  } else if (uidBytes[0] === 0x04 || (manuf[0] === 0x00 && manuf[1] === 0x00 && manuf[6] === 0x00)) {
    siliconHint = 'NXP / Compatible MIFARE Classic';
  }

  let anticolMatch = true;
  if (anticol.uidHex) {
    const cleanAnticol = String(anticol.uidHex).replace(/\s+/g, '').toUpperCase();
    const b0Uid = fmtHexCompact(uidBytes);
    if (cleanAnticol.length === 8 && cleanAnticol !== b0Uid) anticolMatch = false;
  }

  return {
    hex: fmtHex(b16),
    uidHex: fmtHex(uidBytes),
    bccHex: `0x${bcc.toString(16).toUpperCase().padStart(2, '0')}`,
    expectedBccHex: `0x${expectedBcc.toString(16).toUpperCase().padStart(2, '0')}`,
    bccValid,
    sakHex: `0x${sak.toString(16).toUpperCase().padStart(2, '0')}`,
    atqaHex: fmtHex(atqaBe),
    atqaRawHex: fmtHex(atqaLe),
    manufHex,
    manufAscii,
    siliconHint,
    anticolMatch,
  };
}

/**
 * Parse MAD1 (Sector 0) and optionally MAD2 (Sector 16 on 4K) from read MIFARE Classic sectors.
 */
export function parseMadDirectory(sectors, is4k = false) {
  const secMap = new Map((sectors || []).map((s) => [s.sector, s]));
  const getBlkBytes = (secNum, blkNum) => {
    const s = secMap.get(secNum);
    if (!s || !s.authed) return null;
    const b = (s.blocks || []).find((x) => x.block === blkNum);
    if (!b || !b.hex) return null;
    const bytes = parseHex(b.hex);
    return bytes.length >= 16 ? bytes.slice(0, 16) : null;
  };

  const b1 = getBlkBytes(0, 1);
  const b2 = getBlkBytes(0, 2);
  const tr0 = getBlkBytes(0, 3);
  if (!b1 || !b2 || !tr0) return null;

  const gpb = tr0[9];
  const da = Boolean(gpb & 0x80);
  const ma = Boolean(gpb & 0x40);
  const adv = gpb & 0x03;

  const mad1Body = concatBytes(b1.slice(1, 16), b2.slice(0, 16)); // 31 bytes
  const storedCrc1 = b1[0];
  const calcCrc1 = computeMadCrc8(mad1Body);
  const crc1Valid = storedCrc1 === calcCrc1;

  // Only treat as MAD if DA bit is set OR CRC-8 matches with non-zero directory entries
  const hasNonZeroAid = mad1Body.slice(1).some((x) => x !== 0x00);
  if (!da && !(crc1Valid && hasNonZeroAid)) return null;

  const infoByte = b1[1];
  const publisherSector = infoByte & 0x3F;
  const entries = [];
  const ndefSectors = [];

  const pushAid = (sector, lo, hi) => {
    if (lo === 0x00 && hi === 0x00) return;
    const aidHex = `${lo.toString(16).toUpperCase().padStart(2, '0')} ${hi.toString(16).toUpperCase().padStart(2, '0')}`;
    const isNdef = (lo === 0x03 && hi === 0xE1);
    const isAdmin = (hi === 0x00 && lo <= 0x05);
    let label = '';
    if (isNdef) {
      label = 'NFC Forum NDEF';
      ndefSectors.push(sector);
    } else if (isAdmin) {
      const adminNames = { 1: 'Defect Sector', 2: 'Reserved', 3: 'Additional Directory Info', 4: 'Card Holder Info', 5: 'Not Applicable' };
      label = adminNames[lo] || 'Card Administration';
    } else {
      // Standard NXP AN10787 stores [AppCode, ClusterCode], though many systems write [ClusterCode, AppCode].
      // Prefer explicit NXP cluster on high byte, and note low-byte cluster if it falls in Access Control / standard range.
      const hiName = decodeMadFunctionCluster(hi);
      const loName = decodeMadFunctionCluster(lo);
      label = hiName !== 'Vendor / Proprietary Cluster' && hiName !== 'Reserved / Proprietary'
        ? `${hiName} (Cluster 0x${hi.toString(16).toUpperCase().padStart(2, '0')})`
        : `${loName} (0x${lo.toString(16).toUpperCase().padStart(2, '0')})`;
    }
    entries.push({ sector, aidHex, lo, hi, isNdef, label });
  };

  for (let s = 1; s <= 15; s++) {
    const off = 1 + (s - 1) * 2;
    pushAid(s, mad1Body[off], mad1Body[off + 1]);
  }

  let mad2 = null;
  if (is4k && adv === 2) {
    const m2b0 = getBlkBytes(16, 64);
    const m2b1 = getBlkBytes(16, 65);
    const m2b2 = getBlkBytes(16, 66);
    if (m2b0 && m2b1 && m2b2) {
      const mad2Body = concatBytes(m2b0.slice(1, 16), m2b1, m2b2); // 47 bytes
      const storedCrc2 = m2b0[0];
      const calcCrc2 = computeMadCrc8(mad2Body);
      mad2 = {
        storedCrcHex: `0x${storedCrc2.toString(16).toUpperCase().padStart(2, '0')}`,
        calcCrcHex: `0x${calcCrc2.toString(16).toUpperCase().padStart(2, '0')}`,
        crcValid: storedCrc2 === calcCrc2,
        infoByte: m2b0[1],
      };
      for (let s = 17; s <= 39; s++) {
        const off = 1 + (s - 17) * 2;
        if (off + 1 < mad2Body.length) pushAid(s, mad2Body[off], mad2Body[off + 1]);
      }
    }
  }

  return {
    version: adv === 2 ? 2 : 1,
    gpbHex: `0x${gpb.toString(16).toUpperCase().padStart(2, '0')}`,
    da,
    ma,
    adv,
    infoByteHex: `0x${infoByte.toString(16).toUpperCase().padStart(2, '0')}`,
    publisherSector,
    storedCrcHex: `0x${storedCrc1.toString(16).toUpperCase().padStart(2, '0')}`,
    calcCrcHex: `0x${calcCrc1.toString(16).toUpperCase().padStart(2, '0')}`,
    crcValid: crc1Valid,
    entries,
    ndefSectors,
    mad2,
  };
}

/**
 * Perform full non-invasive MIFARE Classic 1K/4K structural analysis on a tag object.
 * Enriches each sector with trailer/access/Key B metadata and returns a summary object for tag.mifare.
 */
export function analyzeMifareClassic(tag) {
  if (!tag || !Array.isArray(tag.sectors) || !tag.sectors.length) return null;
  const is4k = (tag.chip || '').includes('4K') || tag.sectors.length > 32;
  const is2k = !is4k && ((tag.chip || '').includes('2K') || tag.sectors.length === 32);
  const mad = parseMadDirectory(tag.sectors, is4k || is2k);
  const madBySector = new Map((mad?.entries || []).map((e) => [e.sector, e]));

  let block0 = null;
  let unlockedCount = 0;
  let factoryDefaultCount = 0;
  let writableSectors = 0;
  let nonEmptyDataBlocks = 0;
  let totalDataBlocks = 0;
  const valueBlocks = [];
  const corruptTrailers = [];
  const keyStats = new Map(); // "A:FFFFFFFFFFFF" -> { key, type, sectors: [] }

  for (const s of tag.sectors) {
    const madEntry = madBySector.get(s.sector) || null;
    s.mad_aid = madEntry ? madEntry.aidHex : '';
    s.mad_label = madEntry ? madEntry.label : '';
    const dataBlkCount = s.sector < 32 ? 3 : 15;
    totalDataBlocks += dataBlkCount;

    if (!s.authed || !s.blocks || !s.blocks.length) {
      s.trailer_summary = 'Locked (unknown key)';
      s.access_valid = null;
      s.access_hex = '';
      s.gpb_hex = '';
      s.key_b = s.key_b || '';
      s.key_b_hidden = null;
      s.is_factory_default = false;
      s.writable_with_found_key = false;
      s.non_zero_blocks = 0;
      continue;
    }

    unlockedCount++;
    const keyType = s.key_type || 'A';
    if (s.key_a) {
      const kId = `${keyType}:${s.key_a}`;
      if (!keyStats.has(kId)) keyStats.set(kId, { key: s.key_a, type: keyType, sectors: [] });
      keyStats.get(kId).sectors.push(s.sector);
    }

    let secNonZero = 0;
    for (const b of s.blocks) {
      const bytes = b.hex ? parseHex(b.hex) : null;
      if (!bytes || bytes.length < 16) continue;
      if (b.block === 0) {
        block0 = parseMifareBlock0(bytes, { uidHex: tag.uid, sak: tag.sak, atqa: tag.atqa });
      }
      if (b.is_trailer) {
        const dec = decodeMifareAccessBits(bytes[6], bytes[7], bytes[8]);
        s.access_valid = dec.valid;
        s.access_hex = fmtHex(bytes.slice(6, 9));
        s.gpb = bytes[9];
        s.gpb_hex = `0x${bytes[9].toString(16).toUpperCase().padStart(2, '0')}`;
        s.trailer_summary = dec.summary;
        s.key_b_hidden = !dec.keyBReadable;
        if (dec.keyBReadable) {
          s.key_b = fmtHexCompact(bytes.slice(10, 16));
        } else if (keyType === 'B' && s.key_a) {
          s.key_b = s.key_a;
        } else {
          s.key_b = s.key_b || '';
        }
        const isFactory = dec.isFactoryTransport && s.key_a === 'FFFFFFFFFFFF';
        s.is_factory_default = isFactory;
        if (isFactory) factoryDefaultCount++;
        if (!dec.valid) corruptTrailers.push(s.sector);
        const canWrite = keyType === 'B' ? dec.canWriteDataWithB : dec.canWriteDataWithA;
        s.writable_with_found_key = canWrite;
        if (canWrite && s.sector > 0) writableSectors++;
      } else {
        if (b.block > 0 && bytes.some((x) => x !== 0x00)) {
          secNonZero++;
          nonEmptyDataBlocks++;
        }
        if (b.value_block) {
          valueBlocks.push({ sector: s.sector, block: b.block, value: b.value_block.value, addr: b.value_block.addr });
        }
      }
    }
    s.non_zero_blocks = secNonZero;
  }

  const totalSectors = tag.sectors.length;
  const lockedCount = totalSectors - unlockedCount;
  const parts = [`${unlockedCount}/${totalSectors} sectors unlocked`];
  if (factoryDefaultCount > 0) parts.push(`${factoryDefaultCount} factory default`);
  if (mad) parts.push(`MAD v${mad.version} (${mad.crcValid ? 'CRC OK' : 'CRC mismatch'})`);
  if (lockedCount > 0) parts.push(`${lockedCount} locked`);

  return {
    is4k,
    is2k,
    total_sectors: totalSectors,
    unlocked_sectors: unlockedCount,
    locked_sectors: lockedCount,
    factory_default_sectors: factoryDefaultCount,
    writable_sectors: writableSectors,
    non_empty_data_blocks: nonEmptyDataBlocks,
    total_data_blocks: totalDataBlocks,
    keys_found: Array.from(keyStats.values()),
    block0,
    mad,
    value_blocks: valueBlocks,
    corrupt_trailers: corruptTrailers,
    summary_text: parts.join(' · '),
  };
}
