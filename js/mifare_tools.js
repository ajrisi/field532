// MIFARE Classic Power Tools: Sector Trailer C1/C2/C3 Calculator, MAD1 NDEF Formatter, Key Dictionary Parser
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { parseHex, fmtHex, concatBytes } from './constants.js';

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
  { id: '110', bits: [1, 1, 0], label: 'Key A|B Read Bits, Key B Writes Keys & Bits' },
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
  const seen = new Set();
  const keys = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.split('#')[0].trim().replace(/\s+/g, '').toUpperCase();
    if (/^[0-9A-F]{12}$/.test(line) && !seen.has(line)) {
      seen.add(line);
      keys.push(line);
    }
  }
  return keys;
}
