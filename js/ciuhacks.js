// PN532 Low-Level CIU Register Utilities & Power Tricks
// - RF Receiver Gain Boost (CIU_RFCfg 0x6316, 18 dB to 48 dB)
// - Gen1a Magic MIFARE Classic 7-bit Backdoor Unlock (0x40 / 0x43 via CIU_TxMode/RxMode/BitFraming)
// - Gen2 (CUID) Magic Block 0 Writer with Auto-Calculated BCC
// - Raw Unframed ISO 14443-A Transceiver (custom TxCRC/RxCRC/TxLastBits)
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import {
  MIFARE_CMD_AUTH_A, MIFARE_CMD_AUTH_B, MIFARE_CMD_READ, MIFARE_CMD_WRITE_16, MIFARE_CMD_UL_WRITE,
  DEFAULT_MIFARE_KEYS,
  fmtHex, fmtHexCompact, parseHex, concatBytes, equalBytes, errorName, sleep,
} from './constants.js';
import { PN532Error } from './pn532.js';
import { decodeMifareAccessBits } from './mifare_tools.js';

export const CIU_TX_MODE = 0x6302;
export const CIU_RX_MODE = 0x6303;
export const CIU_MANUAL_RCV = 0x630D; // Bit 4 (0x10) = ParityDisable for raw 9-bit software Crypto1 frames
export const CIU_RF_CFG = 0x6316;
export const CIU_CONTROL = 0x633C;    // Bits 2:0 (0x07) = RxLastBits
export const CIU_BIT_FRAMING = 0x633D;

const SYMBOL_PARITY_DISABLE = 0x10;
const SYMBOL_RX_LAST_BITS = 0x07;

/**
 * Compute 2-byte ISO/IEC 14443-3 Type A CRC_A (initial value 0x6363, reflected poly 0x8408, LSB-first).
 */
export function computeIso14443aCrc(data) {
  let crc = 0x6363;
  for (let i = 0; i < data.length; i++) {
    let bt = data[i] ^ (crc & 0xFF);
    bt = (bt ^ (bt << 4)) & 0xFF;
    crc = ((crc >> 8) ^ (bt << 8) ^ (bt << 3) ^ (bt >> 4)) & 0xFFFF;
  }
  return new Uint8Array([crc & 0xFF, (crc >> 8) & 0xFF]);
}

export function oddParity8(byteVal) {
  let v = byteVal & 0xFF;
  v ^= v >> 4;
  v ^= v >> 2;
  v ^= v >> 1;
  return (v & 1) ^ 1;
}

/**
 * Pack N bytes + N explicit parity bits into an LSB-first raw air bitstream for PN532 CIU_ManualRCV ParityDisable=1.
 * Matches libnfc pn53x_wrap_frame(): each byte's 8 bits go out LSB-first followed immediately by its 1 parity bit.
 */
export function pack9BitParityStream(bytes, parityBits) {
  const totalBits = bytes.length * 9;
  const totalBytes = Math.ceil(totalBits / 8);
  const out = new Uint8Array(totalBytes);
  let bitPos = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] & 0xFF;
    for (let k = 0; k < 8; k++) {
      if ((b >> k) & 1) out[bitPos >> 3] |= (1 << (bitPos & 7));
      bitPos++;
    }
    if (parityBits[i] & 1) {
      out[bitPos >> 3] |= (1 << (bitPos & 7));
    }
    bitPos++;
  }
  return {
    frame: out,
    totalBits,
    txLastBits: totalBits % 8, // 0 means all 8 bits of the final byte are transmitted
  };
}

/**
 * Unpack an LSB-first raw air bitstream received with CIU_ManualRCV ParityDisable=1 into data bytes + parity bits.
 */
export function unpack9BitParityStream(frameBytes, rxLastBits = 0) {
  if (!frameBytes || !frameBytes.length) return { bytes: new Uint8Array(0), parityBits: [], totalBits: 0 };
  const totalBits = ((frameBytes.length - (rxLastBits ? 1 : 0)) * 8) + (rxLastBits || 0);
  if (totalBits < 9) {
    return { bytes: new Uint8Array([frameBytes[0] & ((1 << totalBits) - 1)]), parityBits: [], totalBits };
  }
  const count = Math.floor(totalBits / 9);
  const bytes = new Uint8Array(count);
  const parityBits = new Array(count);
  let bitPos = 0;
  for (let i = 0; i < count; i++) {
    let b = 0;
    for (let k = 0; k < 8; k++) {
      const bit = (frameBytes[bitPos >> 3] >> (bitPos & 7)) & 1;
      b |= (bit << k);
      bitPos++;
    }
    bytes[i] = b;
    parityBits[i] = (frameBytes[bitPos >> 3] >> (bitPos & 7)) & 1;
    bitPos++;
  }
  return { bytes, parityBits, totalBits };
}

// =============================================================================
// PURE-JS MIFARE CLASSIC CRYPTO1 STREAM CIPHER (For Bad-BCC Gen2 CUID Unbricking)
// =============================================================================

const LF_POLY_ODD = 0x29CE5C;
const LF_POLY_EVEN = 0x870804;

function evenParity32(x) {
  let v = x >>> 0;
  v ^= v >>> 16;
  v ^= v >>> 8;
  v ^= v >>> 4;
  v ^= v >>> 2;
  v ^= v >>> 1;
  return v & 1;
}

function swapEndian32(x) {
  return (((x >>> 24) & 0xFF) | ((x >>> 8) & 0xFF00) | ((x << 8) & 0xFF0000) | ((x << 24) & 0xFF000000)) >>> 0;
}

export function crypto1PrngSuccessor(x, n) {
  let state = swapEndian32(x >>> 0);
  for (let i = 0; i < n; i++) {
    const fb = ((state >>> 16) ^ (state >>> 18) ^ (state >>> 19) ^ (state >>> 21)) & 1;
    state = ((state >>> 1) | (fb << 31)) >>> 0;
  }
  return swapEndian32(state);
}

export function crypto1Filter(x) {
  const u = x >>> 0;
  let f = ((0xF22C0 >>> (u & 0x0F)) & 16);
  f |= ((0x6C9C0 >>> ((u >>> 4) & 0x0F)) & 8);
  f |= ((0x3C8B0 >>> ((u >>> 8) & 0x0F)) & 4);
  f |= ((0x1E458 >>> ((u >>> 12) & 0x0F)) & 2);
  f |= ((0x0D938 >>> ((u >>> 16) & 0x0F)) & 1);
  return (0xEC57E80A >>> f) & 1;
}

export class Crypto1Cipher {
  constructor(keyBytes) {
    this.odd = 0;
    this.even = 0;
    if (keyBytes) this.init(keyBytes);
  }

  init(keyBytes) {
    const k = keyBytes instanceof Uint8Array ? keyBytes : parseHex(keyBytes);
    if (k.length !== 6) throw new Error('Crypto1 key must be 6 bytes');
    let odd = 0;
    let even = 0;
    // Matches crapto1 crypto1_init(): key[0] holds bits 47..40, key[5] holds bits 7..0
    for (let b = 0; b < 6; b++) {
      const byteVal = k[b];
      for (let pair = 0; pair < 4; pair++) {
        const evenBit = (byteVal >> (pair * 2)) & 1;
        const oddBit = (byteVal >> (pair * 2 + 1)) & 1;
        odd = ((odd << 1) | oddBit) & 0xFFFFFF;
        even = ((even << 1) | evenBit) & 0xFFFFFF;
      }
    }
    this.odd = odd >>> 0;
    this.even = even >>> 0;
  }

  peekFilterBit() {
    return crypto1Filter(this.odd);
  }

  clockBit(inBit = 0, isEncrypted = false) {
    const ret = crypto1Filter(this.odd);
    let feed = (ret & (isEncrypted ? 1 : 0)) ^ (inBit ? 1 : 0);
    feed ^= (LF_POLY_ODD & this.odd);
    feed ^= (LF_POLY_EVEN & this.even);
    const nextEven = (((this.even << 1) & 0xFFFFFF) | evenParity32(feed)) >>> 0;
    this.even = this.odd;
    this.odd = nextEven;
    return ret;
  }

  clockByte(inByte = 0, isEncrypted = false) {
    let ks = 0;
    for (let i = 0; i < 8; i++) {
      ks |= (this.clockBit((inByte >> i) & 1, isEncrypted) << i);
    }
    return ks & 0xFF;
  }

  clockWordBe(inWord = 0, isEncrypted = false) {
    // Matches crapto1 BEBIT(in, i) = BIT(in, i ^ 24): processes bytes 0..3 in network order, LSB-first within each byte
    const w = inWord >>> 0;
    const b0 = this.clockByte((w >>> 24) & 0xFF, isEncrypted);
    const b1 = this.clockByte((w >>> 16) & 0xFF, isEncrypted);
    const b2 = this.clockByte((w >>> 8) & 0xFF, isEncrypted);
    const b3 = this.clockByte(w & 0xFF, isEncrypted);
    return (((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0);
  }

  /**
   * Encrypt a sequence of plaintext bytes (with optional LFSR input bytes such as reader nonce nr)
   * and compute each byte's encrypted 9th parity bit (oddParity8(plain[i]) ^ filter(odd_after_byte)).
   */
  encryptFrame(plainBytes, lfsrInputBytes = null) {
    const enc = new Uint8Array(plainBytes.length);
    const par = new Array(plainBytes.length);
    for (let i = 0; i < plainBytes.length; i++) {
      const p = plainBytes[i] & 0xFF;
      const inB = lfsrInputBytes && i < lfsrInputBytes.length ? lfsrInputBytes[i] : 0x00;
      const ks = this.clockByte(inB, false);
      enc[i] = p ^ ks;
      par[i] = oddParity8(p) ^ this.peekFilterBit();
    }
    return { encBytes: enc, encParity: par, packed: pack9BitParityStream(enc, par) };
  }

  /**
   * Decrypt a sequence of ciphertext bytes (optionally feeding decrypted plaintext into LFSR when feedCipher=true).
   */
  decryptFrame(cipherBytes, cipherParity = null, feedCipher = false) {
    const plain = new Uint8Array(cipherBytes.length);
    let parityOk = true;
    for (let i = 0; i < cipherBytes.length; i++) {
      const c = cipherBytes[i] & 0xFF;
      const ks = this.clockByte(feedCipher ? c : 0x00, feedCipher);
      const p = c ^ ks;
      plain[i] = p;
      const expectedPar = oddParity8(p) ^ this.peekFilterBit();
      if (cipherParity && i < cipherParity.length && (cipherParity[i] & 1) !== expectedPar) {
        parityOk = false;
      }
    }
    return { plainBytes: plain, parityOk };
  }

  encryptNibble(nibble) {
    let out = 0;
    for (let i = 0; i < 4; i++) {
      out |= ((this.clockBit(0, false) ^ ((nibble >> i) & 1)) << i);
    }
    return out & 0x0F;
  }

  decryptNibble(encNibble) {
    return this.encryptNibble(encNibble);
  }
}

export const RF_GAIN_LEVELS = [
  { code: 0x00, label: '18 dB (Min)' },
  { code: 0x10, label: '23 dB' },
  { code: 0x20, label: '18 dB (Alt)' },
  { code: 0x30, label: '23 dB (Alt)' },
  { code: 0x40, label: '33 dB (Default)' },
  { code: 0x50, label: '38 dB' },
  { code: 0x60, label: '43 dB (High)' },
  { code: 0x70, label: '48 dB (Max Boost)' },
];

export async function getRfGain(drv) {
  const r = await drv.readRegister([CIU_RF_CFG]);
  const val = r[CIU_RF_CFG] ?? 0x40;
  const code = val & 0x70;
  const found = RF_GAIN_LEVELS.find((g) => g.code === code) || { code, label: `0x${code.toString(16)}` };
  return { raw: val, code, label: found.label };
}

export async function setRfGain(drv, gainCode) {
  const code = gainCode & 0x70;
  const cur = await drv.readRegister([CIU_RF_CFG]);
  const next = ((cur[CIU_RF_CFG] ?? 0x48) & 0x8F) | code;
  await drv.writeRegister([[CIU_RF_CFG, next]]);
  const found = RF_GAIN_LEVELS.find((g) => g.code === code) || { code, label: `0x${code.toString(16)}` };
  drv.log.add(`CIU RF Receiver Gain set to ${found.label} (0x6316 = 0x${next.toString(16).toUpperCase()})`, {
    level: 'info', category: 'pn532',
  });
  return { raw: next, code, label: found.label };
}

/**
 * Construct a valid 16-byte MIFARE Classic Block 0 with auto-calculated BCC checksum.
 */
export function buildBlock0(uidHex, sakHex = '08', atqaHex = '0400') {
  const uid = parseHex(uidHex);
  if (uid.length !== 4) throw new Error('MIFARE Classic Block 0 requires a 4-byte UID (8 hex chars)');
  if (uid[0] === 0x88) throw new Error('UID byte 0 cannot be 0x88 (ISO 14443-3 Cascade Tag) - would brick Gen2 CUID anti-collision');
  const sak = parseHex(sakHex);
  const atqa = parseHex(atqaHex);
  if (sak.length !== 1) throw new Error('SAK must be 1 byte (2 hex chars, e.g. 08)');
  if (sak[0] & 0x04) throw new Error('SAK bit 2 (0x04 Cascade Incomplete) cannot be set on a 4-byte UID - would brick Gen2 CUID');
  if (atqa.length !== 2) throw new Error('ATQA must be 2 bytes (4 hex chars, e.g. 0400)');
  if (atqa[0] === 0x00 && atqa[1] === 0x00) throw new Error('ATQA cannot be 00 00 - would brick Gen2 CUID anti-collision');
  const bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3];
  const mfg = new Uint8Array([0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69]);
  return concatBytes(uid, new Uint8Array([bcc, sak[0]]), atqa, mfg);
}

/**
 * Send a raw ISO 14443-A frame via InCommunicateThru with explicit CIU TxCRC, RxCRC, and TxLastBits (1-8).
 */
export async function sendRawIso14443A(drv, dataHex, { txCrc = true, rxCrc = true, txLastBits = 8 } = {}) {
  const payload = parseHex(dataHex);
  if (!payload.length) throw new Error('Frame hex cannot be empty');
  const saved = await drv.readRegister([CIU_TX_MODE, CIU_RX_MODE, CIU_BIT_FRAMING]);
  const origTx = saved[CIU_TX_MODE] ?? 0x80;
  const origRx = saved[CIU_RX_MODE] ?? 0x80;
  const origBf = saved[CIU_BIT_FRAMING] ?? 0x00;

  try {
    const nextTx = txCrc ? (origTx | 0x80) : (origTx & 0x7F);
    const nextRx = rxCrc ? (origRx | 0x80) : (origRx & 0x7F);
    const nextBf = (origBf & 0xF8) | (txLastBits & 0x07);
    await drv.writeRegister([
      [CIU_TX_MODE, nextTx],
      [CIU_RX_MODE, nextRx],
      [CIU_BIT_FRAMING, nextBf],
    ]);
    const res = await drv.inCommunicateThru(payload, 1000);
    return { status: res.status, statusText: errorName(res.status), data: res.data, dataHex: fmtHex(res.data) };
  } finally {
    await drv.writeRegister([
      [CIU_TX_MODE, origTx],
      [CIU_RX_MODE, origRx],
      [CIU_BIT_FRAMING, origBf],
    ]).catch(() => {});
  }
}

/**
 * Unlock a Gen1a "Magic" MIFARE Classic card using the 7-bit 0x40 + 8-bit 0x43 backdoor via CIU registers.
 */
export async function unlockGen1aMagic(drv) {
  await drv.setRfField(true);
  const saved = await drv.readRegister([CIU_TX_MODE, CIU_RX_MODE, CIU_BIT_FRAMING]);
  const origTx = saved[CIU_TX_MODE] ?? 0x80;
  const origRx = saved[CIU_RX_MODE] ?? 0x80;
  const origBf = saved[CIU_BIT_FRAMING] ?? 0x00;

  const restoreAndWake = async () => {
    await drv.writeRegister([[CIU_TX_MODE, origTx], [CIU_RX_MODE, origRx], [CIU_BIT_FRAMING, origBf]]).catch(() => {});
    // HLTA (0x50 0x00) leaves non-Gen1a cards in ISO 14443-A HALT state; cycle RF briefly to wake back to IDLE
    if (typeof drv.setRfField === "function") await drv.setRfField(false).catch(() => {});
    await new Promise((r) => setTimeout(r, 15));
    if (typeof drv.setRfField === "function") await drv.setRfField(true).catch(() => {});
  };

  try {
    // 1. Send HLTA (0x50 0x00) with TxCRC enabled, RxCRC disabled
    await drv.writeRegister([[CIU_TX_MODE, origTx | 0x80], [CIU_RX_MODE, origRx & 0x7F], [CIU_BIT_FRAMING, 0x00]]);
    await drv.inCommunicateThru(new Uint8Array([0x50, 0x00]), 300).catch(() => {});

    // 2. Disable TxCRC & RxCRC, set TxLastBits = 7, send 7-bit 0x40
    await drv.writeRegister([[CIU_TX_MODE, origTx & 0x7F], [CIU_RX_MODE, origRx & 0x7F], [CIU_BIT_FRAMING, 0x07]]);
    const r1 = await drv.inCommunicateThru(new Uint8Array([0x40]), 500);
    if (!r1.data.length || (r1.data[0] & 0x0F) !== 0x0A) {
      await restoreAndWake();
      return { unlocked: false, reason: `Card did not ACK 0x40 (status=0x${r1.status.toString(16)}, rx=${fmtHex(r1.data)})` };
    }

    // 3. Switch to 8-bit framing, send 0x43
    await drv.writeRegister([[CIU_BIT_FRAMING, 0x00]]);
    const r2 = await drv.inCommunicateThru(new Uint8Array([0x43]), 500);
    if (!r2.data.length || (r2.data[0] & 0x0F) !== 0x0A) {
      await restoreAndWake();
      return { unlocked: false, reason: `Card did not ACK 0x43 (rx=${fmtHex(r2.data)})` };
    }

    // 4. Re-enable CRC for subsequent raw block writes
    await drv.writeRegister([[CIU_TX_MODE, origTx | 0x80], [CIU_RX_MODE, origRx | 0x80], [CIU_BIT_FRAMING, 0x00]]);
    drv.log.add('Gen1a Magic Card backdoor unlocked (0x40 + 0x43 ACK 0x0A)', { level: 'tag', category: 'tag' });
    return { unlocked: true, reason: 'Gen1a backdoor ACKed (0x0A)', restore: restoreAndWake };
  } catch (e) {
    await restoreAndWake();
    throw e;
  }
}

/**
 * Write a new 4-byte UID (+ auto-calculated BCC, SAK, ATQA) to Block 0 of a Gen1a or Gen2 (CUID) Magic Card.
 */
export function buildGen4Block0(uidHex, sakHex = '08', atqaHex = '0400') {
  const uid = parseHex(uidHex);
  if (uid.length === 4) return buildBlock0(uidHex, sakHex, atqaHex);
  if (uid.length !== 7) throw new Error('Gen4 GTU Magic Card UID must be 4 bytes (8 hex) or 7 bytes (14 hex)');
  const sak = parseHex(sakHex);
  const atqa = parseHex(atqaHex);
  if (sak.length !== 1 || atqa.length !== 2) throw new Error('SAK must be 1 byte and ATQA must be 2 bytes');
  // 7-byte UID MIFARE Block 0 layout: UID[0..6] (7B) + SAK(1B) + ATQA(2B) + Mfg(6B)
  const mfg = new Uint8Array([0x62, 0x63, 0x64, 0x65, 0x66, 0x67]);
  return concatBytes(uid, sak, atqa, mfg);
}

/**
 * Build deduplicated list of 6-byte Sector 0 candidate keys (user Key A, Key B, vault/dump keys, factory defaults).
 */
function buildSector0KeyCandidates({ keyHex = 'FFFFFFFFFFFF', keyBHex = '', candidateKeys = [] } = {}) {
  const seen = new Set();
  const list = [];
  const pushKey = (hex) => {
    const clean = String(hex || '').replace(/\s+/g, '').toUpperCase();
    if (/^[0-9A-F]{12}$/.test(clean) && !seen.has(clean)) {
      seen.add(clean);
      list.push(parseHex(clean));
    }
  };
  pushKey(keyHex);
  pushKey(keyBHex);
  if (Array.isArray(candidateKeys)) {
    for (const k of candidateKeys) pushKey(k);
  }
  for (const defKey of (DEFAULT_MIFARE_KEYS || ['FFFFFFFFFFFF', 'A0A1A2A3A4A5', 'D3F7D3F7D3F7', '000000000000'])) {
    pushKey(defKey);
  }
  return list;
}

/**
 * Perform raw ISO 14443-3 Type A WUPA/REQA + CL1/CL2 anticollision over InCommunicateThru (RxCRC disabled)
 * to inspect tags that fail PN532 InListPassiveTarget due to corrupted Block 0 BCC0/BCC1 or invalid SAK/RATS.
 */
export async function scanRawIso14443aAnticollision(drv, { keepSelected = false } = {}) {
  await drv.setRfField(true);
  const saved = await drv.readRegister([CIU_TX_MODE, CIU_RX_MODE, CIU_MANUAL_RCV, CIU_BIT_FRAMING]);
  const origTx = saved[CIU_TX_MODE] ?? 0x80;
  const origRx = saved[CIU_RX_MODE] ?? 0x80;
  const origMrcv = saved[CIU_MANUAL_RCV] ?? 0x00;
  const origBf = saved[CIU_BIT_FRAMING] ?? 0x00;

  const restore = async () => {
    await drv.writeRegister([
      [CIU_TX_MODE, origTx],
      [CIU_RX_MODE, origRx],
      [CIU_MANUAL_RCV, origMrcv & ~SYMBOL_PARITY_DISABLE],
      [CIU_BIT_FRAMING, origBf],
    ]).catch(() => {});
  };

  try {
    // Brief RF pulse to reset any halted card back to IDLE, then send 7-bit WUPA (0x52) / REQA (0x26)
    if (typeof drv.setRfField === "function") await drv.setRfField(false).catch(() => {});
    await sleep(12);
    await drv.setRfField(true);
    await sleep(8);

    await drv.writeRegister([
      [CIU_TX_MODE, origTx & 0x7F],
      [CIU_RX_MODE, origRx & 0x7F],
      [CIU_MANUAL_RCV, origMrcv & ~SYMBOL_PARITY_DISABLE],
      [CIU_BIT_FRAMING, 0x07],
    ]);
    let atqaRes = await drv.inCommunicateThru(new Uint8Array([0x52]), 350).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    if (atqaRes.status !== 0 || atqaRes.data.length < 2) {
      atqaRes = await drv.inCommunicateThru(new Uint8Array([0x26]), 350).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    }
    if (atqaRes.status !== 0 || atqaRes.data.length < 2) {
      await restore();
      return { present: false };
    }
    const atqa = atqaRes.data.slice(0, 2);

    // CL1 Anticollision: 93 20 (8-bit bytes, no CRC) -> returns [b0, b1, b2, b3, rawBcc0]
    await drv.writeRegister([[CIU_BIT_FRAMING, 0x00]]);
    const cl1Res = await drv.inCommunicateThru(new Uint8Array([0x93, 0x20]), 400).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    if (cl1Res.status !== 0 || cl1Res.data.length < 5) {
      await restore();
      return { present: true, atqaHex: fmtHex(atqa), cl1Failed: true };
    }
    const cl1 = cl1Res.data.slice(0, 5);
    const expectedBcc0 = (cl1[0] ^ cl1[1] ^ cl1[2] ^ cl1[3]) & 0xFF;
    const rawBcc0 = cl1[4] & 0xFF;
    const bcc0Valid = expectedBcc0 === rawBcc0;
    const isCascade = cl1[0] === 0x88;

    // Force CL1 SELECT: 93 70 + cl1[0..4] (including raw/corrupted BCC0!) + 2B CRC_A
    const sel1Body = concatBytes(new Uint8Array([0x93, 0x70]), cl1);
    const sel1Frame = concatBytes(sel1Body, computeIso14443aCrc(sel1Body));
    const sak1Res = await drv.inCommunicateThru(sel1Frame, 400).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    const sak1 = (sak1Res.status === 0 && sak1Res.data.length >= 1) ? sak1Res.data[0] : null;

    if (!isCascade) {
      const uid4 = cl1.slice(0, 4);
      if (!keepSelected) await restore();
      return {
        present: true,
        uidLength: 4,
        uid: uid4,
        uidHex: fmtHex(uid4),
        atqa,
        atqaHex: fmtHex(atqa),
        cl1,
        rawBcc0,
        expectedBcc0,
        bccValid: bcc0Valid,
        sak: sak1,
        sakHex: sak1 !== null ? sak1.toString(16).toUpperCase().padStart(2, '0') : '',
        selected: sak1 !== null,
        restore,
      };
    }

    // 7-byte Cascade Level 2: 95 20 -> [u3, u4, u5, u6, rawBcc1]
    const cl2Res = await drv.inCommunicateThru(new Uint8Array([0x95, 0x20]), 400).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    if (cl2Res.status !== 0 || cl2Res.data.length < 5) {
      if (!keepSelected) await restore();
      return {
        present: true,
        uidLength: 7,
        uid: cl1.slice(1, 4),
        uidHex: fmtHex(cl1.slice(1, 4)),
        atqa,
        atqaHex: fmtHex(atqa),
        cl1,
        rawBcc0,
        expectedBcc0,
        bccValid: bcc0Valid,
        cl2Failed: true,
        selected: false,
        restore,
      };
    }
    const cl2 = cl2Res.data.slice(0, 5);
    const expectedBcc1 = (cl2[0] ^ cl2[1] ^ cl2[2] ^ cl2[3]) & 0xFF;
    const rawBcc1 = cl2[4] & 0xFF;
    const bcc1Valid = expectedBcc1 === rawBcc1;
    const sel2Body = concatBytes(new Uint8Array([0x95, 0x70]), cl2);
    const sel2Frame = concatBytes(sel2Body, computeIso14443aCrc(sel2Body));
    const sak2Res = await drv.inCommunicateThru(sel2Frame, 400).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    const sak2 = (sak2Res.status === 0 && sak2Res.data.length >= 1) ? sak2Res.data[0] : null;
    const uid7 = concatBytes(cl1.slice(1, 4), cl2.slice(0, 4));
    if (!keepSelected) await restore();
    return {
      present: true,
      uidLength: 7,
      uid: uid7,
      uidHex: fmtHex(uid7),
      atqa,
      atqaHex: fmtHex(atqa),
      cl1,
      cl2,
      rawBcc0,
      expectedBcc0,
      rawBcc1,
      expectedBcc1,
      bcc0Valid,
      bcc1Valid,
      bccValid: bcc0Valid && bcc1Valid,
      sak: sak2,
      sakHex: sak2 !== null ? sak2.toString(16).toUpperCase().padStart(2, '0') : '',
      selected: sak2 !== null,
      restore,
    };
  } catch (err) {
    await restore();
    throw err;
  }
}

/**
 * Non-destructively probe a MIFARE or Type 2 card to detect:
 * - Soft-bricked Bad-BCC0/BCC1 or Bad-SAK (0x20/0x28 no-ATS) cards invisible to standard readers
 * - Magic Gen4 GTU (CF <pwd> 33)
 * - Magic Gen3 APDU (90 F0 CC CC 00)
 * - Magic Gen1a (7-bit 0x40 + 0x43 CIU backdoor)
 * - Magic Gen2 CUID (non-destructive same-bytes Block 0 write test via Key A & Key B) vs Locked FUID / Standard MIFARE
 * - Type 2 DirectWrite Magic NTAG / Ultralight (non-destructive Page 0 same-bytes write test)
 */
export async function probeMagicCardCapabilities(drv, {
  gen4PasswordHex = '00000000',
  keyHex = 'FFFFFFFFFFFF',
  keyBHex = '',
  candidateKeys = [],
  testBlock0Write = true,
} = {}) {
  const pwd = parseHex(gen4PasswordHex || '00000000');
  if (pwd.length !== 4) throw new Error('Gen4 GTU password must be 4 bytes (8 hex chars)');

  let targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 700).catch(() => []);
  let ratsBypassed = false;

  // If normal polling finds 0 targets, check if fAutomaticRATS choked on a bad SAK (0x20/0x28 without ATS)
  if (!targets.length) {
    if (typeof drv.setParameters === "function") await drv.setParameters(0x04).catch(() => {});
    try {
      const noRatsTargets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 600).catch(() => []);
      if (noRatsTargets.length) {
        targets = noRatsTargets;
        ratsBypassed = true;
      }
    } finally {
      if (typeof drv.setParameters === "function") await drv.setParameters(0x14).catch(() => {});
    }
  }

  // If still 0 targets, probe raw Layer-3 anticollision for corrupted Block 0 BCC0/BCC1
  if (!targets.length) {
    const rawScan = await scanRawIso14443aAnticollision(drv, { keepSelected: false }).catch(() => ({ present: false }));
    if (rawScan.present && rawScan.bccValid === false) {
      const bccNote = rawScan.uidLength === 7
        ? `BCC0=0x${rawScan.rawBcc0.toString(16).toUpperCase().padStart(2, '0')} (exp 0x${rawScan.expectedBcc0.toString(16).toUpperCase().padStart(2, '0')}), BCC1=0x${(rawScan.rawBcc1 ?? 0).toString(16).toUpperCase().padStart(2, '0')} (exp 0x${(rawScan.expectedBcc1 ?? 0).toString(16).toUpperCase().padStart(2, '0')})`
        : `BCC=0x${rawScan.rawBcc0.toString(16).toUpperCase().padStart(2, '0')} (expected 0x${rawScan.expectedBcc0.toString(16).toUpperCase().padStart(2, '0')})`;
      return {
        detectedGen: 'bricked_bcc',
        detected: 'bricked_bcc',
        isBricked: true,
        brickReason: 'bad_bcc',
        label: `Soft-Bricked Tag (Corrupted Block 0 ${bccNote})`,
        detail: `Soft-bricked UID ${rawScan.uidHex}: ${bccNote} — ready for Unbricker recovery`,
        uid: rawScan.uidHex,
        atqaHex: rawScan.atqaHex,
        sakHex: rawScan.sakHex,
        rawAnticoll: rawScan,
      };
    }
    // Also test Gen1a backdoor even if standard anticollision completely failed (e.g. ATQA=00 00)
    const g1Blind = await unlockGen1aMagic(drv).catch(() => ({ unlocked: false }));
    if (g1Blind.unlocked) {
      if (g1Blind.restore) await g1Blind.restore();
      return {
        detectedGen: 'gen1a',
        detected: 'gen1a',
        isBricked: true,
        brickReason: 'bad_atqa_or_bcc_gen1a',
        label: 'Soft-Bricked Magic Gen1a (0x40/0x43 Backdoor Responded)',
        detail: 'Soft-bricked Magic Gen1a (anticollision broken, 0x40/0x43 backdoor active — ready to unbrick)',
        uid: rawScan.uidHex || '',
      };
    }
    return {
      detectedGen: 'none',
      detected: 'none',
      label: 'No Card Detected on Reader Coil',
      detail: 'No ISO 14443-A or Magic tag responded on the RF coil',
      uid: '',
    };
  }

  if (ratsBypassed) {
    const t = targets[0];
    return {
      detectedGen: 'bricked_sak_rats',
      detected: 'bricked_sak_rats',
      isBricked: true,
      brickReason: 'bad_sak_no_ats',
      label: `Soft-Bricked SAK 0x${t.sak.toString(16).toUpperCase().padStart(2, '0')} (ISO-DEP Bit Set Without ATS)`,
      detail: `Soft-bricked UID ${fmtHex(t.uid)}: SAK=0x${t.sak.toString(16).toUpperCase().padStart(2, '0')} stalls readers on RATS (E0 80) — ready for Unbricker recovery`,
      uid: fmtHex(t.uid),
      sakHex: t.sak.toString(16).toUpperCase().padStart(2, '0'),
    };
  }

  const t = targets[0];
  // 1. Test Gen4 GTU GetConfig / Revision: CF <pwd4> 33
  const g4Cmd = concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0x33]));
  const r4 = await drv.inDataExchange(t.tg, g4Cmd, 400).catch(() => ({ status: 1, data: new Uint8Array(0) }));
  if (r4.status === 0 && r4.data.length >= 2 && (r4.data[0] === 0x00 || (r4.data[r4.data.length - 2] === 0x90 && r4.data[r4.data.length - 1] === 0x00))) {
    return {
      detectedGen: 'gen4',
      detected: 'gen4',
      label: 'Magic Gen4 GTU (Ultimate Magic Card)',
      detail: 'Magic Gen4 GTU (Ultimate Magic Card)',
      uid: fmtHex(t.uid),
      configHex: fmtHex(r4.data),
    };
  }

  // 2. Test Gen3 Direct APDU / Unauthenticated Block 0 Read (90 F0 CC CC 00)
  const r3 = await drv.inDataExchange(t.tg, new Uint8Array([0x90, 0xF0, 0xCC, 0xCC, 0x00]), 350).catch(() => ({ status: 1, data: new Uint8Array(0) }));
  if (r3.status === 0 && r3.data.length >= 16) {
    return {
      detectedGen: 'gen3',
      detected: 'gen3',
      label: 'Magic Gen3 (APDU 90F0CCCC Direct Clone Card)',
      detail: 'Magic Gen3 (APDU 90F0CCCC Direct Clone Card)',
      uid: fmtHex(t.uid),
      block0Hex: fmtHex(r3.data.slice(0, 16)),
    };
  }

  // 3. Test Gen1a 7-bit 0x40 + 0x43 backdoor
  const g1 = await unlockGen1aMagic(drv).catch(() => ({ unlocked: false }));
  if (g1.unlocked) {
    if (g1.restore) await g1.restore();
    return {
      detectedGen: 'gen1a',
      detected: 'gen1a',
      label: 'Magic Gen1a (7-bit 0x40 + 0x43 Backdoor)',
      detail: 'Magic Gen1a (7-bit 0x40 + 0x43 Backdoor)',
      uid: fmtHex(t.uid),
    };
  }

  // 4. Non-destructive Gen2 CUID Direct-Write Block 0 test (rewrites exact existing Block 0 bytes via Key A & Key B)
  if (testBlock0Write && t.uid.length === 4 && (t.sak === 0x08 || t.sak === 0x18 || t.sak === 0x09 || t.sak === 0x88)) {
    const keys = buildSector0KeyCandidates({ keyHex, keyBHex, candidateKeys });
    let readBlock0 = null;
    let authedAny = false;
    let writableViaKeyA = false;
    let writableViaKeyB = false;
    let matchedKeyA = '';
    let matchedKeyB = '';

    for (const keyBytes of keys) {
      const kHex = fmtHexCompact(keyBytes);
      for (const kt of ['A', 'B']) {
        const rePoll = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 600).catch(() => []);
        if (!rePoll.length) break;
        const cur = rePoll[0];
        const uid4 = cur.uid.slice(-4);
        const authCmd = kt === 'B' ? MIFARE_CMD_AUTH_B : MIFARE_CMD_AUTH_A;
        const auth = await drv.inDataExchange(cur.tg, concatBytes(new Uint8Array([authCmd, 0x00]), keyBytes, uid4), 400)
          .catch(() => ({ status: 1, data: new Uint8Array(0) }));
        if (auth.status !== 0) continue;
        authedAny = true;

        const rd = await drv.inDataExchange(cur.tg, new Uint8Array([MIFARE_CMD_READ, 0x00]), 400)
          .catch(() => ({ status: 1, data: new Uint8Array(0) }));
        if (rd.status !== 0 || rd.data.length < 16) continue;
        const b0 = rd.data.slice(0, 16);
        // Sanity check: only rewrite identical Block 0 if its UID & BCC are self-consistent
        if (!equalBytes(b0.slice(0, 4), uid4) || ((b0[0] ^ b0[1] ^ b0[2] ^ b0[3]) & 0xFF) !== b0[4]) {
          continue;
        }
        readBlock0 = b0;
        const wr = await drv.inDataExchange(cur.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, 0x00]), b0), 450)
          .catch(() => ({ status: 1, data: new Uint8Array(0) }));
        if (wr.status === 0) {
          if (kt === 'A') { writableViaKeyA = true; matchedKeyA = kHex; }
          else { writableViaKeyB = true; matchedKeyB = kHex; }
        }
      }
      if (writableViaKeyA || writableViaKeyB) break;
    }

    if (writableViaKeyA || writableViaKeyB) {
      const viaList = [
        writableViaKeyA ? `Key A (${matchedKeyA})` : '',
        writableViaKeyB ? `Key B (${matchedKeyB})` : '',
      ].filter(Boolean).join(' & ');
      return {
        detectedGen: 'gen2',
        detected: 'gen2',
        subType: 'gen2_cuid',
        isCuidWritable: true,
        writableViaKeyA,
        writableViaKeyB,
        matchedKeyHex: matchedKeyA || matchedKeyB,
        matchedKeyType: writableViaKeyA ? 'A' : 'B',
        bambuAmsSafe: false,
        block0Hex: readBlock0 ? fmtHex(readBlock0) : '',
        label: `Magic Gen2 CUID (Block 0 Direct-Writable via ${viaList})`,
        detail: `Magic Gen2 CUID verified — Block 0 accepts direct writes via ${viaList} (note: Bambu AMS active Block-0 probe can overwrite unlocked CUID tags)`,
        uid: fmtHex(t.uid),
      };
    }

    if (authedAny && readBlock0) {
      return {
        detectedGen: 'standard_locked',
        detected: 'standard_locked',
        isCuidWritable: false,
        bambuAmsSafe: true,
        block0Hex: fmtHex(readBlock0),
        label: 'Standard MIFARE Classic or Locked FUID / UFUID (Block 0 Read-Only)',
        detail: 'Block 0 rejected direct writes under both Key A and Key B (standard MIFARE Classic or locked FUID/UFUID; safe against Bambu AMS Block-0 bricking)',
        uid: fmtHex(t.uid),
      };
    }
  }

  // 5. Non-destructive Type 2 DirectWrite Magic NTAG / Ultralight check (7-byte UID, SAK=0x00)
  if (testBlock0Write && t.uid.length === 7 && t.sak === 0x00) {
    const rePoll = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 600).catch(() => []);
    if (rePoll.length) {
      const rd = await drv.inDataExchange(rePoll[0].tg, new Uint8Array([MIFARE_CMD_READ, 0x00]), 400)
        .catch(() => ({ status: 1, data: new Uint8Array(0) }));
      if (rd.status === 0 && rd.data.length >= 16) {
        const page0 = rd.data.slice(0, 4);
        const expBcc0 = (0x88 ^ t.uid[0] ^ t.uid[1] ^ t.uid[2]) & 0xFF;
        if (equalBytes(page0.slice(0, 3), t.uid.slice(0, 3)) && page0[3] === expBcc0) {
          const wr = await drv.inDataExchange(rePoll[0].tg, concatBytes(new Uint8Array([MIFARE_CMD_UL_WRITE, 0x00]), page0), 400)
            .catch(() => ({ status: 1, data: new Uint8Array(0) }));
          if (wr.status === 0) {
            return {
              detectedGen: 'type2_directwrite',
              detected: 'type2_directwrite',
              isCuidWritable: true,
              label: 'Type 2 DirectWrite Magic NTAG / Ultralight (Page 0 UID Writable)',
              detail: 'Type 2 DirectWrite Magic tag — Page 0..2 UID/BCC0/BCC1 accept standard 0xA2 writes',
              uid: fmtHex(t.uid),
            };
          }
        }
      }
    }
  }

  return {
    detectedGen: 'gen2_or_standard',
    detected: 'gen2_or_standard',
    label: 'Standard Tag or Gen2 CUID (Sector 0 Key Required to Verify Block 0 Write)',
    detail: 'No Gen1a/Gen3/Gen4 backdoor responded; provide Sector 0 key to verify Gen2 CUID Block 0 writability',
    uid: fmtHex(t.uid),
  };
}

export async function writeMagicUid(drv, {
  mode = 'gen2',
  uidHex,
  sakHex = '08',
  atqaHex = '0400',
  keyHex = 'FFFFFFFFFFFF',
  keyBHex = '',
  keyType = 'auto', // 'auto' (tries Key A then Key B) | 'A' | 'B'
  candidateKeys = [],
  gen4PasswordHex = '00000000',
  rawBlock0Hex = '',
} = {}) {
  const block0 = rawBlock0Hex ? parseHex(rawBlock0Hex) : (mode === 'gen4' ? buildGen4Block0(uidHex, sakHex, atqaHex) : buildBlock0(uidHex, sakHex, atqaHex));

  // Temporarily disable fAutomaticRATS so cards currently carrying SAK=0x20/0x28 without ATS can still be selected & rewritten
  const pollTarget = async (timeoutMs = 1200) => {
    let list = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), timeoutMs).catch(() => []);
    if (!list.length) {
      if (typeof drv.setParameters === "function") await drv.setParameters(0x04).catch(() => {});
      list = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), timeoutMs).catch(() => []);
    }
    return list;
  };

  try {
    if (mode === 'gen3') {
      const targets = await pollTarget(1200);
      if (!targets.length) throw new PN532Error('No Gen3 Magic Card detected');
      const t = targets[0];
      const apdu = concatBytes(new Uint8Array([0x90, 0xF0, 0xCC, 0xCC, 0x10]), block0);
      let wr = await drv.inDataExchange(t.tg, apdu, 600).catch(() => ({ status: 1, data: new Uint8Array(0) }));
      if (wr.status !== 0) {
        wr = await drv.inCommunicateThru(apdu, 600);
      }
      const okSw = wr.status === 0 && (
        !wr.data.length
        || wr.data[0] === 0x0A
        || (wr.data.length >= 2 && wr.data[wr.data.length - 2] === 0x90 && wr.data[wr.data.length - 1] === 0x00)
      );
      if (!okSw) throw new PN532Error('Gen3 APDU (90 F0 CC CC 10) Block 0 write rejected');
      drv.log.add(`Wrote Gen3 APDU Magic Block 0 (UID=${fmtHex(block0.slice(0, 4))})`, { level: 'warn', category: 'tag', tx: block0 });
      return {
        mode: 'gen3',
        uid: fmtHex(block0.slice(0, 4)),
        bcc: `0x${block0[4].toString(16).toUpperCase().padStart(2, '0')}`,
        block0Hex: fmtHex(block0),
      };
    }

    if (mode === 'gen4') {
      const pwd = parseHex(gen4PasswordHex || '00000000');
      if (pwd.length !== 4) throw new Error('Gen4 GTU password must be 4 bytes (8 hex chars)');
      const uidRaw = uidHex ? parseHex(uidHex) : block0.slice(0, 4);
      const targets = await pollTarget(1200);
      if (!targets.length) throw new PN532Error('No Gen4 GTU Magic Card detected');
      const t = targets[0];
      const uidLenCode = uidRaw.length === 7 ? 0x01 : 0x00;
      await drv.inDataExchange(t.tg, concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0x6A, uidLenCode])), 500).catch(() => {});
      const cmd = concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0xCD, 0x00]), block0);
      const wr = await drv.inDataExchange(t.tg, cmd, 600);
      const okG4 = wr.status === 0 && (
        !wr.data.length
        || wr.data[0] === 0x00
        || (wr.data.length >= 2 && wr.data[wr.data.length - 2] === 0x90 && wr.data[wr.data.length - 1] === 0x00)
      );
      if (!okG4) throw new PN532Error('Gen4 GTU (CF <pwd> CD 00) Block 0 write rejected (check 4-byte Gen4 password)');
      drv.log.add(`Wrote Gen4 GTU Magic Block 0 (UID=${fmtHex(uidRaw)})`, { level: 'warn', category: 'tag', tx: block0 });
      return {
        mode: 'gen4',
        uid: fmtHex(uidRaw),
        bcc: uidRaw.length === 4 ? `0x${block0[4].toString(16).toUpperCase().padStart(2, '0')}` : '7B-Cascade',
        block0Hex: fmtHex(block0),
      };
    }

    if (mode === 'gen1a') {
      const ul = await unlockGen1aMagic(drv);
      if (!ul.unlocked) throw new PN532Error(`Gen1a unlock failed: ${ul.reason}`);
      try {
        const w1 = await drv.inCommunicateThru(new Uint8Array([MIFARE_CMD_WRITE_16, 0x00]), 500);
        if (w1.status !== 0 && (!w1.data.length || (w1.data[0] & 0x0F) !== 0x0A)) {
          throw new PN532Error(`Gen1a Block 0 write cmd rejected: ${errorName(w1.status)}`);
        }
        const w2 = await drv.inCommunicateThru(block0, 500);
        if (w2.status !== 0 && (!w2.data.length || (w2.data[0] & 0x0F) !== 0x0A)) {
          throw new PN532Error(`Gen1a Block 0 data write failed: ${errorName(w2.status)}`);
        }
        drv.log.add(`Wrote Gen1a Magic Block 0 (UID=${fmtHex(block0.slice(0, 4))}, BCC=0x${block0[4].toString(16).toUpperCase()})`, {
          level: 'warn', category: 'tag', tx: block0,
        });
        return { mode: 'gen1a', uid: fmtHex(block0.slice(0, 4)), bcc: `0x${block0[4].toString(16).toUpperCase().padStart(2, '0')}`, block0Hex: fmtHex(block0) };
      } finally {
        if (ul.restore) await ul.restore();
      }
    }

    // Gen2 (CUID): Supports Key A, Key B, or automatic Key A -> Key B fallback (e.g. 878787 / Bambu Sector 0 ACLs)
    const primaryKey = parseHex(keyHex);
    if (primaryKey.length !== 6) throw new Error('Gen2 Auth key must be 6 bytes (12 hex chars)');
    const attempts = [];
    const normKt = String(keyType || 'auto').toUpperCase();
    if (normKt === 'A') {
      attempts.push({ kt: 'A', key: primaryKey });
    } else if (normKt === 'B') {
      const kb = keyBHex ? parseHex(keyBHex) : primaryKey;
      if (kb.length !== 6) throw new Error('Gen2 Auth Key B must be 6 bytes (12 hex chars)');
      attempts.push({ kt: 'B', key: kb });
    } else {
      // 'auto': try primary Key A, then Key B (explicit keyBHex or primaryKey), plus candidateKeys / factory FFFFFFFFFFFF
      attempts.push({ kt: 'A', key: primaryKey });
      if (keyBHex && parseHex(keyBHex).length === 6) {
        attempts.push({ kt: 'B', key: parseHex(keyBHex) });
      }
      attempts.push({ kt: 'B', key: primaryKey });
      for (const extra of buildSector0KeyCandidates({ keyHex, keyBHex, candidateKeys })) {
        if (!equalBytes(extra, primaryKey)) {
          attempts.push({ kt: 'A', key: extra });
          attempts.push({ kt: 'B', key: extra });
        }
      }
    }

    let sawTarget = false;
    let lastAuthErr = null;
    let lastWriteErr = null;

    for (const att of attempts) {
      const targets = await pollTarget(1200);
      if (!targets.length) continue;
      sawTarget = true;
      const t = targets[0];
      const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
      const cmdByte = att.kt === 'B' ? MIFARE_CMD_AUTH_B : MIFARE_CMD_AUTH_A;
      const auth = await drv.inDataExchange(t.tg, concatBytes(new Uint8Array([cmdByte, 0x00]), att.key, uid4));
      if (auth.status !== 0) {
        lastAuthErr = auth.status;
        continue;
      }
      const wr = await drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, 0x00]), block0));
      if (wr.status !== 0) {
        lastWriteErr = wr.status;
        continue;
      }
      const usedKeyHex = fmtHexCompact(att.key);
      drv.log.add(`Wrote Gen2 CUID Block 0 via Key ${att.kt} (UID=${fmtHex(block0.slice(0, 4))}, BCC=0x${block0[4].toString(16).toUpperCase()})`, {
        level: 'warn', category: 'tag', tx: block0,
      });
      return {
        mode: 'gen2',
        authKeyTypeUsed: att.kt,
        authKeyHexUsed: usedKeyHex,
        uid: fmtHex(block0.slice(0, 4)),
        bcc: `0x${block0[4].toString(16).toUpperCase().padStart(2, '0')}`,
        block0Hex: fmtHex(block0),
      };
    }

    if (!sawTarget) throw new PN532Error('No Gen2 Magic Card detected');
    if (lastWriteErr !== null) {
      throw new PN532Error(`Gen2 Block 0 write failed across Key A/B (is this a writable Gen2 CUID card?): ${errorName(lastWriteErr)}`, lastWriteErr);
    }
    throw new PN532Error(`Gen2 Block 0 Auth failed: ${errorName(lastAuthErr ?? 0x14)}`, lastAuthErr ?? 0x14);
  } finally {
    if (typeof drv.setParameters === "function") await drv.setParameters(0x14).catch(() => {});
  }
}

/**
 * Dump all 64 blocks (1024 bytes) of a Gen1a Magic MIFARE Classic 1K card via the 7-bit 0x40/0x43 backdoor
 * without needing any sector authentication keys.
 */
export async function readGen1aBackdoorDump(drv) {
  const ul = await unlockGen1aMagic(drv);
  if (!ul.unlocked) throw new PN532Error(`Gen1a backdoor unlock failed: ${ul.reason}`);
  try {
    const out = new Uint8Array(64 * 16);
    for (let blk = 0; blk < 64; blk++) {
      const r = await drv.inCommunicateThru(new Uint8Array([MIFARE_CMD_READ, blk]), 500);
      if (r.status !== 0 || r.data.length < 16) {
        throw new PN532Error(`Gen1a backdoor read failed at block ${blk}: ${errorName(r.status)}`, r.status);
      }
      out.set(r.data.slice(0, 16), blk * 16);
    }
    drv.log.add('Dumped 64 blocks (1024B) via Gen1a Magic backdoor', { level: 'tag', category: 'tag' });
    return out;
  } finally {
    if (ul.restore) await ul.restore();
  }
}

/**
 * Write any 16-byte block on a Gen1a Magic card via the 7-bit 0x40/0x43 backdoor (bypasses sector keys).
 */
export async function writeGen1aBlock(drv, blockNum, dataHex) {
  const data = parseHex(dataHex);
  if (data.length !== 16) throw new Error('MIFARE Classic block must be exactly 16 bytes (32 hex chars)');
  const isTrailer = (blockNum < 128 && blockNum % 4 === 3) || (blockNum >= 128 && (blockNum - 128) % 16 === 15);
  if (isTrailer) {
    const decoded = decodeMifareAccessBits(data[6], data[7], data[8]);
    if (!decoded.valid) {
      throw new PN532Error(`Refusing to write invalid MIFARE access bits (${fmtHex(data.slice(6, 9))}) to trailer block ${blockNum} - inverted complement bits do not match`);
    }
  }
  const ul = await unlockGen1aMagic(drv);
  if (!ul.unlocked) throw new PN532Error(`Gen1a backdoor unlock failed: ${ul.reason}`);
  try {
    const w1 = await drv.inCommunicateThru(new Uint8Array([MIFARE_CMD_WRITE_16, blockNum & 0xFF]), 500);
    if (w1.status !== 0 && (!w1.data.length || (w1.data[0] & 0x0F) !== 0x0A)) {
      throw new PN532Error(`Gen1a block ${blockNum} write cmd rejected: ${errorName(w1.status)}`);
    }
    const w2 = await drv.inCommunicateThru(data, 500);
    if (w2.status !== 0 && (!w2.data.length || (w2.data[0] & 0x0F) !== 0x0A)) {
      throw new PN532Error(`Gen1a block ${blockNum} write data failed: ${errorName(w2.status)}`);
    }
    drv.log.add(`Wrote block ${blockNum} via Gen1a Magic backdoor`, { level: 'warn', category: 'tag', tx: data });
    return { block: blockNum, hex: fmtHex(data), mode: 'gen1a' };
  } finally {
    if (ul.restore) await ul.restore();
  }
}

/**
 * Dump all blocks (64 for 1K, 128 for 2K, 256 for 4K) of a Gen4 GTU Ultimate Magic Card via CF <pwd4> CE <blk>
 * without needing any MIFARE sector keys.
 */
export async function readGen4MagicDump(drv, { passwordHex = '00000000', totalBlocks = 64 } = {}) {
  const pwd = parseHex(passwordHex || '00000000');
  if (pwd.length !== 4) throw new Error('Gen4 GTU password must be 4 bytes (8 hex chars)');
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
  if (!targets.length) throw new PN532Error('No Gen4 GTU Magic Card detected');
  const tg = targets[0].tg;
  const out = new Uint8Array(totalBlocks * 16);
  for (let blk = 0; blk < totalBlocks; blk++) {
    const cmd = concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0xCE, blk & 0xFF]));
    const r = await drv.inDataExchange(tg, cmd, 500);
    if (r.status !== 0 || r.data.length < 16) {
      throw new PN532Error(`Gen4 GTU read failed at block ${blk} (check Gen4 password)`);
    }
    // Gen4 returns either [0x00, ...16B] or [...16B, 0x90, 0x00] or raw 16B
    const slice = (r.data.length === 17 && r.data[0] === 0x00) ? r.data.slice(1, 17) : r.data.slice(0, 16);
    out.set(slice, blk * 16);
  }
  drv.log.add(`Dumped ${totalBlocks} blocks (${out.length}B) via Gen4 GTU password`, { level: 'tag', category: 'tag' });
  return out;
}

/**
 * Write any 16-byte block on a Gen4 GTU Ultimate Magic Card via CF <pwd4> CD <blk> <16B> (with C1/C2/C3 trailer guard).
 */
export async function writeGen4MagicBlock(drv, blockNum, dataHex, { passwordHex = '00000000' } = {}) {
  const pwd = parseHex(passwordHex || '00000000');
  if (pwd.length !== 4) throw new Error('Gen4 GTU password must be 4 bytes (8 hex chars)');
  const data = parseHex(dataHex);
  if (data.length !== 16) throw new Error('MIFARE Classic block must be 16 bytes (32 hex chars)');
  const isTrailer = (blockNum < 128 && blockNum % 4 === 3) || (blockNum >= 128 && (blockNum - 128) % 16 === 15);
  if (isTrailer) {
    const decoded = decodeMifareAccessBits(data[6], data[7], data[8]);
    if (!decoded.valid) {
      throw new PN532Error(`Refusing to write invalid MIFARE access bits (${fmtHex(data.slice(6, 9))}) to trailer block ${blockNum}`);
    }
  }
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
  if (!targets.length) throw new PN532Error('No Gen4 GTU Magic Card detected');
  const cmd = concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0xCD, blockNum & 0xFF]), data);
  const r = await drv.inDataExchange(targets[0].tg, cmd, 500);
  const ok = r.status === 0 && (!r.data.length || r.data[0] === 0x00 || (r.data.length >= 2 && r.data[r.data.length - 2] === 0x90));
  if (!ok) throw new PN532Error(`Gen4 GTU block ${blockNum} write rejected`);
  drv.log.add(`Wrote block ${blockNum} via Gen4 GTU`, { level: 'warn', category: 'tag', tx: data });
  return { block: blockNum, hex: fmtHex(data), mode: 'gen4' };
}

/**
 * Configure Gen4 GTU shadow mode (0x00 = Standard, 0x01 = High-speed Pre-Restore, 0x02 = Read-Only Split) and UID length.
 */
export async function configureGen4Gtu(drv, { passwordHex = '00000000', uidLength = 4, shadowMode = 0 } = {}) {
  const pwd = parseHex(passwordHex || '00000000');
  if (pwd.length !== 4) throw new Error('Gen4 GTU password must be 4 bytes (8 hex chars)');
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
  if (!targets.length) throw new PN532Error('No Gen4 GTU Magic Card detected');
  const tg = targets[0].tg;
  const uidCode = uidLength === 10 ? 0x02 : (uidLength === 7 ? 0x01 : 0x00);
  const r1 = await drv.inDataExchange(tg, concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0x6A, uidCode])), 500);
  if (r1.status !== 0) throw new PN532Error('Gen4 GTU UID-length configuration rejected');
  const r2 = await drv.inDataExchange(tg, concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0xFE, shadowMode & 0xFF])), 500);
  if (r2.status !== 0) throw new PN532Error('Gen4 GTU shadow-mode configuration rejected');
  drv.log.add(`Configured Gen4 GTU (UID=${uidLength}B, ShadowMode=${shadowMode})`, { level: 'warn', category: 'tag' });
  return { uidLength, shadowMode };
}

// =============================================================================
// SOFT-BRICKED MAGIC CARD UNBRICKER (Bad-BCC Gen2 CUID Crypto1 / Gen1a / Bad-SAK / Type 2 DirectWrite)
// =============================================================================

async function transceiveRaw9BitCrypto1(drv, packedFrame, timeoutMs = 450) {
  await drv.writeRegister([[CIU_BIT_FRAMING, packedFrame.txLastBits & 0x07]]);
  const res = await drv.inCommunicateThru(packedFrame.frame, timeoutMs);
  const ctrl = await drv.readRegister([CIU_CONTROL]);
  const rxLastBits = (ctrl[CIU_CONTROL] ?? 0x00) & SYMBOL_RX_LAST_BITS;
  return { status: res.status, data: res.data, rxLastBits };
}

/**
 * Attempt to rewrite Block 0 on a Bad-BCC Gen2 CUID card using raw ISO 14443-A anticollision (ignoring BCC)
 * followed by pure-JS Crypto1 authentication & 9-bit parity-disabled bitstreams over CIU_ManualRCV (0x630D).
 */
async function unbrickBadBccCuidViaSoftwareCrypto1(drv, block0, keys) {
  const nrBytes = new Uint8Array([0x53, 0x32, 0xA5, 0x5A]);
  for (const keyBytes of keys) {
    for (const kt of ['A', 'B']) {
      const scan = await scanRawIso14443aAnticollision(drv, { keepSelected: true });
      if (!scan.present || !scan.selected || scan.uidLength !== 4) {
        if (scan.restore) await scan.restore();
        continue;
      }
      try {
        const uid = scan.uid;
        const uidWord = (((uid[0] << 24) | (uid[1] << 16) | (uid[2] << 8) | uid[3]) >>> 0);
        const authOpcode = kt === 'B' ? MIFARE_CMD_AUTH_B : MIFARE_CMD_AUTH_A;
        const authBody = new Uint8Array([authOpcode, 0x00]);
        const authFrame = concatBytes(authBody, computeIso14443aCrc(authBody));

        // 1. Send plaintext MIFARE Auth (60 00 / 61 00 + CRC_A) with normal hardware parity, RxCRC off -> receive 4B plaintext nt
        await drv.writeRegister([[CIU_BIT_FRAMING, 0x00]]);
        const ntRes = await drv.inCommunicateThru(authFrame, 450);
        if (ntRes.status !== 0 || ntRes.data.length < 4) continue;
        const ntBytes = ntRes.data.slice(0, 4);
        const ntWord = (((ntBytes[0] << 24) | (ntBytes[1] << 16) | (ntBytes[2] << 8) | ntBytes[3]) >>> 0);

        // 2. Initialize software Crypto1 LFSR with candidate key and feed (uid ^ nt)
        const cipher = new Crypto1Cipher(keyBytes);
        cipher.clockWordBe((uidWord ^ ntWord) >>> 0, false);

        // 3. Build 8-byte {nr}{ar} where ar = prng_successor(nt, 64), feeding nr[0..3] into LFSR
        const arWord = crypto1PrngSuccessor(ntWord, 64);
        const arBytes = new Uint8Array([
          (arWord >>> 24) & 0xFF, (arWord >>> 16) & 0xFF, (arWord >>> 8) & 0xFF, arWord & 0xFF,
        ]);
        const nrarPlain = concatBytes(nrBytes, arBytes);
        const nrarEnc = cipher.encryptFrame(nrarPlain, nrBytes); // 72 bits = exact 9 bytes (txLastBits = 0)

        // Enable CIU_ManualRCV ParityDisable (0x10) so PN532 sends/receives raw 9-bit Crypto1 frames verbatim
        const curMrcv = (await drv.readRegister([CIU_MANUAL_RCV]))[CIU_MANUAL_RCV] ?? 0x00;
        await drv.writeRegister([[CIU_MANUAL_RCV, curMrcv | SYMBOL_PARITY_DISABLE]]);

        const atRaw = await transceiveRaw9BitCrypto1(drv, nrarEnc.packed, 450);
        if (atRaw.status !== 0 || atRaw.data.length < 4) continue;
        const atUnpacked = unpack9BitParityStream(atRaw.data, atRaw.rxLastBits);
        if (atUnpacked.bytes.length < 4) continue;
        const atDec = cipher.decryptFrame(atUnpacked.bytes.slice(0, 4), atUnpacked.parityBits.slice(0, 4), false);
        const expectedAt = crypto1PrngSuccessor(ntWord, 96);
        const gotAt = (((atDec.plainBytes[0] << 24) | (atDec.plainBytes[1] << 16) | (atDec.plainBytes[2] << 8) | atDec.plainBytes[3]) >>> 0);
        if (gotAt !== expectedAt || !atDec.parityOk) continue;

        // 4. Authenticated! Send encrypted MIFARE Write Block 0 command: [0xA0, 0x00, crc0, crc1] (36 bits)
        const wrCmdPlain = concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, 0x00]), computeIso14443aCrc(new Uint8Array([MIFARE_CMD_WRITE_16, 0x00])));
        const wrCmdEnc = cipher.encryptFrame(wrCmdPlain);
        const ack1 = await transceiveRaw9BitCrypto1(drv, wrCmdEnc.packed, 450);
        if (ack1.status !== 0 || !ack1.data.length) continue;
        const ack1Nib = cipher.decryptNibble(ack1.data[0] & 0x0F);
        if (ack1Nib !== 0x0A) continue;

        // 5. Send encrypted 16-byte replacement Block 0 + 2B CRC_A (18 bytes * 9 bits = 162 bits)
        const wrDataPlain = concatBytes(block0, computeIso14443aCrc(block0));
        const wrDataEnc = cipher.encryptFrame(wrDataPlain);
        const ack2 = await transceiveRaw9BitCrypto1(drv, wrDataEnc.packed, 500);
        if (ack2.status !== 0 || !ack2.data.length) continue;
        const ack2Nib = cipher.decryptNibble(ack2.data[0] & 0x0F);
        if (ack2Nib !== 0x0A) continue;

        return {
          ok: true,
          method: `gen2_cuid_raw_crypto1_key_${kt.toLowerCase()}`,
          keyTypeUsed: kt,
          keyHexUsed: fmtHexCompact(keyBytes),
          previousUidHex: scan.uidHex,
          previousBadBccHex: `0x${scan.rawBcc0.toString(16).toUpperCase().padStart(2, '0')}`,
        };
      } finally {
        if (scan.restore) await scan.restore();
      }
    }
  }
  return { ok: false };
}

/**
 * Rescue a soft-bricked Magic Card (corrupted Block 0 BCC, invalid SAK=0x20/0x28 stalling RATS,
 * bad ATQA on Gen1a, Gen3/Gen4 corrupted Block 0, or Bad-BCC0/BCC1 Type 2 DirectWrite NTAG/Ultralight).
 */
export async function unbrickMagicCard(drv, {
  strategy = 'auto', // 'auto' | 'gen1a' | 'gen2_cuid' | 'gen3' | 'gen4' | 'type2_directwrite'
  targetUidHex = '01020304',
  sakHex = '08',
  atqaHex = '0400',
  keyHex = 'FFFFFFFFFFFF',
  keyBHex = '',
  candidateKeys = [],
  gen4PasswordHex = '00000000',
  rawBlock0Hex = '',
} = {}) {
  const strat = String(strategy || 'auto').toLowerCase();
  const attempted = [];

  // Handle explicit 7-byte Type 2 DirectWrite UID or auto-detected 7-byte Type 2 tag
  const cleanTargetUid = parseHex(targetUidHex || '01020304');
  const is7ByteUid = cleanTargetUid.length === 7;
  const block0 = (!is7ByteUid || rawBlock0Hex)
    ? (rawBlock0Hex ? parseHex(rawBlock0Hex) : buildBlock0(targetUidHex || '01020304', sakHex, atqaHex))
    : null;
  if (block0 && block0.length !== 16) {
    throw new Error('Replacement Block 0 must be exactly 16 bytes (32 hex chars)');
  }
  const keys = buildSector0KeyCandidates({ keyHex, keyBHex, candidateKeys });
  const pwd4 = parseHex(gen4PasswordHex || '00000000');

  const finalizeVerify = async (methodLabel, details = {}) => {
    if (typeof drv.setParameters === "function") await drv.setParameters(0x14).catch(() => {});
    if (typeof drv.setRfField === "function") await drv.setRfField(false).catch(() => {});
    await sleep(18);
    if (typeof drv.setRfField === "function") await drv.setRfField(true).catch(() => {});
    const check = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 900).catch(() => []);
    const verifiedUid = check.length ? fmtHex(check[0].uid) : (block0 ? fmtHex(block0.slice(0, 4)) : fmtHex(cleanTargetUid));
    drv.log.add(`Unbricked Magic tag via ${methodLabel} -> verified UID ${verifiedUid}`, {
      level: 'warn',
      category: 'tag',
    });
    return {
      unbricked: true,
      verified: check.length > 0,
      method: methodLabel,
      uid: verifiedUid,
      sak: check.length ? `0x${check[0].sak.toString(16).toUpperCase().padStart(2, '0')}` : sakHex,
      block0Hex: block0 ? fmtHex(block0) : '',
      attempted,
      ...details,
    };
  };

  // 1. Gen1a 7-bit 0x40 + 0x43 Backdoor Rescue (ignores ATQA, BCC, SAK, and Crypto1 completely)
  if ((strat === 'auto' || strat === 'gen1a') && block0) {
    attempted.push('gen1a_backdoor');
    const ul = await unlockGen1aMagic(drv).catch(() => ({ unlocked: false }));
    if (ul.unlocked) {
      try {
        const w1 = await drv.inCommunicateThru(new Uint8Array([MIFARE_CMD_WRITE_16, 0x00]), 500);
        const ok1 = w1.status === 0 || (w1.data.length && (w1.data[0] & 0x0F) === 0x0A);
        const w2 = ok1 ? await drv.inCommunicateThru(block0, 500) : { status: 1, data: new Uint8Array(0) };
        const ok2 = w2.status === 0 || (w2.data.length && (w2.data[0] & 0x0F) === 0x0A);
        if (ok1 && ok2) {
          if (ul.restore) await ul.restore();
          return finalizeVerify('Gen1a 0x40/0x43 CIU Backdoor');
        }
      } finally {
        if (ul.restore) await ul.restore();
      }
    }
  }

  // 2. Bad-SAK / No-ATS Rescue (SetParameters 0x04 disables fAutomaticRATS so SAK=0x20/0x28 cards select cleanly)
  if ((strat === 'auto' || strat === 'gen2_cuid' || strat === 'gen3' || strat === 'gen4') && block0) {
    if (typeof drv.setParameters === "function") await drv.setParameters(0x04).catch(() => {});
    try {
      const noRats = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 650).catch(() => []);
      if (noRats.length) {
        if (strat === 'auto' || strat === 'gen4') {
          attempted.push('gen4_no_rats');
          try {
            // Reset Gen4 GTU config & Block 0
            await writeMagicUid(drv, { mode: 'gen4', gen4PasswordHex, rawBlock0Hex: fmtHex(block0), uidHex: fmtHexCompact(block0.slice(0, 4)) });
            return finalizeVerify('Gen4 GTU Password Write (RATS Bypassed)');
          } catch {}
        }
        if (strat === 'auto' || strat === 'gen3') {
          attempted.push('gen3_no_rats');
          try {
            await writeMagicUid(drv, { mode: 'gen3', rawBlock0Hex: fmtHex(block0) });
            return finalizeVerify('Gen3 Direct APDU 90F0CCCC10 (RATS Bypassed)');
          } catch {}
        }
        if (strat === 'auto' || strat === 'gen2_cuid') {
          attempted.push('gen2_cuid_no_rats');
          try {
            const r = await writeMagicUid(drv, {
              mode: 'gen2',
              rawBlock0Hex: fmtHex(block0),
              keyHex,
              keyBHex,
              keyType: 'auto',
              candidateKeys,
            });
            return finalizeVerify(`Gen2 CUID Key ${r.authKeyTypeUsed} Write (RATS Bypassed)`, {
              keyTypeUsed: r.authKeyTypeUsed,
              keyHexUsed: r.authKeyHexUsed,
            });
          } catch {}
        }
      }
    } finally {
      if (typeof drv.setParameters === "function") await drv.setParameters(0x14).catch(() => {});
    }
  }

  // 3. Raw Anticollision (BCC-Ignore) Rescue for Gen3, Gen4, Gen2 CUID (9-bit Software Crypto1), and Type 2 DirectWrite
  const previewScan = await scanRawIso14443aAnticollision(drv, { keepSelected: true }).catch(() => ({ present: false }));
  if (previewScan.present && previewScan.selected) {
    try {
      // 3A. Type 2 DirectWrite Magic NTAG / Ultralight (7-byte UID with corrupted BCC0 / BCC1)
      if ((strat === 'auto' || strat === 'type2_directwrite') && (previewScan.uidLength === 7 || is7ByteUid)) {
        attempted.push('type2_directwrite_raw_bcc');
        const uid7 = is7ByteUid ? cleanTargetUid : (previewScan.uid.length === 7 ? previewScan.uid : parseHex('04112233445566'));
        const bcc0 = (0x88 ^ uid7[0] ^ uid7[1] ^ uid7[2]) & 0xFF;
        const bcc1 = (uid7[3] ^ uid7[4] ^ uid7[5] ^ uid7[6]) & 0xFF;
        const p0 = new Uint8Array([uid7[0], uid7[1], uid7[2], bcc0]);
        const p1 = new Uint8Array([uid7[3], uid7[4], uid7[5], uid7[6]]);
        // Read existing Page 2 if possible so internal byte (0x48) & lock bytes [2..3] are preserved
        const rd0Body = new Uint8Array([MIFARE_CMD_READ, 0x00]);
        const rd0 = await drv.inCommunicateThru(concatBytes(rd0Body, computeIso14443aCrc(rd0Body)), 400).catch(() => ({ status: 1, data: new Uint8Array(0) }));
        const oldP2 = (rd0.status === 0 && rd0.data.length >= 12) ? rd0.data.slice(8, 12) : new Uint8Array([bcc1, 0x48, 0x00, 0x00]);
        const p2 = new Uint8Array([bcc1, oldP2[1] || 0x48, oldP2[2] || 0x00, oldP2[3] || 0x00]);

        const sendUlWrite = async (pageAddr, page4) => {
          const body = concatBytes(new Uint8Array([MIFARE_CMD_UL_WRITE, pageAddr & 0xFF]), page4);
          const frame = concatBytes(body, computeIso14443aCrc(body));
          const r = await drv.inCommunicateThru(frame, 450);
          return r.status === 0 && (!r.data.length || (r.data[0] & 0x0F) === 0x0A);
        };

        const okP0 = await sendUlWrite(0x00, p0);
        const okP1 = okP0 ? await sendUlWrite(0x01, p1) : false;
        const okP2 = okP1 ? await sendUlWrite(0x02, p2) : false;
        if (okP0 && okP1 && okP2) {
          if (previewScan.restore) await previewScan.restore();
          return finalizeVerify('Type 2 DirectWrite Raw BCC0/BCC1 Recovery');
        }
      }

      // 3B. Raw Gen3 APDU (90 F0 CC CC 10 + 16B Block0 + CRC_A) after forced raw SELECT
      if ((strat === 'auto' || strat === 'gen3') && block0) {
        attempted.push('gen3_raw_select');
        const g3Body = concatBytes(new Uint8Array([0x90, 0xF0, 0xCC, 0xCC, 0x10]), block0);
        const g3Frame = concatBytes(g3Body, computeIso14443aCrc(g3Body));
        const r3 = await drv.inCommunicateThru(g3Frame, 500).catch(() => ({ status: 1, data: new Uint8Array(0) }));
        if (r3.status === 0 && r3.data.length >= 1 && (r3.data[0] === 0x0A || (r3.data.length >= 2 && r3.data[0] === 0x90 && r3.data[1] === 0x00))) {
          if (previewScan.restore) await previewScan.restore();
          return finalizeVerify('Gen3 Raw Anticollision + 90F0CCCC10 Write');
        }
      }

      // 3C. Raw Gen4 GTU (CF <pwd4> CD 00 + 16B Block0 + CRC_A) after forced raw SELECT
      if ((strat === 'auto' || strat === 'gen4') && block0 && pwd4.length === 4) {
        attempted.push('gen4_raw_select');
        const g4Body = concatBytes(new Uint8Array([0xCF]), pwd4, new Uint8Array([0xCD, 0x00]), block0);
        const g4Frame = concatBytes(g4Body, computeIso14443aCrc(g4Body));
        const r4 = await drv.inCommunicateThru(g4Frame, 500).catch(() => ({ status: 1, data: new Uint8Array(0) }));
        if (r4.status === 0 && r4.data.length >= 2 && (r4.data[0] === 0x90 || r4.data[0] === 0x00)) {
          if (previewScan.restore) await previewScan.restore();
          return finalizeVerify('Gen4 GTU Raw Anticollision + CF CD 00 Write');
        }
      }
    } finally {
      if (previewScan.restore) await previewScan.restore();
    }

    // 3D. Bad-BCC Gen2 CUID Rescue via Raw SELECT + Pure-JS 9-Bit Software Crypto1 (CIU_ManualRCV ParityDisable)
    if ((strat === 'auto' || strat === 'gen2_cuid') && block0 && previewScan.uidLength === 4) {
      attempted.push('gen2_cuid_raw_crypto1');
      const cuidRes = await unbrickBadBccCuidViaSoftwareCrypto1(drv, block0, keys);
      if (cuidRes.ok) {
        return finalizeVerify(`Gen2 CUID Raw BCC-Ignore + Software Crypto1 (Key ${cuidRes.keyTypeUsed})`, cuidRes);
      }
    }
  } else if (previewScan.restore) {
    await previewScan.restore();
  }

  throw new PN532Error(
    `Unbrick failed after trying [${attempted.join(', ') || strat}]. Verify the tag is centered on the antenna and check Sector 0 Key A / Key B (e.g. source dump Sector 0 keys if cloned before bricking).`,
  );
}

// =============================================================================
// MIFARE CLASSIC WEAK-PRNG / STATIC-NONCE POSTURE AUDIT (READ-ONLY)
// =============================================================================

/**
 * Pure classifier for a sequence of 4-byte MIFARE Classic tag nonces (nt).
 * Identifies Static Nonce (FM11RF08S / backdoor clone), Repeated Nonce, Weak LFSR PRNG,
 * or Hardened/Random PRNG posture without performing any key-recovery attack.
 */
export function classifyMifareNonces(noncesHex) {
  const list = (noncesHex || []).map((s) => String(s || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase()).filter((s) => s.length === 8);
  const total = list.length;
  const unique = [...new Set(list)];
  if (!total) {
    return {
      verdict: 'no_data',
      severity: 'info',
      label: 'No Nonces Captured',
      summary: 'No valid 4-byte MIFARE Classic tag nonces (nt) were returned.',
      totalSamples: 0,
      uniqueCount: 0,
      nonces: [],
    };
  }
  if (total >= 2 && unique.length === 1) {
    return {
      verdict: 'static_nonce',
      severity: 'critical',
      label: 'CRITICAL - Static Nonce (FM11RF08S / Clone)',
      summary: `All ${total} consecutive auth probes returned identical nt = ${unique[0]}. Card exhibits a static-nonce PRNG (high risk: vulnerable to static-nested key recovery).`,
      totalSamples: total,
      uniqueCount: 1,
      nonces: list,
    };
  }
  if (unique.length < total) {
    return {
      verdict: 'repeated_nonce',
      severity: 'high',
      label: 'HIGH - Repeated / Low-Entropy Nonces',
      summary: `Only ${unique.length} unique nt values across ${total} probes (${total - unique.length} collision(s)). Card uses a short-period or weakly seeded PRNG.`,
      totalSamples: total,
      uniqueCount: unique.length,
      nonces: list,
    };
  }
  // Check if any consecutive pair is within <= 64 Crypto1 PRNG LFSR steps (weak predictable LFSR)
  let shortLfsrLinks = 0;
  for (let i = 0; i + 1 < list.length; i++) {
    const a = parseInt(list[i], 16) >>> 0;
    const b = parseInt(list[i + 1], 16) >>> 0;
    let cur = a;
    for (let step = 1; step <= 64; step++) {
      cur = crypto1PrngSuccessor(cur, 1);
      if (cur === b) { shortLfsrLinks++; break; }
    }
  }
  if (shortLfsrLinks > 0) {
    return {
      verdict: 'weak_prng',
      severity: 'medium',
      label: 'MEDIUM - Predictable 16-bit LFSR PRNG',
      summary: `${total}/${total} nonces unique, but ${shortLfsrLinks} consecutive pair(s) sit within <= 64 Crypto1 LFSR steps (classic predictable NXP EV0/Fudan PRNG; migrate to DESFire EV2/EV3 or MIFARE Plus SL3).`,
      totalSamples: total,
      uniqueCount: unique.length,
      shortLfsrLinks,
      nonces: list,
    };
  }
  return {
    verdict: 'hardened_prng',
    severity: 'ok',
    label: 'OK - Hardened / Non-Repeating Nonce',
    summary: `All ${total} captured nt nonces are unique with no short-distance LFSR correlation (hardened Classic EV1 / randomized PRNG).`,
    totalSamples: total,
    uniqueCount: unique.length,
    shortLfsrLinks: 0,
    nonces: list,
  };
}

/**
 * Non-destructive read-only posture audit: captures N consecutive 4-byte tag nonces (nt)
 * from MIFARE Classic Auth Key A (0x60 <block>) over raw InCommunicateThru and classifies PRNG strength.
 */
export async function auditMifareClassicPrng(drv, { samples = 8, block = 0 } = {}) {
  const count = Math.max(2, Math.min(20, Number(samples) || 8));
  const blk = Math.max(0, Math.min(255, Number(block) || 0));
  const nonces = [];
  let uidHex = '';
  for (let i = 0; i < count; i++) {
    let selectedUid = null;
    let restore = null;
    let savedTx = 0x80;
    let savedRx = 0x80;
    try {
      // Standard InListPassiveTarget initializes PN532 ISO 14443-A 106 kbps CIU registers and selects the card cleanly
      const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 400, {
        quietEmpty: true,
        quietTimeout: true,
      }).catch(() => []);
      if (targets.length && targets[0].uid) {
        selectedUid = targets[0].uid;
        const regs = await drv.readRegister([CIU_TX_MODE, CIU_RX_MODE]).catch(() => ({}));
        savedTx = regs[CIU_TX_MODE] ?? 0x80;
        savedRx = regs[CIU_RX_MODE] ?? 0x80;
        restore = async () => {
          await drv.writeRegister([[CIU_TX_MODE, savedTx], [CIU_RX_MODE, savedRx]]).catch(() => {});
        };
      } else {
        // Fallback for Bad-BCC or raw-only targets
        const scan = await scanRawIso14443aAnticollision(drv, { keepSelected: true });
        if (!scan.present) break;
        selectedUid = scan.uid || null;
        restore = scan.restore || null;
      }
      if (!uidHex && selectedUid) uidHex = fmtHexCompact(selectedUid);
      // Program TxCRC=ON (0x80), RxCRC=OFF (0x00) to capture raw 4-byte plaintext tag nonce nt
      await drv.writeRegister([[CIU_TX_MODE, 0x80], [CIU_RX_MODE, 0x00]]);
      const authReq = new Uint8Array([0x60, blk]);
      const r = await drv.inCommunicateThru(authReq, 500);
      if (r.status === 0 && r.data.length >= 4) {
        nonces.push(fmtHexCompact(r.data.slice(0, 4)));
      }
    } finally {
      if (restore) await restore();
    }
    await drv.setRfField(false, false, { quiet: true }).catch(() => {});
    await sleep(10);
    await drv.setRfField(true, false, { quiet: true }).catch(() => {});
    await sleep(10);
  }
  const report = classifyMifareNonces(nonces);
  drv.log.add(`MIFARE Classic PRNG Audit (${uidHex || 'no tag'}): ${report.label}`, { level: 'tag', category: 'lab' });
  return { uidHex, block: blk, ...report };
}
