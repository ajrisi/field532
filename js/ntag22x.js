// NXP NTAG 223 DNA / NTAG 224 DNA (and StatusDetect) Protocol, Crypto, SUN Provisioner & Simulator
// Implements official NXP NT2H2331G0, NT2H2331S0, NT2H2421G0, NT2H2421S0, AN12998 & AN12999 specs:
// - 8-byte GET_VERSION (0x60) silicon identification across all 4 variants (60p / 76p)
// - 3-pass AES-128-CBC (IV=0) mutual authentication (0x1A 0x00 + 0xAF) for NTAG 224 DNA (SD)
// - Reversed-byte 16B key page encoding (K15..K00) for SUNCMAC_KEY and AES_KEY
// - 5-byte READ_TT_STATUS (0xA4 0x00) conductive & capacitive StatusDetect decoding + pF calculation
// - NIST SP 800-38B AES-128-CMAC odd-byte-truncated 8B SUN-CMAC over UID || Counter [|| TT]
// - Zero-Math Type 2 SUN URL Template & Auto-Offset (MIRROR_PAGE + MIRROR_BYTE) builder & provisioner
// - Monotonic replay-aware Type 2 SUN URL verifier & cycle-accurate MockNTAG22xDNA hardware simulator

import {
  MIFARE_CMD_READ, MIFARE_CMD_UL_WRITE,
  NTAG_CMD_GET_VERSION, NTAG_CMD_FAST_READ, NTAG_CMD_PWD_AUTH, NTAG_CMD_READ_CNT, NTAG_CMD_READ_SIG,
  NTAG_PROFILES,
  fmtHex, fmtHexCompact, parseHex, concatBytes, equalBytes, errorName,
} from './constants.js';
import { PN532Error } from './pn532.js';
import { aes128CbcEncrypt, aes128CbcDecrypt, aes128Cmac } from './crypto_extra.js';
import { encodeRecords, wrapNdefTlv, getFactoryLockControlTlv } from './ndef.js';

export const NTAG22X_ZERO_KEY_HEX = '00000000000000000000000000000000';
export const NTAG_CMD_READ_TT_STATUS = 0xA4;
export const NTAG_CMD_AUTH_AES = 0x1A;

export const NTAG22X_CHIPS = [
  'NTAG 223 DNA',
  'NTAG 223 DNA StatusDetect',
  'NTAG 224 DNA',
  'NTAG 224 DNA StatusDetect',
];

const ZERO_IV_16 = new Uint8Array(16);
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function isNtag22xChip(chip) {
  return NTAG22X_CHIPS.includes(String(chip || ''));
}

/**
 * Identify an NTAG 223/224 DNA (or StatusDetect) chip from 8-byte GET_VERSION (0x60) response.
 * - NTAG 223 DNA (NT2H2331G0):              00 04 04 02 04 00 0F 03
 * - NTAG 223 DNA StatusDetect (NT2H2331S0): 00 04 04 08 04 00 0F 03
 * - NTAG 224 DNA (NT2H2421G0):              00 04 04 02 05 00 10 03
 * - NTAG 224 DNA StatusDetect (NT2H2421S0): 00 04 04 08 05 00 10 03
 */
export function identifyNtag22xFromVersion(versionBytes) {
  if (!versionBytes || versionBytes.length < 8) return null;
  const vendor = versionBytes[1];
  const prodType = versionBytes[2];
  const subtype = versionBytes[3];
  const major = versionBytes[4];
  const storage = versionBytes[6];
  if (vendor !== 0x04 || prodType !== 0x04) return null;
  const hasSd = subtype === 0x08;
  if (major === 0x04 && storage === 0x0F) {
    return hasSd ? 'NTAG 223 DNA StatusDetect' : 'NTAG 223 DNA';
  }
  if (major === 0x05 || storage === 0x10) {
    return hasSd ? 'NTAG 224 DNA StatusDetect' : 'NTAG 224 DNA';
  }
  return null;
}

/**
 * Identify any NFC Forum Type 2 chip supporting GET_VERSION (0x60) from its 8-byte response.
 * Covers NXP NTAG 21x / 210u / 213 TT / 213F / 216F, NTAG I2C (non-Plus & Plus),
 * NTAG 223/224 DNA (and StatusDetect), MIFARE Ultralight EV1 / Nano / AES, and compatible clones.
 */
export function identifyType2FromVersion(versionBytes, { refinedOnly = false } = {}) {
  if (!versionBytes || versionBytes.length < 8) return null;
  const ntag22x = identifyNtag22xFromVersion(versionBytes);
  if (ntag22x) return ntag22x;

  const vendor = versionBytes[1];
  const prodType = versionBytes[2];
  const subtype = versionBytes[3];
  const major = versionBytes[4];
  const minor = versionBytes[5];
  const storage = versionBytes[6];

  // Product Type 0x03: MIFARE Ultralight EV1 / Nano / AES (plus Mikron 0x34 clone)
  if (prodType === 0x03 || (vendor === 0x34 && prodType === 0x21)) {
    if (vendor === 0x04 && major === 0x04 && storage === 0x0F) {
      return 'MIFARE Ultralight AES';
    }
    if (vendor === 0x04 && (major === 0x02 || major === 0x03) && storage === 0x0B) {
      return 'MIFARE Ultralight Nano';
    }
    if (refinedOnly) return null;
    if (storage === 0x0B) return 'MIFARE Ultralight EV1 (48B)';
    if (storage === 0x0E) return 'MIFARE Ultralight EV1 (128B)';
    return null;
  }

  // Product Type 0x04 (or Feiju 0x34): NTAG family
  if (prodType === 0x04 || (vendor === 0x05 && prodType === 0x34)) {
    if (subtype === 0x05) {
      const isPlus = minor >= 0x02;
      if (storage === 0x15) return isPlus ? 'NTAG I2C Plus 2K' : 'NTAG I2C 2K';
      if (storage === 0x13) return isPlus ? 'NTAG I2C Plus 1K' : 'NTAG I2C 1K';
      return isPlus ? 'NTAG I2C Plus 1K' : 'NTAG I2C 1K';
    }
    if (storage === 0x0B && major === 0x02) return 'NTAG210u';
    if (storage === 0x0F && major === 0x03) return 'NTAG213 TT';
    if (storage === 0x0F && subtype === 0x04) return 'NTAG213F';
    if (storage === 0x13 && subtype === 0x04) return 'NTAG216F';
    if (refinedOnly) return null;
    if (storage === 0x0B) return 'NTAG210';
    if (storage === 0x0E) return 'NTAG212';
    if (storage === 0x0F) return 'NTAG213';
    if (storage === 0x11) return 'NTAG215';
    if (storage === 0x13) return 'NTAG216';
  }
  return null;
}

/**
 * Decode 5-byte NTAG213 TT READ_TT_STATUS (0xA4 0x00) response:
 * Bytes 0..3 = 4-byte custom Tag Tamper message (from Page 45),
 * Byte 4     = Live loop status (0x00 = Closed / Intact, 0x01 = Open / Tampered; 'C' / 'O' in ASCII mirrors).
 */
export function decodeNtag213TtStatus(raw5) {
  const bytes = raw5 instanceof Uint8Array ? raw5 : parseHex(raw5);
  if (bytes.length < 5) {
    throw new Error('NTAG213 TT READ_TT_STATUS requires 5 bytes');
  }
  const msgBytes = bytes.subarray(0, 4);
  const statusByte = bytes[4];
  const intact = statusByte === 0x00 || statusByte === 0x43; // 0x00 raw or 'C'
  const everOpened = !intact;
  const msgHex = fmtHex(msgBytes);
  const msgAscii = Array.from(msgBytes, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');
  return {
    family: 'ntag213_tt',
    mode: 'conductive_213tt',
    modeLabel: 'NTAG213 TT Conductive Tamper Loop',
    intact,
    everOpened,
    statusByte,
    statusHex: `0x${statusByte.toString(16).toUpperCase().padStart(2, '0')}`,
    messageHex: msgHex,
    messageAscii: msgAscii,
    rawHex: fmtHex(bytes.subarray(0, 5)),
    state: `${intact ? 'INTACT (Loop Closed, 0x00)' : `TAMPERED (Loop Open, 0x${statusByte.toString(16).toUpperCase().padStart(2, '0')})`} · TT Msg: ${msgHex} ("${msgAscii}")`,
  };
}

/**
 * Convert a 16-byte AES-128 key into the 4 reversed 4-byte Type 2 pages required by
 * NXP NT2H2331G0 Tables 18-19 and NT2H2421S0 Tables 24-25 & 28-29:
 * Page +0: K[15] K[14] K[13] K[12]
 * Page +1: K[11] K[10] K[09] K[08]
 * Page +2: K[07] K[06] K[05] K[04]
 * Page +3: K[03] K[02] K[01] K[00]
 */
export function encodeNtag22xKeyPages(keyHex) {
  const key = parseHex(keyHex);
  if (key.length !== 16) {
    throw new Error('NTAG 22x DNA AES-128 key must be exactly 16 bytes (32 hex characters)');
  }
  return [
    new Uint8Array([key[15], key[14], key[13], key[12]]),
    new Uint8Array([key[11], key[10], key[9], key[8]]),
    new Uint8Array([key[7], key[6], key[5], key[4]]),
    new Uint8Array([key[3], key[2], key[1], key[0]]),
  ];
}

export function decodeNtag22xKeyPages(p0, p1, p2, p3) {
  const raw = concatBytes(p0, p1, p2, p3);
  if (raw.length !== 16) throw new Error('Expected 4 key pages (16 bytes)');
  const key = new Uint8Array(16);
  for (let i = 0; i < 16; i++) key[i] = raw[15 - i];
  return key;
}

function rotLeft1Byte(b16) {
  const out = new Uint8Array(b16.length);
  out.set(b16.subarray(1), 0);
  out[b16.length - 1] = b16[0];
  return out;
}

/**
 * Perform NTAG 224 DNA (and StatusDetect) 3-pass AES-128 mutual authentication (0x1A 0x00 + 0xAF).
 * Per NXP AN12998 Section 7.2 Table 5 and NT2H2421S0 Section 8.10.2 Table 27, every AES-128-CBC
 * operation in the NTAG 224 DNA handshake starts with an all-zero 16-byte IV.
 */
export async function ntag224AuthAes(drv, tg, keyHex = NTAG22X_ZERO_KEY_HEX, { rndAOverride = null } = {}) {
  const key = parseHex(keyHex || NTAG22X_ZERO_KEY_HEX);
  if (key.length !== 16) {
    throw new Error('NTAG 224 DNA AES_KEY must be 16 bytes (32 hex characters)');
  }
  const r1 = await drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_AUTH_AES, 0x00]));
  if (r1.status !== 0 || r1.data.length < 17 || r1.data[0] !== 0xAF) {
    throw new PN532Error(`NTAG 224 DNA AES auth step 1 rejected: ${errorName(r1.status)}`, r1.status);
  }
  const encRndB = r1.data.slice(1, 17);
  const rndB = aes128CbcDecrypt(encRndB, key, ZERO_IV_16);
  const rndBPrime = rotLeft1Byte(rndB);

  let rndA;
  if (rndAOverride) {
    rndA = rndAOverride instanceof Uint8Array ? rndAOverride : parseHex(rndAOverride);
    if (rndA.length !== 16) throw new Error('rndAOverride must be 16 bytes');
  } else {
    rndA = new Uint8Array(16);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(rndA);
    else for (let i = 0; i < 16; i++) rndA[i] = (Math.random() * 256) | 0;
  }

  const tokenAb = aes128CbcEncrypt(concatBytes(rndA, rndBPrime), key, ZERO_IV_16);
  const r2 = await drv.inDataExchange(tg, concatBytes(new Uint8Array([0xAF]), tokenAb));
  if (r2.status !== 0 || r2.data.length < 17 || r2.data[0] !== 0x00) {
    throw new PN532Error(`NTAG 224 DNA AES auth step 2 rejected (wrong AES_KEY or AUTH_LIM reached): ${errorName(r2.status)}`, r2.status);
  }
  const encRndAPrime = r2.data.slice(1, 17);
  const gotRndAPrime = aes128CbcDecrypt(encRndAPrime, key, ZERO_IV_16);
  const expectedRndAPrime = rotLeft1Byte(rndA);
  if (!equalBytes(gotRndAPrime, expectedRndAPrime)) {
    throw new PN532Error('NTAG 224 DNA mutual authentication failed (tag RndA verification mismatch)');
  }

  // Derive SV2 session MAC key per AN12998 Table 5 Steps 22-23
  const xor6 = new Uint8Array(6);
  for (let i = 0; i < 6; i++) xor6[i] = rndA[2 + i] ^ rndB[i];
  const sv2 = concatBytes(
    new Uint8Array([0x5A, 0xA5, 0x00, 0x01, 0x00, 0x80]),
    rndA.subarray(0, 2),
    xor6,
    rndB.subarray(6, 16),
    rndA.subarray(8, 16),
  );
  const sesAuthMacKey = aes128Cmac(key, sv2);
  if (drv && drv.log) {
    drv.log.add('NTAG 224 DNA 3-pass AES-128 mutual authentication succeeded', { level: 'tag', category: 'tag' });
  }
  return {
    authenticated: true,
    rndAHex: fmtHexCompact(rndA),
    rndBHex: fmtHexCompact(rndB),
    sesAuthMacKeyHex: fmtHexCompact(sesAuthMacKey),
  };
}

function nibbleToTtMeta(nib) {
  if (nib === 0x3) return { nibble: 0x3, ascii: 'C', status: 'closed', label: 'Closed (Intact)' };
  if (nib === 0xF) return { nibble: 0xF, ascii: 'O', status: 'open', label: 'Open (Tampered)' };
  if (nib === 0x9) return { nibble: 0x9, ascii: 'I', status: 'invalid', label: 'Invalid Measurement' };
  return { nibble: nib & 0xF, ascii: '0', status: 'masked', label: 'Masked (0x0)' };
}

function ttAsciiCharToNibble(ch) {
  const up = String(ch || '').toUpperCase();
  if (up === 'C') return 0x3;
  if (up === 'O') return 0xF;
  if (up === 'I') return 0x9;
  if (up === '0') return 0x0;
  throw new Error(`Invalid StatusDetect TTS ASCII flag "${ch}" (expected C, O, I, or 0)`);
}

/**
 * Decode 5-byte READ_TT_STATUS (0xA4 0x00) response [TT0, TT1, TT2, TT3, TTS]
 * per NXP NT2H2331S0 / NT2H2421S0 Tables 18-23 & 70-71 and AN12999 Section 4.4.6.
 */
export function decodeNtag22xTtStatus(raw5, { ttConfigByte = null } = {}) {
  const bytes = raw5 instanceof Uint8Array ? raw5 : parseHex(raw5);
  if (bytes.length < 5) {
    throw new Error('NTAG 22x StatusDetect READ_TT_STATUS requires 5 bytes');
  }
  const [tt0, tt1, tt2, tt3, tts] = bytes;
  const stored = nibbleToTtMeta((tts >> 4) & 0x0F);
  const actual = nibbleToTtMeta(tts & 0x0F);

  const hex2 = (n) => (n & 0xFF).toString(16).toUpperCase().padStart(2, '0');
  const mirrorAscii = `${stored.ascii}${actual.ascii}${hex2(tt3)}${hex2(tt2)}${hex2(tt1)}${hex2(tt0)}`;
  const dynamicSunBytes = new Uint8Array([tts, tt3, tt2, tt1, tt0]);

  const hasCttData = (tt0 | tt1 | tt2 | tt3) !== 0 || (ttConfigByte !== null && (ttConfigByte & 0x02) !== 0);
  let capacitive = null;
  if (hasCttData) {
    const cttCurrTrim = (tt0 >> 3) & 0x1F;
    const measDblRange = (tt0 >> 2) & 0x01;
    const cttCfilt = tt0 & 0x03;
    const diffRaw12 = ((tt2 & 0x3F) << 6) | ((tt1 >> 2) & 0x3F);
    const diffNeg = ((diffRaw12 >> 11) & 0x01) === 1;
    const diffMag = diffRaw12 & 0x7FF;
    const differenceMeasurement = diffNeg ? -diffMag : diffMag;
    const counterValue2Ext = (tt3 << 2) | ((tt2 >> 6) & 0x03);
    const scale = (0.977 * (1 + cttCurrTrim) * (1 + measDblRange * 1.45)) / (3.39 * 600);
    const capacitancePf = counterValue2Ext > 0 ? Number((scale * counterValue2Ext - cttCfilt).toFixed(3)) : null;
    const capacitanceDiffPf = Number((scale * differenceMeasurement).toFixed(3));
    capacitive = {
      cttCurrTrim,
      measDblRange,
      cttCfiltPf: cttCfilt,
      differenceMeasurement,
      counterValue2Ext,
      capacitancePf,
      capacitanceDiffPf,
    };
  }

  const everOpened = stored.status === 'open' || actual.status === 'open';
  const intact = !everOpened && actual.status !== 'invalid' && (actual.status === 'closed' || stored.status === 'closed');
  const modeLabel = capacitive ? 'Capacitive StatusDetect (CTT)' : 'Conductive Loop StatusDetect (RTT)';
  const capNote = capacitive && capacitive.capacitancePf !== null
    ? ` · C=${capacitive.capacitancePf} pF (Cnt=${capacitive.counterValue2Ext}, Diff=${capacitive.differenceMeasurement})`
    : '';
  const summary = `${intact ? 'INTACT' : (everOpened ? 'TAMPERED' : 'CHECK')} · Stored: ${stored.label} (${stored.ascii}) · Live: ${actual.label} (${actual.ascii})${capNote}`;

  return {
    family: 'ntag22x_sd',
    mode: capacitive ? 'capacitive' : 'conductive',
    modeLabel,
    intact,
    everOpened,
    stored,
    actual,
    ttsHex: hex2(tts),
    rawHex: fmtHex(bytes.subarray(0, 5)),
    mirrorAscii,
    dynamicSunHex: fmtHexCompact(dynamicSunBytes),
    dynamicSunBytes,
    capacitive,
    state: summary,
  };
}

/**
 * Parse a 10-character mirrored Tag Tamper ASCII field (e.g. "CO00000000" or "CC7E004088")
 * into its 5-byte READ_TT_STATUS representation and 5-byte DynamicSUNData suffix.
 */
export function parseNtag22xTtMirrorAscii(ttAscii) {
  const s = String(ttAscii || '').trim().toUpperCase();
  if (!/^[COI0]{2}[0-9A-F]{8}$/.test(s)) {
    throw new Error('StatusDetect TT mirror string must be 10 chars: 2 status chars (C/O/I/0) + 8 hex digits (TT3..TT0)');
  }
  const hi = ttAsciiCharToNibble(s[0]);
  const lo = ttAsciiCharToNibble(s[1]);
  const tts = ((hi & 0x0F) << 4) | (lo & 0x0F);
  const tt3 = parseInt(s.slice(2, 4), 16);
  const tt2 = parseInt(s.slice(4, 6), 16);
  const tt1 = parseInt(s.slice(6, 8), 16);
  const tt0 = parseInt(s.slice(8, 10), 16);
  const raw5 = new Uint8Array([tt0, tt1, tt2, tt3, tts]);
  return decodeNtag22xTtStatus(raw5);
}

/**
 * Compute the 8-byte truncated AES-128-CMAC (SUN-CMAC) for NTAG 223/224 DNA (and StatusDetect)
 * per NXP AN12998 Section 5.3.2 Table 2 and NT2H2421S0 Section 8.9.1 Tables 20-23:
 * - Non-StatusDetect DynamicSUNData (10B) = UID (7B) || NFCCounter (3B MSB-first)
 * - StatusDetect DynamicSUNData     (15B) = UID (7B) || NFCCounter (3B MSB-first) || TTS (1B) || TT3..TT0 (4B)
 * - SUNCMAC = odd-indexed bytes [1, 3, 5, 7, 9, 11, 13, 15] of AES-128-CMAC(SUNCMAC_KEY, DynamicSUNData)
 */
export function computeNtag22xSunCmac({
  uidHex,
  counter = 0,
  ttAscii = '',
  ttDynamicBytes = null,
  sunKeyHex = NTAG22X_ZERO_KEY_HEX,
} = {}) {
  const uid = parseHex(uidHex);
  if (uid.length !== 7) {
    throw new Error('NTAG 22x DNA UID must be exactly 7 bytes (14 hex characters)');
  }
  const ctr = Number(counter);
  if (!Number.isInteger(ctr) || ctr < 0 || ctr > 0xFFFFFF) {
    throw new Error('NTAG 22x DNA 24-bit NFC counter must be between 0 and 16777215 (0xFFFFFF)');
  }
  const key = parseHex(sunKeyHex || NTAG22X_ZERO_KEY_HEX);
  if (key.length !== 16) {
    throw new Error('NTAG 22x DNA SUNCMAC_KEY must be 16 bytes (32 hex characters)');
  }
  const ctrMsb = new Uint8Array([(ctr >>> 16) & 0xFF, (ctr >>> 8) & 0xFF, ctr & 0xFF]);
  let ttPart = new Uint8Array(0);
  let parsedTt = null;
  if (ttDynamicBytes instanceof Uint8Array && ttDynamicBytes.length === 5) {
    ttPart = ttDynamicBytes;
  } else if (ttAscii && String(ttAscii).trim()) {
    parsedTt = parseNtag22xTtMirrorAscii(ttAscii);
    ttPart = parsedTt.dynamicSunBytes;
  }
  const dynamicSunData = concatBytes(uid, ctrMsb, ttPart);
  const fullMac = aes128Cmac(key, dynamicSunData);
  const trunc = new Uint8Array(8);
  for (let i = 0; i < 8; i++) trunc[i] = fullMac[i * 2 + 1];
  return {
    uidCompact: fmtHexCompact(uid),
    uidFormatted: fmtHex(uid),
    counter: ctr,
    counterHex: fmtHexCompact(ctrMsb),
    hasStatusDetect: ttPart.length === 5,
    ttDecoded: parsedTt,
    dynamicSunHex: fmtHexCompact(dynamicSunData),
    fullCmacHex: fmtHexCompact(fullMac),
    sunCmacHex: fmtHexCompact(trunc),
  };
}

/**
 * Zero-Math Type 2 SUN URL Template & Auto-Offset (MIRROR_PAGE + MIRROR_BYTE) Builder.
 * NTAG 223/224 DNA hardware injects one fixed contiguous ASCII mirror block separated by 'x' (0x78):
 * - Standard (38B):     <14B UID>x<6B Counter>x<16B SUNCMAC>          -> template token {UID}x{CTR}x{CMAC} or {SUN}
 * - StatusDetect (49B): <14B UID>x<6B Counter>x<10B TT>x<16B SUNCMAC> -> template token {UID}x{CTR}x{TT}x{CMAC} or {SUN_TT}
 */
export function buildNtag22xSunTemplate({
  urlTemplate = 'https://example.com/tap?m={UID}x{CTR}x{CMAC}',
  chip = 'NTAG 223 DNA',
  statusDetect = null,
  prependLockTlv = false,
  lockTlvHex = '',
  counterEn = true,
  auth0 = null,
  protectRead = false,
  authLim = 0,
  cttCfilt = 0,
  ttMeasInvld = false,
  showStoredTt = true,
  showActTt = true,
} = {}) {
  const resolvedChip = NTAG_PROFILES[chip] ? chip : 'NTAG 223 DNA';
  const profile = NTAG_PROFILES[resolvedChip];
  const rawTpl = String(urlTemplate || '').trim();
  if (!rawTpl) throw new Error('Enter a SUN URL template (e.g. https://example.com/tap?m={UID}x{CTR}x{CMAC})');
  if (/\{PICC\}/i.test(rawTpl)) {
    throw new Error('NTAG 223/224 DNA uses plain Type 2 contiguous ASCII mirroring ({UID}x{CTR}x{CMAC}), not NTAG 424 DNA encrypted {PICC}');
  }

  const TOKEN_STD_RE = /\{UID\}x\{CTR\}x\{CMAC\}|\{SUN\}/i;
  const TOKEN_SD_RE = /\{UID\}x\{CTR\}x\{TT\}x\{CMAC\}|\{SUN_TT\}/i;
  const hasSdToken = TOKEN_SD_RE.test(rawTpl);
  const hasStdToken = !hasSdToken && TOKEN_STD_RE.test(rawTpl);

  const useSd = statusDetect !== null
    ? Boolean(statusDetect)
    : (hasSdToken || Boolean(profile.hasStatusDetect));

  if (!hasSdToken && !hasStdToken) {
    if (/\{(UID|CTR|TT|CMAC)\}/i.test(rawTpl)) {
      throw new Error(
        useSd
          ? 'NTAG 22x StatusDetect mirrors a single contiguous \'x\'-separated block: use {UID}x{CTR}x{TT}x{CMAC}'
          : 'NTAG 223/224 DNA mirrors a single contiguous \'x\'-separated block: use {UID}x{CTR}x{CMAC}',
      );
    }
    throw new Error(
      useSd
        ? 'Template is missing {UID}x{CTR}x{TT}x{CMAC} placeholder'
        : 'Template is missing {UID}x{CTR}x{CMAC} placeholder',
    );
  }
  if (useSd && !hasSdToken && !/\{SUN\}/i.test(rawTpl)) {
    throw new Error('StatusDetect chips mirror 49 bytes including 10-char StatusDetect info: use {UID}x{CTR}x{TT}x{CMAC}');
  }
  if (!useSd && hasSdToken) {
    throw new Error(`${resolvedChip} does not have StatusDetect hardware; switch to {UID}x{CTR}x{CMAC} or select a StatusDetect variant`);
  }

  const mirrorLen = useSd ? 49 : 38;
  const sentinelAscii = useSd
    ? 'U1U2U3U4U5U6U7xC1C2C3xT1T2T3T4T5xM1M2M3M4M5M6M7M8'
    : 'U1U2U3U4U5U6U7xC1C2C3xM1M2M3M4M5M6M7M8';
  const zeroPlaceholderAscii = useSd
    ? '00000000000000x000000xCC00000000x0000000000000000'
    : '00000000000000x000000x0000000000000000';

  const activeRegex = useSd ? (hasSdToken ? TOKEN_SD_RE : TOKEN_STD_RE) : TOKEN_STD_RE;
  const sentinelUrl = rawTpl.replace(activeRegex, sentinelAscii);
  const zeroUrl = rawTpl.replace(activeRegex, zeroPlaceholderAscii);

  const sentinelNdef = encodeRecords([{ kind: 'uri', uri: sentinelUrl }]);
  const zeroNdef = encodeRecords([{ kind: 'uri', uri: zeroUrl }]);

  const lockTlvBytes = prependLockTlv ? getFactoryLockControlTlv(resolvedChip, lockTlvHex) : null;
  const sentinelTlv = wrapNdefTlv(sentinelNdef, { prependLockTlv: Boolean(lockTlvBytes), lockTlvBytes });
  const zeroTlvRaw = wrapNdefTlv(zeroNdef, { prependLockTlv: Boolean(lockTlvBytes), lockTlvBytes });
  const zeroTlvPadded = zeroTlvRaw.length % 4 === 0
    ? zeroTlvRaw
    : concatBytes(zeroTlvRaw, new Uint8Array(4 - (zeroTlvRaw.length % 4)));

  const sentinelBytes = textEncoder.encode(sentinelAscii);
  let userByteOffset = -1;
  outer: for (let i = 0; i <= sentinelTlv.length - sentinelBytes.length; i++) {
    for (let j = 0; j < sentinelBytes.length; j++) {
      if (sentinelTlv[i + j] !== sentinelBytes[j]) continue outer;
    }
    userByteOffset = i;
    break;
  }
  if (userByteOffset < 0) {
    throw new Error('Could not locate SUN mirror placeholder inside encoded Type 2 NDEF TLV stream (ensure placeholder is after the URI scheme prefix)');
  }
  if (zeroTlvPadded.length > profile.userBytes) {
    throw new Error(`NDEF TLV (${zeroTlvPadded.length}B) exceeds ${resolvedChip} user memory (${profile.userBytes}B)`);
  }
  if (userByteOffset + mirrorLen > profile.userBytes) {
    throw new Error(`SUN mirror end (byte ${userByteOffset + mirrorLen}) exceeds ${resolvedChip} user memory (${profile.userBytes}B)`);
  }

  const mirrorPage = profile.userStart + Math.floor(userByteOffset / 4);
  const mirrorByte = userByteOffset % 4;
  const maxValidMirrorPage = profile.userStart + Math.floor((profile.userBytes - mirrorLen) / 4);
  if (mirrorPage < 4 || mirrorPage > maxValidMirrorPage) {
    throw new Error(`Computed MIRROR_PAGE (0x${mirrorPage.toString(16).toUpperCase()}) is outside ${resolvedChip} valid range (0x04..0x${maxValidMirrorPage.toString(16).toUpperCase()})`);
  }

  const effAuth0 = (auth0 === null || auth0 === undefined || auth0 === '')
    ? (profile.totalPages & 0x7F)
    : (Number(auth0) & 0x7F);
  const effAuthLim = Math.max(0, Math.min(0x3FE, Number(authLim) || 0));

  // Per NXP NT2H2331G0 Table 8 & NT2H2421S0 Table 8:
  // CFG_B0: Bit 7 = MIRROR_EN, Bits 6:5 = CTT_CFILT (or RFUI), Bits 4:3 = MIRROR_BYTE, Bit 2 = TT_MEAS_INVLD (or RFUI), Bits 1:0 = RFUI
  const cfgB0 = 0x80
    | ((useSd ? (cttCfilt & 0x03) : 0) << 5)
    | ((mirrorByte & 0x03) << 3)
    | ((useSd && ttMeasInvld) ? 0x04 : 0x00);
  const ttByteDefault = useSd ? 0x3D : 0x00; // Delivery default: CTT_CURR_TRIM=01111b, RTT_CTT_SEL=0 (RTT), CTT_SHOW_VALUE=1
  const cfg0Bytes = new Uint8Array([cfgB0, ttByteDefault, mirrorPage & 0xFF, effAuth0]);

  // CFG_B1: Bit 7 = PROT, Bit 6 = LOCK_USR_CFG (kept 0 unless explicitly locking), Bit 4 = NFC_CNT_EN, Bit 1 = SHOW_STORED_TT, Bit 0 = SHOW_ACT_TT
  const cfgB1 = (protectRead ? 0x80 : 0x00)
    | (counterEn ? 0x10 : 0x00)
    | (useSd && showStoredTt ? 0x02 : 0x00)
    | (useSd && showActTt ? 0x01 : 0x00);
  const cfg1Bytes = new Uint8Array([
    cfgB1,
    0x00,
    effAuthLim & 0xFF,
    (effAuthLim >>> 8) & 0x03,
  ]);

  return {
    chip: resolvedChip,
    statusDetect: useSd,
    urlTemplate: rawTpl,
    zeroUrl,
    mirrorLen,
    userByteOffset,
    mirrorEndUserOffset: userByteOffset + mirrorLen,
    mirrorPage,
    mirrorPageHex: `0x${mirrorPage.toString(16).toUpperCase().padStart(2, '0')}`,
    mirrorByte,
    ndefBytes: zeroNdef,
    tlvBytes: zeroTlvPadded,
    tlvRawLen: zeroTlvRaw.length,
    userCapacityBytes: profile.userBytes,
    pagesUsed: zeroTlvPadded.length / 4,
    lockTlvBytes,
    cfg0Page: profile.cfg0Page,
    cfg1Page: profile.cfg1Page,
    cfg0Bytes,
    cfg1Bytes,
    cfg0Hex: fmtHex(cfg0Bytes),
    cfg1Hex: fmtHex(cfg1Bytes),
  };
}

/**
 * Generate a cryptographically signed NTAG 223/224 DNA (or StatusDetect) SUN tap URL and Type 2 TLV image.
 */
export function generateNtag22xSunTap({
  urlTemplate = 'https://example.com/tap?m={UID}x{CTR}x{CMAC}',
  chip = 'NTAG 223 DNA',
  statusDetect = null,
  uidHex = '04AA2BD2335780',
  counter = 1,
  ttAscii = 'CC00000000',
  sunKeyHex = NTAG22X_ZERO_KEY_HEX,
  prependLockTlv = false,
  lockTlvHex = '',
} = {}) {
  const built = buildNtag22xSunTemplate({
    urlTemplate,
    chip,
    statusDetect,
    prependLockTlv,
    lockTlvHex,
  });
  const mac = computeNtag22xSunCmac({
    uidHex,
    counter,
    ttAscii: built.statusDetect ? ttAscii : '',
    sunKeyHex,
  });
  const cleanTt = built.statusDetect ? String(ttAscii || 'CC00000000').trim().toUpperCase() : '';
  const mirrorAscii = built.statusDetect
    ? `${mac.uidCompact}x${mac.counterHex}x${cleanTt}x${mac.sunCmacHex}`
    : `${mac.uidCompact}x${mac.counterHex}x${mac.sunCmacHex}`;

  const tlvMirrored = built.tlvBytes.slice();
  tlvMirrored.set(textEncoder.encode(mirrorAscii), built.userByteOffset);

  const TOKEN_ANY = /\{UID\}x\{CTR\}x\{TT\}x\{CMAC\}|\{UID\}x\{CTR\}x\{CMAC\}|\{SUN_TT\}|\{SUN\}/i;
  const tappedUrl = built.urlTemplate.replace(TOKEN_ANY, mirrorAscii);
  const ndefBytes = encodeRecords([{ kind: 'uri', uri: tappedUrl }]);

  return {
    chip: built.chip,
    statusDetect: built.statusDetect,
    url: tappedUrl,
    mirrorAscii,
    uid: mac.uidFormatted,
    uidCompact: mac.uidCompact,
    counter: mac.counter,
    counterHex: mac.counterHex,
    ttAscii: cleanTt,
    ttDecoded: mac.ttDecoded,
    sunCmacHex: mac.sunCmacHex,
    dynamicSunHex: mac.dynamicSunHex,
    mirrorPage: built.mirrorPage,
    mirrorByte: built.mirrorByte,
    userByteOffset: built.userByteOffset,
    ndefBytes,
    tlvBytes: tlvMirrored,
  };
}

const NTAG22X_SUN_SD_REGEX = /([0-9A-Fa-f]{14})[xX]([0-9A-Fa-f]{6})[xX]([COIcoi0]{2}[0-9A-Fa-f]{8})[xX]([0-9A-Fa-f]{16})/;
const NTAG22X_SUN_STD_REGEX = /([0-9A-Fa-f]{14})[xX]([0-9A-Fa-f]{6})[xX]([0-9A-Fa-f]{16})/;

/**
 * Extract an NTAG 223/224 DNA (or StatusDetect) mirrored token from any URL or raw string.
 */
export function extractNtag22xSunFromUrl(urlOrText) {
  const str = String(urlOrText || '').trim();
  if (!str) return null;
  const sdMatch = str.match(NTAG22X_SUN_SD_REGEX);
  if (sdMatch) {
    return {
      statusDetect: true,
      mirrorAscii: sdMatch[0],
      uidCompact: sdMatch[1].toUpperCase(),
      counterHex: sdMatch[2].toUpperCase(),
      counter: parseInt(sdMatch[2], 16),
      ttAscii: sdMatch[3].toUpperCase(),
      sunCmacHex: sdMatch[4].toUpperCase(),
      url: str,
    };
  }
  const stdMatch = str.match(NTAG22X_SUN_STD_REGEX);
  if (stdMatch) {
    return {
      statusDetect: false,
      mirrorAscii: stdMatch[0],
      uidCompact: stdMatch[1].toUpperCase(),
      counterHex: stdMatch[2].toUpperCase(),
      counter: parseInt(stdMatch[2], 16),
      ttAscii: '',
      sunCmacHex: stdMatch[3].toUpperCase(),
      url: str,
    };
  }
  return null;
}

/**
 * Verify an NTAG 223/224 DNA (or StatusDetect) tapped SUN URL (or raw 38B/49B mirror string),
 * validate the 8-byte truncated AES-128-CMAC, decode StatusDetect sensor telemetry,
 * and optionally enforce monotonic per-UID replay protection.
 */
export function verifyNtag22xSunUrl(urlOrText, {
  sunKeyHex = NTAG22X_ZERO_KEY_HEX,
  replayState = null,
  updateReplayState = false,
} = {}) {
  const parsed = extractNtag22xSunFromUrl(urlOrText);
  if (!parsed) {
    throw new Error('No NTAG 223/224 DNA SUN token (<14-hex UID>x<6-hex Counter>[x<10-char TT>]x<16-hex CMAC>) found in URL');
  }
  const computed = computeNtag22xSunCmac({
    uidHex: parsed.uidCompact,
    counter: parsed.counter,
    ttAscii: parsed.statusDetect ? parsed.ttAscii : '',
    sunKeyHex,
  });
  const cmacVerified = computed.sunCmacHex === parsed.sunCmacHex;

  let replayStatus = 'untracked';
  let previousCounter = null;
  if (replayState && typeof replayState === 'object') {
    const prev = Object.prototype.hasOwnProperty.call(replayState, parsed.uidCompact)
      ? replayState[parsed.uidCompact]
      : null;
    previousCounter = typeof prev === 'number' ? prev : null;
    if (!cmacVerified) {
      replayStatus = 'cmac_invalid';
    } else if (previousCounter !== null && parsed.counter <= previousCounter) {
      replayStatus = 'replay_blocked';
    } else {
      replayStatus = 'fresh_tap';
      if (updateReplayState) {
        replayState[parsed.uidCompact] = parsed.counter;
      }
    }
  }

  return {
    uid: computed.uidFormatted,
    uidCompact: parsed.uidCompact,
    counter: parsed.counter,
    counterHex: parsed.counterHex,
    statusDetect: parsed.statusDetect,
    ttAscii: parsed.ttAscii,
    ttDecoded: computed.ttDecoded,
    receivedCmacHex: parsed.sunCmacHex,
    expectedCmacHex: computed.sunCmacHex,
    dynamicSunHex: computed.dynamicSunHex,
    cmacVerified,
    replayStatus,
    previousCounter,
    mirrorAscii: parsed.mirrorAscii,
  };
}

async function readPagesRange(drv, tg, startPage, endPage) {
  const out = new Map();
  let cur = startPage;
  while (cur <= endPage) {
    const chunkEnd = Math.min(endPage, cur + 31);
    const r = await drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_FAST_READ, cur, chunkEnd]));
    if (r.status === 0 && r.data.length >= (chunkEnd - cur + 1) * 4) {
      for (let i = 0; i <= chunkEnd - cur; i++) {
        out.set(cur + i, r.data.slice(i * 4, (i + 1) * 4));
      }
      cur = chunkEnd + 1;
    } else {
      const r4 = await drv.inDataExchange(tg, new Uint8Array([MIFARE_CMD_READ, cur]));
      if (r4.status !== 0 || r4.data.length < 16) break;
      for (let i = 0; i < 4 && cur + i <= endPage; i++) {
        out.set(cur + i, r4.data.slice(i * 4, (i + 1) * 4));
      }
      cur += 4;
    }
  }
  return out;
}

async function writePage4(drv, tg, page, data4) {
  const r = await drv.inDataExchange(tg, concatBytes(new Uint8Array([MIFARE_CMD_UL_WRITE, page & 0xFF]), data4));
  if (r.status !== 0) {
    throw new PN532Error(`NTAG 22x page ${page} (0x${page.toString(16).toUpperCase()}) write failed: ${errorName(r.status)}`, r.status);
  }
}

async function detectAndAuthNtag22x(drv, tg, { currentPasswordHex = '', currentAesKeyHex = '' } = {}) {
  const ver = await drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_GET_VERSION]));
  if (ver.status !== 0 || ver.data.length < 8) {
    throw new PN532Error('Tag did not respond to GET_VERSION (0x60) - place an NTAG 223 DNA or NTAG 224 DNA tag on the reader');
  }
  const chip = identifyNtag22xFromVersion(ver.data);
  if (!chip) {
    throw new PN532Error(`Detected tag (GET_VERSION ${fmtHex(ver.data.slice(0, 8))}) is not an NTAG 223 DNA or NTAG 224 DNA`);
  }
  const profile = NTAG_PROFILES[chip];
  if (profile.supportsAesAuth && currentAesKeyHex) {
    await ntag224AuthAes(drv, tg, currentAesKeyHex);
  } else if (profile.supportsPwd && currentPasswordHex) {
    const pwd = parseHex(currentPasswordHex);
    if (pwd.length !== 4) throw new Error('NTAG 223 DNA password must be 4 bytes (8 hex chars)');
    const pa = await drv.inDataExchange(tg, concatBytes(new Uint8Array([NTAG_CMD_PWD_AUTH]), pwd));
    if (pa.status !== 0 || pa.data.length < 2) {
      throw new PN532Error(`NTAG 223 DNA PWD_AUTH failed: ${errorName(pa.status)}`, pa.status);
    }
  }
  return { chip, profile, versionBytes: ver.data.slice(0, 8) };
}

/**
 * Provision an NTAG 223 DNA / NTAG 224 DNA (or StatusDetect) tag over PN532:
 * 1. Identify exact chip variant via GET_VERSION (0x60) & authenticate if credentials supplied
 * 2. Compute Zero-Math MIRROR_PAGE + MIRROR_BYTE offsets matching the physical silicon variant
 * 3. Format Capability Container (E1 10 12 00 on 223; E1 10 1A 00 on 224) if unformatted
 * 4. Program optional SUNCMAC_KEY (reversed byte layout) + optional NTAG 224 AES_KEY or NTAG 223 PWD/PACK
 * 5. Write zero-placeholder NDEF TLV pages into user memory
 * 6. Program TT_CTT_CFG (STORE_TT_STATUS) on StatusDetect variants if requested
 * 7. Program CFG_0 (MIRROR_EN=1, MIRROR_BYTE, MIRROR_PAGE, AUTH0) & CFG_1 (PROT, NFC_CNT_EN=1, AUTH_LIM)
 * 8. Optionally set LOCK_SUNCMAC_KEY / LOCK_AES_KEY in KEY_CFG / CMAC_CFG
 */
export async function provisionNtag22xSun(drv, tg, {
  urlTemplate = 'https://example.com/tap?m={UID}x{CTR}x{CMAC}',
  prependLockTlv = false,
  lockTlvHex = '',
  currentPasswordHex = '',
  currentAesKeyHex = '',
  newSunKeyHex = '',
  newAesKeyHex = '',
  newPasswordHex = '',
  newPackHex = '0000',
  auth0 = null,
  protectRead = false,
  authLim = 0,
  storeTtStatus = false,
  lockSunKey = false,
  lockAesKey = false,
} = {}) {
  const { chip, profile } = await detectAndAuthNtag22x(drv, tg, { currentPasswordHex, currentAesKeyHex });

  // Adapt template placeholder automatically if user selected {UID}x{CTR}x{CMAC} on a StatusDetect chip
  let effectiveTpl = String(urlTemplate || '').trim();
  if (profile.hasStatusDetect && /\{UID\}x\{CTR\}x\{CMAC\}/i.test(effectiveTpl) && !/\{TT\}/i.test(effectiveTpl)) {
    effectiveTpl = effectiveTpl.replace(/\{UID\}x\{CTR\}x\{CMAC\}/i, '{UID}x{CTR}x{TT}x{CMAC}');
  }

  const effAuth0 = (auth0 === null || auth0 === undefined || auth0 === '')
    ? profile.totalPages
    : Number(auth0);

  const built = buildNtag22xSunTemplate({
    urlTemplate: effectiveTpl,
    chip,
    statusDetect: profile.hasStatusDetect,
    prependLockTlv,
    lockTlvHex,
    counterEn: true,
    auth0: effAuth0,
    protectRead,
    authLim,
  });

  // Ensure CC is NDEF-formatted
  const hdr = await readPagesRange(drv, tg, 0, 3);
  const cc = hdr.get(3) || new Uint8Array(4);
  const p2 = hdr.get(2) || new Uint8Array(4);
  if (p2[2] !== 0 || p2[3] !== 0 || (cc[0] === 0xE1 && (cc[3] & 0x0F) === 0x0F)) {
    throw new PN532Error(`${chip} is write-locked (static lock or CC read-only)`);
  }
  if (cc[0] !== 0xE1) {
    await writePage4(drv, tg, 3, new Uint8Array([0xE1, 0x10, profile.ccSize, 0x00]));
  }

  // Clear MIRROR_EN temporarily before writing user pages so read-back / state stays deterministic
  const existingCfg = await readPagesRange(drv, tg, profile.cfg0Page, profile.cfg1Page);
  const curCfg0 = new Uint8Array(existingCfg.get(profile.cfg0Page) || [0x00, profile.hasStatusDetect ? 0x3D : 0x00, 0x00, profile.totalPages]);
  const curCfg1 = new Uint8Array(existingCfg.get(profile.cfg1Page) || [0x80 | (profile.hasStatusDetect ? 0x03 : 0x00), 0x00, 0x00, 0x00]);
  if (curCfg1[0] & 0x40) {
    throw new PN532Error(`${chip} configuration registers are permanently locked (LOCK_USR_CFG=1)`);
  }

  // Program SUNCMAC_KEY if supplied
  let sunKeyProgrammed = false;
  if (newSunKeyHex && String(newSunKeyHex).trim()) {
    const keyPages = encodeNtag22xKeyPages(newSunKeyHex);
    for (let i = 0; i < 4; i++) {
      await writePage4(drv, tg, profile.sunKeyPage + i, keyPages[i]);
    }
    sunKeyProgrammed = true;
  }

  // Program NTAG 224 AES_KEY or NTAG 223 PWD/PACK if supplied (verify auth before activating AUTH0!)
  let authKeyProgrammed = false;
  if (profile.supportsAesAuth && newAesKeyHex && String(newAesKeyHex).trim()) {
    const aesPages = encodeNtag22xKeyPages(newAesKeyHex);
    for (let i = 0; i < 4; i++) {
      await writePage4(drv, tg, profile.aesKeyPage + i, aesPages[i]);
    }
    await ntag224AuthAes(drv, tg, newAesKeyHex);
    authKeyProgrammed = true;
  } else if (profile.supportsPwd && newPasswordHex && String(newPasswordHex).trim()) {
    const pwd = parseHex(newPasswordHex);
    const pack = parseHex(newPackHex || '0000');
    if (pwd.length !== 4) throw new Error('New NTAG 223 DNA password must be 4 bytes (8 hex chars)');
    if (pack.length !== 2) throw new Error('New NTAG 223 DNA PACK must be 2 bytes (4 hex chars)');
    await writePage4(drv, tg, profile.pwdPage, pwd);
    await writePage4(drv, tg, profile.packPage, concatBytes(pack, new Uint8Array([0x00, 0x00])));
    const pa = await drv.inDataExchange(tg, concatBytes(new Uint8Array([NTAG_CMD_PWD_AUTH]), pwd));
    if (pa.status !== 0) throw new PN532Error('Verification PWD_AUTH with new password failed');
    authKeyProgrammed = true;
  }

  // Write user memory NDEF TLV pages
  for (let i = 0; i < built.pagesUsed; i++) {
    const page = profile.userStart + i;
    await writePage4(drv, tg, page, built.tlvBytes.subarray(i * 4, (i + 1) * 4));
  }

  // Optional StatusDetect permanent open-latch bit (STORE_TT_STATUS, bit 7 of TT_CTT_CFG)
  if (profile.hasStatusDetect && storeTtStatus && profile.ttCfgPage !== null) {
    const ttCfgMap = await readPagesRange(drv, tg, profile.ttCfgPage, profile.ttCfgPage);
    const ttCfg = new Uint8Array(ttCfgMap.get(profile.ttCfgPage) || [0x00, 0x00, 0x00, 0x00]);
    ttCfg[0] |= 0x80;
    await writePage4(drv, tg, profile.ttCfgPage, ttCfg);
  }

  // Preserve existing TT calibration byte (CFG_0[1]) on StatusDetect hardware while updating CFG_B0, MIRROR_PAGE, AUTH0
  const finalCfg0 = new Uint8Array([
    built.cfg0Bytes[0],
    profile.hasStatusDetect ? curCfg0[1] : 0x00,
    built.cfg0Bytes[2],
    built.cfg0Bytes[3],
  ]);
  await writePage4(drv, tg, profile.cfg1Page, built.cfg1Bytes);
  await writePage4(drv, tg, profile.cfg0Page, finalCfg0);

  // Optional permanent key locking (LOCK_SUNCMAC_KEY bit 7, LOCK_AES_KEY bit 6 on 224)
  let keyCfgLocked = false;
  if ((lockSunKey || (lockAesKey && profile.supportsAesAuth)) && profile.keyCfgPage !== null) {
    const kcMap = await readPagesRange(drv, tg, profile.keyCfgPage, profile.keyCfgPage);
    const kc = new Uint8Array(kcMap.get(profile.keyCfgPage) || [0x00, 0x00, 0x00, 0x00]);
    if (lockSunKey) kc[0] |= 0x80;
    if (lockAesKey && profile.supportsAesAuth) kc[0] |= 0x40;
    await writePage4(drv, tg, profile.keyCfgPage, kc);
    keyCfgLocked = true;
  }

  if (drv && drv.log) {
    drv.log.add(
      `Provisioned ${chip} SUN mirror (MIRROR_PAGE=0x${built.mirrorPage.toString(16).toUpperCase().padStart(2, '0')}, MIRROR_BYTE=${built.mirrorByte}, len=${built.mirrorLen}B, CNT_EN=1)`,
      { level: 'tag', category: 'tag' },
    );
  }

  return {
    chip,
    statusDetect: profile.hasStatusDetect,
    urlTemplate: effectiveTpl,
    mirrorPage: built.mirrorPage,
    mirrorByte: built.mirrorByte,
    mirrorLen: built.mirrorLen,
    pagesWritten: built.pagesUsed,
    cfg0Hex: fmtHex(finalCfg0),
    cfg1Hex: fmtHex(built.cfg1Bytes),
    sunKeyProgrammed,
    authKeyProgrammed,
    keyCfgLocked,
  };
}

/**
 * Disable NTAG 223/224 DNA SUN ASCII mirroring (clears MIRROR_EN and MIRROR_PAGE)
 * and optionally disables AUTH0 protection.
 */
export async function disableNtag22xSun(drv, tg, {
  currentPasswordHex = '',
  currentAesKeyHex = '',
  clearAuth0 = false,
} = {}) {
  const { chip, profile } = await detectAndAuthNtag22x(drv, tg, { currentPasswordHex, currentAesKeyHex });
  const cfgMap = await readPagesRange(drv, tg, profile.cfg0Page, profile.cfg1Page);
  const cfg0 = new Uint8Array(cfgMap.get(profile.cfg0Page) || [0x00, 0x00, 0x00, profile.totalPages]);
  const cfg1 = new Uint8Array(cfgMap.get(profile.cfg1Page) || [0x80, 0x00, 0x00, 0x00]);
  if (cfg1[0] & 0x40) {
    throw new PN532Error(`${chip} configuration registers are permanently locked (LOCK_USR_CFG=1)`);
  }
  cfg0[0] &= ~0x98; // Clear MIRROR_EN (bit 7) and MIRROR_BYTE (bits 4:3)
  cfg0[2] = 0x00;   // Clear MIRROR_PAGE
  if (clearAuth0) cfg0[3] = profile.totalPages & 0x7F;
  await writePage4(drv, tg, profile.cfg0Page, cfg0);
  if (drv && drv.log) {
    drv.log.add(`Disabled SUN ASCII mirroring on ${chip}`, { level: 'tag', category: 'tag' });
  }
  return { chip, mirrorEnabled: false, cfg0Hex: fmtHex(cfg0) };
}

/**
 * Summarize NTAG 223/224 DNA configuration & StatusDetect registers from read Type 2 pages.
 */
export function summarizeNtag22xConfig(profile, pagesMap, ttStatus = null, sunHits = []) {
  if (!profile || !profile.isNtag22x) return null;
  const cfg0 = pagesMap.get(profile.cfg0Page) || null;
  const cfg1 = pagesMap.get(profile.cfg1Page) || null;
  const keyCfg = profile.keyCfgPage !== null ? (pagesMap.get(profile.keyCfgPage) || null) : null;
  const ttCfg = profile.ttCfgPage !== null ? (pagesMap.get(profile.ttCfgPage) || null) : null;
  const cntLimBytes = profile.cntLimPage !== null ? (pagesMap.get(profile.cntLimPage) || null) : null;

  const mirrorEnabled = Boolean(cfg0 && (cfg0[0] & 0x80) !== 0 && cfg0[2] >= profile.userStart && cfg0[2] <= profile.userEnd);
  const mirrorByte = cfg0 ? ((cfg0[0] >> 3) & 0x03) : 0;
  const mirrorPage = cfg0 ? cfg0[2] : 0;
  const cttCfiltPf = (cfg0 && profile.hasStatusDetect) ? ((cfg0[0] >> 5) & 0x03) : 0;
  const auth0 = cfg0 ? (cfg0[3] & 0x7F) : profile.totalPages;
  const authActive = auth0 < profile.totalPages;

  const protReadWrite = cfg1 ? ((cfg1[0] & 0x80) !== 0) : false;
  const usrCfgLocked = cfg1 ? ((cfg1[0] & 0x40) !== 0) : false;
  const counterEnabled = cfg1 ? ((cfg1[0] & 0x10) !== 0) : false;
  const showStoredTt = (cfg1 && profile.hasStatusDetect) ? ((cfg1[0] & 0x02) !== 0) : false;
  const showActTt = (cfg1 && profile.hasStatusDetect) ? ((cfg1[0] & 0x01) !== 0) : false;
  const authLim = cfg1 ? (cfg1[2] | ((cfg1[3] & 0x03) << 8)) : 0;

  const sunKeyLocked = keyCfg ? ((keyCfg[0] & 0x80) !== 0) : false;
  const aesKeyLocked = (keyCfg && profile.supportsAesAuth) ? ((keyCfg[0] & 0x40) !== 0) : false;
  const keyLockFrozen = keyCfg ? ((keyCfg[0] & 0x20) !== 0) : false;

  const storeTtStatus = ttCfg ? ((ttCfg[0] & 0x80) !== 0) : false;
  const cttCfgLocked = ttCfg ? ((ttCfg[0] & 0x40) !== 0) : false;

  const cntLimit = cntLimBytes ? (cntLimBytes[0] | (cntLimBytes[1] << 8) | (cntLimBytes[2] << 16)) : 0xFFFFFF;
  const mirrorLen = profile.hasStatusDetect ? 49 : 38;

  return {
    hasStatusDetect: Boolean(profile.hasStatusDetect),
    supportsAesAuth: Boolean(profile.supportsAesAuth),
    authMode: profile.supportsAesAuth ? 'AES-128 Mutual (0x1A)' : '32-bit PWD_AUTH (0x1B)',
    mirrorEnabled,
    mirrorPage,
    mirrorPageHex: `0x${mirrorPage.toString(16).toUpperCase().padStart(2, '0')}`,
    mirrorByte,
    mirrorLen,
    cttCfiltPf,
    auth0,
    authActive,
    protReadWrite,
    usrCfgLocked,
    counterEnabled,
    showStoredTt,
    showActTt,
    authLim,
    sunKeyLocked,
    aesKeyLocked,
    keyLockFrozen,
    storeTtStatus,
    cttCfgLocked,
    cntLimit,
    ttStatus,
    sun: sunHits,
  };
}

// =============================================================================
// CYCLE-ACCURATE MOCK NTAG 223/224 DNA (AND STATUSDETECT) HARDWARE SIMULATOR
// =============================================================================

// Official NXP AN12998 Table 6 valid secp192r1 signature for UID 04 33 02 21 8D 3D 00
export const AN12998_DEMO_UID_HEX = '043302218D3D00';
export const AN12998_DEMO_SIG48_HEX =
  '6A5D5E034F4FC823CACAB56C1A77A409B8DB345F89BD3FD5' +
  '9ED1F9C0093518609BE62D0A20764D2011E47EFA187F29AA';

export class MockNTAG22xDNA {
  /**
   * @param {'223'|'223_sd'|'224'|'224_sd'|object} variantOrOpts
   * @param {object} [extraOpts]
   */
  constructor(variantOrOpts = '223', extraOpts = {}) {
    const opts = typeof variantOrOpts === 'string'
      ? { variant: variantOrOpts, ...(extraOpts || {}) }
      : (variantOrOpts || {});
    const {
      variant = '223',
      uidHex = AN12998_DEMO_UID_HEX,
      signatureHex = AN12998_DEMO_SIG48_HEX,
      counter = 0,
      sunKeyHex = NTAG22X_ZERO_KEY_HEX,
      aesKeyHex = NTAG22X_ZERO_KEY_HEX,
      pwdHex = 'FFFFFFFF',
      packHex = '0000',
      tamperWireOpen = false,
      capacitiveRaw5Hex = '',
      fixedRndBHex = '629FB1507560F896DA308E90E1C16894',
    } = opts;
    this.variant = variant;
    const chipMap = {
      '223': 'NTAG 223 DNA',
      '223_sd': 'NTAG 223 DNA StatusDetect',
      '224': 'NTAG 224 DNA',
      '224_sd': 'NTAG 224 DNA StatusDetect',
    };
    this.chip = chipMap[variant] || 'NTAG 223 DNA';
    this.profile = NTAG_PROFILES[this.chip];
    this.uid = parseHex(uidHex);
    if (this.uid.length !== 7) throw new Error('MockNTAG22xDNA requires a 7-byte UID');
    this.signature = parseHex(signatureHex);
    this.counter = counter & 0xFFFFFF;
    this.sunKey = parseHex(sunKeyHex);
    this.aesKey = parseHex(aesKeyHex);
    this.pwd = parseHex(pwdHex);
    this.pack = parseHex(packHex);
    this.tamperWireOpen = Boolean(tamperWireOpen);
    this.storedTamperOpen = false;
    this.capacitiveRaw5 = capacitiveRaw5Hex ? parseHex(capacitiveRaw5Hex) : null;
    this.fixedRndBHex = fixedRndBHex;

    this.authenticated = false;
    this.pendingRndB = null;
    this.failedAuthCount = 0;
    this.counterIncrementedThisSession = false;

    this.pages = Array.from({ length: this.profile.totalPages }, () => new Uint8Array(4));
    this._initFactoryMemory();
  }

  _initFactoryMemory() {
    const u = this.uid;
    const bcc0 = 0x88 ^ u[0] ^ u[1] ^ u[2];
    const bcc1 = u[3] ^ u[4] ^ u[5] ^ u[6];
    this.pages[0] = new Uint8Array([u[0], u[1], u[2], bcc0]);
    this.pages[1] = new Uint8Array([u[3], u[4], u[5], u[6]]);
    this.pages[2] = new Uint8Array([bcc1, 0x48, 0x00, 0x00]);
    this.pages[3] = new Uint8Array([0xE1, 0x10, this.profile.ccSize, 0x00]);

    // Delivery Lock Control TLV + empty NDEF TLV (NT2H2331G0 / NT2H2421S0 Table 6)
    if (this.profile.ccSize === 0x1A) {
      this.pages[4] = new Uint8Array([0x01, 0x03, 0xE0, 0x0A]);
      this.pages[5] = new Uint8Array([0x44, 0x03, 0x00, 0xFE]);
    } else {
      this.pages[4] = new Uint8Array([0x01, 0x03, 0xA0, 0x0C]);
      this.pages[5] = new Uint8Array([0x34, 0x03, 0x00, 0xFE]);
    }

    const p = this.profile;
    this.pages[p.cfg0Page] = new Uint8Array([0x00, p.hasStatusDetect ? 0x3D : 0x00, 0x00, p.totalPages & 0x7F]);
    this.pages[p.cfg1Page] = new Uint8Array([0x80 | (p.hasStatusDetect ? 0x03 : 0x00), 0x00, 0x00, 0x00]);
    this.pages[p.cntLimPage] = new Uint8Array([0xFF, 0xFF, 0xFF, 0x00]);
    if (p.hasStatusDetect && p.cttCfg0Page !== null) {
      this.pages[p.cttCfg0Page] = new Uint8Array([0x14, 0x00, 0x00, 0x00]);
      this.pages[p.cttCfg1Page] = new Uint8Array([0x14, 0x37, 0x37, 0x00]);
    }
    const sunPages = encodeNtag22xKeyPages(fmtHexCompact(this.sunKey));
    for (let i = 0; i < 4; i++) this.pages[p.sunKeyPage + i] = sunPages[i];
    if (p.supportsAesAuth && p.aesKeyPage !== null) {
      const aesPages = encodeNtag22xKeyPages(fmtHexCompact(this.aesKey));
      for (let i = 0; i < 4; i++) this.pages[p.aesKeyPage + i] = aesPages[i];
    }
  }

  onResetSelection() {
    this.resetSession();
  }

  setTamperOpen(open) {
    this.tamperWireOpen = Boolean(open);
  }

  exchange(cmdBytes) {
    return this.handleExchange(cmdBytes);
  }

  resetSession() {
    this.authenticated = false;
    this.pendingRndB = null;
    this.counterIncrementedThisSession = false;
    if (this.profile.hasStatusDetect && this.tamperWireOpen) {
      const ttCfg = this.pages[this.profile.ttCfgPage];
      if (ttCfg && (ttCfg[0] & 0x80) !== 0) {
        this.storedTamperOpen = true;
      }
    }
  }

  getVersionBytes() {
    const subtype = this.profile.hasStatusDetect ? 0x08 : 0x02;
    const major = this.profile.ccSize === 0x1A ? 0x05 : 0x04;
    const storage = this.profile.ccSize === 0x1A ? 0x10 : 0x0F;
    return new Uint8Array([0x00, 0x04, 0x04, subtype, major, 0x00, storage, 0x03]);
  }

  _buildTtStatusBytes() {
    if (this.capacitiveRaw5 && this.capacitiveRaw5.length >= 5) {
      return this.capacitiveRaw5.slice(0, 5);
    }
    const cfg1 = this.pages[this.profile.cfg1Page];
    const showStored = (cfg1[0] & 0x02) !== 0;
    const showActual = (cfg1[0] & 0x01) !== 0;
    const storedNib = showStored ? (this.storedTamperOpen ? 0x0F : 0x03) : 0x00;
    const actualNib = showActual ? (this.tamperWireOpen ? 0x0F : 0x03) : 0x00;
    const tts = (storedNib << 4) | actualNib;
    return new Uint8Array([0x00, 0x00, 0x00, 0x00, tts]);
  }

  _isWriteOnlySecretPage(page) {
    const p = this.profile;
    if (p.pwdPage !== null && (page === p.pwdPage || page === p.packPage)) return true;
    if (page >= p.sunKeyPage && page < p.sunKeyPage + 4) return true;
    if (p.aesKeyPage !== null && page >= p.aesKeyPage && page < p.aesKeyPage + 4) return true;
    return false;
  }

  _isPageReadProtected(page) {
    if (this.authenticated) return false;
    const cfg0 = this.pages[this.profile.cfg0Page];
    const cfg1 = this.pages[this.profile.cfg1Page];
    const auth0 = cfg0[3] & 0x7F;
    const protRead = (cfg1[0] & 0x80) !== 0;
    return auth0 < this.profile.totalPages && protRead && page >= auth0;
  }

  _isPageWriteProtected(page) {
    if (page < 2 || page >= this.profile.totalPages) return true;
    const p = this.profile;
    const cfg0 = this.pages[p.cfg0Page];
    const cfg1 = this.pages[p.cfg1Page];
    const auth0 = cfg0[3] & 0x7F;
    if (!this.authenticated && auth0 < p.totalPages && page >= auth0) return true;

    // Static locks (Pages 3..15)
    const l0 = this.pages[2][2];
    const l1 = this.pages[2][3];
    if (page === 3 && (l0 & 0x08)) return true;
    if (page >= 4 && page <= 7 && (l0 & (1 << page))) return true;
    if (page >= 8 && page <= 15 && (l1 & (1 << (page - 8)))) return true;

    // Dynamic locks (Pages 16..userEnd)
    if (page >= 16 && page <= p.userEnd && p.dynLockPage !== null) {
      const dl = this.pages[p.dynLockPage];
      const bitIndex = Math.floor((page - 16) / p.dynLockGranularity);
      const byteIdx = Math.floor(bitIndex / 8);
      const bitOff = bitIndex % 8;
      if (byteIdx <= 1 && (dl[byteIdx] & (1 << bitOff))) return true;
    }

    // Config & key locks
    if ((cfg1[0] & 0x40) !== 0 && (page === p.cfg0Page || page === p.cfg1Page || page === p.cntLimPage)) {
      return true;
    }
    const kc = this.pages[p.keyCfgPage][0];
    if ((kc & 0x80) !== 0 && page >= p.sunKeyPage && page < p.sunKeyPage + 4) return true;
    if (p.aesKeyPage !== null && (kc & 0x40) !== 0 && page >= p.aesKeyPage && page < p.aesKeyPage + 4) return true;
    if ((kc & 0x20) !== 0 && page === p.keyCfgPage) return true;
    return false;
  }

  _onFirstReadCheckCounter() {
    const p = this.profile;
    const cfg1 = this.pages[p.cfg1Page];
    const cntEn = (cfg1[0] & 0x10) !== 0;
    if (!cntEn || this.counterIncrementedThisSession) return true;
    const limPg = this.pages[p.cntLimPage];
    const lim = (limPg[0] | (limPg[1] << 8) | (limPg[2] << 16)) || 0xFFFFFF;
    if (this.counter >= 0xFFFFFF || this.counter >= lim) {
      return false; // NAK on counter limit reached (NT2H2421S0 Section 8.7)
    }
    this.counter = (this.counter + 1) & 0xFFFFFF;
    this.counterIncrementedThisSession = true;
    return true;
  }

  _buildVirtualUserBytes() {
    const p = this.profile;
    const user = new Uint8Array(p.userBytes);
    for (let pg = p.userStart; pg <= p.userEnd; pg++) {
      user.set(this.pages[pg], (pg - p.userStart) * 4);
    }
    const cfg0 = this.pages[p.cfg0Page];
    const mirrorEn = (cfg0[0] & 0x80) !== 0;
    const mirrorByte = (cfg0[0] >> 3) & 0x03;
    const mirrorPage = cfg0[2];
    if (!mirrorEn || mirrorPage < p.userStart || mirrorPage > p.userEnd) return user;

    const mirrorLen = p.hasStatusDetect ? 49 : 38;
    const startOff = (mirrorPage - p.userStart) * 4 + mirrorByte;
    if (startOff + mirrorLen > p.userBytes) return user;

    // Also disable mirror if mirror span crosses into read-protected pages while unauthenticated
    const endPage = p.userStart + Math.floor((startOff + mirrorLen - 1) / 4);
    if (this._isPageReadProtected(endPage)) return user;

    const curSunKey = decodeNtag22xKeyPages(
      this.pages[p.sunKeyPage],
      this.pages[p.sunKeyPage + 1],
      this.pages[p.sunKeyPage + 2],
      this.pages[p.sunKeyPage + 3],
    );
    let ttAscii = '';
    if (p.hasStatusDetect) {
      ttAscii = decodeNtag22xTtStatus(this._buildTtStatusBytes()).mirrorAscii;
    }
    const mac = computeNtag22xSunCmac({
      uidHex: fmtHexCompact(this.uid),
      counter: this.counter,
      ttAscii,
      sunKeyHex: fmtHexCompact(curSunKey),
    });
    const mirrorStr = p.hasStatusDetect
      ? `${mac.uidCompact}x${mac.counterHex}x${ttAscii}x${mac.sunCmacHex}`
      : `${mac.uidCompact}x${mac.counterHex}x${mac.sunCmacHex}`;
    user.set(textEncoder.encode(mirrorStr), startOff);
    return user;
  }

  _readSinglePageVirtual(page, virtualUser) {
    if (this._isWriteOnlySecretPage(page)) return new Uint8Array(4);
    if (page >= this.profile.userStart && page <= this.profile.userEnd) {
      const off = (page - this.profile.userStart) * 4;
      return virtualUser.slice(off, off + 4);
    }
    return this.pages[page].slice();
  }

  handleExchange(cmdBytes) {
    if (!cmdBytes || !cmdBytes.length) return { status: 0x01, data: new Uint8Array(0) };
    const cmd = cmdBytes[0];

    if (cmd === NTAG_CMD_GET_VERSION) {
      return { status: 0x00, data: this.getVersionBytes() };
    }

    if (cmd === NTAG_CMD_READ_SIG && cmdBytes.length >= 2 && cmdBytes[1] === 0x00) {
      return { status: 0x00, data: this.signature.slice() };
    }

    if (cmd === NTAG_CMD_READ_CNT && cmdBytes.length >= 2 && cmdBytes[1] === 0x02) {
      const c = this.counter;
      return { status: 0x00, data: new Uint8Array([c & 0xFF, (c >>> 8) & 0xFF, (c >>> 16) & 0xFF]) };
    }

    if (cmd === NTAG_CMD_READ_TT_STATUS && cmdBytes.length >= 2 && cmdBytes[1] === 0x00) {
      if (!this.profile.hasStatusDetect) return { status: 0x01, data: new Uint8Array(0) };
      return { status: 0x00, data: this._buildTtStatusBytes() };
    }

    if (cmd === NTAG_CMD_PWD_AUTH && cmdBytes.length >= 5) {
      if (!this.profile.supportsPwd) return { status: 0x01, data: new Uint8Array(0) };
      const cfg1 = this.pages[this.profile.cfg1Page];
      const authLim = cfg1[2] | ((cfg1[3] & 0x03) << 8);
      if (authLim > 0 && this.failedAuthCount >= authLim) {
        return { status: 0x14, data: new Uint8Array(0) };
      }
      const gotPwd = cmdBytes.subarray(1, 5);
      if (!equalBytes(gotPwd, this.pwd)) {
        if (authLim > 0) this.failedAuthCount++;
        return { status: 0x14, data: new Uint8Array(0) };
      }
      this.failedAuthCount = Math.max(0, this.failedAuthCount - 0x10);
      this.authenticated = true;
      return { status: 0x00, data: this.pack.slice(0, 2) };
    }

    if (cmd === NTAG_CMD_AUTH_AES && cmdBytes.length >= 2 && cmdBytes[1] === 0x00) {
      if (!this.profile.supportsAesAuth) return { status: 0x01, data: new Uint8Array(0) };
      const cfg1 = this.pages[this.profile.cfg1Page];
      const authLim = cfg1[2] | ((cfg1[3] & 0x03) << 8);
      if (authLim > 0 && this.failedAuthCount >= authLim) {
        return { status: 0x14, data: new Uint8Array(0) };
      }
      this.pendingRndB = parseHex(this.fixedRndBHex || '629FB1507560F896DA308E90E1C16894');
      const curAesKey = decodeNtag22xKeyPages(
        this.pages[this.profile.aesKeyPage],
        this.pages[this.profile.aesKeyPage + 1],
        this.pages[this.profile.aesKeyPage + 2],
        this.pages[this.profile.aesKeyPage + 3],
      );
      const encRndB = aes128CbcEncrypt(this.pendingRndB, curAesKey, ZERO_IV_16);
      return { status: 0x00, data: concatBytes(new Uint8Array([0xAF]), encRndB) };
    }

    if (cmd === 0xAF && cmdBytes.length >= 33 && this.pendingRndB) {
      const curAesKey = decodeNtag22xKeyPages(
        this.pages[this.profile.aesKeyPage],
        this.pages[this.profile.aesKeyPage + 1],
        this.pages[this.profile.aesKeyPage + 2],
        this.pages[this.profile.aesKeyPage + 3],
      );
      const dec = aes128CbcDecrypt(cmdBytes.subarray(1, 33), curAesKey, ZERO_IV_16);
      const rndA = dec.subarray(0, 16);
      const gotRndBPrime = dec.subarray(16, 32);
      const expRndBPrime = rotLeft1Byte(this.pendingRndB);
      this.pendingRndB = null;
      const cfg1 = this.pages[this.profile.cfg1Page];
      const authLim = cfg1[2] | ((cfg1[3] & 0x03) << 8);
      if (!equalBytes(gotRndBPrime, expRndBPrime)) {
        if (authLim > 0) this.failedAuthCount++;
        this.authenticated = false;
        return { status: 0x14, data: new Uint8Array(0) };
      }
      this.failedAuthCount = Math.max(0, this.failedAuthCount - 0x10);
      this.authenticated = true;
      const encRndAPrime = aes128CbcEncrypt(rotLeft1Byte(rndA), curAesKey, ZERO_IV_16);
      return { status: 0x00, data: concatBytes(new Uint8Array([0x00]), encRndAPrime) };
    }

    if (cmd === MIFARE_CMD_READ && cmdBytes.length >= 2) {
      const addr = cmdBytes[1];
      if (addr >= this.profile.totalPages || this._isPageReadProtected(addr)) {
        return { status: 0x13, data: new Uint8Array(0) };
      }
      if (!this._onFirstReadCheckCounter()) return { status: 0x13, data: new Uint8Array(0) };
      const vUser = this._buildVirtualUserBytes();
      const cfg0 = this.pages[this.profile.cfg0Page];
      const cfg1 = this.pages[this.profile.cfg1Page];
      const auth0 = cfg0[3] & 0x7F;
      const protRead = !this.authenticated && auth0 < this.profile.totalPages && ((cfg1[0] & 0x80) !== 0);
      const wrapLimit = protRead ? auth0 : this.profile.totalPages;
      const chunks = [];
      for (let i = 0; i < 4; i++) {
        const pg = (addr + i) % wrapLimit;
        chunks.push(this._readSinglePageVirtual(pg, vUser));
      }
      return { status: 0x00, data: concatBytes(...chunks) };
    }

    if (cmd === NTAG_CMD_FAST_READ && cmdBytes.length >= 3) {
      const start = cmdBytes[1];
      const end = cmdBytes[2];
      if (start > end || end >= this.profile.totalPages) return { status: 0x13, data: new Uint8Array(0) };
      for (let pg = start; pg <= end; pg++) {
        if (this._isPageReadProtected(pg)) return { status: 0x13, data: new Uint8Array(0) };
      }
      if (!this._onFirstReadCheckCounter()) return { status: 0x13, data: new Uint8Array(0) };
      const vUser = this._buildVirtualUserBytes();
      const chunks = [];
      for (let pg = start; pg <= end; pg++) {
        chunks.push(this._readSinglePageVirtual(pg, vUser));
      }
      return { status: 0x00, data: concatBytes(...chunks) };
    }

    if (cmd === MIFARE_CMD_UL_WRITE && cmdBytes.length >= 6) {
      const page = cmdBytes[1];
      const d4 = cmdBytes.slice(2, 6);
      if (this._isPageWriteProtected(page)) return { status: 0x13, data: new Uint8Array(0) };
      if (page === 2) {
        this.pages[2][2] |= d4[2];
        this.pages[2][3] |= d4[3];
      } else if (page === 3) {
        for (let i = 0; i < 4; i++) this.pages[3][i] |= d4[i];
      } else if (page === this.profile.dynLockPage) {
        for (let i = 0; i < 3; i++) this.pages[page][i] |= d4[i];
      } else if (this.profile.pwdPage !== null && page === this.profile.pwdPage) {
        this.pwd = d4.slice();
      } else if (this.profile.packPage !== null && page === this.profile.packPage) {
        this.pack = d4.slice(0, 2);
      } else {
        this.pages[page] = d4.slice();
      }
      return { status: 0x00, data: new Uint8Array([0x0A]) };
    }

    return { status: 0x01, data: new Uint8Array(0) };
  }

  createMockDriver() {
    const self = this;
    const logEntries = [];
    return {
      connected: true,
      log: {
        entries: logEntries,
        add(msg, meta = {}) { logEntries.push({ msg, ...meta }); },
      },
      async setRfField(on) {
        if (!on) self.resetSession();
      },
      async setMaxRetries() {},
      async inSelect() { return 0; },
      async inListPassiveTarget() {
        self.resetSession();
        return [{
          tg: 1,
          protocol: 'ISO14443-A',
          atqa: new Uint8Array([0x00, 0x44]),
          sak: 0x00,
          uid: self.uid.slice(),
        }];
      },
      async inDataExchange(_tg, payload) {
        return self.handleExchange(payload);
      },
    };
  }
}

// =============================================================================
// NXP MIFARE ULTRALIGHT AES (MF0AES(H)20) AUTH, CMAC_PROT & HARDWARE SIMULATOR
// =============================================================================

export const ULTRALIGHT_AES_KEY_SLOTS = {
  0: { name: 'DataProtKey', startPage: 48 },
  1: { name: 'UIDRetrKey', startPage: 52 },
  2: { name: 'OriginalityKey', startPage: 56 },
};

/**
 * Compute 8-byte odd-indexed AES-128-CMAC for MIFARE Ultralight AES CMAC_PROT
 * per NXP MF0AES(H)20 Section 9.7.3:
 * CMAC Input = CmdCtr (2B little-endian) || CmdOrRespPayload
 * Truncated MAC = odd byte indices [1, 3, 5, 7, 9, 11, 13, 15]
 */
export function computeUltralightAesMac(sesAuthMacKey, cmdCtr, payloadBytes) {
  const key = sesAuthMacKey instanceof Uint8Array ? sesAuthMacKey : parseHex(sesAuthMacKey);
  if (key.length !== 16) throw new Error('SesAuthMACKey must be 16 bytes');
  const payload = payloadBytes instanceof Uint8Array ? payloadBytes : parseHex(payloadBytes);
  const ctrLe = new Uint8Array([cmdCtr & 0xFF, (cmdCtr >>> 8) & 0xFF]);
  const full = aes128Cmac(key, concatBytes(ctrLe, payload));
  const trunc = new Uint8Array(8);
  for (let i = 0; i < 8; i++) trunc[i] = full[i * 2 + 1];
  return trunc;
}

/**
 * Perform MIFARE Ultralight AES (MF0AES(H)20) 3-pass AES-128-CBC (IV=0) mutual
 * authentication (0x1A <keyNo 0..2> + 0xAF) and derive the SV2 SesAuthMACKey for CMAC_PROT.
 */
export async function ultralightAesAuth(drv, tg, {
  keyNo = 0,
  keyHex = NTAG22X_ZERO_KEY_HEX,
  cmacProt = false,
  rndAOverride = null,
} = {}) {
  const slot = Number(keyNo);
  if (!Number.isInteger(slot) || slot < 0 || slot > 2) {
    throw new Error('MIFARE Ultralight AES keyNo must be 0 (DataProtKey), 1 (UIDRetrKey), or 2 (OriginalityKey)');
  }
  const key = parseHex(keyHex || NTAG22X_ZERO_KEY_HEX);
  if (key.length !== 16) {
    throw new Error('MIFARE Ultralight AES key must be 16 bytes (32 hex characters)');
  }
  const r1 = await drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_AUTH_AES, slot & 0xFF]));
  if (r1.status !== 0 || r1.data.length < 17 || r1.data[0] !== 0xAF) {
    throw new PN532Error(`MIFARE Ultralight AES auth step 1 (key #${slot}) rejected: ${errorName(r1.status)}`, r1.status);
  }
  const encRndB = r1.data.slice(1, 17);
  const rndB = aes128CbcDecrypt(encRndB, key, ZERO_IV_16);
  const rndBPrime = rotLeft1Byte(rndB);

  let rndA;
  if (rndAOverride) {
    rndA = rndAOverride instanceof Uint8Array ? rndAOverride : parseHex(rndAOverride);
    if (rndA.length !== 16) throw new Error('rndAOverride must be 16 bytes');
  } else {
    rndA = new Uint8Array(16);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(rndA);
    else for (let i = 0; i < 16; i++) rndA[i] = (Math.random() * 256) | 0;
  }

  const tokenAb = aes128CbcEncrypt(concatBytes(rndA, rndBPrime), key, ZERO_IV_16);
  const r2 = await drv.inDataExchange(tg, concatBytes(new Uint8Array([0xAF]), tokenAb));
  if (r2.status !== 0 || r2.data.length < 17 || r2.data[0] !== 0x00) {
    throw new PN532Error(`MIFARE Ultralight AES auth step 2 rejected (wrong key #${slot} or AUTHLIM reached): ${errorName(r2.status)}`, r2.status);
  }
  const gotRndAPrime = aes128CbcDecrypt(r2.data.slice(1, 17), key, ZERO_IV_16);
  const expectedRndAPrime = rotLeft1Byte(rndA);
  if (!equalBytes(gotRndAPrime, expectedRndAPrime)) {
    throw new PN532Error('MIFARE Ultralight AES mutual authentication failed (tag RndA verification mismatch)');
  }

  // SV2 = 5A A5 00 01 00 80 || RndA[0..1] || (RndA[2..7] XOR RndB[0..5]) || RndB[6..15] || RndA[8..15]
  const xor6 = new Uint8Array(6);
  for (let i = 0; i < 6; i++) xor6[i] = rndA[2 + i] ^ rndB[i];
  const sv2 = concatBytes(
    new Uint8Array([0x5A, 0xA5, 0x00, 0x01, 0x00, 0x80]),
    rndA.subarray(0, 2),
    xor6,
    rndB.subarray(6, 16),
    rndA.subarray(8, 16),
  );
  const sesAuthMacKey = aes128Cmac(key, sv2);
  if (drv && drv.log) {
    drv.log.add(
      `MIFARE Ultralight AES mutual auth succeeded (${ULTRALIGHT_AES_KEY_SLOTS[slot].name} #${slot})`,
      { level: 'tag', category: 'tag' },
    );
  }
  return {
    authenticated: true,
    isUltralightAes: true,
    keyNo: slot,
    keyName: ULTRALIGHT_AES_KEY_SLOTS[slot].name,
    keyHex: fmtHexCompact(key),
    rndAHex: fmtHexCompact(rndA),
    rndBHex: fmtHexCompact(rndB),
    sesAuthMacKey,
    sesAuthMacKeyHex: fmtHexCompact(sesAuthMacKey),
    cmdCtr: 0,
    cmacProt: Boolean(cmacProt),
  };
}

/**
 * Execute a MIFARE Ultralight AES command, appending an 8-byte command CMAC and
 * verifying/stripping the 8-byte response CMAC whenever session.cmacProt is active.
 */
export async function ultralightAesTransceive(drv, tg, session, cmdBytes, { expectAckOnly = false } = {}) {
  const rawCmd = cmdBytes instanceof Uint8Array ? cmdBytes : parseHex(cmdBytes);
  if (!session || !session.authenticated || !session.cmacProt) {
    const plainResp = await drv.inDataExchange(tg, rawCmd);
    if (session && session.authenticated && plainResp.status === 0) {
      session.cmdCtr = (session.cmdCtr + 1) & 0xFFFF;
    }
    return plainResp;
  }

  const txMac = computeUltralightAesMac(session.sesAuthMacKey, session.cmdCtr, rawCmd);
  const wireCmd = concatBytes(rawCmd, txMac);
  const r = await drv.inDataExchange(tg, wireCmd);
  if (r.status !== 0) return r;

  session.cmdCtr = (session.cmdCtr + 1) & 0xFFFF;
  // 4-bit ACK (0x0A) responses on WRITE (0xA2) / INCR_CNT (0xA5) carry no trailing CMAC
  if (expectAckOnly || r.data.length <= 1) {
    return r;
  }
  if (r.data.length < 9) {
    throw new PN532Error(`MIFARE Ultralight AES CMAC_PROT response too short (${r.data.length}B, expected payload + 8B MAC)`);
  }
  const payload = r.data.slice(0, r.data.length - 8);
  const gotMac = r.data.slice(r.data.length - 8);
  const expMac = computeUltralightAesMac(session.sesAuthMacKey, session.cmdCtr, payload);
  if (!equalBytes(gotMac, expMac)) {
    throw new PN532Error('MIFARE Ultralight AES CMAC_PROT response MAC verification failed');
  }
  return {
    status: 0,
    data: payload,
    txMacHex: fmtHexCompact(txMac),
    rxMacHex: fmtHexCompact(gotMac),
    rxMacVerified: true,
  };
}

/**
 * Summarize MIFARE Ultralight AES (MF0AES(H)20) configuration registers (Pages 41 & 42).
 */
export function summarizeUltralightAesConfig(profile, pagesMap) {
  if (!profile || !profile.isUltralightAes) return null;
  const cfg0 = pagesMap.get(profile.cfg0Page) || null;
  const cfg1 = pagesMap.get(profile.cfg1Page) || null;
  const mirrorConf = cfg0 ? ((cfg0[0] >> 6) & 0x03) : 0;
  const mirrorByte = cfg0 ? ((cfg0[0] >> 4) & 0x03) : 0;
  const strongMod = cfg0 ? ((cfg0[0] & 0x04) !== 0) : false;
  const mirrorPage = cfg0 ? cfg0[2] : 0;
  const auth0 = cfg0 ? (cfg0[3] & 0x3F) : 0x3C;
  const authActive = auth0 < profile.totalPages;

  const protReadWrite = cfg1 ? ((cfg1[0] & 0x80) !== 0) : false;
  const cfgLocked = cfg1 ? ((cfg1[0] & 0x40) !== 0) : false;
  const cmacProt = cfg1 ? ((cfg1[0] & 0x20) !== 0) : false;
  const counterEnabled = cfg1 ? ((cfg1[0] & 0x10) !== 0) : false;
  const counterPwdProt = cfg1 ? ((cfg1[0] & 0x08) !== 0) : false;
  const authLim = cfg1 ? (cfg1[2] | ((cfg1[3] & 0x03) << 8) || (cfg1[0] & 0x07)) : 0;
  const dataProtKeyLocked = cfg1 ? ((cfg1[1] & 0x80) !== 0) : false;
  const uidRetrKeyLocked = cfg1 ? ((cfg1[1] & 0x40) !== 0) : false;

  return {
    authMode: cmacProt ? 'AES-128 Mutual (0x1A) + CMAC_PROT' : 'AES-128 Mutual (0x1A)',
    mirrorConf,
    mirrorByte,
    mirrorPage,
    strongMod,
    auth0,
    authActive,
    protReadWrite,
    cfgLocked,
    cmacProt,
    counterEnabled,
    counterPwdProt,
    authLim,
    dataProtKeyLocked,
    uidRetrKeyLocked,
  };
}

/**
 * Provision MIFARE Ultralight AES DataProtKey / UIDRetrKey and CFG0/CFG1 (AUTH0, PROT, CMAC_PROT).
 * Automatically detects whether CMAC_PROT is already active on the card and verifies new DataProtKey
 * authentication before committing AUTH0 / CMAC_PROT to prevent accidental lockout.
 */
export async function provisionUltralightAesKey(drv, tg, {
  currentKeyHex = NTAG22X_ZERO_KEY_HEX,
  newDataProtKeyHex = '',
  newUidRetrKeyHex = '',
  auth0 = 4,
  protectRead = false,
  cmacProt = false,
  counterEn = false,
  authLim = 0,
  lockDataProtKey = false,
  lockUidRetrKey = false,
} = {}) {
  const ver = await drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_GET_VERSION]));
  if (ver.status !== 0 || ver.data.length < 8 || identifyType2FromVersion(ver.data) !== 'MIFARE Ultralight AES') {
    throw new PN532Error('Detected tag is not a MIFARE Ultralight AES (MF0AES20)');
  }
  const profile = NTAG_PROFILES['MIFARE Ultralight AES'];
  const auth0Num = Number(auth0);
  if (!Number.isInteger(auth0Num) || auth0Num < 3 || auth0Num > 60) {
    throw new Error('Ultralight AES AUTH0 must be between 3 and 60 (60 / 0x3C disables auth)');
  }

  let session = await ultralightAesAuth(drv, tg, { keyNo: 0, keyHex: currentKeyHex, cmacProt: false });
  // Probe Page 41..42 (CFG0/CFG1): if plain READ fails, re-auth with CMAC_PROT=true
  let cfgRead = await ultralightAesTransceive(drv, tg, session, new Uint8Array([MIFARE_CMD_READ, profile.cfg0Page]));
  if (cfgRead.status !== 0 || cfgRead.data.length < 8) {
    session = await ultralightAesAuth(drv, tg, { keyNo: 0, keyHex: currentKeyHex, cmacProt: true });
    cfgRead = await ultralightAesTransceive(drv, tg, session, new Uint8Array([MIFARE_CMD_READ, profile.cfg0Page]));
    if (cfgRead.status !== 0 || cfgRead.data.length < 8) {
      throw new PN532Error('Failed to read Ultralight AES CFG0/CFG1 registers after authentication');
    }
  }
  const curCfg0 = cfgRead.data.slice(0, 4);
  const curCfg1 = cfgRead.data.slice(4, 8);
  const curCmacProt = (curCfg1[0] & 0x20) !== 0;
  session.cmacProt = curCmacProt;
  if (curCfg1[0] & 0x40) {
    throw new PN532Error('MIFARE Ultralight AES configuration pages are permanently locked (CFGLCK=1)');
  }

  const writePg = async (pg, d4) => {
    const wr = await ultralightAesTransceive(
      drv,
      tg,
      session,
      concatBytes(new Uint8Array([MIFARE_CMD_UL_WRITE, pg & 0xFF]), d4),
      { expectAckOnly: true },
    );
    if (wr.status !== 0) {
      throw new PN532Error(`Ultralight AES page ${pg} write failed: ${errorName(wr.status)}`, wr.status);
    }
  };

  let activeDataProtKey = currentKeyHex || NTAG22X_ZERO_KEY_HEX;
  let dataProtKeyUpdated = false;
  if (newDataProtKeyHex && String(newDataProtKeyHex).trim()) {
    const keyPages = encodeNtag22xKeyPages(newDataProtKeyHex);
    for (let i = 0; i < 4; i++) {
      await writePg(profile.dataProtKeyPage + i, keyPages[i]);
    }
    activeDataProtKey = newDataProtKeyHex;
    dataProtKeyUpdated = true;
    // Re-authenticate immediately with the new DataProtKey to verify before enabling AUTH0
    session = await ultralightAesAuth(drv, tg, { keyNo: 0, keyHex: activeDataProtKey, cmacProt: curCmacProt });
  }

  let uidRetrKeyUpdated = false;
  if (newUidRetrKeyHex && String(newUidRetrKeyHex).trim()) {
    const uidKeyPages = encodeNtag22xKeyPages(newUidRetrKeyHex);
    for (let i = 0; i < 4; i++) {
      await writePg(profile.uidRetrKeyPage + i, uidKeyPages[i]);
    }
    uidRetrKeyUpdated = true;
  }

  const lim10 = Math.max(0, Math.min(0x3FE, Number(authLim) || 0));
  const nextCfg1 = new Uint8Array([
    (protectRead ? 0x80 : 0x00)
      | (cmacProt ? 0x20 : 0x00)
      | (counterEn ? 0x10 : 0x00)
      | (curCfg1[0] & 0x08),
    (curCfg1[1] & 0x3F)
      | (lockDataProtKey ? 0x80 : 0x00)
      | (lockUidRetrKey ? 0x40 : 0x00),
    lim10 & 0xFF,
    (lim10 >>> 8) & 0x03,
  ]);
  const nextCfg0 = new Uint8Array([
    curCfg0[0],
    curCfg0[1],
    curCfg0[2],
    auth0Num & 0x3F,
  ]);

  await writePg(profile.cfg1Page, nextCfg1);
  // Updating CFG1 bit 5 takes effect immediately for subsequent commands in or across sessions
  session.cmacProt = Boolean(cmacProt);
  await writePg(profile.cfg0Page, nextCfg0);

  return {
    chip: 'MIFARE Ultralight AES',
    auth0: auth0Num,
    protectRead: Boolean(protectRead),
    cmacProt: Boolean(cmacProt),
    dataProtKeyUpdated,
    uidRetrKeyUpdated,
    cfg0Hex: fmtHex(nextCfg0),
    cfg1Hex: fmtHex(nextCfg1),
  };
}

export class MockUltralightAES {
  constructor({
    uidHex = AN12998_DEMO_UID_HEX,
    signatureHex = AN12998_DEMO_SIG48_HEX,
    dataProtKeyHex = NTAG22X_ZERO_KEY_HEX,
    uidRetrKeyHex = NTAG22X_ZERO_KEY_HEX,
    origKeyHex = NTAG22X_ZERO_KEY_HEX,
    auth0 = 0x3C,
    protectRead = false,
    cmacProt = false,
    counters = [0, 0, 0],
    fixedRndBHex = '0C83A4048F9118B0291224D23224012D',
  } = {}) {
    this.chip = 'MIFARE Ultralight AES';
    this.profile = NTAG_PROFILES[this.chip];
    this.uid = parseHex(uidHex);
    if (this.uid.length !== 7) throw new Error('MockUltralightAES requires a 7-byte UID');
    this.signature = parseHex(signatureHex);
    this.counters = counters.map((c) => (Number(c) || 0) & 0xFFFFFF);
    this.fixedRndBHex = fixedRndBHex;

    this.authenticated = false;
    this.authedKeyNo = null;
    this.pendingRndB = null;
    this.pendingKeyNo = null;
    this.sesAuthMacKey = null;
    this.cmdCtr = 0;
    this.failedAuthCount = 0;
    this.counterIncrementedThisSession = false;

    this.pages = Array.from({ length: this.profile.totalPages }, () => new Uint8Array(4));
    this._initFactoryMemory({
      dataProtKeyHex,
      uidRetrKeyHex,
      origKeyHex,
      auth0,
      protectRead,
      cmacProt,
    });
  }

  _initFactoryMemory({ dataProtKeyHex, uidRetrKeyHex, origKeyHex, auth0, protectRead, cmacProt }) {
    const u = this.uid;
    const bcc0 = 0x88 ^ u[0] ^ u[1] ^ u[2];
    const bcc1 = u[3] ^ u[4] ^ u[5] ^ u[6];
    this.pages[0] = new Uint8Array([u[0], u[1], u[2], bcc0]);
    this.pages[1] = new Uint8Array([u[3], u[4], u[5], u[6]]);
    this.pages[2] = new Uint8Array([bcc1, 0x48, 0x00, 0x00]);
    this.pages[3] = new Uint8Array([0xE1, 0x10, this.profile.ccSize, 0x00]);
    this.pages[4] = new Uint8Array([0x01, 0x03, 0xA0, 0x0C]);
    this.pages[5] = new Uint8Array([0x34, 0x03, 0x00, 0xFE]);

    const p = this.profile;
    this.pages[p.cfg0Page] = new Uint8Array([0x00, 0x00, 0x00, auth0 & 0x3F]);
    this.pages[p.cfg1Page] = new Uint8Array([
      (protectRead ? 0x80 : 0x00) | (cmacProt ? 0x20 : 0x00),
      0x05,
      0x00,
      0x00,
    ]);

    const writeKeySlot = (basePg, kHex) => {
      const kp = encodeNtag22xKeyPages(kHex);
      for (let i = 0; i < 4; i++) this.pages[basePg + i] = kp[i];
    };
    writeKeySlot(p.dataProtKeyPage, dataProtKeyHex);
    writeKeySlot(p.uidRetrKeyPage, uidRetrKeyHex);
    writeKeySlot(p.origKeyPage, origKeyHex);
  }

  resetSession() {
    this.authenticated = false;
    this.authedKeyNo = null;
    this.pendingRndB = null;
    this.pendingKeyNo = null;
    this.sesAuthMacKey = null;
    this.cmdCtr = 0;
    this.counterIncrementedThisSession = false;
  }

  onResetSelection() {
    this.resetSession();
  }

  getVersionBytes() {
    return new Uint8Array([0x00, 0x04, 0x03, 0x01, 0x04, 0x00, 0x0F, 0x03]);
  }

  _getKeyForSlot(slot) {
    const base = ULTRALIGHT_AES_KEY_SLOTS[slot]?.startPage;
    if (base === undefined) return null;
    return decodeNtag22xKeyPages(
      this.pages[base],
      this.pages[base + 1],
      this.pages[base + 2],
      this.pages[base + 3],
    );
  }

  _isCmacProtEnabled() {
    return (this.pages[this.profile.cfg1Page][0] & 0x20) !== 0;
  }

  _isWriteOnlyKeyPage(page) {
    return page >= this.profile.readablePages;
  }

  _isPageReadProtected(page) {
    if (page >= this.profile.readablePages) return true;
    if (this.authenticated && this.authedKeyNo === 0) return false;
    const cfg0 = this.pages[this.profile.cfg0Page];
    const cfg1 = this.pages[this.profile.cfg1Page];
    const auth0 = cfg0[3] & 0x3F;
    const protRead = (cfg1[0] & 0x80) !== 0;
    return auth0 < this.profile.totalPages && protRead && page >= auth0;
  }

  _isPageWriteProtected(page) {
    if (page < 2 || page >= this.profile.totalPages) return true;
    const p = this.profile;
    const cfg0 = this.pages[p.cfg0Page];
    const cfg1 = this.pages[p.cfg1Page];
    const auth0 = cfg0[3] & 0x3F;
    if (!(this.authenticated && this.authedKeyNo === 0) && auth0 < p.totalPages && page >= auth0) {
      return true;
    }
    if ((cfg1[0] & 0x40) !== 0 && (page === p.cfg0Page || page === p.cfg1Page)) return true;
    if ((cfg1[1] & 0x80) !== 0 && page >= p.dataProtKeyPage && page < p.dataProtKeyPage + 4) return true;
    if ((cfg1[1] & 0x40) !== 0 && page >= p.uidRetrKeyPage && page < p.uidRetrKeyPage + 4) return true;
    return false;
  }

  handleExchange(cmdBytes) {
    if (!cmdBytes || !cmdBytes.length) return { status: 0x01, data: new Uint8Array(0) };
    const cmd = cmdBytes[0];

    // Step 1 & Step 2 of 3-pass AES-128 mutual auth (never wrapped in CMAC_PROT)
    if (cmd === NTAG_CMD_AUTH_AES && cmdBytes.length === 2) {
      const slot = cmdBytes[1];
      if (!ULTRALIGHT_AES_KEY_SLOTS[slot]) return { status: 0x13, data: new Uint8Array(0) };
      const cfg1 = this.pages[this.profile.cfg1Page];
      const authLim = cfg1[2] | ((cfg1[3] & 0x03) << 8);
      if (authLim > 0 && this.failedAuthCount >= authLim) {
        return { status: 0x14, data: new Uint8Array(0) };
      }
      this.resetSession();
      this.pendingKeyNo = slot;
      this.pendingRndB = parseHex(this.fixedRndBHex || '0C83A4048F9118B0291224D23224012D');
      const key = this._getKeyForSlot(slot);
      const encRndB = aes128CbcEncrypt(this.pendingRndB, key, ZERO_IV_16);
      return { status: 0x00, data: concatBytes(new Uint8Array([0xAF]), encRndB) };
    }

    if (cmd === 0xAF && cmdBytes.length === 33 && this.pendingRndB !== null) {
      const slot = this.pendingKeyNo;
      const key = this._getKeyForSlot(slot);
      const rndB = this.pendingRndB;
      this.pendingRndB = null;
      this.pendingKeyNo = null;
      const dec = aes128CbcDecrypt(cmdBytes.subarray(1, 33), key, ZERO_IV_16);
      const rndA = dec.subarray(0, 16);
      const gotRndBPrime = dec.subarray(16, 32);
      const expRndBPrime = rotLeft1Byte(rndB);
      const cfg1 = this.pages[this.profile.cfg1Page];
      const authLim = cfg1[2] | ((cfg1[3] & 0x03) << 8);
      if (!equalBytes(gotRndBPrime, expRndBPrime)) {
        if (authLim > 0) this.failedAuthCount++;
        return { status: 0x14, data: new Uint8Array(0) };
      }
      this.failedAuthCount = Math.max(0, this.failedAuthCount - 0x10);
      this.authenticated = true;
      this.authedKeyNo = slot;
      this.cmdCtr = 0;
      const xor6 = new Uint8Array(6);
      for (let i = 0; i < 6; i++) xor6[i] = rndA[2 + i] ^ rndB[i];
      const sv2 = concatBytes(
        new Uint8Array([0x5A, 0xA5, 0x00, 0x01, 0x00, 0x80]),
        rndA.subarray(0, 2),
        xor6,
        rndB.subarray(6, 16),
        rndA.subarray(8, 16),
      );
      this.sesAuthMacKey = aes128Cmac(key, sv2);
      const encRndAPrime = aes128CbcEncrypt(rotLeft1Byte(rndA), key, ZERO_IV_16);
      return { status: 0x00, data: concatBytes(new Uint8Array([0x00]), encRndAPrime) };
    }

    // Check CMAC_PROT framing when authenticated and CFG1 bit 5 is set
    const useCmac = this.authenticated && this._isCmacProtEnabled();
    let coreCmd = cmdBytes;
    if (useCmac) {
      if (cmdBytes.length < 9) {
        this.resetSession();
        return { status: 0x13, data: new Uint8Array(0) };
      }
      coreCmd = cmdBytes.subarray(0, cmdBytes.length - 8);
      const gotMac = cmdBytes.subarray(cmdBytes.length - 8);
      const expMac = computeUltralightAesMac(this.sesAuthMacKey, this.cmdCtr, coreCmd);
      if (!equalBytes(gotMac, expMac)) {
        this.resetSession();
        return { status: 0x14, data: new Uint8Array(0) };
      }
    }

    const wrapDataResp = (payload) => {
      if (this.authenticated) this.cmdCtr = (this.cmdCtr + 1) & 0xFFFF;
      if (!useCmac) return { status: 0x00, data: payload };
      const rxMac = computeUltralightAesMac(this.sesAuthMacKey, this.cmdCtr, payload);
      return { status: 0x00, data: concatBytes(payload, rxMac) };
    };
    const wrapAckResp = () => {
      if (this.authenticated) this.cmdCtr = (this.cmdCtr + 1) & 0xFFFF;
      return { status: 0x00, data: new Uint8Array([0x0A]) };
    };

    if (coreCmd[0] === NTAG_CMD_GET_VERSION && coreCmd.length === 1) {
      return wrapDataResp(this.getVersionBytes());
    }

    if (coreCmd[0] === NTAG_CMD_READ_SIG && coreCmd.length === 2 && coreCmd[1] === 0x00) {
      return wrapDataResp(this.signature.slice(0, 48));
    }

    if (coreCmd[0] === NTAG_CMD_READ_CNT && coreCmd.length === 2 && coreCmd[1] <= 2) {
      const c = this.counters[coreCmd[1]];
      return wrapDataResp(new Uint8Array([c & 0xFF, (c >>> 8) & 0xFF, (c >>> 16) & 0xFF]));
    }

    if (coreCmd[0] === 0x3E && coreCmd.length === 2 && coreCmd[1] <= 2) {
      return wrapDataResp(new Uint8Array([0xBD]));
    }

    if (coreCmd[0] === 0xA5 && coreCmd.length === 6 && coreCmd[1] <= 2) {
      const idx = coreCmd[1];
      const delta = coreCmd[2] | (coreCmd[3] << 8) | (coreCmd[4] << 16);
      this.counters[idx] = Math.min(0xFFFFFF, this.counters[idx] + delta);
      return wrapAckResp();
    }

    if (coreCmd[0] === MIFARE_CMD_READ && coreCmd.length === 2) {
      const addr = coreCmd[1];
      if (addr >= this.profile.readablePages || this._isPageReadProtected(addr)) {
        this.resetSession();
        return { status: 0x13, data: new Uint8Array(0) };
      }
      const cfg0 = this.pages[this.profile.cfg0Page];
      const cfg1 = this.pages[this.profile.cfg1Page];
      if ((cfg1[0] & 0x10) !== 0 && !this.counterIncrementedThisSession) {
        this.counters[2] = Math.min(0xFFFFFF, this.counters[2] + 1);
        this.counterIncrementedThisSession = true;
      }
      const auth0 = cfg0[3] & 0x3F;
      const protRead = !(this.authenticated && this.authedKeyNo === 0)
        && auth0 < this.profile.readablePages && ((cfg1[0] & 0x80) !== 0);
      const wrapLimit = protRead ? auth0 : this.profile.readablePages;
      const chunks = [];
      for (let i = 0; i < 4; i++) {
        const pg = (addr + i) % wrapLimit;
        chunks.push(this._isWriteOnlyKeyPage(pg) ? new Uint8Array(4) : this.pages[pg].slice());
      }
      return wrapDataResp(concatBytes(...chunks));
    }

    if (coreCmd[0] === NTAG_CMD_FAST_READ && coreCmd.length === 3) {
      const start = coreCmd[1];
      const end = coreCmd[2];
      if (start > end || end >= this.profile.readablePages) {
        this.resetSession();
        return { status: 0x13, data: new Uint8Array(0) };
      }
      for (let pg = start; pg <= end; pg++) {
        if (this._isPageReadProtected(pg)) {
          this.resetSession();
          return { status: 0x13, data: new Uint8Array(0) };
        }
      }
      const cfg1 = this.pages[this.profile.cfg1Page];
      if ((cfg1[0] & 0x10) !== 0 && !this.counterIncrementedThisSession) {
        this.counters[2] = Math.min(0xFFFFFF, this.counters[2] + 1);
        this.counterIncrementedThisSession = true;
      }
      const chunks = [];
      for (let pg = start; pg <= end; pg++) {
        chunks.push(this._isWriteOnlyKeyPage(pg) ? new Uint8Array(4) : this.pages[pg].slice());
      }
      return wrapDataResp(concatBytes(...chunks));
    }

    if (coreCmd[0] === MIFARE_CMD_UL_WRITE && coreCmd.length === 6) {
      const page = coreCmd[1];
      const d4 = coreCmd.slice(2, 6);
      if (this._isPageWriteProtected(page)) {
        this.resetSession();
        return { status: 0x13, data: new Uint8Array(0) };
      }
      if (page === 2) {
        this.pages[2][2] |= d4[2];
        this.pages[2][3] |= d4[3];
      } else if (page === 3) {
        for (let i = 0; i < 4; i++) this.pages[3][i] |= d4[i];
      } else if (page === this.profile.dynLockPage) {
        for (let i = 0; i < 3; i++) this.pages[page][i] |= d4[i];
      } else {
        this.pages[page] = d4.slice();
      }
      return wrapAckResp();
    }

    return { status: 0x01, data: new Uint8Array(0) };
  }

  createMockDriver() {
    const self = this;
    const logEntries = [];
    return {
      connected: true,
      log: {
        entries: logEntries,
        add(msg, meta = {}) { logEntries.push({ msg, ...meta }); },
      },
      async setRfField(on) {
        if (!on) self.resetSession();
      },
      async setMaxRetries() {},
      async inSelect() { return 0; },
      async inListPassiveTarget() {
        self.resetSession();
        return [{
          tg: 1,
          protocol: 'ISO14443-A',
          atqa: new Uint8Array([0x00, 0x44]),
          sak: 0x00,
          uid: self.uid.slice(),
        }];
      },
      async inDataExchange(_tg, payload) {
        return self.handleExchange(payload);
      },
    };
  }
}
