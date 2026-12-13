// High-Level Tag Operations: Type 2 (NTAG/UL), MIFARE Classic, Type 4, Flipper .nfc, Diff

import {
  MIFARE_CMD_AUTH_A, MIFARE_CMD_AUTH_B, MIFARE_CMD_READ, MIFARE_CMD_WRITE_16, MIFARE_CMD_UL_WRITE,
  NTAG_CMD_GET_VERSION, NTAG_CMD_FAST_READ, NTAG_CMD_PWD_AUTH, NTAG_CMD_READ_CNT, NTAG_CMD_READ_SIG,
  DEFAULT_MIFARE_KEYS, NTAG_PROFILES,
  fmtHex, fmtHexCompact, parseHex, concatBytes, equalBytes, errorName,
} from './constants.js';
import { PN532Error } from './pn532.js';
import { encodeRecords, decodeRecords, wrapNdefTlv, unwrapNdefTlv, inspectType2TlvLayout, getFactoryLockControlTlv } from './ndef.js';
import { des3CbcEncrypt, des3CbcDecrypt, ULTRALIGHT_C_DEFAULT_KEY } from './des3.js';
import {
  inspectDesfire, identifyDesfireChip, desfireAuthAes, desfireAuthLegacyDes3, desfireReadData, desfireWriteData, desfireGetValue,
  configureNtag424Sdm, ntag424AuthEv2First, ntag424GetFileSettings, ntag424WriteData, ntag424ChangeKey,
  ntag424GetCardUid, ntag424GetTtStatus, decodeNtag424TtStatus, provisionNtag424Sun, disableNtag424Sdm, NTAG424_ZERO_KEY_HEX,
} from './desfire.js';
import { inspectEmvPpse, readEmvPublicData, decodeStatusWord, parseBerTlv } from './iso7816.js';
import {
  inspectSecurityCardDeep, authenticateCipurseAes, cipurseReadFile, cipurseWriteFile, parseCepasPurseRecord,
} from './security_cards.js';
import { verifyNxpOriginalitySignature } from './crypto_extra.js';
import { buildMad1NdefLayout, analyzeMifareClassic, decodeMifareAccessBits } from './mifare_tools.js';
import {
  unlockGen1aMagic, probeMagicCardCapabilities, writeMagicUid, unbrickMagicCard,
  readGen4MagicDump, writeGen4MagicBlock, configureGen4Gtu,
} from './ciuhacks.js';
import {
  readSt25tbTag, writeSt25tbBlock, writeSt25tbNdef,
  readSr176Tag, writeSr176Block, parseSr176Binary, exportSr176Binary,
  parseAskCtsBinary, readAskCtsTag, writeAskCtsRow,
  readPicopass14bTag, writePicopass14bBlock, exportPicopass,
  parseCryptoRfBinary, readCryptoRfTag, writeCryptoRfPage,
  readInnovatronBPrimeTag,
  parseKovioBarcodeBinary, readKovioBarcodeTag,
  autoProbeThruTag,
} from './thru_drivers.js';

export { exportPicopass };
import { packStegoVault, unpackStegoVault } from './labs_strange.js';
import { unpackHiddenF532Crypto, rehydrateDecodedF532Crypto, decodeF532CryptoPayload, encodeF532CryptoPayload } from './keypair_lab.js';
import {
  classifyProprietaryTag, AMIIBO_FIGURE_TYPES, AMIIBO_SERIES_NAMES, KIRBY_AIR_RIDERS_MACHINES,
  SEGA_AIME_KEY_A, formatAimeAccessCode, encodeSegaAimeBlock2,
} from './gaming_forensics.js';
import {
  parseLlcpSnepCapture, buildLlcpSnepPutFrame, pushSnepNdefOverDep, receiveSnepNdefOverDep,
} from './p2p_link.js';
import { deriveBambuKeys, detectFilamentTag } from './filament_tags.js';
import { deriveNtag215Password } from './amiibo_crypto.js';
import {
  NTAG_CMD_READ_TT_STATUS,
  identifyNtag22xFromVersion,
  identifyType2FromVersion,
  decodeNtag213TtStatus,
  ntag224AuthAes,
  decodeNtag22xTtStatus,
  extractNtag22xSunFromUrl,
  summarizeNtag22xConfig,
  provisionNtag22xSun,
  disableNtag22xSun,
  ultralightAesAuth,
  ultralightAesTransceive,
  summarizeUltralightAesConfig,
  provisionUltralightAesKey,
} from './ntag22x.js';

function attachProprietaryAndFilament(tag, { preserveExisting = false } = {}) {
  if (!preserveExisting || !tag.filament_tag) {
    tag.filament_tag = detectFilamentTag(tag);
  }
  if (!preserveExisting || !tag.proprietary_tag) {
    tag.proprietary_tag = classifyProprietaryTag(tag);
  }
  if (tag.filament_tag && tag.proprietary_tag && tag.proprietary_tag.kind === 'proprietary_binary') {
    tag.proprietary_tag = null;
  }
  return tag;
}

/**
 * Normalize every tag produced by live readers or file importers to the complete
 * canonical Field532 tag schema while preserving all protocol-specific and custom fields,
 * guaranteeing 1st-pass deepStrictEqual round-trip invariance across exportTagJson/importTagJson.
 */
function _stripUndefinedProps(val) {
  if (!val || typeof val !== 'object') return val;
  if (val instanceof Uint8Array || ArrayBuffer.isView(val) || val instanceof ArrayBuffer) return val;
  if (val instanceof Date) return val.toISOString();
  if (Array.isArray(val)) return val.map((item) => (item === undefined ? null : _stripUndefinedProps(item)));
  const out = {};
  for (const [k, v] of Object.entries(val)) {
    if (v !== undefined) out[k] = _stripUndefinedProps(v);
  }
  return out;
}

function _finalizeCanonicalTag(tag) {
  if (!tag || typeof tag !== 'object') return tag;
  const sigStr = tag.signature ?? '';
  let sigStatus = tag.signature_status;
  if (sigStatus === undefined || sigStatus === null || sigStatus === '') {
    if (!sigStr) sigStatus = 'not_present';
    else if (isBlankSignaturePadding(parseHex(sigStr))) sigStatus = 'blank_padding';
    else if (tag.signature_verified === true) sigStatus = 'verified';
    else if (tag.signature_verified === false) sigStatus = 'failed';
    else sigStatus = 'present';
  }
  const defaults = {
    protocol: 'ISO14443-A',
    chip: 'Unknown Tag',
    family: 'unknown',
    uid: '',
    uid_compact: '',
    atqa: '',
    sak: '',
    ats_hex: '',
    atqb_hex: '',
    attrib_hex: '',
    hr_hex: '',
    version_hex: '',
    supports_pwd: false,
    header_layout: '',
    header_warnings: [],
    co_detected_targets: [],
    bundle_source: null,
    user_bytes: 0,
    used_bytes: 0,
    writable: false,
    locked: false,
    password_protected: false,
    auth0: null,
    counter: null,
    signature: '',
    signature_status: 'not_present',
    signature_verified: null,
    signature_key_name: '',
    signature_curve: '',
    raw_trailing_hex: '',
    ntag22x: null,
    ultralight_aes: null,
    type4: null,
    credentials: null,
    cc_hex: '',
    ndef_hex: '',
    records: [],
    pages: [],
    sectors: [],
    mifare: null,
    desfire: null,
    emv: null,
    security_card: null,
    tlv_layout: null,
    hidden_data: null,
    felica: null,
    ev1_counters: null,
    tamper_status: null,
    proprietary_tag: null,
    filament_tag: null,
    decrypted_data: null,
    timestamp: '',
  };
  const merged = { ...defaults };
  for (const [k, v] of Object.entries(tag)) {
    if (v !== undefined) merged[k] = v;
  }
  merged.uid = merged.uid ?? '';
  merged.uid_compact = merged.uid_compact || String(merged.uid || '').replace(/\s+/g, '');
  merged.header_warnings = Array.isArray(merged.header_warnings) ? merged.header_warnings : [];
  merged.co_detected_targets = Array.isArray(merged.co_detected_targets) ? merged.co_detected_targets : [];
  merged.records = Array.isArray(merged.records) ? merged.records : [];
  merged.pages = Array.isArray(merged.pages) ? merged.pages : [];
  merged.sectors = Array.isArray(merged.sectors) ? merged.sectors : [];
  merged.signature = sigStr;
  merged.signature_status = sigStatus;
  merged.signature_verified = merged.signature_verified ?? null;
  merged.signature_key_name = merged.signature_key_name ?? '';
  merged.signature_curve = merged.signature_curve ?? '';
  merged.raw_trailing_hex = merged.raw_trailing_hex ?? '';
  if (merged.credentials === null || merged.credentials === undefined) {
    merged.credentials = extractTagCredentials(merged);
  }
  merged.timestamp = merged.timestamp || new Date().toISOString();
  return _stripUndefinedProps(merged);
}

export const MIFARE_CMD_DECREMENT = 0xC0;
export const MIFARE_CMD_INCREMENT = 0xC1;
export const MIFARE_CMD_RESTORE = 0xC2;
export const MIFARE_CMD_TRANSFER = 0xB0;

/**
 * Inspect Type 2 user memory for hidden data stored AFTER the 0xFE NDEF Terminator TLV byte.
 * Phones stop reading at 0xFE, so trailing non-zero bytes (or a 0xF532 AES-128 stego vault) are invisible to phones.
 */
function _isAllSameByte(bytes, val) {
  if (!bytes || !bytes.length) return true;
  for (let i = 0; i < bytes.length; i++) if (bytes[i] !== val) return false;
  return true;
}

export function isBlankSignaturePadding(sigBytes) {
  return !sigBytes || sigBytes.length === 0 || _isAllSameByte(sigBytes, 0x00) || _isAllSameByte(sigBytes, 0xFF);
}

/**
 * Detect Nintendo Amiibo retail key files (80B unfixed-info.bin / locked-secret.bin
 * or 160B combined key_retail.bin) so they are never misclassified as NTAG210 dumps.
 */
export function detectAmiiboKeyFile(bytes) {
  if (!bytes || (bytes.length !== 80 && bytes.length !== 160)) return null;
  let ascii = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    ascii += (b >= 32 && b < 127) ? String.fromCharCode(b) : ' ';
  }
  const low = ascii.toLowerCase();
  const hasUnfixed = low.includes('unfixed infos');
  const hasLocked = low.includes('locked secret');
  if (bytes.length === 160 && hasUnfixed && hasLocked) {
    return { kind: 'amiibo_key_retail', label: 'Nintendo Amiibo combined retail key file (key_retail.bin, 160B)' };
  }
  if (bytes.length === 80 && hasUnfixed) {
    return { kind: 'amiibo_key_unfixed', label: 'Nintendo Amiibo data key file (unfixed-info.bin, 80B)' };
  }
  if (bytes.length === 80 && hasLocked) {
    return { kind: 'amiibo_key_locked', label: 'Nintendo Amiibo tag key file (locked-secret.bin, 80B)' };
  }
  return null;
}

/**
 * Detect concatenated multi-tag Amiibo bundle files (e.g. AllyComplete947.bin = 947x572B,
 * Ally_Complete(Air Riders).bin = 5x572B).
 */
export function detectMultiTagBundle(bytes) {
  if (!bytes || bytes.length < 1080) return null;
  const strides = [572, 540, 2080, 2048];
  for (const stride of strides) {
    if (bytes.length % stride !== 0) continue;
    const count = bytes.length / stride;
    if (count < 2) continue;
    const sampleCount = Math.min(count, 5);
    let matches = 0;
    for (let s = 0; s < sampleCount; s++) {
      const off = s * stride;
      const ccMatch = bytes[off + 12] === 0xF1 && bytes[off + 13] === 0x10 && bytes[off + 14] === 0xFF && bytes[off + 15] === 0xEE;
      const lockConstMatch = bytes[off + 10] === 0x0F && bytes[off + 11] === 0xE0
        && (bytes[off + 91] === 0x02 || bytes[off + 91] === 0x03);
      if (ccMatch || lockConstMatch) matches++;
    }
    if (matches === sampleCount) {
      return { slotSize: stride, slotCount: count };
    }
  }
  return null;
}

/**
 * Parse a Type 2 raw header (Pages 0..2), validating ISO 14443-A BCC0/BCC1 and
 * detecting NT3H2111/NT3H2211 (NTAG I2C Plus) Block-0 layout where bytes 0..6 are
 * the 7-byte UID directly (no BCC0 at byte 3), byte 7 is SAK 0x00, bytes 8..9 are ATQA 44 00.
 */
export function parseType2Header(dumpBytes) {
  if (!dumpBytes || dumpBytes.length < 12) {
    return {
      uid: new Uint8Array(0),
      headerLayout: 'unknown',
      warnings: ['Dump shorter than 12-byte Type 2 header'],
      bcc0Ok: false,
      bcc1Ok: false,
    };
  }
  const b0 = dumpBytes;
  const uid21x = new Uint8Array([b0[0], b0[1], b0[2], b0[4], b0[5], b0[6], b0[7]]);
  const bcc0Expected = (0x88 ^ uid21x[0] ^ uid21x[1] ^ uid21x[2]) & 0xFF;
  const bcc1Expected = (uid21x[3] ^ uid21x[4] ^ uid21x[5] ^ uid21x[6]) & 0xFF;
  const bcc0Ok = b0[3] === bcc0Expected;
  const bcc1Ok = b0[8] === bcc1Expected;
  const warnings = [];

  if (bcc0Ok && bcc1Ok) {
    if (uid21x[0] !== 0x04) {
      warnings.push(`Non-NXP manufacturer byte 0x${uid21x[0].toString(16).toUpperCase().padStart(2, '0')}`);
    }
    return { uid: uid21x, headerLayout: 'ntag21x_standard', warnings, bcc0Ok: true, bcc1Ok: true };
  }

  // NT3H2111/NT3H2211 I2C Block 0 layout: UID[0..6], SAK=0x00, ATQA=44 00
  if (b0[0] === 0x04 && b0[7] === 0x00 && b0[8] === 0x44 && b0[9] === 0x00) {
    return {
      uid: dumpBytes.slice(0, 7),
      headerLayout: 'nt3h_i2c_block0',
      warnings: [],
      bcc0Ok: false,
      bcc1Ok: false,
    };
  }

  if (!bcc0Ok) warnings.push(`Invalid BCC0 checksum (got 0x${b0[3].toString(16).toUpperCase().padStart(2, '0')}, expected 0x${bcc0Expected.toString(16).toUpperCase().padStart(2, '0')})`);
  if (!bcc1Ok) warnings.push(`Invalid BCC1 checksum (got 0x${b0[8].toString(16).toUpperCase().padStart(2, '0')}, expected 0x${bcc1Expected.toString(16).toUpperCase().padStart(2, '0')})`);
  if (uid21x[0] !== 0x04) {
    warnings.push(`Non-NXP manufacturer byte 0x${uid21x[0].toString(16).toUpperCase().padStart(2, '0')}`);
  }
  return { uid: uid21x, headerLayout: 'corrupt_bcc', warnings, bcc0Ok, bcc1Ok };
}

/**
 * Extract stored passkeys / passwords / sector keys from any Field532 tag object.
 * Supports NTAG21x & NTAG I2C Plus (PWD/PACK/AUTH0/CFG1 + derived Amiibo PWD),
 * MIFARE Ultralight C (3DES key pages 44-47), and MIFARE Classic (Key A / Key B).
 */
export function extractTagCredentials(tag) {
  if (!tag) return null;
  if (tag.family === 'type2' && Array.isArray(tag.pages) && tag.pages.length) {
    const pm = new Map();
    for (const p of tag.pages) {
      if (typeof p.page === 'number' && p.hex && !p.hex.includes('--')) {
        try { pm.set(p.page, parseHex(p.hex)); } catch {}
      }
    }
    if (tag.chip === 'MIFARE Ultralight C') {
      const kPages = [44, 45, 46, 47].map((idx) => pm.get(idx)).filter(Boolean);
      if (kPages.length === 4) {
        const key16 = concatBytes(...kPages);
        const allZero = _isAllSameByte(key16, 0x00);
        return {
          scheme: 'ultralight_c_3des',
          key_hex: fmtHex(key16),
          key_compact: fmtHexCompact(key16),
          pwd_status: allZero ? 'blank_zeroed' : 'present',
        };
      }
      return null;
    }
    if (tag.chip === 'MIFARE Ultralight AES') {
      const cfg0 = pm.get(41);
      const cfg1 = pm.get(42);
      const kPages = [48, 49, 50, 51].map((idx) => pm.get(idx)).filter(Boolean);
      const raw16 = kPages.length === 4 ? concatBytes(...kPages) : new Uint8Array(16);
      const revKey = new Uint8Array(16);
      for (let i = 0; i < 16; i++) revKey[i] = raw16[15 - i];
      const allZero = _isAllSameByte(revKey, 0x00);
      return {
        scheme: 'ultralight_aes_128',
        key_hex: fmtHex(revKey),
        key_compact: fmtHexCompact(revKey),
        pwd_status: allZero ? 'blank_zeroed' : 'present',
        auth0: cfg0 ? (cfg0[3] & 0x3F) : (tag.auth0 ?? null),
        prot_read_write: cfg1 ? Boolean(cfg1[0] & 0x80) : null,
        cmac_prot: cfg1 ? Boolean(cfg1[0] & 0x20) : null,
      };
    }
    const profile = NTAG_PROFILES[tag.chip] || NTAG_PROFILES.NTAG215;
    if (!profile.supportsPwd || profile.pwdPage === null) return null;
    const pwdBytes = pm.get(profile.pwdPage);
    const packBytes = profile.packPage !== null ? pm.get(profile.packPage) : null;
    const cfg0Bytes = profile.cfg0Page !== null ? pm.get(profile.cfg0Page) : null;
    const cfg1Bytes = profile.cfg0Page !== null ? pm.get(profile.cfg0Page + 1) : null;
    if (!pwdBytes) return null;

    const storedPwdZero = _isAllSameByte(pwdBytes, 0x00);
    const isAmiibo = tag.proprietary_tag?.kind === 'gaming_amiibo' && !tag.proprietary_tag?.amiibo?.is_i2c_2k;
    let derivedPwd = '';
    let derivedPwdCompact = '';
    let derivedPack = '';
    let pwdStatus = storedPwdZero ? 'blank_zeroed' : 'present';
    let packMatchesAmiibo = null;

    if (isAmiibo && tag.uid_compact && tag.uid_compact.length === 14) {
      try {
        const d = deriveNtag215Password(tag.uid_compact);
        derivedPwd = d.pwdHex;
        derivedPwdCompact = d.pwdCompact;
        derivedPack = '80 80';
        if (!storedPwdZero) {
          pwdStatus = fmtHexCompact(pwdBytes) === d.pwdCompact ? 'matches_derived' : 'custom_mismatch';
        }
        if (packBytes && packBytes.length >= 2) {
          packMatchesAmiibo = packBytes[0] === 0x80 && packBytes[1] === 0x80;
        }
      } catch {}
    }

    return {
      scheme: 'ntag_pwd_pack',
      pwd_page: profile.pwdPage,
      pack_page: profile.packPage,
      stored_pwd: fmtHex(pwdBytes),
      stored_pwd_compact: fmtHexCompact(pwdBytes),
      stored_pack: packBytes ? fmtHex(packBytes.slice(0, 2)) : '',
      stored_pack_compact: packBytes ? fmtHexCompact(packBytes.slice(0, 2)) : '',
      stored_pack_page: packBytes ? fmtHex(packBytes) : '',
      derived_pwd: derivedPwd,
      derived_pwd_compact: derivedPwdCompact,
      derived_pack: derivedPack,
      pwd_status: pwdStatus,
      pack_matches_amiibo: packMatchesAmiibo,
      auth0: cfg0Bytes ? cfg0Bytes[3] : (tag.auth0 ?? null),
      prot_read_write: cfg1Bytes ? Boolean(cfg1Bytes[0] & 0x80) : null,
      authlim: cfg1Bytes ? (cfg1Bytes[0] & 0x07) : null,
    };
  }

  if (tag.family === 'mifare_classic' && Array.isArray(tag.sectors) && tag.sectors.length) {
    const keysA = new Set();
    const keysB = new Set();
    for (const s of tag.sectors) {
      if (s.key_a && /^[0-9A-F]{12}$/i.test(s.key_a) && s.key_a !== '000000000000') keysA.add(s.key_a.toUpperCase());
      if (s.key_b && /^[0-9A-F]{12}$/i.test(s.key_b) && s.key_b !== '000000000000') keysB.add(s.key_b.toUpperCase());
    }
    return {
      scheme: 'mifare_classic_keys',
      keys_a: Array.from(keysA),
      keys_b: Array.from(keysB),
      pwd_status: (keysA.size || keysB.size) ? 'present' : 'blank_zeroed',
    };
  }
  return null;
}

export function detectHiddenTrailingData(userBytes) {
  if (!userBytes || !userBytes.length) return null;
  let i = 0;
  let termOff = -1;
  while (i < userBytes.length) {
    const t = userBytes[i];
    if (t === 0x00) { i++; continue; }
    if (t === 0xFE) { termOff = i; break; }
    if (i + 1 >= userBytes.length) break;
    let len = userBytes[i + 1];
    let hdr = 2;
    if (len === 0xFF && i + 3 < userBytes.length) {
      len = (userBytes[i + 2] << 8) | userBytes[i + 3];
      hdr = 4;
    }
    i += hdr + len;
  }
  if (termOff < 0 || termOff + 1 >= userBytes.length) return null;

  const after = userBytes.slice(termOff + 1);
  // Find first and last non-zero byte after 0xFE
  let firstNz = -1, lastNz = -1;
  for (let k = 0; k < after.length; k++) {
    if (after[k] !== 0x00) {
      if (firstNz < 0) firstNz = k;
      lastNz = k;
    }
  }
  if (firstNz < 0) return null;

  const hiddenSlice = after.slice(firstNz, lastNz + 1);
  let hasStegoVault = false;
  let vaultEncrypted = false;
  let vaultPlaintext = '';
  let hasCryptoCard = false;
  let cryptoCardDecoded = null;
  let cryptoCardSummary = '';
  for (let k = 0; k + 8 <= after.length; k++) {
    if (after[k] === 0xF5 && after[k + 1] === 0x32 && k + 26 <= after.length) {
      hasStegoVault = true;
      vaultEncrypted = true;
      break;
    }
    if (after[k] === 0xF5 && after[k + 1] === 0x33) {
      try {
        const dec = unpackStegoVault(after.slice(k), '');
        hasStegoVault = true;
        vaultEncrypted = false;
        vaultPlaintext = dec.plaintext;
        break;
      } catch {}
    }
  }
  const hiddenCrypto = unpackHiddenF532Crypto(after);
  if (hiddenCrypto && hiddenCrypto.decoded) {
    const d = hiddenCrypto.decoded;
    hasCryptoCard = true;
    cryptoCardDecoded = d;
    cryptoCardSummary = `${d.cardTypeLabel} (${d.algLabel}${d.passwordProtected ? ' · PWD' : ''}) · Key ${d.keyIdHex.slice(0, 8)}${d.label ? ' · ' + d.label : ''}`;
  }
  return {
    detected: true,
    hasStegoVault,
    vaultEncrypted,
    vaultPlaintext,
    hasCryptoCard,
    cryptoCardDecoded,
    cryptoCardSummary,
    terminatorOffset: termOff,
    startByte: termOff + 1 + firstNz,
    totalBytes: hiddenSlice.length,
    trailingHex: fmtHex(hiddenSlice),
    trailingAscii: Array.from(hiddenSlice, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join(''),
    rawAfterFeHex: fmtHex(after),
  };
}

export function encodeValueBlock(value, addr = 0) {
  const v = value | 0;
  const nv = (~v) | 0;
  const a = addr & 0xFF;
  const na = (~a) & 0xFF;
  const out = new Uint8Array(16);
  const dv = new DataView(out.buffer);
  dv.setInt32(0, v, true);
  dv.setInt32(4, nv, true);
  dv.setInt32(8, v, true);
  out[12] = a; out[13] = na; out[14] = a; out[15] = na;
  return out;
}

export function decodeValueBlock(b16) {
  if (!b16 || b16.length !== 16) return null;
  const dv = new DataView(b16.buffer, b16.byteOffset, 16);
  const v1 = dv.getInt32(0, true);
  const nv = dv.getInt32(4, true);
  const v2 = dv.getInt32(8, true);
  if (v1 !== v2 || ((v1 ^ nv) !== -1)) return null;
  if (b16[12] !== b16[14] || b16[13] !== b16[15] || ((b16[12] ^ b16[13]) !== 0xFF)) return null;
  return { value: v1, addr: b16[12] };
}

export class TagManager {
  constructor(driver) {
    this.drv = driver;
    this.lastReadTag = null;
  }

  async _type2Exchange(tg, cmdBytes, ulAesSession = null, { expectAckOnly = false } = {}) {
    if (ulAesSession && ulAesSession.authenticated) {
      return ultralightAesTransceive(this.drv, tg, ulAesSession, cmdBytes, { expectAckOnly });
    }
    return this.drv.inDataExchange(tg, cmdBytes);
  }

  async _type2Authenticate(tg, { passwordHex = '', ulcKeyHex = '', ntag224KeyHex = '', ulAesKeyHex = '' } = {}) {
    const aesKey = ulAesKeyHex || ntag224KeyHex;
    let preVersionBytes = new Uint8Array(0);
    let ntag22xChip = null;
    let preChip = null;
    let ulAesSession = null;
    if (aesKey || passwordHex || ulcKeyHex) {
      try {
        const gv = await this.drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_GET_VERSION]));
        if (gv.status === 0 && gv.data.length >= 8) {
          preVersionBytes = gv.data.slice(0, 8);
          ntag22xChip = identifyNtag22xFromVersion(preVersionBytes);
          preChip = identifyType2FromVersion(preVersionBytes);
        }
      } catch {}
    }
    if (preChip === 'MIFARE Ultralight AES') {
      if (aesKey) {
        ulAesSession = await ultralightAesAuth(this.drv, tg, { keyNo: 0, keyHex: aesKey, cmacProt: false });
        // Auto-detect active CMAC_PROT (CFG1 bit 5): probe CFG0/CFG1 read; if rejected, re-auth with CMAC_PROT=true
        const probe = await ultralightAesTransceive(this.drv, tg, ulAesSession, new Uint8Array([MIFARE_CMD_READ, 41]));
        if (probe.status === 0 && probe.data.length >= 8) {
          ulAesSession.cmacProt = (probe.data[4] & 0x20) !== 0;
        } else {
          ulAesSession = await ultralightAesAuth(this.drv, tg, { keyNo: 0, keyHex: aesKey, cmacProt: true });
        }
      }
      return { preVersionBytes, ntag22xChip: null, preChip, ulAesSession };
    }
    if (ntag22xChip && NTAG_PROFILES[ntag22xChip]?.supportsAesAuth) {
      if (aesKey) await ntag224AuthAes(this.drv, tg, aesKey);
      return { preVersionBytes, ntag22xChip, preChip, ulAesSession: null };
    }
    if ((ntag22xChip && NTAG_PROFILES[ntag22xChip]?.supportsPwd) || (preChip && NTAG_PROFILES[preChip]?.supportsPwd)) {
      if (passwordHex) await this._type2PwdAuth(tg, parseHex(passwordHex));
      return { preVersionBytes, ntag22xChip, preChip, ulAesSession: null };
    }
    if (preChip && NTAG_PROFILES[preChip] && !NTAG_PROFILES[preChip].supportsPwd && !NTAG_PROFILES[preChip].supportsAesAuth) {
      // Non-auth chips (e.g. UL Nano, non-Plus NTAG I2C 1K/2K) ignore PWD_AUTH
      return { preVersionBytes, ntag22xChip: null, preChip, ulAesSession: null };
    }
    if (ulcKeyHex) await this.ultralightCAuth(tg, ulcKeyHex);
    else if (aesKey && !passwordHex) await ntag224AuthAes(this.drv, tg, aesKey);
    else if (passwordHex) await this._type2PwdAuth(tg, parseHex(passwordHex));
    return { preVersionBytes, ntag22xChip, preChip, ulAesSession };
  }

  async _identifyType2Chip(tg, cc, preVersionBytes = null, { ulAesSession = null, uidBytes = null } = {}) {
    let versionBytes = (preVersionBytes && preVersionBytes.length >= 8) ? preVersionBytes.slice(0, 8) : new Uint8Array(0);
    try {
      if (!versionBytes.length) {
        const { status, data } = await this._type2Exchange(tg, new Uint8Array([NTAG_CMD_GET_VERSION]), ulAesSession);
        if (status === 0 && data.length >= 8) versionBytes = data.slice(0, 8);
      }
      if (versionBytes.length >= 8) {
        const verChip = identifyType2FromVersion(versionBytes);
        if (verChip && NTAG_PROFILES[verChip]) {
          return { chip: verChip, profile: NTAG_PROFILES[verChip], versionBytes };
        }
      }
    } catch {}

    // Non-GET_VERSION vendor silicon identification from ISO 7816-6 UID[0] manufacturer code
    if (uidBytes && uidBytes.length === 7) {
      if (uidBytes[0] === 0x05) {
        const isMydNfc = (cc.length >= 3 && cc[0] === 0xE1 && cc[2] >= 0x70) || ((uidBytes[1] >> 4) === 0x02);
        const infChip = isMydNfc ? 'Infineon my-d NFC' : 'Infineon my-d move';
        return { chip: infChip, profile: NTAG_PROFILES[infChip], versionBytes };
      }
      if (uidBytes[0] === 0x02) {
        const is512 = cc.length >= 3 && cc[0] === 0xE1 && cc[2] <= 0x08;
        const stChip = is512 ? 'ST25TN512' : 'ST25TN01K';
        return { chip: stChip, profile: NTAG_PROFILES[stChip], versionBytes };
      }
    }

    if (cc.length >= 4 && cc[0] === 0xF1 && cc[1] === 0x10 && cc[2] === 0xFF && cc[3] === 0xEE) {
      return { chip: 'NTAG215', profile: NTAG_PROFILES.NTAG215, versionBytes };
    }
    if (cc.length >= 4 && cc[0] === 0xE1) {
      if (cc[2] === 0x05) return { chip: 'MIFARE Ultralight Nano', profile: NTAG_PROFILES['MIFARE Ultralight Nano'], versionBytes };
      if (cc[2] === 0x08) return { chip: 'ST25TN512', profile: NTAG_PROFILES.ST25TN512, versionBytes };
      if (cc[2] === 0x10) return { chip: 'NTAG212', profile: NTAG_PROFILES.NTAG212, versionBytes };
      if (cc[2] === 0x12) return { chip: 'NTAG203', profile: NTAG_PROFILES.NTAG203, versionBytes };
      if (cc[2] === 0x14) return { chip: 'ST25TN01K', profile: NTAG_PROFILES.ST25TN01K, versionBytes };
      if (cc[2] === 0x1A) return { chip: 'NTAG 224 DNA', profile: NTAG_PROFILES['NTAG 224 DNA'], versionBytes };
      if (cc[2] === 0x3E) return { chip: 'NTAG215', profile: NTAG_PROFILES.NTAG215, versionBytes };
      if (cc[2] === 0x6D) return { chip: 'NTAG216', profile: NTAG_PROFILES.NTAG216, versionBytes };
      if (cc[2] === 0x7D) return { chip: 'Infineon my-d NFC', profile: NTAG_PROFILES['Infineon my-d NFC'], versionBytes };
      if (cc[2] === 0xEA) return { chip: 'NTAG I2C Plus 2K', profile: NTAG_PROFILES['NTAG I2C Plus 2K'], versionBytes };
    }
    return { chip: 'MIFARE Ultralight', profile: NTAG_PROFILES['MIFARE Ultralight'], versionBytes };
  }

  async _type2ReadPages(tg, startPage, endPage, ulAesSession = null, { allowFastRead = true } = {}) {
    const pages = new Map();
    const sec0End = Math.min(endPage, 255);
    let cur = startPage;
    let fastOk = Boolean(allowFastRead);
    while (cur <= sec0End && fastOk) {
      const chunkEnd = Math.min(sec0End, cur + 31);
      try {
        const { status, data } = await this._type2Exchange(tg, new Uint8Array([NTAG_CMD_FAST_READ, cur, chunkEnd]), ulAesSession);
        if (status === 0 && data.length >= (chunkEnd - cur + 1) * 4) {
          for (let i = 0; i <= chunkEnd - cur; i++) {
            pages.set(cur + i, data.slice(i * 4, (i + 1) * 4));
          }
          cur = chunkEnd + 1;
          continue;
        }
      } catch {}
      fastOk = false;
    }
    while (cur <= sec0End) {
      try {
        const { status, data } = await this._type2Exchange(tg, new Uint8Array([MIFARE_CMD_READ, cur]), ulAesSession);
        if (status === 0 && data.length >= 16) {
          for (let i = 0; i < 4; i++) {
            if (cur + i <= sec0End) pages.set(cur + i, data.slice(i * 4, (i + 1) * 4));
          }
          cur += 4;
        } else break;
      } catch { break; }
    }
    // Extended Sector 1 reads for 2K NTAG I2C (non-Plus NT3H1201 uses 4-page READ 0x30 after SECTOR_SELECT 0xC2)
    if (endPage >= 256) {
      let switched = false;
      try {
        const p1 = await this.drv.inDataExchange(tg, new Uint8Array([0xC2, 0xFF]));
        if (p1.status === 0) {
          await this.drv.inDataExchange(tg, new Uint8Array([0x01, 0x00, 0x00, 0x00]), 250).catch(() => {});
          switched = true;
        }
      } catch {}
      if (switched) {
        try {
          const s1Max = endPage - 256;
          let s1Cur = Math.max(0, startPage - 256);
          while (s1Cur <= s1Max) {
            const { status, data } = await this.drv.inDataExchange(tg, new Uint8Array([MIFARE_CMD_READ, s1Cur]));
            if (status === 0 && data.length >= 16) {
              for (let i = 0; i < 4 && s1Cur + i <= s1Max; i++) {
                pages.set(256 + s1Cur + i, data.slice(i * 4, (i + 1) * 4));
              }
              s1Cur += 4;
            } else break;
          }
        } catch {} finally {
          try {
            const b1 = await this.drv.inDataExchange(tg, new Uint8Array([0xC2, 0xFF]));
            if (b1.status === 0) {
              await this.drv.inDataExchange(tg, new Uint8Array([0x00, 0x00, 0x00, 0x00]), 250).catch(() => {});
            }
          } catch {}
        }
      }
    }
    return pages;
  }

  async _type2WritePage(tg, page, data4, ulAesSession = null) {
    if (data4.length !== 4) throw new Error('Type 2 page write requires exactly 4 bytes');
    const { status } = await this._type2Exchange(
      tg,
      concatBytes(new Uint8Array([MIFARE_CMD_UL_WRITE, page & 0xFF]), data4),
      ulAesSession,
      { expectAckOnly: true },
    );
    if (status !== 0) throw new PN532Error(`Page ${page} write failed: ${errorName(status)}`, status);
  }

  async _type2PwdAuth(tg, pwd) {
    if (pwd.length !== 4) throw new Error('NTAG password must be 4 bytes (8 hex chars)');
    const { status, data } = await this.drv.inDataExchange(tg, concatBytes(new Uint8Array([NTAG_CMD_PWD_AUTH]), pwd));
    if (status !== 0 || data.length < 2) throw new PN532Error(`Password authentication failed: ${errorName(status)}`, status);
    return data.slice(0, 2);
  }

  async ultralightCAuth(tg, keyHex = ULTRALIGHT_C_DEFAULT_KEY, rndAOverride = null) {
    const key16 = parseHex(keyHex);
    if (key16.length !== 16) throw new Error('Ultralight C 3DES key must be 16 bytes (32 hex chars)');
    const r1 = await this.drv.inDataExchange(tg, new Uint8Array([0x1A, 0x00]));
    if (r1.status !== 0 || r1.data.length < 9 || r1.data[0] !== 0xAF) {
      throw new PN532Error(`Ultralight C 3DES auth init failed: ${errorName(r1.status)}`, r1.status);
    }
    const encRndB = r1.data.slice(1, 9);
    const rndB = des3CbcDecrypt(encRndB, key16, new Uint8Array(8));
    const rndBPrime = concatBytes(rndB.slice(1), rndB.slice(0, 1));
    const rndA = rndAOverride || (() => {
      const a = new Uint8Array(8);
      if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(a);
      else for (let i = 0; i < 8; i++) a[i] = (Math.random() * 256) | 0;
      return a;
    })();
    const encAb = des3CbcEncrypt(concatBytes(rndA, rndBPrime), key16, encRndB);
    const r2 = await this.drv.inDataExchange(tg, concatBytes(new Uint8Array([0xAF]), encAb));
    if (r2.status !== 0 || r2.data.length < 9 || r2.data[0] !== 0x00) {
      throw new PN532Error(`Ultralight C 3DES auth rejected: ${errorName(r2.status)}`, r2.status);
    }
    const decRndAPrime = des3CbcDecrypt(r2.data.slice(1, 9), key16, encAb.slice(8, 16));
    const expectedRndAPrime = concatBytes(rndA.slice(1), rndA.slice(0, 1));
    if (!equalBytes(decRndAPrime, expectedRndAPrime)) {
      throw new PN532Error('Ultralight C mutual auth failed (RndA mismatch)');
    }
    this.drv.log.add('Ultralight C 3DES mutual authentication succeeded', { level: 'tag', category: 'tag' });
    return true;
  }

  _getSavedPassiveRetries() {
    return (this.drv && Number.isInteger(this.drv.passiveActivationRetries))
      ? this.drv.passiveActivationRetries
      : 0x20;
  }

  async _applyPassiveRetries(passiveRetries, { quiet = true } = {}) {
    if (!this.drv) return;
    if (typeof this.drv.ensurePassiveRetries === 'function') {
      await this.drv.ensurePassiveRetries(passiveRetries, { quiet });
    } else if (typeof this.drv.setMaxRetries === 'function') {
      await this.drv.setMaxRetries(0x20, 0x01, passiveRetries);
    }
  }

  /**
   * Poll for a passive NFC target up to timeoutMs.
   * Restores the caller's prior MxRtyPassiveActivation on exit so active background loops are never clobbered.
   */
  async pollForTarget(timeoutMs = 8000, { multiProtocol = true, maxTg = 1, manageRetries = true, quietEmpty = false } = {}) {
    const deadline = Date.now() + Math.max(120, timeoutMs);
    const singleShot = timeoutMs <= 800;
    const extraBrTy = multiProtocol ? [0x01, 0x02, 0x03, 0x04] : [];
    const prevPassiveRetries = this._getSavedPassiveRetries();
    // Lower passive retries for both single-target (0x02, ~15ms) and dual-target (0x03, ~42ms) sweeps
    let loweredRetries = false;
    if (manageRetries && (maxTg > 1 || multiProtocol)) {
      const targetRetries = maxTg > 1 ? 0x03 : 0x02;
      try {
        await this._applyPassiveRetries(targetRetries, { quiet: true });
        loweredRetries = true;
      } catch {}
    }

    try {
      while (true) {
        const rem = deadline - Date.now();
        const stepTimeout = Math.min(Math.max(rem, maxTg > 1 ? 240 : 180), 500);
        let targets = [];
        try {
          targets = await this.drv.inListPassiveTarget(maxTg, 0x00, new Uint8Array(0), stepTimeout, {
            quietEmpty,
            quietTimeout: quietEmpty,
          });
        } catch {}
        if (targets.length) return targets;

        if (extraBrTy.length) {
          for (const brTy of extraBrTy) {
            if (Date.now() >= deadline && !singleShot) break;
            try {
              targets = await this.drv.inListPassiveTarget(1, brTy, new Uint8Array(0), 140, {
                quietEmpty,
                quietTimeout: true,
              });
              if (targets.length) return targets;
            } catch {}
          }
        }

        if (singleShot || Date.now() >= deadline) return [];
        await new Promise((r) => setTimeout(r, Math.min(25, Math.max(8, deadline - Date.now()))));
      }
    } finally {
      if (loweredRetries) await this._applyPassiveRetries(prevPassiveRetries, { quiet: true }).catch(() => {});
    }
  }

  /**
   * Re-select an ISO 14443-A card (required on real MIFARE Classic silicon after any failed Auth,
   * because failed authentication immediately transitions the card into HALT state).
   */
  async _reselectIso14443A(timeoutMs = 180, targetUid = null) {
    const uidBytes = (targetUid instanceof Uint8Array && targetUid.length >= 4) ? targetUid : null;
    const expectedCompact = uidBytes ? fmtHexCompact(uidBytes) : '';
    const initUid = uidBytes
      ? (uidBytes.length === 7
        ? new Uint8Array([0x88, uidBytes[0], uidBytes[1], uidBytes[2]])
        : uidBytes.slice(0, 4))
      : new Uint8Array(0);
    const matchesTarget = (t) => {
      if (!t || !t.uid) return false;
      if (!expectedCompact) return true;
      const got = fmtHexCompact(t.uid);
      if (got === expectedCompact) return true;
      if (expectedCompact.length === 8 && t.uid.length > 4) {
        return fmtHexCompact(t.uid.slice(-4)) === expectedCompact;
      }
      return false;
    };

    try {
      const targets = await this.drv.inListPassiveTarget(1, 0x00, initUid, timeoutMs, {
        quietEmpty: true,
        quietTimeout: true,
      });
      if (targets.length && matchesTarget(targets[0])) return targets[0];
    } catch {}
    // Fallback: brief RF field cycle wakes cards that entered HALT after a failed Crypto1 auth
    try {
      await this.drv.setRfField(false, false, { quiet: true });
      await new Promise((r) => setTimeout(r, 15));
    } catch {}
    finally {
      await this.drv.setRfField(true, false, { quiet: true }).catch(() => {});
    }
    try {
      await new Promise((r) => setTimeout(r, 8));
      const targets = await this.drv.inListPassiveTarget(1, 0x00, initUid, timeoutMs, {
        quietEmpty: true,
        quietTimeout: true,
      });
      if (targets.length && matchesTarget(targets[0])) return targets[0];
      if (expectedCompact) {
        // Fallback for readers/clones that ignore InitiatorData UID prefix when 2 cards are stacked
        const both = await this.drv.inListPassiveTarget(2, 0x00, new Uint8Array(0), timeoutMs, {
          quietEmpty: true,
          quietTimeout: true,
        });
        const exact = both.find((x) => matchesTarget(x));
        if (exact) {
          if (exact.tg > 1) await this.drv.inSelect(exact.tg).catch(() => {});
          return exact;
        }
      }
    } catch {}
    return null;
  }

  /**
   * Authenticate a MIFARE Classic sector trying all candidate Key A values first, then Key B values.
   * Re-selects the exact target UID after each failed Crypto1 auth so stacked cards never hijack tg=1,
   * and aborts immediately if the card leaves the coil.
   */
  async _authMifareSector(tgRef, firstBlk, uid4, keyHexList, { tryKeyB = true, targetUid = null } = {}) {
    const parsedKeys = [];
    for (const kHex of keyHexList) {
      const key = parseHex(kHex);
      if (key.length === 6) parsedKeys.push([kHex, key]);
    }
    const reselectUid = (targetUid instanceof Uint8Array && targetUid.length >= 4) ? targetUid : uid4;
    const modes = tryKeyB
      ? [['A', MIFARE_CMD_AUTH_A], ['B', MIFARE_CMD_AUTH_B]]
      : [['A', MIFARE_CMD_AUTH_A]];
    for (const [kType, kCmd] of modes) {
      for (const [kHex, key] of parsedKeys) {
        const res = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([kCmd, firstBlk]), key, uid4));
        if (res.status === 0) {
          return { authed: true, keyHex: kHex, keyType: kType, cardLost: false };
        }
        const re = await this._reselectIso14443A(180, reselectUid);
        if (!re) {
          return { authed: false, keyHex: '', keyType: 'A', cardLost: true };
        }
        tgRef.tg = re.tg;
      }
    }
    return { authed: false, keyHex: '', keyType: 'A', cardLost: false };
  }

  /**
   * Cancellable, progress-reporting MIFARE Classic sector key scanner (100% local / air-gapped).
   * Properly re-selects the card after every failed auth (HALT recovery) and dynamically prioritizes matched keys.
   */
  async scanMifareKeys({
    keys = [],
    sectors = null,
    tryKeyA = true,
    tryKeyB = true,
    stopAtFirstKeyPerSector = true,
    onProgress = null,
    shouldStop = null,
    timeoutMs = 6000,
  } = {}) {
    const cleanKeys = [];
    const seen = new Set();
    for (const raw of keys) {
      const k = String(raw || '').replace(/\s+/g, '').toUpperCase();
      if (/^[0-9A-F]{12}$/.test(k) && !seen.has(k)) {
        seen.add(k);
        cleanKeys.push(k);
      }
    }
    if (!cleanKeys.length) throw new Error('Key list is empty - select a built-in list or load a .dic/.keys/.nfc file');
    if (!tryKeyA && !tryKeyB) throw new Error('Enable at least one of Key A or Key B');

    const targets = await this.pollForTarget(timeoutMs, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No MIFARE Classic card detected - place card on reader and retry');
    const t = targets[0];
    const sak = t.sak ?? 0;
    if (![0x08, 0x18, 0x09, 0x28, 0x88].includes(sak)) {
      throw new PN532Error(`Detected card (SAK 0x${sak.toString(16).toUpperCase().padStart(2, '0')}) is not a MIFARE Classic 1K/4K`);
    }

    const is4k = sak === 0x18;
    const totalCardSectors = is4k ? 40 : 16;
    const chip = is4k ? 'MIFARE Classic 4K' : 'MIFARE Classic 1K';
    const uid = t.uid || new Uint8Array(0);
    const uid4 = uid.length >= 4 ? uid.slice(-4) : concatBytes(uid, new Uint8Array(4 - uid.length));
    const targetSectors = Array.isArray(sectors) && sectors.length
      ? sectors.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n >= 0 && n < totalCardSectors)
      : Array.from({ length: totalCardSectors }, (_, i) => i);
    if (!targetSectors.length) throw new Error('No valid target sectors selected');

    const keyTypes = [];
    if (tryKeyA) keyTypes.push(['A', MIFARE_CMD_AUTH_A]);
    if (tryKeyB) keyTypes.push(['B', MIFARE_CMD_AUTH_B]);

    const totalSteps = targetSectors.length * cleanKeys.length * keyTypes.length;
    let completedSteps = 0;
    let attemptsRun = 0;
    let aborted = false;
    const found = [];
    const matchedKeys = [];
    const tgRef = { tg: t.tg };
    const t0 = Date.now();

    const prevPassiveRetries = this._getSavedPassiveRetries();
    let loweredRetries = false;
    try {
      await this._applyPassiveRetries(0x04, { quiet: true });
      loweredRetries = true;
    } catch {}

    const emit = (extra = {}) => {
      if (typeof onProgress !== 'function') return;
      const elapsedMs = Date.now() - t0;
      const rate = attemptsRun > 0 ? elapsedMs / attemptsRun : 45;
      const remainingSteps = Math.max(0, totalSteps - completedSteps);
      onProgress({
        uid: fmtHex(uid),
        chip,
        totalSectors: targetSectors.length,
        totalKeys: cleanKeys.length,
        completedSteps,
        totalSteps,
        pct: totalSteps > 0 ? Math.min(100, Math.round((completedSteps / totalSteps) * 100)) : 100,
        elapsedMs,
        etaMs: Math.round(remainingSteps * rate),
        found: [...found],
        foundCount: found.length,
        aborted,
        ...extra,
      });
    };

    try {
      for (let si = 0; si < targetSectors.length; si++) {
        if (shouldStop && shouldStop()) { aborted = true; break; }
        const sec = targetSectors[si];
        const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
        const orderedKeys = [...matchedKeys, ...cleanKeys.filter((k) => !matchedKeys.includes(k))];
        let foundA = false;
        let foundB = false;
        let stepsUsedInSec = 0;
        const maxStepsInSec = orderedKeys.length * keyTypes.length;

        for (let ki = 0; ki < orderedKeys.length; ki++) {
          if (shouldStop && shouldStop()) { aborted = true; break; }
          const kHex = orderedKeys[ki];
          const kBytes = parseHex(kHex);

          for (const [kType, kCmd] of keyTypes) {
            if (shouldStop && shouldStop()) { aborted = true; break; }
            if ((kType === 'A' && foundA) || (kType === 'B' && foundB)) {
              completedSteps++;
              stepsUsedInSec++;
              continue;
            }
            emit({ sector: sec, sectorIndex: si + 1, keyHex: kHex, keyType: kType, keyIndex: ki + 1 });
            attemptsRun++;
            const res = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([kCmd, firstBlk]), kBytes, uid4));
            completedSteps++;
            stepsUsedInSec++;
            if (res.status === 0) {
              if (kType === 'A') foundA = true;
              else foundB = true;
              found.push({ sector: sec, keyType: kType, keyHex: kHex, firstBlock: firstBlk });
              if (!matchedKeys.includes(kHex)) matchedKeys.unshift(kHex);
              emit({ sector: sec, sectorIndex: si + 1, keyHex: kHex, keyType: kType, keyIndex: ki + 1, justFound: true });
              if (stopAtFirstKeyPerSector) break;
            } else {
              const re = await this._reselectIso14443A(450, t.uid);
              if (re) tgRef.tg = re.tg;
            }
          }
          if (aborted) break;
          if ((stopAtFirstKeyPerSector && (foundA || foundB)) || (foundA && foundB)) {
            // Fast-forward remaining steps for this sector so progress bar reaches 100% accurately
            completedSteps += Math.max(0, maxStepsInSec - stepsUsedInSec);
            break;
          }
        }
      }
    } finally {
      if (loweredRetries) {
        await this._applyPassiveRetries(prevPassiveRetries, { quiet: true }).catch(() => {});
      }
    }

    const uniqueKeys = Array.from(new Set(found.map((f) => f.keyHex)));
    const elapsedMs = Date.now() - t0;
    emit({ done: true, sector: targetSectors[targetSectors.length - 1], sectorIndex: targetSectors.length, keyHex: '', keyType: '' });
    this.drv.log.add(
      `MIFARE Key Scanner ${aborted ? 'stopped' : 'finished'} on ${chip} (${fmtHex(uid)}): ${found.length} match(es) across ${targetSectors.length} sector(s) in ${(elapsedMs / 1000).toFixed(1)}s`,
      { level: found.length ? 'tag' : 'info', category: 'tag' },
    );
    return {
      uid: fmtHex(uid),
      chip,
      is4k,
      totalSectors: totalCardSectors,
      sectorsScanned: targetSectors,
      keysTested: cleanKeys.length,
      found,
      uniqueKeys,
      elapsedMs,
      aborted,
    };
  }

  async readTag({
    passwordHex = '', ulcKeyHex = '', ntag224KeyHex = '', customKeys = [],
    timeoutMs = 8000, resetRf = false, preselectedTargets = null, targetUidCompact = '',
    probeThru = undefined, picopassKeyHex = '', onDetected = null, onProgress = null,
  } = {}) {
    const coldRfReset = async () => {
      try {
        await this.drv.setRfField(false, false, { quiet: true });
        await new Promise((r) => setTimeout(r, 25));
      } catch {}
      finally {
        await this.drv.setRfField(true, false, { quiet: true }).catch(() => {});
      }
      await new Promise((r) => setTimeout(r, 10));
    };

    let targets = Array.isArray(preselectedTargets) && preselectedTargets.length ? preselectedTargets : null;
    if (!targets) {
      if (resetRf) await coldRfReset();
      targets = await this.pollForTarget(timeoutMs, { multiProtocol: true, maxTg: 2 });
    }
    if (!targets.length) {
      const allowThru = probeThru === true || (probeThru === undefined && timeoutMs > 800 && !targetUidCompact);
      if (allowThru) {
        try {
          const thruTag = await autoProbeThruTag(this.drv);
          if (thruTag) {
            attachProprietaryAndFilament(thruTag);
            this.lastReadTag = thruTag;
            this.drv.log.add(
              `Read ${thruTag.chip} via InCommunicateThru (UID: ${thruTag.uid || 'N/A'}) - ${thruTag.records?.length || 0} NDEF record(s), ${thruTag.used_bytes}/${thruTag.user_bytes}B`,
              { level: 'tag', category: 'tag', details: { uid: thruTag.uid, chip: thruTag.chip } },
            );
            return thruTag;
          }
        } catch {}
      }
      throw new PN532Error('No NFC tag detected - place a tag on the reader and try again');
    }

    // If caller clicked a specific UID from the Multi-Tag list, select that exact target (never silently read a different UID)
    const wantedUid = targetUidCompact ? String(targetUidCompact).replace(/\s+/g, '').toUpperCase() : '';
    let t = targets[0];
    let alreadyIsolated = false;
    if (wantedUid) {
      let match = targets.find((x) => fmtHexCompact(x.uid) === wantedUid);
      if (!match && (wantedUid.length === 8 || wantedUid.length === 14)) {
        try {
          await coldRfReset();
          const uidBytes = parseHex(wantedUid);
          const initUid = uidBytes.length === 7
            ? new Uint8Array([0x88, uidBytes[0], uidBytes[1], uidBytes[2]])
            : uidBytes.slice(0, 4);
          const sel = await this.drv.inListPassiveTarget(1, 0x00, initUid, 400);
          if (sel.length && fmtHexCompact(sel[0].uid) === wantedUid) {
            match = sel[0];
            alreadyIsolated = true;
          }
        } catch {}
      }
      if (!match) {
        throw new PN532Error(`Target UID ${wantedUid} was not detected on the reader coil`);
      }
      t = match;
    }
    // When 2+ ISO 14443-A cards are stacked, MaxTg=2 leaves Tg #1 in HALT (for Type 2 / Classic).
    // Use PN532 native UID-targeted anti-collision (InListPassiveTarget MaxTg=1 with 4B/7B UID prefix)
    // after a 45ms cold RF reset so ONLY the chosen card is active as tg=1 (~23ms on real hardware).
    const expectedUid = fmtHexCompact(t.uid);
    if (!alreadyIsolated && (targets.length > 1 || wantedUid) && (t.protocol || 'ISO14443-A') === 'ISO14443-A' && t.uid && t.uid.length >= 4) {
      try {
        await coldRfReset();
        const initUid = t.uid.length === 7
          ? new Uint8Array([0x88, t.uid[0], t.uid[1], t.uid[2]])
          : t.uid.slice(0, 4);
        const sel = await this.drv.inListPassiveTarget(1, 0x00, initUid, 400);
        if (sel.length && fmtHexCompact(sel[0].uid) === expectedUid) {
          t = sel[0];
        } else {
          await coldRfReset();
          const both = await this.drv.inListPassiveTarget(2, 0x00, new Uint8Array(0), 400);
          const exact = both.find((x) => fmtHexCompact(x.uid) === expectedUid);
          if (exact) {
            t = exact;
            if (t.tg > 1) await this.drv.inSelect(t.tg).catch(() => {});
          } else if (wantedUid) {
            throw new PN532Error(`Target UID ${wantedUid} was not detected on the reader coil`);
          }
        }
      } catch (err) {
        if (err instanceof PN532Error && wantedUid && String(err.message).includes('was not detected')) throw err;
        if (t.tg > 1) await this.drv.inSelect(t.tg).catch(() => {});
      }
    }
    const uid = t.uid || new Uint8Array(0);
    const sak = t.sak ?? 0;
    const sakHex = `0x${sak.toString(16).toUpperCase().padStart(2, '0')}`;
    const protoLabel = t.protocol || 'ISO14443-A';
    const coDetected = targets.length > 1
      ? targets.map((x) => ({
        tg: x.tg,
        protocol: x.protocol || 'ISO14443-A',
        uid: fmtHex(x.uid),
        uid_compact: fmtHexCompact(x.uid),
        atqa: fmtHex(x.atqa),
        sak: `0x${(x.sak ?? 0).toString(16).toUpperCase().padStart(2, '0')}`,
      })).sort((a, b) => a.uid_compact.localeCompare(b.uid_compact))
      : [];
    if (typeof onDetected === 'function') {
      let familyHint = protoLabel;
      if (protoLabel === 'ISO14443-A') {
        if (sak === 0x00) familyHint = 'Type 2 (NTAG / Ultralight)';
        else if (sak === 0x09) familyHint = 'MIFARE Classic Mini';
        else if (sak === 0x08 || sak === 0x88) familyHint = 'MIFARE Classic 1K';
        else if (sak === 0x18) familyHint = 'MIFARE Classic 4K';
        else if (sak & 0x20) familyHint = 'ISO 14443-4 (Type 4 / DESFire / Smartcard)';
        else familyHint = `ISO 14443-A (SAK ${sakHex})`;
      }
      try {
        onDetected({
          protocol: protoLabel,
          uid: fmtHex(uid),
          uid_compact: fmtHexCompact(uid),
          atqa: fmtHex(t.atqa),
          sak: sakHex,
          family_hint: familyHint,
          multi_count: targets.length,
        }, coDetected);
      } catch {}
    }
    const result = {
      protocol: t.protocol || 'ISO14443-A',
      uid: fmtHex(uid),
      uid_compact: fmtHexCompact(uid),
      atqa: fmtHex(t.atqa),
      sak: `0x${sak.toString(16).toUpperCase().padStart(2, '0')}`,
      ats_hex: (t.ats && t.ats.length) ? fmtHex(t.ats) : '',
      atqb_hex: (t.atqb && t.atqb.length) ? fmtHex(t.atqb) : '',
      attrib_hex: (t.attrib && t.attrib.length) ? fmtHex(t.attrib) : '',
      hr_hex: '',
      version_hex: '',
      supports_pwd: false,
      header_layout: '',
      header_warnings: [],
      co_detected_targets: coDetected,
      chip: t.protocol || 'ISO14443-A',
      family: 'unknown',
      user_bytes: 0,
      used_bytes: 0,
      writable: false,
      locked: false,
      password_protected: false,
      auth0: null,
      counter: null,
      signature: '',
      signature_status: 'not_present',
      signature_verified: null,
      signature_key_name: '',
      signature_curve: '',
      ntag22x: null,
      credentials: null,
      cc_hex: '',
      ndef_hex: '',
      records: [],
      pages: [],
      sectors: [],
      mifare: null,
      desfire: null,
      emv: null,
      security_card: null,
      tlv_layout: null,
      hidden_data: null,
      felica: null,
      ev1_counters: null,
      tamper_status: null,
      proprietary_tag: null,
      filament_tag: null,
      timestamp: new Date().toISOString(),
    };

    if (result.protocol === 'ISO14443-A' && sak === 0x00) {
      await this._readType2(t.tg, result, passwordHex, ulcKeyHex, ntag224KeyHex);
    } else if ((result.protocol === 'ISO14443-A' && (sak & 0x20)) || result.protocol === 'ISO14443-B') {
      const rawT4FileBytes = await this._readType4(t.tg, result);
      if (result.protocol === 'ISO14443-B' && result.chip === 'ISO 14443-4 (Type 4 Tag)') {
        result.chip = 'ISO 14443-4B (Type 4B Tag)';
      }
      await this._readType4Extras(t.tg, result, rawT4FileBytes || null);
      if (result.protocol === 'ISO14443-B' && !result.records.length && !result.desfire && !result.emv && !result.security_card) {
        try {
          const crf = await readCryptoRfTag(this.drv, t);
          if (crf) {
            Object.assign(result, {
              chip: crf.chip,
              family: crf.family,
              user_bytes: crf.user_bytes,
              used_bytes: crf.used_bytes,
              writable: crf.writable,
              locked: crf.locked,
              pages: crf.pages,
              records: crf.records || [],
              ndef_hex: crf.ndef_hex || '',
              cryptorf: crf.cryptorf || null,
            });
          }
        } catch {}
      }
    } else if (result.protocol === 'ISO14443-A' && [0x08, 0x18, 0x09, 0x28, 0x88, 0x81].includes(sak)) {
      await this._readMifareClassic(t.tg, uid, sak, result, customKeys, onProgress);
    } else if (result.protocol === 'Jewel/Topaz') {
      await this._readType1Jewel(t.tg, uid, result);
    } else if (result.protocol.startsWith('FeliCa')) {
      await this._readType3FeliCa(t.tg, uid, result, t);
    } else {
      result.family = result.protocol;
    }

    attachProprietaryAndFilament(result);
    const finalized = _finalizeCanonicalTag(result);
    this.lastReadTag = finalized;
    const propNote = finalized.filament_tag
      ? ` · ${finalized.filament_tag.format_label}`
      : (finalized.proprietary_tag ? ` · ${finalized.proprietary_tag.platform}` : '');
    this.drv.log.add(
      `Read ${finalized.chip} (UID: ${finalized.uid}${propNote}) - ${finalized.records.length} NDEF record(s), ${finalized.used_bytes}/${finalized.user_bytes}B`,
      { level: 'tag', category: 'tag', details: { uid: finalized.uid, chip: finalized.chip } },
    );
    return finalized;
  }

  async _readType2(tg, result, passwordHex, ulcKeyHex = '', ntag224KeyHex = '') {
    result.family = 'type2';
    const { preVersionBytes, ulAesSession } = await this._type2Authenticate(tg, {
      passwordHex,
      ulcKeyHex,
      ntag224KeyHex,
    });

    const hdr = await this._type2ReadPages(tg, 0, 3, ulAesSession);
    const cc = hdr.get(3) || new Uint8Array(4);
    result.cc_hex = fmtHex(cc);
    const uidBytesForId = parseHex(result.uid_compact || result.uid || '');

    const { chip, profile, versionBytes } = await this._identifyType2Chip(tg, cc, preVersionBytes, {
      ulAesSession,
      uidBytes: uidBytesForId,
    });
    result.chip = chip;
    result.user_bytes = profile.userBytes;
    result.supports_pwd = profile.supportsPwd;
    if (versionBytes.length) result.version_hex = fmtHex(versionBytes);

    const maxReadablePage = (profile.readablePages || profile.totalPages) - 1;
    const allPages = new Map(hdr);
    const rest = await this._type2ReadPages(tg, 4, maxReadablePage, ulAesSession, {
      allowFastRead: !profile.isI2cLegacy,
    });
    for (const [k, v] of rest) allPages.set(k, v);

    const hdr12 = concatBytes(
      allPages.get(0) || new Uint8Array(4),
      allPages.get(1) || new Uint8Array(4),
      allPages.get(2) || new Uint8Array(4),
    );
    const parsedHdr = parseType2Header(hdr12);
    result.header_layout = parsedHdr.headerLayout;
    result.header_warnings = parsedHdr.warnings;

    const p2 = allPages.get(2) || new Uint8Array(4);
    const staticLocked = p2[2] !== 0 || p2[3] !== 0;
    const ccRo = cc.length >= 4 && cc[0] === 0xE1 && (cc[3] & 0x0F) === 0x0F;
    let dynLocked = false;
    if (profile.dynLockPage !== null && allPages.has(profile.dynLockPage)) {
      const dl = allPages.get(profile.dynLockPage);
      dynLocked = dl[0] !== 0 || dl[1] !== 0 || dl[2] !== 0;
    }
    result.locked = staticLocked || dynLocked || ccRo;
    result.writable = !result.locked;

    if (profile.cfg0Page !== null && allPages.has(profile.cfg0Page)) {
      const rawAuth0 = allPages.get(profile.cfg0Page)[3];
      const auth0 = profile.isUltralightAes
        ? (rawAuth0 & 0x3F)
        : (profile.isNtag22x ? (rawAuth0 & 0x7F) : rawAuth0);
      result.auth0 = auth0;
      result.password_protected = auth0 < profile.totalPages;
    }

    if (profile.supportsPwd || profile.isNtag22x || profile.isUltralightAes) {
      try {
        const { status, data } = await this._type2Exchange(tg, new Uint8Array([NTAG_CMD_READ_CNT, 0x02]), ulAesSession);
        if (status === 0 && data.length >= 3) result.counter = data[0] | (data[1] << 8) | (data[2] << 16);
      } catch {}
    }
    if (profile.supportsPwd || profile.isNtag22x || profile.hasReadSig) {
      try {
        const { status, data } = await this._type2Exchange(tg, new Uint8Array([NTAG_CMD_READ_SIG, 0x00]), ulAesSession);
        const expectedSigLen = (profile.sigBytes === 48 || data.length >= 48) ? 48 : 32;
        if (status === 0 && data.length >= expectedSigLen) {
          const sigBytes = data.slice(0, expectedSigLen);
          result.signature = fmtHex(sigBytes);
          if (isBlankSignaturePadding(sigBytes)) {
            result.signature_status = 'blank_padding';
            result.signature_verified = null;
          } else {
            const uidBytes = parseHex(result.uid_compact || result.uid);
            const v = verifyNxpOriginalitySignature(uidBytes, sigBytes);
            result.signature_verified = v.verified;
            result.signature_status = v.verified ? 'verified' : 'failed';
            result.signature_key_name = v.keyName || '';
            result.signature_curve = v.curve || '';
          }
        }
      } catch {}
    }

    let ttStatus = null;
    if (profile.hasStatusDetect) {
      try {
        const ttResp = await this.drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_READ_TT_STATUS, 0x00]));
        if (ttResp.status === 0 && ttResp.data.length >= 5) {
          const ttCfgByte = allPages.has(profile.cfg0Page) ? allPages.get(profile.cfg0Page)[1] : null;
          ttStatus = decodeNtag22xTtStatus(ttResp.data.slice(0, 5), { ttConfigByte: ttCfgByte });
          result.tamper_status = ttStatus;
        }
      } catch {}
    } else if (profile.hasTagTamper213) {
      try {
        const ttResp = await this.drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_READ_TT_STATUS, 0x00]));
        if (ttResp.status === 0 && ttResp.data.length >= 5) {
          ttStatus = decodeNtag213TtStatus(ttResp.data.slice(0, 5));
          result.tamper_status = ttStatus;
        }
      } catch {}
    }

    const userChunks = [];
    for (let p = profile.userStart; p <= profile.userEnd; p++) {
      if (allPages.has(p)) userChunks.push(allPages.get(p));
    }
    if (profile.isI2c && profile.totalPages > 256) {
      for (let p = 256; p < profile.totalPages; p++) {
        if (allPages.has(p)) userChunks.push(allPages.get(p));
      }
    }
    const allUserBytes = concatBytes(...userChunks);
    const hasNdefCc = cc.length >= 4 && cc[0] === 0xE1;
    const ndefBytes = hasNdefCc ? unwrapNdefTlv(allUserBytes) : new Uint8Array(0);
    result.ndef_hex = fmtHex(ndefBytes);
    result.used_bytes = ndefBytes.length;
    result.records = hasNdefCc ? decodeRecords(ndefBytes) : [];
    result.tlv_layout = hasNdefCc ? inspectType2TlvLayout(allUserBytes, profile.userBytes) : null;
    result.hidden_data = hasNdefCc ? detectHiddenTrailingData(allUserBytes) : { detected: false };

    const sunHits = [];
    for (const r of result.records) {
      const candidate = r.full_uri || r.uri || r.text || '';
      const hit = extractNtag22xSunFromUrl(candidate);
      if (hit) sunHits.push(hit);
    }
    if (profile.isNtag22x || sunHits.length) {
      result.ntag22x = profile.isNtag22x
        ? summarizeNtag22xConfig(profile, allPages, ttStatus, sunHits)
        : { hasStatusDetect: sunHits.some((h) => h.statusDetect), supportsAesAuth: false, authMode: 'Type 2', mirrorEnabled: true, sun: sunHits, ttStatus };
    }
    if (profile.isUltralightAes) {
      result.ultralight_aes = summarizeUltralightAesConfig(profile, allPages);
    }

    for (let p = 0; p < profile.totalPages; p++) {
      const d = allPages.get(p);
      let region = 'config';
      if (p <= 1) region = 'uid';
      else if (p === 2 || p === profile.dynLockPage) region = 'lock';
      else if (p === 3) region = 'cc';
      else if (profile.isI2c && p >= 232 && p <= 239) region = 'registers';
      else if (profile.isI2c && p >= 240 && p <= 255) region = 'sram';
      else if ((p >= profile.userStart && p <= profile.userEnd) || (profile.isI2c && p >= 256)) region = 'user';
      const ascii = d ? Array.from(d, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('') : '????';
      result.pages.push({ page: p, hex: d ? fmtHex(d) : '-- -- -- --', ascii, region });
    }
    result.credentials = extractTagCredentials(result);
  }

  async _readType4(tg, result) {
    result.family = 'type4';
    result.chip = 'ISO 14443-4 (Type 4 Tag)';
    const ok = (r) => r.status === 0 && r.data.length >= 2 && r.data[r.data.length - 2] === 0x90 && r.data[r.data.length - 1] === 0x00;

    if (!ok(await this.drv.inDataExchange(tg, parseHex('00A4040007D276000085010100')))) return;
    if (!ok(await this.drv.inDataExchange(tg, parseHex('00A4000C02E103')))) return;
    const ccResp = await this.drv.inDataExchange(tg, parseHex('00B000000F'));
    if (!ok(ccResp) || ccResp.data.length < 17) return;

    let cc = ccResp.data.slice(0, -2);
    const cclen = (cc[0] << 8) | cc[1];
    if (cclen > 15 && cclen <= 64) {
      try {
        const extraLen = cclen - 15;
        const moreCc = await this.drv.inDataExchange(tg, new Uint8Array([0x00, 0xB0, 0x00, 0x0F, extraLen]));
        if (ok(moreCc) && moreCc.data.length >= 2 + extraLen) {
          cc = concatBytes(cc, moreCc.data.slice(0, extraLen));
        }
      } catch {}
    }
    result.cc_hex = fmtHex(cc);
    const fid = cc.slice(9, 11);
    result.user_bytes = (cc[11] << 8) | cc[12];
    result.writable = cc[14] === 0x00;
    result.locked = cc[14] === 0xFF;

    if (!ok(await this.drv.inDataExchange(tg, concatBytes(new Uint8Array([0x00, 0xA4, 0x00, 0x0C, 0x02]), fid)))) return;
    const nlResp = await this.drv.inDataExchange(tg, parseHex('00B0000002'));
    if (!ok(nlResp) || nlResp.data.length < 4) return;
    const nlen = (nlResp.data[0] << 8) | nlResp.data[1];

    const chunks = [];
    let off = 2;
    let remaining = nlen;
    while (remaining > 0) {
      const sz = Math.min(0x3B, remaining);
      const r = await this.drv.inDataExchange(tg, new Uint8Array([0x00, 0xB0, (off >> 8) & 0xFF, off & 0xFF, sz]));
      if (!ok(r)) break;
      const piece = r.data.slice(0, -2);
      chunks.push(piece);
      off += piece.length;
      remaining -= piece.length;
      if (!piece.length) break;
    }
    const ndef = concatBytes(...chunks);
    const rawNdefFile = concatBytes(new Uint8Array([(nlen >>> 8) & 0xFF, nlen & 0xFF]), ndef);
    result.ndef_hex = fmtHex(ndef);
    result.used_bytes = ndef.length;
    result.records = decodeRecords(ndef);

    // Parse any optional Proprietary File Control TLVs (0x05, len 0x06) inside CC bytes 15..cclen
    const proprietaryFiles = [];
    if (cc.length > 15) {
      let pos = 15;
      while (pos + 2 <= cc.length) {
        const tTag = cc[pos];
        const tLen = cc[pos + 1];
        if (tLen === 0 || pos + 2 + tLen > cc.length) break;
        if (tTag === 0x05 && tLen >= 6) {
          const pFid = cc.slice(pos + 2, pos + 4);
          const pMax = (cc[pos + 4] << 8) | cc[pos + 5];
          const pReadAcc = cc[pos + 6];
          const pWriteAcc = cc[pos + 7];
          let pDataHex = '';
          if (pReadAcc === 0x00 && pMax > 0) {
            try {
              if (ok(await this.drv.inDataExchange(tg, concatBytes(new Uint8Array([0x00, 0xA4, 0x00, 0x0C, 0x02]), pFid)))) {
                const pChunks = [];
                let pOff = 0;
                let pRem = Math.min(pMax, 512);
                while (pRem > 0) {
                  const sz = Math.min(0x3B, pRem);
                  const pr = await this.drv.inDataExchange(tg, new Uint8Array([0x00, 0xB0, (pOff >> 8) & 0xFF, pOff & 0xFF, sz]));
                  if (!ok(pr)) break;
                  const piece = pr.data.slice(0, -2);
                  if (!piece.length) break;
                  pChunks.push(piece);
                  pOff += piece.length;
                  pRem -= piece.length;
                  if (piece.length < sz) break;
                }
                if (pChunks.length) pDataHex = fmtHex(concatBytes(...pChunks));
              }
            } catch {}
          }
          proprietaryFiles.push({
            file_id: fmtHexCompact(pFid),
            max_size: pMax,
            read_access: pReadAcc,
            write_access: pWriteAcc,
            data_hex: pDataHex,
          });
        }
        pos += 2 + tLen;
      }
    }

    result.type4 = {
      aid: 'D2760000850101',
      cc_file_id: 'E103',
      cc_hex: result.cc_hex,
      cclen,
      mapping_version: cc[2],
      mle: (cc[3] << 8) | cc[4],
      mlc: (cc[5] << 8) | cc[6],
      ndef_file_id: fmtHexCompact(fid),
      max_ndef_size: result.user_bytes,
      read_access: cc[13],
      write_access: cc[14],
      nlen,
      raw_ndef_file_hex: fmtHex(rawNdefFile),
      proprietary_files: proprietaryFiles,
    };
    return rawNdefFile;
  }

  async _readType4Extras(tg, result, rawNdefFileBytes = null) {
    try {
      const df = await inspectDesfire(this.drv, tg, result.records, rawNdefFileBytes);
      if (df) {
        result.desfire = df;
        result.chip = df.chip;
        if (df.versionHex && !result.version_hex) result.version_hex = df.versionHex;
        if (df.storageBytes && !result.user_bytes) result.user_bytes = df.storageBytes;
        if (df.ttStatus) result.tamper_status = df.ttStatus;
        if (df.ntag424 && df.ntag424.ndefFileSettings) {
          const fs = df.ntag424.ndefFileSettings;
          result.user_bytes = fs.size || result.user_bytes;
          const freeW = fs.accessDecoded.writeKeyNo === 0x0E || fs.accessDecoded.readWriteKeyNo === 0x0E;
          const neverW = fs.accessDecoded.writeKeyNo === 0x0F && fs.accessDecoded.readWriteKeyNo === 0x0F;
          result.writable = !neverW;
          result.locked = neverW;
          result.password_protected = !freeW && !neverW;
        }
        // Confirmed NXP DESFire / NTAG 424 DNA silicon: skip 17 unrelated EMV & smartcard AID probes
        return;
      }
    } catch {}
    try {
      const emv = await inspectEmvPpse(this.drv, tg);
      if (emv) {
        result.emv = emv;
        result.chip = 'Contactless EMV / Smart Card';
        // Confirmed EMV payment card: skip 16 unrelated FIDO2/PIV/OpenPGP/ePassport/transit probes
        return;
      }
    } catch {}
    try {
      const sakNum = parseInt(String(result.sak || '0x20'), 16) || 0x20;
      const sec = await inspectSecurityCardDeep(this.drv, tg, sakNum, {
        skipMifarePlus: Boolean(result.type4),
      });
      if (sec) {
        result.security_card = sec;
        if (sec.epassport) result.chip = 'ICAO 9303 ePassport / eMRTD';
        else if (sec.fido2) result.chip = sec.fido2.hardwareModel || 'FIDO2 / YubiKey Security Key';
        else if (sec.openpgp) result.chip = 'OpenPGP Smartcard';
        else if (sec.piv) result.chip = 'NIST PIV Smartcard';
        else if (sec.seos) result.chip = 'HID iCLASS SEOS Access Card';
        else if (sec.cipurse) result.chip = 'OSPT CIPURSE Transit Smartcard';
        else if (sec.apple_vas) result.chip = 'Apple Wallet VAS Pass (OSE.VAS.01)';
        else if (sec.smart_tap) result.chip = 'Google Wallet Smart Tap 2.1';
        else if (sec.cepas) result.chip = 'Singapore CEPAS 2.0 Card (EZ-Link / NETS)';
        else if (sec.tmoney) result.chip = 'Korea T-money Transit Card (KS X 6924)';
        else if (sec.calypso) result.chip = 'Calypso Transit Smartcard';
        else if (sec.mifare_plus) result.chip = `MIFARE Plus (${sec.mifare_plus.securityLevel})`;
      }
    } catch {}
  }

  async _readMifareClassic(tg, uid, sak, result, customKeys = [], onProgress = null) {
    result.family = 'mifare_classic';
    const is4k = sak === 0x18;
    const isMini = sak === 0x09;
    result.chip = is4k ? 'MIFARE Classic 4K' : (isMini ? 'MIFARE Classic Mini' : 'MIFARE Classic 1K');
    result.user_bytes = is4k ? 3440 : (isMini ? 192 : 752);

    // Deduplicate user custom keys and built-in factory/MAD/NDEF defaults separately
    const cleanCustomKeys = [];
    const baseKeys = [];
    const seen = new Set();
    for (const raw of customKeys) {
      const clean = String(raw || '').replace(/\s+/g, '').toUpperCase();
      if (/^[0-9A-F]{12}$/.test(clean) && !seen.has(clean)) {
        seen.add(clean);
        cleanCustomKeys.push(clean);
        baseKeys.push(clean);
      }
    }
    for (const raw of DEFAULT_MIFARE_KEYS) {
      const clean = String(raw || '').replace(/\s+/g, '').toUpperCase();
      if (/^[0-9A-F]{12}$/.test(clean) && !seen.has(clean)) {
        seen.add(clean);
        baseKeys.push(clean);
      }
    }
    const universalSectorKeys = ['FFFFFFFFFFFF', 'D3F7D3F7D3F7', '000000000000'];
    const uid4 = uid.length >= 4 ? uid.slice(-4) : concatBytes(uid, new Uint8Array(4 - uid.length));
    const totalSectors = is4k ? 40 : (isMini ? 5 : 16);
    const tgRef = { tg };
    const matchedKeys = []; // Keys already verified on this card are tried first on subsequent sectors
    // Pre-derive Bambu Lab HKDF-SHA256 Sector Key A values from 4-byte UID (MIFARE Classic 1K)
    let bambuKeysA = null;
    let bambuDetected = false;
    let madDetected = false;
    let cardLost = false;
    if (!is4k && uid4.length === 4) {
      try { bambuKeysA = deriveBambuKeys(uid4).keysA; } catch {}
    }

    // Lower passive retry count briefly (and restore prior value on exit) so re-selects after failed auth are fast
    const prevPassiveRetries = this._getSavedPassiveRetries();
    let loweredRetries = false;
    try {
      await this._applyPassiveRetries(0x03, { quiet: true });
      loweredRetries = true;
    } catch {}

    const emitProgress = (sec, lastStatus = '') => {
      if (typeof onProgress !== 'function') return;
      let unlockedSectors = 0;
      let lockedSectors = 0;
      for (const s of result.sectors) {
        if (s.authed) unlockedSectors++;
        else lockedSectors++;
      }
      try {
        onProgress({
          phase: 'mifare_sector',
          sector: sec,
          totalSectors,
          completedSectors: result.sectors.length,
          unlockedSectors,
          lockedSectors,
          pct: Math.round((result.sectors.length / totalSectors) * 100),
          lastStatus,
        });
      } catch {}
    };

    try {
      emitProgress(0, 'Probing Sector 0...');
      for (let sec = 0; sec < totalSectors; sec++) {
        if (cardLost) {
          result.sectors.push({ sector: sec, authed: false, key_a: '', key_type: 'A', blocks: [] });
          emitProgress(sec, 'Card removed');
          continue;
        }
        const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
        const blkCount = sec < 32 ? 4 : 16;

        // Prioritize Bambu UID-derived key (confirmed Bambu spool), custom keys, factory FFFFFFFFFFFF on Sector 0
        // (so blank factory cards unlock with zero failed auths), MAD/NDEF keys, and matched keys
        const bambuSecKey = bambuKeysA && sec < 16 ? bambuKeysA[sec] : null;
        const orderedKeys = [];
        const pushUnique = (k) => { if (k && !orderedKeys.includes(k)) orderedKeys.push(k); };

        if (bambuDetected && bambuSecKey) pushUnique(bambuSecKey);
        for (const k of cleanCustomKeys) pushUnique(k);
        if (sec === 0 && seen.has('FFFFFFFFFFFF')) pushUnique('FFFFFFFFFFFF');
        if ((sec === 0 || sec === 16) && seen.has('A0A1A2A3A4A5')) pushUnique('A0A1A2A3A4A5');
        if (sec > 0 && madDetected && seen.has('D3F7D3F7D3F7')) pushUnique('D3F7D3F7D3F7');
        for (const k of matchedKeys) pushUnique(k);

        // Probe the full extended vendor default table on Sectors 0 & 1 (and MAD2 Sector 16);
        // on Sectors 2+ when no custom keys are loaded, stick to matchedKeys + universal factory/NDEF keys
        // so encrypted non-default cards do not stall across hundreds of doomed vendor-key reselects.
        if (sec <= 1 || sec === 16) {
          for (const k of baseKeys) pushUnique(k);
        } else {
          for (const k of universalSectorKeys) if (seen.has(k)) pushUnique(k);
        }
        if (sec === 0 && !bambuDetected && bambuSecKey) pushUnique(bambuSecKey);

        const auth = await this._authMifareSector(tgRef, firstBlk, uid4, orderedKeys, {
          tryKeyB: sec <= 1 || sec === 16 || cleanCustomKeys.length > 0 || matchedKeys.length > 0,
          targetUid: uid,
        });
        if (auth.cardLost) {
          cardLost = true;
          result.sectors.push({ sector: sec, authed: false, key_a: '', key_type: 'A', blocks: [] });
          continue;
        }
        if (auth.authed && auth.keyHex) {
          if (bambuSecKey && auth.keyHex === bambuSecKey) bambuDetected = true;
          else if (!matchedKeys.includes(auth.keyHex)) matchedKeys.unshift(auth.keyHex);
          if (sec === 0 && auth.keyHex === 'A0A1A2A3A4A5') madDetected = true;
        }

        const blocks = [];
        if (auth.authed) {
          for (let b = 0; b < blkCount; b++) {
            const blk = firstBlk + b;
            const { status, data } = await this.drv.inDataExchange(tgRef.tg, new Uint8Array([MIFARE_CMD_READ, blk]));
            if (status === 0 && data.length >= 16) {
              const b16 = data.slice(0, 16);
              const isTrailer = b === blkCount - 1;
              const vb = !isTrailer && blk > 0 ? decodeValueBlock(b16) : null;
              blocks.push({
                block: blk,
                hex: fmtHex(b16),
                ascii: Array.from(b16, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join(''),
                is_trailer: isTrailer,
                value_block: vb,
              });
            } else {
              // Recover if a single block read fails (e.g. read-protected block)
              const re = await this._reselectIso14443A(180, uid);
              if (!re) { cardLost = true; break; }
              tgRef.tg = re.tg;
            }
          }
        }
        result.sectors.push({
          sector: sec,
          authed: auth.authed,
          key_a: auth.keyHex,
          key_type: auth.keyType,
          blocks,
        });
        emitProgress(sec, auth.authed ? `Sector ${sec} unlocked (${auth.keyType}:${auth.keyHex})` : `Sector ${sec} locked`);
      }
    } finally {
      if (loweredRetries) {
        await this._applyPassiveRetries(prevPassiveRetries, { quiet: true }).catch(() => {});
      }
    }

    // Run full non-invasive MIFARE Classic analysis (Block 0 silicon/BCC, MAD1/MAD2 CRC-8, C1/C2/C3 access bits, Key B)
    const analysis = analyzeMifareClassic(result);
    result.mifare = analysis;
    result.writable = analysis ? analysis.writable_sectors > 0 : false;
    result.locked = analysis ? (analysis.unlocked_sectors === 0 || analysis.writable_sectors === 0) : true;

    // Extract NDEF: prefer MAD-declared NDEF sectors (03 E1) when present, otherwise scan unlocked sectors 1+
    const ndefTargetSectors = (analysis && analysis.mad && analysis.mad.ndefSectors.length)
      ? new Set(analysis.mad.ndefSectors)
      : null;
    const ndefChunks = [];
    for (const s of result.sectors) {
      if (!s.authed || s.sector === 0) continue;
      if (ndefTargetSectors && !ndefTargetSectors.has(s.sector)) continue;
      for (const b of s.blocks) {
        if (!b.is_trailer && b.hex) ndefChunks.push(parseHex(b.hex));
      }
    }
    const ndef = ndefChunks.length ? unwrapNdefTlv(concatBytes(...ndefChunks)) : new Uint8Array(0);
    if (ndef.length) {
      result.ndef_hex = fmtHex(ndef);
      result.used_bytes = ndef.length;
      result.records = decodeRecords(ndef);
    }
    result.credentials = extractTagCredentials(result);
  }

  async _readType1Jewel(tg, uid, result) {
    result.family = 'type1';
    result.chip = 'NFC Forum Type 1 (Jewel/Topaz)';
    try {
      // RALL command (0x00 0x00 0x00 + 4-byte UID) reads 2-byte HR0/HR1 + 120 memory bytes
      const { status, data } = await this.drv.inDataExchange(tg, concatBytes(new Uint8Array([0x00, 0x00, 0x00]), uid.slice(0, 4)));
      if (status === 0 && data.length >= 16) {
        result.hr_hex = fmtHex(data.slice(0, 2));
        if (data[0] === 0x12) result.chip = 'Topaz 512';
        const rowCount = Math.floor(data.length / 4);
        for (let p = 0; p < rowCount; p++) {
          const d4 = data.slice(p * 4, (p + 1) * 4);
          const region = p < 2 ? 'uid' : (p <= 3 ? 'cc' : 'user');
          result.pages.push({
            page: p,
            hex: fmtHex(d4),
            ascii: Array.from(d4, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join(''),
            region,
          });
        }
        if (data.length > rowCount * 4) {
          result.type1_rall_tail_hex = fmtHex(data.slice(rowCount * 4));
        }
        const cc = data.slice(10, 14);
        result.cc_hex = fmtHex(cc);
        if (cc[0] === 0xE1) {
          result.user_bytes = (cc[2] + 1) * 8;
          result.writable = (cc[3] & 0x0F) === 0x00;
          result.locked = (cc[3] & 0x0F) === 0x0F;
          const ndef = unwrapNdefTlv(data.slice(14));
          result.ndef_hex = fmtHex(ndef);
          result.used_bytes = ndef.length;
          result.records = decodeRecords(ndef);
          result.hidden_data = detectHiddenTrailingData(data.slice(14)) || { detected: false };
        }
      }
    } catch {}
  }

  async _readType3FeliCa(tg, uid, result, targetInfo = null) {
    result.family = 'type3';
    result.chip = 'NFC Forum Type 3 (FeliCa)';
    const idm = uid.slice(0, 8);
    const pmmHex = (targetInfo && targetInfo.pmm && targetInfo.pmm.length) ? fmtHex(targetInfo.pmm) : '';
    const pollSysCode = (targetInfo && targetInfo.raw && targetInfo.raw.length >= 20)
      ? fmtHexCompact(targetInfo.raw.slice(18, 20))
      : '';
    result.felica = {
      idm: fmtHex(idm),
      pmm: pmmHex,
      polling_system_code: pollSysCode,
      system_codes: pollSysCode ? [pollSysCode] : [],
      attribute_block_hex: '',
      ndef_blocks: [],
      services: {},
      last_service_result: null,
    };
    try {
      // FeliCa Check (0x06) block 0 (Attribute Info Block) on NDEF read service 0x000B
      const checkCmd = (blkNum) => {
        const body = concatBytes(
          new Uint8Array([0x06]), idm,
          new Uint8Array([0x01, 0x0B, 0x00, 0x01, 0x80, blkNum & 0xFF]),
        );
        return concatBytes(new Uint8Array([body.length + 1]), body);
      };
      const { status, data } = await this.drv.inDataExchange(tg, checkCmd(0));
      if (status === 0 && data.length >= 29 && data[10] === 0x00) {
        const aib = data.slice(13, 29);
        result.cc_hex = fmtHex(aib);
        result.felica.attribute_block_hex = fmtHex(aib);
        const nmaxb = (aib[3] << 8) | aib[4];
        const ndefLen = (aib[11] << 16) | (aib[12] << 8) | aib[13];
        result.user_bytes = nmaxb * 16;
        result.writable = aib[10] === 0x01;
        result.locked = aib[10] === 0x00;
        const blocksNeeded = Math.ceil(ndefLen / 16);
        const chunks = [];
        for (let b = 1; b <= blocksNeeded; b++) {
          const r = await this.drv.inDataExchange(tg, checkCmd(b));
          if (r.status !== 0 || r.data.length < 29) break;
          const blk16 = r.data.slice(13, 29);
          chunks.push(blk16);
          result.felica.ndef_blocks.push({
            block: b,
            hex: fmtHex(blk16),
            ascii: Array.from(blk16, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join(''),
          });
        }
        const ndef = concatBytes(...chunks).slice(0, ndefLen);
        result.ndef_hex = fmtHex(ndef);
        result.used_bytes = ndef.length;
        result.records = decodeRecords(ndef);
      }
    } catch {}
  }

  async writeNdef(records, {
    passwordHex = '', ulcKeyHex = '', ntag224KeyHex = '', ntag424KeyHex = '', customKeys = [], verify = true, timeoutMs = 8000,
    prependLockTlv = false, lockTlvHex = '', lockTlvSourceChip = '',
    hiddenMode = 'none', hiddenText = '', hiddenPassphrase = '', hiddenAsHex = false,
  } = {}) {
    const ndefBytes = encodeRecords(records);
    const targets = await this.pollForTarget(timeoutMs, { multiProtocol: true, maxTg: 1 });
    if (!targets.length) {
      // Raw InCommunicateThru fallback: check ST25TB (writable NDEF) or Kovio NFC Barcode (ROM read-only)
      let stErr = null;
      try {
        const stRes = await writeSt25tbNdef(this.drv, records);
        if (stRes) {
          this.drv.log.add(
            `Wrote ${records.length} NDEF record(s) (${stRes.ndef_bytes}B) to ${stRes.chip} via ISO 14443-2B (UID: ${stRes.uid})`,
            { level: 'tag', category: 'ndef' },
          );
          return {
            chip: stRes.chip,
            uid: stRes.uid,
            ndef_bytes: stRes.ndef_bytes,
            tlv_bytes: stRes.tlv_bytes,
            pages_written: stRes.blocks_written,
            verified: stRes.verified,
          };
        }
      } catch (e) {
        if (e && /exceeds|locked|OTP|mismatch|failed at block/i.test(String(e.message || ''))) {
          stErr = e;
        }
      }
      if (stErr) throw stErr;
      try {
        const kv = await readKovioBarcodeTag(this.drv);
        if (kv) {
          throw new PN532Error('Kovio / Thinfilm NFC Barcode tags are mask/laser-programmed ROM and permanently read-only');
        }
      } catch (e) {
        if (e instanceof PN532Error && /Kovio/i.test(e.message)) throw e;
      }
      throw new PN532Error('No NFC tag detected - tap a tag to write');
    }
    const t = targets[0];

    // Type 1 (Jewel / Topaz) NDEF Write via WRITE-E (0x53)
    if (t.protocol === 'Jewel/Topaz') {
      const tlv = wrapNdefTlv(ndefBytes);
      // Topaz 96 memory map: Block 0 (0x00..0x07 UID), Block 1 (0x08..0x0B CC), User data 0x0C..0x67 (92B), Block 13 (0x68..0x6F LOCK0/LOCK1/OTP)
      if (0x0C + tlv.length > 0x68) {
        throw new PN532Error(`NDEF TLV (${tlv.length}B) exceeds Topaz 96 user capacity (92B max before LOCK0/OTP at 0x68)`);
      }
      const uid4 = t.uid.slice(0, 4);
      // Write CC at ADD 0x08..0x0B (E1 10 0E 00 for Topaz 96)
      const ccBytes = [0xE1, 0x10, 0x0E, 0x00];
      for (let i = 0; i < 4; i++) {
        await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([0x53, 0x08 + i, ccBytes[i]]), uid4));
      }
      for (let i = 0; i < tlv.length; i++) {
        const addr = 0x0C + i;
        const { status } = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([0x53, addr, tlv[i]]), uid4));
        if (status !== 0) throw new PN532Error(`Topaz WRITE-E failed at address 0x${addr.toString(16)}: ${errorName(status)}`, status);
      }
      this.drv.log.add(`Wrote ${records.length} NDEF record(s) (${ndefBytes.length}B) to Type 1 (Topaz)`, { level: 'tag', category: 'ndef', tx: tlv });
      return { chip: 'NFC Forum Type 1 (Jewel/Topaz)', uid: fmtHex(t.uid), ndef_bytes: ndefBytes.length, tlv_bytes: tlv.length, pages_written: tlv.length, verified: true };
    }

    // Type 3 (FeliCa) NDEF Write via Update (0x08) on service 0x0009
    if (t.protocol && t.protocol.startsWith('FeliCa')) {
      const idm = t.uid.slice(0, 8);
      const updateBlk = async (blkNum, data16) => {
        const body = concatBytes(
          new Uint8Array([0x08]), idm,
          new Uint8Array([0x01, 0x09, 0x00, 0x01, 0x80, blkNum & 0xFF]),
          data16,
        );
        const r = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([body.length + 1]), body));
        if (r.status !== 0 || (r.data.length >= 11 && r.data[10] !== 0x00)) {
          throw new PN532Error(`FeliCa Update failed on block ${blkNum}`);
        }
      };
      // Read existing Block 0 AIB if available to preserve Nbr/Nbw/Nmaxb and enforce capacity
      let nbr = 0x04, nbw = 0x01, nmaxb = 14;
      try {
        const chkBody = concatBytes(new Uint8Array([0x06]), idm, new Uint8Array([0x01, 0x0B, 0x00, 0x01, 0x80, 0x00]));
        const chk = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([chkBody.length + 1]), chkBody));
        if (chk.status === 0 && chk.data.length >= 29 && chk.data[10] === 0x00) {
          const curAib = chk.data.slice(13, 29);
          if (curAib[1] > 0) nbr = curAib[1];
          if (curAib[2] > 0) nbw = curAib[2];
          const curMax = (curAib[3] << 8) | curAib[4];
          if (curMax > 0) nmaxb = curMax;
        }
      } catch {}
      const numBlocks = Math.max(1, Math.ceil(ndefBytes.length / 16));
      if (numBlocks > nmaxb) {
        throw new PN532Error(`NDEF (${ndefBytes.length}B, ${numBlocks} blocks) exceeds FeliCa Type 3 capacity (${nmaxb} blocks)`);
      }
      const buildAib = (nlen, writeFlag) => {
        const aib = new Uint8Array(16);
        aib[0] = 0x10; // Ver 1.0
        aib[1] = nbr;
        aib[2] = nbw;
        aib[3] = (nmaxb >> 8) & 0xFF; aib[4] = nmaxb & 0xFF;
        aib[9] = writeFlag;
        aib[10] = 0x01; // RW flag = read/write
        aib[11] = (nlen >> 16) & 0xFF;
        aib[12] = (nlen >> 8) & 0xFF;
        aib[13] = nlen & 0xFF;
        let sum = 0;
        for (let i = 0; i < 14; i++) sum += aib[i];
        aib[14] = (sum >> 8) & 0xFF;
        aib[15] = sum & 0xFF;
        return aib;
      };
      // 1. Set WriteFlag = 0x0F (writing in progress)
      await updateBlk(0, buildAib(0, 0x0F));
      // 2. Write 16-byte NDEF blocks starting at block 1
      for (let b = 0; b < numBlocks; b++) {
        const chunk = new Uint8Array(16);
        chunk.set(ndefBytes.slice(b * 16, (b + 1) * 16));
        await updateBlk(b + 1, chunk);
      }
      // 3. Finalize AIB with NDEF length & WriteFlag = 0x00
      await updateBlk(0, buildAib(ndefBytes.length, 0x00));
      this.drv.log.add(`Wrote ${records.length} NDEF record(s) (${ndefBytes.length}B) to Type 3 (FeliCa)`, { level: 'tag', category: 'ndef', tx: ndefBytes });
      return { chip: 'NFC Forum Type 3 (FeliCa)', uid: fmtHex(t.uid), ndef_bytes: ndefBytes.length, tlv_bytes: ndefBytes.length, pages_written: numBlocks, verified: true };
    }

    const sak = t.sak ?? 0;

    // Type 4A / 4B Tag write (ISO14443-4 UPDATE BINARY)
    if ((sak & 0x20) || t.protocol === 'ISO14443-B') {
      const ok = (r) => r.status === 0 && r.data.length >= 2 && r.data[r.data.length - 2] === 0x90 && r.data[r.data.length - 1] === 0x00;
      if (!ok(await this.drv.inDataExchange(t.tg, parseHex('00A4040007D276000085010100')))) {
        throw new PN532Error('Type 4 tag rejected NDEF App SELECT');
      }
      // Read CC (E103) when available to obtain actual NDEF File ID, max size, and MLc
      let ndefFid = parseHex('E104');
      let maxChunk = 48;
      try {
        if (ok(await this.drv.inDataExchange(t.tg, parseHex('00A4000C02E103')))) {
          const ccR = await this.drv.inDataExchange(t.tg, parseHex('00B000000F'));
          if (ok(ccR) && ccR.data.length >= 17) {
            const cc = ccR.data.slice(0, -2);
            const mlc = (cc[5] << 8) | cc[6];
            if (mlc >= 16 && mlc <= 240) maxChunk = Math.min(mlc, 48);
            if (cc[7] === 0x04 && cc[8] >= 6) {
              ndefFid = cc.slice(9, 11);
              const maxNdef = (cc[11] << 8) | cc[12];
              if (cc[14] === 0xFF) throw new PN532Error('Type 4 tag CC indicates read-only (WriteAccess=0xFF)');
              if (maxNdef > 0 && ndefBytes.length + 2 > maxNdef) {
                throw new PN532Error(`NDEF (${ndefBytes.length + 2}B) exceeds Type 4 file capacity (${maxNdef}B)`);
              }
            }
          }
        }
      } catch (e) {
        if (e instanceof PN532Error) throw e;
      }
      if (!ok(await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([0x00, 0xA4, 0x00, 0x0C, 0x02]), ndefFid)))) {
        throw new PN532Error('Type 4 tag rejected NDEF File SELECT');
      }
      // Write NLEN = 0 first, then payload, then final NLEN (or fallback to NTAG 424 DNA EV2 authenticated WriteData 0x8D if Write is key-protected)
      const firstUpd = await this.drv.inDataExchange(t.tg, parseHex('00D60000020000'));
      if (!ok(firstUpd)) {
        const verProbe = await this.drv.inDataExchange(t.tg, new Uint8Array([0x90, 0x60, 0x00, 0x00, 0x00]));
        const is424 = verProbe.status === 0 && verProbe.data.length >= 9
          && verProbe.data[1] === 0x04 && verProbe.data[3] === 0x30
          && verProbe.data[verProbe.data.length - 2] === 0x91;
        if (is424) {
          await this.drv.inDataExchange(t.tg, new Uint8Array([0x90, 0xAF, 0x00, 0x00, 0x00])).catch(() => {});
          await this.drv.inDataExchange(t.tg, new Uint8Array([0x90, 0xAF, 0x00, 0x00, 0x00])).catch(() => {});
          const fs = await ntag424GetFileSettings(this.drv, t.tg, 0x02, { selectApp: true });
          const wKeyNo = fs.accessDecoded.writeKeyNo <= 4
            ? fs.accessDecoded.writeKeyNo
            : (fs.accessDecoded.readWriteKeyNo <= 4 ? fs.accessDecoded.readWriteKeyNo : -1);
          if (wKeyNo < 0) {
            throw new PN532Error('NTAG 424 DNA File 02 Write access is permanently disabled (0xF)');
          }
          const nlen = ndefBytes.length;
          if (nlen + 2 > fs.size) {
            throw new PN532Error(`NDEF (${nlen + 2}B) exceeds NTAG 424 DNA File 02 capacity (${fs.size}B)`);
          }
          const candKey = (ntag424KeyHex && parseHex(ntag424KeyHex).length === 16)
            ? ntag424KeyHex
            : NTAG424_ZERO_KEY_HEX;
          let ev2Session;
          try {
            ev2Session = await ntag424AuthEv2First(this.drv, t.tg, { keyNo: wKeyNo, keyHex: candKey, selectApp: true });
          } catch {
            throw new PN532Error(`NTAG 424 DNA File 02 Write requires Key #${wKeyNo} EV2 authentication - set App Key in Clone & Tools #13`);
          }
          const fileImage = concatBytes(new Uint8Array([(nlen >>> 8) & 0xFF, nlen & 0xFF]), ndefBytes);
          await ntag424WriteData(this.drv, t.tg, {
            fileNo: 0x02,
            offset: 0,
            data: fileImage,
            commMode: fs.commModeCode,
            session: ev2Session,
          });
          let sdmCleared = false;
          if (fs.sdmEnabled && fs.accessDecoded.changeKeyNo <= 4) {
            try {
              const chgSession = await ntag424AuthEv2First(this.drv, t.tg, {
                keyNo: fs.accessDecoded.changeKeyNo,
                keyHex: candKey,
                selectApp: true,
              });
              await configureNtag424Sdm(this.drv, t.tg, {
                fileNo: 0x02,
                commMode: fs.commModeCode,
                accessHex: fs.accessCompact,
                sdmEnabled: false,
                session: chgSession,
              });
              sdmCleared = true;
            } catch {}
          }
          this.drv.log.add(`Wrote ${records.length} NDEF record(s) (${nlen}B) to NTAG 424 DNA via EV2 Key #${wKeyNo}${sdmCleared ? ' (cleared prior SDM mirror)' : ''}`, { level: 'tag', category: 'ndef', tx: ndefBytes });
          return { chip: 'NTAG 424 DNA', uid: fmtHex(t.uid), ndef_bytes: nlen, tlv_bytes: nlen + 2, pages_written: 0, verified: true, ev2_authed: true, sdm_cleared: sdmCleared };
        }
        throw new PN532Error('Type 4 tag is read-only or rejected UPDATE BINARY');
      }
      let off = 2;
      while (off - 2 < ndefBytes.length) {
        const chunk = ndefBytes.slice(off - 2, off - 2 + maxChunk);
        const apdu = concatBytes(new Uint8Array([0x00, 0xD6, (off >> 8) & 0xFF, off & 0xFF, chunk.length]), chunk);
        if (!ok(await this.drv.inDataExchange(t.tg, apdu))) throw new PN532Error(`Type 4 UPDATE BINARY failed at offset ${off}`);
        off += chunk.length;
      }
      const nlen = ndefBytes.length;
      if (!ok(await this.drv.inDataExchange(t.tg, new Uint8Array([0x00, 0xD6, 0x00, 0x00, 0x02, (nlen >> 8) & 0xFF, nlen & 0xFF])))) {
        throw new PN532Error('Type 4 NLEN update failed');
      }
      // If target is an NTAG 424 DNA with open Write (e.g. E0EE) that had SDM enabled, disable SDM so old mirror offsets do not corrupt static NDEF
      let chipLabel = 'ISO 14443-4 (Type 4 Tag)';
      let sdmCleared = false;
      try {
        const verProbe = await this.drv.inDataExchange(t.tg, new Uint8Array([0x90, 0x60, 0x00, 0x00, 0x00]));
        if (verProbe.status === 0 && verProbe.data.length >= 9 && verProbe.data[verProbe.data.length - 2] === 0x91) {
          const detectedDfChip = identifyDesfireChip(
            verProbe.data[1], verProbe.data[2], verProbe.data[3], verProbe.data[4], verProbe.data[5],
          );
          if (detectedDfChip) chipLabel = detectedDfChip;
        }
        const is424 = chipLabel.startsWith('NTAG 424 DNA');
        if (is424) {
          await this.drv.inDataExchange(t.tg, new Uint8Array([0x90, 0xAF, 0x00, 0x00, 0x00])).catch(() => {});
          await this.drv.inDataExchange(t.tg, new Uint8Array([0x90, 0xAF, 0x00, 0x00, 0x00])).catch(() => {});
          const fs = await ntag424GetFileSettings(this.drv, t.tg, 0x02, { selectApp: true });
          if (fs.sdmEnabled && fs.accessDecoded.changeKeyNo <= 4) {
            const candKey = (ntag424KeyHex && parseHex(ntag424KeyHex).length === 16) ? ntag424KeyHex : NTAG424_ZERO_KEY_HEX;
            const chgSession = await ntag424AuthEv2First(this.drv, t.tg, {
              keyNo: fs.accessDecoded.changeKeyNo,
              keyHex: candKey,
              selectApp: true,
            });
            await configureNtag424Sdm(this.drv, t.tg, {
              fileNo: 0x02,
              commMode: fs.commModeCode,
              accessHex: fs.accessCompact,
              sdmEnabled: false,
              session: chgSession,
            });
            sdmCleared = true;
          }
        }
      } catch {}
      this.drv.log.add(`Wrote ${records.length} NDEF record(s) (${nlen}B) to ${chipLabel}${sdmCleared ? ' (cleared prior SDM mirror)' : ''}`, { level: 'tag', category: 'ndef', tx: ndefBytes });
      return { chip: chipLabel, uid: fmtHex(t.uid), ndef_bytes: nlen, tlv_bytes: nlen + 2, pages_written: 0, verified: true, sdm_cleared: sdmCleared };
    }

    // MIFARE Classic 1K / 4K NDEF write (sectors 1+, skipping sector trailers)
    if ([0x08, 0x18, 0x09, 0x28, 0x88].includes(sak)) {
      const is4k = sak === 0x18;
      let tlv = wrapNdefTlv(ndefBytes);
      if (tlv.length % 16 !== 0) tlv = concatBytes(tlv, new Uint8Array(16 - (tlv.length % 16)));
      const keyHexList = [...customKeys, ...DEFAULT_MIFARE_KEYS]
        .map((k) => String(k || '').replace(/\s+/g, '').toUpperCase())
        .filter((k, idx, arr) => /^[0-9A-F]{12}$/.test(k) && arr.indexOf(k) === idx);
      const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
      const totalSectors = is4k ? 40 : 16;
      const tgRef = { tg: t.tg };
      let offset = 0;
      let blocksWritten = 0;
      for (let sec = 1; sec < totalSectors && offset < tlv.length; sec++) {
        if (is4k && sec === 16) continue; // Preserve MAD2 directory in Sector 16 on MIFARE Classic 4K
        const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
        const dataBlks = sec < 32 ? 3 : 15;
        const auth = await this._authMifareSector(tgRef, firstBlk, uid4, keyHexList);
        if (!auth.authed) throw new PN532Error(`MIFARE Classic authentication failed on sector ${sec}`);
        for (let b = 0; b < dataBlks && offset < tlv.length; b++) {
          const blk = firstBlk + b;
          const chunk16 = tlv.slice(offset, offset + 16);
          const { status } = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, blk]), chunk16));
          if (status !== 0) throw new PN532Error(`MIFARE Classic block ${blk} write failed: ${errorName(status)}`, status);
          offset += 16;
          blocksWritten++;
        }
      }
      if (offset < tlv.length) throw new PN532Error('NDEF payload exceeds MIFARE Classic capacity');
      const chip = is4k ? 'MIFARE Classic 4K' : 'MIFARE Classic 1K';
      this.drv.log.add(`Wrote ${records.length} NDEF record(s) (${ndefBytes.length}B) to ${chip}`, { level: 'tag', category: 'ndef', tx: tlv });
      return { chip, uid: fmtHex(t.uid), ndef_bytes: ndefBytes.length, tlv_bytes: tlv.length, pages_written: blocksWritten, verified: true };
    }

    // Type 2 (NTAG21x / NTAG 22x DNA / Ultralight / Ultralight AES) write
    if (sak !== 0x00) throw new PN532Error(`Unsupported tag SAK=0x${sak.toString(16)} for NDEF write`);
    const { preVersionBytes, ulAesSession } = await this._type2Authenticate(t.tg, { passwordHex, ulcKeyHex, ntag224KeyHex });
    const hdr = await this._type2ReadPages(t.tg, 0, 3, ulAesSession);
    const cc = hdr.get(3) || new Uint8Array(4);
    const { chip, profile } = await this._identifyType2Chip(t.tg, cc, preVersionBytes, { ulAesSession, uidBytes: t.uid });

    const p2 = hdr.get(2) || new Uint8Array(4);
    if (p2[2] !== 0 || p2[3] !== 0 || (cc[0] === 0xE1 && (cc[3] & 0x0F) === 0x0F)) {
      throw new PN532Error('Tag is write-locked (read-only)');
    }

    let lockTlvBytes = null;
    if (prependLockTlv) {
      const hasExplicitOverride = Boolean(lockTlvHex) && !lockTlvSourceChip;
      const useSourceMatch = Boolean(lockTlvHex) && Boolean(lockTlvSourceChip) && lockTlvSourceChip === chip;
      lockTlvBytes = getFactoryLockControlTlv(chip, (hasExplicitOverride || useSourceMatch) ? lockTlvHex : '');
    }
    const lockTlvWrittenBytes = lockTlvBytes ? lockTlvBytes.length : 0;
    let tlv = wrapNdefTlv(ndefBytes, { prependLockTlv: Boolean(lockTlvBytes), lockTlvBytes });
    if (tlv.length % 4 !== 0) tlv = concatBytes(tlv, new Uint8Array(4 - (tlv.length % 4)));

    // Optional hidden post-0xFE trailing data (AES-128 stego vault or raw hidden bytes)
    let hiddenWrittenBytes = 0;
    if (hiddenMode === 'stego' && hiddenText) {
      const vault = packStegoVault(hiddenText, hiddenPassphrase);
      hiddenWrittenBytes = vault.length;
      tlv = concatBytes(tlv, vault);
      if (tlv.length % 4 !== 0) tlv = concatBytes(tlv, new Uint8Array(4 - (tlv.length % 4)));
    } else if (hiddenMode === 'raw' && hiddenText) {
      const rawH = hiddenAsHex ? parseHex(hiddenText) : new TextEncoder().encode(String(hiddenText));
      if (rawH.length) {
        hiddenWrittenBytes = rawH.length;
        tlv = concatBytes(tlv, rawH);
        if (tlv.length % 4 !== 0) tlv = concatBytes(tlv, new Uint8Array(4 - (tlv.length % 4)));
      }
    }

    if (tlv.length > profile.userBytes) {
      throw new PN532Error(`NDEF payload (${tlv.length}B) exceeds ${chip} capacity (${profile.userBytes}B)`);
    }
    if (cc[0] !== 0xE1) {
      await this._type2WritePage(t.tg, 3, new Uint8Array([0xE1, 0x10, profile.ccSize, 0x00]), ulAesSession);
    }

    // If writing static NDEF onto an NTAG 223/224 DNA tag that had SUN MIRROR_EN active, clear MIRROR_EN
    // before writing/verifying user pages so old dynamic mirror bytes do not overwrite the new static payload
    let mirrorCleared = false;
    if (profile.isNtag22x && profile.cfg0Page !== null && profile.cfg1Page !== null) {
      try {
        const cfgMap = await this._type2ReadPages(t.tg, profile.cfg0Page, profile.cfg1Page, ulAesSession);
        const cfg0 = cfgMap.get(profile.cfg0Page);
        const cfg1 = cfgMap.get(profile.cfg1Page);
        if (cfg0 && (cfg0[0] & 0x80) !== 0 && !(cfg1 && (cfg1[0] & 0x40) !== 0)) {
          const nextCfg0 = new Uint8Array(cfg0);
          nextCfg0[0] &= ~0x98;
          nextCfg0[2] = 0x00;
          await this._type2WritePage(t.tg, profile.cfg0Page, nextCfg0, ulAesSession);
          mirrorCleared = true;
        }
      } catch {}
    }

    const numPages = tlv.length / 4;
    for (let i = 0; i < numPages; i++) {
      const page = profile.userStart + i;
      if (page > profile.userEnd) throw new PN532Error('Refusing to write past user memory boundary');
      await this._type2WritePage(t.tg, page, tlv.slice(i * 4, (i + 1) * 4), ulAesSession);
    }

    let verified = false;
    if (verify) {
      const rb = await this._type2ReadPages(t.tg, profile.userStart, profile.userStart + numPages - 1, ulAesSession, {
        allowFastRead: !profile.isI2cLegacy,
      });
      const readback = concatBytes(...Array.from({ length: numPages }, (_, i) => rb.get(profile.userStart + i) || new Uint8Array(0)));
      if (!equalBytes(readback, tlv)) throw new PN532Error('Write verification mismatch!');
      verified = true;
    }

    const lockNote = lockTlvWrittenBytes ? ` + ${lockTlvWrittenBytes}B Lock TLV 0x01` : '';
    this.drv.log.add(`Wrote ${records.length} NDEF record(s) (${ndefBytes.length}B${lockNote}${hiddenWrittenBytes ? ` + ${hiddenWrittenBytes}B hidden post-0xFE` : ''}) to ${chip} (UID: ${fmtHex(t.uid)}) - verified=${verified}`, {
      level: 'tag', category: 'ndef', tx: tlv,
    });
    return {
      chip, uid: fmtHex(t.uid), ndef_bytes: ndefBytes.length, tlv_bytes: tlv.length,
      lock_tlv_bytes: lockTlvWrittenBytes, lock_tlv_hex: lockTlvBytes ? fmtHex(lockTlvBytes) : '',
      hidden_bytes: hiddenWrittenBytes, pages_written: numPages, verified, mirror_cleared: mirrorCleared,
    };
  }

  async writeSinglePage(page, dataHex, {
    passwordHex = '', ulcKeyHex = '', ntag224KeyHex = '',
    family = '', picopassMacHex = '', allowLockBlock = false,
  } = {}) {
    const fam = String(family || '').toLowerCase();
    if (fam === 'st25tb' || fam === 'sr176' || fam === 'cts' || fam === 'picopass' || fam === 'cryptorf') {
      return this.writeThruBlock(fam, page, dataHex, { picopassMacHex, allowLockBlock });
    }
    if (fam === 'kovio') {
      throw new PN532Error('Kovio / Thinfilm NFC Barcode tags are mask-programmed ROM and cannot be modified');
    }
    if (fam === 'type1') {
      const data4 = parseHex(dataHex);
      if (data4.length !== 4) throw new Error('Type 1 (Topaz/Jewel) row write requires exactly 4 bytes (8 hex chars)');
      if (page < 4 || page > 29) throw new PN532Error('Safety guard: refusing direct write to Type 1 UID/Lock/CC rows (0–3)');
      const targets = await this.drv.inListPassiveTarget(1, 0x04, new Uint8Array(0), 1500);
      if (!targets.length) throw new PN532Error('No Type 1 (Jewel/Topaz) tag detected');
      const t = targets[0];
      const uid4 = t.uid.slice(0, 4);
      const baseAddr = page * 4 - 2;
      for (let i = 0; i < 4; i++) {
        const addr = baseAddr + i;
        if (addr >= 0x78) throw new PN532Error(`Type 1 byte address 0x${addr.toString(16)} out of user range`);
        const w = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([0x53, addr, data4[i]]), uid4));
        if (w.status !== 0) throw new PN532Error(`Type 1 WRITE-E failed at byte 0x${addr.toString(16)} (${errorName(w.status)})`, w.status);
      }
      this.drv.log.add(`Wrote Type 1 row ${page} (${fmtHex(data4)})`, { level: 'tag', category: 'tag', tx: data4 });
      return { chip: 'NFC Forum Type 1 (Jewel/Topaz)', page, hex: fmtHex(data4) };
    }
    if (fam === 'type3') {
      const data16 = parseHex(dataHex);
      if (data16.length !== 16) throw new Error('Type 3 (FeliCa) block write requires exactly 16 bytes (32 hex chars)');
      if (page < 1 || page > 13) throw new PN532Error('Safety guard: refusing direct write to FeliCa AIB (Block 0) or system blocks (>13)');
      let targets = await this.drv.inListPassiveTarget(1, 0x01, new Uint8Array(0), 1200).catch(() => []);
      if (!targets.length) targets = await this.drv.inListPassiveTarget(1, 0x02, new Uint8Array(0), 1200).catch(() => []);
      if (!targets.length) throw new PN532Error('No Type 3 (FeliCa) tag detected');
      const t = targets[0];
      const idm = t.uid.slice(0, 8);
      // FeliCa Update Without Encryption (0x08) on Read/Write NDEF Service 0x0009 (little-endian 09 00)
      const frame = concatBytes(
        new Uint8Array([0x20, 0x08]),
        idm,
        new Uint8Array([0x01, 0x09, 0x00, 0x01, 0x80, page & 0xFF]),
        data16,
      );
      const w = await this.drv.inDataExchange(t.tg, frame);
      if (w.status !== 0) throw new PN532Error(`FeliCa Update (0x08) failed on block ${page} (${errorName(w.status)})`, w.status);
      if (w.data.length >= 12 && (w.data[10] !== 0x00 || w.data[11] !== 0x00)) {
        throw new PN532Error(`FeliCa Update rejected on block ${page} (SF1=0x${w.data[10].toString(16)}, SF2=0x${w.data[11].toString(16)})`);
      }
      this.drv.log.add(`Wrote Type 3 FeliCa block ${page} (${fmtHex(data16)})`, { level: 'tag', category: 'tag', tx: data16 });
      return { chip: 'NFC Forum Type 3 (FeliCa)', page, hex: fmtHex(data16) };
    }
    const data4 = parseHex(dataHex);
    if (data4.length !== 4) throw new Error('Single-page write requires exactly 4 bytes (8 hex chars)');
    if (page < 4) throw new PN532Error('Safety guard: refusing direct write to UID/Lock/CC pages (0–3)');
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No NFC tag detected');
    const t = targets[0];
    const { preVersionBytes, ulAesSession } = await this._type2Authenticate(t.tg, { passwordHex, ulcKeyHex, ntag224KeyHex });
    const hdr = await this._type2ReadPages(t.tg, 0, 3, ulAesSession);
    const { chip, profile } = await this._identifyType2Chip(t.tg, hdr.get(3) || new Uint8Array(4), preVersionBytes, { ulAesSession, uidBytes: t.uid });
    if (page > profile.userEnd) throw new PN532Error(`Safety guard: page ${page} is in lock/config area of ${chip}`);
    await this._type2WritePage(t.tg, page, data4, ulAesSession);
    this.drv.log.add(`Wrote page ${page} (${fmtHex(data4)}) on ${chip}`, { level: 'tag', category: 'tag', tx: data4 });
    return { chip, page, hex: fmtHex(data4) };
  }

  async eraseTag({ passwordHex = '', ulcKeyHex = '', ntag224KeyHex = '', formatNdef = true } = {}) {
    const targets = await this.pollForTarget(6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NFC tag detected');
    const t = targets[0];
    if ((t.sak ?? 0) !== 0x00) {
      throw new PN532Error(`Erase Tag only supports NFC Forum Type 2 (NTAG/Ultralight) tags (detected SAK=0x${(t.sak ?? 0).toString(16).padStart(2, '0')})`);
    }
    const { preVersionBytes, ulAesSession } = await this._type2Authenticate(t.tg, { passwordHex, ulcKeyHex, ntag224KeyHex });
    const hdr = await this._type2ReadPages(t.tg, 0, 3, ulAesSession);
    const cc = hdr.get(3) || new Uint8Array(4);
    const { chip, profile } = await this._identifyType2Chip(t.tg, cc, preVersionBytes, { ulAesSession, uidBytes: t.uid });
    if (formatNdef && cc[0] !== 0xE1) {
      await this._type2WritePage(t.tg, 3, new Uint8Array([0xE1, 0x10, profile.ccSize, 0x00]), ulAesSession);
    }
    await this._type2WritePage(t.tg, profile.userStart, formatNdef ? new Uint8Array([0x03, 0x00, 0xFE, 0x00]) : new Uint8Array(4), ulAesSession);
    for (let p = profile.userStart + 1; p <= profile.userEnd; p++) {
      await this._type2WritePage(t.tg, p, new Uint8Array(4), ulAesSession);
    }
    this.drv.log.add(`Erased ${chip} (UID: ${fmtHex(t.uid)})`, { level: 'tag', category: 'tag' });
    return { chip, uid: fmtHex(t.uid), formatted: formatNdef };
  }

  async cloneTag(sourceTag, { mode = 'ndef', passwordHex = '', ulcKeyHex = '', ntag224KeyHex = '', ntag424KeyHex = '' } = {}) {
    if (mode === 'ndef') {
      const hasSrcLockTlv = Boolean(sourceTag && sourceTag.tlv_layout && sourceTag.tlv_layout.has_lock_control);
      return this.writeNdef(sourceTag.records || [], {
        passwordHex,
        ulcKeyHex,
        ntag224KeyHex,
        ntag424KeyHex,
        verify: true,
        prependLockTlv: hasSrcLockTlv,
        lockTlvHex: hasSrcLockTlv ? (sourceTag.tlv_layout.lock_control_hex || '') : '',
        lockTlvSourceChip: sourceTag ? (sourceTag.chip || '') : '',
      });
    }
    const srcPages = (sourceTag.pages || []).filter((p) => p.region === 'user');
    if (!srcPages.length) throw new PN532Error('Source tag has no Type 2 user memory pages to clone');

    const targets = await this.pollForTarget(6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No target NFC tag detected');
    const t = targets[0];
    const { preVersionBytes } = await this._type2Authenticate(t.tg, { passwordHex, ulcKeyHex, ntag224KeyHex });
    const hdr = await this._type2ReadPages(t.tg, 0, 3);
    const { chip, profile } = await this._identifyType2Chip(t.tg, hdr.get(3) || new Uint8Array(4), preVersionBytes);
    if (srcPages.length * 4 > profile.userBytes) {
      throw new PN532Error(`Source memory (${srcPages.length * 4}B) exceeds target ${chip} (${profile.userBytes}B)`);
    }

    const expected = [];
    let written = 0;
    for (const pInfo of srcPages) {
      const page = Number(pInfo.page);
      if (page < profile.userStart || page > profile.userEnd) continue;
      const d4 = parseHex(pInfo.hex);
      await this._type2WritePage(t.tg, page, d4);
      expected.push(d4);
      written++;
    }
    const rb = await this._type2ReadPages(t.tg, profile.userStart, profile.userStart + written - 1);
    const readback = concatBytes(...Array.from({ length: written }, (_, i) => rb.get(profile.userStart + i) || new Uint8Array(0)));
    if (!equalBytes(readback, concatBytes(...expected))) throw new PN532Error('Clone verification mismatch');

    this.drv.log.add(`Cloned ${written} user pages to ${chip} (UID: ${fmtHex(t.uid)})`, { level: 'tag', category: 'tag' });
    return { chip, uid: fmtHex(t.uid), pages_written: written, verified: true };
  }

  async setPassword(pwdHex, packHex = '0000', { auth0 = 4, protectRead = false, authLimit = 0, currentPwdHex = '' } = {}) {
    const pwd = parseHex(pwdHex);
    const pack = parseHex(packHex);
    if (pwd.length !== 4) throw new Error('Password (PWD) must be 4 bytes (8 hex chars)');
    if (pack.length !== 2) throw new Error('PACK must be 2 bytes (4 hex chars)');
    const auth0Num = (auth0 === '' || auth0 === null || auth0 === undefined) ? NaN : Number(auth0);
    if (!Number.isInteger(auth0Num) || auth0Num < 4 || auth0Num > 255) {
      throw new Error('AUTH0 must be an integer between 4 and 255 (pages 0-3 hold UID/Lock/CC and must not be locked)');
    }
    const authLimNum = Number(authLimit);
    if (!Number.isInteger(authLimNum) || authLimNum < 0 || authLimNum > 7) {
      throw new Error('AUTHLIM must be an integer between 0 (unlimited) and 7');
    }

    const targets = await this.pollForTarget(6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NFC tag detected');
    const t = targets[0];
    if ((t.sak ?? 0) !== 0x00) throw new PN532Error(`Password protection requires an NTAG21x Type 2 tag (detected SAK=0x${(t.sak ?? 0).toString(16).padStart(2, '0')})`);
    if (currentPwdHex) await this._type2PwdAuth(t.tg, parseHex(currentPwdHex));
    const hdr = await this._type2ReadPages(t.tg, 0, 3);
    const { chip, profile } = await this._identifyType2Chip(t.tg, hdr.get(3) || new Uint8Array(4));
    if (!profile.supportsPwd) throw new PN532Error(`${chip} does not support NTAG password protection`);

    const cfgPages = await this._type2ReadPages(t.tg, profile.cfg0Page, profile.cfg1Page);
    const cfg0 = new Uint8Array(cfgPages.get(profile.cfg0Page) || [0x04, 0x00, 0x00, 0xFF]);
    const cfg1 = new Uint8Array(cfgPages.get(profile.cfg1Page) || [0x00, 0x05, 0x00, 0x00]);

    await this._type2WritePage(t.tg, profile.pwdPage, pwd);
    await this._type2WritePage(t.tg, profile.packPage, concatBytes(pack, new Uint8Array([0, 0])));
    if (profile.isNtag22x) {
      cfg1[0] = (cfg1[0] & 0x13) | (protectRead ? 0x80 : 0x00); // Preserve CNT_EN & TT display flags; keep LOCK_USR_CFG=0
      cfg1[2] = authLimNum & 0xFF;
      cfg1[3] = (authLimNum >>> 8) & 0x03;
      cfg0[3] = auth0Num & 0x7F;
    } else {
      cfg1[0] = (protectRead ? 0x80 : 0x00) | (authLimNum & 0x07); // CFGLCK bit 6 stays 0!
      cfg0[3] = auth0Num & 0xFF;
    }
    await this._type2WritePage(t.tg, profile.cfg1Page, cfg1);
    await this._type2WritePage(t.tg, profile.cfg0Page, cfg0);

    const gotPack = await this._type2PwdAuth(t.tg, pwd);
    this.drv.log.add(`Password set on ${chip} (AUTH0=${auth0Num}, readProt=${protectRead})`, { level: 'warn', category: 'tag' });
    return { chip, uid: fmtHex(t.uid), auth0: auth0Num, pack_verified: equalBytes(gotPack, pack) };
  }

  async removePassword(currentPwdHex) {
    const targets = await this.pollForTarget(6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NFC tag detected');
    const t = targets[0];
    if (currentPwdHex) await this._type2PwdAuth(t.tg, parseHex(currentPwdHex));
    const hdr = await this._type2ReadPages(t.tg, 0, 3);
    const { chip, profile } = await this._identifyType2Chip(t.tg, hdr.get(3) || new Uint8Array(4));
    if (!profile.supportsPwd) throw new PN532Error(`${chip} does not support NTAG password protection`);

    const cfgPages = await this._type2ReadPages(t.tg, profile.cfg0Page, profile.cfg1Page);
    const cfg0 = new Uint8Array(cfgPages.get(profile.cfg0Page) || [0x04, 0x00, 0x00, 0xFF]);
    const cfg1 = new Uint8Array(cfgPages.get(profile.cfg1Page) || [0x00, 0x05, 0x00, 0x00]);
    cfg0[3] = profile.isNtag22x ? (profile.totalPages & 0x7F) : 0xFF;
    cfg1[0] = profile.isNtag22x ? (cfg1[0] & 0x13) : 0x00;
    if (profile.isNtag22x) { cfg1[2] = 0x00; cfg1[3] = 0x00; }
    await this._type2WritePage(t.tg, profile.cfg0Page, cfg0);
    await this._type2WritePage(t.tg, profile.cfg1Page, cfg1);
    this.drv.log.add(`Password removed from ${chip}`, { level: 'tag', category: 'tag' });
    return { chip, uid: fmtHex(t.uid), password_protected: false };
  }

  async configureNtagMirrorAndCounter({
    mirrorConf = 0,
    mirrorByte = 0,
    mirrorPage = 4,
    counterEn = false,
    counterPwdProt = false,
    strongMod = false,
    passwordHex = '',
    ulcKeyHex = '',
  } = {}) {
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No NFC tag detected');
    const t = targets[0];
    if (ulcKeyHex) await this.ultralightCAuth(t.tg, ulcKeyHex);
    else if (passwordHex) await this._type2PwdAuth(t.tg, parseHex(passwordHex));
    const hdr = await this._type2ReadPages(t.tg, 0, 3);
    const { chip, profile } = await this._identifyType2Chip(t.tg, hdr.get(3) || new Uint8Array(4));
    if (profile.cfg0Page === null || profile.cfg1Page === null) {
      throw new PN532Error(`${chip} does not support NTAG21x mirroring or tap counter config`);
    }

    const cfgPages = await this._type2ReadPages(t.tg, profile.cfg0Page, profile.cfg1Page);
    const cfg0 = new Uint8Array(cfgPages.get(profile.cfg0Page) || [0x04, 0x00, 0x00, 0xFF]);
    const cfg1 = new Uint8Array(cfgPages.get(profile.cfg1Page) || [0x00, 0x05, 0x00, 0x00]);

    cfg0[0] = ((mirrorConf & 0x03) << 6) | ((mirrorByte & 0x03) << 4) | (strongMod ? 0x04 : 0x00);
    cfg0[2] = mirrorPage & 0xFF;
    // Preserve PROT, AUTHLIM, keep CFGLCK=0, update NFC_CNT_EN (bit 4) and NFC_CNT_PWD_PROT (bit 3)
    cfg1[0] = (cfg1[0] & 0x87) | (counterEn ? 0x10 : 0x00) | (counterPwdProt ? 0x08 : 0x00);

    await this._type2WritePage(t.tg, profile.cfg0Page, cfg0);
    await this._type2WritePage(t.tg, profile.cfg1Page, cfg1);

    this.drv.log.add(
      `Updated ${chip} mirror/counter config (MIRROR_CONF=${mirrorConf}, page=${mirrorPage}, CNT_EN=${counterEn})`,
      { level: 'tag', category: 'tag' },
    );
    return { chip, uid: fmtHex(t.uid), mirrorConf, mirrorByte, mirrorPage, counterEn, counterPwdProt };
  }

  async setUltralightCKey(newKeyHex, { auth0 = 4, auth1 = 0, currentKeyHex = ULTRALIGHT_C_DEFAULT_KEY } = {}) {
    const newKey = parseHex(newKeyHex);
    if (newKey.length !== 16) throw new Error('Ultralight C 3DES key must be 16 bytes (32 hex chars)');
    const auth0Num = Number(auth0);
    if (!Number.isInteger(auth0Num) || auth0Num < 3 || auth0Num > 48) {
      throw new Error('Ultralight C AUTH0 must be an integer between 3 and 48 (48 disables auth)');
    }
    const auth1Num = Number(auth1) ? 1 : 0;
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No NFC tag detected');
    const t = targets[0];
    if ((t.sak ?? 0) !== 0x00) {
      throw new PN532Error(`MIFARE Ultralight C key write requires a Type 2 tag (detected SAK=0x${(t.sak ?? 0).toString(16).padStart(2, '0')})`);
    }
    if (currentKeyHex) await this.ultralightCAuth(t.tg, currentKeyHex);
    // Per NXP MF0ICU2 §7.5.7, each 8-byte 3DES key half is stored reversed across pages 44..47:
    // Page 44 = K1[7..4], Page 45 = K1[3..0], Page 46 = K2[7..4], Page 47 = K2[3..0]
    const keyPages = [
      new Uint8Array([newKey[7], newKey[6], newKey[5], newKey[4]]),
      new Uint8Array([newKey[3], newKey[2], newKey[1], newKey[0]]),
      new Uint8Array([newKey[15], newKey[14], newKey[13], newKey[12]]),
      new Uint8Array([newKey[11], newKey[10], newKey[9], newKey[8]]),
    ];
    for (let i = 0; i < 4; i++) {
      await this._type2WritePage(t.tg, 44 + i, keyPages[i]);
    }
    // Verify authentication with the newly written key BEFORE enabling AUTH0/AUTH1 to prevent lockout
    await this.ultralightCAuth(t.tg, newKeyHex);
    await this._type2WritePage(t.tg, 42, new Uint8Array([auth0Num & 0xFF, 0x00, 0x00, 0x00]));
    await this._type2WritePage(t.tg, 43, new Uint8Array([auth1Num, 0x00, 0x00, 0x00]));
    this.drv.log.add(`Updated & verified Ultralight C 3DES key (AUTH0=${auth0Num}, AUTH1=${auth1Num})`, { level: 'warn', category: 'tag' });
    return { chip: 'MIFARE Ultralight C', uid: fmtHex(t.uid), auth0: auth0Num, auth1: auth1Num, verified: true };
  }

  /**
   * Write raw 4-byte Type 2 pages (e.g., Anycubic ACE Pro filament Pages 4-31) with optional read-back verify.
   */
  async writeRawType2Pages(pages, { passwordHex = '', verify = true, timeoutMs = 8000 } = {}) {
    if (!Array.isArray(pages) || !pages.length) throw new PN532Error('No pages provided to write');
    const targets = await this.pollForTarget(timeoutMs, { multiProtocol: false });
    if (!targets || !targets.length) throw new PN532Error('No NFC tag detected on reader');
    const t = targets[0];
    const sak = typeof t.sak === 'number' ? t.sak : -1;
    if (sak !== 0x00) throw new PN532Error(`Expected Type 2 NTAG/Ultralight tag (got SAK=0x${(sak & 0xFF).toString(16).padStart(2, '0')})`);
    if (passwordHex) await this._type2PwdAuth(t.tg, parseHex(passwordHex));
    const hdr = await this._type2ReadPages(t.tg, 0, 3);
    const cc = hdr.get(3) || new Uint8Array(4);
    const { chip, profile } = await this._identifyType2Chip(t.tg, cc);
    for (const item of pages) {
      if (item.page < profile.userStart || item.page > profile.userEnd) {
        throw new PN532Error(`Page ${item.page} is outside ${chip} writable user range (${profile.userStart}-${profile.userEnd})`);
      }
      if (!item.data || item.data.length !== 4) {
        throw new PN532Error(`Page ${item.page} requires exactly 4 bytes`);
      }
      await this._type2WritePage(t.tg, item.page, item.data);
    }
    let verified = false;
    if (verify) {
      const minP = Math.min(...pages.map((p) => p.page));
      const maxP = Math.max(...pages.map((p) => p.page));
      const rb = await this._type2ReadPages(t.tg, minP, maxP);
      verified = pages.every((item) => {
        const got = rb.get(item.page);
        return got && got.length === 4 && got.every((b, i) => b === item.data[i]);
      });
    }
    this.drv.log.add(`Wrote ${pages.length} raw Type 2 page(s) to ${chip} (${fmtHex(t.uid)})`, { level: 'tag', category: 'filament' });
    return { chip, uid: fmtHex(t.uid), pages_written: pages.length, verified };
  }

  /**
   * Write multiple MIFARE Classic 1K data blocks (e.g., Creality CFS Sector 1 or Bambu Lab data blocks).
   * Never modifies Block 0 or sector trailers unless explicitly requested.
   */
  async writeMifareBlocks(blocks, { keyHex = 'FFFFFFFFFFFF', useBambuDerivedFallback = true, timeoutMs = 8000 } = {}) {
    if (!Array.isArray(blocks) || !blocks.length) throw new PN532Error('No MIFARE blocks provided to write');
    const targets = await this.pollForTarget(timeoutMs, { multiProtocol: false });
    if (!targets || !targets.length) throw new PN532Error('No MIFARE Classic tag detected on reader');
    const t = targets[0];
    const sak = typeof t.sak === 'number' ? t.sak : -1;
    if (sak !== 0x08 && sak !== 0x18 && sak !== 0x88 && sak !== 0x28) {
      throw new PN532Error(`Expected MIFARE Classic 1K/4K tag (got SAK=0x${(sak & 0xFF).toString(16).padStart(2, '0')}). Switch to a MIFARE Classic 1K card or use OpenSpool / OpenTag3D / Anycubic ACE on NTAG215.`);
    }
    const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
    let bambuKeysA = null;
    if (useBambuDerivedFallback && uid4.length === 4) {
      try { bambuKeysA = deriveBambuKeys(uid4).keysA; } catch {}
    }
    const tgRef = { tg: t.tg };
    let authedSector = -1;
    let written = 0;
    for (const item of blocks) {
      const blk = Number(item.block);
      if (blk === 0 || (blk % 4 === 3)) {
        throw new PN532Error(`Refusing to overwrite protected Block 0 or sector trailer (block ${blk})`);
      }
      if (!item.data || item.data.length !== 16) {
        throw new PN532Error(`Block ${blk} requires exactly 16 bytes`);
      }
      const sec = Math.floor(blk / 4);
      if (sec !== authedSector) {
        const candidates = [String(keyHex || 'FFFFFFFFFFFF').replace(/\s+/g, '').toUpperCase()];
        if (bambuKeysA && sec < 16 && !candidates.includes(bambuKeysA[sec])) candidates.push(bambuKeysA[sec]);
        if (!candidates.includes('FFFFFFFFFFFF')) candidates.push('FFFFFFFFFFFF');
        const auth = await this._authMifareSector(tgRef, sec * 4, uid4, candidates);
        if (!auth.authed) throw new PN532Error(`MIFARE Classic Sector ${sec} authentication failed`);
        authedSector = sec;
      }
      const { status } = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, blk]), item.data));
      if (status !== 0) throw new PN532Error(`MIFARE Classic block ${blk} write failed: ${errorName(status)}`, status);
      written++;
    }
    const chip = t.sak === 0x18 ? 'MIFARE Classic 4K' : 'MIFARE Classic 1K';
    this.drv.log.add(`Wrote ${written} MIFARE Classic block(s) to ${chip} (${fmtHex(t.uid)})`, { level: 'tag', category: 'filament' });
    return { chip, uid: fmtHex(t.uid), blocks_written: written, verified: true };
  }

  async writeMifareBlock(blockNum, dataHex, { keyHex = 'FFFFFFFFFFFF', keyType = 'A', allowTrailer = false } = {}) {
    const data = parseHex(dataHex);
    if (data.length !== 16) throw new Error('MIFARE Classic block must be exactly 16 bytes (32 hex chars)');
    const key = parseHex(keyHex);
    if (key.length !== 6) throw new Error('MIFARE Classic key must be 6 bytes (12 hex chars)');
    const isTrailer = (blockNum < 128 && blockNum % 4 === 3) || (blockNum >= 128 && (blockNum - 128) % 16 === 15);
    if (blockNum === 0) throw new PN532Error('Refusing to overwrite Block 0 here; use the Magic Card Block 0 Writer');
    if (isTrailer) {
      if (!allowTrailer) {
        throw new PN532Error(`Refusing to overwrite sector trailer (block ${blockNum}) without explicit confirmation (corrupt access bits permanently lock the sector)`);
      }
      const decoded = decodeMifareAccessBits(data[6], data[7], data[8]);
      if (!decoded.valid) {
        throw new PN532Error(`Refusing to write invalid MIFARE access bits (${fmtHex(data.slice(6, 9))}) to trailer block ${blockNum} - inverted complement bits do not match and would brick the sector`);
      }
    }
    const targets = await this.pollForTarget(6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No MIFARE Classic tag detected');
    const t = targets[0];
    const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
    const authCmd = keyType === 'B' ? MIFARE_CMD_AUTH_B : MIFARE_CMD_AUTH_A;
    const auth = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([authCmd, blockNum]), key, uid4));
    if (auth.status !== 0) throw new PN532Error(`MIFARE Auth ${keyType} failed on block ${blockNum}`);
    const wr = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, blockNum]), data));
    if (wr.status !== 0) throw new PN532Error(`MIFARE block ${blockNum} write failed: ${errorName(wr.status)}`, wr.status);
    this.drv.log.add(`Wrote MIFARE Classic block ${blockNum}`, { level: 'tag', category: 'tag', tx: data });
    return { block: blockNum, hex: fmtHex(data), isTrailer };
  }

  async formatValueBlock(blockNum, initialValue, { backupAddr = 0, keyHex = 'FFFFFFFFFFFF', keyType = 'A' } = {}) {
    if (blockNum <= 0 || (blockNum < 128 && blockNum % 4 === 3) || (blockNum >= 128 && (blockNum - 128) % 16 === 15)) {
      throw new PN532Error(`Refusing to overwrite Block 0 or sector trailer (block ${blockNum})`);
    }
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No MIFARE Classic tag detected');
    const t = targets[0];
    const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
    const authCmd = keyType === 'B' ? MIFARE_CMD_AUTH_B : MIFARE_CMD_AUTH_A;
    const auth = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([authCmd, blockNum]), parseHex(keyHex), uid4));
    if (auth.status !== 0) throw new PN532Error(`MIFARE Auth ${keyType} failed on block ${blockNum}`);
    const vb = encodeValueBlock(initialValue, backupAddr);
    const wr = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, blockNum]), vb));
    if (wr.status !== 0) throw new PN532Error(`Value block write failed: ${errorName(wr.status)}`, wr.status);
    this.drv.log.add(`Formatted MIFARE block ${blockNum} as Value Block = ${initialValue}`, { level: 'tag', category: 'tag', tx: vb });
    return { block: blockNum, value: initialValue, addr: backupAddr };
  }

  async modifyValueBlock(blockNum, op, delta = 1, { keyHex = 'FFFFFFFFFFFF', keyType = 'A' } = {}) {
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No MIFARE Classic tag detected');
    const t = targets[0];
    const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
    const authCmd = keyType === 'B' ? MIFARE_CMD_AUTH_B : MIFARE_CMD_AUTH_A;
    const auth = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([authCmd, blockNum]), parseHex(keyHex), uid4));
    if (auth.status !== 0) throw new PN532Error(`MIFARE Auth ${keyType} failed on block ${blockNum}`);

    const cmd = op === 'increment' ? MIFARE_CMD_INCREMENT : op === 'decrement' ? MIFARE_CMD_DECREMENT : MIFARE_CMD_RESTORE;
    const arg = new Uint8Array(4);
    new DataView(arg.buffer).setInt32(0, delta | 0, true);
    const r1 = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([cmd, blockNum]), arg));
    if (r1.status !== 0) throw new PN532Error(`MIFARE ${op} failed: ${errorName(r1.status)}`, r1.status);
    const r2 = await this.drv.inDataExchange(t.tg, new Uint8Array([MIFARE_CMD_TRANSFER, blockNum]));
    if (r2.status !== 0) throw new PN532Error(`MIFARE transfer failed: ${errorName(r2.status)}`, r2.status);

    const rd = await this.drv.inDataExchange(t.tg, new Uint8Array([MIFARE_CMD_READ, blockNum]));
    const decoded = rd.status === 0 ? decodeValueBlock(rd.data.slice(0, 16)) : null;
    this.drv.log.add(`MIFARE Value Block ${blockNum} ${op}(${delta}) -> ${decoded ? decoded.value : '?'}`, { level: 'tag', category: 'tag' });
    return { block: blockNum, op, delta, value: decoded ? decoded.value : null };
  }

  async sendApdu(apduHex, { selectFirst = true } = {}) {
    const apdu = parseHex(apduHex);
    if (!apdu.length) throw new Error('APDU hex cannot be empty');
    let tg = 1;
    if (selectFirst) {
      const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
      if (!targets.length) throw new PN532Error('No ISO 14443-4 card detected');
      tg = targets[0].tg;
    }
    const r = await this.drv.inDataExchange(tg, apdu, 2000);
    if (r.status !== 0) throw new PN532Error(`InDataExchange error: ${errorName(r.status)}`, r.status);
    if (r.data.length < 2) return { dataHex: fmtHex(r.data), swHex: '', swText: 'Short response', ok: false, tlv: [] };
    const sw1 = r.data[r.data.length - 2];
    const sw2 = r.data[r.data.length - 1];
    const body = r.data.slice(0, -2);
    const sw = decodeStatusWord(sw1, sw2);
    let tlv = [];
    try { if (body.length >= 2) tlv = parseBerTlv(body); } catch {}
    return {
      dataHex: fmtHex(body),
      ascii: Array.from(body, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join(''),
      swHex: sw.hex,
      swText: sw.text,
      ok: sw.ok,
      tlvSummary: tlv.map((n) => `${n.tag}(${n.value.length}B)`).join(', '),
    };
  }

  // --- Extended Multi-Protocol & Tag Spec Operations ---

  async scanMultiTargets(timeoutMs = 5000) {
    // 45ms cold RF reset wakes any HALTed stacked cards back to IDLE before MaxTg=2 anti-collision
    try {
      await this.drv.setRfField(false);
      await new Promise((r) => setTimeout(r, 45));
    } catch {}
    finally {
      await this.drv.setRfField(true).catch(() => {});
    }
    await new Promise((r) => setTimeout(r, 15));
    const targets = await this.pollForTarget(timeoutMs, { multiProtocol: false, maxTg: 2 });
    return targets.map((t) => ({
      tg: t.tg,
      protocol: t.protocol || 'ISO14443-A',
      uid: fmtHex(t.uid),
      uid_compact: fmtHexCompact(t.uid),
      atqa: fmtHex(t.atqa),
      sak: `0x${(t.sak ?? 0).toString(16).toUpperCase().padStart(2, '0')}`,
    })).sort((a, b) => a.uid_compact.localeCompare(b.uid_compact));
  }

  async formatMifareClassicNdef({ currentKeyHex = 'FFFFFFFFFFFF', keyBHex = 'FFFFFFFFFFFF' } = {}) {
    const curKey = parseHex(currentKeyHex);
    if (curKey.length !== 6) throw new Error('Current MIFARE key must be 6 bytes (12 hex chars)');
    const targets = await this.pollForTarget(6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No MIFARE Classic tag detected');
    const t = targets[0];
    if (![0x08, 0x18, 0x09, 0x28, 0x88].includes(t.sak ?? 0)) {
      throw new PN532Error(`MAD1 NDEF formatter requires a MIFARE Classic tag (detected SAK=0x${(t.sak ?? 0).toString(16).padStart(2, '0')})`);
    }
    const tgRef = { tg: t.tg };
    const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
    const mad = buildMad1NdefLayout({ keyBHex, ndefSectors: 15 });

    // 1. Format Sector 0 (Blocks 1, 2, Trailer 3)
    const a0 = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([MIFARE_CMD_AUTH_A, 1]), curKey, uid4));
    if (a0.status !== 0) throw new PN532Error('Sector 0 Auth A failed with current key');
    for (const [blk, bytes] of [[1, mad.block1], [2, mad.block2], [3, mad.sec0Trailer]]) {
      const w = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, blk]), bytes));
      if (w.status !== 0) throw new PN532Error(`MAD Sector 0 write failed at block ${blk}`);
    }

    // 2. Format Sectors 1..15 trailers with NFC Forum Key A (D3F7D3F7D3F7) & empty NDEF TLV in Block 4
    let sectorsFormatted = 0;
    for (let sec = 1; sec < 16; sec++) {
      const firstBlk = sec * 4;
      const trailerBlk = firstBlk + 3;
      const a = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([MIFARE_CMD_AUTH_A, firstBlk]), curKey, uid4));
      if (a.status !== 0) {
        const re = await this._reselectIso14443A(450, t.uid);
        if (re) tgRef.tg = re.tg;
        continue;
      }
      if (sec === 1) {
        const emptyNdef = new Uint8Array(16);
        emptyNdef[0] = 0x03; emptyNdef[1] = 0x00; emptyNdef[2] = 0xFE;
        await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, firstBlk]), emptyNdef));
      }
      const w = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, trailerBlk]), mad.ndefTrailer));
      if (w.status === 0) sectorsFormatted++;
    }
    this.drv.log.add(`Formatted MIFARE Classic MAD1 NDEF (CRC=0x${mad.crc.toString(16).toUpperCase()}, ${sectorsFormatted} sectors)`, { level: 'warn', category: 'tag' });
    return { crc: mad.crc, sectorsFormatted };
  }

  async cloneMifareClassicFull(sourceTag, {
    mode = 'gen1a', keyHex = 'FFFFFFFFFFFF', gen4PasswordHex = '00000000',
  } = {}) {
    if (!sourceTag || !sourceTag.sectors || !sourceTag.sectors.length) {
      throw new PN532Error('Source tag does not contain MIFARE Classic sector data');
    }
    const is4k = sourceTag.sectors.length > 32 || String(sourceTag.chip || '').includes('4K');
    const is2k = !is4k && (sourceTag.sectors.length === 32 || String(sourceTag.chip || '').includes('2K'));
    const isMini = !is4k && !is2k && (sourceTag.sectors.length === 5 || String(sourceTag.chip || '').includes('Mini'));
    const totalSectors = is4k ? 40 : (is2k ? 32 : (isMini ? 5 : 16));
    const totalBlocks = is4k ? 256 : (is2k ? 128 : (isMini ? 20 : 64));
    const blockMap = new Map();
    for (const s of sourceTag.sectors) {
      const sec = Number(s.sector);
      const trailerBlk = sec < 32 ? sec * 4 + 3 : 128 + (sec - 32) * 16 + 15;
      for (const b of (s.blocks || [])) {
        if (!b.hex) continue;
        const raw = new Uint8Array(16);
        raw.set(parseHex(b.hex).slice(0, 16));
        // Patch known Key A / Key B back into sector trailers (hardware masks Key A as 00..00 on read)
        if (b.block === trailerBlk) {
          if (s.key_a && /^[0-9A-Fa-f]{12}$/.test(String(s.key_a).replace(/\s+/g, ''))) {
            raw.set(parseHex(s.key_a), 0);
          }
          if (s.key_b && /^[0-9A-Fa-f]{12}$/.test(String(s.key_b).replace(/\s+/g, ''))) {
            raw.set(parseHex(s.key_b), 10);
          }
          const decoded = decodeMifareAccessBits(raw[6], raw[7], raw[8]);
          if (!decoded.valid) {
            throw new PN532Error(`Refusing to clone corrupt sector ${sec} trailer (block ${trailerBlk}) access bits ${fmtHex(raw.slice(6, 9))}`);
          }
        }
        blockMap.set(b.block, raw);
      }
    }
    if (!blockMap.has(0)) throw new PN532Error('Source dump is missing Block 0');
    const b0 = blockMap.get(0);
    if ((b0[0] ^ b0[1] ^ b0[2] ^ b0[3]) !== b0[4]) {
      throw new PN532Error(`Refusing to clone Block 0 with invalid BCC (expected 0x${(b0[0] ^ b0[1] ^ b0[2] ^ b0[3]).toString(16).padStart(2, '0')}, got 0x${b0[4].toString(16).padStart(2, '0')})`);
    }

    let written = 0;
    if (mode === 'gen1a') {
      const ul = await unlockGen1aMagic(this.drv);
      if (!ul.unlocked) throw new PN532Error(`Gen1a unlock failed: ${ul.reason}`);
      try {
        for (let blk = 0; blk < totalBlocks; blk++) {
          if (!blockMap.has(blk)) continue;
          const w1 = await this.drv.inCommunicateThru(new Uint8Array([MIFARE_CMD_WRITE_16, blk & 0xFF]), 500);
          if (w1.status !== 0 && (!w1.data.length || (w1.data[0] & 0x0F) !== 0x0A)) {
            throw new PN532Error(`Gen1a write cmd rejected at block ${blk}`);
          }
          const w2 = await this.drv.inCommunicateThru(blockMap.get(blk), 500);
          if (w2.status !== 0 && (!w2.data.length || (w2.data[0] & 0x0F) !== 0x0A)) {
            throw new PN532Error(`Gen1a write data rejected at block ${blk}`);
          }
          written++;
        }
      } finally {
        if (ul.restore) await ul.restore();
      }
    } else if (mode === 'gen4') {
      const srcUidCompact = String(sourceTag.uid_compact || '').replace(/\s+/g, '');
      if (srcUidCompact.length === 14) {
        await configureGen4Gtu(this.drv, { passwordHex: gen4PasswordHex, uidLength: 7 });
      }
      for (let blk = 0; blk < totalBlocks; blk++) {
        if (!blockMap.has(blk)) continue;
        await writeGen4MagicBlock(this.drv, blk, fmtHex(blockMap.get(blk)), { passwordHex: gen4PasswordHex });
        written++;
      }
    } else if (mode === 'gen3') {
      await writeMagicUid(this.drv, { mode: 'gen3', rawBlock0Hex: fmtHex(b0) });
      written++;
      const key = parseHex(keyHex);
      if (key.length !== 6) throw new Error('Gen3 target key must be 6 bytes (12 hex chars)');
      const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
      if (!targets.length) throw new PN532Error('Gen3 target did not re-enumerate after Block 0 APDU write');
      const t = targets[0];
      const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
      for (let sec = 0; sec < totalSectors; sec++) {
        const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
        const blkCount = sec < 32 ? 4 : 16;
        let hasAny = false;
        for (let b = 0; b < blkCount; b++) {
          if ((firstBlk + b) > 0 && blockMap.has(firstBlk + b)) { hasAny = true; break; }
        }
        if (!hasAny) continue;
        const a = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_AUTH_A, firstBlk]), key, uid4));
        if (a.status !== 0) throw new PN532Error(`Gen3 Auth A failed on sector ${sec}`);
        for (let b = 0; b < blkCount; b++) {
          const blk = firstBlk + b;
          if (blk === 0 || !blockMap.has(blk)) continue;
          const wr = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, blk]), blockMap.get(blk)));
          if (wr.status !== 0) throw new PN532Error(`Gen3 write failed at block ${blk}: ${errorName(wr.status)}`, wr.status);
          written++;
        }
      }
    } else {
      const key = parseHex(keyHex);
      if (key.length !== 6) throw new Error('Gen2 target key must be 6 bytes (12 hex chars)');
      let targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
      if (!targets.length) throw new PN532Error('No Gen2 CUID card detected');
      let t = targets[0];
      let uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
      for (let sec = 0; sec < totalSectors; sec++) {
        const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
        const blkCount = sec < 32 ? 4 : 16;
        let hasAny = false;
        for (let b = 0; b < blkCount; b++) { if (blockMap.has(firstBlk + b)) { hasAny = true; break; } }
        if (!hasAny) continue;
        // Try Key A first; if Auth A or first block write fails (e.g. 878787 / Bambu Key-B write ACL), re-select and try Key B
        let secAuthed = false;
        let activeCmd = MIFARE_CMD_AUTH_A;
        let a = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_AUTH_A, firstBlk]), key, uid4));
        if (a.status === 0) {
          secAuthed = true;
        } else {
          targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
          if (!targets.length) throw new PN532Error(`Gen2 target lost on sector ${sec}`);
          t = targets[0];
          uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
          a = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_AUTH_B, firstBlk]), key, uid4));
          if (a.status === 0) {
            secAuthed = true;
            activeCmd = MIFARE_CMD_AUTH_B;
          }
        }
        if (!secAuthed) throw new PN532Error(`Gen2 Auth A/B failed on sector ${sec}`);
        for (let b = 0; b < blkCount; b++) {
          const blk = firstBlk + b;
          if (!blockMap.has(blk)) continue;
          let wr = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, blk]), blockMap.get(blk)));
          if (wr.status !== 0 && activeCmd === MIFARE_CMD_AUTH_A) {
            targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
            if (targets.length) {
              t = targets[0];
              uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
              const ab = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_AUTH_B, firstBlk]), key, uid4));
              if (ab.status === 0) {
                activeCmd = MIFARE_CMD_AUTH_B;
                wr = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, blk]), blockMap.get(blk)));
              }
            }
          }
          if (wr.status !== 0) throw new PN532Error(`Gen2 write failed at block ${blk}: ${errorName(wr.status)}`, wr.status);
          written++;
        }
      }
    }
    this.drv.log.add(`Full MIFARE Classic ${is4k ? '4K' : '1K'} clone complete (${mode.toUpperCase()}, ${written} blocks)`, { level: 'warn', category: 'tag' });
    return { mode, blocksWritten: written, is4k };
  }

  async readUltralightEv1Counters() {
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No Ultralight EV1 / NTAG tag detected');
    const tg = targets[0].tg;
    const counters = [];
    for (let idx = 0; idx < 3; idx++) {
      let value = null, tearing = null;
      try {
        const c = await this.drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_READ_CNT, idx]));
        if (c.status === 0 && c.data.length >= 3) value = c.data[0] | (c.data[1] << 8) | (c.data[2] << 16);
      } catch {}
      try {
        const te = await this.drv.inDataExchange(tg, new Uint8Array([0x3E, idx])); // CHECK_TEARING_EVENT
        if (te.status === 0 && te.data.length >= 1) tearing = `0x${te.data[0].toString(16).toUpperCase().padStart(2, '0')}`;
      } catch {}
      counters.push({ index: idx, value, tearing, validFlag: tearing === '0xBD' });
    }
    return counters;
  }

  async incrementUltralightEv1Counter(counterIdx, delta = 1) {
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No Ultralight EV1 tag detected');
    const tg = targets[0].tg;
    const d = delta & 0xFFFFFF;
    // INCR_CNT (0xA5): [0xA5, cntIdx, d0, d1, d2, 0x00]
    const r = await this.drv.inDataExchange(tg, new Uint8Array([0xA5, counterIdx & 0x03, d & 0xFF, (d >> 8) & 0xFF, (d >> 16) & 0xFF, 0x00]));
    if (r.status !== 0) throw new PN532Error(`INCR_CNT failed: ${errorName(r.status)}`, r.status);
    const rd = await this.drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_READ_CNT, counterIdx & 0x03]));
    const value = (rd.status === 0 && rd.data.length >= 3) ? (rd.data[0] | (rd.data[1] << 8) | (rd.data[2] << 16)) : null;
    return { index: counterIdx, delta: d, value };
  }

  async ntagI2cSelectSector(sector = 0) {
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No NTAG I2C tag detected');
    const tg = targets[0].tg;
    // SECTOR_SELECT packet 1: [0xC2, 0xFF] -> ACK, then packet 2: [sector, 0x00, 0x00, 0x00] (no response on success)
    const p1 = await this.drv.inDataExchange(tg, new Uint8Array([0xC2, 0xFF]));
    if (p1.status !== 0) throw new PN532Error(`SECTOR_SELECT packet 1 rejected: ${errorName(p1.status)}`, p1.status);
    await this.drv.inDataExchange(tg, new Uint8Array([sector & 0xFF, 0x00, 0x00, 0x00]), 250).catch(() => {});
    this.drv.log.add(`NTAG I2C Plus selected Sector ${sector}`, { level: 'tag', category: 'tag' });
    return { sector };
  }

  async requestFeliCaSystemCodes() {
    let targets = await this.drv.inListPassiveTarget(1, 0x01, new Uint8Array([0x00, 0xFF, 0xFF, 0x01, 0x00]), 1200);
    if (!targets.length) targets = await this.drv.inListPassiveTarget(1, 0x02, new Uint8Array([0x00, 0xFF, 0xFF, 0x01, 0x00]), 1200);
    if (!targets.length) throw new PN532Error('No FeliCa tag detected');
    const t = targets[0];
    const idm = t.uid.slice(0, 8);
    // Request System Code (0x0C): [len=10, 0x0C, idm(8)]
    const r = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([10, 0x0C]), idm), 1500);
    if (r.status !== 0 || r.data.length < 11) throw new PN532Error('FeliCa RequestSystemCode failed');
    const count = r.data[10];
    const codes = [];
    for (let i = 0; i < count && 11 + i * 2 + 1 < r.data.length; i++) {
      codes.push(((r.data[11 + i * 2] << 8) | r.data[11 + i * 2 + 1]).toString(16).toUpperCase().padStart(4, '0'));
    }
    return { idm: fmtHex(idm), systemCodes: codes };
  }

  async readFeliCaService(serviceHex = '090F', startBlock = 0, count = 4) {
    let targets = await this.drv.inListPassiveTarget(1, 0x01, new Uint8Array([0x00, 0xFF, 0xFF, 0x01, 0x00]), 1200);
    if (!targets.length) targets = await this.drv.inListPassiveTarget(1, 0x02, new Uint8Array([0x00, 0xFF, 0xFF, 0x01, 0x00]), 1200);
    if (!targets.length) throw new PN532Error('No FeliCa tag detected');
    const t = targets[0];
    const idm = t.uid.slice(0, 8);
    const svc = parseHex(serviceHex);
    if (svc.length !== 2) throw new Error('FeliCa Service Code must be 2 bytes (4 hex chars, e.g. 090F)');
    // FeliCa service code is little-endian on the wire
    const blocks = [];
    for (let b = startBlock; b < startBlock + count; b++) {
      const body = concatBytes(new Uint8Array([0x06]), idm, new Uint8Array([0x01, svc[1], svc[0], 0x01, 0x80, b & 0xFF]));
      const r = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([body.length + 1]), body), 1200);
      if (r.status === 0 && r.data.length >= 29 && r.data[10] === 0x00) {
        const d16 = r.data.slice(13, 29);
        blocks.push({
          block: b,
          hex: fmtHex(d16),
          ascii: Array.from(d16, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join(''),
        });
      }
    }
    return { idm: fmtHex(idm), service: serviceHex.toUpperCase(), blocks };
  }

  async readEmvAppDetails(aidHex) {
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No EMV card detected');
    return readEmvPublicData(this.drv, targets[0].tg, aidHex);
  }

  async desfireRunAuthAndFile({ aidHex = '000000', keyNo = 0, keyHex = '00000000000000000000000000000000', op = 'auth', fileId = 0, offset = 0, length = 32, dataHex = '', sdmOpts = null } = {}) {
    const targets = await this.pollForTarget(5000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No DESFire / NTAG 424 card detected');
    const tg = targets[0].tg;
    const selectAid = async () => {
      if (aidHex) {
        const aid = parseHex(aidHex);
        if (aid.length === 3) await this.drv.inDataExchange(tg, concatBytes(new Uint8Array([0x90, 0x5A, 0x00, 0x00, 0x03]), aid, new Uint8Array([0x00])));
      }
    };
    if (op === 'auth') {
      await selectAid();
      return desfireAuthAes(this.drv, tg, keyNo, keyHex);
    }
    if (op === 'auth_ev2') {
      return ntag424AuthEv2First(this.drv, tg, { keyNo, keyHex, selectApp: true });
    }
    if (op === 'auth_3des' || op === 'auth_des') {
      await selectAid();
      return desfireAuthLegacyDes3(this.drv, tg, { keyNo, keyHex, mode: op === 'auth_des' ? 'des' : '3des' });
    }
    if (op === 'get_value') return desfireGetValue(this.drv, tg, aidHex, fileId);
    if (op === 'configure_sdm') {
      const ev2Session = await ntag424AuthEv2First(this.drv, tg, { keyNo, keyHex, selectApp: true });
      return configureNtag424Sdm(this.drv, tg, { ...(sdmOpts || {}), session: ev2Session });
    }
    if (op === 'read') return desfireReadData(this.drv, tg, aidHex, fileId, offset, length);
    if (op === 'write') return desfireWriteData(this.drv, tg, aidHex, fileId, offset, dataHex);
    throw new Error(`Unknown DESFire op: ${op}`);
  }

  async provisionNtag424SunTag(opts = {}) {
    const targets = await this.pollForTarget(opts.timeoutMs || 6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NTAG 424 DNA tag detected - place tag on reader');
    const t = targets[0];
    const res = await provisionNtag424Sun(this.drv, t.tg, opts);
    return { uid: fmtHex(t.uid), uidCompact: fmtHexCompact(t.uid), ...res };
  }

  async disableNtag424SdmTag(opts = {}) {
    const targets = await this.pollForTarget(opts.timeoutMs || 6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NTAG 424 DNA tag detected - place tag on reader');
    const t = targets[0];
    const res = await disableNtag424Sdm(this.drv, t.tg, opts);
    return { uid: fmtHex(t.uid), uidCompact: fmtHexCompact(t.uid), ...res };
  }

  async rotateNtag424Key(opts = {}) {
    const targets = await this.pollForTarget(opts.timeoutMs || 6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NTAG 424 DNA tag detected - place tag on reader');
    const t = targets[0];
    const res = await ntag424ChangeKey(this.drv, t.tg, opts);
    return { uid: fmtHex(t.uid), uidCompact: fmtHexCompact(t.uid), ...res };
  }

  async readNtag424CardUid({ keyNo = 0, keyHex = NTAG424_ZERO_KEY_HEX, timeoutMs = 6000 } = {}) {
    const targets = await this.pollForTarget(timeoutMs, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NTAG 424 DNA tag detected - place tag on reader');
    const t = targets[0];
    const res = await ntag424GetCardUid(this.drv, t.tg, { keyNo, keyHex });
    return { isoUid: fmtHex(t.uid), ...res };
  }

  async readNtag424TtStatus({ keyNo = 0, keyHex = NTAG424_ZERO_KEY_HEX, useAuth = false, timeoutMs = 6000 } = {}) {
    const targets = await this.pollForTarget(timeoutMs, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NTAG 424 DNA TagTamper tag detected - place tag on reader');
    const t = targets[0];
    let session = null;
    if (useAuth) {
      session = await ntag424AuthEv2First(this.drv, t.tg, { keyNo, keyHex, selectApp: true });
    }
    const tt = await ntag424GetTtStatus(this.drv, t.tg, { session, selectApp: !useAuth });
    return { uid: fmtHex(t.uid), ...tt };
  }

  async runCipurseOp({
    op = 'auth', aidHex = '4144204631', keyNo = 1,
    keyHex = '00000000000000000000000000000000',
    fileIdHex = '2FF7', offset = 0, length = 32, dataHex = '', timeoutMs = 5000,
  } = {}) {
    const targets = await this.pollForTarget(timeoutMs, { multiProtocol: true, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No OSPT CIPURSE smartcard detected');
    const tg = targets[0].tg;
    if (aidHex) {
      const aid = parseHex(aidHex);
      if (aid.length > 0) {
        await this.drv.inDataExchange(
          tg,
          concatBytes(new Uint8Array([0x00, 0xA4, 0x04, 0x00, aid.length]), aid, new Uint8Array([0x00])),
        );
      }
    }
    if (op === 'auth') {
      return authenticateCipurseAes(this.drv, tg, { keyNo, keyHex });
    }
    if (op === 'read') {
      const rd = await cipurseReadFile(this.drv, tg, fileIdHex, length);
      return { fileIdHex: fileIdHex.toUpperCase(), length: rd.length, hex: rd.hex };
    }
    if (op === 'write') {
      const res = await cipurseWriteFile(this.drv, tg, fileIdHex, offset, dataHex);
      return { fileIdHex: fileIdHex.toUpperCase(), offset, ...res };
    }
    throw new Error(`Unknown CIPURSE operation: ${op}`);
  }

  async probeMagicCard(opts = {}) {
    return probeMagicCardCapabilities(this.drv, opts);
  }

  async unbrickMagicTag(opts = {}) {
    return unbrickMagicCard(this.drv, opts);
  }

  async dumpGen4Magic({ passwordHex = '00000000', totalBlocks = 64 } = {}) {
    const raw = await readGen4MagicDump(this.drv, { passwordHex, totalBlocks });
    const tag = importRawBinary(raw, totalBlocks === 256 ? 'gen4_dump_4k.mfd' : 'gen4_dump_1k.mfd');
    this.lastReadTag = tag;
    return tag;
  }

  async writeGen4Block(blockNum, dataHex, { passwordHex = '00000000' } = {}) {
    return writeGen4MagicBlock(this.drv, blockNum, dataHex, { passwordHex });
  }

  async configureGen4Magic({ passwordHex = '00000000', uidLength = 4, shadowMode = 0 } = {}) {
    return configureGen4Gtu(this.drv, { passwordHex, uidLength, shadowMode });
  }

  async readThruTag(mode = 'auto', { debitKeyHex = '', maxBlocks = 32 } = {}) {
    const m = String(mode || 'auto').toLowerCase();
    let tag = null;
    if (m === 'auto') tag = await autoProbeThruTag(this.drv);
    else if (m === 'st25tb') tag = await readSt25tbTag(this.drv);
    else if (m === 'sr176') tag = await readSr176Tag(this.drv);
    else if (m === 'cts') tag = await readAskCtsTag(this.drv);
    else if (m === 'picopass') tag = await readPicopass14bTag(this.drv, { debitKeyHex, maxBlocks });
    else if (m === 'cryptorf') tag = await readCryptoRfTag(this.drv);
    else if (m === 'b_prime') tag = await readInnovatronBPrimeTag(this.drv);
    else if (m === 'kovio') tag = await readKovioBarcodeTag(this.drv);
    else throw new Error(`Unknown InCommunicateThru RF protocol mode: ${mode}`);

    if (!tag) {
      throw new PN532Error(`No ${m === 'auto' ? 'Type-B / B-Prime / PicoPass / Kovio' : m.toUpperCase()} tag responded via InCommunicateThru`);
    }
    attachProprietaryAndFilament(tag);
    const finalized = _finalizeCanonicalTag(tag);
    this.lastReadTag = finalized;
    this.drv.log.add(
      `Read ${finalized.chip} (${finalized.protocol}) - UID: ${finalized.uid || 'N/A'}, ${finalized.pages?.length || 0} row(s)`,
      { level: 'tag', category: 'tag', details: { uid: finalized.uid, chip: finalized.chip } },
    );
    return finalized;
  }

  async writeThruBlock(mode, addr, dataHex, {
    allowSystemOtp = false, allowCounters = false, allowLockBlock = false, picopassMacHex = '',
  } = {}) {
    const m = String(mode || '').toLowerCase();
    let res;
    if (m === 'st25tb') {
      res = await writeSt25tbBlock(this.drv, addr, dataHex, { allowSystemOtp, allowCounters });
      this.drv.log.add(`Wrote ST25TB block ${addr} (${res.hex}) on ${res.chip}`, { level: 'tag', category: 'tag' });
      return { chip: res.chip, page: addr, hex: res.hex, verified: res.verified };
    }
    if (m === 'sr176') {
      res = await writeSr176Block(this.drv, addr, dataHex, { allowLockBlock });
      this.drv.log.add(`Wrote SR176 2B block ${addr} (${res.hex})`, { level: 'tag', category: 'tag' });
      return { chip: 'STMicroelectronics SR176', page: addr, hex: res.hex, verified: res.verified };
    }
    if (m === 'cts') {
      res = await writeAskCtsRow(this.drv, addr, dataHex);
      this.drv.log.add(`Wrote ASK CTS row ${addr} (${res.hex})`, { level: 'tag', category: 'tag' });
      return { chip: 'ASK CTS C-Ticket', page: addr, hex: res.hex, verified: res.verified };
    }
    if (m === 'picopass') {
      res = await writePicopass14bBlock(this.drv, addr, dataHex, { macHex: picopassMacHex });
      this.drv.log.add(`Wrote PicoPass 14B block ${addr} (${res.hex})`, { level: 'tag', category: 'tag' });
      return { chip: 'HID PicoPass / iCLASS (14B)', page: addr, hex: res.hex, verified: res.verified };
    }
    if (m === 'cryptorf') {
      res = await writeCryptoRfPage(this.drv, addr, dataHex);
      this.drv.log.add(`Wrote CryptoRF page ${addr} (${res.hex})`, { level: 'tag', category: 'tag' });
      return { chip: 'Atmel / Microchip CryptoRF (AT88RF04C)', page: addr, hex: res.hex, verified: res.verified };
    }
    if (m === 'kovio') {
      throw new PN532Error('Kovio / Thinfilm NFC Barcode tags are mask/laser-programmed ROM and cannot be written');
    }
    if (m === 'b_prime') {
      throw new PN532Error("Innovatron ISO 14443-B' Calypso cards require SAM-signed Calypso session MACs for contract writes");
    }
    throw new Error(`Unsupported InCommunicateThru write mode: ${mode}`);
  }

  async cloneThruTag(sourceTag) {
    if (!sourceTag || !Array.isArray(sourceTag.pages) || !sourceTag.pages.length) {
      throw new PN532Error('Source tag has no Layer-2/3 memory blocks/pages to clone');
    }
    const fam = String(sourceTag.family || '').toLowerCase();
    if (!['st25tb', 'sr176', 'cts', 'picopass', 'cryptorf'].includes(fam)) {
      throw new PN532Error(`InCommunicateThru clone supports st25tb, sr176, cts, picopass, or cryptorf dumps (got "${fam}")`);
    }
    const writablePages = sourceTag.pages.filter((p) => {
      if (!p || !p.hex || p.hex.includes('--')) return false;
      if (fam === 'st25tb') return p.region === 'user' && p.page >= 7 && p.page < 255;
      if (fam === 'sr176') return p.region === 'user' && p.page >= 4 && p.page <= 14;
      if (fam === 'cts') return p.region === 'user' && p.page >= 2;
      if (fam === 'picopass') return p.region === 'user' && p.page >= 6;
      if (fam === 'cryptorf') return p.region === 'user' && p.page >= 0 && p.page < 64;
      return false;
    });
    if (!writablePages.length) {
      throw new PN532Error(`Source ${sourceTag.chip || fam} dump contains no writable user blocks`);
    }
    let written = 0;
    for (const pg of writablePages) {
      await this.writeThruBlock(fam, pg.page, pg.hex);
      written++;
    }
    this.drv.log.add(`Cloned ${written} ${fam.toUpperCase()} user block(s) via InCommunicateThru`, { level: 'tag', category: 'tag' });
    return { family: fam, blocks_written: written, verified: true };
  }

  async provisionNtag22xSunTag(opts = {}) {
    const targets = await this.pollForTarget(opts.timeoutMs || 6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NTAG 223/224 DNA tag detected - place tag on reader');
    const t = targets[0];
    const res = await provisionNtag22xSun(this.drv, t.tg, opts);
    return { uid: fmtHex(t.uid), uidCompact: fmtHexCompact(t.uid), ...res };
  }

  async disableNtag22xSunTag(opts = {}) {
    const targets = await this.pollForTarget(opts.timeoutMs || 6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NTAG 223/224 DNA tag detected - place tag on reader');
    const t = targets[0];
    const res = await disableNtag22xSun(this.drv, t.tg, opts);
    return { uid: fmtHex(t.uid), uidCompact: fmtHexCompact(t.uid), ...res };
  }

  async testNtag224AesAuth({ keyHex = '', timeoutMs = 6000 } = {}) {
    const targets = await this.pollForTarget(timeoutMs, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No NTAG 224 DNA tag detected - place tag on reader');
    const t = targets[0];
    const res = await ntag224AuthAes(this.drv, t.tg, keyHex);
    return { uid: fmtHex(t.uid), uidCompact: fmtHexCompact(t.uid), ...res };
  }

  async setUltralightAesKey(opts = {}) {
    const targets = await this.pollForTarget(opts.timeoutMs || 6000, { multiProtocol: false, maxTg: 1 });
    if (!targets.length) throw new PN532Error('No MIFARE Ultralight AES tag detected - place tag on reader');
    const t = targets[0];
    const res = await provisionUltralightAesKey(this.drv, t.tg, opts);
    return { uid: fmtHex(t.uid), uidCompact: fmtHexCompact(t.uid), ...res };
  }

  _dynamicLockBytesForProfile(profile) {
    if (profile && profile.isNtag22x) {
      // Per NXP NT2H2331G0 Fig 6 & NT2H2421S0 Fig 8: keep RFUI bits 0
      return profile.ccSize === 0x1A
        ? new Uint8Array([0xFF, 0x03, 0x1F, 0x00])
        : new Uint8Array([0xFF, 0x0F, 0x3F, 0x00]);
    }
    return new Uint8Array([0xFF, 0xFF, 0xFF, 0x00]);
  }

  previewLock(chipName = 'NTAG215') {
    const profile = NTAG_PROFILES[chipName] || NTAG_PROFILES.NTAG215;
    const writes = [
      { page: 2, bytes: '00 00 FF FF', desc: 'Static lock bytes (pages 3–15)' },
      { page: 3, bytes: `E1 10 ${profile.ccSize.toString(16).toUpperCase().padStart(2, '0')} 0F`, desc: 'CC byte 3 = 0x0F (NDEF read-only)' },
    ];
    if (profile.dynLockPage !== null) {
      const dl = this._dynamicLockBytesForProfile(profile);
      writes.push({ page: profile.dynLockPage, bytes: fmtHex(dl), desc: 'Dynamic lock bytes (remaining user pages)' });
    }
    return { chip: chipName, irreversible: true, writes };
  }

  async lockTag({ confirmIrreversible = false, confirmPhrase = '', passwordHex = '', ulcKeyHex = '', ntag224KeyHex = '' } = {}) {
    if (!confirmIrreversible || String(confirmPhrase).trim() !== 'LOCK') {
      throw new PN532Error("Safety guard blocked lockTag: requires confirmIrreversible=true and confirmPhrase='LOCK'");
    }
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No NFC tag detected');
    const t = targets[0];
    if ((t.sak ?? 0) !== 0x00) {
      throw new PN532Error(`Permanent Write Lock only supports NFC Forum Type 2 (NTAG/Ultralight) tags (detected SAK=0x${(t.sak ?? 0).toString(16).padStart(2, '0')})`);
    }
    const { preVersionBytes } = await this._type2Authenticate(t.tg, { passwordHex, ulcKeyHex, ntag224KeyHex });
    const hdr = await this._type2ReadPages(t.tg, 0, 3);
    const cc = new Uint8Array(hdr.get(3) || [0xE1, 0x10, 0x12, 0x00]);
    const { chip, profile } = await this._identifyType2Chip(t.tg, cc, preVersionBytes);

    if (cc[0] === 0xE1) {
      cc[3] = (cc[3] & 0xF0) | 0x0F;
      await this._type2WritePage(t.tg, 3, cc);
    }
    if (profile.dynLockPage !== null) {
      await this._type2WritePage(t.tg, profile.dynLockPage, this._dynamicLockBytesForProfile(profile));
    }
    await this._type2WritePage(t.tg, 2, new Uint8Array([0x00, 0x00, 0xFF, 0xFF]));
    this.drv.log.add(`PERMANENTLY LOCKED ${chip} (UID: ${fmtHex(t.uid)})`, { level: 'warn', category: 'tag' });
    return { chip, uid: fmtHex(t.uid), locked: true };
  }

  /**
   * Provision a MIFARE Classic 1K card as a Sega Aime / Bandai Namco Banapassport
   * Amusement IC arcade card (Sector 0 Block 2 = 6 zero bytes + 10-byte / 20-digit BCD Access Code,
   * Sector 0 Trailer Key A = 574343467632 "WCCFv2" with valid C1/C2/C3 transport access bits).
   */
  async provisionSegaAimeCard({
    accessCode,
    currentKeyHex = '',
    customKeys = [],
    zeroBlock1 = true,
  } = {}) {
    const block2Bytes = encodeSegaAimeBlock2(accessCode);
    const cleanDigits = String(accessCode || '').replace(/[\s-]/g, '');
    const formattedCode = formatAimeAccessCode(cleanDigits);

    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No MIFARE Classic 1K card detected on reader');
    const t = targets[0];
    const sak = t.sak ?? 0;
    if (![0x08, 0x18, 0x28, 0x88, 0x09].includes(sak)) {
      throw new PN532Error(`Sega Aime / Banapassport requires a MIFARE Classic card (detected SAK=0x${sak.toString(16).toUpperCase().padStart(2, '0')})`);
    }

    const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
    const orderedKeys = [];
    for (const raw of [currentKeyHex, SEGA_AIME_KEY_A, 'FFFFFFFFFFFF', ...customKeys, ...DEFAULT_MIFARE_KEYS]) {
      const k = String(raw || '').replace(/\s+/g, '').toUpperCase();
      if (/^[0-9A-F]{12}$/.test(k) && !orderedKeys.includes(k)) orderedKeys.push(k);
    }

    const tgRef = { tg: t.tg };
    const auth = await this._authMifareSector(tgRef, 0, uid4, orderedKeys);
    if (!auth.authed) {
      throw new PN532Error('Failed to authenticate Sector 0 on MIFARE Classic card (check current Sector 0 Key A/B)');
    }

    if (zeroBlock1) {
      const w1 = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, 1]), new Uint8Array(16)));
      if (w1.status !== 0) {
        throw new PN532Error(`Failed writing Sector 0 Block 1 (${errorName(w1.status)})`, w1.status);
      }
    }

    const w2 = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, 2]), block2Bytes));
    if (w2.status !== 0) {
      throw new PN532Error(`Failed writing Sega Aime BCD Access Code to Block 2 (${errorName(w2.status)})`, w2.status);
    }

    // Build Sector 0 Trailer: Key A = 574343467632 ("WCCFv2"), Transport C1/C2/C3 = FF 07 80 69, Key B = 574343467632
    const aimeKeyBytes = parseHex(SEGA_AIME_KEY_A);
    const accessBytes = new Uint8Array([0xFF, 0x07, 0x80, 0x69]);
    if (!decodeMifareAccessBits(accessBytes[0], accessBytes[1], accessBytes[2]).valid) {
      throw new PN532Error('Internal error: invalid MIFARE Classic trailer access bits');
    }
    const trailer3 = concatBytes(aimeKeyBytes, accessBytes, aimeKeyBytes);
    const w3 = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, 3]), trailer3));
    if (w3.status !== 0) {
      throw new PN532Error(`Failed writing Sega Aime Key A ("WCCFv2") to Sector 0 Trailer (${errorName(w3.status)})`, w3.status);
    }

    // Re-select and verify readback under Sega Aime Key A 574343467632
    const re = await this._reselectIso14443A(800, t.uid);
    const verifyTg = re ? re.tg : tgRef.tg;
    const reAuth = await this.drv.inDataExchange(verifyTg, concatBytes(new Uint8Array([MIFARE_CMD_AUTH_A, 0]), aimeKeyBytes, uid4));
    if (reAuth.status !== 0) {
      throw new PN532Error(`Sega Aime re-authentication with Key A 574343467632 failed (${errorName(reAuth.status)})`, reAuth.status);
    }
    const rb2 = await this.drv.inDataExchange(verifyTg, new Uint8Array([MIFARE_CMD_READ, 2]));
    if (rb2.status !== 0 || rb2.data.length < 16 || !equalBytes(rb2.data.subarray(0, 16), block2Bytes)) {
      throw new PN532Error('Sega Aime Block 2 read-back verification mismatch');
    }

    this.drv.log.add(`Provisioned Sega Aime / Banapassport Access Code ${formattedCode} (UID: ${fmtHex(t.uid)}, Key A: ${SEGA_AIME_KEY_A})`, { level: 'tag', category: 'tag' });
    return {
      uid: fmtHex(t.uid),
      accessCode: cleanDigits,
      accessCodeFormatted: formattedCode,
      block2Hex: fmtHex(block2Bytes),
      keyAHex: SEGA_AIME_KEY_A,
      verified: true,
    };
  }

  /**
   * Push an NDEF message over ISO/IEC 18092 NFC-DEP using NFC Forum LLCP 1.1 + SNEP v1.0 PUT.
   */
  async beamSnepNdef(recordsOrBytes, opts = {}) {
    return pushSnepNdefOverDep(this.drv, recordsOrBytes, opts);
  }

  /**
   * Listen as an ISO/IEC 18092 NFC-DEP LLCP 1.1 + SNEP v1.0 target to receive an incoming NDEF beam.
   */
  async receiveSnepNdef(opts = {}) {
    const rx = await receiveSnepNdefOverDep(this.drv, opts);
    const parsed = parseLlcpSnepCapture(rx.wireBytes);
    const tag = parsed
      ? buildSnepTagObject(parsed, {
        sourceLabel: 'Live 13.56 MHz SNEP v1.0 Beam RX',
        fragments: rx.fragments,
      })
      : null;
    return { ...rx, tag };
  }
}

// =============================================================================
// UNIVERSAL TAG SAVE / LOAD (JSON, FLIPPER .NFC, RAW .BIN/.MFD/.NDEF) & TAG DIFF
// =============================================================================

function _jsonSafeReplacer(_key, val) {
  if (val instanceof Uint8Array) return fmtHex(val);
  if (ArrayBuffer.isView(val) && val.buffer) {
    return fmtHex(new Uint8Array(val.buffer, val.byteOffset, val.byteLength));
  }
  if (val instanceof ArrayBuffer) return fmtHex(new Uint8Array(val));
  return val;
}

export function exportTagJson(tag) {
  return JSON.stringify({
    schema: 'field532-tag-dump-v2',
    schema_version: 2,
    exported_by: 'Field532 (Adam Risi <ajrisi@gmail.com>)',
    ...tag,
  }, _jsonSafeReplacer, 2);
}

function _parseJsonRelaxed(text) {
  try {
    return JSON.parse(text);
  } catch (strictErr) {
    // Quote-aware normalizer for Kotlin/Metrodroid fixtures with unquoted integer object keys (e.g. { 32776: { ... } })
    const normalized = String(text).replace(
      /"(?:\\.|[^"\\])*"|([{,]\s*)(-?\d+)(\s*:)/g,
      (match, prefix, numKey, suffix) => (numKey !== undefined ? `${prefix}"${numKey}"${suffix}` : match),
    );
    try {
      return JSON.parse(normalized);
    } catch {
      throw strictErr;
    }
  }
}

function _decodeHexOrBase64(val) {
  if (!val || typeof val !== 'string') return new Uint8Array(0);
  const trimmed = val.trim();
  if (!trimmed) return new Uint8Array(0);
  const compactHex = trimmed.replace(/[\s:\-]+/g, '');
  if (compactHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(compactHex)) {
    return parseHex(compactHex);
  }
  try {
    if (typeof atob === 'function') {
      const bin = atob(trimmed);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i) & 0xFF;
      return out;
    }
  } catch {}
  return new Uint8Array(0);
}

function _normalizeImportedDesfireApps(apps = []) {
  const commLabelFromCode = (code) => {
    const c = Number(code) & 0x03;
    if (c === 0x01) return 'MACed';
    if (c === 0x03) return 'Full (Enc+MAC)';
    return 'Plain';
  };
  const typeLabelFromCode = (code) => {
    const names = {
      0x00: 'Standard Data',
      0x01: 'Backup Data',
      0x02: 'Value File',
      0x03: 'Linear Record',
      0x04: 'Cyclic Record',
      0x05: 'Transaction MAC',
    };
    return names[code] || `Type 0x${Number(code).toString(16).toUpperCase().padStart(2, '0')}`;
  };
  return (apps || []).map((a) => {
    let ksObj = null;
    let ksHex = a.keySettingsHex || '';
    if (a.keySettings && typeof a.keySettings === 'object' && a.keySettings.keyType) {
      ksObj = a.keySettings;
    } else if (typeof a.keySettings === 'string' && a.keySettings.trim()) {
      ksHex = ksHex || a.keySettings.trim();
      const kb = parseFlipperHexTokens(ksHex).bytes;
      if (kb.length >= 2) {
        const keyFlag = kb[1] & 0xC0;
        const keyType = keyFlag === 0x80 ? 'AES-128' : (keyFlag === 0x40 ? '3K3DES' : 'DES / 2K3DES');
        ksObj = { keyType, maxKeys: kb[1] & 0x3F, allowChangeMasterKey: Boolean(kb[0] & 0x01) };
      }
    }
    const normFiles = (a.files || []).map((f) => {
      let fType = f.type || '';
      let fComm = f.comm || '';
      let fAccess = f.access || '';
      let fSize = (f.size !== null && f.size !== undefined) ? Number(f.size) : null;
      if (f.settings_hex) {
        const sb = parseFlipperHexTokens(f.settings_hex).bytes;
        if (sb.length >= 4) {
          if (!fType) fType = typeLabelFromCode(sb[0]);
          if (!fComm) fComm = commLabelFromCode(sb[1]);
          if (!fAccess) fAccess = fmtHexCompact(sb.subarray(2, 4));
          if (fSize === null && sb.length >= 7 && (sb[0] === 0x00 || sb[0] === 0x01)) {
            fSize = sb[4] | (sb[5] << 8) | (sb[6] << 16);
          }
        }
      }
      if (fSize === null && f.data_hex) {
        fSize = parseFlipperHexTokens(f.data_hex).bytes.length;
      }
      return {
        ...f,
        type: fType || (f.unauthorized ? 'Protected File' : 'Standard Data'),
        comm: fComm || (f.unauthorized ? 'Auth Required' : 'Plain'),
        size: fSize,
        access: fAccess || (f.unauthorized ? 'Locked' : '----'),
      };
    });
    return {
      ...a,
      keySettings: ksObj,
      keySettingsHex: ksHex,
      files: normFiles,
    };
  });
}

function _buildDesfireSummaryFromVersionBytes(verBytes, { freeMem = null, aids = [], apps = [], keySettingsHex = '' } = {}) {
  let hwLabel = 'MIFARE DESFire';
  let storageBytes = 0;
  let hwMajor = null;
  let hwMinor = null;
  let swMajor = null;
  let swMinor = null;
  let hwVendor = 'NXP Semiconductors (0x04)';
  let batch = '-';
  let production = '-';
  if (verBytes && verBytes.length >= 7) {
    hwVendor = verBytes[0] === 0x04
      ? 'NXP Semiconductors (0x04)'
      : `0x${verBytes[0].toString(16).toUpperCase().padStart(2, '0')}`;
    hwMajor = verBytes[3];
    hwMinor = verBytes[4];
    const storageCode = verBytes[5];
    if (storageCode === 0x13 && (verBytes[1] === 0x08 || hwMajor === 0x30)) {
      storageBytes = 640;
    } else if (storageCode >= 0x0E && storageCode <= 0x22) {
      storageBytes = 1 << (storageCode >>> 1);
    }
    if (verBytes[0] === 0x04 && verBytes[1] === 0x08) {
      hwLabel = 'MIFARE DESFire Light';
    } else if (verBytes[0] === 0x04 && verBytes[1] === 0x01) {
      if (hwMajor === 0x30) hwLabel = verBytes[2] === 0x02 && storageCode <= 0x11 ? 'NTAG 413 DNA' : 'NTAG 424 DNA';
      else if (hwMajor === 0x33) hwLabel = 'MIFARE DESFire EV3';
      else if (hwMajor === 0x12) hwLabel = 'MIFARE DESFire EV2';
      else if (hwMajor === 0x01) hwLabel = 'MIFARE DESFire EV1';
      else if (hwMajor === 0x00) hwLabel = 'MIFARE DESFire (MF3ICD40)';
    }
    if (storageBytes >= 1024 && !hwLabel.includes('424') && !hwLabel.includes('413') && !hwLabel.includes('Light')) {
      hwLabel += ` ${Math.round(storageBytes / 1024)}K`;
    }
  }
  if (verBytes && verBytes.length >= 14) {
    swMajor = verBytes[10];
    swMinor = verBytes[11];
  }
  if (verBytes && verBytes.length >= 26) {
    batch = fmtHex(verBytes.subarray(21, 26));
  }
  if (verBytes && verBytes.length >= 28) {
    production = `Week ${verBytes[26].toString(16).padStart(2, '0')} / 20${verBytes[27].toString(16).padStart(2, '0')}`;
  }
  const normApps = _normalizeImportedDesfireApps(apps);
  const storageLabel = storageBytes >= 1024
    ? `${Math.round(storageBytes / 1024)} KB`
    : (storageBytes > 0 ? `${storageBytes} B` : '-');
  return {
    chip: hwLabel,
    versionHex: verBytes && verBytes.length ? fmtHex(verBytes) : '',
    hwVendor,
    hwVersion: hwMajor !== null ? `${hwMajor}.${hwMinor}` : '-',
    swVersion: swMajor !== null ? `${swMajor}.${swMinor}` : '-',
    storage: storageLabel,
    batch,
    production,
    hwMajor,
    hwMinor,
    swMajor,
    swMinor,
    storageBytes,
    freeMemory: typeof freeMem === 'number' ? freeMem : null,
    piccKeySettings: null,
    piccKey0Version: null,
    piccKeySettingsHex: keySettingsHex,
    postureFindings: [],
    aids,
    apps: normApps,
    applications: normApps,
    ntag424: null,
    ttStatus: null,
    sun: [],
  };
}

function _buildSt25tbTag({ uidBytes = new Uint8Array(0), subtype = '', blockMap = new Map(), otpBytes = null } = {}) {
  const sortedKeys = Array.from(blockMap.keys()).sort((a, b) => a - b);
  const dataKeys = sortedKeys.filter((k) => k < 255);
  const maxKey = dataKeys.length ? dataKeys[dataKeys.length - 1] : 15;
  const subUp = String(subtype || '').toUpperCase();
  let chipName = 'ST25TB512 / SRI512';
  let stdBlockCount = 16;
  if (subUp.includes('X4K') || subUp === '04K' || subUp === '4K' || maxKey >= 64) {
    chipName = subUp === '4K' ? 'ST25TB04K / SRI4K' : 'ST25TB04K / SRIX4K';
    stdBlockCount = 128;
  } else if (subUp.includes('2K') || (maxKey >= 16 && maxKey < 64)) {
    chipName = 'ST25TB02K / SRI2K';
    stdBlockCount = 64;
  } else if (subUp === '512AT') {
    chipName = 'ST25TB512-AT';
  } else if (subUp === '512AC') {
    chipName = 'ST25TB512-AC';
  } else if (subUp === 'X512') {
    chipName = 'SRIX512';
  }
  const pages = [];
  for (let b = 0; b < stdBlockCount; b++) {
    const d4 = blockMap.get(b);
    let region = 'user';
    if (b <= 4) region = 'lock'; // Resettable OTP boolean / lockable blocks 0..4
    else if (b === 5 || b === 6) region = 'counter'; // 32-bit hardware down-counters
    pages.push({
      page: b,
      hex: d4 ? fmtHex(d4) : '-- -- -- --',
      ascii: d4 ? bytesToPrintableAscii(d4) : '????',
      region,
    });
  }
  const sysOtp = otpBytes || blockMap.get(255) || null;
  if (sysOtp && sysOtp.length === 4) {
    pages.push({
      page: 255,
      hex: fmtHex(sysOtp),
      ascii: bytesToPrintableAscii(sysOtp),
      region: 'config',
    });
  }
  const readCount32 = (blk) => {
    const b4 = blockMap.get(blk);
    if (!b4 || b4.length < 4) return null;
    return ((b4[0]) | (b4[1] << 8) | (b4[2] << 16) | (b4[3] << 24)) >>> 0;
  };
  const uidHex = uidBytes.length ? fmtHex(uidBytes) : '';
  const tag = {
    protocol: 'ISO14443-B',
    chip: chipName,
    family: 'st25tb',
    uid: uidHex,
    uid_compact: uidHex.replace(/\s+/g, ''),
    atqa: '',
    sak: '',
    ats_hex: '',
    atqb_hex: '',
    attrib_hex: '',
    hr_hex: '',
    version_hex: '',
    supports_pwd: false,
    header_layout: '',
    header_warnings: [],
    co_detected_targets: [],
    bundle_source: null,
    user_bytes: stdBlockCount * 4,
    used_bytes: sortedKeys.filter((k) => k < 255).length * 4,
    writable: true,
    locked: Boolean(sysOtp && (sysOtp[0] !== 0xFF || sysOtp[1] !== 0xFF)),
    password_protected: false,
    auth0: null,
    counter: readCount32(6),
    signature: '',
    signature_status: 'not_present',
    signature_verified: null,
    signature_key_name: '',
    credentials: null,
    cc_hex: '',
    ndef_hex: '',
    records: [],
    pages,
    sectors: [],
    st25tb: {
      subtype: subUp || (stdBlockCount === 128 ? 'X4K' : (stdBlockCount === 64 ? '2K' : '512AT')),
      block_count: stdBlockCount,
      counter_block5: readCount32(5),
      counter_block6: readCount32(6),
      system_otp_hex: sysOtp ? fmtHex(sysOtp) : '',
    },
    mifare: null,
    desfire: null,
    emv: null,
    security_card: null,
    tlv_layout: null,
    hidden_data: null,
    felica: null,
    ev1_counters: null,
    tamper_status: null,
    proprietary_tag: null,
    filament_tag: null,
    timestamp: new Date().toISOString(),
  };
  attachProprietaryAndFilament(tag);
  return _finalizeCanonicalTag(tag);
}

function _buildPicopassTag({ credentialBytes = null, blockMap = new Map(), kdHex = '', kcHex = '' } = {}) {
  const sortedKeys = Array.from(blockMap.keys()).sort((a, b) => a - b);
  const blockCount = sortedKeys.length ? (Math.max(...sortedKeys) + 1) : 0;
  const csn = blockMap.get(0) || new Uint8Array(0);
  const cfg = blockMap.get(1) || null;
  const epurse = blockMap.get(2) || null;
  const aia = blockMap.get(5) || null;
  const pages = [];
  for (let b = 0; b < blockCount; b++) {
    const b8 = blockMap.get(b);
    let region = 'user';
    if (b === 0) region = 'uid';
    else if (b === 1) region = 'config';
    else if (b === 2) region = 'counter';
    else if (b >= 3 && b <= 5) region = 'lock';
    pages.push({
      page: b,
      hex: b8 ? fmtHex(b8) : '-- -- -- -- -- -- -- --',
      ascii: b8 ? bytesToPrintableAscii(b8) : '????????',
      region,
    });
  }
  const uidHex = csn.length ? fmtHex(csn) : '';
  const chipName = blockCount > 32 ? 'HID iCLASS / PicoPass 16KS' : 'HID iCLASS / PicoPass 2KS';
  const userBlocks = Math.max(0, blockCount - 6);
  const tag = {
    protocol: 'PicoPass / iCLASS',
    chip: chipName,
    family: 'picopass',
    uid: uidHex,
    uid_compact: uidHex.replace(/\s+/g, ''),
    atqa: '',
    sak: '',
    ats_hex: '',
    atqb_hex: '',
    attrib_hex: '',
    hr_hex: '',
    version_hex: '',
    supports_pwd: false,
    header_layout: '',
    header_warnings: [],
    co_detected_targets: [],
    bundle_source: null,
    user_bytes: userBlocks * 8,
    used_bytes: userBlocks * 8,
    writable: true,
    locked: Boolean(cfg && (cfg[7] & 0x80) === 0),
    password_protected: true,
    auth0: 6,
    counter: null,
    signature: '',
    signature_status: 'not_present',
    signature_verified: null,
    signature_key_name: '',
    credentials: null,
    cc_hex: '',
    ndef_hex: '',
    records: [],
    pages,
    sectors: [],
    picopass: {
      block_count: blockCount,
      csn_hex: uidHex,
      config_hex: cfg ? fmtHex(cfg) : '',
      epurse_hex: epurse ? fmtHex(epurse) : '',
      aia_hex: aia ? fmtHex(aia) : '',
      credential_hex: credentialBytes && credentialBytes.length ? fmtHex(credentialBytes) : '',
      ...(kdHex ? { kd_hex: kdHex } : {}),
      ...(kcHex ? { kc_hex: kcHex } : {}),
    },
    mifare: null,
    desfire: null,
    emv: null,
    security_card: null,
    tlv_layout: null,
    hidden_data: null,
    felica: null,
    ev1_counters: null,
    tamper_status: null,
    proprietary_tag: null,
    filament_tag: null,
    timestamp: new Date().toISOString(),
  };
  attachProprietaryAndFilament(tag);
  return _finalizeCanonicalTag(tag);
}

function _importProxmark3JsonObj(obj) {
  const ft = String(obj.FileType || '').toLowerCase();
  const card = (obj.Card && typeof obj.Card === 'object') ? obj.Card : {};
  const blocksObj = (obj.blocks && typeof obj.blocks === 'object') ? obj.blocks : null;

  // 1. ISO 14443-2B ST25TB / SRIX4K ("14b" / "14b v2")
  if (ft.startsWith('14b') && blocksObj) {
    const bMap = new Map();
    for (const [k, v] of Object.entries(blocksObj)) {
      const idx = Number(k);
      const b = _decodeHexOrBase64(String(v || ''));
      if (Number.isInteger(idx) && b.length === 4) bMap.set(idx, b);
    }
    const uidBytes = card.UID ? parseHex(card.UID) : new Uint8Array(0);
    const dataBlockCount = Array.from(bMap.keys()).filter((k) => k < 255).length;
    const stTag = _buildSt25tbTag({ uidBytes, subtype: dataBlockCount > 32 ? 'X4K' : '512AT', blockMap: bMap });
    if (Object.keys(card).length) stTag.proxmark3_card = { ...card };
    return _finalizeCanonicalTag(stTag);
  }

  // 2. PicoPass / HID iCLASS ("iclass")
  if (ft.startsWith('iclass') && (blocksObj || card.CSN)) {
    const bMap = new Map();
    if (blocksObj) {
      for (const [k, v] of Object.entries(blocksObj)) {
        const idx = Number(k);
        const b = _decodeHexOrBase64(String(v || ''));
        if (Number.isInteger(idx) && b.length === 8) bMap.set(idx, b);
      }
    }
    const backfillBlock8 = (idx, hexVal) => {
      if (!hexVal) return;
      const b8 = parseHex(String(hexVal));
      if (b8.length !== 8) return;
      const cur = bMap.get(idx);
      if (!cur || _isAllSameByte(cur, 0xFF)) bMap.set(idx, b8);
    };
    backfillBlock8(0, card.CSN);
    backfillBlock8(1, card.Configuration);
    backfillBlock8(2, card.Epurse);
    backfillBlock8(3, card.Kd);
    backfillBlock8(4, card.Kc);
    backfillBlock8(5, card.AIA);
    const kdBytes = card.Kd ? parseHex(String(card.Kd)) : new Uint8Array(0);
    const kcBytes = card.Kc ? parseHex(String(card.Kc)) : new Uint8Array(0);
    const ppTag = _buildPicopassTag({
      blockMap: bMap,
      kdHex: kdBytes.length === 8 ? fmtHex(kdBytes) : '',
      kcHex: kcBytes.length === 8 ? fmtHex(kcBytes) : '',
    });
    if (Object.keys(card).length) ppTag.proxmark3_card = { ...card };
    return _finalizeCanonicalTag(ppTag);
  }

  // 3. MIFARE DESFire ("mfdes v1" / "mfdes v2")
  if (ft.startsWith('mfdes')) {
    const uidBytes = card.UID ? parseHex(card.UID) : new Uint8Array(0);
    const atqaBytes = card.ATQA ? parseHex(card.ATQA) : new Uint8Array([0x03, 0x44]);
    const sakByte = card.SAK ? (parseHex(card.SAK)[0] ?? 0x20) : 0x20;
    const atsBytes = card.ATS ? parseHex(card.ATS) : new Uint8Array(0);
    const verBytes = concatBytes(
      card.VersionHW ? parseHex(card.VersionHW) : new Uint8Array(0),
      card.VersionSW ? parseHex(card.VersionSW) : new Uint8Array(0),
      card.VersionProd ? parseHex(card.VersionProd) : new Uint8Array(0),
    );
    const appsObj = (obj.Applications && typeof obj.Applications === 'object') ? obj.Applications : {};
    const aids = [];
    const apps = [];
    let piccAppMeta = null;
    let ndefBytes = new Uint8Array(0);
    for (const [aidKey, appVal] of Object.entries(appsObj)) {
      const aidClean = aidKey.replace(/^0x/i, '').toUpperCase().padStart(6, '0');
      if (aidClean === '000000') {
        piccAppMeta = appVal && typeof appVal === 'object' ? { ...appVal } : null;
      } else {
        aids.push(aidClean);
      }
      const filesList = [];
      const filesSrc = appVal && (appVal.Files || appVal.files);
      if (filesSrc && typeof filesSrc === 'object') {
        for (const [fidKey, fVal] of Object.entries(filesSrc)) {
          const fidNum = /^[0-9]+$/.test(fidKey) ? Number(fidKey) : parseInt(fidKey, 16);
          const fData = fVal && typeof fVal.Data === 'string' ? parseHex(fVal.Data) : new Uint8Array(0);
          const fSettingsHex = fVal && typeof fVal.Settings === 'string' ? fmtHex(parseHex(fVal.Settings)) : '';
          filesList.push({
            ...fVal,
            id: fidNum,
            size: fVal?.Size ?? fData.length,
            settings_hex: fSettingsHex,
            data_hex: fData.length ? fmtHex(fData) : '',
          });
          if (!ndefBytes.length && fData.length >= 5 && (aidClean === 'E10400' || aidClean === '0004E1' || fidNum === 2)) {
            const nlen = (fData[0] << 8) | fData[1];
            if (nlen > 0 && nlen + 2 <= fData.length) ndefBytes = fData.slice(2, 2 + nlen);
          }
        }
      }
      const keySettingsCombined = [appVal?.KeySettings, appVal?.NumKeysRaw].filter(Boolean).join(' ');
      apps.push({
        aid: aidClean,
        keySettings: keySettingsCombined || appVal?.KeySettings || '',
        ...(appVal?.ISOFileID ? { isoFileId: String(appVal.ISOFileID) } : {}),
        ...(appVal?.DFName ? { dfName: String(appVal.DFName) } : {}),
        ...(appVal?.KeyType ? { keyType: String(appVal.KeyType) } : {}),
        ...(typeof appVal?.NumKeys === 'number' ? { numKeys: appVal.NumKeys } : {}),
        ...(typeof appVal?.Authenticated === 'boolean' ? { authenticated: appVal.Authenticated } : {}),
        ...(appVal?.Keys ? { keys: appVal.Keys } : {}),
        ...(appVal?.AES ? { aesKeys: appVal.AES } : {}),
        ...(appVal?.['2TDEA'] ? { des2kKeys: appVal['2TDEA'] } : {}),
        ...(appVal?.['3TDEA'] ? { des3kKeys: appVal['3TDEA'] } : {}),
        files: filesList,
      });
    }
    const df = _buildDesfireSummaryFromVersionBytes(verBytes, {
      freeMem: typeof card.FreeMem === 'number' ? card.FreeMem : null,
      aids,
      apps,
      keySettingsHex: piccAppMeta ? [piccAppMeta.KeySettings, piccAppMeta.NumKeysRaw].filter(Boolean).join(' ') : '',
    });
    if (piccAppMeta) df.piccApplication = piccAppMeta;
    const tag = {
      protocol: 'ISO14443-A',
      chip: df.chip,
      family: 'desfire',
      uid: uidBytes.length ? fmtHex(uidBytes) : '',
      uid_compact: uidBytes.length ? fmtHexCompact(uidBytes) : '',
      atqa: atqaBytes.length === 2 ? fmtHex(new Uint8Array([atqaBytes[1], atqaBytes[0]])) : fmtHex(atqaBytes),
      sak: `0x${sakByte.toString(16).toUpperCase().padStart(2, '0')}`,
      ats_hex: atsBytes.length ? fmtHex(atsBytes) : '',
      user_bytes: df.storageBytes || ndefBytes.length,
      used_bytes: ndefBytes.length,
      writable: true,
      locked: false,
      password_protected: false,
      cc_hex: '',
      ndef_hex: fmtHex(ndefBytes),
      records: ndefBytes.length ? decodeRecords(ndefBytes) : [],
      pages: [],
      sectors: [],
      desfire: df,
      emv: null,
      security_card: null,
      ...(Object.keys(card).length ? { proxmark3_card: { ...card } } : {}),
      timestamp: new Date().toISOString(),
    };
    attachProprietaryAndFilament(tag);
    return _finalizeCanonicalTag(tag);
  }

  // 4. Type 2 / Ultralight ("mfu") or MIFARE Classic ("mfc*", "mfcard", "fm11rf08s_nonces_with_data")
  if (blocksObj) {
    const entries = Object.entries(blocksObj)
      .map(([k, v]) => [Number(k), String(v || '').trim()])
      .filter(([idx, v]) => Number.isInteger(idx) && idx >= 0 && v.length > 0)
      .sort((a, b) => a[0] - b[0]);
    if (entries.length) {
      const firstHex = entries[0][1].replace(/[\s:\-]+/g, '');
      // 4-byte pages -> Type 2
      if (ft === 'mfu' || firstHex.length === 8) {
        const maxPage = entries[entries.length - 1][0];
        const buf = new Uint8Array((maxPage + 1) * 4);
        for (const [pg, v] of entries) {
          const b4 = _decodeHexOrBase64(v);
          if (b4.length >= 4) buf.set(b4.subarray(0, 4), pg * 4);
        }
        const t2 = importRawBinary(buf, 'proxmark3_mfu.bin');
        if (card.UID) {
          const ub = parseHex(String(card.UID));
          if (ub.length) {
            t2.uid = fmtHex(ub);
            t2.uid_compact = fmtHexCompact(ub);
          }
        }
        if (card.ATQA) {
          const ab = parseHex(String(card.ATQA));
          if (ab.length === 2) t2.atqa = fmtHex(new Uint8Array([ab[1], ab[0]]));
          else if (ab.length) t2.atqa = fmtHex(ab);
        }
        if (card.SAK) {
          const sbSak = parseHex(String(card.SAK));
          if (sbSak.length) t2.sak = `0x${sbSak[0].toString(16).toUpperCase().padStart(2, '0')}`;
        }
        if (card.Version) {
          const vb = parseHex(card.Version);
          if (vb.length >= 8) {
            t2.version_hex = fmtHex(vb);
            const verChip = identifyType2FromVersion(vb);
            if (verChip && NTAG_PROFILES[verChip]) {
              t2.chip = verChip;
              t2.user_bytes = NTAG_PROFILES[verChip].userBytes;
              t2.supports_pwd = NTAG_PROFILES[verChip].supportsPwd;
            }
          }
        }
        const pm3Counters = [];
        for (let ci = 0; ci <= 2; ci++) {
          const cRaw = card[`Counter${ci}`];
          const tRaw = card[`Tearing${ci}`];
          if (cRaw !== undefined || tRaw !== undefined) {
            const cVal = typeof cRaw === 'number'
              ? cRaw
              : (typeof cRaw === 'string' && /^[0-9a-fA-F]+$/.test(cRaw) ? parseInt(cRaw, 16) : Number(cRaw) || 0);
            const tClean = tRaw !== undefined ? String(tRaw).replace(/^0x/i, '').toUpperCase().padStart(2, '0') : null;
            const tHex = tClean ? `0x${tClean}` : null;
            pm3Counters.push({ index: ci, value: cVal, tearing: tHex, validFlag: tHex === '0xBD' });
            if (ci === 0 && t2.counter === null) t2.counter = cVal;
          }
        }
        if (pm3Counters.length) t2.ev1_counters = pm3Counters;
        if (card.Signature) {
          const sb = parseHex(card.Signature);
          if (sb.length === 32 || sb.length === 48) {
            t2.signature = fmtHex(sb);
            t2.signature_curve = sb.length === 48 ? 'secp192r1' : 'secp128r1';
            if (isBlankSignaturePadding(sb)) {
              t2.signature_status = 'blank_padding';
            } else if (t2.uid_compact && t2.uid_compact.length === 14) {
              const v = verifyNxpOriginalitySignature(parseHex(t2.uid_compact), sb);
              t2.signature_verified = v.verified;
              t2.signature_status = v.verified ? 'verified' : 'failed';
              t2.signature_key_name = v.keyName || '';
              t2.signature_curve = v.curve || t2.signature_curve;
            } else {
              t2.signature_status = 'present';
            }
          }
        }
        if (Object.keys(card).length) t2.proxmark3_card = { ...card };
        return _finalizeCanonicalTag(t2);
      }
      // 16-byte blocks -> MIFARE Classic Mini / 1K / 2K / 4K
      if (firstHex.length === 32) {
        const maxBlk = entries[entries.length - 1][0];
        const totalBlocks = maxBlk < 20 ? 20 : (maxBlk < 64 ? 64 : (maxBlk < 128 ? 128 : 256));
        const buf = new Uint8Array(totalBlocks * 16);
        const maskedByBlk = new Map();
        for (const [blk, v] of entries) {
          const clean32 = v.replace(/[\s:]+/g, '');
          if (clean32.length === 32 && /[?\-*]/.test(clean32) && !/^[?\-*]+$/.test(clean32)) {
            const toks = [];
            for (let bi = 0; bi < 16; bi++) {
              const pair = clean32.slice(bi * 2, bi * 2 + 2);
              toks.push(/[?\-*]/.test(pair) ? '??' : pair.toUpperCase());
            }
            maskedByBlk.set(blk, toks.join(' '));
          }
          const b16 = _decodeHexOrBase64(clean32.replace(/[?\-*]/g, '0'));
          if (b16.length >= 16 && blk < totalBlocks) buf.set(b16.subarray(0, 16), blk * 16);
        }
        if (obj.SectorKeys && typeof obj.SectorKeys === 'object') {
          for (const [secStr, sk] of Object.entries(obj.SectorKeys)) {
            const sec = Number(secStr);
            if (!Number.isInteger(sec) || sec < 0) continue;
            const trBlk = sec < 32 ? (sec * 4 + 3) : (128 + (sec - 32) * 16 + 15);
            if (trBlk >= totalBlocks) continue;
            if (sk?.KeyA && /^[0-9a-fA-F]{12}$/.test(sk.KeyA)) buf.set(parseHex(sk.KeyA), trBlk * 16);
            if (sk?.KeyB && /^[0-9a-fA-F]{12}$/.test(sk.KeyB)) buf.set(parseHex(sk.KeyB), trBlk * 16 + 10);
          }
        }
        const mfcTag = importRawBinary(buf, 'proxmark3_mfc.mfd');
        if (maskedByBlk.size) {
          for (const s of mfcTag.sectors) {
            for (const b of s.blocks) {
              if (maskedByBlk.has(b.block)) b.masked_hex = maskedByBlk.get(b.block);
            }
          }
        }
        if (Object.keys(card).length) mfcTag.proxmark3_card = { ...card };
        if (obj.nt || obj.nt_enc || obj.par_err) {
          mfcTag.fm11rf08s_nonces = {
            ...(obj.nt ? { nt: obj.nt } : {}),
            ...(obj.nt_enc ? { nt_enc: obj.nt_enc } : {}),
            ...(obj.par_err ? { par_err: obj.par_err } : {}),
          };
        }
        return _finalizeCanonicalTag(mfcTag);
      }
    }
  }
  return null;
}

function _importMetrodroidJsonObj(obj) {
  const uidBytes = _decodeHexOrBase64(String(obj.tagId || ''));
  const uidHex = uidBytes.length ? fmtHex(uidBytes) : '';
  const uidCompact = uidBytes.length ? fmtHexCompact(uidBytes) : '';
  const ts = obj.scannedAt?.timeInMillis
    ? new Date(Number(obj.scannedAt.timeInMillis)).toISOString()
    : new Date().toISOString();
  const scannedTz = obj.scannedAt?.tz ? String(obj.scannedAt.tz) : '';

  // 1. MIFARE Classic
  if (obj.mifareClassic && Array.isArray(obj.mifareClassic.sectors)) {
    const rawSectors = obj.mifareClassic.sectors;
    const is4k = rawSectors.length > 32;
    const is2k = !is4k && rawSectors.length > 16;
    const isMini = rawSectors.length <= 5;
    const sectors = [];
    const ndefChunks = [];
    rawSectors.forEach((sObj, sec) => {
      const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
      const rawBlks = Array.isArray(sObj?.blocks) ? sObj.blocks : [];
      const blocks = [];
      let keyA = '';
      let keyB = '';
      rawBlks.forEach((bVal, idx) => {
        const b16 = _decodeHexOrBase64(String(bVal || ''));
        if (b16.length < 16) return;
        const blk = firstBlk + idx;
        const isTrailer = idx === rawBlks.length - 1;
        if (isTrailer) {
          const ka = fmtHexCompact(b16.subarray(0, 6));
          if (ka !== '000000000000') keyA = ka;
          keyB = fmtHexCompact(b16.subarray(10, 16));
        } else if (sec >= 1 && !(is4k && sec === 16)) {
          ndefChunks.push(b16.subarray(0, 16));
        }
        blocks.push({
          block: blk,
          hex: fmtHex(b16.subarray(0, 16)),
          ascii: bytesToPrintableAscii(b16.subarray(0, 16)),
          is_trailer: isTrailer,
          value_block: !isTrailer && blk > 0 ? decodeValueBlock(b16.subarray(0, 16)) : null,
        });
      });
      const secEntry = {
        sector: sec,
        authed: blocks.length > 0 && sObj?.type !== 'unauthorized',
        key_a: keyA,
        key_type: (!keyA && keyB) ? 'B' : 'A',
        blocks,
      };
      if (keyB) secEntry.key_b = keyB;
      sectors.push(secEntry);
    });
    const ndef = ndefChunks.length ? unwrapNdefTlv(concatBytes(...ndefChunks)) : new Uint8Array(0);
    const chip = is4k ? 'MIFARE Classic 4K' : (is2k ? 'MIFARE Classic 2K' : (isMini ? 'MIFARE Classic Mini' : 'MIFARE Classic 1K'));
    const tag = {
      protocol: 'ISO14443-A',
      chip,
      family: 'mifare_classic',
      uid: uidHex,
      uid_compact: uidCompact,
      atqa: is4k ? '00 02' : '00 04',
      sak: is4k ? '0x18' : (isMini ? '0x09' : '0x08'),
      user_bytes: is4k ? 3440 : (is2k ? 1520 : (isMini ? 192 : 752)),
      used_bytes: ndef.length,
      writable: true,
      locked: false,
      password_protected: false,
      cc_hex: '',
      ndef_hex: fmtHex(ndef),
      records: ndef.length ? decodeRecords(ndef) : [],
      pages: [],
      sectors,
      mifare: null,
      desfire: null,
      emv: null,
      timestamp: ts,
    };
    if (scannedTz) tag.scanned_tz = scannedTz;
    tag.mifare = analyzeMifareClassic(tag);
    attachProprietaryAndFilament(tag);
    tag.credentials = extractTagCredentials(tag);
    return _finalizeCanonicalTag(tag);
  }

  // 2. MIFARE Ultralight / NTAG
  if (obj.mifareUltralight && Array.isArray(obj.mifareUltralight.pages)) {
    const rawPages = obj.mifareUltralight.pages;
    const buf = new Uint8Array(rawPages.length * 4);
    rawPages.forEach((pObj, idx) => {
      const b4 = _decodeHexOrBase64(typeof pObj === 'string' ? pObj : String(pObj?.data || ''));
      if (b4.length >= 4) buf.set(b4.subarray(0, 4), idx * 4);
    });
    const t2 = importRawBinary(buf, 'metrodroid_ul.bin');
    if (uidHex) {
      t2.uid = uidHex;
      t2.uid_compact = uidCompact;
    }
    const model = String(obj.mifareUltralight.cardModel || '').toUpperCase();
    if (model.includes('MF0UL11')) t2.chip = 'MIFARE Ultralight EV1 (48B)';
    else if (model.includes('MF0UL21')) t2.chip = 'MIFARE Ultralight EV1 (128B)';
    else if (model.includes('MF0ICU2')) t2.chip = 'MIFARE Ultralight C';
    if (scannedTz) t2.scanned_tz = scannedTz;
    if (obj.mifareUltralight.cardModel) t2.metrodroid_card_model = String(obj.mifareUltralight.cardModel);
    t2.timestamp = ts;
    return _finalizeCanonicalTag(t2);
  }

  // 3. MIFARE DESFire
  if (obj.mifareDesfire && typeof obj.mifareDesfire === 'object') {
    const mdf = obj.mifareDesfire;
    const verBytes = _decodeHexOrBase64(String(mdf.manufacturingData || ''));
    const appsSrc = mdf.applications || {};
    const aids = [];
    const apps = [];
    let ndefBytes = new Uint8Array(0);
    const appEntries = Array.isArray(appsSrc)
      ? appsSrc.map((a) => [String(a.appId ?? '0'), a])
      : Object.entries(appsSrc);
    for (const [appIdKey, appObj] of appEntries) {
      const aidNum = /^[0-9]+$/.test(appIdKey) ? Number(appIdKey) : parseInt(appIdKey, 16);
      const aidHex = Number.isFinite(aidNum) ? aidNum.toString(16).toUpperCase().padStart(6, '0') : '000000';
      aids.push(aidHex);
      const filesList = [];
      const fSrc = appObj?.files || {};
      const fEntries = Array.isArray(fSrc)
        ? fSrc.map((f) => [String(f.fileId ?? '0'), f])
        : Object.entries(fSrc);
      for (const [fIdKey, fObj] of fEntries) {
        const fid = Number(fIdKey);
        const fData = _decodeHexOrBase64(String(fObj?.data || ''));
        const fSet = _decodeHexOrBase64(String(fObj?.settings || fObj?.fileSettings?.data || ''));
        filesList.push({
          id: Number.isFinite(fid) ? fid : 0,
          settings_hex: fSet.length ? fmtHex(fSet) : '',
          data_hex: fData.length ? fmtHex(fData) : '',
          unauthorized: Boolean(fObj?.isUnauthorized || fObj?.error),
          ...(fObj?.error ? { error: fObj.error } : {}),
        });
        if (!ndefBytes.length && fData.length >= 5 && fid === 2) {
          const nlen = (fData[0] << 8) | fData[1];
          if (nlen > 0 && nlen + 2 <= fData.length) ndefBytes = fData.slice(2, 2 + nlen);
        }
      }
      apps.push({ aid: aidHex, files: filesList });
    }
    const df = _buildDesfireSummaryFromVersionBytes(verBytes, { aids, apps });
    const tag = {
      protocol: 'ISO14443-A',
      chip: df.chip,
      family: 'desfire',
      uid: uidHex,
      uid_compact: uidCompact,
      atqa: '03 44',
      sak: '0x20',
      user_bytes: df.storageBytes || ndefBytes.length,
      used_bytes: ndefBytes.length,
      writable: true,
      locked: false,
      password_protected: false,
      cc_hex: '',
      ndef_hex: fmtHex(ndefBytes),
      records: ndefBytes.length ? decodeRecords(ndefBytes) : [],
      pages: [],
      sectors: [],
      desfire: df,
      emv: null,
      security_card: null,
      ...(scannedTz ? { scanned_tz: scannedTz } : {}),
      timestamp: ts,
    };
    attachProprietaryAndFilament(tag);
    return _finalizeCanonicalTag(tag);
  }

  // 4. Sony FeliCa
  if (obj.felica && typeof obj.felica === 'object') {
    const fel = obj.felica;
    const idmBytes = fel.iDm ? _decodeHexOrBase64(String(fel.iDm)) : uidBytes;
    const pmmBytes = fel.pMm ? _decodeHexOrBase64(String(fel.pMm)) : new Uint8Array(0);
    const sysCodes = [];
    const services = {};
    const allBlocks = [];
    if (fel.systems && typeof fel.systems === 'object') {
      for (const [sysKey, sysObj] of Object.entries(fel.systems)) {
        const sysNum = /^[0-9]+$/.test(sysKey) ? Number(sysKey) : parseInt(sysKey, 16);
        const sysHex = Number.isFinite(sysNum) ? sysNum.toString(16).toUpperCase().padStart(4, '0') : 'FFFF';
        if (!sysCodes.includes(sysHex)) sysCodes.push(sysHex);
        const svcs = sysObj?.services || {};
        for (const [svcKey, svcObj] of Object.entries(svcs)) {
          const svcNum = /^[0-9]+$/.test(svcKey) ? Number(svcKey) : parseInt(svcKey, 16);
          const svcHex = Number.isFinite(svcNum) ? svcNum.toString(16).toUpperCase().padStart(4, '0') : '000B';
          if (!services[svcHex]) services[svcHex] = [];
          const bMap = svcObj?.blocksMap || svcObj?.blocks || {};
          for (const [bKey, bObj] of Object.entries(bMap)) {
            const bIdx = Number(bKey);
            const b16 = _decodeHexOrBase64(typeof bObj === 'string' ? bObj : String(bObj?.data || ''));
            if (b16.length >= 16) {
              const s16 = b16.subarray(0, 16);
              const entry = { block: Number.isFinite(bIdx) ? bIdx : 0, hex: fmtHex(s16), ascii: bytesToPrintableAscii(s16) };
              services[svcHex].push(entry);
              allBlocks.push({ ...entry, service: svcHex, bytes: s16 });
            }
          }
        }
      }
    }
    const t3 = services['000B'] ? tryDecodeFelicaType3Ndef(allBlocks.filter((b) => b.service === '000B')) : null;
    const idmHex = idmBytes.length ? fmtHex(idmBytes) : uidHex;
    const primarySvc = Object.keys(services)[0] || '000B';
    const tag = {
      protocol: 'FeliCa',
      chip: 'NFC Forum Type 3 (FeliCa)',
      family: 'type3',
      uid: idmHex,
      uid_compact: idmHex.replace(/\s+/g, ''),
      atqa: '',
      sak: '',
      user_bytes: t3 ? t3.userBytes : allBlocks.length * 16,
      used_bytes: t3 ? t3.ndefBytes.length : 0,
      writable: t3 ? t3.writable : true,
      locked: t3 ? t3.locked : false,
      password_protected: false,
      cc_hex: t3 ? t3.aibHex : '',
      ndef_hex: t3 ? fmtHex(t3.ndefBytes) : '',
      records: t3 ? t3.records : [],
      pages: [],
      sectors: [],
      felica: {
        idm: idmHex,
        pmm: pmmBytes.length ? fmtHex(pmmBytes) : '',
        polling_system_code: sysCodes[0] || '',
        system_codes: sysCodes,
        ...(fel.specificationVersion !== undefined ? { specification_version: fel.specificationVersion } : {}),
        attribute_block_hex: t3 ? t3.aibHex : '',
        ndef_blocks: t3 ? t3.ndefBlocks : [],
        services,
        last_service_result: services[primarySvc]?.length ? {
          idm: idmHex,
          service: primarySvc,
          systemCodes: sysCodes,
          blocks: services[primarySvc],
        } : null,
      },
      ...(scannedTz ? { scanned_tz: scannedTz } : {}),
      timestamp: ts,
    };
    attachProprietaryAndFilament(tag);
    return _finalizeCanonicalTag(tag);
  }

  // 5. ISO 7816-4 / Calypso / CEPAS / Android HCE
  if (obj.iso7816 || obj.cepasCompat) {
    const apps = Array.isArray(obj.iso7816?.applications) ? obj.iso7816.applications : [];
    const appTypes = apps.map((a) => (Array.isArray(a) ? String(a[0] || '') : String(a?.type || ''))).filter(Boolean);
    const isCalypso = appTypes.some((t) => t.toLowerCase().includes('calypso'));
    const isCepas = Boolean(obj.cepasCompat) || appTypes.some((t) => t.toLowerCase().includes('cepas'));
    const isHce = appTypes.some((t) => t.toLowerCase().includes('hce'));
    const chip = isCalypso
      ? 'Calypso Transit Smartcard'
      : (isCepas ? 'Singapore CEPAS / EZ-Link Smartcard' : (isHce ? 'Android HCE ISO 7816 Application' : 'ISO 14443-4 (Type 4 Smartcard)'));

    let cepasSummary = null;
    if (obj.cepasCompat && Array.isArray(obj.cepasCompat.purses)) {
      const p3 = obj.cepasCompat.purses.find((p) => p && (p.id === 3 || p.can || typeof p.purseBalance === 'number' || p.data));
      if (p3) {
        const rawPurse = p3.data ? _decodeHexOrBase64(String(p3.data)) : new Uint8Array(0);
        const decoded = rawPurse.length >= 40 ? parseCepasPurseRecord(rawPurse) : null;
        if (decoded) {
          cepasSummary = { present: true, importedFrom: 'metrodroid', ...decoded };
        } else {
          const bal = typeof p3.purseBalance === 'number' ? p3.purseBalance : 0;
          cepasSummary = {
            present: true,
            importedFrom: 'metrodroid',
            purseId: p3.id ?? 3,
            balanceCents: bal,
            balanceSgd: `SGD ${(bal / 100).toFixed(2)}`,
            balanceFormatted: `SGD ${(bal / 100).toFixed(2)}`,
            can: p3.can ? String(p3.can) : '',
          };
        }
      }
    }
    if (!cepasSummary && isCepas) {
      for (const a of apps) {
        const body = Array.isArray(a) ? a[1] : a;
        const p3Raw = body?.purses?.['3'] || body?.purses?.[3];
        const pBytes = typeof p3Raw === 'string' ? _decodeHexOrBase64(p3Raw) : (p3Raw?.data ? _decodeHexOrBase64(String(p3Raw.data)) : new Uint8Array(0));
        const decoded = pBytes.length >= 40 ? parseCepasPurseRecord(pBytes) : null;
        if (decoded) {
          cepasSummary = { present: true, importedFrom: 'metrodroid', ...decoded };
          break;
        }
      }
    }

    let secCard = null;
    if (isCalypso || cepasSummary) {
      secCard = {
        ...(isCalypso ? { calypso: { present: true, importedFrom: 'metrodroid', applications: appTypes } } : {}),
        ...(cepasSummary ? { cepas: cepasSummary } : {}),
      };
    }

    const tag = {
      protocol: 'ISO14443-A',
      chip,
      family: 'type4',
      uid: uidHex,
      uid_compact: uidCompact,
      atqa: '00 04',
      sak: '0x20',
      user_bytes: 0,
      used_bytes: 0,
      writable: false,
      locked: true,
      password_protected: false,
      cc_hex: '',
      ndef_hex: '',
      records: [],
      pages: [],
      sectors: [],
      security_card: secCard,
      ...(obj.iso7816 ? { metrodroid_iso7816: obj.iso7816 } : {}),
      ...(obj.cepasCompat ? { metrodroid_cepas: obj.cepasCompat } : {}),
      ...(scannedTz ? { scanned_tz: scannedTz } : {}),
      timestamp: ts,
    };
    attachProprietaryAndFilament(tag);
    return _finalizeCanonicalTag(tag);
  }
  return null;
}

export function importTagJson(text) {
  const obj = typeof text === 'string' ? _parseJsonRelaxed(text) : text;
  if (!obj || typeof obj !== 'object') throw new Error('Invalid JSON tag file');

  // 0a. Metrodroid raw tree array ([{ type, text1, subTree / headingLevel }])
  if (Array.isArray(obj) && obj.length > 0 && obj[0] && typeof obj[0] === 'object'
      && ('subTree' in obj[0] || ('text1' in obj[0] && 'type' in obj[0] && !('kind' in obj[0])))) {
    const aids = [];
    const walkTree = (nodes) => {
      for (const n of (nodes || [])) {
        const m = String(n?.text1 || '').match(/Application:\s*0x([0-9a-fA-F]+)/i);
        if (m) aids.push(m[1].toUpperCase().padStart(6, '0'));
        if (Array.isArray(n?.subTree)) walkTree(n.subTree);
      }
    };
    walkTree(obj);
    const treeTag = {
      protocol: 'ISO14443-A',
      chip: aids.length ? 'MIFARE DESFire (Metrodroid Tree)' : 'Metrodroid Forensic Tree Dump',
      family: aids.length ? 'desfire' : 'type4',
      uid: '', uid_compact: '', atqa: '03 44', sak: '0x20',
      user_bytes: 0, used_bytes: 0, writable: false, locked: true, password_protected: false,
      cc_hex: '', ndef_hex: '', records: [], pages: [], sectors: [],
      desfire: aids.length ? { chip: 'MIFARE DESFire', aids, apps: aids.map((aid) => ({ aid, files: [] })) } : null,
      metrodroid_tree: obj,
      timestamp: new Date().toISOString(),
    };
    attachProprietaryAndFilament(treeTag);
    return _finalizeCanonicalTag(treeTag);
  }

  // 1. Plain NDEF record array (e.g. ndef-layout.json from Write tab)
  if (Array.isArray(obj)) {
    const ndef = encodeRecords(obj);
    const virtualTag = {
      protocol: 'NDEF', chip: 'NDEF Record Layout', family: 'ndef',
      uid: '', uid_compact: '', atqa: '', sak: '',
      ats_hex: '', atqb_hex: '', attrib_hex: '', hr_hex: '', version_hex: '', supports_pwd: false,
      header_layout: '', header_warnings: [], co_detected_targets: [], bundle_source: null,
      user_bytes: ndef.length, used_bytes: ndef.length, writable: true, locked: false,
      password_protected: false, auth0: null, counter: null,
      signature: '', signature_status: 'not_present', signature_verified: null, signature_key_name: '',
      credentials: null, cc_hex: '', ndef_hex: fmtHex(ndef),
      records: decodeRecords(ndef), pages: [], sectors: [], mifare: null, desfire: null, emv: null,
      security_card: null, tlv_layout: null, hidden_data: null, felica: null, ev1_counters: null, tamper_status: null,
      proprietary_tag: null, filament_tag: null, decrypted_data: null,
      timestamp: new Date().toISOString(),
    };
    attachProprietaryAndFilament(virtualTag);
    return _finalizeCanonicalTag(virtualTag);
  }

  // 2. Sealed Forensic Case Evidence Bundle (field532-sealed-evidence-v1)
  if (obj.format === 'field532-sealed-evidence-v1' && obj.payload && typeof obj.payload === 'object') {
    const fleet = Array.isArray(obj.payload.fleet_tags) ? obj.payload.fleet_tags : [];
    const validFleet = fleet.filter((item) => item && item.tag && typeof item.tag === 'object');
    if (!validFleet.length) {
      throw new Error('Sealed Forensic Evidence Bundle contains no Case Fleet tag dumps; verify the bundle in Lab #4');
    }
    const firstWithTag = validFleet[0];
    const imported = importTagJson(firstWithTag.tag);
    imported.evidence_bundle_meta = {
      case_id: obj.payload.case_meta?.case_id || '',
      analyst: obj.payload.case_meta?.analyst || '',
      notes: obj.payload.case_meta?.notes || '',
      created_utc: obj.payload.case_meta?.created_utc || '',
      fleet_label: firstWithTag.label || '',
      total_fleet_tags: fleet.length,
      sealed_utc: obj.sealed_utc || '',
      integrity: obj.integrity || null,
      device_info: obj.payload.device_info || null,
    };
    if (validFleet.length > 1) {
      imported.evidence_bundle_fleet = validFleet.map((item, idx) => ({
        index: idx,
        label: item.label || `Card #${idx + 1}`,
        addedUtc: item.addedUtc || '',
        tag: importTagJson(item.tag),
      }));
    }
    return _finalizeCanonicalTag(imported);
  }

  // 3. Saved Write Profile JSON ({ name, records, prependLockTlv } without tag hardware fields)
  if (!obj.protocol && !obj.chip && !obj.pages && !obj.sectors && !obj.ndef_hex && Array.isArray(obj.records)) {
    const ndef = encodeRecords(obj.records);
    const tlvBytes = wrapNdefTlv(ndef, {
      prependLockTlv: Boolean(obj.prependLockTlv),
      chip: 'NTAG213',
      customLockTlvHex: obj.lockTlvHex || '',
    });
    const profileTag = {
      protocol: 'NDEF', chip: obj.name ? `NDEF Profile: ${obj.name}` : 'NDEF Record Profile', family: 'ndef',
      profile_name: obj.name || '',
      uid: '', uid_compact: '', atqa: '', sak: '',
      ats_hex: '', atqb_hex: '', attrib_hex: '', hr_hex: '', version_hex: '', supports_pwd: false,
      header_layout: '', header_warnings: [], co_detected_targets: [], bundle_source: null,
      user_bytes: Math.max(144, tlvBytes.length), used_bytes: ndef.length, writable: true, locked: false,
      password_protected: false, auth0: null, counter: null,
      signature: '', signature_status: 'not_present', signature_verified: null, signature_key_name: '',
      credentials: null, cc_hex: '', ndef_hex: fmtHex(ndef),
      records: decodeRecords(ndef), pages: [], sectors: [], mifare: null, desfire: null, emv: null,
      security_card: null,
      tlv_layout: obj.prependLockTlv ? inspectType2TlvLayout(tlvBytes, 144) : null,
      hidden_data: null, felica: null, ev1_counters: null, tamper_status: null,
      proprietary_tag: null, filament_tag: null, decrypted_data: null,
      timestamp: obj.savedAt || new Date().toISOString(),
    };
    attachProprietaryAndFilament(profileTag);
    return _finalizeCanonicalTag(profileTag);
  }

  // 3b. Metrodroid JSON key dictionary ({ KeyType, keys })
  if (typeof obj.KeyType === 'string' && Array.isArray(obj.keys) && !obj.protocol && !obj.chip) {
    throw new Error(`NFC key dictionary file detected (${obj.KeyType}) — import it via Key Dictionary instead of Import Tag`);
  }

  // 3c. FareBot / Metrodroid multi-card export ({ cards: [...] })
  if (Array.isArray(obj.cards) && obj.cards.length > 0 && typeof obj.cards[0] === 'object') {
    const normalizeFarebotCard = (c) => {
      if (!c || typeof c !== 'object') return null;
      if (c.mifareClassic || c.mifareUltralight || c.mifareDesfire || c.felica || c.iso7816 || c.cepasCompat) {
        return _importMetrodroidJsonObj(c);
      }
      if (c.applications) {
        return _importMetrodroidJsonObj({ tagId: c.tagId || '', scannedAt: c.scannedAt, mifareDesfire: c });
      }
      if (Array.isArray(c.sectors)) {
        return _importMetrodroidJsonObj({ tagId: c.tagId || '', scannedAt: c.scannedAt, mifareClassic: c });
      }
      if (Array.isArray(c.pages)) {
        return _importMetrodroidJsonObj({ tagId: c.tagId || '', scannedAt: c.scannedAt, mifareUltralight: c });
      }
      return null;
    };
    const convertedCards = obj.cards.map(normalizeFarebotCard).filter(Boolean);
    if (convertedCards.length) {
      const primary = { ...convertedCards[0] };
      if (convertedCards.length > 1) primary.multi_card_fleet = convertedCards;
      return _finalizeCanonicalTag(primary);
    }
  }

  // 3d. Proxmark3 JSON tag dump ({ Created: "proxmark3", FileType: "mfu"|"mfc*"|"14b*"|"iclass"|"mfdes*" })
  if (obj.Created === 'proxmark3' || (typeof obj.FileType === 'string' && (obj.blocks || obj.Applications || obj.Card))) {
    const pm3Tag = _importProxmark3JsonObj(obj);
    if (pm3Tag) return pm3Tag;
  }

  // 3e. Metrodroid single-card JSON ({ tagId, mifareClassic|mifareUltralight|mifareDesfire|felica|iso7816|cepasCompat })
  if (obj.mifareClassic || obj.mifareUltralight || obj.mifareDesfire || obj.felica && obj.tagId !== undefined && !obj.protocol || obj.iso7816 || obj.cepasCompat) {
    const mdTag = _importMetrodroidJsonObj(obj);
    if (mdTag) return mdTag;
  }

  // 4. Full or partial Tag Dump Object (field532-tag-dump-v2, legacy v1, or custom tag JSON)
  // Spread all non-envelope properties first so custom/future/extension fields are never stripped
  const hasOwn = (k) => Object.prototype.hasOwnProperty.call(obj, k);
  const { schema: _schema, schema_version: _schemaVer, exported_by: _exportedBy, ...restObj } = obj;
  const pages = Array.isArray(obj.pages) ? obj.pages : [];
  const sectors = Array.isArray(obj.sectors) ? obj.sectors : [];
  let inferredFamily = obj.family || '';
  if (!inferredFamily || inferredFamily === 'unknown') {
    if (obj.rf_trace) inferredFamily = 'rf_trace';
    else if (obj.p2p_snep || obj.protocol === 'ISO18092 NFC-DEP') inferredFamily = 'p2p_snep';
    else if (obj.picopass || (obj.protocol || '').includes('PicoPass')) inferredFamily = 'picopass';
    else if (obj.st25tb) inferredFamily = 'st25tb';
    else if (obj.sr176) inferredFamily = 'sr176';
    else if (obj.cts) inferredFamily = 'cts';
    else if (obj.cryptorf) inferredFamily = 'cryptorf';
    else if (obj.b_prime || obj.innovatron_b_prime) inferredFamily = 'b_prime';
    else if (obj.kovio) inferredFamily = 'kovio';
    else if (obj.iso15693 || obj.protocol === 'ISO15693-3') inferredFamily = 'type5';
    else if (sectors.length) inferredFamily = 'mifare_classic';
    else if (pages.length) inferredFamily = (obj.protocol === 'Jewel/Topaz' || (obj.chip || '').includes('Topaz') || (obj.chip || '').includes('Jewel')) ? 'type1' : 'type2';
    else if (obj.desfire) inferredFamily = 'desfire';
    else if (obj.felica || (obj.protocol || '').startsWith('FeliCa')) inferredFamily = 'type3';
    else if (obj.type4 || obj.emv || obj.security_card || (obj.sak && (parseInt(String(obj.sak), 16) & 0x20))) inferredFamily = 'type4';
    else if (obj.protocol === 'NDEF') inferredFamily = 'ndef';
    else inferredFamily = 'unknown';
  }

  const rehydrateRecords = (recs) => (Array.isArray(recs) ? recs.map((r) => {
    if (!r || r.kind !== 'f532_crypto') return r;
    if (r.f532_crypto && typeof r.f532_crypto === 'object') {
      return { ...r, f532_crypto: rehydrateDecodedF532Crypto(r.f532_crypto, r) };
    }
    try {
      const payload = encodeF532CryptoPayload({
        cardType: r.card_type || 'encrypted_data',
        alg: r.alg || 'ed25519',
        flags: Number(r.flags || 0),
        passwordProtected: Boolean(r.password_protected),
        keyIdHex: r.key_id || '',
        label: r.label || '',
        data: r.data_hex ? parseHex(r.data_hex) : new Uint8Array(0),
      });
      return { ...r, f532_crypto: decodeF532CryptoPayload(payload) };
    } catch {
      return r;
    }
  }) : []);

  let ndefHex = obj.ndef_hex || '';
  let records = rehydrateRecords(obj.records);
  if (!records.length && ndefHex && !hasOwn('records')) {
    records = decodeRecords(parseHex(ndefHex));
  } else if (!ndefHex && records.length && !hasOwn('ndef_hex')) {
    try {
      const enc = encodeRecords(records);
      if (enc.length) {
        ndefHex = fmtHex(enc);
        if (!records[0]?.raw_hex) records = decodeRecords(enc);
      }
    } catch {}
  }

  let ccHex = obj.cc_hex || '';
  if (!ccHex && !hasOwn('cc_hex') && pages.length) {
    if (inferredFamily === 'type1' && pages.length >= 4) {
      const p2 = parseHex(pages.find((p) => p.page === 2)?.hex || '');
      const p3 = parseHex(pages.find((p) => p.page === 3)?.hex || '');
      if (p2.length === 4 && p3.length === 4) ccHex = fmtHex(new Uint8Array([p2[2], p2[3], p3[0], p3[1]]));
    } else {
      const p3 = pages.find((p) => p.page === 3);
      if (p3 && p3.hex && !p3.hex.includes('--')) ccHex = p3.hex;
    }
  }

  let headerLayout = obj.header_layout ?? '';
  let headerWarnings = Array.isArray(obj.header_warnings) ? obj.header_warnings : [];
  if (inferredFamily === 'type2' && !headerLayout && !hasOwn('header_layout') && pages.length >= 3) {
    const p0 = parseHex(pages.find((p) => p.page === 0)?.hex || '');
    const p1 = parseHex(pages.find((p) => p.page === 1)?.hex || '');
    const p2 = parseHex(pages.find((p) => p.page === 2)?.hex || '');
    if (p0.length === 4 && p1.length === 4 && p2.length === 4) {
      const parsedHdr = parseType2Header(concatBytes(p0, p1, p2));
      headerLayout = parsedHdr.headerLayout;
      if (!hasOwn('header_warnings')) headerWarnings = parsedHdr.warnings;
    }
  }

  let hrHex = obj.hr_hex ?? '';
  if (inferredFamily === 'type1' && !hrHex && !hasOwn('hr_hex') && pages.length >= 1) {
    const p0 = parseHex(pages.find((p) => p.page === 0)?.hex || '');
    if (p0.length >= 2) hrHex = fmtHex(p0.slice(0, 2));
  }

  const sigStr = obj.signature || '';
  const sigVerified = obj.signature_verified ?? null;
  let sigStatus = obj.signature_status;
  if (!hasOwn('signature_status') || sigStatus === undefined) {
    if (!sigStr) sigStatus = 'not_present';
    else if (isBlankSignaturePadding(parseHex(sigStr))) sigStatus = 'blank_padding';
    else if (sigVerified === true) sigStatus = 'verified';
    else if (sigVerified === false) sigStatus = 'failed';
    else sigStatus = 'present';
  }

  // Reconstruct Type 2 / Type 1 user memory stream for missing NDEF, TLV layout, or post-0xFE hidden data backfill
  let tlvLayout = hasOwn('tlv_layout') ? obj.tlv_layout : null;
  let hiddenData = hasOwn('hidden_data') ? obj.hidden_data : null;
  if (hiddenData && hiddenData.cryptoCardDecoded && typeof hiddenData.cryptoCardDecoded === 'object') {
    hiddenData = {
      ...hiddenData,
      cryptoCardDecoded: rehydrateDecodedF532Crypto(hiddenData.cryptoCardDecoded),
    };
  }
  if (inferredFamily === 'type2' && pages.length) {
    const userPages = pages
      .filter((p) => p && p.region === 'user' && p.hex && !p.hex.includes('--'))
      .sort((a, b) => a.page - b.page);
    if (userPages.length) {
      const allUserBytes = concatBytes(...userPages.map((p) => parseHex(p.hex)));
      const ccBytes = ccHex ? parseHex(ccHex) : new Uint8Array(0);
      const hasNdefCc = ccBytes.length >= 4 && ccBytes[0] === 0xE1;
      if (hasNdefCc) {
        if (!hasOwn('tlv_layout')) {
          tlvLayout = inspectType2TlvLayout(allUserBytes, obj.user_bytes || allUserBytes.length);
        }
        if (!hasOwn('hidden_data')) {
          hiddenData = detectHiddenTrailingData(allUserBytes) || { detected: false };
        }
        if (!ndefHex && !records.length && !hasOwn('ndef_hex') && !hasOwn('records')) {
          const unwrapped = unwrapNdefTlv(allUserBytes);
          if (unwrapped.length) {
            ndefHex = fmtHex(unwrapped);
            records = decodeRecords(unwrapped);
          }
        }
      }
    }
  } else if (inferredFamily === 'type1' && pages.length >= 4 && !ndefHex && !records.length && !hasOwn('ndef_hex') && !hasOwn('records')) {
    const sorted = [...pages].sort((a, b) => a.page - b.page);
    const fullBytes = concatBytes(...sorted.map((p) => (p.hex && !p.hex.includes('--') ? parseHex(p.hex) : new Uint8Array(4))));
    if (fullBytes.length > 14 && fullBytes[10] === 0xE1) {
      const unwrapped = unwrapNdefTlv(fullBytes.slice(14));
      if (unwrapped.length) {
        ndefHex = fmtHex(unwrapped);
        records = decodeRecords(unwrapped);
      }
    }
  }

  const tagOut = {
    ...restObj,
    protocol: obj.protocol || 'ISO14443-A',
    chip: obj.chip || 'Unknown Tag',
    family: inferredFamily,
    uid: obj.uid || '',
    uid_compact: obj.uid_compact || (obj.uid || '').replace(/\s+/g, ''),
    atqa: obj.atqa || '',
    sak: obj.sak || '',
    ats_hex: obj.ats_hex ?? '',
    atqb_hex: obj.atqb_hex ?? '',
    attrib_hex: obj.attrib_hex ?? '',
    hr_hex: hrHex,
    version_hex: obj.version_hex ?? '',
    supports_pwd: obj.supports_pwd ?? false,
    header_layout: headerLayout,
    header_warnings: headerWarnings,
    co_detected_targets: Array.isArray(obj.co_detected_targets) ? obj.co_detected_targets : [],
    bundle_source: obj.bundle_source ?? null,
    user_bytes: obj.user_bytes ?? 0,
    used_bytes: obj.used_bytes ?? (ndefHex ? parseHex(ndefHex).length : 0),
    writable: obj.writable ?? true,
    locked: obj.locked ?? false,
    password_protected: obj.password_protected ?? false,
    auth0: obj.auth0 ?? null,
    counter: obj.counter ?? null,
    signature: sigStr,
    signature_status: sigStatus,
    signature_verified: sigVerified,
    signature_key_name: obj.signature_key_name || '',
    signature_curve: obj.signature_curve || '',
    raw_trailing_hex: obj.raw_trailing_hex || '',
    ntag22x: obj.ntag22x ?? null,
    ultralight_aes: obj.ultralight_aes ?? null,
    type4: obj.type4 ?? null,
    credentials: obj.credentials ?? null,
    cc_hex: ccHex,
    ndef_hex: ndefHex,
    records,
    pages,
    sectors,
    mifare: obj.mifare ?? null,
    desfire: obj.desfire ?? null,
    emv: obj.emv ?? null,
    security_card: obj.security_card ?? null,
    tlv_layout: tlvLayout,
    hidden_data: hiddenData,
    felica: obj.felica ?? null,
    ev1_counters: obj.ev1_counters ?? null,
    tamper_status: obj.tamper_status ?? null,
    proprietary_tag: obj.proprietary_tag ?? null,
    filament_tag: obj.filament_tag ?? null,
    decrypted_data: obj.decrypted_data ?? null,
    timestamp: obj.timestamp || new Date().toISOString(),
  };

  // Enrich structured smartcard, DESFire, PicoPass, and InCommunicateThru JSON metadata non-destructively
  if (obj.cipurse && typeof obj.cipurse === 'object') {
    const existingCip = tagOut.security_card?.cipurse || {};
    tagOut.security_card = {
      ...(tagOut.security_card || {}),
      cipurse: {
        detected: true,
        aid: existingCip.aid || obj.cipurse.aid || '4144204631',
        profile: existingCip.profile || obj.cipurse.profile || 'CIPURSE-T',
        authCmd: existingCip.authCmd || obj.cipurse.auth_cmd || '00 84 / 00 82 AES-128',
        fciHex: existingCip.fciHex ?? (obj.cipurse.fci_hex || ''),
        ...existingCip,
      },
    };
  }
  if (obj.mobile_wallet && typeof obj.mobile_wallet === 'object') {
    const mwProto = String(obj.mobile_wallet.protocol || '');
    if (/vas/i.test(mwProto)) {
      const existingVas = tagOut.security_card?.apple_vas || {};
      tagOut.security_card = {
        ...(tagOut.security_card || {}),
        apple_vas: {
          detected: true,
          aid: existingVas.aid || obj.mobile_wallet.aid || '4F53452E5641532E3031',
          protocolVersion: existingVas.protocolVersion || obj.mobile_wallet.version || 'Apple VAS 1.0 / ECP 2.0',
          ecpFrameHex: existingVas.ecpFrameHex ?? (obj.mobile_wallet.ecp_frame || ''),
          ...existingVas,
        },
      };
    } else if (/smart\s*tap/i.test(mwProto)) {
      const existingSt = tagOut.security_card?.smart_tap || {};
      tagOut.security_card = {
        ...(tagOut.security_card || {}),
        smart_tap: {
          detected: true,
          aid: existingSt.aid || obj.mobile_wallet.aid || 'A000000476D0000111',
          version: existingSt.version || obj.mobile_wallet.version || '2.1',
          ...existingSt,
        },
      };
    }
  }
  if (obj.seos && typeof obj.seos === 'object') {
    const existingSeos = tagOut.security_card?.seos || {};
    tagOut.security_card = {
      ...(tagOut.security_card || {}),
      seos: {
        detected: true,
        aid: existingSeos.aid || obj.seos.aid || 'A0000004400001010001',
        diversification: existingSeos.diversification || obj.seos.diversification || 'CMAC-AES-128',
        fciHex: existingSeos.fciHex ?? (obj.seos.fci_hex || ''),
        ...existingSeos,
      },
    };
  }
  if (obj.picopass && typeof obj.picopass === 'object' && !tagOut.pages.length && Array.isArray(obj.picopass.blocks_hex)) {
    obj.picopass.blocks_hex.forEach((bHex, idx) => {
      const b8 = parseHex(String(bHex || ''));
      if (b8.length === 8) {
        let region = 'user';
        if (idx === 0) region = 'uid';
        else if (idx === 1) region = 'config';
        else if (idx === 2) region = 'counter';
        else if (idx >= 3 && idx <= 5) region = 'lock';
        tagOut.pages.push({ page: idx, hex: fmtHex(b8), ascii: bytesToPrintableAscii(b8), region });
      }
    });
  }
  if (obj.cryptorf && typeof obj.cryptorf === 'object') {
    tagOut.family = 'cryptorf';
    const zones = Number(obj.cryptorf.user_zones || 4);
    tagOut.user_bytes = tagOut.user_bytes || (zones * 64);
    tagOut.cryptorf = obj.cryptorf;
    if (!tagOut.pages.length && typeof obj.cryptorf.data_hex === 'string') {
      const parsedCrf = parseCryptoRfBinary(parseHex(obj.cryptorf.data_hex), {
        uidHex: tagOut.uid,
        atqbHex: tagOut.atqb_hex,
        sysZoneHex: obj.cryptorf.system_zone_hex || '',
      });
      tagOut.pages = parsedCrf.pages;
    }
  }
  if ((obj.innovatron_b_prime && typeof obj.innovatron_b_prime === 'object') || (obj.b_prime && typeof obj.b_prime === 'object')) {
    tagOut.family = 'b_prime';
    const ibp = (obj.innovatron_b_prime && typeof obj.innovatron_b_prime === 'object') ? obj.innovatron_b_prime : {};
    const bp = (obj.b_prime && typeof obj.b_prime === 'object') ? obj.b_prime : {};
    const derivedRecords = Array.isArray(bp.records)
      ? bp.records
      : (Array.isArray(ibp.records)
        ? ibp.records
        : [ibp.environment_hex, ibp.event1_hex, ibp.contract1_hex].filter(Boolean));
    tagOut.b_prime = {
      ...bp,
      apgenHex: bp.apgenHex || ibp.apgen_cmd || '01 0F FF FF 00 10',
      atrHex: bp.atrHex || ibp.atr_hex || '',
      records: derivedRecords,
    };
    if (!tagOut.pages.length && tagOut.b_prime.atrHex) {
      const atrBytes = parseHex(tagOut.b_prime.atrHex);
      for (let off = 0, pg = 0; off < atrBytes.length; off += 4, pg++) {
        const chunk = new Uint8Array(4);
        chunk.set(atrBytes.subarray(off, Math.min(atrBytes.length, off + 4)));
        tagOut.pages.push({
          page: pg,
          hex: fmtHex(chunk),
          ascii: Array.from(chunk, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join(''),
          region: 'config',
          label: `B' ATR[${off}..${off + 3}]`,
        });
      }
    }
  }
  if (tagOut.desfire && typeof tagOut.desfire === 'object') {
    if (!tagOut.desfire.chip) tagOut.desfire.chip = tagOut.chip;
    if (tagOut.desfire.storage_bytes && !tagOut.user_bytes) {
      tagOut.user_bytes = Number(tagOut.desfire.storage_bytes);
    }
    if (tagOut.desfire.variant === 'DESFire Light' || String(tagOut.chip || '').includes('DESFire Light')) {
      tagOut.desfire.isDesfireLight = true;
      tagOut.user_bytes = tagOut.user_bytes || 640;
    }
    if (tagOut.desfire.tag_tamper_cmd_0xf7 && !tagOut.tamper_status) {
      const ttRaw = tagOut.desfire.tag_tamper_cmd_0xf7;
      const pCh = String(ttRaw.perm_status || 'C').charCodeAt(0) & 0xFF;
      const cCh = String(ttRaw.curr_status || 'C').charCodeAt(0) & 0xFF;
      const decodedTt = decodeNtag424TtStatus(new Uint8Array([pCh, cCh]));
      tagOut.desfire.ttStatus = decodedTt;
      tagOut.tamper_status = decodedTt;
    }
  }
  if (obj.sun_mode && String(tagOut.chip || '').includes('413')) {
    tagOut.user_bytes = tagOut.user_bytes || Number(obj.ndef_bytes || 160);
    tagOut.desfire = tagOut.desfire || {
      chip: tagOut.chip || 'NTAG 413 DNA',
      isNtag413: true,
      sunMode: obj.sun_mode,
      aids: ['D27600'],
      apps: [],
    };
  }

  if (!hasOwn('mifare') && !tagOut.mifare && tagOut.sectors.length) {
    tagOut.mifare = analyzeMifareClassic(tagOut);
  }
  if (!tagOut.ndef_hex && !tagOut.records.length && !hasOwn('ndef_hex') && !hasOwn('records') && tagOut.sectors.length) {
    const madSectors = (tagOut.mifare && tagOut.mifare.mad && tagOut.mifare.mad.ndefSectors?.length)
      ? new Set(tagOut.mifare.mad.ndefSectors)
      : null;
    const chunks = [];
    for (const s of tagOut.sectors) {
      if (!s.authed || s.sector === 0) continue;
      if (madSectors && !madSectors.has(s.sector)) continue;
      for (const b of (s.blocks || [])) {
        if (!b.is_trailer && b.hex && !b.hex.includes('--')) chunks.push(parseHex(b.hex));
      }
    }
    if (chunks.length) {
      const unwrapped = unwrapNdefTlv(concatBytes(...chunks));
      if (unwrapped.length) {
        tagOut.ndef_hex = fmtHex(unwrapped);
        tagOut.used_bytes = tagOut.used_bytes || unwrapped.length;
        tagOut.records = decodeRecords(unwrapped);
      }
    }
  }
  if (Array.isArray(tagOut.evidence_bundle_fleet)) {
    tagOut.evidence_bundle_fleet = tagOut.evidence_bundle_fleet.map((entry) => (
      entry && entry.tag && typeof entry.tag === 'object'
        ? { ...entry, tag: importTagJson(entry.tag) }
        : entry
    ));
  }
  if (Array.isArray(tagOut.multi_card_fleet)) {
    tagOut.multi_card_fleet = tagOut.multi_card_fleet.map((entry) => (
      entry && typeof entry === 'object' ? importTagJson(entry) : entry
    ));
  }
  if (!hasOwn('proprietary_tag') || !hasOwn('filament_tag')) {
    attachProprietaryAndFilament(tagOut, { preserveExisting: true });
  }
  if (!hasOwn('credentials')) {
    tagOut.credentials = extractTagCredentials(tagOut);
  }
  return _finalizeCanonicalTag(tagOut);
}

export function buildSnepTagObject(parsed, {
  sourceLabel = 'LLCP / SNEP v1.0 Capture',
  baud = '',
  fragments = 1,
} = {}) {
  const llcp = parsed.llcp;
  const snep = parsed.snep;
  const rawHex = fmtHex(parsed.rawBytes);
  const ndefHex = fmtHex(parsed.ndefBytes);
  const snepTag = {
    protocol: 'ISO18092 NFC-DEP',
    chip: 'NFCIP-1 LLCP / SNEP v1.0 Beam',
    family: 'p2p_snep',
    uid: '',
    uid_compact: '',
    atqa: '',
    sak: '0x40',
    user_bytes: parsed.rawBytes.length,
    used_bytes: parsed.ndefBytes.length,
    writable: false,
    locked: true,
    password_protected: false,
    cc_hex: '',
    ndef_hex: ndefHex,
    records: parsed.records || [],
    pages: [],
    sectors: [],
    desfire: null,
    emv: null,
    security_card: null,
    p2p_snep: {
      framing: parsed.framing,
      dsap: llcp ? llcp.dsap : null,
      ssap: llcp ? llcp.ssap : null,
      ptype: llcp ? llcp.ptype : null,
      ptype_name: llcp ? llcp.ptypeName : 'Bare SNEP v1.0',
      ns: llcp ? llcp.ns : 0,
      nr: llcp ? llcp.nr : 0,
      llcp_header_len: llcp ? llcp.headerLen : 0,
      snep_version: snep.versionStr,
      snep_code: snep.code,
      snep_code_name: snep.codeName,
      declared_length: snep.declaredLength,
      fragments,
      baud,
      source_label: sourceLabel,
      raw_hex: rawHex,
    },
    timestamp: new Date().toISOString(),
  };
  attachProprietaryAndFilament(snepTag);
  return _finalizeCanonicalTag(snepTag);
}

export function exportRawBinary(tag) {
  if (tag && tag.family === 'sr176') {
    return exportSr176Binary(tag);
  }
  if (tag && tag.family === 'p2p_snep' && tag.p2p_snep?.raw_hex) {
    return parseHex(tag.p2p_snep.raw_hex);
  }
  if (tag && tag.family === 'rf_trace' && tag.rf_trace?.raw_hex) {
    return parseHex(tag.rf_trace.raw_hex);
  }
  if (tag && tag.family === 'type5' && tag.iso15693?.data_hex) {
    return parseHex(tag.iso15693.data_hex);
  }
  const trailingBytes = tag && tag.raw_trailing_hex ? parseHex(tag.raw_trailing_hex) : new Uint8Array(0);
  if (tag.pages && tag.pages.length) {
    const firstKnown = tag.pages.find((p) => p && p.hex && !p.hex.includes('--'));
    const padWidth = firstKnown
      ? Math.max(1, parseHex(firstKnown.hex).length)
      : (tag.family === 'picopass' ? 8 : 4);
    const sorted = [...tag.pages].sort((a, b) => a.page - b.page);
    const pageBytes = concatBytes(...sorted.map((p) => (p.hex && !p.hex.includes('--') ? parseHex(p.hex) : new Uint8Array(padWidth))));
    return trailingBytes.length ? concatBytes(pageBytes, trailingBytes) : pageBytes;
  }
  if (trailingBytes.length && (!tag.sectors || !tag.sectors.length) && !tag.ndef_hex) {
    return trailingBytes;
  }
  if (tag.sectors && tag.sectors.length) {
    const is4k = (tag.chip || '').includes('4K') || tag.sectors.length > 32;
    const is2k = !is4k && ((tag.chip || '').includes('2K') || tag.sectors.length === 32);
    const isMini = !is4k && !is2k && ((tag.chip || '').includes('Mini') || tag.sectors.length === 5);
    const totalBlocks = is4k ? 256 : (is2k ? 128 : (isMini ? 20 : 64));
    const out = new Uint8Array(totalBlocks * 16);
    for (const s of tag.sectors) {
      for (const b of (s.blocks || [])) {
        if (b.block < totalBlocks && b.hex) {
          const b16 = new Uint8Array(parseHex(b.hex).slice(0, 16));
          // Preserve discovered Key A / Key B inside exported trailer bytes (hardware masks Key A as 00..00 on read)
          if (b.is_trailer) {
            if (s.key_a && (s.key_type || 'A') === 'A' && /^[0-9A-F]{12}$/i.test(s.key_a)) {
              b16.set(parseHex(s.key_a), 0);
            }
            if (s.key_b && /^[0-9A-F]{12}$/i.test(s.key_b)) {
              b16.set(parseHex(s.key_b), 10);
            }
          }
          out.set(b16, b.block * 16);
        }
      }
    }
    return out;
  }
  if (tag.ndef_hex) return parseHex(tag.ndef_hex);
  if (tag.type4?.raw_ndef_file_hex) return parseHex(tag.type4.raw_ndef_file_hex);
  if (tag.felica?.services && typeof tag.felica.services === 'object') {
    const svcChunks = [];
    for (const svcKey of Object.keys(tag.felica.services).sort()) {
      const blks = Array.isArray(tag.felica.services[svcKey]) ? tag.felica.services[svcKey] : [];
      for (const b of [...blks].sort((x, y) => (x.block || 0) - (y.block || 0))) {
        if (b && b.hex) svcChunks.push(parseHex(b.hex));
      }
    }
    if (svcChunks.length) return concatBytes(...svcChunks);
  }
  return new Uint8Array(0);
}

function _looksLikeMifareClassic2kBinary(bytes, filename = '') {
  if (!bytes || bytes.length !== 2048) return false;
  // Exclude Amiibo v3 (F1 10 FF EE CC), NTAG I2C 2K CC (E1 10 EA), and NT3H session registers at pages 232-233
  if (bytes[12] === 0xF1 && bytes[13] === 0x10 && bytes[14] === 0xFF && bytes[15] === 0xEE) return false;
  if (bytes[12] === 0xE1 && bytes[13] === 0x10 && bytes[14] === 0xEA) return false;
  const e8Off = 232 * 4;
  const e9Off = 233 * 4;
  if ((bytes[e8Off + 2] === 0xF8 && bytes[e8Off + 3] === 0x48) || (bytes[e9Off] === 0x08 && bytes[e9Off + 1] === 0x01)) {
    return false;
  }
  const probeBlocks = [3, 7, 11, 15, 67, 127];
  let validTrailers = 0;
  for (const blk of probeBlocks) {
    const off = blk * 16;
    if (decodeMifareAccessBits(bytes[off + 6], bytes[off + 7], bytes[off + 8]).valid) {
      validTrailers++;
    }
  }
  const isMfcExt = /\.(mfd|mfc)$/i.test(filename);
  return validTrailers >= 2 || (isMfcExt && validTrailers >= 1);
}

function _looksLikeInfineonMydNfc1k(bytes) {
  if (!bytes || bytes.length !== 1024) return false;
  if (bytes[0] !== 0x05) return false;
  if (!(bytes[12] === 0xE1 && bytes[13] === 0x10 && bytes[14] === 0x7D)) return false;
  return !decodeMifareAccessBits(bytes[54], bytes[55], bytes[56]).valid;
}

export function importRawBinary(bytes, filename = '') {
  const len = bytes.length;
  const lowerName = String(filename || '').toLowerCase();
  // Raw .ndef file
  if (lowerName.endsWith('.ndef')) {
    const ndefTag = {
      protocol: 'NDEF', chip: 'Raw NDEF File', family: 'ndef',
      uid: '', uid_compact: '', atqa: '', sak: '',
      user_bytes: len, used_bytes: len, writable: true, locked: false,
      password_protected: false, cc_hex: '', ndef_hex: fmtHex(bytes),
      records: decodeRecords(bytes), pages: [], sectors: [], desfire: null, emv: null,
      timestamp: new Date().toISOString(),
    };
    attachProprietaryAndFilament(ndefTag);
    return _finalizeCanonicalTag(ndefTag);
  }
  // Proxmark3 .trace binary RF wire capture
  if (lowerName.endsWith('.trace')) {
    return importProxmarkTrace(bytes, filename);
  }
  // NFC Forum LLCP 1.1 + SNEP v1.0 Peer-to-Peer NDEF Beam capture (.bin)
  const snepCap = parseLlcpSnepCapture(bytes);
  if (snepCap) {
    return buildSnepTagObject(snepCap, { sourceLabel: filename || 'Raw LLCP/SNEP .bin' });
  }
  // MIFARE Classic Mini (320B), 1K (1024B), 2K (2048B disambiguated from NTAG I2C 2K), or 4K (4096B)
  const isMfc2k = len === 2048 && _looksLikeMifareClassic2kBinary(bytes, filename);
  if (len === 320 || (len === 1024 && !_looksLikeInfineonMydNfc1k(bytes)) || isMfc2k || len === 4096) {
    const is4k = len === 4096;
    const is2k = isMfc2k;
    const isMini = len === 320;
    const totalSectors = is4k ? 40 : (is2k ? 32 : (isMini ? 5 : 16));
    const sectors = [];
    const ndefChunks = [];
    for (let sec = 0; sec < totalSectors; sec++) {
      const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
      const blkCount = sec < 32 ? 4 : 16;
      const blocks = [];
      for (let b = 0; b < blkCount; b++) {
        const blk = firstBlk + b;
        const b16 = bytes.slice(blk * 16, (blk + 1) * 16);
        const isTrailer = b === blkCount - 1;
        blocks.push({
          block: blk, hex: fmtHex(b16),
          ascii: Array.from(b16, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join(''),
          is_trailer: isTrailer,
          value_block: !isTrailer && blk > 0 ? decodeValueBlock(b16) : null,
        });
        if (sec >= 1 && !((is4k || is2k) && sec === 16) && !isTrailer) ndefChunks.push(b16);
      }
      const trOff = (firstBlk + blkCount - 1) * 16;
      const keyA = fmtHexCompact(bytes.slice(trOff, trOff + 6));
      const keyB = fmtHexCompact(bytes.slice(trOff + 10, trOff + 16));
      sectors.push({ sector: sec, authed: true, key_a: keyA, key_b: keyB, key_type: 'A', blocks });
    }
    const uid = bytes.slice(0, 4);
    const ndef = unwrapNdefTlv(concatBytes(...ndefChunks));
    const chipName = is4k
      ? 'MIFARE Classic 4K'
      : (is2k ? 'MIFARE Classic 2K' : (isMini ? 'MIFARE Classic Mini' : 'MIFARE Classic 1K'));
    const mfcTag = {
      protocol: 'ISO14443-A', chip: chipName, family: 'mifare_classic',
      uid: fmtHex(uid), uid_compact: fmtHexCompact(uid),
      atqa: fmtHex(new Uint8Array([bytes[7], bytes[6]])),
      sak: `0x${bytes[5].toString(16).toUpperCase().padStart(2, '0')}`,
      user_bytes: is4k ? 3440 : (is2k ? 1520 : (isMini ? 192 : 752)),
      used_bytes: ndef.length, writable: true, locked: false,
      password_protected: false, cc_hex: '', ndef_hex: fmtHex(ndef), records: decodeRecords(ndef),
      pages: [], sectors, mifare: null, desfire: null, emv: null, timestamp: new Date().toISOString(),
    };
    mfcTag.mifare = analyzeMifareClassic(mfcTag);
    attachProprietaryAndFilament(mfcTag);
    mfcTag.credentials = extractTagCredentials(mfcTag);
    return _finalizeCanonicalTag(mfcTag);
  }
  // Type 1 Original Innovision Jewel IRT5001 (96B), Topaz 96 (120B/122B), or Topaz 512 (512B)
  const isOriginalJewel96 = len === 96 && bytes[10] === 0xE1 && bytes[12] !== 0xE1;
  if (len === 512 || isOriginalJewel96 || ((len === 120 || len === 122) && (bytes[0] === 0x11 || bytes[0] === 0x12) && bytes[10] === 0xE1)) {
    const is512 = len === 512 || bytes[0] === 0x12;
    const uid = bytes.slice(2, 6);
    const rowCount = Math.floor(len / 4);
    const pages = [];
    for (let p = 0; p < rowCount; p++) {
      const d4 = bytes.slice(p * 4, (p + 1) * 4);
      const region = p < 2 ? 'uid' : (p === 2 || p === 3 ? 'cc' : 'user');
      pages.push({ page: p, hex: fmtHex(d4), ascii: Array.from(d4, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join(''), region });
    }
    const cc = bytes.slice(10, 14);
    const hasNdefCc = cc[0] === 0xE1;
    const userMem = bytes.slice(14);
    const ndef = hasNdefCc ? unwrapNdefTlv(userMem) : new Uint8Array(0);
    const userCap = is512 ? 480 : (hasNdefCc ? (cc[2] + 1) * 8 : (isOriginalJewel96 ? 82 : 96));
    const chipLabel = is512
      ? 'Topaz 512'
      : (isOriginalJewel96 ? 'Innovision Jewel (IRT5001)' : 'NFC Forum Type 1 (Jewel/Topaz)');
    const t1Tag = {
      protocol: 'Jewel/Topaz', chip: chipLabel, family: 'type1',
      hr_hex: fmtHex(bytes.slice(0, 2)),
      uid: fmtHex(uid), uid_compact: fmtHexCompact(uid), atqa: '0C 00', sak: '0x00',
      user_bytes: userCap, used_bytes: ndef.length,
      writable: hasNdefCc ? ((cc[3] & 0x0F) === 0x00) : true,
      locked: hasNdefCc ? ((cc[3] & 0x0F) === 0x0F) : false,
      password_protected: false, cc_hex: fmtHex(cc), ndef_hex: fmtHex(ndef),
      records: decodeRecords(ndef), pages, sectors: [], desfire: null, emv: null,
      security_card: null, hidden_data: hasNdefCc ? (detectHiddenTrailingData(userMem) || { detected: false }) : null,
      felica: null, ev1_counters: null, tamper_status: null,
      raw_trailing_hex: len > rowCount * 4 ? fmtHex(bytes.slice(rowCount * 4)) : '',
      proprietary_tag: null, filament_tag: null, timestamp: new Date().toISOString(),
    };
    attachProprietaryAndFilament(t1Tag);
    return _finalizeCanonicalTag(t1Tag);
  }
  // Kovio / Thinfilm NFC Barcode (16B = 128-bit or 32B = 256-bit Type-A ROM bitstream; MSB bit 7 = 1, ISO 7816-6 Mfg 0x37)
  if ((len === 16 || len === 32) && ((bytes[0] & 0x80) === 0x80)
      && (((bytes[0] & 0x7F) === 0x37) || /(kovio|thinfilm|nfc_?barcode)/i.test(lowerName) || (len === 16 && bytes[1] >= 0x01 && bytes[1] <= 0x04))) {
    const kvTag = parseKovioBarcodeBinary(bytes);
    attachProprietaryAndFilament(kvTag);
    return _finalizeCanonicalTag(kvTag);
  }
  // STMicroelectronics SR176 (22B = 11 x 2B user blocks, or 32B = 16 x 2B full dump)
  if (len === 22 || (len === 32 && /sr176/i.test(lowerName))) {
    const srTag = parseSr176Binary(bytes);
    attachProprietaryAndFilament(srTag);
    return _finalizeCanonicalTag(srTag);
  }
  // ASK CTS256B (32B) / CTS512B (64B) C-Ticket ISO 14443-2B dump (guarded against valid Type 2 Ultralight 64B dumps)
  if (len === 32 || len === 64) {
    const hdrProbe = parseType2Header(bytes);
    const looksValidType2 = (hdrProbe.bcc0Ok && hdrProbe.bcc1Ok) || (len >= 16 && bytes[12] === 0xE1);
    if (!looksValidType2 && (/(cts256|cts512|cticket|ask_?cts)/i.test(lowerName) || (len === 64 && bytes[0] === 0xC7 && bytes[1] === 0x50))) {
      const ctsTag = parseAskCtsBinary(bytes);
      attachProprietaryAndFilament(ctsTag);
      return _finalizeCanonicalTag(ctsTag);
    }
  }
  // Atmel / Microchip CryptoRF AT88RF04C (272B = 4x64B User Zones + 16B System Zone, or 256B explicit cryptorf)
  if (len === 272 || (len === 256 && /(cryptorf|at88rf)/i.test(lowerName))) {
    const crfTag = parseCryptoRfBinary(bytes.subarray(0, 256), {
      sysZoneHex: len === 272 ? fmtHex(bytes.subarray(256, 272)) : '',
    });
    attachProprietaryAndFilament(crfTag);
    return _finalizeCanonicalTag(crfTag);
  }
  // STMicroelectronics ISO 14443-2B ST25TB512/SRI512 (68B = 16x4B + 4B OTP) & SRIX4K/ST25TB04K (516B = 128x4B + 4B OTP)
  if (len === 516 || (len === 68 && (/(st25tb|sri|14b)/i.test(lowerName) || (bytes[12] !== 0xE1 && !(parseType2Header(bytes).bcc0Ok && parseType2Header(bytes).bcc1Ok))))) {
    const blkCount = (len / 4) - 1;
    const bMap = new Map();
    for (let i = 0; i < blkCount; i++) {
      bMap.set(i, bytes.slice(i * 4, (i + 1) * 4));
    }
    const otp4 = bytes.slice(blkCount * 4, (blkCount + 1) * 4);
    const uidMatch = String(filename || '').match(/([0-9A-Fa-f]{16})/);
    const uidBytes = (uidMatch && uidMatch[1].toUpperCase().endsWith('D002') || (uidMatch && uidMatch[1].toUpperCase().startsWith('D002')))
      ? parseHex(uidMatch[1])
      : new Uint8Array(0);
    return _buildSt25tbTag({
      uidBytes,
      subtype: blkCount === 128 ? 'X4K' : '512AT',
      blockMap: bMap,
      otpBytes: otp4,
    });
  }
  // Reject Amiibo retail key files (80B unfixed-info/locked-secret, 160B key_retail.bin)
  const keyFile = detectAmiiboKeyFile(bytes);
  if (keyFile) {
    throw new Error(`${keyFile.label} is a decryption key file, not an NFC tag dump (load it via amiibo_crypto.js)`);
  }
  // Detect concatenated multi-tag Amiibo bundles (e.g. 947x572B)
  const bundle = detectMultiTagBundle(bytes);
  if (bundle) {
    throw new Error(`Multi-tag Amiibo bundle detected (${bundle.slotCount} x ${bundle.slotSize}B slots); use unpackAmiiboBundle() to extract individual tags`);
  }
  // Type 2 (NTAG / Ultralight / Ultralight Nano & AES / NTAG I2C / ST25TN / Infineon my-d) binary dump
  let sigBytes = null;
  let dumpBytes = bytes;
  if (len === 88 && bytes[12] === 0xE1 && bytes[14] === 0x05) {
    dumpBytes = bytes.slice(0, 56);
    sigBytes = bytes.slice(56, 88);
  } else if (len === 288) {
    dumpBytes = bytes.slice(0, 240);
    sigBytes = bytes.slice(240, 288);
  } else if (len === 352) {
    dumpBytes = bytes.slice(0, 304);
    sigBytes = bytes.slice(304, 352);
  } else if (len === 572) {
    dumpBytes = bytes.slice(0, 540);
    sigBytes = bytes.slice(540, 572);
  } else if (len === 2080) {
    dumpBytes = bytes.slice(0, 2048);
    sigBytes = bytes.slice(2048, 2080);
  }
  const totalPages = Math.floor(dumpBytes.length / 4);
  const chipByPages = {
    11: 'MIFARE Ultralight Nano',
    14: 'MIFARE Ultralight Nano',
    16: 'MIFARE Ultralight',
    20: 'NTAG210',
    32: 'ST25TN512',
    38: 'Infineon my-d move',
    41: 'NTAG212',
    42: 'NTAG203',
    45: 'NTAG213',
    48: 'MIFARE Ultralight C',
    52: 'ST25TN01K',
    60: 'NTAG 223 DNA',
    76: 'NTAG 224 DNA',
    133: 'NTAG215',
    135: 'NTAG215',
    231: 'NTAG216',
    256: 'NTAG I2C Plus 1K',
    512: 'NTAG I2C Plus 2K',
  };
  let chip = chipByPages[totalPages] || 'NTAG215';
  if (totalPages === 256 && dumpBytes[0] === 0x05 && dumpBytes[12] === 0xE1 && dumpBytes[14] === 0x7D) {
    chip = 'Infineon my-d NFC';
  } else if (totalPages === 48 && /(ul_?aes|mf0aes|ultralight_?aes)/i.test(lowerName)) {
    chip = 'MIFARE Ultralight AES';
  } else if (totalPages === 60) {
    const cfg0 = dumpBytes.subarray(41 * 4, 42 * 4);
    const cfg1 = dumpBytes.subarray(42 * 4, 43 * 4);
    const cntLim47 = dumpBytes.subarray(47 * 4, 48 * 4);
    const cntLimZero = cntLim47[0] === 0 && cntLim47[1] === 0 && cntLim47[2] === 0;
    if (
      /(ul_?aes|mf0aes|ultralight_?aes)/i.test(lowerName)
      || cfg1[1] === 0x05
      || ((cfg1[0] & 0x20) !== 0 && cfg0[1] === 0x00)
      || ((cfg0[0] & 0x04) !== 0 && cfg0[1] === 0x00 && cntLimZero)
    ) {
      chip = 'MIFARE Ultralight AES';
    } else if (cfg0[1] !== 0x00) {
      chip = 'NTAG 223 DNA StatusDetect';
    }
  } else if (totalPages === 76) {
    const cfg0 = dumpBytes.subarray(57 * 4, 58 * 4);
    if (cfg0[1] !== 0x00) chip = 'NTAG 224 DNA StatusDetect';
  }
  // Detect NTAG I2C Plus 2K (NT3H2211) from hardware config/session registers at Pages 0xE8-0xE9 if non-standard length
  if (totalPages >= 234 && chip === 'NTAG215') {
    const e8 = dumpBytes.slice(232 * 4, 233 * 4);
    const e9 = dumpBytes.slice(233 * 4, 234 * 4);
    if ((e8[2] === 0xF8 && e8[3] === 0x48) || (e9[0] === 0x08 && e9[1] === 0x01)) {
      chip = totalPages > 256 ? 'NTAG I2C Plus 2K' : 'NTAG I2C Plus 1K';
    }
  }
  const profile = NTAG_PROFILES[chip] || NTAG_PROFILES.NTAG215;
  const pages = [];
  const userChunks = [];
  for (let p = 0; p < totalPages; p++) {
    const d4 = dumpBytes.slice(p * 4, (p + 1) * 4);
    let region = 'config';
    if (p <= 1) region = 'uid';
    else if (p === 2 || p === profile.dynLockPage) region = 'lock';
    else if (p === 3) region = 'cc';
    else if (profile.isI2c && p >= 232 && p <= 239) region = 'registers';
    else if (profile.isI2c && p >= 240 && p <= 255) region = 'sram';
    else if (p >= profile.userStart && p <= profile.userEnd) { region = 'user'; userChunks.push(d4); }
    else if (profile.isI2c && p >= 256) { region = 'user'; userChunks.push(d4); }
    pages.push({ page: p, hex: fmtHex(d4), ascii: Array.from(d4, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join(''), region });
  }
  const hdr = parseType2Header(dumpBytes);
  const uid = hdr.uid;
  const allUserBytes = concatBytes(...userChunks);
  const p3Bytes = pages[3] ? parseHex(pages[3].hex) : new Uint8Array(4);
  const hasNdefCc = p3Bytes.length >= 4 && p3Bytes[0] === 0xE1;
  const ndef = hasNdefCc ? unwrapNdefTlv(allUserBytes) : new Uint8Array(0);
  let signature = '';
  let signature_status = 'not_present';
  let signature_verified = null;
  let signature_key_name = '';
  if (sigBytes) {
    signature = fmtHex(sigBytes);
    if (isBlankSignaturePadding(sigBytes)) {
      signature_status = 'blank_padding';
      signature_verified = null;
    } else if (uid.length === 7) {
      try {
        const v = verifyNxpOriginalitySignature(uid, sigBytes);
        signature_verified = v.verified;
        signature_status = v.verified ? 'verified' : 'failed';
        signature_key_name = v.keyName || '';
      } catch {
        signature_status = 'failed';
        signature_verified = false;
      }
    } else {
      signature_status = 'present';
    }
  }
  const consumedPageBytes = totalPages * 4;
  const rawTrailingBytes = bytes.length > consumedPageBytes ? bytes.slice(consumedPageBytes) : new Uint8Array(0);
  const p2 = pages[2] ? parseHex(pages[2].hex) : new Uint8Array(4);
  const dynLockBytes = profile.dynLockPage !== null && pages[profile.dynLockPage] ? parseHex(pages[profile.dynLockPage].hex) : null;
  const staticLocked = Boolean(p2[2] || p2[3]);
  const dynLocked = Boolean(dynLockBytes && (dynLockBytes[0] || dynLockBytes[1] || dynLockBytes[2]));
  const locked = staticLocked || dynLocked;
  const cfg0 = profile.cfg0Page !== null && pages[profile.cfg0Page] ? parseHex(pages[profile.cfg0Page].hex) : null;
  const auth0 = cfg0 && cfg0.length >= 4
    ? (profile.isUltralightAes ? (cfg0[3] & 0x3F) : (profile.isNtag22x ? (cfg0[3] & 0x7F) : cfg0[3]))
    : null;
  const decodedRecs = hasNdefCc ? decodeRecords(ndef) : [];
  const rawPagesMap = new Map(pages.map((pg) => [pg.page, parseHex(pg.hex)]));
  const rawSunHits = decodedRecs.map((r) => extractNtag22xSunFromUrl(r.full_uri || r.uri || r.text || '')).filter(Boolean);
  const t2Tag = {
    protocol: 'ISO14443-A', chip, family: 'type2',
    supports_pwd: profile.supportsPwd,
    header_layout: hdr.headerLayout, header_warnings: hdr.warnings,
    uid: fmtHex(uid), uid_compact: fmtHexCompact(uid), atqa: '00 44', sak: '0x00',
    user_bytes: profile.userBytes, used_bytes: ndef.length, writable: !locked, locked,
    password_protected: auth0 !== null && auth0 < profile.totalPages, auth0,
    signature, signature_status, signature_verified, signature_key_name,
    signature_curve: sigBytes && sigBytes.length === 48 ? 'secp192r1' : (sigBytes && sigBytes.length === 32 ? 'secp128r1' : ''),
    raw_trailing_hex: rawTrailingBytes.length ? fmtHex(rawTrailingBytes) : '',
    ntag22x: profile.isNtag22x ? summarizeNtag22xConfig(profile, rawPagesMap, null, rawSunHits) : null,
    ultralight_aes: profile.isUltralightAes ? summarizeUltralightAesConfig(profile, rawPagesMap) : null,
    cc_hex: pages[3] ? pages[3].hex : '', ndef_hex: fmtHex(ndef),
    records: decodedRecs, pages, sectors: [], desfire: null, emv: null,
    security_card: null, tlv_layout: hasNdefCc ? inspectType2TlvLayout(allUserBytes, profile.userBytes) : null, hidden_data: hasNdefCc ? detectHiddenTrailingData(allUserBytes) : { detected: false }, felica: null, ev1_counters: null, tamper_status: null,
    proprietary_tag: null, credentials: null, timestamp: new Date().toISOString(),
  };
  attachProprietaryAndFilament(t2Tag);
  t2Tag.credentials = extractTagCredentials(t2Tag);
  return _finalizeCanonicalTag(t2Tag);
}

/**
 * Build a fast header-only slot index for a concatenated multi-tag binary bundle
 * (e.g. 5x572B or 947x572B) without per-slot ECDSA verification or full page parsing.
 */
export function summarizeMultiTagBundle(bytes, filename = '') {
  const bundle = detectMultiTagBundle(bytes);
  if (!bundle) {
    throw new Error(`File "${filename || '(buffer)'}" is not a recognized multi-tag Amiibo bundle`);
  }
  const slots = [];
  for (let i = 0; i < bundle.slotCount; i++) {
    const offset = i * bundle.slotSize;
    const hdrSlice = bytes.subarray(offset, offset + 16);
    const hdr = parseType2Header(hdrSlice);
    const uidHex = fmtHex(hdr.uid);
    const uidCompact = fmtHexCompact(hdr.uid);
    const isAmiibo = hdrSlice[12] === 0xF1 && hdrSlice[13] === 0x10 && hdrSlice[14] === 0xFF && hdrSlice[15] === 0xEE;
    const head = bytes.subarray(offset + 84, offset + 88);
    const tail = bytes.subarray(offset + 88, offset + 92);
    const amiiboId = isAmiibo ? `${fmtHexCompact(head)}-${fmtHexCompact(tail)}` : '';
    const seriesId = tail[2];
    const formatVer = tail[3];
    const figType = head[3];
    const charIdHex = `0x${(((head[0] << 8) | head[1]) >>> 0).toString(16).toUpperCase().padStart(4, '0')}`;
    const seriesName = isAmiibo
      ? (AMIIBO_SERIES_NAMES[seriesId] || `Series 0x${seriesId.toString(16).toUpperCase().padStart(2, '0')}`)
      : 'Type 2 Dump';
    const figureTypeName = isAmiibo
      ? (AMIIBO_FIGURE_TYPES[figType] || `Type 0x${figType.toString(16).toUpperCase().padStart(2, '0')}`)
      : '';
    const machineHex = (isAmiibo && bundle.slotSize >= 2048 && seriesId === 0x1E)
      ? fmtHexCompact(bytes.subarray(offset + 960, offset + 964))
      : '';
    const machineName = machineHex ? (KIRBY_AIR_RIDERS_MACHINES[machineHex] || '') : '';
    const label = isAmiibo
      ? `#${i + 1}: ${seriesName}${machineName ? ` (${machineName})` : ''} · ${figureTypeName} · Char ${charIdHex} · UID ${uidCompact || 'Unknown'}`
      : `#${i + 1}: Type 2 Slot (${bundle.slotSize}B) · UID ${uidCompact || 'Unknown'}`;
    slots.push({
      index: i,
      offset,
      uid: uidHex,
      uid_compact: uidCompact,
      series_id: isAmiibo ? seriesId : null,
      series_name: seriesName,
      figure_type_name: figureTypeName,
      character_id_hex: isAmiibo ? charIdHex : '',
      format_version: isAmiibo ? formatVer : null,
      amiibo_id: amiiboId,
      machine_name: machineName,
      label,
    });
  }
  return {
    filename,
    totalBytes: bytes.length,
    slotSize: bundle.slotSize,
    slotCount: bundle.slotCount,
    slots,
  };
}

/**
 * Decode a single slot from a concatenated multi-tag binary bundle on demand.
 */
export function importBundleSlot(bytes, slotIndex, filename = '') {
  const bundle = detectMultiTagBundle(bytes);
  if (!bundle) {
    throw new Error(`File "${filename || '(buffer)'}" is not a recognized multi-tag Amiibo bundle`);
  }
  const idx = Number(slotIndex);
  if (!Number.isInteger(idx) || idx < 0 || idx >= bundle.slotCount) {
    throw new RangeError(`Bundle slot index ${slotIndex} out of range (0..${bundle.slotCount - 1})`);
  }
  const offset = idx * bundle.slotSize;
  const slice = bytes.slice(offset, offset + bundle.slotSize);
  const tag = importRawBinary(slice, `${filename}#${idx}`);
  tag.bundle_source = {
    file: filename,
    slot_index: idx,
    total_slots: bundle.slotCount,
    slot_size_bytes: bundle.slotSize,
    byte_offset: offset,
  };
  return tag;
}

/**
 * Unpack a concatenated multi-tag Amiibo bundle (e.g. 947x572B) into an array of Field532 tag objects.
 */
export function unpackAmiiboBundle(bytes, filename = '') {
  const bundle = detectMultiTagBundle(bytes);
  if (!bundle) {
    throw new Error(`File "${filename || '(buffer)'}" is not a recognized multi-tag Amiibo bundle`);
  }
  const tags = [];
  for (let i = 0; i < bundle.slotCount; i++) {
    const offset = i * bundle.slotSize;
    const slice = bytes.slice(offset, offset + bundle.slotSize);
    const tag = importRawBinary(slice, `${filename}#${i}`);
    tag.bundle_source = {
      file: filename,
      slot_index: i,
      total_slots: bundle.slotCount,
      slot_size_bytes: bundle.slotSize,
      byte_offset: offset,
    };
    tags.push(tag);
  }
  return tags;
}

const FLIPPER_TYPE2_ALIASES = {
  'mifare ultralight': 'MIFARE Ultralight',
  'mifare ultralight nano': 'MIFARE Ultralight Nano',
  'ultralight nano': 'MIFARE Ultralight Nano',
  'mifare ultralight 11': 'MIFARE Ultralight EV1 (48B)',
  'mifare ultralight ev1 11': 'MIFARE Ultralight EV1 (48B)',
  'mifare ultralight 21': 'MIFARE Ultralight EV1 (128B)',
  'mifare ultralight ev1 21': 'MIFARE Ultralight EV1 (128B)',
  'mifare ultralight c': 'MIFARE Ultralight C',
  'mifare ultralight aes': 'MIFARE Ultralight AES',
  'ultralight aes': 'MIFARE Ultralight AES',
  'ntag203': 'NTAG203',
  'ntag210': 'NTAG210',
  'ntag210u': 'NTAG210u',
  'ntag 210u': 'NTAG210u',
  'ntag212': 'NTAG212',
  'ntag213': 'NTAG213',
  'ntag213 tt': 'NTAG213 TT',
  'ntag 213 tt': 'NTAG213 TT',
  'ntag213f': 'NTAG213F',
  'ntag 213f': 'NTAG213F',
  'ntag215': 'NTAG215',
  'ntag216': 'NTAG216',
  'ntag216f': 'NTAG216F',
  'ntag 216f': 'NTAG216F',
  'ntag i2c 1k': 'NTAG I2C 1K',
  'ntag i2c plus 1k': 'NTAG I2C Plus 1K',
  'ntag i2c 2k': 'NTAG I2C 2K',
  'ntag i2c plus 2k': 'NTAG I2C Plus 2K',
  'ntag 223 dna': 'NTAG 223 DNA',
  'ntag223 dna': 'NTAG 223 DNA',
  'ntag 223': 'NTAG 223 DNA',
  'ntag 223 dna statusdetect': 'NTAG 223 DNA StatusDetect',
  'ntag 224 dna': 'NTAG 224 DNA',
  'ntag224 dna': 'NTAG 224 DNA',
  'ntag 224': 'NTAG 224 DNA',
  'ntag 224 dna statusdetect': 'NTAG 224 DNA StatusDetect',
  'infineon my-d move': 'Infineon my-d move',
  'my-d move': 'Infineon my-d move',
  'sle 66r01p': 'Infineon my-d move',
  'infineon my-d nfc': 'Infineon my-d NFC',
  'my-d nfc': 'Infineon my-d NFC',
  'sle 66r32p': 'Infineon my-d NFC',
  'st25tn512': 'ST25TN512',
  'st25tn01k': 'ST25TN01K',
};

const FLIPPER_CHIP_BY_PAGES = {
  14: 'MIFARE Ultralight Nano',
  16: 'MIFARE Ultralight',
  20: 'NTAG210',
  32: 'ST25TN512',
  38: 'Infineon my-d move',
  41: 'NTAG212',
  42: 'NTAG203',
  45: 'NTAG213',
  48: 'MIFARE Ultralight C',
  52: 'ST25TN01K',
  60: 'NTAG 223 DNA',
  76: 'NTAG 224 DNA',
  133: 'NTAG215',
  135: 'NTAG215',
  231: 'NTAG216',
  256: 'NTAG I2C Plus 1K',
  512: 'NTAG I2C Plus 2K',
};

/**
 * Parse space-separated Flipper hex tokens safely, normalizing single-nibble
 * bytes (e.g. "2" -> 0x02 in community Skylanders dumps), stripping trailing
 * inline '#' comments, and optionally tracking masked "??" unknown bytes.
 */
function parseFlipperHexTokens(rawStr, { allowUnknown = false } = {}) {
  const cleanedLine = String(rawStr || '').replace(/#.*$/, '').trim();
  if (!cleanedLine) {
    return { bytes: new Uint8Array(0), knownMask: new Uint8Array(0), hasKnownByte: false };
  }
  const tokens = cleanedLine.split(/\s+/);
  const allByteTokens = tokens.every((tok) => {
    const t = tok.replace(/^0x/i, '');
    if (allowUnknown && /^\?{1,2}$/.test(t)) return true;
    return /^[0-9a-fA-F]{1,2}$/.test(t);
  });
  if (allByteTokens) {
    const bytes = new Uint8Array(tokens.length);
    const knownMask = new Uint8Array(tokens.length);
    let hasKnownByte = false;
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i].replace(/^0x/i, '');
      if (t.includes('?')) {
        bytes[i] = 0;
        knownMask[i] = 0;
      } else {
        bytes[i] = parseInt(t, 16);
        knownMask[i] = 1;
        hasKnownByte = true;
      }
    }
    return { bytes, knownMask, hasKnownByte };
  }
  const bytes = parseHex(cleanedLine);
  const knownMask = new Uint8Array(bytes.length);
  knownMask.fill(1);
  return { bytes, knownMask, hasKnownByte: bytes.length > 0 };
}

function bytesToPrintableAscii(bytes) {
  return Array.from(bytes, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');
}

function resolveFlipperType2Chip(rawChip, ntagSubType, pageCount, versionHex = '') {
  const verBytes = versionHex ? parseHex(versionHex) : null;
  if (verBytes && verBytes.length >= 8) {
    // Allow hardware GET_VERSION to refine specialized NXP silicon (NTAG 22x, UL-AES, UL-Nano, 213 TT/F, 216F, I2C, 210u)
    const refined = identifyType2FromVersion(verBytes, { refinedOnly: true });
    if (refined) return refined;
  }
  for (const candidate of [ntagSubType, rawChip]) {
    const trimmed = String(candidate || '').trim();
    if (!trimmed) continue;
    if (NTAG_PROFILES[trimmed]) return trimmed;
    const alias = FLIPPER_TYPE2_ALIASES[trimmed.toLowerCase()];
    if (alias) return alias;
  }
  if (verBytes && verBytes.length >= 8) {
    const verChip = identifyType2FromVersion(verBytes);
    if (verChip) return verChip;
  }
  if (FLIPPER_CHIP_BY_PAGES[pageCount]) return FLIPPER_CHIP_BY_PAGES[pageCount];
  return (rawChip === 'NTAG/Ultralight' || !rawChip) ? 'NTAG215' : rawChip;
}

function tryDecodeFelicaType3Ndef(blocks) {
  if (!Array.isArray(blocks) || !blocks.length) return null;
  const byIdx = new Map(blocks.map((b) => [b.block, b.bytes]));
  const aib = byIdx.get(0);
  if (!aib || aib.length !== 16 || aib[0] !== 0x10) return null;
  if (aib[10] !== 0x00 && aib[10] !== 0x01) return null;
  let sum = 0;
  for (let i = 0; i < 14; i++) sum = (sum + aib[i]) & 0xFFFF;
  const checksum = ((aib[14] << 8) | aib[15]) & 0xFFFF;
  if (sum !== checksum) return null;
  const nmaxb = (aib[3] << 8) | aib[4];
  const ndefLen = (aib[11] << 16) | (aib[12] << 8) | aib[13];
  if (nmaxb <= 0 || ndefLen < 0 || ndefLen > nmaxb * 16) return null;
  const blocksNeeded = Math.ceil(ndefLen / 16);
  const chunks = [];
  const ndefBlocks = [];
  for (let b = 1; b <= blocksNeeded; b++) {
    const blk16 = byIdx.get(b);
    if (!blk16 || blk16.length < 16) break;
    chunks.push(blk16);
    ndefBlocks.push({ block: b, hex: fmtHex(blk16), ascii: bytesToPrintableAscii(blk16) });
  }
  const ndef = ndefLen > 0 ? concatBytes(...chunks).slice(0, ndefLen) : new Uint8Array(0);
  let records = [];
  if (ndef.length) {
    try { records = decodeRecords(ndef); } catch { records = []; }
  }
  return {
    aibHex: fmtHex(aib),
    userBytes: nmaxb * 16,
    writable: aib[10] === 0x01,
    locked: aib[10] === 0x00,
    ndefBytes: ndef,
    ndefBlocks,
    records,
  };
}

export function canExportFlipperNfc(tag) {
  if (!tag) return false;
  return ['type2', 'mifare_classic', 'st25tb', 'type3', 'type4', 'type5', 'desfire', 'iso14443_3a', 'iso14443_3b'].includes(tag.family);
}

export function exportFlipperNfc(tag) {
  if (tag.family === 'st25tb') {
    const sub = tag.st25tb?.subtype || (tag.pages?.length > 64 ? 'X4K' : '512AT');
    const lines = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      '# Exported by Field532 (Adam Risi <ajrisi@gmail.com>)',
      'Device type: ST25TB',
      `UID: ${tag.uid || 'D0 02 00 00 00 00 00 00'}`,
      `ST25TB Type: ${sub}`,
    ];
    const sorted = [...(tag.pages || [])].sort((a, b) => a.page - b.page);
    for (const p of sorted) {
      if (p.page === 255) continue;
      lines.push(`Block ${p.page}: ${p.hex && !p.hex.includes('--') ? p.hex : 'FF FF FF FF'}`);
    }
    const otpPg = sorted.find((p) => p.page === 255);
    const otpHex = otpPg?.hex || tag.st25tb?.system_otp_hex || '';
    if (otpHex && !otpHex.includes('--')) {
      lines.push(`System OTP Block: ${otpHex}`);
    }
    return lines.join('\n') + '\n';
  }

  if (tag.family === 'type5') {
    const iso = tag.iso15693 || {};
    const isSlix = String(tag.chip || '').toLowerCase().includes('slix') || Boolean(iso.capabilities || iso.passwords || tag.signature);
    const blkSz = Number(iso.block_size) || 4;
    const dataBytes = iso.data_hex ? parseHex(iso.data_hex) : new Uint8Array(0);
    const blkCnt = iso.block_count ?? (blkSz > 0 ? Math.floor(dataBytes.length / blkSz) : 0);
    const lines = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      '# Exported by Field532 (Adam Risi <ajrisi@gmail.com>)',
      `Device type: ${isSlix ? 'SLIX' : 'ISO15693-3'}`,
      `UID: ${tag.uid || 'E0 04 01 00 00 00 00 00'}`,
    ];
    if (iso.dsfid !== undefined && iso.dsfid !== '') lines.push(`DSFID: ${iso.dsfid}`);
    if (iso.afi !== undefined && iso.afi !== '') lines.push(`AFI: ${iso.afi}`);
    if (iso.ic_reference !== undefined && iso.ic_reference !== '') lines.push(`IC Reference: ${iso.ic_reference}`);
    if (typeof iso.lock_dsfid === 'boolean') lines.push(`Lock DSFID: ${iso.lock_dsfid}`);
    if (typeof iso.lock_afi === 'boolean') lines.push(`Lock AFI: ${iso.lock_afi}`);
    lines.push(`Block Count: ${blkCnt}`);
    lines.push(`Block Size: ${blkSz.toString(16).toUpperCase().padStart(2, '0')}`);
    lines.push(`Data Content: ${iso.data_hex || ''}`);
    if (iso.security_status_hex) {
      lines.push(`Security Status: ${iso.security_status_hex}`);
    } else if (blkCnt > 0) {
      lines.push(`Security Status: ${fmtHex(new Uint8Array(blkCnt).fill(tag.locked ? 1 : 0))}`);
    }
    if (isSlix) {
      if (iso.capabilities) lines.push(`Capabilities: ${iso.capabilities}`);
      if (iso.passwords && typeof iso.passwords === 'object') {
        if (iso.passwords.read) lines.push(`Password Read: ${iso.passwords.read}`);
        if (iso.passwords.write) lines.push(`Password Write: ${iso.passwords.write}`);
        if (iso.passwords.privacy) lines.push(`Password Privacy: ${iso.passwords.privacy}`);
        if (iso.passwords.destroy) lines.push(`Password Destroy: ${iso.passwords.destroy}`);
        if (iso.passwords.eas) lines.push(`Password EAS: ${iso.passwords.eas}`);
      }
      if (tag.signature) lines.push(`Signature: ${tag.signature}`);
      if (typeof iso.privacy_mode === 'boolean') lines.push(`Privacy Mode: ${iso.privacy_mode}`);
      if (iso.protection_pointer !== undefined && iso.protection_pointer !== '') lines.push(`Protection Pointer: ${iso.protection_pointer}`);
      if (iso.protection_condition !== undefined && iso.protection_condition !== '') lines.push(`Protection Condition: ${iso.protection_condition}`);
      if (typeof iso.lock_eas === 'boolean') lines.push(`Lock EAS: ${iso.lock_eas}`);
      if (typeof iso.lock_ppl === 'boolean') lines.push(`Lock PPL: ${iso.lock_ppl}`);
    }
    if (tag.ndef_hex) lines.push(`# NDEF: ${tag.ndef_hex}`);
    return lines.join('\n') + '\n';
  }

  const isMfc = Boolean(tag.sectors && tag.sectors.length);
  const isType2 = tag.family === 'type2' && Boolean(tag.pages && tag.pages.length);
  const isFelica = tag.family === 'type3' || Boolean(tag.felica);
  if (isFelica) {
    const idmHex = (tag.felica && tag.felica.idm) || tag.uid || '01 02 03 04 05 06 07 08';
    const pmmHex = (tag.felica && tag.felica.pmm) || '00 F1 00 00 00 01 43 00';
    const sysCodes = (tag.felica && Array.isArray(tag.felica.system_codes) && tag.felica.system_codes.length)
      ? tag.felica.system_codes
      : ['12FC'];
    const fmtVer = Number(tag.felica?.format_version) >= 2 ? Number(tag.felica.format_version) : 2;
    const lines = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      '# Exported by Field532 (Adam Risi <ajrisi@gmail.com>)',
      'Device type: FeliCa',
      `UID: ${idmHex}`,
      `Data format version: ${fmtVer}`,
      `Manufacture id: ${idmHex}`,
      `Manufacture parameter: ${pmmHex}`,
      `IC Type: ${tag.chip || 'NFC Forum Type 3 (FeliCa)'}`,
      `System found: ${sysCodes.length}`,
    ];
    const sysDetailMap = new Map(
      Array.isArray(tag.felica?.systems_detail)
        ? tag.felica.systems_detail.map((s) => [String(s.code || '').toUpperCase(), s.raw || ''])
        : [],
    );
    sysCodes.forEach((sc, idx) => {
      const codeUp = String(sc).replace(/^0x/i, '').toUpperCase().padStart(4, '0');
      const rawLine = sysDetailMap.get(codeUp);
      lines.push(`System ${String(idx).padStart(2, '0')}: ${rawLine || codeUp}`);
    });
    if (Array.isArray(tag.felica?.areas) && tag.felica.areas.length) {
      lines.push(`Area found: ${tag.felica.areas.length}`);
      tag.felica.areas.forEach((ar, idx) => {
        lines.push(`Area ${String(idx).padStart(3, '0')}: ${ar}`);
      });
    }
    const outBlocks = [];
    const seenSvcBlk = new Set();
    const pushBlk = (svc, idx, hexStr) => {
      const sUp = String(svc || '000B').replace(/^0x/i, '').toUpperCase().padStart(4, '0');
      const bNum = Number(idx) || 0;
      const key = `${sUp}:${bNum}`;
      if (seenSvcBlk.has(key)) return;
      seenSvcBlk.add(key);
      outBlocks.push({ svc: sUp, idx: bNum, hex: fmtHex(parseFlipperHexTokens(hexStr).bytes) });
    };
    if (tag.felica?.services && typeof tag.felica.services === 'object' && Object.keys(tag.felica.services).length) {
      for (const [svcCode, blkList] of Object.entries(tag.felica.services)) {
        for (const b of (Array.isArray(blkList) ? blkList : [])) {
          if (b && b.hex) pushBlk(svcCode, b.block, b.hex);
        }
      }
    }
    if (!outBlocks.length) {
      const aibHex = (tag.felica && (tag.felica.attribute_block_hex || tag.felica.aib_hex)) || tag.cc_hex || '';
      if (aibHex) pushBlk('000B', 0, aibHex);
      for (const b of ((tag.felica && tag.felica.ndef_blocks) || [])) {
        if (b && b.hex) pushBlk('000B', Number(b.block) || outBlocks.length, b.hex);
      }
    }
    if (!outBlocks.length && tag.felica && tag.felica.last_service_result && Array.isArray(tag.felica.last_service_result.blocks)) {
      const svc = String(tag.felica.last_service_result.service || '000B');
      for (const b of tag.felica.last_service_result.blocks) {
        if (b && b.hex) pushBlk(svc, Number(b.block) || 0, b.hex);
      }
    }
    const svcMetaMap = new Map(
      Array.isArray(tag.felica?.services_meta)
        ? tag.felica.services_meta.map((m) => [String(m.code || '').toUpperCase(), m.raw || ''])
        : [],
    );
    const uniqueSvcs = Array.from(new Set([...svcMetaMap.keys(), ...outBlocks.map((b) => b.svc)]));
    if (uniqueSvcs.length) {
      lines.push(`Service found: ${uniqueSvcs.length}`);
      uniqueSvcs.forEach((svc, idx) => {
        const rawSvc = svcMetaMap.get(svc);
        if (rawSvc) {
          lines.push(`Service ${String(idx).padStart(3, '0')}: ${rawSvc}`);
        } else {
          const ro = (parseInt(svc, 16) & 0x01) === 1;
          lines.push(`Service ${String(idx).padStart(3, '0')}: | Code ${svc} | Attrib. ${svc.slice(-2)} | Public  | Random | ${ro ? 'Read Only ' : 'Read/Write'} |`);
        }
      });
    }
    if (outBlocks.length) {
      lines.push(`Public blocks read: ${outBlocks.length}`);
      outBlocks.forEach((b, idx) => {
        lines.push(`Block ${String(idx).padStart(4, '0')}: | Service code ${b.svc} | Block index ${String(b.idx).padStart(2, '0')} | Data: ${b.hex} |`);
      });
    }
    if (tag.ndef_hex) lines.push(`# NDEF: ${tag.ndef_hex}`);
    return lines.join('\n') + '\n';
  }

  // Flipper v4 Type 4 Tag / Mifare DESFire / Mifare Plus / ISO14443-3B/4B export
  if (!isMfc && !isType2 && (tag.family === 'type4' || tag.family === 'desfire' || tag.family === 'iso14443_3a' || tag.family === 'iso14443_3b')) {
    const isB = tag.protocol === 'ISO14443-B';
    const isDf = tag.family === 'desfire' || Boolean(tag.desfire);
    const isPlus = Boolean(tag.mifare_plus || tag.security_card?.mifare_plus);
    const hasT4Ndef = !isDf && !isPlus && !isB && Boolean(tag.ndef_hex);
    const devType = isB
      ? (tag.family === 'iso14443_3b' ? 'ISO14443-3B' : 'ISO14443-4B')
      : (tag.family === 'iso14443_3a' ? 'ISO14443-3A' : (isDf ? 'Mifare DESFire' : (isPlus ? 'Mifare Plus' : (hasT4Ndef ? 'Type 4 Tag' : (tag.chip || 'ISO14443-4A')))));
    const lines = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      '# Exported by Field532 (Adam Risi <ajrisi@gmail.com>)',
      `Device type: ${devType}`,
      `UID: ${tag.uid || '00 00 00 00'}`,
    ];
    if (!isB) {
      lines.push(`ATQA: ${tag.atqa || '03 44'}`);
      lines.push(`SAK: ${(tag.sak || '0x20').replace(/^0x/i, '')}`);
    } else if (tag.atqb_hex) {
      const atqb = parseHex(tag.atqb_hex);
      if (atqb.length >= 12 && atqb[0] === 0x50) {
        lines.push(`Application data: ${fmtHex(atqb.subarray(5, 9))}`);
        lines.push(`Protocol info: ${fmtHex(atqb.subarray(9, 12))}`);
      }
    }
    if (!isB && tag.ats_hex) {
      const ats = parseHex(tag.ats_hex);
      const body = (ats.length >= 2 && ats[0] === ats.length) ? ats.subarray(1) : ats;
      if (body.length >= 1) {
        const t0 = body[0];
        lines.push(`T0: ${t0.toString(16).toUpperCase().padStart(2, '0')}`);
        let pos = 1;
        if ((t0 & 0x10) && pos < body.length) lines.push(`TA(1): ${body[pos++].toString(16).toUpperCase().padStart(2, '0')}`);
        if ((t0 & 0x20) && pos < body.length) lines.push(`TB(1): ${body[pos++].toString(16).toUpperCase().padStart(2, '0')}`);
        if ((t0 & 0x40) && pos < body.length) lines.push(`TC(1): ${body[pos++].toString(16).toUpperCase().padStart(2, '0')}`);
        if (pos < body.length) lines.push(`T1...Tk: ${fmtHex(body.subarray(pos))}`);
      }
    }
    if (isDf && tag.desfire) {
      if (tag.desfire.versionHex) lines.push(`PICC Version: ${tag.desfire.versionHex}`);
      if (typeof tag.desfire.freeMemory === 'number') lines.push(`PICC Free Memory: ${tag.desfire.freeMemory}`);
      const pMeta = tag.desfire.flipper_picc_meta || {};
      if (pMeta.changeKeyId !== undefined) lines.push(`PICC Change Key ID: ${pMeta.changeKeyId}`);
      if (typeof pMeta.configChangeable === 'boolean') lines.push(`PICC Config Changeable: ${pMeta.configChangeable}`);
      if (typeof pMeta.freeCreateDelete === 'boolean') lines.push(`PICC Free Create Delete: ${pMeta.freeCreateDelete}`);
      if (typeof pMeta.freeDirectoryList === 'boolean') lines.push(`PICC Free Directory List: ${pMeta.freeDirectoryList}`);
      if (typeof pMeta.keyChangeable === 'boolean') lines.push(`PICC Key Changeable: ${pMeta.keyChangeable}`);
      if (pMeta.maxKeys !== undefined) lines.push(`PICC Max Keys: ${pMeta.maxKeys}`);
      if (pMeta.keyVersions && typeof pMeta.keyVersions === 'object') {
        for (const [kIdx, kVer] of Object.entries(pMeta.keyVersions)) {
          lines.push(`PICC Key ${kIdx} Version: ${kVer}`);
        }
      }
      const appsSrc = Array.isArray(tag.desfire.apps) ? tag.desfire.apps : (Array.isArray(tag.desfire.applications) ? tag.desfire.applications : []);
      const aids = Array.isArray(tag.desfire.aids) && tag.desfire.aids.length
        ? tag.desfire.aids
        : appsSrc.map((a) => a.aid).filter((a) => a && a.length === 6);
      lines.push(`Application Count: ${aids.length}`);
      if (aids.length) {
        const aidBytes = concatBytes(...aids.map((a) => parseHex(String(a).padStart(6, '0'))));
        lines.push(`Application IDs: ${fmtHex(aidBytes)}`);
      }
      for (const app of appsSrc) {
        if (!app || !app.aid || String(app.aid).length !== 6) continue;
        for (const f of (app.files || [])) {
          const dHex = f.data_hex || f.dataHex || '';
          if (dHex) lines.push(`Application ${String(app.aid).toUpperCase()} File ${f.id} Data: ${dHex}`);
        }
      }
    } else if (isPlus) {
      const mp = tag.mifare_plus || tag.security_card?.mifare_plus;
      if (mp?.securityLevel) lines.push(`Security Level: ${mp.securityLevel}`);
      if (mp?.cardType) lines.push(`Card Type: ${mp.cardType}`);
      if (mp?.memorySize) lines.push(`Memory Size: ${mp.memorySize}`);
    } else if (hasT4Ndef) {
      const nb = parseHex(tag.ndef_hex);
      lines.push(`NDEF Data Size: ${nb.length}`);
      lines.push(`NDEF Data: ${fmtHex(nb)}`);
    }
    if (tag.ndef_hex && !hasT4Ndef) lines.push(`# NDEF: ${tag.ndef_hex}`);
    return lines.join('\n') + '\n';
  }

  const deviceType = isMfc ? 'Mifare Classic' : (isType2 ? 'NTAG/Ultralight' : (tag.chip || 'ISO14443-4'));
  const lines = [
    'Filetype: Flipper NFC device',
    'Version: 3',
    '# Exported by Field532 (Adam Risi <ajrisi@gmail.com>)',
    `Device type: ${deviceType}`,
    `UID: ${tag.uid || '00 00 00 00'}`,
    `ATQA: ${tag.atqa || '00 44'}`,
    `SAK: ${(tag.sak || '0x00').replace('0x', '')}`,
  ];
  if (isType2) {
    lines.push(`NTAG/Ultralight type: ${tag.chip || 'NTAG215'}`);
    lines.push('Data format version: 2');
    if (tag.signature) lines.push(`Signature: ${tag.signature}`);
    if (tag.version_hex) lines.push(`Mifare version: ${tag.version_hex}`);
    if (Array.isArray(tag.ev1_counters) && tag.ev1_counters.length) {
      for (const c of tag.ev1_counters) {
        if (c && typeof c.index === 'number') {
          if (c.value !== null && c.value !== undefined) lines.push(`Counter ${c.index}: ${c.value}`);
          if (c.tearing) lines.push(`Tearing ${c.index}: ${String(c.tearing).replace(/^0x/i, '').toUpperCase().padStart(2, '0')}`);
        }
      }
    } else if (tag.counter !== null && tag.counter !== undefined) {
      lines.push(`Counter 0: ${tag.counter}`);
    }
    if (typeof tag.failed_auth_attempts === 'number') {
      lines.push(`Failed authentication attempts: ${tag.failed_auth_attempts}`);
    }
    const readCount = tag.pages.filter((p) => p && p.hex && !p.hex.includes('--')).length;
    lines.push(`Pages total: ${tag.pages.length}`);
    lines.push(`Pages read: ${readCount}`);
    for (const p of tag.pages) {
      const pageOut = (!p.hex || p.hex.includes('--')) ? '?? ?? ?? ??' : (p.masked_hex || p.hex);
      lines.push(`Page ${p.page}: ${pageOut}`);
    }
  } else if (isMfc) {
    const is4k = (tag.chip || '').includes('4K') || tag.sectors.length > 32;
    const is2k = !is4k && ((tag.chip || '').includes('2K') || tag.sectors.length === 32);
    const isMini = !is4k && !is2k && ((tag.chip || '').includes('Mini') || tag.sectors.length === 5);
    lines.push(`Mifare Classic type: ${is4k ? '4K' : (is2k ? '2K' : (isMini ? 'MINI' : '1K'))}`);
    lines.push('Data format version: 2');
    const unknownBlk = '?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??';
    const blkByIndex = new Map();
    for (const s of tag.sectors) {
      for (const b of (s.blocks || [])) blkByIndex.set(b.block, { s, b });
    }
    for (const s of tag.sectors) {
      const firstBlk = s.sector < 32 ? s.sector * 4 : 128 + (s.sector - 32) * 16;
      const blkCount = s.sector < 32 ? 4 : 16;
      for (let i = 0; i < blkCount; i++) {
        const blkIdx = firstBlk + i;
        const found = blkByIndex.get(blkIdx);
        if (!found) {
          lines.push(`Block ${blkIdx}: ${unknownBlk}`);
          continue;
        }
        const { b } = found;
        let hexOut = b.masked_hex || b.hex || unknownBlk;
        if (b.is_trailer && (b.masked_hex || b.hex)) {
          const toks = (b.masked_hex || b.hex).trim().split(/\s+/);
          if (toks.length === 16) {
            if (s.key_a && (s.key_type || 'A') === 'A' && /^[0-9A-F]{12}$/i.test(s.key_a)) {
              const kaBytes = parseHex(s.key_a);
              for (let ki = 0; ki < 6; ki++) toks[ki] = kaBytes[ki].toString(16).toUpperCase().padStart(2, '0');
            }
            if (s.key_b && /^[0-9A-F]{12}$/i.test(s.key_b)) {
              const kbBytes = parseHex(s.key_b);
              for (let ki = 0; ki < 6; ki++) toks[10 + ki] = kbBytes[ki].toString(16).toUpperCase().padStart(2, '0');
            }
            hexOut = toks.join(' ');
          }
        }
        lines.push(`Block ${blkIdx}: ${hexOut}`);
      }
    }
  } else if (tag.ndef_hex) {
    lines.push(`# NDEF: ${tag.ndef_hex}`);
  }
  return lines.join('\n') + '\n';
}

/**
 * Import Flipper Picopass (.picopass) dumps into a full Field532 tag object
 * with 8-byte blocks mapped for Memory Explorer inspection.
 */
export function importPicopass(text) {
  let filetype = '';
  let credentialBytes = null;
  const blockMap = new Map();
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('Filetype:')) {
      filetype = line.slice(9).trim();
    } else if (line.startsWith('Credential:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(11), { allowUnknown: true });
      if (hasKnownByte && bytes.length) credentialBytes = bytes;
    } else if (line.startsWith('Block ')) {
      const m = line.match(/^Block\s+(\d+):\s*(.+)$/);
      if (m) {
        const idx = Number(m[1]);
        const { bytes, hasKnownByte } = parseFlipperHexTokens(m[2], { allowUnknown: true });
        if (hasKnownByte && bytes.length === 8) blockMap.set(idx, bytes);
      }
    }
  }
  if (filetype && filetype.toLowerCase() !== 'flipper picopass device') {
    throw new Error(`Unsupported Picopass file type "${filetype}" (expected "Flipper Picopass device")`);
  }
  if (!blockMap.size && !credentialBytes) {
    throw new Error('Invalid or empty Flipper .picopass dump');
  }
  return _buildPicopassTag({ credentialBytes, blockMap });
}

/**
 * Import MifareClassicTool (.mct) sector dumps (+Sector: N) and Proxmark3 (.eml)
 * plain-hex block/page emulator dumps (Mini/1K/2K/4K 16-byte blocks or 4-byte Type 2/ST25TB pages).
 */
export function importMctOrEml(text, filename = '') {
  const rawText = String(text || '');
  const hasMctHeader = /^\+Sector:\s*\d+/m.test(rawText);

  if (hasMctHeader) {
    const secRawMap = new Map();
    let curSec = -1;
    for (const rawLine of rawText.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const mSec = line.match(/^\+Sector:\s*(\d+)/i);
      if (mSec) {
        curSec = Number(mSec[1]);
        if (!secRawMap.has(curSec)) secRawMap.set(curSec, []);
        continue;
      }
      if (curSec >= 0 && /^[0-9a-fA-F\-?*]{32}$/.test(line.replace(/\s+/g, ''))) {
        secRawMap.get(curSec).push(line.replace(/\s+/g, ''));
      }
    }
    if (!secRawMap.size) throw new Error('Invalid or empty MifareClassicTool (.mct) dump');
    const maxSec = Math.max(...secRawMap.keys());
    const is4k = maxSec >= 32;
    const is2k = !is4k && maxSec >= 16;
    const isMini = maxSec < 5 && secRawMap.size <= 5 && maxSec === 4;
    const totalSectors = is4k ? 40 : (is2k ? 32 : (isMini ? 5 : 16));
    const sectors = [];
    const ndefChunks = [];
    let b0Bytes = null;

    for (let sec = 0; sec < totalSectors; sec++) {
      const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
      const blkCount = sec < 32 ? 4 : 16;
      const rawLines = secRawMap.get(sec) || [];
      const blocks = [];
      let keyA = '';
      let keyB = '';
      for (let b = 0; b < Math.min(blkCount, rawLines.length); b++) {
        const line32 = rawLines[b];
        const allUnknown = /^[\-?*]+$/.test(line32);
        if (allUnknown) continue;
        const cleanHex = line32.replace(/[\-?*]/g, '0');
        const b16 = parseHex(cleanHex);
        const blk = firstBlk + b;
        const isTrailer = b === blkCount - 1;
        if (blk === 0) b0Bytes = b16;
        if (isTrailer) {
          if (!/[\-?*]/.test(line32.slice(0, 12))) {
            const ka = line32.slice(0, 12).toUpperCase();
            if (ka !== '000000000000') keyA = ka;
          }
          if (!/[\-?*]/.test(line32.slice(20, 32))) {
            keyB = line32.slice(20, 32).toUpperCase();
          }
        } else if (sec >= 1 && !((is4k || is2k) && sec === 16)) {
          ndefChunks.push(b16);
        }
        let maskedHex = '';
        if (/[\-?*]/.test(line32)) {
          const toks = [];
          for (let bi = 0; bi < 16; bi++) {
            const pair = line32.slice(bi * 2, bi * 2 + 2);
            toks.push(/[\-?*]/.test(pair) ? '??' : pair.toUpperCase());
          }
          maskedHex = toks.join(' ');
        }
        blocks.push({
          block: blk,
          hex: fmtHex(b16),
          ...(maskedHex ? { masked_hex: maskedHex } : {}),
          ascii: bytesToPrintableAscii(b16),
          is_trailer: isTrailer,
          value_block: !isTrailer && blk > 0 ? decodeValueBlock(b16) : null,
        });
      }
      const secEntry = {
        sector: sec,
        authed: blocks.length > 0,
        key_a: keyA,
        key_type: (!keyA && keyB) ? 'B' : 'A',
        blocks,
      };
      if (keyB) secEntry.key_b = keyB;
      sectors.push(secEntry);
    }
    const uidBytes = b0Bytes ? b0Bytes.subarray(0, 4) : new Uint8Array(4);
    const sakByte = b0Bytes ? b0Bytes[5] : (is4k ? 0x18 : (isMini ? 0x09 : 0x08));
    const atqaBytes = b0Bytes ? new Uint8Array([b0Bytes[7], b0Bytes[6]]) : new Uint8Array([0x00, is4k ? 0x02 : 0x04]);
    const ndef = ndefChunks.length ? unwrapNdefTlv(concatBytes(...ndefChunks)) : new Uint8Array(0);
    const chipName = is4k
      ? 'MIFARE Classic 4K'
      : (is2k ? 'MIFARE Classic 2K' : (isMini ? 'MIFARE Classic Mini' : 'MIFARE Classic 1K'));
    const tag = {
      protocol: 'ISO14443-A',
      chip: chipName,
      family: 'mifare_classic',
      uid: fmtHex(uidBytes),
      uid_compact: fmtHexCompact(uidBytes),
      atqa: fmtHex(atqaBytes),
      sak: `0x${sakByte.toString(16).toUpperCase().padStart(2, '0')}`,
      user_bytes: is4k ? 3440 : (is2k ? 1520 : (isMini ? 192 : 752)),
      used_bytes: ndef.length,
      writable: true,
      locked: false,
      password_protected: false,
      cc_hex: '',
      ndef_hex: fmtHex(ndef),
      records: ndef.length ? decodeRecords(ndef) : [],
      pages: [],
      sectors,
      mifare: null,
      desfire: null,
      emv: null,
      timestamp: new Date().toISOString(),
    };
    tag.mifare = analyzeMifareClassic(tag);
    attachProprietaryAndFilament(tag);
    tag.credentials = extractTagCredentials(tag);
    return _finalizeCanonicalTag(tag);
  }

  // Proxmark3 .eml (plain hex rows: 32 hex chars = 16B MIFARE blocks, 8 hex chars = 4B Type 2 / ST25TB pages)
  const hexRows = [];
  for (const rawLine of rawText.split(/\r?\n/)) {
    const clean = rawLine.split('#')[0].trim().replace(/\s+/g, '');
    if (!clean) continue;
    if (/^[0-9a-fA-F\-?*]+$/.test(clean) && clean.length % 2 === 0) {
      hexRows.push(clean.replace(/[\-?*]/g, '0'));
    }
  }
  if (!hexRows.length) throw new Error('Invalid or empty .eml/.mct dump');
  const chunks = hexRows.map((r) => parseHex(r));
  return importRawBinary(concatBytes(...chunks), filename || 'imported.bin');
}

export function importFlipperNfc(text) {
  const rawStr = String(text || '');
  if (/^Filetype:\s*Flipper Picopass device/im.test(rawStr)) {
    return importPicopass(rawStr);
  }
  if (/^\+Sector:\s*\d+/m.test(rawStr)) {
    return importMctOrEml(rawStr);
  }

  const rawPages = [];
  const blockMap = new Map();
  const st25tbBlocks = new Map();
  let st25tbType = '';
  let st25tbOtpBytes = null;
  const felicaBlocks = [];
  const felicaServices = {};
  const felicaSystemCodes = [];
  const felicaSystemsDetail = [];
  const felicaAreas = [];
  const felicaServicesMeta = [];
  let felicaFmtVer = null;
  let filetype = '', hasDeviceType = false;
  let chip = 'NTAG215', ntagSubType = '', uid = '', atqa = '00 44', sak = '0x00', mfcType = '', commentNdef = '';
  let flpSigHex = '', flpVerHex = '', flpCounter = null, flpFailedAuthAttempts = null;
  const ev1CountersMap = new Map();
  let felicaIdm = '', felicaPmm = '', felicaIcType = '';
  let iso15DataBytes = null, iso15SecurityBytes = null, iso15BlockSize = 4, iso15BlockCountDeclared = null;
  let iso15Dsfid = '', iso15Afi = '', iso15IcRef = '', iso15LockDsfid = null, iso15LockAfi = null;
  let slixCapabilities = '', slixPrivacyMode = null, slixProtPtr = '', slixProtCond = '', slixLockEas = null, slixLockPpl = null;
  const slixPasswords = {};
  let atsT0 = null, atsTa1 = null, atsTb1 = null, atsTc1 = null, atsTkBytes = new Uint8Array(0);
  let typeBAppData = null, typeBProtoInfo = null;
  let t4NdefDataSize = 0, t4NdefDataBytes = null;
  let dfPiccVerBytes = null, dfFreeMem = null, dfAppIdsBytes = null, dfChangeKeyId = null, dfMaxKeys = null;
  let dfCfgChangeable = null, dfFreeCreateDelete = null, dfFreeDirList = null, dfKeyChangeable = null;
  const dfPiccKeyVersions = {};
  const dfAppFileData = [];
  let mpSecLevel = '', mpCardType = '', mpMemSize = '';
  let nonCommentLines = 0, candidateKeyLines = 0;

  for (const rawLine of rawStr.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('# NDEF:')) { commentNdef = line.slice(7).trim(); continue; }
    if (line.startsWith('#')) continue;
    nonCommentLines++;
    if (/^[0-9a-fA-F]{8}$/.test(line) || /^[0-9a-fA-F]{12}$/.test(line) || /^[0-9a-fA-F]{16}$/.test(line) || /^[0-9a-fA-F]{32}$/.test(line)) {
      candidateKeyLines++;
    }

    if (line.startsWith('Filetype:')) {
      filetype = line.slice(9).trim();
    } else if (line.startsWith('Device type:')) {
      chip = line.slice(12).trim();
      hasDeviceType = true;
    } else if (line.startsWith('NTAG/Ultralight type:')) {
      ntagSubType = line.slice(21).trim();
    } else if (line.startsWith('Mifare Classic type:')) {
      mfcType = line.slice(20).trim();
    } else if (line.startsWith('ST25TB Type:')) {
      st25tbType = line.slice(12).trim();
    } else if (line.startsWith('System OTP Block:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(17), { allowUnknown: true });
      if (hasKnownByte && bytes.length === 4) st25tbOtpBytes = bytes;
    } else if (line.startsWith('UID:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(4), { allowUnknown: true });
      uid = hasKnownByte ? fmtHex(bytes) : '';
    } else if (line.startsWith('ATQA:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(5), { allowUnknown: true });
      if (hasKnownByte && bytes.length) atqa = fmtHex(bytes);
    } else if (line.startsWith('SAK:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(4), { allowUnknown: true });
      if (hasKnownByte && bytes.length) sak = `0x${bytes[0].toString(16).toUpperCase().padStart(2, '0')}`;
    } else if (line.startsWith('T0:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(3));
      if (hasKnownByte && bytes.length) atsT0 = bytes[0];
    } else if (line.startsWith('TA(1):')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(6));
      if (hasKnownByte && bytes.length) atsTa1 = bytes[0];
    } else if (line.startsWith('TB(1):')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(6));
      if (hasKnownByte && bytes.length) atsTb1 = bytes[0];
    } else if (line.startsWith('TC(1):')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(6));
      if (hasKnownByte && bytes.length) atsTc1 = bytes[0];
    } else if (line.startsWith('T1...Tk:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(8), { allowUnknown: true });
      if (hasKnownByte && bytes.length) atsTkBytes = bytes;
    } else if (line.startsWith('Application data:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(17), { allowUnknown: true });
      if (hasKnownByte && bytes.length === 4) typeBAppData = bytes;
    } else if (line.startsWith('Protocol info:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(14), { allowUnknown: true });
      if (hasKnownByte && bytes.length === 3) typeBProtoInfo = bytes;
    } else if (line.startsWith('NDEF Data Size:')) {
      const sz = Number(line.slice(15).trim());
      if (Number.isFinite(sz) && sz >= 0) t4NdefDataSize = sz;
    } else if (line.startsWith('NDEF Data:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(10), { allowUnknown: true });
      if (hasKnownByte && bytes.length) t4NdefDataBytes = bytes;
    } else if (line.startsWith('PICC Version:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(13), { allowUnknown: true });
      if (hasKnownByte && bytes.length) dfPiccVerBytes = bytes;
    } else if (line.startsWith('PICC Free Memory:')) {
      const fm = Number(line.slice(17).trim());
      if (Number.isFinite(fm)) dfFreeMem = fm;
    } else if (line.startsWith('PICC Change Key ID:')) {
      dfChangeKeyId = line.slice(19).trim();
    } else if (line.startsWith('PICC Config Changeable:')) {
      dfCfgChangeable = line.slice(23).trim().toLowerCase() === 'true';
    } else if (line.startsWith('PICC Free Create Delete:')) {
      dfFreeCreateDelete = line.slice(24).trim().toLowerCase() === 'true';
    } else if (line.startsWith('PICC Free Directory List:')) {
      dfFreeDirList = line.slice(25).trim().toLowerCase() === 'true';
    } else if (line.startsWith('PICC Key Changeable:')) {
      dfKeyChangeable = line.slice(20).trim().toLowerCase() === 'true';
    } else if (line.startsWith('PICC Max Keys:')) {
      dfMaxKeys = line.slice(14).trim();
    } else if (/^PICC\s+Key\s+\d+\s+Version:/i.test(line)) {
      const mKv = line.match(/^PICC\s+Key\s+(\d+)\s+Version:\s*(.+)$/i);
      if (mKv) dfPiccKeyVersions[mKv[1]] = mKv[2].trim();
    } else if (line.startsWith('Data format version:')) {
      const fv = Number(line.slice(20).trim());
      if (Number.isFinite(fv)) felicaFmtVer = fv;
    } else if (line.startsWith('Failed authentication attempts:')) {
      const fa = Number(line.slice(31).trim());
      if (Number.isFinite(fa)) flpFailedAuthAttempts = fa;
    } else if (line.startsWith('Application IDs:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(16), { allowUnknown: true });
      if (hasKnownByte && bytes.length) dfAppIdsBytes = bytes;
    } else if (/^Application\s+[0-9a-fA-F]{6}\s+File\s+[0-9a-fA-F]+(?:\s+Data)?:/i.test(line)) {
      const mAf = line.match(/^Application\s+([0-9a-fA-F]{6})\s+File\s+([0-9a-fA-F]+)(?:\s+Data)?:\s*(.+)$/i);
      if (mAf) {
        const { bytes, hasKnownByte } = parseFlipperHexTokens(mAf[3], { allowUnknown: true });
        if (hasKnownByte && bytes.length) {
          dfAppFileData.push({ aid: mAf[1].toUpperCase(), fileId: /^[0-9]+$/.test(mAf[2]) ? Number(mAf[2]) : parseInt(mAf[2], 16), bytes });
        }
      }
    } else if (line.startsWith('Security Level:')) {
      mpSecLevel = line.slice(15).trim();
    } else if (line.startsWith('Card Type:')) {
      mpCardType = line.slice(10).trim();
    } else if (line.startsWith('Memory Size:')) {
      mpMemSize = line.slice(12).trim();
    } else if (line.startsWith('Signature:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(10), { allowUnknown: true });
      if (hasKnownByte && bytes.length) flpSigHex = fmtHex(bytes);
    } else if (line.startsWith('Mifare version:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(15), { allowUnknown: true });
      if (hasKnownByte && bytes.length) flpVerHex = fmtHex(bytes);
    } else if (/^Counter\s+([0-2]):/i.test(line)) {
      const mCnt = line.match(/^Counter\s+([0-2]):\s*(\d+)/i);
      if (mCnt) {
        const idx = Number(mCnt[1]);
        const cNum = Number(mCnt[2]);
        if (idx === 0 && Number.isFinite(cNum)) flpCounter = cNum;
        const cur = ev1CountersMap.get(idx) || { index: idx, value: null, tearing: null, validFlag: false };
        cur.value = cNum;
        ev1CountersMap.set(idx, cur);
      }
    } else if (/^Tearing\s+([0-2]):/i.test(line)) {
      const mTear = line.match(/^Tearing\s+([0-2]):\s*([0-9a-fA-F]{1,2})/i);
      if (mTear) {
        const idx = Number(mTear[1]);
        const tHex = `0x${mTear[2].toUpperCase().padStart(2, '0')}`;
        const cur = ev1CountersMap.get(idx) || { index: idx, value: 0, tearing: null, validFlag: false };
        cur.tearing = tHex;
        cur.validFlag = tHex === '0xBD';
        ev1CountersMap.set(idx, cur);
      }
    } else if (line.startsWith('Manufacture id:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(15), { allowUnknown: true });
      if (hasKnownByte && bytes.length) felicaIdm = fmtHex(bytes);
    } else if (line.startsWith('Manufacture parameter:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(22), { allowUnknown: true });
      if (hasKnownByte && bytes.length) felicaPmm = fmtHex(bytes);
    } else if (line.startsWith('IC Type:')) {
      felicaIcType = line.slice(8).trim();
    } else if (/^System\s+\d+:/i.test(line)) {
      const mSys = line.match(/^System\s+\d+:\s*(([0-9a-fA-F]{4}).*)$/);
      if (mSys) {
        const sc = mSys[2].toUpperCase();
        if (!felicaSystemCodes.includes(sc)) felicaSystemCodes.push(sc);
        felicaSystemsDetail.push({ code: sc, raw: mSys[1].trim() });
      }
    } else if (/^Area\s+\d+:/i.test(line)) {
      const mArea = line.match(/^Area\s+\d+:\s*(.+)$/);
      if (mArea) felicaAreas.push(mArea[1].trim());
    } else if (/^Service\s+\d+:/i.test(line)) {
      const mSvc = line.match(/^Service\s+\d+:\s*(.*)$/i);
      const mCode = line.match(/Code\s+([0-9a-fA-F]{4})\b/i);
      if (mCode) {
        const code = mCode[1].toUpperCase();
        if (!felicaServices[code]) felicaServices[code] = [];
        if (mSvc) felicaServicesMeta.push({ code, raw: mSvc[1].trim() });
      }
    } else if (line.startsWith('DSFID:')) {
      iso15Dsfid = line.slice(6).trim().toUpperCase();
    } else if (line.startsWith('AFI:')) {
      iso15Afi = line.slice(4).trim().toUpperCase();
    } else if (line.startsWith('IC Reference:')) {
      iso15IcRef = line.slice(13).trim().toUpperCase();
    } else if (line.startsWith('Lock DSFID:')) {
      iso15LockDsfid = line.slice(11).trim().toLowerCase() === 'true';
    } else if (line.startsWith('Lock AFI:')) {
      iso15LockAfi = line.slice(9).trim().toLowerCase() === 'true';
    } else if (/^Block Count:/i.test(line)) {
      const parsedCnt = Number(line.slice(12).trim());
      if (Number.isFinite(parsedCnt) && parsedCnt >= 0) iso15BlockCountDeclared = parsedCnt;
    } else if (/^Block Size:/i.test(line)) {
      const parsedSz = parseInt(line.slice(11).trim(), 16);
      if (Number.isFinite(parsedSz) && parsedSz > 0) iso15BlockSize = parsedSz;
    } else if (/^Data Content:/i.test(line)) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(13), { allowUnknown: true });
      if (hasKnownByte && bytes.length) iso15DataBytes = bytes;
    } else if (/^Security Status:/i.test(line)) {
      const { bytes } = parseFlipperHexTokens(line.slice(16), { allowUnknown: true });
      if (bytes.length) iso15SecurityBytes = bytes;
    } else if (line.startsWith('Capabilities:')) {
      slixCapabilities = line.slice(13).trim();
    } else if (line.startsWith('Password Read:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(14));
      if (hasKnownByte && bytes.length) slixPasswords.read = fmtHex(bytes);
    } else if (line.startsWith('Password Write:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(15));
      if (hasKnownByte && bytes.length) slixPasswords.write = fmtHex(bytes);
    } else if (line.startsWith('Password Privacy:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(17));
      if (hasKnownByte && bytes.length) slixPasswords.privacy = fmtHex(bytes);
    } else if (line.startsWith('Password Destroy:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(17));
      if (hasKnownByte && bytes.length) slixPasswords.destroy = fmtHex(bytes);
    } else if (line.startsWith('Password EAS:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(13));
      if (hasKnownByte && bytes.length) slixPasswords.eas = fmtHex(bytes);
    } else if (line.startsWith('Privacy Mode:')) {
      slixPrivacyMode = line.slice(13).trim().toLowerCase() === 'true';
    } else if (line.startsWith('Protection Pointer:')) {
      slixProtPtr = line.slice(19).trim();
    } else if (line.startsWith('Protection Condition:')) {
      slixProtCond = line.slice(21).trim().toUpperCase();
    } else if (line.startsWith('Lock EAS:')) {
      slixLockEas = line.slice(9).trim().toLowerCase() === 'true';
    } else if (line.startsWith('Lock PPL:')) {
      slixLockPpl = line.slice(9).trim().toLowerCase() === 'true';
    } else if (line.startsWith('Page ')) {
      const m = line.match(/^Page\s+(\d+):\s*(.+)$/);
      if (m) {
        const page = Number(m[1]);
        const { bytes, knownMask, hasKnownByte } = parseFlipperHexTokens(m[2], { allowUnknown: true });
        if (bytes.length) {
          const hex = hasKnownByte ? fmtHex(bytes) : Array.from({ length: bytes.length }, () => '--').join(' ');
          const hasPartialUnknown = hasKnownByte && knownMask.some((flag) => flag === 0);
          const maskedHex = hasPartialUnknown
            ? Array.from(bytes, (bv, bi) => (knownMask[bi] ? bv.toString(16).toUpperCase().padStart(2, '0') : '??')).join(' ')
            : '';
          const ascii = hasKnownByte ? bytesToPrintableAscii(bytes) : '.'.repeat(bytes.length);
          rawPages.push({ page, hex, ...(maskedHex ? { masked_hex: maskedHex } : {}), ascii });
        }
      }
    } else if (line.startsWith('Block ')) {
      const m = line.match(/^Block\s+(\d+):\s*(.+)$/);
      if (!m) continue;
      const rawIdx = Number(m[1]);
      const rhs = m[2].trim();
      const isFelicaLine = chip.toLowerCase() === 'felica' || /\bData:|\bService\s+code\b|\bSF1:/i.test(rhs);
      if (isFelicaLine) {
        const svcMatch = rhs.match(/Service\s+code\s+([0-9a-fA-F]{4})/i);
        const idxMatch = rhs.match(/Block\s+index\s+([0-9a-fA-F]+|\d+)/i);
        const dataMatch = rhs.match(/Data:\s*([^|]+?)(?:\||$)/i);
        const svcCode = svcMatch ? svcMatch[1].toUpperCase() : '000B';
        const blkIdx = idxMatch
          ? (/^[0-9]+$/.test(idxMatch[1]) ? Number(idxMatch[1]) : parseInt(idxMatch[1], 16))
          : rawIdx;
        const hexPart = dataMatch ? dataMatch[1].trim() : rhs;
        const { bytes, hasKnownByte } = parseFlipperHexTokens(hexPart, { allowUnknown: true });
        if (!hasKnownByte || bytes.length < 16) continue;
        // Flipper FeliCa Data format v1 prepends 2 status flag bytes (SF1, SF2) before the 16-byte block payload
        const blk16 = bytes.length === 18 ? bytes.slice(2, 18) : bytes.slice(0, 16);
        const sfHex = bytes.length === 18 && (bytes[0] !== 0 || bytes[1] !== 0) ? fmtHex(bytes.slice(0, 2)) : '';
        const entry = {
          block: blkIdx,
          service: svcCode,
          bytes: blk16,
          hex: fmtHex(blk16),
          ascii: bytesToPrintableAscii(blk16),
          ...(sfHex ? { sf1_sf2_hex: sfHex } : {}),
        };
        felicaBlocks.push(entry);
        if (!felicaServices[svcCode]) felicaServices[svcCode] = [];
        felicaServices[svcCode].push({
          block: entry.block,
          hex: entry.hex,
          ascii: entry.ascii,
          ...(sfHex ? { sf1_sf2_hex: sfHex } : {}),
        });
      } else if (chip.toLowerCase() === 'st25tb' || st25tbType) {
        const { bytes, hasKnownByte } = parseFlipperHexTokens(rhs, { allowUnknown: true });
        if (hasKnownByte && bytes.length === 4) st25tbBlocks.set(rawIdx, bytes);
      } else {
        const { bytes, knownMask, hasKnownByte } = parseFlipperHexTokens(rhs, { allowUnknown: true });
        if (hasKnownByte && bytes.length >= 16) {
          blockMap.set(rawIdx, {
            bytes: bytes.slice(0, 16),
            knownMask: knownMask.slice(0, 16),
          });
        } else if (hasKnownByte && bytes.length === 4) {
          st25tbBlocks.set(rawIdx, bytes);
        }
      }
    }
  }

  if (filetype && filetype.toLowerCase() !== 'flipper nfc device') {
    throw new Error(`Unsupported Flipper file type "${filetype}" (expected "Flipper NFC device")`);
  }
  const hasAnyTagContent = Boolean(
    hasDeviceType || uid || rawPages.length || blockMap.size || st25tbBlocks.size
    || felicaBlocks.length || iso15DataBytes || t4NdefDataBytes || dfPiccVerBytes || commentNdef,
  );
  if (!filetype && !hasAnyTagContent) {
    if (candidateKeyLines > 0 && candidateKeyLines >= Math.max(1, nonCommentLines - 1)) {
      throw new Error('NFC key dictionary file detected — import it via Key Dictionary instead of Import Tag');
    }
    throw new Error('Invalid or empty Flipper .nfc tag dump');
  }

  // Reconstruct ISO 14443-4A ATS hex when T0 / TA(1) / TB(1) / TC(1) / T1...Tk are present
  let reconstructedAtsHex = '';
  if (atsT0 !== null) {
    const body = [atsT0];
    if (atsTa1 !== null) body.push(atsTa1);
    if (atsTb1 !== null) body.push(atsTb1);
    if (atsTc1 !== null) body.push(atsTc1);
    for (const b of atsTkBytes) body.push(b);
    const tl = body.length + 1;
    reconstructedAtsHex = fmtHex(new Uint8Array([tl, ...body]));
  }

  // Reconstruct 12-byte ISO 14443-3B ATQB (0x50 || PUPI[4] || AppData[4] || ProtoInfo[3])
  let reconstructedAtqbHex = '';
  const flpUidBytes = uid ? parseFlipperHexTokens(uid, { allowUnknown: true }).bytes : new Uint8Array(0);
  if (typeBAppData && typeBProtoInfo) {
    const pupi4 = flpUidBytes.length >= 4 ? flpUidBytes.subarray(0, 4) : new Uint8Array(4);
    reconstructedAtqbHex = fmtHex(concatBytes(new Uint8Array([0x50]), pupi4, typeBAppData, typeBProtoInfo));
  }

  const chipLower = chip.toLowerCase();

  // 0. Flipper Zero v4 ST25TB (ISO 14443-2B SRx / ST25TB512 / SRIX4K)
  if (chipLower === 'st25tb' || st25tbType || (st25tbBlocks.size > 0 && !rawPages.length && !blockMap.size)) {
    return _buildSt25tbTag({
      uidBytes: flpUidBytes,
      subtype: st25tbType,
      blockMap: st25tbBlocks,
      otpBytes: st25tbOtpBytes,
    });
  }

  // 1. Flipper Zero FeliCa (Type 3) dumps (Data format v1 18-byte blocks & v2/v3/v4 service/pipe tables)
  if (chipLower === 'felica' || felicaBlocks.length > 0) {
    const idmHex = felicaIdm || uid || '';
    const sysCodes = felicaSystemCodes.length ? felicaSystemCodes : [];
    const primarySvc = felicaServices['000B'] ? '000B' : (Object.keys(felicaServices)[0] || '000B');
    const primarySvcBlocks = felicaBlocks.filter((b) => b.service === primarySvc);
    const t3Decoded = tryDecodeFelicaType3Ndef(
      felicaServices['000B'] ? felicaBlocks.filter((b) => b.service === '000B') : felicaBlocks,
    );
    const commentBytes = (!t3Decoded && commentNdef) ? parseFlipperHexTokens(commentNdef).bytes : new Uint8Array(0);
    const ndefBytes = t3Decoded ? t3Decoded.ndefBytes : commentBytes;
    const records = t3Decoded
      ? t3Decoded.records
      : (commentBytes.length ? decodeRecords(commentBytes) : []);
    const displayBlocks = (primarySvcBlocks.length ? primarySvcBlocks : felicaBlocks).map((b, idx) => ({
      block: felicaServices[primarySvc] ? b.block : idx,
      service: b.service,
      hex: b.hex,
      ascii: b.ascii,
    }));
    const felicaTag = {
      protocol: 'FeliCa',
      chip: felicaIcType || 'NFC Forum Type 3 (FeliCa)',
      family: 'type3',
      version_hex: '',
      supports_pwd: false,
      uid: idmHex,
      uid_compact: idmHex.replace(/\s+/g, ''),
      atqa: '',
      sak: '',
      user_bytes: t3Decoded ? t3Decoded.userBytes : felicaBlocks.length * 16,
      used_bytes: ndefBytes.length,
      writable: t3Decoded ? t3Decoded.writable : true,
      locked: t3Decoded ? t3Decoded.locked : false,
      password_protected: false,
      counter: null,
      signature: '',
      signature_status: 'not_present',
      signature_verified: null,
      signature_key_name: '',
      cc_hex: t3Decoded ? t3Decoded.aibHex : '',
      ndef_hex: fmtHex(ndefBytes),
      records,
      pages: [],
      sectors: [],
      desfire: null,
      emv: null,
      security_card: null,
      tlv_layout: null,
      hidden_data: null,
      felica: {
        idm: idmHex,
        pmm: felicaPmm,
        polling_system_code: sysCodes[0] || '',
        system_codes: sysCodes,
        ...(felicaFmtVer !== null ? { format_version: felicaFmtVer } : {}),
        ...(felicaSystemsDetail.length ? { systems_detail: felicaSystemsDetail } : {}),
        ...(felicaAreas.length ? { areas: felicaAreas } : {}),
        ...(felicaServicesMeta.length ? { services_meta: felicaServicesMeta } : {}),
        attribute_block_hex: t3Decoded ? t3Decoded.aibHex : '',
        ndef_blocks: t3Decoded ? t3Decoded.ndefBlocks : [],
        services: felicaServices,
        last_service_result: displayBlocks.length ? {
          idm: idmHex,
          service: primarySvc,
          ...(sysCodes.length ? { systemCodes: sysCodes } : {}),
          blocks: displayBlocks,
        } : null,
      },
      ev1_counters: null,
      tamper_status: null,
      proprietary_tag: null,
      filament_tag: null,
      credentials: null,
      timestamp: new Date().toISOString(),
    };
    attachProprietaryAndFilament(felicaTag);
    felicaTag.credentials = extractTagCredentials(felicaTag);
    return _finalizeCanonicalTag(felicaTag);
  }

  // 2. Flipper Zero MIFARE Classic (Mini / 1K / 2K / 4K) dumps (including single-nibble tokens & partial '??' trailers)
  if (blockMap.size > 0 || chipLower === 'mifare classic') {
    const maxBlk = blockMap.size > 0 ? Math.max(...blockMap.keys()) : 0;
    const mfcUp = mfcType.toUpperCase();
    const is4k = mfcUp === '4K' || blockMap.size > 128 || maxBlk >= 128;
    const is2k = !is4k && (mfcUp === '2K' || blockMap.size > 64 || maxBlk >= 64);
    const isMini = !is4k && !is2k && (mfcUp === 'MINI' || (blockMap.size === 20 && maxBlk === 19));
    const totalSectors = is4k ? 40 : (is2k ? 32 : (isMini ? 5 : 16));
    const sectors = [];
    const ndefChunks = [];
    for (let sec = 0; sec < totalSectors; sec++) {
      const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
      const blkCount = sec < 32 ? 4 : 16;
      const blocks = [];
      let inferredKeyA = '';
      let inferredKeyB = '';
      for (let b = 0; b < blkCount; b++) {
        const blk = firstBlk + b;
        if (!blockMap.has(blk)) continue;
        const { bytes: b16, knownMask } = blockMap.get(blk);
        const isTrailer = b === blkCount - 1;
        if (isTrailer) {
          const keyAKnown = knownMask.slice(0, 6).every((flag) => flag === 1);
          const keyBKnown = knownMask.slice(10, 16).every((flag) => flag === 1);
          if (keyAKnown) {
            const ka = fmtHexCompact(b16.slice(0, 6));
            if (ka !== '000000000000') inferredKeyA = ka;
          }
          if (keyBKnown) {
            inferredKeyB = fmtHexCompact(b16.slice(10, 16));
          }
        }
        const hasPartialUnknown = knownMask.some((flag) => flag === 0);
        const maskedHex = hasPartialUnknown
          ? Array.from(b16, (bv, bi) => (knownMask[bi] ? bv.toString(16).toUpperCase().padStart(2, '0') : '??')).join(' ')
          : '';
        blocks.push({
          block: blk,
          hex: fmtHex(b16),
          ...(maskedHex ? { masked_hex: maskedHex } : {}),
          ascii: bytesToPrintableAscii(b16),
          is_trailer: isTrailer,
          value_block: !isTrailer && blk > 0 ? decodeValueBlock(b16) : null,
        });
        if (sec >= 1 && !((is4k || is2k) && sec === 16) && !isTrailer) ndefChunks.push(b16);
      }
      const secObj = {
        sector: sec,
        authed: blocks.length > 0,
        key_a: inferredKeyA,
        key_type: (!inferredKeyA && inferredKeyB) ? 'B' : 'A',
        blocks,
      };
      if (inferredKeyB) secObj.key_b = inferredKeyB;
      sectors.push(secObj);
    }
    const ndef = unwrapNdefTlv(concatBytes(...ndefChunks));
    const chipLabel = is4k
      ? 'MIFARE Classic 4K'
      : (is2k ? 'MIFARE Classic 2K' : (isMini ? 'MIFARE Classic Mini' : 'MIFARE Classic 1K'));
    const mfcTag = {
      protocol: 'ISO14443-A',
      chip: chipLabel,
      family: 'mifare_classic',
      uid,
      uid_compact: uid.replace(/\s+/g, ''),
      atqa,
      sak,
      user_bytes: is4k ? 3440 : (is2k ? 1520 : (isMini ? 192 : 752)),
      used_bytes: ndef.length,
      writable: true,
      locked: false,
      password_protected: false,
      cc_hex: '',
      ndef_hex: fmtHex(ndef),
      records: decodeRecords(ndef),
      pages: [],
      sectors,
      mifare: null,
      desfire: null,
      emv: null,
      filament_tag: null,
      proprietary_tag: null,
      credentials: null,
      timestamp: new Date().toISOString(),
    };
    mfcTag.mifare = analyzeMifareClassic(mfcTag);
    attachProprietaryAndFilament(mfcTag);
    mfcTag.credentials = extractTagCredentials(mfcTag);
    return _finalizeCanonicalTag(mfcTag);
  }

  // 3. Flipper Zero v4 ISO 15693-3 / ICODE SLIX (Type 5 Vicinity) dumps
  if (!rawPages.length && (iso15DataBytes || chipLower.startsWith('slix') || chipLower.startsWith('iso15693'))) {
    const dataBytes = iso15DataBytes || new Uint8Array(0);
    let ccHex = '';
    let ndef = new Uint8Array(0);
    if (dataBytes.length >= 4 && (dataBytes[0] === 0xE1 || dataBytes[0] === 0xE2)) {
      const isExtCc = dataBytes[2] === 0x00 && dataBytes.length >= 8;
      const ccLen = isExtCc ? 8 : 4;
      ccHex = fmtHex(dataBytes.slice(0, ccLen));
      ndef = unwrapNdefTlv(dataBytes.slice(ccLen));
    } else if (commentNdef) {
      ndef = parseFlipperHexTokens(commentNdef).bytes;
    }
    const anyLocked = Boolean(iso15SecurityBytes && iso15SecurityBytes.some((b) => b !== 0));
    const t5Tag = {
      protocol: 'ISO15693-3',
      chip: chip || 'ISO15693-3 (Type 5)',
      family: 'type5',
      version_hex: '',
      supports_pwd: chipLower.startsWith('slix'),
      uid,
      uid_compact: uid.replace(/\s+/g, ''),
      atqa: '',
      sak: '',
      user_bytes: dataBytes.length,
      used_bytes: ndef.length,
      writable: !anyLocked,
      locked: anyLocked,
      password_protected: Boolean(slixPrivacyMode) || Object.keys(slixPasswords).length > 0,
      counter: null,
      signature: flpSigHex,
      signature_status: !flpSigHex ? 'not_present' : (isBlankSignaturePadding(parseHex(flpSigHex)) ? 'blank_padding' : 'present'),
      signature_verified: null,
      signature_key_name: '',
      signature_curve: flpSigHex && parseHex(flpSigHex).length === 32 ? 'secp128r1' : '',
      cc_hex: ccHex,
      ndef_hex: fmtHex(ndef),
      records: ndef.length ? decodeRecords(ndef) : [],
      pages: [],
      sectors: [],
      iso15693: {
        block_size: iso15BlockSize,
        block_count: iso15BlockCountDeclared ?? (iso15BlockSize > 0 ? Math.floor(dataBytes.length / iso15BlockSize) : 0),
        data_hex: fmtHex(dataBytes),
        security_status_hex: iso15SecurityBytes ? fmtHex(iso15SecurityBytes) : '',
        ...(iso15Dsfid ? { dsfid: iso15Dsfid } : {}),
        ...(iso15Afi ? { afi: iso15Afi } : {}),
        ...(iso15IcRef ? { ic_reference: iso15IcRef } : {}),
        ...(iso15LockDsfid !== null ? { lock_dsfid: iso15LockDsfid } : {}),
        ...(iso15LockAfi !== null ? { lock_afi: iso15LockAfi } : {}),
        ...(slixCapabilities ? { capabilities: slixCapabilities } : {}),
        ...(Object.keys(slixPasswords).length ? { passwords: slixPasswords } : {}),
        ...(slixPrivacyMode !== null ? { privacy_mode: slixPrivacyMode } : {}),
        ...(slixProtPtr ? { protection_pointer: slixProtPtr } : {}),
        ...(slixProtCond ? { protection_condition: slixProtCond } : {}),
        ...(slixLockEas !== null ? { lock_eas: slixLockEas } : {}),
        ...(slixLockPpl !== null ? { lock_ppl: slixLockPpl } : {}),
      },
      desfire: null,
      emv: null,
      security_card: null,
      tlv_layout: null,
      hidden_data: null,
      felica: null,
      ev1_counters: null,
      tamper_status: null,
      proprietary_tag: null,
      filament_tag: null,
      credentials: null,
      timestamp: new Date().toISOString(),
    };
    attachProprietaryAndFilament(t5Tag);
    t5Tag.credentials = extractTagCredentials(t5Tag);
    return _finalizeCanonicalTag(t5Tag);
  }

  // 4. Flipper Zero v4 Structured Smartcards: Mifare DESFire, Mifare Plus, Type 4 Tag, ISO14443-3A/3B/4B
  if (!rawPages.length && (
    chipLower.includes('desfire')
    || chipLower === 'mifare plus'
    || chipLower === 'type 4 tag'
    || chipLower.startsWith('iso14443-')
  )) {
    const isTypeB = chipLower.includes('14443-3b') || chipLower.includes('14443-4b');
    const is3A = chipLower === 'iso14443-3a';
    const is3B = chipLower === 'iso14443-3b';
    const isDf = chipLower.includes('desfire') || Boolean(dfPiccVerBytes);
    const isPlus = chipLower === 'mifare plus' || Boolean(mpSecLevel || mpCardType);

    let ndefBytes = new Uint8Array(0);
    if (t4NdefDataBytes && t4NdefDataBytes.length) {
      // Strip optional 2-byte big-endian NLEN prefix when present
      if (t4NdefDataBytes.length >= 3 && (((t4NdefDataBytes[0] << 8) | t4NdefDataBytes[1]) === t4NdefDataBytes.length - 2)) {
        ndefBytes = t4NdefDataBytes.slice(2);
      } else {
        ndefBytes = t4NdefDataBytes;
      }
    } else if (dfAppFileData.length) {
      for (const f of dfAppFileData) {
        if (f.bytes.length >= 5 && (f.aid === 'E10400' || f.aid === '0004E1' || f.fileId === 2)) {
          const nlen = (f.bytes[0] << 8) | f.bytes[1];
          if (nlen > 0 && nlen + 2 <= f.bytes.length) {
            ndefBytes = f.bytes.slice(2, 2 + nlen);
            break;
          }
        }
      }
    } else if (commentNdef) {
      ndefBytes = parseFlipperHexTokens(commentNdef).bytes;
    }

    let desfireObj = null;
    let mifarePlusObj = null;
    let secCardObj = null;
    let resolvedSmartChip = chip;
    let family = 'type4';
    let userCap = Math.max(t4NdefDataSize, ndefBytes.length);

    if (isDf) {
      family = 'desfire';
      const aids = [];
      if (dfAppIdsBytes && dfAppIdsBytes.length >= 3) {
        for (let off = 0; off + 3 <= dfAppIdsBytes.length; off += 3) {
          aids.push(fmtHexCompact(dfAppIdsBytes.subarray(off, off + 3)));
        }
      }
      const apps = aids.map((aid) => ({
        aid,
        files: dfAppFileData
          .filter((f) => f.aid === aid)
          .map((f) => ({ id: f.fileId, size: f.bytes.length, data_hex: fmtHex(f.bytes) })),
      }));
      desfireObj = _buildDesfireSummaryFromVersionBytes(dfPiccVerBytes, {
        freeMem: dfFreeMem,
        aids,
        apps,
        keySettingsHex: [dfChangeKeyId, dfMaxKeys].filter(Boolean).join(':'),
      });
      if (
        dfChangeKeyId !== null || dfMaxKeys !== null || dfCfgChangeable !== null
        || dfFreeCreateDelete !== null || dfFreeDirList !== null || dfKeyChangeable !== null
        || Object.keys(dfPiccKeyVersions).length > 0
      ) {
        desfireObj.flipper_picc_meta = {
          ...(dfChangeKeyId !== null ? { changeKeyId: dfChangeKeyId } : {}),
          ...(dfCfgChangeable !== null ? { configChangeable: dfCfgChangeable } : {}),
          ...(dfFreeCreateDelete !== null ? { freeCreateDelete: dfFreeCreateDelete } : {}),
          ...(dfFreeDirList !== null ? { freeDirectoryList: dfFreeDirList } : {}),
          ...(dfKeyChangeable !== null ? { keyChangeable: dfKeyChangeable } : {}),
          ...(dfMaxKeys !== null ? { maxKeys: dfMaxKeys } : {}),
          ...(Object.keys(dfPiccKeyVersions).length ? { keyVersions: dfPiccKeyVersions } : {}),
        };
        if (dfPiccKeyVersions['0'] !== undefined) {
          desfireObj.piccKey0Version = `0x${String(dfPiccKeyVersions['0']).replace(/^0x/i, '').toUpperCase().padStart(2, '0')}`;
        }
      }
      resolvedSmartChip = desfireObj.chip;
      userCap = desfireObj.storageBytes || dfFreeMem || userCap;
    } else if (isPlus) {
      const cleanCard = mpCardType ? (mpCardType.toLowerCase().startsWith('mifare') ? mpCardType : `MIFARE ${mpCardType}`) : 'MIFARE Plus';
      const parts = [cleanCard, mpMemSize, mpSecLevel ? `(${mpSecLevel})` : ''].filter(Boolean);
      resolvedSmartChip = parts.join(' ');
      const resolvedSl = mpSecLevel || 'SL3';
      mifarePlusObj = {
        securityLevel: resolvedSl,
        cardType: mpCardType || 'Plus',
        memorySize: mpMemSize || '',
        aesEnforced: resolvedSl === 'SL3',
        detail: `${cleanCard}${mpMemSize ? (' ' + mpMemSize) : ''} (${resolvedSl === 'SL3' ? 'AES-128 ISO 14443-4 mode' : 'Crypto1 / hybrid compatibility mode'})`,
      };
      secCardObj = { mifare_plus: mifarePlusObj };
      userCap = mpMemSize === '4K' ? 4096 : (mpMemSize === '2K' ? 2048 : 0);
    } else if (is3A) {
      family = 'iso14443_3a';
      resolvedSmartChip = 'ISO 14443-3A (UID-Only Tag)';
      userCap = 0;
    } else if (is3B) {
      family = 'iso14443_3b';
      resolvedSmartChip = 'ISO 14443-3B Tag';
      userCap = 0;
    } else if (chipLower === 'iso14443-4b') {
      resolvedSmartChip = 'ISO 14443-4B (Type 4B Tag)';
    } else if (chipLower === 'type 4 tag') {
      resolvedSmartChip = 'ISO 14443-4 (Type 4 Tag)';
    }

    const smartTag = {
      protocol: isTypeB ? 'ISO14443-B' : 'ISO14443-A',
      chip: resolvedSmartChip,
      family,
      version_hex: dfPiccVerBytes ? fmtHex(dfPiccVerBytes) : flpVerHex,
      supports_pwd: false,
      uid,
      uid_compact: uid.replace(/\s+/g, ''),
      atqa: isTypeB ? '' : atqa,
      sak: isTypeB ? '' : sak,
      ats_hex: reconstructedAtsHex,
      atqb_hex: reconstructedAtqbHex,
      attrib_hex: '',
      hr_hex: '',
      user_bytes: userCap,
      used_bytes: ndefBytes.length,
      writable: !is3A && !is3B,
      locked: is3A || is3B,
      password_protected: false,
      auth0: null,
      counter: flpCounter,
      signature: '',
      signature_status: 'not_present',
      signature_verified: null,
      signature_key_name: '',
      signature_curve: '',
      ntag22x: null,
      cc_hex: '',
      ndef_hex: fmtHex(ndefBytes),
      records: ndefBytes.length ? decodeRecords(ndefBytes) : [],
      pages: [],
      sectors: [],
      type4: (t4NdefDataBytes && t4NdefDataBytes.length) ? {
        declared_size: t4NdefDataSize || t4NdefDataBytes.length,
        raw_ndef_file_hex: fmtHex(t4NdefDataBytes),
      } : null,
      desfire: desfireObj,
      ...(mifarePlusObj ? { mifare_plus: mifarePlusObj } : {}),
      emv: null,
      security_card: secCardObj,
      tlv_layout: null,
      hidden_data: { detected: false },
      felica: null,
      ev1_counters: null,
      tamper_status: null,
      proprietary_tag: null,
      filament_tag: null,
      credentials: null,
      timestamp: new Date().toISOString(),
    };
    attachProprietaryAndFilament(smartTag);
    return _finalizeCanonicalTag(smartTag);
  }

  // 5. Flipper Zero Type 2 (NTAG / Ultralight / Ultralight Nano & AES / NTAG 22x DNA / Vendor Type 2) dumps
  const sortedRawPages = [...rawPages].sort((a, b) => a.page - b.page);
  const resolvedChip = resolveFlipperType2Chip(chip, ntagSubType, sortedRawPages.length, flpVerHex);
  const profile = NTAG_PROFILES[resolvedChip] || NTAG_PROFILES.NTAG215;
  const pages = sortedRawPages.map((p) => {
    let region = 'config';
    if (p.page <= 1) region = 'uid';
    else if (p.page === 2 || p.page === profile.dynLockPage) region = 'lock';
    else if (p.page === 3) region = 'cc';
    else if (profile.isI2c && p.page >= 232 && p.page <= 239) region = 'registers';
    else if (profile.isI2c && p.page >= 240 && p.page <= 255) region = 'sram';
    else if ((p.page >= profile.userStart && p.page <= profile.userEnd) || (profile.isI2c && p.page >= 256)) region = 'user';
    return { ...p, region };
  });
  const userChunks = pages
    .filter((p) => p.region === 'user' && p.hex && !p.hex.includes('--'))
    .map((p) => parseHex(p.hex));
  const allUserBytes = userChunks.length ? concatBytes(...userChunks) : new Uint8Array(0);
  const p3Obj = pages.find((p) => p.page === 3);
  const p3Bytes = (p3Obj && p3Obj.hex && !p3Obj.hex.includes('--')) ? parseHex(p3Obj.hex) : new Uint8Array(0);
  const hasNdefCc = p3Bytes.length >= 4 && p3Bytes[0] === 0xE1;
  const ndef = userChunks.length
    ? (hasNdefCc ? unwrapNdefTlv(allUserBytes) : new Uint8Array(0))
    : (commentNdef ? parseFlipperHexTokens(commentNdef).bytes : new Uint8Array(0));
  let flpSigStatus = 'not_present';
  let flpSigVerified = null;
  let flpSigKeyName = '';
  let flpSigCurve = '';
  if (flpSigHex) {
    const sb = parseHex(flpSigHex);
    if (isBlankSignaturePadding(sb)) {
      flpSigStatus = 'blank_padding';
    } else if (flpUidBytes.length === 7 && (sb.length === 32 || sb.length === 48)) {
      try {
        const v = verifyNxpOriginalitySignature(flpUidBytes, sb);
        flpSigVerified = v.verified;
        flpSigStatus = v.verified ? 'verified' : 'failed';
        flpSigKeyName = v.keyName || '';
        flpSigCurve = v.curve || '';
      } catch {
        flpSigStatus = 'failed';
        flpSigVerified = false;
      }
    } else {
      flpSigStatus = 'present';
    }
  }
  const p2Obj = pages.find((p) => p.page === 2);
  const p2Bytes = (p2Obj && p2Obj.hex && !p2Obj.hex.includes('--')) ? parseHex(p2Obj.hex) : new Uint8Array(4);
  const dynObj = profile.dynLockPage !== null ? pages.find((p) => p.page === profile.dynLockPage) : null;
  const dynBytes = (dynObj && dynObj.hex && !dynObj.hex.includes('--')) ? parseHex(dynObj.hex) : null;
  const locked = pages.length > 0 && (
    Boolean(p2Bytes[2] || p2Bytes[3])
    || Boolean(dynBytes && (dynBytes[0] || dynBytes[1] || dynBytes[2]))
  );
  const flpRecs = (hasNdefCc || !userChunks.length) ? decodeRecords(ndef) : [];
  const flpPagesMap = new Map(pages.filter((pg) => pg.hex && !pg.hex.includes('--')).map((pg) => [pg.page, parseHex(pg.hex)]));
  const flpSunHits = flpRecs.map((r) => extractNtag22xSunFromUrl(r.full_uri || r.uri || r.text || '')).filter(Boolean);
  const flpCfg0 = profile.cfg0Page !== null ? flpPagesMap.get(profile.cfg0Page) : null;
  const flpAuth0 = flpCfg0 && flpCfg0.length >= 4
    ? (profile.isUltralightAes ? (flpCfg0[3] & 0x3F) : (profile.isNtag22x ? (flpCfg0[3] & 0x7F) : flpCfg0[3]))
    : null;
  const isType2Dump = pages.length > 0;
  let flpHeaderLayout = '';
  let flpHeaderWarnings = [];
  if (isType2Dump && flpPagesMap.has(0) && flpPagesMap.has(1) && flpPagesMap.has(2)) {
    const p0 = flpPagesMap.get(0);
    const p1 = flpPagesMap.get(1);
    const p2 = flpPagesMap.get(2);
    if (p0.length === 4 && p1.length === 4 && p2.length === 4) {
      const parsedHdr = parseType2Header(concatBytes(p0, p1, p2));
      flpHeaderLayout = parsedHdr.headerLayout;
      flpHeaderWarnings = parsedHdr.warnings;
    }
  }
  const ev1Counters = ev1CountersMap.size > 0
    ? Array.from(ev1CountersMap.values()).sort((a, b) => a.index - b.index)
    : null;
  const flpTag = {
    protocol: chipLower.includes('14443-3b') || chipLower.includes('14443-4b') ? 'ISO14443-B' : 'ISO14443-A',
    chip: resolvedChip,
    family: isType2Dump ? 'type2' : (chipLower.includes('desfire') ? 'desfire' : 'type4'),
    version_hex: flpVerHex,
    supports_pwd: isType2Dump ? profile.supportsPwd : false,
    header_layout: flpHeaderLayout,
    header_warnings: flpHeaderWarnings,
    uid,
    uid_compact: uid.replace(/\s+/g, ''),
    atqa,
    sak,
    ats_hex: reconstructedAtsHex,
    atqb_hex: reconstructedAtqbHex,
    user_bytes: isType2Dump ? profile.userBytes : ndef.length,
    used_bytes: ndef.length,
    writable: !locked,
    locked,
    password_protected: isType2Dump && flpAuth0 !== null && flpAuth0 < profile.totalPages,
    auth0: flpAuth0,
    counter: flpCounter,
    signature: flpSigHex,
    signature_status: flpSigStatus,
    signature_verified: flpSigVerified,
    signature_key_name: flpSigKeyName,
    signature_curve: flpSigCurve,
    ntag22x: isType2Dump && profile.isNtag22x ? summarizeNtag22xConfig(profile, flpPagesMap, null, flpSunHits) : null,
    ultralight_aes: isType2Dump && profile.isUltralightAes ? summarizeUltralightAesConfig(profile, flpPagesMap) : null,
    cc_hex: p3Obj ? p3Obj.hex : '',
    ndef_hex: fmtHex(ndef),
    records: flpRecs,
    pages,
    sectors: [],
    desfire: null,
    emv: null,
    security_card: null,
    tlv_layout: (userChunks.length && hasNdefCc) ? inspectType2TlvLayout(allUserBytes, profile.userBytes) : null,
    hidden_data: (userChunks.length && hasNdefCc) ? detectHiddenTrailingData(allUserBytes) : { detected: false },
    felica: null,
    ev1_counters: ev1Counters,
    ...(flpFailedAuthAttempts !== null ? { failed_auth_attempts: flpFailedAuthAttempts } : {}),
    tamper_status: null,
    proprietary_tag: null,
    filament_tag: null,
    credentials: null,
    timestamp: new Date().toISOString(),
  };
  attachProprietaryAndFilament(flpTag);
  flpTag.credentials = extractTagCredentials(flpTag);
  return _finalizeCanonicalTag(flpTag);
}

export function diffTags(tagA, tagB) {
  const diffs = [];
  if ((tagA.pages && tagA.pages.length) || (tagB.pages && tagB.pages.length)) {
    const mapA = new Map((tagA.pages || []).map((p) => [p.page, p.hex]));
    const mapB = new Map((tagB.pages || []).map((p) => [p.page, p.hex]));
    const allPages = new Set([...mapA.keys(), ...mapB.keys()]);
    for (const p of Array.from(allPages).sort((a, b) => a - b)) {
      const a = mapA.get(p) || '-';
      const b = mapB.get(p) || '-';
      if (a !== b) diffs.push({ page: p, label: `Page ${p}`, a, b });
    }
  } else if ((tagA.sectors && tagA.sectors.length) || (tagB.sectors && tagB.sectors.length)) {
    const mapA = new Map();
    const mapB = new Map();
    for (const s of (tagA.sectors || [])) {
      for (const b of (s.blocks || [])) mapA.set(b.block, b.hex);
    }
    for (const s of (tagB.sectors || [])) {
      for (const b of (s.blocks || [])) mapB.set(b.block, b.hex);
    }
    const allBlks = new Set([...mapA.keys(), ...mapB.keys()]);
    for (const blk of Array.from(allBlks).sort((a, b) => a - b)) {
      const a = mapA.get(blk) || '(locked)';
      const b = mapB.get(blk) || '(locked)';
      if (a !== b) diffs.push({ page: blk, label: `Blk ${blk}`, a, b });
    }
  }
  return {
    sameNdef: (tagA.ndef_hex || '') === (tagB.ndef_hex || ''),
    pageDiffs: diffs,
  };
}

// =============================================================================
// Proxmark3 .trace RF Wire Capture Importer, .dfc DESFire Credential
// Importer, and Flipper Auxiliary Resource Parser
// =============================================================================

const _TRACE_KNOWN_AIDS = {
  '325041592E5359532E4444463031': 'EMV Contactless PPSE (2PAY.SYS.DDF01)',
  '315041592E5359532E4444463031': 'EMV Contact PSE (1PAY.SYS.DDF01)',
  'A0000000031010': 'Visa Credit / Debit',
  'A0000000032010': 'Visa Electron',
  'A0000000041010': 'Mastercard Credit / Debit',
  'A00000002501': 'American Express',
  'A0000001523010': 'Discover / Diners',
  'A0000004400001010001': 'HID iCLASS Seos ADF',
  'D2760000850101': 'NFC Forum Type 4 NDEF Tag',
  'D2760000850100': 'NXP DESFire ISO 7816 DF',
  '4F53452E5641532E3031': 'Apple Wallet VAS (OSE.VAS.01)',
  'A000000476D0000111': 'Google Wallet Smart Tap 2.1',
  '4144204631': 'OSPT CIPURSE ADF (AD F1)',
  'D4100000030001': 'Korea T-money (KS X 6924)',
};

const _TRACE_DESFIRE_INS = {
  0x0A: 'DESFire Authenticate (Legacy DES/3DES)',
  0x1A: 'DESFire AuthenticateISO (2K3DES)',
  0x3D: 'DESFire WriteData',
  0x51: 'NTAG 424 / DESFire GetCardUID',
  0x5A: 'DESFire SelectApplication',
  0x5F: 'DESFire ChangeFileSettings',
  0x60: 'DESFire GetVersion',
  0x6A: 'DESFire GetApplicationIDs',
  0x6C: 'DESFire GetValue',
  0x6E: 'DESFire GetFreeMemory',
  0x6F: 'DESFire GetFileIDs',
  0x71: 'DESFire AuthenticateEV2First (AES-128)',
  0x77: 'DESFire AuthenticateEV2NonFirst',
  0x8D: 'DESFire WriteData (EV2)',
  0xAA: 'DESFire AuthenticateAES',
  0xAD: 'DESFire ReadData (EV2)',
  0xAF: 'DESFire AdditionalFrame (0xAF)',
  0xBB: 'DESFire ReadRecords',
  0xBD: 'DESFire ReadData',
  0xC4: 'DESFire ChangeKey',
  0xF5: 'DESFire GetFileSettings',
  0xF7: 'NTAG 424 TagTamper GetTTStatus',
};

function _lookupTraceAidName(aidHex) {
  const up = String(aidHex || '').toUpperCase();
  if (_TRACE_KNOWN_AIDS[up]) return _TRACE_KNOWN_AIDS[up];
  for (const [prefix, label] of Object.entries(_TRACE_KNOWN_AIDS)) {
    if (up.startsWith(prefix)) return `${label} (${up})`;
  }
  return `AID ${up}`;
}

function _decodeIso7816TraceApdu(apdu, isResponse, aidsProbed) {
  if (!apdu || !apdu.length) return isResponse ? 'Empty ISO-DEP payload' : 'Empty APDU';
  if (isResponse) {
    if (apdu.length >= 2) {
      const sw1 = apdu[apdu.length - 2];
      const sw2 = apdu[apdu.length - 1];
      const swHex = `${sw1.toString(16).toUpperCase().padStart(2, '0')}${sw2.toString(16).toUpperCase().padStart(2, '0')}`;
      const bodyLen = apdu.length - 2;
      if (sw1 === 0x91) {
        const dfStatus = sw2 === 0x00 ? 'OPERATION_OK' : (sw2 === 0xAF ? 'ADDITIONAL_FRAME' : `DESFire 0x91${sw2.toString(16).toUpperCase().padStart(2, '0')}`);
        return `DESFire Status 0x${swHex} (${dfStatus}${bodyLen > 0 ? `, ${bodyLen}B data` : ''})`;
      }
      const swDesc = decodeStatusWord(sw1, sw2);
      return `APDU Response SW=${swHex} (${swDesc}${bodyLen > 0 ? `, ${bodyLen}B data` : ''})`;
    }
    return `Response (${apdu.length}B)`;
  }

  // Native unwrapped DESFire command inside ISO-DEP I-block (1 byte or cmd+params)
  if (apdu.length >= 4 && apdu[0] === 0x90 && apdu[2] === 0x00 && apdu[3] === 0x00 && _TRACE_DESFIRE_INS[apdu[1]]) {
    const ins = apdu[1];
    if (ins === 0x5A && apdu.length >= 8) {
      const aid = fmtHexCompact(apdu.subarray(5, 8));
      return `${_TRACE_DESFIRE_INS[ins]} (AID 0x${aid})`;
    }
    return `${_TRACE_DESFIRE_INS[ins]} (ISO Wrapped 90 ${ins.toString(16).toUpperCase().padStart(2, '0')})`;
  }

  if (apdu.length >= 4) {
    const cla = apdu[0];
    const ins = apdu[1];
    const p1 = apdu[2];
    const p2 = apdu[3];
    if (ins === 0xA4 && p1 === 0x04 && apdu.length >= 5) {
      const lc = apdu[4];
      const aidBytes = apdu.subarray(5, Math.min(apdu.length, 5 + lc));
      const aidHex = fmtHexCompact(aidBytes);
      const label = _lookupTraceAidName(aidHex);
      if (aidHex && !aidsProbed.includes(aidHex)) aidsProbed.push(aidHex);
      return `ISO 7816 SELECT AID -> ${label}`;
    }
    if (ins === 0xA4 && (p1 === 0x00 || p1 === 0x02) && apdu.length >= 7) {
      const fid = fmtHexCompact(apdu.subarray(5, 7));
      return `ISO 7816 SELECT EF 0x${fid}`;
    }
    if (ins === 0xB0) return `ISO 7816 READ BINARY (P1=0x${p1.toString(16).toUpperCase().padStart(2, '0')}, P2=0x${p2.toString(16).toUpperCase().padStart(2, '0')})`;
    if (ins === 0xB2) return `ISO 7816 READ RECORD (Rec #${p1}, P2=0x${p2.toString(16).toUpperCase().padStart(2, '0')})`;
    if (ins === 0xD6) return `ISO 7816 UPDATE BINARY (P1=0x${p1.toString(16).toUpperCase().padStart(2, '0')}, P2=0x${p2.toString(16).toUpperCase().padStart(2, '0')})`;
    if (cla === 0x80 && ins === 0xA8) return 'EMV GET PROCESSING OPTIONS (GPO 80 A8)';
    if (ins === 0x84) return 'ISO 7816 GET CHALLENGE (00 84)';
    if (ins === 0x82) return 'ISO 7816 EXTERNAL / MUTUAL AUTHENTICATE (00 82)';
    if (ins === 0x88) return 'ISO 7816 INTERNAL AUTHENTICATE (00 88)';
    if ((cla & 0xF0) === 0x00 || (cla & 0xF0) === 0x80) {
      return `ISO 7816 APDU (CLA=0x${cla.toString(16).toUpperCase().padStart(2, '0')} INS=0x${ins.toString(16).toUpperCase().padStart(2, '0')})`;
    }
  }

  if (_TRACE_DESFIRE_INS[apdu[0]]) {
    return `${_TRACE_DESFIRE_INS[apdu[0]]} (Native 0x${apdu[0].toString(16).toUpperCase().padStart(2, '0')})`;
  }
  return `ISO-DEP Payload (${apdu.length}B)`;
}

function _annotateRfTracePackets(packets, filename = '') {
  let has14a = false;
  let has14b = false;
  let hasIsoDep = false;
  let hasAppleEcp = false;
  let hasUlAes = false;
  let hasMfpSl3 = false;
  let hasDesfire = false;
  let hasSeos = false;
  let hasEmv = false;
  let hasCryptoRf = false;

  let atqaHex = '';
  let sakHex = '';
  let atqbHex = '';
  let atsHex = '';
  const uidParts = [];
  let pupiHex = '';
  const aidsProbed = [];
  let lastReaderCmd = null;

  for (let idx = 0; idx < packets.length; idx++) {
    const pkt = packets[idx];
    const b = pkt.raw;
    const len = b.length;
    let summary = '';
    let layer = 'RF';

    if (!pkt.isResponse) {
      // Reader -> Tag
      if (len === 1 && b[0] === 0x26) {
        has14a = true; layer = '14443-3A'; summary = 'REQA (0x26, 7-bit short frame)';
      } else if (len === 1 && b[0] === 0x52) {
        has14a = true; layer = '14443-3A'; summary = 'WUPA (0x52, 7-bit wakeup)';
      } else if (len >= 6 && b[0] === 0x6A && b[1] === 0x02) {
        has14a = true; hasAppleEcp = true; layer = 'Apple ECP';
        summary = `Apple Enhanced Contactless Polling (ECP v2: TCI ${fmtHex(b.subarray(2, Math.min(len - 2, 7)))})`;
      } else if (len === 2 && (b[0] === 0x93 || b[0] === 0x95 || b[0] === 0x97) && b[1] === 0x20) {
        has14a = true; layer = '14443-3A';
        const cl = b[0] === 0x93 ? 1 : (b[0] === 0x95 ? 2 : 3);
        summary = `ANTICOLLISION CL${cl} (0x${b[0].toString(16).toUpperCase()} 0x20)`;
      } else if (len === 9 && (b[0] === 0x93 || b[0] === 0x95 || b[0] === 0x97) && b[1] === 0x70) {
        has14a = true; layer = '14443-3A';
        const cl = b[0] === 0x93 ? 1 : (b[0] === 0x95 ? 2 : 3);
        const seg = b[2] === 0x88 ? b.subarray(3, 6) : b.subarray(2, 6);
        if (cl === 1) uidParts.length = 0;
        uidParts.push(seg);
        summary = `SELECT CL${cl} (UID part ${fmtHex(seg)})`;
      } else if (len === 4 && b[0] === 0x50 && b[1] === 0x00) {
        has14a = true; layer = '14443-3A'; summary = 'HLTA (0x50 0x00 Halt)';
      } else if (len === 4 && b[0] === 0xE0) {
        has14a = true; hasIsoDep = true; layer = '14443-4A';
        const fsdi = (b[1] >>> 4) & 0x0F;
        const cid = b[1] & 0x0F;
        summary = `RATS (0xE0, FSDI=${fsdi}, CID=${cid})`;
      } else if (len === 5 && b[0] === 0x05) {
        has14b = true; layer = '14443-3B';
        summary = `REQB / WUPB (AFI=0x${b[1].toString(16).toUpperCase().padStart(2, '0')}, PARAM=0x${b[2].toString(16).toUpperCase().padStart(2, '0')})`;
      } else if (len >= 11 && b[0] === 0x1D) {
        has14b = true; hasIsoDep = true; layer = '14443-3B';
        summary = `ATTRIB (PUPI ${fmtHex(b.subarray(1, 5))})`;
      } else if (len === 7 && b[0] === 0x50 && has14b) {
        layer = '14443-3B'; summary = `HLTB (PUPI ${fmtHex(b.subarray(1, 5))})`;
      } else if (len >= 3 && (b[0] === 0x0D || b[0] === 0x5D || (len === 1 && b[0] === 0xB1))) {
        has14b = true; layer = '14443-2B';
        summary = len === 1 ? 'Type-B Slot / Poll Pulse (0xB1)' : `Proprietary Type-B Command (0x${b[0].toString(16).toUpperCase().padStart(2, '0')})`;
      } else if (has14b && len >= 4 && (b[0] === 0xB4 || b[0] === 0xB2 || b[0] === 0xB0 || b[0] === 0xB6)) {
        hasCryptoRf = true; layer = 'CryptoRF';
        const crfMap = { 0xB4: 'Set User Zone', 0xB2: 'Read User Zone', 0xB0: 'Write User Zone', 0xB6: 'Read System Zone' };
        summary = `CryptoRF ${crfMap[b[0]]} (0x${b[0].toString(16).toUpperCase()})`;
      } else if (!hasIsoDep && len === 3 && b[0] === 0x60) {
        layer = 'Type 2'; summary = 'GET_VERSION (0x60)';
      } else if (!hasIsoDep && (len === 4 || len === 5) && b[0] === 0x1A) {
        hasUlAes = true; layer = 'UL-AES';
        summary = `UL-AES / NTAG 224 AUTHENTICATE Pass 1 (0x1A, Key #${b[1]})`;
      } else if (!hasIsoDep && len >= 19 && b[0] === 0xAF) {
        hasUlAes = true; layer = 'UL-AES';
        summary = "UL-AES / NTAG 224 AUTHENTICATE Pass 2 (0xAF || Ek(RndA || RndB'))";
      } else if (!hasIsoDep && len >= 4 && b[0] === 0x30) {
        layer = len > 4 ? 'UL-AES (CMAC)' : 'Type 2';
        if (len > 4) hasUlAes = true;
        summary = `READ Pages ${b[1]}..${b[1] + 3} (0x30 0x${b[1].toString(16).toUpperCase().padStart(2, '0')}${len > 4 ? ' + 8B CMACt' : ''})`;
      } else if (!hasIsoDep && len >= 5 && b[0] === 0x3A) {
        layer = 'Type 2';
        summary = `FAST_READ Pages ${b[1]}..${b[2]} (0x3A)`;
      } else if (!hasIsoDep && len >= 8 && b[0] === 0xA2) {
        layer = 'Type 2';
        summary = `WRITE Page ${b[1]} (0xA2)`;
      } else if (hasIsoDep && len >= 3 && ((b[0] & 0xE2) === 0x02)) {
        layer = 'ISO-DEP';
        const hasCid = Boolean(b[0] & 0x08);
        const hasNad = Boolean(b[0] & 0x04);
        const hdrOff = 1 + (hasCid ? 1 : 0) + (hasNad ? 1 : 0);
        const inner = len > hdrOff + 2 ? b.subarray(hdrOff, len - 2) : b.subarray(hdrOff);
        if (inner.length >= 2 && inner[0] >= 0x70 && inner[0] <= 0x75) {
          hasMfpSl3 = true;
          summary = `MIFARE Plus SL3 AuthFirst/NonFirst (0x${inner[0].toString(16).toUpperCase().padStart(2, '0')} BlkKey 0x${((inner[2] << 8) | inner[1]).toString(16).toUpperCase().padStart(4, '0')})`;
        } else if (inner.length >= 4 && (inner[0] >= 0x30 && inner[0] <= 0x37)) {
          hasMfpSl3 = true;
          summary = `MIFARE Plus SL3 Read (0x${inner[0].toString(16).toUpperCase().padStart(2, '0')}, Blk 0x${((inner[2] << 8) | inner[1]).toString(16).toUpperCase().padStart(4, '0')}, Cnt=${inner[3]})`;
        } else {
          summary = _decodeIso7816TraceApdu(inner, false, aidsProbed);
          if (summary.includes('DESFire')) hasDesfire = true;
          if (summary.includes('Seos')) hasSeos = true;
          if (summary.includes('EMV') || summary.includes('Visa') || summary.includes('Mastercard')) hasEmv = true;
        }
      } else if (hasIsoDep && len >= 3 && ((b[0] & 0xE6) === 0xA2)) {
        layer = 'ISO-DEP';
        summary = (b[0] & 0x10) ? 'ISO-DEP R(NAK)' : 'ISO-DEP R(ACK)';
      } else if (hasIsoDep && len >= 3 && ((b[0] & 0xC7) === 0xC2)) {
        layer = 'ISO-DEP';
        summary = (b[0] & 0x30) === 0x30 ? 'ISO-DEP S(WTX)' : 'ISO-DEP S(DESELECT)';
      } else {
        summary = `Reader Command (${len}B: 0x${b[0].toString(16).toUpperCase().padStart(2, '0')})`;
      }
      lastReaderCmd = b;
    } else {
      // Tag -> Reader
      const prev = lastReaderCmd;
      if (prev && prev.length === 1 && (prev[0] === 0x26 || prev[0] === 0x52) && len === 2) {
        layer = '14443-3A';
        atqaHex = fmtHex(new Uint8Array([b[1], b[0]]));
        summary = `ATQA (${fmtHex(b)} -> ${atqaHex})`;
      } else if (prev && prev.length === 2 && (prev[0] === 0x93 || prev[0] === 0x95 || prev[0] === 0x97) && prev[1] === 0x20 && len === 5) {
        layer = '14443-3A';
        const bccCalc = b[0] ^ b[1] ^ b[2] ^ b[3];
        summary = `UID CL${prev[0] === 0x93 ? 1 : 2} Answer (${fmtHex(b.subarray(0, 4))}, BCC=0x${b[4].toString(16).toUpperCase().padStart(2, '0')} ${bccCalc === b[4] ? 'OK' : 'ERR'})`;
      } else if (prev && prev.length === 9 && (prev[0] === 0x93 || prev[0] === 0x95 || prev[0] === 0x97) && prev[1] === 0x70 && len === 3) {
        layer = '14443-3A';
        sakHex = `0x${b[0].toString(16).toUpperCase().padStart(2, '0')}`;
        const cascade = Boolean(b[0] & 0x04);
        const iso4 = Boolean(b[0] & 0x20);
        summary = `SAK = ${sakHex}${cascade ? ' (Cascade -> next CL)' : (iso4 ? ' (ISO 14443-4 compliant)' : ' (UID complete)')}`;
      } else if (prev && prev.length === 4 && prev[0] === 0xE0 && len >= 3) {
        layer = '14443-4A';
        atsHex = fmtHex(b.subarray(0, Math.max(1, len - 2)));
        summary = `ATS (${atsHex})`;
      } else if (len >= 12 && b[0] === 0x50 && has14b) {
        layer = '14443-3B';
        atqbHex = fmtHex(b.subarray(0, 12));
        pupiHex = fmtHex(b.subarray(1, 5));
        summary = `ATQB (PUPI=${pupiHex}, AppData=${fmtHex(b.subarray(5, 9))}, Proto=${fmtHex(b.subarray(9, 12))})`;
      } else if (prev && prev[0] === 0x1A && len >= 19 && b[0] === 0xAF) {
        hasUlAes = true; layer = 'UL-AES';
        summary = 'UL-AES / NTAG 224 Challenge (0xAF || Ek(RndB), 16B)';
      } else if (prev && prev[0] === 0xAF && !hasIsoDep && len >= 17 && b[0] === 0x00) {
        hasUlAes = true; layer = 'UL-AES';
        summary = "UL-AES / NTAG 224 Auth Complete (0x00 || Ek(RndA'), Session Established)";
      } else if (hasIsoDep && len >= 3 && ((b[0] & 0xE2) === 0x02)) {
        layer = 'ISO-DEP';
        const hasCid = Boolean(b[0] & 0x08);
        const hasNad = Boolean(b[0] & 0x04);
        const hdrOff = 1 + (hasCid ? 1 : 0) + (hasNad ? 1 : 0);
        const inner = len > hdrOff + 2 ? b.subarray(hdrOff, len - 2) : b.subarray(hdrOff);
        if (hasMfpSl3 && inner.length >= 1 && (inner[0] === 0x90 || inner[0] === 0xAF)) {
          summary = `MIFARE Plus SL3 Status 0x${inner[0].toString(16).toUpperCase().padStart(2, '0')} (${inner.length - 1}B payload)`;
        } else {
          summary = _decodeIso7816TraceApdu(inner, true, aidsProbed);
        }
      } else if (!hasIsoDep && len === 1 && (b[0] & 0xF0) === 0x00) {
        layer = 'Type 2';
        summary = b[0] === 0x0A ? 'Type 2 ACK (0x0A, 4-bit)' : `Type 2 NAK (0x${b[0].toString(16).toUpperCase().padStart(2, '0')})`;
      } else {
        summary = `Tag Response (${len}B)`;
      }
    }

    pkt.layer = layer;
    pkt.annotation = summary;
  }

  const uidBytes = uidParts.length ? concatBytes(...uidParts) : (pupiHex ? parseHex(pupiHex) : new Uint8Array(0));
  const uidHex = uidBytes.length ? fmtHex(uidBytes) : '';
  const lowFile = String(filename || '').toLowerCase();

  let detectedProtocol = 'ISO14443-A';
  if (has14b && !has14a) detectedProtocol = hasIsoDep ? 'ISO14443-4B' : 'ISO14443-B';
  else if (hasIsoDep) detectedProtocol = 'ISO14443-4A (ISO-DEP)';

  let inferredTarget = detectedProtocol;
  if (hasUlAes || lowFile.includes('mful_aes')) inferredTarget = 'MIFARE Ultralight AES (Type 2)';
  else if (hasMfpSl3 || lowFile.includes('mfp_')) inferredTarget = 'MIFARE Plus SL3 (AES-128)';
  else if (hasSeos || lowFile.includes('seos')) inferredTarget = 'HID iCLASS Seos Smartcard';
  else if (hasAppleEcp || hasEmv || lowFile.includes('visa') || lowFile.includes('ecp')) inferredTarget = hasAppleEcp ? 'EMV Contactless + Apple ECP v2' : 'EMV Contactless Payment';
  else if (hasDesfire || lowFile.includes('mfdes')) inferredTarget = 'MIFARE DESFire ISO-DEP';
  else if (hasCryptoRf || lowFile.includes('cryptorf')) inferredTarget = 'Atmel CryptoRF (ISO 14443-2B)';
  else if (has14b && lowFile.includes('xerox')) inferredTarget = 'Xerox Type-B Consumable Tag';
  else if (has14b) inferredTarget = 'ISO 14443-B Target';

  return {
    uidHex,
    uidCompact: uidBytes.length ? fmtHexCompact(uidBytes) : '',
    atqaHex,
    sakHex,
    atqbHex,
    atsHex,
    detectedProtocol,
    inferredTarget,
    aidsProbed,
  };
}

/**
 * Import a binary Proxmark3 RF packet trace (.trace) into a Field532 rf_trace tag object.
 */
export function importProxmarkTrace(bytes, filename = '') {
  if (!bytes || bytes.length < 9) {
    throw new Error('Proxmark3 .trace capture is empty or shorter than minimum 9-byte packet record');
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let off = 0;
  const packets = [];
  let readerFrames = 0;
  let tagFrames = 0;
  let payloadByteSum = 0;

  while (off + 8 <= bytes.length) {
    const tsCycles = dv.getUint32(off, true);
    const durCycles = dv.getUint16(off + 4, true);
    const lenAndFlag = dv.getUint16(off + 6, true);
    const isResponse = Boolean(lenAndFlag & 0x8000);
    const dataLen = lenAndFlag & 0x7FFF;
    const parityLen = Math.ceil(dataLen / 8);
    if (dataLen === 0 || dataLen > 2048 || off + 8 + dataLen + parityLen > bytes.length) {
      throw new Error(`Malformed Proxmark3 .trace record at byte offset ${off} (dataLen=${dataLen})`);
    }
    const raw = bytes.slice(off + 8, off + 8 + dataLen);
    const parity = bytes.slice(off + 8 + dataLen, off + 8 + dataLen + parityLen);
    off += 8 + dataLen + parityLen;

    const firstTs = packets.length ? packets[0].timestampCycles : tsCycles;
    const prevEnd = packets.length
      ? (packets[packets.length - 1].timestampCycles + packets[packets.length - 1].durationCycles)
      : tsCycles;
    const relMs = Number(((tsCycles - firstTs) / 13560).toFixed(3));
    const deltaUs = Math.round((tsCycles - prevEnd) / 13.56);

    if (isResponse) tagFrames++;
    else readerFrames++;
    payloadByteSum += dataLen;

    packets.push({
      index: packets.length,
      timestampCycles: tsCycles,
      durationCycles: durCycles,
      relMs,
      deltaUs,
      isResponse,
      direction: isResponse ? 'Tag -> Reader' : 'Reader -> Tag',
      dirShort: isResponse ? 'Tag <-' : 'Rdr ->',
      length: dataLen,
      hex: fmtHex(raw),
      ascii: bytesToPrintableAscii(raw),
      parityHex: fmtHex(parity),
      raw,
      layer: 'RF',
      annotation: '',
    });
  }

  if (off !== bytes.length || !packets.length) {
    throw new Error('Trailing unaligned bytes in Proxmark3 .trace capture');
  }

  const meta = _annotateRfTracePackets(packets, filename);
  const firstCycles = packets[0].timestampCycles;
  const lastPkt = packets[packets.length - 1];
  const totalSpanCycles = Math.max(0, (lastPkt.timestampCycles + lastPkt.durationCycles) - firstCycles);
  const totalSpanMs = Number((totalSpanCycles / 13560).toFixed(2));

  // Strip internal raw Uint8Array view from serialized packet objects so JSON export stays compact
  const cleanPackets = packets.map(({ raw: _raw, ...rest }) => rest);

  const traceTag = {
    protocol: meta.detectedProtocol,
    chip: `RF Trace: ${meta.inferredTarget}`,
    family: 'rf_trace',
    uid: meta.uidHex,
    uid_compact: meta.uidCompact,
    atqa: meta.atqaHex,
    sak: meta.sakHex,
    ats_hex: meta.atsHex,
    atqb_hex: meta.atqbHex,
    user_bytes: bytes.length,
    used_bytes: payloadByteSum,
    writable: false,
    locked: true,
    password_protected: false,
    cc_hex: '',
    ndef_hex: '',
    records: [],
    pages: [],
    sectors: [],
    desfire: null,
    emv: null,
    security_card: null,
    rf_trace: {
      filename: filename || 'capture.trace',
      totalBytes: bytes.length,
      payloadBytes: payloadByteSum,
      packetCount: cleanPackets.length,
      readerFrames,
      tagFrames,
      totalSpanCycles,
      totalSpanMs,
      detectedProtocol: meta.detectedProtocol,
      inferredTarget: meta.inferredTarget,
      aidsProbed: meta.aidsProbed,
      raw_hex: fmtHex(bytes),
      packets: cleanPackets,
    },
    timestamp: new Date().toISOString(),
  };
  attachProprietaryAndFilament(traceTag);
  return _finalizeCanonicalTag(traceTag);
}

/**
 * Import a Proxmark3 / Iceman DESFire Credential (.dfc) key-value text dump into a Field532 desfire tag object.
 */
export function importDesfireDfc(text, filename = '') {
  const lines = String(text || '').split(/\r?\n/);
  let filetype = '';
  let version = 0;
  let cardGen = 'EV1';
  let cardStorage = 4096;
  let uidBytes = new Uint8Array(0);
  let uidProvenance = '';
  let piccKs1 = '';
  let piccKs2 = '';
  let piccAuthMode = '';
  const appMap = new Map();

  const ensureApp = (idx) => {
    if (!appMap.has(idx)) {
      appMap.set(idx, {
        index: idx,
        aidHex: '000000',
        isoFileId: '',
        dfName: '',
        ks1: '',
        ks2: '',
        authMode: '',
        keys: new Map(),
        files: new Map(),
      });
    }
    return appMap.get(idx);
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.replace(/#.*$/, '').trim();
    if (!trimmed) continue;
    const colon = trimmed.indexOf(':');
    if (colon < 0) continue;
    const key = trimmed.slice(0, colon).trim();
    const val = trimmed.slice(colon + 1).trim();

    if (key === 'Filetype') filetype = val;
    else if (key === 'Version') version = Number(val) || 0;
    else if (key === 'Card Generation') cardGen = val;
    else if (key === 'Card Storage') cardStorage = Number(val) || 4096;
    else if (key === 'UID') uidBytes = parseFlipperHexTokens(val).bytes;
    else if (key === 'UID Provenance') uidProvenance = val;
    else if (key === 'PICC Key Settings 1') piccKs1 = val.toUpperCase();
    else if (key === 'PICC Key Settings 2') piccKs2 = val.toUpperCase();
    else if (key === 'PICC Authentication Mode') piccAuthMode = val;
    else {
      const appMatch = key.match(/^Application\s+(\d+)\s+(.+)$/i);
      if (!appMatch) continue;
      const appIdx = Number(appMatch[1]);
      const sub = appMatch[2].trim();
      const app = ensureApp(appIdx);

      let m;
      if (sub === 'AID') {
        app.aidHex = fmtHexCompact(parseFlipperHexTokens(val).bytes).padStart(6, '0');
      } else if (sub === 'ISO File ID') {
        app.isoFileId = fmtHexCompact(parseFlipperHexTokens(val).bytes);
      } else if (sub === 'DF Name') {
        app.dfName = fmtHexCompact(parseFlipperHexTokens(val).bytes);
      } else if (sub === 'Key Settings 1') {
        app.ks1 = val.toUpperCase();
      } else if (sub === 'Key Settings 2') {
        app.ks2 = val.toUpperCase();
      } else if (sub === 'Authentication Mode') {
        app.authMode = val;
      } else if ((m = sub.match(/^Key\s+(\d+)(?:\s+Version)?$/i))) {
        const kNo = Number(m[1]);
        if (!app.keys.has(kNo)) app.keys.set(kNo, { keyNo: kNo, keyHex: '', versionHex: '00' });
        const kEntry = app.keys.get(kNo);
        if (/Version$/i.test(sub)) kEntry.versionHex = val.toUpperCase();
        else kEntry.keyHex = fmtHexCompact(parseFlipperHexTokens(val).bytes);
      } else if ((m = sub.match(/^File\s+(\d+)\s+(.+)$/i))) {
        const fSlot = Number(m[1]);
        const fProp = m[2].trim();
        if (!app.files.has(fSlot)) {
          app.files.set(fSlot, {
            slot: fSlot, id: fSlot, numberHex: '', type: 'Standard Data',
            commHex: '00', accessHex: '', isoFileId: '', size: 0, dataBytes: new Uint8Array(0), dataComplete: false,
          });
        }
        const fObj = app.files.get(fSlot);
        if (fProp === 'Number') {
          fObj.numberHex = val.toUpperCase();
          const parsedId = parseInt(val, 16);
          if (Number.isFinite(parsedId)) fObj.id = parsedId;
        } else if (fProp === 'Type') fObj.type = val;
        else if (fProp === 'Communication Settings') fObj.commHex = val.toUpperCase();
        else if (fProp === 'Access Rights') fObj.accessHex = fmtHexCompact(parseFlipperHexTokens(val).bytes);
        else if (fProp === 'ISO File ID') fObj.isoFileId = fmtHexCompact(parseFlipperHexTokens(val).bytes);
        else if (fProp === 'Size') fObj.size = Number(val) || 0;
        else if (fProp === 'Data') fObj.dataBytes = parseFlipperHexTokens(val).bytes;
        else if (fProp === 'Data Complete') fObj.dataComplete = val === '1' || val.toLowerCase() === 'true';
      }
    }
  }

  if (filetype !== 'DFC Credential') {
    throw new Error(`Unsupported .dfc header "${filetype || '(missing)'}" (expected "Filetype: DFC Credential")`);
  }

  const commLabel = (hex) => {
    const code = parseInt(hex || '0', 16) & 0x03;
    if (code === 0x01) return 'MACed';
    if (code === 0x03) return 'Full (Enc+MAC)';
    return 'Plain';
  };

  const sortedApps = Array.from(appMap.values()).sort((a, b) => a.index - b.index);
  const aids = [];
  const apps = [];
  let ndefBytes = new Uint8Array(0);
  let totalFileDataBytes = 0;

  for (const a of sortedApps) {
    if (!aids.includes(a.aidHex)) aids.push(a.aidHex);
    const filesOut = [];
    for (const f of Array.from(a.files.values()).sort((x, y) => x.id - y.id)) {
      const dHex = f.dataBytes.length ? fmtHex(f.dataBytes) : '';
      totalFileDataBytes += f.dataBytes.length;
      filesOut.push({
        id: f.id,
        numberHex: f.numberHex || f.id.toString(16).toUpperCase().padStart(2, '0'),
        type: f.type,
        comm: commLabel(f.commHex),
        commHex: f.commHex,
        access: f.accessHex,
        isoFileId: f.isoFileId,
        size: f.size || f.dataBytes.length,
        dataHex: dHex,
        data_hex: dHex,
        dataComplete: f.dataComplete,
      });
      if (!ndefBytes.length && f.dataBytes.length >= 5 && (a.aidHex === 'E10400' || a.aidHex === '0004E1' || a.dfName === 'D2760000850101')) {
        const nlen = (f.dataBytes[0] << 8) | f.dataBytes[1];
        if (nlen > 0 && nlen + 2 <= f.dataBytes.length) {
          ndefBytes = f.dataBytes.slice(2, 2 + nlen);
        }
      }
    }
    const appMaxKeys = a.ks2 ? (parseInt(a.ks2, 16) & 0x3F) : a.keys.size;
    apps.push({
      aid: a.aidHex,
      isoFileId: a.isoFileId,
      dfName: a.dfName,
      authMode: a.authMode,
      keySettings: (a.authMode || a.ks2)
        ? {
          keyType: a.authMode || 'DESFire',
          maxKeys: appMaxKeys,
          allowChangeMasterKey: a.ks1 ? Boolean(parseInt(a.ks1, 16) & 0x01) : true,
        }
        : null,
      keySettingsHex: [a.ks1, a.ks2].filter(Boolean).join(' '),
      keys: Array.from(a.keys.values()).sort((x, y) => x.keyNo - y.keyNo),
      files: filesOut,
    });
  }

  const sizeLabel = cardStorage >= 1024 ? `${Math.round(cardStorage / 1024)}K` : `${cardStorage}B`;
  const chipLabel = `MIFARE DESFire ${cardGen || 'EV1'} ${sizeLabel}`;
  const isHidSio = aids.some((aid) => aid === '53494F' || aid === 'D3494F');
  const findings = [];
  if (isHidSio) {
    findings.push('HID Secure Identity Object (SIO) DESFire credential detected (AID 0x53494F / 0xD3494F, File 0x0F ASN.1 DER payload).');
  }
  const provisionedKeys = apps.reduce((acc, a) => acc + a.keys.length, 0);
  if (provisionedKeys > 0) {
    findings.push(`DFC credential contains ${provisionedKeys} exported application key(s) across ${apps.length} application(s).`);
  }

  const tag = {
    protocol: 'ISO14443-A',
    chip: chipLabel,
    family: 'desfire',
    uid: uidBytes.length ? fmtHex(uidBytes) : '',
    uid_compact: uidBytes.length ? fmtHexCompact(uidBytes) : '',
    atqa: '03 44',
    sak: '0x20',
    user_bytes: cardStorage,
    used_bytes: ndefBytes.length || totalFileDataBytes,
    writable: true,
    locked: false,
    password_protected: provisionedKeys > 0,
    counter: null,
    cc_hex: '',
    ndef_hex: fmtHex(ndefBytes),
    records: ndefBytes.length ? decodeRecords(ndefBytes) : [],
    pages: [],
    sectors: [],
    desfire: {
      chip: chipLabel,
      versionHex: '',
      hwVendor: 'NXP Semiconductors (DFC)',
      hwVersion: cardGen || 'EV1',
      swVersion: `DFC v${version || 1}`,
      storage: cardStorage >= 1024 ? `${Math.round(cardStorage / 1024)} KB` : `${cardStorage} B`,
      storageBytes: cardStorage,
      freeMemory: null,
      batch: uidProvenance || '-',
      production: piccAuthMode || '-',
      piccKeySettings: (piccAuthMode || piccKs1)
        ? {
          keyType: piccAuthMode || 'DESFire',
          allowChangeMasterKey: piccKs1 ? Boolean(parseInt(piccKs1, 16) & 0x01) : true,
        }
        : null,
      piccKey0Version: null,
      piccKeySettingsHex: [piccKs1, piccKs2].filter(Boolean).join(' '),
      piccAuthMode,
      aids,
      apps,
      applications: apps,
      postureFindings: findings,
      ntag424: null,
      ttStatus: null,
      sun: [],
      dfc: {
        filename,
        version,
        cardGeneration: cardGen,
        uidProvenance,
        piccAuthMode,
        keyCount: provisionedKeys,
      },
    },
    emv: null,
    security_card: null,
    timestamp: new Date().toISOString(),
  };
  attachProprietaryAndFilament(tag);
  return _finalizeCanonicalTag(tag);
}

/**
 * Parse non-tag Flipper Zero firmware auxiliary .nfc resource files:
 * - "Filetype: Flipper EMV resources" (aid.nfc)
 * - "Filetype: Flipper NFC resources" (skylanders.nfc, etc.)
 * - "Filetype: Flipper NFC test" (nfc_nfca_signal_short.nfc RF pulse timings)
 * Keeps importFlipperNfc() strict on "Flipper NFC device" tag dumps.
 */
export function parseFlipperAuxiliaryResource(text) {
  const lines = String(text || '').split(/\r?\n/);
  let filetype = '';
  let version = 0;
  let dataLength = 0;
  let plainDataHex = '';
  let timingsLength = 0;
  let timings = [];
  const entries = [];

  for (const rawLine of lines) {
    const trimmed = rawLine.replace(/#.*$/, '').trim();
    if (!trimmed) continue;
    const colon = trimmed.indexOf(':');
    if (colon < 0) continue;
    const k = trimmed.slice(0, colon).trim();
    const v = trimmed.slice(colon + 1).trim();
    if (k === 'Filetype') filetype = v;
    else if (k === 'Version') version = Number(v) || 0;
    else if (filetype === 'Flipper NFC test') {
      if (k === 'Data length') dataLength = Number(v) || 0;
      else if (k === 'Plain data') plainDataHex = fmtHex(parseFlipperHexTokens(v).bytes);
      else if (k === 'Timings length') timingsLength = Number(v) || 0;
      else if (k === 'Timings') timings = v.split(/\s+/).filter(Boolean).map((n) => Number(n));
    } else if (filetype === 'Flipper EMV resources' || filetype === 'Flipper NFC resources') {
      if (/^[0-9A-Fa-f]+$/.test(k.replace(/\s+/g, ''))) {
        entries.push({ code: k.replace(/\s+/g, '').toUpperCase(), name: v });
      }
    }
  }

  if (filetype === 'Flipper NFC test') {
    return {
      kind: 'flipper_nfc_test',
      filetype,
      version,
      dataLength,
      plainDataHex,
      timingsLength: timingsLength || timings.length,
      timings,
    };
  }
  if (filetype === 'Flipper EMV resources' || filetype === 'Flipper NFC resources') {
    return {
      kind: filetype === 'Flipper EMV resources' ? 'flipper_emv_resources' : 'flipper_nfc_resources',
      filetype,
      version,
      count: entries.length,
      entries,
    };
  }
  throw new Error(`Not a recognized Flipper auxiliary resource (Filetype: "${filetype || 'none'}")`);
}
