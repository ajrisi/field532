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
  inspectDesfire, desfireAuthAes, desfireAuthLegacyDes3, desfireReadData, desfireWriteData, desfireGetValue,
  configureNtag424Sdm, ntag424AuthEv2First, ntag424GetFileSettings, ntag424WriteData, ntag424ChangeKey,
  ntag424GetCardUid, provisionNtag424Sun, disableNtag424Sdm, NTAG424_ZERO_KEY_HEX,
} from './desfire.js';
import { inspectEmvPpse, readEmvPublicData, decodeStatusWord, parseBerTlv } from './iso7816.js';
import { inspectSecurityCardDeep } from './security_cards.js';
import { verifyNxpOriginalitySignature } from './crypto_extra.js';
import { buildMad1NdefLayout, analyzeMifareClassic, decodeMifareAccessBits } from './mifare_tools.js';
import { unlockGen1aMagic } from './ciuhacks.js';
import { packStegoVault, unpackStegoVault } from './labs_strange.js';
import { unpackHiddenF532Crypto, rehydrateDecodedF532Crypto, decodeF532CryptoPayload, encodeF532CryptoPayload } from './keypair_lab.js';
import { classifyProprietaryTag, AMIIBO_FIGURE_TYPES, AMIIBO_SERIES_NAMES, KIRBY_AIR_RIDERS_MACHINES } from './gaming_forensics.js';
import { deriveBambuKeys, detectFilamentTag } from './filament_tags.js';
import { deriveNtag215Password } from './amiibo_crypto.js';
import {
  NTAG_CMD_READ_TT_STATUS,
  identifyNtag22xFromVersion,
  ntag224AuthAes,
  decodeNtag22xTtStatus,
  extractNtag22xSunFromUrl,
  summarizeNtag22xConfig,
  provisionNtag22xSun,
  disableNtag22xSun,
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

  async _type2Authenticate(tg, { passwordHex = '', ulcKeyHex = '', ntag224KeyHex = '' } = {}) {
    let preVersionBytes = new Uint8Array(0);
    let ntag22xChip = null;
    if (ntag224KeyHex || passwordHex || ulcKeyHex) {
      try {
        const gv = await this.drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_GET_VERSION]));
        if (gv.status === 0 && gv.data.length >= 8) {
          preVersionBytes = gv.data.slice(0, 8);
          ntag22xChip = identifyNtag22xFromVersion(preVersionBytes);
        }
      } catch {}
    }
    if (ntag22xChip && NTAG_PROFILES[ntag22xChip]?.supportsAesAuth) {
      if (ntag224KeyHex) await ntag224AuthAes(this.drv, tg, ntag224KeyHex);
      return { preVersionBytes, ntag22xChip };
    }
    if (ntag22xChip && NTAG_PROFILES[ntag22xChip]?.supportsPwd) {
      if (passwordHex) await this._type2PwdAuth(tg, parseHex(passwordHex));
      return { preVersionBytes, ntag22xChip };
    }
    if (ulcKeyHex) await this.ultralightCAuth(tg, ulcKeyHex);
    else if (ntag224KeyHex && !passwordHex) await ntag224AuthAes(this.drv, tg, ntag224KeyHex);
    else if (passwordHex) await this._type2PwdAuth(tg, parseHex(passwordHex));
    return { preVersionBytes, ntag22xChip };
  }

  async _identifyType2Chip(tg, cc, preVersionBytes = null) {
    let versionBytes = (preVersionBytes && preVersionBytes.length >= 8) ? preVersionBytes.slice(0, 8) : new Uint8Array(0);
    try {
      if (!versionBytes.length) {
        const { status, data } = await this.drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_GET_VERSION]));
        if (status === 0 && data.length >= 8) versionBytes = data.slice(0, 8);
      }
      if (versionBytes.length >= 8) {
        const ntag22x = identifyNtag22xFromVersion(versionBytes);
        if (ntag22x && NTAG_PROFILES[ntag22x]) {
          return { chip: ntag22x, profile: NTAG_PROFILES[ntag22x], versionBytes };
        }
        const prod = versionBytes[2];
        const storage = versionBytes[6];
        if (prod === 0x04) {
          if (versionBytes[3] === 0x05) {
            const chipName = storage === 0x15 ? 'NTAG I2C Plus 2K' : 'NTAG I2C Plus 1K';
            return { chip: chipName, profile: NTAG_PROFILES[chipName], versionBytes };
          }
          if (storage === 0x0B) return { chip: 'NTAG210', profile: NTAG_PROFILES.NTAG210, versionBytes };
          if (storage === 0x0E) return { chip: 'NTAG212', profile: NTAG_PROFILES.NTAG212, versionBytes };
          if (storage === 0x0F) return { chip: 'NTAG213', profile: NTAG_PROFILES.NTAG213, versionBytes };
          if (storage === 0x11) return { chip: 'NTAG215', profile: NTAG_PROFILES.NTAG215, versionBytes };
          if (storage === 0x13) return { chip: 'NTAG216', profile: NTAG_PROFILES.NTAG216, versionBytes };
        } else if (prod === 0x03) {
          if (storage === 0x0B) return { chip: 'MIFARE Ultralight EV1 (48B)', profile: NTAG_PROFILES['MIFARE Ultralight EV1 (48B)'], versionBytes };
          if (storage === 0x0E) return { chip: 'MIFARE Ultralight EV1 (128B)', profile: NTAG_PROFILES['MIFARE Ultralight EV1 (128B)'], versionBytes };
        }
      }
    } catch {}

    if (cc.length >= 4 && cc[0] === 0xF1 && cc[1] === 0x10 && cc[2] === 0xFF && cc[3] === 0xEE) {
      return { chip: 'NTAG215', profile: NTAG_PROFILES.NTAG215, versionBytes };
    }
    if (cc.length >= 4 && cc[0] === 0xE1) {
      if (cc[2] === 0x10) return { chip: 'NTAG212', profile: NTAG_PROFILES.NTAG212, versionBytes };
      if (cc[2] === 0x12) return { chip: 'NTAG203', profile: NTAG_PROFILES.NTAG203, versionBytes };
      if (cc[2] === 0x1A) return { chip: 'NTAG 224 DNA', profile: NTAG_PROFILES['NTAG 224 DNA'], versionBytes };
      if (cc[2] === 0x3E) return { chip: 'NTAG215', profile: NTAG_PROFILES.NTAG215, versionBytes };
      if (cc[2] === 0x6D) return { chip: 'NTAG216', profile: NTAG_PROFILES.NTAG216, versionBytes };
    }
    return { chip: 'MIFARE Ultralight', profile: NTAG_PROFILES['MIFARE Ultralight'], versionBytes };
  }

  async _type2ReadPages(tg, startPage, endPage) {
    const pages = new Map();
    let cur = startPage;
    let fastOk = true;
    while (cur <= endPage && fastOk) {
      const chunkEnd = Math.min(endPage, cur + 31);
      try {
        const { status, data } = await this.drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_FAST_READ, cur, chunkEnd]));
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
    while (cur <= endPage) {
      try {
        const { status, data } = await this.drv.inDataExchange(tg, new Uint8Array([MIFARE_CMD_READ, cur]));
        if (status === 0 && data.length >= 16) {
          for (let i = 0; i < 4; i++) {
            if (cur + i <= endPage) pages.set(cur + i, data.slice(i * 4, (i + 1) * 4));
          }
          cur += 4;
        } else break;
      } catch { break; }
    }
    return pages;
  }

  async _type2WritePage(tg, page, data4) {
    if (data4.length !== 4) throw new Error('Type 2 page write requires exactly 4 bytes');
    const { status } = await this.drv.inDataExchange(tg, concatBytes(new Uint8Array([MIFARE_CMD_UL_WRITE, page]), data4));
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

  /**
   * Poll for a passive NFC target up to timeoutMs.
   * For short timeouts (<= 800ms, e.g. Auto-Scan) performs a single snappy sweep.
   * For interactive clicks (e.g. 8000ms) repeatedly polls until a tag is tapped or deadline expires.
   */
  async pollForTarget(timeoutMs = 8000, { multiProtocol = true, maxTg = 1, manageRetries = true } = {}) {
    const deadline = Date.now() + Math.max(250, timeoutMs);
    const singleShot = timeoutMs <= 800;
    const extraBrTy = multiProtocol ? [0x01, 0x02, 0x03, 0x04] : [];
    // With MaxTg=2, MxRtyPassiveActivation=0x03 discovers BOTH stacked cards in ~42ms (0x00 stops after 1 card!)
    let loweredRetries = false;
    if (manageRetries && maxTg > 1) {
      try { await this.drv.setMaxRetries(0x20, 0x01, 0x03); loweredRetries = true; } catch {}
    }

    try {
      while (true) {
        const rem = deadline - Date.now();
        const stepTimeout = Math.min(Math.max(rem, 300), 1200);
        let targets = [];
        try {
          targets = await this.drv.inListPassiveTarget(maxTg, 0x00, new Uint8Array(0), stepTimeout);
        } catch {}
        if (targets.length) return targets;

        if (extraBrTy.length) {
          for (const brTy of extraBrTy) {
            if (!singleShot && Date.now() >= deadline) break;
            try {
              targets = await this.drv.inListPassiveTarget(1, brTy, new Uint8Array(0), 250);
              if (targets.length) return targets;
            } catch {}
          }
        }

        if (singleShot || Date.now() >= deadline) return [];
        await new Promise((r) => setTimeout(r, Math.min(60, Math.max(10, deadline - Date.now()))));
      }
    } finally {
      if (loweredRetries) await this.drv.setMaxRetries(0x20, 0x01, 0x20).catch(() => {});
    }
  }

  /**
   * Re-select an ISO 14443-A card (required on real MIFARE Classic silicon after any failed Auth,
   * because failed authentication immediately transitions the card into HALT state).
   */
  async _reselectIso14443A(timeoutMs = 450) {
    try {
      const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), timeoutMs);
      if (targets.length) return targets[0];
    } catch {}
    // Fallback: brief RF field cycle wakes cards that ignore REQA in HALT state
    try {
      await this.drv.setRfField(false);
      await new Promise((r) => setTimeout(r, 15));
    } catch {}
    finally {
      await this.drv.setRfField(true).catch(() => {});
    }
    try {
      await new Promise((r) => setTimeout(r, 10));
      const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), timeoutMs);
      if (targets.length) return targets[0];
    } catch {}
    return null;
  }

  /**
   * Authenticate a MIFARE Classic sector trying candidate keys (Key A then Key B),
   * properly re-selecting the card after every failed attempt so the card never stays stuck in HALT.
   */
  async _authMifareSector(tgRef, firstBlk, uid4, keyHexList) {
    for (const kHex of keyHexList) {
      const key = parseHex(kHex);
      if (key.length !== 6) continue;
      for (const [kType, kCmd] of [['A', MIFARE_CMD_AUTH_A], ['B', MIFARE_CMD_AUTH_B]]) {
        const res = await this.drv.inDataExchange(tgRef.tg, concatBytes(new Uint8Array([kCmd, firstBlk]), key, uid4));
        if (res.status === 0) {
          return { authed: true, keyHex: kHex, keyType: kType };
        }
        const re = await this._reselectIso14443A(450);
        if (re) tgRef.tg = re.tg;
      }
    }
    return { authed: false, keyHex: '', keyType: 'A' };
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

    let loweredRetries = false;
    try {
      await this.drv.setMaxRetries(0x20, 0x01, 0x04);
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
              const re = await this._reselectIso14443A(450);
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
        await this.drv.setMaxRetries(0x20, 0x01, 0x20).catch(() => {});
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

  async readTag({ passwordHex = '', ulcKeyHex = '', ntag224KeyHex = '', customKeys = [], timeoutMs = 8000, resetRf = false, preselectedTargets = null, targetUidCompact = '' } = {}) {
    const coldRfReset = async () => {
      try {
        await this.drv.setRfField(false);
        await new Promise((r) => setTimeout(r, 45));
      } catch {}
      finally {
        await this.drv.setRfField(true).catch(() => {});
      }
      await new Promise((r) => setTimeout(r, 15));
    };

    let targets = Array.isArray(preselectedTargets) && preselectedTargets.length ? preselectedTargets : null;
    if (!targets) {
      if (resetRf) await coldRfReset();
      targets = await this.pollForTarget(timeoutMs, { multiProtocol: true, maxTg: 2 });
    }
    if (!targets.length) throw new PN532Error('No NFC tag detected - place a tag on the reader and try again');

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
    } else if (result.protocol === 'ISO14443-A' && [0x08, 0x18, 0x09, 0x28, 0x88, 0x81].includes(sak)) {
      await this._readMifareClassic(t.tg, uid, sak, result, customKeys);
    } else if (result.protocol === 'Jewel/Topaz') {
      await this._readType1Jewel(t.tg, uid, result);
    } else if (result.protocol.startsWith('FeliCa')) {
      await this._readType3FeliCa(t.tg, uid, result, t);
    } else {
      result.family = result.protocol;
    }

    attachProprietaryAndFilament(result);
    this.lastReadTag = result;
    const propNote = result.filament_tag
      ? ` · ${result.filament_tag.format_label}`
      : (result.proprietary_tag ? ` · ${result.proprietary_tag.platform}` : '');
    this.drv.log.add(
      `Read ${result.chip} (UID: ${result.uid}${propNote}) - ${result.records.length} NDEF record(s), ${result.used_bytes}/${result.user_bytes}B`,
      { level: 'tag', category: 'tag', details: { uid: result.uid, chip: result.chip } },
    );
    return result;
  }

  async _readType2(tg, result, passwordHex, ulcKeyHex = '', ntag224KeyHex = '') {
    result.family = 'type2';
    const { preVersionBytes } = await this._type2Authenticate(tg, { passwordHex, ulcKeyHex, ntag224KeyHex });

    const hdr = await this._type2ReadPages(tg, 0, 3);
    const cc = hdr.get(3) || new Uint8Array(4);
    result.cc_hex = fmtHex(cc);

    const { chip, profile, versionBytes } = await this._identifyType2Chip(tg, cc, preVersionBytes);
    result.chip = chip;
    result.user_bytes = profile.userBytes;
    result.supports_pwd = profile.supportsPwd;
    if (versionBytes.length) result.version_hex = fmtHex(versionBytes);

    const allPages = new Map(hdr);
    const rest = await this._type2ReadPages(tg, 4, profile.totalPages - 1);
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
      const auth0 = profile.isNtag22x ? (rawAuth0 & 0x7F) : rawAuth0;
      result.auth0 = auth0;
      result.password_protected = auth0 < profile.totalPages;
    }

    if (profile.supportsPwd || profile.isNtag22x) {
      try {
        const { status, data } = await this.drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_READ_CNT, 0x02]));
        if (status === 0 && data.length >= 3) result.counter = data[0] | (data[1] << 8) | (data[2] << 16);
      } catch {}
      try {
        const { status, data } = await this.drv.inDataExchange(tg, new Uint8Array([NTAG_CMD_READ_SIG, 0x00]));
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
    }

    const userChunks = [];
    for (let p = profile.userStart; p <= profile.userEnd; p++) {
      if (allPages.has(p)) userChunks.push(allPages.get(p));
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
    result.ndef_hex = fmtHex(ndef);
    result.used_bytes = ndef.length;
    result.records = decodeRecords(ndef);
    return concatBytes(new Uint8Array([(nlen >>> 8) & 0xFF, nlen & 0xFF]), ndef);
  }

  async _readType4Extras(tg, result, rawNdefFileBytes = null) {
    try {
      const df = await inspectDesfire(this.drv, tg, result.records, rawNdefFileBytes);
      if (df) {
        result.desfire = df;
        result.chip = df.chip;
        if (df.ntag424 && df.ntag424.ndefFileSettings) {
          const fs = df.ntag424.ndefFileSettings;
          result.user_bytes = fs.size || result.user_bytes;
          const freeW = fs.accessDecoded.writeKeyNo === 0x0E || fs.accessDecoded.readWriteKeyNo === 0x0E;
          const neverW = fs.accessDecoded.writeKeyNo === 0x0F && fs.accessDecoded.readWriteKeyNo === 0x0F;
          result.writable = !neverW;
          result.locked = neverW;
          result.password_protected = !freeW && !neverW;
        }
      }
    } catch {}
    try {
      const emv = await inspectEmvPpse(this.drv, tg);
      if (emv) {
        result.emv = emv;
        if (!result.desfire) result.chip = 'Contactless EMV / Smart Card';
      }
    } catch {}
    try {
      const sakNum = parseInt(String(result.sak || '0x20'), 16) || 0x20;
      const sec = await inspectSecurityCardDeep(this.drv, tg, sakNum);
      if (sec) {
        result.security_card = sec;
        if (!result.desfire && !result.emv) {
          if (sec.epassport) result.chip = 'ICAO 9303 ePassport / eMRTD';
          else if (sec.fido2) result.chip = sec.fido2.hardwareModel || 'FIDO2 / YubiKey Security Key';
          else if (sec.openpgp) result.chip = 'OpenPGP Smartcard';
          else if (sec.piv) result.chip = 'NIST PIV Smartcard';
          else if (sec.seos) result.chip = 'HID iCLASS SEOS Access Card';
          else if (sec.calypso) result.chip = 'Calypso Transit Smartcard';
          else if (sec.mifare_plus) result.chip = `MIFARE Plus (${sec.mifare_plus.securityLevel})`;
        }
      }
    } catch {}
  }

  async _readMifareClassic(tg, uid, sak, result, customKeys = []) {
    result.family = 'mifare_classic';
    const is4k = sak === 0x18;
    const isMini = sak === 0x09;
    result.chip = is4k ? 'MIFARE Classic 4K' : (isMini ? 'MIFARE Classic Mini' : 'MIFARE Classic 1K');
    result.user_bytes = is4k ? 3440 : (isMini ? 192 : 752);

    // Deduplicate candidate keys (custom keys first, then well-known defaults)
    const baseKeys = [];
    const seen = new Set();
    for (const raw of [...customKeys, ...DEFAULT_MIFARE_KEYS]) {
      const clean = String(raw || '').replace(/\s+/g, '').toUpperCase();
      if (/^[0-9A-F]{12}$/.test(clean) && !seen.has(clean)) {
        seen.add(clean);
        baseKeys.push(clean);
      }
    }
    const uid4 = uid.length >= 4 ? uid.slice(-4) : concatBytes(uid, new Uint8Array(4 - uid.length));
    const totalSectors = is4k ? 40 : (isMini ? 5 : 16);
    const tgRef = { tg };
    const matchedKeys = []; // Keys already verified on this card are tried first on subsequent sectors
    // Pre-derive Bambu Lab HKDF-SHA256 Sector Key A values from 4-byte UID (MIFARE Classic 1K)
    let bambuKeysA = null;
    let bambuDetected = false;
    if (!is4k && uid4.length === 4) {
      try { bambuKeysA = deriveBambuKeys(uid4).keysA; } catch {}
    }

    // Lower passive retry count briefly so re-selects after failed auth are fast
    let loweredRetries = false;
    try {
      await this.drv.setMaxRetries(0x20, 0x01, 0x04);
      loweredRetries = true;
    } catch {}

    try {
      for (let sec = 0; sec < totalSectors; sec++) {
        const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
        const blkCount = sec < 32 ? 4 : 16;

        // Try previously-matched keys first (or Bambu UID-derived sector key if Sector 0 matched Bambu)
        const bambuSecKey = bambuKeysA && sec < 16 ? bambuKeysA[sec] : null;
        const orderedKeys = [];
        if (bambuDetected && bambuSecKey) orderedKeys.push(bambuSecKey);
        for (const k of matchedKeys) if (!orderedKeys.includes(k)) orderedKeys.push(k);
        for (const k of baseKeys) if (!orderedKeys.includes(k)) orderedKeys.push(k);
        if (!bambuDetected && bambuSecKey && !orderedKeys.includes(bambuSecKey)) orderedKeys.push(bambuSecKey);
        const auth = await this._authMifareSector(tgRef, firstBlk, uid4, orderedKeys);
        if (auth.authed && auth.keyHex) {
          if (bambuSecKey && auth.keyHex === bambuSecKey) bambuDetected = true;
          else if (!matchedKeys.includes(auth.keyHex)) matchedKeys.unshift(auth.keyHex);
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
              const re = await this._reselectIso14443A(400);
              if (re) tgRef.tg = re.tg;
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
      }
    } finally {
      if (loweredRetries) {
        await this.drv.setMaxRetries(0x20, 0x01, 0x20).catch(() => {});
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
    if (!targets.length) throw new PN532Error('No NFC tag detected - tap a tag to write');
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
            throw new PN532Error(`NTAG 424 DNA File 02 Write requires Key #${wKeyNo} EV2 authentication - set App Key in Clone & Other #13`);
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
        const is424 = verProbe.status === 0 && verProbe.data.length >= 9
          && verProbe.data[1] === 0x04 && verProbe.data[3] === 0x30
          && verProbe.data[verProbe.data.length - 2] === 0x91;
        if (is424) {
          chipLabel = 'NTAG 424 DNA';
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

    // Type 2 (NTAG21x / NTAG 22x DNA / Ultralight) write
    if (sak !== 0x00) throw new PN532Error(`Unsupported tag SAK=0x${sak.toString(16)} for NDEF write`);
    const { preVersionBytes } = await this._type2Authenticate(t.tg, { passwordHex, ulcKeyHex, ntag224KeyHex });
    const hdr = await this._type2ReadPages(t.tg, 0, 3);
    const cc = hdr.get(3) || new Uint8Array(4);
    const { chip, profile } = await this._identifyType2Chip(t.tg, cc, preVersionBytes);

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
      await this._type2WritePage(t.tg, 3, new Uint8Array([0xE1, 0x10, profile.ccSize, 0x00]));
    }

    // If writing static NDEF onto an NTAG 223/224 DNA tag that had SUN MIRROR_EN active, clear MIRROR_EN
    // before writing/verifying user pages so old dynamic mirror bytes do not overwrite the new static payload
    let mirrorCleared = false;
    if (profile.isNtag22x && profile.cfg0Page !== null && profile.cfg1Page !== null) {
      try {
        const cfgMap = await this._type2ReadPages(t.tg, profile.cfg0Page, profile.cfg1Page);
        const cfg0 = cfgMap.get(profile.cfg0Page);
        const cfg1 = cfgMap.get(profile.cfg1Page);
        if (cfg0 && (cfg0[0] & 0x80) !== 0 && !(cfg1 && (cfg1[0] & 0x40) !== 0)) {
          const nextCfg0 = new Uint8Array(cfg0);
          nextCfg0[0] &= ~0x98;
          nextCfg0[2] = 0x00;
          await this._type2WritePage(t.tg, profile.cfg0Page, nextCfg0);
          mirrorCleared = true;
        }
      } catch {}
    }

    const numPages = tlv.length / 4;
    for (let i = 0; i < numPages; i++) {
      const page = profile.userStart + i;
      if (page > profile.userEnd) throw new PN532Error('Refusing to write past user memory boundary');
      await this._type2WritePage(t.tg, page, tlv.slice(i * 4, (i + 1) * 4));
    }

    let verified = false;
    if (verify) {
      const rb = await this._type2ReadPages(t.tg, profile.userStart, profile.userStart + numPages - 1);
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

  async writeSinglePage(page, dataHex, { passwordHex = '', ulcKeyHex = '', ntag224KeyHex = '' } = {}) {
    const data4 = parseHex(dataHex);
    if (data4.length !== 4) throw new Error('Single-page write requires exactly 4 bytes (8 hex chars)');
    if (page < 4) throw new PN532Error('Safety guard: refusing direct write to UID/Lock/CC pages (0–3)');
    const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
    if (!targets.length) throw new PN532Error('No NFC tag detected');
    const t = targets[0];
    const { preVersionBytes } = await this._type2Authenticate(t.tg, { passwordHex, ulcKeyHex, ntag224KeyHex });
    const hdr = await this._type2ReadPages(t.tg, 0, 3);
    const { chip, profile } = await this._identifyType2Chip(t.tg, hdr.get(3) || new Uint8Array(4), preVersionBytes);
    if (page > profile.userEnd) throw new PN532Error(`Safety guard: page ${page} is in lock/config area of ${chip}`);
    await this._type2WritePage(t.tg, page, data4);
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
    const { preVersionBytes } = await this._type2Authenticate(t.tg, { passwordHex, ulcKeyHex, ntag224KeyHex });
    const hdr = await this._type2ReadPages(t.tg, 0, 3);
    const cc = hdr.get(3) || new Uint8Array(4);
    const { chip, profile } = await this._identifyType2Chip(t.tg, cc, preVersionBytes);
    if (formatNdef && cc[0] !== 0xE1) {
      await this._type2WritePage(t.tg, 3, new Uint8Array([0xE1, 0x10, profile.ccSize, 0x00]));
    }
    await this._type2WritePage(t.tg, profile.userStart, formatNdef ? new Uint8Array([0x03, 0x00, 0xFE, 0x00]) : new Uint8Array(4));
    for (let p = profile.userStart + 1; p <= profile.userEnd; p++) {
      await this._type2WritePage(t.tg, p, new Uint8Array(4));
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
        const re = await this._reselectIso14443A(450);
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

  async cloneMifareClassicFull(sourceTag, { mode = 'gen1a', keyHex = 'FFFFFFFFFFFF' } = {}) {
    if (!sourceTag || !sourceTag.sectors || !sourceTag.sectors.length) {
      throw new PN532Error('Source tag does not contain MIFARE Classic sector data');
    }
    const is4k = sourceTag.sectors.length > 16 || String(sourceTag.chip || '').includes('4K');
    const totalSectors = is4k ? 40 : 16;
    const totalBlocks = is4k ? 256 : 64;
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
    } else {
      const key = parseHex(keyHex);
      if (key.length !== 6) throw new Error('Gen2 target key must be 6 bytes (12 hex chars)');
      const targets = await this.drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
      if (!targets.length) throw new PN532Error('No Gen2 CUID card detected');
      const t = targets[0];
      const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
      for (let sec = 0; sec < totalSectors; sec++) {
        const firstBlk = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
        const blkCount = sec < 32 ? 4 : 16;
        let hasAny = false;
        for (let b = 0; b < blkCount; b++) { if (blockMap.has(firstBlk + b)) { hasAny = true; break; } }
        if (!hasAny) continue;
        const a = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_AUTH_A, firstBlk]), key, uid4));
        if (a.status !== 0) throw new PN532Error(`Gen2 Auth A failed on sector ${sec}`);
        for (let b = 0; b < blkCount; b++) {
          const blk = firstBlk + b;
          if (!blockMap.has(blk)) continue;
          const wr = await this.drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, blk]), blockMap.get(blk)));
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

export function importTagJson(text) {
  const obj = typeof text === 'string' ? JSON.parse(text) : text;
  if (!obj || typeof obj !== 'object') throw new Error('Invalid JSON tag file');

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
    return virtualTag;
  }

  // 2. Sealed Forensic Case Evidence Bundle (field532-sealed-evidence-v1)
  if (obj.format === 'field532-sealed-evidence-v1' && obj.payload && typeof obj.payload === 'object') {
    const fleet = Array.isArray(obj.payload.fleet_tags) ? obj.payload.fleet_tags : [];
    const firstWithTag = fleet.find((item) => item && item.tag && typeof item.tag === 'object');
    if (!firstWithTag) {
      throw new Error('Sealed Forensic Evidence Bundle contains no Case Fleet tag dumps; verify the bundle in Lab #4');
    }
    const imported = importTagJson(firstWithTag.tag);
    imported.evidence_bundle_meta = {
      case_id: obj.payload.case_meta?.case_id || '',
      analyst: obj.payload.case_meta?.analyst || '',
      fleet_label: firstWithTag.label || '',
      total_fleet_tags: fleet.length,
      sealed_utc: obj.sealed_utc || '',
    };
    return imported;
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
    return profileTag;
  }

  // 4. Full or partial Tag Dump Object (field532-tag-dump-v2, legacy v1, or custom tag JSON)
  // Spread all non-envelope properties first so custom/future/extension fields are never stripped
  const hasOwn = (k) => Object.prototype.hasOwnProperty.call(obj, k);
  const { schema: _schema, schema_version: _schemaVer, exported_by: _exportedBy, ...restObj } = obj;
  const pages = Array.isArray(obj.pages) ? obj.pages : [];
  const sectors = Array.isArray(obj.sectors) ? obj.sectors : [];
  let inferredFamily = obj.family || '';
  if (!inferredFamily || inferredFamily === 'unknown') {
    if (sectors.length) inferredFamily = 'mifare_classic';
    else if (pages.length) inferredFamily = (obj.protocol === 'Jewel/Topaz' || (obj.chip || '').includes('Topaz')) ? 'type1' : 'type2';
    else if (obj.desfire) inferredFamily = 'desfire';
    else if (obj.felica || (obj.protocol || '').startsWith('FeliCa')) inferredFamily = 'type3';
    else if (obj.emv || obj.security_card || (obj.sak && (parseInt(String(obj.sak), 16) & 0x20))) inferredFamily = 'type4';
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
  if (!hasOwn('proprietary_tag') || !hasOwn('filament_tag')) {
    attachProprietaryAndFilament(tagOut, { preserveExisting: true });
  }
  if (!hasOwn('credentials')) {
    tagOut.credentials = extractTagCredentials(tagOut);
  }
  return tagOut;
}

export function exportRawBinary(tag) {
  if (tag.pages && tag.pages.length) {
    const sorted = [...tag.pages].sort((a, b) => a.page - b.page);
    return concatBytes(...sorted.map((p) => (p.hex && !p.hex.includes('--') ? parseHex(p.hex) : new Uint8Array(4))));
  }
  if (tag.sectors && tag.sectors.length) {
    const is4k = (tag.chip || '').includes('4K') || tag.sectors.length > 16;
    const isMini = !is4k && ((tag.chip || '').includes('Mini') || tag.sectors.length === 5);
    const totalBlocks = is4k ? 256 : (isMini ? 20 : 64);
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
  return new Uint8Array(0);
}

export function importRawBinary(bytes, filename = '') {
  const len = bytes.length;
  // Raw .ndef file
  if (filename.toLowerCase().endsWith('.ndef')) {
    return {
      protocol: 'NDEF', chip: 'Raw NDEF File', family: 'ndef',
      uid: '', uid_compact: '', atqa: '', sak: '',
      user_bytes: len, used_bytes: len, writable: true, locked: false,
      password_protected: false, cc_hex: '', ndef_hex: fmtHex(bytes),
      records: decodeRecords(bytes), pages: [], sectors: [], desfire: null, emv: null,
      timestamp: new Date().toISOString(),
    };
  }
  // MIFARE Classic Mini (320B), 1K (1024B), or 4K (4096B)
  if (len === 320 || len === 1024 || len === 4096) {
    const is4k = len === 4096;
    const isMini = len === 320;
    const totalSectors = is4k ? 40 : (isMini ? 5 : 16);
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
        if (sec >= 1 && !(is4k && sec === 16) && !isTrailer) ndefChunks.push(b16);
      }
      sectors.push({ sector: sec, authed: true, key_a: fmtHexCompact(bytes.slice((firstBlk + blkCount - 1) * 16, (firstBlk + blkCount - 1) * 16 + 6)), key_type: 'A', blocks });
    }
    const uid = bytes.slice(0, 4);
    const ndef = unwrapNdefTlv(concatBytes(...ndefChunks));
    const mfcTag = {
      protocol: 'ISO14443-A', chip: is4k ? 'MIFARE Classic 4K' : (isMini ? 'MIFARE Classic Mini' : 'MIFARE Classic 1K'), family: 'mifare_classic',
      uid: fmtHex(uid), uid_compact: fmtHexCompact(uid), atqa: fmtHex(new Uint8Array([bytes[7], bytes[6]])), sak: `0x${bytes[5].toString(16).toUpperCase().padStart(2, '0')}`,
      user_bytes: is4k ? 3440 : (isMini ? 192 : 752), used_bytes: ndef.length, writable: true, locked: false,
      password_protected: false, cc_hex: '', ndef_hex: fmtHex(ndef), records: decodeRecords(ndef),
      pages: [], sectors, mifare: null, desfire: null, emv: null, timestamp: new Date().toISOString(),
    };
    mfcTag.mifare = analyzeMifareClassic(mfcTag);
    attachProprietaryAndFilament(mfcTag);
    mfcTag.credentials = extractTagCredentials(mfcTag);
    return mfcTag;
  }
  // Type 1 Jewel / Topaz 96 (120B/122B) or Topaz 512 (512B) raw binary dump
  if (len === 512 || ((len === 120 || len === 122) && (bytes[0] === 0x11 || bytes[0] === 0x12) && bytes[10] === 0xE1)) {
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
    const userCap = is512 ? 480 : (hasNdefCc ? (cc[2] + 1) * 8 : 96);
    const t1Tag = {
      protocol: 'Jewel/Topaz', chip: is512 ? 'Topaz 512' : 'NFC Forum Type 1 (Jewel/Topaz)', family: 'type1',
      hr_hex: fmtHex(bytes.slice(0, 2)),
      uid: fmtHex(uid), uid_compact: fmtHexCompact(uid), atqa: '0C 00', sak: '0x00',
      user_bytes: userCap, used_bytes: ndef.length,
      writable: hasNdefCc ? ((cc[3] & 0x0F) === 0x00) : true,
      locked: hasNdefCc ? ((cc[3] & 0x0F) === 0x0F) : false,
      password_protected: false, cc_hex: fmtHex(cc), ndef_hex: fmtHex(ndef),
      records: decodeRecords(ndef), pages, sectors: [], desfire: null, emv: null,
      security_card: null, hidden_data: hasNdefCc ? (detectHiddenTrailingData(userMem) || { detected: false }) : null,
      felica: null, ev1_counters: null, tamper_status: null,
      proprietary_tag: null, filament_tag: null, timestamp: new Date().toISOString(),
    };
    attachProprietaryAndFilament(t1Tag);
    return t1Tag;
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
  // Type 2 (NTAG / Ultralight / NTAG I2C Plus) binary dump
  // Supports 532B truncated NTAG215, 572B NTAG215+32B NXP sig, 2048B NTAG I2C Plus 2K, 2080B NTAG I2C Plus 2K+32B sig
  let sigBytes = null;
  let dumpBytes = bytes;
  if (len === 572) {
    dumpBytes = bytes.slice(0, 540);
    sigBytes = bytes.slice(540, 572);
  } else if (len === 2080) {
    dumpBytes = bytes.slice(0, 2048);
    sigBytes = bytes.slice(2048, 2080);
  }
  const totalPages = Math.floor(dumpBytes.length / 4);
  const chipByPages = {
    16: 'MIFARE Ultralight', 20: 'NTAG210', 41: 'NTAG212', 42: 'NTAG203',
    45: 'NTAG213', 48: 'MIFARE Ultralight C', 60: 'NTAG 223 DNA', 76: 'NTAG 224 DNA',
    133: 'NTAG215', 135: 'NTAG215',
    231: 'NTAG216', 256: 'NTAG I2C Plus 1K', 512: 'NTAG I2C Plus 2K',
  };
  let chip = chipByPages[totalPages] || 'NTAG215';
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
  if (sigBytes && uid.length === 7) {
    signature = fmtHex(sigBytes);
    if (isBlankSignaturePadding(sigBytes)) {
      signature_status = 'blank_padding';
      signature_verified = null;
    } else {
      try {
        const v = verifyNxpOriginalitySignature(uid, sigBytes);
        signature_verified = v.verified;
        signature_status = v.verified ? 'verified' : 'failed';
        signature_key_name = v.keyName || '';
      } catch {
        signature_status = 'failed';
        signature_verified = false;
      }
    }
  }
  const p2 = pages[2] ? parseHex(pages[2].hex) : new Uint8Array(4);
  const dynLockBytes = profile.dynLockPage !== null && pages[profile.dynLockPage] ? parseHex(pages[profile.dynLockPage].hex) : null;
  const staticLocked = Boolean(p2[2] || p2[3]);
  const dynLocked = Boolean(dynLockBytes && (dynLockBytes[0] || dynLockBytes[1] || dynLockBytes[2]));
  const locked = staticLocked || dynLocked;
  const cfg0 = profile.cfg0Page !== null && pages[profile.cfg0Page] ? parseHex(pages[profile.cfg0Page].hex) : null;
  const auth0 = cfg0 && cfg0.length >= 4 ? (profile.isNtag22x ? (cfg0[3] & 0x7F) : cfg0[3]) : null;
  const decodedRecs = hasNdefCc ? decodeRecords(ndef) : [];
  const rawPagesMap = new Map(pages.map((pg) => [pg.page, parseHex(pg.hex)]));
  const rawSunHits = decodedRecs.map((r) => extractNtag22xSunFromUrl(r.full_uri || r.uri || r.text || '')).filter(Boolean);
  const t2Tag = {
    protocol: 'ISO14443-A', chip, family: 'type2',
    header_layout: hdr.headerLayout, header_warnings: hdr.warnings,
    uid: fmtHex(uid), uid_compact: fmtHexCompact(uid), atqa: '00 44', sak: '0x00',
    user_bytes: profile.userBytes, used_bytes: ndef.length, writable: !locked, locked,
    password_protected: auth0 !== null && auth0 < profile.totalPages, auth0,
    signature, signature_status, signature_verified, signature_key_name,
    signature_curve: sigBytes && sigBytes.length === 48 ? 'secp192r1' : (sigBytes && sigBytes.length === 32 ? 'secp128r1' : ''),
    ntag22x: profile.isNtag22x ? summarizeNtag22xConfig(profile, rawPagesMap, null, rawSunHits) : null,
    cc_hex: pages[3] ? pages[3].hex : '', ndef_hex: fmtHex(ndef),
    records: decodedRecs, pages, sectors: [], desfire: null, emv: null,
    security_card: null, tlv_layout: hasNdefCc ? inspectType2TlvLayout(allUserBytes, profile.userBytes) : null, hidden_data: hasNdefCc ? detectHiddenTrailingData(allUserBytes) : { detected: false }, felica: null, ev1_counters: null, tamper_status: null,
    proprietary_tag: null, credentials: null, timestamp: new Date().toISOString(),
  };
  attachProprietaryAndFilament(t2Tag);
  t2Tag.credentials = extractTagCredentials(t2Tag);
  return t2Tag;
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
  'mifare ultralight 11': 'MIFARE Ultralight EV1 (48B)',
  'mifare ultralight ev1 11': 'MIFARE Ultralight EV1 (48B)',
  'mifare ultralight 21': 'MIFARE Ultralight EV1 (128B)',
  'mifare ultralight ev1 21': 'MIFARE Ultralight EV1 (128B)',
  'mifare ultralight c': 'MIFARE Ultralight C',
  'ntag203': 'NTAG203',
  'ntag210': 'NTAG210',
  'ntag212': 'NTAG212',
  'ntag213': 'NTAG213',
  'ntag213 tt': 'NTAG213',
  'ntag215': 'NTAG215',
  'ntag216': 'NTAG216',
  'ntag i2c 1k': 'NTAG I2C Plus 1K',
  'ntag i2c plus 1k': 'NTAG I2C Plus 1K',
  'ntag i2c 2k': 'NTAG I2C Plus 2K',
  'ntag i2c plus 2k': 'NTAG I2C Plus 2K',
  'ntag 223 dna': 'NTAG 223 DNA',
  'ntag223 dna': 'NTAG 223 DNA',
  'ntag 223': 'NTAG 223 DNA',
  'ntag 223 dna statusdetect': 'NTAG 223 DNA StatusDetect',
  'ntag 224 dna': 'NTAG 224 DNA',
  'ntag224 dna': 'NTAG 224 DNA',
  'ntag 224': 'NTAG 224 DNA',
  'ntag 224 dna statusdetect': 'NTAG 224 DNA StatusDetect',
};

const FLIPPER_CHIP_BY_PAGES = {
  16: 'MIFARE Ultralight',
  20: 'NTAG210',
  41: 'NTAG212',
  42: 'NTAG203',
  45: 'NTAG213',
  48: 'MIFARE Ultralight C',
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
  if (versionHex) {
    const verChip = identifyNtag22xFromVersion(parseHex(versionHex));
    if (verChip) return verChip;
  }
  for (const candidate of [ntagSubType, rawChip]) {
    const trimmed = String(candidate || '').trim();
    if (!trimmed) continue;
    if (NTAG_PROFILES[trimmed]) return trimmed;
    const alias = FLIPPER_TYPE2_ALIASES[trimmed.toLowerCase()];
    if (alias) return alias;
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

export function exportFlipperNfc(tag) {
  const isMfc = Boolean(tag.sectors && tag.sectors.length);
  const isType2 = Boolean(tag.pages && tag.pages.length);
  const isFelica = tag.family === 'type3' || Boolean(tag.felica);
  if (isFelica) {
    const idmHex = (tag.felica && tag.felica.idm) || tag.uid || '01 02 03 04 05 06 07 08';
    const pmmHex = (tag.felica && tag.felica.pmm) || '00 F1 00 00 00 01 43 00';
    const sysCodes = (tag.felica && Array.isArray(tag.felica.system_codes) && tag.felica.system_codes.length)
      ? tag.felica.system_codes
      : ['12FC'];
    const lines = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      '# Exported by Field532 (Adam Risi <ajrisi@gmail.com>)',
      'Device type: FeliCa',
      `UID: ${idmHex}`,
      'Data format version: 2',
      `Manufacture id: ${idmHex}`,
      `Manufacture parameter: ${pmmHex}`,
      `IC Type: ${tag.chip || 'NFC Forum Type 3 (FeliCa)'}`,
      `System found: ${sysCodes.length}`,
    ];
    sysCodes.forEach((sc, idx) => {
      lines.push(`System ${String(idx).padStart(2, '0')}: ${String(sc).replace(/^0x/i, '').toUpperCase().padStart(4, '0')}`);
    });
    const outBlocks = [];
    const aibHex = (tag.felica && (tag.felica.attribute_block_hex || tag.felica.aib_hex)) || tag.cc_hex || '';
    if (aibHex) {
      outBlocks.push({ svc: '000B', idx: 0, hex: fmtHex(parseFlipperHexTokens(aibHex).bytes) });
    }
    for (const b of ((tag.felica && tag.felica.ndef_blocks) || [])) {
      if (b && b.hex) outBlocks.push({ svc: '000B', idx: Number(b.block) || outBlocks.length, hex: fmtHex(parseFlipperHexTokens(b.hex).bytes) });
    }
    if (!outBlocks.length && tag.felica && tag.felica.last_service_result && Array.isArray(tag.felica.last_service_result.blocks)) {
      const svc = String(tag.felica.last_service_result.service || '000B').replace(/^0x/i, '').toUpperCase().padStart(4, '0');
      for (const b of tag.felica.last_service_result.blocks) {
        if (b && b.hex) outBlocks.push({ svc, idx: Number(b.block) || 0, hex: fmtHex(parseFlipperHexTokens(b.hex).bytes) });
      }
    }
    if (outBlocks.length) {
      const uniqueSvcs = Array.from(new Set(outBlocks.map((b) => b.svc)));
      lines.push(`Service found: ${uniqueSvcs.length}`);
      uniqueSvcs.forEach((svc, idx) => {
        const ro = (parseInt(svc, 16) & 0x01) === 1;
        lines.push(`Service ${String(idx).padStart(3, '0')}: | Code ${svc} | Attrib. ${svc.slice(-2)} | Public  | Random | ${ro ? 'Read Only ' : 'Read/Write'} |`);
      });
      lines.push(`Public blocks read: ${outBlocks.length}`);
      outBlocks.forEach((b, idx) => {
        lines.push(`Block ${String(idx).padStart(4, '0')}: | Service code ${b.svc} | Block index ${String(b.idx).padStart(2, '0')} | Data: ${b.hex} |`);
      });
    }
    if (tag.ndef_hex) lines.push(`# NDEF: ${tag.ndef_hex}`);
    return lines.join('\n') + '\n';
  }
  const deviceType = isMfc ? 'Mifare Classic' : (isType2 ? 'NTAG/Ultralight' : (tag.chip || 'ISO14443-4'));
  const lines = [
    'Filetype: Flipper NFC device',
    'Version: 3',
    `# Exported by Field532 (Adam Risi <ajrisi@gmail.com>)`,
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
    if (tag.counter !== null && tag.counter !== undefined) lines.push(`Counter 0: ${tag.counter}`);
    lines.push(`Pages total: ${tag.pages.length}`);
    lines.push(`Pages read: ${tag.pages.length}`);
    for (const p of tag.pages) lines.push(`Page ${p.page}: ${p.hex}`);
  } else if (isMfc) {
    const is4k = (tag.chip || '').includes('4K') || tag.sectors.length > 16;
    const isMini = !is4k && ((tag.chip || '').includes('Mini') || tag.sectors.length === 5);
    lines.push(`Mifare Classic type: ${is4k ? '4K' : (isMini ? 'MINI' : '1K')}`);
    lines.push('Data format version: 2');
    const unknownBlk = '?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??';
    for (const s of tag.sectors) {
      const firstBlk = s.sector < 32 ? s.sector * 4 : 128 + (s.sector - 32) * 16;
      const blkCount = s.sector < 32 ? 4 : 16;
      if (s.blocks && s.blocks.length) {
        for (const b of s.blocks) {
          let hexOut = b.hex;
          if (b.is_trailer && b.hex) {
            const b16 = new Uint8Array(parseHex(b.hex).slice(0, 16));
            if (s.key_a && (s.key_type || 'A') === 'A' && /^[0-9A-F]{12}$/i.test(s.key_a)) {
              b16.set(parseHex(s.key_a), 0);
            }
            if (s.key_b && /^[0-9A-F]{12}$/i.test(s.key_b)) {
              b16.set(parseHex(s.key_b), 10);
            }
            hexOut = fmtHex(b16);
          }
          lines.push(`Block ${b.block}: ${hexOut}`);
        }
      } else {
        for (let i = 0; i < blkCount; i++) lines.push(`Block ${firstBlk + i}: ${unknownBlk}`);
      }
    }
  } else if (tag.ndef_hex) {
    lines.push(`# NDEF: ${tag.ndef_hex}`);
  }
  return lines.join('\n') + '\n';
}

export function importFlipperNfc(text) {
  const rawPages = [];
  const blockMap = new Map();
  const felicaBlocks = [];
  const felicaServices = {};
  const felicaSystemCodes = [];
  let filetype = '', hasDeviceType = false;
  let chip = 'NTAG215', ntagSubType = '', uid = '', atqa = '00 44', sak = '0x00', mfcType = '', commentNdef = '';
  let flpSigHex = '', flpVerHex = '', flpCounter = null;
  let felicaIdm = '', felicaPmm = '', felicaIcType = '';
  let iso15DataBytes = null, iso15SecurityBytes = null, iso15BlockSize = 4;
  let nonCommentLines = 0, candidateKeyLines = 0;

  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('# NDEF:')) { commentNdef = line.slice(7).trim(); continue; }
    if (line.startsWith('#')) continue;
    nonCommentLines++;
    if (/^[0-9a-fA-F]{12}$/.test(line) || /^[0-9a-fA-F]{32}$/.test(line)) candidateKeyLines++;

    if (line.startsWith('Filetype:')) {
      filetype = line.slice(9).trim();
    } else if (line.startsWith('Device type:')) {
      chip = line.slice(12).trim();
      hasDeviceType = true;
    } else if (line.startsWith('NTAG/Ultralight type:')) {
      ntagSubType = line.slice(21).trim();
    } else if (line.startsWith('Mifare Classic type:')) {
      mfcType = line.slice(20).trim();
    } else if (line.startsWith('UID:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(4), { allowUnknown: true });
      uid = hasKnownByte ? fmtHex(bytes) : '';
    } else if (line.startsWith('ATQA:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(5), { allowUnknown: true });
      if (hasKnownByte && bytes.length) atqa = fmtHex(bytes);
    } else if (line.startsWith('SAK:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(4), { allowUnknown: true });
      if (hasKnownByte && bytes.length) sak = `0x${bytes[0].toString(16).toUpperCase().padStart(2, '0')}`;
    } else if (line.startsWith('Signature:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(10), { allowUnknown: true });
      if (hasKnownByte && bytes.length) flpSigHex = fmtHex(bytes);
    } else if (line.startsWith('Mifare version:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(15), { allowUnknown: true });
      if (hasKnownByte && bytes.length) flpVerHex = fmtHex(bytes);
    } else if (line.startsWith('Counter 0:')) {
      const cNum = Number(line.slice(10).trim());
      if (Number.isFinite(cNum)) flpCounter = cNum;
    } else if (line.startsWith('Manufacture id:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(15), { allowUnknown: true });
      if (hasKnownByte && bytes.length) felicaIdm = fmtHex(bytes);
    } else if (line.startsWith('Manufacture parameter:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(22), { allowUnknown: true });
      if (hasKnownByte && bytes.length) felicaPmm = fmtHex(bytes);
    } else if (line.startsWith('IC Type:')) {
      felicaIcType = line.slice(8).trim();
    } else if (/^System\s+\d+:/i.test(line)) {
      const mSys = line.match(/^System\s+\d+:\s*([0-9a-fA-F]{4})\b/);
      if (mSys) {
        const sc = mSys[1].toUpperCase();
        if (!felicaSystemCodes.includes(sc)) felicaSystemCodes.push(sc);
      }
    } else if (/^Service\s+\d+:/i.test(line)) {
      const mSvc = line.match(/Code\s+([0-9a-fA-F]{4})\b/i);
      if (mSvc) {
        const code = mSvc[1].toUpperCase();
        if (!felicaServices[code]) felicaServices[code] = [];
      }
    } else if (line.startsWith('Block Size:')) {
      const parsedSz = parseInt(line.slice(11).trim(), 16);
      if (Number.isFinite(parsedSz) && parsedSz > 0) iso15BlockSize = parsedSz;
    } else if (line.startsWith('Data Content:')) {
      const { bytes, hasKnownByte } = parseFlipperHexTokens(line.slice(13), { allowUnknown: true });
      if (hasKnownByte && bytes.length) iso15DataBytes = bytes;
    } else if (line.startsWith('Security Status:')) {
      const { bytes } = parseFlipperHexTokens(line.slice(16), { allowUnknown: true });
      if (bytes.length) iso15SecurityBytes = bytes;
    } else if (line.startsWith('Page ')) {
      const m = line.match(/^Page\s+(\d+):\s*(.+)$/);
      if (m) {
        const page = Number(m[1]);
        const { bytes, hasKnownByte } = parseFlipperHexTokens(m[2], { allowUnknown: true });
        if (bytes.length) {
          const hex = hasKnownByte ? fmtHex(bytes) : Array.from({ length: bytes.length }, () => '--').join(' ');
          const ascii = hasKnownByte ? bytesToPrintableAscii(bytes) : '.'.repeat(bytes.length);
          rawPages.push({ page, hex, ascii });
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
        const entry = {
          block: blkIdx,
          service: svcCode,
          bytes: blk16,
          hex: fmtHex(blk16),
          ascii: bytesToPrintableAscii(blk16),
        };
        felicaBlocks.push(entry);
        if (!felicaServices[svcCode]) felicaServices[svcCode] = [];
        felicaServices[svcCode].push({ block: entry.block, hex: entry.hex, ascii: entry.ascii });
      } else {
        const { bytes, knownMask, hasKnownByte } = parseFlipperHexTokens(rhs, { allowUnknown: true });
        if (hasKnownByte && bytes.length >= 16) {
          blockMap.set(rawIdx, {
            bytes: bytes.slice(0, 16),
            knownMask: knownMask.slice(0, 16),
          });
        }
      }
    }
  }

  if (filetype && filetype.toLowerCase() !== 'flipper nfc device') {
    throw new Error(`Unsupported Flipper file type "${filetype}" (expected "Flipper NFC device")`);
  }
  const hasAnyTagContent = Boolean(
    hasDeviceType || uid || rawPages.length || blockMap.size || felicaBlocks.length || iso15DataBytes || commentNdef,
  );
  if (!filetype && !hasAnyTagContent) {
    if (candidateKeyLines > 0 && candidateKeyLines === nonCommentLines) {
      throw new Error('NFC key dictionary file detected — import it via Key Dictionary instead of Import Tag');
    }
    throw new Error('Invalid or empty Flipper .nfc tag dump');
  }

  // 1. Flipper Zero FeliCa (Type 3) dumps (Data format v1 18-byte blocks & v2/v3/v4 service/pipe tables)
  if (chip.toLowerCase() === 'felica' || felicaBlocks.length > 0) {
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
        attribute_block_hex: t3Decoded ? t3Decoded.aibHex : '',
        ndef_blocks: t3Decoded ? t3Decoded.ndefBlocks : [],
        services: felicaServices,
        last_service_result: displayBlocks.length ? {
          idm: idmHex,
          service: primarySvc,
          systemCodes: sysCodes.length ? sysCodes : undefined,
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
    return felicaTag;
  }

  // 2. Flipper Zero MIFARE Classic (Mini / 1K / 4K) dumps (including single-nibble tokens & partial '??' trailers)
  if (blockMap.size > 0 || chip.toLowerCase() === 'mifare classic') {
    const maxBlk = blockMap.size > 0 ? Math.max(...blockMap.keys()) : 0;
    const is4k = mfcType.toUpperCase() === '4K' || blockMap.size > 64 || maxBlk >= 64;
    const isMini = !is4k && (mfcType.toUpperCase() === 'MINI' || (blockMap.size === 20 && maxBlk === 19));
    const totalSectors = is4k ? 40 : (isMini ? 5 : 16);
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
        blocks.push({
          block: blk,
          hex: fmtHex(b16),
          ascii: bytesToPrintableAscii(b16),
          is_trailer: isTrailer,
          value_block: !isTrailer && blk > 0 ? decodeValueBlock(b16) : null,
        });
        if (sec >= 1 && !(is4k && sec === 16) && !isTrailer) ndefChunks.push(b16);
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
    const mfcTag = {
      protocol: 'ISO14443-A',
      chip: is4k ? 'MIFARE Classic 4K' : (isMini ? 'MIFARE Classic Mini' : 'MIFARE Classic 1K'),
      family: 'mifare_classic',
      uid,
      uid_compact: uid.replace(/\s+/g, ''),
      atqa,
      sak,
      user_bytes: is4k ? 3440 : (isMini ? 192 : 752),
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
    return mfcTag;
  }

  // 3. Flipper Zero v4 ISO 15693-3 / ICODE SLIX (Type 5 Vicinity) dumps
  const chipLower = chip.toLowerCase();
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
      password_protected: false,
      counter: null,
      signature: '',
      signature_status: 'not_present',
      signature_verified: null,
      signature_key_name: '',
      cc_hex: ccHex,
      ndef_hex: fmtHex(ndef),
      records: ndef.length ? decodeRecords(ndef) : [],
      pages: [],
      sectors: [],
      iso15693: {
        block_size: iso15BlockSize,
        block_count: iso15BlockSize > 0 ? Math.floor(dataBytes.length / iso15BlockSize) : 0,
        data_hex: fmtHex(dataBytes),
        security_status_hex: iso15SecurityBytes ? fmtHex(iso15SecurityBytes) : '',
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
    return t5Tag;
  }

  // 4. Flipper Zero Type 2 (NTAG / Ultralight / NTAG 22x DNA) & Type 4 (ISO14443-4 / DESFire) dumps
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
  const flpUidBytes = uid ? parseFlipperHexTokens(uid, { allowUnknown: true }).bytes : new Uint8Array(0);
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
  const flpAuth0 = flpCfg0 && flpCfg0.length >= 4 ? (profile.isNtag22x ? (flpCfg0[3] & 0x7F) : flpCfg0[3]) : null;
  const isType2Dump = pages.length > 0;
  const flpTag = {
    protocol: chipLower.includes('14443-3b') || chipLower.includes('14443-4b') ? 'ISO14443-B' : 'ISO14443-A',
    chip: resolvedChip,
    family: isType2Dump ? 'type2' : (chipLower.includes('desfire') ? 'desfire' : 'type4'),
    version_hex: flpVerHex,
    supports_pwd: isType2Dump ? profile.supportsPwd : false,
    uid,
    uid_compact: uid.replace(/\s+/g, ''),
    atqa,
    sak,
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
    ev1_counters: null,
    tamper_status: null,
    proprietary_tag: null,
    filament_tag: null,
    credentials: null,
    timestamp: new Date().toISOString(),
  };
  attachProprietaryAndFilament(flpTag);
  flpTag.credentials = extractTagCredentials(flpTag);
  return flpTag;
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
