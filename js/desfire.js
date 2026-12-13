// MIFARE DESFire (EV1 / EV2 / EV3) & Real NTAG 424 DNA (EV2 Auth, SDM/SUN, Auto-Offset Provisioner & Simulator)
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, fmtHexCompact, parseHex, concatBytes, equalBytes } from './constants.js';
import { aes128EncryptBlock, aes128CbcEncrypt, aes128CbcDecrypt, aes128Cmac } from './crypto_extra.js';
import { des3CbcEncrypt, des3CbcDecrypt } from './des3.js';
import { encodeRecords } from './ndef.js';

const DESFIRE_FILE_TYPES = {
  0x00: 'Standard Data',
  0x01: 'Backup Data',
  0x02: 'Value File',
  0x03: 'Linear Record',
  0x04: 'Cyclic Record',
};

const DESFIRE_COMM_MODES = {
  0x00: 'Plain',
  0x01: 'MACed',
  0x03: 'Full Enciphered',
};

const DESFIRE_KEY_TYPES = {
  0: 'Legacy DES / 2K3DES',
  1: '3K3DES',
  2: 'AES-128',
};

export const NTAG424_NDEF_DF_AID = parseHex('D2760000850101');
export const NTAG424_ZERO_KEY_HEX = '00000000000000000000000000000000';

const _dfTextEnc = new TextEncoder();
const _dfTextDec = new TextDecoder();

function formatKeyNib(nib) {
  const n = nib & 0x0F;
  if (n === 0x0E) return 'Free (0xE)';
  if (n === 0x0F) return 'Never (0xF)';
  return `Key #${n}`;
}

function randomBytes(len) {
  const out = new Uint8Array(len);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(out);
  } else {
    for (let i = 0; i < len; i++) out[i] = Math.floor(Math.random() * 256);
  }
  return out;
}

/**
 * NXP DESFire EV2 / NTAG 424 DNA JAMCRC-32 (IEEE 802.3 CRC-32 without final inversion, 4-byte little-endian).
 * Verified against NXP AN12196 Table 25: jamCrc32(F3847D627727ED3BC9C4CC050489B966) = 78 9D FA DC.
 */
export function jamCrc32(bytes) {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i];
    for (let b = 0; b < 8; b++) {
      crc = (crc & 1) ? ((crc >>> 1) ^ 0xEDB88320) : (crc >>> 1);
    }
  }
  const u = crc >>> 0;
  return new Uint8Array([u & 0xFF, (u >>> 8) & 0xFF, (u >>> 16) & 0xFF, (u >>> 24) & 0xFF]);
}

export function isoPad16(data) {
  const padLen = 16 - (data.length % 16);
  const pad = new Uint8Array(padLen);
  pad[0] = 0x80;
  return concatBytes(data, pad);
}

export function isoUnpad16(padded) {
  let idx = padded.length - 1;
  while (idx >= 0 && padded[idx] === 0x00) idx--;
  if (idx < 0 || padded[idx] !== 0x80) {
    throw new Error('Invalid EV2 ISO 9797-1 Method 2 padding in decrypted response');
  }
  return padded.slice(0, idx);
}

export function truncateEv2Mac(fullMac16) {
  const trunc = new Uint8Array(8);
  for (let i = 0; i < 8; i++) trunc[i] = fullMac16[i * 2 + 1];
  return trunc;
}

/**
 * Derive EV2 session keys KSesAuthENC and KSesAuthMAC from Kx, RndA (16B), and RndB (16B) per NXP AN12196 / AN14137.
 */
export function deriveEv2SessionKeys(keyBytes, rndA, rndB) {
  if (keyBytes.length !== 16 || rndA.length !== 16 || rndB.length !== 16) {
    throw new Error('EV2 session key derivation requires 16-byte Key, RndA, and RndB');
  }
  const xorMid = new Uint8Array(6);
  for (let i = 0; i < 6; i++) xorMid[i] = rndA[2 + i] ^ rndB[i];
  const suffix = concatBytes(
    rndA.slice(0, 2),
    xorMid,
    rndB.slice(6, 16),
    rndA.slice(8, 16),
  );
  const sv1 = concatBytes(new Uint8Array([0xA5, 0x5A, 0x00, 0x01, 0x00, 0x80]), suffix);
  const sv2 = concatBytes(new Uint8Array([0x5A, 0xA5, 0x00, 0x01, 0x00, 0x80]), suffix);
  const sesAuthEncKey = aes128Cmac(keyBytes, sv1);
  const sesAuthMacKey = aes128Cmac(keyBytes, sv2);
  return { sv1, sv2, sesAuthEncKey, sesAuthMacKey };
}

/**
 * Compute EV2 Command IV (IVc: label A5 5A) or Response IV (IVr: label 5A A5) per NXP AN12196 Section 5.9.
 */
export function computeEv2Iv(sesAuthEncKey, tiBytes, cmdCtr, isResponse = false) {
  if (sesAuthEncKey.length !== 16 || tiBytes.length !== 4) {
    throw new Error('computeEv2Iv requires 16-byte KSesAuthENC and 4-byte TI');
  }
  const label = isResponse ? new Uint8Array([0x5A, 0xA5]) : new Uint8Array([0xA5, 0x5A]);
  const ctrLe = new Uint8Array([cmdCtr & 0xFF, (cmdCtr >>> 8) & 0xFF]);
  const block = concatBytes(label, tiBytes, ctrLe, new Uint8Array(8));
  return aes128CbcEncrypt(block, sesAuthEncKey, new Uint8Array(16));
}

/**
 * Frame an EV2 CommMode.Full command (encrypted CmdData + 8-byte truncated CMACt).
 */
export function buildEv2FullCommand({ cmd, cmdHeader = new Uint8Array(0), cmdData = new Uint8Array(0), session }) {
  if (!session || !session.sesAuthEncKey || !session.sesAuthMacKey || !session.ti) {
    throw new Error('Active EV2 session is required for CommMode.Full command');
  }
  const ctrLe = new Uint8Array([session.cmdCtr & 0xFF, (session.cmdCtr >>> 8) & 0xFF]);
  const ivc = computeEv2Iv(session.sesAuthEncKey, session.ti, session.cmdCtr, false);
  const encCmdData = cmdData.length
    ? aes128CbcEncrypt(isoPad16(cmdData), session.sesAuthEncKey, ivc)
    : new Uint8Array(0);
  const macInput = concatBytes(new Uint8Array([cmd & 0xFF]), ctrLe, session.ti, cmdHeader, encCmdData);
  const fullMac = aes128Cmac(session.sesAuthMacKey, macInput);
  const macT = truncateEv2Mac(fullMac);
  return {
    ivc,
    encCmdData,
    fullMac,
    macT,
    apduPayload: concatBytes(cmdHeader, encCmdData, macT),
  };
}

/**
 * Frame an EV2 CommMode.MAC command (plain CmdData + 8-byte truncated CMACt).
 */
export function buildEv2MacCommand({ cmd, cmdHeader = new Uint8Array(0), cmdData = new Uint8Array(0), session }) {
  if (!session || !session.sesAuthMacKey || !session.ti) {
    throw new Error('Active EV2 session is required for CommMode.MAC command');
  }
  const ctrLe = new Uint8Array([session.cmdCtr & 0xFF, (session.cmdCtr >>> 8) & 0xFF]);
  const macInput = concatBytes(new Uint8Array([cmd & 0xFF]), ctrLe, session.ti, cmdHeader, cmdData);
  const fullMac = aes128Cmac(session.sesAuthMacKey, macInput);
  const macT = truncateEv2Mac(fullMac);
  return {
    fullMac,
    macT,
    apduPayload: concatBytes(cmdHeader, cmdData, macT),
  };
}

/**
 * Verify EV2 response CMACt, advance session.cmdCtr, and optionally decrypt CommMode.Full response payload.
 */
export function verifyAndUnwrapEv2Response({ sw, data, session, expectEncrypted = false }) {
  const nextCtr = (session.cmdCtr + 1) & 0xFFFF;
  const nextCtrLe = new Uint8Array([nextCtr & 0xFF, (nextCtr >>> 8) & 0xFF]);
  let payload = data;
  let macVerified = false;
  if (data.length >= 8) {
    const body = data.slice(0, -8);
    const gotMacT = data.slice(-8);
    const expMacT = truncateEv2Mac(
      aes128Cmac(session.sesAuthMacKey, concatBytes(new Uint8Array([sw & 0xFF]), nextCtrLe, session.ti, body)),
    );
    if (!equalBytes(gotMacT, expMacT)) {
      throw new Error(`NTAG 424 DNA EV2 response CMAC mismatch (got ${fmtHexCompact(gotMacT)}, expected ${fmtHexCompact(expMacT)})`);
    }
    macVerified = true;
    payload = body;
  }
  session.cmdCtr = nextCtr;
  if (expectEncrypted && payload.length > 0) {
    if (payload.length % 16 !== 0) {
      throw new Error(`Invalid EV2 encrypted response length (${payload.length}B)`);
    }
    const ivr = computeEv2Iv(session.sesAuthEncKey, session.ti, nextCtr, true);
    const decPadded = aes128CbcDecrypt(payload, session.sesAuthEncKey, ivr);
    payload = isoUnpad16(decPadded);
  }
  return { payload, macVerified, cmdCtr: session.cmdCtr };
}

export function decodeDesfireKeySettings(settingsByte, maxKeysByte) {
  const s = settingsByte & 0xFF;
  const m = maxKeysByte & 0xFF;
  const keyTypeCode = (m >> 6) & 0x03;
  const changeKeyCode = (s >> 4) & 0x0F;
  return {
    rawHex: `${s.toString(16).toUpperCase().padStart(2, '0')} ${m.toString(16).toUpperCase().padStart(2, '0')}`,
    allowChangeMasterKey: Boolean(s & 0x01),
    freeDirectoryList: Boolean(s & 0x02),
    freeCreateDelete: Boolean(s & 0x04),
    configChangeable: Boolean(s & 0x08),
    changeKeyAccess: changeKeyCode === 0x0E ? 'Same Key' : changeKeyCode === 0x0F ? 'Frozen (Never)' : `Key #${changeKeyCode}`,
    keyTypeCode,
    keyType: DESFIRE_KEY_TYPES[keyTypeCode] || `Type ${keyTypeCode}`,
    maxKeys: m & 0x3F,
  };
}

function storageSizeFromByte(b) {
  const power = (b >> 1) & 0x3F;
  if (power === 0) return 'Unknown';
  const bytes = 1 << power;
  const approx = (b & 1) ? '>' : '';
  return bytes >= 1024 ? `${approx}${bytes / 1024} KB` : `${approx}${bytes} B`;
}

export function identifyDesfireChip(hwType, hwSub, hwMaj, hwMin, hwStor) {
  if (hwType === 0x04 && hwMaj === 0x30) {
    return hwSub === 0x02 ? 'NTAG 424 DNA TagTamper' : 'NTAG 424 DNA';
  }
  if (hwType === 0x04 && (hwMaj === 0x10 || hwMaj === 0x11)) {
    return 'NTAG 413 DNA';
  }
  if (hwType === 0x08 || (hwType === 0x01 && (hwSub === 0x03 || hwMaj === 0x30))) {
    return 'MIFARE DESFire Light';
  }
  if (hwType === 0x01) {
    if (hwMaj === 0x00) return `MIFARE DESFire (MF3ICD40 ${storageSizeFromByte(hwStor)})`;
    if (hwMaj === 0x01) return `MIFARE DESFire EV1 (${storageSizeFromByte(hwStor)})`;
    if (hwMaj === 0x12) return `MIFARE DESFire EV2 (${storageSizeFromByte(hwStor)})`;
    if (hwMaj === 0x33) return `MIFARE DESFire EV3 (${storageSizeFromByte(hwStor)})`;
    return `MIFARE DESFire (HW v${hwMaj}.${hwMin}, ${storageSizeFromByte(hwStor)})`;
  }
  return `NXP ISO14443-4 Chip (Type 0x${hwType.toString(16)}, HW v${hwMaj}.${hwMin})`;
}

export function decodeNtag424TtStatus(bytes2) {
  if (!bytes2 || bytes2.length < 2) return null;
  const permChar = (bytes2[0] >= 32 && bytes2[0] < 127) ? String.fromCharCode(bytes2[0]) : '?';
  const currChar = (bytes2[1] >= 32 && bytes2[1] < 127) ? String.fromCharCode(bytes2[1]) : '?';
  const mirrorAscii = `${permChar}${currChar}`;
  const intact = permChar === 'C' && currChar === 'C';
  const everOpened = permChar === 'O' || currChar === 'O';
  const uninitialized = permChar === 'I' || currChar === 'I';
  const stateMap = {
    CC: 'Intact (Perm=Closed, Live=Closed)',
    CO: 'Live Open (Perm=Closed, Live=Open)',
    OC: 'Tampered & Resealed (Perm=Opened Latch, Live=Closed)',
    OO: 'Tampered Open (Perm=Opened Latch, Live=Open)',
    II: 'Not Enabled (Perm=I, Live=I)',
  };
  const summaryLabel = stateMap[mirrorAscii] || `Perm=${permChar}, Live=${currChar} (${fmtHex(bytes2.slice(0, 2))})`;
  return {
    family: 'ntag424_tt',
    rawHex: fmtHex(bytes2.slice(0, 2)),
    permStatus: permChar,
    currStatus: currChar,
    permChar,
    currChar,
    mirrorAscii,
    intact,
    everOpened,
    tampered: everOpened,
    uninitialized,
    label: summaryLabel,
    summary: summaryLabel,
  };
}

async function desfireExchange(drv, tg, cmd, params = new Uint8Array(0), autoChain = true) {
  const apdu = params.length
    ? concatBytes(new Uint8Array([0x90, cmd, 0x00, 0x00, params.length]), params, new Uint8Array([0x00]))
    : new Uint8Array([0x90, cmd, 0x00, 0x00, 0x00]);

  const chunks = [];
  let r = await drv.inDataExchange(tg, apdu);
  if (r.status !== 0 || r.data.length < 2) return { ok: false, sw: 0, data: new Uint8Array(0) };

  while (true) {
    const sw1 = r.data[r.data.length - 2];
    const sw2 = r.data[r.data.length - 1];
    chunks.push(r.data.slice(0, -2));
    if (autoChain && sw1 === 0x91 && sw2 === 0xAF) {
      r = await drv.inDataExchange(tg, new Uint8Array([0x90, 0xAF, 0x00, 0x00, 0x00]));
      if (r.status !== 0 || r.data.length < 2) return { ok: false, sw: 0, data: concatBytes(...chunks) };
    } else {
      return { ok: sw1 === 0x91 && sw2 === 0x00, sw: (sw1 << 8) | sw2, data: concatBytes(...chunks) };
    }
  }
}

export async function ntag424SelectNdefApp(drv, tg) {
  const apdu = concatBytes(new Uint8Array([0x00, 0xA4, 0x04, 0x00, NTAG424_NDEF_DF_AID.length]), NTAG424_NDEF_DF_AID, new Uint8Array([0x00]));
  const r = await drv.inDataExchange(tg, apdu);
  if (r.status !== 0 || r.data.length < 2) {
    throw new Error('NTAG 424 DNA rejected ISO SELECT NDEF Application');
  }
  const sw = (r.data[r.data.length - 2] << 8) | r.data[r.data.length - 1];
  if (sw !== 0x9000 && sw !== 0x9100) {
    throw new Error(`NTAG 424 DNA ISO SELECT NDEF Application failed (SW=0x${sw.toString(16).toUpperCase()})`);
  }
  return true;
}

/**
 * Parse NTAG 424 DNA GetFileSettings (0xF5) response, including full SDM / SUN bitfields and 24-bit offsets.
 */
export function parseNtag424FileSettings(bytes, fileId = 2) {
  if (!bytes || bytes.length < 7) return null;
  const fileTypeByte = bytes[0];
  const fileOption = bytes[1];
  const commModeCode = fileOption & 0x03;
  const sdmEnabled = Boolean(fileOption & 0x40);
  const ar0 = bytes[2];
  const ar1 = bytes[3];
  const changeKeyNo = ar0 & 0x0F;
  const readWriteKeyNo = (ar0 >>> 4) & 0x0F;
  const writeKeyNo = ar1 & 0x0F;
  const readKeyNo = (ar1 >>> 4) & 0x0F;
  const size = bytes[4] | (bytes[5] << 8) | (bytes[6] << 16);

  const info = {
    id: fileId,
    rawHex: fmtHex(bytes),
    type: DESFIRE_FILE_TYPES[fileTypeByte] || `0x${fileTypeByte.toString(16).toUpperCase()}`,
    fileOptionHex: `0x${fileOption.toString(16).toUpperCase().padStart(2, '0')}`,
    commModeCode,
    comm: DESFIRE_COMM_MODES[commModeCode] || `0x${commModeCode.toString(16)}`,
    access: fmtHex(bytes.slice(2, 4)),
    accessCompact: fmtHexCompact(bytes.slice(2, 4)),
    accessDecoded: {
      readKeyNo,
      writeKeyNo,
      readWriteKeyNo,
      changeKeyNo,
      read: formatKeyNib(readKeyNo),
      write: formatKeyNib(writeKeyNo),
      readWrite: formatKeyNib(readWriteKeyNo),
      change: formatKeyNib(changeKeyNo),
    },
    size,
    sdmEnabled,
    sdm: null,
  };

  if (sdmEnabled && bytes.length >= 10) {
    const sdmOptions = bytes[7];
    const sdmAr0 = bytes[8];
    const sdmAr1 = bytes[9];
    const uidMirror = Boolean(sdmOptions & 0x80);
    const ctrMirror = Boolean(sdmOptions & 0x40);
    const ctrLimitEnabled = Boolean(sdmOptions & 0x20);
    const encFileData = Boolean(sdmOptions & 0x10);
    const ttMirror = Boolean(sdmOptions & 0x08);
    const asciiEncoding = Boolean(sdmOptions & 0x01);
    const sdmTtStatusKeyNo = (sdmAr0 >>> 4) & 0x0F;
    const sdmCtrRetKeyNo = sdmAr0 & 0x0F;
    const sdmMetaReadKeyNo = (sdmAr1 >>> 4) & 0x0F;
    const sdmFileReadKeyNo = sdmAr1 & 0x0F;

    let pos = 10;
    const readLe24 = () => {
      if (pos + 3 > bytes.length) return null;
      const v = bytes[pos] | (bytes[pos + 1] << 8) | (bytes[pos + 2] << 16);
      pos += 3;
      return v;
    };

    let uidOffset = null;
    let ctrOffset = null;
    let piccDataOffset = null;
    let ttStatusOffset = null;
    let sdmMacInputOffset = null;
    let sdmEncOffset = null;
    let sdmEncLength = null;
    let sdmMacOffset = null;
    let sdmReadCtrLimit = null;

    if (sdmMetaReadKeyNo === 0x0E) {
      if (uidMirror) uidOffset = readLe24();
      if (ctrMirror) ctrOffset = readLe24();
    } else if (sdmMetaReadKeyNo <= 0x04 && (uidMirror || ctrMirror)) {
      piccDataOffset = readLe24();
    }
    if (ttMirror && sdmTtStatusKeyNo !== 0x0F) {
      ttStatusOffset = readLe24();
    }
    if (sdmFileReadKeyNo !== 0x0F) {
      sdmMacInputOffset = readLe24();
      if (encFileData) {
        sdmEncOffset = readLe24();
        sdmEncLength = readLe24();
      }
      sdmMacOffset = readLe24();
    }
    if (ctrLimitEnabled) {
      sdmReadCtrLimit = readLe24();
    }

    info.sdm = {
      sdmOptionsHex: `0x${sdmOptions.toString(16).toUpperCase().padStart(2, '0')}`,
      sdmAccessHex: fmtHexCompact(bytes.slice(8, 10)),
      uidMirror,
      ctrMirror,
      ctrLimitEnabled,
      encFileData,
      ttMirror,
      asciiEncoding,
      sdmTtStatusKeyNo,
      sdmCtrRetKeyNo,
      sdmMetaReadKeyNo,
      sdmFileReadKeyNo,
      sdmTtStatusLabel: sdmTtStatusKeyNo === 0x0E ? 'Plain ASCII (0xE)' : formatKeyNib(sdmTtStatusKeyNo),
      sdmMetaReadLabel: sdmMetaReadKeyNo === 0x0E ? 'Plain ASCII (0xE)' : formatKeyNib(sdmMetaReadKeyNo),
      sdmFileReadLabel: formatKeyNib(sdmFileReadKeyNo),
      sdmCtrRetLabel: formatKeyNib(sdmCtrRetKeyNo),
      piccDataOffset,
      uidOffset,
      ctrOffset,
      ttStatusOffset,
      sdmMacInputOffset,
      sdmEncOffset,
      sdmEncLength,
      sdmMacOffset,
      sdmReadCtrLimit,
    };
  }
  return info;
}

export async function ntag424GetFileSettings(drv, tg, fileNo = 0x02, { selectApp = false } = {}) {
  if (selectApp) await ntag424SelectNdefApp(drv, tg);
  const fs = await desfireExchange(drv, tg, 0xF5, new Uint8Array([fileNo & 0xFF]));
  if (!fs.ok) throw new Error(`NTAG 424 DNA GetFileSettings(0x0${fileNo}) failed (SW=0x${fs.sw.toString(16).toUpperCase()})`);
  return parseNtag424FileSettings(fs.data, fileNo);
}

export function parseSunParameters(records, { ndefFileSettings = null, rawNdefFileBytes = null } = {}) {
  const hits = [];
  for (const r of (records || [])) {
    const url = r.full_uri || r.uri || '';
    if (!url) continue;
    const found = {};
    if (url.includes('?')) {
      try {
        const qs = new URLSearchParams(url.split('?')[1]);
        for (const [k, v] of qs.entries()) {
          const lk = k.toLowerCase();
          if (['picc_data', 'picc', 'p', 'e', 'enc', 'cmac', 'c', 'm', 'mac', 'uid', 'ctr', 'counter', 'tt', 'tamper', 'tt_status'].includes(lk)) {
            found[k] = v;
          }
        }
      } catch {}
    }
    if (ndefFileSettings && ndefFileSettings.sdmEnabled && ndefFileSettings.sdm && rawNdefFileBytes && rawNdefFileBytes.length > 10) {
      const s = ndefFileSettings.sdm;
      const sliceAscii = (off, len) => (off !== null && off + len <= rawNdefFileBytes.length)
        ? _dfTextDec.decode(rawNdefFileBytes.slice(off, off + len))
        : '';
      if (s.piccDataOffset !== null) {
        const pHex = sliceAscii(s.piccDataOffset, 32);
        if (/^[0-9A-Fa-f]{32}$/.test(pHex) && !found.picc_data && !found.p) found.picc_data = pHex;
      }
      if (s.uidOffset !== null) {
        const uHex = sliceAscii(s.uidOffset, 14);
        if (/^[0-9A-Fa-f]{14}$/.test(uHex) && !found.uid) found.uid = uHex;
      }
      if (s.ctrOffset !== null) {
        const ctrHex = sliceAscii(s.ctrOffset, 6);
        if (/^[0-9A-Fa-f]{6}$/.test(ctrHex) && !found.ctr) found.ctr = ctrHex;
      }
      if (s.ttStatusOffset !== null && s.ttStatusOffset !== undefined) {
        const ttAsc = sliceAscii(s.ttStatusOffset, 2);
        if (/^[COI]{2}$/.test(ttAsc) && !found.tt) found.tt = ttAsc;
      }
      if (s.sdmMacOffset !== null) {
        const mHex = sliceAscii(s.sdmMacOffset, 16);
        if (/^[0-9A-Fa-f]{16}$/.test(mHex) && !found.cmac && !found.c) found.cmac = mHex;
      }
      if (s.sdmMacInputOffset !== null && s.sdmMacOffset !== null && s.sdmMacOffset >= s.sdmMacInputOffset && s.sdmMacOffset <= rawNdefFileBytes.length) {
        found._mac_input_ascii = _dfTextDec.decode(rawNdefFileBytes.slice(s.sdmMacInputOffset, s.sdmMacOffset));
      }
    }
    if (Object.keys(found).length) hits.push({ url, params: found });
  }
  return hits;
}

async function _readFreePlainDesfireBytes(drv, tg, readCmd, fid, totalSize, maxBytes = 4096) {
  const targetLen = Math.min(Number(totalSize) || 0, maxBytes);
  if (targetLen <= 0) return new Uint8Array(0);
  const chunks = [];
  let off = 0;
  while (off < targetLen) {
    const step = Math.min(48, targetLen - off);
    const params = new Uint8Array([
      fid & 0xFF,
      off & 0xFF, (off >>> 8) & 0xFF, (off >>> 16) & 0xFF,
      step & 0xFF, (step >>> 8) & 0xFF, (step >>> 16) & 0xFF,
    ]);
    const rd = await desfireExchange(drv, tg, readCmd, params);
    if (!rd.ok || !rd.data.length) break;
    chunks.push(rd.data);
    off += rd.data.length;
    if (rd.data.length < step) break;
  }
  return chunks.length ? concatBytes(...chunks) : new Uint8Array(0);
}

/**
 * Probe an ISO 14443-4 target for DESFire / NTAG 424 DNA metadata, applications, files, and File 02 SDM configuration.
 */
export async function inspectDesfire(drv, tg, records = [], rawNdefFileBytes = null) {
  const ver = await desfireExchange(drv, tg, 0x60);
  if (!ver.ok || ver.data.length < 28) return null;

  const d = ver.data;
  const hwVendor = d[0], hwType = d[1], hwSub = d[2], hwMaj = d[3], hwMin = d[4], hwStor = d[5];
  const swMaj = d[10], swMin = d[11];
  const uid = d.slice(14, 21);
  const batch = d.slice(21, 26);
  const prodWeek = d[26];
  const prodYear = d[27];

  const chip = identifyDesfireChip(hwType, hwSub, hwMaj, hwMin, hwStor);
  const isNtag424 = chip.startsWith('NTAG 424 DNA');
  const isNtag413 = chip === 'NTAG 413 DNA';
  const isDesfireLight = chip === 'MIFARE DESFire Light';
  const storageBytes = isDesfireLight
    ? 640
    : (isNtag413 ? 160 : (isNtag424 ? 416 : ((hwStor >= 0x0E && hwStor <= 0x22) ? (1 << (hwStor >>> 1)) : 0)));
  const out = {
    chip,
    versionHex: fmtHex(d),
    hwVendor: hwVendor === 0x04 ? 'NXP Semiconductors (0x04)' : `0x${hwVendor.toString(16).toUpperCase()}`,
    hwVersion: `${hwMaj}.${hwMin}`,
    swVersion: `${swMaj}.${swMin}`,
    storage: isDesfireLight ? '640 B' : (isNtag413 ? '160 B' : storageSizeFromByte(hwStor)),
    storageBytes,
    uid: fmtHex(uid),
    batch: fmtHex(batch),
    production: `Week ${prodWeek.toString(16).padStart(2, '0')} / 20${prodYear.toString(16).padStart(2, '0')}`,
    freeMemory: null,
    piccKeySettings: null,
    piccKey0Version: null,
    postureFindings: [],
    applications: [],
    ntag424: null,
    ntag413: isNtag413 ? { maxNdefBytes: 160, sunMode: 'plain_uid_counter_aes_cmac' } : null,
    desfireLight: isDesfireLight ? { fixedApp: true, totalUserBytes: 640 } : null,
    ttStatus: null,
    sun: [],
  };

  let ndefFileSettings = null;

  if (isNtag424) {
    try {
      await ntag424SelectNdefApp(drv, tg);
      const keyVersions = {};
      for (let k = 0; k <= 4; k++) {
        const kv = await desfireExchange(drv, tg, 0x64, new Uint8Array([k]));
        if (kv.ok && kv.data.length >= 1) {
          keyVersions[k] = `0x${kv.data[0].toString(16).toUpperCase().padStart(2, '0')}`;
        }
      }
      if (keyVersions[0]) out.piccKey0Version = keyVersions[0];

      let fileIds = [1, 2, 3];
      try {
        const fidsResp = await desfireExchange(drv, tg, 0x6F);
        if (fidsResp.ok && fidsResp.data.length) fileIds = Array.from(fidsResp.data);
      } catch {}

      const files = [];
      for (const fid of fileIds) {
        const fs = await desfireExchange(drv, tg, 0xF5, new Uint8Array([fid]));
        if (fs.ok && fs.data.length >= 7) {
          const parsedFs = parseNtag424FileSettings(fs.data, fid);
          if (parsedFs) {
            const setHex = fmtHex(fs.data);
            let dataBytes = new Uint8Array(0);
            if (fid === 2 && rawNdefFileBytes && rawNdefFileBytes.length) {
              dataBytes = rawNdefFileBytes;
            } else if (
              parsedFs.commModeCode === 0x00
              && (parsedFs.accessDecoded.readKeyNo === 0x0E || parsedFs.accessDecoded.readWriteKeyNo === 0x0E)
              && parsedFs.size > 0
            ) {
              try {
                dataBytes = await _readFreePlainDesfireBytes(drv, tg, 0xAD, fid, parsedFs.size, 1024);
              } catch {}
            }
            const dHex = dataBytes.length ? fmtHex(dataBytes) : '';
            const enrichedFs = {
              ...parsedFs,
              settingsHex: setHex,
              settings_hex: setHex,
              dataHex: dHex,
              data_hex: dHex,
            };
            files.push(enrichedFs);
            if (fid === 2) ndefFileSettings = enrichedFs;
          }
        }
      }

      out.applications.push({
        aid: 'D2760000850101',
        keySettings: { keyType: 'AES-128', maxKeys: 5, allowChangeMasterKey: true, changeKeyAccess: 'Key #0' },
        key0Version: keyVersions[0] || null,
        files,
      });

      let ttStatus = null;
      if (chip === 'NTAG 424 DNA TagTamper') {
        try {
          const ttResp = await desfireExchange(drv, tg, 0xF7, new Uint8Array(0), false);
          if (ttResp.ok && ttResp.data.length >= 2) {
            ttStatus = decodeNtag424TtStatus(ttResp.data.slice(0, 2));
            out.ttStatus = ttStatus;
          }
        } catch {}
      }

      out.ntag424 = {
        dfAid: 'D2760000850101',
        keyVersions,
        sdmEnabled: Boolean(ndefFileSettings && ndefFileSettings.sdmEnabled),
        ndefFileSettings,
        ttStatus,
      };

      if (keyVersions[0] === '0x00') {
        out.postureFindings.push('App Key 0 version is 0x00 (factory AES key may still be default all-zeros).');
      }
      if (ndefFileSettings) {
        if (ndefFileSettings.accessDecoded.writeKeyNo === 0x0E) {
          out.postureFindings.push('File 02 (NDEF) Write access is Free (0xE) - lock Write to Key #0 (00E0) for production anti-cloning.');
        }
        if (ndefFileSettings.sdmEnabled) {
          out.postureFindings.push(`SDM / SUN mirroring active on File 02 (MetaRead: ${ndefFileSettings.sdm?.sdmMetaReadLabel}, FileRead MAC: ${ndefFileSettings.sdm?.sdmFileReadLabel}${ndefFileSettings.sdm?.ttMirror ? ', TagTamper: Mirrored' : ''}).`);
        }
      }
      if (ttStatus && ttStatus.everOpened) {
        out.postureFindings.push(`TAMPER ALERT: NTAG 424 DNA TagTamper loop reported ${ttStatus.label}.`);
      }
    } catch {}
  } else if (isNtag413) {
    out.applications.push({
      aid: 'D2760000850101',
      keySettings: { keyType: 'AES-128', maxKeys: 3, allowChangeMasterKey: true, changeKeyAccess: 'Key #0' },
      key0Version: null,
      files: [
        { id: 1, type: 'Standard Data (CC E103)', comm: 'Plain', size: 15, access: 'E0 FF' },
        { id: 2, type: 'Standard Data (NDEF E104)', comm: 'Plain + SUN', size: 160, access: 'E0 E0' },
        { id: 3, type: 'Standard Data (Prop E105)', comm: 'MACed', size: 32, access: '00 00' },
      ],
    });
  } else if (isDesfireLight) {
    try {
      // MIFARE DESFire Light (MF2DLHX0) has a single fixed application (no 0x6A GetApplicationIDs)
      const fidsResp = await desfireExchange(drv, tg, 0x6F);
      const fids = (fidsResp.ok && fidsResp.data.length) ? Array.from(fidsResp.data) : [0, 1, 2, 3, 4];
      const files = [];
      for (const fid of fids) {
        const fEntry = { id: fid, type: 'Unknown', comm: 'Unknown', size: null, access: '', settingsHex: '', settings_hex: '', dataHex: '', data_hex: '', value: null };
        const fs = await desfireExchange(drv, tg, 0xF5, new Uint8Array([fid]));
        if (fs.ok && fs.data.length >= 4) {
          fEntry.settingsHex = fmtHex(fs.data);
          fEntry.settings_hex = fEntry.settingsHex;
          fEntry.type = DESFIRE_FILE_TYPES[fs.data[0]] || `0x${fs.data[0].toString(16)}`;
          fEntry.comm = DESFIRE_COMM_MODES[fs.data[1] & 0x03] || `0x${fs.data[1].toString(16)}`;
          fEntry.access = fmtHex(fs.data.slice(2, 4));
          const readNib = (fs.data[3] >>> 4) & 0x0F;
          const rwNib = (fs.data[2] >>> 4) & 0x0F;
          const freeRead = (readNib === 0x0E || rwNib === 0x0E) && (fs.data[1] & 0x03) === 0x00;
          if ((fs.data[0] === 0x00 || fs.data[0] === 0x01) && fs.data.length >= 7) {
            fEntry.size = fs.data[4] | (fs.data[5] << 8) | (fs.data[6] << 16);
            if (freeRead && fEntry.size > 0) {
              const bytesRead = await _readFreePlainDesfireBytes(drv, tg, 0xAD, fid, fEntry.size, 4096);
              if (bytesRead.length) {
                fEntry.dataHex = fmtHex(bytesRead);
                fEntry.data_hex = fEntry.dataHex;
              }
            }
          } else if (fs.data[0] === 0x02 && freeRead) {
            const gv = await desfireExchange(drv, tg, 0x6C, new Uint8Array([fid]));
            if (gv.ok && gv.data.length >= 4) {
              fEntry.value = new DataView(gv.data.buffer, gv.data.byteOffset, 4).getInt32(0, true);
              fEntry.dataHex = fmtHex(gv.data.slice(0, 4));
              fEntry.data_hex = fEntry.dataHex;
            }
          } else if ((fs.data[0] === 0x03 || fs.data[0] === 0x04) && fs.data.length >= 13) {
            const recSize = fs.data[4] | (fs.data[5] << 8) | (fs.data[6] << 16);
            const maxRecs = fs.data[7] | (fs.data[8] << 8) | (fs.data[9] << 16);
            const curRecs = fs.data[10] | (fs.data[11] << 8) | (fs.data[12] << 16);
            fEntry.recordSize = recSize;
            fEntry.maxRecords = maxRecs;
            fEntry.currentRecords = curRecs;
            fEntry.size = recSize * maxRecs;
            if (freeRead && curRecs > 0 && recSize > 0) {
              const rr = await desfireExchange(drv, tg, 0xBB, new Uint8Array([fid, 0, 0, 0, 0, 0, 0]));
              if (rr.ok && rr.data.length) {
                fEntry.dataHex = fmtHex(rr.data);
                fEntry.data_hex = fEntry.dataHex;
              }
            }
          }
        }
        files.push(fEntry);
      }
      out.applications.push({
        aid: 'F58540',
        keySettings: { keyType: 'AES-128 (EV2 / LRP)', maxKeys: 5, allowChangeMasterKey: true, changeKeyAccess: 'Key #0' },
        key0Version: null,
        files,
      });
    } catch {}
  } else {
    try {
      const fm = await desfireExchange(drv, tg, 0x6E);
      if (fm.ok && fm.data.length >= 3) {
        out.freeMemory = fm.data[0] | (fm.data[1] << 8) | (fm.data[2] << 16);
      }
    } catch {}

    try {
      await desfireExchange(drv, tg, 0x5A, new Uint8Array([0x00, 0x00, 0x00]));
      try {
        const ks = await desfireExchange(drv, tg, 0x45);
        if (ks.ok && ks.data.length >= 2) {
          out.piccKeySettings = decodeDesfireKeySettings(ks.data[0], ks.data[1]);
          if (out.piccKeySettings.keyTypeCode === 0) out.postureFindings.push('PICC Master Key uses legacy DES/2K3DES (AES-128 recommended).');
          if (out.piccKeySettings.freeCreateDelete) out.postureFindings.push('HIGH RISK: PICC allows unauthenticated application Create/Delete.');
          if (out.piccKeySettings.freeDirectoryList) out.postureFindings.push('PICC directory listing (GetApplicationIDs) is open without auth.');
          if (!out.piccKeySettings.allowChangeMasterKey) out.postureFindings.push('PICC Master Key is permanently frozen.');
        }
      } catch {}
      try {
        const kv = await desfireExchange(drv, tg, 0x64, new Uint8Array([0x00]));
        if (kv.ok && kv.data.length >= 1) out.piccKey0Version = `0x${kv.data[0].toString(16).toUpperCase().padStart(2, '0')}`;
      } catch {}

      const aidsResp = await desfireExchange(drv, tg, 0x6A);
      if (aidsResp.ok) {
        for (let i = 0; i + 2 < aidsResp.data.length; i += 3) {
          const aidBytes = aidsResp.data.slice(i, i + 3);
          const aidHex = fmtHex(aidBytes).replace(/\s+/g, '');
          const appInfo = { aid: aidHex, keySettings: null, key0Version: null, files: [] };
          const sel = await desfireExchange(drv, tg, 0x5A, aidBytes);
          if (sel.ok) {
            try {
              const aks = await desfireExchange(drv, tg, 0x45);
              if (aks.ok && aks.data.length >= 2) {
                appInfo.keySettings = decodeDesfireKeySettings(aks.data[0], aks.data[1]);
                if (appInfo.keySettings.freeCreateDelete) {
                  out.postureFindings.push(`App 0x${aidHex}: allows unauthenticated file Create/Delete.`);
                }
              }
            } catch {}
            try {
              const akv = await desfireExchange(drv, tg, 0x64, new Uint8Array([0x00]));
              if (akv.ok && akv.data.length >= 1) appInfo.key0Version = `0x${akv.data[0].toString(16).toUpperCase().padStart(2, '0')}`;
            } catch {}
            const fids = await desfireExchange(drv, tg, 0x6F);
            if (fids.ok) {
              for (const fid of fids.data) {
                const fEntry = { id: fid, type: 'Unknown', comm: 'Unknown', size: null, access: '', settingsHex: '', settings_hex: '', dataHex: '', data_hex: '', value: null };
                const fs = await desfireExchange(drv, tg, 0xF5, new Uint8Array([fid]));
                if (fs.ok && fs.data.length >= 4) {
                  fEntry.settingsHex = fmtHex(fs.data);
                  fEntry.settings_hex = fEntry.settingsHex;
                  fEntry.type = DESFIRE_FILE_TYPES[fs.data[0]] || `0x${fs.data[0].toString(16)}`;
                  fEntry.comm = DESFIRE_COMM_MODES[fs.data[1] & 0x03] || `0x${fs.data[1].toString(16)}`;
                  fEntry.access = fmtHex(fs.data.slice(2, 4));
                  const readNib = (fs.data[3] >>> 4) & 0x0F;
                  const rwNib = (fs.data[2] >>> 4) & 0x0F;
                  const freeRead = (readNib === 0x0E || rwNib === 0x0E) && (fs.data[1] & 0x03) === 0x00;
                  if ((fs.data[0] === 0x00 || fs.data[0] === 0x01) && fs.data.length >= 7) {
                    fEntry.size = fs.data[4] | (fs.data[5] << 8) | (fs.data[6] << 16);
                    if (freeRead && fEntry.size > 0) {
                      const bytesRead = await _readFreePlainDesfireBytes(drv, tg, 0xBD, fid, fEntry.size, 4096);
                      if (bytesRead.length) {
                        fEntry.dataHex = fmtHex(bytesRead);
                        fEntry.data_hex = fEntry.dataHex;
                      }
                    }
                  } else if (fs.data[0] === 0x02 && freeRead) {
                    const gv = await desfireExchange(drv, tg, 0x6C, new Uint8Array([fid]));
                    if (gv.ok && gv.data.length >= 4) {
                      fEntry.value = new DataView(gv.data.buffer, gv.data.byteOffset, 4).getInt32(0, true);
                      fEntry.dataHex = fmtHex(gv.data.slice(0, 4));
                      fEntry.data_hex = fEntry.dataHex;
                    }
                  } else if ((fs.data[0] === 0x03 || fs.data[0] === 0x04) && fs.data.length >= 13) {
                    const recSize = fs.data[4] | (fs.data[5] << 8) | (fs.data[6] << 16);
                    const maxRecs = fs.data[7] | (fs.data[8] << 8) | (fs.data[9] << 16);
                    const curRecs = fs.data[10] | (fs.data[11] << 8) | (fs.data[12] << 16);
                    fEntry.recordSize = recSize;
                    fEntry.maxRecords = maxRecs;
                    fEntry.currentRecords = curRecs;
                    fEntry.size = recSize * maxRecs;
                    if (freeRead && curRecs > 0 && recSize > 0) {
                      const rr = await desfireExchange(drv, tg, 0xBB, new Uint8Array([fid, 0, 0, 0, 0, 0, 0]));
                      if (rr.ok && rr.data.length) {
                        fEntry.dataHex = fmtHex(rr.data);
                        fEntry.data_hex = fEntry.dataHex;
                      }
                    }
                  }
                }
                appInfo.files.push(fEntry);
              }
            }
          }
          out.applications.push(appInfo);
        }
      }
    } catch {}
  }

  out.aids = out.applications.map((a) => a.aid);
  out.apps = out.applications;
  out.sun = parseSunParameters(records, { ndefFileSettings, rawNdefFileBytes });
  drv.log.add(`DESFire/424 Inspector: ${out.chip} (${out.applications.length} app(s))`, { level: 'tag', category: 'tag' });
  return out;
}

/**
 * NTAG 424 DNA / DESFire EV2/EV3 AuthenticateEV2First (0x71 + 0xAF).
 * Establishes TI, CmdCtr=0, KSesAuthENC (SV1), and KSesAuthMAC (SV2).
 */
export async function ntag424AuthEv2First(drv, tg, {
  keyNo = 0,
  keyHex = NTAG424_ZERO_KEY_HEX,
  pcdCap2Hex = '',
  selectApp = true,
  rndAOverride = null,
} = {}) {
  const key = parseHex(keyHex);
  if (key.length !== 16) throw new Error('NTAG 424 DNA AES-128 key must be 16 bytes (32 hex chars)');
  if (selectApp) await ntag424SelectNdefApp(drv, tg);

  const pcdCap = pcdCap2Hex ? parseHex(pcdCap2Hex) : new Uint8Array(0);
  const p1Params = concatBytes(new Uint8Array([keyNo & 0x0F, pcdCap.length & 0xFF]), pcdCap);
  const r1 = await desfireExchange(drv, tg, 0x71, p1Params, false);
  if (r1.sw !== 0x91AF || r1.data.length !== 16) {
    throw new Error(`NTAG 424 DNA AuthenticateEV2First step 1 failed on Key #${keyNo} (SW=0x${r1.sw.toString(16).toUpperCase()})`);
  }

  const zeroIv = new Uint8Array(16);
  const rndB = aes128CbcDecrypt(r1.data, key, zeroIv);
  const rndBPrime = concatBytes(rndB.slice(1), rndB.slice(0, 1));
  const rndA = rndAOverride ? new Uint8Array(rndAOverride) : randomBytes(16);
  const token = aes128CbcEncrypt(concatBytes(rndA, rndBPrime), key, zeroIv);

  const r2 = await desfireExchange(drv, tg, 0xAF, token, false);
  if (!r2.ok || r2.data.length !== 32) {
    throw new Error(`NTAG 424 DNA AuthenticateEV2First step 2 rejected on Key #${keyNo} (wrong AES key? SW=0x${r2.sw.toString(16).toUpperCase()})`);
  }

  const plain2 = aes128CbcDecrypt(r2.data, key, zeroIv);
  const ti = plain2.slice(0, 4);
  const rndAPrimeGot = plain2.slice(4, 20);
  const pdCap2 = plain2.slice(20, 26);
  const pcdCap2Echo = plain2.slice(26, 32);
  const rndAPrimeExp = concatBytes(rndA.slice(1), rndA.slice(0, 1));
  if (!equalBytes(rndAPrimeGot, rndAPrimeExp)) {
    throw new Error('NTAG 424 DNA AuthenticateEV2First mutual verification failed (RndA mismatch)');
  }

  const { sesAuthEncKey, sesAuthMacKey } = deriveEv2SessionKeys(key, rndA, rndB);
  drv.log.add(`NTAG 424 DNA EV2 Auth (0x71) succeeded (Key #${keyNo}, TI=${fmtHexCompact(ti)})`, { level: 'tag', category: 'tag' });
  return {
    authenticated: true,
    protocol: 'EV2',
    keyNo,
    ti,
    tiHex: fmtHexCompact(ti),
    cmdCtr: 0,
    sesAuthEncKey,
    sesAuthMacKey,
    sesAuthEncKeyHex: fmtHexCompact(sesAuthEncKey),
    sesAuthMacKeyHex: fmtHexCompact(sesAuthMacKey),
    pdCap2Hex: fmtHexCompact(pdCap2),
    pcdCap2Hex: fmtHexCompact(pcdCap2Echo),
  };
}

/**
 * MIFARE DESFire EV1/EV2/EV3 AES-128 Mutual Authentication (0xAA + 0xAF).
 */
export async function desfireAuthAes(drv, tg, keyNo = 0, keyHex = NTAG424_ZERO_KEY_HEX, rndAOverride = null) {
  const key = parseHex(keyHex);
  if (key.length !== 16) throw new Error('DESFire AES key must be 16 bytes (32 hex chars)');

  const r1 = await desfireExchange(drv, tg, 0xAA, new Uint8Array([keyNo & 0xFF]), false);
  if (r1.sw !== 0x91AF || r1.data.length !== 16) {
    throw new Error(`DESFire AuthAES step 1 failed (SW=0x${r1.sw.toString(16).toUpperCase()})`);
  }
  const encRndB = r1.data;
  const rndB = aes128CbcDecrypt(encRndB, key, new Uint8Array(16));
  const rndBPrime = concatBytes(rndB.slice(1), rndB.slice(0, 1));
  const rndA = rndAOverride ? new Uint8Array(rndAOverride) : randomBytes(16);

  const token = aes128CbcEncrypt(concatBytes(rndA, rndBPrime), key, encRndB);
  const r2 = await desfireExchange(drv, tg, 0xAF, token, false);
  if (!r2.ok || r2.data.length !== 16) {
    throw new Error(`DESFire AuthAES step 2 rejected (wrong key? SW=0x${r2.sw.toString(16).toUpperCase()})`);
  }

  const rndAPrimeGot = aes128CbcDecrypt(r2.data, key, token.slice(16, 32));
  const rndAPrimeExp = concatBytes(rndA.slice(1), rndA.slice(0, 1));
  if (!equalBytes(rndAPrimeGot, rndAPrimeExp)) {
    throw new Error('DESFire AuthAES mutual verification failed (RndA mismatch)');
  }

  const sessionKey = concatBytes(rndA.slice(0, 4), rndB.slice(0, 4), rndA.slice(12, 16), rndB.slice(12, 16));
  drv.log.add(`DESFire AES-128 Auth succeeded (Key #${keyNo})`, { level: 'tag', category: 'tag' });
  return { authenticated: true, keyNo, sessionKey, sessionKeyHex: fmtHex(sessionKey) };
}

export async function desfireReadData(drv, tg, aidHex, fileId, offset = 0, length = 32) {
  if (aidHex) {
    const aid = parseHex(aidHex);
    if (aid.length === 3) await desfireExchange(drv, tg, 0x5A, aid);
  }
  const params = new Uint8Array([
    fileId & 0xFF,
    offset & 0xFF, (offset >> 8) & 0xFF, (offset >> 16) & 0xFF,
    length & 0xFF, (length >> 8) & 0xFF, (length >> 16) & 0xFF,
  ]);
  const chunks = [];
  let r = await desfireExchange(drv, tg, 0xBD, params);
  chunks.push(r.data);
  while (r.sw === 0x91AF) {
    r = await desfireExchange(drv, tg, 0xAF);
    chunks.push(r.data);
  }
  if (!r.ok) throw new Error(`DESFire ReadData failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  const data = concatBytes(...chunks);
  return {
    fileId, offset, length: data.length, data, hex: fmtHex(data),
    ascii: Array.from(data, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join(''),
  };
}

export async function desfireWriteData(drv, tg, aidHex, fileId, offset = 0, dataHex = '') {
  const data = parseHex(dataHex);
  if (!data.length) throw new Error('DESFire write data cannot be empty');
  if (aidHex) {
    const aid = parseHex(aidHex);
    if (aid.length === 3) await desfireExchange(drv, tg, 0x5A, aid);
  }
  const MAX_FIRST = 48;
  const MAX_CONT = 54;
  const firstChunk = data.slice(0, MAX_FIRST);
  const params = concatBytes(
    new Uint8Array([
      fileId & 0xFF,
      offset & 0xFF, (offset >> 8) & 0xFF, (offset >> 16) & 0xFF,
      data.length & 0xFF, (data.length >> 8) & 0xFF, (data.length >> 16) & 0xFF,
    ]),
    firstChunk,
  );
  let r = await desfireExchange(drv, tg, 0x3D, params, false);
  let sent = firstChunk.length;
  while (sent < data.length && r.sw === 0x91AF) {
    const nextChunk = data.slice(sent, sent + MAX_CONT);
    r = await desfireExchange(drv, tg, 0xAF, nextChunk, false);
    sent += nextChunk.length;
  }
  if (!r.ok) throw new Error(`DESFire WriteData failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  return { fileId, offset, bytesWritten: data.length };
}

export async function desfireGetValue(drv, tg, aidHex, fileId) {
  if (aidHex) {
    const aid = parseHex(aidHex);
    if (aid.length === 3) await desfireExchange(drv, tg, 0x5A, aid);
  }
  const r = await desfireExchange(drv, tg, 0x6C, new Uint8Array([fileId & 0xFF]));
  if (!r.ok || r.data.length < 4) throw new Error(`DESFire GetValue failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  const dv = new DataView(r.data.buffer, r.data.byteOffset, 4);
  return { fileId, value: dv.getInt32(0, true) };
}

/**
 * DESFire FormatPICC (0xFC): erases all applications and files (requires PICC Master Key auth first).
 */
export async function desfireFormatPicc(drv, tg) {
  const r = await desfireExchange(drv, tg, 0xFC, new Uint8Array(0));
  if (!r.ok) throw new Error(`DESFire FormatPICC (0xFC) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  return { ok: true, sw: r.sw };
}

/**
 * DESFire CreateApplication (0xCA): creates a 3-byte AID application (default keySettings2=0x81 -> 1 AES-128 key).
 */
export async function desfireCreateApplication(drv, tg, { aidHex, keySettings1 = 0x0F, keySettings2 = 0x81 } = {}) {
  const aid = parseHex(aidHex);
  if (aid.length !== 3) throw new Error('DESFire AID must be 3 bytes (6 hex chars)');
  const params = concatBytes(aid, new Uint8Array([keySettings1 & 0xFF, keySettings2 & 0xFF]));
  const r = await desfireExchange(drv, tg, 0xCA, params);
  if (!r.ok) throw new Error(`DESFire CreateApplication (0xCA) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  return { ok: true, aidHex: fmtHexCompact(aid), keySettings1: keySettings1 & 0xFF, keySettings2: keySettings2 & 0xFF };
}

/**
 * DESFire DeleteApplication (0xDA): deletes a 3-byte AID application.
 */
export async function desfireDeleteApplication(drv, tg, aidHex) {
  const aid = parseHex(aidHex);
  if (aid.length !== 3) throw new Error('DESFire AID must be 3 bytes (6 hex chars)');
  const r = await desfireExchange(drv, tg, 0xDA, aid);
  if (!r.ok) throw new Error(`DESFire DeleteApplication (0xDA) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  return { ok: true, aidHex: fmtHexCompact(aid) };
}

/**
 * DESFire CreateStdDataFile (0xCD): creates a standard data file inside the selected (or specified) AID.
 */
export async function desfireCreateStdDataFile(drv, tg, {
  aidHex = '',
  fileId = 0,
  commMode = 0x00,
  accessRightsHex = 'EEEE',
  fileSize = 256,
} = {}) {
  if (aidHex) {
    const aid = parseHex(aidHex);
    if (aid.length === 3) await desfireExchange(drv, tg, 0x5A, aid);
  }
  const ar = parseHex(accessRightsHex);
  if (ar.length !== 2) throw new Error('Access rights must be 2 bytes (4 hex chars)');
  const sz = Math.max(1, Number(fileSize) || 256);
  const params = new Uint8Array([
    fileId & 0xFF, commMode & 0xFF, ar[0], ar[1],
    sz & 0xFF, (sz >> 8) & 0xFF, (sz >> 16) & 0xFF,
  ]);
  const r = await desfireExchange(drv, tg, 0xCD, params);
  if (!r.ok) throw new Error(`DESFire CreateStdDataFile (0xCD) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  return { ok: true, fileId: fileId & 0xFF, fileSize: sz };
}

/**
 * DESFire CreateValueFile (0xCC): creates a signed 32-bit value/purse file.
 */
export async function desfireCreateValueFile(drv, tg, {
  aidHex = '',
  fileId = 1,
  commMode = 0x00,
  accessRightsHex = 'EEEE',
  lowerLimit = 0,
  upperLimit = 10000,
  initialValue = 0,
  limitedCredit = 0,
} = {}) {
  if (aidHex) {
    const aid = parseHex(aidHex);
    if (aid.length === 3) await desfireExchange(drv, tg, 0x5A, aid);
  }
  const ar = parseHex(accessRightsHex);
  if (ar.length !== 2) throw new Error('Access rights must be 2 bytes (4 hex chars)');
  const params = new Uint8Array(17);
  const dv = new DataView(params.buffer);
  params[0] = fileId & 0xFF;
  params[1] = commMode & 0xFF;
  params[2] = ar[0];
  params[3] = ar[1];
  dv.setInt32(4, Number(lowerLimit) || 0, true);
  dv.setInt32(8, Number(upperLimit) || 10000, true);
  dv.setInt32(12, Number(initialValue) || 0, true);
  params[16] = limitedCredit & 0xFF;
  const r = await desfireExchange(drv, tg, 0xCC, params);
  if (!r.ok) throw new Error(`DESFire CreateValueFile (0xCC) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  return { ok: true, fileId: fileId & 0xFF, lowerLimit, upperLimit, initialValue };
}

/**
 * DESFire CreateLinearRecordFile (0xC1): creates a fixed-size linear record log file.
 */
export async function desfireCreateLinearRecordFile(drv, tg, {
  aidHex = '',
  fileId = 2,
  commMode = 0x00,
  accessRightsHex = 'EEEE',
  recordSize = 16,
  maxRecords = 10,
} = {}) {
  if (aidHex) {
    const aid = parseHex(aidHex);
    if (aid.length === 3) await desfireExchange(drv, tg, 0x5A, aid);
  }
  const ar = parseHex(accessRightsHex);
  if (ar.length !== 2) throw new Error('Access rights must be 2 bytes (4 hex chars)');
  const rSz = Math.max(1, Number(recordSize) || 16);
  const maxR = Math.max(1, Number(maxRecords) || 10);
  const params = new Uint8Array([
    fileId & 0xFF, commMode & 0xFF, ar[0], ar[1],
    rSz & 0xFF, (rSz >> 8) & 0xFF, (rSz >> 16) & 0xFF,
    maxR & 0xFF, (maxR >> 8) & 0xFF, (maxR >> 16) & 0xFF,
  ]);
  const r = await desfireExchange(drv, tg, 0xC1, params);
  if (!r.ok) throw new Error(`DESFire CreateLinearRecordFile (0xC1) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  return { ok: true, fileId: fileId & 0xFF, recordSize: rSz, maxRecords: maxR };
}

export async function desfireAuthLegacyDes3(drv, tg, { keyNo = 0, keyHex = NTAG424_ZERO_KEY_HEX, mode = '3des', rndAOverride = null } = {}) {
  let key = parseHex(keyHex);
  if (key.length === 8) key = concatBytes(key, key);
  if (key.length !== 16) throw new Error('DESFire DES/3DES key must be 8 bytes (16 hex) or 16 bytes (32 hex)');
  const cmd = mode === 'des' ? 0x0A : 0x1A;

  const r1 = await desfireExchange(drv, tg, cmd, new Uint8Array([keyNo & 0xFF]), false);
  if (r1.sw !== 0x91AF || r1.data.length !== 8) {
    throw new Error(`DESFire Auth ${mode.toUpperCase()} (0x${cmd.toString(16).toUpperCase()}) step 1 failed (SW=0x${r1.sw.toString(16).toUpperCase()})`);
  }
  const encRndB = r1.data;
  const rndB = des3CbcDecrypt(encRndB, key, new Uint8Array(8));
  const rndBPrime = concatBytes(rndB.slice(1), rndB.slice(0, 1));
  const rndA = rndAOverride ? new Uint8Array(rndAOverride) : randomBytes(8);

  const plain = concatBytes(rndA, rndBPrime);
  const token = cmd === 0x0A
    ? des3CbcDecrypt(plain, key, new Uint8Array(8))
    : des3CbcEncrypt(plain, key, encRndB);

  const r2 = await desfireExchange(drv, tg, 0xAF, token, false);
  if (!r2.ok || r2.data.length !== 8) {
    throw new Error(`DESFire Auth ${mode.toUpperCase()} step 2 rejected (wrong key? SW=0x${r2.sw.toString(16).toUpperCase()})`);
  }

  const iv3 = cmd === 0x0A ? new Uint8Array(8) : token.slice(8, 16);
  const rndAPrimeGot = des3CbcDecrypt(r2.data, key, iv3);
  const rndAPrimeExp = concatBytes(rndA.slice(1), rndA.slice(0, 1));
  if (!equalBytes(rndAPrimeGot, rndAPrimeExp)) {
    throw new Error(`DESFire Auth ${mode.toUpperCase()} mutual verification failed (RndA mismatch)`);
  }

  const sessionKey = concatBytes(rndA.slice(0, 4), rndB.slice(0, 4), rndA.slice(4, 8), rndB.slice(4, 8));
  drv.log.add(`DESFire ${mode.toUpperCase()} Auth (0x${cmd.toString(16).toUpperCase()}) succeeded (Key #${keyNo})`, { level: 'tag', category: 'tag' });
  return { authenticated: true, mode, keyNo, sessionKey, sessionKeyHex: fmtHex(sessionKey) };
}

/**
 * Write data to an NTAG 424 DNA Standard Data file using native WriteData (0x8D) in Plain, MACed, or Full mode.
 */
export async function ntag424WriteData(drv, tg, {
  fileNo = 0x02,
  offset = 0,
  data,
  commMode = 0x00,
  session = null,
} = {}) {
  const bytes = data instanceof Uint8Array ? data : parseHex(data || '');
  if (!bytes.length) throw new Error('NTAG 424 DNA WriteData payload cannot be empty');

  const CHUNK_SIZE = 44; // Fits comfortably in single PN532 InDataExchange frame even with EV2 padding + 8B MACt
  let pos = 0;
  while (pos < bytes.length) {
    const chunk = bytes.slice(pos, pos + CHUNK_SIZE);
    const curOff = offset + pos;
    const cmdHeader = new Uint8Array([
      fileNo & 0xFF,
      curOff & 0xFF, (curOff >>> 8) & 0xFF, (curOff >>> 16) & 0xFF,
      chunk.length & 0xFF, (chunk.length >>> 8) & 0xFF, (chunk.length >>> 16) & 0xFF,
    ]);
    let apduPayload;
    if (commMode === 0x03 && session) {
      apduPayload = buildEv2FullCommand({ cmd: 0x8D, cmdHeader, cmdData: chunk, session }).apduPayload;
    } else if (commMode === 0x01 && session) {
      apduPayload = buildEv2MacCommand({ cmd: 0x8D, cmdHeader, cmdData: chunk, session }).apduPayload;
    } else {
      apduPayload = concatBytes(cmdHeader, chunk);
    }
    const r = await desfireExchange(drv, tg, 0x8D, apduPayload, false);
    if (!r.ok) {
      throw new Error(`NTAG 424 DNA WriteData (0x8D) failed at offset ${curOff} (SW=0x${r.sw.toString(16).toUpperCase()})`);
    }
    if (session) {
      if (r.data.length >= 8) verifyAndUnwrapEv2Response({ sw: 0x00, data: r.data, session, expectEncrypted: false });
      else session.cmdCtr = (session.cmdCtr + 1) & 0xFFFF;
    }
    pos += chunk.length;
  }
  return { fileNo, offset, bytesWritten: bytes.length };
}

/**
 * Read data from an NTAG 424 DNA Standard Data file using native ReadData (0xAD).
 */
export async function ntag424ReadData(drv, tg, {
  fileNo = 0x02,
  offset = 0,
  length = 0,
  commMode = 0x00,
  session = null,
} = {}) {
  const cmdHeader = new Uint8Array([
    fileNo & 0xFF,
    offset & 0xFF, (offset >>> 8) & 0xFF, (offset >>> 16) & 0xFF,
    length & 0xFF, (length >>> 8) & 0xFF, (length >>> 16) & 0xFF,
  ]);
  const apduPayload = (commMode !== 0x00 && session)
    ? buildEv2MacCommand({ cmd: 0xAD, cmdHeader, cmdData: new Uint8Array(0), session }).apduPayload
    : cmdHeader;
  const r = await desfireExchange(drv, tg, 0xAD, apduPayload, true);
  if (!r.ok) {
    throw new Error(`NTAG 424 DNA ReadData (0xAD) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  }
  let outBytes = r.data;
  if (session && r.data.length >= 8 && commMode !== 0x00) {
    outBytes = verifyAndUnwrapEv2Response({
      sw: 0x00,
      data: r.data,
      session,
      expectEncrypted: commMode === 0x03,
    }).payload;
  } else if (session) {
    session.cmdCtr = (session.cmdCtr + 1) & 0xFFFF;
  }
  return { fileNo, offset, length: outBytes.length, data: outBytes, hex: fmtHex(outBytes) };
}

/**
 * Read real 7-byte UID via EV2 CommMode.Full GetCardUID (0x51) (works even when Random ID is enabled).
 */
export async function ntag424GetCardUid(drv, tg, { session = null, keyNo = 0, keyHex = NTAG424_ZERO_KEY_HEX } = {}) {
  const activeSession = session || await ntag424AuthEv2First(drv, tg, { keyNo, keyHex, selectApp: true });
  const framed = buildEv2MacCommand({ cmd: 0x51, cmdHeader: new Uint8Array(0), cmdData: new Uint8Array(0), session: activeSession });
  const r = await desfireExchange(drv, tg, 0x51, framed.apduPayload, false);
  if (!r.ok) throw new Error(`NTAG 424 DNA GetCardUID (0x51) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  const unwrapped = verifyAndUnwrapEv2Response({ sw: 0x00, data: r.data, session: activeSession, expectEncrypted: true });
  return { uid: fmtHex(unwrapped.payload), uidCompact: fmtHexCompact(unwrapped.payload), uidBytes: unwrapped.payload };
}

/**
 * Read NTAG 424 DNA TagTamper permanent & live loop status via GetTTStatus (0xF7).
 * Supports EV2 CommMode.Full (encrypted 2B + 8B CMACt) and plain unauthenticated mode when TTStatusAccess = 0xE.
 */
export async function ntag424GetTtStatus(drv, tg, {
  session = null,
  keyNo = 0,
  keyHex = NTAG424_ZERO_KEY_HEX,
  plain = false,
} = {}) {
  if (plain) {
    await ntag424SelectNdefApp(drv, tg);
    const r = await desfireExchange(drv, tg, 0xF7, new Uint8Array(0), false);
    if (!r.ok || r.data.length < 2) {
      throw new Error(`NTAG 424 DNA TagTamper plain GetTTStatus (0xF7) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
    }
    return decodeNtag424TtStatus(r.data.slice(0, 2));
  }
  const activeSession = session || await ntag424AuthEv2First(drv, tg, { keyNo, keyHex, selectApp: true });
  const framed = buildEv2MacCommand({ cmd: 0xF7, cmdHeader: new Uint8Array(0), cmdData: new Uint8Array(0), session: activeSession });
  const r = await desfireExchange(drv, tg, 0xF7, framed.apduPayload, false);
  if (!r.ok) {
    throw new Error(`NTAG 424 DNA TagTamper EV2 GetTTStatus (0xF7) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  }
  const unwrapped = verifyAndUnwrapEv2Response({ sw: 0x00, data: r.data, session: activeSession, expectEncrypted: true });
  return decodeNtag424TtStatus(unwrapped.payload);
}

/**
 * Rotate an NTAG 424 DNA AES-128 Application Key (0..4) via EV2 CommMode.Full ChangeKey (0xC4) per NXP AN12196 Section 5.16.
 * Requires prior or inline Key #0 authentication.
 */
export async function ntag424ChangeKey(drv, tg, {
  keyNo = 0,
  oldKeyHex = NTAG424_ZERO_KEY_HEX,
  newKeyHex,
  keyVersion = 0x01,
  authKeyZeroHex = NTAG424_ZERO_KEY_HEX,
  session = null,
} = {}) {
  if (keyNo < 0 || keyNo > 4) throw new Error('NTAG 424 DNA Key number must be 0..4');
  const newKey = parseHex(newKeyHex);
  if (newKey.length !== 16) throw new Error('New NTAG 424 DNA AES key must be 16 bytes (32 hex chars)');

  const activeSession = session || await ntag424AuthEv2First(drv, tg, {
    keyNo: 0,
    keyHex: authKeyZeroHex,
    selectApp: true,
  });
  if (activeSession.keyNo !== 0) {
    throw new Error('NTAG 424 DNA ChangeKey (0xC4) requires authentication with App Key #0');
  }

  const cmdHeader = new Uint8Array([keyNo & 0xFF]);
  let keyDataPlain;
  if (keyNo === 0) {
    // Case 2 (AN12196 §5.16.2): KeyNo == AuthKey (0x00) -> NewKey(16B) || KeyVer(1B) (padded to 32B by isoPad16)
    keyDataPlain = concatBytes(newKey, new Uint8Array([keyVersion & 0xFF]));
  } else {
    // Case 1 (AN12196 §5.16.1): KeyNo != AuthKey -> (OldKey XOR NewKey)(16B) || KeyVer(1B) || JAMCRC32(NewKey)(4B)
    const oldKey = parseHex(oldKeyHex);
    if (oldKey.length !== 16) throw new Error('Old NTAG 424 DNA AES key must be 16 bytes (32 hex chars)');
    const xored = new Uint8Array(16);
    for (let i = 0; i < 16; i++) xored[i] = oldKey[i] ^ newKey[i];
    const crc = jamCrc32(newKey);
    keyDataPlain = concatBytes(xored, new Uint8Array([keyVersion & 0xFF]), crc);
  }

  const framed = buildEv2FullCommand({
    cmd: 0xC4,
    cmdHeader,
    cmdData: keyDataPlain,
    session: activeSession,
  });
  const r = await desfireExchange(drv, tg, 0xC4, framed.apduPayload, false);
  if (!r.ok) {
    throw new Error(`NTAG 424 DNA ChangeKey (0xC4, Key #${keyNo}) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  }
  if (keyNo !== 0 && r.data.length >= 8) {
    verifyAndUnwrapEv2Response({ sw: 0x00, data: r.data, session: activeSession, expectEncrypted: false });
  }
  drv.log.add(`Rotated NTAG 424 DNA Key #${keyNo} (version=0x${(keyVersion & 0xFF).toString(16).toUpperCase().padStart(2, '0')})`, { level: 'warn', category: 'tag' });
  return { ok: true, keyNo, keyVersion: keyVersion & 0xFF, sessionInvalidated: keyNo === 0 };
}

/**
 * Build an NXP AN12196 NTAG 424 DNA ChangeFileSettings (0x5F) parameter payload for File 02 (NDEF SDM/SUN).
 */
export function buildNtag424SdmSettings({
  fileNo = 0x02,
  commMode = 0x00,
  accessHex = 'E0EE',
  sdmEnabled = true,
  uidMirror = true,
  ctrMirror = true,
  ttMirror = false,
  asciiEncoding = true,
  piccDataOffset = 32,
  uidOffset = null,
  ctrOffset = null,
  ttStatusOffset = null,
  sdmMacInputOffset = 64,
  sdmMacOffset = 64,
  sdmMetaReadKeyNo = 0x00,
  sdmFileReadKeyNo = 0x00,
  sdmTtStatusKeyNo = 0x0F,
  sdmCtrRetKeyNo = 0x0F,
} = {}) {
  const access = parseHex(accessHex);
  if (access.length !== 2) throw new Error('NTAG 424 Access Rights must be 2 bytes (4 hex chars, e.g. 00E0 or E0EE)');
  if ((access[0] & 0x0F) === 0x0F) {
    throw new Error('Refusing Change Access Right = 0xF (Never) - this permanently freezes NTAG 424 File 02 settings');
  }

  const cmdHeader = new Uint8Array([fileNo & 0xFF]);
  if (!sdmEnabled) {
    const fileOption = commMode & 0x03;
    const cmdData = concatBytes(new Uint8Array([fileOption]), access);
    const payload = concatBytes(cmdHeader, cmdData);
    return {
      fileNo,
      sdmEnabled: false,
      fileOptionHex: `0x${fileOption.toString(16).toUpperCase().padStart(2, '0')}`,
      sdmOptionsHex: '0x00',
      cmdHeader,
      cmdData,
      cmdDataHex: fmtHex(cmdData),
      payload,
      payloadHex: fmtHex(payload),
    };
  }

  if (piccDataOffset < 0 || sdmMacInputOffset < 0 || sdmMacOffset < 0 || piccDataOffset > 256 || sdmMacInputOffset > 256 || sdmMacOffset > 256) {
    throw new Error('NTAG 424 SDM offsets must be within 0..256 bytes of File 02');
  }
  if (sdmFileReadKeyNo !== 0x0F && sdmMacOffset < sdmMacInputOffset) {
    throw new Error('SDMMACOffset must be >= SDMMACInputOffset');
  }

  const fileOption = (commMode & 0x03) | 0x40;
  const effTtKeyNo = ttMirror ? ((sdmTtStatusKeyNo === 0x0F ? 0x0E : sdmTtStatusKeyNo) & 0x0F) : 0x0F;
  const sdmOptions = (uidMirror ? 0x80 : 0x00) | (ctrMirror ? 0x40 : 0x00) | (ttMirror ? 0x08 : 0x00) | (asciiEncoding ? 0x01 : 0x00);
  const sdmAccess = new Uint8Array([
    (effTtKeyNo << 4) | (sdmCtrRetKeyNo & 0x0F),
    ((sdmMetaReadKeyNo & 0x0F) << 4) | (sdmFileReadKeyNo & 0x0F),
  ]);
  const le3 = (v) => new Uint8Array([v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF]);

  const dataParts = [new Uint8Array([fileOption]), access, new Uint8Array([sdmOptions]), sdmAccess];
  if (sdmMetaReadKeyNo === 0x0E) {
    const uOff = uidOffset ?? piccDataOffset;
    const cOff = ctrOffset ?? (uOff + 14);
    if (uidMirror && (uOff < 0 || uOff + 14 > 256)) throw new Error('UIDOffset out of File 02 bounds');
    if (ctrMirror && (cOff < 0 || cOff + 6 > 256)) throw new Error('SDMReadCtrOffset out of File 02 bounds');
    if (uidMirror && ctrMirror && !(cOff >= uOff + 14 || uOff >= cOff + 6)) {
      throw new Error('Plain UID (14B) and SDMReadCtr (6B) mirror regions overlap');
    }
    if (uidMirror) dataParts.push(le3(uOff));
    if (ctrMirror) dataParts.push(le3(cOff));
  } else if (sdmMetaReadKeyNo <= 0x04 && (uidMirror || ctrMirror)) {
    if (piccDataOffset + 32 > 256) throw new Error('PICCDataOffset + 32 exceeds 256B File 02 limit');
    dataParts.push(le3(piccDataOffset));
  }
  if (ttMirror && effTtKeyNo !== 0x0F) {
    if (ttStatusOffset === null || ttStatusOffset < 0 || ttStatusOffset + 2 > 256) {
      throw new Error('TTStatusOffset (2B) out of File 02 bounds');
    }
    dataParts.push(le3(ttStatusOffset));
  }
  if (sdmFileReadKeyNo !== 0x0F) {
    if (sdmMacOffset + 16 > 256) throw new Error('SDMMACOffset + 16 exceeds 256B File 02 limit');
    dataParts.push(le3(sdmMacInputOffset), le3(sdmMacOffset));
  }

  const cmdData = concatBytes(...dataParts);
  const payload = concatBytes(cmdHeader, cmdData);
  return {
    fileNo,
    sdmEnabled: true,
    fileOptionHex: `0x${fileOption.toString(16).toUpperCase().padStart(2, '0')}`,
    sdmOptionsHex: `0x${sdmOptions.toString(16).toUpperCase().padStart(2, '0')}`,
    cmdHeader,
    cmdData,
    cmdDataHex: fmtHex(cmdData),
    payload,
    payloadHex: fmtHex(payload),
  };
}

/**
 * Send NTAG 424 DNA ChangeFileSettings (0x5F).
 * Uses real EV2 CommMode.Full (encrypted + CMACt) when an EV2 session or authKeyHex is supplied;
 * falls back to plain 0x5F only when neither is supplied (e.g. Change access = 0xE Free).
 */
export async function configureNtag424Sdm(drv, tg, opts = {}) {
  const built = buildNtag424SdmSettings(opts);
  let session = opts.session || null;
  if (!session && opts.authKeyHex) {
    session = await ntag424AuthEv2First(drv, tg, {
      keyNo: opts.authKeyNo ?? 0,
      keyHex: opts.authKeyHex,
      selectApp: opts.selectApp !== false,
    });
  }

  if (session && session.sesAuthEncKey) {
    const framed = buildEv2FullCommand({
      cmd: 0x5F,
      cmdHeader: built.cmdHeader,
      cmdData: built.cmdData,
      session,
    });
    const r = await desfireExchange(drv, tg, 0x5F, framed.apduPayload, false);
    if (!r.ok) {
      throw new Error(`NTAG 424 DNA EV2 ChangeFileSettings (0x5F) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
    }
    verifyAndUnwrapEv2Response({ sw: 0x00, data: r.data, session, expectEncrypted: false });
    drv.log.add(`Configured NTAG 424 DNA SDM via EV2 CommMode.Full on File 0x0${built.fileNo} (${built.cmdDataHex})`, { level: 'warn', category: 'tag' });
    return { ok: true, ev2Full: true, apduPayloadHex: fmtHex(framed.apduPayload), ...built };
  }

  const r = await desfireExchange(drv, tg, 0x5F, built.payload);
  if (!r.ok) throw new Error(`NTAG 424 ChangeFileSettings (0x5F) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  drv.log.add(`Configured NTAG 424 DNA SDM on File 0x0${built.fileNo} (${built.payloadHex})`, { level: 'warn', category: 'tag' });
  return { ok: true, ev2Full: false, ...built };
}

/**
 * Zero-Math SUN URL Template & Auto-Offset Builder.
 * Supports:
 *  - Encrypted PICCData mode (sdmMetaReadKeyNo 0..4): {PICC} (32 hex) and optional {CMAC} (16 hex)
 *  - Plain UID + Counter mode (sdmMetaReadKeyNo 0x0E): {UID} (14 hex), {CTR} (6 hex), and optional {CMAC} (16 hex)
 * Accurately accounts for 2-byte Type 4 NLEN + NDEF Short Record URI header + 1-byte URI prefix compression (0x01..0x23).
 */
export function buildNtag424SunTemplate({
  urlTemplate = 'https://example.com/tap?p={PICC}&c={CMAC}',
  accessHex = '00E0',
  sdmMetaReadKeyNo = 0x00,
  sdmFileReadKeyNo = 0x00,
  sdmCtrRetKeyNo = 0x0F,
  macInputScope = 'dynamic_span', // 'dynamic_span' | 'empty_sv2' | 'uri_body'
} = {}) {
  const tpl = String(urlTemplate || '').trim();
  if (!tpl || !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(tpl)) {
    throw new Error('SUN URL Template must start with a URI scheme (e.g. https://example.com/tap?p={PICC}&c={CMAC})');
  }

  const hasPicc = tpl.includes('{PICC}');
  const hasUid = tpl.includes('{UID}');
  const hasCtr = tpl.includes('{CTR}');
  const hasTt = tpl.includes('{TT}');
  const hasCmac = tpl.includes('{CMAC}');

  const isPlainMeta = sdmMetaReadKeyNo === 0x0E || (!hasPicc && (hasUid || hasCtr));
  const effMetaKeyNo = isPlainMeta ? 0x0E : (sdmMetaReadKeyNo & 0x0F);
  const effFileReadKeyNo = hasCmac ? (sdmFileReadKeyNo & 0x0F) : 0x0F;

  if (!isPlainMeta && !hasPicc) {
    throw new Error('Encrypted SUN mode requires {PICC} (32-hex placeholder) in the URL template (or switch MetaRead to Plain UID+Ctr)');
  }
  if (isPlainMeta && !hasUid && !hasCtr) {
    throw new Error('Plain SUN mode requires {UID} and/or {CTR} in the URL template');
  }
  if (isPlainMeta && hasPicc) {
    throw new Error('Use either {PICC} (encrypted 32-hex) OR {UID}/{CTR} (plain ASCII), not both in the same URL');
  }
  if (effFileReadKeyNo !== 0x0F && !hasCmac) {
    throw new Error('Include {CMAC} (16-hex placeholder) in the URL template or set SDM FileRead MAC to Disabled (0xF)');
  }

  // Unique non-colliding ASCII sentinels of exact target lengths to locate byte offsets after NDEF URI prefix compression
  const SENTINEL_PICC = 'P'.repeat(32);
  const SENTINEL_UID = 'U'.repeat(14);
  const SENTINEL_CTR = 'T'.repeat(6);
  const SENTINEL_TT = 'S'.repeat(2);
  const SENTINEL_CMAC = 'M'.repeat(16);

  const countToken = (s, tok) => s.split(tok).length - 1;
  for (const tok of ['{PICC}', '{UID}', '{CTR}', '{TT}', '{CMAC}']) {
    if (countToken(tpl, tok) > 1) throw new Error(`Placeholder ${tok} may only appear once in the URL template`);
  }

  const sentinelUrl = tpl
    .replace('{PICC}', SENTINEL_PICC)
    .replace('{UID}', SENTINEL_UID)
    .replace('{CTR}', SENTINEL_CTR)
    .replace('{TT}', SENTINEL_TT)
    .replace('{CMAC}', SENTINEL_CMAC);

  const zeroUrl = tpl
    .replace('{PICC}', '0'.repeat(32))
    .replace('{UID}', '0'.repeat(14))
    .replace('{CTR}', '0'.repeat(6))
    .replace('{TT}', '0'.repeat(2))
    .replace('{CMAC}', '0'.repeat(16));

  const sentinelNdef = encodeRecords([{ kind: 'uri', prefix: '', uri: sentinelUrl }]);
  const zeroNdef = encodeRecords([{ kind: 'uri', prefix: '', uri: zeroUrl }]);
  if (sentinelNdef.length !== zeroNdef.length) {
    throw new Error('URI prefix compression boundary overlapped a SUN placeholder - place placeholders in the URL path or query string');
  }

  const nlen = zeroNdef.length;
  const nlenHdr = new Uint8Array([(nlen >>> 8) & 0xFF, nlen & 0xFF]);
  const sentinelFile = concatBytes(nlenHdr, sentinelNdef);
  const ndefFileBytes = concatBytes(nlenHdr, zeroNdef);

  if (ndefFileBytes.length > 256) {
    throw new Error(`SUN NDEF File 02 (${ndefFileBytes.length}B) exceeds NTAG 424 DNA 256-byte NDEF file capacity`);
  }

  const sentinelAscii = Array.from(sentinelFile, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '\x00')).join('');
  const findOff = (marker, name) => {
    const idx = sentinelAscii.indexOf(marker);
    if (idx < 0) throw new Error(`Could not locate ${name} placeholder inside encoded NDEF URI payload`);
    return idx;
  };

  const piccDataOffset = hasPicc ? findOff(SENTINEL_PICC, '{PICC}') : 0;
  const uidOffset = hasUid ? findOff(SENTINEL_UID, '{UID}') : null;
  const ctrOffset = hasCtr ? findOff(SENTINEL_CTR, '{CTR}') : null;
  const ttStatusOffset = hasTt ? findOff(SENTINEL_TT, '{TT}') : null;
  const sdmMacOffset = hasCmac ? findOff(SENTINEL_CMAC, '{CMAC}') : 0;

  // Header + 1-byte URI identifier code sits immediately before the compressed URI remainder:
  // 2B NLEN + 4B Short-Record NDEF URI header + 1B URI prefix code = offset 7
  const uriAsciiStartOffset = 7;

  const firstDynamicCandidates = [
    hasPicc ? piccDataOffset : null,
    hasUid ? uidOffset : null,
    hasCtr ? ctrOffset : null,
    hasTt ? ttStatusOffset : null,
  ].filter((v) => v !== null);
  const firstDynamicOffset = firstDynamicCandidates.length ? Math.min(...firstDynamicCandidates) : uriAsciiStartOffset;

  let sdmMacInputOffset = 0;
  if (hasCmac) {
    if (macInputScope === 'empty_sv2') {
      if (isPlainMeta) {
        throw new Error('Empty MAC Input (SV2-only) requires Encrypted {PICC}; use Dynamic Span or URI Body for Plain UID/Ctr');
      }
      sdmMacInputOffset = sdmMacOffset;
    } else if (macInputScope === 'uri_body') {
      sdmMacInputOffset = uriAsciiStartOffset;
    } else {
      sdmMacInputOffset = firstDynamicOffset;
    }
    if (sdmMacOffset < sdmMacInputOffset) {
      throw new Error('{CMAC} must appear after {PICC} / {UID} / {CTR} in the URL template');
    }
    if (hasPicc && sdmMacOffset < piccDataOffset + 32) {
      throw new Error('{CMAC} overlaps {PICC} - place {CMAC} after {PICC}');
    }
    if (hasUid && sdmMacOffset < uidOffset + 14) {
      throw new Error('{CMAC} overlaps {UID} - place {CMAC} after {UID}');
    }
    if (hasCtr && sdmMacOffset < ctrOffset + 6) {
      throw new Error('{CMAC} overlaps {CTR} - place {CMAC} after {CTR}');
    }
    if (hasTt && sdmMacOffset < ttStatusOffset + 2) {
      throw new Error('{CMAC} overlaps {TT} - place {CMAC} after {TT}');
    }
  }

  const sdmSettings = buildNtag424SdmSettings({
    fileNo: 0x02,
    commMode: 0x00,
    accessHex,
    sdmEnabled: true,
    uidMirror: isPlainMeta ? hasUid : true,
    ctrMirror: isPlainMeta ? hasCtr : true,
    ttMirror: hasTt,
    asciiEncoding: true,
    piccDataOffset,
    uidOffset,
    ctrOffset,
    ttStatusOffset,
    sdmMacInputOffset,
    sdmMacOffset,
    sdmMetaReadKeyNo: effMetaKeyNo,
    sdmFileReadKeyNo: effFileReadKeyNo,
    sdmTtStatusKeyNo: hasTt ? 0x0E : 0x0F,
    sdmCtrRetKeyNo,
  });

  return {
    urlTemplate: tpl,
    placeholderUrl: zeroUrl,
    isPlainMeta,
    hasPicc,
    hasUid,
    hasCtr,
    hasTt,
    hasCmac,
    macInputScope,
    ndefBytes: zeroNdef,
    ndefHex: fmtHex(zeroNdef),
    ndefFileBytes,
    ndefFileHex: fmtHex(ndefFileBytes),
    fileSize: ndefFileBytes.length,
    uriAsciiStartOffset,
    piccDataOffset: hasPicc ? piccDataOffset : null,
    uidOffset,
    ctrOffset,
    ttStatusOffset,
    sdmMacInputOffset: hasCmac ? sdmMacInputOffset : null,
    sdmMacOffset: hasCmac ? sdmMacOffset : null,
    sdmMetaReadKeyNo: effMetaKeyNo,
    sdmFileReadKeyNo: effFileReadKeyNo,
    sdmCtrRetKeyNo,
    accessHex,
    sdmSettings,
  };
}

/**
 * Compute NTAG 424 DNA 8-byte truncated SUN AES-CMAC (16 uppercase hex chars) from UID (7B), Counter (uint24), MAC Key, and ASCII MAC input.
 */
export function computeNtag424SunMac({ uidBytes, counter = 1, sdmMacKeyBytes, macInputAscii = '', hasUid = true, hasCtr = true }) {
  if (sdmMacKeyBytes.length !== 16) throw new Error('SDM FileRead MAC Key must be 16 bytes');
  const ctrLe = hasCtr
    ? new Uint8Array([counter & 0xFF, (counter >>> 8) & 0xFF, (counter >>> 16) & 0xFF])
    : new Uint8Array(0);
  const uidPart = hasUid ? uidBytes.slice(0, 7) : new Uint8Array(0);
  const sv2Raw = concatBytes(new Uint8Array([0x3C, 0xC3, 0x00, 0x01, 0x00, 0x80]), uidPart, ctrLe);
  const sv2 = new Uint8Array(16);
  sv2.set(sv2Raw.slice(0, 16));
  const sesMacKey = aes128Cmac(sdmMacKeyBytes, sv2);
  const fullMac = aes128Cmac(sesMacKey, _dfTextEnc.encode(macInputAscii || ''));
  return fmtHexCompact(truncateEv2Mac(fullMac));
}

/**
 * Apply live NTAG 424 DNA SDM mirroring directly onto a File 02 byte image (used by Test URL Generator, Tap Simulator & MockNTAG424DNA).
 */
export function mirrorSdmIntoFileBytes({
  baseFileBytes,
  sdm,
  uidHex = '04112233445566',
  counter = 1,
  ttStatusAscii = 'CC',
  sdmEncKeyHex = NTAG424_ZERO_KEY_HEX,
  sdmMacKeyHex = NTAG424_ZERO_KEY_HEX,
  randomPadHex = '',
}) {
  const out = new Uint8Array(baseFileBytes);
  if (!sdm) return { fileBytes: out, ndefBytes: out.slice(2), piccDataHex: '', cmacHex: '', macInputAscii: '' };

  const uid = parseHex(uidHex);
  if (uid.length !== 7) throw new Error('NTAG 424 DNA UID must be 7 bytes (14 hex chars, e.g. 04112233445566)');
  const ctr = Math.max(0, Number(counter) || 0) & 0xFFFFFF;
  const ctrLe = new Uint8Array([ctr & 0xFF, (ctr >>> 8) & 0xFF, (ctr >>> 16) & 0xFF]);

  let piccDataHex = '';
  if (sdm.sdmMetaReadKeyNo === 0x0E) {
    if (sdm.uidMirror && sdm.uidOffset !== null && sdm.uidOffset + 14 <= out.length) {
      out.set(_dfTextEnc.encode(fmtHexCompact(uid)), sdm.uidOffset);
    }
    if (sdm.ctrMirror && sdm.ctrOffset !== null && sdm.ctrOffset + 6 <= out.length) {
      // NXP TechSupport / AN12196: ASCII counter on contactless interface is MSB-first, while SV2 is LSB-first!
      const ctrAsciiMsb = ctr.toString(16).toUpperCase().padStart(6, '0');
      out.set(_dfTextEnc.encode(ctrAsciiMsb), sdm.ctrOffset);
    }
  } else if (sdm.sdmMetaReadKeyNo <= 0x04 && sdm.piccDataOffset !== null && sdm.piccDataOffset + 32 <= out.length) {
    const encKey = parseHex(sdmEncKeyHex);
    if (encKey.length !== 16) throw new Error('SDM MetaRead Encryption Key must be 16 bytes (32 hex chars)');
    const tagByte = (sdm.uidMirror ? (0x80 | 0x07) : 0x00) | (sdm.ctrMirror ? 0x40 : 0x00);
    const bodyParts = [new Uint8Array([tagByte])];
    if (sdm.uidMirror) bodyParts.push(uid);
    if (sdm.ctrMirror) bodyParts.push(ctrLe);
    const prefix = concatBytes(...bodyParts);
    const padLen = 16 - prefix.length;
    const pad = randomPadHex ? parseHex(randomPadHex).slice(0, padLen) : new Uint8Array(padLen);
    const plain16 = new Uint8Array(16);
    plain16.set(prefix, 0);
    plain16.set(pad, prefix.length);
    const enc16 = aes128CbcEncrypt(plain16, encKey, new Uint8Array(16));
    piccDataHex = fmtHexCompact(enc16);
    out.set(_dfTextEnc.encode(piccDataHex), sdm.piccDataOffset);
  }

  const ttClean = String(ttStatusAscii || 'CC').toUpperCase().padEnd(2, 'C').slice(0, 2);
  if (sdm.ttMirror && sdm.ttStatusOffset !== null && sdm.ttStatusOffset !== undefined && sdm.ttStatusOffset + 2 <= out.length) {
    out.set(_dfTextEnc.encode(ttClean), sdm.ttStatusOffset);
  }

  let cmacHex = '';
  let macInputAscii = '';
  if (sdm.sdmFileReadKeyNo !== 0x0F && sdm.sdmMacOffset !== null && sdm.sdmMacOffset + 16 <= out.length) {
    const macKey = parseHex(sdmMacKeyHex);
    if (macKey.length !== 16) throw new Error('SDM FileRead MAC Key must be 16 bytes (32 hex chars)');
    const inStart = sdm.sdmMacInputOffset ?? sdm.sdmMacOffset;
    macInputAscii = _dfTextDec.decode(out.slice(inStart, sdm.sdmMacOffset));
    cmacHex = computeNtag424SunMac({
      uidBytes: uid,
      counter: ctr,
      sdmMacKeyBytes: macKey,
      macInputAscii,
      hasUid: sdm.uidMirror,
      hasCtr: sdm.ctrMirror,
    });
    out.set(_dfTextEnc.encode(cmacHex), sdm.sdmMacOffset);
  }

  const nlen = out.length >= 2 ? ((out[0] << 8) | out[1]) : 0;
  const ndefBytes = out.slice(2, 2 + nlen);
  return { fileBytes: out, ndefBytes, piccDataHex, ttStatusAscii: ttClean, cmacHex, macInputAscii };
}

/**
 * Generate a complete spec-compliant NTAG 424 DNA SUN URL + NDEF payload for any UID, tap counter, and template.
 */
export function generateNtag424SunTap({
  urlTemplate = 'https://example.com/tap?p={PICC}&c={CMAC}',
  uidHex = '04112233445566',
  counter = 1,
  ttStatusAscii = 'CC',
  sdmEncKeyHex = NTAG424_ZERO_KEY_HEX,
  sdmMacKeyHex = NTAG424_ZERO_KEY_HEX,
  sdmMetaReadKeyNo = 0x00,
  sdmFileReadKeyNo = 0x00,
  accessHex = '00E0',
  macInputScope = 'dynamic_span',
  randomPadHex = '',
} = {}) {
  const built = buildNtag424SunTemplate({
    urlTemplate,
    accessHex,
    sdmMetaReadKeyNo,
    sdmFileReadKeyNo,
    macInputScope,
  });
  const parsedFs = parseNtag424FileSettings(
    concatBytes(new Uint8Array([0x00]), built.sdmSettings.cmdData.slice(0, 3), new Uint8Array([built.fileSize & 0xFF, 0, 0]), built.sdmSettings.cmdData.slice(3)),
    2,
  );
  const mirrored = mirrorSdmIntoFileBytes({
    baseFileBytes: built.ndefFileBytes,
    sdm: parsedFs.sdm,
    uidHex,
    counter,
    ttStatusAscii,
    sdmEncKeyHex,
    sdmMacKeyHex,
    randomPadHex,
  });
  const uidClean = fmtHexCompact(parseHex(uidHex));
  const ctrClean = (Math.max(0, Number(counter) || 0) & 0xFFFFFF).toString(16).toUpperCase().padStart(6, '0');
  const url = built.urlTemplate
    .replace('{PICC}', mirrored.piccDataHex)
    .replace('{UID}', uidClean)
    .replace('{CTR}', ctrClean)
    .replace('{TT}', mirrored.ttStatusAscii)
    .replace('{CMAC}', mirrored.cmacHex);

  return {
    url,
    counter: Math.max(0, Number(counter) || 0) & 0xFFFFFF,
    uid: fmtHex(parseHex(uidHex)),
    uidCompact: uidClean,
    piccDataHex: mirrored.piccDataHex,
    ttStatusAscii: mirrored.ttStatusAscii,
    cmacHex: mirrored.cmacHex,
    macInputAscii: mirrored.macInputAscii,
    ndefBytes: mirrored.ndefBytes,
    ndefHex: fmtHex(mirrored.ndefBytes),
    fileBytes: mirrored.fileBytes,
    templateInfo: built,
  };
}

/**
 * Decrypt & verify an NTAG 424 DNA SUN (Secure Unique NFC) message using user-supplied SDM keys.
 */
export function verifyNtag424Sun({
  piccDataHex = '',
  uidHex = '',
  counter = null,
  cmacHex = '',
  sdmEncKeyHex = NTAG424_ZERO_KEY_HEX,
  sdmMacKeyHex = '',
  macInputAscii = '',
} = {}) {
  let tag = 0xC7;
  let hasUid = true;
  let hasCtr = true;
  let uid = new Uint8Array(0);
  let ctrVal = null;
  let decHex = '';

  if (piccDataHex && String(piccDataHex).replace(/[^0-9a-fA-F]/g, '').length === 32) {
    const piccEnc = parseHex(piccDataHex);
    const encKey = parseHex(sdmEncKeyHex);
    if (piccEnc.length !== 16) throw new Error('NTAG 424 PICCData must be 16 bytes (32 hex chars)');
    if (encKey.length !== 16) throw new Error('SDM MetaRead Encryption Key must be 16 bytes (32 hex chars)');

    const dec = aes128CbcDecrypt(piccEnc, encKey, new Uint8Array(16));
    decHex = fmtHex(dec);
    tag = dec[0];
    hasUid = (tag & 0x80) !== 0;
    hasCtr = (tag & 0x40) !== 0;
    const uidLen = tag & 0x0F;
    if (hasUid && uidLen !== 0x07 && uidLen !== 0x00) {
      throw new Error(`Invalid PICCDataTag 0x${tag.toString(16).toUpperCase().padStart(2, '0')} (wrong SDM Encryption Key?)`);
    }
    let pos = 1;
    uid = hasUid ? dec.slice(pos, pos + 7) : new Uint8Array(0);
    if (hasUid) pos += 7;
    const ctrBytes = hasCtr ? dec.slice(pos, pos + 3) : new Uint8Array(0);
    ctrVal = hasCtr ? (ctrBytes[0] | (ctrBytes[1] << 8) | (ctrBytes[2] << 16)) : null;
  } else if (uidHex || counter !== null) {
    uid = uidHex ? parseHex(uidHex) : new Uint8Array(0);
    hasUid = uid.length === 7;
    hasCtr = counter !== null && counter !== undefined && counter !== '';
    ctrVal = hasCtr ? (Number(counter) & 0xFFFFFF) : null;
    tag = (hasUid ? 0x87 : 0x00) | (hasCtr ? 0x40 : 0x00);
    decHex = 'Plain ASCII Mirror';
  } else {
    throw new Error('Provide a 32-hex encrypted PICCData (or plain 14-hex UID + Counter)');
  }

  let cmacVerified = null;
  let expectedCmacHex = '';
  if (cmacHex && sdmMacKeyHex) {
    const macKey = parseHex(sdmMacKeyHex);
    if (macKey.length !== 16) throw new Error('SDM FileRead MAC Key must be 16 bytes (32 hex chars)');
    expectedCmacHex = computeNtag424SunMac({
      uidBytes: uid,
      counter: ctrVal ?? 0,
      sdmMacKeyBytes: macKey,
      macInputAscii,
      hasUid,
      hasCtr,
    });
    cmacVerified = expectedCmacHex === cmacHex.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  }

  return {
    piccDataTag: `0x${tag.toString(16).toUpperCase().padStart(2, '0')}`,
    uid: fmtHex(uid),
    uidCompact: fmtHexCompact(uid),
    counter: ctrVal,
    decryptedHex: decHex,
    macInputAscii,
    cmacVerified,
    expectedCmacHex,
  };
}

/**
 * Extract SUN parameters (encrypted PICCData OR plain UID/Ctr, CMAC, and candidate MAC input spans) directly from any tapped URL.
 */
export function extractSunFromUrl(urlStr) {
  const raw = String(urlStr || '').trim();
  if (!raw) throw new Error('SUN URL cannot be empty');

  let piccDataHex = '';
  let uidHex = '';
  let ctrAsciiHex = '';
  let ttStatusAscii = '';
  let cmacHex = '';
  let firstDynPos = -1;
  let cmacValPos = -1;

  // 1. Check query parameters by well-known names or exact hex lengths
  const qIdx = raw.indexOf('?');
  if (qIdx >= 0) {
    const queryPart = raw.slice(qIdx + 1).split('#')[0];
    const pairs = queryPart.split('&');
    let searchCursor = qIdx + 1;
    for (const seg of pairs) {
      const eq = seg.indexOf('=');
      if (eq > 0) {
        const k = seg.slice(0, eq).toLowerCase();
        const v = seg.slice(eq + 1);
        const valPos = raw.indexOf(v, searchCursor);
        if (['picc_data', 'picc', 'p', 'e', 'enc'].includes(k) && /^[0-9a-fA-F]{32}$/.test(v)) {
          piccDataHex = v.toUpperCase();
          if (firstDynPos < 0 || valPos < firstDynPos) firstDynPos = valPos;
        } else if (['cmac', 'c', 'm', 'mac'].includes(k) && /^[0-9a-fA-F]{16}$/.test(v)) {
          cmacHex = v.toUpperCase();
          cmacValPos = valPos;
        } else if (['uid', 'u'].includes(k) && /^[0-9a-fA-F]{14}$/.test(v)) {
          uidHex = v.toUpperCase();
          if (firstDynPos < 0 || valPos < firstDynPos) firstDynPos = valPos;
        } else if (['ctr', 'counter', 'cnt', 'n'].includes(k) && /^[0-9a-fA-F]{6}$/.test(v)) {
          ctrAsciiHex = v.toUpperCase();
          if (firstDynPos < 0 || valPos < firstDynPos) firstDynPos = valPos;
        } else if (['tt', 'tamper', 'tt_status'].includes(k) && /^[cCoOiI]{2}$/.test(v)) {
          ttStatusAscii = v.toUpperCase();
          if (firstDynPos < 0 || valPos < firstDynPos) firstDynPos = valPos;
        }
      }
      searchCursor += seg.length + 1;
    }
  }

  // 2. Fallback regex scan for path-style URLs (e.g. https://example.com/tap/<32hex>/<16hex>)
  if (!piccDataHex && !uidHex) {
    const m32 = /(?:^|[/?=&\-])([0-9a-fA-F]{32})(?=$|[/?&#=\-])/.exec(raw);
    if (m32) {
      piccDataHex = m32[1].toUpperCase();
      firstDynPos = raw.indexOf(m32[1], m32.index);
    }
  }
  if (!cmacHex) {
    const searchAfter = firstDynPos >= 0 ? firstDynPos + (piccDataHex ? 32 : 6) : 0;
    const tail = raw.slice(searchAfter);
    const m16 = /(?:^|[/?=&\-])([0-9a-fA-F]{16})(?=$|[/?&#=\-])/.exec(tail);
    if (m16) {
      cmacHex = m16[1].toUpperCase();
      cmacValPos = searchAfter + tail.indexOf(m16[1], m16.index);
    }
  }

  if (!piccDataHex && !uidHex && !ctrAsciiHex) {
    throw new Error('No 32-hex PICCData (or 14-hex UID / 6-hex Counter) parameter found in URL');
  }

  // Candidate MAC input substrings matching all 3 standard SDMMACInputOffset scopes:
  // 1) dynamic_span: from start of first dynamic field up to start of CMAC value
  // 2) empty_sv2: "" (when SDMMACInputOffset == SDMMACOffset)
  // 3) uri_body: from first char after URI prefix (https://www., http://www., https://, http://) up to start of CMAC value
  const candidates = [];
  if (cmacValPos >= 0) {
    if (firstDynPos >= 0 && cmacValPos >= firstDynPos) {
      candidates.push({ scope: 'dynamic_span', macInputAscii: raw.slice(firstDynPos, cmacValPos) });
    }
    candidates.push({ scope: 'empty_sv2', macInputAscii: '' });
    const pfxMatch = /^(https?:\/\/www\.|https?:\/\/)/i.exec(raw);
    const bodyStart = pfxMatch ? pfxMatch[0].length : (raw.indexOf(':') + 1);
    if (cmacValPos >= bodyStart) {
      candidates.push({ scope: 'uri_body', macInputAscii: raw.slice(bodyStart, cmacValPos) });
    }
  }

  return {
    url: raw,
    piccDataHex,
    uidHex,
    counter: ctrAsciiHex ? parseInt(ctrAsciiHex, 16) : null,
    ttStatusAscii,
    ttDecoded: ttStatusAscii.length === 2
      ? decodeNtag424TtStatus(new Uint8Array([ttStatusAscii.charCodeAt(0), ttStatusAscii.charCodeAt(1)]))
      : null,
    cmacHex,
    macCandidates: candidates,
  };
}

/**
 * Verify a full tapped SUN URL, auto-matching MAC input scope ('dynamic_span' | 'empty_sv2' | 'uri_body')
 * and checking monotonic counter state against an optional replayState map ({ [uidCompact]: lastCounter }).
 */
export function verifyNtag424SunUrl(urlStr, {
  sdmEncKeyHex = NTAG424_ZERO_KEY_HEX,
  sdmMacKeyHex = NTAG424_ZERO_KEY_HEX,
  macInputScope = 'auto',
  replayState = null,
  updateReplayState = true,
} = {}) {
  const extracted = extractSunFromUrl(urlStr);
  let chosen = null;

  if (extracted.cmacHex && sdmMacKeyHex) {
    const ordered = macInputScope === 'auto'
      ? extracted.macCandidates
      : extracted.macCandidates.filter((c) => c.scope === macInputScope);
    const pool = ordered.length ? ordered : [{ scope: 'empty_sv2', macInputAscii: '' }];
    for (const cand of pool) {
      const res = verifyNtag424Sun({
        piccDataHex: extracted.piccDataHex,
        uidHex: extracted.uidHex,
        counter: extracted.counter,
        cmacHex: extracted.cmacHex,
        sdmEncKeyHex,
        sdmMacKeyHex,
        macInputAscii: cand.macInputAscii,
      });
      if (!chosen) chosen = { ...res, matchedScope: cand.scope };
      if (res.cmacVerified === true) {
        chosen = { ...res, matchedScope: cand.scope };
        break;
      }
    }
  } else {
    chosen = {
      ...verifyNtag424Sun({
        piccDataHex: extracted.piccDataHex,
        uidHex: extracted.uidHex,
        counter: extracted.counter,
        cmacHex: '',
        sdmEncKeyHex,
        sdmMacKeyHex: '',
      }),
      matchedScope: 'none',
    };
  }

  let replayStatus = 'untracked';
  let previousCounter = null;
  if (replayState && typeof replayState === 'object' && chosen.uidCompact && chosen.counter !== null) {
    const prev = Object.prototype.hasOwnProperty.call(replayState, chosen.uidCompact)
      ? replayState[chosen.uidCompact]
      : null;
    previousCounter = prev;
    if (chosen.cmacVerified === false) {
      replayStatus = 'invalid_mac';
    } else if (prev !== null && chosen.counter <= prev) {
      replayStatus = 'replay_blocked';
    } else {
      replayStatus = 'fresh_tap';
      if (updateReplayState && chosen.cmacVerified !== false) {
        replayState[chosen.uidCompact] = chosen.counter;
      }
    }
  }

  return {
    ...chosen,
    url: extracted.url,
    cmacHex: extracted.cmacHex,
    ttStatus: extracted.ttStatusAscii,
    ttStatusAscii: extracted.ttStatusAscii,
    ttDecoded: extracted.ttDecoded,
    previousCounter,
    replayStatus,
  };
}

/**
 * End-to-End One-Step Hardware Provisioner for NTAG 424 DNA SUN / Anti-Cloning URLs:
 * 1) Selects NDEF DF (D2760000850101) & reads current File 02 GetFileSettings (0xF5)
 * 2) Writes placeholder NDEF File 02 via plain or EV2-authenticated WriteData (0x8D)
 * 3) Runs fresh AuthenticateEV2First (0x71) on Change Key & sends CommMode.Full ChangeFileSettings (0x5F)
 * 4) Reads back File 02 GetFileSettings (0xF5) to verify SDM offsets are armed
 */
export async function provisionNtag424Sun(drv, tg, {
  urlTemplate = 'https://example.com/tap?p={PICC}&c={CMAC}',
  authKeyNo = 0,
  authKeyHex = NTAG424_ZERO_KEY_HEX,
  accessHex = '00E0',
  sdmMetaReadKeyNo = 0x00,
  sdmFileReadKeyNo = 0x00,
  sdmCtrRetKeyNo = 0x0F,
  macInputScope = 'dynamic_span',
} = {}) {
  const built = buildNtag424SunTemplate({
    urlTemplate,
    accessHex,
    sdmMetaReadKeyNo,
    sdmFileReadKeyNo,
    sdmCtrRetKeyNo,
    macInputScope,
  });

  await ntag424SelectNdefApp(drv, tg);
  const currentFs = await ntag424GetFileSettings(drv, tg, 0x02, { selectApp: false });
  const curWriteKey = currentFs.accessDecoded.writeKeyNo;
  const curRwKey = currentFs.accessDecoded.readWriteKeyNo;
  const freeWrite = curWriteKey === 0x0E || curRwKey === 0x0E;

  if (freeWrite && currentFs.commModeCode === 0x00) {
    await ntag424WriteData(drv, tg, { fileNo: 0x02, offset: 0, data: built.ndefFileBytes, commMode: 0x00, session: null });
  } else {
    const writeKeyNo = curWriteKey <= 0x04 ? curWriteKey : (curRwKey <= 0x04 ? curRwKey : authKeyNo);
    const writeSession = await ntag424AuthEv2First(drv, tg, { keyNo: writeKeyNo, keyHex: authKeyHex, selectApp: true });
    await ntag424WriteData(drv, tg, {
      fileNo: 0x02,
      offset: 0,
      data: built.ndefFileBytes,
      commMode: currentFs.commModeCode,
      session: writeSession,
    });
  }

  // Fresh EV2 session for ChangeFileSettings (0x5F) guarantees CmdCtr === 0
  const changeKeyNo = currentFs.accessDecoded.changeKeyNo <= 0x04 ? currentFs.accessDecoded.changeKeyNo : authKeyNo;
  const changeSession = await ntag424AuthEv2First(drv, tg, { keyNo: changeKeyNo, keyHex: authKeyHex, selectApp: true });
  const sdmRes = await configureNtag424Sdm(drv, tg, {
    fileNo: 0x02,
    commMode: 0x00,
    accessHex: built.accessHex,
    sdmEnabled: true,
    uidMirror: built.isPlainMeta ? built.hasUid : true,
    ctrMirror: built.isPlainMeta ? built.hasCtr : true,
    ttMirror: built.hasTt,
    asciiEncoding: true,
    piccDataOffset: built.piccDataOffset ?? 0,
    uidOffset: built.uidOffset,
    ctrOffset: built.ctrOffset,
    ttStatusOffset: built.ttStatusOffset,
    sdmMacInputOffset: built.sdmMacInputOffset ?? 0,
    sdmMacOffset: built.sdmMacOffset ?? 0,
    sdmMetaReadKeyNo: built.sdmMetaReadKeyNo,
    sdmFileReadKeyNo: built.sdmFileReadKeyNo,
    sdmTtStatusKeyNo: built.hasTt ? 0x0E : 0x0F,
    sdmCtrRetKeyNo: built.sdmCtrRetKeyNo,
    session: changeSession,
  });

  const verifiedFs = await ntag424GetFileSettings(drv, tg, 0x02, { selectApp: false });
  return {
    ok: true,
    template: built,
    sdmResult: sdmRes,
    verifiedFileSettings: verifiedFs,
  };
}

/**
 * Disable SDM / SUN dynamic mirroring on NTAG 424 DNA File 02 via EV2 CommMode.Full ChangeFileSettings (0x5F).
 */
export async function disableNtag424Sdm(drv, tg, {
  authKeyNo = 0,
  authKeyHex = NTAG424_ZERO_KEY_HEX,
  accessHex = 'E0EE',
} = {}) {
  const session = await ntag424AuthEv2First(drv, tg, { keyNo: authKeyNo, keyHex: authKeyHex, selectApp: true });
  const res = await configureNtag424Sdm(drv, tg, {
    fileNo: 0x02,
    commMode: 0x00,
    accessHex,
    sdmEnabled: false,
    session,
  });
  const verifiedFs = await ntag424GetFileSettings(drv, tg, 0x02, { selectApp: false });
  return { ok: true, sdmResult: res, verifiedFileSettings: verifiedFs };
}

/**
 * NTAG 424 DNA SetConfiguration (0x5C, CommMode.Full):
 *   option 0x00 = PICC Configuration (bit 1 = Random ID [RID], bit 2 = Strong Mod)
 *   option 0x05 = Failed Authentication Counter (SDM/Auth limit)
 *   option 0x07 = TagTamper Configuration (0x01 = enable TT permanent monitoring)
 */
export async function ntag424SetConfiguration(drv, tg, {
  session = null,
  option = 0x00,
  configBytes = new Uint8Array([0x02]),
  keyNo = 0,
  keyHex = NTAG424_ZERO_KEY_HEX,
} = {}) {
  const activeSession = session || await ntag424AuthEv2First(drv, tg, { keyNo, keyHex, selectApp: true });
  const cfg = configBytes instanceof Uint8Array ? configBytes : parseHex(configBytes);
  const framed = buildEv2FullCommand({
    cmd: 0x5C,
    cmdHeader: new Uint8Array([option & 0xFF]),
    cmdData: cfg,
    session: activeSession,
  });
  const res = await desfireExchange(drv, tg, 0x5C, framed.apduPayload, false);
  verifyAndUnwrapEv2Response({ sw: res.sw, data: res.data, session: activeSession, expectEncrypted: false });
  return { ok: true, option: option & 0xFF, configHex: fmtHex(cfg) };
}

/**
 * Derive NTAG 424 DNA KSesSDMFileReadENC (NXP AN12196 §4.3.3):
 *   SV1 = C3 3C 00 01 00 80 || UID(7) || SDMReadCtr_LE(3)
 *   KSesSDMFileReadENC = AES-CMAC(SDMFileReadKey, SV1)
 */
export function deriveNtag424SdmFileReadEncKey({ uidBytes, counter = 1, sdmFileReadKeyBytes }) {
  const uid = uidBytes instanceof Uint8Array ? uidBytes : parseHex(uidBytes);
  const key = sdmFileReadKeyBytes instanceof Uint8Array ? sdmFileReadKeyBytes : parseHex(sdmFileReadKeyBytes);
  if (uid.length !== 7) throw new Error('NTAG 424 DNA UID must be 7 bytes');
  if (key.length !== 16) throw new Error('SDMFileReadKey must be 16 bytes');
  const ctrLe = new Uint8Array([counter & 0xFF, (counter >> 8) & 0xFF, (counter >> 16) & 0xFF]);
  const sv1 = concatBytes(new Uint8Array([0xC3, 0x3C, 0x00, 0x01, 0x00, 0x80]), uid, ctrLe);
  return { kSesEnc: aes128Cmac(key, sv1), ctrLe };
}

/**
 * Encrypt or decrypt NTAG 424 DNA SDMEncFileData (NXP AN12196 §4.3.3):
 *   IV = AES-128-ECB(KSesSDMFileReadENC, SDMReadCtr_LE(3) || 00*13)
 *   Ciphertext = AES-128-CBC(KSesSDMFileReadENC, IV, plaintext)
 */
export function encryptNtag424SdmFileData({ uidBytes, counter = 1, sdmFileReadKeyBytes, plainBytes }) {
  const plain = plainBytes instanceof Uint8Array ? plainBytes : new TextEncoder().encode(String(plainBytes || ''));
  if (!plain.length || (plain.length % 16) !== 0) {
    throw new Error('NTAG 424 DNA SDMEncFileData length must be a non-zero multiple of 16 bytes');
  }
  const { kSesEnc, ctrLe } = deriveNtag424SdmFileReadEncKey({ uidBytes, counter, sdmFileReadKeyBytes });
  const ivInput = concatBytes(ctrLe, new Uint8Array(13));
  const iv = aes128EncryptBlock(ivInput, kSesEnc);
  const encBytes = aes128CbcEncrypt(plain, kSesEnc, iv);
  return { encBytes, encHex: fmtHexCompact(encBytes), kSesEncHex: fmtHexCompact(kSesEnc) };
}

export function decryptNtag424SdmFileData({ uidBytes, counter = 1, sdmFileReadKeyBytes, encHex }) {
  const encBytes = encHex instanceof Uint8Array ? encHex : parseHex(encHex);
  if (!encBytes.length || (encBytes.length % 16) !== 0) {
    throw new Error('NTAG 424 DNA SDMEncFileData ciphertext must be a non-zero multiple of 16 bytes');
  }
  const { kSesEnc, ctrLe } = deriveNtag424SdmFileReadEncKey({ uidBytes, counter, sdmFileReadKeyBytes });
  const ivInput = concatBytes(ctrLe, new Uint8Array(13));
  const iv = aes128EncryptBlock(ivInput, kSesEnc);
  const plainBytes = aes128CbcDecrypt(encBytes, kSesEnc, iv);
  const text = new TextDecoder().decode(plainBytes).replace(/\0+$/, '');
  return { plainBytes, plainHex: fmtHexCompact(plainBytes), text, kSesEncHex: fmtHexCompact(kSesEnc) };
}

/**
 * Realistic Virtual NXP NTAG 424 DNA (NT4H2421Gx) Target for Automated Tests & Simulator Workflows.
 * Implements ISO 7816-4 Type 4 NDEF (D2760000850101 / E103 / E104), GetVersion (0x60), GetKeyVersion (0x64),
 * GetFileIDs (0x6F), GetFileSettings (0xF5), AuthenticateEV2First (0x71 + 0xAF), CommMode.Full ChangeFileSettings (0x5F),
 * WriteData (0x8D), ReadData (0xAD), ChangeKey (0xC4, Case 1 & Case 2), GetCardUID (0x51), and live on-tap SUN mirroring.
 */
export class MockNTAG424DNA {
  constructor(uid = parseHex('04112233445566'), opts = {}) {
    this.uid = uid.length === 7 ? uid : parseHex('04112233445566');
    this.tagTamper = Boolean(opts.tagTamper);
    this.ttPerm = String(opts.ttPerm || 'C').slice(0, 1).toUpperCase();
    this.ttCurr = String(opts.ttCurr || 'C').slice(0, 1).toUpperCase();
    this.ttPlainAllowed = opts.ttPlainAllowed !== false;
    this.atqa = new Uint8Array([0x03, 0x44]);
    this.sak = 0x20;
    this.ats = parseHex('06 75 77 81 02 80');
    this.keys = Array.from({ length: 5 }, () => new Uint8Array(16)); // Keys 0..4 factory all-zeros
    this.keyVersions = new Uint8Array([0x00, 0x00, 0x00, 0x00, 0x00]);
    this.sdmReadCtr = 0;

    // File 01 (CC E103, 32B)
    this.ccBytes = new Uint8Array(32);
    this.ccBytes.set(parseHex('00 17 20 01 00 00 FF 04 06 E1 04 01 00 00 00 05 06 E1 05 00 80 82 83'), 0);

    // File 02 (NDEF E104, 256B) - initialized with empty NDEF (NLEN = 0)
    this.file02 = new Uint8Array(256);
    // File 02 settings bytes (without FileType=0x00 prefix): FileOption(1) + Access(2) + SDM fields...
    // Factory default: Plain (0x00), Access E0 EE (RW=Free, Change=Key0, Read=Free, Write=Free)
    this.file02SettingsCmdData = parseHex('00 E0 EE');

    // File 03 (Proprietary E105, 128B)
    this.file03 = new Uint8Array(128);
    this.file03SettingsCmdData = parseHex('03 00 00'); // CommMode.Full, all Key 0

    this.selected = null; // 'df' | 'cc' | 'ndef' | 'prop'
    this.pendingVerStage = 0;
    this.pendingAuthKeyNo = null;
    this.pendingRndB = null;
    this.session = null;
    this._activeMirroredFile02 = null;
  }

  onResetSelection() {
    this.pendingVerStage = 0;
    this.pendingAuthKeyNo = null;
    this.pendingRndB = null;
    this.session = null;
    this._activeMirroredFile02 = null;
  }

  _getFile02ParsedSettings() {
    const raw = concatBytes(
      new Uint8Array([0x00]),
      this.file02SettingsCmdData.slice(0, 3),
      new Uint8Array([0x00, 0x01, 0x00]), // 256 bytes LE
      this.file02SettingsCmdData.slice(3),
    );
    return parseNtag424FileSettings(raw, 2);
  }

  _prepareFile02SnapshotForRead() {
    const fs = this._getFile02ParsedSettings();
    if (!fs.sdmEnabled || !fs.sdm) {
      this._activeMirroredFile02 = new Uint8Array(this.file02);
      return this._activeMirroredFile02;
    }
    this.sdmReadCtr = (this.sdmReadCtr + 1) & 0xFFFFFF;
    const metaKeyIdx = fs.sdm.sdmMetaReadKeyNo <= 4 ? fs.sdm.sdmMetaReadKeyNo : 0;
    const macKeyIdx = fs.sdm.sdmFileReadKeyNo <= 4 ? fs.sdm.sdmFileReadKeyNo : 0;
    const mirrored = mirrorSdmIntoFileBytes({
      baseFileBytes: this.file02,
      sdm: fs.sdm,
      uidHex: fmtHexCompact(this.uid),
      counter: this.sdmReadCtr,
      ttStatusAscii: `${this.ttPerm}${this.ttCurr}`,
      sdmEncKeyHex: fmtHexCompact(this.keys[metaKeyIdx]),
      sdmMacKeyHex: fmtHexCompact(this.keys[macKeyIdx]),
    });
    this._activeMirroredFile02 = mirrored.fileBytes;
    return this._activeMirroredFile02;
  }

  _buildEv2Response(swLow = 0x00, plainRespData = null) {
    const nextCtr = (this.session.cmdCtr + 1) & 0xFFFF;
    const nextCtrLe = new Uint8Array([nextCtr & 0xFF, (nextCtr >>> 8) & 0xFF]);
    let encResp = new Uint8Array(0);
    if (plainRespData && plainRespData.length) {
      const ivr = computeEv2Iv(this.session.sesAuthEncKey, this.session.ti, nextCtr, true);
      encResp = aes128CbcEncrypt(isoPad16(plainRespData), this.session.sesAuthEncKey, ivr);
    }
    const macIn = concatBytes(new Uint8Array([swLow & 0xFF]), nextCtrLe, this.session.ti, encResp);
    const macT = truncateEv2Mac(aes128Cmac(this.session.sesAuthMacKey, macIn));
    this.session.cmdCtr = nextCtr;
    return concatBytes(encResp, macT, new Uint8Array([0x91, swLow & 0xFF]));
  }

  _verifyEv2FullCmd(ins, cmdHeader, encAndMac) {
    if (!this.session || encAndMac.length < 8) return null;
    const encData = encAndMac.slice(0, -8);
    const gotMacT = encAndMac.slice(-8);
    const ctrLe = new Uint8Array([this.session.cmdCtr & 0xFF, (this.session.cmdCtr >>> 8) & 0xFF]);
    const macIn = concatBytes(new Uint8Array([ins & 0xFF]), ctrLe, this.session.ti, cmdHeader, encData);
    const expMacT = truncateEv2Mac(aes128Cmac(this.session.sesAuthMacKey, macIn));
    if (!equalBytes(gotMacT, expMacT)) return null;
    if (!encData.length) return new Uint8Array(0);
    if (encData.length % 16 !== 0) return null;
    const ivc = computeEv2Iv(this.session.sesAuthEncKey, this.session.ti, this.session.cmdCtr, false);
    return isoUnpad16(aes128CbcDecrypt(encData, this.session.sesAuthEncKey, ivc));
  }

  _verifyEv2MacCmd(ins, cmdHeader, dataAndMac) {
    if (!this.session || dataAndMac.length < 8) return null;
    const plainData = dataAndMac.slice(0, -8);
    const gotMacT = dataAndMac.slice(-8);
    const ctrLe = new Uint8Array([this.session.cmdCtr & 0xFF, (this.session.cmdCtr >>> 8) & 0xFF]);
    const macIn = concatBytes(new Uint8Array([ins & 0xFF]), ctrLe, this.session.ti, cmdHeader, plainData);
    const expMacT = truncateEv2Mac(aes128Cmac(this.session.sesAuthMacKey, macIn));
    if (!equalBytes(gotMacT, expMacT)) return null;
    return plainData;
  }

  exchange(apdu) {
    if (!apdu || apdu.length < 4) return { status: 0x00, data: new Uint8Array([0x6F, 0x00]) };
    const [cla, ins, p1, p2] = apdu;
    const hasLc = apdu.length > 5 || (apdu.length === 5 && cla === 0x00 && ins === 0xD6);
    const lc = (apdu.length >= 5 && !(apdu.length === 5 && (ins === 0xB0 || cla === 0x90))) ? apdu[4] : 0;
    const data = lc > 0 ? apdu.slice(5, 5 + lc) : new Uint8Array(0);

    // ISO 7816-4 CLA = 0x00 (SELECT, READ BINARY, UPDATE BINARY)
    if (cla === 0x00) {
      if (ins === 0xA4) {
        this._activeMirroredFile02 = null;
        if (p1 === 0x04 && equalBytes(data, NTAG424_NDEF_DF_AID)) {
          this.selected = 'df';
          this.session = null;
          return { status: 0x00, data: new Uint8Array([0x90, 0x00]) };
        }
        if (p1 === 0x00 && data.length === 2) {
          if (data[0] === 0xE1 && data[1] === 0x03) { this.selected = 'cc'; return { status: 0x00, data: new Uint8Array([0x90, 0x00]) }; }
          if (data[0] === 0xE1 && data[1] === 0x04) { this.selected = 'ndef'; return { status: 0x00, data: new Uint8Array([0x90, 0x00]) }; }
          if (data[0] === 0xE1 && data[1] === 0x05) { this.selected = 'prop'; return { status: 0x00, data: new Uint8Array([0x90, 0x00]) }; }
        }
        return { status: 0x00, data: new Uint8Array([0x6A, 0x82]) };
      }

      if (ins === 0xB0) {
        const off = (p1 << 8) | p2;
        const le = apdu.length >= 5 ? (apdu[4] === 0 ? 256 : apdu[4]) : 256;
        if (this.selected === 'cc') {
          return { status: 0x00, data: concatBytes(this.ccBytes.slice(off, off + le), new Uint8Array([0x90, 0x00])) };
        }
        if (this.selected === 'ndef') {
          const snap = this._activeMirroredFile02 || this._prepareFile02SnapshotForRead();
          return { status: 0x00, data: concatBytes(snap.slice(off, off + le), new Uint8Array([0x90, 0x00])) };
        }
        return { status: 0x00, data: new Uint8Array([0x69, 0x86]) };
      }

      if (ins === 0xD6) {
        if (this.selected !== 'ndef') return { status: 0x00, data: new Uint8Array([0x69, 0x86]) };
        const fs = this._getFile02ParsedSettings();
        const wKey = fs.accessDecoded.writeKeyNo;
        const rwKey = fs.accessDecoded.readWriteKeyNo;
        const freeW = wKey === 0x0E || rwKey === 0x0E;
        const authedW = this.session && (this.session.keyNo === wKey || this.session.keyNo === rwKey);
        if (!freeW && !authedW) return { status: 0x00, data: new Uint8Array([0x69, 0x82]) };
        const off = (p1 << 8) | p2;
        const wLen = apdu[4];
        const wBytes = apdu.slice(5, 5 + wLen);
        if (off + wBytes.length > this.file02.length) return { status: 0x00, data: new Uint8Array([0x6A, 0x84]) };
        this.file02.set(wBytes, off);
        this._activeMirroredFile02 = null;
        return { status: 0x00, data: new Uint8Array([0x90, 0x00]) };
      }
      return { status: 0x00, data: new Uint8Array([0x6D, 0x00]) };
    }

    // Native wrapped CLA = 0x90
    if (cla !== 0x90) return { status: 0x00, data: new Uint8Array([0x6E, 0x00]) };

    // GetVersion (0x60 -> 0xAF -> 0xAF): hwType=0x04, hwSub=0x01, hwMaj=0x30 (48), hwMin=0x00, hwStor=0x11 (416B)
    if (ins === 0x60) {
      this.pendingVerStage = 1;
      const hwSub = this.tagTamper ? 0x02 : 0x01;
      return { status: 0x00, data: new Uint8Array([0x04, 0x04, hwSub, 0x30, 0x00, 0x11, 0x05, 0x91, 0xAF]) };
    }
    if (ins === 0xAF && this.pendingVerStage === 1) {
      this.pendingVerStage = 2;
      return { status: 0x00, data: new Uint8Array([0x04, 0x04, 0x02, 0x01, 0x02, 0x11, 0x05, 0x91, 0xAF]) };
    }
    if (ins === 0xAF && this.pendingVerStage === 2) {
      this.pendingVerStage = 0;
      const tail = concatBytes(this.uid, parseHex('AA BB CC DD EE 42 26'), new Uint8Array([0x91, 0x00]));
      return { status: 0x00, data: tail };
    }

    // GetKeyVersion (0x64)
    if (ins === 0x64 && data.length >= 1) {
      const kn = data[0];
      if (kn > 4) return { status: 0x00, data: new Uint8Array([0x91, 0x40]) };
      return { status: 0x00, data: new Uint8Array([this.keyVersions[kn], 0x91, 0x00]) };
    }

    // GetFileIDs (0x6F)
    if (ins === 0x6F) {
      return { status: 0x00, data: new Uint8Array([0x01, 0x02, 0x03, 0x91, 0x00]) };
    }

    // GetFileSettings (0xF5)
    if (ins === 0xF5 && data.length >= 1) {
      const fid = data[0];
      if (fid === 0x01) {
        return { status: 0x00, data: parseHex('00 00 E0 EE 20 00 00 91 00') };
      }
      if (fid === 0x02) {
        const raw = concatBytes(
          new Uint8Array([0x00]),
          this.file02SettingsCmdData.slice(0, 3),
          new Uint8Array([0x00, 0x01, 0x00]),
          this.file02SettingsCmdData.slice(3),
          new Uint8Array([0x91, 0x00]),
        );
        return { status: 0x00, data: raw };
      }
      if (fid === 0x03) {
        return { status: 0x00, data: parseHex('00 03 00 00 80 00 00 91 00') };
      }
      return { status: 0x00, data: new Uint8Array([0x91, 0xF0]) };
    }

    // AuthenticateEV2First (0x71 -> 0xAF)
    if (ins === 0x71 && data.length >= 2) {
      const kn = data[0] & 0x0F;
      if (kn > 4) return { status: 0x00, data: new Uint8Array([0x91, 0x40]) };
      this.pendingAuthKeyNo = kn;
      this.pendingRndB = parseHex('11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF 01');
      const encRndB = aes128CbcEncrypt(this.pendingRndB, this.keys[kn], new Uint8Array(16));
      return { status: 0x00, data: concatBytes(encRndB, new Uint8Array([0x91, 0xAF])) };
    }

    if (ins === 0xAF && this.pendingAuthKeyNo !== null && data.length === 32) {
      const kn = this.pendingAuthKeyNo;
      const rndB = this.pendingRndB;
      this.pendingAuthKeyNo = null;
      this.pendingRndB = null;
      const dec = aes128CbcDecrypt(data, this.keys[kn], new Uint8Array(16));
      const rndA = dec.slice(0, 16);
      const gotRndBPrime = dec.slice(16, 32);
      const expRndBPrime = concatBytes(rndB.slice(1), rndB.slice(0, 1));
      if (!equalBytes(gotRndBPrime, expRndBPrime)) {
        this.session = null;
        return { status: 0x00, data: new Uint8Array([0x91, 0xAE]) };
      }
      const ti = parseHex('7A 21 08 5E');
      const rndAPrime = concatBytes(rndA.slice(1), rndA.slice(0, 1));
      const caps = new Uint8Array(12);
      const enc2 = aes128CbcEncrypt(concatBytes(ti, rndAPrime, caps), this.keys[kn], new Uint8Array(16));
      const { sesAuthEncKey, sesAuthMacKey } = deriveEv2SessionKeys(this.keys[kn], rndA, rndB);
      this.session = { keyNo: kn, ti, cmdCtr: 0, sesAuthEncKey, sesAuthMacKey };
      return { status: 0x00, data: concatBytes(enc2, new Uint8Array([0x91, 0x00])) };
    }

    // ChangeFileSettings (0x5F) - requires EV2 CommMode.Full on File 02 Change key (unless Change == 0xE)
    if (ins === 0x5F && data.length >= 4) {
      const fid = data[0];
      if (fid !== 0x02) return { status: 0x00, data: new Uint8Array([0x91, 0xF0]) };
      const curFs = this._getFile02ParsedSettings();
      const chgKey = curFs.accessDecoded.changeKeyNo;
      if (chgKey === 0x0E && !this.session) {
        this.file02SettingsCmdData = data.slice(1);
        this.sdmReadCtr = 0;
        return { status: 0x00, data: new Uint8Array([0x91, 0x00]) };
      }
      if (!this.session || this.session.keyNo !== chgKey) {
        return { status: 0x00, data: new Uint8Array([0x91, 0xAE]) };
      }
      const plainCmdData = this._verifyEv2FullCmd(0x5F, new Uint8Array([fid]), data.slice(1));
      if (!plainCmdData || plainCmdData.length < 3) {
        return { status: 0x00, data: new Uint8Array([0x91, 0x1E]) };
      }
      this.file02SettingsCmdData = plainCmdData;
      this.sdmReadCtr = 0;
      this._activeMirroredFile02 = null;
      return { status: 0x00, data: this._buildEv2Response(0x00) };
    }

    // Native WriteData (0x8D)
    if (ins === 0x8D && data.length >= 8) {
      const fid = data[0];
      if (fid !== 0x02) return { status: 0x00, data: new Uint8Array([0x91, 0xF0]) };
      const fs = this._getFile02ParsedSettings();
      const wKey = fs.accessDecoded.writeKeyNo;
      const rwKey = fs.accessDecoded.readWriteKeyNo;
      const freeW = wKey === 0x0E || rwKey === 0x0E;
      const authedW = this.session && (this.session.keyNo === wKey || this.session.keyNo === rwKey);
      if (!freeW && !authedW) return { status: 0x00, data: new Uint8Array([0x91, 0xAE]) };

      const cmdHeader = data.slice(0, 7);
      const off = data[1] | (data[2] << 8) | (data[3] << 16);
      const len = data[4] | (data[5] << 8) | (data[6] << 16);
      let wPayload;
      if (fs.commModeCode === 0x03 && this.session) {
        wPayload = this._verifyEv2FullCmd(0x8D, cmdHeader, data.slice(7));
        if (!wPayload) return { status: 0x00, data: new Uint8Array([0x91, 0x1E]) };
      } else if (fs.commModeCode === 0x01 && this.session) {
        wPayload = this._verifyEv2MacCmd(0x8D, cmdHeader, data.slice(7));
        if (!wPayload) return { status: 0x00, data: new Uint8Array([0x91, 0x1E]) };
      } else {
        wPayload = data.slice(7, 7 + len);
      }
      if (off + wPayload.length > this.file02.length) return { status: 0x00, data: new Uint8Array([0x91, 0xBE]) };
      this.file02.set(wPayload.slice(0, len), off);
      this._activeMirroredFile02 = null;
      if (this.session && fs.commModeCode !== 0x00) {
        return { status: 0x00, data: this._buildEv2Response(0x00) };
      }
      if (this.session) this.session.cmdCtr = (this.session.cmdCtr + 1) & 0xFFFF;
      return { status: 0x00, data: new Uint8Array([0x91, 0x00]) };
    }

    // Native ReadData (0xAD)
    if (ins === 0xAD && data.length >= 7) {
      const fid = data[0];
      if (fid !== 0x02) return { status: 0x00, data: new Uint8Array([0x91, 0xF0]) };
      const off = data[1] | (data[2] << 8) | (data[3] << 16);
      const reqLen = data[4] | (data[5] << 8) | (data[6] << 16);
      const snap = this._prepareFile02SnapshotForRead();
      const slice = reqLen === 0 ? snap.slice(off) : snap.slice(off, off + reqLen);
      return { status: 0x00, data: concatBytes(slice, new Uint8Array([0x91, 0x00])) };
    }

    // GetCardUID (0x51) in EV2 CommMode.Full
    if (ins === 0x51) {
      if (!this.session) return { status: 0x00, data: new Uint8Array([0x91, 0xAE]) };
      const ok = this._verifyEv2MacCmd(0x51, new Uint8Array(0), data);
      if (!ok) return { status: 0x00, data: new Uint8Array([0x91, 0x1E]) };
      return { status: 0x00, data: this._buildEv2Response(0x00, this.uid) };
    }

    // GetTTStatus (0xF7) on NTAG 424 DNA TagTamper
    if (ins === 0xF7) {
      if (!this.tagTamper) return { status: 0x00, data: new Uint8Array([0x91, 0x1C]) };
      const ttBytes = new Uint8Array([this.ttPerm.charCodeAt(0), this.ttCurr.charCodeAt(0)]);
      if (!data.length && this.ttPlainAllowed) {
        return { status: 0x00, data: concatBytes(ttBytes, new Uint8Array([0x91, 0x00])) };
      }
      if (!this.session) return { status: 0x00, data: new Uint8Array([0x91, 0xAE]) };
      const ok = this._verifyEv2MacCmd(0xF7, new Uint8Array(0), data);
      if (!ok) return { status: 0x00, data: new Uint8Array([0x91, 0x1E]) };
      return { status: 0x00, data: this._buildEv2Response(0x00, ttBytes) };
    }

    // ChangeKey (0xC4) in EV2 CommMode.Full (requires Key #0 session)
    if (ins === 0xC4 && data.length >= 25) {
      if (!this.session || this.session.keyNo !== 0) return { status: 0x00, data: new Uint8Array([0x91, 0xAE]) };
      const targetKeyNo = data[0];
      if (targetKeyNo > 4) return { status: 0x00, data: new Uint8Array([0x91, 0x40]) };
      const plainKeyData = this._verifyEv2FullCmd(0xC4, new Uint8Array([targetKeyNo]), data.slice(1));
      if (!plainKeyData) return { status: 0x00, data: new Uint8Array([0x91, 0x1E]) };
      if (targetKeyNo === 0) {
        if (plainKeyData.length < 17) return { status: 0x00, data: new Uint8Array([0x91, 0x7E]) };
        this.keys[0] = plainKeyData.slice(0, 16);
        this.keyVersions[0] = plainKeyData[16];
        this.session = null; // Rotating active AuthKey invalidates EV2 session per NXP NT4H2421Gx spec
        return { status: 0x00, data: new Uint8Array([0x91, 0x00]) };
      }
      if (plainKeyData.length < 21) return { status: 0x00, data: new Uint8Array([0x91, 0x7E]) };
      const xored = plainKeyData.slice(0, 16);
      const newVer = plainKeyData[16];
      const gotCrc = plainKeyData.slice(17, 21);
      const candKey = new Uint8Array(16);
      for (let i = 0; i < 16; i++) candKey[i] = this.keys[targetKeyNo][i] ^ xored[i];
      if (!equalBytes(gotCrc, jamCrc32(candKey))) {
        return { status: 0x00, data: new Uint8Array([0x91, 0x1E]) };
      }
      this.keys[targetKeyNo] = candKey;
      this.keyVersions[targetKeyNo] = newVer;
      return { status: 0x00, data: this._buildEv2Response(0x00) };
    }

    return { status: 0x00, data: new Uint8Array([0x91, 0x1C]) };
  }
}
