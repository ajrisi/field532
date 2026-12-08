// MIFARE DESFire (EV1 / EV2 / EV3) & NTAG 424 DNA Inspector
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, parseHex, concatBytes, equalBytes } from './constants.js';
import { aes128CbcEncrypt, aes128CbcDecrypt, aes128Cmac } from './crypto_extra.js';
import { des3CbcEncrypt, des3CbcDecrypt } from './des3.js';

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

function identifyDesfireChip(hwType, hwSub, hwMaj, hwMin, hwStor) {
  if (hwType === 0x04 && hwMaj === 0x30) {
    return hwSub === 0x02 ? 'NTAG 424 DNA TagTamper' : 'NTAG 424 DNA';
  }
  if (hwType === 0x01) {
    if (hwMaj === 0x00) return `MIFARE DESFire EV0 (${storageSizeFromByte(hwStor)})`;
    if (hwMaj === 0x01) return `MIFARE DESFire EV1 (${storageSizeFromByte(hwStor)})`;
    if (hwMaj === 0x12) return `MIFARE DESFire EV2 (${storageSizeFromByte(hwStor)})`;
    if (hwMaj === 0x33) return `MIFARE DESFire EV3 (${storageSizeFromByte(hwStor)})`;
    return `MIFARE DESFire (HW v${hwMaj}.${hwMin}, ${storageSizeFromByte(hwStor)})`;
  }
  return `NXP ISO14443-4 Chip (Type 0x${hwType.toString(16)}, HW v${hwMaj}.${hwMin})`;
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
      // Additional frame
      r = await drv.inDataExchange(tg, new Uint8Array([0x90, 0xAF, 0x00, 0x00, 0x00]));
      if (r.status !== 0 || r.data.length < 2) return { ok: false, sw: 0, data: concatBytes(...chunks) };
    } else {
      return { ok: sw1 === 0x91 && sw2 === 0x00, sw: (sw1 << 8) | sw2, data: concatBytes(...chunks) };
    }
  }
}

export function parseSunParameters(records) {
  const hits = [];
  for (const r of (records || [])) {
    const url = r.full_uri || r.uri || '';
    if (!url.includes('?')) continue;
    try {
      const qs = new URLSearchParams(url.split('?')[1]);
      const found = {};
      for (const [k, v] of qs.entries()) {
        const lk = k.toLowerCase();
        if (['picc_data', 'picc', 'e', 'cmac', 'c', 'm', 'uid', 'ctr', 'enc'].includes(lk)) {
          found[k] = v;
        }
      }
      if (Object.keys(found).length) hits.push({ url, params: found });
    } catch {}
  }
  return hits;
}

/**
 * Probe an ISO 14443-4 target for DESFire / NTAG 424 DNA metadata, applications, and files.
 * Returns null if the card does not respond to DESFire GetVersion (90 60 00 00 00).
 */
export async function inspectDesfire(drv, tg, records = []) {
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
  const out = {
    chip,
    hwVendor: hwVendor === 0x04 ? 'NXP Semiconductors (0x04)' : `0x${hwVendor.toString(16).toUpperCase()}`,
    hwVersion: `${hwMaj}.${hwMin}`,
    swVersion: `${swMaj}.${swMin}`,
    storage: storageSizeFromByte(hwStor),
    uid: fmtHex(uid),
    batch: fmtHex(batch),
    production: `Week ${prodWeek.toString(16).padStart(2, '0')} / 20${prodYear.toString(16).padStart(2, '0')}`,
    freeMemory: null,
    piccKeySettings: null,
    piccKey0Version: null,
    postureFindings: [],
    applications: [],
    sun: parseSunParameters(records),
  };

  // FreeMemory (0x6E)
  try {
    const fm = await desfireExchange(drv, tg, 0x6E);
    if (fm.ok && fm.data.length >= 3) {
      out.freeMemory = fm.data[0] | (fm.data[1] << 8) | (fm.data[2] << 16);
    }
  } catch {}

  // Master PICC (AID 000000): GetKeySettings (0x45), GetKeyVersion (0x64), GetApplicationIDs (0x6A)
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
        // Select application, read key posture & enumerate files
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
              const fEntry = { id: fid, type: 'Unknown', comm: 'Unknown', size: null, access: '' };
              const fs = await desfireExchange(drv, tg, 0xF5, new Uint8Array([fid]));
              if (fs.ok && fs.data.length >= 4) {
                fEntry.type = DESFIRE_FILE_TYPES[fs.data[0]] || `0x${fs.data[0].toString(16)}`;
                fEntry.comm = DESFIRE_COMM_MODES[fs.data[1] & 0x03] || `0x${fs.data[1].toString(16)}`;
                fEntry.access = fmtHex(fs.data.slice(2, 4));
                if ((fs.data[0] === 0x00 || fs.data[0] === 0x01) && fs.data.length >= 7) {
                  fEntry.size = fs.data[4] | (fs.data[5] << 8) | (fs.data[6] << 16);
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

  drv.log.add(`DESFire/424 Inspector: ${out.chip} (${out.applications.length} app(s))`, { level: 'tag', category: 'tag' });
  return out;
}

/**
 * MIFARE DESFire EV1/EV2/EV3 AES-128 Mutual Authentication (0xAA + 0xAF).
 * Returns derived 16-byte session key on success.
 */
export async function desfireAuthAes(drv, tg, keyNo = 0, keyHex = '00000000000000000000000000000000', rndAOverride = null) {
  const key = parseHex(keyHex);
  if (key.length !== 16) throw new Error('DESFire AES key must be 16 bytes (32 hex chars)');

  // 1. Send AuthenticateAES (0xAA) with keyNo -> expects 91 AF + Ek(RndB)
  const r1 = await desfireExchange(drv, tg, 0xAA, new Uint8Array([keyNo & 0xFF]), false);
  if (r1.sw !== 0x91AF || r1.data.length !== 16) {
    throw new Error(`DESFire AuthAES step 1 failed (SW=0x${r1.sw.toString(16).toUpperCase()})`);
  }
  const encRndB = r1.data;
  const rndB = aes128CbcDecrypt(encRndB, key, new Uint8Array(16));
  const rndBPrime = concatBytes(rndB.slice(1), rndB.slice(0, 1)); // Rotate left 1 byte

  const rndA = rndAOverride ? new Uint8Array(rndAOverride) : new Uint8Array(16);
  if (!rndAOverride) {
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(rndA);
    else for (let i = 0; i < 16; i++) rndA[i] = Math.floor(Math.random() * 256);
  }

  // 2. Encrypt (RndA || RndB') with IV = encRndB and send via 0xAF
  const token = aes128CbcEncrypt(concatBytes(rndA, rndBPrime), key, encRndB);
  const r2 = await desfireExchange(drv, tg, 0xAF, token, false);
  if (!r2.ok || r2.data.length !== 16) {
    throw new Error(`DESFire AuthAES step 2 rejected (wrong key? SW=0x${r2.sw.toString(16).toUpperCase()})`);
  }

  // 3. Verify RndA' returned by PICC
  const rndAPrimeGot = aes128CbcDecrypt(r2.data, key, token.slice(16, 32));
  const rndAPrimeExp = concatBytes(rndA.slice(1), rndA.slice(0, 1));
  if (!equalBytes(rndAPrimeGot, rndAPrimeExp)) {
    throw new Error('DESFire AuthAES mutual verification failed (RndA mismatch)');
  }

  const sessionKey = concatBytes(rndA.slice(0, 4), rndB.slice(0, 4), rndA.slice(12, 16), rndB.slice(12, 16));
  drv.log.add(`DESFire AES-128 Auth succeeded (Key #${keyNo})`, { level: 'tag', category: 'tag' });
  return { authenticated: true, keyNo, sessionKey, sessionKeyHex: fmtHex(sessionKey) };
}

/**
 * Read plain data from a DESFire Standard/Backup file (ReadData 0xBD, chaining 0xAF frames).
 */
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

/**
 * Write plain data to a DESFire Standard/Backup file (WriteData 0x3D).
 */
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

/**
 * Read signed 32-bit value from a DESFire Value File (GetValue 0x6C).
 */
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
 * MIFARE DESFire Legacy DES (0x0A) or ISO 2K3DES (0x1A) Mutual Authentication.
 */
export async function desfireAuthLegacyDes3(drv, tg, { keyNo = 0, keyHex = '00000000000000000000000000000000', mode = '3des', rndAOverride = null } = {}) {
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

  const rndA = rndAOverride ? new Uint8Array(rndAOverride) : new Uint8Array(8);
  if (!rndAOverride) {
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(rndA);
    else for (let i = 0; i < 8; i++) rndA[i] = Math.floor(Math.random() * 256);
  }

  // Legacy 0x0A uses CBC-decrypt with IV=0; ISO 0x1A uses CBC-encrypt with IV=encRndB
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
 * Build an NXP AN12196 NTAG 424 DNA ChangeFileSettings (0x5F) parameter payload for File 02 (NDEF SDM/SUN).
 */
export function buildNtag424SdmSettings({
  fileNo = 0x02,
  commMode = 0x00,
  accessHex = 'E0EE',
  uidMirror = true,
  ctrMirror = true,
  asciiEncoding = true,
  piccDataOffset = 32,
  sdmMacInputOffset = 64,
  sdmMacOffset = 64,
  sdmMetaReadKeyNo = 0x00,
  sdmFileReadKeyNo = 0x00,
  sdmCtrRetKeyNo = 0x0F,
} = {}) {
  const access = parseHex(accessHex);
  if (access.length !== 2) throw new Error('NTAG 424 Access Rights must be 2 bytes (4 hex chars, e.g. E0EE)');
  if ((access[0] & 0x0F) === 0x0F) {
    throw new Error('Refusing Change Access Right = 0xF (Never) - this permanently freezes NTAG 424 File 02 settings');
  }
  if (piccDataOffset < 0 || sdmMacInputOffset < 0 || sdmMacOffset < 0 || piccDataOffset > 256 || sdmMacInputOffset > 256 || sdmMacOffset > 256) {
    throw new Error('NTAG 424 SDM offsets must be within 0..256 bytes of File 02');
  }
  if (sdmFileReadKeyNo !== 0x0F && sdmMacOffset < sdmMacInputOffset) {
    throw new Error('SDMMACOffset must be >= SDMMACInputOffset');
  }
  const fileOption = (commMode & 0x03) | 0x40; // Bit 6 = SDM & Mirroring enabled
  const sdmOptions = (uidMirror ? 0x80 : 0x00) | (ctrMirror ? 0x40 : 0x00) | (asciiEncoding ? 0x01 : 0x00);
  // SDMAccessRights (2 bytes): [RFU(4)|SDMCtrRet(4)], [SDMMetaRead(4)|SDMFileRead(4)]
  const sdmAccess = new Uint8Array([
    0xF0 | (sdmCtrRetKeyNo & 0x0F),
    ((sdmMetaReadKeyNo & 0x0F) << 4) | (sdmFileReadKeyNo & 0x0F),
  ]);
  const le3 = (v) => new Uint8Array([v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF]);

  const parts = [new Uint8Array([fileNo & 0xFF, fileOption]), access, new Uint8Array([sdmOptions]), sdmAccess];
  if (sdmMetaReadKeyNo !== 0x0F && sdmMetaReadKeyNo !== 0x0E) {
    parts.push(le3(piccDataOffset));
  } else {
    if (uidMirror) parts.push(le3(piccDataOffset));
    if (ctrMirror) parts.push(le3(piccDataOffset + 14));
  }
  if (sdmFileReadKeyNo !== 0x0F) {
    parts.push(le3(sdmMacInputOffset), le3(sdmMacOffset));
  }
  const payload = concatBytes(...parts);
  return {
    fileNo,
    fileOptionHex: `0x${fileOption.toString(16).toUpperCase().padStart(2, '0')}`,
    sdmOptionsHex: `0x${sdmOptions.toString(16).toUpperCase().padStart(2, '0')}`,
    payload,
    payloadHex: fmtHex(payload),
  };
}

/**
 * Send NTAG 424 DNA ChangeFileSettings (0x5F) in plain mode (requires prior AES Auth on File 02 Change key).
 */
export async function configureNtag424Sdm(drv, tg, opts = {}) {
  const built = buildNtag424SdmSettings(opts);
  const r = await desfireExchange(drv, tg, 0x5F, built.payload);
  if (!r.ok) throw new Error(`NTAG 424 ChangeFileSettings (0x5F) failed (SW=0x${r.sw.toString(16).toUpperCase()})`);
  drv.log.add(`Configured NTAG 424 DNA SDM on File 0x0${built.fileNo} (${built.payloadHex})`, { level: 'warn', category: 'tag' });
  return { ok: true, ...built };
}

/**
 * Decrypt & verify an NTAG 424 DNA SUN (Secure Unique NFC) message using user-supplied SDM keys.
 * Decrypts 16-byte PICCData (AES-128-CBC, IV=0) -> extracts UID + 24-bit SDMReadCtr ->
 * derives SesSDMFileReadMACKey via AES-CMAC(sdmMacKey, SV2) -> verifies 8-byte odd-indexed CMAC.
 */
export function verifyNtag424Sun({ piccDataHex, cmacHex = '', sdmEncKeyHex, sdmMacKeyHex = '', macInputAscii = '' }) {
  const piccEnc = parseHex(piccDataHex);
  const encKey = parseHex(sdmEncKeyHex);
  if (piccEnc.length !== 16) throw new Error('NTAG 424 PICCData must be 16 bytes (32 hex chars)');
  if (encKey.length !== 16) throw new Error('SDM MetaRead Encryption Key must be 16 bytes (32 hex chars)');

  const dec = aes128CbcDecrypt(piccEnc, encKey, new Uint8Array(16));
  const tag = dec[0];
  const hasUid = (tag & 0x80) !== 0;
  const hasCtr = (tag & 0x40) !== 0;
  let pos = 1;
  const uid = hasUid ? dec.slice(pos, pos + 7) : new Uint8Array(0);
  if (hasUid) pos += 7;
  const ctrBytes = hasCtr ? dec.slice(pos, pos + 3) : new Uint8Array(0);
  const counter = hasCtr ? (ctrBytes[0] | (ctrBytes[1] << 8) | (ctrBytes[2] << 16)) : null;

  let cmacVerified = null;
  let expectedCmacHex = '';
  if (cmacHex && sdmMacKeyHex) {
    const macKey = parseHex(sdmMacKeyHex);
    if (macKey.length !== 16) throw new Error('SDM FileRead MAC Key must be 16 bytes (32 hex chars)');
    // SV2 = 3C C3 00 01 00 80 || UID(7) || SDMReadCtr(3) (zero-padded to 16B if shorter)
    const sv2Raw = concatBytes(new Uint8Array([0x3C, 0xC3, 0x00, 0x01, 0x00, 0x80]), uid, ctrBytes);
    const sv2 = new Uint8Array(16);
    sv2.set(sv2Raw.slice(0, 16));
    const sesMacKey = aes128Cmac(macKey, sv2);
    const msg = new TextEncoder().encode(macInputAscii || '');
    const fullMac = aes128Cmac(sesMacKey, msg);
    // NTAG 424 DNA truncates CMAC to the 8 odd-indexed bytes: [1, 3, 5, 7, 9, 11, 13, 15]
    const trunc = new Uint8Array(8);
    for (let i = 0; i < 8; i++) trunc[i] = fullMac[i * 2 + 1];
    expectedCmacHex = fmtHex(trunc).replace(/\s+/g, '');
    cmacVerified = expectedCmacHex === cmacHex.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  }

  return {
    piccDataTag: `0x${tag.toString(16).toUpperCase().padStart(2, '0')}`,
    uid: fmtHex(uid),
    counter,
    decryptedHex: fmtHex(dec),
    cmacVerified,
    expectedCmacHex,
  };
}
