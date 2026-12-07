// MIFARE DESFire (EV1 / EV2 / EV3) & NTAG 424 DNA Inspector
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, concatBytes } from './constants.js';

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

async function desfireExchange(drv, tg, cmd, params = new Uint8Array(0)) {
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
    if (sw1 === 0x91 && sw2 === 0xAF) {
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

  // GetApplicationIDs (0x6A) on Master PICC (AID 000000)
  try {
    await desfireExchange(drv, tg, 0x5A, new Uint8Array([0x00, 0x00, 0x00]));
    const aidsResp = await desfireExchange(drv, tg, 0x6A);
    if (aidsResp.ok) {
      for (let i = 0; i + 2 < aidsResp.data.length; i += 3) {
        const aidBytes = aidsResp.data.slice(i, i + 3);
        const aidHex = fmtHex(aidBytes).replace(/\s+/g, '');
        const appInfo = { aid: aidHex, files: [] };
        // Select application & enumerate files
        const sel = await desfireExchange(drv, tg, 0x5A, aidBytes);
        if (sel.ok) {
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
