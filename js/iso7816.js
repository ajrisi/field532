// ISO 7816-4 APDU Engine, SW1/SW2 Decoder, BER-TLV Parser & Contactless EMV Inspector
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, fmtHexCompact, parseHex, concatBytes } from './constants.js';

export const SW_CODES = {
  '9000': 'OK (Command completed successfully)',
  '6283': 'Selected file invalidated',
  '6300': 'Authentication failed / Verification failed',
  '6700': 'Wrong length (Lc/Le)',
  '6881': 'Logical channel not supported',
  '6882': 'Secure messaging not supported',
  '6981': 'Command incompatible with file structure',
  '6982': 'Security status not satisfied',
  '6983': 'Authentication method blocked',
  '6984': 'Reference data invalidated',
  '6985': 'Conditions of use not satisfied',
  '6986': 'Command not allowed (no current EF)',
  '6A80': 'Incorrect parameters in data field',
  '6A81': 'Function not supported',
  '6A82': 'File or application not found',
  '6A83': 'Record not found',
  '6A84': 'Not enough memory space',
  '6A86': 'Incorrect P1 or P2',
  '6A88': 'Referenced data not found',
  '6B00': 'Wrong P1/P2 offset',
  '6D00': 'Instruction (INS) not supported',
  '6E00': 'Class (CLA) not supported',
  '6F00': 'Internal error (no precise diagnosis)',
  '9100': 'DESFire OK',
  '91AF': 'DESFire Additional Frame expected',
  '91AE': 'DESFire Authentication Error',
  '919D': 'DESFire Permission Denied',
  '91A0': 'DESFire Application Not Found',
  '91F0': 'DESFire File Not Found',
};

export const APDU_PRESETS = [
  { name: 'EMV: Select PPSE (2PAY.SYS.DDF01)', hex: '00 A4 04 00 0E 32 50 41 59 2E 53 59 53 2E 44 44 46 30 31 00', desc: 'List contactless payment/EMV applications' },
  { name: 'NDEF: Select Tag App (D2760000850101)', hex: '00 A4 04 00 07 D2 76 00 00 85 01 01 00', desc: 'Select NFC Forum Type 4 NDEF application' },
  { name: 'DESFire / NTAG424: GetVersion', hex: '90 60 00 00 00', desc: 'Read chip hardware/software version (frame 1)' },
  { name: 'DESFire: GetApplicationIDs', hex: '90 6A 00 00 00', desc: 'List 3-byte DESFire application IDs' },
  { name: 'DESFire: FreeMemory', hex: '90 6E 00 00 00', desc: 'Query remaining free memory on DESFire' },
  { name: 'PIV: Select PIV App', hex: '00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00', desc: 'Select NIST PIV smart card application' },
  { name: 'OpenPGP: Select App', hex: '00 A4 04 00 06 D2 76 00 01 24 01 00', desc: 'Select OpenPGP smart card application' },
  { name: 'ePassport: Select LDS1', hex: '00 A4 04 0C 07 A0 00 00 02 47 10 01', desc: 'Select ICAO ePassport application' },
  { name: 'ISO 7816: Get Challenge (8B)', hex: '00 84 00 00 08', desc: 'Request 8 random bytes from card' },
];

export const KNOWN_EMV_AIDS = {
  'A0000000031010': 'Visa Credit/Debit',
  'A0000000032010': 'Visa Electron',
  'A0000000041010': 'Mastercard Credit/Debit',
  'A0000000043060': 'Maestro',
  'A00000002501': 'American Express',
  'A0000001523010': 'Discover',
  'A0000000651010': 'JCB',
  'A000000333010101': 'UnionPay Debit',
  'A000000333010102': 'UnionPay Credit',
  'D2760000850101': 'NFC Forum Type 4 NDEF',
};

export function decodeStatusWord(sw1, sw2) {
  const hex = `${sw1.toString(16).toUpperCase().padStart(2, '0')}${sw2.toString(16).toUpperCase().padStart(2, '0')}`;
  if (SW_CODES[hex]) return { hex, text: SW_CODES[hex], ok: hex === '9000' || hex === '9100' };
  if (sw1 === 0x61) return { hex, text: `More data available (${sw2} bytes; send GET RESPONSE)`, ok: true };
  if (sw1 === 0x6C) return { hex, text: `Wrong Le length (exact Le = 0x${sw2.toString(16).toUpperCase()})`, ok: false };
  if (sw1 === 0x63 && (sw2 & 0xF0) === 0xC0) return { hex, text: `Verification failed (${sw2 & 0x0F} retries left)`, ok: false };
  return { hex, text: `Status 0x${hex}`, ok: false };
}

/**
 * Parse BER-TLV (ISO 7816-4 / EMV) buffer into a recursive node tree.
 */
export function parseBerTlv(bytes) {
  const nodes = [];
  let pos = 0;
  const n = bytes.length;
  while (pos < n) {
    if (bytes[pos] === 0x00 || bytes[pos] === 0xFF) { pos++; continue; }
    const tagStart = pos;
    const first = bytes[pos++];
    const constructed = Boolean(first & 0x20);
    if ((first & 0x1F) === 0x1F) {
      while (pos < n && (bytes[pos] & 0x80)) pos++;
      if (pos < n) pos++;
    }
    const tagHex = fmtHexCompact(bytes.slice(tagStart, pos));
    if (pos >= n) break;

    let len = bytes[pos++];
    if (len & 0x80) {
      const numBytes = len & 0x7F;
      if (numBytes === 0 || numBytes > 4 || pos + numBytes > n) break;
      len = 0;
      for (let i = 0; i < numBytes; i++) len = (len << 8) | bytes[pos++];
    }
    if (pos + len > n) break;
    const val = bytes.slice(pos, pos + len);
    pos += len;
    nodes.push({
      tag: tagHex,
      constructed,
      value: val,
      hex: fmtHex(val),
      ascii: Array.from(val, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join(''),
      children: constructed ? parseBerTlv(val) : [],
    });
  }
  return nodes;
}

/**
 * Send SELECT 2PAY.SYS.DDF01 (PPSE) and parse contactless EMV application directory (read-only).
 */
export async function inspectEmvPpse(drv, tg) {
  const ppse = parseHex('00A404000E325041592E5359532E444446303100');
  const r = await drv.inDataExchange(tg, ppse);
  if (r.status !== 0 || r.data.length < 2) return null;
  const sw1 = r.data[r.data.length - 2];
  const sw2 = r.data[r.data.length - 1];
  if (sw1 !== 0x90 || sw2 !== 0x00) return null;

  const tlv = parseBerTlv(r.data.slice(0, -2));
  const apps = [];
  const findTag61 = (nodes) => {
    for (const node of nodes) {
      if (node.tag === '61') {
        const app = { aid: '', label: '', priority: null, knownName: '' };
        for (const c of node.children) {
          if (c.tag === '4F') {
            app.aid = fmtHexCompact(c.value);
            app.knownName = KNOWN_EMV_AIDS[app.aid] || Object.entries(KNOWN_EMV_AIDS).find(([k]) => app.aid.startsWith(k))?.[1] || '';
          } else if (c.tag === '50') {
            app.label = new TextDecoder('utf-8', { fatal: false }).decode(c.value).trim();
          } else if (c.tag === '87' && c.value.length) {
            app.priority = c.value[0];
          }
        }
        if (app.aid) apps.push(app);
      } else if (node.children.length) {
        findTag61(node.children);
      }
    }
  };
  findTag61(tlv);
  if (!apps.length) return null;

  const ppseFciHex = fmtHex(r.data.slice(0, -2));
  drv.log.add(`EMV/PPSE Inspector: found ${apps.length} contactless application(s)`, { level: 'tag', category: 'tag' });
  return { apps, raw_tlv: tlv.map((t) => `${t.tag} (${t.value.length}B)`).join(', '), ppse_fci_hex: ppseFciHex };
}

/**
 * Read public contactless EMV card metadata for a selected AID (SELECT AID -> GPO -> READ RECORD).
 * Strictly read-only; extracts masked PAN, expiry, label, and cardholder name from public BER-TLV records.
 */
export async function readEmvPublicData(drv, tg, aidHex) {
  const aid = parseHex(aidHex);
  if (!aid.length) throw new Error('EMV AID hex cannot be empty');
  const selApdu = concatBytes(new Uint8Array([0x00, 0xA4, 0x04, 0x00, aid.length]), aid, new Uint8Array([0x00]));
  const sel = await drv.inDataExchange(tg, selApdu, 2000);
  if (sel.status !== 0 || sel.data.length < 2 || sel.data[sel.data.length - 2] !== 0x90) {
    throw new Error('EMV SELECT AID rejected by card');
  }

  const out = { aid: fmtHexCompact(aid), label: '', panMasked: '', expiry: '', cardholder: '', recordsRead: 0, select_fci_hex: fmtHex(sel.data.slice(0, -2)) };
  const extractTags = (nodes) => {
    for (const n of nodes) {
      if (n.tag === '50' && !out.label) {
        out.label = new TextDecoder('utf-8', { fatal: false }).decode(n.value).trim();
      } else if (n.tag === '5F20' && !out.cardholder) {
        out.cardholder = new TextDecoder('utf-8', { fatal: false }).decode(n.value).trim();
      } else if (n.tag === '5A' && !out.panMasked) {
        const digits = fmtHexCompact(n.value).replace(/F+$/i, '');
        out.panMasked = digits.length >= 10 ? `${digits.slice(0, 6)}••••••${digits.slice(-4)}` : digits;
      } else if (n.tag === '57' && !out.panMasked) {
        const track2 = fmtHexCompact(n.value);
        const dIdx = track2.indexOf('D');
        if (dIdx > 6) {
          const pan = track2.slice(0, dIdx);
          out.panMasked = `${pan.slice(0, 6)}••••••${pan.slice(-4)}`;
          if (!out.expiry && track2.length >= dIdx + 5) {
            out.expiry = `20${track2.slice(dIdx + 1, dIdx + 3)}-${track2.slice(dIdx + 3, dIdx + 5)}`;
          }
        }
      } else if (n.tag === '5F24' && !out.expiry && n.value.length >= 2) {
        const yy = n.value[0].toString(16).padStart(2, '0');
        const mm = n.value[1].toString(16).padStart(2, '0');
        out.expiry = `20${yy}-${mm}`;
      }
      if (n.children && n.children.length) extractTags(n.children);
    }
  };

  try { extractTags(parseBerTlv(sel.data.slice(0, -2))); } catch {}

  // Try empty PDOL GPO (80 A8 00 00 02 83 00 00) and parse AFL (Tag 94) if returned
  const aflEntries = [];
  const collectAfl = (nodes) => {
    for (const n of nodes) {
      if (n.tag === '94' && n.value.length >= 4) {
        for (let i = 0; i + 3 < n.value.length; i += 4) {
          const sfi = n.value[i] >> 3;
          const firstRec = n.value[i + 1];
          const lastRec = n.value[i + 2];
          if (sfi > 0 && firstRec > 0 && lastRec >= firstRec) {
            aflEntries.push({ sfi, firstRec, lastRec: Math.min(lastRec, firstRec + 7) });
          }
        }
      }
      if (n.children && n.children.length) collectAfl(n.children);
    }
  };
  try {
    const gpo = await drv.inDataExchange(tg, parseHex('80A8000002830000'), 2000);
    if (gpo.status === 0 && gpo.data.length >= 2 && gpo.data[gpo.data.length - 2] === 0x90) {
      const gpoTlv = parseBerTlv(gpo.data.slice(0, -2));
      extractTags(gpoTlv);
      collectAfl(gpoTlv);
    }
  } catch {}

  // Read records from GPO AFL if present; otherwise probe common SFI 1..2, records 1..3 (read-only)
  const targetsToRead = aflEntries.length
    ? aflEntries
    : [{ sfi: 1, firstRec: 1, lastRec: 3 }, { sfi: 2, firstRec: 1, lastRec: 3 }];
  for (const { sfi, firstRec, lastRec } of targetsToRead) {
    for (let rec = firstRec; rec <= lastRec; rec++) {
      try {
        const p2 = (sfi << 3) | 0x04;
        const rd = await drv.inDataExchange(tg, new Uint8Array([0x00, 0xB2, rec, p2, 0x00]), 1500);
        if (rd.status === 0 && rd.data.length >= 2 && rd.data[rd.data.length - 2] === 0x90) {
          out.recordsRead++;
          extractTags(parseBerTlv(rd.data.slice(0, -2)));
        }
      } catch {}
    }
  }

  drv.log.add(`EMV Public Data: AID=${out.aid}, PAN=${out.panMasked || 'N/A'}, Exp=${out.expiry || 'N/A'}`, { level: 'tag', category: 'tag' });
  return out;
}
