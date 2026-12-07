// Cryptographic & Security Smartcard Deep Inspectors (Read-Only ISO 7816-4)
// Supports: FIDO2 / CTAP2 (YubiKey/Titan/SoloKey), OpenPGP Card, NIST PIV, ICAO 9303 ePassport
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, fmtHexCompact, parseHex, concatBytes } from './constants.js';
import { parseBerTlv } from './iso7816.js';

function isSw9000(r) {
  return r && r.status === 0 && r.data.length >= 2 && r.data[r.data.length - 2] === 0x90 && r.data[r.data.length - 1] === 0x00;
}

function selectAidApdu(aidHex) {
  const aid = parseHex(aidHex);
  return concatBytes(new Uint8Array([0x00, 0xA4, 0x04, 0x00, aid.length]), aid, new Uint8Array([0x00]));
}

/**
 * Inspect a FIDO2 / CTAP2 / U2F security key via SELECT A0000006472F0001 + CTAP2 authenticatorGetInfo (0x04).
 */
export async function inspectFido2Card(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('A0000006472F0001'), 1200);
  if (!isSw9000(sel)) return null;
  const selectAscii = new TextDecoder('utf-8', { fatal: false }).decode(sel.data.slice(0, -2)).trim();
  const out = { protocol: selectAscii || 'FIDO2/U2F', versions: [], aaguid: '', rawInfoHex: '' };

  // Send CTAP2 authenticatorGetInfo (CLA=0x80, INS=0x10, P1=0x00, P2=0x00, Lc=0x01, Data=0x04, Le=0x00)
  try {
    const info = await drv.inDataExchange(tg, parseHex('80100000010400'), 1500);
    if (isSw9000(info) && info.data.length > 3 && info.data[0] === 0x00) {
      const cbor = info.data.slice(1, -2);
      out.rawInfoHex = fmtHex(cbor.slice(0, 48));
      const textScan = new TextDecoder('latin1').decode(cbor);
      for (const ver of ['FIDO_2_1', 'FIDO_2_1_PRE', 'FIDO_2_0', 'U2F_V2']) {
        if (textScan.includes(ver)) out.versions.push(ver);
      }
      // Look for CBOR key 0x03 followed by 16-byte bstr (0x50 <16 bytes>) = AAGUID
      for (let i = 0; i + 18 <= cbor.length; i++) {
        if (cbor[i] === 0x03 && cbor[i + 1] === 0x50) {
          const g = fmtHexCompact(cbor.slice(i + 2, i + 18)).toLowerCase();
          out.aaguid = `${g.slice(0, 8)}-${g.slice(8, 12)}-${g.slice(12, 16)}-${g.slice(16, 20)}-${g.slice(20, 32)}`;
          break;
        }
      }
    }
  } catch {}
  return out;
}

/**
 * Inspect an OpenPGP Smartcard (AID D27600012401): Cardholder Name (0065) & Key Fingerprints (006E).
 */
export async function inspectOpenPgpCard(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('D27600012401'), 1200);
  if (!isSw9000(sel)) return null;
  const out = { present: true, cardholder: '', language: '', signFp: '', decFp: '', authFp: '' };

  const walk = (nodes, fn) => {
    for (const n of nodes) {
      fn(n);
      if (n.children && n.children.length) walk(n.children, fn);
    }
  };

  // GET DATA 0x0065 (Cardholder Related Data)
  try {
    const r65 = await drv.inDataExchange(tg, parseHex('00CA006500'), 1200);
    if (isSw9000(r65)) {
      walk(parseBerTlv(r65.data.slice(0, -2)), (n) => {
        if (n.tag === '5B') out.cardholder = new TextDecoder('utf-8', { fatal: false }).decode(n.value).replace(/<</g, ', ').replace(/</g, ' ').trim();
        if (n.tag === '5F2D') out.language = new TextDecoder('utf-8', { fatal: false }).decode(n.value).trim();
      });
    }
  } catch {}

  // GET DATA 0x006E (Application Related Data -> Tag C5 = 60-byte concatenated Sign/Dec/Auth fingerprints)
  try {
    const r6e = await drv.inDataExchange(tg, parseHex('00CA006E00'), 1500);
    if (isSw9000(r6e)) {
      walk(parseBerTlv(r6e.data.slice(0, -2)), (n) => {
        if (n.tag === 'C5' && n.value.length >= 60) {
          out.signFp = fmtHexCompact(n.value.slice(0, 20));
          out.decFp = fmtHexCompact(n.value.slice(20, 40));
          out.authFp = fmtHexCompact(n.value.slice(40, 60));
        }
      });
    }
  } catch {}

  return out;
}

/**
 * Inspect a NIST SP 800-73 PIV Smartcard (AID A000000308): CHUID (5FC102) & Discovery (7E).
 */
export async function inspectPivCard(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('A000000308'), 1200);
  if (!isSw9000(sel)) return null;
  const out = { present: true, guid: '', expiry: '', label: '' };

  try {
    const tlvSel = parseBerTlv(sel.data.slice(0, -2));
    const find = (nodes, tag) => {
      for (const n of nodes) {
        if (n.tag === tag) return n;
        const c = n.children && find(n.children, tag);
        if (c) return c;
      }
      return null;
    };
    const lbl = find(tlvSel, '50');
    if (lbl) out.label = new TextDecoder('utf-8', { fatal: false }).decode(lbl.value).trim();
  } catch {}

  // GET DATA CHUID (00 CB 3F FF 05 5C 03 5F C1 02 00)
  try {
    const chuid = await drv.inDataExchange(tg, parseHex('00CB3FFF055C035FC10200'), 1500);
    if (isSw9000(chuid)) {
      const nodes = parseBerTlv(chuid.data.slice(0, -2));
      const scan = (list) => {
        for (const n of list) {
          if (n.tag === '53' && n.value.length >= 2) {
            try { scan(parseBerTlv(n.value)); } catch {}
          }
          if (n.tag === '34' && n.value.length >= 16) out.guid = fmtHexCompact(n.value.slice(0, 16));
          if (n.tag === '35' && n.value.length >= 8) out.expiry = new TextDecoder('ascii', { fatal: false }).decode(n.value.slice(0, 8));
          if (n.children && n.children.length) scan(n.children);
        }
      };
      scan(nodes);
    }
  } catch {}
  return out;
}

/**
 * Read-only ICAO 9303 ePassport / eMRTD probe (AID A0000002471001 + EF.CardAccess 011C).
 * Does NOT read personal biometric data (requires MRZ BAC/PACE key).
 */
export async function inspectEPassportCard(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('A0000002471001'), 1200);
  if (!isSw9000(sel)) return null;
  const out = { present: true, paceSupported: false, cardAccessHex: '' };
  try {
    // Select EF.CardAccess (FID 011C) via P1=02 P2=0C
    const sCa = await drv.inDataExchange(tg, parseHex('00A4020C02011C'), 1000);
    if (isSw9000(sCa)) {
      const rd = await drv.inDataExchange(tg, parseHex('00B0000020'), 1000);
      if (isSw9000(rd) && rd.data.length > 2) {
        out.paceSupported = true;
        out.cardAccessHex = fmtHex(rd.data.slice(0, -2));
      }
    }
  } catch {}
  return out;
}

/**
 * Run all read-only cryptographic card inspectors on the currently selected ISO 14443-4 target.
 */
export async function inspectSecurityCardDeep(drv, tg) {
  const [fido2, openpgp, piv, epassport] = [
    await inspectFido2Card(drv, tg).catch(() => null),
    await inspectOpenPgpCard(drv, tg).catch(() => null),
    await inspectPivCard(drv, tg).catch(() => null),
    await inspectEPassportCard(drv, tg).catch(() => null),
  ];
  if (!fido2 && !openpgp && !piv && !epassport) return null;
  return { fido2, openpgp, piv, epassport };
}
