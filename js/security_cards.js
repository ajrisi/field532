// Cryptographic & Security Smartcard Deep Inspectors (Read-Only ISO 7816-4)
// Supports: FIDO2 / CTAP2 (CBOR + Offline AAGUID DB), OpenPGP Card, NIST PIV (CHUID + X.509 Cert),
// ICAO 9303 ePassport (PACE OIDs), HID iCLASS SEOS, and Calypso Transit.
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, fmtHexCompact, parseHex, concatBytes } from './constants.js';
import { parseBerTlv } from './iso7816.js';
import { sha256Hex } from './crypto_extra.js';

function isSw9000(r) {
  return r && r.status === 0 && r.data.length >= 2 && r.data[r.data.length - 2] === 0x90 && r.data[r.data.length - 1] === 0x00;
}

function selectAidApdu(aidHex) {
  const aid = parseHex(aidHex);
  return concatBytes(new Uint8Array([0x00, 0xA4, 0x04, 0x00, aid.length]), aid, new Uint8Array([0x00]));
}

/**
 * Send an ISO 7816-4 APDU and transparently chain 61 XX GET RESPONSE (00 C0 00 00 XX) frames.
 */
async function sendApduChained(drv, tg, apdu, timeoutMs = 1500, maxChunks = 16) {
  let r = await drv.inDataExchange(tg, apdu, timeoutMs);
  if (!r || r.status !== 0 || r.data.length < 2) return { ok: false, data: new Uint8Array(0), sw: 0 };
  const chunks = [];
  let count = 0;
  while (count++ < maxChunks) {
    const sw1 = r.data[r.data.length - 2];
    const sw2 = r.data[r.data.length - 1];
    chunks.push(r.data.slice(0, -2));
    if (sw1 === 0x61) {
      r = await drv.inDataExchange(tg, new Uint8Array([0x00, 0xC0, 0x00, 0x00, sw2]), timeoutMs);
      if (!r || r.status !== 0 || r.data.length < 2) return { ok: false, data: concatBytes(...chunks), sw: 0 };
    } else {
      return { ok: sw1 === 0x90 && sw2 === 0x00, data: concatBytes(...chunks), sw: (sw1 << 8) | sw2 };
    }
  }
  return { ok: false, data: concatBytes(...chunks), sw: 0 };
}

// ============================================================================
// Pure-JS CBOR Decoder & Offline FIDO2 AAGUID Database
// ============================================================================

export const OFFLINE_FIDO2_AAGUIDS = {
  '2fc0579f-8113-47ea-b116-bb5a8db9202a': 'Yubico YubiKey 5 NFC / 5C NFC',
  'cb69481e-8ff7-4039-93ec-0a2729a154a8': 'Yubico YubiKey 5 Series',
  'c5ef55ff-ad9a-4b9f-b580-adebafe026d0': 'Yubico YubiKey 5 FIPS Series',
  '73bb0cd4-e502-49b8-9c6f-b59445bf720b': 'Yubico YubiKey 5 FIPS NFC',
  'fa2b99dc-9e39-4257-8f92-4a30d23c4118': 'Yubico YubiKey 5 Series (v5.2+)',
  'd8522d9f-575b-4866-88a9-ba99fa02f35b': 'Yubico YubiKey Bio',
  'f8a011f3-8c0a-4d15-8006-17111f9edc7d': 'Yubico Security Key NFC',
  '149a2021-8ef6-4133-96b8-81f8d5b7f1f5': 'Yubico Security Key C NFC',
  'b92c3f9a-c014-4056-887f-140a2501163b': 'Yubico Security Key NFC (Enterprise)',
  '42b4fb4a-2866-43b2-9bf7-6c6669c2e5d3': 'Google Titan Security Key (NFC)',
  'bb85d193-f811-4430-8837-949b218995a7': 'Google Titan Security Key v2 (USB-C NFC)',
  '8876631b-d4a0-427f-5773-0ec71c9e0279': 'SoloKeys Solo v2 (NFC)',
  'a090127c-0026-4a76-b285-9e3e860e8c27': 'Nitrokey 3 NFC',
  '0bb43545-fd2c-4185-87dd-feb0b2916ace': 'Feitian ePass FIDO2 NFC',
  '77010bd7-212a-4fc9-b236-d2ca5e9d4084': 'Feitian BioPass FIDO2',
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': 'Windows Hello / Platform Authenticator',
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': 'Apple iCloud Keychain / Passkey',
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': 'Google Password Manager / Android',
  '00000000-0000-0000-0000-000000000000': 'Unattested / Generic FIDO2 Authenticator',
};

export function decodeCbor(bytes) {
  let pos = 0;
  const readLen = (ai) => {
    if (ai < 24) return ai;
    if (ai === 24) return bytes[pos++];
    if (ai === 25) { const v = (bytes[pos] << 8) | bytes[pos + 1]; pos += 2; return v; }
    if (ai === 26) {
      const v = ((bytes[pos] << 24) >>> 0) + (bytes[pos + 1] << 16) + (bytes[pos + 2] << 8) + bytes[pos + 3];
      pos += 4;
      return v;
    }
    return 0;
  };
  const readItem = () => {
    if (pos >= bytes.length) return undefined;
    const head = bytes[pos++];
    const mt = head >> 5;
    const ai = head & 0x1F;
    if (mt === 0) return readLen(ai);
    if (mt === 1) return -1 - readLen(ai);
    if (mt === 2) {
      const n = readLen(ai);
      const sl = bytes.slice(pos, pos + n);
      pos += n;
      return sl;
    }
    if (mt === 3) {
      const n = readLen(ai);
      const txt = new TextDecoder('utf-8', { fatal: false }).decode(bytes.slice(pos, pos + n));
      pos += n;
      return txt;
    }
    if (mt === 4) {
      const n = readLen(ai);
      const arr = [];
      for (let i = 0; i < n && pos < bytes.length; i++) arr.push(readItem());
      return arr;
    }
    if (mt === 5) {
      const n = readLen(ai);
      const obj = {};
      for (let i = 0; i < n && pos < bytes.length; i++) {
        const k = readItem();
        const v = readItem();
        obj[String(k)] = v;
      }
      return obj;
    }
    if (mt === 6) { readLen(ai); return readItem(); }
    if (mt === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22 || ai === 23) return null;
      if (ai === 24) { pos++; return null; }
      if (ai === 25) { pos += 2; return null; }
      if (ai === 26) { pos += 4; return null; }
      if (ai === 27) { pos += 8; return null; }
    }
    return null;
  };
  return readItem();
}

function formatAaguid(b16) {
  if (!b16 || b16.length !== 16) return '';
  const g = fmtHexCompact(b16).toLowerCase();
  return `${g.slice(0, 8)}-${g.slice(8, 12)}-${g.slice(12, 16)}-${g.slice(16, 20)}-${g.slice(20, 32)}`;
}

/**
 * Inspect a FIDO2 / CTAP2 / U2F security key via SELECT A0000006472F0001 + CTAP2 authenticatorGetInfo (0x04).
 */
export async function inspectFido2Card(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('A0000006472F0001'), 1200);
  if (!isSw9000(sel)) return null;
  const selectAscii = new TextDecoder('utf-8', { fatal: false }).decode(sel.data.slice(0, -2)).trim();
  const out = {
    protocol: selectAscii || 'FIDO2/U2F',
    versions: [],
    extensions: [],
    aaguid: '',
    hardwareModel: '',
    options: null,
    maxMsgSize: null,
    firmwareVersion: null,
    rawInfoHex: '',
  };

  try {
    const info = await sendApduChained(drv, tg, parseHex('80100000010400'), 1500);
    if (info.ok && info.data.length > 1 && info.data[0] === 0x00) {
      const cbor = info.data.slice(1);
      out.rawInfoHex = fmtHex(cbor.slice(0, 48));
      try {
        const map = decodeCbor(cbor);
        if (map && typeof map === 'object') {
          if (Array.isArray(map['1'])) out.versions = map['1'].map(String);
          if (Array.isArray(map['2'])) out.extensions = map['2'].map(String);
          if (map['3'] instanceof Uint8Array && map['3'].length === 16) {
            out.aaguid = formatAaguid(map['3']);
            out.hardwareModel = OFFLINE_FIDO2_AAGUIDS[out.aaguid] || '';
          }
          if (map['4'] && typeof map['4'] === 'object') out.options = map['4'];
          if (typeof map['5'] === 'number') out.maxMsgSize = map['5'];
          if (typeof map['14'] === 'number') out.firmwareVersion = map['14'];
        }
      } catch {}
      // Fallback text scan if CBOR was partial/truncated
      if (!out.versions.length) {
        const textScan = new TextDecoder('latin1').decode(cbor);
        for (const ver of ['FIDO_2_1', 'FIDO_2_1_PRE', 'FIDO_2_0', 'U2F_V2']) {
          if (textScan.includes(ver)) out.versions.push(ver);
        }
      }
      if (!out.aaguid) {
        for (let i = 0; i + 18 <= cbor.length; i++) {
          if (cbor[i] === 0x03 && cbor[i + 1] === 0x50) {
            out.aaguid = formatAaguid(cbor.slice(i + 2, i + 18));
            out.hardwareModel = OFFLINE_FIDO2_AAGUIDS[out.aaguid] || '';
            break;
          }
        }
      }
    }
  } catch {}
  return out;
}

// ============================================================================
// Pure-JS ASN.1 DER Reader & X.509 Public Certificate Parser (for NIST PIV)
// ============================================================================

function decodeAsn1Oid(bytes) {
  if (!bytes || !bytes.length) return '';
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let val = 0;
  for (let i = 1; i < bytes.length; i++) {
    val = (val << 7) | (bytes[i] & 0x7F);
    if ((bytes[i] & 0x80) === 0) { parts.push(val); val = 0; }
  }
  return parts.join('.');
}

function parseAsn1Der(bytes, start = 0, end = bytes.length) {
  const nodes = [];
  let pos = start;
  while (pos < end) {
    const tag = bytes[pos++];
    if (pos >= end) break;
    let len = bytes[pos++];
    if (len & 0x80) {
      const n = len & 0x7F;
      if (n === 0 || n > 4 || pos + n > end) break;
      len = 0;
      for (let i = 0; i < n; i++) len = (len << 8) | bytes[pos++];
    }
    if (pos + len > end) break;
    const valStart = pos;
    const valEnd = pos + len;
    const constructed = Boolean(tag & 0x20);
    const node = {
      tag,
      value: bytes.slice(valStart, valEnd),
      children: constructed ? parseAsn1Der(bytes, valStart, valEnd) : [],
    };
    nodes.push(node);
    pos = valEnd;
  }
  return nodes;
}

const X509_ATTR_OIDS = {
  '2.5.4.3': 'CN',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '2.5.4.6': 'C',
};

const X509_KEY_OIDS = {
  '1.2.840.113549.1.1.1': 'RSA',
  '1.2.840.10045.2.1': 'ECDSA',
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.101.112': 'Ed25519',
};

function parseX509Name(seqNode) {
  if (!seqNode || !seqNode.children) return '';
  const parts = [];
  for (const rdn of seqNode.children) {
    for (const atv of (rdn.children || [])) {
      if (atv.children && atv.children.length >= 2 && atv.children[0].tag === 0x06) {
        const oid = decodeAsn1Oid(atv.children[0].value);
        const k = X509_ATTR_OIDS[oid];
        if (k) {
          const v = new TextDecoder('utf-8', { fatal: false }).decode(atv.children[1].value).trim();
          parts.push(`${k}=${v}`);
        }
      }
    }
  }
  return parts.join(', ');
}

function parseX509Time(node) {
  if (!node || !node.value) return '';
  const s = new TextDecoder('ascii', { fatal: false }).decode(node.value);
  if (node.tag === 0x17 && s.length >= 12) {
    const yy = Number(s.slice(0, 2));
    const yr = yy >= 50 ? 1900 + yy : 2000 + yy;
    return `${yr}-${s.slice(2, 4)}-${s.slice(4, 6)}`;
  }
  if (node.tag === 0x18 && s.length >= 8) {
    return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}`;
  }
  return s;
}

/**
 * Pure-JS offline X.509 DER public certificate metadata parser (Subject, Issuer, Validity, Key Algo, SHA-256).
 */
export function parseX509CertificateDer(derBytes) {
  if (!derBytes || derBytes.length < 32 || derBytes[0] !== 0x30) return null;
  const top = parseAsn1Der(derBytes);
  if (!top.length || !top[0].children.length) return null;
  const tbs = top[0].children[0];
  if (!tbs || tbs.tag !== 0x30 || tbs.children.length < 6) return null;

  let idx = 0;
  if (tbs.children[0].tag === 0xA0) idx = 1; // Optional explicit [0] version
  const serialNode = tbs.children[idx];
  const issuerNode = tbs.children[idx + 2];
  const validityNode = tbs.children[idx + 3];
  const subjectNode = tbs.children[idx + 4];
  const spkiNode = tbs.children[idx + 5];

  const keyOids = [];
  if (spkiNode && spkiNode.children && spkiNode.children[0]) {
    for (const c of (spkiNode.children[0].children || [])) {
      if (c.tag === 0x06) {
        const o = decodeAsn1Oid(c.value);
        keyOids.push(X509_KEY_OIDS[o] || o);
      }
    }
  }

  return {
    serial: serialNode ? fmtHexCompact(serialNode.value) : '',
    issuer: parseX509Name(issuerNode),
    subject: parseX509Name(subjectNode),
    notBefore: validityNode?.children?.[0] ? parseX509Time(validityNode.children[0]) : '',
    notAfter: validityNode?.children?.[1] ? parseX509Time(validityNode.children[1]) : '',
    keyAlgo: keyOids.join(' / ') || 'Unknown',
    sha256Thumbprint: sha256Hex(derBytes).toUpperCase(),
    derBytesLen: derBytes.length,
  };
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

  try {
    const r65 = await sendApduChained(drv, tg, parseHex('00CA006500'), 1200);
    if (r65.ok) {
      walk(parseBerTlv(r65.data), (n) => {
        if (n.tag === '5B') out.cardholder = new TextDecoder('utf-8', { fatal: false }).decode(n.value).replace(/<</g, ', ').replace(/</g, ' ').trim();
        if (n.tag === '5F2D') out.language = new TextDecoder('utf-8', { fatal: false }).decode(n.value).trim();
      });
    }
  } catch {}

  try {
    const r6e = await sendApduChained(drv, tg, parseHex('00CA006E00'), 1500);
    if (r6e.ok) {
      walk(parseBerTlv(r6e.data), (n) => {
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
 * Inspect a NIST SP 800-73 PIV Smartcard (AID A000000308): CHUID (5FC102) & Public X.509 Auth Cert (5FC105).
 */
export async function inspectPivCard(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('A000000308'), 1200);
  if (!isSw9000(sel)) return null;
  const out = { present: true, guid: '', expiry: '', label: '', cert: null };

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

  // GET DATA CHUID (5FC102)
  try {
    const chuid = await sendApduChained(drv, tg, parseHex('00CB3FFF055C035FC10200'), 1500);
    if (chuid.ok) {
      const nodes = parseBerTlv(chuid.data);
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

  // GET DATA X.509 Certificate for PIV Authentication (5FC105, public, no PIN)
  try {
    const certResp = await sendApduChained(drv, tg, parseHex('00CB3FFF055C035FC10500'), 1500, 24);
    if (certResp.ok && certResp.data.length > 32) {
      let certBytes = null;
      let compressed = false;
      const walkCert = (list) => {
        for (const n of list) {
          if (n.tag === '53' && n.value.length >= 2) {
            try { walkCert(parseBerTlv(n.value)); } catch {}
          }
          if (n.tag === '70' && n.value.length > 32) certBytes = n.value;
          if (n.tag === '71' && n.value.length >= 1 && n.value[0] === 0x01) compressed = true;
          if (n.children && n.children.length) walkCert(n.children);
        }
      };
      walkCert(parseBerTlv(certResp.data));
      if (certBytes && !compressed) {
        out.cert = parseX509CertificateDer(certBytes);
      } else if (certBytes && compressed) {
        out.cert = { compressed: true, derBytesLen: certBytes.length, sha256Thumbprint: sha256Hex(certBytes).toUpperCase() };
      }
    }
  } catch {}
  return out;
}

// ============================================================================
// ICAO 9303 ePassport PACE OID Decoder + HID SEOS & Calypso Public Inspectors
// ============================================================================

const PACE_OIDS = {
  '0.4.0.127.0.7.2.2.4.1.1': 'id-PACE-DH-GM-3DES-CBC-CBC',
  '0.4.0.127.0.7.2.2.4.1.2': 'id-PACE-DH-GM-AES-CBC-CMAC-128',
  '0.4.0.127.0.7.2.2.4.1.3': 'id-PACE-DH-GM-AES-CBC-CMAC-192',
  '0.4.0.127.0.7.2.2.4.1.4': 'id-PACE-DH-GM-AES-CBC-CMAC-256',
  '0.4.0.127.0.7.2.2.4.2.1': 'id-PACE-ECDH-GM-3DES-CBC-CBC',
  '0.4.0.127.0.7.2.2.4.2.2': 'id-PACE-ECDH-GM-AES-CBC-CMAC-128',
  '0.4.0.127.0.7.2.2.4.2.3': 'id-PACE-ECDH-GM-AES-CBC-CMAC-192',
  '0.4.0.127.0.7.2.2.4.2.4': 'id-PACE-ECDH-GM-AES-CBC-CMAC-256',
  '0.4.0.127.0.7.2.2.4.3.2': 'id-PACE-DH-IM-AES-CBC-CMAC-128',
  '0.4.0.127.0.7.2.2.4.4.2': 'id-PACE-ECDH-IM-AES-CBC-CMAC-128',
  '0.4.0.127.0.7.2.2.4.4.4': 'id-PACE-ECDH-IM-AES-CBC-CMAC-256',
  '0.4.0.127.0.7.2.2.4.6.2': 'id-PACE-ECDH-CAM-AES-CBC-CMAC-128',
  '0.4.0.127.0.7.2.2.4.6.4': 'id-PACE-ECDH-CAM-AES-CBC-CMAC-256',
};

export function decodePaceCardAccess(bytes) {
  if (!bytes || bytes.length < 4) return [];
  const protocols = [];
  const walk = (nodes) => {
    for (const n of nodes) {
      if (n.tag === 0x06) {
        const oid = decodeAsn1Oid(n.value);
        if (PACE_OIDS[oid]) protocols.push({ oid, name: PACE_OIDS[oid] });
      }
      if (n.children && n.children.length) walk(n.children);
    }
  };
  try { walk(parseAsn1Der(bytes)); } catch {}
  return protocols;
}

/**
 * Read-only ICAO 9303 ePassport / eMRTD probe (AID A0000002471001 + EF.CardAccess 011C).
 */
export async function inspectEPassportCard(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('A0000002471001'), 1200);
  if (!isSw9000(sel)) return null;
  const out = { present: true, paceSupported: false, paceProtocols: [], cardAccessHex: '' };
  try {
    const sCa = await drv.inDataExchange(tg, parseHex('00A4020C02011C'), 1000);
    if (isSw9000(sCa)) {
      const rd = await drv.inDataExchange(tg, parseHex('00B0000040'), 1000);
      if (isSw9000(rd) && rd.data.length > 2) {
        const raw = rd.data.slice(0, -2);
        out.paceSupported = true;
        out.cardAccessHex = fmtHex(raw);
        out.paceProtocols = decodePaceCardAccess(raw);
      }
    }
  } catch {}
  return out;
}

/**
 * Read-only HID iCLASS SEOS Access Control applet probe (AID A000000440000101).
 */
export async function inspectSeosCard(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('A000000440000101'), 1200);
  if (!isSw9000(sel)) return null;
  const body = sel.data.slice(0, -2);
  return { present: true, aid: 'A000000440000101', fciHex: fmtHex(body) };
}

/**
 * Read-only Calypso Transit card probe (1TIC.ICA / Intercode) + public Environment (SFI 07) & Event (SFI 08).
 */
export async function inspectCalypsoCard(drv, tg) {
  for (const [aid, label] of [['315449432E494341', '1TIC.ICA (Calypso)'], ['A000000291A000000191', 'Intercode Calypso']]) {
    const sel = await drv.inDataExchange(tg, selectAidApdu(aid), 1200);
    if (!isSw9000(sel)) continue;
    const out = { present: true, aid, label, environmentHex: '', event1Hex: '' };
    try {
      // READ RECORD #1, SFI 0x07 (P2 = (7 << 3) | 4 = 0x3C)
      const env = await drv.inDataExchange(tg, parseHex('00B2013C00'), 1000);
      if (isSw9000(env) && env.data.length > 2) out.environmentHex = fmtHex(env.data.slice(0, -2));
    } catch {}
    try {
      // READ RECORD #1, SFI 0x08 (P2 = (8 << 3) | 4 = 0x44)
      const ev = await drv.inDataExchange(tg, parseHex('00B2014400'), 1000);
      if (isSw9000(ev) && ev.data.length > 2) out.event1Hex = fmtHex(ev.data.slice(0, -2));
    } catch {}
    return out;
  }
  return null;
}

/**
 * Run all read-only cryptographic & access-control smartcard inspectors on the selected ISO 14443-4 target.
 */
export async function inspectSecurityCardDeep(drv, tg) {
  const fido2 = await inspectFido2Card(drv, tg).catch(() => null);
  const openpgp = await inspectOpenPgpCard(drv, tg).catch(() => null);
  const piv = await inspectPivCard(drv, tg).catch(() => null);
  const epassport = await inspectEPassportCard(drv, tg).catch(() => null);
  const seos = await inspectSeosCard(drv, tg).catch(() => null);
  const calypso = await inspectCalypsoCard(drv, tg).catch(() => null);
  if (!fido2 && !openpgp && !piv && !epassport && !seos && !calypso) return null;
  return { fido2, openpgp, piv, epassport, seos, calypso };
}
