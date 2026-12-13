// Cryptographic & Security Smartcard Deep Inspectors (Read-Only ISO 7816-4)
// Supports: FIDO2 / CTAP2 (CBOR + Offline AAGUID DB), OpenPGP Card, NIST PIV (CHUID + X.509 Cert),
// ICAO 9303 ePassport (PACE OIDs), HID iCLASS SEOS, and Calypso Transit.
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, fmtHexCompact, parseHex, concatBytes, equalBytes } from './constants.js';
import { parseBerTlv } from './iso7816.js';
import { sha256Hex, sha1Bytes, aes128EncryptBlock, aes128CbcEncrypt, aes128CbcDecrypt, aes128Cmac } from './crypto_extra.js';
import { des3CbcEncrypt, des3CbcDecrypt, desRetailMac } from './des3.js';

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
  const selBody = sel.data.slice(0, -2);
  const selectAscii = new TextDecoder('utf-8', { fatal: false }).decode(selBody).trim();
  const out = {
    protocol: selectAscii || 'FIDO2/U2F',
    selectHex: fmtHex(selBody),
    versions: [],
    extensions: [],
    aaguid: '',
    hardwareModel: '',
    options: null,
    maxMsgSize: null,
    pinUvAuthProtocols: null,
    maxCredentialCountInList: null,
    maxCredentialIdLength: null,
    transports: null,
    algorithms: null,
    firmwareVersion: null,
    rawInfoHex: '',
    cborHex: '',
  };

  try {
    const info = await sendApduChained(drv, tg, parseHex('80100000010400'), 1500);
    if (info.ok && info.data.length > 1 && info.data[0] === 0x00) {
      const cbor = info.data.slice(1);
      const fullCborHex = fmtHex(cbor);
      out.rawInfoHex = fullCborHex;
      out.cborHex = fullCborHex;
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
          if (Array.isArray(map['6'])) out.pinUvAuthProtocols = map['6'].filter((x) => typeof x === 'number');
          if (typeof map['7'] === 'number') out.maxCredentialCountInList = map['7'];
          if (typeof map['8'] === 'number') out.maxCredentialIdLength = map['8'];
          if (Array.isArray(map['9'])) out.transports = map['9'].map(String);
          if (Array.isArray(map['10'])) out.algorithms = map['10'];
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
    derHex: fmtHex(derBytes),
  };
}

/**
 * Inspect an OpenPGP Smartcard (AID D27600012401): Cardholder Name (0065) & Key Fingerprints (006E).
 */
export async function inspectOpenPgpCard(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('D27600012401'), 1200);
  if (!isSw9000(sel)) return null;
  const out = {
    present: true,
    fciHex: fmtHex(sel.data.slice(0, -2)),
    cardholder: '',
    language: '',
    signFp: '',
    decFp: '',
    authFp: '',
    do0065Hex: '',
    do006EHex: '',
  };

  const walk = (nodes, fn) => {
    for (const n of nodes) {
      fn(n);
      if (n.children && n.children.length) walk(n.children, fn);
    }
  };

  try {
    const r65 = await sendApduChained(drv, tg, parseHex('00CA006500'), 1200);
    if (r65.ok) {
      out.do0065Hex = fmtHex(r65.data);
      walk(parseBerTlv(r65.data), (n) => {
        if (n.tag === '5B') out.cardholder = new TextDecoder('utf-8', { fatal: false }).decode(n.value).replace(/<</g, ', ').replace(/</g, ' ').trim();
        if (n.tag === '5F2D') out.language = new TextDecoder('utf-8', { fatal: false }).decode(n.value).trim();
      });
    }
  } catch {}

  try {
    const r6e = await sendApduChained(drv, tg, parseHex('00CA006E00'), 1500);
    if (r6e.ok) {
      out.do006EHex = fmtHex(r6e.data);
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
  const out = { present: true, fciHex: fmtHex(sel.data.slice(0, -2)), guid: '', expiry: '', label: '', chuidHex: '', certContainerHex: '', cert: null };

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
      out.chuidHex = fmtHex(chuid.data);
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
      out.certContainerHex = fmtHex(certResp.data);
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
        out.cert = {
          compressed: true,
          derBytesLen: certBytes.length,
          derHex: fmtHex(certBytes),
          sha256Thumbprint: sha256Hex(certBytes).toUpperCase(),
        };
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
  const out = { present: false, lds1FciHex: '', paceSupported: false, paceProtocols: [], cardAccessHex: '' };
  const readCardAccess = async () => {
    const sCa = await drv.inDataExchange(tg, parseHex('00A4020C02011C'), 1000);
    if (!isSw9000(sCa)) return false;
    let rd = await drv.inDataExchange(tg, parseHex('00B0000040'), 1000);
    // Handle ISO 7816-4 SW1=0x6C (wrong Le -> retry with exact SW2) and SW=0x6282 (EOF reached)
    if (rd.status === 0 && rd.data.length === 2 && rd.data[0] === 0x6C) {
      rd = await drv.inDataExchange(tg, new Uint8Array([0x00, 0xB0, 0x00, 0x00, rd.data[1]]), 1000);
    }
    const isOkOrEof = (r) => r.status === 0 && r.data.length > 2 && (
      (r.data[r.data.length - 2] === 0x90 && r.data[r.data.length - 1] === 0x00) ||
      (r.data[r.data.length - 2] === 0x62 && r.data[r.data.length - 1] === 0x82)
    );
    if (isOkOrEof(rd)) {
      const chunks = [rd.data.slice(0, -2)];
      let reachedEof = rd.data[rd.data.length - 2] === 0x62 || chunks[0].length < 0x40;
      let off = chunks[0].length;
      while (!reachedEof && off < 512) {
        let more = await drv.inDataExchange(tg, new Uint8Array([0x00, 0xB0, (off >>> 8) & 0xFF, off & 0xFF, 0x40]), 1000);
        if (more.status === 0 && more.data.length === 2 && more.data[0] === 0x6C && more.data[1] > 0) {
          more = await drv.inDataExchange(tg, new Uint8Array([0x00, 0xB0, (off >>> 8) & 0xFF, off & 0xFF, more.data[1]]), 1000);
        }
        if (!isOkOrEof(more)) break;
        const piece = more.data.slice(0, -2);
        if (!piece.length) break;
        chunks.push(piece);
        off += piece.length;
        if (more.data[more.data.length - 2] === 0x62 || piece.length < 0x40) reachedEof = true;
      }
      const raw = concatBytes(...chunks);
      out.paceSupported = true;
      out.cardAccessHex = fmtHex(raw);
      out.paceProtocols = decodePaceCardAccess(raw);
      return true;
    }
    return false;
  };

  // Per ICAO Doc 9303 Part 11, EF.CardAccess (011C) resides in MF (3F00); try before selecting LDS1
  let gotCa = false;
  try { gotCa = await readCardAccess(); } catch {}

  const sel = await drv.inDataExchange(tg, selectAidApdu('A0000002471001'), 1200);
  if (!isSw9000(sel)) return gotCa ? { ...out, present: true } : null;
  out.present = true;
  out.lds1FciHex = fmtHex(sel.data.slice(0, -2));

  // Fallback: some cards also expose 011C after selecting LDS1
  if (!gotCa) {
    try { await readCardAccess(); } catch {}
  }
  return out;
}

/**
 * Read-only HID iCLASS SEOS Access Control applet probe (AID A000000440000101).
 */
export async function inspectSeosCard(drv, tg) {
  for (const aid of ['A0000004400001010001', 'A000000440000101']) {
    const sel = await drv.inDataExchange(tg, selectAidApdu(aid), 1200);
    if (!isSw9000(sel)) continue;
    const body = sel.data.slice(0, -2);
    const oids = [];
    try {
      const walkOids = (nodes) => {
        for (const n of (nodes || [])) {
          if (n.tag === 0x06) oids.push(decodeAsn1Oid(n.value));
          if (n.children && n.children.length) walkOids(n.children);
        }
      };
      walkOids(parseAsn1Der(body));
    } catch {}
    return {
      present: true,
      aid,
      oids,
      diversification: 'CMAC-AES-128 / Seos ADF',
      fciHex: fmtHex(body),
    };
  }
  return null;
}

// ============================================================================
// Transit & Mobile Wallet Smartcards: OSPT CIPURSE, Apple VAS, Google Smart Tap, CEPAS, T-money
// ============================================================================

/**
 * Inspect an OSPT CIPURSE V2 (CIPURSE-L / S / T) transit/access smartcard.
 */
export async function inspectCipurseCard(drv, tg) {
  for (const [aid, profileHint] of [
    ['4144204631', 'CIPURSE ADF (AD F1)'],
    ['A0000005070100', 'OSPT CIPURSE Manager'],
    ['D276000060', 'CIPURSE Transit ADF'],
  ]) {
    const sel = await drv.inDataExchange(tg, selectAidApdu(aid), 1000);
    if (!isSw9000(sel)) continue;
    const fci = sel.data.slice(0, -2);
    let infoHex = '';
    try {
      // Probe EF.IDInfo (2FF7) in MF/ADF
      const sInfo = await drv.inDataExchange(tg, parseHex('00A40000022FF7'), 800);
      if (isSw9000(sInfo)) {
        const rd = await drv.inDataExchange(tg, parseHex('00B0000010'), 800);
        if (isSw9000(rd) && rd.data.length > 2) infoHex = fmtHex(rd.data.slice(0, -2));
      }
    } catch {}
    return {
      present: true,
      aid,
      profile: profileHint,
      cipher: 'AES-128 (OSPT CIPURSE Rev2)',
      fciHex: fmtHex(fci),
      infoHex,
    };
  }
  return null;
}

/**
 * Derive OSPT CIPURSE V2 3-pass AES-128 session key k0 and cryptograms cP (terminal->PICC) & cT (PICC->terminal).
 */
export function deriveCipurseSessionAndCryptograms({ keyBytes, rp16, rP6, rT16, rT6 }) {
  if (keyBytes.length !== 16 || rp16.length !== 16 || rP6.length !== 6 || rT16.length !== 16 || rT6.length !== 6) {
    throw new Error('CIPURSE auth requires 16B key, 16B Rp, 6B rP, 16B RT, and 6B rT');
  }
  // Pad 6B nonces into 16B derivation block: [0x00*4, rP(6), rT(6)] -> AES-128(K, pad) XOR pad -> k0
  const padBlock = concatBytes(new Uint8Array(4), rP6, rT6);
  const encPad = aes128CbcEncrypt(padBlock, keyBytes, new Uint8Array(16));
  const k0 = new Uint8Array(16);
  for (let i = 0; i < 16; i++) k0[i] = encPad[i] ^ padBlock[i];
  const xoredChallenges = new Uint8Array(16);
  for (let i = 0; i < 16; i++) xoredChallenges[i] = rp16[i] ^ rT16[i];
  const cP = aes128CbcEncrypt(xoredChallenges, k0, new Uint8Array(16));
  const cT = aes128CbcEncrypt(rT16, k0, new Uint8Array(16));
  return { k0, cP, cT };
}

/**
 * Execute OSPT CIPURSE V2 3-pass AES-128 Mutual Authentication (00 84 GET CHALLENGE + 00 82 MUTUAL AUTH),
 * plus optional authenticated READ BINARY / UPDATE BINARY helpers.
 */
export async function authenticateCipurseAes(drv, tg, {
  aidHex = '4144204631',
  keyNo = 1,
  keyHex = '00000000000000000000000000000000',
  rT16Override = null,
  rT6Override = null,
} = {}) {
  const keyBytes = parseHex(keyHex);
  if (keyBytes.length !== 16) throw new Error('CIPURSE AES-128 key must be 16 bytes (32 hex chars)');
  if (aidHex) {
    const sel = await drv.inDataExchange(tg, selectAidApdu(aidHex), 1200);
    if (!isSw9000(sel)) throw new Error(`CIPURSE ADF SELECT (${aidHex}) failed`);
  }
  // GET CHALLENGE: 00 84 00 00 16 -> 22 bytes: Rp(16B) || rP(6B)
  const ch = await drv.inDataExchange(tg, parseHex('0084000016'), 1200);
  if (!isSw9000(ch) || ch.data.length < 24) {
    throw new Error('CIPURSE GET CHALLENGE (00 84 00 00 16) failed');
  }
  const rp16 = ch.data.slice(0, 16);
  const rP6 = ch.data.slice(16, 22);

  const rand = (n) => {
    const a = new Uint8Array(n);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(a);
    else for (let i = 0; i < n; i++) a[i] = (Math.random() * 256) | 0;
    return a;
  };
  const rT16 = rT16Override ? new Uint8Array(rT16Override) : rand(16);
  const rT6 = rT6Override ? new Uint8Array(rT6Override) : rand(6);
  const { k0, cP, cT } = deriveCipurseSessionAndCryptograms({ keyBytes, rp16, rP6, rT16, rT6 });

  // MUTUAL AUTHENTICATE: 00 82 00 <keyNo> 26 <cP(16) || RT(16) || rT(6)> 10 -> returns 16B cT + 9000
  const authPayload = concatBytes(cP, rT16, rT6);
  const authApdu = concatBytes(new Uint8Array([0x00, 0x82, 0x00, keyNo & 0xFF, 0x26]), authPayload, new Uint8Array([0x10]));
  const resp = await drv.inDataExchange(tg, authApdu, 1500);
  if (!isSw9000(resp) || resp.data.length < 18) {
    throw new Error('CIPURSE MUTUAL AUTHENTICATE (00 82) rejected (check AES key & keyNo)');
  }
  const gotCt = resp.data.slice(0, 16);
  if (!equalBytes(gotCt, cT)) {
    throw new Error('CIPURSE mutual authentication terminal cryptogram (cT) mismatch');
  }
  drv.log.add(`OSPT CIPURSE AES-128 mutual auth succeeded (AID ${aidHex}, Key #${keyNo})`, { level: 'tag', category: 'tag' });
  return {
    authenticated: true,
    aid: aidHex,
    keyNo,
    sessionKey: k0,
    sessionKeyHex: fmtHexCompact(k0),
    cPHex: fmtHexCompact(cP),
    cTHex: fmtHexCompact(cT),
  };
}

export async function cipurseReadFile(drv, tg, fileIdHex = '2FF7', length = 32) {
  const fid = parseHex(fileIdHex);
  if (fid.length === 2) {
    const s = await drv.inDataExchange(tg, concatBytes(new Uint8Array([0x00, 0xA4, 0x00, 0x00, 0x02]), fid), 1000);
    if (!isSw9000(s)) throw new Error(`CIPURSE SELECT EF ${fileIdHex} failed`);
  }
  const rd = await drv.inDataExchange(tg, new Uint8Array([0x00, 0xB0, 0x00, 0x00, length & 0xFF]), 1000);
  if (!isSw9000(rd)) throw new Error(`CIPURSE READ BINARY on EF ${fileIdHex} failed`);
  const data = rd.data.slice(0, -2);
  return { fileIdHex, length: data.length, data, hex: fmtHex(data) };
}

export async function cipurseWriteFile(drv, tg, fileIdHex = '0001', offset = 0, dataHex = '') {
  const payload = parseHex(dataHex);
  if (!payload.length) throw new Error('CIPURSE write payload cannot be empty');
  const fid = parseHex(fileIdHex);
  if (fid.length === 2) {
    const s = await drv.inDataExchange(tg, concatBytes(new Uint8Array([0x00, 0xA4, 0x00, 0x00, 0x02]), fid), 1000);
    if (!isSw9000(s)) throw new Error(`CIPURSE SELECT EF ${fileIdHex} failed`);
  }
  const apdu = concatBytes(
    new Uint8Array([0x00, 0xD6, (offset >>> 8) & 0xFF, offset & 0xFF, payload.length & 0xFF]),
    payload,
  );
  const wr = await drv.inDataExchange(tg, apdu, 1000);
  if (!isSw9000(wr)) throw new Error(`CIPURSE UPDATE BINARY on EF ${fileIdHex} failed`);
  return { fileIdHex, offset, bytesWritten: payload.length };
}

/**
 * Build Apple Wallet VAS GET VAS DATA (80 CA 01 01) APDU with SHA-256 Merchant ID hash (TLV 9F25).
 */
export function buildAppleVasGetDataApdu(merchantId = 'pass.com.field532.demo') {
  const mHash = parseHex(sha256Hex(String(merchantId || '')));
  // 9F22 (2B version 0100) + 9F25 (32B SHA-256 merchantId) + 9F28 (4B terminal nonce) + 9F26 (2B terminal capabilities 0000)
  const tlv = concatBytes(
    parseHex('9F22020100'),
    new Uint8Array([0x9F, 0x25, 0x20]), mHash,
    parseHex('9F280411223344'),
    parseHex('9F26020000'),
  );
  return concatBytes(new Uint8Array([0x80, 0xCA, 0x01, 0x01, tlv.length]), tlv, new Uint8Array([0x00]));
}

/**
 * Probe Apple Wallet VAS (SELECT OSE.VAS.01 = 4F53452E5641532E3031).
 */
export async function inspectAppleVasCard(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('4F53452E5641532E3031'), 900);
  if (!isSw9000(sel)) return null;
  const fci = sel.data.slice(0, -2);
  let label = 'OSE.VAS.01';
  let version = '';
  let nonceHex = '';
  let capabilitiesHex = '';
  try {
    const walk = (nodes) => {
      for (const n of (nodes || [])) {
        if (n.tag === '50') label = new TextDecoder('utf-8', { fatal: false }).decode(n.value).trim() || label;
        if (n.tag === '9F21') version = fmtHexCompact(n.value);
        if (n.tag === '9F24') nonceHex = fmtHexCompact(n.value);
        if (n.tag === '9F23') capabilitiesHex = fmtHexCompact(n.value);
        if (n.children && n.children.length) walk(n.children);
      }
    };
    walk(parseBerTlv(fci));
  } catch {}
  // Only classify as Apple VAS if label/tags indicate VAS (Google Smart Tap OSE uses distinct tags if sharing OSE)
  if (label.toUpperCase().includes('SMARTTAP')) return null;
  return {
    present: true,
    protocol: 'Apple Wallet VAS',
    aid: '4F53452E5641532E3031',
    label,
    version: version || '0100',
    nonceHex,
    capabilitiesHex,
    fciHex: fmtHex(fci),
  };
}

/**
 * Probe Google Wallet Smart Tap 2.1 (AID A000000476D0000111).
 */
export async function inspectGoogleSmartTapCard(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('A000000476D0000111'), 900);
  if (!isSw9000(sel)) return null;
  const fci = sel.data.slice(0, -2);
  let minVer = '';
  let maxVer = '';
  try {
    const walk = (nodes) => {
      for (const n of (nodes || [])) {
        if (n.tag === 'DF62' || n.tag === '9F21') minVer = fmtHexCompact(n.value);
        if (n.tag === 'DF6D') maxVer = fmtHexCompact(n.value);
        if (n.children && n.children.length) walk(n.children);
      }
    };
    walk(parseBerTlv(fci));
  } catch {}
  return {
    present: true,
    protocol: 'Google Wallet Smart Tap 2.1',
    aid: 'A000000476D0000111',
    minVersion: minVer || '0200',
    maxVersion: maxVer || '0201',
    fciHex: fmtHex(fci),
  };
}

function cepasDaysToIsoDate(daysSince1995) {
  const baseMs = Date.UTC(1995, 0, 1);
  const d = new Date(baseMs + daysSince1995 * 86400000);
  return d.toISOString().slice(0, 10);
}

export function parseCepasPurseRecord(bytes) {
  if (!bytes || bytes.length < 40) return null;
  const cepVer = bytes[0];
  const purseStatus = bytes[1];
  // 24-bit signed big-endian Purse Balance in SGD cents (bytes 2..4)
  let bal = (bytes[2] << 16) | (bytes[3] << 8) | bytes[4];
  if (bal & 0x800000) bal -= 0x1000000;
  let autoLoad = (bytes[5] << 16) | (bytes[6] << 8) | bytes[7];
  if (autoLoad & 0x800000) autoLoad -= 0x1000000;
  const can = fmtHexCompact(bytes.slice(8, 16));
  const csnHex = fmtHexCompact(bytes.slice(16, 24));
  const expDays = (bytes[24] << 8) | bytes[25];
  const creDays = (bytes[26] << 8) | bytes[27];
  return {
    cepVersion: cepVer,
    purseStatus,
    balanceCents: bal,
    balanceSgd: `SGD ${(bal / 100).toFixed(2)}`,
    balanceFormatted: `SGD ${(bal / 100).toFixed(2)}`,
    autoLoadCents: autoLoad,
    can,
    csnHex,
    expiryDate: expDays > 0 ? cepasDaysToIsoDate(expDays) : '',
    creationDate: creDays > 0 ? cepasDaysToIsoDate(creDays) : '',
    rawHex: fmtHex(bytes),
    purseHex: fmtHex(bytes),
  };
}

/**
 * Probe Singapore CEPAS 2.0 (EZ-Link / NETS FlashPay, ISO 14443-4B / 4A) via READ PURSE #3 (90 32 03 00 00 00).
 */
export async function inspectCepasCard(drv, tg) {
  let r = await drv.inDataExchange(tg, parseHex('903203000000'), 900);
  if (!isSw9000(r) || r.data.length < 42) {
    r = await drv.inDataExchange(tg, parseHex('90320300005F'), 900);
  }
  if (!isSw9000(r) || r.data.length < 42) return null;
  const parsed = parseCepasPurseRecord(r.data.slice(0, -2));
  if (!parsed) return null;
  let txLogHex = '';
  try {
    const tx = await drv.inDataExchange(tg, parseHex('90320300010010'), 800);
    if (isSw9000(tx) && tx.data.length > 2) txLogHex = fmtHex(tx.data.slice(0, -2));
  } catch {}
  return {
    present: true,
    ...parsed,
    txLogHex,
  };
}

/**
 * Probe Korea T-money / Cashbee (KS X 6924, AID D4100000030001) + READ BALANCE (90 4C 00 00 04).
 */
export async function inspectKoreaTmoneyCard(drv, tg) {
  const sel = await drv.inDataExchange(tg, selectAidApdu('D4100000030001'), 900);
  if (!isSw9000(sel)) return null;
  const fci = sel.data.slice(0, -2);
  let balanceKrw = null;
  let balanceHex = '';
  try {
    const bal = await drv.inDataExchange(tg, parseHex('904C000004'), 800);
    if (isSw9000(bal) && bal.data.length >= 6) {
      const b4 = bal.data.slice(0, 4);
      balanceHex = fmtHex(b4);
      balanceKrw = ((b4[0] << 24) | (b4[1] << 16) | (b4[2] << 8) | b4[3]) >>> 0;
    }
  } catch {}
  return {
    present: true,
    aid: 'D4100000030001',
    standard: 'KS X 6924 (T-money / Cashbee)',
    balanceKrw,
    balanceFormatted: balanceKrw !== null ? `${balanceKrw.toLocaleString('en-US')} KRW` : '',
    cardNumber: fci.length >= 12 ? fmtHexCompact(fci.slice(4, 12)) : '',
    balanceHex,
    fciHex: fmtHex(fci),
  };
}

/**
 * Read-only Calypso Transit card probe (1TIC.ICA / Intercode) + public Environment (SFI 07) & Event (SFI 08).
 */
export async function inspectCalypsoCard(drv, tg) {
  for (const [aid, label] of [['315449432E494341', '1TIC.ICA (Calypso)'], ['A000000291A000000191', 'Intercode Calypso']]) {
    const sel = await drv.inDataExchange(tg, selectAidApdu(aid), 1200);
    if (!isSw9000(sel)) continue;
    const out = {
      present: true,
      aid,
      label,
      fciHex: fmtHex(sel.data.slice(0, -2)),
      environmentHex: '',
      event1Hex: '',
      contract1Hex: '',
    };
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
    try {
      // READ RECORD #1, SFI 0x09 (P2 = (9 << 3) | 4 = 0x4C)
      const ctr = await drv.inDataExchange(tg, parseHex('00B2014C00'), 1000);
      if (isSw9000(ctr) && ctr.data.length > 2) out.contract1Hex = fmtHex(ctr.data.slice(0, -2));
    } catch {}
    return out;
  }
  return null;
}

/**
 * Audit MIFARE Plus Security Level (SL0 / SL1 / SL2 / SL3) on an ISO 14443-4 target (read-only).
 * Probes MIFARE Plus FirstAuth (0x70 0x00 0x40 0x00) for Sector 0 AES key (0x4000) to detect SL3 AES enforcement
 * vs SL1 Classic-compatible fallback.
 */
export async function inspectMifarePlusLevel(drv, tg, sak = 0x20) {
  try {
    // MIFARE Plus SL3 FirstAuthenticate: [0x70, BlockNrLSB=0x00, BlockNrMSB=0x40, LenCap=0x00]
    const r = await drv.inDataExchange(tg, new Uint8Array([0x70, 0x00, 0x40, 0x00]), 800);
    if (r.status === 0 && r.data.length >= 17 && r.data[0] === 0x90) {
      return {
        present: true,
        securityLevel: 'SL3',
        aesEnforced: true,
        probeResponseHex: fmtHex(r.data),
        detail: 'MIFARE Plus SL3 (AES-128 enforced; FirstAuth 0x70 returned 16B encrypted RndB challenge)',
      };
    }
    // SL1 cards with ISO 14443-4 SAK (0x28/0x38) often respond to 0x70 on Card Master Key 0x9000 or return 0x06/0x0B/0x0C
    if (r.status === 0 && r.data.length === 1 && [0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C].includes(r.data[0])) {
      const isClassicCompat = (sak === 0x08 || sak === 0x18 || sak === 0x28 || sak === 0x38);
      return {
        present: true,
        securityLevel: isClassicCompat ? 'SL1' : 'SL0/SL1',
        aesEnforced: false,
        statusByte: `0x${r.data[0].toString(16).toUpperCase().padStart(2, '0')}`,
        probeResponseHex: fmtHex(r.data),
        detail: isClassicCompat
          ? 'WEAK: MIFARE Plus running in SL1 (Crypto1 MIFARE Classic compatible mode - upgrade to SL3 recommended)'
          : `MIFARE Plus responded with status 0x${r.data[0].toString(16).toUpperCase().padStart(2, '0')} (non-SL3 / unpersonalized or locked key)`,
      };
    }
  } catch {}
  return null;
}

// ============================================================================
// ICAO Doc 9303 Part 11: Offline ePassport MRZ Check Digit & BAC Key Derivation
// ============================================================================

export function computeMrzCheckDigit(str) {
  const weights = [7, 3, 1];
  let sum = 0;
  const s = String(str || '').toUpperCase();
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    let val = 0;
    if (ch >= '0' && ch <= '9') val = ch.charCodeAt(0) - 48;
    else if (ch >= 'A' && ch <= 'Z') val = ch.charCodeAt(0) - 55;
    else val = 0; // '<' filler
    sum += val * weights[i % 3];
  }
  return sum % 10;
}

function adjustDesOddParity(bytes16) {
  const out = new Uint8Array(bytes16.length);
  for (let i = 0; i < bytes16.length; i++) {
    let b = bytes16[i] & 0xFE;
    let ones = 0;
    for (let bit = 1; bit < 8; bit++) if (b & (1 << bit)) ones++;
    if (ones % 2 === 0) b |= 1; // Ensure odd parity
    out[i] = b;
  }
  return out;
}

/**
 * Derive ICAO 9303 BAC K_enc and K_mac (16-byte 2-key 3DES with odd parity) from MRZ fields.
 * Matches ICAO Doc 9303 Part 11 Appendix D.1 worked example.
 */
export function deriveBacKeysFromMrz({ docNumber, dob, expiry }) {
  const docClean = String(docNumber || '').toUpperCase().replace(/[^A-Z0-9<]/g, '').padEnd(9, '<').slice(0, 9);
  const dobClean = String(dob || '').replace(/[^0-9]/g, '').slice(0, 6);
  const expClean = String(expiry || '').replace(/[^0-9]/g, '').slice(0, 6);
  if (dobClean.length !== 6 || expClean.length !== 6) {
    throw new Error('DOB and Expiry must be 6 digits (YYMMDD)');
  }
  const cdDoc = computeMrzCheckDigit(docClean);
  const cdDob = computeMrzCheckDigit(dobClean);
  const cdExp = computeMrzCheckDigit(expClean);
  const mrzInfo = `${docClean}${cdDoc}${dobClean}${cdDob}${expClean}${cdExp}`;
  const kSeed = sha1Bytes(mrzInfo).slice(0, 16);
  const kEnc = adjustDesOddParity(sha1Bytes(concatBytes(kSeed, new Uint8Array([0x00, 0x00, 0x00, 0x01]))).slice(0, 16));
  const kMac = adjustDesOddParity(sha1Bytes(concatBytes(kSeed, new Uint8Array([0x00, 0x00, 0x00, 0x02]))).slice(0, 16));
  return {
    mrzInfo,
    checkDigits: { doc: cdDoc, dob: cdDob, expiry: cdExp },
    kSeedHex: fmtHexCompact(kSeed),
    kEnc,
    kMac,
    kEncHex: fmtHexCompact(kEnc),
    kMacHex: fmtHexCompact(kMac),
  };
}

/**
 * Perform offline ICAO 9303 BAC Mutual Authentication on a lab-owned ePassport / eMRTD.
 * Does NOT transmit MRZ data over any network.
 */
export async function authenticateEPassportBac(drv, tg, { docNumber, dob, expiry, rndIfdOverride = null, kIfdOverride = null } = {}) {
  const keys = deriveBacKeysFromMrz({ docNumber, dob, expiry });
  const sel = await drv.inDataExchange(tg, selectAidApdu('A0000002471001'), 1500);
  if (!isSw9000(sel)) throw new Error('ePassport eMRTD application SELECT (A0000002471001) failed');

  const ch = await drv.inDataExchange(tg, parseHex('0084000008'), 1500);
  if (!isSw9000(ch) || ch.data.length < 10) throw new Error('ePassport GET CHALLENGE (00 84 00 00 08) failed');
  const rndIc = ch.data.slice(0, 8);

  const randBytes = (n) => {
    const a = new Uint8Array(n);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(a);
    else for (let i = 0; i < n; i++) a[i] = Math.floor(Math.random() * 256);
    return a;
  };
  const rndIfd = rndIfdOverride ? new Uint8Array(rndIfdOverride) : randBytes(8);
  const kIfd = kIfdOverride ? new Uint8Array(kIfdOverride) : randBytes(16);

  const s = concatBytes(rndIfd, rndIc, kIfd);
  const eIfd = des3CbcEncrypt(s, keys.kEnc, new Uint8Array(8));
  const mIfd = desRetailMac(eIfd, keys.kMac);
  const extAuthApdu = concatBytes(new Uint8Array([0x00, 0x82, 0x00, 0x00, 0x28]), eIfd, mIfd, new Uint8Array([0x28]));
  const resp = await drv.inDataExchange(tg, extAuthApdu, 2000);
  if (!isSw9000(resp) || resp.data.length < 42) {
    throw new Error('ePassport BAC EXTERNAL AUTHENTICATE rejected (check MRZ Document #, DOB, Expiry)');
  }
  const eIc = resp.data.slice(0, 32);
  const mIc = resp.data.slice(32, 40);
  const expMIc = desRetailMac(eIc, keys.kMac);
  if (!equalBytes(mIc, expMIc)) throw new Error('ePassport BAC response Retail MAC verification failed');

  const decIc = des3CbcDecrypt(eIc, keys.kEnc, new Uint8Array(8));
  const rndIfdGot = decIc.slice(8, 16);
  if (!equalBytes(rndIfdGot, rndIfd)) throw new Error('ePassport BAC mutual authentication RND.IFD mismatch');
  const kIc = decIc.slice(16, 32);
  const kSeedSession = new Uint8Array(16);
  for (let i = 0; i < 16; i++) kSeedSession[i] = kIfd[i] ^ kIc[i];
  const ksEnc = adjustDesOddParity(sha1Bytes(concatBytes(kSeedSession, new Uint8Array([0x00, 0x00, 0x00, 0x01]))).slice(0, 16));
  const ksMac = adjustDesOddParity(sha1Bytes(concatBytes(kSeedSession, new Uint8Array([0x00, 0x00, 0x00, 0x02]))).slice(0, 16));
  // Initial 8-byte Send Sequence Counter (SSC) = RND.IC[4..7] || RND.IFD[4..7] (ICAO 9303 Part 11 §9.8.6)
  const ssc = concatBytes(rndIc.slice(4, 8), rndIfd.slice(4, 8));

  drv.log.add('ICAO 9303 ePassport BAC mutual authentication succeeded (session keys established)', { level: 'tag', category: 'tag' });
  return {
    authenticated: true,
    mrzInfo: keys.mrzInfo,
    rndIcHex: fmtHexCompact(rndIc),
    ksEncHex: fmtHexCompact(ksEnc),
    ksMacHex: fmtHexCompact(ksMac),
    sscHex: fmtHexCompact(ssc),
  };
}

// =============================================================================
// ICAO 9303 ePASSPORT BAC SECURE MESSAGING (DG1 MRZ + DG2 PORTRAIT)
// =============================================================================

function iso9797Pad8(bytes) {
  const padLen = 8 - (bytes.length % 8);
  const out = new Uint8Array(bytes.length + padLen);
  out.set(bytes);
  out[bytes.length] = 0x80;
  return out;
}

function iso9797Unpad8(bytes) {
  for (let i = bytes.length - 1; i >= 0; i--) {
    if (bytes[i] === 0x80) return bytes.slice(0, i);
    if (bytes[i] !== 0x00) break;
  }
  return bytes;
}

function encodeBerLen(n) {
  if (n < 0x80) return new Uint8Array([n]);
  if (n < 0x100) return new Uint8Array([0x81, n]);
  return new Uint8Array([0x82, (n >> 8) & 0xFF, n & 0xFF]);
}

export function incrementBacSsc(ssc8) {
  const out = new Uint8Array(ssc8 instanceof Uint8Array ? ssc8 : parseHex(ssc8));
  if (out.length !== 8) throw new Error('BAC SSC must be 8 bytes');
  for (let i = 7; i >= 0; i--) {
    out[i] = (out[i] + 1) & 0xFF;
    if (out[i] !== 0) break;
  }
  return out;
}

/**
 * Wrap a plaintext ISO 7816-4 APDU into an ICAO 9303 BAC Secure Messaging APDU
 * (CLA |= 0x0C, DO'87' encrypted command data, DO'97' Le, DO'8E' ISO 9797-1 Alg 3 Retail MAC).
 * Mutates `session.ssc` (+1 before MAC).
 */
export function wrapBacSecureApdu(plainApdu, session) {
  const apdu = plainApdu instanceof Uint8Array ? plainApdu : parseHex(plainApdu);
  const ksEnc = session.ksEnc instanceof Uint8Array ? session.ksEnc : parseHex(session.ksEncHex);
  const ksMac = session.ksMac instanceof Uint8Array ? session.ksMac : parseHex(session.ksMacHex);
  session.ssc = incrementBacSsc(session.ssc || session.sscHex);
  session.sscHex = fmtHexCompact(session.ssc);

  const cla = apdu[0] | 0x0C;
  const cmdHdr = new Uint8Array([cla, apdu[1], apdu[2], apdu[3]]);
  const paddedHdr = iso9797Pad8(cmdHdr);

  let cmdData = new Uint8Array(0);
  let le = null;
  if (apdu.length === 5) {
    le = apdu[4];
  } else if (apdu.length > 5) {
    const lc = apdu[4];
    cmdData = apdu.slice(5, 5 + lc);
    if (apdu.length > 5 + lc) le = apdu[5 + lc];
  }

  let do87 = new Uint8Array(0);
  if (cmdData.length) {
    const enc = des3CbcEncrypt(iso9797Pad8(cmdData), ksEnc, new Uint8Array(8));
    const val = concatBytes(new Uint8Array([0x01]), enc);
    do87 = concatBytes(new Uint8Array([0x87]), encodeBerLen(val.length), val);
  }
  const do97 = le !== null ? new Uint8Array([0x97, 0x01, le & 0xFF]) : new Uint8Array(0);

  const m = concatBytes(paddedHdr, do87, do97);
  const n = iso9797Pad8(concatBytes(session.ssc, m));
  const cc = desRetailMac(n, ksMac);
  const do8e = concatBytes(new Uint8Array([0x8E, 0x08]), cc);

  const body = concatBytes(do87, do97, do8e);
  return concatBytes(cmdHdr, new Uint8Array([body.length]), body, new Uint8Array([0x00]));
}

/**
 * Verify and decrypt an ICAO 9303 BAC Secure Messaging response (DO'87', DO'99', DO'8E').
 * Increments `session.ssc` (+1 before verifying DO'8E').
 */
export function unwrapBacSecureResponse(respBytes, session) {
  const raw = respBytes instanceof Uint8Array ? respBytes : parseHex(respBytes);
  const ksEnc = session.ksEnc instanceof Uint8Array ? session.ksEnc : parseHex(session.ksEncHex);
  const ksMac = session.ksMac instanceof Uint8Array ? session.ksMac : parseHex(session.ksMacHex);
  session.ssc = incrementBacSsc(session.ssc || session.sscHex);
  session.sscHex = fmtHexCompact(session.ssc);

  // Strip trailing outer SW1/SW2 if present
  const body = raw.length >= 2 ? raw.slice(0, -2) : raw;
  const outerSw = raw.length >= 2 ? ((raw[raw.length - 2] << 8) | raw[raw.length - 1]) : 0;

  // Walk top-level SM DOs: 0x87 (encrypted data), 0x99 (status), 0x8E (MAC)
  let pos = 0;
  let do87Raw = new Uint8Array(0);
  let do87Val = null;
  let do99Raw = new Uint8Array(0);
  let innerSw = outerSw;
  let do8eMac = null;

  while (pos < body.length) {
    const start = pos;
    const tag = body[pos++];
    if (pos >= body.length) break;
    let len = body[pos++];
    if (len === 0x81) len = body[pos++];
    else if (len === 0x82) { len = (body[pos] << 8) | body[pos + 1]; pos += 2; }
    const val = body.slice(pos, pos + len);
    const full = body.slice(start, pos + len);
    pos += len;
    if (tag === 0x87) { do87Raw = full; do87Val = val; }
    else if (tag === 0x99) { do99Raw = full; if (val.length === 2) innerSw = (val[0] << 8) | val[1]; }
    else if (tag === 0x8E) { do8eMac = val; }
  }

  let macVerified = false;
  if (do8eMac && do8eMac.length === 8) {
    const k = iso9797Pad8(concatBytes(session.ssc, do87Raw, do99Raw));
    const expected = desRetailMac(k, ksMac);
    macVerified = equalBytes(expected, do8eMac);
    if (!macVerified) throw new Error('ePassport BAC Secure Messaging response MAC verification failed');
  }

  let data = new Uint8Array(0);
  if (do87Val && do87Val.length > 1 && do87Val[0] === 0x01) {
    data = iso9797Unpad8(des3CbcDecrypt(do87Val.slice(1), ksEnc, new Uint8Array(8)));
  }
  return { ok: innerSw === 0x9000, sw: innerSw, macVerified, data };
}

/**
 * Parse ICAO 9303 EF.DG1 (BER-TLV 61 -> 5F 1F -> ASCII MRZ) for TD3 passports (2x44) or TD1 IDs (3x30).
 */
export function parseEPassportDg1Mrz(dg1Bytes) {
  const raw = dg1Bytes instanceof Uint8Array ? dg1Bytes : parseHex(dg1Bytes);
  // Locate tag 5F 1F inside DG1 (or accept raw ASCII MRZ bytes directly)
  let mrzBytes = raw;
  for (let i = 0; i + 2 < raw.length; i++) {
    if (raw[i] === 0x5F && raw[i + 1] === 0x1F) {
      let len = raw[i + 2];
      let off = i + 3;
      if (len === 0x81) { len = raw[off++]; }
      mrzBytes = raw.slice(off, off + len);
      break;
    }
  }
  const mrz = new TextDecoder().decode(mrzBytes).replace(/[\r\n]/g, '');
  if (mrz.length >= 88) {
    const l1 = mrz.slice(0, 44);
    const l2 = mrz.slice(44, 88);
    const nameParts = l1.slice(5).split('<<');
    return {
      format: 'TD3',
      docType: l1.slice(0, 2).replace(/</g, ''),
      issuingState: l1.slice(2, 5).replace(/</g, ''),
      surname: (nameParts[0] || '').replace(/</g, ' ').trim(),
      givenNames: (nameParts[1] || '').replace(/</g, ' ').trim(),
      docNumber: l2.slice(0, 9).replace(/</g, ''),
      nationality: l2.slice(10, 13).replace(/</g, ''),
      dob: l2.slice(13, 19),
      sex: l2.slice(20, 21),
      expiry: l2.slice(21, 27),
      rawMrz: `${l1}\n${l2}`,
    };
  }
  if (mrz.length >= 90) {
    const l1 = mrz.slice(0, 30);
    const l2 = mrz.slice(30, 60);
    const l3 = mrz.slice(60, 90);
    const nameParts = l3.split('<<');
    return {
      format: 'TD1',
      docType: l1.slice(0, 2).replace(/</g, ''),
      issuingState: l1.slice(2, 5).replace(/</g, ''),
      docNumber: l1.slice(5, 14).replace(/</g, ''),
      dob: l2.slice(0, 6),
      sex: l2.slice(7, 8),
      expiry: l2.slice(8, 14),
      nationality: l2.slice(15, 18).replace(/</g, ''),
      surname: (nameParts[0] || '').replace(/</g, ' ').trim(),
      givenNames: (nameParts[1] || '').replace(/</g, ' ').trim(),
      rawMrz: `${l1}\n${l2}\n${l3}`,
    };
  }
  return { format: 'UNKNOWN', rawMrz: mrz };
}

/**
 * Extract the embedded JPEG or JPEG2000 facial portrait from ICAO 9303 EF.DG2 biometric container.
 */
export function extractEPassportDg2Portrait(dg2Bytes) {
  const raw = dg2Bytes instanceof Uint8Array ? dg2Bytes : parseHex(dg2Bytes);
  for (let i = 0; i + 3 < raw.length; i++) {
    if (raw[i] === 0xFF && raw[i + 1] === 0xD8 && raw[i + 2] === 0xFF) {
      return { format: 'JPEG', offset: i, byteLength: raw.length - i, imageBytes: raw.slice(i) };
    }
    if (i + 5 < raw.length && raw[i] === 0x00 && raw[i + 1] === 0x00 && raw[i + 2] === 0x00 && raw[i + 3] === 0x0C && raw[i + 4] === 0x6A && raw[i + 5] === 0x50) {
      return { format: 'JPEG2000 (JP2)', offset: i, byteLength: raw.length - i, imageBytes: raw.slice(i) };
    }
    if (raw[i] === 0xFF && raw[i + 1] === 0x4F && raw[i + 2] === 0xFF && raw[i + 3] === 0x51) {
      return { format: 'JPEG2000 Codestream', offset: i, byteLength: raw.length - i, imageBytes: raw.slice(i) };
    }
  }
  return null;
}

/**
 * Select and read EF.DG1 (01 01) over an established ePassport BAC Secure Messaging session.
 */
export async function readEPassportDg1Mrz(drv, tg, bacSession) {
  const selApdu = wrapBacSecureApdu(parseHex('00A4020C020101'), bacSession);
  const rSel = await drv.inDataExchange(tg, selApdu, 1500);
  if (rSel.status !== 0) throw new Error('ePassport SM SELECT EF.DG1 failed');
  const uSel = unwrapBacSecureResponse(rSel.data, bacSession);
  if (!uSel.ok) throw new Error(`ePassport SELECT EF.DG1 rejected (SW=0x${uSel.sw.toString(16).toUpperCase()})`);

  const rdApdu = wrapBacSecureApdu(parseHex('00B0000060'), bacSession);
  const rRd = await drv.inDataExchange(tg, rdApdu, 1500);
  if (rRd.status !== 0) throw new Error('ePassport SM READ BINARY EF.DG1 failed');
  const uRd = unwrapBacSecureResponse(rRd.data, bacSession);
  if (!uRd.ok) throw new Error(`ePassport READ EF.DG1 rejected (SW=0x${uRd.sw.toString(16).toUpperCase()})`);
  return { rawHex: fmtHex(uRd.data), macVerified: uRd.macVerified, mrz: parseEPassportDg1Mrz(uRd.data) };
}

// =============================================================================
// MIFARE PLUS SL0->SL3 PERSONALIZATION & SL3 AES-128 AUTH / READ / WRITE
// =============================================================================

export async function mifarePlusSl0WritePerso(drv, tg, blockAddr, data16Hex) {
  const data = parseHex(data16Hex);
  if (data.length !== 16) throw new Error('MIFARE Plus WritePerso data must be 16 bytes (32 hex chars)');
  const cmd = concatBytes(new Uint8Array([0xA8, blockAddr & 0xFF, (blockAddr >> 8) & 0xFF]), data);
  const r = await drv.inDataExchange(tg, cmd, 1500);
  if (r.status !== 0 || !r.data.length || r.data[0] !== 0x90) {
    throw new Error(`MIFARE Plus SL0 WritePerso (0xA8) failed (SC=0x${(r.data?.[0] ?? 0).toString(16).toUpperCase()})`);
  }
  return { ok: true, blockAddr };
}

export async function mifarePlusSl0CommitPerso(drv, tg) {
  const r = await drv.inDataExchange(tg, new Uint8Array([0xAA]), 1500);
  if (r.status !== 0 || !r.data.length || r.data[0] !== 0x90) {
    throw new Error(`MIFARE Plus SL0 CommitPerso (0xAA) failed (SC=0x${(r.data?.[0] ?? 0).toString(16).toUpperCase()})`);
  }
  return { ok: true };
}

/**
 * Derive MIFARE Plus SL3 AES-128 Session Keys (Kenc, Kmac) from RndA and RndB (NXP AN10834 §4.2).
 */
export function deriveMifarePlusSl3SessionKeys(aesKeyBytes, rndA, rndB) {
  const key = aesKeyBytes instanceof Uint8Array ? aesKeyBytes : parseHex(aesKeyBytes);
  const xorMid = new Uint8Array(5);
  for (let i = 0; i < 5; i++) xorMid[i] = rndA[4 + i] ^ rndB[4 + i];
  const baseA = concatBytes(rndA.slice(11, 16), rndB.slice(11, 16), xorMid, new Uint8Array([0x11]));
  const baseB = concatBytes(rndA.slice(7, 12), rndB.slice(7, 12), xorMid, new Uint8Array([0x22]));
  return {
    kEnc: aes128EncryptBlock(baseA, key),
    kMac: aes128EncryptBlock(baseB, key),
  };
}

/**
 * MIFARE Plus SL3 First Authentication (0x70) -> establishes TI, R_Ctr, W_Ctr, Kenc, Kmac.
 */
export async function mifarePlusSl3FirstAuth(drv, tg, {
  keyBlock = 0x4000,
  keyHex = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF',
  rndAOverride = null,
} = {}) {
  const key = parseHex(keyHex);
  if (key.length !== 16) throw new Error('MIFARE Plus SL3 AES-128 key must be 16 bytes (32 hex chars)');
  const r1 = await drv.inDataExchange(tg, new Uint8Array([0x70, keyBlock & 0xFF, (keyBlock >> 8) & 0xFF, 0x00]), 1500);
  if (r1.status !== 0 || r1.data.length < 17 || r1.data[0] !== 0x90) {
    throw new Error(`MIFARE Plus SL3 FirstAuth step 1 failed (SC=0x${(r1.data?.[0] ?? 0).toString(16).toUpperCase()})`);
  }
  const rndB = aes128CbcDecrypt(r1.data.slice(1, 17), key, new Uint8Array(16));
  const rndBPrime = concatBytes(rndB.slice(1), rndB.slice(0, 1));
  const rndA = rndAOverride ? new Uint8Array(rndAOverride) : crypto.getRandomValues(new Uint8Array(16));
  const encAB = aes128CbcEncrypt(concatBytes(rndA, rndBPrime), key, new Uint8Array(16));
  const r2 = await drv.inDataExchange(tg, concatBytes(new Uint8Array([0x72]), encAB), 1500);
  if (r2.status !== 0 || r2.data.length < 33 || r2.data[0] !== 0x90) {
    throw new Error(`MIFARE Plus SL3 FirstAuth step 2 failed (SC=0x${(r2.data?.[0] ?? 0).toString(16).toUpperCase()})`);
  }
  const dec = aes128CbcDecrypt(r2.data.slice(1, 33), key, new Uint8Array(16));
  const ti = dec.slice(0, 4);
  const rndAPrimeGot = dec.slice(4, 20);
  const rndAPrimeExp = concatBytes(rndA.slice(1), rndA.slice(0, 1));
  if (!equalBytes(rndAPrimeGot, rndAPrimeExp)) {
    throw new Error('MIFARE Plus SL3 FirstAuth RndA verification mismatch');
  }
  const piccCap2 = dec.slice(20, 26);
  const { kEnc, kMac } = deriveMifarePlusSl3SessionKeys(key, rndA, rndB);
  return {
    authenticated: true,
    keyBlock,
    ti,
    tiHex: fmtHexCompact(ti),
    rCtr: 0,
    wCtr: 0,
    kEnc,
    kMac,
    piccCap2Hex: fmtHexCompact(piccCap2),
  };
}

function truncateMfpMac(mac16) {
  // Odd-indexed bytes (1, 3, 5, 7, 9, 11, 13, 15) per NXP AN10834
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) out[i] = mac16[i * 2 + 1];
  return out;
}

export async function mifarePlusSl3ReadBlock(drv, tg, session, blockAddr, blockCount = 1) {
  const rc = session.rCtr & 0xFFFF;
  const macInput = new Uint8Array([
    0x31, rc & 0xFF, (rc >> 8) & 0xFF,
    session.ti[0], session.ti[1], session.ti[2], session.ti[3],
    blockAddr & 0xFF, (blockAddr >> 8) & 0xFF, blockCount & 0xFF,
  ]);
  const mac8 = truncateMfpMac(aes128Cmac(session.kMac, macInput));
  const cmd = concatBytes(new Uint8Array([0x31, blockAddr & 0xFF, (blockAddr >> 8) & 0xFF, blockCount & 0xFF]), mac8);
  const r = await drv.inDataExchange(tg, cmd, 1500);
  if (r.status !== 0 || r.data.length < 1 + blockCount * 16 || r.data[0] !== 0x90) {
    throw new Error(`MIFARE Plus SL3 Read (0x31) failed (SC=0x${(r.data?.[0] ?? 0).toString(16).toUpperCase()})`);
  }
  session.rCtr = (session.rCtr + 1) & 0xFFFF;
  const data = r.data.slice(1, 1 + blockCount * 16);
  return { ok: true, blockAddr, blockCount, data, hex: fmtHex(data) };
}

export async function mifarePlusSl3WriteBlock(drv, tg, session, blockAddr, data16Hex) {
  const plain = parseHex(data16Hex);
  if (plain.length !== 16) throw new Error('MIFARE Plus SL3 block write requires 16 bytes (32 hex chars)');
  const wc = session.wCtr & 0xFFFF;
  const rc = session.rCtr & 0xFFFF;
  const iv = new Uint8Array([
    session.ti[0], session.ti[1], session.ti[2], session.ti[3],
    rc & 0xFF, (rc >> 8) & 0xFF, wc & 0xFF, (wc >> 8) & 0xFF,
    rc & 0xFF, (rc >> 8) & 0xFF, wc & 0xFF, (wc >> 8) & 0xFF,
    rc & 0xFF, (rc >> 8) & 0xFF, wc & 0xFF, (wc >> 8) & 0xFF,
  ]);
  const encData = aes128CbcEncrypt(plain, session.kEnc, iv);
  const macInput = concatBytes(
    new Uint8Array([0xA1, wc & 0xFF, (wc >> 8) & 0xFF, session.ti[0], session.ti[1], session.ti[2], session.ti[3], blockAddr & 0xFF, (blockAddr >> 8) & 0xFF]),
    encData,
  );
  const mac8 = truncateMfpMac(aes128Cmac(session.kMac, macInput));
  const cmd = concatBytes(new Uint8Array([0xA1, blockAddr & 0xFF, (blockAddr >> 8) & 0xFF]), encData, mac8);
  const r = await drv.inDataExchange(tg, cmd, 1500);
  if (r.status !== 0 || !r.data.length || r.data[0] !== 0x90) {
    throw new Error(`MIFARE Plus SL3 Write (0xA1) failed (SC=0x${(r.data?.[0] ?? 0).toString(16).toUpperCase()})`);
  }
  session.wCtr = (session.wCtr + 1) & 0xFFFF;
  return { ok: true, blockAddr, bytesWritten: 16 };
}

// =============================================================================
// CALYPSO SFI TRANSIT RECORD DECODERS (SFI 0x07 / 0x08 / 0x09) & CLIPPER DESFIRE
// =============================================================================

function readBitsBe(bytes, bitOffset, bitLen) {
  let val = 0;
  for (let i = 0; i < bitLen; i++) {
    const pos = bitOffset + i;
    const byteIdx = pos >> 3;
    const bitIdx = 7 - (pos & 7);
    const bit = byteIdx < bytes.length ? ((bytes[byteIdx] >> bitIdx) & 1) : 0;
    val = (val << 1) | bit;
  }
  return val >>> 0;
}

function calypsoDaysToIsoDate(daysSince1997) {
  if (!daysSince1997) return 'Unset';
  const d = new Date(Date.UTC(1997, 0, 1) + daysSince1997 * 86400000);
  return d.toISOString().slice(0, 10);
}

/**
 * Decode Calypso Intercode / Navigo / Opus / Rav-Kav SFI 0x07 Environment record.
 */
export function decodeCalypsoEnvironmentRecord(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : parseHex(bytes);
  if (b.length < 8) return null;
  const appVersion = readBitsBe(b, 0, 6);
  const countryCode = readBitsBe(b, 6, 12);
  const networkId = readBitsBe(b, 18, 12);
  const issuerId = readBitsBe(b, 30, 8);
  const endDays = readBitsBe(b, 38, 14);
  return {
    appVersion,
    countryCodeHex: `0x${countryCode.toString(16).toUpperCase().padStart(3, '0')}`,
    networkIdHex: `0x${networkId.toString(16).toUpperCase().padStart(3, '0')}`,
    issuerId,
    endDate: calypsoDaysToIsoDate(endDays),
    rawHex: fmtHex(b),
  };
}

/**
 * Decode Calypso Intercode SFI 0x08 Event / Trip Log record (date since 1997-01-01 + time in minutes).
 */
export function decodeCalypsoEventRecord(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : parseHex(bytes);
  if (b.length < 6 || b.every((x) => x === 0x00)) return null;
  const dateDays = readBitsBe(b, 0, 14);
  const timeMins = readBitsBe(b, 14, 11);
  const hh = Math.floor(timeMins / 60) % 24;
  const mm = timeMins % 60;
  const transportCode = readBitsBe(b, 25, 4);
  const transportNames = { 1: 'Urban Bus', 2: 'Interurban Bus', 3: 'Metro / Subway', 4: 'Tram', 5: 'Train / Rail', 8: 'Parking' };
  const locationId = readBitsBe(b, 29, 16);
  return {
    date: calypsoDaysToIsoDate(dateDays),
    time: `${String(hh).padStart(2, '0')}:${String(mm).padStart(2, '0')}`,
    transport: transportNames[transportCode] || `Mode ${transportCode}`,
    locationId,
    rawHex: fmtHex(b),
  };
}

/**
 * Decode Calypso Intercode SFI 0x09 Contract / Pass record.
 */
export function decodeCalypsoContractRecord(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : parseHex(bytes);
  if (b.length < 8 || b.every((x) => x === 0x00)) return null;
  const provider = readBitsBe(b, 0, 8);
  const tariff = readBitsBe(b, 8, 16);
  const startDays = readBitsBe(b, 24, 14);
  const endDays = readBitsBe(b, 38, 14);
  return {
    provider,
    tariffHex: `0x${tariff.toString(16).toUpperCase().padStart(4, '0')}`,
    startDate: calypsoDaysToIsoDate(startDays),
    endDate: calypsoDaysToIsoDate(endDays),
    rawHex: fmtHex(b),
  };
}

/**
 * Decode San Francisco Bay Area Clipper Card (DESFire AID 0x9011F2):
 *   File 0x08 (8B): bytes 1..4 = big-endian uint32 Card Serial Number
 *   File 0x02 (32B): bytes 18..19 = big-endian int16 Cash Balance in USD cents; bytes 12..13 = tx counter
 */
export function decodeClipperCardData(file08Bytes, file02Bytes) {
  const f8 = file08Bytes instanceof Uint8Array ? file08Bytes : (file08Bytes ? parseHex(file08Bytes) : new Uint8Array(0));
  const f2 = file02Bytes instanceof Uint8Array ? file02Bytes : (file02Bytes ? parseHex(file02Bytes) : new Uint8Array(0));
  let serialNumber = null;
  if (f8.length >= 5) {
    serialNumber = ((f8[1] << 24) | (f8[2] << 16) | (f8[3] << 8) | f8[4]) >>> 0;
  }
  let balanceCents = null;
  let balanceUsd = null;
  let txCounter = null;
  if (f2.length >= 20) {
    const dv = new DataView(f2.buffer, f2.byteOffset, f2.byteLength);
    balanceCents = dv.getInt16(18, false);
    balanceUsd = +(balanceCents / 100).toFixed(2);
    txCounter = dv.getUint16(12, false);
  }
  return {
    platform: 'Clipper Card (San Francisco Bay Area)',
    aid: '9011F2',
    serialNumber,
    balanceCents,
    balanceUsd,
    txCounter,
  };
}

/**
 * Run all read-only cryptographic & access-control smartcard inspectors on the selected ISO 14443-4 target.
 */
export async function inspectSecurityCardDeep(drv, tg, sak = 0x20, { skipMifarePlus = false } = {}) {
  const fido2 = await inspectFido2Card(drv, tg).catch(() => null);
  const openpgp = await inspectOpenPgpCard(drv, tg).catch(() => null);
  const piv = await inspectPivCard(drv, tg).catch(() => null);
  const epassport = await inspectEPassportCard(drv, tg).catch(() => null);
  const seos = await inspectSeosCard(drv, tg).catch(() => null);
  const calypso = await inspectCalypsoCard(drv, tg).catch(() => null);
  const cipurse = await inspectCipurseCard(drv, tg).catch(() => null);
  const apple_vas = await inspectAppleVasCard(drv, tg).catch(() => null);
  const smart_tap = await inspectGoogleSmartTapCard(drv, tg).catch(() => null);
  const cepas = await inspectCepasCard(drv, tg).catch(() => null);
  const tmoney = await inspectKoreaTmoneyCard(drv, tg).catch(() => null);
  const anyIso7816Applet = Boolean(
    fido2 || openpgp || piv || epassport || seos || calypso || cipurse || apple_vas || smart_tap || cepas || tmoney
  );
  // Skip raw non-7816 FirstAuth (0x70) when a standard ISO 7816-4 applet or Type 4 NDEF file already responded,
  // avoiding PICC state disruption or FWT stalls on non-MIFARE-Plus ISO-DEP smartcards.
  const mifare_plus = (!skipMifarePlus && !anyIso7816Applet)
    ? await inspectMifarePlusLevel(drv, tg, sak).catch(() => null)
    : null;
  if (!anyIso7816Applet && !mifare_plus) {
    return null;
  }
  return { fido2, openpgp, piv, epassport, seos, calypso, cipurse, apple_vas, smart_tap, cepas, tmoney, mifare_plus };
}
