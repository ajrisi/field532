// Pure-JS NFC Forum NDEF & Type 2 TLV Codec (All 32 UI NDEF Record Types with filament_tags.js)

import { URI_PREFIXES, fmtHex, parseHex, concatBytes } from './constants.js';
import {
  F532_CRYPTO_NDEF_TYPE,
  encodeF532CryptoPayload,
  decodeF532CryptoPayload,
} from './keypair_lab.js';

export const TNF_EMPTY = 0x00;
export const TNF_WELL_KNOWN = 0x01;
export const TNF_MIME = 0x02;
export const TNF_ABSOLUTE_URI = 0x03;
export const TNF_EXTERNAL = 0x04;
export const TNF_UNKNOWN = 0x05;
export const TNF_UNCHANGED = 0x06;

export const TNF_NAMES = {
  0: 'Empty',
  1: 'Well-Known (NFC Forum RTD)',
  2: 'MIME Media Type',
  3: 'Absolute URI',
  4: 'External Type',
  5: 'Unknown',
  6: 'Unchanged',
};

const textEnc = new TextEncoder();
const textDec = new TextDecoder('utf-8', { fatal: false });
const textDecStrict = new TextDecoder('utf-8', { fatal: true });

export const WIFI_AUTH_MAP = {
  open: 0x0001,
  wpa_personal: 0x0002,
  shared: 0x0004,
  wpa_enterprise: 0x0008,
  wpa2_enterprise: 0x0010,
  wpa2_personal: 0x0020,
  wpa_wpa2_personal: 0x0022,
};
const WIFI_AUTH_REV = Object.fromEntries(Object.entries(WIFI_AUTH_MAP).map(([k, v]) => [v, k]));

export const WIFI_ENC_MAP = {
  none: 0x0001,
  wep: 0x0002,
  tkip: 0x0004,
  aes: 0x0008,
  aes_tkip: 0x000C,
};
const WIFI_ENC_REV = Object.fromEntries(Object.entries(WIFI_ENC_MAP).map(([k, v]) => [v, k]));

function encodeUtf16BEWithBOM(str) {
  const out = new Uint8Array(2 + str.length * 2);
  out[0] = 0xFE; out[1] = 0xFF;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    out[2 + i * 2] = (code >> 8) & 0xFF;
    out[3 + i * 2] = code & 0xFF;
  }
  return out;
}

function decodeUtf16(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0xFF && bytes[1] === 0xFE) {
    return new TextDecoder('utf-16le').decode(bytes.slice(2));
  }
  if (bytes.length >= 2 && bytes[0] === 0xFE && bytes[1] === 0xFF) {
    return new TextDecoder('utf-16be').decode(bytes.slice(2));
  }
  return new TextDecoder('utf-16be').decode(bytes);
}

export function encodeRawNdefMessage(records) {
  if (!records || !records.length) return new Uint8Array(0);
  const chunks = [];
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    const typeBytes = r.typeBytes || new Uint8Array(0);
    const payload = r.payload || new Uint8Array(0);
    const recId = r.recId || new Uint8Array(0);
    let flags = r.tnf & 0x07;
    if (i === 0) flags |= 0x80; // MB
    if (i === records.length - 1) flags |= 0x40; // ME
    const sr = payload.length <= 255;
    if (sr) flags |= 0x10; // SR
    if (recId.length) flags |= 0x08; // IL

    const hdr = [flags, typeBytes.length];
    if (sr) {
      hdr.push(payload.length);
    } else {
      const n = payload.length;
      hdr.push((n >>> 24) & 0xFF, (n >>> 16) & 0xFF, (n >>> 8) & 0xFF, n & 0xFF);
    }
    if (recId.length) hdr.push(recId.length);
    chunks.push(new Uint8Array(hdr), typeBytes, recId, payload);
  }
  return concatBytes(...chunks);
}

export function decodeRawNdefMessage(data) {
  const records = [];
  let pos = 0;
  const n = data.length;
  let chunked = null;
  while (pos < n) {
    const flags = data[pos++];
    const me = Boolean(flags & 0x40);
    const cf = Boolean(flags & 0x20);
    const sr = Boolean(flags & 0x10);
    const il = Boolean(flags & 0x08);
    const tnf = flags & 0x07;
    if (pos >= n) break;
    const typeLen = data[pos++];
    let payloadLen = 0;
    if (sr) {
      if (pos >= n) break;
      payloadLen = data[pos++];
    } else {
      if (pos + 4 > n) break;
      payloadLen = ((data[pos] << 24) | (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3]) >>> 0;
      pos += 4;
    }
    let idLen = 0;
    if (il) {
      if (pos >= n) break;
      idLen = data[pos++];
    }
    const typeBytes = data.slice(pos, pos + typeLen); pos += typeLen;
    const recId = data.slice(pos, pos + idLen); pos += idLen;
    const payload = data.slice(pos, pos + payloadLen); pos += payloadLen;

    // Reassemble NFC Forum NDEF Chunked Records (CF=1 ... TNF=0x06 ... CF=0)
    if (chunked) {
      chunked.chunks.push(payload);
      if (!cf) {
        records.push({
          tnf: chunked.tnf,
          typeBytes: chunked.typeBytes,
          recId: chunked.recId,
          payload: concatBytes(...chunked.chunks),
        });
        chunked = null;
      }
    } else if (cf) {
      chunked = { tnf, typeBytes, recId, chunks: [payload] };
    } else {
      records.push({ tnf, typeBytes, recId, payload });
    }
    if (me) break;
  }
  if (chunked) {
    records.push({
      tnf: chunked.tnf,
      typeBytes: chunked.typeBytes,
      recId: chunked.recId,
      payload: concatBytes(...chunked.chunks),
    });
  }
  return records;
}

// NFC Forum Type 2 / NXP AN1304 factory Lock Control TLVs (0x01 0x03 <Position> <Size> <PageControl>)
export const FACTORY_LOCK_CONTROL_TLVS = {
  NTAG203: new Uint8Array([0x01, 0x03, 0xA0, 0x10, 0x44]),
  NTAG212: new Uint8Array([0x01, 0x03, 0x90, 0x0A, 0x34]),
  NTAG213: new Uint8Array([0x01, 0x03, 0xA0, 0x0C, 0x34]),
  NTAG215: new Uint8Array([0x01, 0x03, 0x88, 0x0A, 0x66]),
  NTAG216: new Uint8Array([0x01, 0x03, 0xE8, 0x0E, 0x66]),
  'NTAG I2C Plus 1K': new Uint8Array([0x01, 0x03, 0xE8, 0x0E, 0x66]),
  'NTAG I2C Plus 2K': new Uint8Array([0x01, 0x03, 0xE8, 0x0E, 0x66]),
  'MIFARE Ultralight EV1 (128B)': new Uint8Array([0x01, 0x03, 0x90, 0x0A, 0x34]),
  'MIFARE Ultralight C': new Uint8Array([0x01, 0x03, 0xA0, 0x10, 0x44]),
  'NTAG 223 DNA': new Uint8Array([0x01, 0x03, 0xA0, 0x0C, 0x34]),
  'NTAG 223 DNA StatusDetect': new Uint8Array([0x01, 0x03, 0xA0, 0x0C, 0x34]),
  'NTAG 224 DNA': new Uint8Array([0x01, 0x03, 0xE0, 0x0A, 0x44]),
  'NTAG 224 DNA StatusDetect': new Uint8Array([0x01, 0x03, 0xE0, 0x0A, 0x44]),
  'MIFARE Ultralight AES': new Uint8Array([0x01, 0x03, 0xA0, 0x0C, 0x34]),
  'NTAG213 TT': new Uint8Array([0x01, 0x03, 0xA0, 0x0C, 0x34]),
  NTAG213F: new Uint8Array([0x01, 0x03, 0xA0, 0x0C, 0x34]),
  NTAG216F: new Uint8Array([0x01, 0x03, 0xE8, 0x0E, 0x66]),
  'NTAG I2C 1K': new Uint8Array([0x01, 0x03, 0xE8, 0x0E, 0x66]),
  'NTAG I2C 2K': new Uint8Array([0x01, 0x03, 0xE8, 0x0E, 0x66]),
  'Infineon my-d move': new Uint8Array([0x01, 0x03, 0x90, 0x0A, 0x34]),
  'Infineon my-d NFC': new Uint8Array([0x01, 0x03, 0xF8, 0x0E, 0x66]),
  ST25TN01K: new Uint8Array([0x01, 0x03, 0xB0, 0x08, 0x34]),
};

export const LOCK_CONTROL_TLV_PRESETS = [
  { valueHex: 'A0 0C 34', fullHex: '01 03 A0 0C 34', label: 'NTAG213 / 223 DNA (01 03 A0 0C 34)' },
  { valueHex: 'E0 0A 44', fullHex: '01 03 E0 0A 44', label: 'NTAG 224 DNA (01 03 E0 0A 44)' },
  { valueHex: '88 0A 66', fullHex: '01 03 88 0A 66', label: 'NTAG215 (01 03 88 0A 66)' },
  { valueHex: 'E8 0E 66', fullHex: '01 03 E8 0E 66', label: 'NTAG216 / I2C+ (01 03 E8 0E 66)' },
  { valueHex: '90 0A 34', fullHex: '01 03 90 0A 34', label: 'NTAG212 / UL EV1 128B (01 03 90 0A 34)' },
  { valueHex: 'A0 10 44', fullHex: '01 03 A0 10 44', label: 'NTAG203 / UL-C (01 03 A0 10 44)' },
];

export function parseCustomLockControlTlv(customHex) {
  const cleaned = String(customHex || '').trim().replace(/^0x/i, '').replace(/[\s:\-]+/g, '');
  if (!cleaned) return null;
  if (!/^[0-9A-Fa-f]+$/.test(cleaned)) {
    throw new Error('Custom Lock Control TLV contains non-hex characters');
  }
  if (cleaned.length === 6) {
    return new Uint8Array([0x01, 0x03, ...parseHex(cleaned)]);
  }
  if (cleaned.length === 10) {
    const raw = parseHex(cleaned);
    if (raw[0] !== 0x01 || raw[1] !== 0x03) {
      throw new Error('5-byte Lock Control TLV must begin with 01 03 (or enter just the 3 value bytes, e.g. A0 0C 34)');
    }
    return raw;
  }
  throw new Error('Custom Lock Control TLV must be 3 value bytes (e.g. A0 0C 34) or 5 TLV bytes (e.g. 01 03 A0 0C 34)');
}

export function getFactoryLockControlTlv(chipOrCapacity = 'NTAG213', customHex = '') {
  if (customHex && String(customHex).trim()) {
    return parseCustomLockControlTlv(customHex);
  }
  if (typeof chipOrCapacity === 'string') {
    if (
      chipOrCapacity === 'NTAG210'
      || chipOrCapacity === 'NTAG210u'
      || chipOrCapacity === 'MIFARE Ultralight'
      || chipOrCapacity === 'MIFARE Ultralight Nano'
      || chipOrCapacity === 'MIFARE Ultralight EV1 (48B)'
      || chipOrCapacity === 'ST25TN512'
    ) {
      return null;
    }
    const preset = FACTORY_LOCK_CONTROL_TLVS[chipOrCapacity] || FACTORY_LOCK_CONTROL_TLVS.NTAG213;
    return preset.slice();
  }
  if (typeof chipOrCapacity === 'number') {
    if (chipOrCapacity <= 48) return null;
    if (chipOrCapacity <= 128) return FACTORY_LOCK_CONTROL_TLVS.NTAG212.slice();
    if (chipOrCapacity <= 144) return FACTORY_LOCK_CONTROL_TLVS.NTAG213.slice();
    if (chipOrCapacity <= 208) return FACTORY_LOCK_CONTROL_TLVS['NTAG 224 DNA'].slice();
    if (chipOrCapacity <= 504) return FACTORY_LOCK_CONTROL_TLVS.NTAG215.slice();
    return FACTORY_LOCK_CONTROL_TLVS.NTAG216.slice();
  }
  return FACTORY_LOCK_CONTROL_TLVS.NTAG213.slice();
}

export function decodeControlTlvValue(tlvType, valBytes) {
  if (!valBytes || valBytes.length < 3) return null;
  const pagesAddr = (valBytes[0] >> 4) & 0x0F;
  const byteOffset = valBytes[0] & 0x0F;
  const rawSize = valBytes[1];
  const count = rawSize === 0 ? 256 : rawSize;
  const upperNib = (valBytes[2] >> 4) & 0x0F;
  const bytesPerPageLog2 = valBytes[2] & 0x0F;
  const bytesPerPage = bytesPerPageLog2 > 0 ? (1 << bytesPerPageLog2) : 0;
  const byteAddr = pagesAddr * bytesPerPage + byteOffset;
  const page = Math.floor(byteAddr / 4);
  const pageByteOffset = byteAddr % 4;
  const bytesPerLockBit = (tlvType === 0x01 && upperNib > 0) ? (1 << upperNib) : 0;
  const spanBytes = tlvType === 0x01 ? (count * bytesPerLockBit) : count;
  return {
    pagesAddr,
    byteOffset,
    rawSize,
    count,
    upperNib,
    bytesPerPageLog2,
    bytesPerPage,
    byteAddr,
    page,
    pageByteOffset,
    bytesPerLockBit,
    spanBytes,
  };
}

export function inspectType2TlvLayout(mem, userBytesCapacity = null) {
  if (!mem || !mem.length) return null;
  let pos = 0;
  const n = mem.length;
  const lockControls = [];
  const memoryControls = [];
  let nullPaddingBytes = 0;
  let ndefTlvOffset = null;
  let ndefHeaderBytes = 0;
  let ndefLength = 0;
  let terminatorOffset = null;

  while (pos < n) {
    const start = pos;
    const t = mem[pos++];
    if (t === 0x00) {
      if (ndefTlvOffset === null) nullPaddingBytes++;
      continue;
    }
    if (t === 0xFE) {
      terminatorOffset = start;
      break;
    }
    if (pos >= n) break;
    let ln = mem[pos++];
    let hdrBytes = 2;
    if (ln === 0xFF) {
      if (pos + 2 > n) break;
      ln = (mem[pos] << 8) | mem[pos + 1];
      pos += 2;
      hdrBytes = 4;
    }
    const valEnd = Math.min(n, pos + ln);
    const val = mem.subarray(pos, valEnd);
    const rawSlice = mem.subarray(start, valEnd);
    if (t === 0x01 && val.length >= 3) {
      lockControls.push({
        offset: start,
        total_bytes: rawSlice.length,
        hex: fmtHex(rawSlice),
        ...decodeControlTlvValue(0x01, val),
      });
    } else if (t === 0x02 && val.length >= 3) {
      memoryControls.push({
        offset: start,
        total_bytes: rawSlice.length,
        hex: fmtHex(rawSlice),
        ...decodeControlTlvValue(0x02, val),
      });
    } else if (t === 0x03 && ndefTlvOffset === null) {
      ndefTlvOffset = start;
      ndefHeaderBytes = hdrBytes;
      ndefLength = ln;
    }
    pos += ln;
  }

  const hasLockControl = lockControls.length > 0;
  const hasMemoryControl = memoryControls.length > 0;
  const prefixBytes = ndefTlvOffset !== null
    ? ndefTlvOffset
    : (hasLockControl ? (lockControls[0].offset + lockControls[0].total_bytes) : 0);
  const prefixHex = prefixBytes > 0 ? fmtHex(mem.subarray(0, prefixBytes)) : '';
  const cap = (typeof userBytesCapacity === 'number' && userBytesCapacity > 0) ? userBytesCapacity : n;
  const remAfterPrefix = Math.max(0, cap - prefixBytes);
  const maxHdr = remAfterPrefix >= 259 ? 4 : 2;
  const effectiveMaxNdef = Math.max(0, remAfterPrefix - maxHdr);
  const primaryLock = hasLockControl ? lockControls[0] : null;

  return {
    has_lock_control: hasLockControl,
    lock_control_hex: primaryLock ? primaryLock.hex : '',
    lock_byte_addr: primaryLock ? primaryLock.byteAddr : null,
    lock_page: primaryLock ? primaryLock.page : null,
    lock_bits: primaryLock ? primaryLock.count : null,
    bytes_per_lock_bit: primaryLock ? primaryLock.bytesPerLockBit : null,
    lock_controls: lockControls,
    has_memory_control: hasMemoryControl,
    memory_control_hex: hasMemoryControl ? memoryControls[0].hex : '',
    memory_controls: memoryControls,
    null_padding_bytes: nullPaddingBytes,
    prefix_bytes: prefixBytes,
    prefix_hex: prefixHex,
    ndef_tlv_present: ndefTlvOffset !== null,
    ndef_tlv_offset: ndefTlvOffset,
    ndef_start_page: ndefTlvOffset !== null ? (4 + Math.floor(ndefTlvOffset / 4)) : null,
    ndef_start_byte: ndefTlvOffset !== null ? (ndefTlvOffset % 4) : null,
    ndef_header_bytes: ndefHeaderBytes,
    ndef_length: ndefLength,
    terminator_offset: terminatorOffset,
    effective_max_ndef_bytes: effectiveMaxNdef,
  };
}

export function wrapNdefTlv(ndefBytes, { prependLockTlv = false, lockTlvBytes = null, chip = 'NTAG213', customLockTlvHex = '' } = {}) {
  const ln = ndefBytes.length;
  const hdr = ln < 0xFF
    ? new Uint8Array([0x03, ln])
    : new Uint8Array([0x03, 0xFF, (ln >> 8) & 0xFF, ln & 0xFF]);
  const ndefTlv = concatBytes(hdr, ndefBytes, new Uint8Array([0xFE]));
  if (!prependLockTlv) return ndefTlv;
  const prefix = lockTlvBytes || getFactoryLockControlTlv(chip, customLockTlvHex);
  return (prefix && prefix.length) ? concatBytes(prefix, ndefTlv) : ndefTlv;
}

export function unwrapNdefTlv(mem) {
  let pos = 0;
  const n = mem.length;
  while (pos < n) {
    const t = mem[pos++];
    if (t === 0x00) continue; // NULL TLV
    if (t === 0xFE) break;    // Terminator TLV
    if (pos >= n) break;
    let ln = mem[pos++];
    if (ln === 0xFF) {
      if (pos + 2 > n) break;
      ln = (mem[pos] << 8) | mem[pos + 1];
      pos += 2;
    }
    const val = mem.slice(pos, pos + ln);
    pos += ln;
    if (t === 0x03) return val;
  }
  return new Uint8Array(0);
}

function encodeUriPayload(fullUri) {
  let bestCode = 0;
  let bestLen = 0;
  for (let code = 1; code < URI_PREFIXES.length; code++) {
    const pref = URI_PREFIXES[code];
    if (fullUri.startsWith(pref) && pref.length > bestLen) {
      bestCode = code;
      bestLen = pref.length;
    }
  }
  return concatBytes(new Uint8Array([bestCode]), textEnc.encode(fullUri.slice(bestLen)));
}

function decodeUriPayload(payload) {
  if (!payload.length) return { code: 0, prefix: '', full: '' };
  const code = payload[0];
  const prefix = code < URI_PREFIXES.length ? URI_PREFIXES[code] : '';
  const rest = textDec.decode(payload.slice(1));
  return { code, prefix, full: prefix + rest };
}

function encodeWifiWsc(rec) {
  const tlv = (attr, val) => concatBytes(
    new Uint8Array([(attr >> 8) & 0xFF, attr & 0xFF, (val.length >> 8) & 0xFF, val.length & 0xFF]),
    val,
  );
  const ssid = textEnc.encode(rec.ssid || '');
  const key = textEnc.encode(rec.password || '');
  const auth = WIFI_AUTH_MAP[rec.auth || 'wpa2_personal'] ?? 0x0020;
  const enc = WIFI_ENC_MAP[rec.encryption || 'aes'] ?? 0x0008;
  let mac;
  try {
    mac = parseHex(rec.mac || 'FF:FF:FF:FF:FF:FF');
    if (mac.length !== 6) mac = new Uint8Array([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
  } catch {
    mac = new Uint8Array([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
  }
  const cred = concatBytes(
    tlv(0x1026, new Uint8Array([0x01])),
    tlv(0x1045, ssid),
    tlv(0x1003, new Uint8Array([(auth >> 8) & 0xFF, auth & 0xFF])),
    tlv(0x100F, new Uint8Array([(enc >> 8) & 0xFF, enc & 0xFF])),
    tlv(0x1027, key),
    tlv(0x1020, mac),
  );
  return tlv(0x100E, cred);
}

function decodeWifiWsc(payload) {
  const out = { ssid: '', password: '', auth: 'wpa2_personal', encryption: 'aes', mac: '' };
  const walk = (buf) => {
    let pos = 0;
    while (pos + 4 <= buf.length) {
      const attr = (buf[pos] << 8) | buf[pos + 1];
      const ln = (buf[pos + 2] << 8) | buf[pos + 3];
      const val = buf.slice(pos + 4, pos + 4 + ln);
      pos += 4 + ln;
      if (attr === 0x100E) walk(val);
      else if (attr === 0x1045) out.ssid = textDec.decode(val);
      else if (attr === 0x1027) out.password = textDec.decode(val);
      else if (attr === 0x1003 && val.length === 2) out.auth = WIFI_AUTH_REV[(val[0] << 8) | val[1]] || 'wpa2_personal';
      else if (attr === 0x100F && val.length === 2) out.encryption = WIFI_ENC_REV[(val[0] << 8) | val[1]] || 'aes';
      else if (attr === 0x1020 && val.length === 6) out.mac = Array.from(val, (b) => b.toString(16).toUpperCase().padStart(2, '0')).join(':');
    }
  };
  walk(payload);
  return out;
}

function encodeVCard(rec) {
  const lines = ['BEGIN:VCARD', 'VERSION:3.0'];
  if (rec.name) { lines.push(`FN:${rec.name}`); lines.push(`N:;${rec.name};;;`); }
  if (rec.org) lines.push(`ORG:${rec.org}`);
  if (rec.title) lines.push(`TITLE:${rec.title}`);
  if (rec.phone) lines.push(`TEL:${rec.phone}`);
  if (rec.email) lines.push(`EMAIL:${rec.email}`);
  if (rec.url) lines.push(`URL:${rec.url}`);
  if (rec.address) lines.push(`ADR:;;${rec.address};;;;`);
  if (rec.note) lines.push(`NOTE:${rec.note}`);
  lines.push('END:VCARD');
  return textEnc.encode(lines.join('\r\n'));
}

function decodeVCard(payload) {
  const rawText = textDec.decode(payload);
  const out = { name: '', org: '', title: '', phone: '', email: '', url: '', address: '', note: '', phones: [], emails: [], raw_text: rawText };
  for (const line of rawText.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const key = line.slice(0, idx).split(';')[0].toUpperCase().trim();
    const val = line.slice(idx + 1).trim();
    if (key === 'FN') out.name = val;
    else if (key === 'N' && !out.name) out.name = val.split(';').filter(Boolean).reverse().join(' ');
    else if (key === 'ORG') out.org = val;
    else if (key === 'TITLE') out.title = val;
    else if (key === 'TEL') { if (!out.phone) out.phone = val; out.phones.push(val); }
    else if (key === 'EMAIL') { if (!out.email) out.email = val; out.emails.push(val); }
    else if (key === 'URL') out.url = val;
    else if (key === 'ADR') out.address = val.replace(/;/g, ' ').replace(/\s+/g, ' ').trim();
    else if (key === 'NOTE') out.note = val;
  }
  return out;
}

function encodeCalendar(rec) {
  const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'BEGIN:VEVENT'];
  if (rec.title) lines.push(`SUMMARY:${rec.title}`);
  if (rec.start) lines.push(`DTSTART:${rec.start.replace(/[-:]/g, '')}`);
  if (rec.end) lines.push(`DTEND:${rec.end.replace(/[-:]/g, '')}`);
  if (rec.location) lines.push(`LOCATION:${rec.location}`);
  if (rec.description) lines.push(`DESCRIPTION:${rec.description}`);
  lines.push('END:VEVENT', 'END:VCALENDAR');
  return textEnc.encode(lines.join('\r\n'));
}

function decodeCalendar(payload) {
  const rawText = textDec.decode(payload);
  const out = { title: '', start: '', end: '', location: '', description: '', raw_text: rawText };
  for (const line of rawText.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const key = line.slice(0, idx).split(';')[0].toUpperCase().trim();
    const val = line.slice(idx + 1).trim();
    if (key === 'SUMMARY') out.title = val;
    else if (key === 'DTSTART') out.start = val;
    else if (key === 'DTEND') out.end = val;
    else if (key === 'LOCATION') out.location = val;
    else if (key === 'DESCRIPTION') out.description = val;
  }
  return out;
}

function encodeBluetoothOob(rec) {
  const mac = parseHex(rec.mac || '00:00:00:00:00:00');
  if (mac.length !== 6) throw new Error('Bluetooth MAC must be 6 bytes (e.g. AA:BB:CC:DD:EE:FF)');
  const parts = [new Uint8Array(mac).reverse()];
  if (rec.name) {
    const nb = textEnc.encode(rec.name);
    parts.push(new Uint8Array([nb.length + 1, 0x09]), nb);
  }
  if (rec.cod && rec.cod.trim()) {
    const cb = parseHex(rec.cod);
    if (cb.length === 3) parts.push(new Uint8Array([4, 0x0D]), cb);
  }
  const body = concatBytes(...parts);
  const total = body.length + 2;
  return concatBytes(new Uint8Array([total & 0xFF, (total >> 8) & 0xFF]), body);
}

function decodeBluetoothOob(payload) {
  const out = { mac: '', name: '', cod: '' };
  if (payload.length < 8) return out;
  const mac = Array.from(payload.slice(2, 8)).reverse();
  out.mac = mac.map((b) => b.toString(16).toUpperCase().padStart(2, '0')).join(':');
  let pos = 8;
  while (pos < payload.length) {
    const ln = payload[pos];
    if (!ln || pos + 1 + ln > payload.length) break;
    const type = payload[pos + 1];
    const val = payload.slice(pos + 2, pos + 1 + ln);
    pos += 1 + ln;
    if (type === 0x08 || type === 0x09) out.name = textDec.decode(val);
    else if (type === 0x0D) out.cod = Array.from(val, (b) => b.toString(16).toUpperCase().padStart(2, '0')).join('');
  }
  return out;
}

export function encodeRecordDict(rec) {
  const kind = rec.kind || 'text';
  const recId = rec.id ? textEnc.encode(String(rec.id)) : new Uint8Array(0);

  if (kind === 'text') {
    const lang = textEnc.encode((rec.lang || 'en').slice(0, 63));
    const is16 = rec.encoding === 'utf-16';
    const status = (is16 ? 0x80 : 0x00) | lang.length;
    const tb = is16 ? encodeUtf16BEWithBOM(rec.text || '') : textEnc.encode(rec.text || '');
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('T'), payload: concatBytes(new Uint8Array([status]), lang, tb), recId };
  }
  if (kind === 'uri') {
    const prefix = rec.prefix || '';
    const uri = rec.uri || '';
    const full = (!prefix || uri.startsWith(prefix)) ? uri : (prefix + uri);
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(full), recId };
  }
  if (kind === 'smart_poster') {
    const subs = [];
    if (rec.uri) subs.push({ tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(rec.uri) });
    if (Array.isArray(rec.titles) && rec.titles.length) {
      for (const t of rec.titles) {
        if (!t.text) continue;
        const lang = textEnc.encode((t.lang || 'en').slice(0, 63));
        subs.push({ tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('T'), payload: concatBytes(new Uint8Array([lang.length]), lang, textEnc.encode(t.text)) });
      }
    } else if (rec.title) {
      const lang = textEnc.encode((rec.lang || 'en').slice(0, 63));
      subs.push({ tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('T'), payload: concatBytes(new Uint8Array([lang.length]), lang, textEnc.encode(rec.title)) });
    }
    if (rec.action !== '' && rec.action !== undefined && rec.action !== null) {
      subs.push({ tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('act'), payload: new Uint8Array([Number(rec.action) & 0xFF]) });
    }
    if (rec.size !== '' && rec.size !== undefined && rec.size !== null) {
      const sz = Number(rec.size) >>> 0;
      subs.push({ tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('s'), payload: new Uint8Array([(sz >>> 24) & 0xFF, (sz >>> 16) & 0xFF, (sz >>> 8) & 0xFF, sz & 0xFF]) });
    }
    if (rec.mime_type) subs.push({ tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('t'), payload: textEnc.encode(rec.mime_type) });
    if (rec.icon_hex) {
      const iconBytes = parseHex(rec.icon_hex);
      if (iconBytes.length) {
        subs.push({ tnf: TNF_MIME, typeBytes: textEnc.encode(rec.icon_mime || 'image/png'), payload: iconBytes });
      }
    }
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('Sp'), payload: encodeRawNdefMessage(subs), recId };
  }
  if (kind === 'absolute_uri') {
    const uriBytes = textEnc.encode((rec.uri || '').trim());
    const payload = rec.payload_hex ? parseHex(rec.payload_hex) : new Uint8Array(0);
    return { tnf: TNF_ABSOLUTE_URI, typeBytes: uriBytes, payload, recId };
  }
  if (kind === 'wifi') {
    return { tnf: TNF_MIME, typeBytes: textEnc.encode('application/vnd.wfa.wsc'), payload: encodeWifiWsc(rec), recId };
  }
  if (kind === 'vcard') {
    return { tnf: TNF_MIME, typeBytes: textEnc.encode('text/vcard'), payload: encodeVCard(rec), recId };
  }
  if (kind === 'calendar') {
    return { tnf: TNF_MIME, typeBytes: textEnc.encode('text/calendar'), payload: encodeCalendar(rec), recId };
  }
  if (kind === 'email') {
    const params = new URLSearchParams();
    if (rec.subject) params.set('subject', rec.subject);
    if (rec.body) params.set('body', rec.body);
    const qs = params.toString();
    const uri = `mailto:${(rec.to || '').trim()}${qs ? '?' + qs : ''}`;
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'tel') {
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(`tel:${(rec.number || '').trim()}`), recId };
  }
  if (kind === 'sms') {
    const uri = `sms:${(rec.number || '').trim()}${rec.body ? '?body=' + encodeURIComponent(rec.body) : ''}`;
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'geo') {
    const uri = `geo:${String(rec.lat || '0').trim()},${String(rec.lon || '0').trim()}${rec.query ? '?q=' + encodeURIComponent(rec.query) : ''}`;
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'bluetooth') {
    return { tnf: TNF_MIME, typeBytes: textEnc.encode('application/vnd.bluetooth.ep.oob'), payload: encodeBluetoothOob(rec), recId };
  }
  if (kind === 'ble_oob') {
    return { tnf: TNF_MIME, typeBytes: textEnc.encode('application/vnd.bluetooth.le.oob'), payload: encodeBleOob(rec), recId };
  }
  if (kind === 'social') {
    const uri = buildSocialUri(rec.platform || 'github', rec.handle || '');
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'facetime') {
    const scheme = rec.mode === 'audio' ? 'facetime-audio://' : 'facetime://';
    const target = (rec.target || '').trim();
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(`${scheme}${target}`), recId };
  }
  if (kind === 'shortcut') {
    const params = new URLSearchParams();
    params.set('name', (rec.name || '').trim());
    if (rec.input) {
      params.set('input', 'text');
      params.set('text', rec.input);
    }
    const uri = `shortcuts://run-shortcut?${params.toString()}`;
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'address') {
    const uri = `geo:0,0?q=${encodeURIComponent((rec.address || '').trim())}`;
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'crypto_uri') {
    const uri = buildCryptoUri(rec.network || 'bitcoin', rec.address || '', rec.amount || '', rec.label || '');
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'search') {
    const uri = buildSearchUri(rec.engine || 'google', rec.query || '');
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'matter') {
    const raw = String(rec.payload || '').trim();
    const uri = raw.toUpperCase().startsWith('MT:') ? raw : `MT:${raw}`;
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'wifi_dpp') {
    const uri = buildWifiDppUri(rec);
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'totp') {
    const uri = buildTotpUri(rec);
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('U'), payload: encodeUriPayload(uri), recId };
  }
  if (kind === 'windows_launch') {
    return { tnf: TNF_EXTERNAL, typeBytes: textEnc.encode('windows.com:LaunchApp'), payload: encodeWindowsLaunchApp(rec), recId };
  }
  if (kind === 'ndpp') {
    const obj = {
      product: String(rec.product || '').trim(),
      gtin: String(rec.gtin || '').trim(),
      serial: String(rec.serial || '').trim(),
      materials: String(rec.materials || '').trim(),
      url: String(rec.url || '').trim(),
      notes: String(rec.notes || '').trim(),
    };
    return { tnf: TNF_MIME, typeBytes: textEnc.encode('text/ndpp'), payload: textEnc.encode(JSON.stringify(obj)), recId };
  }
  if (kind === 'handover') {
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode(rec.handover_type || 'Hs'), payload: encodeHandoverSelect(rec), recId };
  }
  if (kind === 'signature') {
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('Sig'), payload: encodeRtdSignature(rec), recId };
  }
  if (kind === 'aar') {
    return { tnf: TNF_EXTERNAL, typeBytes: textEnc.encode('android.com:pkg'), payload: textEnc.encode((rec.package || '').trim()), recId };
  }
  if (kind === 'f532_crypto') {
    const dataBytes = rec.data_hex
      ? parseHex(rec.data_hex)
      : (rec.data ? textEnc.encode(String(rec.data)) : new Uint8Array(0));
    const payload = encodeF532CryptoPayload({
      cardType: rec.card_type || 'encrypted_data',
      alg: rec.alg || 'ed25519',
      flags: Number(rec.flags || 0),
      passwordProtected: Boolean(rec.password_protected),
      keyIdHex: rec.key_id || '',
      label: rec.label || '',
      data: dataBytes,
    });
    return { tnf: TNF_EXTERNAL, typeBytes: textEnc.encode(F532_CRYPTO_NDEF_TYPE), payload, recId };
  }
  if (kind === 'mime') {
    const payload = rec.as_hex ? parseHex(rec.payload || '') : textEnc.encode(rec.payload || '');
    return { tnf: TNF_MIME, typeBytes: textEnc.encode(rec.mime_type || 'text/plain'), payload, recId };
  }
  if (kind === 'external') {
    const payload = rec.as_hex ? parseHex(rec.payload || '') : textEnc.encode(rec.payload || '');
    return { tnf: TNF_EXTERNAL, typeBytes: textEnc.encode(rec.ext_type || 'example.com:custom'), payload, recId };
  }
  const payloadHex = rec.payload_hex || rec.raw_hex || '';
  const payload = payloadHex ? parseHex(payloadHex) : textEnc.encode(rec.payload || '');
  return { tnf: Number(rec.tnf ?? TNF_EMPTY), typeBytes: textEnc.encode(rec.type_str || ''), payload, recId };
}

export function decodeRecordToDict(rec) {
  const typeStr = textDec.decode(rec.typeBytes);
  let utf8Text = '';
  try { utf8Text = textDecStrict.decode(rec.payload); } catch {}
  const base = {
    tnf: rec.tnf,
    tnf_name: TNF_NAMES[rec.tnf] || `TNF ${rec.tnf}`,
    type_str: typeStr,
    id: textDec.decode(rec.recId || new Uint8Array(0)),
    raw_hex: fmtHex(rec.payload),
    raw_utf8: utf8Text,
    byte_len: rec.payload.length,
  };

  if (rec.tnf === TNF_WELL_KNOWN && typeStr === 'T' && rec.payload.length) {
    const status = rec.payload[0];
    const is16 = Boolean(status & 0x80);
    const ll = status & 0x3F;
    const lang = textDec.decode(rec.payload.slice(1, 1 + ll));
    const text = is16 ? decodeUtf16(rec.payload.slice(1 + ll)) : textDec.decode(rec.payload.slice(1 + ll));
    return { ...base, kind: 'text', lang, encoding: is16 ? 'utf-16' : 'utf-8', text, summary: text };
  }

  if (rec.tnf === TNF_WELL_KNOWN && typeStr === 'U') {
    const { prefix, full } = decodeUriPayload(rec.payload);
    if (full.startsWith('mailto:')) {
      const [addr, q = ''] = full.slice(7).split('?');
      const sp = new URLSearchParams(q);
      return { ...base, kind: 'email', to: addr, subject: sp.get('subject') || '', body: sp.get('body') || '', summary: full };
    }
    if (full.startsWith('tel:')) {
      return { ...base, kind: 'tel', number: full.slice(4), summary: full };
    }
    if (full.startsWith('sms:')) {
      const [num, q = ''] = full.slice(4).split('?');
      const sp = new URLSearchParams(q);
      return { ...base, kind: 'sms', number: num, body: sp.get('body') || '', summary: full };
    }
    if (full.startsWith('geo:')) {
      const [coords, q = ''] = full.slice(4).split('?');
      const [lat = '', lon = ''] = coords.split(',');
      const sp = new URLSearchParams(q);
      const query = sp.get('q') || '';
      if (lat === '0' && lon === '0' && query) {
        return { ...base, kind: 'address', address: query, full_uri: full, summary: query };
      }
      return { ...base, kind: 'geo', lat, lon, query, summary: full };
    }
    if (full.startsWith('facetime-audio://') || full.startsWith('facetime://')) {
      const isAudio = full.startsWith('facetime-audio://');
      const target = full.slice(isAudio ? 17 : 11);
      return { ...base, kind: 'facetime', mode: isAudio ? 'audio' : 'video', target, full_uri: full, summary: full };
    }
    if (full.startsWith('shortcuts://run-shortcut')) {
      const q = full.split('?')[1] || '';
      const sp = new URLSearchParams(q);
      const name = sp.get('name') || '';
      const input = sp.get('text') || '';
      return { ...base, kind: 'shortcut', name, input, full_uri: full, summary: `Shortcut: ${name}${input ? ` (${input})` : ''}` };
    }
    const cryptoMatch = full.match(/^(bitcoin|ethereum|solana|litecoin):([^?]+)(?:\?(.*))?$/i);
    if (cryptoMatch) {
      const network = cryptoMatch[1].toLowerCase();
      const address = cryptoMatch[2];
      const sp = new URLSearchParams(cryptoMatch[3] || '');
      const amount = sp.get('amount') || sp.get('value') || '';
      const label = sp.get('label') || '';
      return {
        ...base,
        kind: 'crypto_uri',
        network,
        address,
        amount,
        label,
        full_uri: full,
        summary: `${network.toUpperCase()}: ${address}${amount ? ` (${amount})` : ''}`,
      };
    }
    if (/^MT:/i.test(full)) {
      return { ...base, kind: 'matter', payload: full, full_uri: full, summary: `Matter: ${full}` };
    }
    if (/^DPP:/i.test(full)) {
      const d = parseWifiDppUri(full);
      return { ...base, kind: 'wifi_dpp', ...d, full_uri: full, summary: `Wi-Fi DPP${d.mac ? ' (' + d.mac + ')' : ''}` };
    }
    if (/^otpauth:\/\/(totp|hotp)\//i.test(full)) {
      const t = parseTotpUri(full);
      return { ...base, kind: 'totp', ...t, full_uri: full, summary: `TOTP: ${t.issuer ? t.issuer + ':' : ''}${t.account}` };
    }
    for (const [eng, spec] of Object.entries(SEARCH_ENGINES)) {
      if (full.startsWith(spec.prefix)) {
        const query = decodeURIComponent(full.slice(spec.prefix.length));
        return { ...base, kind: 'search', engine: eng, query, full_uri: full, summary: `Search (${spec.label}): ${query}` };
      }
    }
    for (const [plat, spec] of Object.entries(SOCIAL_PLATFORMS)) {
      if (full.startsWith(spec.prefix)) {
        const rest = full.slice(spec.prefix.length);
        if (rest && !rest.includes('/') && !rest.includes('?')) {
          return { ...base, kind: 'social', platform: plat, handle: rest, full_uri: full, summary: `${spec.label}: ${rest}` };
        }
      }
    }
    return { ...base, kind: 'uri', prefix, uri: full.slice(prefix.length), full_uri: full, summary: full };
  }

  if (rec.tnf === TNF_WELL_KNOWN && typeStr === 'Sp') {
    const subs = decodeRawNdefMessage(rec.payload);
    const sp = {
      ...base, kind: 'smart_poster', uri: '', title: '', lang: 'en', titles: [],
      action: '', size: '', mime_type: '', icon_mime: '', icon_hex: '', icon_data_url: '',
    };
    for (const s of subs) {
      const st = textDec.decode(s.typeBytes);
      if (s.tnf === TNF_WELL_KNOWN && st === 'U') sp.uri = decodeUriPayload(s.payload).full;
      else if (s.tnf === TNF_WELL_KNOWN && st === 'T' && s.payload.length) {
        const isUtf16 = Boolean(s.payload[0] & 0x80);
        const ll = s.payload[0] & 0x3F;
        const tLang = textDec.decode(s.payload.slice(1, 1 + ll));
        const body = s.payload.slice(1 + ll);
        let tText;
        if (isUtf16) {
          const isLe = body.length >= 2 && body[0] === 0xFF && body[1] === 0xFE;
          tText = new TextDecoder(isLe ? 'utf-16le' : 'utf-16be').decode(body).replace(/^\uFEFF/, '');
        } else {
          tText = textDec.decode(body);
        }
        sp.titles.push({ lang: tLang, text: tText });
        if (!sp.title) { sp.lang = tLang; sp.title = tText; }
      } else if (s.tnf === TNF_WELL_KNOWN && st === 'act' && s.payload.length) {
        sp.action = String(s.payload[0]);
      } else if (s.tnf === TNF_WELL_KNOWN && st === 's' && s.payload.length === 4) {
        sp.size = String(((s.payload[0] << 24) | (s.payload[1] << 16) | (s.payload[2] << 8) | s.payload[3]) >>> 0);
      } else if (s.tnf === TNF_WELL_KNOWN && st === 't') {
        sp.mime_type = textDec.decode(s.payload);
      } else if (s.tnf === TNF_MIME && st.toLowerCase().startsWith('image/')) {
        sp.icon_mime = st;
        sp.icon_hex = fmtHex(s.payload);
        if (typeof btoa === 'function') {
          let bin = '';
          for (let i = 0; i < s.payload.length; i++) bin += String.fromCharCode(s.payload[i]);
          sp.icon_data_url = `data:${st};base64,${btoa(bin)}`;
        }
      }
    }
    sp.summary = [sp.title, sp.uri, sp.icon_mime ? `[icon ${sp.icon_mime}]` : ''].filter(Boolean).join(' - ');
    return sp;
  }

  if (rec.tnf === TNF_WELL_KNOWN && (typeStr === 'Hs' || typeStr === 'Hr' || typeStr === 'Hc') && rec.payload.length) {
    const ver = `${(rec.payload[0] >> 4) & 0x0F}.${rec.payload[0] & 0x0F}`;
    const nested = decodeRawNdefMessage(rec.payload.slice(1));
    const carriers = [];
    const refIds = [];
    let firstCps = 1;
    const powerNames = ['Inactive', 'Active', 'Activating', 'Unknown'];
    for (const nr of nested) {
      const nt = textDec.decode(nr.typeBytes);
      if (nt === 'ac' && nr.payload.length >= 2) {
        const cpsNum = nr.payload[0] & 0x03;
        if (!refIds.length) firstCps = cpsNum;
        const cps = powerNames[cpsNum] || 'Unknown';
        const refLen = nr.payload[1];
        const refId = textDec.decode(nr.payload.slice(2, 2 + refLen));
        refIds.push(refId || '0');
        carriers.push(`${refId || 'carrier'} (${cps})`);
      }
    }
    return {
      ...base, kind: 'handover', handover_type: typeStr, version: ver,
      carriers, carrier_refs: refIds.join(','), cps: String(firstCps),
      summary: `Handover ${typeStr} v${ver}${carriers.length ? ': ' + carriers.join(', ') : ''}`,
    };
  }

  if (rec.tnf === TNF_WELL_KNOWN && typeStr === 'Sig' && rec.payload.length >= 2) {
    const sigVer = rec.payload[0];
    const sigType = rec.payload[1] & 0x7F;
    const sigTypes = { 0: 'Not present', 1: 'RSASSA-PSS-1024', 2: 'RSASSA-PKCS1-v1_5-1024', 3: 'DSA-1024', 4: 'ECDSA-P192', 5: 'RSASSA-PSS-2048', 6: 'RSASSA-PKCS1-v1_5-2048', 7: 'ECDSA-P224', 8: 'ECDSA-K233', 9: 'ECDSA-B233', 10: 'ECDSA-P256' };
    let sigHex = '';
    if (rec.payload.length >= 4) {
      const sigLen = ((rec.payload[2] << 8) | rec.payload[3]) >>> 0;
      if (4 + sigLen <= rec.payload.length) {
        sigHex = fmtHex(rec.payload.slice(4, 4 + sigLen));
      }
    }
    return {
      ...base, kind: 'signature', version: sigVer,
      sig_type_id: String(sigType),
      sig_type: sigTypes[sigType] || `0x${sigType.toString(16)}`,
      sig_hex: sigHex,
      summary: `Signature v${sigVer} (${sigTypes[sigType] || 'type ' + sigType}, ${rec.payload.length}B)`,
    };
  }

  if (rec.tnf === TNF_ABSOLUTE_URI) {
    return {
      ...base, kind: 'absolute_uri', uri: typeStr, full_uri: typeStr,
      payload_hex: fmtHex(rec.payload), summary: typeStr,
    };
  }

  if (rec.tnf === TNF_MIME) {
    const mt = typeStr.toLowerCase();
    if (mt === 'application/vnd.wfa.wsc') {
      const w = decodeWifiWsc(rec.payload);
      return { ...base, kind: 'wifi', ...w, summary: `SSID: ${w.ssid} (${w.auth})` };
    }
    if (mt === 'text/vcard' || mt === 'text/x-vcard') {
      const v = decodeVCard(rec.payload);
      return { ...base, kind: 'vcard', ...v, summary: v.name || v.email || v.phone || 'vCard' };
    }
    if (mt === 'text/calendar') {
      const c = decodeCalendar(rec.payload);
      return { ...base, kind: 'calendar', ...c, summary: c.title || 'Calendar Event' };
    }
    if (mt === 'application/vnd.bluetooth.ep.oob') {
      const b = decodeBluetoothOob(rec.payload);
      return { ...base, kind: 'bluetooth', ...b, summary: `${b.name} (${b.mac})`.trim() };
    }
    if (mt === 'application/vnd.bluetooth.le.oob') {
      const b = decodeBleOob(rec.payload);
      return { ...base, kind: 'ble_oob', ...b, summary: `${b.name || 'BLE Device'} (${b.mac}, ${b.addr_type})`.trim() };
    }
    if (mt === 'text/ndpp') {
      try {
        const obj = JSON.parse(textDec.decode(rec.payload));
        return {
          ...base,
          kind: 'ndpp',
          product: obj.product || '',
          gtin: obj.gtin || '',
          serial: obj.serial || '',
          materials: obj.materials || '',
          url: obj.url || '',
          notes: obj.notes || '',
          summary: `DPP: ${obj.product || obj.gtin || 'Product Passport'}`,
        };
      } catch {}
    }
    let val, asHex = false;
    try { val = textDecStrict.decode(rec.payload); } catch { val = fmtHex(rec.payload); asHex = true; }
    return { ...base, kind: 'mime', mime_type: typeStr, payload: val, as_hex: asHex, summary: `${mt}: ${val.slice(0, 60)}` };
  }

  if (rec.tnf === TNF_EXTERNAL) {
    if (typeStr === 'android.com:pkg') {
      const pkg = textDec.decode(rec.payload);
      return { ...base, kind: 'aar', package: pkg, summary: `App: ${pkg}` };
    }
    if (typeStr === 'windows.com:LaunchApp') {
      const w = decodeWindowsLaunchApp(rec.payload);
      return { ...base, kind: 'windows_launch', ...w, summary: `WinApp: ${w.app_id || '(none)'}` };
    }
    if (typeStr === F532_CRYPTO_NDEF_TYPE) {
      try {
        const dec = decodeF532CryptoPayload(rec.payload);
        const lockNote = dec.passwordProtected ? ' · PWD' : '';
        const lblNote = dec.label ? ` · ${dec.label}` : '';
        return {
          ...base,
          kind: 'f532_crypto',
          card_type: dec.cardType,
          card_type_label: dec.cardTypeLabel,
          alg: dec.alg,
          alg_label: dec.algLabel,
          flags: dec.flags,
          password_protected: dec.passwordProtected,
          key_id: dec.keyIdHex,
          label: dec.label,
          data_hex: dec.dataHex,
          data_len: dec.dataLen,
          f532_crypto: dec,
          summary: `${dec.cardTypeLabel} (${dec.algLabel}${lockNote}) · Key ${dec.keyIdHex.slice(0, 8)}${lblNote}`,
        };
      } catch {
        // Fallback to generic external record if malformed
      }
    }
    let val, asHex = false;
    try { val = textDecStrict.decode(rec.payload); } catch { val = fmtHex(rec.payload); asHex = true; }
    return { ...base, kind: 'external', ext_type: typeStr, payload: val, as_hex: asHex, summary: `${typeStr}: ${val.slice(0, 60)}` };
  }

  return { ...base, kind: 'raw', payload_hex: fmtHex(rec.payload), summary: `TNF=${rec.tnf} ${typeStr} (${rec.payload.length}B)` };
}

export function encodeRecords(records) {
  return encodeRawNdefMessage(records.map(encodeRecordDict));
}

export function decodeRecords(ndefBytes) {
  if (!ndefBytes || !ndefBytes.length) return [];
  return decodeRawNdefMessage(ndefBytes).map(decodeRecordToDict);
}

// =============================================================================
// BLE OOB (application/vnd.bluetooth.le.oob) & URI-SCHEME HELPERS
// =============================================================================

export const BLE_LE_ROLES = {
  0x00: 'peripheral_only',
  0x01: 'central_only',
  0x02: 'peripheral_preferred',
  0x03: 'central_preferred',
};
const BLE_LE_ROLE_IDS = Object.fromEntries(Object.entries(BLE_LE_ROLES).map(([k, v]) => [v, Number(k)]));

export function encodeBleOob(rec) {
  const parts = [];
  const macHex = String(rec.mac || '00:00:00:00:00:00').replace(/[^0-9a-fA-F]/g, '');
  const macBytes = parseHex(macHex.padEnd(12, '0').slice(0, 12));
  const leMac = new Uint8Array(6);
  for (let i = 0; i < 6; i++) leMac[i] = macBytes[5 - i];
  const addrTypeByte = rec.addr_type === 'random' ? 0x01 : 0x00;
  // AD Type 0x1B: LE Bluetooth Device Address (len=8: 1B type + 6B LE MAC + 1B addrType)
  parts.push(new Uint8Array([8, 0x1B, ...leMac, addrTypeByte]));

  // AD Type 0x1C: LE Role (len=2: 1B type + 1B role)
  const roleByte = BLE_LE_ROLE_IDS[rec.le_role] ?? 0x00;
  parts.push(new Uint8Array([2, 0x1C, roleByte]));

  // AD Type 0x09: Complete Local Name
  if (rec.name) {
    const nb = textEnc.encode(String(rec.name).trim());
    if (nb.length) parts.push(concatBytes(new Uint8Array([nb.length + 1, 0x09]), nb));
  }

  // AD Type 0x10: Security Manager TK Value (16 bytes)
  if (rec.tk_hex) {
    const tk = parseHex(rec.tk_hex);
    if (tk.length === 16) parts.push(concatBytes(new Uint8Array([17, 0x10]), tk));
  }
  return concatBytes(...parts);
}

export function decodeBleOob(bytes) {
  const out = { mac: '', addr_type: 'public', le_role: 'peripheral_only', name: '', tk_hex: '' };
  if (!bytes || !bytes.length) return out;
  let pos = 0;
  while (pos < bytes.length) {
    const len = bytes[pos++];
    if (!len || pos + len > bytes.length) break;
    const adType = bytes[pos];
    const data = bytes.slice(pos + 1, pos + len);
    pos += len;
    if (adType === 0x1B && data.length >= 7) {
      const macRev = Array.from(data.slice(0, 6)).reverse().map((b) => b.toString(16).toUpperCase().padStart(2, '0'));
      out.mac = macRev.join(':');
      out.addr_type = data[6] === 0x01 ? 'random' : 'public';
    } else if (adType === 0x1C && data.length >= 1) {
      out.le_role = BLE_LE_ROLES[data[0]] || `0x${data[0].toString(16)}`;
    } else if ((adType === 0x09 || adType === 0x08) && data.length) {
      out.name = textDec.decode(data);
    } else if (adType === 0x10 && data.length) {
      out.tk_hex = fmtHex(data);
    }
  }
  return out;
}

export const SOCIAL_PLATFORMS = {
  github: { label: 'GitHub', prefix: 'https://github.com/' },
  instagram: { label: 'Instagram', prefix: 'https://instagram.com/' },
  x: { label: 'X / Twitter', prefix: 'https://x.com/' },
  linkedin: { label: 'LinkedIn', prefix: 'https://linkedin.com/in/' },
  youtube: { label: 'YouTube', prefix: 'https://youtube.com/@' },
  tiktok: { label: 'TikTok', prefix: 'https://tiktok.com/@' },
  bluesky: { label: 'Bluesky', prefix: 'https://bsky.app/profile/' },
  facebook: { label: 'Facebook', prefix: 'https://facebook.com/' },
  telegram: { label: 'Telegram', prefix: 'https://t.me/' },
  reddit: { label: 'Reddit', prefix: 'https://reddit.com/u/' },
  discord: { label: 'Discord Invite', prefix: 'https://discord.gg/' },
};

export function buildSocialUri(platform = 'github', handle = '') {
  const clean = String(handle || '').trim().replace(/^@+/, '');
  if (/^https?:\/\//i.test(clean)) return clean;
  const spec = SOCIAL_PLATFORMS[platform] || SOCIAL_PLATFORMS.github;
  return `${spec.prefix}${clean}`;
}

export const CRYPTO_NETWORKS = {
  bitcoin: { label: 'Bitcoin (BTC)', scheme: 'bitcoin', amountKey: 'amount' },
  ethereum: { label: 'Ethereum (ETH)', scheme: 'ethereum', amountKey: 'value' },
  solana: { label: 'Solana (SOL)', scheme: 'solana', amountKey: 'amount' },
  litecoin: { label: 'Litecoin (LTC)', scheme: 'litecoin', amountKey: 'amount' },
};

export function buildCryptoUri(network = 'bitcoin', address = '', amount = '', label = '') {
  const net = CRYPTO_NETWORKS[network] || CRYPTO_NETWORKS.bitcoin;
  const addr = String(address || '').trim();
  const params = new URLSearchParams();
  if (String(amount || '').trim()) params.set(net.amountKey, String(amount).trim());
  if (String(label || '').trim()) params.set('label', String(label).trim());
  const qs = params.toString();
  return `${net.scheme}:${addr}${qs ? '?' + qs : ''}`;
}

export const SEARCH_ENGINES = {
  google: { label: 'Google', prefix: 'https://www.google.com/search?q=' },
  duckduckgo: { label: 'DuckDuckGo', prefix: 'https://duckduckgo.com/?q=' },
  bing: { label: 'Bing', prefix: 'https://www.bing.com/search?q=' },
  wikipedia: { label: 'Wikipedia', prefix: 'https://en.wikipedia.org/wiki/Special:Search?search=' },
  youtube: { label: 'YouTube', prefix: 'https://www.youtube.com/results?search_query=' },
};

export function buildSearchUri(engine = 'google', query = '') {
  const spec = SEARCH_ENGINES[engine] || SEARCH_ENGINES.google;
  return `${spec.prefix}${encodeURIComponent(String(query || '').trim())}`;
}

export function buildWifiDppUri(rec) {
  const raw = String(rec.raw_dpp || '').trim();
  if (raw && /^DPP:/i.test(raw)) return raw;
  const parts = [];
  if (rec.channel) parts.push(`C:${String(rec.channel).trim()}`);
  if (rec.mac) parts.push(`M:${String(rec.mac).replace(/[^0-9a-fA-F]/g, '').toUpperCase()}`);
  if (rec.info) parts.push(`I:${String(rec.info).trim()}`);
  if (rec.pubkey) parts.push(`K:${String(rec.pubkey).trim()}`);
  return `DPP:${parts.join(';')};;`;
}

export function parseWifiDppUri(uri) {
  const out = { channel: '', mac: '', info: '', pubkey: '', raw_dpp: uri };
  const body = String(uri || '').replace(/^DPP:/i, '').replace(/;;$/, '');
  for (const seg of body.split(';')) {
    const idx = seg.indexOf(':');
    if (idx < 0) continue;
    const k = seg.slice(0, idx).toUpperCase();
    const v = seg.slice(idx + 1);
    if (k === 'C') out.channel = v;
    else if (k === 'M') out.mac = v;
    else if (k === 'I') out.info = v;
    else if (k === 'K') out.pubkey = v;
  }
  return out;
}

export function buildTotpUri(rec) {
  const issuer = String(rec.issuer || '').trim();
  const account = String(rec.account || 'user@example.com').trim();
  const secret = String(rec.secret || '').replace(/\s+/g, '').toUpperCase();
  const digits = String(rec.digits || '6').trim();
  const period = String(rec.period || '30').trim();
  const label = issuer ? `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}` : encodeURIComponent(account);
  const params = new URLSearchParams();
  if (secret) params.set('secret', secret);
  if (issuer) params.set('issuer', issuer);
  if (digits && digits !== '6') params.set('digits', digits);
  if (period && period !== '30') params.set('period', period);
  return `otpauth://totp/${label}?${params.toString()}`;
}

export function parseTotpUri(uri) {
  const withoutScheme = String(uri || '').replace(/^otpauth:\/\/(totp|hotp)\//i, '');
  const [labelPart, q = ''] = withoutScheme.split('?');
  const decodedLabel = decodeURIComponent(labelPart || '');
  const sp = new URLSearchParams(q);
  let issuer = sp.get('issuer') || '';
  let account = decodedLabel;
  if (decodedLabel.includes(':')) {
    const idx = decodedLabel.indexOf(':');
    if (!issuer) issuer = decodedLabel.slice(0, idx);
    account = decodedLabel.slice(idx + 1);
  }
  return {
    issuer,
    account,
    secret: sp.get('secret') || '',
    digits: sp.get('digits') || '6',
    period: sp.get('period') || '30',
  };
}

function encodeUtf16LeLen(str) {
  const s = String(str || '');
  const bytes = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    bytes[i * 2] = code & 0xFF;
    bytes[i * 2 + 1] = (code >>> 8) & 0xFF;
  }
  return concatBytes(new Uint8Array([(bytes.length >>> 8) & 0xFF, bytes.length & 0xFF]), bytes);
}

function readUtf16LeLen(bytes, off) {
  if (off + 2 > bytes.length) return { str: '', next: bytes.length };
  const len = (bytes[off] << 8) | bytes[off + 1];
  const start = off + 2;
  const end = Math.min(bytes.length, start + len);
  let str = '';
  for (let i = start; i + 1 < end; i += 2) {
    str += String.fromCharCode(bytes[i] | (bytes[i + 1] << 8));
  }
  return { str, next: end };
}

export function encodeWindowsLaunchApp(rec) {
  const platform = String(rec.platform || 'Windows').trim();
  const appId = String(rec.app_id || '').trim();
  const args = String(rec.args || '').trim();
  return concatBytes(
    new Uint8Array([0x00, 0x01]), // 1 platform-app pair
    encodeUtf16LeLen(platform),
    encodeUtf16LeLen(appId),
    encodeUtf16LeLen(args),
  );
}

export function decodeWindowsLaunchApp(bytes) {
  const out = { platform: 'Windows', app_id: '', args: '' };
  if (!bytes || bytes.length < 4) return out;
  const count = (bytes[0] << 8) | bytes[1];
  let off = 2;
  if (count >= 1) {
    const p = readUtf16LeLen(bytes, off); out.platform = p.str; off = p.next;
    const a = readUtf16LeLen(bytes, off); out.app_id = a.str; off = a.next;
  }
  if (off + 2 <= bytes.length) {
    const ar = readUtf16LeLen(bytes, off); out.args = ar.str;
  }
  return out;
}

export function encodeHandoverSelect(rec) {
  const verStr = String(rec.version || '1.3');
  const [maj = 1, min = 3] = verStr.split('.').map((x) => Number(x) || 0);
  const verByte = ((maj & 0x0F) << 4) | (min & 0x0F);
  const carrierRefs = String(rec.carrier_refs || '0').split(',').map((s) => s.trim()).filter(Boolean);
  const cps = Number(rec.cps ?? 1) & 0x03; // 0=Inactive, 1=Active, 2=Activating, 3=Unknown
  const acRecs = carrierRefs.map((ref) => {
    const refBytes = textEnc.encode(ref);
    const payload = concatBytes(new Uint8Array([cps, refBytes.length]), refBytes, new Uint8Array([0x00]));
    return { tnf: TNF_WELL_KNOWN, typeBytes: textEnc.encode('ac'), payload };
  });
  return concatBytes(new Uint8Array([verByte]), encodeRawNdefMessage(acRecs));
}

export function encodeRtdSignature(rec) {
  const ver = Number(rec.version ?? 1) & 0xFF;
  const sigType = Number(rec.sig_type_id ?? 10) & 0xFF; // 10 = ECDSA-P256
  const sigBytes = rec.sig_hex ? parseHex(rec.sig_hex) : new Uint8Array(0);
  return concatBytes(
    new Uint8Array([ver, sigType, (sigBytes.length >>> 8) & 0xFF, sigBytes.length & 0xFF]),
    sigBytes,
    new Uint8Array([0x00, 0x00]), // certFormat=0, certCount=0
  );
}
