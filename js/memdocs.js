// Memory Explorer: Byte & Bit-Level Inspector for PN532-Supported NFC Tags
// Covers: NTAG21x, NTAG I2C Plus 1K/2K, MIFARE Ultralight / EV1 / C, MIFARE Classic Mini/1K/4K,
//         Type 1 Jewel / Topaz 512, Gaming Tags (Amiibo v2/v3 + Key Vault Decrypted Overlay,
//         LEGO Dimensions, Skylanders, Disney Infinity, Topaz 512), and 3D Printer Filament Tags
//         (Bambu Lab RFID, Anycubic ACE Pro, Creality CFS, OpenTag3D, OpenSpool, OpenPrintTag).

import { NTAG_PROFILES, parseHex, fmtHex, concatBytes } from './constants.js';
import { decodeMifareAccessBits, parseMifareBlock0, decodeMadFunctionCluster } from './mifare_tools.js';
import { decodeControlTlvValue, inspectType2TlvLayout } from './ndef.js';

function toBin8(b) {
  const s = (b & 0xFF).toString(2).padStart(8, '0');
  return s.slice(0, 4) + ' ' + s.slice(4);
}

function bit(b, pos) {
  return (b >> pos) & 1;
}

function hex2(b) {
  return `0x${(b & 0xFF).toString(16).toUpperCase().padStart(2, '0')}`;
}

function asciiChar(b) {
  return (b !== null && b !== undefined && b >= 32 && b < 127) ? `'${String.fromCharCode(b)}'` : 'non-printable';
}

function makeBitRows(b, defs) {
  return defs.map((d) => {
    if (d.hi !== undefined && d.lo !== undefined) {
      const mask = ((1 << (d.hi - d.lo + 1)) - 1);
      const val = (b >> d.lo) & mask;
      const bitsStr = val.toString(2).padStart(d.hi - d.lo + 1, '0');
      return {
        bits: d.hi === d.lo ? `Bit ${d.hi}` : `Bits ${d.hi}:${d.lo}`,
        name: d.name,
        val: bitsStr,
        active: val !== 0,
        meaning: typeof d.explain === 'function' ? d.explain(val) : d.explain,
      };
    }
    const v = bit(b, d.bit);
    return {
      bits: `Bit ${d.bit}`,
      name: d.name,
      val: String(v),
      active: v === 1,
      meaning: typeof d.explain === 'function' ? d.explain(v) : (v ? (d.one || 'Enabled / Set') : (d.zero || 'Disabled / Clear')),
    };
  });
}

function computeAmiiboUidPwdHex(getPageBytes) {
  const p0 = getPageBytes(0);
  const p1 = getPageBytes(1);
  if (!p0 || p0.length < 3 || !p1 || p1.length < 4) return null;
  const u = [p0[0], p0[1], p0[2], p1[0], p1[1], p1[2], p1[3]];
  const pwd = [
    (0xAA ^ u[1] ^ u[3]) & 0xFF,
    (0x55 ^ u[2] ^ u[4]) & 0xFF,
    (0xAA ^ u[3] ^ u[5]) & 0xFF,
    (0x55 ^ u[4] ^ u[6]) & 0xFF,
  ];
  return fmtHex(new Uint8Array(pwd));
}

// =============================================================================
// NDEF TLV & Filament Payload Byte Locators (OpenTag3D, OpenSpool, OpenPrintTag)
// =============================================================================

const TNF_NAMES = [
  '0x00 Empty',
  '0x01 Well-Known RTD',
  '0x02 MIME Media',
  '0x03 Absolute URI',
  '0x04 External Type',
  '0x05 Unknown',
  '0x06 Unchanged (Chunk)',
  '0x07 Reserved',
];

function makeNdefHeaderBits(hdr) {
  return makeBitRows(hdr, [
    { bit: 7, name: 'MB', zero: 'Not first record', one: 'Message Begin (first record in NDEF message)' },
    { bit: 6, name: 'ME', zero: 'More records follow', one: 'Message End (final record in NDEF message)' },
    { bit: 5, name: 'CF', zero: 'Complete record', one: 'Chunk Flag (chunked payload continues)' },
    { bit: 4, name: 'SR', zero: '32-bit Payload Length (4 bytes)', one: 'Short Record (1-byte Payload Length, 0-255B)' },
    { bit: 3, name: 'IL', zero: 'No ID Length / Record ID field', one: 'ID Length & Record ID present' },
    { hi: 2, lo: 0, name: 'TNF', explain: (v) => TNF_NAMES[v] || `TNF ${v}` },
  ]);
}

function collectType2UserBytes(tag, profile) {
  if (!tag || !Array.isArray(tag.pages)) return null;
  const maxUser = Math.min(profile.userEnd, tag.pages.reduce((m, p) => Math.max(m, p.page), 0));
  if (maxUser < profile.userStart) return null;
  const buf = new Uint8Array((maxUser - profile.userStart + 1) * 4);
  for (const p of tag.pages) {
    if (p.page >= profile.userStart && p.page <= maxUser && p.hex && !p.hex.includes('--')) {
      const b4 = parseHex(p.hex);
      if (b4.length === 4) buf.set(b4, (p.page - profile.userStart) * 4);
    }
  }
  return buf;
}

function collectMifareMadUserBytes(tag) {
  if (!tag || !Array.isArray(tag.sectors)) return null;
  const chunks = [];
  const blockRanges = [];
  let cursor = 0;
  for (const s of tag.sectors) {
    if (s.sector === 0 || s.sector === 16 || !s.authed || !Array.isArray(s.blocks)) continue;
    for (const b of s.blocks) {
      if (b.is_trailer || !b.hex || b.hex.includes('--')) continue;
      const b16 = parseHex(b.hex);
      if (b16.length === 16) {
        blockRanges.push({ block: b.block, sector: s.sector, start: cursor, end: cursor + 16 });
        chunks.push(b16);
        cursor += 16;
      }
    }
  }
  if (!chunks.length) return null;
  return { bytes: concatBytes(...chunks), blockRanges };
}

function locateTlvAndNdefByte(stream, targetOffset) {
  if (!stream || targetOffset < 0 || targetOffset >= stream.length) return null;
  let i = 0;
  while (i < stream.length) {
    const t = stream[i];
    if (t === 0x00) {
      if (targetOffset === i) return { kind: 'tlv_null' };
      i++;
      continue;
    }
    if (t === 0xFE) {
      if (targetOffset === i) return { kind: 'tlv_terminator' };
      return null;
    }
    if (i + 1 >= stream.length) return null;
    let len = 0;
    let lenStart = i + 1;
    let lenEnd = i + 1;
    if (stream[i + 1] === 0xFF) {
      if (i + 3 >= stream.length) return null;
      len = (stream[i + 2] << 8) | stream[i + 3];
      lenEnd = i + 3;
    } else {
      len = stream[i + 1];
    }
    const valStart = lenEnd + 1;
    const valEnd = valStart + len;
    const valSlice = stream.subarray(valStart, Math.min(valEnd, stream.length));
    if (targetOffset === i) return { kind: 'tlv_tag', tlvType: t, tlvLen: len, valBytes: valSlice };
    if (targetOffset >= lenStart && targetOffset <= lenEnd) {
      return { kind: 'tlv_len', tlvType: t, tlvLen: len, is3Byte: stream[i + 1] === 0xFF, lenByteIdx: targetOffset - lenStart, valBytes: valSlice };
    }
    if (targetOffset >= valStart && targetOffset < valEnd) {
      if (t !== 0x03) return { kind: 'tlv_other_val', tlvType: t, tlvLen: len, offsetInVal: targetOffset - valStart, valBytes: valSlice };
      // Parse NDEF message records inside TLV 0x03
      let rPos = valStart;
      let recIdx = 0;
      while (rPos < valEnd && rPos < stream.length) {
        const hdr = stream[rPos];
        const sr = (hdr & 0x10) !== 0;
        const il = (hdr & 0x08) !== 0;
        const tnf = hdr & 0x07;
        let p = rPos + 1;
        if (p >= valEnd) break;
        const typeLen = stream[p];
        const typeLenPos = p;
        p++;
        let payloadLen = 0;
        const payloadLenStart = p;
        if (sr) {
          if (p >= valEnd) break;
          payloadLen = stream[p];
          p++;
        } else {
          if (p + 3 >= valEnd) break;
          payloadLen = ((stream[p] << 24) >>> 0) + (stream[p + 1] << 16) + (stream[p + 2] << 8) + stream[p + 3];
          p += 4;
        }
        const payloadLenEnd = p - 1;
        let idLen = 0;
        let idLenPos = -1;
        if (il) {
          if (p >= valEnd) break;
          idLenPos = p;
          idLen = stream[p];
          p++;
        }
        const typeStart = p;
        const typeEnd = typeStart + typeLen;
        const idStart = typeEnd;
        const idEnd = idStart + idLen;
        const payloadStart = idEnd;
        const payloadEnd = payloadStart + payloadLen;
        const typeBytes = stream.subarray(typeStart, Math.min(typeEnd, stream.length));
        const typeStr = Array.from(typeBytes, (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '')).join('');
        const payloadBytes = stream.subarray(payloadStart, Math.min(payloadEnd, stream.length));

        if (targetOffset === rPos) return { kind: 'ndef_hdr', recIdx, hdr, tnf, sr, il, typeStr, payloadLen };
        if (targetOffset === typeLenPos) return { kind: 'ndef_type_len', recIdx, typeLen, typeStr };
        if (targetOffset >= payloadLenStart && targetOffset <= payloadLenEnd) return { kind: 'ndef_payload_len', recIdx, payloadLen, sr, typeStr };
        if (targetOffset === idLenPos) return { kind: 'ndef_id_len', recIdx, idLen, typeStr };
        if (targetOffset >= typeStart && targetOffset < typeEnd) return { kind: 'ndef_type', recIdx, tnf, typeStr, offsetInType: targetOffset - typeStart };
        if (targetOffset >= idStart && targetOffset < idEnd) return { kind: 'ndef_id', recIdx, typeStr, offsetInId: targetOffset - idStart };
        if (targetOffset >= payloadStart && targetOffset < payloadEnd) {
          return {
            kind: 'ndef_payload',
            recIdx,
            tnf,
            typeStr,
            payloadBytes,
            payloadLen,
            payloadOffset: targetOffset - payloadStart,
          };
        }
        rPos = payloadEnd;
        recIdx++;
        if (hdr & 0x40) break; // ME
      }
      return null;
    }
    i = valEnd;
  }
  return null;
}

function readU16BE(buf, off) {
  if (!buf || off + 1 >= buf.length) return 0;
  return ((buf[off] << 8) | buf[off + 1]) >>> 0;
}

function describeOpenTag3DPayloadByte(payload, off, b, ft) {
  const offHex = `+0x${off.toString(16).toUpperCase().padStart(2, '0')}`;
  let field = 'Reserved / Extension Field';
  let detail = `OpenTag3D binary payload byte at ${offHex}.`;

  if (off <= 0x01) {
    const v = (readU16BE(payload, 0x00) / 1000).toFixed(3);
    field = `Spec Version[${off}] (BE uint16 / 1000)`;
    detail = `OpenTag3D specification version = v${v} (raw ${readU16BE(payload, 0x00)}).`;
  } else if (off >= 0x02 && off <= 0x06) {
    field = `Base Material[${off - 0x02}] (5B ASCII)`;
    detail = `ASCII ${asciiChar(b)} · Base polymer = "${ft?.material || 'PLA'}".`;
  } else if (off >= 0x07 && off <= 0x0B) {
    field = `Material Modifiers[${off - 0x07}] (5B ASCII)`;
    detail = `ASCII ${asciiChar(b)} · Material subtype/modifiers ("${ft?.detailed_material || ''}").`;
  } else if (off >= 0x0C && off <= 0x1B) {
    field = `Manufacturer / Brand[${off - 0x0C}] (16B UTF-8)`;
    detail = `ASCII ${asciiChar(b)} · Manufacturer = "${ft?.brand || 'Generic'}".`;
  } else if (off >= 0x1C && off <= 0x3B) {
    field = `Color Name[${off - 0x1C}] (32B UTF-8)`;
    detail = `ASCII ${asciiChar(b)} · Color name = "${ft?.color_name || '-'}".`;
  } else if (off >= 0x3C && off <= 0x3F) {
    const ch = ['Red', 'Green', 'Blue', 'Alpha'][off - 0x3C];
    field = `Primary Color ${ch} (RGBA @ 0x3C)`;
    detail = `${ch} channel = ${b ?? 0} (${hex2(b ?? 0)}) · Primary color ${ft?.color_hex || ''}.`;
  } else if (off >= 0x40 && off <= 0x4B) {
    const slot = Math.floor((off - 0x40) / 4) + 2;
    const ch = ['Red', 'Green', 'Blue', 'Alpha'][(off - 0x40) % 4];
    field = `Color Slot #${slot} ${ch} (RGBA)`;
    detail = `Multi-color co-extrusion slot #${slot} ${ch} = ${b ?? 0}${ft?.secondary_color_hex && slot === 2 ? ` (${ft.secondary_color_hex})` : ''}.`;
  } else if (off >= 0x4C && off <= 0x6B) {
    field = `Serial / Batch ID[${off - 0x4C}] (32B UTF-8)`;
    detail = `ASCII ${asciiChar(b)} · Spool serial/batch = "${ft?.serial || '-'}".`;
  } else if (off >= 0x6C && off <= 0x7B) {
    field = `Manufacturer SKU[${off - 0x6C}] (16B UTF-8)`;
    detail = `ASCII ${asciiChar(b)} · Product SKU = "${ft?.sku || '-'}".`;
  } else if (off >= 0x84 && off <= 0x8A) {
    const parts = ['Year MSB', 'Year LSB', 'Month (1-12)', 'Day (1-31)', 'Hour (UTC)', 'Minute (UTC)', 'Second (UTC)'];
    field = `Manufacture Timestamp: ${parts[off - 0x84]}`;
    detail = `Manufacture date = ${ft?.production_date || 'unset'} (raw byte ${b ?? 0}).`;
  } else if (off === 0x8C || off === 0x8D) {
    const um = readU16BE(payload, 0x8C);
    field = `Filament Diameter[${off - 0x8C}] (um BE uint16)`;
    detail = `Nominal filament diameter = ${(um / 1000).toFixed(2)} mm (${um} um).`;
  } else if (off === 0x8E) {
    field = 'Diameter Tolerance (0.01 mm uint8)';
    detail = `Diameter tolerance = +/- ${((b ?? 0) / 100).toFixed(2)} mm.`;
  } else if (off === 0x8F) {
    field = 'Minimum Nozzle Diameter (0.1 mm uint8)';
    detail = `Minimum recommended nozzle = ${((b ?? 0) / 10).toFixed(1)} mm.`;
  } else if (off === 0x90) {
    field = 'Target Print Temp (5 C steps)';
    detail = `${b ?? 0} * 5 = ${(b ?? 0) * 5} C target nozzle temperature.`;
  } else if (off === 0x91) {
    field = 'Minimum Print Temp (5 C steps)';
    detail = `${b ?? 0} * 5 = ${(b ?? 0) * 5} C minimum nozzle temperature.`;
  } else if (off === 0x92) {
    field = 'Maximum Print Temp (5 C steps)';
    detail = `${b ?? 0} * 5 = ${(b ?? 0) * 5} C maximum nozzle temperature.`;
  } else if (off === 0x93) {
    field = 'Target Chamber Temp (5 C steps)';
    detail = `${b ?? 0} * 5 = ${(b ?? 0) * 5} C chamber temperature.`;
  } else if (off === 0x94) {
    field = 'Target Bed Temp (5 C steps)';
    detail = `${b ?? 0} * 5 = ${(b ?? 0) * 5} C target build-plate temperature.`;
  } else if (off === 0x95) {
    field = 'Minimum Bed Temp (5 C steps)';
    detail = `${b ?? 0} * 5 = ${(b ?? 0) * 5} C minimum bed temperature.`;
  } else if (off === 0x96) {
    field = 'Maximum Bed Temp (5 C steps)';
    detail = `${b ?? 0} * 5 = ${(b ?? 0) * 5} C maximum bed temperature.`;
  } else if (off === 0x9A) {
    field = 'Max Drying Temp (5 C steps)';
    detail = `${b ?? 0} * 5 = ${(b ?? 0) * 5} C maximum filament drying temperature.`;
  } else if (off === 0x9B) {
    field = 'Drying Time (hours uint8)';
    detail = `Recommended drying duration = ${b ?? 0} hours.`;
  } else if (off === 0x9C || off === 0x9D) {
    const mg = readU16BE(payload, 0x9C);
    field = `Material Density[${off - 0x9C}] (mg/cm3 BE uint16)`;
    detail = `Polymer density = ${(mg / 1000).toFixed(3)} g/cm3 (${mg} mg/cm3).`;
  } else if (off === 0x9E || off === 0x9F) {
    field = `Target Spool Weight[${off - 0x9E}] (g BE uint16)`;
    detail = `Full spool net filament weight = ${readU16BE(payload, 0x9E)} g.`;
  } else if (off === 0xA0 || off === 0xA1) {
    field = `Empty Spool Tare[${off - 0xA0}] (g BE uint16)`;
    detail = `Empty spool tare weight = ${readU16BE(payload, 0xA0)} g.`;
  } else if (off === 0xA2 || off === 0xA3) {
    field = `Filament Length[${off - 0xA2}] (m BE uint16)`;
    detail = `Measured / remaining filament length = ${readU16BE(payload, 0xA2)} m.`;
  } else if (off === 0xA4 || off === 0xA5) {
    field = `Measured Net Weight[${off - 0xA4}] (g BE uint16)`;
    detail = `Measured / remaining net filament weight = ${readU16BE(payload, 0xA4)} g.`;
  }
  return {
    sectionTitle: `OpenTag3D Binary Payload (${offHex})`,
    sectionDesc: `NDEF MIME "application/opentag3d" structured binary spool specification (${payload.length} bytes).`,
    byteName: `${offHex} · ${field}`,
    byteDesc: detail,
  };
}

const OPENSPOOL_KEY_MEANINGS = {
  protocol: 'OpenSpool protocol identifier ("openspool")',
  version: 'OpenSpool schema version (e.g. "1.0")',
  type: 'Base filament polymer type (e.g. "PLA", "PETG", "ABS", "ASA", "TPU")',
  subtype: 'Detailed material subtype / finish (e.g. "PLA Basic", "PETG HF")',
  color_hex: '6-character RGB filament color hex without leading #',
  brand: 'Filament brand / manufacturer name',
  min_temp: 'Minimum recommended nozzle temperature in Celsius',
  max_temp: 'Maximum recommended nozzle temperature in Celsius',
  bed_min_temp: 'Minimum recommended heated bed temperature in Celsius',
  bed_max_temp: 'Maximum recommended heated bed temperature in Celsius',
  spool_weight: 'Net filament spool weight in grams',
  diameter: 'Filament diameter in millimeters',
};

function describeOpenSpoolPayloadByte(payload, off, b, ft) {
  const txt = Array.from(payload, (c) => String.fromCharCode(c)).join('');
  let matchedKey = '';
  const re = /"([^"]+)"\s*:\s*("[^"]*"|-?\d+(?:\.\d+)?|true|false|null)/g;
  let m;
  while ((m = re.exec(txt)) !== null) {
    if (off >= m.index && off < m.index + m[0].length) {
      matchedKey = m[1];
      break;
    }
  }
  const keyExplain = matchedKey
    ? `JSON field "${matchedKey}" (${OPENSPOOL_KEY_MEANINGS[matchedKey] || 'OpenSpool extension property'}).`
    : 'JSON structural delimiter in OpenSpool NDEF record.';
  return {
    sectionTitle: `OpenSpool NDEF JSON Payload (+${off})`,
    sectionDesc: `NDEF MIME "application/json" OpenSpool filament specification (${ft?.summary || 'OpenSpool v1.0'}).`,
    byteName: matchedKey ? `OpenSpool JSON +${off} ("${matchedKey}")` : `OpenSpool JSON Byte +${off}`,
    byteDesc: `ASCII ${asciiChar(b)} · ${keyExplain}`,
  };
}

function describeOpenPrintTagPayloadByte(payload, off, b, ft) {
  let cborHint = 'CBOR data byte';
  if (b !== null && b !== undefined) {
    const major = (b >>> 5) & 0x07;
    const info = b & 0x1F;
    const majorNames = [
      `Unsigned Int (${info < 24 ? info : 'multi-byte'})`,
      `Negative Int`,
      `Byte String (len ${info < 24 ? info : 'ext'})`,
      `UTF-8 Text String (len ${info < 24 ? info : 'ext'})`,
      `Array (${info < 24 ? info : 'ext'} items)`,
      `CBOR Map (${info < 24 ? info : 'ext'} key/value pairs)`,
      `Semantic Tag (${info})`,
      `Float / Simple (${info})`,
    ];
    cborHint = off === 0 ? `Root ${majorNames[major]}` : `CBOR byte (${majorNames[major]} or UTF-8/numeric content)`;
  }
  return {
    sectionTitle: `OpenPrintTag CBOR Payload (+${off})`,
    sectionDesc: `NDEF MIME "application/vnd.openprinttag" RFC 8949 CBOR spool specification (${ft?.summary || `${payload.length}B CBOR`}).`,
    byteName: `OpenPrintTag CBOR Byte +${off}`,
    byteDesc: `${cborHint} · ASCII ${asciiChar(b)}.`,
  };
}

function describeLocatedNdefByte(loc, b, tag) {
  const ft = tag?.filament_tag;
  if (!loc) return null;
  if (loc.kind === 'tlv_null') {
    return { titleSuffix: 'NULL Padding TLV (0x00)', pageDesc: 'Single-byte NFC Forum Type 2 NULL TLV used for alignment padding.', byteName: 'NULL TLV (0x00)', byteDesc: '0x00 alignment byte; readers skip to the next TLV.', bits: [] };
  }
  if (loc.kind === 'tlv_terminator') {
    return { titleSuffix: 'NDEF Terminator TLV (0xFE)', pageDesc: 'Marks the end of the NFC Forum Type 2 TLV area. Standard phone readers stop reading here.', byteName: 'Terminator TLV (0xFE)', byteDesc: '0xFE = End of NDEF TLV stream.', bits: [] };
  }
  const tlvLabel = (t) => {
    if (t === 0x01) return 'Lock Control TLV (0x01)';
    if (t === 0x02) return 'Memory Control TLV (0x02)';
    if (t === 0x03) return 'NDEF Message TLV (0x03)';
    if (t === 0xFD) return 'Proprietary TLV (0xFD)';
    return `TLV Tag (${hex2(t)})`;
  };
  if (loc.kind === 'tlv_tag') {
    const name = tlvLabel(loc.tlvType);
    if (loc.tlvType === 0x01 || loc.tlvType === 0x02) {
      const d = decodeControlTlvValue(loc.tlvType, loc.valBytes);
      const isLock = loc.tlvType === 0x01;
      const summary = d
        ? (isLock
          ? ` Declares ${d.count} dynamic lock bits starting at Byte ${d.byteAddr} (Page ${d.page}), ${d.bytesPerLockBit} bytes locked per bit.`
          : ` Declares ${d.count} reserved non-NDEF bytes starting at Byte ${d.byteAddr} (Page ${d.page}).`)
        : '';
      return {
        titleSuffix: name,
        pageDesc: isLock
          ? `NFC Forum Type 2 Lock Control TLV (5 bytes total): present on factory-preformatted NXP NTAG21x / Ultralight C tags and shifts the 0x03 NDEF TLV by +5 bytes.${summary}`
          : `NFC Forum Type 2 Memory Control TLV (5 bytes total): marks reserved non-NDEF bytes inside the Type 2 memory map.${summary}`,
        byteName: isLock ? 'Lock Control TLV Tag (0x01)' : 'Memory Control TLV Tag (0x02)',
        byteDesc: `${hex2(loc.tlvType)} = ${name} (${loc.tlvLen}-byte descriptor follows: Position, Size, PageControl).`,
        bits: [],
      };
    }
    return { titleSuffix: name, pageDesc: `Type 2 TLV block header declaring a ${loc.tlvLen}-byte value payload.`, byteName: 'TLV Type Tag', byteDesc: `${hex2(loc.tlvType)} = ${name} (length = ${loc.tlvLen} bytes).`, bits: [] };
  }
  if (loc.kind === 'tlv_len') {
    const name = tlvLabel(loc.tlvType);
    return {
      titleSuffix: `${name} Length (${loc.tlvLen} bytes)`,
      pageDesc: loc.is3Byte ? '3-byte TLV length field (0xFF marker followed by 16-bit big-endian length for payloads > 254 bytes).' : `1-byte length field for ${name} (0-254 bytes).`,
      byteName: loc.is3Byte ? (loc.lenByteIdx === 0 ? '3-Byte Length Marker (0xFF)' : `TLV Length Byte ${loc.lenByteIdx} (BE uint16)`) : `${name.split(' (')[0]} Length`,
      byteDesc: loc.tlvType === 0x01
        ? `0x03 = 3-byte Lock Control descriptor (Position, Size, PageControl).`
        : (loc.tlvType === 0x02
          ? `0x03 = 3-byte Memory Control descriptor (Position, Size, PageControl).`
          : `${name} payload length = ${loc.tlvLen} bytes.`),
      bits: [],
    };
  }
  if (loc.kind === 'tlv_other_val') {
    if ((loc.tlvType === 0x01 || loc.tlvType === 0x02) && loc.valBytes && loc.valBytes.length >= 3) {
      const isLock = loc.tlvType === 0x01;
      const prefix = isLock ? 'Lock Control' : 'Memory Control';
      const d = decodeControlTlvValue(loc.tlvType, loc.valBytes);
      const pDesc = isLock
        ? `NFC Forum Type 2 Lock Control TLV value: Dynamic Lock starts at Byte ${d.byteAddr} (Page ${d.page}), ${d.count} lock bits x ${d.bytesPerLockBit}B (${Math.round(d.spanBytes / 4)} pages).`
        : `NFC Forum Type 2 Memory Control TLV value: Reserved region starts at Byte ${d.byteAddr} (Page ${d.page}), ${d.count} reserved bytes.`;
      if (loc.offsetInVal === 0) {
        return {
          titleSuffix: `${prefix} TLV - Position`,
          pageDesc: pDesc,
          byteName: `${prefix} Position (PagesAddr | ByteOffset)`,
          byteDesc: `PagesAddr=${d.pagesAddr} x ${d.bytesPerPage}B + ByteOffset=${d.byteOffset} -> Byte ${d.byteAddr} (Page ${d.page}${d.pageByteOffset ? `, Byte ${d.pageByteOffset}` : ''}).`,
          bits: b !== null ? makeBitRows(b, [
            { hi: 7, lo: 4, name: 'PagesAddr', explain: (v) => `${v} page unit(s) x ${d.bytesPerPage}B = ${v * d.bytesPerPage}B` },
            { hi: 3, lo: 0, name: 'ByteOffset', explain: (v) => `+${v} byte offset within page unit` },
          ]) : [],
        };
      }
      if (loc.offsetInVal === 1) {
        return {
          titleSuffix: `${prefix} TLV - Size`,
          pageDesc: pDesc,
          byteName: isLock ? 'Lock Control Size (Lock Bit Count)' : 'Memory Control Size (Reserved Bytes)',
          byteDesc: isLock
            ? `${d.count} dynamic lock bits (0x00 encodes 256 bits)${d.bytesPerLockBit ? `, locking ${d.spanBytes} bytes (${Math.round(d.spanBytes / 4)} pages)` : ''}.`
            : `${d.count} reserved non-NDEF bytes (0x00 encodes 256 bytes).`,
          bits: [],
        };
      }
      if (loc.offsetInVal === 2) {
        return {
          titleSuffix: `${prefix} TLV - PageControl`,
          pageDesc: pDesc,
          byteName: `${prefix} PageControl`,
          byteDesc: isLock
            ? `Granularity = 2^${d.upperNib} (${d.bytesPerLockBit} bytes / ${d.bytesPerLockBit / 4} page(s) per lock bit); address unit = 2^${d.bytesPerPageLog2} (${d.bytesPerPage} bytes).`
            : `RFU upper nibble (${d.upperNib}); address unit = 2^${d.bytesPerPageLog2} (${d.bytesPerPage} bytes).`,
          bits: b !== null ? makeBitRows(b, isLock ? [
            { hi: 7, lo: 4, name: 'BytesLockedPerBit', explain: (v) => `2^${v} = ${v > 0 ? (1 << v) : 0} bytes locked per dynamic lock bit` },
            { hi: 3, lo: 0, name: 'BytesPerPage', explain: (v) => `2^${v} = ${v > 0 ? (1 << v) : 0} bytes per PagesAddr unit` },
          ] : [
            { hi: 7, lo: 4, name: 'RFU', explain: (v) => `Reserved (${v})` },
            { hi: 3, lo: 0, name: 'BytesPerPage', explain: (v) => `2^${v} = ${v > 0 ? (1 << v) : 0} bytes per PagesAddr unit` },
          ]) : [],
        };
      }
    }
    return {
      titleSuffix: `${tlvLabel(loc.tlvType)} Value (+${loc.offsetInVal})`,
      pageDesc: `Value payload of Type 2 ${tlvLabel(loc.tlvType)} (${loc.tlvLen} bytes).`,
      byteName: `TLV ${hex2(loc.tlvType)} Value[${loc.offsetInVal}]`,
      byteDesc: `Hex ${hex2(b ?? 0)} · ASCII ${asciiChar(b)}.`,
      bits: [],
    };
  }
  if (loc.kind === 'ndef_hdr') {
    return {
      titleSuffix: `NDEF Record #${loc.recIdx + 1} Header (${loc.typeStr || TNF_NAMES[loc.tnf]})`,
      pageDesc: `Bit-packed NDEF record flags and Type Name Format (${loc.payloadLen}-byte payload).`,
      byteName: `NDEF Header (${hex2(loc.hdr)})`,
      byteDesc: `TNF=${TNF_NAMES[loc.tnf]} · ${loc.sr ? 'Short Record (1B len)' : 'Normal Record (4B len)'}${loc.typeStr ? ` · Type "${loc.typeStr}"` : ''}.`,
      bits: b !== null ? makeNdefHeaderBits(b) : [],
    };
  }
  if (loc.kind === 'ndef_type_len') {
    return { titleSuffix: `NDEF Record #${loc.recIdx + 1} Type Length`, pageDesc: 'Declares the byte length of the NDEF Type string.', byteName: 'Type Length', byteDesc: `Type string length = ${loc.typeLen} bytes ("${loc.typeStr}").`, bits: [] };
  }
  if (loc.kind === 'ndef_payload_len') {
    return { titleSuffix: `NDEF Record #${loc.recIdx + 1} Payload Length`, pageDesc: loc.sr ? '1-byte Short Record (SR=1) payload length.' : '4-byte big-endian (SR=0) payload length.', byteName: 'Payload Length', byteDesc: `NDEF record payload length = ${loc.payloadLen} bytes.`, bits: [] };
  }
  if (loc.kind === 'ndef_id_len') {
    return { titleSuffix: `NDEF Record #${loc.recIdx + 1} ID Length`, pageDesc: 'Length of optional NDEF Record ID (IL=1).', byteName: 'ID Length', byteDesc: `Record ID length = ${loc.idLen} bytes.`, bits: [] };
  }
  if (loc.kind === 'ndef_type') {
    return { titleSuffix: `NDEF Record #${loc.recIdx + 1} Type ("${loc.typeStr}")`, pageDesc: `NDEF Type identifier (${TNF_NAMES[loc.tnf]}).`, byteName: `Type String[${loc.offsetInType}]`, byteDesc: `ASCII ${asciiChar(b)} in NDEF Type "${loc.typeStr}".`, bits: [] };
  }
  if (loc.kind === 'ndef_id') {
    return { titleSuffix: `NDEF Record #${loc.recIdx + 1} Record ID`, pageDesc: 'Optional NDEF Record ID used for cross-references.', byteName: `Record ID[${loc.offsetInId}]`, byteDesc: `ASCII ${asciiChar(b)} in Record ID.`, bits: [] };
  }
  if (loc.kind === 'ndef_payload') {
    const mt = loc.typeStr.toLowerCase();
    if (mt === 'application/opentag3d') {
      const d = describeOpenTag3DPayloadByte(loc.payloadBytes, loc.payloadOffset, b, ft);
      return { titleSuffix: d.sectionTitle, pageDesc: d.sectionDesc, byteName: d.byteName, byteDesc: d.byteDesc, bits: [] };
    }
    if (mt === 'application/json' && ft?.format === 'openspool') {
      const d = describeOpenSpoolPayloadByte(loc.payloadBytes, loc.payloadOffset, b, ft);
      return { titleSuffix: d.sectionTitle, pageDesc: d.sectionDesc, byteName: d.byteName, byteDesc: d.byteDesc, bits: [] };
    }
    if (mt === 'application/vnd.openprinttag') {
      const d = describeOpenPrintTagPayloadByte(loc.payloadBytes, loc.payloadOffset, b, ft);
      return { titleSuffix: d.sectionTitle, pageDesc: d.sectionDesc, byteName: d.byteName, byteDesc: d.byteDesc, bits: [] };
    }
  }
  return null;
}

// =============================================================================
// TYPE 1 (JEWEL / TOPAZ 96 / TOPAZ 512 / POKEMON RUMBLE U) INSPECTOR
// =============================================================================

function describeTopazType1Byte(tag, pageNum, byteIdx = null) {
  const pageObj = (tag?.pages || []).find((p) => p.page === pageNum);
  const bytes = pageObj && !pageObj.hex.includes('--') ? parseHex(pageObj.hex) : null;
  const b = (bytes && byteIdx !== null && byteIdx < bytes.length) ? bytes[byteIdx] : null;
  const absOff = pageNum * 4 + (byteIdx || 0);
  const prop = tag?.proprietary_tag;

  let pageTitle = `Block/Row ${pageNum} (Bytes ${pageNum * 4}..${pageNum * 4 + 3})`;
  let pageDesc = '';
  let byteName = byteIdx !== null ? `Byte ${absOff} (${hex2(absOff)})` : '4-Byte Row';
  let byteDesc = '';
  let bits = [];

  if (pageNum === 0) {
    pageTitle += ' - Topaz Header ROM (HR0/HR1) & UID0..1';
    pageDesc = 'NFC Forum Type 1 (Innovision / Broadcom Topaz) read-only identification header: HR0, HR1, and first 2 UID bytes.';
    if (byteIdx === 0) {
      byteName = 'HR0 (Header ROM 0)';
      byteDesc = b === 0x12 ? '0x12 = Topaz 512 (Dynamic Memory Map, 512 bytes).' : (b === 0x11 ? '0x11 = Jewel / Topaz 96 (Static Memory Map).' : `Header ROM byte 0 (${hex2(b ?? 0)}).`);
      if (b !== null) {
        bits = makeBitRows(b, [
          { hi: 7, lo: 4, name: 'T1_MAGIC', explain: (v) => v === 1 ? '0x1 = Valid NFC Forum Type 1 Tag' : `Non-standard (0x${v.toString(16)})` },
          { hi: 3, lo: 0, name: 'MEM_MAP', explain: (v) => v === 1 ? '1 = Static memory map (96B)' : (v === 2 ? '2 = Dynamic memory map (Topaz 512)' : `Map code ${v}`) },
        ]);
      }
    } else if (byteIdx === 1) {
      byteName = 'HR1 (Header ROM 1)';
      byteDesc = 'Broadcom/Innovision Topaz silicon revision byte.';
    } else if (byteIdx === 2 || byteIdx === 3) {
      byteName = `UID${byteIdx - 2}`;
      byteDesc = `Factory-assigned 4-byte Topaz UID byte ${byteIdx - 2}.`;
    }
  } else if (pageNum === 1) {
    pageTitle += ' - Topaz UID2..3 & Reserved Header';
    pageDesc = 'Remaining 2 bytes of the 4-byte Topaz UID (UID3 is typically manufacturer ID 0x00) plus reserved header bytes.';
    if (byteIdx === 0 || byteIdx === 1) {
      byteName = `UID${byteIdx + 2}`;
      byteDesc = `Factory-assigned 4-byte Topaz UID byte ${byteIdx + 2}.`;
    } else if (byteIdx !== null) {
      byteName = `Reserved Header[${byteIdx - 2}]`;
      byteDesc = 'Topaz Block 0 reserved / shadow byte.';
    }
  } else if (pageNum === 2) {
    pageTitle += ' - Topaz Static Lock Bytes & Capability Container (CC0..CC1)';
    pageDesc = 'Bytes 8-9 hold OTP block lock bits; Bytes 10-11 hold Type 1 Capability Container magic (CC0) and version (CC1).';
    if (byteIdx === 0 || byteIdx === 1) {
      byteName = `Lock${byteIdx} (Topaz Block Lock)`;
      byteDesc = `OTP lock bits for Topaz blocks ${byteIdx === 0 ? '0..7' : '8..15'}.`;
      if (b !== null) {
        bits = makeBitRows(b, [7, 6, 5, 4, 3, 2, 1, 0].map((i) => ({
          bit: i, name: `B${byteIdx * 8 + i}`, zero: `Block ${byteIdx * 8 + i} writable`, one: `Block ${byteIdx * 8 + i} LOCKED`,
        })));
      }
    } else if (byteIdx === 2) {
      byteName = 'CC0 (Type 1 NDEF Magic)';
      byteDesc = b === 0xE1
        ? '0xE1 = Valid NFC Forum Type 1 NDEF Capability Container.'
        : (prop?.kind === 'gaming_topaz512' ? `${hex2(b ?? 0)} = Non-NDEF proprietary Topaz 512 header (e.g. Pokemon Rumble U figure).` : 'Non-0xE1: tag is unformatted or proprietary non-NDEF.');
    } else if (byteIdx === 3) {
      byteName = 'CC1 (Type 1 Mapping Version)';
      byteDesc = b !== null ? `Mapping version ${(b >> 4) & 0x0F}.${b & 0x0F}.` : 'Type 1 mapping version.';
    }
  } else if (pageNum === 3) {
    pageTitle += ' - Topaz Capability Container (CC2..CC3) & User Start';
    pageDesc = 'Bytes 12-13 finish the 4-byte Capability Container (Memory Size & R/W access); Bytes 14-15 begin the Topaz user area.';
    if (byteIdx === 0) {
      byteName = 'CC2 (Tag Memory Size)';
      byteDesc = b !== null ? `(${hex2(b)} + 1) * 8 = ${(b + 1) * 8} bytes physical memory.` : 'Topaz memory size.';
    } else if (byteIdx === 1) {
      byteName = 'CC3 (Read/Write Access)';
      byteDesc = 'Upper nibble = Read access (0x0=open), Lower nibble = Write access (0x0=open, 0xF=read-only).';
      if (b !== null) {
        bits = makeBitRows(b, [
          { hi: 7, lo: 4, name: 'Read Access', explain: (v) => v === 0 ? 'Unrestricted read' : `Restricted (0x${v.toString(16)})` },
          { hi: 3, lo: 0, name: 'Write Access', explain: (v) => v === 0 ? 'Unrestricted write' : (v === 0xF ? 'READ-ONLY' : `Restricted (0x${v.toString(16)})`) },
        ]);
      }
    } else if (byteIdx !== null) {
      byteName = `Topaz User Byte +${byteIdx - 2}`;
      byteDesc = prop?.kind === 'gaming_topaz512'
        ? `Proprietary Topaz 512 figure data byte (e.g. Pokemon Rumble U) · ASCII ${asciiChar(b)}.`
        : `Type 1 user memory byte · ASCII ${asciiChar(b)}.`;
    }
  } else {
    const userOff = (pageNum - 4) * 4 + 2 + (byteIdx || 0);
    if (prop?.kind === 'gaming_topaz512') {
      pageTitle += ' - Proprietary Topaz 512 Payload (e.g. Pokemon Rumble U)';
      pageDesc = `Non-NDEF Topaz 512 figure / transit payload region (user offset +${(pageNum - 4) * 4 + 2}..+${(pageNum - 4) * 4 + 5}).`;
      if (byteIdx !== null) {
        byteName = `Topaz Payload Byte +${userOff}`;
        byteDesc = `Binary figure/save payload byte (${hex2(b ?? 0)}, ASCII ${asciiChar(b)}).`;
      }
    } else {
      pageTitle += ' - Topaz 512 User Memory';
      pageDesc = `Writable Type 1 user memory (user offset +${(pageNum - 4) * 4 + 2}..+${(pageNum - 4) * 4 + 5}).`;
      if (byteIdx !== null) {
        byteName = `User Byte +${userOff}`;
        byteDesc = `ASCII ${asciiChar(b)}.`;
      }
    }
  }

  return {
    title: pageTitle,
    pageDesc,
    byteName,
    byteDesc,
    hex: b !== null ? hex2(b) : (pageObj ? pageObj.hex : '-'),
    bin: b !== null ? toBin8(b) : '',
    dec: b !== null ? b : null,
    bits,
  };
}

// =============================================================================
// TYPE 2 (NTAG21x, NTAG I2C PLUS 1K/2K, ULTRALIGHT / EV1 / C) INSPECTOR
// =============================================================================

/**
 * Return rich documentation for a Type 2 (or Type 1 Topaz) page and optional byte index (0..3).
 */
export function describeType2Byte(tag, pageNum, byteIdx = null, opts = {}) {
  if (tag?.family === 'type1') {
    return describeTopazType1Byte(tag, pageNum, byteIdx);
  }
  const chip = tag?.chip || 'NTAG215';
  const profile = NTAG_PROFILES[chip] || NTAG_PROFILES.NTAG215;
  const decPlainPages = Array.isArray(tag?.decrypted_data?.plain_pages) && tag.decrypted_data.plain_pages.length
    ? tag.decrypted_data.plain_pages : null;
  const decPageObj = decPlainPages ? decPlainPages.find((p) => p.page === pageNum) : null;
  const rawPageObj = (tag?.pages || []).find((p) => p.page === pageNum);
  const activePageObj = (opts.viewPlaintext && decPageObj) ? decPageObj : rawPageObj;

  const rawBytes = rawPageObj && !rawPageObj.hex.includes('--') ? parseHex(rawPageObj.hex) : null;
  const decBytes = decPageObj && !decPageObj.hex.includes('--') ? parseHex(decPageObj.hex) : null;
  const bytes = (opts.viewPlaintext && decBytes) ? decBytes : rawBytes;
  const b = (bytes && byteIdx !== null && byteIdx < bytes.length) ? bytes[byteIdx] : null;
  const rawB = (rawBytes && byteIdx !== null && byteIdx < rawBytes.length) ? rawBytes[byteIdx] : null;
  const decB = (decBytes && byteIdx !== null && byteIdx < decBytes.length) ? decBytes[byteIdx] : null;

  const getPageBytes = (p) => {
    const po = (tag?.pages || []).find((x) => x.page === p);
    return po && !po.hex.includes('--') ? parseHex(po.hex) : null;
  };
  const prop = tag?.proprietary_tag;
  const isAmiibo = prop && prop.kind === 'gaming_amiibo';
  const isLego = prop && prop.kind === 'gaming_lego_dimensions';

  let pageTitle = `Page ${pageNum} (${hex2(pageNum)})`;
  let pageDesc = '';
  let byteName = byteIdx !== null ? `Byte ${byteIdx}` : 'Full Page (4 bytes)';
  let byteDesc = '';
  let bits = [];

  if (pageNum === 0) {
    pageTitle += ' - UID Bytes 0–2 & BCC0';
    pageDesc = 'Factory-programmed read-only serial number (first 3 bytes of 7-byte UID) plus Cascade Tag checksum BCC0.';
    if (byteIdx === 0) {
      byteName = 'UID0 (Manufacturer ID)';
      byteDesc = b === 0x04
        ? '0x04 = NXP Semiconductors (ISO/IEC 7816-6 manufacturer code).'
        : 'Manufacturer ID byte (0x04 is NXP Semiconductors).';
    } else if (byteIdx === 1 || byteIdx === 2) {
      byteName = `UID${byteIdx} (Serial Number)`;
      byteDesc = `Factory-assigned unique serial number byte ${byteIdx} (immutable).`;
    } else if (byteIdx === 3) {
      byteName = 'BCC0 (Block Check Character 0)';
      const expected = bytes ? (0x88 ^ bytes[0] ^ bytes[1] ^ bytes[2]) : null;
      byteDesc = expected !== null
        ? `XOR checksum of 0x88 ^ UID0 ^ UID1 ^ UID2. Expected ${hex2(expected)} - ${expected === b ? 'VALID OK' : 'MISMATCH FAIL'}.`
        : 'XOR checksum: 0x88 ^ UID0 ^ UID1 ^ UID2.';
    }
  } else if (pageNum === 1) {
    pageTitle += ' - UID Bytes 3–6';
    pageDesc = 'Factory-programmed read-only bytes 3–6 of the 7-byte ISO 14443-3 UID.';
    if (byteIdx !== null) {
      byteName = `UID${byteIdx + 3} (Serial Number)`;
      byteDesc = `Immutable unique serial number byte ${byteIdx + 3}.`;
    }
  } else if (pageNum === 2) {
    pageTitle += ' - BCC1, Internal & Static Lock Bytes';
    pageDesc = 'Contains UID checksum BCC1, internal manufacturing byte, and OTP Static Lock bytes (pages 3–15). Lock bits can only transition 0 → 1 (permanent!).';
    if (byteIdx === 0) {
      byteName = 'BCC1 (Block Check Character 1)';
      const p1 = getPageBytes(1);
      const expected = p1 ? (p1[0] ^ p1[1] ^ p1[2] ^ p1[3]) : null;
      byteDesc = expected !== null
        ? `XOR checksum of UID3 ^ UID4 ^ UID5 ^ UID6. Expected ${hex2(expected)} - ${expected === b ? 'VALID OK' : 'MISMATCH FAIL'}.`
        : 'XOR checksum of UID3..UID6.';
    } else if (byteIdx === 1) {
      byteName = 'Internal Byte';
      byteDesc = 'Factory-reserved internal silicon byte (typically 0x48 on NXP NTAG21x).';
    } else if (byteIdx === 2) {
      byteName = 'Lock0 (Static Lock Byte 0 - OTP!)';
      byteDesc = `One-Time Programmable lock bits for pages 3–7 and block-locking bits.${isAmiibo ? ' (Standard retail Amiibo Static Lock = 0F E0.)' : ''} Setting any bit to 1 is irreversible.`;
      if (b !== null) {
        bits = makeBitRows(b, [
          { bit: 7, name: 'L7', zero: 'Page 7 writable', one: 'Page 7 PERMANENTLY LOCKED' },
          { bit: 6, name: 'L6', zero: 'Page 6 writable', one: 'Page 6 PERMANENTLY LOCKED' },
          { bit: 5, name: 'L5', zero: 'Page 5 writable', one: 'Page 5 PERMANENTLY LOCKED' },
          { bit: 4, name: 'L4', zero: 'Page 4 writable', one: 'Page 4 PERMANENTLY LOCKED' },
          { bit: 3, name: 'L_CC', zero: 'Page 3 (CC) writable', one: 'Page 3 (CC) PERMANENTLY LOCKED' },
          { bit: 2, name: 'BL15-10', zero: 'Lock bits for pages 10–15 editable', one: 'Lock bits for pages 10–15 frozen' },
          { bit: 1, name: 'BL9-4', zero: 'Lock bits for pages 4–9 editable', one: 'Lock bits for pages 4–9 frozen' },
          { bit: 0, name: 'BL_CC', zero: 'CC lock bit editable', one: 'CC lock bit frozen' },
        ]);
      }
    } else if (byteIdx === 3) {
      byteName = 'Lock1 (Static Lock Byte 1 - OTP!)';
      byteDesc = `One-Time Programmable lock bits for user pages 8–15.${isAmiibo ? ' (0xE0 locks Pages 13–15 covering Tag HMAC start while leaving Pages 4–12 PWD-writable.)' : ''} Setting any bit to 1 permanently locks that page.`;
      if (b !== null) {
        bits = makeBitRows(b, [7, 6, 5, 4, 3, 2, 1, 0].map((i) => ({
          bit: i,
          name: `L${i + 8}`,
          zero: `Page ${i + 8} writable`,
          one: `Page ${i + 8} PERMANENTLY LOCKED`,
        })));
      }
    }
  } else if (pageNum === 3) {
    const isAmiiboCc = bytes && bytes[0] === 0xF1 && bytes[1] === 0x10 && bytes[2] === 0xFF && bytes[3] === 0xEE;
    pageTitle += isAmiiboCc ? ' - Capability Container (Nintendo Amiibo Signature CC)' : ' - Capability Container (CC)';
    pageDesc = isAmiiboCc
      ? 'Proprietary Nintendo Amiibo Capability Container (F1 10 FF EE). Replaces standard 0xE1 NDEF magic so phones do not overwrite Amiibo memory.'
      : (isLego ? 'LEGO Dimensions Capability Container (00 00 00 00 non-NDEF; Toy Pad reads raw NTAG213 pages directly).' : 'NFC Forum Type 2 Tag Capability Container (OTP OR-only). Tells phones this tag is NDEF-formatted, its capacity, and read/write permissions.');
    if (byteIdx === 0) {
      byteName = 'CC0 - NDEF Magic Number';
      byteDesc = b === 0xE1
        ? '0xE1 = Valid NFC Forum Type 2 NDEF tag.'
        : (isAmiiboCc ? '0xF1 = Nintendo Amiibo signature CC (F1 10 FF EE, proprietary non-NDEF NTAG215 / NT3H2211).' : 'Not 0xE1 - tag is unformatted or non-NDEF.');
    } else if (byteIdx === 1) {
      byteName = 'CC1 - Mapping Version';
      byteDesc = isAmiiboCc ? '0x10 = Amiibo CC byte 1 (F1 10 FF EE).' : (b !== null ? `NFC Forum Type 2 Mapping Version ${(b >> 4) & 0x0F}.${b & 0x0F} (0x10 = v1.0).` : 'Mapping version nibble.');
      if (b !== null) {
        bits = makeBitRows(b, [
          { hi: 7, lo: 4, name: 'Major', explain: (v) => `Major version ${v}` },
          { hi: 3, lo: 0, name: 'Minor', explain: (v) => `Minor version ${v}` },
        ]);
      }
    } else if (byteIdx === 2) {
      byteName = 'CC2 - NDEF Memory Size';
      byteDesc = isAmiiboCc ? '0xFF = Amiibo CC byte 2 (OTP bits burned to 0xFF in F1 10 FF EE).' : (b !== null ? `0x${b.toString(16).toUpperCase()} × 8 = ${b * 8} bytes of NDEF data area (0x12=NTAG213, 0x3E=NTAG215, 0x6D=NTAG216).` : 'Memory size / 8.');
    } else if (byteIdx === 3) {
      byteName = 'CC3 - Read/Write Access Conditions';
      byteDesc = isAmiiboCc ? '0xEE = Amiibo CC byte 3 (F1 10 FF EE).' : 'Upper nibble = Read access (0x0 = unrestricted). Lower nibble = Write access (0x0 = unrestricted, 0xF = read-only).';
      if (b !== null) {
        bits = makeBitRows(b, [
          { hi: 7, lo: 4, name: 'Read Access', explain: (v) => v === 0 ? 'Unrestricted read access' : `Restricted (0x${v.toString(16).toUpperCase()})` },
          { hi: 3, lo: 0, name: 'Write Access', explain: (v) => v === 0 ? 'Unrestricted write access' : (v === 0xF ? 'READ-ONLY (no write access)' : `Restricted (0x${v.toString(16).toUpperCase()})`) },
        ]);
      }
    }
  } else if (pageNum === profile.dynLockPage) {
    pageTitle += ' - Dynamic Lock Bytes (OTP)';
    const gran = chip === 'NTAG213' ? 1 : 16;
    pageDesc = `One-Time Programmable dynamic lock bytes covering pages 16..${profile.userEnd} (${gran} page${gran > 1 ? 's' : ''} per bit on ${chip}).${isAmiibo ? ' Retail Amiibo Dynamic Lock = 01 00 0F BD (locks Pages 16-31 covering Tag HMAC, Amiibo ID, and Keygen Salt).' : ''}`;
    if (byteIdx === 0 || byteIdx === 1) {
      byteName = `DLock${byteIdx} (Dynamic Lock Byte ${byteIdx})`;
      byteDesc = `Each bit permanently locks ${gran} user page(s) starting from page ${16 + byteIdx * 8 * gran}.`;
      if (b !== null) {
        bits = makeBitRows(b, [7, 6, 5, 4, 3, 2, 1, 0].map((i) => {
          const start = 16 + (byteIdx * 8 + i) * gran;
          const end = Math.min(profile.userEnd, start + gran - 1);
          const range = start === end ? `Page ${start}` : `Pages ${start}–${end}`;
          return { bit: i, name: `DL${byteIdx}_${i}`, zero: `${range} writable`, one: `${range} LOCKED` };
        }));
      }
    } else if (byteIdx === 2) {
      byteName = 'DLock2 (Dynamic Block-Lock & Upper Lock)';
      byteDesc = 'Locks remaining upper user pages and/or freezes Dynamic Lock bytes 0–1 from further changes.';
      if (b !== null) {
        bits = makeBitRows(b, [7, 6, 5, 4, 3, 2, 1, 0].map((i) => ({
          bit: i, name: `Bit ${i}`, zero: 'Unlocked', one: 'Locked / Frozen',
        })));
      }
    } else if (byteIdx === 3) {
      byteName = 'RFUI (Reserved)';
      byteDesc = 'Reserved for Future Use (typically 0xBD on NTAG21x). Keep unchanged.';
    }
  } else if (pageNum === profile.cfg0Page) {
    pageTitle += ' - CFG0 (Mirroring & AUTH0)';
    pageDesc = 'Controls ASCII UID/NFC-Counter mirroring into user memory and sets AUTH0 (first page requiring password auth).';
    if (byteIdx === 0) {
      byteName = 'MIRROR (Mirroring & Modulation Config)';
      byteDesc = 'Configures dynamic ASCII mirroring of UID and/or NFC tap counter directly into an NDEF URL.';
      if (b !== null) {
        const mMap = ['No mirroring', 'UID mirroring only', 'NFC Counter mirroring only', 'UID + NFC Counter mirroring'];
        bits = makeBitRows(b, [
          { hi: 7, lo: 6, name: 'MIRROR_CONF', explain: (v) => mMap[v] },
          { hi: 5, lo: 4, name: 'MIRROR_BYTE', explain: (v) => `Byte offset ${v} within MIRROR_PAGE` },
          { bit: 2, name: 'STRG_MOD_EN', zero: 'Normal modulation', one: 'Strong load modulation enabled' },
        ]);
      }
    } else if (byteIdx === 1) {
      byteName = 'RFUI';
      byteDesc = 'Reserved byte (keep 0x00).';
    } else if (byteIdx === 2) {
      byteName = 'MIRROR_PAGE';
      byteDesc = b !== null ? `Start page (${b}) where ASCII UID/counter mirror is injected when MIRROR_CONF != 00.` : 'Mirror start page.';
    } else if (byteIdx === 3) {
      byteName = 'AUTH0 (Password Protection Start Page)';
      byteDesc = b !== null
        ? (b >= profile.totalPages
            ? `0x${b.toString(16).toUpperCase()} (>= ${profile.totalPages}) - Password protection is DISABLED.`
            : `Pages ${b} through ${profile.totalPages - 1} require PWD_AUTH (password protection ACTIVE${isAmiibo && b === 4 ? ' - standard Amiibo AUTH0=0x04' : (isLego && b === 0x2B ? ' - LEGO Dimensions AUTH0=0x2B' : '')}).`)
        : 'First page requiring password authentication.';
    }
  } else if (pageNum === profile.cfg1Page) {
    pageTitle += ' - CFG1 (ACCESS & Counter Control)';
    pageDesc = 'Controls read/write password protection mode, config lock, NFC tap counter, and failed-password attempt limit.';
    if (byteIdx === 0) {
      byteName = 'ACCESS Byte';
      byteDesc = `Master security & counter control register.${isAmiibo ? ' (Standard retail Amiibo CFG1 = 0x5F: CFGLCK=1, NFC_CNT_EN=1, AUTHLIM=7.)' : ''}`;
      if (b !== null) {
        bits = makeBitRows(b, [
          { bit: 7, name: 'PROT', zero: 'Write-only protection (reads stay open)', one: 'Read AND Write protection (from AUTH0)' },
          { bit: 6, name: 'CFGLCK', zero: 'Config pages writable', one: 'CONFIG PAGES PERMANENTLY LOCKED!' },
          { bit: 4, name: 'NFC_CNT_EN', zero: '24-bit NFC tap counter disabled', one: '24-bit NFC tap counter ENABLED' },
          { bit: 3, name: 'NFC_CNT_PWD_PROT', zero: 'READ_CNT open without password', one: 'READ_CNT requires password auth' },
          { hi: 2, lo: 0, name: 'AUTHLIM', explain: (v) => v === 0 ? 'Unlimited password attempts' : `Max ${v} failed PWD attempts before permanent lock!` },
        ]);
      }
    } else if (byteIdx === 1) {
      byteName = 'VCTID / RFUI';
      byteDesc = 'Virtual Card Type Identifier (default 0x05 on NTAG21x).';
    } else if (byteIdx === 2 || byteIdx === 3) {
      byteName = 'RFUI';
      byteDesc = 'Reserved for future use (keep 0x00).';
    }
  } else if (pageNum === profile.pwdPage) {
    const amiPwd = isAmiibo ? computeAmiiboUidPwdHex(getPageBytes) : null;
    pageTitle += ' - PWD (32-bit Password)';
    pageDesc = isAmiibo
      ? `4-byte NTAG215 PWD_AUTH (0x1B) password. On Nintendo Amiibo, PWD is UID-derived: ${amiPwd || 'N/A'} (0xAA^UID1^UID3, 0x55^UID2^UID4, 0xAA^UID3^UID5, 0x55^UID4^UID6).`
      : (isLego ? '4-byte LEGO Dimensions UID-diversified PWD_AUTH (0x1B) password (write-only; hardware masks live reads as 00 00 00 00).' : '4-byte password for PWD_AUTH (0x1B). Write-only - always reads back as 00 00 00 00 for security.');
    if (byteIdx !== null) {
      byteName = `PWD${byteIdx}`;
      byteDesc = amiPwd
        ? `Password byte ${byteIdx} (UID-derived Amiibo PWD = ${amiPwd}; live silicon masks reads as 0x00).`
        : `Password byte ${byteIdx} (write-only; hardware masks reads as 0x00).`;
    }
  } else if (pageNum === profile.packPage) {
    pageTitle += ' - PACK (16-bit Password Acknowledge)';
    pageDesc = isAmiibo
      ? '2-byte Password Acknowledge returned upon PWD_AUTH (standard Nintendo Amiibo PACK = 80 80).'
      : '2-byte acknowledge returned by the tag upon successful PWD_AUTH (write-only; reads back as 00 00).';
    if (byteIdx === 0 || byteIdx === 1) {
      byteName = `PACK${byteIdx}`;
      byteDesc = isAmiibo ? `Password Acknowledge byte ${byteIdx} (Amiibo expected = 0x80).` : `Password Acknowledge byte ${byteIdx} (returned by PWD_AUTH on success).`;
    } else if (byteIdx === 2 || byteIdx === 3) {
      byteName = 'RFUI';
      byteDesc = 'Reserved bytes (keep 0x00).';
    }
  } else if (chip === 'MIFARE Ultralight C' && pageNum === 42) {
    pageTitle += ' - Ultralight C AUTH0';
    pageDesc = 'First page requiring 3DES authentication on MIFARE Ultralight C (0x30 or higher disables auth).';
    if (byteIdx === 0 && b !== null) {
      byteName = 'AUTH0';
      byteDesc = b >= 48 ? `0x${b.toString(16).toUpperCase()} - 3DES authentication DISABLED.` : `Pages ${b}-47 require 3DES authentication.`;
    }
  } else if (chip === 'MIFARE Ultralight C' && pageNum === 43) {
    pageTitle += ' - Ultralight C AUTH1';
    pageDesc = 'Controls whether 3DES auth is required for write-only or both read and write.';
    if (byteIdx === 0 && b !== null) {
      byteName = 'AUTH1';
      byteDesc = 'Bit 0 selects access mode.';
      bits = makeBitRows(b, [{ bit: 0, name: 'ACCESS', zero: 'Read & Write require 3DES auth', one: 'Write-only requires 3DES auth (reads open)' }]);
    }
  } else if (chip === 'MIFARE Ultralight C' && pageNum >= 44 && pageNum <= 47) {
    pageTitle += ' - Ultralight C 3DES Key (Write-Only)';
    pageDesc = '16-byte 2-key 3DES authentication key across pages 44-47 (hardware always blocks reads).';
    if (byteIdx !== null) { byteName = `3DES Key Byte ${(pageNum - 44) * 4 + byteIdx}`; byteDesc = 'Write-only secret 3DES key byte.'; }
  } else if (profile.isI2c && pageNum === 231) {
    pageTitle += ' - PT_I2C (NTAG I2C Plus Pass-Through & I2C Lock)';
    pageDesc = 'Controls I2C interface write/read protection and pass-through authentication on NT3H2111 / NT3H2211.';
    if (byteIdx === 0) { byteName = 'PT_I2C'; byteDesc = `Pass-through / I2C access control byte (${hex2(b ?? 0)}).`; }
    else if (byteIdx !== null) { byteName = 'RFUI'; byteDesc = 'Reserved byte (keep 0x00).'; }
  } else if (profile.isI2c && (pageNum === 232 || pageNum === 233)) {
    pageTitle += pageNum === 232 ? ' - NTAG I2C Plus Config Regs (0xE8)' : ' - NTAG I2C Plus Config Regs (0xE9)';
    pageDesc = 'Non-volatile NT3H2111 / NT3H2211 I2C configuration registers loaded at Power-On Reset.';
    const namesE8 = ['NC_REG (I2C/RF Control)', 'LAST_NDEF_BLOCK', 'SRAM_MIRROR_BLOCK (0xF8)', 'WDT_LS (Watchdog Timer LSB)'];
    const namesE9 = ['WDT_MS (Watchdog Timer MSB)', 'I2C_CLOCK_STR (Clock Stretching)', 'REG_LOCK (Register Lock)', 'RFU'];
    if (byteIdx !== null) {
      byteName = pageNum === 232 ? namesE8[byteIdx] : namesE9[byteIdx];
      byteDesc = pageNum === 232
        ? 'Factory NT3H2211 defaults include SRAM_MIRROR_BLOCK=0xF8 and WDT_LS=0x48.'
        : 'Factory NT3H2211 defaults include WDT_MS=0x08 and I2C_CLOCK_STR=0x01.';
    }
  } else if (profile.isI2c && (pageNum === 236 || pageNum === 237)) {
    pageTitle += pageNum === 236 ? ' - NTAG I2C Plus Session Regs (0xEC)' : ' - NTAG I2C Plus Session Regs (0xED)';
    pageDesc = 'Volatile NT3H2111 / NT3H2211 runtime session registers (RF field presence, SRAM ready flags, I2C busy).';
    const namesEC = ['NC_REG (Session)', 'LAST_NDEF_BLOCK (Session)', 'SRAM_MIRROR_BLOCK (Session)', 'WDT_LS (Session)'];
    const namesED = ['WDT_MS (Session)', 'I2C_CLOCK_STR (Session)', 'NS_REG (Status Flags)', 'RFU'];
    if (byteIdx !== null) {
      byteName = pageNum === 236 ? namesEC[byteIdx] : namesED[byteIdx];
      byteDesc = 'Runtime NT3H2211 session register byte.';
    }
  } else if (profile.isI2c && pageNum >= 240 && pageNum <= 255) {
    if (pageNum === 240 && isAmiibo && prop.amiibo?.machine_id_hex) {
      pageTitle += ` - NTAG I2C Plus SRAM (Kirby Air Riders Machine: ${prop.amiibo.machine_name})`;
      pageDesc = `Start of 64-byte NT3H2211 SRAM buffer (0xF0-0xFF). Kirby Air Riders stores the active Machine / Vehicle ID here (${prop.amiibo.machine_name}).`;
    } else {
      pageTitle += ` - NTAG I2C Plus 64B SRAM Buffer (0x${pageNum.toString(16).toUpperCase()})`;
      pageDesc = '64-byte volatile SRAM pass-through buffer (Pages 0xF0-0xFF) shared between RF and I2C interfaces.';
    }
    if (byteIdx !== null) {
      byteName = `SRAM Byte +${(pageNum - 240) * 4 + byteIdx}`;
      byteDesc = (pageNum === 240 && prop?.amiibo?.machine_name)
        ? `Kirby Air Riders Machine ID byte (${prop.amiibo.machine_name}).`
        : 'NTAG I2C Plus volatile SRAM byte.';
    }
  } else if (profile.isI2c && pageNum >= 256) {
    pageTitle += ` - NTAG I2C Plus 2K Sector 1 (Page 0x${(pageNum - 256).toString(16).toUpperCase().padStart(2, '0')})`;
    pageDesc = isAmiibo
      ? 'Extended 1 KB Sector 1 EEPROM on NT3H2211 Amiibo v3 (Format 0x03 / 2K figure storage, accessible via SECTOR_SELECT 0xC2 0x01).'
      : 'Extended 1 KB EEPROM in Sector 1 (accessible via SECTOR_SELECT 0xC2 0x01 on NT3H2211 2K silicon).';
    if (byteIdx !== null) {
      byteName = `Sector 1 Byte +${(pageNum - 256) * 4 + byteIdx}`;
      byteDesc = isAmiibo ? 'Extended Sector 1 EEPROM byte on NT3H2211 Amiibo v3.' : 'Extended Sector 1 EEPROM byte on NTAG I2C Plus 2K.';
    }
  } else if (pageNum >= profile.userStart && pageNum <= profile.userEnd) {
    const userOffset = (pageNum - profile.userStart) * 4 + (byteIdx || 0);
    if (isAmiibo) {
      const decParsed = tag?.decrypted_data?.parsed || null;
      const decVerified = tag?.decrypted_data?.verified;
      const plainOverlay = (decPageObj && decB !== null)
        ? ` · Decrypted Plaintext: ${hex2(decB)} (Page ${decPageObj.hex}${opts.viewPlaintext && rawB !== null ? ` · On-tag Ciphertext: ${hex2(rawB)}` : ''})`
        : (decPageObj ? ` · Decrypted Page: ${decPageObj.hex}` : '');

      if (pageNum === 4) {
        const p4 = getPageBytes(4);
        const wCtr = p4 && p4.length >= 3 ? ((p4[1] << 8) | p4[2]) : null;
        pageTitle += ` - Amiibo Plaintext Header & Global Write Counter${wCtr !== null ? ` (#${wCtr})` : ''}`;
        pageDesc = 'Plaintext Amiibo header (internal 0x028..0x02B): Byte 0 = 0xA5 indicator, Bytes 1-2 = 16-bit BE Write Counter (mixed into AES/HMAC DRBG seed), Byte 3 = reserved.';
        if (byteIdx === 0) {
          byteName = 'Amiibo Magic Indicator (0xA5)';
          byteDesc = rawB === 0xA5 ? '0xA5 = Standard initialized retail Amiibo magic marker.' : `Header indicator byte (${hex2(rawB ?? 0)}; retail tags use 0xA5).`;
        } else if (byteIdx === 1 || byteIdx === 2) {
          byteName = `Global Write Counter[${byteIdx - 1}] (BE uint16)`;
          byteDesc = `Global Amiibo write counter = ${wCtr ?? 0} (incremented on every save and fed into DRBG key derivation).`;
        } else if (byteIdx === 3) {
          byteName = 'Header Reserved Byte';
          byteDesc = 'Plaintext header reserved byte (typically 0x00; covered by Data HMAC).';
        }
      } else if (pageNum >= 5 && pageNum <= 12) {
        if (pageNum === 5) {
          pageTitle += ' - Amiibo Settings Flags, Country & CRC-16 Counter (AES-128-CTR)';
          pageDesc = `Encrypted Amiibo settings header (internal 0x02C..0x02F): Flags, Country Code, and CRC-16 counter.${plainOverlay}`;
          if (byteIdx === 0) {
            byteName = 'Settings Flags (internal 0x02C)';
            byteDesc = decParsed
              ? `Decrypted Flags = ${decParsed.flagsHex} (Owner/Mii Initialized: ${decParsed.isInitialized ? 'Yes' : 'No'}, Game AppData: ${decParsed.hasAppData ? 'Yes' : 'No'}).${plainOverlay}`
              : 'AES-128-CTR encrypted flags byte (bit 4 = Owner/Mii initialized, bit 5 = Game AppData present). Load keys via Keys on the Read tab to decrypt.';
            if (decB !== null) {
              bits = makeBitRows(decB, [
                { bit: 5, name: 'APPDATA_INIT', zero: 'No game save data registered', one: 'Game AppData initialized (0x20)' },
                { bit: 4, name: 'USER_INIT', zero: 'No owner / Mii registered', one: 'Owner Mii & Nickname initialized (0x10)' },
                { hi: 3, lo: 0, name: 'LOW_FLAGS', explain: (v) => `Low settings nibble (0x${v.toString(16).toUpperCase()})` },
              ]);
            }
          } else if (byteIdx === 1) {
            byteName = 'Country Code (internal 0x02D)';
            byteDesc = decParsed && decParsed.countryCode !== null
              ? `Owner console Country Code = ${decParsed.countryCode} (${hex2(decB ?? 0)}).${plainOverlay}`
              : `AES-128-CTR encrypted Country Code byte.${plainOverlay}`;
          } else if (byteIdx !== null) {
            byteName = `CRC-16 Counter[${byteIdx - 2}]`;
            byteDesc = `AES-128-CTR encrypted settings CRC-16 counter byte.${plainOverlay}`;
          }
        } else if (pageNum === 6) {
          pageTitle += ' - Amiibo Setup Date & Last Write Date (AES-128-CTR)';
          pageDesc = `Encrypted packed 16-bit dates (internal 0x030..0x033): Init/Setup Date (bytes 0-1) and Last Write Date (bytes 2-3).${plainOverlay}`;
          if (byteIdx !== null) {
            const isSetup = byteIdx < 2;
            byteName = isSetup ? `Init / Setup Date[${byteIdx}]` : `Last Write Date[${byteIdx - 2}]`;
            const decodedDate = isSetup ? decParsed?.setupDate : decParsed?.lastWriteDate;
            byteDesc = decodedDate
              ? `${isSetup ? 'Setup Date' : 'Last Write Date'} = ${decodedDate} (packed Y/M/D uint16).${plainOverlay}`
              : `AES-128-CTR encrypted packed 16-bit date byte.${plainOverlay}`;
          }
        } else if (pageNum === 7) {
          pageTitle += ' - Amiibo Settings CRC-32 (AES-128-CTR)';
          pageDesc = `Encrypted 4-byte CRC-32 checksum inside the Amiibo settings block (internal 0x034..0x037).${plainOverlay}`;
          if (byteIdx !== null) { byteName = `Settings CRC-32[${byteIdx}]`; byteDesc = `AES-128-CTR encrypted CRC-32 byte.${plainOverlay}`; }
        } else {
          const nickOff = (pageNum - 8) * 4 + (byteIdx || 0);
          pageTitle += ` - Amiibo Nickname (UTF-16BE, AES-128-CTR)${decParsed?.nickname ? `: "${decParsed.nickname}"` : ''}`;
          pageDesc = `20-byte UTF-16BE Amiibo Nickname across Pages 8-12 (internal 0x038..0x04B, up to 10 characters).${plainOverlay}`;
          if (byteIdx !== null) {
            byteName = `Nickname UTF-16BE[${nickOff}] (Char #${Math.floor(nickOff / 2) + 1} ${nickOff % 2 === 0 ? 'MSB' : 'LSB'})`;
            byteDesc = decParsed?.isInitialized
              ? `Decoded Nickname = "${decParsed.nickname || '(blank)'}".${plainOverlay}`
              : `AES-128-CTR encrypted UTF-16BE nickname byte.${plainOverlay}`;
          }
        }
      } else if (pageNum >= 13 && pageNum <= 20) {
        const hmacOff = (pageNum - 13) * 4 + (byteIdx || 0);
        const statusStr = tag?.decrypted_data?.tag_hmac_valid === true
          ? ' · Decryption Keys: TAG HMAC VERIFIED OK'
          : (tag?.decrypted_data?.tag_hmac_valid === false ? ' · Decryption Keys: TAG HMAC MISMATCH FAIL' : '');
        pageTitle += ` - Amiibo Tag HMAC-SHA256 (Bytes ${(pageNum - 13) * 4}..${(pageNum - 13) * 4 + 3} of 32)`;
        pageDesc = `Plaintext 32-byte Tag HMAC-SHA256 (internal 0x1B4..0x1D3) signed with locked-secret.bin over UID + BCC0 + Amiibo ID + Page 23 + Keygen Salt.${statusStr}`;
        if (byteIdx !== null) {
          byteName = `Tag HMAC-SHA256[${hmacOff}]`;
          byteDesc = `Byte ${hmacOff}/31 of immutable Tag HMAC-SHA256 digest.${statusStr}`;
        }
      } else if (pageNum === 21) {
        pageTitle += ' - Amiibo Plaintext Character Head (ID Bytes 0-3)';
        pageDesc = `Plaintext 4-byte Amiibo Head (${prop.amiibo?.head_hex || ''}) readable without keys: Game Series, Character ID, Variant, and Figure Type.`;
        if (byteIdx === 0) {
          byteName = 'Game Series MSB';
          byteDesc = `Game Series 0x${(prop.amiibo?.game_series ?? 0).toString(16).toUpperCase().padStart(3, '0')} (upper 8 bits of 12-bit Game Series ID).`;
        } else if (byteIdx === 1) {
          byteName = 'Game Series LSB / Char Sub-ID';
          byteDesc = `Character ID 0x${(prop.amiibo?.character_id ?? 0).toString(16).toUpperCase().padStart(4, '0')} (Sub-ID 0x${(prop.amiibo?.character_sub_id ?? 0).toString(16).toUpperCase()}).`;
          if (b !== null) {
            bits = makeBitRows(b, [
              { hi: 7, lo: 4, name: 'GAME_LSB', explain: (v) => `Low 4 bits of Game Series (0x${v.toString(16).toUpperCase()})` },
              { hi: 3, lo: 0, name: 'CHAR_SUB', explain: (v) => `Character Sub-ID / Form (0x${v.toString(16).toUpperCase()})` },
            ]);
          }
        } else if (byteIdx === 2) {
          byteName = 'Character Variant';
          byteDesc = `Variant code ${hex2(b ?? 0)}.`;
        } else if (byteIdx === 3) {
          byteName = 'Figure Type';
          byteDesc = `${prop.amiibo?.figure_type_name || 'Unknown'} (0x00=Figure, 0x01=Card, 0x02=Yarn, 0x03=Band, 0x04=Wooden Block/Tsumiki).`;
        }
      } else if (pageNum === 22) {
        pageTitle += ' - Amiibo Plaintext Model & Series Tail (ID Bytes 4-7)';
        pageDesc = `Plaintext 4-byte Amiibo Tail (${prop.amiibo?.tail_hex || ''}) readable without keys: Model Number, Series (${prop.amiibo?.series_name || ''}), and format constant.`;
        if (byteIdx === 0 || byteIdx === 1) {
          byteName = `Model Number[${byteIdx}] (BE uint16)`;
          byteDesc = `Amiibo Model #${prop.amiibo?.model_number ?? 0} (0x${(prop.amiibo?.model_number ?? 0).toString(16).toUpperCase().padStart(4, '0')}).`;
        } else if (byteIdx === 2) {
          byteName = 'Amiibo Series ID';
          byteDesc = `${prop.amiibo?.series_name || 'Unknown'} (${hex2(b ?? 0)}).`;
        } else if (byteIdx === 3) {
          byteName = 'Amiibo Format Constant';
          byteDesc = b === 0x02 ? '0x02 = Standard NTAG215 Amiibo v2 format.' : (b === 0x03 ? '0x03 = NTAG I2C Plus 2K Amiibo v3 format (e.g. Kirby Air Riders).' : `Unexpected constant ${hex2(b ?? 0)} (expected 0x02 or 0x03).`);
        }
      } else if (pageNum === 23) {
        pageTitle += ' - Amiibo Plaintext Tag Metadata Page (0x17)';
        pageDesc = 'Plaintext 4-byte hardware/keygen metadata page (internal 0x1E4..0x1E7), OTP dynamic-locked and authenticated by Tag HMAC.';
        if (byteIdx !== null) { byteName = `Page 23 Metadata[${byteIdx}]`; byteDesc = 'Immutable Amiibo tag metadata byte covered by Tag HMAC.'; }
      } else if (pageNum >= 24 && pageNum <= 31) {
        const saltOff = (pageNum - 24) * 4 + (byteIdx || 0);
        pageTitle += ` - Amiibo Plaintext DRBG Keygen Salt (Bytes ${(pageNum - 24) * 4}..${(pageNum - 24) * 4 + 3} of 32)`;
        pageDesc = 'Plaintext 32-byte per-tag random Keygen Salt (internal 0x1E8..0x207). Mixed with UID and Write Counter in HMAC-SHA256 DRBG to derive AES-128-CTR and HMAC keys.';
        if (byteIdx !== null) {
          byteName = `Keygen Salt[${saltOff}]`;
          byteDesc = `Byte ${saltOff}/31 of per-tag DRBG Keygen Salt (OTP-locked and authenticated by Tag HMAC).`;
        }
      } else if (pageNum >= 32 && pageNum <= 39) {
        const hmacOff = (pageNum - 32) * 4 + (byteIdx || 0);
        const statusStr = tag?.decrypted_data?.data_hmac_valid === true
          ? ' · Decryption Keys: DATA HMAC VERIFIED OK'
          : (tag?.decrypted_data?.data_hmac_valid === false ? ' · Decryption Keys: DATA HMAC MISMATCH FAIL' : '');
        pageTitle += ` - Amiibo Data HMAC-SHA256 (Bytes ${(pageNum - 32) * 4}..${(pageNum - 32) * 4 + 3} of 32)`;
        pageDesc = `Plaintext 32-byte Data HMAC-SHA256 (internal 0x008..0x027) signed with unfixed-info.bin over decrypted internal[0x029..0x207] (including Tag HMAC).${statusStr}`;
        if (byteIdx !== null) {
          byteName = `Data HMAC-SHA256[${hmacOff}]`;
          byteDesc = `Byte ${hmacOff}/31 of mutable Data HMAC-SHA256 digest.${statusStr}`;
        }
      } else if (pageNum >= 40 && pageNum <= 63) {
        const miiOff = (pageNum - 40) * 4 + (byteIdx || 0);
        const inMiiName = miiOff >= 0x1A && miiOff < 0x2E; // internal 0x066..0x079 (20B UTF-16LE Mii Name)
        const inMiiCrc = miiOff >= 0x5E;
        pageTitle += inMiiName
          ? ` - Amiibo Owner Mii Name (UTF-16LE, AES-128-CTR)${decParsed?.miiName ? `: "${decParsed.miiName}"` : ''}`
          : ' - Amiibo Owner Mii Profile Struct (96B, AES-128-CTR)';
        pageDesc = `96-byte 3DS/Wii U Owner Mii data structure across Pages 40-63 (internal 0x04C..0x0AB; UTF-16LE Mii Name at Pages 46-51).${plainOverlay}`;
        if (byteIdx !== null) {
          byteName = inMiiName
            ? `Mii Name UTF-16LE[${miiOff - 0x1A}]`
            : (inMiiCrc ? `Mii CRC-16[${miiOff - 0x5E}]` : `Mii Struct Byte +${miiOff}`);
          byteDesc = (inMiiName && decParsed?.isInitialized)
            ? `Decoded Owner Mii Name = "${decParsed.miiName || '(blank)'}".${plainOverlay}`
            : `AES-128-CTR encrypted 96B Mii profile byte (offset +${miiOff}/95).${plainOverlay}`;
        }
      } else if (pageNum >= 64 && pageNum <= 71) {
        if (pageNum === 64 || pageNum === 65) {
          pageTitle += ` - Amiibo Console Title ID (64-bit BE, AES-128-CTR)${decParsed?.titleIdHex ? `: ${decParsed.titleIdHex}` : ''}`;
          pageDesc = `Encrypted 8-byte Console Title ID (internal 0x0AC..0x0B3) of the game that initialized AppData.${plainOverlay}`;
          if (byteIdx !== null) {
            byteName = `Title ID[${(pageNum - 64) * 4 + byteIdx}]`;
            byteDesc = decParsed?.titleIdHex ? `Decoded Title ID = 0x${decParsed.titleIdHex}.${plainOverlay}` : `AES-128-CTR encrypted Title ID byte.${plainOverlay}`;
          }
        } else if (pageNum === 66) {
          pageTitle += ' - Amiibo App Write Counter & Game App ID MSB (AES-128-CTR)';
          pageDesc = `Internal 0x0B4..0x0B7: Bytes 0-1 = 16-bit BE App Write Counter; Bytes 2-3 = upper 16 bits of 32-bit Game App ID.${plainOverlay}`;
          if (byteIdx !== null) {
            byteName = byteIdx < 2 ? `App Write Counter[${byteIdx}]` : `Game App ID[${byteIdx - 2}] (MSB)`;
            byteDesc = decParsed?.hasAppData
              ? (byteIdx < 2 ? `App Write Counter = ${decParsed.appWriteCounter}.${plainOverlay}` : `Game = ${decParsed.appName} (0x${decParsed.appIdHex}).${plainOverlay}`)
              : `AES-128-CTR encrypted Application Header byte.${plainOverlay}`;
          }
        } else if (pageNum === 67) {
          pageTitle += ` - Amiibo Game App ID LSB (AES-128-CTR)${decParsed?.appName ? `: ${decParsed.appName}` : ''}`;
          pageDesc = `Internal 0x0B8..0x0BB: Bytes 0-1 = lower 16 bits of 32-bit Game App ID; Bytes 2-3 = reserved.${plainOverlay}`;
          if (byteIdx !== null) {
            byteName = byteIdx < 2 ? `Game App ID[${byteIdx + 2}] (LSB)` : `App Header Reserved[${byteIdx - 2}]`;
            byteDesc = (byteIdx < 2 && decParsed?.hasAppData)
              ? `Game = ${decParsed.appName} (0x${decParsed.appIdHex}).${plainOverlay}`
              : `AES-128-CTR encrypted Application Header byte.${plainOverlay}`;
          }
        } else {
          pageTitle += ' - Amiibo Application Metadata / Hash Block (AES-128-CTR)';
          pageDesc = `Encrypted console/application association metadata across Pages 68-71 (internal 0x0BC..0x0CB).${plainOverlay}`;
          if (byteIdx !== null) { byteName = `App Metadata Byte +${(pageNum - 68) * 4 + byteIdx}`; byteDesc = `AES-128-CTR encrypted App Header metadata.${plainOverlay}`; }
        }
      } else if (pageNum >= 72 && pageNum <= 75) {
        pageTitle += ' - Amiibo Reserved Header Padding (16B, AES-128-CTR)';
        pageDesc = `16-byte reserved region between Application Header and 216B AppData (internal 0x0CC..0x0DB).${plainOverlay}`;
        if (byteIdx !== null) { byteName = `App Padding Byte +${(pageNum - 72) * 4 + byteIdx}`; byteDesc = `AES-128-CTR encrypted reserved padding byte.${plainOverlay}`; }
      } else if (pageNum >= 76 && pageNum <= 129) {
        const appOff = (pageNum - 76) * 4 + (byteIdx || 0);
        pageTitle += ` - Amiibo Game-Specific Save Data (AppData +${(pageNum - 76) * 4}..+${(pageNum - 76) * 4 + 3} / 216B)`;
        pageDesc = `216-byte AES-128-CTR encrypted game save payload across Pages 76-129 (internal 0x0DC..0x1B3)${decParsed?.appName ? ` for ${decParsed.appName}` : ''}.${plainOverlay}`;
        if (byteIdx !== null) {
          byteName = `AppData[${appOff}] (of 216B)`;
          byteDesc = `Game-specific save byte +${appOff}${decVerifyHint(decVerified, decParsed)}${plainOverlay}`;
        }
      } else {
        pageTitle += ' - Amiibo v3 Extended Sector 0 User Memory (NT3H2211 2K)';
        pageDesc = 'Extended NT3H2211 Sector 0 user pages (Pages 130-225) on Amiibo v3 (Format 0x03 / NTAG I2C Plus 2K).';
        if (byteIdx !== null) { byteName = `Amiibo v3 Extended Byte +${userOffset}`; byteDesc = 'Amiibo v3 extended Sector 0 payload byte.'; }
      }
    } else if (tag?.filament_tag?.format === 'anycubic_ace' && pageNum >= 4 && pageNum <= 31) {
      const ft = tag.filament_tag;
      if (pageNum === 4) {
        pageTitle += ' - Anycubic ACE Pro Magic Header & Format Version';
        pageDesc = '4-byte Anycubic ACE Pro signature header (0x7B 0x00 <version> 0x00) identifying raw Type 2 filament spool metadata across Pages 4-31.';
        if (byteIdx === 0 || byteIdx === 1) { byteName = `ACE Magic[${byteIdx}]`; byteDesc = 'Anycubic ACE Pro magic header (0x7B 0x00).'; }
        else if (byteIdx === 2) { byteName = 'ACE Format Version'; byteDesc = `Format version byte (${hex2(b ?? 0)}).`; }
        else if (byteIdx === 3) { byteName = 'Reserved'; byteDesc = 'Header padding byte (0x00).'; }
      } else if (pageNum >= 5 && pageNum <= 9) {
        pageTitle += ' - Anycubic ACE Pro SKU String (20B ASCII)';
        pageDesc = `Null-padded 20-byte ASCII SKU across Pages 5-9 ("${ft.sku || '-'}").`;
        if (byteIdx !== null) { byteName = `SKU[${(pageNum - 5) * 4 + byteIdx}]`; byteDesc = `ASCII ${asciiChar(b)} · Decoded SKU: "${ft.sku || '-'}".`; }
      } else if (pageNum >= 10 && pageNum <= 14) {
        pageTitle += ' - Anycubic ACE Pro Brand String (20B ASCII)';
        pageDesc = `Null-padded 20-byte ASCII Manufacturer/Brand across Pages 10-14 ("${ft.brand || 'Anycubic'}").`;
        if (byteIdx !== null) { byteName = `Brand[${(pageNum - 10) * 4 + byteIdx}]`; byteDesc = `ASCII ${asciiChar(b)} · Decoded Brand: "${ft.brand || 'Anycubic'}".`; }
      } else if (pageNum >= 15 && pageNum <= 19) {
        pageTitle += ' - Anycubic ACE Pro Material String (20B ASCII)';
        pageDesc = `Null-padded 20-byte ASCII Material name across Pages 15-19 ("${ft.material || 'PLA'}").`;
        if (byteIdx !== null) { byteName = `Material[${(pageNum - 15) * 4 + byteIdx}]`; byteDesc = `ASCII ${asciiChar(b)} · Decoded Material: "${ft.material || 'PLA'}".`; }
      } else if (pageNum === 20) {
        pageTitle += ` - Anycubic ACE Pro Filament Color (ABGR: ${ft.color_hex})`;
        pageDesc = `4-byte ABGR filament color (Alpha, Blue, Green, Red) -> ${ft.color_hex}.`;
        if (byteIdx !== null) {
          const chNames = ['Alpha (Opacity)', 'Blue Channel', 'Green Channel', 'Red Channel'];
          byteName = chNames[byteIdx];
          byteDesc = `${chNames[byteIdx]} = ${b ?? 0} (${hex2(b ?? 0)}) · Color ${ft.color_hex}.`;
        }
      } else if (pageNum === 24) {
        pageTitle += ` - Anycubic ACE Pro Nozzle Temp Min/Max (${ft.min_temp_c}-${ft.max_temp_c} C)`;
        pageDesc = 'Two little-endian uint16 temperatures in Celsius: Min Nozzle Temp (bytes 0-1) and Max Nozzle Temp (bytes 2-3).';
        if (byteIdx !== null) {
          byteName = byteIdx < 2 ? `Nozzle Min Temp[${byteIdx}] (LE uint16)` : `Nozzle Max Temp[${byteIdx - 2}] (LE uint16)`;
          byteDesc = byteIdx < 2 ? `Minimum nozzle temperature = ${ft.min_temp_c} C.` : `Maximum nozzle temperature = ${ft.max_temp_c} C.`;
        }
      } else if (pageNum >= 25 && pageNum <= 28) {
        pageTitle += ' - Anycubic ACE Pro Speed-Tier Extrusion Profile';
        pageDesc = 'Optional speed-tier nozzle temperature / volumetric profile words (Pages 25-28, LE uint16 pairs).';
        if (byteIdx !== null && b !== null) { byteName = `Speed Profile Byte ${byteIdx}`; byteDesc = `Auxiliary ACE Pro speed/temperature parameter (${hex2(b)}).`; }
      } else if (pageNum === 29) {
        pageTitle += ` - Anycubic ACE Pro Bed Temp Min/Max (${ft.bed_min_temp_c}-${ft.bed_max_temp_c} C)`;
        pageDesc = 'Two little-endian uint16 temperatures in Celsius: Min Bed Temp (bytes 0-1) and Max Bed Temp (bytes 2-3).';
        if (byteIdx !== null) {
          byteName = byteIdx < 2 ? `Bed Min Temp[${byteIdx}] (LE uint16)` : `Bed Max Temp[${byteIdx - 2}] (LE uint16)`;
          byteDesc = byteIdx < 2 ? `Minimum bed temperature = ${ft.bed_min_temp_c} C.` : `Maximum bed temperature = ${ft.bed_max_temp_c} C.`;
        }
      } else if (pageNum === 30) {
        pageTitle += ` - Anycubic ACE Pro Diameter & Length (${ft.diameter_mm} mm, ${ft.filament_length_m} m)`;
        pageDesc = 'Bytes 0-1: Diameter in 0.01 mm units (LE uint16). Bytes 2-3: Filament length in meters (LE uint16).';
        if (byteIdx !== null) {
          byteName = byteIdx < 2 ? `Diameter[${byteIdx}] (0.01 mm LE uint16)` : `Length[${byteIdx - 2}] (m LE uint16)`;
          byteDesc = byteIdx < 2 ? `Filament diameter = ${ft.diameter_mm} mm.` : `Filament length = ${ft.filament_length_m} m.`;
        }
      } else if (pageNum === 31) {
        pageTitle += ` - Anycubic ACE Pro Spool Weight (${ft.spool_weight_g} g)`;
        pageDesc = 'Bytes 0-1: Net filament spool weight in grams (LE uint16). Bytes 2-3: Reserved.';
        if (byteIdx !== null) {
          byteName = byteIdx < 2 ? `Spool Weight[${byteIdx}] (g LE uint16)` : `Reserved[${byteIdx - 2}]`;
          byteDesc = byteIdx < 2 ? `Net spool weight = ${ft.spool_weight_g} g.` : 'Reserved Anycubic ACE Pro trailing byte.';
        }
      } else {
        pageTitle += ' - Anycubic ACE Pro Reserved Color/Profile Padding';
        pageDesc = 'Reserved / auxiliary Anycubic ACE Pro spool parameter page (Pages 21-23).';
        if (byteIdx !== null && b !== null) { byteName = `ACE Reserved Byte ${byteIdx}`; byteDesc = `Hex ${hex2(b)}.`; }
      }
    } else if (isLego) {
      const isVeh = prop.lego_dimensions?.subtype === 'vehicle_gadget';
      if (pageNum >= 4 && pageNum <= 35) {
        pageTitle += isVeh ? ' - LEGO Dimensions Vehicle / Gadget Upgrade & Build Slot' : ' - LEGO Dimensions Character Tag User Page';
        pageDesc = isVeh
          ? 'Rewritable Vehicle/Gadget build ID, upgrade bitmasks, and color/ability slots written by the LEGO Toy Pad (Pages 4-35).'
          : 'Unused / zeroed user page on fixed LEGO Dimensions Character Toy Tag (identity lives in TEA-encrypted Pages 36-37).';
        if (byteIdx !== null) {
          byteName = `LEGO Data Byte +${userOffset}`;
          byteDesc = isVeh ? `Vehicle/Gadget upgrade & build data byte (${hex2(b ?? 0)}).` : `Character tag user byte (${hex2(b ?? 0)}).`;
        }
      } else if (pageNum === 36 || pageNum === 37) {
        pageTitle += ' - LEGO Dimensions Encrypted ID Block (64-bit TEA)';
        pageDesc = '8-byte Tiny Encryption Algorithm (TEA) encrypted Character or Vehicle/Gadget ID block (Pages 36-37), keyed from the 7-byte NTAG213 UID.';
        if (byteIdx !== null) { byteName = `Encrypted ID Byte ${(pageNum - 36) * 4 + byteIdx}`; byteDesc = 'TEA-encrypted LEGO Dimensions toy identifier byte.'; }
      } else if (pageNum === 38) {
        pageTitle += ' - LEGO Dimensions Toy Tag Role Marker';
        pageDesc = 'Page 38 distinguishes rewritable Vehicle/Gadget tags (00 01 00 00) from fixed Character tags (00 00 00 00).';
        if (byteIdx !== null) {
          byteName = `Role Marker Byte ${byteIdx}`;
          byteDesc = isVeh ? 'Vehicle / Gadget Toy Tag marker (00 01 00 00).' : 'Character Toy Tag marker (00 00 00 00).';
        }
      } else {
        pageTitle += ' - LEGO Dimensions Trailing Toy Tag Page';
        pageDesc = 'Trailing user page (Page 39) prior to NTAG213 Dynamic Lock (Page 40).';
        if (byteIdx !== null) { byteName = `Page 39 Byte ${byteIdx}`; byteDesc = `Hex ${hex2(b ?? 0)}.`; }
      }
    } else {
      const hiddenStart = tag?.hidden_data?.detected ? tag.hidden_data.startByte : null;
      const inHidden = hiddenStart !== null && userOffset >= hiddenStart;
      if (inHidden) {
        const hdrTag = tag.hidden_data.hasCryptoCard
          ? 'Hidden Field532 Crypto Card (0xF534)'
          : (tag.hidden_data.hasStegoVault ? (tag.hidden_data.vaultEncrypted ? 'Hidden AES-128 Vault (0xF532)' : 'Hidden Plain Vault (0xF533)') : 'Hidden Post-0xFE Data');
        pageTitle += ` - ${hdrTag}`;
        pageDesc = `Trailing user memory after the 0xFE NDEF terminator (offset +${userOffset}). Ignored by standard phone readers.`;
        if (byteIdx !== null && b !== null) {
          byteName = `Post-0xFE Byte +${userOffset}`;
          byteDesc = `ASCII: ${asciiChar(b)}. Part of ${hdrTag}.`;
        }
      } else {
        // Check structured TLV / NDEF stream (unlocks byte-by-byte OpenTag3D, OpenSpool, OpenPrintTag & NDEF header bitfields!)
        const userStream = collectType2UserBytes(tag, profile);
        const loc = userStream ? locateTlvAndNdefByte(userStream, userOffset) : null;
        const ndefDoc = describeLocatedNdefByte(loc, b, tag);
        if (ndefDoc) {
          pageTitle += ` - ${ndefDoc.titleSuffix}`;
          pageDesc = ndefDoc.pageDesc;
          if (byteIdx !== null) {
            byteName = ndefDoc.byteName;
            byteDesc = ndefDoc.byteDesc;
            bits = ndefDoc.bits || [];
          }
        } else {
          pageTitle += ' - User Memory (NDEF / Data)';
          pageDesc = `Writable user data page (user byte offset ${(pageNum - profile.userStart) * 4}..${(pageNum - profile.userStart) * 4 + 3}).`;
          if (byteIdx !== null && b !== null) {
            byteName = `User Byte +${userOffset}`;
            let hint = `ASCII: ${asciiChar(b)}.`;
            if (userOffset === 0 && b === 0x03) hint = 'TLV Tag 0x03 = Start of NFC Forum NDEF Message TLV.';
            else if (userOffset === 1 && bytes && bytes[0] === 0x03) hint = b === 0xFF ? '3-byte TLV length marker (next 2 bytes hold 16-bit length).' : `NDEF Message TLV length = ${b} bytes.`;
            else if (b === 0xFE) hint += ' (0xFE is also the TLV Terminator marker if at end of NDEF.)';
            byteDesc = hint;
          }
        }
      }
    }
  }

  return {
    title: pageTitle,
    pageDesc,
    byteName,
    byteDesc,
    hex: b !== null ? hex2(b) : (activePageObj ? activePageObj.hex : '-'),
    bin: b !== null ? toBin8(b) : '',
    dec: b !== null ? b : null,
    bits,
  };
}

function decVerifyHint(verified, parsed) {
  if (verified === true && parsed?.hasAppData) return ` (${parsed.appDataBytesUsed}/216 non-zero bytes)`;
  return '.';
}

// =============================================================================
// MIFARE CLASSIC (MINI / 1K / 4K, BAMBU LAB, CREALITY CFS, SKYLANDERS, INFINITY)
// =============================================================================

/**
 * Return rich documentation for a MIFARE Classic Mini/1K/4K block and optional byte index (0..15).
 */
export function describeMifareClassicByte(tag, sectorNum, blockNum, byteIdx = null) {
  const sec = (tag?.sectors || []).find((s) => s.sector === sectorNum);
  const blk = sec ? (sec.blocks || []).find((x) => x.block === blockNum) : null;
  const bytes = blk && !blk.hex.includes('--') ? parseHex(blk.hex) : null;
  const b = (bytes && byteIdx !== null && byteIdx < bytes.length) ? bytes[byteIdx] : null;
  const isTrailer = blk ? blk.is_trailer : (blockNum < 128 ? blockNum % 4 === 3 : (blockNum - 128) % 16 === 15);
  const ft = tag?.filament_tag;
  const prop = tag?.proprietary_tag;

  let title = `Sector ${sectorNum} · Block ${blockNum}`;
  let pageDesc = '';
  let byteName = byteIdx !== null ? `Byte ${byteIdx}` : 'Full Block (16 bytes)';
  let byteDesc = '';
  let bits = [];

  if (blockNum === 0) {
    const parsed0 = bytes && bytes.length === 16 ? parseMifareBlock0(bytes, { uidHex: tag?.uid }) : null;
    title += ' - Manufacturer Block (Read-Only)';
    pageDesc = parsed0
      ? `Factory-programmed UID, BCC (${parsed0.bccValid ? 'VALID' : 'MISMATCH'}), SAK, ATQA, and manufacturer data. Silicon: ${parsed0.siliconHint}.`
      : 'Factory-programmed UID, BCC checksum, SAK, ATQA, and manufacturer production data.';
    if (byteIdx !== null && byteIdx <= 3) {
      byteName = `UID${byteIdx}`;
      byteDesc = `4-byte NUID byte ${byteIdx}${ft?.format === 'bambu_lab' ? ' (input to Bambu Lab HKDF-SHA256 sector key derivation)' : ''}.`;
    } else if (byteIdx === 4) {
      byteName = 'BCC (UID Checksum)';
      const exp = bytes ? (bytes[0] ^ bytes[1] ^ bytes[2] ^ bytes[3]) : null;
      byteDesc = exp !== null ? `UID0^UID1^UID2^UID3 = ${hex2(exp)} (${exp === b ? 'VALID OK' : 'MISMATCH FAIL'}).` : 'UID XOR checksum.';
    } else if (byteIdx === 5) {
      byteName = 'SAK (Select Acknowledge)';
      byteDesc = b === 0x08 ? '0x08 = MIFARE Classic 1K.' : (b === 0x09 ? '0x09 = MIFARE Classic Mini (320B, e.g. Disney Infinity).' : (b === 0x18 ? '0x18 = MIFARE Classic 4K.' : (b === 0x81 ? '0x81 = Skylanders Infineon MIFARE Classic 1K clone.' : `SAK byte ${hex2(b ?? 0)}.`)));
    } else if (byteIdx === 6 || byteIdx === 7) {
      byteName = `ATQA Byte ${byteIdx - 6}`;
      byteDesc = 'Answer To Request Type A (04 00 = 1K, 02 00 = 4K, 0F 01 = Skylanders portal tag).';
    } else if (byteIdx !== null) {
      byteName = `Manufacturer Data[${byteIdx - 8}]`;
      byteDesc = parsed0
        ? `ASCII '${b >= 32 && b < 127 ? String.fromCharCode(b) : '.'}' · ${parsed0.siliconHint} (Manuf ASCII: "${parsed0.manufAscii}").`
        : 'Factory batch/wafer/production metadata.';
    } else if (parsed0) {
      byteName = 'Manufacturer & Silicon Summary';
      byteDesc = `UID ${parsed0.uidHex} · BCC ${parsed0.bccHex} (${parsed0.bccValid ? 'VALID' : 'INVALID'}) · ${parsed0.siliconHint}`;
    }
  } else if (isTrailer) {
    let keyOriginNote = '';
    if (ft?.format === 'bambu_lab') {
      keyOriginNote = ` Bambu Lab derives Sector ${sectorNum} Key A ("RFID-A\\0") and Key B ("RFID-B\\0") deterministically from the 4-byte UID via HKDF-SHA256.`;
    } else if (prop?.kind === 'gaming_skylanders') {
      keyOriginNote = sectorNum === 0
        ? ' Skylanders Sector 0 uses static Key A 4B0B20107CCB.'
        : ` Skylanders Sector ${sectorNum} uses MD5(UID || Sector) diversified Key A.`;
    } else if (prop?.kind === 'gaming_disney_infinity') {
      keyOriginNote = ' Disney Infinity uses SHA-1 PRNG UID-diversified Key A across all 5 MIFARE Mini sectors.';
    } else if (ft?.format === 'creality_cfs' && sectorNum === 1) {
      keyOriginNote = ' Creality CFS stores spool ASCII data in Sector 1 (default Key A FFFFFFFFFFFF or Creality key).';
    }
    title += ' - Sector Trailer (Keys & Access Bits)';
    pageDesc = `Stores 6-byte Key A (bytes 0–5), 3-byte Access Bits (bytes 6–8), GPB (byte 9), and 6-byte Key B (bytes 10–15).${keyOriginNote}`;
    if (bytes && bytes.length === 16) {
      const decoded = decodeMifareAccessBits(bytes[6], bytes[7], bytes[8]);
      if (byteIdx === null || (byteIdx >= 6 && byteIdx <= 8)) {
        byteName = byteIdx === null ? 'Sector Trailer Access Conditions' : `Access Bits Byte ${byteIdx - 6}`;
        byteDesc = `${decoded.summary} · Inverted-complement check: ${decoded.valid ? 'VALID OK' : 'CORRUPT FAIL (writing invalid access bits permanently bricks the sector!)'}`;
        bits = decoded.rows;
      } else if (byteIdx <= 5) {
        byteName = `Key A[${byteIdx}]`;
        const knownA = sec?.key_a && (sec.key_type || 'A') === 'A' ? ` Unlocked using Key A: ${sec.key_a}.` : '';
        byteDesc = `6-byte secret Key A (hardware always masks reads as 0x00).${knownA}${keyOriginNote}`;
      } else if (byteIdx === 9) {
        byteName = 'GPB (General Purpose Byte)';
        if ((sectorNum === 0 || sectorNum === 16) && tag?.mifare?.mad) {
          byteDesc = 'MAD General Purpose Byte (Sector 0/16): declares whether a MIFARE Application Directory is active.';
          bits = makeBitRows(b, [
            { bit: 7, name: 'DA', zero: 'No MAD present', one: 'MAD is available on this card' },
            { bit: 6, name: 'MA', zero: 'Mono-application card', one: 'Multi-application card' },
            { hi: 1, lo: 0, name: 'ADV', explain: (v) => v === 1 ? 'MAD Version 1 (1K / 16 sectors)' : v === 2 ? 'MAD Version 2 (4K / 40 sectors)' : `Reserved (${v})` },
          ]);
        } else if (b === 0x69) {
          byteDesc = '0x69 = Standard NXP factory transport GPB.';
        } else if (b === 0x40) {
          byteDesc = '0x40 = NFC Forum NDEF sector GPB (Mapping v1.0, R/W).';
        } else {
          byteDesc = `User / application general purpose byte (${hex2(b)}).`;
        }
      } else {
        byteName = `Key B[${byteIdx - 10}]`;
        byteDesc = decoded.keyBReadable
          ? `6-byte Key B (readable under current Access Bits${sec?.key_b ? `: ${sec.key_b}` : ''}).${keyOriginNote}`
          : `6-byte Key B (hidden by current Access Bits; hardware masks reads as 0x00).${keyOriginNote}`;
      }
    }
  } else if (sectorNum === 0 && (blockNum === 1 || blockNum === 2) && tag?.mifare?.mad && !ft && !prop?.is_gaming) {
    const mad = tag.mifare.mad;
    title += ` - MAD v${mad.version} Directory Block`;
    pageDesc = `MIFARE Application Directory (Sector 0): maps each sector (1..15) to a 2-byte Application Identifier (AID). CRC-8: ${mad.storedCrcHex} (${mad.crcValid ? 'VALID' : 'MISMATCH'}).`;
    if (blockNum === 1 && byteIdx === 0) {
      byteName = 'MAD1 CRC-8';
      byteDesc = `CRC-8 (poly 0x1D, preset 0xC7) over bytes 1..31 of MAD1. Stored=${mad.storedCrcHex}, Computed=${mad.calcCrcHex} (${mad.crcValid ? 'VALID OK' : 'MISMATCH'}).`;
    } else if (blockNum === 1 && byteIdx === 1) {
      byteName = 'MAD1 Info Byte';
      byteDesc = `Card Publisher Sector = Sector ${mad.publisherSector}${mad.publisherSector === 0 ? ' (none)' : ''}.`;
      bits = makeBitRows(b, [
        { hi: 5, lo: 0, name: 'Publisher', explain: (v) => v === 0 ? 'No card publisher sector' : `Card Publisher Sector = Sector ${v}` },
      ]);
    } else if (byteIdx !== null && bytes) {
      const absOff = (blockNum === 1 ? 0 : 16) + byteIdx;
      const targetSec = Math.floor((absOff - 2) / 2) + 1;
      const pairBase = byteIdx - (byteIdx % 2);
      const lo = bytes[pairBase];
      const hi = bytes[pairBase + 1];
      const aidHex = `${lo.toString(16).toUpperCase().padStart(2, '0')} ${hi.toString(16).toUpperCase().padStart(2, '0')}`;
      byteName = `Sector ${targetSec} AID (${byteIdx % 2 === 0 ? 'Byte 0 / App' : 'Byte 1 / Cluster'})`;
      if (lo === 0x00 && hi === 0x00) {
        byteDesc = `Sector ${targetSec} is unallocated / free (00 00) in MAD1.`;
      } else if (lo === 0x03 && hi === 0xE1) {
        byteDesc = `Sector ${targetSec} AID = 03 E1 (NFC Forum NDEF application).`;
      } else {
        byteDesc = `Sector ${targetSec} AID = ${aidHex} (Cluster ${hex2(hi)}: ${decodeMadFunctionCluster(hi)}; Byte0 ${hex2(lo)}: ${decodeMadFunctionCluster(lo)}).`;
      }
    } else {
      byteName = `MAD1 Directory (${mad.entries.length} allocated sector${mad.entries.length === 1 ? '' : 's'})`;
      byteDesc = mad.entries.length
        ? mad.entries.map((e) => `S${String(e.sector).padStart(2, '0')}: ${e.aidHex} (${e.label})`).join(' · ')
        : 'All sectors marked free (00 00) in MAD1.';
    }
  } else {
    const vb = blk && blk.value_block;
    if (vb) {
      title += ` - Value Block (Value = ${vb.value}, Backup Addr = ${hex2(vb.addr)})`;
      pageDesc = 'Signed 32-bit MIFARE Classic Value Block with triple-redundant integrity encoding (value / ~value / value / addr / ~addr).';
      if (byteIdx !== null) {
        if (byteIdx <= 3) { byteName = `Value[${byteIdx}] (LE int32)`; byteDesc = `Signed 32-bit integer value = ${vb.value}.`; }
        else if (byteIdx <= 7) { byteName = `~Value[${byteIdx - 4}] (Inverted)`; byteDesc = 'Bitwise complement of Value for error detection.'; }
        else if (byteIdx <= 11) { byteName = `Value Copy[${byteIdx - 8}]`; byteDesc = 'Redundant copy of Value (must equal bytes 0-3).'; }
        else { byteName = `Backup Addr[${byteIdx - 12}]`; byteDesc = `Backup block pointer ${hex2(vb.addr)} (stored as A, ~A, A, ~A).`; }
      }
    } else if (ft && ft.format === 'bambu_lab') {
      if (blockNum === 1) {
        title += ' - Bambu Lab Variant ID & Material ID';
        pageDesc = `Bytes 0-7: Variant ID ("${ft.variant_id || '-'}"). Bytes 8-15: Material ID ("${ft.material_id || '-'}").`;
        if (byteIdx !== null) {
          byteName = byteIdx < 8 ? `Variant ID[${byteIdx}]` : `Material ID[${byteIdx - 8}]`;
          byteDesc = `ASCII ${asciiChar(b)} · ${byteIdx < 8 ? `Variant ID "${ft.variant_id || '-'}"` : `Material ID "${ft.material_id || '-'}"`}.`;
        }
      } else if (blockNum === 2) {
        title += ` - Bambu Lab Base Filament Type ("${ft.material}")`;
        pageDesc = `16-byte null-padded ASCII base polymer identifier ("${ft.material}").`;
        if (byteIdx !== null) { byteName = `Filament Type[${byteIdx}]`; byteDesc = `ASCII ${asciiChar(b)} · Base filament type "${ft.material}".`; }
      } else if (blockNum === 4) {
        title += ` - Bambu Lab Detailed Filament Type ("${ft.detailed_material}")`;
        pageDesc = `16-byte null-padded ASCII detailed filament name ("${ft.detailed_material}").`;
        if (byteIdx !== null) { byteName = `Detailed Type[${byteIdx}]`; byteDesc = `ASCII ${asciiChar(b)} · Detailed subtype "${ft.detailed_material}".`; }
      } else if (blockNum === 5) {
        title += ` - Bambu Lab RGBA Color (${ft.color_hex}), Spool Weight (${ft.spool_weight_g} g) & Diameter (${ft.diameter_mm} mm)`;
        pageDesc = 'Bytes 0-3: RGBA color. Bytes 4-5: Spool weight in grams (LE uint16). Bytes 8-11: Filament diameter in mm (LE float32).';
        if (byteIdx !== null) {
          if (byteIdx <= 3) {
            const cNames = ['Red', 'Green', 'Blue', 'Alpha'];
            byteName = `Color ${cNames[byteIdx]}`;
            byteDesc = `${cNames[byteIdx]} = ${b ?? 0} (${ft.color_hex}).`;
          } else if (byteIdx === 4 || byteIdx === 5) {
            byteName = `Spool Weight[${byteIdx - 4}] (LE uint16)`;
            byteDesc = `Net filament weight = ${ft.spool_weight_g} g.`;
          } else if (byteIdx >= 8 && byteIdx <= 11) {
            byteName = `Diameter[${byteIdx - 8}] (LE float32)`;
            byteDesc = `Nominal filament diameter = ${ft.diameter_mm} mm.`;
          } else {
            byteName = `Reserved[${byteIdx}]`;
            byteDesc = 'Bambu Lab Block 5 padding/reserved byte.';
          }
        }
      } else if (blockNum === 6) {
        title += ` - Bambu Lab Drying & Printing Temperatures (${ft.min_temp_c}-${ft.max_temp_c} C)`;
        pageDesc = 'Six LE uint16 fields: Drying Temp (0-1), Drying Hours (2-3), Bed Type (4-5), Bed Temp (6-7), Min Hotend (8-9), Max Hotend (10-11).';
        if (byteIdx !== null) {
          const labels = [
            ['Drying Temp', `${ft.drying_temp_c} C`],
            ['Drying Time', `${ft.drying_time_h} h`],
            ['Bed Surface Type', `Type ${ft.raw?.bedTempType ?? 1}`],
            ['Bed Temp', `${ft.bed_temp_c} C`],
            ['Min Hotend Temp', `${ft.min_temp_c} C`],
            ['Max Hotend Temp', `${ft.max_temp_c} C`],
          ];
          const pair = Math.floor(byteIdx / 2);
          if (pair < labels.length) {
            byteName = `${labels[pair][0]}[${byteIdx % 2}] (LE uint16)`;
            byteDesc = `${labels[pair][0]} = ${labels[pair][1]}.`;
          } else {
            byteName = `Reserved[${byteIdx}]`;
            byteDesc = 'Bambu Lab Block 6 reserved byte.';
          }
        }
      } else if (blockNum === 8) {
        title += ' - Bambu Lab X-Cam Calibration & Recommended Nozzle Diameter';
        pageDesc = `Bytes 0-11: 12-byte X-Cam calibration profile. Bytes 12-15: Recommended nozzle diameter (LE float32 = ${ft.nozzle_diameter_mm} mm).`;
        if (byteIdx !== null) {
          byteName = byteIdx < 12 ? `X-Cam Info[${byteIdx}]` : `Nozzle Diameter[${byteIdx - 12}] (LE float32)`;
          byteDesc = byteIdx < 12 ? 'Bambu X-Cam lidar flow/calibration parameter byte.' : `Recommended nozzle diameter = ${ft.nozzle_diameter_mm} mm.`;
        }
      } else if (blockNum === 9) {
        title += ' - Bambu Lab Tray / Spool Serial UID';
        pageDesc = `16-byte ASCII Tray UID ("${ft.serial || '-'}").`;
        if (byteIdx !== null) { byteName = `Tray UID[${byteIdx}]`; byteDesc = `ASCII ${asciiChar(b)} · Tray UID "${ft.serial || '-'}".`; }
      } else if (blockNum === 10) {
        title += ' - Bambu Lab Spool Width';
        pageDesc = `Bytes 4-5: Spool inner width in 0.01 mm units (LE uint16${ft.spool_width_mm ? ` = ${ft.spool_width_mm} mm` : ''}).`;
        if (byteIdx !== null) {
          byteName = (byteIdx === 4 || byteIdx === 5) ? `Spool Width[${byteIdx - 4}] (0.01 mm LE uint16)` : `Block 10 Byte ${byteIdx}`;
          byteDesc = ft.spool_width_mm ? `Spool width = ${ft.spool_width_mm} mm.` : 'Bambu Lab spool dimension parameter.';
        }
      } else if (blockNum === 12 || blockNum === 13) {
        const tsStr = blockNum === 12 ? (ft.production_date || '-') : (ft.raw?.shortProductionDate || ft.production_date || '-');
        title += blockNum === 12 ? ' - Bambu Lab Production Timestamp (YYYY_MM_DD_HH_MM)' : ' - Bambu Lab Short Production Date';
        pageDesc = `16-byte ASCII manufacturing timestamp ("${tsStr}").`;
        if (byteIdx !== null) { byteName = `Production Date[${byteIdx}]`; byteDesc = `ASCII ${asciiChar(b)} · Timestamp "${tsStr}".`; }
      } else if (blockNum === 14) {
        title += ` - Bambu Lab Filament Length (${ft.filament_length_m || 0} m)`;
        pageDesc = 'Bytes 4-5: Total filament length on spool in meters (LE uint16).';
        if (byteIdx !== null) {
          byteName = (byteIdx === 4 || byteIdx === 5) ? `Filament Length[${byteIdx - 4}] (m LE uint16)` : `Block 14 Byte ${byteIdx}`;
          byteDesc = `Filament length = ${ft.filament_length_m || 0} m.`;
        }
      } else if (blockNum === 16) {
        title += ' - Bambu Lab Multi-Color Extension Block';
        pageDesc = ft.secondary_color_hex
          ? `Format 0x0002 multi-color record: ${ft.raw?.extraColorCount || 2} colors (Secondary ABGR -> ${ft.secondary_color_hex}).`
          : 'Optional multi-color extension block (Bytes 0-1: 0x0002 magic, Bytes 2-3: color count LE uint16, Bytes 4-7: secondary color ABGR).';
        if (byteIdx !== null) {
          if (byteIdx <= 1) { byteName = `Format Marker[${byteIdx}] (0x0002 LE)`; byteDesc = '0x0002 indicates extended multi-color filament format.'; }
          else if (byteIdx <= 3) { byteName = `Color Count[${byteIdx - 2}] (LE uint16)`; byteDesc = `Total color count = ${ft.raw?.extraColorCount || 1}.`; }
          else if (byteIdx <= 7) {
            const abgr = ['Alpha', 'Blue', 'Green', 'Red'][byteIdx - 4];
            byteName = `Secondary Color ${abgr} (ABGR)`;
            byteDesc = `${abgr} = ${b ?? 0}${ft.secondary_color_hex ? ` (${ft.secondary_color_hex})` : ''}.`;
          } else {
            byteName = `Color Ext Reserved[${byteIdx}]`;
            byteDesc = 'Bambu Lab Block 16 trailing byte.';
          }
        }
      } else if (sectorNum >= 10 && sectorNum <= 15) {
        const subBlk = blockNum - sectorNum * 4;
        const sigIndex = ((sectorNum - 10) * 3 + subBlk) * 16 + (byteIdx || 0);
        title += ` - Bambu Lab RSA-2048 Digital Signature (${ft.rsa_signature_present ? 'Present' : 'Empty / Unsigned'})`;
        pageDesc = 'Sectors 10-15 (18 data blocks = 288B slot, first 256B = 2048-bit signature) hold the RSA-2048 signature verified by stock Bambu Lab AMS firmware.';
        if (byteIdx !== null) {
          byteName = sigIndex < 256 ? `RSA-2048 Signature[${sigIndex}] (of 256B)` : `Signature Padding[${sigIndex - 256}]`;
          byteDesc = ft.rsa_signature_present ? 'RSA-2048 signature byte signed by Bambu Lab private key.' : 'Unsigned (0x00) signature slot.';
        }
      } else {
        title += ' - Bambu Lab Reserved Block';
        pageDesc = 'Reserved Bambu Lab MIFARE Classic 1K data block (authenticated via HKDF-SHA256 UID-derived sector key).';
        if (byteIdx !== null && b !== null) { byteName = `Reserved Byte ${byteIdx}`; byteDesc = `Hex ${hex2(b)}.`; }
      }
    } else if (ft && ft.format === 'creality_cfs' && sectorNum === 1 && blockNum >= 4 && blockNum <= 6) {
      title += ` - Creality CFS 48-Byte ASCII Spool Record (Part ${blockNum - 3}/3)`;
      pageDesc = `Sector 1 Blocks 4-6 store a 48-char ASCII string: Batch[0..2] + Date[3..7] + Supplier[8..10] + MaterialCode[11..16] (${ft.material_id}) + Color[17..23] (${ft.color_hex}) + Length[24..27] (${ft.filament_length_m}m) + Serial[28..33].`;
      if (byteIdx !== null) {
        const off = (blockNum - 4) * 16 + byteIdx;
        const ch = (b !== null && b >= 32 && b < 127) ? `'${String.fromCharCode(b)}'` : '0x00';
        let fieldLabel = 'Reserved / Padding';
        if (off <= 2) fieldLabel = `Batch Code (${ft.raw?.batch || ''})`;
        else if (off <= 7) fieldLabel = `Date Code YYMDD (${ft.raw?.dateCode || ''})`;
        else if (off <= 10) fieldLabel = `Supplier Code (${ft.raw?.supplier || ''})`;
        else if (off <= 16) fieldLabel = `6-Digit Material Code (${ft.material_id} -> ${ft.detailed_material})`;
        else if (off <= 23) fieldLabel = `RGB Hex Color (${ft.color_hex})`;
        else if (off <= 27) fieldLabel = `Filament Length (${ft.filament_length_m} m)`;
        else if (off <= 33) fieldLabel = `Spool Serial (${ft.serial || ''})`;
        byteName = `CFS ASCII[${off}]`;
        byteDesc = `ASCII ${ch} · ${fieldLabel}.`;
      }
    } else if (prop && prop.kind === 'gaming_skylanders') {
      if (sectorNum === 0 && blockNum === 1) {
        title += ' - Skylanders Figure Header';
        pageDesc = 'Plaintext Skylanders Sector 0 Block 1: 2B Toy Type ID (LE), 2B Sub-Flags, 8B Serial/Web Code seed, 2B Variant/Deco ID (LE), and 2B CRC-16 Type 0.';
        if (byteIdx !== null) {
          if (byteIdx <= 1) { byteName = `Toy Type ID[${byteIdx}] (LE uint16)`; byteDesc = `Skylanders Toy Type ID = ${prop.skylanders?.toy_type_id ?? 'N/A'}.`; }
          else if (byteIdx === 2 || byteIdx === 3) { byteName = `Header Sub-Flags[${byteIdx - 2}]`; byteDesc = 'Skylanders figure header flags / trading-card seed prefix.'; }
          else if (byteIdx >= 4 && byteIdx <= 11) { byteName = `Serial / Web Code Seed[${byteIdx - 4}]`; byteDesc = 'Unique figure serial & 10-character Web Code derivation byte.'; }
          else if (byteIdx === 12 || byteIdx === 13) { byteName = `Variant / Deco ID[${byteIdx - 12}] (LE uint16)`; byteDesc = `Variant / Series / LightCore / Legendary Deco ID = ${prop.skylanders?.variant_hex || 'N/A'}.`; }
          else { byteName = `Header CRC-16[${byteIdx - 14}] (Type 0)`; byteDesc = 'CRC-16-CCITT checksum over Block 0 + Block 1 bytes 0..13.'; }
        }
      } else if (sectorNum === 0 && blockNum === 2) {
        title += ' - Skylanders Factory Zero / Manufacturing Block';
        pageDesc = 'Sector 0 Block 2 is factory-zeroed and read-locked under static Key A 4B0B20107CCB.';
        if (byteIdx !== null) { byteName = `Factory Byte ${byteIdx}`; byteDesc = `Hex ${hex2(b ?? 0)}.`; }
      } else if (blockNum === 4 || blockNum === 32) {
        const slot = blockNum === 4 ? 'A' : 'B';
        title += ` - Skylanders Save Area ${slot} Header & Sequence Counter (AES-128-ECB)`;
        pageDesc = `Header block for alternating Save Area ${slot} (${blockNum === 4 ? 'Sectors 1-6' : 'Sectors 8-13'}): stores sequence counter and CRC-16 Type 1/2/3 checksums so the Portal of Power picks the newer save slot.`;
        if (byteIdx !== null) { byteName = `Area ${slot} Header Byte ${byteIdx}`; byteDesc = `AES-128-ECB encrypted Area ${slot} header / sequence / CRC-16 byte.`; }
      } else if (sectorNum >= 1 && sectorNum <= 6) {
        title += ' - Skylanders Save Area A (AES-128-ECB Encrypted)';
        pageDesc = 'Primary alternating AES-128-ECB encrypted save-game area (Sectors 1-6: XP, gold, upgrades, hat, nickname, owner ID).';
        if (byteIdx !== null) { byteName = `Area A Ciphertext Byte ${byteIdx}`; byteDesc = 'AES-128-ECB encrypted Skylanders save data.'; }
      } else if (sectorNum >= 8 && sectorNum <= 13) {
        title += ' - Skylanders Save Area B (AES-128-ECB Encrypted)';
        pageDesc = 'Redundant alternating AES-128-ECB encrypted save-game area (Sectors 8-13) protecting against mid-write tag removal.';
        if (byteIdx !== null) { byteName = `Area B Ciphertext Byte ${byteIdx}`; byteDesc = 'AES-128-ECB encrypted Skylanders backup save data.'; }
      } else {
        title += ' - Skylanders Extended Save / Figure Metadata Block';
        pageDesc = `Sector ${sectorNum} extended data block (used by Swap Force halves, Trap Team villains, SuperChargers, and Imaginators Creation Crystals).`;
        if (byteIdx !== null && b !== null) { byteName = `Extended Data Byte ${byteIdx}`; byteDesc = `Hex ${hex2(b)}.`; }
      }
    } else if (prop && prop.kind === 'gaming_disney_infinity') {
      if (sectorNum === 0 && blockNum === 1) {
        title += ' - Disney Infinity Figure Header (Play Set / Power Disc)';
        pageDesc = 'Disney Infinity MIFARE Classic Mini (320B, SAK 0x09) Sector 0 Block 1: identifies Figure, Play Set, or Power Disc model ID and manufacturing year.';
        if (byteIdx !== null) { byteName = `Infinity Header Byte ${byteIdx}`; byteDesc = `Figure / Power Disc header byte (${hex2(b ?? 0)}).`; }
      } else if (sectorNum === 0 && blockNum === 2) {
        title += ' - Disney Infinity Ownership & Header Checksum Block';
        pageDesc = 'Disney Infinity Sector 0 Block 2: initial metadata / CRC-32 protected under SHA-1 PRNG UID-diversified Key A.';
        if (byteIdx !== null) { byteName = `Infinity S0B2 Byte ${byteIdx}`; byteDesc = `Hex ${hex2(b ?? 0)}.`; }
      } else {
        title += ` - Disney Infinity Encrypted Save Slot (Sector ${sectorNum})`;
        pageDesc = 'Disney Infinity 5-sector MIFARE Mini AES-128-ECB encrypted figure progression (character level, XP, skill tree unlocks, and CRC-32).';
        if (byteIdx !== null && b !== null) { byteName = `Infinity Save Byte ${byteIdx}`; byteDesc = `AES-128-ECB encrypted Disney Infinity save byte (${hex2(b)}).`; }
      }
    } else {
      // Check if MAD1 NDEF stream on MIFARE Classic carries an NDEF filament payload (OpenTag3D / OpenSpool / OpenPrintTag)
      let matchedMadNdef = null;
      if (sectorNum !== 0 && sectorNum !== 16 && (ft?.format === 'opentag3d' || ft?.format === 'openspool' || ft?.format === 'openprinttag' || tag?.mifare?.mad)) {
        const madStream = collectMifareMadUserBytes(tag);
        const range = madStream?.blockRanges.find((r) => r.block === blockNum && r.sector === sectorNum);
        if (range) {
          const streamOff = range.start + (byteIdx || 0);
          const loc = locateTlvAndNdefByte(madStream.bytes, streamOff);
          matchedMadNdef = describeLocatedNdefByte(loc, b, tag);
        }
      }
      if (matchedMadNdef) {
        title += ` - ${matchedMadNdef.titleSuffix}`;
        pageDesc = matchedMadNdef.pageDesc;
        if (byteIdx !== null) {
          byteName = matchedMadNdef.byteName;
          byteDesc = matchedMadNdef.byteDesc;
          bits = matchedMadNdef.bits || [];
        }
      } else {
        title += ' - Data Block (16 bytes)';
        pageDesc = sectorNum === 0 ? 'MAD (MIFARE Application Directory) or user data block.' : '16-byte user data / NDEF payload block.';
        if (byteIdx !== null && b !== null) {
          byteName = `Data Byte ${byteIdx}`;
          byteDesc = `ASCII: ${asciiChar(b)}.`;
        }
      }
    }
  }

  return {
    title,
    pageDesc,
    byteName,
    byteDesc,
    hex: b !== null ? hex2(b) : (blk ? blk.hex : '-'),
    bin: b !== null ? toBin8(b) : '',
    dec: b !== null ? b : null,
    bits,
  };
}

// =============================================================================
// COMPACT SEMANTIC ROLE LABELS FOR MEMORY EXPLORER TABLE ROWS
// =============================================================================

export function describeType2PageRole(tag, pageNum, fallbackRegion = 'user') {
  if (!tag) return fallbackRegion;
  if (tag.family === 'type1') {
    if (pageNum === 0) return 'HR0/1 + UID';
    if (pageNum === 1) return 'UID2..3';
    if (pageNum === 2) return 'Lock + CC0/1';
    if (pageNum === 3) return 'CC2/3 + User';
    return tag.proprietary_tag?.kind === 'gaming_topaz512' ? 'user · Rumble U' : 'user · Topaz';
  }
  const prop = tag.proprietary_tag;
  const ft = tag.filament_tag;
  if (prop?.kind === 'gaming_amiibo') {
    if (pageNum === 3) return 'cc · Amiibo';
    if (pageNum === 4) return 'user · Write Ctr';
    if (pageNum === 5) return 'user · Flags (Enc)';
    if (pageNum === 6) return 'user · Dates (Enc)';
    if (pageNum === 7) return 'user · CRC32 (Enc)';
    if (pageNum >= 8 && pageNum <= 12) return 'user · Nickname';
    if (pageNum >= 13 && pageNum <= 20) return 'user · Tag HMAC';
    if (pageNum === 21) return 'user · Amiibo Head';
    if (pageNum === 22) return 'user · Amiibo Tail';
    if (pageNum === 23) return 'user · Meta 0x17';
    if (pageNum >= 24 && pageNum <= 31) return 'user · Keygen Salt';
    if (pageNum >= 32 && pageNum <= 39) return 'user · Data HMAC';
    if (pageNum >= 46 && pageNum <= 51) return 'user · Mii Name';
    if (pageNum >= 40 && pageNum <= 63) return 'user · Mii Profile';
    if (pageNum >= 64 && pageNum <= 71) return 'user · App Header';
    if (pageNum >= 72 && pageNum <= 75) return 'user · App Pad';
    if (pageNum >= 76 && pageNum <= 129) return 'user · Game Save';
    if (pageNum === 240 && prop.amiibo?.machine_name) return 'sram · Machine ID';
  }
  if (ft?.format === 'anycubic_ace' && pageNum >= 4 && pageNum <= 31) {
    if (pageNum === 4) return 'user · ACE Magic';
    if (pageNum <= 9) return 'user · ACE SKU';
    if (pageNum <= 14) return 'user · ACE Brand';
    if (pageNum <= 19) return 'user · ACE Mat';
    if (pageNum === 20) return 'user · ACE Color';
    if (pageNum === 24) return 'user · ACE Nozzle';
    if (pageNum >= 25 && pageNum <= 28) return 'user · ACE Speed';
    if (pageNum === 29) return 'user · ACE Bed';
    if (pageNum === 30) return 'user · ACE Diam/Len';
    if (pageNum === 31) return 'user · ACE Weight';
    return 'user · ACE Rsvd';
  }
  if (prop?.kind === 'gaming_lego_dimensions' && fallbackRegion === 'user') {
    if (pageNum >= 4 && pageNum <= 35) return prop.lego_dimensions?.subtype === 'vehicle_gadget' ? 'user · LEGO Slot' : 'user · LEGO Char';
    if (pageNum === 36 || pageNum === 37) return 'user · LEGO Toy ID';
    if (pageNum === 38) return 'user · LEGO Role';
    if (pageNum === 39) return 'user · LEGO Tail';
  }
  if (fallbackRegion === 'user') {
    const chip = tag.chip || 'NTAG215';
    const profile = NTAG_PROFILES[chip] || NTAG_PROFILES.NTAG215;
    const byteOff = (pageNum - profile.userStart) * 4;
    if (tag.hidden_data?.detected && byteOff >= tag.hidden_data.startByte) {
      return 'user · Post-0xFE';
    }
    const tlvLayout = tag.tlv_layout || (() => {
      const p3 = (tag.pages || []).find((x) => x.page === 3);
      if (!p3 || !p3.hex || !p3.hex.toUpperCase().startsWith('E1')) return null;
      const stream = collectType2UserBytes(tag, profile);
      return stream ? inspectType2TlvLayout(stream, profile.userBytes) : null;
    })();
    if (tlvLayout && (tlvLayout.has_lock_control || tlvLayout.has_memory_control)) {
      const pageEnd = byteOff + 4;
      const hitsLock = tlvLayout.lock_controls?.some((c) => byteOff < (c.offset + c.total_bytes) && pageEnd > c.offset);
      const hitsMem = tlvLayout.memory_controls?.some((c) => byteOff < (c.offset + c.total_bytes) && pageEnd > c.offset);
      const hitsNdef = tlvLayout.ndef_tlv_offset !== null && pageEnd > tlvLayout.ndef_tlv_offset && byteOff <= tlvLayout.ndef_tlv_offset;
      if (hitsLock && hitsNdef) return 'user · Lock+NDEF';
      if (hitsLock) return 'user · Lock TLV';
      if (hitsMem && hitsNdef) return 'user · Mem+NDEF';
      if (hitsMem) return 'user · Mem TLV';
    }
    if (ft?.format === 'opentag3d' && tag.used_bytes && byteOff < tag.used_bytes + 8) return 'user · OpenTag3D';
    if (ft?.format === 'openspool' && tag.used_bytes && byteOff < tag.used_bytes + 8) return 'user · OpenSpool';
    if (ft?.format === 'openprinttag' && tag.used_bytes && byteOff < tag.used_bytes + 8) return 'user · OpenPrintTag';
  }
  return fallbackRegion;
}

export function describeMifareBlockRole(tag, sectorNum, blockNum, isTrailer = false) {
  if (!tag) return '';
  const ft = tag.filament_tag;
  const prop = tag.proprietary_tag;
  if (isTrailer) {
    if (ft?.format === 'bambu_lab') return 'HKDF Keys';
    if (prop?.kind === 'gaming_skylanders') return sectorNum === 0 ? 'Static Key' : 'MD5 Key';
    if (prop?.kind === 'gaming_disney_infinity') return 'SHA1 Key';
    return '';
  }
  if (blockNum === 0) return '';
  if (ft?.format === 'bambu_lab') {
    if (blockNum === 1) return 'Variant/Mat';
    if (blockNum === 2) return 'Base Type';
    if (blockNum === 4) return 'Detail Type';
    if (blockNum === 5) return 'RGBA/Weight';
    if (blockNum === 6) return 'Temps/Dry';
    if (blockNum === 8) return 'X-Cam/Nozzle';
    if (blockNum === 9) return 'Tray UID';
    if (blockNum === 10) return 'Spool Width';
    if (blockNum === 12) return 'Prod Date';
    if (blockNum === 13) return 'Short Date';
    if (blockNum === 14) return 'Length (m)';
    if (blockNum === 16) return 'Multi-Color';
    if (sectorNum >= 10 && sectorNum <= 15) return 'RSA-2048';
    return '';
  }
  if (ft?.format === 'creality_cfs' && sectorNum === 1 && blockNum >= 4 && blockNum <= 6) {
    return `CFS ${blockNum - 3}/3`;
  }
  if (prop?.kind === 'gaming_skylanders') {
    if (sectorNum === 0 && blockNum === 1) return 'Toy Header';
    if (blockNum === 4) return 'Area A Hdr';
    if (blockNum === 32) return 'Area B Hdr';
    if (sectorNum >= 1 && sectorNum <= 6) return 'Area A Save';
    if (sectorNum >= 8 && sectorNum <= 13) return 'Area B Save';
    return '';
  }
  if (prop?.kind === 'gaming_disney_infinity') {
    if (sectorNum === 0 && blockNum === 1) return 'Figure Hdr';
    if (sectorNum === 0 && blockNum === 2) return 'Owner/CRC';
    return 'Save Slot';
  }
  return '';
}
